// dc_sleigh v1 tests: .slaspec-subset parser (token field layout,
// pattern constraints, malformed-input rejection), pattern matching /
// decode (endianness, operand extraction, declaration-order priority,
// truncated-input skip), and the SleighBackend IArchBackend surface
// (DecodedInsn carrier, formatDecoded, lift marker, Insn-only cache
// path). Self-contained CHECK harness — see CMakeLists.txt for the
// intended dc_sleigh_tests block (not yet wired; compile manually for
// now, see BUILD notes in libs/dc_sleigh).

#include "dc/sleigh.hpp"
#include "dc/sla.hpp"
#include "dc/sla_decode.hpp"

#include "miniz.h"  // mz_compress2 — builds the synthetic .sla fixture

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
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

// ---------------------------------------------------------------------------
// Test spec: a synthetic 32-bit ISA, parameterized by endianness.
//   rtype: op[31:26] rs[25:21] rt[20:16] rd[15:11] sa[10:6] funct[5:0]
//   itype: op[31:26] rs[25:21] imm[20:5]  x[4:0]
// Fields are declared MSB-first per the .slaspec convention.
// ---------------------------------------------------------------------------
std::string makeSpec(const char* endian) {
    return std::string(
        "define endian = ") + endian + R"(
        define alignment = 4
        define addrsize = 32

        # comment line — also // style
        define token rtype offset=0 size=4 {
          op    : 6
          rs    : 5
          rt    : 5
          rd    : 5
          sa    : 5
          funct : 6
        }

        define token itype offset=0 size=4 {
          op  : 6
          rs  : 5
          imm : 16
          x   : 5
        }

        define pattern add {
          token = rtype
          fix op = 0
          fix funct = 32
          field rd
          field rs
          field rt
        }
        define pattern sub {
          token = rtype
          fix op = 0
          fix funct = 34
          field rd
          field rs
          field rt
        }
        define pattern lw {
          token = itype
          fix op = 35
          field rs
          field imm
        }
        # catch-all placed LAST: only reached when add/sub don't match
        define pattern rtype_any {
          token = rtype
          fix op = 0
          field rd
          field rs
          field rt
          field sa
          field funct
        }
    )";
}

// Encoders mirroring the token layouts above.
uint32_t rtypeWord(uint32_t op, uint32_t rs, uint32_t rt, uint32_t rd,
                   uint32_t sa, uint32_t funct) {
    return (op << 26) | (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) |
           funct;
}
uint32_t itypeWord(uint32_t op, uint32_t rs, uint32_t imm, uint32_t x) {
    return (op << 26) | (rs << 21) | ((imm & 0xffff) << 5) | x;
}

void emitLe(std::vector<uint8_t>& out, uint32_t w) {
    for (int i = 0; i < 4; ++i) out.push_back(uint8_t(w >> (8 * i)));
}
void emitBe(std::vector<uint8_t>& out, uint32_t w) {
    for (int i = 3; i >= 0; --i) out.push_back(uint8_t(w >> (8 * i)));
}

// ---------------------------------------------------------------------------
// Parser tests
// ---------------------------------------------------------------------------

void testParseBasics() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("little"));
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "parse error: %s\n", r.error.c_str()); return; }
    const auto& s = r.value;
    CHECK(!s.bigEndian);
    CHECK(s.alignment == 4);
    CHECK(s.addrBits == 32);
    CHECK(s.tokens.size() == 2);
    CHECK(s.patterns.size() == 4);

    const auto* rt = s.tokenByName("rtype");
    CHECK(rt != nullptr);
    CHECK(rt->sizeBytes == 4);
    CHECK(rt->fields.size() == 6);
    // MSB-first layout: op occupies bits 31..26.
    CHECK(rt->fields[0].name == "op");
    CHECK(rt->fields[0].lsb == 26);
    CHECK(rt->fields[0].width == 6);
    CHECK(rt->fields[5].name == "funct");
    CHECK(rt->fields[5].lsb == 0);
    CHECK(rt->fields[5].width == 6);

    const auto* add = s.patternByName("add");
    CHECK(add != nullptr);
    CHECK(add->tokenName == "rtype");
    CHECK(add->fixes.size() == 2);
    CHECK(add->operandFields.size() == 3);
    CHECK(add->operandFields[0] == "rd");

    // archInfo reflects addrsize.
    CHECK(s.archInfo().addrBits == 32);
    CHECK(s.archInfo().id == dc::ArchId::SLEIGH);
    CHECK(s.archInfo().regs.empty());
}

void testParseBigEndian() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("big"));
    CHECK(r.ok);
    CHECK(r.value.bigEndian);
}

void testParseRejections() {
    struct Case { const char* name; std::string text; };
    const Case cases[] = {
        {"reserved define key", "define space = 3\n"},
        {"macro missing value", "define FOO 3\n"},
        {"macro bad expr", "define FOO = 1 +\n"},
        {"macro div zero", "define FOO = 1 / 0\n"},
        {"ctor no pattern",
         "define constructor orphan { x = INT_ADD(a, b); }\n"},
        {"ctor unresolved ident",
         "define token t offset=0 size=4 { a : 32 }\n"
         "define pattern p { token = t field a }\n"
         "define constructor p { a = INT_ADD(a, ghost); }\n"},
        {"bad endian", "define endian = middle\n"},
        {"addrsize bad", "define addrsize = 16\n"},
        {"alignment non-pow2", "define alignment = 3\n"},
        {"stray text", "hello world\n"},
        {"token no brace", "define token t offset=0 size=4\n"},
        {"token bad offset", "define token t offset=1 size=4 { a : 32 }\n"},
        {"token size 0", "define token t offset=0 size=0 { a : 1 }\n"},
        {"token size 9", "define token t offset=0 size=9 { a : 72 }\n"},
        {"fields under-cover", "define token t offset=0 size=4 { a : 8 }\n"},
        {"fields over-cover",
         "define token t offset=0 size=4 { a : 16 b : 16 c : 16 }\n"},
        {"dup field",
         "define token t offset=0 size=4 { a : 16 a : 16 }\n"},
        {"dup token",
         "define token t offset=0 size=4 { a : 32 }\n"
         "define token t offset=0 size=4 { b : 32 }\n"},
        {"unterminated",
         "define token t offset=0 size=4 {\n  a : 32\n"},
        {"pattern no token",
         "define pattern p { field a }\n"},
        {"pattern no fields",
         "define token t offset=0 size=4 { a : 32 }\n"
         "define pattern p { token = t }\n"},
        {"pattern dup operand",
         "define token t offset=0 size=4 { a : 16 b : 16 }\n"
         "define pattern p { token = t field a field a }\n"},
        {"bad number",
         "define token t offset=0 size=4 { a : zz }\n"},
        {"negative number",
         "define token t offset=0 size=4 { a : -4 }\n"},
        {"fix too wide",
         "define token t offset=0 size=4 { a : 4 }\n"
         "define pattern p { token = t fix a = 99 field a }\n"},
        {"unknown token ref",
         "define pattern p { token = ghost field a }\n"},
        {"fix unknown field",
         "define token t offset=0 size=4 { a : 16 b : 16 }\n"
         "define pattern p { token = t fix z = 1 field a }\n"},
        {"operand unknown field",
         "define token t offset=0 size=4 { a : 16 b : 16 }\n"
         "define pattern p { token = t field z }\n"},
    };
    for (const auto& c : cases) {
        auto r = dc::sleigh::parseSleighSpec(c.text);
        if (r.ok) {
            std::fprintf(stderr, "%s:%d: expected parse failure for '%s'\n",
                         __FILE__, __LINE__, c.name);
            ++failures;
        }
    }
}

// ---------------------------------------------------------------------------
// Decode / match tests
// ---------------------------------------------------------------------------

void testDecodeLittleEndian() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("little"));
    CHECK(r.ok);
    const auto& s = r.value;

    // add rd=5 rs=3 rt=2, funct=32, op=0
    std::vector<uint8_t> bytes;
    emitLe(bytes, rtypeWord(0, 3, 2, 5, 0, 32));
    dc::sleigh::SleighDecode d;
    CHECK(s.decode(bytes, d));
    CHECK(d.pattern && d.pattern->name == "add");
    CHECK(d.insnBytes == 4);
    CHECK(d.operands.size() == 3);
    CHECK(d.operands[0].first == "rd" && d.operands[0].second == 5);
    CHECK(d.operands[1].first == "rs" && d.operands[1].second == 3);
    CHECK(d.operands[2].first == "rt" && d.operands[2].second == 2);
    CHECK(s.format(d) == "add rd=5 rs=3 rt=2");
}

void testDecodeBigEndian() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("big"));
    CHECK(r.ok);
    const auto& s = r.value;

    std::vector<uint8_t> bytes;
    emitBe(bytes, rtypeWord(0, 3, 2, 5, 0, 32));
    dc::sleigh::SleighDecode d;
    CHECK(s.decode(bytes, d));
    CHECK(d.pattern && d.pattern->name == "add");
    CHECK(d.operands[0].second == 5);
}

void testDecodeSubAndCatchAll() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("little"));
    CHECK(r.ok);
    const auto& s = r.value;

    // sub rd=1 rs=4 rt=6
    std::vector<uint8_t> b1;
    emitLe(b1, rtypeWord(0, 4, 6, 1, 0, 34));
    dc::sleigh::SleighDecode d;
    CHECK(s.decode(b1, d));
    CHECK(d.pattern->name == "sub");
    CHECK(s.format(d) == "sub rd=1 rs=4 rt=6");

    // funct=40 matches nothing specific -> rtype_any (declared last).
    std::vector<uint8_t> b2;
    emitLe(b2, rtypeWord(0, 9, 8, 7, 1, 40));
    CHECK(s.decode(b2, d));
    CHECK(d.pattern->name == "rtype_any");
    CHECK(d.operands.size() == 5);
    CHECK(d.operands[4].first == "funct" && d.operands[4].second == 40);

    // op != 0 -> no pattern at all.
    std::vector<uint8_t> b3;
    emitLe(b3, rtypeWord(1, 0, 0, 0, 0, 32));
    CHECK(!s.decode(b3, d));
}

void testDecodeItype() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("little"));
    CHECK(r.ok);
    const auto& s = r.value;

    // lw: op=35, rs=10, imm=0x1234, x=0
    std::vector<uint8_t> bytes;
    emitLe(bytes, itypeWord(35, 10, 0x1234, 0));
    dc::sleigh::SleighDecode d;
    CHECK(s.decode(bytes, d));
    CHECK(d.pattern->name == "lw");
    CHECK(d.operands.size() == 2);
    CHECK(d.operands[0].first == "rs" && d.operands[0].second == 10);
    CHECK(d.operands[1].first == "imm" && d.operands[1].second == 0x1234);
    CHECK(s.format(d) == "lw rs=10 imm=4660");
}

void testTruncatedInput() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("little"));
    CHECK(r.ok);
    const auto& s = r.value;

    // Only 2 bytes available: every 4-byte token is skipped -> no match.
    std::vector<uint8_t> short3 = {0x20, 0x28, 0x62};
    dc::sleigh::SleighDecode d;
    CHECK(!s.decode(short3, d));
    CHECK(!s.decode({}, d));
}

// ---------------------------------------------------------------------------
// Backend tests
// ---------------------------------------------------------------------------

void testBackend() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec("little"));
    CHECK(r.ok);
    auto backend = dc::sleigh::makeSleighBackend(r.value);
    CHECK(backend->archId() == dc::ArchId::SLEIGH);
    CHECK(backend->archInfo().addrBits == 32);
    CHECK(backend->maxInsnBytes() == 4);
    CHECK(backend->minInsnBytes() == 4);
    CHECK(!backend->canAssemble());

    // Decode add rd=5 rs=3 rt=2.
    std::vector<uint8_t> bytes;
    emitLe(bytes, rtypeWord(0, 3, 2, 5, 0, 32));
    auto dec = backend->decode(bytes, 0x1000);
    CHECK(dec.ok);
    if (!dec.ok) { std::fprintf(stderr, "decode: %s\n", dec.error.c_str()); return; }
    CHECK(dec->insn.pc == 0x1000);
    CHECK(dec->insn.length == 4);
    CHECK(dec->insn.id == dc::InsnId::Invalid);
    CHECK(dec->insn.rd == 5);   // carrier mapping: operand field 'rd'
    CHECK(dec->insn.rs1 == 0);  // 'rs' is not a carrier name — stays 0
    CHECK(dec->bytes.size() == 4);

    // formatDecoded sees the full operand list.
    CHECK(backend->formatDecoded(*dec) == "add rd=5 rs=3 rt=2");

    // formatInsn/lift use the pc-keyed cache populated by decode().
    CHECK(backend->formatInsn(dec->insn) == "add rd=5 rs=3 rt=2");
    auto lifted = backend->lift(dec->insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Syscall);
    CHECK(lifted.stmts[0].syscallNum == dc::sleigh::kSleighUnsupportedSyscall);
    CHECK(lifted.term.kind == dc::TermKind::Fall);

    // liftDecoded on the DecodedInsn directly — same marker.
    auto lifted2 = backend->liftDecoded(*dec);
    CHECK(lifted2.stmts.size() == 1);
    CHECK(lifted2.stmts[0].syscallNum == dc::sleigh::kSleighUnsupportedSyscall);

    // Undecodable bytes -> failure.
    std::vector<uint8_t> bad;
    emitLe(bad, rtypeWord(7, 0, 0, 0, 0, 0));
    auto decBad = backend->decode(bad, 0x2000);
    CHECK(!decBad.ok);

    // Empty input -> failure, not a crash.
    auto decEmpty = backend->decode({}, 0x3000);
    CHECK(!decEmpty.ok);
}

// ---------------------------------------------------------------------------
// v2: macros, constructors, .sinc includes, p-code -> IR lifting
// ---------------------------------------------------------------------------

// Spec with macros + register-typed operands + constructors.
std::string makeCtorSpec(const char* endian) {
    return std::string(
        "define endian = ") + endian + R"(
        define alignment = 4
        define addrsize = 32

        define OP_RT = 0
        define FN_ADD = 32
        define FN_JR  = 8

        define token rtype offset=0 size=4 {
          op    : 6
          rs    : 5
          rt    : 5
          rd    : 5
          sa    : 5
          funct : 6
        }

        define token itype offset=0 size=4 {
          op  : 6
          rs  : 5
          imm : 16
          x   : 5
        }

        define pattern add {
          token = rtype
          fix op = OP_RT
          fix funct = FN_ADD
          field rd
          field rs
          field rt
          reg rd
          reg rs
          reg rt
        }
        define pattern jr {
          token = rtype
          fix op = OP_RT
          fix funct = FN_JR
          field rs
          reg rs
        }
        define pattern lw {
          token = itype
          fix op = 35
          field rs
          field imm
          reg rs
        }
        define pattern bad {
          token = itype
          fix op = 36
          field rs
          field imm
          reg rs
        }

        define constructor add {
          rd = INT_ADD(rs, rt);
        }
        define constructor jr {
          BRANCH(rs);
        }
        define constructor lw {
          local tmp : 4
          tmp = INT_ADD(rs, imm);
          t = LOAD(tmp);
        }
        define constructor bad {
          t = FLOAT_CEIL(rs);
        }
    )";
}

void testParseConstructors() {
    auto r = dc::sleigh::parseSleighSpec(makeCtorSpec("little"));
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "ctor spec parse: %s\n", r.error.c_str()); return; }
    const auto& s = r.value;

    // Macros resolved.
    CHECK(s.macros.count("OP_RT") == 1);
    CHECK(s.macros.at("OP_RT") == 0);
    CHECK(s.macros.at("FN_ADD") == 32);

    // Constructors bound to same-named patterns.
    CHECK(s.constructors.size() == 4);
    const auto* add = s.constructorByName("add");
    CHECK(add != nullptr);
    CHECK(add->pattern != nullptr);
    CHECK(add->pattern->name == "add");
    CHECK(add->stmts.size() == 1);
    CHECK(add->stmts[0].kind == dc::sleigh::PStmtKind::Assign);
    CHECK(add->stmts[0].expr.op == dc::sleigh::POp::IntAdd);
    CHECK(add->stmts[0].expr.args.size() == 2);

    // Var table: 3 operand vars first (rd, rs, rt — all OperandReg).
    CHECK(add->vars.size() == 3);
    CHECK(add->vars[0].kind == dc::sleigh::PVarKind::OperandReg);
    CHECK(add->vars[0].operandIndex == 0);
    CHECK(add->vars[0].fieldName == "rd");
    CHECK(add->vars[2].fieldName == "rt");

    // 'bad' ctor parsed FLOAT_CEIL as Unknown (no dc IR ceil op ->
    // lift-time diagnostic).
    const auto* bad = s.constructorByName("bad");
    CHECK(bad != nullptr);
    CHECK(bad->stmts.size() == 1);
    CHECK(bad->stmts[0].expr.op == dc::sleigh::POp::Unknown);
    CHECK(bad->stmts[0].expr.opName == "FLOAT_CEIL");

    // lw ctor: local tmp + implicit temp t; imm is OperandImm.
    const auto* lw = s.constructorByName("lw");
    CHECK(lw != nullptr);
    CHECK(lw->stmts.size() == 3);  // local decl(no init->stmt), 2 assigns
    // vars: rs(OperandReg), imm(OperandImm), tmp(Local), t(Temp)
    CHECK(lw->vars.size() == 4);
    CHECK(lw->vars[1].kind == dc::sleigh::PVarKind::OperandImm);
    CHECK(lw->vars[1].fieldName == "imm");
    CHECK(lw->vars[2].kind == dc::sleigh::PVarKind::Local);
    CHECK(lw->vars[2].sizeBytes == 4);
    CHECK(lw->vars[3].kind == dc::sleigh::PVarKind::Temp);
}

void testSincIncludes() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() /
                   ("dc_sleigh_test_" + std::to_string(
                       static_cast<unsigned long long>(
                           std::chrono::steady_clock::now()
                               .time_since_epoch().count())));
    fs::create_directories(dir);

    // common.sinc: token + nested include + macro.
    {
        std::ofstream f(dir / "nested.sinc");
        f << "define FN_JR = 8\n";
    }
    {
        std::ofstream f(dir / "common.sinc");
        f << ".include \"nested.sinc\"\n"
             "define token itype offset=0 size=4 {\n"
             "  op  : 6\n"
             "  rs  : 5\n"
             "  imm : 16\n"
             "  x   : 5\n"
             "}\n"
             "define OP_LW = 35\n";
    }
    {
        std::ofstream f(dir / "full.slaspec");
        f << ".include \"common.sinc\"\n"
             "define endian = little\n"
             "define alignment = 4\n"
             "define addrsize = 32\n"
             "define pattern lw {\n"
             "  token = itype\n"
             "  fix op = OP_LW\n"
             "  field rs\n"
             "  field imm\n"
             "}\n";
    }

    // 1. String + explicit include dir.
    std::string mainText =
        ".include \"common.sinc\"\n"
        "define endian = little\n"
        "define alignment = 4\n"
        "define addrsize = 32\n"
        "define pattern lw {\n"
        "  token = itype\n"
        "  fix op = OP_LW\n"
        "  field rs\n"
        "  field imm\n"
        "}\n";
    auto r = dc::sleigh::parseSleighSpecWithDir(mainText,
                                              dir.generic_string());
    if (!r.ok)
        std::fprintf(stderr, "include parse: %s\n", r.error.c_str());
    CHECK(r.ok);
    if (r.ok) {
        CHECK(r.value.tokenByName("itype") != nullptr);
        CHECK(r.value.macros.count("OP_LW") == 1);
        CHECK(r.value.macros.count("FN_JR") == 1);  // via nested include
        const auto* lw = r.value.patternByName("lw");
        CHECK(lw != nullptr);
        CHECK(lw->fixes.size() == 1);
        CHECK(lw->fixes[0].second == 35);
    }

    // 2. Spec file entry point.
    auto rf = dc::sleigh::parseSleighSpecFile(
        (dir / "full.slaspec").generic_string());
    if (!rf.ok)
        std::fprintf(stderr, "file parse: %s\n", rf.error.c_str());
    CHECK(rf.ok);
    if (rf.ok)
        CHECK(rf.value.tokenByName("itype") != nullptr);

    // 3. Unresolved include -> clean error.
    auto ru = dc::sleigh::parseSleighSpecWithDir(
        ".include \"does_not_exist.sinc\"\n", dir.generic_string());
    CHECK(!ru.ok);
    if (!ru.ok)
        CHECK(ru.error.find("does_not_exist.sinc") != std::string::npos);

    // 4. Plain parseSleighSpec has no base dir -> include rejected.
    auto rn = dc::sleigh::parseSleighSpec(mainText);
    CHECK(!rn.ok);

    // 5. Include cycle -> error, not a hang.
    {
        std::ofstream f1(dir / "cyc_a.sinc");
        f1 << ".include \"cyc_b.sinc\"\n";
        std::ofstream f2(dir / "cyc_b.sinc");
        f2 << ".include \"cyc_a.sinc\"\n";
    }
    auto rc = dc::sleigh::parseSleighSpecWithDir(
        ".include \"cyc_a.sinc\"\n", dir.generic_string());
    CHECK(!rc.ok);

    fs::remove_all(dir);
}

// ---------------------------------------------------------------------------
// End-to-end p-code -> IR lift through SleighBackend
// ---------------------------------------------------------------------------

void testLiftEndToEnd() {
    auto r = dc::sleigh::parseSleighSpec(makeCtorSpec("little"));
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "spec: %s\n", r.error.c_str()); return; }
    // Concrete backend: liftDecodedResult() is a SleighBackend method,
    // not part of the IArchBackend interface.
    dc::sleigh::SleighBackend backend(r.value);

    // --- add rd=5 rs=3 rt=2 -> Assign rd = rs + rt -------------------------
    std::vector<uint8_t> bytes;
    emitLe(bytes, rtypeWord(0, 3, 2, 5, 0, 32));
    auto dec = backend.decode(bytes, 0x1000);
    CHECK(dec.ok);
    if (!dec.ok) { std::fprintf(stderr, "decode: %s\n", dec.error.c_str()); return; }
    CHECK(backend.formatDecoded(*dec) == "add rd=5 rs=3 rt=2");

    auto lr = backend.liftDecodedResult(*dec);
    CHECK(lr.ok);
    if (!lr.ok) { std::fprintf(stderr, "lift: %s\n", lr.error.c_str()); }
    if (lr.ok) {
        CHECK(lr->stmts.size() == 1);
        const dc::Stmt& s = lr->stmts[0];
        CHECK(s.kind == dc::StmtKind::Assign);
        // rd is operandFields[0] -> reg id 0x7000; rs -> 0x7001; rt -> 0x7002
        CHECK(s.dst == dc::sleigh::kSleighOperandRegBase + 0);
        CHECK(s.value->kind == dc::Expr::Kind::Bin);
        CHECK(s.value->binOp == dc::BinOp::Add);
        CHECK(s.value->lhs->kind == dc::Expr::Kind::Reg);
        CHECK(s.value->lhs->reg == dc::sleigh::kSleighOperandRegBase + 1);
        CHECK(s.value->rhs->kind == dc::Expr::Kind::Reg);
        CHECK(s.value->rhs->reg == dc::sleigh::kSleighOperandRegBase + 2);
        CHECK(lr->term.kind == dc::TermKind::Fall);
    }
    // liftDecoded agrees.
    auto l2 = backend.liftDecoded(*dec);
    CHECK(l2.stmts.size() == 1);
    CHECK(l2.stmts[0].kind == dc::StmtKind::Assign);

    // --- jr rs -> IndirectJump --------------------------------------------
    std::vector<uint8_t> b2;
    emitLe(b2, rtypeWord(0, 7, 0, 0, 0, 8));
    auto dec2 = backend.decode(b2, 0x1010);
    CHECK(dec2.ok);
    if (dec2.ok) {
        auto lj = backend.liftDecodedResult(*dec2);
        CHECK(lj.ok);
        if (lj.ok) {
            CHECK(lj->stmts.empty());
            CHECK(lj->term.kind == dc::TermKind::IndirectJump);
            CHECK(lj->term.targetExpr->kind == dc::Expr::Kind::Reg);
            CHECK(lj->term.targetExpr->reg ==
                  dc::sleigh::kSleighOperandRegBase + 0);
        }
    }

    // --- lw rs=10 imm=0x1234 -> tmp = rs + imm; t = *tmp ------------------
    std::vector<uint8_t> b3;
    emitLe(b3, itypeWord(35, 10, 0x1234, 0));
    auto dec3 = backend.decode(b3, 0x1020);
    CHECK(dec3.ok);
    if (dec3.ok) {
        auto ll = backend.liftDecodedResult(*dec3);
        CHECK(ll.ok);
        if (ll.ok) {
            CHECK(ll->stmts.size() == 2);
            const dc::Stmt& s0 = ll->stmts[0];
            const dc::Stmt& s1 = ll->stmts[1];
            // tmp = INT_ADD(rs, imm): rs -> Reg(0x7000), imm -> Imm(0x1234)
            CHECK(s0.kind == dc::StmtKind::Assign);
            CHECK(s0.value->kind == dc::Expr::Kind::Bin);
            CHECK(s0.value->binOp == dc::BinOp::Add);
            CHECK(s0.value->lhs->kind == dc::Expr::Kind::Reg);
            CHECK(s0.value->lhs->reg == dc::sleigh::kSleighOperandRegBase);
            CHECK(s0.value->rhs->kind == dc::Expr::Kind::Imm);
            CHECK(s0.value->rhs->imm == 0x1234);
            // t = LOAD(tmp): Load of tmp's reg, width = t.sizeBytes = 4.
            // tmp is a Local (var index 2) -> kSleighLocalRegBase + 2.
            CHECK(s1.kind == dc::StmtKind::Assign);
            CHECK(s1.value->kind == dc::Expr::Kind::Load);
            CHECK(s1.value->width == 4);
            CHECK(s1.value->lhs->kind == dc::Expr::Kind::Reg);
            CHECK(s1.value->lhs->reg ==
                  dc::sleigh::kSleighLocalRegBase + 2);  // tmp var index
            CHECK(ll->term.kind == dc::TermKind::Fall);
        }
    }

    // --- bad (FLOAT_CEIL): parse OK, lift diagnostic + marker fallback -
    std::vector<uint8_t> b4;
    emitLe(b4, itypeWord(36, 1, 2, 0));
    auto dec4 = backend.decode(b4, 0x1030);
    CHECK(dec4.ok);
    if (dec4.ok) {
        auto lb = backend.liftDecodedResult(*dec4);
        CHECK(!lb.ok);
        if (!lb.ok)
            CHECK(lb.error.find("FLOAT_CEIL") != std::string::npos);
        // liftDecoded still emits the opaque marker, never a miscompile.
        auto lm = backend.liftDecoded(*dec4);
        CHECK(lm.stmts.size() == 1);
        CHECK(lm.stmts[0].kind == dc::StmtKind::Syscall);
        CHECK(lm.stmts[0].syscallNum == dc::sleigh::kSleighUnsupportedSyscall);
        CHECK(lm.term.kind == dc::TermKind::Fall);
    }
}

// ---------------------------------------------------------------------------
// v3: define space / define register / define context / attach variables
// ---------------------------------------------------------------------------

// Spec exercising the real SLEIGH statement forms: spaces, register
// lists (bracketed multi-line, '_' gaps, bare single name, overlapping),
// context bits, and 'attach variables' operand->register binding.
std::string makeRegSpec(const char* endian) {
    return std::string(
        "define endian = ") + endian + R"(
        define alignment = 4
        define addrsize = 32

        define space ram type=ram_space size=4 default;
        define space register type=register_space size=4;
        define space io type=ram_space size=2;

        # 2-byte regs r0,r1 (bracketed list spanning two lines);
        # pc at 0x10 with a '_' gap at 0x14; contextreg bare single name.
        define register offset=0x00 size=2 [
          r0 r1
        ];
        define register offset=0x10 size=4 [ pc _ ];
        define register offset=0x20 size=4 contextreg;

        define context contextreg
          mode  = (0,0)
          flags = (4,7) signed noflow dec
        ;

        attach variables [ dst src ] [ r0 r1 ];

        define token itype offset=0 size=4 {
          op  : 6
          dst : 5
          src : 5
          imm : 16
        }

        define pattern mov {
          token = itype
          fix op = 0
          field dst
          field src
          field imm
          reg dst
          reg src
        }
        define pattern bump {
          token = itype
          fix op = 1
          field dst
          field src
          field imm
          reg dst
          reg src
        }

        define constructor mov {
          dst = INT_ADD(src, imm);
        }
        define constructor bump {
          dst = LOAD(INT_ADD(src, imm));
          pc = INT_ADD(pc, dst);
        }
    )";
}

uint32_t itypeWord2(uint32_t op, uint32_t dst, uint32_t src,
                    uint32_t imm) {
    return (op << 26) | (dst << 21) | (src << 16) | (imm & 0xffff);
}

void testSpacesAndRegisters() {
    auto r = dc::sleigh::parseSleighSpec(makeRegSpec("little"));
    if (!r.ok) {
        std::fprintf(stderr, "reg spec parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& s = r.value;

    // Spaces.
    CHECK(s.spaces.size() == 3);
    const auto* ram = s.spaceByName("ram");
    CHECK(ram != nullptr);
    CHECK(ram->type == dc::sleigh::SpaceType::Ram);
    CHECK(ram->typeName == "ram_space");
    CHECK(ram->addrSizeBytes == 4);
    CHECK(ram->isDefault);
    const auto* reg = s.spaceByName("register");
    CHECK(reg != nullptr);
    CHECK(reg->type == dc::sleigh::SpaceType::Register);
    const auto* io = s.spaceByName("io");
    CHECK(io != nullptr);
    CHECK(io->addrSizeBytes == 2);
    CHECK(!io->isDefault);

    // Registers: r0,r1 (size 2), pc (size 4, gap after), contextreg.
    CHECK(s.registers.size() == 4);
    const auto* r0 = s.registerByName("r0");
    CHECK(r0 != nullptr);
    CHECK(r0->space == "register");
    CHECK(r0->offset == 0);
    CHECK(r0->sizeBytes == 2);
    CHECK(r0->irId == dc::sleigh::kSleighRegIdBase + 0);
    const auto* r1 = s.registerByName("r1");
    CHECK(r1 != nullptr);
    CHECK(r1->offset == 2);   // second name steps by size
    const auto* pc = s.registerByName("pc");
    CHECK(pc != nullptr);
    CHECK(pc->offset == 0x10);
    CHECK(pc->sizeBytes == 4);
    const auto* cr = s.registerByName("contextreg");
    CHECK(cr != nullptr);
    CHECK(cr->offset == 0x20);
    CHECK(cr->isContext);     // flagged by 'define context'
    CHECK(!r0->isContext);

    // RegisterFile populated with real ids.
    CHECK(s.archInfo().regs.size() == 4);
    CHECK(s.archInfo().regs.find(dc::sleigh::kSleighRegIdBase + 0) !=
          nullptr);
    CHECK(s.archInfo().regs.find(dc::sleigh::kSleighRegIdBase + 3)
              ->name == "contextreg");

    // Context definition recorded.
    CHECK(s.contexts.size() == 1);
    CHECK(s.contexts[0].registerName == "contextreg");
    CHECK(s.contexts[0].fields.size() == 2);
    CHECK(s.contexts[0].fields[0].name == "mode");
    CHECK(s.contexts[0].fields[0].lowBit == 0);
    CHECK(s.contexts[0].fields[0].highBit == 0);
    CHECK(s.contexts[0].fields[1].name == "flags");
    CHECK(s.contexts[0].fields[1].lowBit == 4);
    CHECK(s.contexts[0].fields[1].highBit == 7);
    CHECK(s.contexts[0].fields[1].signExt);
    CHECK(!s.contexts[0].fields[1].flow);
    CHECK(!s.contexts[0].fields[1].hex);   // 'dec' qualifier

    // attach variables recorded — v7 real semantics: the register list
    // is a VALUE TABLE shared by every field (dst and src each index
    // {r0, r1} by their decoded value).
    CHECK(s.varAttach.size() == 2);
    CHECK(s.varAttach[0].field == "dst");
    CHECK(s.varAttach[0].regs.size() == 2);
    CHECK(s.varAttach[0].regs[0] == "r0");
    CHECK(s.varAttach[0].regs[1] == "r1");
    CHECK(s.varAttach[1].field == "src");
    CHECK(s.varAttach[1].regs.size() == 2);

    // Real-spec style: every define ';'-terminated, glued '=' forms.
    auto rs = dc::sleigh::parseSleighSpec(
        "define endian=little;\n"
        "define alignment=1;\n"
        "define addrsize=32;\n"
        "define space register type=register_space size=4;\n"
        "define register offset=0 size=4 [ r0 r1 ];\n");
    CHECK(rs.ok);
    if (rs.ok) {
        CHECK(rs.value.bigEndian == false);
        CHECK(rs.value.registers.size() == 2);
        CHECK(rs.value.registerByName("r1")->offset == 4);
    }

    // Constructor var binding: mov's dst/src operands are INDEXED
    // register operands (v7) — each carries the resolved
    // spec.registers table {r0->0, r1->1}; regIndex stays -1.
    const auto* mov = s.constructorByName("mov");
    CHECK(mov != nullptr);
    CHECK(mov->vars.size() == 3);
    CHECK(mov->vars[0].kind == dc::sleigh::PVarKind::OperandReg);
    CHECK(mov->vars[0].regIndex == -1);         // indexed, not fixed
    CHECK(mov->vars[0].regIndexTable.size() == 2);
    CHECK(mov->vars[0].regIndexTable[0] == 0);  // r0
    CHECK(mov->vars[0].regIndexTable[1] == 1);  // r1
    CHECK(mov->vars[0].sizeBytes == 2);         // max declared reg size
    CHECK(mov->vars[1].regIndexTable.size() == 2);
    CHECK(mov->vars[1].regIndexTable[0] == 0);
    CHECK(mov->vars[1].regIndexTable[1] == 1);
    CHECK(mov->vars[1].sizeBytes == 2);
    CHECK(mov->vars[2].kind == dc::sleigh::PVarKind::OperandImm);
    CHECK(mov->vars[2].regIndex == -1);
    CHECK(mov->vars[2].regIndexTable.empty());

    // bump: pc referenced directly -> PVarKind::Register var appended.
    const auto* bump = s.constructorByName("bump");
    CHECK(bump != nullptr);
    CHECK(bump->vars.size() == 4);
    CHECK(bump->vars[3].kind == dc::sleigh::PVarKind::Register);
    CHECK(bump->vars[3].name == "pc");
    CHECK(bump->vars[3].regIndex == 2);
    CHECK(bump->vars[3].sizeBytes == 4);
}

void testRegisterStatementRejections() {
    struct Case { const char* name; std::string text; };
    const Case cases[] = {
        // Space forms.
        {"space bad type",
         "define space s type=bogus_space size=4;\n"},
        {"space dup attr",
         "define space s size=4 size=8;\n"},
        {"space dup",
         "define space s size=4;\ndefine space s size=4;\n"},
        {"space bad attr",
         "define space s size=4 frobnicate;\n"},
        {"space size 0",
         "define space s size=0;\n"},
        {"space missing semi",
         "define space s size=4\n"},
        {"space brace form rejected",
         "define space s type=ram_space { }\n"},
        // Register (varnode) forms.
        {"register undef space",
         "define register offset=0 size=4 [ r0 ];\n"},
        {"register undef other space",
         "define ram offset=0 size=4 [ m0 ];\n"},
        {"register bad header",
         "define space s size=4;\ndefine s offset=0 dim=4 [ r0 ];\n"},
        {"register size 0",
         "define space s size=4;\ndefine s offset=0 size=0 [ r0 ];\n"},
        {"register bare multi names",
         "define space s size=4;\ndefine s offset=0 size=4 r0 r1;\n"},
        {"register unterminated list",
         "define space s size=4;\ndefine s offset=0 size=4 [ r0 r1;\n"},
        {"register bad name",
         "define space s size=4;\ndefine s offset=0 size=4 [ r0 9bad ];\n"},
        {"register missing semi",
         "define space s size=4;\ndefine s offset=0 size=4 [ r0 ]\n"},
        // Positional ':' form does not exist in SLEIGH -> rejected.
        {"register colon form rejected",
         "define space register size=4;\n"
         "define register r0 : register_space register 0 4;\n"},
        {"register brace form rejected",
         "define space register size=4;\n"
         "define register r0 { offset=0 size=4 }\n"},
        // Context forms.
        {"context no fields",
         "define context c;\n"},
        {"context bad field",
         "define context c f = (0,);\n"},
        {"context reversed range",
         "define context c f = (9,4);\n"},
        // Attach forms.
        {"attach bogus kind",
         "attach frobnicate [a] [b];\n"},
        {"attach names unterminated",
         "attach names [a] [ \"x\" ;\n"},
        {"attach values bad entry",
         "attach values [a] [ notanint ];\n"},
        // 'attach variables' lists are independent lengths under real
        // SLEIGH semantics (v7) — this is VALID now, not a mismatch.
        {"attach missing reg list",
         "attach variables [ a ] ;\n"},
        {"attach empty field list",
         "attach variables [ ] [ r0 ];\n"},
        {"attach missing semi",
         "attach variables [ a ] [ r0 ]\n"},
    };
    for (const auto& c : cases) {
        auto r = dc::sleigh::parseSleighSpec(c.text);
        if (r.ok) {
            std::fprintf(stderr, "%s:%d: expected parse failure for "
                                 "'%s'\n", __FILE__, __LINE__, c.name);
            ++failures;
        }
    }
}

// End-to-end lift with real register ids + declared widths.
void testRegisterLift() {
    auto r = dc::sleigh::parseSleighSpec(makeRegSpec("little"));
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "spec: %s\n", r.error.c_str()); return; }
    dc::sleigh::SleighBackend backend(r.value);

    // mov: dst=0 src=1 imm=0x1234, op=0 -> dst = src + imm.
    // v7: dst/src are INDEXED operands — dst=0 selects r0 (irId
    // base+0), src=1 selects r1 (base+1) from the shared attach table.
    std::vector<uint8_t> bytes;
    emitLe(bytes, itypeWord2(0, 0, 1, 0x1234));
    auto dec = backend.decode(bytes, 0x2000);
    CHECK(dec.ok);
    if (!dec.ok) { std::fprintf(stderr, "decode: %s\n", dec.error.c_str()); return; }
    CHECK(backend.formatDecoded(*dec) == "mov dst=0 src=1 imm=4660");

    auto lr = backend.liftDecodedResult(*dec);
    CHECK(lr.ok);
    if (!lr.ok) { std::fprintf(stderr, "lift: %s\n", lr.error.c_str()); }
    if (lr.ok) {
        CHECK(lr->stmts.size() == 1);
        const dc::Stmt& s = lr->stmts[0];
        CHECK(s.kind == dc::StmtKind::Assign);
        CHECK(s.dst == dc::sleigh::kSleighRegIdBase + 0);   // r0
        CHECK(s.value->kind == dc::Expr::Kind::Bin);
        CHECK(s.value->binOp == dc::BinOp::Add);
        CHECK(s.value->lhs->kind == dc::Expr::Kind::Reg);
        CHECK(s.value->lhs->reg == dc::sleigh::kSleighRegIdBase + 1);  // r1
        CHECK(s.value->rhs->kind == dc::Expr::Kind::Imm);
        CHECK(s.value->rhs->imm == 0x1234);
        CHECK(lr->term.kind == dc::TermKind::Fall);
    }

    // bump: dst = LOAD(src + imm)  (2-byte load into 2-byte r0);
    //       pc = pc + dst          (direct register references)
    // dst=0 -> r0, src=1 -> r1 via the indexed attach table.
    std::vector<uint8_t> b2;
    emitLe(b2, itypeWord2(1, 0, 1, 0x100));
    auto dec2 = backend.decode(b2, 0x2010);
    CHECK(dec2.ok);
    if (dec2.ok) {
        auto lb = backend.liftDecodedResult(*dec2);
        CHECK(lb.ok);
        if (!lb.ok) std::fprintf(stderr, "lift2: %s\n", lb.error.c_str());
        if (lb.ok) {
            CHECK(lb->stmts.size() == 2);
            const dc::Stmt& s0 = lb->stmts[0];
            const dc::Stmt& s1 = lb->stmts[1];
            // dst(=r0) = LOAD(...): width comes from dst var sizeBytes=2.
            CHECK(s0.kind == dc::StmtKind::Assign);
            CHECK(s0.dst == dc::sleigh::kSleighRegIdBase + 0);
            CHECK(s0.value->kind == dc::Expr::Kind::Load);
            CHECK(s0.value->width == 2);   // 16-bit register operand!
            CHECK(s0.value->lhs->kind == dc::Expr::Kind::Bin);
            CHECK(s0.value->lhs->lhs->kind == dc::Expr::Kind::Reg);
            CHECK(s0.value->lhs->lhs->reg ==
                  dc::sleigh::kSleighRegIdBase + 1);  // r1
            // pc = pc + dst: pc is registers[2] -> irId base+2.
            CHECK(s1.kind == dc::StmtKind::Assign);
            CHECK(s1.dst == dc::sleigh::kSleighRegIdBase + 2);  // pc
            CHECK(s1.value->kind == dc::Expr::Kind::Bin);
            CHECK(s1.value->binOp == dc::BinOp::Add);
            CHECK(s1.value->lhs->kind == dc::Expr::Kind::Reg);
            CHECK(s1.value->lhs->reg == dc::sleigh::kSleighRegIdBase + 2);
            CHECK(s1.value->rhs->kind == dc::Expr::Kind::Reg);
            CHECK(s1.value->rhs->reg == dc::sleigh::kSleighRegIdBase + 0);
            CHECK(lb->term.kind == dc::TermKind::Fall);
        }
    }
}

// ZEXT/SEXT width follows the destination var's declared size.
void testExtensionWidths() {
    // Fields are named after registers so 'reg <field>' operands bind
    // by name: r0 -> 2-byte register, wide -> 4-byte register.
    std::string spec = std::string(
        "define endian = little\n"
        "define addrsize = 32\n"
        "define space register type=register_space size=4;\n"
        "define register offset=0 size=2 [ r0 ];\n"
        "define register offset=4 size=4 [ wide ];\n"
        "define token t offset=0 size=4 {\n"
        "  r0 : 16\n"
        "  wide : 16\n"
        "}\n"
        "define pattern p {\n"
        "  token = t\n"
        "  field r0\n"
        "  field wide\n"
        "  reg r0\n"
        "  reg wide\n"
        "}\n"
        "define constructor p {\n"
        "  r0 = INT_ZEXT(wide);\n"
        "  wide = INT_SEXT(r0);\n"
        "}\n");
    auto r = dc::sleigh::parseSleighSpec(spec);
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "ext spec: %s\n", r.error.c_str()); return; }
    const auto* p = r.value.constructorByName("p");
    CHECK(p != nullptr);
    CHECK(p->vars.size() == 2);
    CHECK(p->vars[0].kind == dc::sleigh::PVarKind::OperandReg);
    CHECK(p->vars[0].regIndex == 0);
    CHECK(p->vars[0].sizeBytes == 2);   // r0 declared size
    CHECK(p->vars[1].regIndex == 1);
    CHECK(p->vars[1].sizeBytes == 4);   // wide declared size

    dc::sleigh::SleighBackend backend(r.value);
    // r0 field = bits[31:16], wide field = bits[15:0] (MSB-first).
    std::vector<uint8_t> bytes = {0x78, 0x56, 0x34, 0x12};
    auto dec = backend.decode(bytes, 0x3000);
    CHECK(dec.ok);
    if (dec.ok) {
        auto lr = backend.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (lr.ok) {
            CHECK(lr->stmts.size() == 2);
            // r0 = ZEXT(wide): dst r0 (2B) -> 16-bit zero-extend.
            CHECK(lr->stmts[0].dst == dc::sleigh::kSleighRegIdBase + 0);
            CHECK(lr->stmts[0].value->kind == dc::Expr::Kind::ZeroExt);
            CHECK(lr->stmts[0].value->bits == 16);
            CHECK(lr->stmts[0].value->lhs->kind == dc::Expr::Kind::Reg);
            CHECK(lr->stmts[0].value->lhs->reg ==
                  dc::sleigh::kSleighRegIdBase + 1);
            // wide = SEXT(r0): dst wide (4B) -> 32-bit sign-extend.
            CHECK(lr->stmts[1].dst == dc::sleigh::kSleighRegIdBase + 1);
            CHECK(lr->stmts[1].value->kind == dc::Expr::Kind::SignExt);
            CHECK(lr->stmts[1].value->bits == 32);
            CHECK(lr->stmts[1].value->lhs->kind == dc::Expr::Kind::Reg);
            CHECK(lr->stmts[1].value->lhs->reg ==
                  dc::sleigh::kSleighRegIdBase + 0);
        }
    }
}

// ---------------------------------------------------------------------------
// v4: expanded p-code op coverage — INT carry/popcount/piece family,
// FLOAT_* family, float<->int conversions, CBRANCH/BRANCHIND.
// ---------------------------------------------------------------------------

// One token `t` (op:8 a:8 b:8 c:8) and one pattern+constructor per op
// fix value. Fields a/b are register operands (synthetic ids 0x7000/1).
std::string makeOpSpec() {
    std::string s = R"(
define endian = little
define addrsize = 32

define token t offset=0 size=4 {
  op : 8
  a  : 8
  b  : 8
  c  : 8
}
)";
    struct Entry { int op; const char* name; const char* body; };
    const Entry entries[] = {
        // INT remainder / edge-semantics pins.
        {1, "int_carry",   "t = INT_CARRY(a, b);"},
        {2, "int_scarry",  "t = INT_SCARRY(a, b);"},
        {3, "int_sborrow", "t = INT_SBORROW(a, b);"},
        {4, "int_2comp",   "t = INT_2COMP(a);"},
        {5, "int_negate",  "t = INT_NEGATE(a);"},   // p-code: bitwise ~
        {6, "popcount",    "t = POPCOUNT(a);"},
        {7, "lzcount",     "t = LZCOUNT(a);"},
        {8, "piece",       "t = PIECE(a, b);"},
        {9, "subpiece",
         "local lo : 2\n  lo = SUBPIECE(a, 1);"},
        // Conversion ops.
        {10, "int2float_s", "local fs : 4\n  fs = INT2FLOAT(a);"},
        {11, "int2float_d", "local fd : 8\n  fd = INT2FLOAT(a);"},
        {12, "int2float_wide",
         "local big : 8\n  local fs : 4\n  fs = INT2FLOAT(big);"},
        {13, "float2float_sd",
         "local fs : 4\n  local fd : 8\n  fd = FLOAT2FLOAT(fs);"},
        {14, "float2float_ds",
         "local fs : 4\n  local fd : 8\n  fs = FLOAT2FLOAT(fd);"},
        {15, "float2float_same",
         "local fs : 4\n  local fs2 : 4\n  fs2 = FLOAT2FLOAT(fs);"},
        {16, "trunc_s",
         "local fs : 4\n  local it : 4\n  it = TRUNC(fs);"},
        {17, "trunc_d",
         "local fd : 8\n  local it : 4\n  it = TRUNC(fd);"},
        {18, "trunc_wide",
         "local fd : 8\n  local it8 : 8\n  it8 = TRUNC(fd);"},
        // FLOAT arithmetic / comparisons / unary.
        {19, "float_arith",
         "local fs : 4\n  local fd : 8\n"
         "  fs = FLOAT_ADD(fs, fs);\n"
         "  fd = FLOAT_SUB(fd, fd);\n"
         "  fs = FLOAT_MULT(fs, fs);\n"
         "  fd = FLOAT_DIV(fd, fd);"},
        {20, "float_cmp",
         "local fs : 4\n  local fd : 8\n  local gd : 8\n"
         "  fs = FLOAT_EQUAL(fs, fs);\n"
         "  fd = FLOAT_LESS(fd, fd);\n"
         "  fs = FLOAT_LESSEQUAL(fs, fs);\n"
         "  fd = FLOAT_NOTEQUAL(fd, gd);"},
        {21, "float_un",
         "local fs : 4\n  local fd : 8\n"
         "  fs = FLOAT_NEG(fs);\n"
         "  fd = FLOAT_ABS(fd);\n"
         "  fd = FLOAT_SQRT(fd);\n"
         "  fs = FLOAT_NAN(fs);"},
        // Control flow.
        {22, "cbranch", "CBRANCH(a, 0x200);"},
        {23, "cbranch_dyn", "CBRANCH(a, b);"},
        {24, "branchind", "BRANCHIND(b);"},
        // Signedness / shift edge-semantics pins (pre-existing ops,
        // pinned here for the documented conventions).
        {25, "int_div",  "t = INT_DIV(a, b);"},
        {26, "int_sdiv", "t = INT_SDIV(a, b);"},
        {27, "int_rem",  "t = INT_REM(a, b);"},
        {28, "int_srem", "t = INT_SREM(a, b);"},
        {29, "int_left", "t = INT_LEFT(a, b);"},
        {30, "int_right","t = INT_RIGHT(a, b);"},
        {31, "int_sright","t = INT_SRIGHT(a, b);"},
        // Rejections.
        {32, "float_ceil", "t = FLOAT_CEIL(a);"},
        {33, "subpiece_dyn",
         "local lo : 2\n  lo = SUBPIECE(a, b);"},
        {34, "float_add_wide",
         "local h : 2\n  h = FLOAT_ADD(h, h);"},
    };
    for (const auto& e : entries) {
        s += "define pattern " + std::string(e.name) + " {\n"
             "  token = t\n"
             "  fix op = " + std::to_string(e.op) + "\n"
             "  field a\n"
             "  field b\n"
             "  reg a\n"
             "  reg b\n"
             "}\n"
             "define constructor " + std::string(e.name) + " {\n  " +
             e.body + "\n}\n";
    }
    return s;
}

uint32_t opWord(uint32_t op, uint32_t a, uint32_t b) {
    return (op << 24) | (a << 16) | (b << 8);
}

// Decode opWord(op,a,b) and lift; on failure returns false with `err`
// set (lift diagnostics or decode failure).
bool liftOpWord(dc::sleigh::SleighBackend& be, uint32_t op, uint32_t a,
                uint32_t b, dc::LiftedInsn& out, std::string& err,
                dc::Addr pc = 0x4000) {
    std::vector<uint8_t> bytes;
    emitLe(bytes, opWord(op, a, b));
    auto dec = be.decode(bytes, pc);
    if (!dec.ok) { err = "decode: " + dec.error; return false; }
    auto lr = be.liftDecodedResult(*dec);
    if (!lr.ok) { err = lr.error; return false; }
    out = *lr;
    return true;
}

// Lift opWord(op,3,5) and REQUIRE success — returns from the test on
// failure so later stmts[] accesses never see stale/empty state.
#define NEED_LIFT(op)                                                          \
    do {                                                                       \
        if (!liftOpWord(be, op, 3, 5, in, err)) {                              \
            std::fprintf(stderr, "op %d lift failed: %s\n", op,              \
                         err.c_str());                                        \
            return;                                                            \
        }                                                                      \
        err.clear();                                                           \
    } while (false)

void testLiftIntOpsV4() {
    auto r = dc::sleigh::parseSleighSpec(makeOpSpec());
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "opspec: %s\n", r.error.c_str()); return; }
    dc::sleigh::SleighBackend be(r.value);
    dc::LiftedInsn in;
    std::string err;

    auto expectBin = [&](uint32_t op, dc::BinOp bop) {
        NEED_LIFT(op);
        CHECK(in.stmts.size() == 1);
        if (in.stmts.empty()) return;
        CHECK(in.stmts[0].kind == dc::StmtKind::Assign);
        CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Bin);
        CHECK(in.stmts[0].value->binOp == bop);
    };

    // Carry/borrow flags -> IR Flag nodes.
    NEED_LIFT(1);
    CHECK(in.stmts.size() == 1);
    CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Flag);
    CHECK(in.stmts[0].value->auxOp ==
          static_cast<uint32_t>(dc::FlagOp::CarryAdd));
    NEED_LIFT(2);
    CHECK(in.stmts[0].value->auxOp ==
          static_cast<uint32_t>(dc::FlagOp::OverflowAdd));
    NEED_LIFT(3);
    CHECK(in.stmts[0].value->auxOp ==
          static_cast<uint32_t>(dc::FlagOp::OverflowSub));

    // INT_2COMP -> Neg; INT_NEGATE -> BitNot (p-code semantics fix).
    NEED_LIFT(4);
    CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Un);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::Neg);
    NEED_LIFT(5);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::BitNot);

    // POPCOUNT -> CPop, LZCOUNT -> Clz.
    NEED_LIFT(6);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::CPop);
    NEED_LIFT(7);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::Clz);

    // PIECE(hi, lo) -> Concat; SUBPIECE(v,1) -> Extract loBit=8.
    NEED_LIFT(8);
    CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Concat);
    CHECK(in.stmts[0].value->lhs->kind == dc::Expr::Kind::Reg);
    CHECK(in.stmts[0].value->lhs->reg ==
          dc::sleigh::kSleighOperandRegBase + 0);   // a = most-sig
    CHECK(in.stmts[0].value->rhs->reg ==
          dc::sleigh::kSleighOperandRegBase + 1);   // b = least-sig
    NEED_LIFT(9);
    CHECK(in.stmts.size() == 1);
    CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Extract);
    CHECK(in.stmts[0].value->loBit == 8);    // 1 byte dropped
    CHECK(in.stmts[0].value->bits == 16);    // dst local lo : 2

    // Signedness / shift edge pins.
    expectBin(25, dc::BinOp::DivU);   // INT_DIV unsigned
    expectBin(26, dc::BinOp::Div);    // INT_SDIV signed
    expectBin(27, dc::BinOp::RemU);
    expectBin(28, dc::BinOp::Rem);
    expectBin(29, dc::BinOp::Shl);
    expectBin(30, dc::BinOp::Shr);
    expectBin(31, dc::BinOp::Sar);
}

void testLiftFloatOpsV4() {
    auto r = dc::sleigh::parseSleighSpec(makeOpSpec());
    CHECK(r.ok);
    if (!r.ok) return;
    dc::sleigh::SleighBackend be(r.value);
    dc::LiftedInsn in;
    std::string err;

    // int2float: dst local size picks FCvtSW (4B) / FCvtDW (8B).
    NEED_LIFT(10);
    CHECK(in.stmts.size() == 1);
    CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Un);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::FCvtSW);
    NEED_LIFT(11);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::FCvtDW);

    // float2float: 4->8 FCvtDS, 8->4 FCvtSD, same size -> Copy.
    NEED_LIFT(13);
    CHECK(in.stmts.size() == 1);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::FCvtDS);
    NEED_LIFT(14);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::FCvtSD);
    NEED_LIFT(15);
    CHECK(in.stmts[0].value->kind == dc::Expr::Kind::Reg);  // Copy

    // TRUNC: f32->FCvtWS, f64->FCvtWD (round toward zero).
    NEED_LIFT(16);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::FCvtWS);
    NEED_LIFT(17);
    CHECK(in.stmts[0].value->unOp == dc::UnOp::FCvtWD);

    // FLOAT arithmetic: FAddS/FSubD/FMulS/FDivD.
    NEED_LIFT(19);
    CHECK(in.stmts.size() == 4);
    CHECK(in.stmts[0].value->binOp == dc::BinOp::FAddS);
    CHECK(in.stmts[1].value->binOp == dc::BinOp::FSubD);
    CHECK(in.stmts[2].value->binOp == dc::BinOp::FMulS);
    CHECK(in.stmts[3].value->binOp == dc::BinOp::FDivD);

    // FLOAT comparisons: FEqS/FLtD/FLeS; NOTEQUAL -> Or(FLt,Flr).
    NEED_LIFT(20);
    CHECK(in.stmts.size() == 4);
    CHECK(in.stmts[0].value->binOp == dc::BinOp::FEqS);
    CHECK(in.stmts[1].value->binOp == dc::BinOp::FLtD);
    CHECK(in.stmts[2].value->binOp == dc::BinOp::FLeS);
    CHECK(in.stmts[3].value->kind == dc::Expr::Kind::Bin);
    CHECK(in.stmts[3].value->binOp == dc::BinOp::Or);
    CHECK(in.stmts[3].value->lhs->binOp == dc::BinOp::FLtD);
    CHECK(in.stmts[3].value->rhs->binOp == dc::BinOp::FLtD);

    // FLOAT unary: NEG->Xor sign mask, ABS->And mask, SQRT->FSqrtD,
    // NAN->Ne(And(FClassS,0x300),0).
    NEED_LIFT(21);
    CHECK(in.stmts.size() == 4);
    CHECK(in.stmts[0].value->binOp == dc::BinOp::Xor);
    CHECK(in.stmts[0].value->rhs->kind == dc::Expr::Kind::Imm);
    CHECK(in.stmts[0].value->rhs->imm == int64_t{0x80000000});
    CHECK(in.stmts[1].value->binOp == dc::BinOp::And);
    // FLOAT_ABS(fd): fd is an 8-byte local -> 64-bit abs mask.
    CHECK(in.stmts[1].value->rhs->imm ==
          static_cast<int64_t>(0x7fffffffffffffffll));
    CHECK(in.stmts[2].value->kind == dc::Expr::Kind::Un);
    CHECK(in.stmts[2].value->unOp == dc::UnOp::FSqrtD);
    CHECK(in.stmts[3].value->binOp == dc::BinOp::Ne);
    CHECK(in.stmts[3].value->lhs->binOp == dc::BinOp::And);
    CHECK(in.stmts[3].value->lhs->rhs->imm == 0x300);
    CHECK(in.stmts[3].value->lhs->lhs->unOp == dc::UnOp::FClassS);
}

void testLiftControlV4() {
    auto r = dc::sleigh::parseSleighSpec(makeOpSpec());
    CHECK(r.ok);
    if (!r.ok) return;
    dc::sleigh::SleighBackend be(r.value);
    dc::LiftedInsn in;
    std::string err;

    // CBRANCH(a, 0x200) -> CondJump{cond=Reg(a), target=0x200,
    // fallthrough=pc+4}.
    if (!liftOpWord(be, 22, 3, 5, in, err, 0x5000)) {
        std::fprintf(stderr, "cbranch lift: %s\n", err.c_str());
        return;
    }
    err.clear();
    CHECK(in.stmts.empty());
    CHECK(in.term.kind == dc::TermKind::CondJump);
    CHECK(in.term.cond->kind == dc::Expr::Kind::Reg);
    CHECK(in.term.cond->reg == dc::sleigh::kSleighOperandRegBase + 0);
    CHECK(in.term.target == 0x200);
    CHECK(in.term.fallthrough == 0x5004);

    // CBRANCH with a register target -> conditional indirect:
    // IndirectJump{targetExpr=Reg(b)} + cond=Reg(a) + fallthrough.
    if (!liftOpWord(be, 23, 3, 5, in, err)) {
        std::fprintf(stderr, "cbranch_dyn lift: %s\n", err.c_str());
        return;
    }
    err.clear();
    CHECK(in.term.kind == dc::TermKind::IndirectJump);
    CHECK(in.term.cond && in.term.cond->kind == dc::Expr::Kind::Reg);
    CHECK(in.term.cond->reg == dc::sleigh::kSleighOperandRegBase + 0);
    CHECK(in.term.targetExpr && in.term.targetExpr->reg ==
          dc::sleigh::kSleighOperandRegBase + 1);
    CHECK(in.term.fallthrough == 0x4004);

    // BRANCHIND(b) -> IndirectJump on operand b.
    NEED_LIFT(24);
    CHECK(in.term.kind == dc::TermKind::IndirectJump);
    CHECK(in.term.targetExpr->reg ==
          dc::sleigh::kSleighOperandRegBase + 1);
}

void testOpRejectionsV4() {
    auto r = dc::sleigh::parseSleighSpec(makeOpSpec());
    CHECK(r.ok);
    if (!r.ok) return;
    dc::sleigh::SleighBackend be(r.value);
    dc::LiftedInsn in;
    std::string err;

    // FLOAT_CEIL: real p-code op with no dc IR equivalent -> Unknown
    // -> honest diagnostic naming the op.
    CHECK(!liftOpWord(be, 32, 3, 5, in, err));
    CHECK(err.find("FLOAT_CEIL") != std::string::npos);

    // SUBPIECE with non-constant byte count -> diagnostic.
    CHECK(!liftOpWord(be, 33, 3, 5, in, err));
    CHECK(err.find("SUBPIECE") != std::string::npos);

    // FLOAT_ADD on a 2-byte varnode -> unsupported width diagnostic.
    CHECK(!liftOpWord(be, 34, 3, 5, in, err));
    CHECK(err.find("FLOAT_ADD") != std::string::npos);

    // INT2FLOAT from a >32-bit integer var -> diagnostic.
    CHECK(!liftOpWord(be, 12, 3, 5, in, err));
    CHECK(err.find("INT2FLOAT") != std::string::npos);

    // TRUNC to a >32-bit integer varnode -> diagnostic.
    CHECK(!liftOpWord(be, 18, 3, 5, in, err));
    CHECK(err.find("TRUNC") != std::string::npos);

    // liftDecoded (non-Result) still emits the opaque marker.
    std::vector<uint8_t> bytes;
    emitLe(bytes, opWord(32, 3, 5));
    auto dec = be.decode(bytes, 0x6000);
    CHECK(dec.ok);
    if (dec.ok) {
        auto lm = be.liftDecoded(*dec);
        CHECK(lm.stmts.size() == 1);
        CHECK(lm.stmts[0].kind == dc::StmtKind::Syscall);
        CHECK(lm.stmts[0].syscallNum == dc::sleigh::kSleighUnsupportedSyscall);
    }
}

// ---------------------------------------------------------------------------
// v5: bitrange / pcodeop / with / attach names+values / preprocessor
// ---------------------------------------------------------------------------

// Spec exercising 'define bitrange' (one byte-aligned -> synthesized
// register, one flag -> recorded BitRange var), 'define pcodeop',
// 'with' statements, and 'attach names'/'attach values'.
std::string makeV5Spec() {
    return R"(
define endian = little
define addrsize = 32

define space register type=register_space size=4;
define register offset=0 size=4 [ statusreg ];
define bitrange zf=statusreg[10,1] hi=statusreg[8,8];
define pcodeop myop;

attach names [ cc ] [ "eq" "ne" "lt" ];
attach values [ imm ] [ 1 2 3 ];

define token t offset=0 size=4 {
  op : 8
  a  : 8
  b  : 8
  c  : 8
}
define pattern pz {
  token = t
  fix op = 1
  field a
  field b
  reg a
  reg b
}
define pattern ph {
  token = t
  fix op = 2
  field a
  field b
  reg a
  reg b
}
define pattern pw {
  token = t
  fix op = 3
  field a
  field b
  reg a
  reg b
}
define pattern pu {
  token = t
  fix op = 4
  field a
  field b
  reg a
  reg b
}
define pattern ps {
  token = t
  fix op = 5
  field a
  field b
  reg a
  reg b
}
define constructor pz {
  t = INT_ADD(a, zf);
}
define constructor ph {
  t = INT_ADD(a, hi);
}
define constructor pw {
  with tmp INT_ADD(a, b);
  t = INT_ADD(tmp, a);
}
define constructor pu {
  t = myop(a, b);
}
define constructor ps {
  zf = INT_AND(a, b);
}
)";
}

uint32_t v5Word(uint32_t op, uint32_t a, uint32_t b) {
    return (op << 24) | (a << 16) | (b << 8);
}

void testBitrangePcodeopWith() {
    auto r = dc::sleigh::parseSleighSpec(makeV5Spec());
    if (!r.ok) {
        std::fprintf(stderr, "v5 spec parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& s = r.value;

    // bitranges recorded; hi is byte-aligned -> synthesized register.
    CHECK(s.bitranges.size() == 2);
    const auto* zf = s.bitrangeByName("zf");
    CHECK(zf != nullptr);
    CHECK(zf->registerName == "statusreg");
    CHECK(zf->loBit == 10);
    CHECK(zf->sizeBits == 1);
    const auto* hiBr = s.bitrangeByName("hi");
    CHECK(hiBr != nullptr);
    CHECK(hiBr->loBit == 8);
    CHECK(hiBr->sizeBits == 8);
    // statusreg = registers[0] (irId base+0); hi synthesized -> [1].
    CHECK(s.registers.size() == 2);
    const auto* hi = s.registerByName("hi");
    CHECK(hi != nullptr);
    CHECK(hi->sizeBytes == 1);
    CHECK(hi->offset == 1);   // statusreg.offset 0 + loBit/8
    CHECK(hi->irId == dc::sleigh::kSleighRegIdBase + 1);

    // pcodeop recorded.
    CHECK(s.pcodeopByName("myop"));
    CHECK(!s.pcodeopByName("INT_ADD"));

    // attach names/values recorded (shared table per field).
    CHECK(s.attachNames.size() == 1);
    CHECK(s.attachNames[0].field == "cc");
    CHECK(s.attachNames[0].names.size() == 3);
    CHECK(s.attachNames[0].names[0] == "eq");
    CHECK(s.attachNames[0].names[2] == "lt");
    CHECK(s.attachValues.size() == 1);
    CHECK(s.attachValues[0].field == "imm");
    CHECK(s.attachValues[0].values.size() == 3);
    CHECK(s.attachValues[0].values[0] == 1);
    CHECK(s.attachValues[0].values[2] == 3);

    // Constructor var resolution.
    const auto* pz = s.constructorByName("pz");
    CHECK(pz != nullptr);
    // vars: a,b (OperandReg) + t (Temp) + zf (BitRange)
    CHECK(pz->vars.size() == 4);
    CHECK(pz->vars[3].kind == dc::sleigh::PVarKind::BitRange);
    CHECK(pz->vars[3].name == "zf");
    CHECK(pz->vars[3].bitLoBit == 10);
    CHECK(pz->vars[3].bitSizeBits == 1);
    CHECK(pz->vars[3].regIndex == 0);   // statusreg

    const auto* ph = s.constructorByName("ph");
    CHECK(ph != nullptr);
    // hi resolves as a normal register var.
    CHECK(ph->vars.size() == 4);
    CHECK(ph->vars[3].kind == dc::sleigh::PVarKind::Register);
    CHECK(ph->vars[3].name == "hi");
    CHECK(ph->vars[3].regIndex == 1);

    const auto* pw = s.constructorByName("pw");
    CHECK(pw != nullptr);
    CHECK(pw->stmts.size() == 2);
    CHECK(pw->stmts[0].kind == dc::sleigh::PStmtKind::With);
    CHECK(pw->stmts[0].dstName == "tmp");
    CHECK(pw->stmts[1].kind == dc::sleigh::PStmtKind::Assign);

    const auto* pu = s.constructorByName("pu");
    CHECK(pu != nullptr);
    CHECK(pu->stmts[0].expr.op == dc::sleigh::POp::UserOp);
    CHECK(pu->stmts[0].expr.opName == "myop");

    // Lift checks.
    dc::sleigh::SleighBackend be(s);
    dc::LiftedInsn in;
    std::string err;

    // ph (op=2): hi is a real register -> clean lift.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, v5Word(2, 3, 5));
        auto dec = be.decode(bytes, 0x7000);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (lr.ok) {
                CHECK(lr->stmts.size() == 1);
                CHECK(lr->stmts[0].value->kind ==
                      dc::Expr::Kind::Bin);
                CHECK(lr->stmts[0].value->binOp == dc::BinOp::Add);
                // rhs = hi register (irId base+1).
                CHECK(lr->stmts[0].value->rhs->kind ==
                      dc::Expr::Kind::Reg);
                CHECK(lr->stmts[0].value->rhs->reg ==
                      dc::sleigh::kSleighRegIdBase + 1);
            }
        }
    }

    // pw (op=3): 'with' emits nothing; only the real assign lifts.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, v5Word(3, 3, 5));
        auto dec = be.decode(bytes, 0x7100);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (lr.ok) CHECK(lr->stmts.size() == 1);
        }
    }

    // pz (op=1): non-aligned bitrange READ -> v7 Extract lowering.
    // zf = statusreg[10,1): rhs of INT_ADD is Extract(Reg(statusreg),
    // loBit=10, bits=1); statusreg is registers[0] -> irId base+0.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, v5Word(1, 3, 5));
        auto dec = be.decode(bytes, 0x7200);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (!lr.ok)
                std::fprintf(stderr, "pz lift: %s\n", lr.error.c_str());
            if (lr.ok) {
                CHECK(lr->stmts.size() == 1);
                const dc::Expr& rhs = *lr->stmts[0].value->rhs;
                CHECK(rhs.kind == dc::Expr::Kind::Extract);
                CHECK(rhs.loBit == 10);
                CHECK(rhs.bits == 1);
                CHECK(rhs.lhs->kind == dc::Expr::Kind::Reg);
                CHECK(rhs.lhs->reg == dc::sleigh::kSleighRegIdBase + 0);
            }
        }
    }

    // ps (op=5): bitrange WRITE `zf = INT_AND(a, b)` -> read-modify-
    // write on statusreg (base+0, 32 bits): zf is [10,1) so
    //   statusreg' = Concat(Concat(Extract(base,11,21),
    //                              Extract(and,0,1)),
    //                       Extract(base,0,10))
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, v5Word(5, 3, 5));
        auto dec = be.decode(bytes, 0x7400);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (!lr.ok)
                std::fprintf(stderr, "ps lift: %s\n", lr.error.c_str());
            if (lr.ok) {
                CHECK(lr->stmts.size() == 1);
                const dc::Stmt& s = lr->stmts[0];
                CHECK(s.kind == dc::StmtKind::Assign);
                CHECK(s.dst == dc::sleigh::kSleighRegIdBase + 0);
                // Outer Concat: hi = Concat(hiExtract, ins),
                //               lo = Extract(base, 0, 10).
                CHECK(s.value->kind == dc::Expr::Kind::Concat);
                CHECK(s.value->rhs->kind == dc::Expr::Kind::Extract);
                CHECK(s.value->rhs->loBit == 0);
                CHECK(s.value->rhs->bits == 10);
                CHECK(s.value->rhs->lhs->reg ==
                      dc::sleigh::kSleighRegIdBase + 0);
                // Inner Concat: hi = Extract(base, 11, 21),
                //               lo = Extract(and-result, 0, 1).
                const dc::Expr& hi = *s.value->lhs;
                CHECK(hi.kind == dc::Expr::Kind::Concat);
                CHECK(hi.lhs->kind == dc::Expr::Kind::Extract);
                CHECK(hi.lhs->loBit == 11);
                CHECK(hi.lhs->bits == 21);
                CHECK(hi.lhs->lhs->reg ==
                      dc::sleigh::kSleighRegIdBase + 0);
                CHECK(hi.rhs->kind == dc::Expr::Kind::Extract);
                CHECK(hi.rhs->loBit == 0);
                CHECK(hi.rhs->bits == 1);
                // The inserted value is INT_AND(a, b) truncated to 1
                // bit — a Bin And under an Extract.
                CHECK(hi.rhs->lhs->kind == dc::Expr::Kind::Bin);
                CHECK(hi.rhs->lhs->binOp == dc::BinOp::And);
            }
        }
    }

    // pu (op=4): declared pcodeop -> "user-defined p-code operation".
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, v5Word(4, 3, 5));
        auto dec = be.decode(bytes, 0x7300);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(!lr.ok);
            if (!lr.ok) {
                CHECK(lr.error.find("myop") != std::string::npos);
                CHECK(lr.error.find("p-code") != std::string::npos);
            }
        }
    }
}

void testPreprocessor() {
    // @define string + numeric, @ifdef/@else/@endif, $(...) expansion,
    // @if ==, @undef, dead-branch elimination.
    std::string spec = R"(
@define SP "mem"
@define NUM = 4
@define MODE "1"
@define TMP "1"

@if MODE == "1"
define token yes offset=0 size=4 {
  op : 8
  a  : 8
  b  : 8
  c  : 8
}
@else
define token no offset=0 size=4 {
  op : 32
}
@endif

@ifdef STRMISSING
define token gone offset=0 size=4 {
  x : 32
}
@endif

@define TMP2 "yes"
@ifdef TMP2
@undef TMP2
@endif
@ifdef TMP2
define token undead offset=0 size=4 {
  x : 32
}
@endif

@define AL "8"
define space $(SP) type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0 size=$(AL) [ r0 r1 ];
define token t offset=0 size=4 {
  op : 8
  a  : 8
  b  : 8
  c  : 8
}
define pattern p {
  token = t
  fix op = NUM
  field a
  field b
  reg a
  reg b
}
define X = $(NUM) * 2
)";
    auto r = dc::sleigh::parseSleighSpec(spec);
    if (!r.ok) {
        std::fprintf(stderr, "pp spec parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& s = r.value;
    // @if MODE=="1" branch taken.
    CHECK(s.tokenByName("yes") != nullptr);
    CHECK(s.tokenByName("no") == nullptr);
    // Dead @ifdef branch dropped.
    CHECK(s.tokenByName("gone") == nullptr);
    // @undef removed TMP2 -> second @ifdef false.
    CHECK(s.tokenByName("undead") == nullptr);
    // $(SP) expanded in 'define space' -> space "mem" exists.
    CHECK(s.spaceByName("mem") != nullptr);
    // $(AL) expanded in register size -> "8"?? AL="8" -> size=8 bytes.
    CHECK(s.registerByName("r0") != nullptr);
    CHECK(s.registerByName("r0")->sizeBytes == 8);
    CHECK(s.registerByName("r1")->offset == 8);
    // @define NUM = 4 -> spec.macros (numeric) AND usable in fix.
    CHECK(s.macros.count("NUM") == 1);
    CHECK(s.macros.at("NUM") == 4);
    const auto* p = s.patternByName("p");
    CHECK(p != nullptr);
    CHECK(p->fixes.size() == 1);
    CHECK(p->fixes[0].second == 4);
    // $(NUM) inside a 'define NAME =' rhs expanded then evaluated.
    CHECK(s.macros.count("X") == 1);
    CHECK(s.macros.at("X") == 8);
    // String @defines are NOT numeric macros.
    CHECK(s.macros.count("SP") == 0);
    CHECK(s.macros.count("MODE") == 0);

    // Rejections.
    const char* badCases[] = {
        "@bogus whatever\n",
        "@ifdef X\n",                       // unterminated
        "$(NOPE)\n",                        // undefined macro
        "@endif\n",                         // unmatched
        "@elif X == \"1\"\n",               // unmatched elif
        "@define\n",                        // missing name/value
        "@define space = 1\n",              // keyword name
    };
    for (const char* b : badCases) {
        auto rb = dc::sleigh::parseSleighSpec(b);
        if (rb.ok) {
            std::fprintf(stderr, "%s:%d: expected pp parse failure for "
                                 "'%s'\n", __FILE__, __LINE__, b);
            ++failures;
        }
    }
}

void testAttachNamesValuesRejections() {
    // Multi-field attach names: shared table bound to each field.
    auto r = dc::sleigh::parseSleighSpec(
        "attach names [ a b ] [ \"x\" \"y\" \"z\" ];\n"
        "attach values [ v ] [ 10 -1 0x20 ];\n");
    CHECK(r.ok);
    if (r.ok) {
        CHECK(r.value.attachNames.size() == 2);
        CHECK(r.value.attachNames[0].field == "a");
        CHECK(r.value.attachNames[1].field == "b");
        CHECK(r.value.attachNames[0].names.size() == 3);
        CHECK(r.value.attachValues.size() == 1);
        CHECK(r.value.attachValues[0].values.size() == 3);
        CHECK(r.value.attachValues[0].values[1] == -1);
        CHECK(r.value.attachValues[0].values[2] == 0x20);
    }
    // Macro names in attach values.
    auto r2 = dc::sleigh::parseSleighSpec(
        "define K = 7\nattach values [ v ] [ K ];\n");
    CHECK(r2.ok);
    if (r2.ok)
        CHECK(r2.value.attachValues[0].values[0] == 7);

    // v7: 'attach variables' lists are independent lengths — the
    // register table is shared by every field (real SLEIGH).
    auto r3 = dc::sleigh::parseSleighSpec(
        "attach variables [ a b ] [ r0 r1 r2 ];\n");
    CHECK(r3.ok);
    if (r3.ok) {
        CHECK(r3.value.varAttach.size() == 2);
        CHECK(r3.value.varAttach[0].field == "a");
        CHECK(r3.value.varAttach[0].regs.size() == 3);
        CHECK(r3.value.varAttach[1].field == "b");
        CHECK(r3.value.varAttach[1].regs.size() == 3);
    }
}

// ---------------------------------------------------------------------------
// v6: .cspec calling-convention support
// ---------------------------------------------------------------------------
//
// Real Ghidra .cspec files are XML (<compiler_spec> root). The fixture
// below mirrors the AARCH64/x86win shape: <stackpointer>, a
// <returnaddress> register form, <data_organization>, and a
// <default_proto> whose <input>/<output> pentry lists mix int, float
// (storage="float"), hiddenret (skipped), and stack <addr> entries.

const char* kTestCspec = R"XML(<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
  <data_organization>
    <absolute_max_alignment value="0"/>
    <machine_alignment value="4"/>
    <default_alignment value="1"/>
    <default_pointer_alignment value="4"/>
    <pointer_size value="4"/>
    <size_alignment_map>
      <entry size="1" alignment="1"/>
      <entry size="4" alignment="4"/>
    </size_alignment_map>
  </data_organization>
  <global>
    <range space="ram"/>
    <register name="statusreg"/>
  </global>
  <stackpointer register="sp" space="ram" growth="negative"/>
  <funcptr align="4"/>
  <returnaddress>
    <register name="ra"/>
  </returnaddress>
  <prefersplit style="inhalf">
    <register name="wide"/>
  </prefersplit>
  <default_proto>
    <prototype name="__cdecl" extrapop="0" stackshift="0">
      <input>
        <pentry minsize="8" maxsize="8" storage="hiddenret">
          <register name="hr"/>
        </pentry>
        <pentry minsize="1" maxsize="8" storage="float">
          <register name="f0"/>
        </pentry>
        <pentry minsize="1" maxsize="8" storage="float">
          <register name="f1"/>
        </pentry>
        <pentry minsize="1" maxsize="8" extension="zero">
          <register name="a0"/>
        </pentry>
        <pentry minsize="1" maxsize="8" extension="zero">
          <register name="a1"/>
        </pentry>
        <pentry minsize="1" maxsize="8" extension="zero">
          <register name="a2"/>
        </pentry>
        <pentry minsize="1" maxsize="500" align="4">
          <addr offset="0" space="stack"/>
        </pentry>
        <rule>
          <datatype name="any"/>
          <goto_stack/>
        </rule>
      </input>
      <output>
        <pentry minsize="1" maxsize="8" storage="float">
          <register name="f0"/>
        </pentry>
        <pentry minsize="1" maxsize="8" extension="zero">
          <register name="a0"/>
        </pentry>
        <rule>
          <datatype name="any" minsize="17"/>
          <hidden_return voidlock="true"/>
        </rule>
      </output>
      <unaffected>
        <register name="sp"/>
        <register name="s0"/>
        <varnode space="ram" offset="0" size="4"/>
      </unaffected>
      <killedbycall>
        <register name="a0"/>
        <register name="a1"/>
        <register name="a2"/>
        <register name="f0"/>
        <register name="f1"/>
        <register name="ra"/>
      </killedbycall>
    </prototype>
  </default_proto>
  <callfixup name="PlaceHolderCallFixup">
    <target name="___NotARealFunctionName___"/>
    <pcode>
      <body><![CDATA[
            tmpptr:4 = 0;
            CALLIND(tmpptr);
      ]]></body>
    </pcode>
  </callfixup>
</compiler_spec>
)XML";

// Minimal .slaspec declaring every register the cspec names, plus one
// add pattern/constructor so the spec still decodes.
std::string makeAbiSpec() {
    return R"(
define endian = little
define alignment = 4
define addrsize = 32

define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0 size=4 [ sp ra a0 a1 a2 f0 f1 s0 hr wide statusreg ];

define token t offset=0 size=4 {
  op : 8
  a  : 8
  b  : 8
  c  : 8
}
define pattern p {
  token = t
  fix op = 1
  field a
  field b
  reg a
  reg b
}
define constructor p {
  a0 = INT_ADD(a0, a1);
}
)";
}

void testCspecParse() {
    auto r = dc::sleigh::parseSleighCspec(kTestCspec);
    if (!r.ok) {
        std::fprintf(stderr, "cspec parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& c = r.value;
    CHECK(c.pointerSizeBytes == 4);
    CHECK(c.machineAlignment == 4);
    CHECK(c.defaultPointerAlignment == 4);
    CHECK(c.funcptrAlign == 4);
    CHECK(c.stackPointerReg == "sp");
    CHECK(c.stackPointerSpace == "ram");
    CHECK(!c.stackGrowsPositive);
    CHECK(c.hasReturnAddress);
    CHECK(c.returnAddressIsRegister);
    CHECK(c.returnAddressReg == "ra");
    CHECK(c.protos.size() == 1);
    const auto& p = c.protos[0];
    CHECK(p.name == "__cdecl");
    CHECK(p.extrapop == "0");
    CHECK(p.stackshift == 0);
    // hiddenret 'hr' skipped; f0/f1 float; a0..a2 int; <addr> ignored.
    CHECK(p.intInputs.size() == 3);
    CHECK(p.intInputs[0] == "a0");
    CHECK(p.intInputs[1] == "a1");
    CHECK(p.intInputs[2] == "a2");
    CHECK(p.fpInputs.size() == 2);
    CHECK(p.fpInputs[0] == "f0");
    CHECK(p.fpInputs[1] == "f1");
    CHECK(p.intOutputs.size() == 1);
    CHECK(p.intOutputs[0] == "a0");
    CHECK(p.fpOutputs.size() == 1);
    CHECK(p.fpOutputs[0] == "f0");
    CHECK(p.unaffected.size() == 2);   // varnode child skipped
    CHECK(p.unaffected[0] == "sp");
    CHECK(p.unaffected[1] == "s0");
    CHECK(p.killedByCall.size() == 6);
    CHECK(p.killedByCall.back() == "ra");
    // v7: the register-less <addr offset="0" space="stack"/> input
    // pentry is recorded as a stack-passed parameter slot (the
    // CallingConv has no stack model — recorded only).
    CHECK(p.stackArgs.size() == 1);
    CHECK(p.stackArgs[0] == 0);
}

void testCspecRejections() {
    const char* bad[] = {
        "",                                     // empty
        "define endian = little;",              // not XML at all
        "<compiler_spec>",                      // unterminated root
        "<notcompiler_spec></notcompiler_spec>",// wrong root
        "<compiler_spec><stackpointer",         // unterminated tag
        "<compiler_spec><a></b></compiler_spec>",// mismatched close
        "<compiler_spec>text</compiler_spec>",  // stray text ok? NO:
        // text inside compiler_spec that is non-ws -> error (checked below)
    };
    for (const char* b : bad) {
        auto r = dc::sleigh::parseSleighCspec(b);
        if (r.ok) {
            std::fprintf(stderr, "%s:%d: expected cspec failure for '%s'\n",
                         __FILE__, __LINE__, b);
            ++failures;
        }
    }
    // Whitespace-only text inside the root IS allowed.
    auto ok = dc::sleigh::parseSleighCspec(
        "<compiler_spec>\n  <!-- comment -->\n  <?pi data?>\n"
        "</compiler_spec>");
    CHECK(ok.ok);
    CHECK(ok.value.protos.empty());
    CHECK(!ok.value.hasReturnAddress);
    CHECK(ok.value.stackPointerReg.empty());
}

void testCspecArchInfo() {
    // In-memory: slaspec text + cspec text.
    auto r = dc::sleigh::parseSleighSpecWithCspec(
        makeAbiSpec(), "", kTestCspec);
    if (!r.ok) {
        std::fprintf(stderr, "abi spec parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& s = r.value;
    CHECK(s.hasCspec);
    const dc::ArchInfo& a = s.archInfo();
    const dc::CallingConv& cv = a.conv;

    // Register ids: declaration order sp ra a0 a1 a2 f0 f1 s0 hr wide
    // statusreg -> base+0..base+11.
    const uint32_t B = dc::sleigh::kSleighRegIdBase;
    CHECK(cv.intArgRegs.size() == 3);
    CHECK(cv.intArgRegs[0] == B + 2);   // a0
    CHECK(cv.intArgRegs[1] == B + 3);   // a1
    CHECK(cv.intArgRegs[2] == B + 4);   // a2
    CHECK(cv.fpArgRegs.size() == 2);
    CHECK(cv.fpArgRegs[0] == B + 5);    // f0
    CHECK(cv.fpArgRegs[1] == B + 6);    // f1
    CHECK(cv.retReg == B + 2);          // a0
    CHECK(cv.fpRetReg == B + 5);        // f0
    CHECK(cv.stackPointer == B + 0);    // sp
    CHECK(cv.linkRegister == B + 1);    // ra
    CHECK(cv.framePointer == 0);        // cspec has no frame-pointer tag
    CHECK(cv.zeroReg == 0);
    CHECK(cv.intRegCount == 0);         // sparse ids: count stays 0
    CHECK(cv.isArgReg(B + 2));
    CHECK(!cv.isArgReg(B + 7));         // s0 not an arg reg
    CHECK(cv.isCallerSaved(B + 1));     // ra in killedbycall
    CHECK(cv.isCalleeSaved(B + 0));     // sp in unaffected (+ forced)
    CHECK(cv.isCalleeSaved(B + 7));     // s0
    CHECK(!cv.isCallerSaved(B + 7));

    // Backend sees the same conv.
    dc::sleigh::SleighBackend be(s);
    CHECK(be.archInfo().conv.intArgRegs.size() == 3);
    CHECK(be.archInfo().conv.stackPointer == B + 0);

    // A spec parsed WITHOUT a cspec keeps conv empty (v2-v5 behavior).
    auto plain = dc::sleigh::parseSleighSpec(makeAbiSpec());
    CHECK(plain.ok);
    if (plain.ok) {
        CHECK(!plain.value.hasCspec);
        CHECK(plain.value.archInfo().conv.intArgRegs.empty());
        CHECK(plain.value.archInfo().conv.stackPointer == 0);
    }

    // cspec names that the .slaspec did not declare are dropped.
    auto r2 = dc::sleigh::parseSleighSpecWithCspec(
        "define endian = little\ndefine addrsize = 32\n"
        "define space register type=register_space size=4;\n"
        "define register offset=0 size=4 [ only ];\n",
        "",
        "<compiler_spec><default_proto><prototype name=\"p\">"
        "<input><pentry><register name=\"only\"/></pentry>"
        "<pentry><register name=\"ghost\"/></pentry></input>"
        "<output><pentry><register name=\"ghost\"/></pentry></output>"
        "</prototype></default_proto>"
        "<stackpointer register=\"ghost\" space=\"ram\"/>"
        "</compiler_spec>");
    CHECK(r2.ok);
    if (r2.ok) {
        const dc::CallingConv& c2 = r2.value.archInfo().conv;
        CHECK(c2.intArgRegs.size() == 1);
        CHECK(c2.intArgRegs[0] == dc::sleigh::kSleighRegIdBase);
        CHECK(c2.retReg == 0);          // 'ghost' unresolved -> dropped
        CHECK(c2.stackPointer == 0);
    }
}

void testCspecFileAssociation() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() /
                   ("dc_sleigh_cspec_" + std::to_string(
                       static_cast<unsigned long long>(
                           std::chrono::steady_clock::now()
                               .time_since_epoch().count())));
    fs::create_directories(dir);

    // Same-basename discovery: cpu.sl + cpu.cspec.
    {
        std::ofstream f(dir / "cpu.sl");
        f << makeAbiSpec();
        std::ofstream g(dir / "cpu.cspec");
        g << kTestCspec;
    }
    // Different-name cspec for the explicit-path test.
    {
        std::ofstream f(dir / "other.sl");
        f << makeAbiSpec();
        std::ofstream g(dir / "abi.cspec");
        g << kTestCspec;
    }
    // Spec with NO cspec sibling.
    {
        std::ofstream f(dir / "lonely.sl");
        f << makeAbiSpec();
    }
    // Spec with a MALFORMED sibling cspec -> whole parse must fail.
    {
        std::ofstream f(dir / "bad.sl");
        f << makeAbiSpec();
        std::ofstream g(dir / "bad.cspec");
        g << "<compiler_spec><broken";
    }

    const uint32_t B = dc::sleigh::kSleighRegIdBase;

    // 1. Auto-discovery.
    auto r = dc::sleigh::parseSleighSpecFile(
        (dir / "cpu.sl").generic_string());
    if (!r.ok)
        std::fprintf(stderr, "auto cspec: %s\n", r.error.c_str());
    CHECK(r.ok);
    if (r.ok) {
        CHECK(r.value.hasCspec);
        CHECK(r.value.cspec.protos.size() == 1);
        CHECK(r.value.archInfo().conv.intArgRegs.size() == 3);
        CHECK(r.value.archInfo().conv.intArgRegs[0] == B + 2);
        CHECK(r.value.archInfo().conv.stackPointer == B + 0);
        CHECK(r.value.archInfo().conv.linkRegister == B + 1);
    }

    // 2. Explicit cspec path with a different basename.
    auto r2 = dc::sleigh::parseSleighSpecFileWithCspec(
        (dir / "other.sl").generic_string(),
        (dir / "abi.cspec").generic_string());
    CHECK(r2.ok);
    if (r2.ok)
        CHECK(r2.value.archInfo().conv.retReg == B + 2);

    // 3. No sibling -> hasCspec stays false, conv empty.
    auto r3 = dc::sleigh::parseSleighSpecFile(
        (dir / "lonely.sl").generic_string());
    CHECK(r3.ok);
    if (r3.ok) {
        CHECK(!r3.value.hasCspec);
        CHECK(r3.value.archInfo().conv.intArgRegs.empty());
    }

    // 4. Malformed sibling cspec fails the whole parse.
    auto r4 = dc::sleigh::parseSleighSpecFile(
        (dir / "bad.sl").generic_string());
    CHECK(!r4.ok);
    if (!r4.ok)
        CHECK(r4.error.find("bad.cspec") != std::string::npos);

    // 5. Missing explicit cspec path -> error.
    auto r5 = dc::sleigh::parseSleighSpecFileWithCspec(
        (dir / "lonely.sl").generic_string(),
        (dir / "nope.cspec").generic_string());
    CHECK(!r5.ok);

    fs::remove_all(dir);
}

// End-to-end: a lifted instruction that writes the ABI return register
// still lifts to that register's real id, and conv predicates see it.
void testCspecLiftSmoke() {
    auto r = dc::sleigh::parseSleighSpecWithCspec(
        makeAbiSpec(), "", kTestCspec);
    CHECK(r.ok);
    if (!r.ok) return;
    dc::sleigh::SleighBackend be(r.value);
    // token t: op:8 a:8 b:8 c:8; pattern p fixes op=1.
    // word = (1<<24)|(3<<16)|(5<<8) little-endian.
    std::vector<uint8_t> bytes;
    emitLe(bytes, (1u << 24) | (3u << 16) | (5u << 8));
    auto dec = be.decode(bytes, 0x9000);
    CHECK(dec.ok);
    if (!dec.ok) return;
    auto lr = be.liftDecodedResult(*dec);
    CHECK(lr.ok);
    if (lr.ok) {
        // ctor: a0 = INT_ADD(a0, a1) -> dst is a0's real register id.
        CHECK(lr->stmts.size() == 1);
        CHECK(lr->stmts[0].dst == dc::sleigh::kSleighRegIdBase + 2);
        CHECK(lr->stmts[0].value->binOp == dc::BinOp::Add);
        // operands a,b are unbound 'reg' fields -> synthetic ids.
    }
}

// ---------------------------------------------------------------------------
// v7: 'reg' operands indexed by the encoded field value
// ('attach variables' register list = shared value->register table)
// ---------------------------------------------------------------------------

// 4-register space; dst/src share the table {r0 r1 _ r3} — position 2
// is a '_' gap. `idx` is attached but NOT 'reg'-marked: attach alone
// still makes it a register operand (real SLEIGH).
std::string makeIndexedSpec() {
    return R"(
define endian = little
define addrsize = 32

define space register type=register_space size=4;
define register offset=0 size=4 [ r0 r1 r2 r3 ];

define token t offset=0 size=4 {
  op  : 8
  dst : 3
  src : 3
  imm : 18
}
define token t2 offset=0 size=4 {
  op  : 8
  dst : 3
  idx : 3
  imm : 18
}

attach variables [ dst src ] [ r0 r1 _ r3 ];
attach variables [ idx ] [ r0 r1 r2 ];

define pattern mov {
  token = t
  fix op = 1
  field dst
  field src
  field imm
  reg dst
  reg src
}
define pattern movi {
  token = t2
  fix op = 3
  field dst
  field idx
  field imm
  reg dst
}
define constructor mov {
  dst = INT_ADD(src, imm);
}
define constructor movi {
  dst = INT_ADD(idx, imm);
}
)";
}

uint32_t idxWord(uint32_t op, uint32_t f1, uint32_t f2,
                 uint32_t imm) {
    return (op << 24) | (f1 << 21) | (f2 << 18) | (imm & 0x3ffff);
}

void testIndexedRegOperands() {
    auto r = dc::sleigh::parseSleighSpec(makeIndexedSpec());
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "idx spec: %s\n", r.error.c_str()); return; }
    const auto& s = r.value;
    dc::sleigh::SleighBackend be(s);
    const uint32_t B = dc::sleigh::kSleighRegIdBase;

    // mov dst=0 src=1 imm=0x1234 -> r0 = r1 + 0x1234.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, idxWord(1, 0, 1, 0x1234));
        auto dec = be.decode(bytes, 0x8000);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (!lr.ok)
                std::fprintf(stderr, "mov lift: %s\n", lr.error.c_str());
            if (lr.ok && lr->stmts.size() == 1) {
                CHECK(lr->stmts[0].dst == B + 0);   // dst=0 -> r0
                CHECK(lr->stmts[0].value->kind ==
                      dc::Expr::Kind::Bin);
                CHECK(lr->stmts[0].value->binOp == dc::BinOp::Add);
                CHECK(lr->stmts[0].value->lhs->kind ==
                      dc::Expr::Kind::Reg);
                CHECK(lr->stmts[0].value->lhs->reg == B + 1);  // r1
                CHECK(lr->stmts[0].value->rhs->kind ==
                      dc::Expr::Kind::Imm);
                CHECK(lr->stmts[0].value->rhs->imm == 0x1234);
            }
        }
    }
    // mov dst=3 src=0 -> r3 = r0 + imm (top table slot).
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, idxWord(1, 3, 0, 7));
        auto dec = be.decode(bytes, 0x8100);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (lr.ok && lr->stmts.size() == 1) {
                CHECK(lr->stmts[0].dst == B + 3);   // dst=3 -> r3
                CHECK(lr->stmts[0].value->lhs->reg == B + 0);  // r0
            }
        }
    }
    // mov dst=5 -> out-of-range index -> diagnostic, never a guess.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, idxWord(1, 5, 0, 0));
        auto dec = be.decode(bytes, 0x8200);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(!lr.ok);
            if (!lr.ok)
                CHECK(lr.error.find("out of range") != std::string::npos);
            // Marker fallback stays honest.
            auto lm = be.liftDecoded(*dec);
            CHECK(lm.stmts.size() == 1);
            CHECK(lm.stmts[0].syscallNum ==
                  dc::sleigh::kSleighUnsupportedSyscall);
        }
    }
    // mov src=2 -> '_' gap in the table -> diagnostic.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, idxWord(1, 0, 2, 0));
        auto dec = be.decode(bytes, 0x8300);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(!lr.ok);
            if (!lr.ok)
                CHECK(lr.error.find("does not resolve") !=
                      std::string::npos);
        }
    }
    // movi dst=1 idx=2 imm=9 -> r1 = r2 + 9: 'idx' was attached but
    // never 'reg'-marked — attach alone makes it a register operand.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, idxWord(3, 1, 2, 9));
        auto dec = be.decode(bytes, 0x8400);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(lr.ok);
            if (!lr.ok)
                std::fprintf(stderr, "movi lift: %s\n", lr.error.c_str());
            if (lr.ok && lr->stmts.size() == 1) {
                CHECK(lr->stmts[0].dst == B + 1);   // dst=1 -> r1
                CHECK(lr->stmts[0].value->lhs->reg == B + 2);  // r2
                CHECK(lr->stmts[0].value->rhs->imm == 9);
            }
        }
    }
    // movi idx=3 -> out of range for the 3-entry idx table.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, idxWord(3, 0, 3, 0));
        auto dec = be.decode(bytes, 0x8500);
        CHECK(dec.ok);
        if (dec.ok) {
            auto lr = be.liftDecodedResult(*dec);
            CHECK(!lr.ok);
        }
    }
}

// ---------------------------------------------------------------------------
// addrsize = 64: 8-byte registers/spaces, >32-bit immediates, and the
// addrBits/8 LOAD/STORE width fallback (v6 hardcoded 4).
// ---------------------------------------------------------------------------

std::string makeSpec64() {
    return R"(
define endian = little
define addrsize = 64
define alignment = 8

define space ram type=ram_space size=8 ;
define space register type=register_space size=8 ;
define register offset=0 size=8 [ r0 r1 r2 _ r4 ] ;

# 8-byte instruction token: op:8 rs:8 rt:8 rd:8 imm:32
define token insn offset=0 size=8 {
  op  : 8
  rs  : 8
  rt  : 8
  rd  : 8
  imm : 32
}

# wide-immediate token: op:16 imm:48
define token wt offset=0 size=8 {
  op  : 16
  imm : 48
}

define pattern st {
  token = insn
  fix op = 3
  field rd
  reg   rd
  field imm
}
# Literal-valued store: exercises the addrBits/8 width fallback.
define pattern stl {
  token = insn
  fix op = 4
  field rd
  reg   rd
  field imm
}
define pattern wide {
  token = wt
  fix op = 0
  field imm
}

define constructor st {
  STORE(rd, imm);
}
define constructor stl {
  STORE(rd, 0x11223344);
}
define constructor wide {
  r0 = imm;
}
)";
}

void testAddrsize64() {
    auto r = dc::sleigh::parseSleighSpec(makeSpec64());
    if (!r.ok) {
        std::fprintf(stderr, "spec64 parse: %s\n", r.error.c_str());
    }
    CHECK(r.ok);
    if (!r.ok) return;
    const auto& s = r.value;
    CHECK(s.addrBits == 64);
    CHECK(s.archInfo().addrBits == 64);
    // '_' gap consumed a slot: 4 named registers declared.
    CHECK(s.registers.size() == 4);
    CHECK(s.registers[0].sizeBytes == 8);
    CHECK(s.registerByName("r4") != nullptr);
    CHECK(s.registerByName("r3") == nullptr);  // '_' gap

    dc::sleigh::SleighBackend be(s);

    // st: op=3, rd=1 (r1), imm=0x11223344 -> STORE(r1, imm_var).
    // The stored value is a 32-bit immediate FIELD, so width = var
    // size = 4 (the value varnode is 4 bytes — not addrsize).
    {
        std::vector<uint8_t> bytes;
        // LE 8-byte word: op[63:56] rs[55:48] rt[47:40] rd[39:32] imm[31:0]
        uint64_t w = (uint64_t{3} << 56) | (uint64_t{1} << 32) |
                     0x11223344ull;
        for (int i = 0; i < 8; ++i) bytes.push_back(uint8_t(w >> (8 * i)));
        auto dec = be.decode(bytes, 0x5000);
        CHECK(dec.ok);
        if (!dec.ok) {
            std::fprintf(stderr, "st decode: %s\n", dec.error.c_str());
            return;
        }
        auto lr = be.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (lr.ok) {
            bool sawStore = false;
            for (const auto& st8 : lr->stmts) {
                if (st8.kind == dc::StmtKind::Store) {
                    sawStore = true;
                    CHECK(st8.width == 4);
                }
            }
            CHECK(sawStore);
        }
    }

    // stl: op=4, rd=1 -> STORE(r1, <literal>). A literal (non-var)
    // store value has no varnode size, so the width falls back to
    // addrBits/8 = 8 — the v6 code hardcoded 4 here.
    {
        std::vector<uint8_t> bytes;
        uint64_t w = (uint64_t{4} << 56) | (uint64_t{1} << 32);
        for (int i = 0; i < 8; ++i) bytes.push_back(uint8_t(w >> (8 * i)));
        auto dec = be.decode(bytes, 0x5100);
        CHECK(dec.ok);
        if (!dec.ok) {
            std::fprintf(stderr, "stl decode: %s\n", dec.error.c_str());
            return;
        }
        auto lr = be.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (lr.ok) {
            bool sawStore = false;
            for (const auto& st8 : lr->stmts) {
                if (st8.kind == dc::StmtKind::Store) {
                    sawStore = true;
                    CHECK(st8.width == 8);
                }
            }
            CHECK(sawStore);
        }
    }

    // wide: imm = 0x123456789AB (48-bit) -> r0 = Imm(0x123456789AB).
    {
        std::vector<uint8_t> bytes;
        uint64_t w = (uint64_t{0x123456789AB} & 0xffffffffffffull);
        for (int i = 0; i < 8; ++i) bytes.push_back(uint8_t(w >> (8 * i)));
        auto dec = be.decode(bytes, 0x6000);
        CHECK(dec.ok);
        if (!dec.ok) {
            std::fprintf(stderr, "wide decode: %s\n", dec.error.c_str());
            return;
        }
        auto lr = be.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (lr.ok) {
            CHECK(lr->stmts.size() == 1);
            if (!lr->stmts.empty()) {
                CHECK(lr->stmts[0].dst == dc::sleigh::kSleighRegIdBase + 0);
                CHECK(lr->stmts[0].value->kind == dc::Expr::Kind::Imm);
                CHECK(lr->stmts[0].value->imm ==
                      int64_t{0x123456789AB});
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Binary-spec rejection: compiled .sla output, ELF objects, and NUL-
// containing blobs get a named diagnostic instead of line-N parse
// garbage. Applies to the root spec, in-memory text, and .include'd
// files alike (the guard lives in IncludeLoader::load).
// ---------------------------------------------------------------------------

void writeFile(const std::filesystem::path& p, const std::string& bytes) {
    std::ofstream f(p, std::ios::binary);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

void testBinarySpecRejection() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() /
                   ("dc_sleigh_bin_" + std::to_string(
                       static_cast<unsigned long long>(
                           std::chrono::steady_clock::now()
                               .time_since_epoch().count())));
    fs::create_directories(dir);

    // 1. Compiled .sla: "sla" + format-version byte (SlaFormat v4) +
    //    deflate payload bytes.
    {
        std::string blob = "sla";
        blob.push_back(char(4));
        blob.append("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", 10);
        writeFile(dir / "cpu.sla", blob);
    }
    // 2. ELF object.
    {
        std::string blob = "\x7f"
                           "ELF"
                           "\x02\x01\x01\x00";
        blob.append(64, '\0');
        writeFile(dir / "cpu.elf", blob);
    }
    // 3. NUL-containing text-ish blob (explicit length — a const char*
    //    std::string would truncate at the first NUL).
    writeFile(dir / "cpu.bin",
              std::string("define endian = little\n\x00\x01garbage", 32));
    // 4. Binary .sinc pulled in via .include.
    writeFile(dir / "blob.sinc", std::string("sla", 3) + char(4) + "xx");
    writeFile(dir / "incuser.sl",
              ".include \"blob.sinc\"\ndefine endian = little\n");

    auto r1 = dc::sleigh::parseSleighSpecFile(
        (dir / "cpu.sla").generic_string());
    CHECK(!r1.ok);
    if (!r1.ok)
        CHECK(r1.error.find(".sla") != std::string::npos);

    auto r2 = dc::sleigh::parseSleighSpecFile(
        (dir / "cpu.elf").generic_string());
    CHECK(!r2.ok);
    if (!r2.ok)
        CHECK(r2.error.find("ELF") != std::string::npos);

    auto r3 = dc::sleigh::parseSleighSpecFile(
        (dir / "cpu.bin").generic_string());
    CHECK(!r3.ok);
    if (!r3.ok)
        CHECK(r3.error.find("NUL") != std::string::npos);

    // Binary content inside an .include'd file is caught too.
    auto r4 = dc::sleigh::parseSleighSpecFile(
        (dir / "incuser.sl").generic_string());
    CHECK(!r4.ok);
    if (!r4.ok)
        CHECK(r4.error.find(".sla") != std::string::npos);

    // In-memory entry point gets the same guard.
    auto r5 = dc::sleigh::parseSleighSpec(
        std::string("sla", 3) + char(4) + "payload");
    CHECK(!r5.ok);
    if (!r5.ok)
        CHECK(r5.error.find(".sla") != std::string::npos);

    // Sanity: ordinary text still parses.
    auto r6 = dc::sleigh::parseSleighSpec("define endian = little\n");
    CHECK(r6.ok);

    fs::remove_all(dir);
}

// .cspec <pointer_size> must agree with spec addrsize — a mismatch is
// a pairing error, not a silent wrong-ABI conv.
void testCspecPointerSizeCheck() {
    const char* cspecPtr8 =
        "<compiler_spec><data_organization>"
        "<pointer_size value=\"8\"/>"
        "</data_organization></compiler_spec>";
    const char* cspecPtr4 =
        "<compiler_spec><data_organization>"
        "<pointer_size value=\"4\"/>"
        "</data_organization></compiler_spec>";

    // 32-bit spec + pointer_size=8 -> mismatch error.
    auto bad = dc::sleigh::parseSleighSpecWithCspec(
        makeSpec("little"), "", cspecPtr8);
    CHECK(!bad.ok);
    if (!bad.ok)
        CHECK(bad.error.find("pointer_size") != std::string::npos);

    // 32-bit spec + pointer_size=4 -> ok.
    auto good = dc::sleigh::parseSleighSpecWithCspec(
        makeSpec("little"), "", cspecPtr4);
    CHECK(good.ok);
    if (good.ok) CHECK(good.value.hasCspec);

    // 64-bit spec + pointer_size=8 -> ok.
    auto good64 = dc::sleigh::parseSleighSpecWithCspec(
        makeSpec64(), "", cspecPtr8);
    CHECK(good64.ok);

    // cspec without pointer_size -> no check, still ok.
    const char* cspecNoPtr =
        "<compiler_spec><data_organization>"
        "<machine_alignment value=\"4\"/>"
        "</data_organization></compiler_spec>";
    auto noPtr = dc::sleigh::parseSleighSpecWithCspec(
        makeSpec64(), "", cspecNoPtr);
    CHECK(noPtr.ok);
}

// ---------------------------------------------------------------------------
// .sla compiled-spec reader tests (dc/sla.hpp)
// ---------------------------------------------------------------------------
//
// The fixture below is SYNTHETIC: a hand-built packed-element stream
// written by SlaWriter, which mirrors PackedEncode.java's wire format
// (verified against Ghidra source — see dc/sla.hpp). It is NOT a real
// Ghidra-produced .sla; no real .sla fixture exists in this repo. The
// writer exists so the test exercises the same byte-level contract the
// reader documents, and mz_compress2 produces a genuine zlib stream for
// the v4 path.

struct SlaWriter {
    std::string out;
    void header(uint8_t kind, uint32_t id) {
        if (id > 0x1f) {
            out.push_back(static_cast<char>(kind | 0x20 | (id >> 7)));
            out.push_back(static_cast<char>((id & 0x7f) | 0x80));
        } else {
            out.push_back(static_cast<char>(kind | id));
        }
    }
    void open(uint32_t id) { header(0x40, id); }
    void close(uint32_t id) { header(0x80, id); }
    // 7-bit big-endian integer payload (PackedEncode.writeInteger,
    // minimal length — decoder accepts any consistent length).
    void putInt(uint8_t typeCode, uint64_t v) {
        uint8_t groups[10];
        int n = 0;
        uint64_t t = v;
        while (t && n < 10) {
            groups[n++] = static_cast<uint8_t>(t & 0x7f);
            t >>= 7;
        }
        out.push_back(static_cast<char>((typeCode << 4) | n));
        for (int i = n - 1; i >= 0; --i)
            out.push_back(static_cast<char>(groups[i] | 0x80));
    }
    void attrU(uint32_t id, uint64_t v) { header(0xc0, id); putInt(4, v); }
    void attrS(uint32_t id, int64_t v) {
        header(0xc0, id);
        if (v < 0) putInt(3, static_cast<uint64_t>(-(v + 1)) + 1);
        else putInt(2, static_cast<uint64_t>(v));
    }
    void attrB(uint32_t id, bool v) {
        header(0xc0, id);
        out.push_back(static_cast<char>(0x10 | (v ? 1 : 0)));
    }
    void attrStr(uint32_t id, std::string_view s) {
        header(0xc0, id);
        putInt(7, s.size());
        out.append(s);
    }
    void attrSpaceIdx(uint32_t id, uint64_t idx) {  // typecode 5
        header(0xc0, id);
        putInt(5, idx);
    }
    void attrSpecial(uint32_t id, uint32_t code) {  // typecode 6
        header(0xc0, id);
        out.push_back(static_cast<char>((6 << 4) | code));
    }
};

// Packed payload shared by the v3 (raw) and v4 (zlib) fixtures.
std::string makeSlaPacked() {
    SlaWriter w;
    w.open(33);  // <sleigh>
    w.attrS(34, 4);     // version = 4
    w.attrB(35, false); // bigendian = false
    w.attrS(36, 4);     // align = 4
    w.attrU(37, 0);     // uniqbase = 0
    w.attrU(39, 0);     // uniqmask = 0
    w.attrU(40, 2);     // numsections = 2
    w.open(35);  // <sourcefiles>
    w.open(36);  // <sourcefile>
    w.attrStr(12, "synthetic.slaspec");
    w.close(36);
    w.close(35);
    w.open(34);  // <spaces>
    w.attrStr(41, "ram");  // defaultspace
    w.open(45); w.close(45);  // <space_other/> (required, content skipped)
    w.open(37);  // <space> "ram"
    w.attrStr(12, "ram");
    w.attrS(9, 1);    // index
    w.attrS(15, 8);   // size
    w.attrS(43, 4);   // wordsize
    w.close(37);
    w.open(46);  // <space_unique> "unique"
    w.attrStr(12, "unique");
    w.attrS(9, 0x2000);
    w.attrS(15, 8);
    w.attrS(43, 8);
    w.close(46);
    w.close(34);
    w.open(38);  // <symbol_table>
    w.open(71);  // <subtable_sym> "instruction"
    w.attrStr(12, "instruction");
    w.open(69); w.attrStr(12, "add"); w.close(69);  // <start_sym>
    w.open(69); w.attrStr(12, "sub"); w.close(69);
    w.close(71);
    w.open(20);  // <constructor> "add" (p-code body NOT exercised here)
    w.attrStr(12, "add");
    w.open(28); w.attrStr(12, "tmp"); w.close(28);  // <var>
    w.open(12);  // <operand_exp> — exercise space/special-space attrs
    w.attrSpaceIdx(4, 1);   // space -> address-space index 1 ("ram")
    w.attrSpecial(6, 0);    // off -> special space code 0 (stack)
    w.close(12);
    w.close(20);
    w.open(16); w.close(16);  // <decision> — unnamed: not a symbol
    w.close(38);
    w.close(33);
    return w.out;
}

// Wrap a packed payload as a .sla file image. version==4 zlib-compresses
// (real deflate via miniz); 1-3 store raw (documented inference).
std::vector<uint8_t> makeSlaFile(uint32_t version = 4) {
    const std::string packed = makeSlaPacked();
    std::vector<uint8_t> file = {'s', 'l', 'a', static_cast<uint8_t>(version)};
    if (version == 4) {
        mz_ulong bound = mz_compressBound(packed.size());
        std::vector<uint8_t> comp(bound);
        mz_ulong clen = bound;
        int rc = mz_compress2(comp.data(), &clen,
                              reinterpret_cast<const unsigned char*>(
                                  packed.data()),
                              packed.size(), 9);
        CHECK(rc == MZ_OK);
        CHECK(clen <= bound);
        comp.resize(clen);
        file.insert(file.end(), comp.begin(), comp.end());
    } else {
        file.insert(file.end(), packed.begin(), packed.end());
    }
    return file;
}

void testSlaReader() {
    const auto fileBytes = makeSlaFile(4);
    auto r = dc::sleigh::parseSla(
        std::string_view(reinterpret_cast<const char*>(fileBytes.data()),
                         fileBytes.size()));
    CHECK(r.ok);
    if (!r) {
        std::fprintf(stderr, "sla v4 parse failed: %s\n", r.error.c_str());
        return;
    }
    const dc::sleigh::SlaFile& f = r.value;
    CHECK(f.version == 4);
    CHECK(f.zlibCompressed);
    CHECK(f.specVersion == 4);
    CHECK(!f.bigEndian);
    CHECK(f.align == 4);
    CHECK(f.numSections == 2);
    CHECK(f.defaultSpace == "ram");
    CHECK(f.packedBytes == makeSlaPacked().size());
    CHECK(f.elementTotal == 15);
    CHECK(f.elementCounts.count(33) == 1);
    CHECK(f.elementCounts.count(71) == 1);
    CHECK(f.attrCounts.count(12) == 1);
    CHECK(f.attrCounts.at(12) >= 6);  // name attrs

    // Spaces.
    CHECK(f.spaces.size() == 2);
    CHECK(f.spaces[0].name == "ram");
    CHECK(f.spaces[0].index == 1);
    CHECK(f.spaces[0].kind == "space");
    CHECK(f.spaces[1].name == "unique");
    CHECK(f.spaces[1].index == 0x2000);
    CHECK(f.spaces[1].kind == "space_unique");

    // Sourcefiles.
    CHECK(f.sourceFileCount == 1);

    // Symbols: every named element under <symbol_table>, in order.
    // Expected names: instruction, add, sub (subtable), add (ctor), tmp.
    CHECK(f.symbols.size() == 5);
    if (f.symbols.size() == 5) {
        CHECK(f.symbols[0].name == "instruction");
        CHECK(f.symbols[0].kind == "subtable_sym");
        CHECK(f.symbols[1].name == "add");
        CHECK(f.symbols[1].kind == "start_sym");
        CHECK(f.symbols[2].name == "sub");
        CHECK(f.symbols[3].name == "add");
        CHECK(f.symbols[3].kind == "constructor");
        CHECK(f.symbols[4].name == "tmp");
        CHECK(f.symbols[4].kind == "var");
    }

    // describe() is the diagnostic inventory line.
    const std::string d = f.describe();
    CHECK(d.find("sla v4") != std::string::npos);
    CHECK(d.find("zlib") != std::string::npos);
    CHECK(d.find("5 symbols") != std::string::npos);
    CHECK(d.find("2 spaces") != std::string::npos);

    // Name tables resolve known ids.
    CHECK(std::string(dc::sleigh::slaElementName(38)) == "symbol_table");
    CHECK(std::string(dc::sleigh::slaAttrName(12)) == "name");
    CHECK(dc::sleigh::slaElementName(9999)[0] == '\0');

    // v3 raw-packed path (unverified-vs-Ghidra but implemented).
    const auto raw3 = makeSlaFile(3);
    auto r3 = dc::sleigh::parseSla(
        std::string_view(reinterpret_cast<const char*>(raw3.data()),
                         raw3.size()));
    CHECK(r3.ok);
    if (r3.ok) {
        CHECK(r3.value.version == 3);
        CHECK(!r3.value.zlibCompressed);
        CHECK(r3.value.symbols.size() == 5);
    } else {
        std::fprintf(stderr, "sla v3 parse failed: %s\n", r3.error.c_str());
    }
}

void testSlaRejections() {
    auto reject = [](std::string_view bytes, const char* what) {
        auto r = dc::sleigh::parseSla(bytes);
        CHECK(!r.ok);
        if (r.ok) std::fprintf(stderr, "expected reject: %s\n", what);
    };

    reject("", "empty");
    reject("sl", "short");
    reject("xyz\x04", "bad magic");
    reject(std::string_view("sla\x05", 4), "version 5 too new");
    reject(std::string_view("sla\x00", 4), "version 0");
    // v4 with non-zlib payload.
    reject(std::string_view("sla\x04not-a-zlib-stream", 23), "bad zlib");
    // v3 with garbage packed payload (0x00 is an invalid token byte).
    {
        std::string bad = "sla\x03";
        bad.push_back('\x00');
        reject(bad, "NUL token");
    }
    // v3 with unterminated <sleigh>.
    {
        SlaWriter w;
        w.open(33);
        std::string bad = "sla\x03" + w.out;
        reject(bad, "unterminated element");
    }
    // v3 with attribute outside an element.
    {
        SlaWriter w;
        w.attrU(34, 4);  // attr with no open element
        std::string bad = "sla\x03" + w.out;
        reject(bad, "attr outside element");
    }
    // v3 with mismatched element end.
    {
        SlaWriter w;
        w.open(33);
        w.open(34);
        w.close(33);  // wrong id
        std::string bad = "sla\x03" + w.out;
        reject(bad, "mismatched end");
    }
    // Valid packed stream but no <sleigh> root.
    {
        SlaWriter w;
        w.open(34); w.close(34);
        std::string bad = "sla\x03" + w.out;
        reject(bad, "missing sleigh root");
    }
}

// ---------------------------------------------------------------------------
// .sla DECODE fixture (dc/sla_decode.hpp)
// ---------------------------------------------------------------------------
//
// A second synthetic packed spec that exercises the full decode path:
// symbol_table scopes + symbol heads/bodies, operand/varnode/value
// symbols, two subtable decision trees (terminal pattern pairs),
// constructors carrying construct_tpl p-code (op_tpl/varnode_tpl/
// const_tpl: real/spaceid/handle), a MULTIEQUAL build directive that
// inlines a subtable operand's template, and tokenfield pattern
// expressions feeding p-code operands.
//
// ISA shape (all patterns are a single 32-bit mask/val word):
//   insn 0x11223344 -> ctor "addi": dst = src + imm   (INT_ADD)
//   insn 0x55667788 -> ctor "addx": dst = src - imm   (INT_SUB)
// "imm" is operand 2 of both ctors: an operand_sym whose subsym is the
// "immop" subtable; its ctor produces a const-space handle whose offset
// is a tokenfield extract of instruction byte 3.
//
// Element/attribute ids below mirror slaformat.cc (same tables as
// sla_decode.cpp's anonymous namespace).

namespace sla_dec {

constexpr uint32_t kConstReal = 1, kVarnodeTpl = 2, kConstSpaceId = 3,
                   kConstHandle = 4, kOpTpl = 5, kMaskWord = 6,
                   kPatBlock = 7, kPrint = 8, kPair = 9, kNull = 11,
                   kTokenField = 27, kOperandSym = 13,
                   kOperandSymHead = 14, kOper = 15, kDecision = 16,
                   kOpPrint = 17, kInstructPat = 18, kConstructor = 20,
                   kConstructTpl = 21, kScope = 22, kVarnodeSym = 23,
                   kVarnodeSymHead = 24, kUserop = 25, kUseropHead = 26,
                   kHandleTpl = 30, kIntb = 58,
                   kValueSym = 39, kValueSymHead = 40,
                   kNameSym = 64, kNameSymHead = 65, kNameTab = 66,
                   kSubtableSym = 71, kSubtableSymHead = 72,
                   kStartSym = 69, kStartSymHead = 70,
                   kValMapSym = 73, kValMapSymHead = 74, kValueTab = 75,
                   kVarListSym = 76, kVarListSymHead = 77, kVar = 28;

constexpr uint32_t kAVal = 2, kAId = 3, kASpace = 4, kAS = 5,
                   kAOff = 6, kACode = 7, kAMask = 8, kAIndex = 9,
                   kANonzero = 10, kAPiece = 11, kAName = 12,
                   kAScope = 13, kAStartBit = 14, kASize = 15,
                   kAMinLen = 18, kAParent = 22, kASubsym = 23,
                   kALength = 26, kAShift = 29, kAEndBit = 30,
                   kASignBit = 31, kAEndByte = 32, kAStartByte = 33,
                   kABigEndian = 35, kAScopeSize = 45, kASymbolSize = 46,
                   kANumCt = 53, kAPlus = 28;

// Symbol ids used by the fixture.
constexpr uint32_t kSymInstruction = 100, kSymDst = 101, kSymSrc = 102,
                   kSymImm = 103, kSymRD = 110, kSymRS = 111,
                   kSymRT = 112, kSymImmop = 200, kSymIv = 201,
                   kSymImmval = 210, kSymMemop = 202, kSymPtr = 104,
                   kSymLdD = 105, kSymImm2 = 106, kSymNm = 107,
                   kSymVl = 108, kSymVmap = 211, kSymNmSym = 212,
                   kSymVlSym = 213, kSymUdst = 109, kSymMyop = 214,
                   kSymStA = 215;
constexpr int64_t kRegsSpace = 2;        // "regs" space unique number
constexpr int64_t kUniqueSpace = 0x2000; // "unique" space unique number

// const_tpl leaf emitters (children of varnode_tpl/handle_tpl).
inline void ctReal(SlaWriter& w, uint64_t v) {
    w.open(kConstReal); w.attrU(kAVal, v); w.close(kConstReal);
}
inline void ctSpace(SlaWriter& w, int64_t uniq) {
    w.open(kConstSpaceId); w.attrSpaceIdx(kASpace, (uint64_t)uniq);
    w.close(kConstSpaceId);
}
// HANDLE const: operand-state index + V_* selector (V_OFFSET = 1).
inline void ctHandle(SlaWriter& w, int64_t idx, int64_t sel) {
    w.open(kConstHandle); w.attrS(kAVal, idx); w.attrS(kAS, sel);
    w.close(kConstHandle);
}
// HANDLE const with V_OFFSET_PLUS (select 3): A_PLUS carries the
// addend (ConstTpl.decode reads ATTRIB_PLUS only for select==3).
inline void ctHandlePlus(SlaWriter& w, int64_t idx, uint64_t plus) {
    w.open(kConstHandle); w.attrS(kAVal, idx); w.attrS(kAS, 3);
    w.attrU(kAPlus, plus);
    w.close(kConstHandle);
}
// varnode_tpl: space const + offset const + size const.
inline void vnTpl(SlaWriter& w, int64_t spaceUniq, int64_t handleIdx,
                  uint64_t realOff, uint64_t sizeBytes, bool useHandle) {
    w.open(kVarnodeTpl);
    ctSpace(w, spaceUniq);
    if (useHandle) ctHandle(w, handleIdx, 1 /*V_OFFSET*/);
    else ctReal(w, realOff);
    ctReal(w, sizeBytes);
    w.close(kVarnodeTpl);
}

// op_tpl: attr code; children = [varnode_tpl out | null] + input tpls.
// `emit` is a lambda appending the child elements in order.
template <typename F>
inline void opTpl(SlaWriter& w, int opcode, bool hasOut, F&& emit) {
    w.open(kOpTpl); w.attrU(kACode, (uint64_t)opcode); emit();
    w.close(kOpTpl);
    (void)hasOut;
}

// A mask/val word pair inside pat_block.
inline void maskWord(SlaWriter& w, uint32_t mask, uint32_t val) {
    w.open(kMaskWord); w.attrU(kAMask, mask); w.attrU(kAVal, val);
    w.close(kMaskWord);
}
// instruct_pat -> pat_block with one full-word mask/val (or nonzero=0
// always-match when maskVal is nullptr).
inline void instructPatWord(SlaWriter& w, uint32_t word) {
    w.open(kInstructPat);
    w.open(kPatBlock); w.attrS(kAOff, 0); w.attrS(kANonzero, 1);
    maskWord(w, 0xffffffffu, word);
    w.close(kPatBlock);
    w.close(kInstructPat);
}
inline void instructPatAlways(SlaWriter& w) {
    w.open(kInstructPat);
    w.open(kPatBlock); w.attrS(kAOff, 0); w.attrS(kANonzero, 0);
    w.close(kPatBlock);
    w.close(kInstructPat);
}

// tokenfield pattern expression: byte 3, bits [7:0], no sign, LE flag
// irrelevant for a 1-byte field.
inline void tokenFieldByte3(SlaWriter& w) {
    w.open(kTokenField);
    w.attrS(kAStartByte, 3); w.attrS(kAEndByte, 3);
    w.attrS(kAStartBit, 0); w.attrS(kAEndBit, 7);
    w.attrS(kAShift, 0);
    w.attrB(kABigEndian, false); w.attrB(kASignBit, false);
    w.close(kTokenField);
}

inline void symHead(SlaWriter& w, uint32_t elem, uint32_t id,
                    const char* name) {
    w.open(elem); w.attrU(kAId, id); w.attrU(kAScope, 1);
    w.attrStr(kAName, name); w.close(elem);
}

}  // namespace sla_dec

// Packed payload for the decode fixture (v3 raw wrap is enough — the
// container layer is already covered by makeSlaPacked).
std::string makeSlaPackedDecode() {
    using namespace sla_dec;
    SlaWriter w;
    w.open(33);  // <sleigh>
    w.attrS(34, 4);     // version = 4
    w.attrB(35, false); // bigendian = false
    w.attrS(36, 4);     // align = 4
    w.attrU(37, 0);     // uniqbase
    w.attrU(39, 0);     // uniqmask
    w.attrU(40, 2);     // numsections
    w.open(35); w.open(36); w.attrStr(12, "synthetic.sla");
    w.close(36); w.close(35);
    w.open(34);  // <spaces>
    w.attrStr(41, "ram");
    w.open(45); w.close(45);  // <space_other/>
    w.open(37);  // <space> "ram" (unique 1)
    w.attrStr(12, "ram"); w.attrS(9, 1); w.attrS(15, 8); w.attrS(43, 4);
    w.close(37);
    w.open(37);  // <space> "regs" (unique 2, register kind: no delay)
    w.attrStr(12, "regs"); w.attrS(9, 2); w.attrS(15, 8); w.attrS(43, 8);
    w.close(37);
    w.open(46);  // <space_unique> "unique" (unique 0x2000)
    w.attrStr(12, "unique"); w.attrS(9, 0x2000); w.attrS(15, 8);
    w.attrS(43, 8);
    w.close(46);
    w.close(34);

    w.open(38);  // <symbol_table>
    w.attrU(kAScopeSize, 1);   // one scope
    w.attrU(kASymbolSize, 22); // twenty-two symbol heads

    // ---- scope: global (parent == id) ----
    w.open(kScope);
    w.attrU(kAId, 1); w.attrU(kAParent, 1); w.attrStr(kAName, "global");
    w.close(kScope);

    // ---- symbol heads ----
    symHead(w, kSubtableSymHead, kSymInstruction, "instruction");
    symHead(w, kOperandSymHead, kSymDst, "dst");
    symHead(w, kOperandSymHead, kSymSrc, "src");
    symHead(w, kOperandSymHead, kSymImm, "imm");
    symHead(w, kVarnodeSymHead, kSymRD, "rD");
    symHead(w, kVarnodeSymHead, kSymRS, "rS");
    symHead(w, kSubtableSymHead, kSymImmop, "immop");
    symHead(w, kOperandSymHead, kSymIv, "iv");
    symHead(w, kValueSymHead, kSymImmval, "immval");
    // --- extension symbols: dynamic mem operand, table syms, userop ---
    symHead(w, kOperandSymHead, kSymPtr, "ptr");
    symHead(w, kOperandSymHead, kSymLdD, "dst2");
    symHead(w, kSubtableSymHead, kSymMemop, "memop");
    symHead(w, kOperandSymHead, kSymImm2, "imm2");
    symHead(w, kOperandSymHead, kSymNm, "nm");
    symHead(w, kOperandSymHead, kSymVl, "vl");
    symHead(w, kValMapSymHead, kSymVmap, "vmap");
    symHead(w, kNameSymHead, kSymNmSym, "nm_sym");
    symHead(w, kVarListSymHead, kSymVlSym, "vl_sym");
    symHead(w, kVarnodeSymHead, kSymRT, "rT");
    symHead(w, kOperandSymHead, kSymUdst, "udst");
    symHead(w, kUseropHead, kSymMyop, "myop");
    symHead(w, kOperandSymHead, kSymStA, "sta");

    // ---- symbol bodies ----
    // varnode_sym rD: regs space, offset 0x10, size 8.
    w.open(kVarnodeSym); w.attrU(kAId, kSymRD);
    w.attrSpaceIdx(kASpace, (uint64_t)kRegsSpace);
    w.attrS(kAOff, 0x10); w.attrS(kASize, 8);
    w.close(kVarnodeSym);
    // varnode_sym rS: regs space, offset 0x18, size 8.
    w.open(kVarnodeSym); w.attrU(kAId, kSymRS);
    w.attrSpaceIdx(kASpace, (uint64_t)kRegsSpace);
    w.attrS(kAOff, 0x18); w.attrS(kASize, 8);
    w.close(kVarnodeSym);
    // value_sym immval: tokenfield = insn byte 3.
    w.open(kValueSym); w.attrU(kAId, kSymImmval);
    tokenFieldByte3(w);
    w.close(kValueSym);
    // operand_sym dst/src/imm: localexp intb 0; subsym -> varnode/subtable.
    auto operandSym = [&](uint32_t id, int hand, uint32_t subsym) {
        w.open(kOperandSym); w.attrU(kAId, id);
        w.attrS(kAIndex, hand); w.attrU(kASubsym, subsym);
        w.open(kIntb); w.attrS(kAVal, 0); w.close(kIntb);
        w.close(kOperandSym);
    };
    operandSym(kSymDst, 0, kSymRD);
    operandSym(kSymSrc, 1, kSymRS);
    operandSym(kSymImm, 2, kSymImmop);
    operandSym(kSymIv, 0, kSymImmval);
    // varnode_sym rT: regs space, offset 0x20, size 8 (varlist target).
    w.open(kVarnodeSym); w.attrU(kAId, kSymRT);
    w.attrSpaceIdx(kASpace, (uint64_t)kRegsSpace);
    w.attrS(kAOff, 0x20); w.attrS(kASize, 8);
    w.close(kVarnodeSym);
    // operand syms for the new ctors.
    operandSym(kSymPtr, 0, kSymMemop);   // "ld" operand 0 -> memop
    operandSym(kSymLdD, 1, kSymRD);      // "ld" operand 1 -> rD
    operandSym(kSymImm2, 1, kSymVmap);   // "movi" operand 1 -> vmap
    operandSym(kSymNm, 2, kSymNmSym);    // "movi" operand 2 -> name
    operandSym(kSymVl, 3, kSymVlSym);    // "movi" operand 3 -> varlist
    operandSym(kSymUdst, 0, kSymRD);     // "uop" operand 0 -> rD
    operandSym(kSymStA, 0, kSymRT);      // "st" operand 0 -> rT (addr)
    // userop_sym myop: ATTRIB_INDEX = userop table index 0.
    w.open(kUserop); w.attrU(kAId, kSymMyop); w.attrS(kAIndex, 0);
    w.close(kUserop);
    // Table-driven triple symbols: pattern = insn byte 3 (full byte),
    // so insn word 0x0000000C selects index 12 in each table.
    w.open(kValMapSym); w.attrU(kAId, kSymVmap);
    tokenFieldByte3(w);
    for (int i = 0; i < 13; ++i) {
        w.open(kValueTab); w.attrS(kAVal, i == 12 ? 0xBEEF : 0);
        w.close(kValueTab);
    }
    w.close(kValMapSym);
    w.open(kNameSym); w.attrU(kAId, kSymNmSym);
    tokenFieldByte3(w);
    for (int i = 0; i < 13; ++i) {
        w.open(kNameTab);
        if (i == 12) w.attrStr(kAName, "rN");
        w.close(kNameTab);
    }
    w.close(kNameSym);
    w.open(kVarListSym); w.attrU(kAId, kSymVlSym);
    tokenFieldByte3(w);
    for (int i = 0; i < 13; ++i) {
        if (i == 12) {
            w.open(kVar); w.attrU(kAId, kSymRT); w.close(kVar);
        } else {
            w.open(kIntb); w.close(kIntb);   // '_' null entry
        }
    }
    w.close(kVarListSym);

    // subtable "immop": one ctor "imm" + always-true decision.
    w.open(kSubtableSym); w.attrU(kAId, kSymImmop); w.attrU(kANumCt, 1);
    {   // ctor "imm": result handle = const space, offset = operand 0.
        w.open(kConstructor); w.attrU(kAParent, kSymImmop);
        w.attrS(kALength, 0);
        w.open(kOper); w.attrU(kAId, kSymIv); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, "imm"); w.close(kPrint);
        w.open(kConstructTpl);
        // result handle_tpl: space=const(0), size=4, ptroffset=HANDLE0/V_OFF
        w.open(kHandleTpl);
        ctSpace(w, 0); ctReal(w, 4); ctReal(w, 0);
        ctHandle(w, 0, 1); ctReal(w, 0); ctReal(w, 0); ctReal(w, 0);
        w.close(kHandleTpl);
        // COPY unique_temp = imm   (unique-space varnode exercises temps)
        opTpl(w, 1 /*COPY*/, true, [&] {
            vnTpl(w, kUniqueSpace, -1, 0, 4, false);
            vnTpl(w, 0, 0, 0, 4, true);
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // immop decision: single always-true pair -> ctor 0
        w.open(kDecision);
        w.open(kPair); w.attrU(kAId, 0); instructPatAlways(w);
        w.close(kPair);
        w.close(kDecision);
    }
    w.close(kSubtableSym);

    // subtable "memop": one ctor, ZERO operands, result handle is a
    // DYNAMIC (starred) handle: space=ram(1), size=8,
    // ptrspace=regs(2) [non-const -> dyn], ptroffset=REAL(0x40),
    // ptrsize=8, temp_space=unique(0x2000), temp_offset=0.
    // handle_tpl child order: space,size,ptrspace,ptroffset,ptrsize,
    //                        tempSpace,tempOffset.
    w.open(kSubtableSym); w.attrU(kAId, kSymMemop); w.attrU(kANumCt, 1);
    {
        w.open(kConstructor); w.attrU(kAParent, kSymMemop);
        w.attrS(kALength, 0);
        w.open(kConstructTpl);
        w.open(kHandleTpl);
        ctSpace(w, 1 /*ram*/); ctReal(w, 8); ctSpace(w, kRegsSpace);
        ctReal(w, 0x40); ctReal(w, 8);
        ctSpace(w, kUniqueSpace); ctReal(w, 0);
        w.close(kHandleTpl);
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {
        w.open(kDecision);
        w.open(kPair); w.attrU(kAId, 0); instructPatAlways(w);
        w.close(kPair);
        w.close(kDecision);
    }
    w.close(kSubtableSym);

    // subtable "instruction": fifteen ctors + terminal decision on word0.
    w.open(kSubtableSym); w.attrU(kAId, kSymInstruction);
    w.attrU(kANumCt, 15);
    // Shared operand triple: dst(0), src(1), imm(2).
    auto ctorHead = [&](const char* name) {
        w.open(kConstructor); w.attrU(kAParent, kSymInstruction);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymDst); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymSrc); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymImm); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, name); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 0); w.close(kOpPrint);
        w.open(kPrint); w.attrStr(kAPiece, " "); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 1); w.close(kOpPrint);
        w.open(kPrint); w.attrStr(kAPiece, " "); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 2); w.close(kOpPrint);
    };
    {   // ctor 0 "addi": MULTIEQUAL(imm) ; dst = src + imm  (INT_ADD=19)
        ctorHead("addi");
        w.open(kConstructTpl);
        opTpl(w, 60 /*MULTIEQUAL*/, false, [&] {
            w.open(kNull); w.close(kNull);
            vnTpl(w, 0, -1, 2 /*operand index*/, 4, false);
        });
        opTpl(w, 19 /*INT_ADD*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // dst = HANDLE0 offset
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // src = HANDLE1 offset
            vnTpl(w, 0, 2, 0, 4, true);             // imm = HANDLE2 offset
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 1 "addx": MULTIEQUAL(imm) ; dst = src - imm  (INT_SUB=20)
        ctorHead("addx");
        w.open(kConstructTpl);
        opTpl(w, 60, false, [&] {
            w.open(kNull); w.close(kNull);
            vnTpl(w, 0, -1, 2, 4, false);
        });
        opTpl(w, 20 /*INT_SUB*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);
            vnTpl(w, kRegsSpace, 1, 0, 8, true);
            vnTpl(w, 0, 2, 0, 4, true);
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 2 "ld": dst2 = *(ram)[ptr + 0x20]
        // operand 0 "ptr" resolves (via memop) to a DYNAMIC handle, so
        // the memory-source varnode_tpl expands to INT_ADD(ptr,0x20) +
        // LOAD + COPY. insn word 0xAABBCCDD.
        w.open(kConstructor); w.attrU(kAParent, kSymInstruction);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymPtr); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymLdD); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, "ld"); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 0); w.close(kOpPrint);
        w.open(kPrint); w.attrStr(kAPiece, " "); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 1); w.close(kOpPrint);
        w.open(kConstructTpl);
        opTpl(w, 1 /*COPY*/, true, [&] {
            // out: regs space, offset = HANDLE(1)=dst2 varnode, size 8
            vnTpl(w, kRegsSpace, 1, 0, 8, true);
            // in: ram space, offset = HANDLE(0)+0x20 (V_OFFSET_PLUS),
            //     size 8 -> dynamic varnode
            w.open(kVarnodeTpl);
            ctSpace(w, 1 /*ram*/);
            ctHandlePlus(w, 0, 0x20);
            ctReal(w, 8);
            w.close(kVarnodeTpl);
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 3 "movi": exercises valuemap/name/varlist operand
        // handles + prints. insn word 0x0000000C -> table index 12.
        //   op1: rD = vmap-selected const (0xBEEF)
        //   op2: rT = nm raw pattern value (12)
        //   op3: rD = rT  (varlist-selected varnode as source)
        w.open(kConstructor); w.attrU(kAParent, kSymInstruction);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymDst); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymImm2); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymNm); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymVl); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, "movi"); w.close(kPrint);
        for (int i = 0; i < 4; ++i) {
            w.open(kOpPrint); w.attrU(kAId, i); w.close(kOpPrint);
            if (i != 3) {
                w.open(kPrint); w.attrStr(kAPiece, " "); w.close(kPrint);
            }
        }
        w.open(kConstructTpl);
        // COPY rD = const(vmap handle offset)
        opTpl(w, 1, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            w.open(kVarnodeTpl);
            ctSpace(w, 0);                          // const space
            ctHandle(w, 1, 1 /*V_OFFSET*/);          // imm2 handle
            ctReal(w, 4);
            w.close(kVarnodeTpl);
        });
        // COPY rT = const(nm handle offset = raw pattern value 12)
        opTpl(w, 1, true, [&] {
            vnTpl(w, kRegsSpace, 3, 0, 8, true);   // out = vl varnode rT
            w.open(kVarnodeTpl);
            ctSpace(w, 0);
            ctHandle(w, 2, 1);
            ctReal(w, 4);
            w.close(kVarnodeTpl);
        });
        // COPY rD = rT
        opTpl(w, 1, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, kRegsSpace, 3, 0, 8, true);   // in = rT via vl
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 4 "uop": CALLOTHER userop call -> honest lift diag.
        // insn word 0x0000000D.
        w.open(kConstructor); w.attrU(kAParent, kSymInstruction);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymUdst); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, "uop"); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 0); w.close(kOpPrint);
        w.open(kConstructTpl);
        opTpl(w, 9 /*CALLOTHER*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            // in0: const varnode offset 0 size 4 = userop index 0
            vnTpl(w, 0, -1, 0, 4, false);
            // in1: arg = rD
            vnTpl(w, kRegsSpace, 0, 0, 8, true);
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 5 "st": STORE to the regs space (unique 2, kind
        // register) — exercises space-qualified STORE diagnostics.
        // insn word 0x0000000E. operands: sta(0)->rT addr, src(1)->rS val.
        w.open(kConstructor); w.attrU(kAParent, kSymInstruction);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymStA); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymSrc); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, "st"); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 0); w.close(kOpPrint);
        w.open(kPrint); w.attrStr(kAPiece, " "); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 1); w.close(kOpPrint);
        w.open(kConstructTpl);
        opTpl(w, 3 /*STORE*/, false, [&] {
            w.open(kNull); w.close(kNull);
            // in0: spaceid = const varnode, offset = regs unique (2)
            vnTpl(w, 0, -1, kRegsSpace, 4, false);
            // in1: addr = rT (regs space, HANDLE0 offset)
            vnTpl(w, kRegsSpace, 0, 0, 8, true);
            // in2: val = rS (regs space, HANDLE1 offset)
            vnTpl(w, kRegsSpace, 1, 0, 8, true);
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    // Shared two-operand head for the extension ctors: dst(0), src(1).
    auto ctorHead2 = [&](const char* name) {
        w.open(kConstructor); w.attrU(kAParent, kSymInstruction);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymDst); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymSrc); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, name); w.close(kPrint);
    };
    {   // ctor 6 "cast": rD(4B) = CAST(rS) — input wider than output
        // exercises the truncate-to-output-width path. insn 0x0000000F.
        ctorHead2("cast");
        w.open(kConstructTpl);
        opTpl(w, 64 /*CAST*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 4, true);   // out = rD, size 4
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in = rS, size 8
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 7 "ins": rD = INSERT(rS, 0xFF, bitpos=4, bitsize=12)
        // in0=container rS(8B), in1=value const 0xFF, in2=pos const 4,
        // in3=size const 12 — all const offsets per Ghidra
        // bitfield.cc setInsertInputs. insn 0x00000010.
        ctorHead2("ins");
        w.open(kConstructTpl);
        opTpl(w, 70 /*INSERT*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in0 = rS container
            vnTpl(w, 0, -1, 0xFF, 8, false);       // in1 = value const
            vnTpl(w, 0, -1, 4, 4, false);          // in2 = bit pos const
            vnTpl(w, 0, -1, 12, 4, false);         // in3 = bit size const
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 8 "zpull": rD = ZPULL(rS, pos=4, nbits=12) — unsigned
        // bit-field pull, zero-extended to the 8-byte output.
        // insn 0x00000011.
        ctorHead2("zpull");
        w.open(kConstructTpl);
        opTpl(w, 71 /*ZPULL*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in0 = rS container
            vnTpl(w, 0, -1, 4, 4, false);          // in1 = bit pos const
            vnTpl(w, 0, -1, 12, 4, false);         // in2 = bit size const
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 9 "spull": rD = SPULL(rS, pos=4, nbits=12) — signed
        // bit-field pull, sign-extended. insn 0x00000012.
        ctorHead2("spull");
        w.open(kConstructTpl);
        opTpl(w, 74 /*SPULL*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in0 = rS container
            vnTpl(w, 0, -1, 4, 4, false);          // in1 = bit pos const
            vnTpl(w, 0, -1, 12, 4, false);         // in2 = bit size const
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 10 "seg": rD = SEGMENTOP(spaceid, segment, rS) — lifts
        // to a copy of the offset pointer + non-fatal diagnostic.
        // insn 0x00000013.
        ctorHead2("seg");
        w.open(kConstructTpl);
        opTpl(w, 67 /*SEGMENTOP*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, 0, -1, 2, 4, false);          // in0 = spaceid const
            vnTpl(w, 0, -1, 0x33, 4, false);       // in1 = segment const
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in2 = ptr = rS
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 11 "fround": rD = FLOAT_ROUND(rS) — no IR rounding op;
        // honest lift diagnostic. insn 0x00000014.
        ctorHead2("fround");
        w.open(kConstructTpl);
        opTpl(w, 59 /*FLOAT_ROUND*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD (double)
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in = rS
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 12 "cpool": rD = CPOOLREF(...) — needs the absent
        // class-file constant-pool DB; honest lift diagnostic.
        // insn 0x00000015.
        ctorHead2("cpool");
        w.open(kConstructTpl);
        opTpl(w, 68 /*CPOOLREF*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in = rS
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 13 "newop": rD = NEW(rS) — allocation marker, no IR
        // allocation op; honest lift diagnostic. insn 0x00000016.
        ctorHead2("newop");
        w.open(kConstructTpl);
        opTpl(w, 69 /*NEW*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD
            vnTpl(w, kRegsSpace, 1, 0, 8, true);   // in = rS
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // ctor 14 "castw": rD(8B) = CAST(rS as 4B) — narrow->wide
        // reinterpret zero-extends (a plain copy would leak stale
        // high bits through the size-agnostic register id).
        // insn 0x00000017.
        ctorHead2("castw");
        w.open(kConstructTpl);
        opTpl(w, 64 /*CAST*/, true, [&] {
            vnTpl(w, kRegsSpace, 0, 0, 8, true);   // out = rD, size 8
            vnTpl(w, kRegsSpace, 1, 0, 4, true);   // in = rS, size 4
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {   // instruction decision: terminal, eleven pattern pairs
        w.open(kDecision);
        w.open(kPair); w.attrU(kAId, 0);
        instructPatWord(w, 0x11223344u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 1);
        instructPatWord(w, 0x55667788u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 2);
        instructPatWord(w, 0xAABBCCDDu); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 3);
        instructPatWord(w, 0x0000000Cu); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 4);
        instructPatWord(w, 0x0000000Du); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 5);
        instructPatWord(w, 0x0000000Eu); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 6);
        instructPatWord(w, 0x0000000Fu); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 7);
        instructPatWord(w, 0x00000010u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 8);
        instructPatWord(w, 0x00000011u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 9);
        instructPatWord(w, 0x00000012u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 10);
        instructPatWord(w, 0x00000013u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 11);
        instructPatWord(w, 0x00000014u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 12);
        instructPatWord(w, 0x00000015u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 13);
        instructPatWord(w, 0x00000016u); w.close(kPair);
        w.open(kPair); w.attrU(kAId, 14);
        instructPatWord(w, 0x00000017u); w.close(kPair);
        w.close(kDecision);
    }
    w.close(kSubtableSym);
    w.close(38);
    w.close(33);
    return w.out;
}

// Packed payload for the .pspec program-model fixture (v10): a minimal
// spec whose single constructor prints one start_sym operand — a fixed
// address in the data ("ram") space, the classic absolute-operand
// kind — plus one immediate value operand (const space; must NOT be
// annotated). Exercises slaPspecSymbolAt/slaPspecBlockAt and the
// " /* NAME */" / " /* in NAME */" mnemonic annotations.
std::string makeSlaPackedPspec() {
    using namespace sla_dec;
    SlaWriter w;
    w.open(33);  // <sleigh>
    w.attrS(34, 4);     // version = 4
    w.attrB(35, false); // bigendian = false
    w.attrS(36, 4);     // align = 4
    w.attrU(37, 0);     // uniqbase
    w.attrU(39, 0);     // uniqmask
    w.attrU(40, 2);     // numsections
    w.open(35); w.open(36); w.attrStr(12, "pspec.sla");
    w.close(36); w.close(35);
    w.open(34);  // <spaces>
    w.attrStr(41, "ram");   // defaultspace
    w.open(45); w.close(45);  // <space_other/>
    w.open(37);  // <space> "ram" (unique 1; delay>0 -> Ram kind)
    w.attrStr(12, "ram"); w.attrS(9, 1); w.attrS(15, 8); w.attrS(43, 4);
    w.attrS(42, 1);   // delay
    w.close(37);
    w.open(37);  // <space> "regs" (unique 2, register kind)
    w.attrStr(12, "regs"); w.attrS(9, 2); w.attrS(15, 8); w.attrS(43, 8);
    w.close(37);
    w.open(46);  // <space_unique> "unique" (unique 0x2000)
    w.attrStr(12, "unique"); w.attrS(9, 0x2000); w.attrS(15, 8);
    w.attrS(43, 8);
    w.close(46);
    w.close(34);

    w.open(38);  // <symbol_table>
    w.attrU(kAScopeSize, 1);   // one scope
    w.attrU(kASymbolSize, 5);  // five symbol heads

    // ---- scope: global (parent == id) ----
    w.open(kScope);
    w.attrU(kAId, 1); w.attrU(kAParent, 1); w.attrStr(kAName, "global");
    w.close(kScope);

    // ---- symbol heads ----
    constexpr uint32_t kSymIns = 300, kSymAddr = 301, kSymPc = 302,
                       kSymImm = 303, kSymImmval = 304;
    symHead(w, kSubtableSymHead, kSymIns, "instruction");
    symHead(w, kOperandSymHead, kSymAddr, "addr");
    symHead(w, kStartSymHead, kSymPc, "pc");
    symHead(w, kOperandSymHead, kSymImm, "imm");
    symHead(w, kValueSymHead, kSymImmval, "immval");

    // ---- symbol bodies ----
    auto operandSym = [&](uint32_t id, int hand, uint32_t subsym) {
        w.open(kOperandSym); w.attrU(kAId, id);
        w.attrS(kAIndex, hand); w.attrU(kASubsym, subsym);
        w.open(kIntb); w.attrS(kAVal, 0); w.close(kIntb);
        w.close(kOperandSym);
    };
    operandSym(kSymAddr, 0, kSymPc);    // "addr" operand -> start_sym
    w.open(kStartSym); w.attrU(kAId, kSymPc); w.close(kStartSym);
    operandSym(kSymImm, 1, kSymImmval); // "imm" operand -> value_sym
    w.open(kValueSym); w.attrU(kAId, kSymImmval);
    tokenFieldByte3(w);                  // insn byte 3
    w.close(kValueSym);

    // subtable "instruction": one ctor, always-true decision.
    w.open(kSubtableSym); w.attrU(kAId, kSymIns); w.attrU(kANumCt, 1);
    {
        w.open(kConstructor); w.attrU(kAParent, kSymIns);
        w.attrS(kALength, 4);
        w.open(kOper); w.attrU(kAId, kSymAddr); w.close(kOper);
        w.open(kOper); w.attrU(kAId, kSymImm); w.close(kOper);
        w.open(kPrint); w.attrStr(kAPiece, "abs "); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 0); w.close(kOpPrint);
        w.open(kPrint); w.attrStr(kAPiece, " "); w.close(kPrint);
        w.open(kOpPrint); w.attrU(kAId, 1); w.close(kOpPrint);
        w.open(kConstructTpl);
        // Trivial COPY const<-const; the test only renders mnemonics.
        opTpl(w, 1 /*COPY*/, true, [&] {
            vnTpl(w, 0, -1, 0x11, 4, false);
            vnTpl(w, 0, -1, 0x11, 4, false);
        });
        w.close(kConstructTpl);
        w.close(kConstructor);
    }
    {
        w.open(kDecision);
        w.open(kPair); w.attrU(kAId, 0); instructPatAlways(w);
        w.close(kPair);
        w.close(kDecision);
    }
    w.close(kSubtableSym);
    w.close(38);
    w.close(33);
    return w.out;
}

// Decode one insn from the pspec fixture; returns false on failure.
bool decodePspecFixtureInsn(const dc::sleigh::SlaDecodedSpec& s,
                             uint64_t pc,
                             dc::sleigh::SlaDecodedInsn& out) {
    const uint8_t bytes[4] = {0x11, 0x22, 0x33, 0x44};
    dc::sleigh::SlaInsnInput in;
    in.bytes = std::span<const uint8_t>(bytes, 4);
    in.pc = pc;
    auto d = dc::sleigh::decodeSlaInstruction(s, in);
    if (!d.ok) {
        std::fprintf(stderr, "pspec-fixture decode @0x%llx failed: %s\n",
                     (unsigned long long)pc, d.error.c_str());
        return false;
    }
    out = d.value;
    return true;
}

void testSlaDecodeSpec() {
    const std::string packed = makeSlaPackedDecode();
    std::vector<uint8_t> file = {'s', 'l', 'a', 3};
    file.insert(file.end(), packed.begin(), packed.end());
    auto r = dc::sleigh::parseSla(
        std::string_view(reinterpret_cast<const char*>(file.data()),
                         file.size()));
    CHECK(r.ok);
    if (!r) { std::fprintf(stderr, "sla decode fixture parse failed\n"); return; }
    auto spec = dc::sleigh::decodeSlaSpec(r.value);
    CHECK(spec.ok);
    if (!spec.ok) {
        std::fprintf(stderr, "decodeSlaSpec failed: %s\n",
                     spec.error.c_str());
        return;
    }
    const dc::sleigh::SlaDecodedSpec& s = spec.value;
    CHECK(s.rootSubtable != nullptr);
    CHECK(s.rootSubtable && s.rootSubtable->name == "instruction");
    CHECK(s.rootSubtable && s.rootSubtable->ctors.size() == 15);
    CHECK(s.rootSubtable && s.rootSubtable->hasDecision);
    // Spaces: const(0), other(1), ram(1->overwritten? see note), regs(2),
    // unique(0x2000). The ram/other unique-1 collision is a fixture
    // artifact; lookups by 2 and 0x2000 are unambiguous.
    CHECK(s.space(0) && s.space(0)->kind == dc::sleigh::SlaSpaceKind::Const);
    CHECK(s.space(2) && s.space(2)->kind == dc::sleigh::SlaSpaceKind::Register);
    CHECK(s.space(0x2000) &&
          s.space(0x2000)->kind == dc::sleigh::SlaSpaceKind::Unique);

    // ---- instruction 1: 0x11223344 -> "addi" ----
    {
        uint8_t bytes[4] = {0x11, 0x22, 0x33, 0x44};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x1000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (!d.ok) {
            std::fprintf(stderr, "decode insn1 failed: %s\n",
                         d.error.c_str());
        } else {
            const auto& di = d.value;
            CHECK(di.length == 4);
            CHECK(di.ctor && di.ctor->operands.size() == 3);
            CHECK(di.mnemonic.find("addi") != std::string::npos);
            // Emitted p-code: [COPY tmp=imm (MULTIEQUAL inline),
            //                    INT_ADD dst = src + imm]
            CHECK(di.ops.size() == 2);
            if (di.ops.size() == 2) {
                CHECK(di.ops[0].opcode == 1);    // COPY
                CHECK(di.ops[0].out.spaceUnique == 0x2000);
                CHECK(di.ops[1].opcode == 19);   // INT_ADD
                CHECK(di.ops[1].hasOutput);
                CHECK(di.ops[1].out.spaceUnique == 2);
                CHECK(di.ops[1].out.offset == 0x10);
                CHECK(di.ops[1].out.size == 8);
                CHECK(di.ops[1].in.size() == 2);
                CHECK(di.ops[1].in[0].spaceUnique == 2);
                CHECK(di.ops[1].in[0].offset == 0x18);
                CHECK(di.ops[1].in[1].spaceUnique == 0);
                CHECK(di.ops[1].in[1].offset == 0x44);  // byte3 = 68
                CHECK(di.ops[1].in[1].size == 4);
            }
            // Lift to IR.
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x1000, di.length);
            CHECK(lr.ok);
            CHECK(lr.insn.stmts.size() == 2);
            CHECK(lr.insn.term.kind == dc::TermKind::Fall);
            if (lr.insn.stmts.size() == 2) {
                const dc::Stmt& s0 = lr.insn.stmts[0];
                const dc::Stmt& s1 = lr.insn.stmts[1];
                // s0: temp = Imm(68)
                CHECK(s0.dst >= dc::sleigh::kSlaTempRegBase &&
                      s0.dst < dc::sleigh::kSlaTempRegBase + 0x1000);
                CHECK(s0.value && s0.value->kind == dc::Expr::Kind::Imm);
                CHECK(s0.value && s0.value->imm == 0x44);
                // s1: rD-reg = Add(rS-reg, Imm(68))
                CHECK(s1.value && s1.value->kind == dc::Expr::Kind::Bin);
                if (s1.value && s1.value->kind == dc::Expr::Kind::Bin) {
                    CHECK(s1.value->binOp == dc::BinOp::Add);
                    CHECK(s1.value->lhs &&
                          s1.value->lhs->kind == dc::Expr::Kind::Reg);
                    CHECK(s1.value->rhs &&
                          s1.value->rhs->kind == dc::Expr::Kind::Imm &&
                          s1.value->rhs->imm == 0x44);
                    CHECK(s1.dst >= dc::sleigh::kSlaRegIdBase &&
                          s1.dst < dc::sleigh::kSlaRegIdBase + 0x1000);
                    // Register naming: dst/src are the fixture's
                    // varnode_sym registers rD (regs sp2 off 0x10) and
                    // rS (off 0x18). slaArchInfo must carry their names
                    // so regName() prints "rD"/"rS", not tmpN_512.
                    const dc::ArchInfo& ai =
                        dc::sleigh::slaArchInfo(s);
                    CHECK(dc::regName(s1.dst, ai) == "rD");
                    CHECK(s1.value->lhs->kind == dc::Expr::Kind::Reg);
                    if (s1.value->lhs->kind == dc::Expr::Kind::Reg)
                        CHECK(dc::regName(s1.value->lhs->reg, ai) ==
                              "rS");
                }
            }
        }
    }

    // ---- instruction 2: 0x55667788 -> "addx" (INT_SUB) ----
    {
        uint8_t bytes[4] = {0x55, 0x66, 0x77, 0x88};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x2000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.ctor && di.mnemonic.find("addx") !=
                                 std::string::npos);
            CHECK(di.ops.size() == 2);
            if (di.ops.size() == 2) {
                CHECK(di.ops[1].opcode == 20);   // INT_SUB
                CHECK(di.ops[1].in[1].offset == 0x88);  // byte3 = 136
            }
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x2000, di.length);
            CHECK(lr.ok);
            if (lr.insn.stmts.size() == 2 &&
                lr.insn.stmts[1].value &&
                lr.insn.stmts[1].value->kind == dc::Expr::Kind::Bin) {
                CHECK(lr.insn.stmts[1].value->binOp == dc::BinOp::Sub);
            } else {
                CHECK(false);
            }
        } else {
            std::fprintf(stderr, "decode insn2 failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 3: 0xAABBCCDD -> "ld" (dynamic LOAD + ptr add) ----
    {
        uint8_t bytes[4] = {0xAA, 0xBB, 0xCC, 0xDD};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x4000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("ld") != std::string::npos);
            // COPY with a dynamic (pointer) input expands to:
            //   INT_ADD ptr_sum = ptr + 0x20   (V_OFFSET_PLUS)
            //   LOAD    tmp      = [ram](ptr_sum)
            //   COPY    rD       = tmp
            CHECK(di.ops.size() == 3);
            if (di.ops.size() == 3) {
                CHECK(di.ops[0].opcode == 19);   // INT_ADD
                CHECK(di.ops[0].in.size() == 2);
                if (di.ops[0].in.size() == 2) {
                    CHECK(di.ops[0].in[1].spaceUnique == 0);
                    CHECK(di.ops[0].in[1].offset == 0x20);
                }
                CHECK(di.ops[1].opcode == 2);    // LOAD
                CHECK(di.ops[2].opcode == 1);    // COPY
                CHECK(di.ops[2].out.spaceUnique == sla_dec::kRegsSpace);
                CHECK(di.ops[2].out.offset == 0x10);
            }
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x4000, di.length);
            CHECK(lr.ok);
            // 3 assigns: ptr_sum, tmp(load), rD=tmp
            CHECK(lr.insn.stmts.size() == 3);
        } else {
            std::fprintf(stderr, "decode insn3 (ld) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 4: 0x0000000C -> "movi" (table syms) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x0C};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x5000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.ctor && di.ctor->operands.size() == 4);
            // Operand prints: dst->"rD", imm2->"0xbeef" (valuemap
            // SELECTED entry, not raw pattern 12), nm->"rN" (name
            // table string), vl->"rT" (varnode name).
            CHECK(di.mnemonic.find("movi") != std::string::npos);
            CHECK(di.mnemonic.find("0xbeef") != std::string::npos);
            CHECK(di.mnemonic.find("rN") != std::string::npos);
            CHECK(di.mnemonic.find("rT") != std::string::npos);
            if (di.operands.size() == 4) {
                CHECK(di.operands[1].text.find("0xbeef") !=
                      std::string::npos);
                CHECK(di.operands[2].text == "rN");
                CHECK(di.operands[3].text == "rT");
            }
            // Emitted p-code: 3 COPYs. First copies the valuemap-
            // selected constant 0xBEEF (NOT the raw pattern value 12).
            CHECK(di.ops.size() == 3);
            if (di.ops.size() == 3) {
                CHECK(di.ops[0].opcode == 1);
                CHECK(di.ops[0].in.size() == 1);
                if (!di.ops[0].in.empty()) {
                    CHECK(di.ops[0].in[0].spaceUnique == 0);
                    CHECK(di.ops[0].in[0].offset == 0xBEEF);
                }
                // Second copies the name_sym raw pattern value 12.
                CHECK(di.ops[1].in.size() == 1);
                if (!di.ops[1].in.empty()) {
                    CHECK(di.ops[1].in[0].offset == 12);
                }
                // Third copies the varlist-selected varnode rT.
                CHECK(di.ops[2].in.size() == 1);
                if (!di.ops[2].in.empty()) {
                    CHECK(di.ops[2].in[0].spaceUnique == sla_dec::kRegsSpace);
                    CHECK(di.ops[2].in[0].offset == 0x20);
                }
            }
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x5000, di.length);
            CHECK(lr.ok);
            // rD = Imm(0xBEEF); rT = Imm(12); rD = rT-reg
            CHECK(lr.insn.stmts.size() == 3);
            if (lr.insn.stmts.size() == 3) {
                CHECK(lr.insn.stmts[0].value &&
                      lr.insn.stmts[0].value->kind ==
                          dc::Expr::Kind::Imm);
                if (lr.insn.stmts[0].value &&
                    lr.insn.stmts[0].value->kind ==
                        dc::Expr::Kind::Imm)
                    CHECK(lr.insn.stmts[0].value->imm == 0xBEEF);
                CHECK(lr.insn.stmts[1].value &&
                      lr.insn.stmts[1].value->kind ==
                          dc::Expr::Kind::Imm);
                if (lr.insn.stmts[1].value &&
                    lr.insn.stmts[1].value->kind ==
                        dc::Expr::Kind::Imm)
                    CHECK(lr.insn.stmts[1].value->imm == 12);
            }
        } else {
            std::fprintf(stderr, "decode insn4 (movi) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 5: 0x0000000D -> "uop" (CALLOTHER diag) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x0D};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x6000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 9);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x6000, di.length);
            CHECK(!lr.ok);
            bool named = false;
            for (const auto& m : lr.diagnostics)
                if (m.find("myop") != std::string::npos) named = true;
            CHECK(named);
        } else {
            std::fprintf(stderr, "decode insn5 (uop) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 6: 0x0000000E -> "st" (STORE to regs space) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x0E};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x7000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("st") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) {
                CHECK(di.ops[0].opcode == 3);    // STORE
                CHECK(di.ops[0].in.size() == 3);
                if (di.ops[0].in.size() == 3) {
                    // spaceid: const varnode, offset = regs unique (2)
                    CHECK(di.ops[0].in[0].spaceUnique == 0);
                    CHECK(di.ops[0].in[0].offset == sla_dec::kRegsSpace);
                    CHECK(di.ops[0].in[0].size == 4);
                    // addr: rT regs+0x20 size 8
                    CHECK(di.ops[0].in[1].spaceUnique ==
                          sla_dec::kRegsSpace);
                    CHECK(di.ops[0].in[1].offset == 0x20);
                    // val: rS regs+0x18 size 8
                    CHECK(di.ops[0].in[2].offset == 0x18);
                }
            }
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x7000, di.length);
            CHECK(lr.ok);   // space diagnostic is non-fatal
            CHECK(lr.insn.stmts.size() == 1);
            // The store targets the register space (unique 2): the lift
            // must record a NAMED, non-fatal address-space diagnostic.
            bool named = false;
            for (const auto& m : lr.diagnostics)
                if (m.find("STORE") != std::string::npos &&
                    m.find("regs") != std::string::npos)
                    named = true;
            CHECK(named);
        } else {
            std::fprintf(stderr, "decode insn6 (st) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 3 lift: ram-space LOAD stays silent ----
    {
        uint8_t bytes[4] = {0xAA, 0xBB, 0xCC, 0xDD};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x4000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            auto lr = dc::sleigh::liftSlaPcode(s, d.value, 0x4000,
                                             d.value.length);
            CHECK(lr.ok);
            for (const auto& m : lr.diagnostics)
                CHECK(m.find("address space") == std::string::npos);
        }
    }

    // ---- instruction 7: 0x0000000F -> "cast" (CAST=64) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x0F};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x8000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("cast") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 64);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x8000, di.length);
            CHECK(lr.ok);
            // rD(4B) = Extract(rS, 0, 32): input (8B) wider than the
            // 4-byte output varnode -> truncate.
            CHECK(lr.insn.stmts.size() == 1);
            if (lr.insn.stmts.size() == 1 &&
                lr.insn.stmts[0].value &&
                lr.insn.stmts[0].value->kind == dc::Expr::Kind::Extract) {
                const auto& e = *lr.insn.stmts[0].value;
                CHECK(e.loBit == 0);
                CHECK(e.bits == 32);
                CHECK(e.lhs && e.lhs->kind == dc::Expr::Kind::Reg);
                // Size-mismatch naming: the output varnode is rD's
                // (space,offset) at size 4 while varnode_sym rD declares
                // size 8 — the size-agnostic (space,offset) fallback
                // must still name it "rD" (and "rS" for the source).
                const dc::ArchInfo& ai =
                    dc::sleigh::slaArchInfo(s);
                CHECK(dc::regName(lr.insn.stmts[0].dst, ai) == "rD");
                if (e.lhs->kind == dc::Expr::Kind::Reg)
                    CHECK(dc::regName(e.lhs->reg, ai) == "rS");
            } else {
                CHECK(false);
            }
        } else {
            std::fprintf(stderr, "decode insn7 (cast) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 8: 0x00000010 -> "ins" (INSERT=70) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x10};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x9000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("ins") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) {
                CHECK(di.ops[0].opcode == 70);
                CHECK(di.ops[0].in.size() == 4);
            }
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x9000, di.length);
            CHECK(lr.ok);
            // rD = Concat( Concat( Extract(rS,16,48),
            //                       Extract(0xFF,0,12) ),
            //                  Extract(rS,0,4) )
            CHECK(lr.insn.stmts.size() == 1);
            const dc::Expr* e =
                lr.insn.stmts.empty() ? nullptr
                                      : lr.insn.stmts[0].value.get();
            CHECK(e && e->kind == dc::Expr::Kind::Concat);
            if (e && e->kind == dc::Expr::Kind::Concat) {
                CHECK(e->concatHiBits == 60);
                CHECK(e->concatLoBits == 4);
                CHECK(e->rhs && e->rhs->kind == dc::Expr::Kind::Extract);
                if (e->rhs && e->rhs->kind == dc::Expr::Kind::Extract) {
                    CHECK(e->rhs->loBit == 0);
                    CHECK(e->rhs->bits == 4);
                }
                CHECK(e->lhs && e->lhs->kind == dc::Expr::Kind::Concat);
                if (e->lhs && e->lhs->kind == dc::Expr::Kind::Concat) {
                    CHECK(e->lhs->concatHiBits == 48);
                    CHECK(e->lhs->concatLoBits == 12);
                    CHECK(e->lhs->lhs &&
                          e->lhs->lhs->kind == dc::Expr::Kind::Extract);
                    if (e->lhs->lhs &&
                        e->lhs->lhs->kind == dc::Expr::Kind::Extract) {
                        CHECK(e->lhs->lhs->loBit == 16);
                        CHECK(e->lhs->lhs->bits == 48);
                    }
                    // Width-carrying extraction of an immediate folds to
                    // the immediate at construction; the explicit Concat
                    // lane widths above are what preserve the 12-bit field
                    // layout after that fold.
                    CHECK(e->lhs->rhs &&
                          (e->lhs->rhs->kind == dc::Expr::Kind::Extract ||
                           e->lhs->rhs->kind == dc::Expr::Kind::Imm));
                    if (e->lhs->rhs &&
                        e->lhs->rhs->kind == dc::Expr::Kind::Extract) {
                        CHECK(e->lhs->rhs->bits == 12);
                        CHECK(e->lhs->rhs->lhs &&
                              e->lhs->rhs->lhs->kind ==
                                  dc::Expr::Kind::Imm);
                        if (e->lhs->rhs->lhs &&
                            e->lhs->rhs->lhs->kind ==
                                dc::Expr::Kind::Imm)
                            CHECK(e->lhs->rhs->lhs->imm == 0xFF);
                    } else if (e->lhs->rhs &&
                               e->lhs->rhs->kind == dc::Expr::Kind::Imm) {
                        CHECK(e->lhs->rhs->imm == 0xFF);
                    }
                }
            }
        } else {
            std::fprintf(stderr, "decode insn8 (ins) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 9: 0x00000011 -> "zpull" (ZPULL=71) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x11};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0xA000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("zpull") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 71);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0xA000, di.length);
            CHECK(lr.ok);
            // rD = ZeroExt( Extract(rS,4,12), 64 )
            CHECK(lr.insn.stmts.size() == 1);
            const dc::Expr* e =
                lr.insn.stmts.empty() ? nullptr
                                      : lr.insn.stmts[0].value.get();
            CHECK(e && e->kind == dc::Expr::Kind::ZeroExt);
            if (e && e->kind == dc::Expr::Kind::ZeroExt) {
                CHECK(e->bits == 64);
                CHECK(e->lhs && e->lhs->kind == dc::Expr::Kind::Extract);
                if (e->lhs && e->lhs->kind == dc::Expr::Kind::Extract) {
                    CHECK(e->lhs->loBit == 4);
                    CHECK(e->lhs->bits == 12);
                }
            }
        } else {
            std::fprintf(stderr, "decode insn9 (zpull) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 10: 0x00000012 -> "spull" (SPULL=74) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x12};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0xB000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("spull") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 74);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0xB000, di.length);
            CHECK(lr.ok);
            // rD = SignExt( Extract(rS,4,12), 64 )
            CHECK(lr.insn.stmts.size() == 1);
            const dc::Expr* e =
                lr.insn.stmts.empty() ? nullptr
                                      : lr.insn.stmts[0].value.get();
            CHECK(e && e->kind == dc::Expr::Kind::SignExt);
            if (e && e->kind == dc::Expr::Kind::SignExt) {
                CHECK(e->bits == 64);
            }
        } else {
            std::fprintf(stderr, "decode insn10 (spull) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 11: 0x00000013 -> "seg" (SEGMENTOP=67) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x13};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0xC000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("seg") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 67);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0xC000, di.length);
            CHECK(lr.ok);   // segment drop is a non-fatal diagnostic
            CHECK(lr.insn.stmts.size() == 1);
            // rD = rS (the offset pointer operand).
            if (lr.insn.stmts.size() == 1 &&
                lr.insn.stmts[0].value &&
                lr.insn.stmts[0].value->kind == dc::Expr::Kind::Reg) {
                CHECK(lr.insn.stmts[0].value->reg >=
                      dc::sleigh::kSlaRegIdBase);
            } else {
                CHECK(false);
            }
            bool named = false;
            for (const auto& m : lr.diagnostics)
                if (m.find("SEGMENTOP") != std::string::npos) named = true;
            CHECK(named);
        } else {
            std::fprintf(stderr, "decode insn11 (seg) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 12: 0x00000014 -> "fround" (FLOAT_ROUND=59) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x14};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0xD000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("fround") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 59);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0xD000, di.length);
            CHECK(!lr.ok);   // no IR rounding op — honest failure
            bool named = false;
            for (const auto& m : lr.diagnostics)
                if (m.find("FLOAT_ROUND") != std::string::npos)
                    named = true;
            CHECK(named);
        } else {
            std::fprintf(stderr, "decode insn12 (fround) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 13: 0x00000015 -> "cpool" (CPOOLREF=68) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x15};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0xE000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 68);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0xE000, di.length);
            CHECK(!lr.ok);
            bool named = false;
            for (const auto& m : lr.diagnostics)
                if (m.find("CPOOLREF") != std::string::npos &&
                    m.find("constant-pool") != std::string::npos)
                    named = true;
            CHECK(named);
        } else {
            std::fprintf(stderr, "decode insn13 (cpool) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 14: 0x00000016 -> "newop" (NEW=69) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x16};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0xF000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 69);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0xF000, di.length);
            CHECK(!lr.ok);
            bool named = false;
            for (const auto& m : lr.diagnostics)
                if (m.find("NEW") != std::string::npos &&
                    m.find("allocation") != std::string::npos)
                    named = true;
            CHECK(named);
        } else {
            std::fprintf(stderr, "decode insn14 (newop) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- instruction 15: 0x00000017 -> "castw" (CAST=64, widen) ----
    {
        uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x17};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x10000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(d.ok);
        if (d.ok) {
            const auto& di = d.value;
            CHECK(di.mnemonic.find("castw") != std::string::npos);
            CHECK(di.ops.size() == 1);
            if (!di.ops.empty()) CHECK(di.ops[0].opcode == 64);
            auto lr = dc::sleigh::liftSlaPcode(s, di, 0x10000,
                                               di.length);
            CHECK(lr.ok);
            // rD(8B) = ZeroExt(rS-as-4B, 64): narrow->wide CAST.
            CHECK(lr.insn.stmts.size() == 1);
            const dc::Expr* e =
                lr.insn.stmts.empty() ? nullptr
                                      : lr.insn.stmts[0].value.get();
            CHECK(e && e->kind == dc::Expr::Kind::ZeroExt);
            if (e && e->kind == dc::Expr::Kind::ZeroExt) {
                CHECK(e->bits == 64);
                CHECK(e->lhs && e->lhs->kind == dc::Expr::Kind::Reg);
            }
        } else {
            std::fprintf(stderr, "decode insn15 (castw) failed: %s\n",
                         d.error.c_str());
        }
    }

    // ---- non-matching bytes fail to resolve ----
    {
        uint8_t bytes[4] = {0xde, 0xad, 0xbe, 0xef};
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, 4);
        in.pc = 0x3000;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        CHECK(!d.ok);
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// .pspec / .ldefs (v8): processor_spec and language_definitions XML.
// ---------------------------------------------------------------------------

const char* kTestPspec = R"XML(<?xml version="1.0" encoding="UTF-8"?>
<processor_spec>
  <programcounter register="PC"/>
  <data_space space="ram" ptr_wordsize="2"/>
  <register_data>
    <register name="A"/>
    <register name="X" alias="INDEX"/>
    <register name="SP" rename="STACKPTR" group="internal"/>
    <register name="TMP" hidden="true" volatile="true"
              vector_lane_sizes="1,2,4"/>
  </register_data>
  <context_data>
    <context item1="x" item2="y"/>
  </context_data>
  <default_symbols>
    <symbol name="NMI" address="FFFA" entry="true" type="code_ptr"/>
    <symbol name="RES" address="FFFC" entry="true" type="code_ptr"
            description="reset vector"/>
    <symbol name="DATA" address="0200"/>
  </default_symbols>
  <default_memory_blocks>
    <memory_block name="ZERO_PAGE" start_address="0x0000" length="0x0100"
                  initialized="false"/>
    <memory_block name="STACK" start_address="0x0100" length="0x0100"
                  initialized="true" mode="ram" overlay="true"
                  byte_mapped_address="ram:0100/1:2"/>
  </default_memory_blocks>
  <inferptrbounds>
    <range space="ram" range="0x0000:0xffff"/>
  </inferptrbounds>
  <jumpassist>
    <register_jumpassist register="PC"/>
  </jumpassist>
</processor_spec>
)XML";

void testPspecParse() {
    auto r = dc::sleigh::parseSleighPspec(kTestPspec);
    if (!r.ok) {
        std::fprintf(stderr, "pspec parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& p = r.value;
    CHECK(p.hasProgramCounter);
    CHECK(p.programCounter == "PC");
    CHECK(p.hasDataSpace);
    CHECK(p.dataSpace == "ram");
    CHECK(p.dataSpacePtrWordsize == 2);
    CHECK(p.registers.size() == 4);
    CHECK(p.registers[0].name == "A");
    CHECK(p.registers[0].rename.empty());
    CHECK(p.registers[1].alias == "INDEX");
    CHECK(p.registers[2].rename == "STACKPTR");
    CHECK(p.registers[2].group == "internal");
    CHECK(p.registers[3].hidden);
    CHECK(p.registers[3].isVolatile);
    CHECK(p.registers[3].vectorLaneSizes == "1,2,4");
    CHECK(p.defaultSymbols.size() == 3);
    CHECK(p.defaultSymbols[0].name == "NMI");
    CHECK(p.defaultSymbols[0].address == "FFFA");   // raw string kept
    CHECK(p.defaultSymbols[0].entry);
    CHECK(p.defaultSymbols[0].type == "code_ptr");
    CHECK(p.defaultSymbols[1].description == "reset vector");
    CHECK(!p.defaultSymbols[2].entry);
    CHECK(p.memoryBlocks.size() == 2);
    CHECK(p.memoryBlocks[0].name == "ZERO_PAGE");
    CHECK(p.memoryBlocks[0].startAddress == "0x0000");
    CHECK(p.memoryBlocks[0].length == "0x0100");
    CHECK(p.memoryBlocks[0].hasInitialized);
    CHECK(!p.memoryBlocks[0].initialized);
    CHECK(!p.memoryBlocks[0].overlay);
    CHECK(p.memoryBlocks[1].initialized);
    CHECK(p.memoryBlocks[1].mode == "ram");
    CHECK(p.memoryBlocks[1].overlay);
    CHECK(p.memoryBlocks[1].byteMappedAddress == "ram:0100/1:2");
}

void testPspecEmptyAndMinimal() {
    auto e = dc::sleigh::parseSleighPspec("<processor_spec/>");
    CHECK(e.ok);
    if (e.ok) {
        CHECK(!e.value.hasProgramCounter);
        CHECK(e.value.registers.empty());
        CHECK(e.value.defaultSymbols.empty());
        CHECK(e.value.memoryBlocks.empty());
    }
    // Whitespace/comments/prolog tolerated.
    auto m = dc::sleigh::parseSleighPspec(
        "<?xml version=\"1.0\"?>\n<!-- c -->\n<processor_spec>\n"
        "  <programcounter register=\"PC\"/>\n"
        "</processor_spec>\n");
    CHECK(m.ok);
    if (m.ok) CHECK(m.value.programCounter == "PC");
}

void testPspecRejections() {
    const char* bad[] = {
        "",                                       // empty
        "define endian = little;",                // not XML
        "<processor_spec>",                       // unterminated root
        "<notprocessor_spec></notprocessor_spec>",// wrong root
        "<processor_spec><a></b></processor_spec>",// mismatched close
        "<processor_spec>stray</processor_spec>", // non-ws text in root
        "<processor_spec><register_data><register",// unterminated
        "trailing <processor_spec/>",             // text before root
    };
    for (const char* b : bad) {
        auto r = dc::sleigh::parseSleighPspec(b);
        if (r.ok) {
            std::fprintf(stderr, "%s:%d: expected pspec failure for '%s'\n",
                         __FILE__, __LINE__, b);
            ++failures;
        }
    }
}

// .ldefs fixture: two languages sharing one pspec, one .slaspec source
// present, one .sla-binary-only, distinct compilers.
const char* kTestLdefs = R"XML(<?xml version="1.0" encoding="UTF-8"?>
<language_definitions>
  <language processor="TestCPU"
            endian="little"
            size="32"
            variant="default"
            version="1.0"
            slafile="testcpu.sla"
            processorspec="testcpu.pspec"
            manualindexfile="manuals/testcpu.idx"
            id="TestCPU:LE:32:default">
    <description>Test CPU default variant</description>
    <compiler name="default" spec="testcpu.cspec" id="default"/>
    <external_name tool="IDA-PRO" name="testcpu"/>
  </language>
  <language processor="TestCPU"
            endian="big"
            size="32"
            variant="bigend"
            version="1.0"
            slafile="testcpu_be.sla"
            processorspec="testcpu.pspec"
            id="TestCPU:BE:32:bigend">
    <description>Test CPU big-endian</description>
    <compiler name="default" spec="testcpu_be.cspec" id="default"/>
  </language>
</language_definitions>
)XML";

void testLdefsParseAndResolve() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() /
                   ("dc_sleigh_ldefs_" + std::to_string(
                       static_cast<unsigned long long>(
                           std::chrono::steady_clock::now()
                               .time_since_epoch().count())));
    fs::create_directories(dir);
    // Language 1: .slaspec source present next to testcpu.sla ->
    // specFile() must prefer it. Also write the cspec/pspec refs so
    // resolution produces real paths (existence of cspec/pspec is not
    // required by the parser).
    {
        std::ofstream f(dir / "testcpu.slaspec");
        f << "define endian = little\n";
        std::ofstream g(dir / "testcpu.cspec");
        g << "<compiler_spec/>";
        std::ofstream h(dir / "testcpu.pspec");
        h << "<processor_spec/>";
    }
    // Language 2: NO testcpu_be.slaspec -> specFile() falls back to the
    // .sla path itself.
    {
        std::ofstream f(dir / "testcpu_be.sla", std::ios::binary);
        f << "sla\x01";
        std::ofstream g(dir / "testcpu_be.cspec");
        g << "<compiler_spec/>";
    }
    {
        std::ofstream f(dir / "cpu.ldefs");
        f << kTestLdefs;
    }

    auto r = dc::sleigh::parseSleighLdefsFile(
        (dir / "cpu.ldefs").generic_string());
    if (!r.ok) {
        std::fprintf(stderr, "ldefs parse: %s\n", r.error.c_str());
        CHECK(false);
        fs::remove_all(dir);
        return;
    }
    CHECK(r.value.dir == dir.generic_string());
    CHECK(r.value.languages.size() == 2);
    const auto& l0 = r.value.languages[0];
    CHECK(l0.processor == "TestCPU");
    CHECK(l0.endian == "little");
    CHECK(l0.addrBits == 32);
    CHECK(l0.variant == "default");
    CHECK(l0.version == "1.0");
    CHECK(l0.id == "TestCPU:LE:32:default");
    CHECK(l0.description == "Test CPU default variant");
    CHECK(l0.slafile == (dir / "testcpu.sla").generic_string());
    CHECK(l0.processorspec == (dir / "testcpu.pspec").generic_string());
    // manualindexfile (v10): recorded resolved; never consumed.
    CHECK(l0.manualIndexFile ==
          (dir / "manuals" / "testcpu.idx").generic_string());
    // .slaspec sibling exists -> preferred.
    CHECK(l0.slaspecPath == (dir / "testcpu.slaspec").generic_string());
    CHECK(l0.specFile() == l0.slaspecPath);
    CHECK(!l0.specIsSlaBinary());
    CHECK(l0.compilers.size() == 1);
    CHECK(l0.compilers[0].name == "default");
    CHECK(l0.compilers[0].spec == (dir / "testcpu.cspec").generic_string());
    CHECK(l0.compilers[0].id == "default");

    const auto& l1 = r.value.languages[1];
    CHECK(l1.endian == "big");
    CHECK(l1.variant == "bigend");
    CHECK(l1.id == "TestCPU:BE:32:bigend");
    CHECK(l1.description == "Test CPU big-endian");
    // No .slaspec sibling -> specFile() is the .sla binary itself.
    CHECK(l1.slaspecPath.empty());
    CHECK(l1.specFile() == (dir / "testcpu_be.sla").generic_string());
    CHECK(l1.specIsSlaBinary());
    CHECK(l1.compilers[0].spec ==
          (dir / "testcpu_be.cspec").generic_string());
    CHECK(l1.manualIndexFile.empty());   // attr absent -> empty

    // Selection: empty variant prefers "default".
    CHECK(dc::sleigh::selectSleighLanguage(r.value, "") == &l0);
    // Exact variant match (the --sleigh-variant CLI path).
    CHECK(dc::sleigh::selectSleighLanguage(r.value, "default") == &l0);
    CHECK(dc::sleigh::selectSleighLanguage(r.value, "bigend") == &l1);
    // Matching is on the variant attribute only — a full language id
    // is not a variant.
    CHECK(dc::sleigh::selectSleighLanguage(r.value,
                                           "TestCPU:BE:32:bigend") ==
          nullptr);
    // No match -> nullptr.
    CHECK(dc::sleigh::selectSleighLanguage(r.value, "nope") == nullptr);

    fs::remove_all(dir);
}

void testLdefsRejections() {
    const char* bad[] = {
        "",
        "<language_definitions>",
        "<wrong_root/>",
        "<language_definitions><language></bad></language_definitions>",
        "<language_definitions>text<language/></language_definitions>",
    };
    for (const char* b : bad) {
        auto r = dc::sleigh::parseSleighLdefs(b, "");
        if (r.ok) {
            std::fprintf(stderr,
                         "%s:%d: expected ldefs failure for '%s'\n",
                         __FILE__, __LINE__, b);
            ++failures;
        }
    }
    // Empty root is valid: zero languages.
    auto e = dc::sleigh::parseSleighLdefs("<language_definitions/>", "");
    CHECK(e.ok);
    if (e.ok) {
        CHECK(e.value.languages.empty());
        CHECK(dc::sleigh::selectSleighLanguage(e.value, "") == nullptr);
    }
    // Self-closing <language/> with no children is valid too.
    auto s = dc::sleigh::parseSleighLdefs(
        "<language_definitions><language processor=\"P\" "
        "endian=\"little\" size=\"8\" slafile=\"p.sla\"/></language_definitions>",
        "");
    CHECK(s.ok);
    if (s.ok) {
        CHECK(s.value.languages.size() == 1);
        CHECK(s.value.languages[0].processor == "P");
        CHECK(s.value.languages[0].addrBits == 8);
        CHECK(s.value.languages[0].slafile == "p.sla");
    }
}

// End-to-end: an .ldefs whose selected language resolves to a real
// .slaspec parses through the normal spec pipeline.
void testLdefsEndToEnd() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() /
                   ("dc_sleigh_ldefs_e2e_" + std::to_string(
                       static_cast<unsigned long long>(
                           std::chrono::steady_clock::now()
                               .time_since_epoch().count())));
    fs::create_directories(dir);
    {
        std::ofstream f(dir / "mini.slaspec");
        f << makeSpec("little");
    }
    {
        std::ofstream f(dir / "mini.ldefs");
        f << R"XML(<?xml version="1.0"?>
<language_definitions>
  <language processor="Mini" endian="little" size="32"
            variant="default" slafile="mini.sla"
            processorspec="mini.pspec" id="Mini:LE:32:default">
    <description>mini</description>
  </language>
</language_definitions>
)XML";
    }
    auto lr = dc::sleigh::parseSleighLdefsFile(
        (dir / "mini.ldefs").generic_string());
    CHECK(lr.ok);
    if (lr.ok) {
        const auto* lang =
            dc::sleigh::selectSleighLanguage(lr.value, "");
        CHECK(lang != nullptr);
        if (lang) {
            CHECK(lang->specFile() ==
                  (dir / "mini.slaspec").generic_string());
            auto sr = dc::sleigh::parseSleighSpecFile(lang->specFile());
            CHECK(sr.ok);
            if (sr.ok) CHECK(sr.value.patterns.size() == 4);
        }
    }
    fs::remove_all(dir);
}

// ---------------------------------------------------------------------------
// .opinion (v11): loader->language/compiler-spec constraint tables.
// Fixture modeled on the real Ghidra 12.0.4 corpus (x86/ARM/MIPS/Dalvik
// patterns): 3-level <constraint> nesting, comma-list primary, "0b"
// bit-pattern secondary, compilerSpecID inheritance + leaf override.
// ---------------------------------------------------------------------------

const char* kTestOpinion = R"XML(<?xml version="1.0" encoding="UTF-8"?>
<opinions>
  <!-- loader group with group-level compilerSpecID + nested
       compilerSpecID subgroup (x86 PE shape) -->
  <constraint loader="Portable Executable (PE)" compilerSpecID="windows">
    <constraint compilerSpecID="clangwindows">
      <constraint primary="332" secondary="clang" processor="x86"
                 endian="little" size="32"/>
    </constraint>
    <constraint primary="34404" processor="x86" endian="little"
               size="64" variant="default"/>
  </constraint>
  <!-- ELF group: comma-list primary, bit-pattern secondary,
       leaf-level compilerSpecID override -->
  <constraint loader="Executable and Linking Format (ELF)"
              compilerSpecID="gcc">
    <constraint primary="8,10" processor="MIPS" size="32"
               variant="default"
               secondary="0b 00.. ..00 .... .... 00.1 0.0. 0000 ...."/>
    <constraint primary="243" processor="RISCV" endian="little"
               size="64" variant="default"/>
    <constraint primary="999" processor="MIPS" size="32"
               compilerSpecID="eabi"/>
  </constraint>
  <!-- negative numeric primary (COFF machine type shape) -->
  <constraint loader="Common Object File Format (COFF)"
              compilerSpecID="gcc">
    <constraint primary="-31132" processor="x86" endian="little"
               size="64" variant="default"/>
  </constraint>
  <!-- string secondary keys (Dalvik API-level shape): generic rule
       first, version-specific rules after — mirrors the real file -->
  <constraint loader="Android APK" compilerSpecID="default">
    <constraint primary="1" processor="Dalvik" endian="little"
               size="32"/>
    <constraint primary="1" secondary="K" processor="Dalvik"
               endian="little" size="32" variant="DEX KitKat"/>
    <constraint primary="1" secondary="S" processor="Dalvik"
               endian="little" size="32" variant="DEX Android12"/>
  </constraint>
</opinions>
)XML";

void testOpinionParse() {
    auto r = dc::sleigh::parseSleighOpinion(kTestOpinion);
    if (!r.ok) {
        std::fprintf(stderr, "opinion parse: %s\n", r.error.c_str());
        CHECK(false);
        return;
    }
    const auto& op = r.value;
    CHECK(op.rules.size() == 9);
    // Leaf inside the nested compilerSpecID subgroup inherits the
    // INNERMOST group id.
    const auto& r0 = op.rules[0];
    CHECK(r0.loader == "Portable Executable (PE)");
    CHECK(r0.compilerSpecID == "clangwindows");
    CHECK(r0.primary == "332");
    CHECK(r0.hasSecondary);
    CHECK(r0.secondary == "clang");
    CHECK(r0.processor == "x86");
    CHECK(r0.endian == "little");
    CHECK(r0.size == 32);
    CHECK(r0.variant.empty());
    // Direct child of the loader group inherits the LOADER group's id.
    const auto& r1 = op.rules[1];
    CHECK(r1.compilerSpecID == "windows");
    CHECK(r1.primary == "34404");
    CHECK(!r1.hasSecondary);
    CHECK(r1.size == 64);
    CHECK(r1.variant == "default");
    // ELF rules: comma-list primary kept raw; bit-pattern secondary
    // kept raw; group id inherited.
    const auto& r2 = op.rules[2];
    CHECK(r2.loader == "Executable and Linking Format (ELF)");
    CHECK(r2.compilerSpecID == "gcc");
    CHECK(r2.primary == "8,10");
    CHECK(r2.hasSecondary);
    CHECK(r2.secondary.find("0b") == 0);
    CHECK(r2.variant == "default");
    const auto& r3 = op.rules[3];
    CHECK(r3.primary == "243");
    CHECK(r3.processor == "RISCV");
    CHECK(r3.size == 64);
    // Leaf-level compilerSpecID overrides the group id.
    const auto& r4 = op.rules[4];
    CHECK(r4.compilerSpecID == "eabi");
    CHECK(r4.primary == "999");
    // Negative numeric primary kept raw.
    const auto& r5 = op.rules[5];
    CHECK(r5.primary == "-31132");
    CHECK(r5.size == 64);
    // String secondaries + variants (Dalvik shape): generic rule,
    // then version-specific rules.
    CHECK(!op.rules[6].hasSecondary);
    CHECK(op.rules[6].variant.empty());
    CHECK(op.rules[7].variant == "DEX KitKat");
    CHECK(op.rules[8].variant == "DEX Android12");
}

void testOpinionEmptyAndMinimal() {
    auto e = dc::sleigh::parseSleighOpinion("<opinions/>");
    CHECK(e.ok);
    if (e.ok) CHECK(e.value.rules.empty());
    // Whitespace/comments/prolog tolerated.
    auto m = dc::sleigh::parseSleighOpinion(
        "<?xml version=\"1.0\"?>\n<!-- c -->\n<opinions>\n"
        "  <constraint loader=\"L\">\n"
        "    <constraint primary=\"1\" processor=\"P\"/>\n"
        "  </constraint>\n"
        "</opinions>\n");
    CHECK(m.ok);
    if (m.ok) {
        CHECK(m.value.rules.size() == 1);
        CHECK(m.value.rules[0].loader == "L");
        CHECK(m.value.rules[0].compilerSpecID.empty());
        CHECK(m.value.rules[0].primary == "1");
    }
}

void testOpinionRejections() {
    const char* bad[] = {
        "",
        "not xml at all",
        "<opinions>",
        "<notopinions></notopinions>",
        "<opinions><constraint></bad></constraint></opinions>",
        "<opinions>stray</opinions>",
        "trailing <opinions/>",
        "<opinions><constraint loader=\"L\"><constraint",
    };
    for (const char* b : bad) {
        auto r = dc::sleigh::parseSleighOpinion(b);
        if (r.ok) {
            std::fprintf(stderr, "%s:%d: expected opinion failure "
                                 "for '%s'\n",
                         __FILE__, __LINE__, b);
            ++failures;
        }
    }
}

void testOpinionMatch() {
    auto r = dc::sleigh::parseSleighOpinion(kTestOpinion);
    CHECK(r.ok);
    if (!r.ok) return;
    const auto& op = r.value;
    using dc::sleigh::matchSleighOpinion;

    // Exact loader + primary hit; compilerSpecID resolved through the
    // group chain.
    const auto* m = matchSleighOpinion(op, "Portable Executable (PE)",
                                       "34404");
    CHECK(m != nullptr);
    if (m) {
        CHECK(m->compilerSpecID == "windows");
        CHECK(m->variant == "default");
        CHECK(m->processor == "x86");
        CHECK(m->size == 64);
    }
    // String secondary required: rule[0] has secondary="clang", so a
    // bare primary="332" must NOT match it (and no other PE rule has
    // primary 332) -> nullptr.
    CHECK(matchSleighOpinion(op, "Portable Executable (PE)", "332") ==
          nullptr);
    m = matchSleighOpinion(op, "Portable Executable (PE)", "332",
                           "clang");
    CHECK(m != nullptr);
    if (m) CHECK(m->compilerSpecID == "clangwindows");
    // Comma-list primary: "8,10" matches either member. The bit
    // pattern '0b 00.. ..00 .... .... 00.1 0.0. 0000 ....' has a
    // single '1' at bit position 19 (of 32) — build the key
    // deterministically.
    {
        std::string bits(32, '0');
        bits[19] = '1';
        m = matchSleighOpinion(
            op, "Executable and Linking Format (ELF)", "10",
            "0b" + bits);
    }
    CHECK(m != nullptr);
    if (m) {
        CHECK(m->compilerSpecID == "gcc");
        CHECK(m->variant == "default");
        CHECK(m->processor == "MIPS");
    }
    // Same primary, secondary that violates the bit pattern -> the
    // MIPS rule is skipped; rule[4] (primary 999) doesn't match either.
    CHECK(matchSleighOpinion(op, "Executable and Linking Format (ELF)",
                             "8", "0b00000000000000000000000000000000") ==
          nullptr);
    // Rule without secondary matches ANY secondary (or none).
    m = matchSleighOpinion(op, "Executable and Linking Format (ELF)",
                           "243", "anything");
    CHECK(m != nullptr);
    if (m) CHECK(m->processor == "RISCV");
    // Leaf-level compilerSpecID override.
    m = matchSleighOpinion(op, "Executable and Linking Format (ELF)",
                           "999");
    CHECK(m != nullptr);
    if (m) CHECK(m->compilerSpecID == "eabi");
    // Negative numeric primary.
    m = matchSleighOpinion(op, "Common Object File Format (COFF)",
                           "-31132");
    CHECK(m != nullptr);
    if (m) CHECK(m->variant == "default");
    // String secondary keys: a secondary-CONSTRAINED rule beats the
    // earlier generic rule (specificity over document order).
    m = matchSleighOpinion(op, "Android APK", "1", "S");
    CHECK(m != nullptr);
    if (m) CHECK(m->variant == "DEX Android12");
    m = matchSleighOpinion(op, "Android APK", "1", "K");
    CHECK(m != nullptr);
    if (m) CHECK(m->variant == "DEX KitKat");
    // No secondary supplied -> the generic rule matches.
    m = matchSleighOpinion(op, "Android APK", "1");
    CHECK(m != nullptr);
    if (m) CHECK(m->variant.empty());
    // Unknown secondary -> falls back to the generic rule.
    m = matchSleighOpinion(op, "Android APK", "1", "L");
    CHECK(m != nullptr);
    if (m) CHECK(m->variant.empty());
    // Unknown loader / primary -> nullptr.
    CHECK(matchSleighOpinion(op, "No Such Loader", "1") == nullptr);
    CHECK(matchSleighOpinion(op, "Android APK", "2") == nullptr);
}

// Opinion compilerSpecID resolves against the .ldefs <compiler id>
// table — the documented dependency between the two file kinds.
void testOpinionCompilerLink() {
    auto lr = dc::sleigh::parseSleighLdefs(kTestLdefs, "");
    CHECK(lr.ok);
    if (!lr.ok || lr.value.languages.empty()) return;
    const auto& lang = lr.value.languages[0];
    CHECK(dc::sleigh::findSleighLdefCompiler(lang, "default") !=
          nullptr);
    CHECK(dc::sleigh::findSleighLdefCompiler(lang, "gcc") == nullptr);
    CHECK(dc::sleigh::findSleighLdefCompiler(lang, "") == nullptr);

    // Full-attribute selection (the .opinion output tuple): the two
    // fixture languages share processor+size but differ in endian and
    // variant — variant alone cannot pick between same-variant
    // languages, the full tuple can.
    using dc::sleigh::selectSleighLanguageFull;
    CHECK(selectSleighLanguageFull(lr.value, "TestCPU", "little", 32,
                                   "default") == &lang);
    CHECK(selectSleighLanguageFull(lr.value, "TestCPU", "big", 32,
                                   "bigend") ==
          &lr.value.languages[1]);
    // Wildcards: empty processor/endian/variant + size 0 match the
    // first "default"-preferring candidate.
    CHECK(selectSleighLanguageFull(lr.value, "", "", 0, "") == &lang);
    // Contradictory attrs -> nullptr.
    CHECK(selectSleighLanguageFull(lr.value, "TestCPU", "little", 64,
                                   "") == nullptr);
    CHECK(selectSleighLanguageFull(lr.value, "TestCPU", "little", 32,
                                   "bigend") == nullptr);
}

// .opinion auto-discovery (v12): sleighLoaderKeysFromImage container
// sniffing + matchSleighOpinionForLdefs directory scan feeding
// selectSleighLanguageFull / findSleighLdefCompiler.
void testOpinionLoaderKeys() {
    using dc::sleigh::sleighLoaderKeysFromImage;
    auto bytes = [](std::initializer_list<int> v) {
        std::vector<uint8_t> b(v.begin(), v.end());
        return b;
    };
    auto put16 = [](std::vector<uint8_t>& b, size_t off, uint16_t v,
                    bool be) {
        if (be) {
            b[off] = uint8_t(v >> 8);
            b[off + 1] = uint8_t(v);
        } else {
            b[off] = uint8_t(v);
            b[off + 1] = uint8_t(v >> 8);
        }
    };
    auto put32 = [](std::vector<uint8_t>& b, size_t off, uint32_t v,
                    bool be) {
        for (int i = 0; i < 4; ++i) {
            const int shift = be ? (24 - 8 * i) : (8 * i);
            b[off + i] = uint8_t(v >> shift);
        }
    };

    // ---- ELF64 little-endian: e_machine=62 (x86-64), e_flags=EF_ARM_
    // style bit23 set -> secondary is a "0b"+32-char string.
    {
        std::vector<uint8_t> h(64, 0);
        h[0] = 0x7f; h[1] = 'E'; h[2] = 'L'; h[3] = 'F';
        h[4] = 2; h[5] = 1;                    // ELFCLASS64, little
        put16(h, 18, 62, false);              // e_machine EM_X86_64
        put32(h, 48, 0x00800000, false);      // e_flags (bit23)
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.loader == "Executable and Linking Format (ELF)");
        CHECK(k.primary == "62");
        CHECK(k.secondary.size() == 34);
        CHECK(k.secondary.compare(0, 2, "0b") == 0);
        // bit23 -> bit-string index 8 -> byte offset 2+8.
        CHECK(k.secondary[10] == '1');
        CHECK(k.secondary[11] == '0');
    }
    // ---- ELF32 big-endian: e_machine=40 (ARM), e_flags bit23.
    {
        std::vector<uint8_t> h(52, 0);
        h[0] = 0x7f; h[1] = 'E'; h[2] = 'L'; h[3] = 'F';
        h[4] = 1; h[5] = 2;                    // ELFCLASS32, big
        put16(h, 18, 40, true);               // e_machine EM_ARM
        put32(h, 36, 0x00800000, true);       // e_flags @36 (ELF32)
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.primary == "40");
        CHECK(k.secondary[10] == '1');
    }
    // ---- PE32+: MZ -> e_lfanew -> PE\0\0, machine 0x8664.
    {
        std::vector<uint8_t> h(0x100, 0);
        h[0] = 'M'; h[1] = 'Z';
        put32(h, 0x3c, 0x80, false);          // e_lfanew
        h[0x80] = 'P'; h[0x81] = 'E';
        put16(h, 0x84, 0x8664, false);        // COFF machine AMD64
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.loader == "Portable Executable (PE)");
        CHECK(k.primary == "34404");          // 0x8664 decimal
        CHECK(k.secondary.empty());
    }
    // ---- Mach-O 64 thin, little-endian: cputype 0x01000007.
    {
        std::vector<uint8_t> h(16, 0);
        h[0] = 0xcf; h[1] = 0xfa; h[2] = 0xed; h[3] = 0xfe;
        put32(h, 4, 0x01000007, false);       // CPU_TYPE_X86_64
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.loader == "Mac OS X Mach-O");
        CHECK(k.primary == "16777223");
        CHECK(k.secondary.empty());
    }
    // ---- Mach-O fat: two slices, i386 first then arm64 — the
    // ranking must pick arm64 (rank 0) regardless of order.
    {
        std::vector<uint8_t> h(0x220, 0);
        h[0] = 0xca; h[1] = 0xfe; h[2] = 0xba; h[3] = 0xbe;  // FAT_MAGIC
        put32(h, 4, 2, true);                 // nfat_arch (BE)
        // arch[0]: i386 @ offset 0x100
        put32(h, 8, 7, true);
        put32(h, 16, 0x100, true);
        // arch[1]: arm64 @ offset 0x200
        put32(h, 28, 16777228, true);
        put32(h, 36, 0x200, true);
        // slice headers: LE Mach-O magics + cputypes.
        h[0x100] = 0xce; h[0x101] = 0xfa; h[0x102] = 0xed; h[0x103] = 0xfe;
        put32(h, 0x104, 7, false);
        h[0x200] = 0xcf; h[0x201] = 0xfa; h[0x202] = 0xed; h[0x203] = 0xfe;
        put32(h, 0x204, 16777228, false);
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.loader == "Mac OS X Mach-O");
        CHECK(k.primary == "16777228");       // arm64 slice won
    }
    // ---- Mach-O 64 thin ARM: cputype 12 + cpusubtype -> the Ghidra
    // getMagicString "12.<subtype>" primary (ARM.opinion "12.x" keys).
    {
        std::vector<uint8_t> h(32, 0);
        h[0] = 0xcf; h[1] = 0xfa; h[2] = 0xed; h[3] = 0xfe;
        put32(h, 4, 12, false);               // CPU_TYPE_ARM
        put32(h, 8, 9, false);                // CPU_SUBTYPE_ARM_V7
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.primary == "12.9");
        CHECK(k.secondary.empty());
        // cpusubtype 0 -> "12.0" (ARM all).
        put32(h, 8, 0, false);
        CHECK(sleighLoaderKeysFromImage(h).primary == "12.0");
    }
    // ---- Mach-O 64 thin with an LC_SEGMENT_64 whose section table
    // names "go_buildinfo" -> secondary "golang" (Ghidra
    // detectCompilerName). A plain "__text" section stays empty.
    auto machoGo = [&](const char* sectName) {
        std::vector<uint8_t> h(32 + 72 + 80, 0);
        h[0] = 0xcf; h[1] = 0xfa; h[2] = 0xed; h[3] = 0xfe;
        put32(h, 4, 16777228, false);         // CPU_TYPE_ARM64
        put32(h, 16, 1, false);               // ncmds
        put32(h, 20, 72 + 80, false);         // sizeofcmds
        const size_t cmd = 32;
        put32(h, cmd, 0x19, false);           // LC_SEGMENT_64
        put32(h, cmd + 4, 72 + 80, false);    // cmdsize
        put32(h, cmd + 64, 1, false);         // nsects
        const size_t sec = cmd + 72;
        for (size_t i = 0; i < 16 && sectName[i]; ++i)
            h[sec + i] = uint8_t(sectName[i]);
        return h;
    };
    {
        auto k = sleighLoaderKeysFromImage(machoGo("go_buildinfo"));
        CHECK(k.ok);
        CHECK(k.primary == "16777228");
        CHECK(k.secondary == "golang");
    }
    {
        auto k = sleighLoaderKeysFromImage(machoGo("__text"));
        CHECK(k.ok);
        CHECK(k.secondary.empty());
    }
    // ---- PE secondary: e_lfanew=0x78 marks offsetChoice=Clang; the
    // ambiguous stub asm + clang error string resolve "clang".
    {
        std::vector<uint8_t> h(0x200, 0);
        h[0] = 'M'; h[1] = 'Z';
        put32(h, 0x3c, 0x78, false);          // e_lfanew
        h[0x78] = 'P'; h[0x79] = 'E';
        put16(h, 0x7c, 0x14c, false);         // machine I386
        static const uint8_t asmMark[14] = {
            0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd,
            0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21};
        std::copy(asmMark, asmMark + 14, h.begin() + 0x40);
        const char* err = "This program cannot be run in DOS mode.$";
        std::copy(err, err + std::strlen(err), h.begin() + 0x90);
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.primary == "332");
        CHECK(k.secondary == "clang");
    }
    // ---- PE secondary: Rich-header "DanS" XOR pair at 0x80 ->
    // "visualstudio" regardless of e_lfanew.
    {
        std::vector<uint8_t> h(0x200, 0);
        h[0] = 'M'; h[1] = 'Z';
        put32(h, 0x3c, 0x100, false);         // e_lfanew (Borland Pascal)
        h[0x100] = 'P'; h[0x101] = 'E';
        put16(h, 0x104, 0x14c, false);
        const uint32_t v1 = 0x11111111u;
        const uint32_t v2 = v1 ^ 0x536e6144u;  // "DanS"
        put32(h, 0x80, v1, false);
        put32(h, 0x84, v2, false);
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.secondary == "visualstudio");
    }
    // ---- PE secondary: e_lfanew > 0x300 -> Ghidra's early
    // "unknown" family.
    {
        std::vector<uint8_t> h(0x500, 0);
        h[0] = 'M'; h[1] = 'Z';
        put32(h, 0x3c, 0x400, false);
        h[0x400] = 'P'; h[0x401] = 'E';
        put16(h, 0x404, 0x14c, false);
        auto k = sleighLoaderKeysFromImage(h);
        CHECK(k.ok);
        CHECK(k.secondary == "unknown");
    }
    // ---- Non-containers / truncated -> ok=false.
    CHECK(!sleighLoaderKeysFromImage(bytes({1, 2, 3, 4})).ok);
    CHECK(!sleighLoaderKeysFromImage(bytes({'M', 'Z'})).ok);
    CHECK(!sleighLoaderKeysFromImage({}).ok);
    // MZ with e_lfanew pointing at non-PE -> ok=false.
    {
        std::vector<uint8_t> h(0x100, 0);
        h[0] = 'M'; h[1] = 'Z';
        put32(h, 0x3c, 0x80, false);
        CHECK(!sleighLoaderKeysFromImage(h).ok);
    }
}

// sleighLoaderKeysFromImageFetch: PE secondary probes fetch out-of-head
// section raw data through the callback (targeted follow-up reads)
// instead of silently degrading to "".
void testOpinionLoaderKeysFetch() {
    auto put16 = [](std::vector<uint8_t>& b, size_t off, uint16_t v) {
        b[off] = uint8_t(v);
        b[off + 1] = uint8_t(v >> 8);
    };
    auto put32 = [](std::vector<uint8_t>& b, size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) b[off + i] = uint8_t(v >> (8 * i));
    };

    // Synthetic PE32 (e_lfanew=0x80 -> GccVs offset choice, GCC/VS
    // stub marker + error string -> the golang probe is reached) with
    // two sections whose raw data may sit far past the head window.
    // sizeOpt=0 puts the section table right after the COFF header.
    const uint8_t kGoIdMagic[16] = {
        0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', ' ', 'I',
        'D', ':', ' ', '"'};
    const uint8_t kGoIdTrail[4] = {'"', '\n', ' ', 0xff};
    const uint8_t kGoInfMagic[14] = {
        0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', 'i', 'n',
        'f', ':'};
    auto makePe = [&](uint32_t textOff, bool goId, uint32_t dataOff,
                      bool dataMagic) {
        const uint64_t need =
            std::max<uint64_t>({uint64_t(0x400),
                                uint64_t(textOff) + (goId ? 103 : 0),
                                uint64_t(dataOff) + (dataMagic ? 512 : 0)});
        std::vector<uint8_t> f(size_t(need), 0);
        f[0] = 'M'; f[1] = 'Z';
        put32(f, 0x3c, 0x80);                 // e_lfanew
        static const uint8_t asmMark[14] = {
            0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd,
            0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21};
        std::copy(asmMark, asmMark + 14, f.begin() + 0x40);
        // Error string inside the 0x40..0x140 stub-scan window but
        // clear of the PE header (0x80) and the 2-entry section table
        // (0x98..0xe8).
        const char* err = "This program cannot be run in DOS mode.\r\r\n$";
        std::copy(err, err + std::strlen(err), f.begin() + 0xf0);
        f[0x80] = 'P'; f[0x81] = 'E';          // PE\0\0
        put16(f, 0x84, 0x14c);                // machine I386
        put16(f, 0x86, 2);                    // NumberOfSections
        // PointerToSymbolTable @0x8c and SizeOfOptionalHeader @0x94
        // stay 0 -> section table at pe+24 = 0x98.
        auto sect = [&](size_t i, const char* name, uint32_t rawOff,
                        uint32_t rawSz) {
            const size_t s = 0x98 + i * 40;
            for (size_t j = 0; j < 8 && name[j]; ++j)
                f[s + j] = uint8_t(name[j]);
            put32(f, s + 8, rawSz);            // VirtualSize
            put32(f, s + 12, 0x1000u + i * 0x1000u);  // VirtualAddress
            put32(f, s + 16, rawSz);           // SizeOfRawData
            put32(f, s + 20, rawOff);          // PointerToRawData
        };
        sect(0, ".text", textOff, goId ? 0x1000 : 0x200);
        sect(1, ".data", dataOff, dataMagic ? 0x1000 : 0x200);
        if (goId) {
            std::copy(kGoIdMagic, kGoIdMagic + 16,
                      f.begin() + textOff);
            // 83-byte id body stays zero; trailing magic at +99.
            std::copy(kGoIdTrail, kGoIdTrail + 4,
                      f.begin() + textOff + 99);
        }
        if (dataMagic)
            std::copy(kGoInfMagic, kGoInfMagic + 14,
                      f.begin() + dataOff);
        return f;
    };
    // Fetch callback backed by a whole-file vector; counts invocations
    // and records the first requested offset.
    auto makeFetch = [](const std::vector<uint8_t>& f, int* calls,
                        uint64_t* firstOff) {
        return [&f, calls, firstOff](uint64_t off, uint64_t size,
                                     std::vector<uint8_t>& out) {
            if (calls) ++*calls;
            if (firstOff && *calls == 1) *firstOff = off;
            if (off >= f.size()) return false;
            const uint64_t avail = f.size() - off;
            const uint64_t take = size < avail ? size : avail;
            out.assign(f.begin() + off, f.begin() + off + take);
            return !out.empty();
        };
    };
    const uint32_t kFar = 0x110000;   // .text raw data past 1 MiB

    // ---- Go build-id in .text beyond the head: fetch resolves
    // "golang"; without the callback the same head yields "".
    {
        const auto f = makePe(kFar, true, 0x3000, false);
        const std::vector<uint8_t> head(f.begin(), f.begin() + 0x400);
        int calls = 0;
        uint64_t firstOff = 0;
        auto k = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(head.data(), head.size()),
            makeFetch(f, &calls, &firstOff));
        CHECK(k.ok);
        CHECK(k.primary == "332");
        CHECK(k.secondary == "golang");
        CHECK(calls > 0);
        CHECK(firstOff == kFar);   // only the needed range was fetched
        // Head-only view: the documented pre-fix degradation — the
        // out-of-head .text data is invisible, so the Go probes see
        // nothing and the family resolves WITHOUT "golang".
        CHECK(dc::sleigh::sleighLoaderKeysFromImage(
                  std::span<const uint8_t>(head.data(), head.size()))
                  .secondary != "golang");
    }
    // ---- Tiny head (0x100): even the DOS stub and COM-descriptor
    // directory sit out-of-head; the fetch supplies them all and the
    // family still resolves "golang".
    {
        const auto f = makePe(kFar, true, 0x3000, false);
        const std::vector<uint8_t> head(f.begin(), f.begin() + 0x100);
        int calls = 0;
        auto k = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(head.data(), head.size()),
            makeFetch(f, &calls, nullptr));
        CHECK(k.ok);
        CHECK(k.secondary == "golang");
        CHECK(calls > 0);
    }
    // ---- Go buildinf magic in .data beyond the head (no .text id):
    // the second Go probe also resolves through fetch.
    {
        const auto f = makePe(0x3000, false, kFar, true);
        const std::vector<uint8_t> head(f.begin(), f.begin() + 0x400);
        int calls = 0;
        auto k = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(head.data(), head.size()),
            makeFetch(f, &calls, nullptr));
        CHECK(k.ok);
        CHECK(k.secondary == "golang");
        CHECK(calls > 0);
    }
    // ---- In-head Go build-id: no fetch at all (fast path). The
    // .data probe is never reached once .text resolves "golang".
    {
        const auto f = makePe(0x300, true, 0x380, false);
        const std::vector<uint8_t> head(f.begin(), f.begin() + 0x400);
        int calls = 0;
        auto k = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(head.data(), head.size()),
            makeFetch(f, &calls, nullptr));
        CHECK(k.ok);
        CHECK(k.secondary == "golang");
        CHECK(calls == 0);
    }
    // ---- Genuinely absent Go markers: the family heuristic resolves
    // normally to a non-"golang" family (never guessed); when the
    // needed bytes can't be fetched at all the result stays "".
    {
        const auto f = makePe(kFar, false, kFar + 0x2000, false);
        const std::vector<uint8_t> head(f.begin(), f.begin() + 0x400);
        int calls = 0;
        auto k = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(head.data(), head.size()),
            makeFetch(f, &calls, nullptr));
        CHECK(k.ok);
        CHECK(k.secondary != "golang");
        // A fetch that always fails leaves the probes exactly where
        // the head-only view put them.
        auto deadFetch = [](uint64_t, uint64_t,
                            std::vector<uint8_t>&) { return false; };
        const auto k2 = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(head.data(), head.size()),
            deadFetch);
        CHECK(k2.secondary == k.secondary);
        CHECK(k2.secondary != "golang");
        // Truly undeterminable: a head too small for the DOS stub
        // plus a dead fetch -> "" (the never-guess policy).
        const std::vector<uint8_t> tiny(f.begin(), f.begin() + 0x100);
        CHECK(dc::sleigh::sleighLoaderKeysFromImageFetch(
                  std::span<const uint8_t>(tiny.data(), tiny.size()),
                  deadFetch)
                  .secondary.empty());
    }
    // ---- ELF keys never invoke the fetch callback.
    {
        std::vector<uint8_t> h(64, 0);
        h[0] = 0x7f; h[1] = 'E'; h[2] = 'L'; h[3] = 'F';
        h[4] = 2; h[5] = 1;
        h[18] = 62; h[19] = 0;                  // e_machine x86-64
        int calls = 0;
        auto k = dc::sleigh::sleighLoaderKeysFromImageFetch(
            std::span<const uint8_t>(h.data(), h.size()),
            makeFetch(h, &calls, nullptr));
        CHECK(k.ok);
        CHECK(k.primary == "62");
        CHECK(calls == 0);
    }
}

// matchSleighOpinionForLdefs: *.opinion files beside the .ldefs drive
// language + compiler selection; absent/mismatched opinions are a
// no-op.
void testOpinionForLdefs() {
    namespace fs = std::filesystem;
    fs::path dir = fs::temp_directory_path() /
                   ("dc_sleigh_opin_" + std::to_string(
                       static_cast<unsigned long long>(
                           std::chrono::steady_clock::now()
                               .time_since_epoch().count())));
    fs::create_directories(dir);
    auto ldr = dc::sleigh::parseSleighLdefs(kTestLdefs,
                                            dir.generic_string());
    CHECK(ldr.ok);
    if (!ldr.ok) {
        fs::remove_all(dir);
        return;
    }
    const auto& ldefs = ldr.value;
    CHECK(ldefs.languages.size() == 2);

    const std::string elf = "Executable and Linking Format (ELF)";
    const std::string eflags = "0b" + std::string(32, '0');

    // No .opinion files -> no match (the pre-opinion selection).
    {
        auto c = dc::sleigh::matchSleighOpinionForLdefs(
            ldefs, dir.generic_string(), elf, "40", eflags);
        CHECK(!c.matched);
        CHECK(c.language == nullptr);
    }

    // An opinion selecting the BIG-ENDIAN variant + a compiler id that
    // exists only on that language. A malformed opinion sorting FIRST
    // must be skipped, not fatal.
    {
        std::ofstream bad(dir / "a_bad.opinion");
        bad << "this is not xml";
        bad.close();
        std::ofstream f(dir / "cpu.opinion");
        f << R"XML(<?xml version="1.0"?>
<opinions>
  <constraint loader="Executable and Linking Format (ELF)"
              compilerSpecID="gcc">
    <constraint primary="40" processor="TestCPU" endian="big"
               size="32" variant="bigend"/>
    <!-- rule for a processor this .ldefs does not define: skipped -->
    <constraint primary="99" processor="NoSuchCPU" endian="little"
               size="32"/>
  </constraint>
</opinions>
)XML";
        f.close();
        auto c = dc::sleigh::matchSleighOpinionForLdefs(
            ldefs, dir.generic_string(), elf, "40", eflags);
        CHECK(c.matched);
        CHECK(c.language == &ldefs.languages[1]);
        CHECK(c.language->variant == "bigend");
        // compilerSpecID "gcc" names no <compiler> of the big-endian
        // language -> matched but compiler stays null (caller keeps
        // its default compiler choice).
        CHECK(c.compiler == nullptr);
        CHECK(c.rule.processor == "TestCPU");
        CHECK(c.opinionPath.find("cpu.opinion") != std::string::npos);
    }

    // Same opinion but a resolvable compilerSpecID -> the compiler's
    // .cspec path is the selection output.
    {
        std::ofstream f(dir / "cpu.opinion");
        f << R"XML(<opinions>
  <constraint loader="Executable and Linking Format (ELF)"
              compilerSpecID="default">
    <constraint primary="40" processor="TestCPU" endian="big"
               size="32" variant="bigend"/>
  </constraint>
</opinions>
)XML";
        f.close();
        auto c = dc::sleigh::matchSleighOpinionForLdefs(
            ldefs, dir.generic_string(), elf, "40", eflags);
        CHECK(c.matched);
        CHECK(c.compiler != nullptr);
        if (c.compiler)
            CHECK(c.compiler->spec ==
                  (dir / "testcpu_be.cspec").generic_string());
    }

    // Loader mismatch -> no match even though primary/processor fit.
    {
        auto c = dc::sleigh::matchSleighOpinionForLdefs(
            ldefs, dir.generic_string(),
            "Portable Executable (PE)", "40", "");
        CHECK(!c.matched);
    }
    // Primary mismatch -> no match.
    {
        auto c = dc::sleigh::matchSleighOpinionForLdefs(
            ldefs, dir.generic_string(), elf, "62", eflags);
        CHECK(!c.matched);
    }
    // Only the malformed opinion remains -> still no match.
    {
        fs::remove(dir / "cpu.opinion");
        auto c = dc::sleigh::matchSleighOpinionForLdefs(
            ldefs, dir.generic_string(), elf, "40", eflags);
        CHECK(!c.matched);
    }
    fs::remove_all(dir);
}

// .pspec application (v9): the parsed program model reaches the
// .sla decode/lift path via SlaDecodedSpec::pspec — register renames
// change regName()/ArchInfo output, <programcounter> flags p-code
// writes to the PC varnode, <data_space> re-points LOAD/STORE space
// qualification, and <alias> aids PC name resolution. hidden stays
// recorded-only (documented: Ghidra's TYPE_HIDDEN is a listing-layer
// flag; the IR still needs stable register names).
void testSlaPspecApplied() {
    auto decodeSpec = []() -> dc::Result<dc::sleigh::SlaDecodedSpec> {
        const std::string packed = makeSlaPackedDecode();
        std::vector<uint8_t> file = {'s', 'l', 'a', 3};
        file.insert(file.end(), packed.begin(), packed.end());
        auto r = dc::sleigh::parseSla(
            std::string_view(reinterpret_cast<const char*>(file.data()),
                             file.size()));
        if (!r) return dc::Result<dc::sleigh::SlaDecodedSpec>::failure(
            r.error);
        return dc::sleigh::decodeSlaSpec(r.value);
    };
    auto liftAt = [](dc::sleigh::SlaDecodedSpec& s, dc::Addr pc,
                     const uint8_t* bytes, size_t n)
        -> dc::sleigh::SlaLiftResult {
        dc::sleigh::SlaInsnInput in;
        in.bytes = std::span<const uint8_t>(bytes, n);
        in.pc = pc;
        auto d = dc::sleigh::decodeSlaInstruction(s, in);
        if (!d.ok) {
            dc::sleigh::SlaLiftResult bad;
            bad.diagnostics.push_back("decode: " + d.error);
            return bad;
        }
        return dc::sleigh::liftSlaPcode(s, d.value, pc, d.value.length);
    };
    auto hasDiag = [](const dc::sleigh::SlaLiftResult& lr,
                      const char* needle) {
        for (const auto& m : lr.diagnostics)
            if (m.find(needle) != std::string::npos) return true;
        return false;
    };
    auto regNameOf = [](dc::sleigh::SlaDecodedSpec& s, uint32_t reg) {
        const dc::ArchInfo& ai = dc::sleigh::slaArchInfo(s);
        return dc::regName(reg, ai);
    };

    // insn words: addi=0x11223344 (writes rD=off 0x10), movi=0x0000000C
    // (writes rT=off 0x20), st=0x0000000E (STORE to regs space).
    const uint8_t addi[4] = {0x11, 0x22, 0x33, 0x44};
    const uint8_t movi[4] = {0x00, 0x00, 0x00, 0x0C};
    const uint8_t st[4]   = {0x00, 0x00, 0x00, 0x0E};

    // ---- baseline: no pspec ----
    auto baseRes = decodeSpec();
    CHECK(baseRes.ok);
    if (!baseRes.ok) {
        std::fprintf(stderr, "pspec-apply: baseline decode failed: %s\n",
                     baseRes.error.c_str());
        return;
    }
    dc::sleigh::SlaDecodedSpec& base = baseRes.value;
    {
        auto lr = liftAt(base, 0x1000, addi, 4);
        CHECK(lr.ok);
        CHECK(lr.insn.stmts.size() == 2);
        if (lr.insn.stmts.size() == 2) {
            CHECK(regNameOf(base, lr.insn.stmts[1].dst) == "rD");
        }
        // No pspec -> no program-counter diagnostic on the movi lift.
        auto lm = liftAt(base, 0x5000, movi, 4);
        CHECK(!hasDiag(lm, "program-counter"));
        // STORE to the register space is a non-rank space diagnostic
        // under the default data-space resolution.
        auto ls = liftAt(base, 0x7000, st, 4);
        CHECK(hasDiag(ls, "address space"));
    }

    // ---- pspec: rename rD->rdX, hidden rS, alias link->rT, pc=rT,
    //      data_space=regs ----
    dc::sleigh::SleighPspec ps;
    ps.hasProgramCounter = true;
    ps.programCounter = "rT";
    ps.hasDataSpace = true;
    ps.dataSpace = "regs";
    {
        dc::sleigh::SleighPspecRegister r;
        r.name = "rD"; r.rename = "rdX"; ps.registers.push_back(r);
        r = dc::sleigh::SleighPspecRegister{};
        r.name = "rS"; r.hidden = true; ps.registers.push_back(r);
        r = dc::sleigh::SleighPspecRegister{};
        r.name = "rT"; r.alias = "link"; ps.registers.push_back(r);
    }
    auto appRes = decodeSpec();
    CHECK(appRes.ok);
    if (!appRes.ok) return;
    dc::sleigh::SlaDecodedSpec& app = appRes.value;
    app.hasPspec = true;
    app.pspec = ps;
    {
        // Rename: the rD write prints the pspec display name; the
        // hidden rS source keeps its name (hidden is recorded-only).
        auto lr = liftAt(app, 0x1000, addi, 4);
        CHECK(lr.ok);
        CHECK(lr.insn.stmts.size() == 2);
        if (lr.insn.stmts.size() == 2) {
            CHECK(regNameOf(app, lr.insn.stmts[1].dst) == "rdX");
            if (lr.insn.stmts[1].value &&
                lr.insn.stmts[1].value->kind == dc::Expr::Kind::Bin &&
                lr.insn.stmts[1].value->lhs &&
                lr.insn.stmts[1].value->lhs->kind == dc::Expr::Kind::Reg)
                CHECK(regNameOf(app, lr.insn.stmts[1].value->lhs->reg) ==
                      "rS");
        }
        // programcounter=rT: the movi lift writes rT -> diagnostic.
        auto lm = liftAt(app, 0x5000, movi, 4);
        CHECK(lm.ok);   // non-fatal
        CHECK(hasDiag(lm, "program-counter"));
        CHECK(hasDiag(lm, "rT"));
        // data_space=regs: STORE to the regs space is now the
        // qualified data space -> no space diagnostic.
        auto ls = liftAt(app, 0x7000, st, 4);
        CHECK(ls.ok);
        CHECK(!hasDiag(ls, "address space"));
    }

    // ---- alias resolution: programcounter="link" (rT's alias) ----
    {
        auto aRes = decodeSpec();
        CHECK(aRes.ok);
        if (!aRes.ok) return;
        dc::sleigh::SleighPspec ps2 = ps;
        ps2.programCounter = "link";
        aRes.value.hasPspec = true;
        aRes.value.pspec = ps2;
        auto lm = liftAt(aRes.value, 0x5000, movi, 4);
        CHECK(hasDiag(lm, "program-counter"));
        CHECK(hasDiag(lm, "rT"));
    }

    // ---- rename-aware PC: programcounter="rdX" (rD's rename) flags
    //      writes to rD (the addi lift) ----
    {
        auto rRes = decodeSpec();
        CHECK(rRes.ok);
        if (!rRes.ok) return;
        dc::sleigh::SleighPspec ps3 = ps;
        ps3.programCounter = "rdX";
        rRes.value.hasPspec = true;
        rRes.value.pspec = ps3;
        auto lr = liftAt(rRes.value, 0x1000, addi, 4);
        CHECK(lr.ok);
        CHECK(hasDiag(lr, "program-counter"));
        CHECK(hasDiag(lr, "rD"));
    }

    // ---- .slaspec path: SleighSpec::pspec rename reaches archInfo() ----
    {
        auto sr = dc::sleigh::parseSleighSpec(makeRegSpec("little"));
        CHECK(sr.ok);
        if (sr.ok) {
            dc::sleigh::SleighPspec sps;
            dc::sleigh::SleighPspecRegister rr;
            rr.name = "r0"; rr.rename = "r0x"; sps.registers.push_back(rr);
            rr = dc::sleigh::SleighPspecRegister{};
            rr.name = "pc"; rr.hidden = true; sps.registers.push_back(rr);
            sr.value.pspec = std::make_shared<dc::sleigh::SleighPspec>(sps);
            const dc::ArchInfo& ai = sr.value.archInfo();
            bool sawR0x = false, sawR0 = false, sawPc = false;
            for (const auto& e : ai.regs.entries) {
                if (e.name == "r0x") sawR0x = true;
                if (e.name == "r0") sawR0 = true;
                if (e.name == "pc") sawPc = true;
            }
            CHECK(sawR0x);
            CHECK(!sawR0);
            CHECK(sawPc);   // hidden stays named (recorded-only)
        }
    }
}

// ---------------------------------------------------------------------------
// .pspec address attributes + resolved views (v10)
// ---------------------------------------------------------------------------

void testPspecAddressParse() {
    auto pa = [](std::string_view t) {
        return dc::sleigh::parseSleighPspecAddress(t);
    };
    auto pn = [](std::string_view t, uint64_t& out) {
        return dc::sleigh::parseSleighPspecNumber(t, out);
    };
    {
        auto a = pa("FFFA");
        CHECK(a.ok && a.space.empty() && a.offset == 0xFFFA);
    }
    {
        auto a = pa("0x200");
        CHECK(a.ok && a.offset == 0x200);
    }
    {
        // Bare digits are HEX (Ghidra Address.toString), not decimal.
        auto a = pa("0100");
        CHECK(a.ok && a.offset == 0x100);
    }
    {
        auto a = pa("ram:0100");
        CHECK(a.ok && a.space == "ram" && a.offset == 0x100);
    }
    {
        auto a = pa("csreg:0x000");
        CHECK(a.ok && a.space == "csreg" && a.offset == 0);
    }
    {
        auto a = pa("  ram : 0x10  ");
        CHECK(a.ok && a.space == "ram" && a.offset == 0x10);
    }
    // Non-constant / malformed forms -> ok=false (consumers drop them).
    for (const char* bad : {"", "next", "foo", "ram:", ":100",
                            "ram:0100/1:2", "0x", "zz", "a:b:c"}) {
        auto a = pa(bad);
        if (a.ok) {
            std::fprintf(stderr, "%s:%d: expected address parse failure "
                         "for '%s'\n", __FILE__, __LINE__, bad);
            ++failures;
        }
    }
    // Numbers: hex with optional 0x; empty/non-hex/overflow rejected.
    {
        uint64_t v = 0;
        CHECK(pn("FF", v) && v == 0xFF);
        CHECK(pn("0x10", v) && v == 0x10);
        CHECK(!pn("", v));
        CHECK(!pn("0x", v));
        CHECK(!pn("12x", v));
        CHECK(!pn("FFFFFFFFFFFFFFFFF", v));  // 17 hex digits: overflow
        CHECK(pn("FFFFFFFFFFFFFFFF", v) && v == UINT64_MAX);
    }
}

// Build the pspec fixture spec (fresh each call so the lazy per-spec
// view cache never leaks state between variants).
static bool decodePspecFixture(dc::sleigh::SlaDecodedSpec& out,
                               const dc::sleigh::SleighPspec* pspec) {
    const std::string packed = makeSlaPackedPspec();
    std::vector<uint8_t> file = {'s', 'l', 'a', 3};
    file.insert(file.end(), packed.begin(), packed.end());
    auto r = dc::sleigh::parseSla(
        std::string_view(reinterpret_cast<const char*>(file.data()),
                         file.size()));
    if (!r) return false;
    auto spec = dc::sleigh::decodeSlaSpec(r.value);
    if (!spec.ok) return false;
    out = std::move(spec.value);
    if (pspec) {
        out.hasPspec = true;
        out.pspec = *pspec;
    }
    return true;
}

// The shared pspec fixture: data_space=ram, symbols in ram/regs plus
// dropped entries ("next", unknown space, duplicate), blocks in ram and
// regs plus dropped entries (zero length, "next").
static dc::sleigh::SleighPspec makePspecFixture() {
    dc::sleigh::SleighPspec ps;
    ps.hasDataSpace = true;
    ps.dataSpace = "ram";
    auto addSym = [&](const char* name, const char* addr) {
        dc::sleigh::SleighPspecSymbol s;
        s.name = name;
        s.address = addr;
        ps.defaultSymbols.push_back(s);
    };
    addSym("HERE", "1050");       // unqualified -> data space ram:0x1050
    addSym("HERE2", "0x1050");    // duplicate (ram,0x1050): first wins
    addSym("REGSYM", "regs:10");  // space-qualified -> regs:0x10
    addSym("NXT", "next");        // non-constant -> dropped
    addSym("GHOST", "io:100");    // unknown space -> dropped
    ps.defaultSymbols[0].entry = true;
    ps.defaultSymbols[0].type = "code_ptr";
    ps.defaultSymbols[0].size = "2";
    auto addBlk = [&](const char* name, const char* start,
                      const char* len) {
        dc::sleigh::SleighPspecMemoryBlock b;
        b.name = name;
        b.startAddress = start;
        b.length = len;
        ps.memoryBlocks.push_back(b);
    };
    addBlk("LOW", "1000", "100");   // ram 0x1000..0x1100 (exclusive end)
    addBlk("RBLK", "regs:0", "10"); // regs 0x0..0x10
    addBlk("EMPTY", "2000", "0");   // zero length -> dropped
    addBlk("BNEXT", "next", "10");  // non-constant -> dropped
    return ps;
}

void testSlaPspecView() {
    const auto ps = makePspecFixture();
    // All fixture specs stay alive for the whole test: the resolved
    // views are cached per spec ADDRESS, so a destroyed spec's stack
    // slot must not be recycled by a later fixture.
    dc::sleigh::SlaDecodedSpec s, bare, e, t;
    CHECK(decodePspecFixture(s, &ps));
    if (!s.hasPspec) return;
    namespace sl = dc::sleigh;

    // ---- symbol queries: exact (space,offset) match ----
    {
        const sl::SlaPspecSymbolEnt* e = sl::slaPspecSymbolAt(s, 1, 0x1050);
        CHECK(e != nullptr);
        if (e) {
            CHECK(e->name == "HERE");       // first pspec entry wins
            CHECK(e->entry);
            CHECK(e->type == "code_ptr");
            CHECK(e->size == 2);
        }
        CHECK(sl::slaPspecSymbolAt(s, 1, 0x1051) == nullptr);  // exact only
        CHECK(sl::slaPspecSymbolAt(s, 2, 0x10) != nullptr);    // regs:0x10
        const sl::SlaPspecSymbolEnt* rs = sl::slaPspecSymbolAt(s, 2, 0x10);
        CHECK(rs && rs->name == "REGSYM");
        CHECK(sl::slaPspecSymbolAt(s, 1, 0x10) == nullptr);    // wrong space
        CHECK(sl::slaPspecSymbolAt(s, 0, 0x1050) == nullptr);  // const space
        CHECK(sl::slaPspecSymbolAt(s, 0x2000, 0x1050) == nullptr);
    }
    // ---- block queries: containment, exclusive end, doc order ----
    {
        const sl::SlaPspecBlockEnt* b = sl::slaPspecBlockAt(s, 1, 0x1050);
        CHECK(b != nullptr && b->name == "LOW");
        CHECK(sl::slaPspecBlockAt(s, 1, 0x1000) != nullptr);  // start incl.
        CHECK(sl::slaPspecBlockAt(s, 1, 0x10FF) != nullptr);  // last byte
        CHECK(sl::slaPspecBlockAt(s, 1, 0x1100) == nullptr);  // end excl.
        CHECK(sl::slaPspecBlockAt(s, 1, 0x0FFF) == nullptr);  // before start
        CHECK(sl::slaPspecBlockAt(s, 1, 0x2000) == nullptr);  // EMPTY dropped
        const sl::SlaPspecBlockEnt* rb = sl::slaPspecBlockAt(s, 2, 0x0F);
        CHECK(rb && rb->name == "RBLK");
        CHECK(sl::slaPspecBlockAt(s, 2, 0x10) == nullptr);
        CHECK(sl::slaPspecBlockAt(s, 0x2000, 0) == nullptr);
    }
    // ---- no pspec -> all queries null ----
    {
        CHECK(decodePspecFixture(bare, nullptr));
        CHECK(!bare.hasPspec);
        CHECK(sl::slaPspecSymbolAt(bare, 1, 0x1050) == nullptr);
        CHECK(sl::slaPspecBlockAt(bare, 1, 0x1050) == nullptr);
    }
    // ---- pspec present but empty -> all queries null ----
    {
        dc::sleigh::SleighPspec empty;
        CHECK(decodePspecFixture(e, &empty));
        CHECK(sl::slaPspecSymbolAt(e, 1, 0x1050) == nullptr);
        CHECK(sl::slaPspecBlockAt(e, 1, 0x1050) == nullptr);
    }
    // ---- unqualified addresses follow <data_space>, not defaultSpace:
    //      a pspec whose data_space is "regs" resolves bare addresses
    //      into the regs space even though .sla defaultspace is "ram".
    {
        dc::sleigh::SleighPspec ps;
        ps.hasDataSpace = true;
        ps.dataSpace = "regs";
        dc::sleigh::SleighPspecSymbol sym;
        sym.name = "RDSYM"; sym.address = "10";
        ps.defaultSymbols.push_back(sym);
        dc::sleigh::SleighPspecMemoryBlock blk;
        blk.name = "RB2"; blk.startAddress = "20"; blk.length = "8";
        ps.memoryBlocks.push_back(blk);
        CHECK(decodePspecFixture(t, &ps));
        const sl::SlaPspecSymbolEnt* e = sl::slaPspecSymbolAt(t, 2, 0x10);
        CHECK(e && e->name == "RDSYM");
        CHECK(sl::slaPspecSymbolAt(t, 1, 0x10) == nullptr);
        const sl::SlaPspecBlockEnt* b = sl::slaPspecBlockAt(t, 2, 0x27);
        CHECK(b && b->name == "RB2");
        CHECK(sl::slaPspecBlockAt(t, 1, 0x27) == nullptr);
    }
}

void testSlaPspecMnemonicAnnotate() {
    const auto ps = makePspecFixture();
    dc::sleigh::SlaDecodedSpec s;
    CHECK(decodePspecFixture(s, &ps));
    if (!s.hasPspec) return;

    // pc=0x1050: exact symbol -> " /* HERE */"; imm operand (byte3=0x44,
    // const space) must stay clean.
    {
        dc::sleigh::SlaDecodedInsn di;
        CHECK(decodePspecFixtureInsn(s, 0x1050, di));
        if (!di.mnemonic.empty()) {
            CHECK(di.mnemonic.find("abs") != std::string::npos);
            CHECK(di.mnemonic.find("0x1050 /* HERE */") !=
                  std::string::npos);
            CHECK(di.mnemonic.find("0x44") != std::string::npos);
            CHECK(di.mnemonic.find("0x44 /*") == std::string::npos);
            CHECK(di.mnemonic.find("in ") == std::string::npos);
        }
        CHECK(di.operands.size() == 2);
        if (di.operands.size() == 2) {
            CHECK(di.operands[0].text.find("/* HERE */") !=
                  std::string::npos);
            CHECK(di.operands[1].text.find("/*") == std::string::npos);
        }
    }
    // pc=0x1075: inside LOW block, no exact symbol -> " /* in LOW */".
    {
        dc::sleigh::SlaDecodedInsn di;
        CHECK(decodePspecFixtureInsn(s, 0x1075, di));
        CHECK(di.mnemonic.find("0x1075 /* in LOW */") !=
              std::string::npos);
    }
    // pc=0x1100: exactly the block end (exclusive) -> no annotation.
    {
        dc::sleigh::SlaDecodedInsn di;
        CHECK(decodePspecFixtureInsn(s, 0x1100, di));
        CHECK(di.mnemonic.find("0x1100") != std::string::npos);
        CHECK(di.mnemonic.find("/*") == std::string::npos);
    }
    // pc=0x1200: outside every block -> clean.
    {
        dc::sleigh::SlaDecodedInsn di;
        CHECK(decodePspecFixtureInsn(s, 0x1200, di));
        CHECK(di.mnemonic.find("0x1200") != std::string::npos);
        CHECK(di.mnemonic.find("/*") == std::string::npos);
    }
    // Same insn on a spec WITHOUT pspec -> identical minus comments.
    {
        dc::sleigh::SlaDecodedSpec bare;
        CHECK(decodePspecFixture(bare, nullptr));
        dc::sleigh::SlaDecodedInsn di;
        CHECK(decodePspecFixtureInsn(bare, 0x1050, di));
        CHECK(di.mnemonic.find("0x1050") != std::string::npos);
        CHECK(di.mnemonic.find("/*") == std::string::npos);
    }
}

// ---------------------------------------------------------------------------
// v11: delay slots — `define delay_slot` + `delay always|likely|none`
// ---------------------------------------------------------------------------

// Minimal delay-slot spec: 4-byte token, one always-branch (op=1), one
// likely-branch (op=2) and one plain assign (op=3) usable as a delay insn.
std::string makeDelaySpec() {
    return R"(
define endian = little
define addrsize = 32
define delay_slot = 4

define token t offset=0 size=4 {
  op : 8
  a  : 8
  b  : 8
  c  : 8
}

define pattern br {
  token = t
  fix op = 1
  field a
  reg a
  delay always
}
define constructor br {
  CBRANCH(a, 0x200);
}
define pattern brl {
  token = t
  fix op = 2
  field a
  reg a
  delay likely
}
define constructor brl {
  CBRANCH(a, 0x200);
}
define pattern set {
  token = t
  fix op = 3
  field a
  field b
  reg a
  reg b
}
define constructor set {
  b = INT_ADD(a, 1);
}
)";
}

void testDelaySlotParse() {
    auto r = dc::sleigh::parseSleighSpec(makeDelaySpec());
    CHECK(r.ok);
    if (!r.ok) { std::fprintf(stderr, "delay spec: %s\n", r.error.c_str()); return; }
    CHECK(r.value.delaySlotBytes == 4);
    // Pattern delay modes.
    int modes = 0;
    for (const auto& p : r.value.patterns) {
        if (p.name == "br")  { CHECK(p.delaySlot == dc::sleigh::SleighDelayMode::Always); ++modes; }
        if (p.name == "brl") { CHECK(p.delaySlot == dc::sleigh::SleighDelayMode::Likely); ++modes; }
        if (p.name == "set") { CHECK(p.delaySlot == dc::sleigh::SleighDelayMode::Unspecified); ++modes; }
    }
    CHECK(modes == 3);

    // delay_slot smaller than the token -> parse failure.
    {
        std::string bad = makeDelaySpec();
        const std::string needle = "define delay_slot = 4";
        bad.replace(bad.find(needle), needle.size(),
                    "define delay_slot = 2");
        auto rb = dc::sleigh::parseSleighSpec(bad);
        CHECK(!rb.ok);
    }
    // delay_slot = 0 -> failure (positive integer required).
    {
        std::string bad = makeDelaySpec();
        const std::string needle = "define delay_slot = 4";
        bad.replace(bad.find(needle), needle.size(),
                    "define delay_slot = 0");
        auto rb = dc::sleigh::parseSleighSpec(bad);
        CHECK(!rb.ok);
    }
    // Bad delay item value -> failure.
    {
        std::string bad = makeDelaySpec();
        const std::string needle = "delay always";
        bad.replace(bad.find(needle), needle.size(), "delay sometimes");
        auto rb = dc::sleigh::parseSleighSpec(bad);
        CHECK(!rb.ok);
    }
    // Duplicate delay item -> failure.
    {
        std::string bad = makeDelaySpec();
        const std::string needle = "delay always";
        bad.replace(bad.find(needle), needle.size(),
                    "delay always\n  delay none");
        auto rb = dc::sleigh::parseSleighSpec(bad);
        CHECK(!rb.ok);
    }
}

void testDelaySlotMerge() {
    auto r = dc::sleigh::parseSleighSpec(makeDelaySpec());
    CHECK(r.ok);
    if (!r.ok) return;
    dc::sleigh::SleighBackend be(r.value);

    // Fetch window must cover insn + delay slot.
    CHECK(be.maxInsnBytes() == 8);

    const uint32_t brW = (1u << 24) | (3u << 16);   // op=1 a=3
    const uint32_t setW = (3u << 24) | (5u << 16) | (7u << 8);  // op=3

    // --- always: delay stmts merge unconditionally; fallthrough skips
    // the delay insn; the delay insn's own lift is suppressed.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, brW);
        emitLe(bytes, setW);
        auto dec = be.decode(bytes, 0x1000);
        CHECK(dec.ok);
        if (!dec.ok) return;
        CHECK(dec->insn.length == 4);
        auto lr = be.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (!lr.ok) { std::fprintf(stderr, "br lift: %s\n", lr.error.c_str()); return; }
        const auto& out = *lr;
        CHECK(out.term.kind == dc::TermKind::CondJump);
        CHECK(out.term.target == 0x200);
        CHECK(out.term.fallthrough == 0x1008);  // pc + insn + delay
        // The delay insn's assign was merged before the terminator.
        CHECK(!out.stmts.empty());
        CHECK(out.stmts.back().kind == dc::StmtKind::Assign);

        // The delay insn itself now lifts to nothing.
        std::vector<uint8_t> dbytes;
        emitLe(dbytes, setW);
        auto ddec = be.decode(dbytes, 0x1004);
        CHECK(ddec.ok);
        if (ddec.ok) {
            auto dl = be.liftDecodedResult(*ddec);
            CHECK(dl.ok);
            if (dl.ok) {
                CHECK(dl->stmts.empty());
                CHECK(dl->term.kind == dc::TermKind::Fall);
            }
        }
    }

    // --- likely: delay writes are wrapped in Select(cond, new, old).
    {
        const uint32_t brlW = (2u << 24) | (3u << 16);  // op=2 a=3
        std::vector<uint8_t> bytes;
        emitLe(bytes, brlW);
        emitLe(bytes, setW);
        auto dec = be.decode(bytes, 0x2000);
        CHECK(dec.ok);
        if (!dec.ok) return;
        auto lr = be.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (!lr.ok) { std::fprintf(stderr, "brl lift: %s\n", lr.error.c_str()); return; }
        const auto& out = *lr;
        CHECK(out.term.kind == dc::TermKind::CondJump);
        CHECK(out.term.fallthrough == 0x2008);
        CHECK(out.stmts.size() == 1);
        if (!out.stmts.empty()) {
            const auto& s = out.stmts[0];
            CHECK(s.kind == dc::StmtKind::Assign);
            CHECK(s.value && s.value->kind == dc::Expr::Kind::Select);
            if (s.value && s.value->kind == dc::Expr::Kind::Select) {
                // lhs = condition (same node as term.cond), selElse = old.
                CHECK(s.value->lhs == out.term.cond);
                CHECK(s.value->selElse &&
                      s.value->selElse->kind == dc::Expr::Kind::Reg);
            }
        }
    }

    // --- no delay insn captured (window ends at insn) -> no merge.
    {
        std::vector<uint8_t> bytes;
        emitLe(bytes, brW);   // only 4 bytes: nothing follows
        auto dec = be.decode(bytes, 0x3000);
        CHECK(dec.ok);
        if (!dec.ok) return;
        auto lr = be.liftDecodedResult(*dec);
        CHECK(lr.ok);
        if (lr.ok) {
            CHECK(lr->stmts.empty());
            CHECK(lr->term.fallthrough == 0x3004);  // unchanged
        }
    }
}

int main() {
    testDelaySlotParse();
    testDelaySlotMerge();
    testParseBasics();
    testParseBigEndian();
    testParseRejections();
    testDecodeLittleEndian();
    testDecodeBigEndian();
    testDecodeSubAndCatchAll();
    testDecodeItype();
    testTruncatedInput();
    testBackend();
    testParseConstructors();
    testSincIncludes();
    testLiftEndToEnd();
    testSpacesAndRegisters();
    testRegisterStatementRejections();
    testRegisterLift();
    testExtensionWidths();
    testLiftIntOpsV4();
    testLiftFloatOpsV4();
    testLiftControlV4();
    testOpRejectionsV4();
    testBitrangePcodeopWith();
    testPreprocessor();
    testAttachNamesValuesRejections();
    testCspecParse();
    testCspecRejections();
    testCspecArchInfo();
    testCspecFileAssociation();
    testCspecLiftSmoke();
    testIndexedRegOperands();
    testAddrsize64();
    testBinarySpecRejection();
    testCspecPointerSizeCheck();
    testSlaReader();
    testSlaRejections();
    testSlaDecodeSpec();
    testPspecParse();
    testPspecEmptyAndMinimal();
    testPspecRejections();
    testLdefsParseAndResolve();
    testLdefsRejections();
    testLdefsEndToEnd();
    testOpinionParse();
    testOpinionEmptyAndMinimal();
    testOpinionRejections();
    testOpinionMatch();
    testOpinionCompilerLink();
    testOpinionLoaderKeys();
    testOpinionLoaderKeysFetch();
    testOpinionForLdefs();
    testSlaPspecApplied();
    testPspecAddressParse();
    testSlaPspecView();
    testSlaPspecMnemonicAnnotate();

    if (failures == 0) {
        std::printf("sleigh_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "sleigh_tests: %d check(s) failed\n", failures);
    return 1;
}
