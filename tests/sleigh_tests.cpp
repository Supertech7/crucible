// dc_sleigh v1 tests: .slaspec-subset parser (token field layout,
// pattern constraints, malformed-input rejection), pattern matching /
// decode (endianness, operand extraction, declaration-order priority,
// truncated-input skip), and the SleighBackend IArchBackend surface
// (DecodedInsn carrier, formatDecoded, lift marker, Insn-only cache
// path). Self-contained CHECK harness — see CMakeLists.txt for the
// intended dc_sleigh_tests block (not yet wired; compile manually for
// now, see BUILD notes in libs/dc_sleigh).

#include "dc/sleigh.hpp"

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

#define CHECK(condition)                                                          \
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
          t = INT_CARRY(rs, imm);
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

    // 'bad' ctor parsed INT_CARRY as Unknown (lift-time diagnostic).
    const auto* bad = s.constructorByName("bad");
    CHECK(bad != nullptr);
    CHECK(bad->stmts.size() == 1);
    CHECK(bad->stmts[0].expr.op == dc::sleigh::POp::Unknown);
    CHECK(bad->stmts[0].expr.opName == "INT_CARRY");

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

    // --- bad (INT_CARRY): parse OK, lift diagnostic + marker fallback ----
    std::vector<uint8_t> b4;
    emitLe(b4, itypeWord(36, 1, 2, 0));
    auto dec4 = backend.decode(b4, 0x1030);
    CHECK(dec4.ok);
    if (dec4.ok) {
        auto lb = backend.liftDecodedResult(*dec4);
        CHECK(!lb.ok);
        if (!lb.ok)
            CHECK(lb.error.find("INT_CARRY") != std::string::npos);
        // liftDecoded still emits the opaque marker, never a miscompile.
        auto lm = backend.liftDecoded(*dec4);
        CHECK(lm.stmts.size() == 1);
        CHECK(lm.stmts[0].kind == dc::StmtKind::Syscall);
        CHECK(lm.stmts[0].syscallNum == dc::sleigh::kSleighUnsupportedSyscall);
        CHECK(lm.term.kind == dc::TermKind::Fall);
    }
}

}  // namespace

int main() {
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

    if (failures == 0) {
        std::printf("sleigh_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "sleigh_tests: %d check(s) failed\n", failures);
    return 1;
}
