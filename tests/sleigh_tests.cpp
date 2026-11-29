// dc_sleigh v1 tests: .slaspec-subset parser (token field layout,
// pattern constraints, malformed-input rejection), pattern matching /
// decode (endianness, operand extraction, declaration-order priority,
// truncated-input skip), and the SleighBackend IArchBackend surface
// (DecodedInsn carrier, formatDecoded, lift marker, Insn-only cache
// path). Self-contained CHECK harness — see CMakeLists.txt for the
// intended dc_sleigh_tests block (not yet wired; compile manually for
// now, see BUILD notes in libs/dc_sleigh).

#include "dc/sleigh.hpp"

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
        {"unknown define", "define frobnicate = 3\n"},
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

    if (failures == 0) {
        std::printf("sleigh_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "sleigh_tests: %d check(s) failed\n", failures);
    return 1;
}
