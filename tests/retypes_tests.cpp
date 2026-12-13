// .retypes archive tests (Phase 3 type-system follow-through):
// serialize/parse round-trips over nested, recursive, bitfield and
// function-pointer type DAGs; canonical byte-stability
// (serialize->parse->serialize identical); name-map preservation;
// retypesFromCHeader; and malformed-input hardening (magic/version,
// truncation, trailing bytes, bad kinds, dangling/cyclic refs,
// forward-decl-with-members, caps). CHECK-macro style like
// typefactory_tests.cpp.
#include "dc/retypes.hpp"
#include "dc/cheader.hpp"
#include "dc/typefactory.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace dc;

namespace {
int failures = 0;
#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

StructMember mem(const char* name, TypeId type, uint64_t offBits = kNoMemberOffset,
                 uint32_t bitWidth = 0) {
    StructMember m;
    m.name = name;
    m.type = type;
    m.offsetBits = offBits;
    m.bitWidth = bitWidth;
    return m;
}

// Round-trip helper: serialize tf, parse, re-serialize; require both
// parses to succeed and the two serializations to be byte-identical.
RetypesArchive roundTrip(const TypeFactory& tf, bool& ok) {
    ok = false;
    auto b1 = serializeRetypes(tf);
    if (!b1) { std::cerr << "serialize failed: " << b1.error << "\n"; return {}; }
    auto a1 = parseRetypes(*b1);
    if (!a1) { std::cerr << "parse failed: " << a1.error << "\n"; return {}; }
    auto b2 = serializeRetypes(a1->tf);
    if (!b2) { std::cerr << "re-serialize failed: " << b2.error << "\n"; return {}; }
    CHECK(b1->size() == b2->size() &&
          std::memcmp(b1->data(), b2->data(), b1->size()) == 0);
    auto a2 = parseRetypes(*b2);
    if (!a2) { std::cerr << "re-parse failed: " << a2.error << "\n"; return {}; }
    ok = true;
    return std::move(a1.value);
}

void testScalarsAndComposites() {
    TypeFactory tf;
    const TypeId i32 = tf.getInt(32, true);
    const TypeId u64 = tf.getInt(64, false);
    const TypeId p = tf.getPointer(i32);
    const TypeId arr = tf.getArray(u64, 7);
    const TypeId unk = tf.getArray(i32, kUnknownArrayCount);
    const TypeId ld = tf.getLongDouble(80);
    const TypeId op = tf.getOpaque("blob");
    (void)p; (void)arr; (void)unk; (void)ld; (void)op;

    bool ok = false;
    RetypesArchive arch = roundTrip(tf, ok);
    CHECK(ok);
    if (!ok) return;
    // Same record count (sentinel excluded) and same C spellings.
    CHECK(arch.tf.count() == tf.count());
    CHECK(arch.tf.typeName(arch.tf.getInt(32, true)) == "int32_t");
    CHECK(arch.tf.typeName(arch.tf.getInt(64, false)) == "uint64_t");
    CHECK(arch.tf.typeName(arch.tf.getPointer(arch.tf.getInt(32, true))) ==
          "int32_t*");
    CHECK(arch.tf.typeName(arch.tf.getArray(arch.tf.getInt(64, false), 7)) ==
          "uint64_t[7]");
    CHECK(arch.tf.typeName(arch.tf.getLongDouble(80)) == "long double");
    CHECK(arch.tf.sizeOf(arch.tf.getArray(arch.tf.getInt(64, false), 7), 64) ==
          56);
    CHECK(arch.tf.sizeOf(arch.tf.getPointer(arch.tf.getInt(32, true)), 64) ==
          8);
}

void testAggregatesBitfieldsEnums() {
    TypeFactory tf;
    const TypeId u8 = tf.getInt(8, false);
    const TypeId u16 = tf.getInt(16, false);
    const TypeId u32 = tf.getInt(32, false);
    const TypeId i32 = tf.getInt(32, true);

    // enum Color : uint32
    const TypeId color = tf.getEnum("Color", u32);
    // struct Flags { unsigned a:3; unsigned b:5; unsigned short c:9; }
    const TypeId flags = tf.getStruct("Flags", {
        mem("a", u32, 0, 3),
        mem("b", u32, 3, 5),
        mem("c", u16, 8, 9),
    });
    // union U { int32_t i; double d; }
    const TypeId u = tf.getUnion("U", {mem("i", i32), mem("d", tf.getDouble())});
    // struct Outer { Flags f; U u; Color c; unsigned char tag[4]; }
    const TypeId outer = tf.getStruct("Outer", {
        mem("f", flags), mem("u", u), mem("c", color),
        mem("tag", tf.getArray(u8, 4)),
    });
    // typedef uint32_t myint; typedef struct Outer OuterAlias;
    const TypeId td1 = tf.getTypedef("myint", u32);
    const TypeId td2 = tf.getTypedef("OuterAlias", outer);
    (void)td1; (void)td2;

    bool ok = false;
    RetypesArchive arch = roundTrip(tf, ok);
    CHECK(ok);
    if (!ok) return;
    CHECK(arch.tf.count() == tf.count());

    const TypeId* flagsId = arch.find("Flags");
    CHECK(flagsId != nullptr);
    if (flagsId) {
        const TypeNode& fn = arch.tf.type(*flagsId);
        CHECK(fn.kind == TypeKind::Struct);
        CHECK(fn.members.size() == 3);
        CHECK(fn.members[0].bitWidth == 3 && fn.members[0].offsetBits == 0);
        CHECK(fn.members[1].bitWidth == 5 && fn.members[1].offsetBits == 3);
        CHECK(fn.members[2].bitWidth == 9 && fn.members[2].offsetBits == 8);
        // Bitfield lookup survives the round-trip.
        CHECK(arch.tf.memberIndexAt(*flagsId, 3, 32) == 1);
        CHECK(arch.tf.memberIndexAt(*flagsId, 8, 32) == 2);
        CHECK(arch.tf.sizeOf(*flagsId, 32) == 4);
    }
    const TypeId* colorId = arch.tags.find("Color") != arch.tags.end()
                                ? &arch.tags["Color"] : nullptr;
    CHECK(colorId != nullptr);
    if (colorId) CHECK(arch.tf.isEnum(*colorId));

    const TypeId* td = arch.typedefs.find("myint") != arch.typedefs.end()
                           ? &arch.typedefs["myint"] : nullptr;
    CHECK(td != nullptr);
    if (td) {
        CHECK(arch.tf.isInteger(*td));       // resolves through typedef
        CHECK(arch.tf.typeName(*td) == "myint");
        CHECK(arch.tf.typeName(arch.tf.resolve(*td)) == "uint32_t");
    }
    // Typedef/struct tag namespaces are separate: "OuterAlias" is a
    // typedef, "Outer" a tag.
    CHECK(arch.typedefs.count("OuterAlias") == 1);
    CHECK(arch.tags.count("Outer") == 1);
    const TypeId* outerId = arch.find("Outer");
    CHECK(outerId != nullptr);
    if (outerId) {
        CHECK(arch.tf.sizeOf(*outerId, 64) > 0);
        CHECK(arch.tf.memberByName(*outerId, "tag") == 3);
    }
    // Union member offsets all zero.
    const TypeId* uId = arch.find("U");
    CHECK(uId != nullptr);
    if (uId) {
        const TypeNode& un = arch.tf.type(*uId);
        CHECK(un.kind == TypeKind::Union);
        CHECK(arch.tf.sizeOf(*uId, 64) == 8);
    }
}

void testRecursiveAndFnPtr() {
    TypeFactory tf;
    const TypeId i32 = tf.getInt(32, true);
    const TypeId vp = tf.getPointer(tf.getVoid());
    // struct Node { int32_t val; struct Node *next; }
    const TypeId nodeFwd = tf.getIncompleteStruct("Node");
    const TypeId nodePtr = tf.getPointer(nodeFwd);
    const TypeId node = tf.completeStruct(nodeFwd, {
        mem("val", i32), mem("next", nodePtr)});
    CHECK(node == nodeFwd);
    // Function pointer typedef: int32_t (*cb)(int32_t, void *);
    const TypeId fp = tf.getFuncProto(i32, {i32, vp}, CallConv::Cdecl, true);
    const TypeId cb = tf.getTypedef("cb", tf.getPointer(fp));
    // Mutual recursion: struct A { struct B *b; }; struct B { struct A *a; };
    const TypeId af = tf.getIncompleteStruct("A");
    const TypeId bf = tf.getIncompleteStruct("B");
    const TypeId ap = tf.getPointer(af);
    const TypeId bp = tf.getPointer(bf);
    tf.completeStruct(bf, {mem("a", ap)});
    tf.completeStruct(af, {mem("b", bp)});

    bool ok = false;
    RetypesArchive arch = roundTrip(tf, ok);
    CHECK(ok);
    if (!ok) return;
    CHECK(arch.tf.count() == tf.count());

    const TypeId* nodeId = arch.find("Node");
    CHECK(nodeId != nullptr);
    if (nodeId) {
        CHECK(arch.tf.typeName(*nodeId) == "struct Node");
        CHECK(arch.tf.sizeOf(*nodeId, 64) == 16);
        const TypeNode& nn = arch.tf.type(*nodeId);
        CHECK(nn.members.size() == 2);
        CHECK(nn.members[1].name == "next");
        // next is Ptr -> struct Node (self-recursion preserved).
        const TypeNode& np = arch.tf.type(nn.members[1].type);
        CHECK(np.kind == TypeKind::Ptr);
        CHECK(arch.tf.type(np.child).name == "Node");
    }
    const TypeId* cbId = arch.typedefs.find("cb") != arch.typedefs.end()
                             ? &arch.typedefs["cb"] : nullptr;
    CHECK(cbId != nullptr);
    if (cbId) {
        const TypeNode& cn = arch.tf.type(*cbId);
        CHECK(cn.kind == TypeKind::Typedef);
        const TypeNode& ptr = arch.tf.type(cn.child);
        CHECK(ptr.kind == TypeKind::Ptr);
        const TypeNode& fn = arch.tf.type(ptr.child);
        CHECK(fn.kind == TypeKind::FuncProto);
        CHECK(fn.variadic && !fn.noreturn);
        CHECK(fn.callConv == CallConv::Cdecl);
        CHECK(fn.params.size() == 2);
        // The typedef keeps its alias spelling; the pointee renders
        // the function-pointer declarator form.
        CHECK(arch.tf.typeName(*cbId) == "cb");
        CHECK(arch.tf.typeName(cn.child) ==
              "int32_t(*)(int32_t, void*, ...)");
    }
    // Mutual recursion sizes agree with the source factory.
    const TypeId* aId = arch.tags.find("A") != arch.tags.end()
                            ? &arch.tags["A"] : nullptr;
    const TypeId* bId = arch.tags.find("B") != arch.tags.end()
                            ? &arch.tags["B"] : nullptr;
    CHECK(aId && bId);
    if (aId && bId) {
        CHECK(arch.tf.sizeOf(*aId, 64) == tf.sizeOf(af, 64));
        CHECK(arch.tf.sizeOf(*bId, 64) == tf.sizeOf(bf, 64));
    }
}

void testEmptyAndDedup() {
    // Empty factory -> header-only archive -> empty archive.
    TypeFactory tf;
    bool ok = false;
    RetypesArchive arch = roundTrip(tf, ok);
    CHECK(ok);
    if (ok) CHECK(arch.tf.count() == 1 && arch.typedefs.empty() &&
                  arch.tags.empty());

    // Interning dedup survives: identical requests in source and in
    // archive share records; record counts match exactly.
    TypeFactory g;
    const TypeId i32 = g.getInt(32, true);
    g.getStruct("S", {mem("x", i32)});
    g.getStruct("S", {mem("x", i32)});   // dedup -> same id
    g.getPointer(i32);
    g.getPointer(i32);                    // dedup
    auto bytes = serializeRetypes(g);
    CHECK(bytes.ok);
    auto parsed = parseRetypes(*bytes);
    CHECK(parsed.ok);
    if (parsed) CHECK(parsed->tf.count() == g.count());
}

// -- malformed inputs -------------------------------------------------------

// Minimal LE writer for hand-crafted archives.
struct Craft {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { u8(v); u8(v >> 8); }
    void u32(uint32_t v) { for (int i = 0; i < 4; ++i) u8(v >> (8 * i)); }
    void u64(uint64_t v) { for (int i = 0; i < 8; ++i) u8(v >> (8 * i)); }
    void str(const char* s) { u32(strlen(s)); for (const char* p = s; *p; ++p) u8(*p); }
    void header(uint32_t count, uint32_t version = 1) {
        for (char c : std::string("RTYP")) u8(c);
        u32(version); u32(count); u32(0);
    }
};

void expectFail(std::vector<uint8_t> bytes, const char* what) {
    auto r = parseRetypes(bytes);
    if (r) {
        std::cerr << "expected failure: " << what << "\n";
        ++failures;
    }
}

void testMalformed() {
    // Empty / short inputs.
    expectFail({}, "empty");
    expectFail({'R', 'T'}, "truncated header");

    // Bad magic.
    {
        Craft c; c.header(0);
        c.b[0] = 'X';
        expectFail(c.b, "bad magic");
    }
    // Bad version.
    {
        Craft c; c.header(0, 2);
        expectFail(c.b, "bad version");
    }
    // Nonzero reserved.
    {
        Craft c; c.header(0);
        c.b[15] = 1;
        expectFail(c.b, "reserved field");
    }
    // Trailing bytes.
    {
        Craft c; c.header(0);
        c.u8(0);
        expectFail(c.b, "trailing bytes");
    }
    // Unknown kind (> Opaque).
    {
        Craft c; c.header(1);
        c.u8(200);
        expectFail(c.b, "bad kind");
    }
    // Truncated record body.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Int));
        c.u8(1);              // signed, then missing width
        expectFail(c.b, "truncated int");
    }
    // Int width out of range.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Int));
        c.u8(1); c.u16(4);
        expectFail(c.b, "int width 4");
    }
    // Dangling child reference (Ptr -> pos 99 of 1).
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Ptr));
        c.u32(99); c.u8(0);
        expectFail(c.b, "dangling ptr child");
    }
    // Null child reference.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Array));
        c.u32(0); c.u64(4);
        expectFail(c.b, "null array elem");
    }
    // Non-aggregate reference cycle: pos1 Ptr->pos2, pos2 Ptr->pos1.
    {
        Craft c; c.header(2);
        c.u8(static_cast<uint8_t>(TypeKind::Ptr)); c.u32(2); c.u8(0);
        c.u8(static_cast<uint8_t>(TypeKind::Ptr)); c.u32(1); c.u8(0);
        expectFail(c.b, "ptr cycle");
    }
    // Forward-declared struct carrying members.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Struct));
        c.u8(1);                    // forwardDeclared
        c.str("S");
        c.u32(1);                   // one member
        c.str("x"); c.u32(1); c.u64(kNoMemberOffset); c.u32(0);
        expectFail(c.b, "fwd with members");
    }
    // Struct member referencing out-of-range position.
    {
        Craft c; c.header(2);
        c.u8(static_cast<uint8_t>(TypeKind::Int)); c.u8(1); c.u16(32);
        c.u8(static_cast<uint8_t>(TypeKind::Struct));
        c.u8(0); c.str("S"); c.u32(1);
        c.str("x"); c.u32(7); c.u64(kNoMemberOffset); c.u32(0);
        expectFail(c.b, "dangling member ref");
    }
    // By-value self-cycle through crafted archive: struct S { S x; }
    // member typePos == own position -> completeStruct must reject.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Struct));
        c.u8(0); c.str("S"); c.u32(1);
        c.str("x"); c.u32(1); c.u64(kNoMemberOffset); c.u32(0);
        expectFail(c.b, "by-value self cycle");
    }
    // Absurd member count.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::Union));
        c.u8(0); c.str("U"); c.u32(0xFFFFFFF0);
        expectFail(c.b, "huge member count");
    }
    // FuncProto with bad callconv.
    {
        Craft c; c.header(2);
        c.u8(static_cast<uint8_t>(TypeKind::Int)); c.u8(1); c.u16(32);
        c.u8(static_cast<uint8_t>(TypeKind::FuncProto));
        c.u8(0); c.u8(99); c.u32(1); c.u32(0);
        expectFail(c.b, "bad callconv");
    }
    // Long double width 64.
    {
        Craft c; c.header(1);
        c.u8(static_cast<uint8_t>(TypeKind::LongDouble));
        c.u16(64);
        expectFail(c.b, "ld width 64");
    }
}

void testCaps() {
    // maxRecords=0 rejects any non-empty factory.
    TypeFactory tf;
    tf.getInt(32, true);
    RetypesOptions o; o.maxRecords = 0;
    CHECK(!serializeRetypes(tf, o));

    // maxDepth bounds materialization: a 20-link typedef chain parsed
    // with maxDepth=5 must fail.
    TypeFactory chain;
    TypeId cur = chain.getInt(8, true);
    for (int i = 0; i < 20; ++i)
        cur = chain.getTypedef("T" + std::to_string(i), cur);
    auto bytes = serializeRetypes(chain);
    CHECK(bytes.ok);
    RetypesOptions shallow; shallow.maxDepth = 5;
    CHECK(!parseRetypes(*bytes, shallow));
    // ...and serialize-side depth too.
    RetypesOptions sdepth; sdepth.maxDepth = 5;
    CHECK(!serializeRetypes(chain, sdepth));
    // Default options handle the same chain fine.
    auto okParse = parseRetypes(*bytes);
    CHECK(okParse.ok);
}

void testFromCHeader() {
    const char* hdr =
        "typedef unsigned int uint32_t;\n"
        "struct Point { int32_t x; int32_t y; };\n"
        "typedef struct Point Point;\n"
        "enum Dir { NORTH, SOUTH, EAST, WEST };\n"
        "struct Node { int32_t val; struct Node *next; unsigned flags : 4; };\n"
        "typedef int32_t (*handler_t)(int32_t, void *);\n";
    auto bytes = retypesFromCHeader(hdr);
    CHECK(bytes.ok);
    if (!bytes) { std::cerr << bytes.error << "\n"; return; }
    auto arch = parseRetypes(*bytes);
    CHECK(arch.ok);
    if (!arch) { std::cerr << arch.error << "\n"; return; }

    const TypeId* pt = arch->tags.find("Point") != arch->tags.end()
                           ? &arch->tags["Point"] : nullptr;
    CHECK(pt != nullptr);
    if (pt) CHECK(arch->tf.memberByName(*pt, "y") == 1);
    CHECK(arch->typedefs.count("Point") == 1 ||
          arch->typedefs.count("handler_t") == 1);
    const TypeId* h = arch->typedefs.find("handler_t") != arch->typedefs.end()
                          ? &arch->typedefs["handler_t"] : nullptr;
    CHECK(h != nullptr);
    const TypeId* node = arch->tags.find("Node") != arch->tags.end()
                             ? &arch->tags["Node"] : nullptr;
    CHECK(node != nullptr);
    if (node) {
        const TypeNode& nn = arch->tf.type(*node);
        CHECK(nn.members.size() == 3);
        CHECK(nn.members[2].bitWidth == 4);
        CHECK(arch->tf.sizeOf(*node, 64) == 24);
    }
    const TypeId* dir = arch->tags.find("Dir") != arch->tags.end()
                            ? &arch->tags["Dir"] : nullptr;
    CHECK(dir != nullptr);
    if (dir) CHECK(arch->tf.isEnum(*dir));

    // Header parse errors propagate.
    CHECK(!retypesFromCHeader("struct Broken { int x", ParseOptions{}));

    // serialize(parse(x)) stability on the produced bytes.
    auto b2 = serializeRetypes(arch->tf);
    CHECK(b2.ok);
    if (b2) CHECK(b2->size() == bytes->size() &&
                 std::memcmp(b2->data(), bytes->data(), bytes->size()) == 0);
}

}  // namespace

int main() {
    testScalarsAndComposites();
    testAggregatesBitfieldsEnums();
    testRecursiveAndFnPtr();
    testEmptyAndDedup();
    testMalformed();
    testCaps();
    testFromCHeader();
    if (failures == 0) {
        std::printf("retypes_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "retypes_tests: %d check(s) failed\n", failures);
    return 1;
}
