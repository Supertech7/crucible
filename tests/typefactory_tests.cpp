// TypeFactory tests (Phase 3 WS1): interning/dedup, size/alignment
// across integer widths and pointer sizes (RV32 vs RV64 via ptrBits and
// ArchInfo), nested aggregates, member/bitfield lookup, typedef
// resolution chains, and C-spelling type names. Pure data-structure
// coverage — no hostile input surface.
#include "dc/passes.hpp"
#include "dc/typefactory.hpp"

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
// Implemented in src/passes/type_inference.cpp; forward-declared here to avoid
// touching include/dc/passes.hpp outside this slice's ownership.
void propagateInterproceduralTypes(
    const std::vector<Function>& functions,
    std::unordered_map<Addr, std::string>& callReturns,
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>& callParams,
    const ArchInfo& arch = rv32Arch(),
    int maxIterations = 8,
    const RustFingerprint* rustFp = nullptr);
}  // namespace dc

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

void testConstructionDedup() {
    TypeFactory f;
    const TypeId i32a = f.getInt(32, true);
    const TypeId i32b = f.getInt(32, true);
    const TypeId u32 = f.getInt(32, false);
    const TypeId i8 = f.getInt(8, true);
    const TypeId i16 = f.getInt(16, true);
    const TypeId i64 = f.getInt(64, true);
    const TypeId i128 = f.getInt(128, true);
    CHECK(i32a == i32b);
    CHECK(i32a != u32);
    CHECK(i32a != i8 && i8 != i16 && i16 != i64 && i64 != i128);
    CHECK(f.getVoid() == f.getVoid());
    CHECK(f.getBool() == f.getBool());
    CHECK(f.getFloat() != f.getDouble());
    CHECK(f.getLongDouble() == f.getLongDouble());
    // Width clamping: out-of-range requests still produce a canonical id.
    CHECK(f.getInt(4, true) == f.getInt(8, true));
    CHECK(f.getInt(200, false) == f.getInt(128, false));

    // Struct dedup: same tag + same members -> same id.
    std::vector<StructMember> ms = {mem("a", i32a), mem("b", i16)};
    const TypeId s1 = f.getStruct("S", ms);
    const TypeId s2 = f.getStruct("S", ms);
    CHECK(s1 == s2);
    // Different member order -> different type.
    std::vector<StructMember> ms2 = {mem("b", i16), mem("a", i32a)};
    CHECK(f.getStruct("S", ms2) != s1);
    // Different tag -> different type even with same members.
    CHECK(f.getStruct("T", ms) != s1);
    // Union vs struct with identical members differ.
    CHECK(f.getUnion("S", ms) != s1);
    // Pointer dedup.
    CHECK(f.getPointer(i32a) == f.getPointer(i32a));
    CHECK(f.getPointer(i32a) != f.getPointer(u32));
    CHECK(f.getPointer(i32a, 1) != f.getPointer(i32a, 0));
    // Array dedup incl. unknown bound.
    CHECK(f.getArray(i32a, 4) == f.getArray(i32a, 4));
    CHECK(f.getArray(i32a, 4) != f.getArray(i32a, 5));
    CHECK(f.getArray(i32a, kUnknownArrayCount) != f.getArray(i32a, 4));
    // Typedef dedup.
    CHECK(f.getTypedef("myint", i32a) == f.getTypedef("myint", i32a));
    CHECK(f.getTypedef("myint", i32a) != f.getTypedef("myint", u32));
    // FuncProto dedup incl. flags.
    const TypeId fp1 = f.getFuncProto(i32a, {i32a, i32a}, CallConv::Cdecl);
    CHECK(fp1 == f.getFuncProto(i32a, {i32a, i32a}, CallConv::Cdecl));
    CHECK(fp1 != f.getFuncProto(i32a, {i32a, i32a}, CallConv::Cdecl, true));
    CHECK(fp1 != f.getFuncProto(i32a, {i32a}, CallConv::Cdecl));
    CHECK(f.getEnum("E", i32a) == f.getEnum("E", i32a));
    CHECK(f.getOpaque("blob") == f.getOpaque("blob"));
    CHECK(f.getOpaque("blob") != f.getOpaque("other"));
    // Invalid inputs stay total.
    CHECK(!f.valid(kInvalidTypeId));
    CHECK(f.getPointer(kInvalidTypeId) == kInvalidTypeId);
    CHECK(f.getArray(kInvalidTypeId, 4) == kInvalidTypeId);
    CHECK(f.getTypedef("bad", kInvalidTypeId) == kInvalidTypeId);
    CHECK(f.getEnum("bad", kInvalidTypeId) == kInvalidTypeId);
    CHECK(f.getFuncProto(kInvalidTypeId, {}) == kInvalidTypeId);
    CHECK(f.getFuncProto(i32a, {kInvalidTypeId}) == kInvalidTypeId);
    CHECK(f.completeStruct(kInvalidTypeId, {}) == kInvalidTypeId);
}

void testScalarLayout() {
    TypeFactory f;
    CHECK(f.sizeOf(f.getBool(), 32) == 1);
    CHECK(f.sizeOf(f.getInt(8, true), 32) == 1);
    CHECK(f.sizeOf(f.getInt(16, true), 32) == 2);
    CHECK(f.sizeOf(f.getInt(32, true), 32) == 4);
    CHECK(f.sizeOf(f.getInt(64, false), 32) == 8);
    CHECK(f.sizeOf(f.getInt(128, true), 32) == 16);
    CHECK(f.sizeOf(f.getInt(24, true), 32) == 3);   // non-byte width
    CHECK(f.sizeOf(f.getFloat(), 32) == 4);
    CHECK(f.sizeOf(f.getDouble(), 32) == 8);
    CHECK(f.sizeOf(f.getLongDouble(128), 32) == 16);
    CHECK(f.sizeOf(f.getLongDouble(80), 32) == 16);
    CHECK(f.sizeOf(f.getVoid(), 32) == 0);
    CHECK(f.sizeOf(f.getOpaque(), 32) == 0);

    // Alignment: power-of-two sizes align to themselves.
    CHECK(f.alignOf(f.getBool(), 32) == 1);
    CHECK(f.alignOf(f.getInt(8, true), 32) == 1);
    CHECK(f.alignOf(f.getInt(16, true), 32) == 2);
    CHECK(f.alignOf(f.getInt(32, true), 32) == 4);
    CHECK(f.alignOf(f.getInt(64, true), 32) == 8);
    CHECK(f.alignOf(f.getInt(128, true), 32) == 16);
    CHECK(f.alignOf(f.getFloat(), 32) == 4);
    CHECK(f.alignOf(f.getDouble(), 32) == 8);
}

void testPointerWidth() {
    TypeFactory f;
    const TypeId i32 = f.getInt(32, true);
    const TypeId p = f.getPointer(i32);
    // RV32 vs RV64 purely through ptrBits.
    CHECK(f.sizeOf(p, 32) == 4);
    CHECK(f.sizeOf(p, 64) == 8);
    CHECK(f.alignOf(p, 32) == 4);
    CHECK(f.alignOf(p, 64) == 8);
    // Same via ArchInfo descriptors.
    CHECK(f.sizeOf(p, rv32Arch()) == 4);
    CHECK(f.sizeOf(p, rv64Arch()) == 8);
    CHECK(f.sizeOf(p, x64Arch()) == 8);

    // Struct containing a pointer differs across targets.
    const TypeId s = f.getStruct("P", {mem("v", p), mem("x", i32)});
    CHECK(f.sizeOf(s, 32) == 8);   // ptr(4) + i32(4)
    CHECK(f.sizeOf(s, 64) == 16);  // ptr(8) + pad + i32(4) -> 16
    CHECK(f.alignOf(s, 32) == 4);
    CHECK(f.alignOf(s, 64) == 8);
}

void testAggregates() {
    TypeFactory f;
    const TypeId i8 = f.getInt(8, true);
    const TypeId u8 = f.getInt(8, false);
    const TypeId i16 = f.getInt(16, true);
    const TypeId u16 = f.getInt(16, false);
    const TypeId i32 = f.getInt(32, true);
    const TypeId u32 = f.getInt(32, false);

    // {i8, i32, i16}: packed offsets 0, 32, 64 bits -> 80 bits -> 10
    // bytes -> aligned to 4 -> 12.
    const TypeId s = f.getStruct("Mix",
        {mem("a", i8), mem("b", i32), mem("c", i16)});
    CHECK(f.sizeOf(s, 32) == 12);
    CHECK(f.alignOf(s, 32) == 4);

    // memberIndexAt: a=[0,8), b=[32,64), c=[64,80).
    CHECK(f.memberIndexAt(s, 0, 32) == 0);
    CHECK(f.memberIndexAt(s, 7, 32) == 0);
    CHECK(f.memberIndexAt(s, 8, 32) == -1);   // padding gap
    CHECK(f.memberIndexAt(s, 32, 32) == 1);
    CHECK(f.memberIndexAt(s, 63, 32) == 1);
    CHECK(f.memberIndexAt(s, 64, 32) == 2);
    CHECK(f.memberIndexAt(s, 79, 32) == 2);
    CHECK(f.memberIndexAt(s, 80, 32) == -1);
    CHECK(f.memberIndexAt(s, 0, 64) == 0);    // layout is ptrBits-stable here
    CHECK(f.memberByName(s, "b") == 1);
    CHECK(f.memberByName(s, "zzz") == -1);

    // Nested struct: Inner{i32 a; i16 b} -> 8 bytes, align 4.
    const TypeId inner = f.getStruct("Inner", {mem("a", i32), mem("b", i16)});
    CHECK(f.sizeOf(inner, 32) == 8);
    CHECK(f.alignOf(inner, 32) == 4);
    // Outer{Inner in; i8 tag} -> in[0,64) tag[64,72) -> 9 -> align4 -> 12.
    const TypeId outer = f.getStruct("Outer",
        {mem("in", inner), mem("tag", u8)});
    CHECK(f.sizeOf(outer, 32) == 12);
    CHECK(f.memberIndexAt(outer, 0, 32) == 0);
    CHECK(f.memberIndexAt(outer, 64, 32) == 1);
    // memberAt does NOT recurse into nested members (top level only).
    CHECK(f.memberIndexAt(inner, 32, 32) == 1);

    // Union: size = max member, all offsets 0.
    const TypeId u = f.getUnion("U", {mem("i", i32), mem("d", f.getDouble())});
    CHECK(f.sizeOf(u, 32) == 8);
    CHECK(f.alignOf(u, 32) == 8);
    CHECK(f.memberIndexAt(u, 0, 32) == 0);   // first match wins
    CHECK(f.memberIndexAt(u, 63, 32) == 1);  // only double spans bit 63

    // Array of struct and pointer to struct.
    const TypeId arr = f.getArray(inner, 3);
    CHECK(f.sizeOf(arr, 32) == 24);
    CHECK(f.alignOf(arr, 32) == 4);
    const TypeId parr = f.getPointer(inner);
    CHECK(f.sizeOf(parr, 32) == 4);
    CHECK(f.sizeOf(parr, 64) == 8);

    // Explicit member offsets are honored.
    const TypeId packed = f.getStruct("Packed",
        {mem("a", i32, 0), mem("b", i16, 128)});  // b at bit 128 = byte 16
    CHECK(f.sizeOf(packed, 32) == 20);  // 16 + 2 -> align 4 -> 20
    CHECK(f.memberIndexAt(packed, 128, 32) == 1);
}

void testBitfields() {
    TypeFactory f;
    const TypeId u32 = f.getInt(32, false);
    const TypeId u16 = f.getInt(16, false);

    // Explicitly-placed bitfields sharing a 32-bit container.
    const TypeId bf = f.getStruct("Flags", {
        mem("a", u32, 0, 3),
        mem("b", u32, 3, 5),
        mem("c", u16, 8, 9),
    });
    // maxEnd = 8+9 = 17 bits -> 3 bytes -> align 4 -> 4.
    CHECK(f.sizeOf(bf, 32) == 4);
    CHECK(f.memberIndexAt(bf, 0, 32) == 0);
    CHECK(f.memberIndexAt(bf, 2, 32) == 0);
    CHECK(f.memberIndexAt(bf, 3, 32) == 1);   // b starts at bit 3
    CHECK(f.memberIndexAt(bf, 7, 32) == 1);
    CHECK(f.memberIndexAt(bf, 8, 32) == 2);   // c starts at bit 8
    CHECK(f.memberIndexAt(bf, 16, 32) == 2);
    CHECK(f.memberIndexAt(bf, 17, 32) == -1);

    // Bitfield member mixed with a normal member.
    const TypeId mix = f.getStruct("MixBF", {
        mem("x", u32, 0),
        mem("flag", u32, 32, 1),
        mem("y", u16),   // no offset -> packed after max end (bit 33 ->
                         // aligned to 16 -> bit 48)
    });
    CHECK(f.memberIndexAt(mix, 32, 32) == 1);
    CHECK(f.memberIndexAt(mix, 48, 32) == 2);
    CHECK(f.sizeOf(mix, 32) >= 8);
}

void testRecursiveTypes() {
    TypeFactory f;
    const TypeId i32 = f.getInt(32, true);
    // struct Node { i32 val; struct Node* next; }
    const TypeId nodeFwd = f.getIncompleteStruct("Node");
    CHECK(f.isAggregate(nodeFwd));
    CHECK(f.sizeOf(nodeFwd, 32) == 0);        // incomplete: unsized
    const TypeId nodePtr = f.getPointer(nodeFwd);
    const TypeId node = f.completeStruct(nodeFwd, {
        mem("val", i32), mem("next", nodePtr)});
    CHECK(node == nodeFwd);
    CHECK(!f.type(node).forwardDeclared);
    CHECK(f.sizeOf(node, 32) == 8);           // i32 + ptr32
    CHECK(f.sizeOf(node, 64) == 16);          // i32 + pad + ptr64
    CHECK(f.typeName(node) == "struct Node");

    // getStruct on an already-declared tag completes the forward decl.
    TypeFactory g;
    const TypeId fwd = g.getIncompleteStruct("List");
    const TypeId done = g.getStruct("List", {mem("v", g.getInt(32, false))});
    CHECK(done == fwd);
    CHECK(g.sizeOf(done, 32) == 4);

    // By-value self-containment is rejected (infinite size).
    TypeFactory h;
    const TypeId bad = h.getIncompleteStruct("Bad");
    CHECK(h.completeStruct(bad, {mem("self", bad)}) == kInvalidTypeId);
    CHECK(h.type(bad).forwardDeclared);       // still incomplete
    // Indirect by-value cycle through another struct is also rejected.
    TypeFactory h2;
    const TypeId a = h2.getIncompleteStruct("A");
    const TypeId b = h2.getIncompleteStruct("B");
    // B contains A by value (ok so far), then A contains B -> cycle.
    CHECK(h2.completeStruct(b, {mem("a", a)}) != kInvalidTypeId);
    CHECK(h2.completeStruct(a, {mem("b", b)}) == kInvalidTypeId);
    // Pointer cycle is fine.
    const TypeId c = h2.getIncompleteStruct("C");
    const TypeId cp = h2.getPointer(c);
    CHECK(h2.completeStruct(c, {mem("next", cp)}) != kInvalidTypeId);
}

void testTypedefs() {
    TypeFactory f;
    const TypeId i32 = f.getInt(32, true);
    const TypeId u64 = f.getInt(64, false);
    const TypeId a = f.getTypedef("A", i32);
    const TypeId b = f.getTypedef("B", a);
    const TypeId c = f.getTypedef("C", b);
    CHECK(f.resolve(a) == i32);
    CHECK(f.resolve(c) == i32);
    CHECK(f.isInteger(c));
    CHECK(f.isInteger(b));
    CHECK(f.sizeOf(c, 32) == 4);
    CHECK(f.alignOf(c, 32) == 4);
    CHECK(f.typeName(c) == "C");               // alias keeps its spelling
    CHECK(f.typeName(f.resolve(c)) == "int32_t");

    // Typedef to pointer/struct resolves through for predicates.
    const TypeId sp = f.getTypedef("NodePtr", f.getPointer(f.getOpaque("N")));
    CHECK(f.isPointer(sp));
    CHECK(!f.isInteger(sp));

    // Pure typedef cycle terminates: A->B, B->A. (Construct via
    // incomplete struct is not possible for typedefs; emulate by direct
    // cycle check — resolve must bound its steps.)
    // There is no public API to create a typedef cycle, so just verify
    // resolve is total on a long chain.
    TypeId cur = i32;
    for (int i = 0; i < 100; ++i)
        cur = f.getTypedef("T" + std::to_string(i), cur);
    CHECK(f.resolve(cur) == i32);
    CHECK(f.sizeOf(cur, 64) == 4);
}

void testFuncProtoAndMisc() {
    TypeFactory f;
    const TypeId i32 = f.getInt(32, true);
    const TypeId u32 = f.getInt(32, false);
    const TypeId vp = f.getPointer(f.getVoid());
    const TypeId fp = f.getFuncProto(i32, {i32, vp}, CallConv::Cdecl, true);
    CHECK(f.isFunction(fp));
    CHECK(f.sizeOf(fp, 32) == 0);
    CHECK(f.typeName(fp) == "int32_t(int32_t, void*, ...)");

    // Pointer to function renders in declarator position.
    const TypeId fpPtr = f.getPointer(fp);
    CHECK(f.typeName(fpPtr) == "int32_t(*)(int32_t, void*, ...)");
    CHECK(f.isPointer(fpPtr));
    CHECK(f.isFunction(fpPtr) == false);

    // Enum resolves size through its underlying type.
    const TypeId e = f.getEnum("Color", u32);
    CHECK(f.isEnum(e));
    CHECK(f.sizeOf(e, 32) == 4);
    CHECK(f.alignOf(e, 32) == 4);
    CHECK(f.typeName(e) == "enum Color");

    // Array names.
    CHECK(f.typeName(f.getArray(i32, 4)) == "int32_t[4]");
    CHECK(f.typeName(f.getArray(i32, kUnknownArrayCount)) == "int32_t[]");
    CHECK(f.typeName(f.getArray(f.getArray(i32, 2), 3)) ==
          "(int32_t[2])[3]");

    // Scalar/aggregate/pointer predicates.
    CHECK(f.isInteger(i32) && !f.isInteger(f.getBool()));
    CHECK(f.isFloat(f.getFloat()) && f.isFloat(f.getDouble()) &&
          f.isFloat(f.getLongDouble()));
    CHECK(!f.isFloat(i32));
    CHECK(f.isVoid(f.getVoid()));
    CHECK(!f.isVoid(i32));
    CHECK(f.isPointer(vp));
    CHECK(f.isArray(f.getArray(i32, 1)));
    const TypeId s = f.getStruct("S", {mem("x", i32)});
    CHECK(f.isAggregate(s));
    CHECK(!f.isAggregate(i32));
    CHECK(f.isOpaque(f.getOpaque("tag")));
    CHECK(f.isOpaque(kInvalidTypeId));
    CHECK(!f.valid(kInvalidTypeId));
    CHECK(f.kind(kInvalidTypeId) == TypeKind::Opaque);
    CHECK(f.typeName(kInvalidTypeId) == "opaque");
    CHECK(f.sizeOf(kInvalidTypeId, 32) == 0);
    CHECK(f.memberIndexAt(i32, 0, 32) == -1);   // non-aggregate
    CHECK(f.memberIndexAt(kInvalidTypeId, 0, 32) == -1);

    // Unsigned 64 and unusual widths.
    const TypeId u64 = f.getInt(64, false);
    CHECK(f.typeName(u64) == "uint64_t");
    CHECK(f.typeName(f.getInt(128, true)) == "__int128");
    CHECK(f.typeName(f.getInt(128, false)) == "unsigned __int128");
    CHECK(f.typeName(f.getInt(24, true)) == "int24_t");
    CHECK(f.typeName(f.getPointer(u64)) == "uint64_t*");
    CHECK(f.typeName(f.getBool()) == "bool");
    CHECK(f.typeName(f.getFloat()) == "float");
    CHECK(f.typeName(f.getDouble()) == "double");
    CHECK(f.typeName(f.getLongDouble()) == "long double");
    CHECK(f.typeName(f.getVoid()) == "void");
    CHECK(f.typeName(f.getOpaque("blob")) == "blob");
    CHECK(f.typeName(f.getOpaque()) == "opaque");
}

void testInterproceduralCallerToCallee() {
    const ArchInfo arch = rv32Arch();
    const uint32_t a0 = arch.conv.intArgRegAt(0);
    const uint32_t a1 = arch.conv.intArgRegAt(1);
    const uint32_t t0 = arch.conv.intArgRegAt(2);

    // Caller dereferences a1 as a 1-byte pointer and passes a1 to callee(a0, a1).
    Function caller;
    caller.name = "caller";
    caller.address = 0x1000;
    {
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x100c;
        b.stmts.push_back(Stmt::makeAssign(t0, Expr::makeLoad(Expr::makeReg(a1), 1, false)));
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(a0), Expr::makeReg(a1)}));
        b.term.kind = TermKind::Return;
        caller.blocks.push_back(std::move(b));
    }

    // Callee is a bare passthrough stub with no direct dereference of a1.
    Function callee;
    callee.name = "callee";
    callee.address = 0x2000;
    {
        BasicBlock b;
        b.id = 0; b.start = 0x2000; b.end = 0x2004;
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(a1);
        callee.blocks.push_back(std::move(b));
    }

    std::unordered_map<Addr, std::string> callReturns;
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> callParams;
    propagateInterproceduralTypes({caller, callee}, callReturns, callParams, arch, 8);
    CHECK(callParams[0x2000][a1] == "uint8_t *");
    CHECK(callReturns[0x2000] == "uint8_t *");

    // Named struct pointer seeded on caller propagates forward to callee.
    std::unordered_map<Addr, std::string> sret;
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> sparams;
    sparams[0x1000][a1] = "struct Node *";
    propagateInterproceduralTypes({caller, callee}, sret, sparams, arch, 8);
    CHECK(sparams[0x2000][a1] == "struct Node *");
    CHECK(sret[0x2000] == "struct Node *");
}

void testInterproceduralCalleeToCaller() {
    const ArchInfo arch = rv32Arch();
    const uint32_t a0 = arch.conv.intArgRegAt(0);
    const uint32_t a1 = arch.conv.intArgRegAt(1);
    const uint32_t t0 = arch.conv.intArgRegAt(2);

    // Callee computes unsigned divu into a0 and loads a byte from a1.
    Function callee;
    callee.name = "callee";
    callee.address = 0x2000;
    {
        BasicBlock b;
        b.id = 0; b.start = 0x2000; b.end = 0x200c;
        b.stmts.push_back(Stmt::makeAssign(t0, Expr::makeLoad(Expr::makeReg(a1), 1, false)));
        b.stmts.push_back(Stmt::makeAssign(a0, Expr::makeBin(BinOp::DivU, Expr::makeReg(a0), Expr::makeImm(4))));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(a0);
        callee.blocks.push_back(std::move(b));
    }

    // Wrapper forwards a0/a1 to callee and returns callee's return value.
    Function wrapper;
    wrapper.name = "wrapper";
    wrapper.address = 0x1000;
    {
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1008;
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(a0), Expr::makeReg(a1)}));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(a0);
        wrapper.blocks.push_back(std::move(b));
    }

    std::unordered_map<Addr, std::string> callReturns;
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> callParams;
    propagateInterproceduralTypes({wrapper, callee}, callReturns, callParams, arch, 8);
    CHECK(callReturns[0x2000] == "uint32_t");
    CHECK(callReturns[0x1000] == "uint32_t");
    CHECK(callParams[0x2000][a1] == "uint8_t *");
    CHECK(callParams[0x1000][a1] == "uint8_t *");
}

void testInterproceduralCyclesAndConflicts() {
    const ArchInfo arch = rv32Arch();
    const uint32_t a0 = arch.conv.intArgRegAt(0);
    const uint32_t a1 = arch.conv.intArgRegAt(1);

    // Mutually recursive pair f <-> g plus self-recursion f -> f.
    Function f;
    f.name = "f";
    f.address = 0x3000;
    {
        BasicBlock b;
        b.id = 0; b.start = 0x3000; b.end = 0x300c;
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x4000), {Expr::makeReg(a0), Expr::makeReg(a1)}));
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x3000), {Expr::makeReg(a0), Expr::makeReg(a1)}));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(a0);
        f.blocks.push_back(std::move(b));
    }

    Function g;
    g.name = "g";
    g.address = 0x4000;
    {
        BasicBlock b;
        b.id = 0; b.start = 0x4000; b.end = 0x4008;
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x3000), {Expr::makeReg(a0), Expr::makeReg(a1)}));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(a0);
        g.blocks.push_back(std::move(b));
    }

    // Conflicting named struct pointers latch monotonically to generic int32_t *.
    std::unordered_map<Addr, std::string> ret1;
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> params1;
    params1[0x3000][a1] = "struct Foo *";
    params1[0x4000][a1] = "struct Bar *";
    propagateInterproceduralTypes({f, g}, ret1, params1, arch, 8);
    CHECK(params1[0x3000][a1] == "int32_t *");
    CHECK(params1[0x4000][a1] == "int32_t *");

    // Conflicting pointer vs non-default scalar latches monotonically to Top (int32_t).
    std::unordered_map<Addr, std::string> ret2;
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> params2;
    params2[0x3000][a1] = "uint8_t *";
    params2[0x4000][a1] = "uint32_t";
    propagateInterproceduralTypes({f, g}, ret2, params2, arch, 8);
    CHECK(params2[0x3000][a1] == "int32_t");
    CHECK(params2[0x4000][a1] == "int32_t");

    // maxIterations <= 0 clamps safely to 1 and terminates without crashing.
    std::unordered_map<Addr, std::string> ret3;
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> params3;
    params3[0x3000][a1] = "uint16_t *";
    propagateInterproceduralTypes({f, g}, ret3, params3, arch, 0);
    CHECK(params3[0x4000][a1] == "uint16_t *");
}

}  // namespace

int main() {
    testConstructionDedup();
    testScalarLayout();
    testPointerWidth();
    testAggregates();
    testBitfields();
    testRecursiveTypes();
    testTypedefs();
    testFuncProtoAndMisc();
    testInterproceduralCallerToCallee();
    testInterproceduralCalleeToCaller();
    testInterproceduralCyclesAndConflicts();
    if (failures == 0) {
        std::printf("typefactory_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "typefactory_tests: %d check(s) failed\n", failures);
    return 1;
}
