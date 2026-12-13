// C11 header parser tests (Phase 3 WS1): parseCHeader over the C11
// declaration subset — scalars, tags (struct/union/enum), typedefs,
// bitfields, function pointers, arrays, multi-declarators, pointer
// qualifiers, comments/preprocessor lines, function bodies, located
// errors, and ParseOptions caps. CHECK-macro style like
// typefactory_tests.cpp.
#include "dc/cheader.hpp"
#include "dc/typefactory.hpp"

#include <cstdint>
#include <cstdio>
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

struct Fixture {
    TypeFactory tf;
    ParseOptions opts;
};

const CheaderDecl* findDecl(const CheaderResult& r, CheaderDeclKind k,
                            const std::string& name) {
    for (const CheaderDecl& d : r.decls)
        if (d.kind == k && d.name == name) return &d;
    return nullptr;
}
size_t countKind(const CheaderResult& r, CheaderDeclKind k) {
    size_t n = 0;
    for (const CheaderDecl& d : r.decls)
        if (d.kind == k) ++n;
    return n;
}

TypeId resolveTo(const TypeFactory& tf, TypeId id) { return tf.resolve(id); }

void testScalars() {
    Fixture f;
    auto r = parseCHeader(
        "int a;\n"
        "unsigned int b;\n"
        "signed char c;\n"
        "unsigned char d;\n"
        "short e;\n"
        "unsigned short f2;\n"
        "long g;\n"
        "unsigned long h;\n"
        "long long i;\n"
        "unsigned long long j;\n"
        "float k;\n"
        "double l;\n"
        "long double m;\n"
        "_Bool n;\n"
        "void *p;\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) return;
    CHECK(r->decls.size() == 15);
    const CheaderDecl* a = findDecl(*r, CheaderDeclKind::Var, "a");
    CHECK(a != nullptr);
    if (a) {
        CHECK(f.tf.kind(f.tf.resolve(a->type)) == TypeKind::Int);
        CHECK(f.tf.type(f.tf.resolve(a->type)).widthBits == 32);
        CHECK(f.tf.type(f.tf.resolve(a->type)).isSigned);
    }
    const CheaderDecl* g = findDecl(*r, CheaderDeclKind::Var, "g");
    CHECK(g != nullptr);
    if (g) {
        // LP64 default: long == 64 bits.
        CHECK(f.tf.type(f.tf.resolve(g->type)).widthBits == 64);
    }
    const CheaderDecl* h = findDecl(*r, CheaderDeclKind::Var, "h");
    if (h) {
        const TypeNode& n = f.tf.type(f.tf.resolve(h->type));
        CHECK(n.widthBits == 64 && !n.isSigned);
    }
    const CheaderDecl* i = findDecl(*r, CheaderDeclKind::Var, "i");
    if (i) CHECK(f.tf.type(f.tf.resolve(i->type)).widthBits == 64);
    const CheaderDecl* l = findDecl(*r, CheaderDeclKind::Var, "l");
    if (l) CHECK(f.tf.kind(f.tf.resolve(l->type)) == TypeKind::Double);
    const CheaderDecl* m = findDecl(*r, CheaderDeclKind::Var, "m");
    if (m) {
        const TypeNode& n = f.tf.type(f.tf.resolve(m->type));
        CHECK(n.kind == TypeKind::LongDouble && n.widthBits == 128);
    }
    const CheaderDecl* n = findDecl(*r, CheaderDeclKind::Var, "n");
    if (n) CHECK(f.tf.kind(f.tf.resolve(n->type)) == TypeKind::Bool);
    const CheaderDecl* p = findDecl(*r, CheaderDeclKind::Var, "p");
    if (p) {
        const TypeId rt = f.tf.resolve(p->type);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        CHECK(f.tf.kind(f.tf.resolve(f.tf.type(rt).child)) == TypeKind::Void);
    }
}

void testLongDoubleBitsAndLLP64() {
    Fixture f;
    f.opts.longBits = 32;        // LLP64 (Windows)
    f.opts.longDoubleBits = 80;  // x87 extended
    auto r = parseCHeader("long a; long double b;", f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) return;
    const CheaderDecl* a = findDecl(*r, CheaderDeclKind::Var, "a");
    if (a) CHECK(f.tf.type(f.tf.resolve(a->type)).widthBits == 32);
    const CheaderDecl* b = findDecl(*r, CheaderDeclKind::Var, "b");
    if (b) {
        const TypeNode& n = f.tf.type(f.tf.resolve(b->type));
        CHECK(n.kind == TypeKind::LongDouble && n.widthBits == 80);
    }
    // longDoubleBits <= 64 degrades to plain double (MSVC semantics).
    Fixture f2;
    f2.opts.longDoubleBits = 64;
    auto r2 = parseCHeader("long double x;", f2.tf, f2.opts);
    CHECK(r2.ok);
    if (r2.ok) {
        const CheaderDecl* x = findDecl(*r2, CheaderDeclKind::Var, "x");
        if (x) CHECK(f2.tf.kind(f2.tf.resolve(x->type)) == TypeKind::Double);
    }
}

void testTypedefs() {
    Fixture f;
    auto r = parseCHeader(
        "typedef int myint;\n"
        "typedef unsigned int uint;\n"
        "typedef myint myint2;\n"
        "typedef int (*cmp)(const void *, const void *);\n"
        "typedef int Arr[4];\n"
        "myint a;\n"
        "uint b;\n"
        "cmp c;\n"
        "Arr d;\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) return;
    const CheaderDecl* td = findDecl(*r, CheaderDeclKind::Type, "myint");
    CHECK(td != nullptr);
    if (td) {
        CHECK(f.tf.kind(td->type) == TypeKind::Typedef);
        CHECK(f.tf.type(td->type).name == "myint");
        CHECK(f.tf.kind(f.tf.resolve(td->type)) == TypeKind::Int);
    }
    const CheaderDecl* c = findDecl(*r, CheaderDeclKind::Type, "cmp");
    CHECK(c != nullptr);
    if (c) {
        const TypeId rt = f.tf.resolve(c->type);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        CHECK(f.tf.kind(f.tf.resolve(f.tf.type(rt).child)) ==
              TypeKind::FuncProto);
    }
    const CheaderDecl* d = findDecl(*r, CheaderDeclKind::Type, "Arr");
    CHECK(d != nullptr);
    if (d) {
        const TypeId rt = f.tf.resolve(d->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        CHECK(f.tf.type(rt).arrayCount == 4);
    }
    const CheaderDecl* a = findDecl(*r, CheaderDeclKind::Var, "a");
    if (a) {
        CHECK(f.tf.typeName(f.tf.resolve(a->type)) == "int32_t");
    }
    // typedef'd name usable as a type again (chain).
    const CheaderDecl* td2 = findDecl(*r, CheaderDeclKind::Type, "myint2");
    CHECK(td2 != nullptr);
    if (td2) CHECK(f.tf.kind(f.tf.resolve(td2->type)) == TypeKind::Int);
}

void testPredefinedTypes() {
    Fixture f;
    auto r = parseCHeader(
        "uint32_t a;\n"
        "size_t b;\n"
        "int64_t c;\n"
        "uintptr_t d;\n",
        f.tf, f.opts);
    CHECK(r.ok);  // predefinedTypes defaults to true
    if (!r.ok) return;
    const CheaderDecl* a = findDecl(*r, CheaderDeclKind::Var, "a");
    if (a) {
        const TypeNode& n = f.tf.type(f.tf.resolve(a->type));
        CHECK(n.kind == TypeKind::Int && n.widthBits == 32 && !n.isSigned);
    }
    const CheaderDecl* b = findDecl(*r, CheaderDeclKind::Var, "b");
    if (b) {
        const TypeNode& n = f.tf.type(f.tf.resolve(b->type));
        CHECK(n.kind == TypeKind::Int && n.widthBits == 64 && !n.isSigned);
    }

    // predefinedTypes=false -> unknown type names are errors (strict).
    Fixture f2;
    f2.opts.predefinedTypes = false;
    auto r2 = parseCHeader("uint32_t a;", f2.tf, f2.opts);
    CHECK(!r2.ok);
    if (!r2.ok) CHECK(r2.error.find("line") != std::string::npos);

    // seedStandardCTypedefs is idempotent (TypeFactory interning dedups).
    Fixture f3;
    const size_t before = f3.tf.count();
    seedStandardCTypedefs(f3.tf);
    const size_t after1 = f3.tf.count();
    seedStandardCTypedefs(f3.tf);
    CHECK(f3.tf.count() == after1);
    CHECK(after1 > before);
}

void testStructUnion() {
    Fixture f;
    auto r = parseCHeader(
        "struct Point { int x; int y; };\n"
        "union U { int i; float f; };\n"
        "struct Empty {};\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) return;
    const CheaderDecl* pt = findDecl(*r, CheaderDeclKind::Type, "Point");
    CHECK(pt != nullptr);
    if (pt) {
        CHECK(f.tf.kind(pt->type) == TypeKind::Struct);
        CHECK(f.tf.typeName(pt->type) == "struct Point");
        CHECK(f.tf.sizeOf(pt->type, 64) == 8);
        CHECK(f.tf.memberByName(pt->type, "x") == 0);
        CHECK(f.tf.memberByName(pt->type, "y") == 1);
        CHECK(f.tf.memberByName(pt->type, "zzz") == -1);
    }
    const CheaderDecl* u = findDecl(*r, CheaderDeclKind::Type, "U");
    CHECK(u != nullptr);
    if (u) {
        CHECK(f.tf.kind(u->type) == TypeKind::Union);
        CHECK(f.tf.sizeOf(u->type, 64) == 4);
        CHECK(f.tf.typeName(u->type) == "union U");
    }
    const CheaderDecl* e = findDecl(*r, CheaderDeclKind::Type, "Empty");
    CHECK(e != nullptr);
}

void testForwardAndRecursiveStruct() {
    Fixture f;
    auto r = parseCHeader(
        "struct Node { int val; struct Node *next; };\n"
        "struct Fwd;\n"
        "struct Fwd { int x; };\n"
        "struct Node *head;\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) return;
    const CheaderDecl* node = findDecl(*r, CheaderDeclKind::Type, "Node");
    CHECK(node != nullptr);
    if (node) {
        CHECK(!f.tf.type(node->type).forwardDeclared);
        // int32 + padding + ptr64 -> 16 bytes on LP64.
        CHECK(f.tf.sizeOf(node->type, 64) == 16);
        CHECK(f.tf.memberByName(node->type, "next") == 1);
    }
    // Forward decl emits a Type decl; the definition completes the same id.
    const CheaderDecl* fwd1 = findDecl(*r, CheaderDeclKind::Type, "Fwd");
    CHECK(fwd1 != nullptr);
    const CheaderDecl* head = findDecl(*r, CheaderDeclKind::Var, "head");
    CHECK(head != nullptr);
    if (head) CHECK(f.tf.isPointer(head->type));
}

void testNestedAndAnonymousMembers() {
    Fixture f;
    auto r = parseCHeader(
        "struct Inner { int a; };\n"
        "struct Outer {\n"
        "  struct Inner in;\n"
        "  struct { int tag; } anon;\n"
        "  union { int i; float f; };\n"
        "  int tail;\n"
        "};\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* o = findDecl(*r, CheaderDeclKind::Type, "Outer");
    CHECK(o != nullptr);
    if (o) {
        CHECK(f.tf.memberByName(o->type, "in") == 0);
        CHECK(f.tf.memberByName(o->type, "anon") == 1);
        CHECK(f.tf.memberByName(o->type, "tail") == 3);
        // Anonymous union member has empty name at index 2.
        CHECK(f.tf.type(o->type).members.size() == 4);
        CHECK(f.tf.type(o->type).members[2].name.empty());
        CHECK(f.tf.kind(f.tf.resolve(f.tf.type(o->type).members[2].type)) ==
              TypeKind::Union);
        CHECK(f.tf.sizeOf(o->type, 64) > 0);
    }
}

void testEnum() {
    Fixture f;
    auto r = parseCHeader(
        "enum Color { RED, GREEN = 5, BLUE, ALPHA = (1 << 4) | 2 };\n"
        "enum Color c;\n"
        "int sized[BLUE + 1];\n"
        "int sized2[ALPHA];\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* col = findDecl(*r, CheaderDeclKind::Type, "Color");
    CHECK(col != nullptr);
    if (col) {
        CHECK(f.tf.kind(col->type) == TypeKind::Enum);
        CHECK(f.tf.typeName(col->type) == "enum Color");
        CHECK(f.tf.sizeOf(col->type, 64) == 4);
    }
    // Enum constants feed the const-expr evaluator: BLUE = 6,
    // ALPHA = (1<<4)|2 = 18.
    const CheaderDecl* s1 = findDecl(*r, CheaderDeclKind::Var, "sized");
    if (s1) {
        const TypeId rt = f.tf.resolve(s1->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        CHECK(f.tf.type(rt).arrayCount == 7);  // BLUE+1 = 6+1
    }
    const CheaderDecl* s2 = findDecl(*r, CheaderDeclKind::Var, "sized2");
    if (s2) {
        const TypeId rt = f.tf.resolve(s2->type);
        CHECK(f.tf.type(rt).arrayCount == 18);
    }
    const CheaderDecl* c = findDecl(*r, CheaderDeclKind::Var, "c");
    if (c) CHECK(f.tf.kind(f.tf.resolve(c->type)) == TypeKind::Enum);
}

void testBitfields() {
    Fixture f;
    auto r = parseCHeader(
        "struct Flags {\n"
        "  unsigned a : 3;\n"
        "  unsigned b : 5;\n"
        "  int c;\n"
        "  unsigned d : 1;\n"
        "  unsigned : 0;\n"
        "  unsigned e : 2;\n"
        "  unsigned : 7;\n"   // unnamed bitfield
        "};\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* fl = findDecl(*r, CheaderDeclKind::Type, "Flags");
    CHECK(fl != nullptr);
    if (!fl) return;
    const TypeNode& n = f.tf.type(fl->type);
    // `: 0` emits no member: a, b, c, d, e, unnamed(:7) = 6 members.
    CHECK(n.members.size() == 6);
    if (n.members.size() == 6) {
        CHECK(n.members[0].name == "a" && n.members[0].bitWidth == 3);
        CHECK(n.members[0].offsetBits == 0);
        CHECK(n.members[1].name == "b" && n.members[1].bitWidth == 5);
        CHECK(n.members[1].offsetBits == 3);
        // Normal member forces bitCursor to the end of the 32-bit
        // container -> byte offset 4.
        CHECK(n.members[2].name == "c" && n.members[2].bitWidth == 0);
        CHECK(n.members[2].offsetBits == 32);
        CHECK(n.members[3].name == "d");
        CHECK(n.members[3].offsetBits == 64);
        // `: 0` forced a new container; e starts a fresh 32-bit unit
        // aligned at bit 96.
        CHECK(n.members[4].name == "e");
        CHECK(n.members[4].offsetBits == 96);
        CHECK(n.members[5].name.empty());
        CHECK(n.members[5].offsetBits == 98);
        CHECK(n.members[5].bitWidth == 7);
    }
    // maxEnd = 105 bits -> 14 bytes -> align 4 -> 16.
    CHECK(f.tf.sizeOf(fl->type, 64) == 16);
}

void testFunctions() {
    Fixture f;
    auto r = parseCHeader(
        "int add(int a, int b);\n"
        "void nothing(void);\n"
        "int variadic(const char *fmt, ...);\n"
        "int twice(int x) { return x * 2; }\n"
        "static inline unsigned long counter(void) { return 0; }\n"
        "int (*signal_handler)(int);\n"
        "int apply(int (*fn)(int), int v);\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* add = findDecl(*r, CheaderDeclKind::Func, "add");
    CHECK(add != nullptr);
    if (add) {
        CHECK(f.tf.kind(add->type) == TypeKind::FuncProto);
        const TypeNode& n = f.tf.type(add->type);
        CHECK(n.params.size() == 2);
        CHECK(f.tf.typeName(add->type).find("int32_t(int32_t, int32_t)") ==
              0);
        CHECK(f.tf.type(n.ret) .kind == TypeKind::Int);
    }
    const CheaderDecl* no = findDecl(*r, CheaderDeclKind::Func, "nothing");
    if (no) {
        CHECK(f.tf.type(no->type).params.empty());
        CHECK(f.tf.type(no->type).callConv == CallConv::Cdecl);
    }
    const CheaderDecl* va = findDecl(*r, CheaderDeclKind::Func, "variadic");
    if (va) {
        CHECK(f.tf.type(va->type).variadic);
        CHECK(f.tf.type(va->type).params.size() == 1);
    }
    const CheaderDecl* tw = findDecl(*r, CheaderDeclKind::Func, "twice");
    CHECK(tw != nullptr);  // definition keeps its signature
    const CheaderDecl* co = findDecl(*r, CheaderDeclKind::Func, "counter");
    CHECK(co != nullptr);
    if (co) {
        const TypeNode& n = f.tf.type(co->type);
        CHECK(n.ret != kInvalidTypeId);
        CHECK(f.tf.type(f.tf.resolve(n.ret)).widthBits == 64);
    }
    const CheaderDecl* sh = findDecl(*r, CheaderDeclKind::Var, "signal_handler");
    CHECK(sh != nullptr);
    if (sh) {
        const TypeId rt = f.tf.resolve(sh->type);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        const TypeId fp = f.tf.resolve(f.tf.type(rt).child);
        CHECK(f.tf.kind(fp) == TypeKind::FuncProto);
        CHECK(f.tf.type(fp).params.size() == 1);
    }
    const CheaderDecl* ap = findDecl(*r, CheaderDeclKind::Func, "apply");
    if (ap) {
        const TypeNode& n = f.tf.type(ap->type);
        CHECK(n.params.size() == 2);
        // First param decays to pointer-to-function.
        const TypeId p0 = f.tf.resolve(n.params[0]);
        CHECK(f.tf.kind(p0) == TypeKind::Ptr);
        CHECK(f.tf.kind(f.tf.resolve(f.tf.type(p0).child)) ==
              TypeKind::FuncProto);
    }
}

void testFunctionReturningFnPtr() {
    Fixture f;
    // int (*make(void))(int);  ==  function(void) returning
    // pointer to function(int) returning int.
    auto r = parseCHeader("int (*make(void))(int);\n", f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* m = findDecl(*r, CheaderDeclKind::Func, "make");
    CHECK(m != nullptr);
    if (!m) return;
    const TypeNode& n = f.tf.type(m->type);
    CHECK(n.params.empty());  // void params
    // Return type: pointer to FuncProto(int)->int.
    const TypeId ret = f.tf.resolve(n.ret);
    CHECK(f.tf.kind(ret) == TypeKind::Ptr);
    if (f.tf.kind(ret) == TypeKind::Ptr) {
        const TypeId fp = f.tf.resolve(f.tf.type(ret).child);
        CHECK(f.tf.kind(fp) == TypeKind::FuncProto);
        if (f.tf.kind(fp) == TypeKind::FuncProto) {
            CHECK(f.tf.type(fp).params.size() == 1);
            CHECK(f.tf.type(f.tf.resolve(f.tf.type(fp).ret)).widthBits ==
                  32);
        }
    }
}

void testArraysAndDeclarators() {
    Fixture f;
    auto r = parseCHeader(
        "int arr[10];\n"
        "int m[2][3];\n"
        "int u[];\n"
        "extern int e[4];\n"
        "int a, b[4], *p;\n"
        "char * const * volatile q;\n"
        "int (*ap)[3];\n"
        "int *fparray[2];\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* arr = findDecl(*r, CheaderDeclKind::Var, "arr");
    if (arr) {
        const TypeId rt = f.tf.resolve(arr->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        CHECK(f.tf.type(rt).arrayCount == 10);
        CHECK(f.tf.sizeOf(rt, 64) == 40);
    }
    const CheaderDecl* m = findDecl(*r, CheaderDeclKind::Var, "m");
    if (m) {
        const TypeId rt = f.tf.resolve(m->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        CHECK(f.tf.type(rt).arrayCount == 2);
        const TypeId inner = f.tf.resolve(f.tf.type(rt).child);
        CHECK(f.tf.kind(inner) == TypeKind::Array);
        CHECK(f.tf.type(inner).arrayCount == 3);
        CHECK(f.tf.sizeOf(rt, 64) == 24);
    }
    const CheaderDecl* u = findDecl(*r, CheaderDeclKind::Var, "u");
    if (u) {
        const TypeId rt = f.tf.resolve(u->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        CHECK(f.tf.type(rt).arrayCount == kUnknownArrayCount);
    }
    // Multi-declarator.
    CHECK(findDecl(*r, CheaderDeclKind::Var, "a") != nullptr);
    CHECK(findDecl(*r, CheaderDeclKind::Var, "b") != nullptr);
    CHECK(findDecl(*r, CheaderDeclKind::Var, "p") != nullptr);
    const CheaderDecl* b = findDecl(*r, CheaderDeclKind::Var, "b");
    if (b) CHECK(f.tf.type(f.tf.resolve(b->type)).arrayCount == 4);
    // Pointer qualifiers absorbed.
    const CheaderDecl* q = findDecl(*r, CheaderDeclKind::Var, "q");
    if (q) {
        TypeId rt = f.tf.resolve(q->type);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        rt = f.tf.resolve(f.tf.type(rt).child);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        CHECK(f.tf.kind(f.tf.resolve(f.tf.type(rt).child)) ==
              TypeKind::Int);
    }
    // Pointer to array.
    const CheaderDecl* ap = findDecl(*r, CheaderDeclKind::Var, "ap");
    if (ap) {
        const TypeId rt = f.tf.resolve(ap->type);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        const TypeId arr = f.tf.resolve(f.tf.type(rt).child);
        CHECK(f.tf.kind(arr) == TypeKind::Array);
        CHECK(f.tf.type(arr).arrayCount == 3);
    }
    // Array of pointers.
    const CheaderDecl* fa = findDecl(*r, CheaderDeclKind::Var, "fparray");
    if (fa) {
        const TypeId rt = f.tf.resolve(fa->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        const TypeId elem = f.tf.resolve(f.tf.type(rt).child);
        CHECK(f.tf.kind(elem) == TypeKind::Ptr);
    }
}

void testCommentsAndPreprocessor() {
    Fixture f;
    auto r = parseCHeader(
        "#define MAX 10\n"
        "#include <stdio.h>\n"
        "// line comment\n"
        "int a; /* block\n"
        "       comment */ int b;\n"
        "#define MULTI(x) \\\n"
        "    ((x) * 2)\n"
        "int c;\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    CHECK(findDecl(*r, CheaderDeclKind::Var, "a") != nullptr);
    CHECK(findDecl(*r, CheaderDeclKind::Var, "b") != nullptr);
    CHECK(findDecl(*r, CheaderDeclKind::Var, "c") != nullptr);
    CHECK(countKind(*r, CheaderDeclKind::Var) == 3);
}

void testStorageClassesAndQualifiers() {
    Fixture f;
    auto r = parseCHeader(
        "extern int g;\n"
        "static int s;\n"
        "register int rr;\n"
        "const int ci;\n"
        "volatile unsigned long vu;\n"
        "_Thread_local int tl;\n"
        "_Noreturn void die(void);\n"
        "inline int twice2(int x) { return x + x; }\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    CHECK(findDecl(*r, CheaderDeclKind::Var, "g") != nullptr);
    CHECK(findDecl(*r, CheaderDeclKind::Var, "ci") != nullptr);
    const CheaderDecl* die = findDecl(*r, CheaderDeclKind::Func, "die");
    CHECK(die != nullptr);
    if (die) CHECK(f.tf.type(die->type).noreturn);
}

void testErrors() {
    Fixture f;
    // Missing declarator (`int;` alone is accepted as a decl-spec-only
    // declaration, matching lenient C parsers).
    auto r1 = parseCHeader("int = 3;\n", f.tf, f.opts);
    CHECK(!r1.ok);
    if (!r1.ok) {
        CHECK(r1.error.find("line 1") != std::string::npos);
        CHECK(r1.error.find(':') != std::string::npos);
    }
    // Unterminated struct body.
    auto r2 = parseCHeader("struct S { int x;\n", f.tf, f.opts);
    CHECK(!r2.ok);
    if (!r2.ok) CHECK(r2.error.find("line") != std::string::npos);
    // Unterminated string literal.
    auto r3 = parseCHeader("const char *s = \"abc\n", f.tf, f.opts);
    CHECK(!r3.ok);
    // Unknown type name (strict).
    auto r4 = parseCHeader("Foo x;\n", f.tf, f.opts);
    CHECK(!r4.ok);
    // Conflicting specifiers.
    auto r5 = parseCHeader("int float x;\n", f.tf, f.opts);
    CHECK(!r5.ok);
    // Bitfield width too large.
    auto r6 = parseCHeader("struct B { unsigned x : 40; };\n", f.tf, f.opts);
    CHECK(!r6.ok);
    // Member of incomplete type.
    auto r7 = parseCHeader(
        "struct Inc;\nstruct Bad { struct Inc m; };\n", f.tf, f.opts);
    CHECK(!r7.ok);
    // maxDecls cap.
    Fixture f8;
    f8.opts.maxDecls = 2;
    auto r8 = parseCHeader("int a; int b; int c;\n", f8.tf, f8.opts);
    CHECK(!r8.ok);
    if (!r8.ok) CHECK(r8.error.find("declarations") != std::string::npos);
    // maxInputBytes cap.
    Fixture f9;
    f9.opts.maxInputBytes = 8;
    auto r9 = parseCHeader("int abcdefgh;\n", f9.tf, f9.opts);
    CHECK(!r9.ok);
    if (!r9.ok) CHECK(r9.error.find("too large") != std::string::npos);
    // Empty input succeeds with zero decls.
    Fixture f10;
    auto r10 = parseCHeader("", f10.tf, f10.opts);
    CHECK(r10.ok);
    if (r10.ok) CHECK(r10->decls.empty());
    // Stray semicolons and whitespace-only input.
    auto r11 = parseCHeader(";;;\n  \n", f10.tf, f10.opts);
    CHECK(r11.ok);
}

void testLenientMode() {
    Fixture f;
    f.opts.strict = false;
    // Unknown array bound degrades to unsized.
    auto r = parseCHeader("int a[UNKNOWN_MACRO];\nint b[4];\n", f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* a = findDecl(*r, CheaderDeclKind::Var, "a");
    if (a) {
        const TypeId rt = f.tf.resolve(a->type);
        CHECK(f.tf.kind(rt) == TypeKind::Array);
        CHECK(f.tf.type(rt).arrayCount == kUnknownArrayCount);
    }
    // Bad enum initializer is skipped, later constants continue.
    Fixture f2;
    f2.opts.strict = false;
    auto r2 = parseCHeader(
        "enum E { A = UNKNOWN, B = 4, C };\nint x[C];\n", f2.tf, f2.opts);
    CHECK(r2.ok);
    if (r2.ok) {
        const CheaderDecl* x = findDecl(*r2, CheaderDeclKind::Var, "x");
        if (x) {
            const TypeId rt = f2.tf.resolve(x->type);
            CHECK(f2.tf.type(rt).arrayCount == 5);  // C = B+1 = 5
        }
    }
    // Unknown type names degrade to Opaque(tag).
    Fixture f3;
    f3.opts.strict = false;
    auto r3 = parseCHeader("Foo x;\nFoo *p;\n", f3.tf, f3.opts);
    CHECK(r3.ok);
    if (r3.ok) {
        const CheaderDecl* x = findDecl(*r3, CheaderDeclKind::Var, "x");
        if (x) {
            CHECK(f3.tf.kind(f3.tf.resolve(x->type)) == TypeKind::Opaque);
            CHECK(f3.tf.type(f3.tf.resolve(x->type)).name == "Foo");
        }
    }
    // Unresolvable bitfield width drops the member (lenient).
    Fixture f4;
    f4.opts.strict = false;
    auto r4 = parseCHeader(
        "struct B { unsigned a : 3; unsigned b : UNKNOWN; int c; };\n",
        f4.tf, f4.opts);
    CHECK(r4.ok);
    if (r4.ok) {
        const CheaderDecl* b = findDecl(*r4, CheaderDeclKind::Type, "B");
        if (b) {
            const TypeNode& n = f4.tf.type(b->type);
            CHECK(n.members.size() == 2);
            if (n.members.size() == 2) {
                CHECK(n.members[0].name == "a");
                CHECK(n.members[1].name == "c");
            }
        }
    }
    // _Bool bit-field is legal C11.
    Fixture f5;
    auto r5 = parseCHeader("struct BB { _Bool flag : 1; };\n",
                           f5.tf, f5.opts);
    CHECK(r5.ok);
    if (r5.ok) {
        const CheaderDecl* bb = findDecl(*r5, CheaderDeclKind::Type, "BB");
        if (bb) {
            const TypeNode& n = f5.tf.type(bb->type);
            CHECK(n.members.size() == 1);
            if (!n.members.empty()) CHECK(n.members[0].bitWidth == 1);
        }
    }
}

void testTagAndTypedefNamespaces() {
    Fixture f;
    auto r = parseCHeader(
        "struct S { int x; };\n"
        "typedef struct S S;\n"
        "S a;\n"          // typedef name -> struct S
        "struct S b;\n"   // tag namespace still works
        "typedef int T;\n"
        "struct T { int y; };\n"  // tag namespace independent of typedef
        "struct T *pt;\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* a = findDecl(*r, CheaderDeclKind::Var, "a");
    CHECK(a != nullptr);
    if (a) CHECK(f.tf.typeName(f.tf.resolve(a->type)) == "struct S");
    const CheaderDecl* b = findDecl(*r, CheaderDeclKind::Var, "b");
    CHECK(b != nullptr);
    if (b) CHECK(f.tf.typeName(f.tf.resolve(b->type)) == "struct S");
    const CheaderDecl* pt = findDecl(*r, CheaderDeclKind::Var, "pt");
    CHECK(pt != nullptr);
    if (pt) {
        const TypeId rt = f.tf.resolve(pt->type);
        CHECK(f.tf.kind(rt) == TypeKind::Ptr);
        CHECK(f.tf.typeName(f.tf.resolve(f.tf.type(rt).child)) ==
              "struct T");
    }
}

void testAnonymousStructTypedef() {
    Fixture f;
    auto r = parseCHeader(
        "typedef struct { int x; int y; } Point;\n"
        "Point p;\n"
        "typedef union { int i; float f; } Num;\n",
        f.tf, f.opts);
    CHECK(r.ok);
    if (!r.ok) { std::cerr << r.error << "\n"; return; }
    const CheaderDecl* pt = findDecl(*r, CheaderDeclKind::Type, "Point");
    CHECK(pt != nullptr);
    if (pt) {
        const TypeId rt = f.tf.resolve(pt->type);
        CHECK(f.tf.kind(rt) == TypeKind::Struct);
        CHECK(f.tf.typeName(pt->type) == "Point");
        CHECK(f.tf.sizeOf(rt, 64) == 8);
        CHECK(f.tf.memberByName(rt, "y") == 1);
    }
    const CheaderDecl* p = findDecl(*r, CheaderDeclKind::Var, "p");
    CHECK(p != nullptr);
}

}  // namespace

int main() {
    testScalars();
    testLongDoubleBitsAndLLP64();
    testTypedefs();
    testPredefinedTypes();
    testStructUnion();
    testForwardAndRecursiveStruct();
    testNestedAndAnonymousMembers();
    testEnum();
    testBitfields();
    testFunctions();
    testFunctionReturningFnPtr();
    testArraysAndDeclarators();
    testCommentsAndPreprocessor();
    testStorageClassesAndQualifiers();
    testErrors();
    testLenientMode();
    testTagAndTypedefNamespaces();
    testAnonymousStructTypedef();
    if (failures == 0) {
        std::printf("cheader_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "cheader_tests: %d check(s) failed\n", failures);
    return 1;
}
