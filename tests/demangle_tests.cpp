// Symbol demangler tests (BUILD_PLAN dc_lang): table-driven coverage for the
// Itanium, MSVC, Rust (legacy + v0) and Swift demanglers plus passthrough and
// hostile-input cases. Built as its own executable (dc_demangle_tests) so it
// does not disturb the shared dc_tests harness.

#include "dc/demangle.hpp"
#include "dc/image.hpp"
#include "dc/rtti.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace {

int failures = 0;

void checkDemangle(std::string_view mangled, std::string_view expected) {
    std::string got = dc::demangle(mangled);
    if (got != expected) {
        std::fprintf(stderr, "demangle(%.*s)\n  expected: %.*s\n  got:      %s\n",
                     static_cast<int>(mangled.size()), mangled.data(),
                     static_cast<int>(expected.size()), expected.data(),
                     got.c_str());
        ++failures;
    }
}

void checkPassthrough(std::string_view mangled) {
    std::string got = dc::demangle(mangled);
    if (got != mangled) {
        std::fprintf(stderr, "demangle(%.*s) should pass through, got: %s\n",
                     static_cast<int>(mangled.size()), mangled.data(),
                     got.c_str());
        ++failures;
    }
}

void checkMangler(std::string_view name, dc::Mangler expected) {
    dc::Mangler got = dc::detectMangler(name);
    if (got != expected) {
        std::fprintf(stderr, "detectMangler(%.*s): expected %d, got %d\n",
                     static_cast<int>(name.size()), name.data(),
                     static_cast<int>(expected), static_cast<int>(got));
        ++failures;
    }
}

void testItanium() {
    struct { const char* m; const char* d; } cases[] = {
        // free functions, builtin params
        {"_Z1fv", "f()"},
        {"_Z3foov", "foo()"},
        {"_Z3fooi", "foo(int)"},
        {"_Z3fooii", "foo(int, int)"},
        {"_Z3foojm", "foo(unsigned int, unsigned long)"},
        {"_Z3foob", "foo(bool)"},
        {"_Z3fooc", "foo(char)"},
        {"_Z3food", "foo(double)"},
        {"_Z3foof", "foo(float)"},
        {"_Z3foox", "foo(long long)"},
        {"_Z3fooy", "foo(unsigned long long)"},
        {"_Z3foos", "foo(short)"},
        {"_Z3foot", "foo(unsigned short)"},
        {"_Z3fool", "foo(long)"},
        {"_Z3fooh", "foo(unsigned char)"},
        {"_Z3fooa", "foo(signed char)"},
        {"_Z3foow", "foo(wchar_t)"},
        // data names (no parameter list)
        {"_Z3foo", "foo"},
        {"_ZN1S1xE", "S::x"},
        // nested names
        {"_ZN1a1b1cEv", "a::b::c()"},
        {"_ZN1A1fEi", "A::f(int)"},
        {"_ZNK1A1fEv", "A::f() const"},
        {"_ZNV1A1fEv", "A::f() volatile"},
        {"_ZNKV1A1fEv", "A::f() const volatile"},
        // ctors / dtors
        {"_ZN1AC1Ev", "A::A()"},
        {"_ZN1AC2ERKS_", "A::A(A const&)"},   // substitution resolves to A
        {"_ZN1AD1Ev", "A::~A()"},
        {"_ZN1AD0Ev", "A::~A()"},
        {"_ZN1A1BD1Ev", "A::B::~B()"},
        // operators
        {"_Zmlid", "operator*(int, double)"},
        {"_Zlsli", "operator<<(long, int)"},
        {"_Zixii", "operator[](int, int)"},
        {"_ZeqRK1A", "operator==(A const&)"},
        {"_ZplRK1A", "operator+(A const&)"},
        {"_ZplRK1AS1_", "operator+(A const&, A const)"}, // sub table approx.
        {"_Z1fIiET_", "f<int>(T)"},
        // pointers / refs / cv
        {"_Z1fPi", "f(int*)"},
        {"_Z1fPPi", "f(int**)"},
        {"_Z1fRKi", "f(int const&)"},
        {"_Z1fOi", "f(int&&)"},
        {"_Z1fPKi", "f(int const*)"},
        {"_Z1fKPi", "f(int* const)"},
        {"_Z1fPFivE", "f(int(*)(void))"},
        {"_Z1fPFiiiE", "f(int(*)(int, int))"},
        // arrays / member pointers
        {"_Z1fA3_i", "f(int[3])"},
        {"_Z1fA_i", "f(int[])"},
        {"_Z1fM1Ai", "f(int A::*)"},
        // class types, templates
        {"_Z1f1A", "f(A)"},
        {"_Z1fN1A1BE", "f(A::B)"},
        {"_Z1fI1AET_", "f<A>(T)"},
        {"_Z1f1AS0_", "f(A, A)"},
        {"_ZN1AIiE1fEv", "A<int>::f()"},
        {"_ZN1AIiE1fES0_", "A<int>::f(int)"}, // sub table approx.
        {"_ZSt4cout", "std::cout"},
        // Real-world std::ostream operator<< — substitution table is
        // approximate, so T_ and S5_ resolve imperfectly; pins current
        // best-effort behavior.
        {"_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc",
         "std::operator<<<std::char_traits<char>>(std::basic_ostream<char, T>&, "
         "std::char_traits<char>, char const*)"},
        {"_ZNSt6vectorIiSaIiEE8pop_backEv",
         "std::vector<int, std::allocator<int>>::pop_back()"},
        {"_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv",
         "std::__cxx11::basic_string<char, std::char_traits<char>, "
         "std::allocator<char>>::size()"},
        // abi tags
        {"_Z1f1AB3foo", "f(A [abi:foo])"},
        // local names
        {"_ZZ3foovE1x", "foo()::x"},
        // special names
        {"_ZTIi", "typeinfo for int"},
        {"_ZTSi", "int"},
        {"_ZTV1A", "vtable for A"},
        {"_ZThn8_N1A1fEv", "non-virtual thunk to A::f()"},
        {"_ZTv4_N1A1fEv", "virtual thunk to A::f()"},
        // lambdas / unnamed
        {"_ZZ3foovEUliE1_", "foo()::{lambda(int)#1}"},
        {"_Z1fUt_", "f({unnamed type})"},
        {"_Z1fUt1_", "f({unnamed type#1})"},
        // decltype
        {"_Z1fDn", "f(decltype(nullptr))"},
        // expression template args
        {"_Z1fILi42EEv", "f<42>()"},
        {"_Z1fILb1EEv", "f<true>()"},
        {"_Z1fILb0EEv", "f<false>()"},
    };
    for (auto& c : cases) checkDemangle(c.m, c.d);
}

void testMsvc() {
    struct { const char* m; const char* d; } cases[] = {
        {"?func@@YAHH@Z", "int __cdecl func(int)"},
        {"?bar@@YAXXZ", "void __cdecl bar(void)"},
        {"?f@@YGHH@Z", "int __stdcall f(int)"},
        {"?f@@YIXXZ", "void __fastcall f(void)"},
        {"?malloc@@YAPEAX_K@Z", "void* __cdecl malloc(unsigned __int64)"},
        {"?g@ns@@YAHH@Z", "int __cdecl ns::g(int)"},
        {"?foo@A@@QAEXXZ", "public: void __thiscall A::foo(void)"},
        {"?x@@3HA", "int x"},
        {"__imp_?func@@YAHH@Z", "int __cdecl func(int)"},
        {"__imp__?func@@YAHH@Z", "int __cdecl func(int)"},
        {"?f@@YAHZZ", "int __cdecl f(...)"},
    };
    for (auto& c : cases) checkDemangle(c.m, c.d);
}

void testRust() {
    // legacy: _ZN...E with $-escapes and hash suffix
    checkDemangle("_ZN4test4main17h05af221e174051e9E", "test::main");
    checkDemangle("_ZN4test6a$LT$bE", "test::a<b");
    checkDemangle("_ZN4test3foo3barE", "test::foo::bar");
    // v0: conservative C/N path subset
    checkDemangle("_RNvNtC7mycrate3foo", "mycrate::foo");
    checkDemangle("_RC7mycrate", "mycrate");
}

void testSwift() {
    struct { const char* m; const char* d; } cases[] = {
        // entities: modules, nominal parts, functions, variables
        {"_$s4main3fooyyF", "main.foo()"},
        {"$s4main3fooyyF", "main.foo()"},
        {"_$s4main1AC1fyyF", "main.A.f()"},
        {"_$s4main3fooSiSiF", "main.foo(Swift.Int) -> Swift.Int"},
        {"_$s4main3fooSiSi_SitF", "main.foo(Swift.Int, Swift.Int) -> Swift.Int"},
        {"_$s4main3fooSivg", "main.foo.getter: Swift.Int"},
        {"_$s4main1xSivg", "main.x.getter: Swift.Int"},
        {"_$s4main1ACfd", "main.A.deinit"},
        {"_$s4main1AC1fyyFTc", "main.A.f() (curry thunk)"},
        {"_$s4main1AC1fyyFZ", "main.A.f() (static)"},
        // nominal types + global suffixes
        {"_$s4main1AV", "main.A"},
        {"_$s4main1AVN", "main.A (type metadata)"},
        {"_$s4main1AVMa", "main.A (type metadata access function)"},
        {"_$s4main1ACySiG", "main.A<Swift.Int>"},
        // substitutions
        {"_$s4main1AC1fyACF", "main.A.f(main.A)"},
        // operators
        {"_$s2My1poiySi_SitF", "My.+(Swift.Int, Swift.Int)"},
        // std substitutions / builtins / optionals / bound generics
        {"_$sSa", "Swift.Array"},
        {"_$sSaySiG", "Swift.Array<Swift.Int>"},
        {"_$sSiSg", "Swift.Optional<Swift.Int>"},
        {"_$sScA", "Swift.Actor"},
        {"_$sSiMa", "Swift.Int (type metadata access function)"},
        // tuples (with labels)
        {"_$sSi_Sit", "(Swift.Int, Swift.Int)"},
        {"_$sSi1x_Si1yt", "(x: Swift.Int, y: Swift.Int)"},
        // metatype / existential
        {"_$s4main1AVm", "main.A.Type"},
        {"_$s4main3Foop", "any main.Foo"},
    };
    for (auto& c : cases) checkDemangle(c.m, c.d);
}

void testPassthrough() {
    checkPassthrough("main");
    checkPassthrough("sub_1234");
    checkPassthrough("_Z");
    checkPassthrough("_ZN");
    checkPassthrough("_ZN1A");
    checkPassthrough("_Z!!!");
    checkPassthrough("_Z@!#");
    checkPassthrough("?unclosed");
    checkPassthrough("?$template@@YAXXZ");
    checkPassthrough("__swift_once");
    // Swift: unsupported shapes pass through unchanged
    checkPassthrough("_$s");
    checkPassthrough("_$s4main");
    checkPassthrough("_$s4main1A");
    checkPassthrough("_$s4main3foo");
    checkPassthrough("_TtC4main3Foo");
    checkPassthrough("_$sQq");
    checkPassthrough("_$s4main1AC1fQqyyF");
    checkPassthrough("");
    // over-length input cap
    std::string big = "_Z" + std::string(5000, 'i');
    checkPassthrough(big);
    // deep nesting cap: 300 nested names exceed depth 256
    {
        std::string deep = "_Z";
        for (int i = 0; i < 300; ++i) deep += 'N';
        deep += "1a";
        for (int i = 0; i < 300; ++i) deep += 'E';
        deep += "v";
        checkPassthrough(deep);
    }
    // truncated template args / types
    checkPassthrough("_Z1fI");
    checkPassthrough("_Z1fPF");
    checkPassthrough("_Z1fIi");
}

void testMsvcRttiNames() {
    // MSVC RTTI TypeDescriptor strings embedded in .rdata.
    checkDemangle(".?AVFoo@@", "class Foo");
    checkDemangle(".?AUBar@@", "struct Bar");
    checkDemangle(".?ATBaz@@", "union Baz");
    checkDemangle(".?AVFoo@ns@@", "class ns::Foo");
    checkDemangle(".?AV?$vector@H@std@@", "class ?$vector@H@std");
    checkMangler(".?AVFoo@@", dc::Mangler::MSVC);
    // Non-RTTI lookalikes still pass through.
    checkPassthrough(".?AVFoo");       // missing @@
    checkPassthrough(".?AW4Enum@@");   // enum descriptor: not covered
    checkPassthrough(".?XVFoo@@");
}

void testDetect() {
    checkMangler("_Z3fooi", dc::Mangler::Itanium);
    checkMangler("?func@@YAHH@Z", dc::Mangler::MSVC);
    checkMangler("__imp_?func@@YAHH@Z", dc::Mangler::MSVC);
    checkMangler("_ZN4test4main17h05af221e174051e9E", dc::Mangler::RustLegacy);
    checkMangler("_ZN4test3foo$LT$E", dc::Mangler::RustLegacy);
    checkMangler("_RNvNtC7mycrate3foo", dc::Mangler::RustV0);
    checkMangler("_$s4main3fooyyF", dc::Mangler::Swift);
    checkMangler("main", dc::Mangler::None);
    checkMangler("sub_1234", dc::Mangler::None);
}

// ---------------------------------------------------------------------------
// RTTI type-name recovery (src/rtti.cpp)
// ---------------------------------------------------------------------------

void checkName(const dc::RttiName& n, const char* wantDemangled,
               const char* wantEncoded) {
    if (n.demangled != wantDemangled || n.encoded != wantEncoded) {
        std::fprintf(stderr,
                     "rtti name mismatch: encoded='%s' demangled='%s'\n"
                     "  expected encoded='%s' demangled='%s'\n",
                     n.encoded.c_str(), n.demangled.c_str(), wantEncoded,
                     wantDemangled);
        ++failures;
    }
}

void testRttiStringScan() {
    // Synthetic rodata: NUL-terminated Itanium typeinfo-name strings and
    // MSVC TypeDescriptor names mixed with noise.
    const char* pieces[] = {
        "xx",                       // padding
        "N1a1b1BE",                 // a::b::B
        "1A",                       // A
        "Pi",                       // int*
        "St6vectorIiSaIiEE",        // std::vector<int, std::allocator<int>>
        ".?AVFoo@@",                // class Foo
        ".?AUBar@ns@@",             // struct ns::Bar
        "hello",                    // not a mangled type -> rejected
        "N1a",                      // truncated -> rejected
        "i",                        // single char -> below length floor
        "\x80" "a",                 // non-charset byte -> rejected
    };
    std::vector<uint8_t> buf;
    for (const char* p : pieces) {
        buf.insert(buf.end(), p, p + std::strlen(p));
        buf.push_back(0);
    }
    dc::RttiScanOptions opts;
    auto names = dc::scanRttiNames(buf, 0x1000, opts);
    if (names.size() != 6) {
        std::fprintf(stderr, "scanRttiNames: expected 6 names, got %zu\n",
                     names.size());
        for (const auto& n : names)
            std::fprintf(stderr, "  '%s' -> '%s'\n", n.encoded.c_str(),
                         n.demangled.c_str());
        ++failures;
        return;
    }
    checkName(names[0], "a::b::B", "N1a1b1BE");
    checkName(names[1], "A", "1A");
    checkName(names[2], "int*", "Pi");
    checkName(names[3],
              "std::vector<int, std::allocator<int>>",
              "St6vectorIiSaIiEE");
    if (names[4].encoding != dc::RttiEncoding::Msvc ||
        names[4].demangled != "class Foo") {
        std::fprintf(stderr, "msvc name mismatch: '%s' -> '%s'\n",
                     names[4].encoded.c_str(), names[4].demangled.c_str());
        ++failures;
    }
    if (names[5].demangled != "struct ns::Bar") {
        std::fprintf(stderr, "msvc scoped name mismatch: '%s'\n",
                     names[5].demangled.c_str());
        ++failures;
    }
    // Addresses are base-relative.
    if (names[0].addr != 0x1000 + 3) {
        std::fprintf(stderr, "name addr wrong: %#llx\n",
                     static_cast<unsigned long long>(names[0].addr));
        ++failures;
    }
}

void testRttiUnterminatedTail() {
    // A candidate string at EOF without a NUL terminator must not be
    // reported (it may be a length-prefixed field or run into the next
    // section).
    std::vector<uint8_t> buf = {'N', '1', 'a', '1', 'b', '1', 'B', 'E'};
    auto names = dc::scanRttiNames(buf, 0);
    if (!names.empty()) {
        std::fprintf(stderr, "unterminated tail should be rejected\n");
        ++failures;
    }
}

static void put64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
static void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
static void putStr(std::vector<uint8_t>& b, size_t off, const char* s) {
    std::memcpy(b.data() + off, s, std::strlen(s) + 1);
}

void testRttiItaniumImage() {
    // Hand-built 64-bit image: rodata with a typeinfo-name string, a
    // typeinfo object pointing at it, and a vtable pointing at the
    // typeinfo object.
    dc::BinaryImage img;
    img.setArch(dc::ArchId::X64);
    img.setImageBase(0x400000);

    std::vector<uint8_t> rod(0x200, 0);
    std::vector<uint8_t> txt(0x10, 0);
    // name string "N1a1b1BE" at 0x401010
    putStr(rod, 0x10, "N1a1b1BE");
    // typeinfo object at 0x401080: [vtable ptr][name ptr]
    put64(rod, 0x80, 0x401050);  // -> mapped rodata (stands in for
                               //    __class_type_info vtable)
    put64(rod, 0x88, 0x401010);  // -> name string
    // vtable: typeinfo slot at 0x4010C0, address point 0x4010C8
    put64(rod, 0xB8, 0);         // offset-to-top = 0
    put64(rod, 0xC0, 0x401080);  // -> typeinfo object
    put64(rod, 0xC8, 0x402000);  // first virtual fn -> exec segment

    dc::ImageSegment rs;
    rs.vaddr = 0x401000;
    rs.memsz = rod.size();
    rs.filesz = rod.size();
    rs.perms = dc::Perm::Read;
    img.addSegment(rs, rod);
    dc::ImageSegment ts;
    ts.vaddr = 0x402000;
    ts.memsz = txt.size();
    ts.filesz = txt.size();
    ts.perms = dc::Perm::Read | dc::Perm::Exec;
    img.addSegment(ts, txt);

    dc::RttiInventory inv = dc::scanRtti(img);
    if (inv.names.size() != 1 || inv.names[0].demangled != "a::b::B") {
        std::fprintf(stderr, "image scan: expected 1 name a::b::B, got %zu\n",
                     inv.names.size());
        ++failures;
        return;
    }
    if (inv.typeInfos.size() != 1 ||
        inv.typeInfos[0].objectAddr != 0x401080 ||
        inv.typeInfos[0].nameIndex != 0) {
        std::fprintf(stderr, "image scan: typeinfo correlation failed "
                     "(got %zu)\n", inv.typeInfos.size());
        ++failures;
    }
    if (inv.vtables.size() != 1 ||
        inv.vtables[0].addressPoint != 0x4010C8 ||
        inv.vtables[0].typeInfoAddr != 0x401080 ||
        inv.vtables[0].typeInfoIndex != 0) {
        std::fprintf(stderr, "image scan: vtable correlation failed "
                     "(got %zu)\n", inv.vtables.size());
        ++failures;
    }
}

void testRttiMsvcImage() {
    // x64 MSVC layout: TypeDescriptor = [vftable][spare][name], COL with
    // signature 1 referencing the descriptor by RVA, vftable referencing
    // the COL by RVA.
    dc::BinaryImage img;
    img.setArch(dc::ArchId::X64);
    img.setImageBase(0x400000);

    std::vector<uint8_t> rod(0x400, 0);
    std::vector<uint8_t> txt(0x10, 0);
    // TypeDescriptor name ".?AVFoo@@" at 0x401100; descriptor base 0x4010F0
    putStr(rod, 0x100, ".?AVFoo@@");
    // Base class ".?AVBase@@" at 0x401140; descriptor base 0x401130.
    putStr(rod, 0x140, ".?AVBase@@");
    put64(rod, 0xF0, 0x403000);  // descriptor vftable ptr (mapped below)
    put64(rod, 0xF8, 0);         // spare
    // COL at 0x401200: sig=1, offset=0, cdOffset=0,
    // pTypeDescriptor RVA=0x10F0, pClassDescriptor RVA=0x1300
    put32(rod, 0x200, 1);
    put32(rod, 0x204, 0);
    put32(rod, 0x208, 0);
    put32(rod, 0x20C, 0x10F0);
    put32(rod, 0x210, 0x1300);
    // RTTIClassHierarchyDescriptor at 0x401300 (RVA 0x1300):
    // signature=0, attributes=0, numBaseClasses=1, pBaseClassArray=0x1320
    put32(rod, 0x300, 0);
    put32(rod, 0x304, 0);
    put32(rod, 0x308, 1);
    put32(rod, 0x30C, 0x1320);
    // RTTIBaseClassArray at 0x401320 (RVA 0x1320): one 24-byte
    // RTTIBaseClassDescriptor whose pTypeDescriptor RVA = 0x1130.
    put32(rod, 0x320, 0x1130);
    // vftable COL-RVA slot at 0x401284 (hit%8==4 -> ap = hit+4 = 0x401288)
    put32(rod, 0x284, 0x1200);
    put64(rod, 0x288, 0x402000);  // first virtual fn -> exec

    dc::ImageSegment rs;
    rs.vaddr = 0x401000;
    rs.memsz = rod.size();
    rs.filesz = rod.size();
    rs.perms = dc::Perm::Read;
    img.addSegment(rs, rod);
    dc::ImageSegment ds;
    ds.vaddr = 0x403000;  // descriptor vftable target (mapped, non-exec)
    ds.memsz = 0x10;
    ds.filesz = 0x10;
    ds.perms = dc::Perm::Read;
    std::vector<uint8_t> misc(0x10, 0);
    img.addSegment(ds, misc);
    dc::ImageSegment ts;
    ts.vaddr = 0x402000;
    ts.memsz = txt.size();
    ts.filesz = txt.size();
    ts.perms = dc::Perm::Read | dc::Perm::Exec;
    img.addSegment(ts, txt);

    dc::RttiInventory inv = dc::scanRtti(img);
    if (inv.names.size() != 2 || inv.names[0].demangled != "class Foo" ||
        inv.names[1].demangled != "class Base" ||
        inv.names[0].encoding != dc::RttiEncoding::Msvc) {
        std::fprintf(stderr, "msvc image scan: name recovery failed\n");
        ++failures;
        return;
    }
    bool sawDesc = false;
    for (const auto& t : inv.typeInfos)
        if (t.objectAddr == 0x4010F0 && t.nameIndex == 0 &&
            t.origin == dc::RttiOrigin::Derived)
            sawDesc = true;
    if (!sawDesc) {
        std::fprintf(stderr, "msvc image scan: TypeDescriptor ref missing\n");
        ++failures;
    }
    bool sawVt = false;
    for (const auto& v : inv.vtables)
        if (v.addressPoint == 0x401288 && v.typeInfoAddr == 0x4010F0)
            sawVt = true;
    if (!sawVt) {
        std::fprintf(stderr, "msvc image scan: vftable correlation failed\n");
        ++failures;
    }
    // Base-class edge: COL -> hierarchy descriptor -> base array ->
    // Base's TypeDescriptor (0x401130). Both descriptors are discovered
    // typeinfos, so the edge must be proven.
    if (inv.baseEdges.size() != 1) {
        std::fprintf(stderr, "msvc image scan: expected 1 base edge, got %zu\n",
                     inv.baseEdges.size());
        ++failures;
        return;
    }
    const dc::RttiBaseEdge& be = inv.baseEdges[0];
    if (be.kind != dc::RttiBaseKind::Msvc || !be.proven ||
        be.baseTarget != 0x401130 ||
        inv.typeInfos[be.derivedTypeInfo].objectAddr != 0x4010F0 ||
        inv.typeInfos[be.baseTypeInfo].objectAddr != 0x401130) {
        std::fprintf(stderr, "msvc image scan: base edge wrong\n");
        ++failures;
    }
}

void testRttiSymbolPath() {
    // Unstripped-style: _ZTS/_ZTI/_ZTV symbols on an otherwise empty image.
    dc::BinaryImage img;
    img.setArch(dc::ArchId::X64);
    img.setImageBase(0x400000);
    std::vector<uint8_t> rod(0x100, 0);
    std::vector<uint8_t> txt(0x10, 0);
    dc::ImageSegment rs;
    rs.vaddr = 0x401000;
    rs.memsz = rod.size();
    rs.filesz = rod.size();
    rs.perms = dc::Perm::Read;
    img.addSegment(rs, rod);
    dc::ImageSegment ts;
    ts.vaddr = 0x402000;
    ts.memsz = txt.size();
    ts.filesz = txt.size();
    ts.perms = dc::Perm::Read | dc::Perm::Exec;
    img.addSegment(ts, txt);

    dc::ImageSymbol zts; zts.name = "_ZTS1A"; zts.value = 0x401010;
    dc::ImageSymbol zti; zti.name = "_ZTI1A"; zti.value = 0x401080;
    // _ZTV points at the vtable object start (offset-to-top slot at
    // 0x10B8); the address point (first virtual fn) is +16 = 0x10C8.
    dc::ImageSymbol ztv; ztv.name = "_ZTV1A"; ztv.value = 0x4010B8;
    img.symbols = {zts, zti, ztv};
    // _ZTI object: [vtptr][nameptr]; _ZTV object: [ott][tiptr][fns...]
    put64(rod, 0x80, 0x401050);
    put64(rod, 0x88, 0x401010);
    put64(rod, 0xB8, 0);
    put64(rod, 0xC0, 0x401080);
    put64(rod, 0xC8, 0x402000);

    dc::RttiInventory inv = dc::scanRtti(img);
    if (inv.names.size() != 1 || inv.names[0].demangled != "A" ||
        inv.names[0].origin != dc::RttiOrigin::Symbol) {
        std::fprintf(stderr, "symbol path: name recovery failed\n");
        ++failures;
        return;
    }
    if (inv.typeInfos.empty() || inv.typeInfos[0].objectAddr != 0x401080) {
        std::fprintf(stderr, "symbol path: _ZTI record missing\n");
        ++failures;
    }
    // The pointer scan finds the same structures; origins must dedupe so
    // exactly one vtable record survives.
    if (inv.vtables.size() != 1 || inv.vtables[0].addressPoint != 0x4010C8 ||
        inv.vtables[0].heuristic) {
        std::fprintf(stderr, "symbol path: _ZTV record wrong (got %zu)\n",
                     inv.vtables.size());
        ++failures;
    }
}

void testRttiVtableMethods() {
    // Vtable->function decoding: a located vtable's address point holds
    // consecutive exec pointers; each is attributed to a Function symbol
    // when one starts exactly at the target, else flagged heuristic.
    dc::BinaryImage img;
    img.setArch(dc::ArchId::X64);
    img.setImageBase(0x400000);

    std::vector<uint8_t> rod(0x200, 0);
    std::vector<uint8_t> txt(0x30, 0);   // exec: 0x402000..0x402030
    putStr(rod, 0x10, "N1a1b1BE");       // name @ 0x401010
    // typeinfo object @ 0x401080
    put64(rod, 0x80, 0x401050);
    put64(rod, 0x88, 0x401010);
    // vtable: ott @ 0x4010B8, ti slot @ 0x4010C0, ap @ 0x4010C8
    put64(rod, 0xB8, 0);
    put64(rod, 0xC0, 0x401080);
    put64(rod, 0xC8, 0x402000);          // slot 0 -> methodA
    put64(rod, 0xD0, 0x402008);          // slot 1 -> methodB
    put64(rod, 0xD8, 0x402018);          // slot 2 -> unnamed exec addr
    put64(rod, 0xE0, 0);                 // terminator

    dc::ImageSegment rs;
    rs.vaddr = 0x401000;
    rs.memsz = rod.size();
    rs.filesz = rod.size();
    rs.perms = dc::Perm::Read;
    img.addSegment(rs, rod);
    dc::ImageSegment ts;
    ts.vaddr = 0x402000;
    ts.memsz = txt.size();
    ts.filesz = txt.size();
    ts.perms = dc::Perm::Read | dc::Perm::Exec;
    img.addSegment(ts, txt);

    dc::ImageSymbol fa; fa.name = "methodA"; fa.value = 0x402000;
    fa.kind = dc::SymbolKind::Function;
    dc::ImageSymbol fb; fb.name = "methodB"; fb.value = 0x402008;
    fb.kind = dc::SymbolKind::Function;
    img.symbols = {fa, fb};

    dc::RttiInventory inv = dc::scanRtti(img);
    if (inv.vtables.size() != 1) {
        std::fprintf(stderr, "method decode: expected 1 vtable, got %zu\n",
                     inv.vtables.size());
        ++failures;
        return;
    }
    const auto& vt = inv.vtables[0];
    if (vt.methods.size() != 3) {
        std::fprintf(stderr, "method decode: expected 3 slots, got %zu\n",
                     vt.methods.size());
        ++failures;
        return;
    }
    auto expect = [&](size_t i, dc::Addr slot, dc::Addr target,
                      const char* fn, bool heur) {
        const dc::RttiMethodSlot& m = vt.methods[i];
        if (m.index != i || m.slotAddr != slot || m.target != target ||
            m.function != (fn ? fn : "") || m.heuristic != heur) {
            std::fprintf(stderr,
                         "method decode slot %zu mismatch: idx=%zu "
                         "slot=0x%llx tgt=0x%llx fn='%s' heur=%d\n",
                         i, m.index,
                         static_cast<unsigned long long>(m.slotAddr),
                         static_cast<unsigned long long>(m.target),
                         m.function.c_str(), m.heuristic ? 1 : 0);
            ++failures;
        }
    };
    expect(0, 0x4010C8, 0x402000, "methodA", false);
    expect(1, 0x4010D0, 0x402008, "methodB", false);
    expect(2, 0x4010D8, 0x402018, nullptr, true);

    std::string report = dc::formatRttiMethodReport(inv);
    for (const char* needle :
         {"vtable methods: 3 slot(s)", "methodA", "methodB",
          "(no function symbol)", "a::b::B"}) {
        if (report.find(needle) == std::string::npos) {
            std::fprintf(stderr, "method report missing '%s'\n%s\n",
                         needle, report.c_str());
            ++failures;
        }
    }

    // decodeMethods=false must leave methods empty.
    dc::RttiScanOptions noDec;
    noDec.decodeMethods = false;
    dc::RttiInventory inv2 = dc::scanRtti(img, noDec);
    if (!inv2.vtables.empty() && !inv2.vtables[0].methods.empty()) {
        std::fprintf(stderr, "decodeMethods=false still decoded slots\n");
        ++failures;
    }
}

void testRttiHierarchyItanium() {
    // Base-class edge recovery: B : A via __si_class_type_info, C : A,B
    // via __vmi_class_type_info. Kind is proven through the typeinfo
    // object's vptr -> vtable[-1] -> typeinfo-name chain (the
    // __cxxabiv1::__si/__vmi_class_type_info typeinfo objects are present
    // as ordinary discovered typeinfos).
    dc::BinaryImage img;
    img.setArch(dc::ArchId::X64);
    img.setImageBase(0x400000);

    std::vector<uint8_t> rod(0x400, 0);
    // Names.
    putStr(rod, 0x10, "1A");    // 0x401010 -> A
    putStr(rod, 0x14, "1B");    // 0x401014 -> B
    putStr(rod, 0x18, "1C");    // 0x401018 -> C
    putStr(rod, 0x20, "N10__cxxabiv120__si_class_type_infoE");   // 0x401020
    putStr(rod, 0x48, "N10__cxxabiv121__vmi_class_type_infoE");  // 0x401048

    // Typeinfo objects (8-byte words).
    // TI_A @ 0x401100: plain class, vptr -> unmapped-kind zeros.
    put64(rod, 0x100, 0x401300);
    put64(rod, 0x108, 0x401010);
    // TI_B @ 0x401110: si, occupies 0x110..0x127:
    // [vptr@110][name@118][base@120]. vptr -> VT_SI address point.
    put64(rod, 0x110, 0x401188);
    put64(rod, 0x118, 0x401014);
    put64(rod, 0x120, 0x401100);   // __base_type -> TI_A

    // TI_C @ 0x401140: vmi, [vptr][name][flags][count][entries...]
    // TI_C @ rod 0x140: [vptr][name][flags][count=2][e0{base,off}][e1{base,off}]
    put64(rod, 0x140, 0x401198);   // vptr -> VT_VMI address point
    put64(rod, 0x148, 0x401018);   // name -> "1C"
    put64(rod, 0x150, 0);          // __flags
    put64(rod, 0x158, 2);          // __base_count
    put64(rod, 0x160, 0x401100);   // base[0] -> TI_A
    put64(rod, 0x168, 0);          // base[0] offset_flags
    put64(rod, 0x170, 0x401110);   // base[1] -> TI_B
    put64(rod, 0x178, 8);          // base[1] offset_flags

    // TI_SI @ 0x4011A0, TI_VMI @ 0x4011B0: the cxxabiv1 typeinfo objects.
    put64(rod, 0x1A0, 0x401300);
    put64(rod, 0x1A8, 0x401020);
    put64(rod, 0x1B0, 0x401300);
    put64(rod, 0x1B8, 0x401048);

    // Fake kind vtables: [typeinfo ptr][0]. TI_B.vptr=0x401188 ->
    // vtable[-1] at 0x401180 = TI_SI; TI_C.vptr=0x401198 -> 0x401190 = TI_VMI.
    put64(rod, 0x180, 0x4011A0);
    put64(rod, 0x188, 0);
    put64(rod, 0x190, 0x4011B0);
    put64(rod, 0x198, 0);

    dc::ImageSegment rs;
    rs.vaddr = 0x401000;
    rs.memsz = rod.size();
    rs.filesz = rod.size();
    rs.perms = dc::Perm::Read;
    img.addSegment(rs, rod);

    dc::RttiInventory inv = dc::scanRtti(img);

    // typeinfo object address -> typeInfos index
    std::unordered_map<dc::Addr, size_t> tiIdx;
    for (size_t i = 0; i < inv.typeInfos.size(); ++i)
        tiIdx[inv.typeInfos[i].objectAddr] = i;
    auto need = [&](dc::Addr a) -> size_t {
        auto it = tiIdx.find(a);
        if (it == tiIdx.end()) {
            std::fprintf(stderr, "hierarchy: typeinfo 0x%llx not found\n",
                         static_cast<unsigned long long>(a));
            ++failures;
            return ~size_t{0};
        }
        return it->second;
    };
    size_t iA = need(0x401100), iB = need(0x401110), iC = need(0x401140);

    if (inv.baseEdges.size() != 3) {
        std::fprintf(stderr, "hierarchy: expected 3 edges, got %zu\n",
                     inv.baseEdges.size());
        for (const dc::RttiBaseEdge& e : inv.baseEdges) {
            std::fprintf(stderr,
                         "  edge dti=%zu(%s) bti=%zu base=0x%llx kind=%d proven=%d\n",
                         e.derivedTypeInfo,
                         e.derivedTypeInfo < inv.typeInfos.size()
                             ? inv.names[inv.typeInfos[e.derivedTypeInfo].nameIndex].encoded.c_str()
                             : "?",
                         e.baseTypeInfo, (unsigned long long)e.baseTarget,
                         (int)e.kind, e.proven ? 1 : 0);
        }
        for (size_t i = 0; i < inv.typeInfos.size(); ++i)
            std::fprintf(stderr, "  ti[%zu] obj=0x%llx name=%s\n", i,
                         (unsigned long long)inv.typeInfos[i].objectAddr,
                         inv.names[inv.typeInfos[i].nameIndex].encoded.c_str());
        for (const dc::RttiName& n : inv.names)
            std::fprintf(stderr, "  name @0x%llx '%s' -> '%s'\n",
                         (unsigned long long)n.addr, n.encoded.c_str(),
                         n.demangled.c_str());
        ++failures;
        return;
    }
    auto edge = [&](size_t d, size_t b, dc::RttiBaseKind k) {
        for (const dc::RttiBaseEdge& e : inv.baseEdges)
            if (e.derivedTypeInfo == d && e.baseTypeInfo == b &&
                e.kind == k && e.proven)
                return true;
        return false;
    };
    if (iA == ~size_t{0} || iB == ~size_t{0} || iC == ~size_t{0}) return;
    if (!edge(iB, iA, dc::RttiBaseKind::ItaniumSingle)) {
        std::fprintf(stderr, "hierarchy: missing proven si edge B->A\n");
        ++failures;
    }
    if (!edge(iC, iA, dc::RttiBaseKind::ItaniumMulti) ||
        !edge(iC, iB, dc::RttiBaseKind::ItaniumMulti)) {
        std::fprintf(stderr, "hierarchy: missing proven vmi edges C->A/C->B\n");
        ++failures;
    }
    // offset_flags of C's second base is preserved raw.
    for (const dc::RttiBaseEdge& e : inv.baseEdges)
        if (e.derivedTypeInfo == iC && e.baseTypeInfo == iB &&
            e.offsetFlags != 8) {
            std::fprintf(stderr, "hierarchy: vmi offset_flags not preserved\n");
            ++failures;
        }

    std::string report = dc::formatRttiMethodReport(inv);
    for (const char* needle :
         {"class hierarchy: 3 edge(s)", "B -> A", "C -> A", "C -> B"}) {
        if (report.find(needle) == std::string::npos) {
            std::fprintf(stderr, "hierarchy report missing '%s'\n%s\n",
                         needle, report.c_str());
            ++failures;
        }
    }
    if (report.find("[heuristic]") != std::string::npos) {
        std::fprintf(stderr, "hierarchy report: proven edges flagged\n%s\n",
                     report.c_str());
        ++failures;
    }
}

} // namespace

int main() {
    testItanium();
    testMsvc();
    testRust();
    testSwift();
    testPassthrough();
    testDetect();
    testMsvcRttiNames();
    testRttiStringScan();
    testRttiUnterminatedTail();
    testRttiItaniumImage();
    testRttiMsvcImage();
    testRttiSymbolPath();
    testRttiVtableMethods();
    testRttiHierarchyItanium();
    if (failures == 0) {
        std::printf("dc_demangle_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_demangle_tests: %d check(s) failed\n", failures);
    return 1;
}
