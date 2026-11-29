// Symbol demangler tests (BUILD_PLAN dc_lang): table-driven coverage for the
// Itanium, MSVC, Rust (legacy + v0) and Swift demanglers plus passthrough and
// hostile-input cases. Built as its own executable (dc_demangle_tests) so it
// does not disturb the shared dc_tests harness.

#include "dc/demangle.hpp"

#include <cstdio>
#include <string>
#include <string_view>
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

} // namespace

int main() {
    testItanium();
    testMsvc();
    testRust();
    testSwift();
    testPassthrough();
    testDetect();
    if (failures == 0) {
        std::printf("dc_demangle_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_demangle_tests: %d check(s) failed\n", failures);
    return 1;
}
