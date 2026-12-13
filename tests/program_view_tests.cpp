// ProgramView / ImageProgramView tests: the format-agnostic byte/symbol
// surface (Phase-2 prerequisite) must reproduce ElfFile behavior on the
// make_fixture.py sample.elf — same bytes, same sections/symbols, same
// buildFunction/discoverFunctions/emit results, and a working Analyzer
// run over the view. Runs against ${DC_FIXTURE} (argv[1]); registered as
// the dc_program_view_tests CTest with FIXTURES_REQUIRED.
#include "dc/cfg.hpp"
#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/image.hpp"
#include "dc/passes.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <map>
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

const ElfSymbol* findFn(const ProgramView& v, const char* name) {
    for (const ElfSymbol* s : v.functions()) {
        if (s->name == name) return s;
    }
    return nullptr;
}

// Structural equality of two lifted functions: extents, block layout,
// disassembly text, terminators' successors. (Terminator has no operator==;
// the disasm lines carry the same information for parity purposes.)
bool sameFunction(const Function& a, const Function& b) {
    if (a.name != b.name || a.address != b.address || a.size != b.size ||
        a.entry != b.entry || a.blocks.size() != b.blocks.size() ||
        a.hasIndirectJump != b.hasIndirectJump ||
        a.decodeHaltPc != b.decodeHaltPc)
        return false;
    for (size_t i = 0; i < a.blocks.size(); ++i) {
        const BasicBlock& x = a.blocks[i];
        const BasicBlock& y = b.blocks[i];
        if (x.start != y.start || x.end != y.end ||
            x.disasm != y.disasm || x.succ != y.succ ||
            x.stmts.size() != y.stmts.size())
            return false;
    }
    return true;
}

void testViewBasics(const ElfFile& elf, const BinaryImage& img,
                    const ImageProgramView& view) {
    // entry parity
    CHECK(view.entry() == elf.entry());
    // arch parity (ELF32 -> RV32 on both sides)
    CHECK(view.arch() == elf.arch());

    // sections: same count; addr/size/name agree per section. flags/type
    // are compared on the bits the pipeline consumes — Perm carries only
    // ALLOC/WRITE/EXECINSTR/NOBITS, so MERGE/STRINGS/TLS-style SHF bits
    // legitimately do not round-trip (documented adapter gap).
    CHECK(view.sections().size() == elf.sections().size());
    {
        size_t matched = 0;
        for (const auto& es : elf.sections()) {
            const ElfSection* vs = nullptr;
            for (const auto& cand : view.sections()) {
                if (cand.addr == es.addr && cand.size == es.size &&
                    cand.name == es.name) {
                    vs = &cand;
                    break;
                }
            }
            CHECK(vs != nullptr);
            if (!vs) continue;
            CHECK((vs->flags & 0x7) == (es.flags & 0x7));
            // NOBITS survives exactly; PROGBITS with size==0 degrades to
            // NOBITS in the adapter (fileBacked requires size!=0).
            const bool wantNb = es.type == 8 || es.size == 0;
            CHECK((vs->type == 8) == wantNb);
            ++matched;
        }
        CHECK(matched == elf.sections().size());
    }

    // symbols: same function set (name+value+size), order-independent
    {
        std::map<Addr, std::pair<std::string, Addr>> want, got;
        for (const auto& s : elf.symbols())
            want[s.value] = {s.name, s.size};
        for (const auto& s : view.symbols())
            got[s.value] = {s.name, s.size};
        CHECK(got == want);
        CHECK(view.functions().size() == elf.functions().size());
    }

    // byte view parity over every function extent (first 64 bytes cap)
    size_t byteChecks = 0;
    for (const auto& s : elf.symbols()) {
        const size_t n = static_cast<size_t>(std::min<Addr>(s.size, 64));
        if (n == 0) continue;
        auto a = elf.view(s.value, n);
        auto b = view.view(s.value, n);
        CHECK(a.has_value() == b.has_value());
        if (a && b) {
            CHECK(a->size() == b->size());
            CHECK(std::equal(a->begin(), a->end(), b->begin()));
            ++byteChecks;
        }
    }
    CHECK(byteChecks > 0);

    // readU16/readU32 parity at the first function's entry
    const ElfSymbol* first = nullptr;
    for (const auto& s : elf.symbols()) {
        if (!first || s.value < first->value) first = &s;
    }
    CHECK(first != nullptr);
    if (first) {
        CHECK(elf.readU16(first->value) == view.readU16(first->value));
        CHECK(elf.readU32(first->value) == view.readU32(first->value));
    }

    // isExecutableAddress parity: probe section midpoints + edges
    size_t execChecks = 0;
    for (const auto& es : elf.sections()) {
        if (es.size == 0) continue;
        for (Addr probe : {es.addr, es.addr + es.size / 2,
                           es.addr + es.size - 1}) {
            CHECK(elf.isExecutableAddress(probe) ==
                  view.isExecutableAddress(probe));
            ++execChecks;
        }
    }
    CHECK(execChecks > 0);
    CHECK(elf.isExecutableAddress(0) == view.isExecutableAddress(0));

    // isReadOnlyData parity: every section midpoint
    for (const auto& es : elf.sections()) {
        if (es.size < 4) continue;
        const Addr mid = es.addr + es.size / 2;
        for (size_t w : {size_t{1}, size_t{4}}) {
            CHECK(elf.isReadOnlyData(mid, w) ==
                  view.isReadOnlyData(mid, w));
        }
    }

    // sectionEnd parity at each function entry
    for (const auto& s : elf.symbols()) {
        CHECK(elf.sectionEnd(s.value) == view.sectionEnd(s.value));
    }

    // strings parity (name->addr multiset)
    {
        std::map<Addr, std::string> want, got;
        for (const auto& s : elf.strings()) want[s.addr] = s.text;
        for (const auto& s : view.strings()) got[s.addr] = s.text;
        CHECK(got == want);
    }

    // externals parity
    CHECK(view.externals().size() == elf.externals().size());
    {
        std::map<std::string, bool> want, got;
        for (const auto& e : elf.externals()) want[e.name] = e.function;
        for (const auto& e : view.externals()) got[e.name] = e.function;
        CHECK(got == want);
    }
    (void)img;
}

void testBuildFunctionParity(const ElfFile& elf,
                             const ImageProgramView& view) {
    size_t compared = 0;
    for (const char* name : {"add", "main", "max", "sum_to", "locals"}) {
        const ElfSymbol* es = findFn(elf, name);
        const ElfSymbol* vs = findFn(view, name);
        if (!es || !vs) continue;
        auto fr = buildFunction(elf, *es);
        auto fv = buildFunction(view, *vs);
        CHECK(fr.has_value());
        CHECK(fv.has_value());
        if (!fr || !fv) continue;
        CHECK(sameFunction(*fr, *fv));
        if (!sameFunction(*fr, *fv)) {
            std::cerr << "  function '" << name << "' diverges: elf "
                      << fr->blocks.size() << " blocks vs view "
                      << fv->blocks.size() << "\n";
        }
        // functionEnd parity
        CHECK(functionEnd(elf, *es) == functionEnd(view, *vs));
        ++compared;
    }
    CHECK(compared >= 2);  // fixture must provide at least add+main
}

void testDiscoverParity(const ElfFile& elf,
                        const ImageProgramView& view) {
    auto er = discoverFunctions(elf);
    auto vr = discoverFunctions(view);
    CHECK(er.has_value());
    CHECK(vr.has_value());
    if (!er || !vr) return;
    // Same discovered set: sort by (value,size) — discovery order already
    // sorted, but normalize anyway.
    auto key = [](const ElfSymbol& s) { return std::make_pair(s.value, s.size); };
    std::vector<std::pair<Addr, Addr>> a, b;
    for (const auto& s : er.value) a.push_back({s.value, s.size});
    for (const auto& s : vr.value) b.push_back({s.value, s.size});
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    CHECK(a == b);
    // Names are synthesized identically (sub_<hex>).
    for (const auto& s : vr.value)
        CHECK(s.name == "sub_" + [&] {
            char buf[24];
            std::snprintf(buf, sizeof(buf), "%llx",
                          static_cast<unsigned long long>(s.value));
            return std::string(buf);
        }());
}

void testEmitParity(const ElfFile& elf, const ImageProgramView& view) {
    for (const char* name : {"add", "main"}) {
        const ElfSymbol* es = findFn(elf, name);
        const ElfSymbol* vs = findFn(view, name);
        if (!es || !vs) continue;
        auto fr = buildFunction(elf, *es);
        auto fv = buildFunction(view, *vs);
        if (!fr || !fv) continue;
        Function fe = std::move(*fr);
        Function fv2 = std::move(*fv);
        EmitDocument de = emitFunction(fe, elf);
        EmitDocument dv = emitFunction(fv2, view);
        if (de.text != dv.text) {
            std::cerr << "  emit '" << name << "' diverges\n";
            std::cerr << "--- elf ---\n" << de.text << "\n--- view ---\n"
                      << dv.text << "\n";
        }
        CHECK(de.text == dv.text);
    }
}

void testAnalyzerOnView(const ElfFile& elf, const BinaryImage& img,
                        const ImageProgramView& view) {
    auto dbR = ReprojDb::open(":memory:");
    CHECK(dbR);
    if (!dbR) return;
    ReprojDb db = std::move(dbR.value);
    auto imp = db.importFromImage(img);
    if (!imp) std::cerr << "importFromImage error: " << imp.error << "\n";
    CHECK(imp);

    const ElfSymbol* add = findFn(elf, "add");
    CHECK(add != nullptr);
    if (!add) return;

    Analyzer analyzer;
    AnalysisOptions opt;
    opt.jobs = 2;  // exercise the worker pool over the view (thread-safe)
    auto rep = analyzer.analyze(view, db, opt);
    if (!rep) std::cerr << "analyze error: " << rep.error << "\n";
    CHECK(rep);
    if (!rep) return;
    CHECK(rep->functionsWritten > 0);
    CHECK(rep->functionsFailed == 0);

    auto f = db.getFunction(add->value);
    CHECK(f && f->has_value() && f->value().name == "add");
    auto it = db.getItem(add->value);
    CHECK(it && it->has_value() && it->value().kind == kItemCode);
}

// PatchedProgramView: the collab byte-patch decorator must overlay
// patch bytes on reads while delegating everything else — pristine
// reads stay zero-copy-identical, overlapping patches resolve
// later-wins, unaligned/partial windows clip correctly, and spans
// handed out earlier stay valid after later patched reads.
void testPatchedView(const ElfFile& elf) {
    PatchedProgramView pv(elf);
    const ElfSymbol* add = findFn(elf, "add");
    CHECK(add != nullptr);
    if (!add) return;
    const Addr a = add->value;

    // No patches: full delegation, byte-identical.
    {
        auto want = elf.view(a, 8);
        auto got = pv.view(a, 8);
        CHECK(want.has_value() == got.has_value());
        if (want && got)
            CHECK(std::equal(want->begin(), want->end(), got->begin()));
        CHECK(pv.readU32(a) == elf.readU32(a));
        CHECK(pv.readU16(a) == elf.readU16(a));
    }

    // A 4-byte patch at the function entry.
    pv.setPatches({{a, {0xAA, 0xBB, 0xCC, 0xDD}}});
    {
        auto got = pv.view(a, 8);
        CHECK(got.has_value());
        if (got && got->size() >= 8) {
            CHECK((*got)[0] == 0xAA);
            CHECK((*got)[1] == 0xBB);
            CHECK((*got)[2] == 0xCC);
            CHECK((*got)[3] == 0xDD);
            // Tail past the patch delegates pristine bytes.
            auto tail = elf.view(a + 4, 4);
            CHECK(tail.has_value());
            if (tail)
                CHECK(std::equal(tail->begin(), tail->end(),
                                 got->begin() + 4));
        }
        CHECK(pv.readU32(a) == std::optional<uint32_t>(0xDDCCBBAAu));
        CHECK(pv.readU16(a) == std::optional<uint16_t>(0xBBAAu));
    }

    // Unaligned window straddling the patch boundary: patched prefix,
    // pristine suffix.
    {
        auto got = pv.view(a + 2, 8);
        auto tail = elf.view(a + 4, 6);
        CHECK(got.has_value() && tail.has_value());
        if (got && tail && got->size() >= 8) {
            CHECK((*got)[0] == 0xCC);
            CHECK((*got)[1] == 0xDD);
            CHECK(std::equal(tail->begin(), tail->end(),
                             got->begin() + 2));
        }
    }

    // Later patch wins on overlap (arrival order).
    pv.setPatches({{a, {1, 2, 3, 4}}, {a + 1, {0xEE, 0xEF}}});
    {
        auto got = pv.view(a, 4);
        CHECK(got.has_value());
        if (got && got->size() >= 4) {
            CHECK((*got)[0] == 1);
            CHECK((*got)[1] == 0xEE);
            CHECK((*got)[2] == 0xEF);
            CHECK((*got)[3] == 4);
        }
    }

    // Empty patches are ignored: reads delegate again.
    pv.setPatches({{a, {}}});
    {
        auto want = elf.view(a, 4);
        auto got = pv.view(a, 4);
        CHECK(want.has_value() == got.has_value());
        if (want && got)
            CHECK(std::equal(want->begin(), want->end(), got->begin()));
    }

    // A patch cannot make unmapped bytes appear: even with coverage
    // registered, the inner view fails first so the read fails exactly
    // like the pristine view.
    {
        Addr probe = 0;
        for (const auto& s : elf.sections())
            probe = std::max(probe, s.addr + s.size);
        probe += 0x1000;  // past every section — almost certainly a gap
        const bool backed = elf.view(probe, 4).has_value();
        pv.setPatches({{probe, {1, 2, 3, 4}}});
        CHECK(pv.view(probe, 4).has_value() == backed);
        if (backed) {
            auto got = pv.view(probe, 4);
            CHECK(got.has_value());
            if (got && got->size() >= 4)
                CHECK((*got)[0] == 1 && (*got)[3] == 4);
        }
    }

    // Span stability + snapshot semantics: s1 was materialized under
    // the previous patch set; a setPatches swap must not rewrite it,
    // and later arena appends must not invalidate it.
    pv.setPatches({{a, {0xAA, 0xBB, 0xCC, 0xDD}}});
    {
        auto s1 = pv.view(a, 4);
        pv.setPatches({{a, {0xAA, 0xBB, 0xCC, 0xDD}}, {a, {0x55}}});
        auto s2 = pv.view(a, 4);
        CHECK(s1.has_value() && s2.has_value());
        if (s1 && s2) {
            CHECK((*s1)[0] == 0xAA);  // bytes as read under the old set
            CHECK((*s2)[0] == 0x55);  // later patch won
            CHECK((*s2)[1] == 0xBB);
        }
    }

    // Non-byte queries delegate untouched.
    CHECK(pv.symbols().size() == elf.symbols().size());
    CHECK(pv.functions().size() == elf.functions().size());
    CHECK(pv.sections().size() == elf.sections().size());
    CHECK(pv.isExecutableAddress(a) == elf.isExecutableAddress(a));
    CHECK(pv.sectionEnd(a) == elf.sectionEnd(a));
    CHECK(pv.arch() == elf.arch());
    CHECK(pv.entry() == elf.entry());
    CHECK(pv.inner().symbols().size() == elf.symbols().size());
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: dc_program_view_tests <sample.elf>\n";
        return 2;
    }
    auto elfR = ElfFile::load(argv[1]);
    if (!elfR) {
        std::cerr << "error: " << elfR.error << "\n";
        return 1;
    }
    ElfFile& elf = elfR.value;

    // The real Phase-2 path: sniff the file into a BinaryImage, then view
    // it. ELF32 fixtures route through ElfFile+fromElf inside load().
    auto imgR = BinaryImage::load(argv[1]);
    if (!imgR) {
        std::cerr << "error: BinaryImage::load: " << imgR.error << "\n";
        return 1;
    }
    BinaryImage& img = imgR.value;
    ImageProgramView view(img);

    testViewBasics(elf, img, view);
    testPatchedView(elf);
    testBuildFunctionParity(elf, view);
    testDiscoverParity(elf, view);
    testEmitParity(elf, view);
    testAnalyzerOnView(elf, img, view);

    if (failures == 0) {
        std::cout << "dc_program_view_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_program_view_tests: " << failures << " check(s) failed\n";
    return 1;
}
