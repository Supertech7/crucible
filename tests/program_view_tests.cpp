// ProgramView / ImageProgramView tests: the format-agnostic byte/symbol
// surface (Phase-2 prerequisite) must reproduce ElfFile behavior on the
// make_fixture.py sample.elf — same bytes, same sections/symbols, same
// buildFunction/discoverFunctions/emit results, and a working Analyzer
// run over the view. Runs against ${DC_FIXTURE} (argv[1]); registered as
// the dc_program_view_tests CTest with FIXTURES_REQUIRED.
#include "dc/cfg.hpp"
#include "dc/coff.hpp"
#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/image.hpp"
#include "dc/passes.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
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

void testRelocParity() {
    auto put16 = [](std::vector<uint8_t>& b, size_t off, uint16_t v) {
        b[off + 0] = static_cast<uint8_t>(v & 0xffu);
        b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    };
    auto put32 = [](std::vector<uint8_t>& b, size_t off, uint32_t v) {
        b[off + 0] = static_cast<uint8_t>(v & 0xffu);
        b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffu);
        b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffu);
        b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffu);
    };
    auto put64 = [](std::vector<uint8_t>& b, size_t off, uint64_t v) {
        for (int i = 0; i < 8; ++i)
            b[off + static_cast<size_t>(i)] =
                static_cast<uint8_t>((v >> (8 * i)) & 0xffu);
    };
    auto get64 = [](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<uint64_t>(p[i]) << (8 * i);
        return v;
    };
    auto get32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    };

    // ---- 1. COFF AMD64 relocation parsing & application ----
    {
        // Layout:
        //   0..19   : IMAGE_FILE_HEADER (2 sections, 3 symbols)
        //   20..59  : .text section header
        //   60..99  : .data section header
        //   100..115: .text raw (16 bytes: call rel32 @ off 1, target callee @ off 8)
        //   116..131: .data raw (16 bytes: addr64 @ off 0, addr32nb @ off 8, oob @ off 12)
        //   132..141: .text relocs (1 x REL32 -> callee, 1 x REL32 -> ext_fn)
        //   152..181: .data relocs (1 x ADDR64 -> callee, 1 x ADDR32NB -> callee, 1 x OOB)
        //   182..235: 3 symbols (callee, ext_fn, unused_pad)
        //   236..243: empty strtab (size=4)
        std::vector<uint8_t> coff(240, 0);
        put16(coff, 0, 0x8664);  // IMAGE_FILE_MACHINE_AMD64
        put16(coff, 2, 2);       // NumberOfSections
        put32(coff, 8, 182);     // PointerToSymbolTable
        put32(coff, 12, 3);      // NumberOfSymbols
        put16(coff, 16, 0);      // SizeOfOptionalHeader

        // .text section header at 20
        std::memcpy(&coff[20], ".text", 5);
        put32(coff, 20 + 16, 16);          // SizeOfRawData
        put32(coff, 20 + 20, 100);         // PointerToRawData
        put32(coff, 20 + 24, 132);         // PointerToRelocations
        put16(coff, 20 + 32, 2);           // NumberOfRelocations
        put32(coff, 20 + 36, 0x60000020u); // CNT_CODE | MEM_EXECUTE | MEM_READ

        // .data section header at 60
        std::memcpy(&coff[60], ".data", 5);
        put32(coff, 60 + 16, 16);          // SizeOfRawData
        put32(coff, 60 + 20, 116);         // PointerToRawData
        put32(coff, 60 + 24, 152);         // PointerToRelocations
        put16(coff, 60 + 32, 3);           // NumberOfRelocations
        put32(coff, 60 + 36, 0xc0000040u); // CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE

        // .text raw bytes: E8 <rel32=0> ... C3 at off 8
        coff[100] = 0xe8;
        coff[108] = 0xc3;

        // .data raw bytes: addend 4 in ADDR64 slot @ 0
        put64(coff, 116, 4);

        // .text reloc 0: REL32 @ off 1 -> sym 0 (callee)
        put32(coff, 132 + 0, 1);
        put32(coff, 132 + 4, 0);
        put16(coff, 132 + 8, 0x0004);  // IMAGE_REL_AMD64_REL32
        // .text reloc 1: REL32 @ off 10 -> sym 1 (ext_fn, undefined)
        put32(coff, 142 + 0, 10);
        put32(coff, 142 + 4, 1);
        put16(coff, 142 + 8, 0x0004);  // IMAGE_REL_AMD64_REL32

        // .data reloc 0: ADDR64 @ off 0 -> sym 0 (callee)
        put32(coff, 152 + 0, 0);
        put32(coff, 152 + 4, 0);
        put16(coff, 152 + 8, 0x0001);  // IMAGE_REL_AMD64_ADDR64
        // .data reloc 1: ADDR32NB @ off 8 -> sym 0 (callee)
        put32(coff, 162 + 0, 8);
        put32(coff, 162 + 4, 0);
        put16(coff, 162 + 8, 0x0003);  // IMAGE_REL_AMD64_ADDR32NB
        // .data reloc 2: out-of-bounds ADDR64 @ off 0x200 (must be ignored safely)
        put32(coff, 172 + 0, 0x200);
        put32(coff, 172 + 4, 0);
        put16(coff, 172 + 8, 0x0001);

        // Symbol 0: "callee" in .text (sec 1) at value 8
        std::memcpy(&coff[182], "callee", 6);
        put32(coff, 182 + 8, 8);
        put16(coff, 182 + 12, 1);     // section 1 (.text)
        put16(coff, 182 + 14, 0x20);  // function
        coff[182 + 16] = 2;           // EXTERNAL

        // Symbol 1: "ext_fn" undefined (sec 0)
        std::memcpy(&coff[200], "ext_fn", 6);
        put16(coff, 200 + 12, 0);
        coff[200 + 16] = 2;

        // Symbol 2: dummy static
        std::memcpy(&coff[218], "pad", 3);
        put16(coff, 218 + 12, 1);
        coff[218 + 16] = 3;

        // String table size = 4 (empty)
        put32(coff, 236, 4);

        auto res = CoffObject::parse(coff);
        CHECK(res.ok);
        if (res) {
            BinaryImage cimg = res->toImage();
            // Synthetic layout: .text at 0x1000 (size 16), .data at 0x1010 (size 16)
            // callee = 0x1008
            auto textRel = cimg.view(0x1001, 4);
            CHECK(textRel.has_value());
            if (textRel) {
                const int32_t disp = static_cast<int32_t>(get32(textRel->data()));
                // S - (P + 4) = 0x1008 - (0x1001 + 4) = 3
                CHECK(disp == 3);
            }
            auto dataAbs64 = cimg.view(0x1010, 8);
            CHECK(dataAbs64.has_value());
            if (dataAbs64) {
                CHECK(get64(dataAbs64->data()) == 0x1008 + 4);
            }
            auto dataNb = cimg.view(0x1018, 4);
            CHECK(dataNb.has_value());
            if (dataNb) {
                CHECK(get32(dataNb->data()) == 0x0008);
            }
            CHECK(cimg.imports.size() == 1 && cimg.imports[0].name == "ext_fn");
            CHECK(cimg.relocations.size() == 5);
            CHECK(cimg.patches().empty());
        }
    }

    // ---- 2. ELF64 x86-64 relocation application ----
    {
        const std::filesystem::path tmpPath =
            std::filesystem::temp_directory_path() / "dc_reloc_test.elf64";
        // Minimal ELF64 x86-64 ET_DYN:
        //   0..63   : ELF64 header
        //   64..119 : PT_LOAD (vaddr=0x400000, offset=0, filesz=0x200, memsz=0x200, RWX)
        //   0x100   : .text (callee @ 0x400100, pc32 @ 0x400108, gotpcrel @ 0x400110)
        //   0x120   : .data (rel @ 0x400120, abs64 @ 0x400128, jslot @ 0x400130, undef_jslot @ 0x400138)
        //   0x200   : .strtab
        //   0x240   : .symtab (4 entries x 24 = 96 bytes)
        //   0x2a0   : .rela.dyn (6 entries x 24 = 144 bytes)
        //   0x340   : section headers (4 entries x 64 = 256 bytes)
        std::vector<uint8_t> elf(0x440, 0);
        elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; elf[5] = 1; elf[6] = 1;
        put16(elf, 16, 3);       // ET_DYN
        put16(elf, 18, 62);      // EM_X86_64
        put32(elf, 20, 1);       // EV_CURRENT
        put64(elf, 24, 0x400100);
        put64(elf, 32, 64);      // e_phoff
        put64(elf, 40, 0x340);   // e_shoff
        put16(elf, 52, 64);      // e_ehsize
        put16(elf, 54, 56);      // e_phentsize
        put16(elf, 56, 1);       // e_phnum
        put16(elf, 58, 64);      // e_shentsize
        put16(elf, 60, 4);       // e_shnum
        put16(elf, 62, 0);       // e_shstrndx

        // PT_LOAD
        put32(elf, 64 + 0, 1);         // PT_LOAD
        put32(elf, 64 + 4, 7);         // PF_R|PF_W|PF_X
        put64(elf, 64 + 8, 0);         // p_offset
        put64(elf, 64 + 16, 0x400000); // p_vaddr
        put64(elf, 64 + 24, 0x400000); // p_paddr
        put64(elf, 64 + 32, 0x200);    // p_filesz
        put64(elf, 64 + 40, 0x200);    // p_memsz
        put64(elf, 64 + 48, 0x1000);

        // Sentinel in GOTPCREL slot (0x400110) must NOT be clobbered.
        put32(elf, 0x110, 0x12345678u);

        // .strtab at 0x200: "\0callee\0ext_got\0"
        std::memcpy(&elf[0x201], "callee", 6);
        std::memcpy(&elf[0x208], "ext_got", 7);

        // .symtab at 0x240 (entry 0 null, 1 callee, 2 ext_got)
        // sym 1: callee (defined in sec 1 at 0x400100)
        put32(elf, 0x240 + 24 + 0, 1);
        elf[0x240 + 24 + 4] = 0x12;  // STB_GLOBAL | STT_FUNC
        put16(elf, 0x240 + 24 + 6, 1);
        put64(elf, 0x240 + 24 + 8, 0x400100);
        // sym 2: ext_got (SHN_UNDEF)
        put32(elf, 0x240 + 48 + 0, 8);
        elf[0x240 + 48 + 4] = 0x12;
        put16(elf, 0x240 + 48 + 6, 0);

        // .rela.dyn at 0x2a0 (6 entries)
        auto putRela = [&](size_t idx, uint64_t off, uint32_t sym,
                           uint32_t type, int64_t add) {
            const size_t base = 0x2a0 + idx * 24;
            put64(elf, base + 0, off);
            put64(elf, base + 8, (static_cast<uint64_t>(sym) << 32) | type);
            put64(elf, base + 16, static_cast<uint64_t>(add));
        };
        putRela(0, 0x400120, 0, 8, 0x400155);   // R_X86_64_RELATIVE
        putRela(1, 0x400128, 1, 1, 0x10);       // R_X86_64_64 (callee + 0x10)
        putRela(2, 0x400108, 1, 2, -4);         // R_X86_64_PC32 (callee - 4 - 0x400108 = -12)
        putRela(3, 0x400130, 1, 7, 0);          // R_X86_64_JUMP_SLOT (defined callee)
        putRela(4, 0x400138, 2, 7, 0);          // R_X86_64_JUMP_SLOT (undef ext_got)
        putRela(5, 0x400110, 1, 9, -4);         // R_X86_64_GOTPCREL (must not overwrite)

        // Section headers at 0x340:
        //   0: SHT_NULL
        //   1: .strtab (SHT_STRTAB=3)
        //   2: .symtab (SHT_SYMTAB=2, link=1)
        //   3: .rela.dyn (SHT_RELA=4, link=2)
        put32(elf, 0x340 + 64 * 1 + 4, 3);
        put64(elf, 0x340 + 64 * 1 + 24, 0x200);
        put64(elf, 0x340 + 64 * 1 + 32, 0x20);

        put32(elf, 0x340 + 64 * 2 + 4, 2);
        put64(elf, 0x340 + 64 * 2 + 24, 0x240);
        put64(elf, 0x340 + 64 * 2 + 32, 72);
        put32(elf, 0x340 + 64 * 2 + 40, 1);  // sh_link -> .strtab
        put64(elf, 0x340 + 64 * 2 + 56, 24);

        put32(elf, 0x340 + 64 * 3 + 4, 4);   // SHT_RELA
        put64(elf, 0x340 + 64 * 3 + 24, 0x2a0);
        put64(elf, 0x340 + 64 * 3 + 32, 144);
        put32(elf, 0x340 + 64 * 3 + 40, 2);  // sh_link -> .symtab
        put64(elf, 0x340 + 64 * 3 + 56, 24);

        {
            std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(elf.data()),
                      static_cast<std::streamsize>(elf.size()));
        }

        auto eimgR = BinaryImage::loadElf64(tmpPath.string());
        std::filesystem::remove(tmpPath);
        CHECK(eimgR.ok);
        if (eimgR) {
            BinaryImage& eimg = *eimgR;
            CHECK(eimg.patches().empty());
            CHECK(eimg.sourceBytes().size() == elf.size());
            auto rel = eimg.view(0x400120, 8);
            CHECK(rel.has_value() && get64(rel->data()) == 0x400155);
            auto abs64 = eimg.view(0x400128, 8);
            CHECK(abs64.has_value() && get64(abs64->data()) == 0x400110);
            auto pc32 = eimg.view(0x400108, 4);
            CHECK(pc32.has_value() &&
                  static_cast<int32_t>(get32(pc32->data())) == -12);
            auto jslot = eimg.view(0x400130, 8);
            CHECK(jslot.has_value() && get64(jslot->data()) == 0x400100);
            auto gotpc = eimg.view(0x400110, 4);
            CHECK(gotpc.has_value() && get32(gotpc->data()) == 0x12345678u);

            ImageProgramView ev(eimg);
            const ElfExternal* ext = ev.externAt(0x400138);
            CHECK(ext != nullptr && ext->name == "ext_got" && ext->function);
        }
    }

    // ---- 3. ImageProgramView::isReadOnlyData overflow safety ----
    {
        BinaryImage himg;
        ImageSection s;
        s.name = ".bad";
        s.addr = std::numeric_limits<Addr>::max() - 8;
        s.size = 64;  // addr + size would wrap
        s.perms = Perm::Read;
        s.fileBacked = true;
        himg.sections.push_back(s);
        ImageProgramView hv(himg);
        CHECK(!hv.isReadOnlyData(std::numeric_limits<Addr>::max() - 4, 2));
    }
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
    testRelocParity();

    if (failures == 0) {
        std::cout << "dc_program_view_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_program_view_tests: " << failures << " check(s) failed\n";
    return 1;
}
