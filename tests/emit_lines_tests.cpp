// EmitDocument::sources tests: per-statement source-location mapping.
// Statements/terminators carrying Stmt/Terminator::insnAddr produce
// SourceSpan entries (emitted line/col + machine address + DWARF
// file:line resolved through FnLineMarks). Covers the structured and
// flat emission paths, the emitProgram merge, and the no-DWARF path
// (insnAddr provenance without file/srcLine).

#include "dc/emit.hpp"
#include "dc/elf.hpp"
#include "dc/ir.hpp"

#include <cstdio>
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

using namespace dc;

// One-block function: two non-constant stores + return, all with
// insnAddr provenance. (Constant entry assigns would fold into local
// declarations and never reach the statement emitter.)
Function makeFn(Addr base, Addr stmt0, Addr stmt1, Addr term) {
    Function fn;
    fn.name = "f";
    fn.address = base;
    BasicBlock b;
    b.id = 0;
    b.start = base;
    b.end = base + 0x10;
    const auto storePlus = [](int64_t addr, int64_t k) {
        return Stmt::makeStore(Expr::makeImm(addr),
                               Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                             Expr::makeImm(k)),
                               4);
    };
    Stmt s0 = storePlus(0x2000, 1);
    s0.insnAddr = stmt0;
    Stmt s1 = storePlus(0x2004, 2);
    s1.insnAddr = stmt1;
    b.stmts = {s0, s1};
    b.term.kind = TermKind::Return;
    b.term.insnAddr = term;
    b.term.retVal = Expr::makeReg(rv::A0);
    fn.blocks.push_back(b);
    return fn;
}

// Line of `doc.text` containing `needle` (1-based), or -1.
int findLine(const EmitDocument& doc, const std::string& needle) {
    size_t pos = 0;
    int line = 1;
    while (pos <= doc.text.size()) {
        const size_t nl = doc.text.find('\n', pos);
        const size_t end = nl == std::string::npos ? doc.text.size() : nl;
        if (doc.text.find(needle, pos) < end)
            return line;
        if (nl == std::string::npos) break;
        pos = nl + 1;
        ++line;
    }
    return -1;
}

// The SourceSpan covering a substring occurrence: locate the line, then
// ask sourceAt for the column just past the match start.
const SourceSpan* spanCovering(const EmitDocument& doc, const std::string& needle) {
    const int line = findLine(doc, needle);
    if (line < 0) return nullptr;
    // Locate the line's start, then the match within that line (the needle
    // may also appear earlier, e.g. an address in a header comment).
    size_t pos = 0;
    for (int i = 1; i < line; ++i) {
        pos = doc.text.find('\n', pos);
        if (pos == std::string::npos) return nullptr;
        ++pos;
    }
    const size_t m = doc.text.find(needle, pos);
    const size_t nl = doc.text.find('\n', pos);
    if (m == std::string::npos || (nl != std::string::npos && m >= nl))
        return nullptr;
    // Column of the match on that line (`pos` is the line start).
    const int col = static_cast<int>(m - pos);
    return doc.sourceAt(line, col);
}

void testStructuredSources() {
    ElfFile elf;
    Function fn = makeFn(0x1000, 0x1000, 0x1004, 0x1008);
    FnLineMarks marks;
    LineMark m0;
    m0.addr = 0x1000; m0.file = "test.c"; m0.line = 5;
    LineMark m1;
    m1.addr = 0x1008; m1.file = "test.c"; m1.line = 9;
    marks[0x1000] = {m0, m1};

    EmitDocument doc = emitFunction(fn, elf, true, nullptr, nullptr, nullptr,
                                    nullptr, nullptr, nullptr, nullptr,
                                    nullptr, &marks);

    // Three annotated lines: two stores + the return terminator.
    CHECK(doc.sources.size() == 3);
    if (doc.sources.size() == 3) {
        CHECK(doc.sources[0].insnAddr == 0x1000);
        CHECK(doc.sources[1].insnAddr == 0x1004);
        CHECK(doc.sources[2].insnAddr == 0x1008);
        // file:line resolves to the last row at or before each address.
        CHECK(doc.sources[0].file == "test.c" && doc.sources[0].srcLine == 5);
        CHECK(doc.sources[1].file == "test.c" && doc.sources[1].srcLine == 5);
        CHECK(doc.sources[2].file == "test.c" && doc.sources[2].srcLine == 9);
        // Positions are sane and sorted.
        for (const SourceSpan& s : doc.sources) {
            CHECK(s.line > 0 && s.colStart >= 0 && s.colEnd > s.colStart);
            CHECK(s.offset < doc.text.size());
        }
        CHECK(doc.sources[0].line < doc.sources[1].line ||
              (doc.sources[0].line == doc.sources[1].line &&
               doc.sources[0].colStart < doc.sources[1].colStart));
    }

    // sourceAt / lineForToken: a token inside each statement maps back.
    const SourceSpan* s0 = spanCovering(doc, "0x2000");
    CHECK(s0 != nullptr);
    if (s0) {
        CHECK(s0->insnAddr == 0x1000);
        CHECK(s0->srcLine == 5);
    }
    const SourceSpan* s1 = spanCovering(doc, "0x2004");
    CHECK(s1 != nullptr);
    if (s1) CHECK(s1->insnAddr == 0x1004);
    const SourceSpan* sr = spanCovering(doc, "return");
    CHECK(sr != nullptr);
    if (sr) {
        CHECK(sr->insnAddr == 0x1008);
        CHECK(sr->srcLine == 9);
        // lineForToken agrees with sourceAt on the same position.
        TokenSpan probe;
        probe.line = sr->line;
        probe.colStart = sr->colStart;
        CHECK(doc.lineForToken(probe) == sr);
    }
    // Unannotated positions return nullptr: the signature line and the
    // closing brace carry no statement provenance.
    const int braceLine = findLine(doc, "}");
    CHECK(braceLine > 0);
    if (braceLine > 0) CHECK(doc.sourceAt(braceLine, 0) == nullptr);
    const int sigLine = findLine(doc, "f(");
    CHECK(sigLine > 0);
    if (sigLine > 0) CHECK(doc.sourceAt(sigLine, 0) == nullptr);
}

void testFlatSources() {
    ElfFile elf;
    // Base 0x8000 keeps the header comment's `@ 0x8000` clear of the
    // 0x2000 store address used as a probe needle.
    Function fn = makeFn(0x8000, 0x2000, 0x2004, 0x2008);
    FnLineMarks marks;
    LineMark m;
    m.addr = 0x2000; m.file = "flat.c"; m.line = 42;
    marks[0x8000] = {m};  // FnLineMarks is keyed by function address

    EmitDocument doc = emitFunction(fn, elf, false, nullptr, nullptr,
                                    nullptr, nullptr, nullptr, nullptr,
                                    nullptr, nullptr, &marks);
    CHECK(doc.sources.size() == 3);
    if (doc.sources.size() == 3) {
        CHECK(doc.sources[0].insnAddr == 0x2000);
        CHECK(doc.sources[1].insnAddr == 0x2004);
        CHECK(doc.sources[2].insnAddr == 0x2008);
        for (const SourceSpan& s : doc.sources) {
            CHECK(s.file == "flat.c" && s.srcLine == 42);
        }
    }
    const SourceSpan* s0 = spanCovering(doc, "0x2000");
    CHECK(s0 != nullptr);
    if (s0) CHECK(s0->insnAddr == 0x2000);
}

void testNoDwarfAndUnattributed() {
    ElfFile elf;
    // No lineMarks: insnAddr provenance still recorded, file/srcLine empty.
    Function fn = makeFn(0x3000, 0x3000, 0x3004, 0x3008);
    EmitDocument doc = emitFunction(fn, elf);
    CHECK(doc.sources.size() == 3);
    if (doc.sources.size() == 3) {
        for (const SourceSpan& s : doc.sources) {
            CHECK(s.insnAddr != 0);
            CHECK(s.file.empty() && s.srcLine == 0);
        }
    }

    // insnAddr == 0 statements/terminators record no mark at all.
    Function bare;
    bare.name = "g";
    bare.address = 0x4000;
    BasicBlock b;
    b.id = 0; b.start = 0x4000; b.end = 0x4010;
    b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(7)));
    b.term.kind = TermKind::Return;
    bare.blocks.push_back(b);
    EmitDocument bareDoc = emitFunction(bare, elf);
    CHECK(bareDoc.sources.empty());
}

void testEmitProgramMerge() {
    ElfFile elf;
    Function f1 = makeFn(0x5000, 0x5000, 0x5004, 0x5008);
    Function f2 = makeFn(0x6000, 0x6000, 0x6004, 0x6008);
    f2.name = "g";
    FnLineMarks marks;
    LineMark m;
    m.addr = 0x5000; m.file = "a.c"; m.line = 11;
    marks[0x5000] = {m};
    LineMark m2;
    m2.addr = 0x6000; m2.file = "b.c"; m2.line = 22;
    marks[0x6000] = {m2};

    std::vector<Function> fns = {f1, f2};
    EmitDocument doc = emitProgram(fns, elf, true, nullptr, nullptr,
                                   nullptr, nullptr, nullptr, &marks);
    CHECK(doc.sources.size() == 6);
    if (doc.sources.size() == 6) {
        // First function's marks precede the second's (emission order).
        CHECK(doc.sources[0].insnAddr == 0x5000);
        CHECK(doc.sources[3].insnAddr == 0x6000);
        CHECK(doc.sources[0].file == "a.c" && doc.sources[0].srcLine == 11);
        CHECK(doc.sources[3].file == "b.c" && doc.sources[3].srcLine == 22);
        // Offsets are into the merged program text and stay ordered.
        for (size_t i = 1; i < doc.sources.size(); ++i)
            CHECK(doc.sources[i].offset > doc.sources[i - 1].offset);
        for (const SourceSpan& s : doc.sources) {
            CHECK(s.offset < doc.text.size());
            CHECK(s.line > 0);
        }
    }
}

void testSourceAtBoundaries() {
    ElfFile elf;
    Function fn = makeFn(0x7000, 0x7000, 0x7004, 0x7008);
    EmitDocument doc = emitFunction(fn, elf);
    CHECK(!doc.sources.empty());
    if (doc.sources.empty()) return;
    const SourceSpan& s = doc.sources.front();
    // Inside the statement span -> hit; before colStart on the same line
    // (indent) and on a different line -> miss.
    CHECK(doc.sourceAt(s.line, s.colStart) == &s);
    CHECK(doc.sourceAt(s.line, s.colStart + 1) == &s);
    CHECK(doc.sourceAt(s.line, 0) == nullptr || s.colStart == 0);
    CHECK(doc.sourceAt(s.line - 1, 0) == nullptr);
    CHECK(doc.sourceAt(s.line + 1000, 0) == nullptr);
}

}  // namespace

int main() {
    testStructuredSources();
    testFlatSources();
    testNoDwarfAndUnattributed();
    testEmitProgramMerge();
    testSourceAtBoundaries();
    if (failures == 0) {
        std::printf("emit_lines_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "emit_lines_tests: %d check(s) failed\n", failures);
    return 1;
}
