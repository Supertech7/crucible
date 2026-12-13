// .eh_frame / .gcc_except_table parser tests (dc/ehframe.hpp): synthetic
// CIE/FDE records with 'zPLR' augmentation, pcrel|sdata4 pointer
// encodings, a udata4 LSDA call-site table with action records, plus
// malformed/truncated-input hardening. Also covers the emit-side
// consumption: Call statements inside a call-site range get a
// `/* may throw -> 0x<pad> */` annotation.

#include "dc/ehframe.hpp"
#include "dc/emit.hpp"
#include "dc/elf.hpp"
#include "dc/ir.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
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

// ---- byte builders -----------------------------------------------------------

struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void bytes(std::initializer_list<uint8_t> v) { b.insert(b.end(), v); }
    void u32le(uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64le(uint64_t v) {
        for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void uleb(uint64_t v) {
        do {
            uint8_t c = static_cast<uint8_t>(v & 0x7f);
            v >>= 7;
            if (v) c |= 0x80;
            b.push_back(c);
        } while (v);
    }
    void sleb(int64_t v) {
        bool more = true;
        while (more) {
            uint8_t c = static_cast<uint8_t>(v & 0x7f);
            v >>= 7;  // arithmetic shift
            if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40)))
                more = false;
            else
                c |= 0x80;
            b.push_back(c);
        }
    }
    void strz(const char* s) {
        for (const char* p = s; *p; ++p) b.push_back(static_cast<uint8_t>(*p));
        b.push_back(0);
    }
    void padTo(size_t align) {
        if (align == 0) return;
        while (b.size() % align) b.push_back(0);
    }
};

// sdata4 pcrel field: stores (target - fieldVA) so decoding at fieldVA
// yields target. fieldVA = secAddr + offset-of-field-within-section.
void patchSdata4Pcrel(Buf& sec, size_t fieldOff, Addr secAddr, Addr target) {
    const int64_t delta = static_cast<int64_t>(target) -
                          static_cast<int64_t>(secAddr + fieldOff);
    const uint32_t v = static_cast<uint32_t>(static_cast<int32_t>(delta));
    for (int i = 0; i < 4; ++i)
        sec.b[fieldOff + i] = static_cast<uint8_t>(v >> (8 * i));
}

// ---- fixture -----------------------------------------------------------------
//
// ehFrameAddr = 0x10000, exceptTableAddr = 0x20000.
// CIE augmentation "zPLR": personality pcrel|sdata4 -> 0x5555,
// LSDA enc pcrel|sdata4, FDE enc pcrel|sdata4.
// FDE: pc_begin pcrel|sdata4 -> 0x4000, range 0x100, LSDA -> except+0x10.
// LSDA: omit lp base (base = function start), udata4 call-site table,
// two entries + an action record at action offset 8.

constexpr Addr kEhAddr = 0x10000;
constexpr Addr kEtAddr = 0x20000;
constexpr Addr kFn = 0x4000;
constexpr Addr kPad1 = 0x4080;
constexpr Addr kPad2 = 0x4090;
constexpr Addr kPersonality = 0x5555;

struct Fixture {
    std::vector<uint8_t> eh;
    std::vector<uint8_t> et;
};

Fixture makeFixture() {
    Fixture fx;
    Buf eh;

    // ---- CIE ----
    const size_t cieLenOff = eh.b.size();
    eh.u32le(0);  // patched later
    eh.u32le(0);  // CIE id = 0
    eh.u8(1);     // version
    eh.strz("zPLR");
    eh.uleb(1);   // code alignment factor
    eh.sleb(-8);  // data alignment factor
    eh.uleb(16);  // return address register (x86-64: rip)
    // augmentation data length + payload:
    //   'P': enc byte + personality pointer (pcrel|sdata4 = 0x1b)
    //   'L': LSDA pointer encoding byte (0x1b)
    //   'R': FDE pointer encoding byte (0x1b)
    eh.uleb(7);
    eh.u8(0x1b);  // personality encoding
    const size_t persField = eh.b.size();
    eh.u32le(0);  // personality pcrel sdata4 — patched
    eh.u8(0x1b);  // LSDA encoding
    eh.u8(0x1b);  // FDE encoding
    eh.bytes({0x0c, 0x07, 0x08});  // CFI filler (def_cfa rsp,8-ish; ignored)

    // ---- FDE ----
    const size_t fdeLenOff = eh.b.size();
    eh.u32le(0);  // patched
    const size_t fdeIdOff = eh.b.size();
    eh.u32le(0);  // CIE pointer — patched
    const size_t pcBeginField = eh.b.size();
    eh.u32le(0);  // pc_begin pcrel sdata4 — patched
    eh.u32le(0x100);  // pc_range sdata4 (absolute)
    eh.uleb(4);   // FDE augmentation data length
    const size_t lsdaField = eh.b.size();
    eh.u32le(0);  // LSDA pointer pcrel sdata4 — patched
    eh.bytes({0x0c, 0x07, 0x10});  // CFI filler

    // Patch lengths: recLen = bytes after the length field.
    auto patchLen = [&](size_t lenOff, size_t recEnd) {
        const uint32_t v = static_cast<uint32_t>(recEnd - (lenOff + 4));
        for (int i = 0; i < 4; ++i)
            eh.b[lenOff + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    patchLen(cieLenOff, fdeLenOff);
    patchLen(fdeLenOff, eh.b.size());

    // Patch CIE pointer: offset from the id field back to the CIE's
    // length field.
    {
        const uint32_t v = static_cast<uint32_t>(fdeIdOff - cieLenOff);
        for (int i = 0; i < 4; ++i)
            eh.b[fdeIdOff + i] = static_cast<uint8_t>(v >> (8 * i));
    }
    // Patch pcrel sdata4 fields.
    patchSdata4Pcrel(eh, persField, kEhAddr, kPersonality);
    patchSdata4Pcrel(eh, pcBeginField, kEhAddr, kFn);
    patchSdata4Pcrel(eh, lsdaField, kEhAddr, kEtAddr + 0x10);

    fx.eh = std::move(eh.b);

    // ---- .gcc_except_table ----
    Buf et;
    et.padTo(0);  // LSDA starts at section offset 0x10 — pad first
    while (et.b.size() < 0x10) et.u8(0);
    et.u8(0xff);   // landing-pad base: omit -> base = function start
    et.u8(0x1b);   // type table encoding (skipped by the decoder)
    et.u8(0x03);   // call-site table encoding: udata4
    et.uleb(32);   // call-site table length: 2 entries * 16 bytes
    // entry 1: start=0x00 len=0x20 lp=0x80 action=0
    for (uint32_t v : {0x00u, 0x20u, 0x80u, 0x00u}) et.u32le(v);
    // entry 2: start=0x30 len=0x10 lp=0x90 action=8 (action record @+8)
    for (uint32_t v : {0x30u, 0x10u, 0x90u, 0x08u}) et.u32le(v);
    // action table: record0 {filter=0,next=0}; record1 @+8 {filter=-1,next=0}
    et.u32le(0); et.u32le(0);
    et.u32le(0xffffffffu); et.u32le(0);
    fx.et = std::move(et.b);
    return fx;
}

// ---- tests --------------------------------------------------------------------

void testHappyPath() {
    Fixture fx = makeFixture();
    EhFrameInfo info = parseEhFrameSections(fx.eh, kEhAddr, fx.et, kEtAddr, 8);
    CHECK(info.ok);
    CHECK(info.hasExceptTable);
    CHECK(info.fdes.size() == 1);
    if (info.fdes.empty()) return;
    const EhFde& f = info.fdes.front();
    CHECK(f.lowPc == kFn);
    CHECK(f.highPc == kFn + 0x100);
    CHECK(f.personality == kPersonality);
    CHECK(f.lsda == kEtAddr + 0x10);
    CHECK(f.callSites.size() == 2);
    if (f.callSites.size() == 2) {
        CHECK(f.callSites[0].start == kFn);
        CHECK(f.callSites[0].end == kFn + 0x20);
        CHECK(f.callSites[0].landingPad == kPad1);
        CHECK(!f.callSites[0].hasAction);
        CHECK(f.callSites[1].start == kFn + 0x30);
        CHECK(f.callSites[1].end == kFn + 0x40);
        CHECK(f.callSites[1].landingPad == kPad2);
        CHECK(f.callSites[1].hasAction);
        CHECK(f.callSites[1].typeFilter == -1);
        CHECK(f.callSites[1].nextAction == 0);
    }

    // Query API.
    CHECK(info.fdeFor(kFn) == &f);
    CHECK(info.fdeFor(kFn + 0x80) == &f);
    CHECK(info.fdeFor(kFn + 0x100) == nullptr);
    CHECK(EhFrameInfo::callSiteCovering(f, kFn + 0x10) == &f.callSites[0]);
    CHECK(EhFrameInfo::callSiteCovering(f, kFn + 0x35) == &f.callSites[1]);
    CHECK(EhFrameInfo::callSiteCovering(f, kFn + 0x25) == nullptr);
}

void testRecordPadding() {
    // Insert zero padding between the CIE and FDE (aligned entries).
    Fixture fx = makeFixture();
    // The FDE starts right after the CIE in the fixture; rebuild with a
    // gap by splicing zeros at the FDE's length-field offset.
    // FDE length field offset = patched CIE recLen end; find it: the CIE
    // length field is at 0, its value is body size. bodyStart=4.
    // Simpler: locate second u32le(0) pattern is fragile — instead
    // rebuild via offsets captured in makeFixture order: CIE len at 0.
    uint32_t cieLen = 0;
    std::memcpy(&cieLen, fx.eh.data(), 4);
    const size_t fdeOff = 4 + cieLen;  // offset of FDE length field
    // Sanity: bytes there should be the FDE length (nonzero, < section).
    CHECK(fdeOff + 4 <= fx.eh.size());
    std::vector<uint8_t> padded;
    padded.insert(padded.end(), fx.eh.begin(), fx.eh.begin() + fdeOff);
    for (int i = 0; i < 4; ++i) padded.push_back(0);  // alignment pad
    padded.insert(padded.end(), fx.eh.begin() + fdeOff, fx.eh.end());
    // CIE pointer is relative to the FDE id field — it shifted by 4, so
    // the stored back-offset must grow by 4.
    const size_t fdeIdOff = fdeOff + 4 + 4;  // pad(4) + len(4)
    uint32_t ciePtr = 0;
    std::memcpy(&ciePtr, padded.data() + fdeIdOff, 4);
    ciePtr += 4;
    for (int i = 0; i < 4; ++i)
        padded[fdeIdOff + i] = static_cast<uint8_t>(ciePtr >> (8 * i));
    // pcrel fields inside the FDE moved by 4 as well — their stored
    // deltas must shrink by 4 to still resolve to the same VAs.
    // pc_begin field = fdeIdOff + 4; lsda field = after range(4)+auglen(1).
    const size_t pcBeginField = fdeIdOff + 4;
    const size_t lsdaField = pcBeginField + 4 + 4 + 1;
    for (size_t f : {pcBeginField, lsdaField}) {
        int32_t d = 0;
        std::memcpy(&d, padded.data() + f, 4);
        d -= 4;
        for (int i = 0; i < 4; ++i)
            padded[f + i] = static_cast<uint8_t>(static_cast<uint32_t>(d) >> (8 * i));
    }
    EhFrameInfo info = parseEhFrameSections(padded, kEhAddr, fx.et, kEtAddr, 8);
    CHECK(info.ok);
    CHECK(info.fdes.size() == 1);
    if (!info.fdes.empty()) {
        CHECK(info.fdes[0].lowPc == kFn);
        CHECK(info.fdes[0].callSites.size() == 2);
    }
}

void testMalformed() {
    // Empty input.
    EhFrameInfo e0 = parseEhFrameSections({}, 0, {}, 0, 8);
    CHECK(!e0.ok && e0.fdes.empty());

    // Zero padding only.
    std::vector<uint8_t> zeros(32, 0);
    EhFrameInfo e1 = parseEhFrameSections(zeros, 0, {}, 0, 8);
    CHECK(!e1.ok && e1.fdes.empty());

    // Truncated mid-FDE: header says more than the buffer holds.
    Fixture fx = makeFixture();
    fx.eh.resize(fx.eh.size() - 3);
    EhFrameInfo e2 = parseEhFrameSections(fx.eh, kEhAddr, fx.et, kEtAddr, 8);
    CHECK(e2.fdes.empty());  // FDE dropped; CIE alone doesn't fabricate

    // FDE pointing at an unknown CIE is skipped, not guessed.
    Fixture fx2 = makeFixture();
    // Corrupt the FDE's CIE pointer (offset right after its length field).
    uint32_t cieLen = 0;
    std::memcpy(&cieLen, fx2.eh.data(), 4);
    const size_t fdeIdOff = 4 + cieLen + 4;
    fx2.eh[fdeIdOff] ^= 0xff;
    EhFrameInfo e3 = parseEhFrameSections(fx2.eh, kEhAddr, fx2.et, kEtAddr, 8);
    CHECK(e3.fdes.empty());

    // LSDA pointer outside .gcc_except_table -> no call sites, FDE kept.
    Fixture fx3 = makeFixture();
    EhFrameInfo e4 = parseEhFrameSections(fx3.eh, kEhAddr, {}, 0, 8);
    CHECK(e4.ok);
    CHECK(e4.fdes.size() == 1);
    CHECK(e4.fdes[0].callSites.empty());
    CHECK(e4.fdes[0].lsda == kEtAddr + 0x10);  // pointer still decoded

    // Truncated call-site table: shrink the LSDA length byte so entries
    // are cut mid-record — decoder must stop cleanly.
    Fixture fx4 = makeFixture();
    fx4.et[0x13] = 0x05;  // csLen uleb = 5 (< one udata4 entry)
    EhFrameInfo e5 = parseEhFrameSections(fx4.eh, kEhAddr, fx4.et, kEtAddr, 8);
    CHECK(e5.fdes.size() == 1);
    CHECK(e5.fdes[0].callSites.empty());
}

void testEmitAnnotation() {
    Fixture fx = makeFixture();
    EhFrameInfo info = parseEhFrameSections(fx.eh, kEhAddr, fx.et, kEtAddr, 8);
    CHECK(info.ok && info.fdes.size() == 1);

    // One-block function at kFn with a Call whose insnAddr sits inside
    // call-site 1's range.
    Function fn;
    fn.name = "f";
    fn.address = kFn;
    BasicBlock b;
    b.id = 0;
    b.start = kFn;
    b.end = kFn + 0x100;
    Stmt call = Stmt::makeCall(Expr::makeImm(0x9000), {});
    call.insnAddr = kFn + 0x10;  // inside [kFn, kFn+0x20)
    b.stmts = {call};
    b.term.kind = TermKind::Return;
    b.term.insnAddr = kFn + 0xf0;
    fn.blocks.push_back(b);

    ElfFile elf;
    const EhFrameInfo* ehp = info.ok ? &info : nullptr;
    EmitDocument doc = emitFunction(
        fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, rv32Arch(), nullptr, nullptr,
        nullptr, nullptr, ehp);
    CHECK(doc.text.find("may throw -> 0x4080") != std::string::npos);

    // Without ehInfo the same function prints no annotation.
    Function fn2 = fn;
    EmitDocument bare = emitFunction(
        fn2, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, rv32Arch(), nullptr, nullptr,
        nullptr, nullptr, nullptr);
    CHECK(bare.text.find("may throw") == std::string::npos);

    // A call outside every call-site range stays unannotated.
    Function fn3;
    fn3.name = "g";
    fn3.address = kFn;
    BasicBlock b3;
    b3.id = 0;
    b3.start = kFn;
    b3.end = kFn + 0x100;
    Stmt call3 = Stmt::makeCall(Expr::makeImm(0x9000), {});
    call3.insnAddr = kFn + 0x25;  // gap between the two call sites
    b3.stmts = {call3};
    b3.term.kind = TermKind::Return;
    fn3.blocks.push_back(b3);
    EmitDocument doc3 = emitFunction(
        fn3, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, rv32Arch(), nullptr, nullptr,
        nullptr, nullptr, ehp);
    CHECK(doc3.text.find("may throw") == std::string::npos);
}

}  // namespace

int main() {
    testHappyPath();
    testRecordPadding();
    testMalformed();
    testEmitAnnotation();
    if (failures == 0) {
        std::printf("ehframe_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "ehframe_tests: %d check(s) failed\n", failures);
    return 1;
}
