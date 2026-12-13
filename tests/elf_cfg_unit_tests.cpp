// ELF relocation-application and CFG/function-discovery unit tests.
//
// Part 1 builds a minimal ELF32/EM_RISCV/ET_EXEC image in a temp file —
// .text + .data + .rela.dyn + .dynsym + .dynstr — and checks that
// ElfFile::load applies each relocation class correctly: R_RISCV_64
// (S+A, 8 bytes), R_RISCV_32 (S+A with an undefined-symbol extern),
// R_RISCV_RELATIVE (B+A, no extern), JUMP_SLOT (S, function extern),
// R_RISCV_32_PCREL (S+A-P, extern recorded but no slot), and that
// COPY/TLS relocations are skipped without creating externs.
//
// Part 2 exercises discoverFunctions()/buildFunction() over hand-built
// BinaryImage+ImageProgramView RV32 code (no ELF fixture): absolute and
// PIC offset jump tables must keep case bodies inside one discovered
// function, and a call target landing mid-instruction must not become a
// function boundary (the claimedContains guard in src/cfg.cpp).
//
// Self-contained executable (dc_elf_cfg_unit_tests), mirroring
// dc_ir_fold_tests.

#include "dc/cfg.hpp"
#include "dc/elf.hpp"
#include "dc/image.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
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

// ---------------------------------------------------------------------------
// Part 1: ELF32 relocation application.
// ---------------------------------------------------------------------------

void put16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    v[off] = static_cast<uint8_t>(x);
    v[off + 1] = static_cast<uint8_t>(x >> 8);
}
void put32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    for (int i = 0; i < 4; ++i)
        v[off + i] = static_cast<uint8_t>(x >> (8 * i));
}
void put64(std::vector<uint8_t>& v, size_t off, uint64_t x) {
    for (int i = 0; i < 8; ++i)
        v[off + i] = static_cast<uint8_t>(x >> (8 * i));
}

constexpr uint32_t SHT_PROGBITS = 1;
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_STRTAB = 3;
constexpr uint32_t SHT_RELA = 4;
constexpr uint32_t SHT_DYNSYM = 11;
constexpr uint32_t SHF_WRITE = 0x1;
constexpr uint32_t SHF_ALLOC = 0x2;
constexpr uint32_t SHF_EXECINSTR = 0x4;

// Builds the relocation-test ELF32 (ET_EXEC) described in the header
// comment and writes it to `path`.
void writeRelocElf(const std::string& path) {
    // ---- payloads ----
    std::vector<uint8_t> text = {0x67, 0x80, 0x00, 0x00};  // jalr x0,0(ra)
    std::vector<uint8_t> data(0x2c, 0);                    // .data slots

    // .rela.dyn: 9 RELA entries (r_offset, r_info=sym<<8|type, r_addend).
    struct Rela { uint32_t off, info; int64_t add; };
    const std::vector<Rela> relas = {
        {0x2000, (2u << 8) | 2, 8},        // R_RISCV_64   data_obj + 8
        {0x2008, (0u << 8) | 3, 0x1234},   // R_RISCV_RELATIVE
        {0x200c, (4u << 8) | 1, 16},       // R_RISCV_32   ext_data + 16
        {0x2010, (3u << 8) | 5, 0},        // R_RISCV_JUMP_SLOT ext_fn
        {0x2014, (2u << 8) | 57, 4},       // R_RISCV_32_PCREL data_obj + 4
        {0x2018, (3u << 8) | 4, 0},        // R_RISCV_COPY  (skipped)
        {0x201c, (3u << 8) | 1028, 0},     // R_RISCV_TLS_DTPMOD32 (skipped)
        {0x2020, (4u << 8) | 2, 0x20},     // R_RISCV_64   ext_data + 0x20
        {0x2028, (3u << 8) | 57, 8},       // R_RISCV_32_PCREL ext_fn + 8
    };
    std::vector<uint8_t> rela(relas.size() * 16, 0);
    for (size_t i = 0; i < relas.size(); ++i) {
        const size_t o = i * 16;
        put32(rela, o, relas[i].off);
        put32(rela, o + 4, relas[i].info);
        put64(rela, o + 8, static_cast<uint64_t>(relas[i].add));
    }

    // .dynsym: null + func + data_obj + ext_fn + ext_data (16B each).
    // name offsets into .dynstr "\0func\0data_obj\0ext_fn\0ext_data\0".
    std::vector<uint8_t> dynsym(5 * 16, 0);
    const auto sym = [&](size_t idx, uint32_t name, uint32_t value,
                         uint32_t size, uint8_t info, uint16_t shndx) {
        const size_t o = idx * 16;
        put32(dynsym, o, name);
        put32(dynsym, o + 4, value);
        put32(dynsym, o + 8, size);
        dynsym[o + 12] = info;
        dynsym[o + 13] = 0;
        put16(dynsym, o + 14, shndx);
    };
    sym(1, 1, 0x1000, 4, 0x12, 1);   // func:      GLOBAL|FUNC, .text
    sym(2, 6, 0x2000, 4, 0x11, 2);   // data_obj:  GLOBAL|OBJ,  .data
    sym(3, 15, 0, 0, 0x12, 0);      // ext_fn:    GLOBAL|FUNC, undef
    sym(4, 22, 0, 0, 0x11, 0);      // ext_data:  GLOBAL|OBJ,  undef
    const std::vector<uint8_t> dynstr = {
        0, 'f', 'u', 'n', 'c', 0, 'd', 'a', 't', 'a', '_', 'o', 'b', 'j',
        0, 'e', 'x', 't', '_', 'f', 'n', 0, 'e', 'x', 't', '_', 'd', 'a',
        't', 'a', 0};

    // .shstrtab name offsets.
    const std::vector<uint8_t> shstr = {
        0, '.', 't', 'e', 'x', 't', 0, '.', 'd', 'a', 't', 'a', 0,
        '.', 'r', 'e', 'l', 'a', '.', 'd', 'y', 'n', 0, '.', 'd', 'y',
        'n', 's', 'y', 'm', 0, '.', 'd', 'y', 'n', 's', 't', 'r', 0,
        '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0};
    // offsets: .text=1 .data=7 .rela.dyn=13 .dynsym=23 .dynstr=31 .shstrtab=39

    // ---- assemble ----
    struct Sec {
        uint32_t nameOff, type, flags, addr, link, info, entsize;
        const std::vector<uint8_t>* data;
    };
    const std::vector<Sec> secs = {
        {1,  SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0x1000, 0, 0, 0, &text},
        {7,  SHT_PROGBITS, SHF_ALLOC | SHF_WRITE,     0x2000, 0, 0, 0, &data},
        {13, SHT_RELA,    0,                          0,     4, 2, 16, &rela},
        {23, SHT_DYNSYM,  0,                          0,     5, 1, 16, &dynsym},
        {31, SHT_STRTAB,  0,                          0,     0, 0, 0, &dynstr},
    };

    std::vector<uint8_t> img(52, 0);
    img[0] = 0x7f; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = 1; img[5] = 1; img[6] = 1;
    put16(img, 16, 2);      // ET_EXEC
    put16(img, 18, 243);    // EM_RISCV
    put32(img, 20, 1);
    put32(img, 24, 0x1000); // e_entry

    std::vector<uint32_t> off(secs.size());
    for (size_t i = 0; i < secs.size(); ++i) {
        while (img.size() % 4) img.push_back(0);
        off[i] = static_cast<uint32_t>(img.size());
        img.insert(img.end(), secs[i].data->begin(), secs[i].data->end());
    }
    while (img.size() % 4) img.push_back(0);
    const uint32_t shstrOff = static_cast<uint32_t>(img.size());
    img.insert(img.end(), shstr.begin(), shstr.end());
    while (img.size() % 4) img.push_back(0);
    const uint32_t shoff = static_cast<uint32_t>(img.size());
    const uint16_t shnum = static_cast<uint16_t>(secs.size() + 2);  // +shstrtab
    put32(img, 32, shoff);
    put16(img, 40, 52);
    put16(img, 42, 32);
    put16(img, 44, 0);
    put16(img, 46, 40);
    put16(img, 48, shnum);
    put16(img, 50, static_cast<uint16_t>(shnum - 1));  // .shstrtab last

    img.resize(shoff + static_cast<size_t>(shnum) * 40, 0);
    for (size_t i = 0; i < secs.size(); ++i) {
        const size_t b = shoff + (i + 1) * 40;
        put32(img, b + 0, secs[i].nameOff);
        put32(img, b + 4, secs[i].type);
        put32(img, b + 8, secs[i].flags);
        put32(img, b + 12, secs[i].addr);
        put32(img, b + 16, off[i]);
        put32(img, b + 20, static_cast<uint32_t>(secs[i].data->size()));
        put32(img, b + 24, secs[i].link);
        put32(img, b + 28, secs[i].info);
        put32(img, b + 32, 4);
        put32(img, b + 36, secs[i].entsize);
    }
    const size_t b = shoff + (secs.size() + 1) * 40;
    put32(img, b + 0, 39);  // ".shstrtab"
    put32(img, b + 4, SHT_STRTAB);
    put32(img, b + 16, shstrOff);
    put32(img, b + 20, static_cast<uint32_t>(shstr.size()));

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(img.data()),
              static_cast<std::streamsize>(img.size()));
}

void testElfRelocations() {
    const char* path = "dc_test_elfcfg_reloc.elf";
    writeRelocElf(path);
    auto res = ElfFile::load(path);
    std::remove(path);
    if (!res) {
        std::fprintf(stderr, "  ElfFile::load failed: %s\n", res.error.c_str());
    }
    CHECK(res.ok);
    if (!res) return;
    ElfFile& elf = res.value;

    // Defined symbols still load: func in .text, data_obj in .data.
    CHECK(elf.functionAt(0x1000) != nullptr);
    CHECK(elf.functionAt(0x1000)->name == "func");
    CHECK(elf.objectAt(0x2000) != nullptr);
    CHECK(elf.objectAt(0x2000)->name == "data_obj");

    // R_RISCV_64: word64 = S + A = 0x2000 + 8.
    CHECK(elf.readU32(0x2000) == 0x2008);
    CHECK(elf.readU32(0x2004) == 0);

    // R_RISCV_RELATIVE: word32 = B + A = 0 + 0x1234; no extern recorded.
    CHECK(elf.readU32(0x2008) == 0x1234);
    CHECK(elf.externAt(0x2008) == nullptr);

    // R_RISCV_32 against undefined ext_data: S=0, writes A=16 and records
    // the extern slot with its addend.
    CHECK(elf.readU32(0x200c) == 16);
    {
        int32_t addend = -1;
        const ElfExternal* e = elf.externAt(0x200c, &addend);
        CHECK(e != nullptr);
        if (e) {
            CHECK(e->name == "ext_data");
            CHECK(!e->function);
        }
        CHECK(addend == 16);
    }

    // R_RISCV_JUMP_SLOT against undefined ext_fn: writes S=0 and records a
    // *function* extern with addend 0.
    CHECK(elf.readU32(0x2010) == 0);
    {
        int32_t addend = -1;
        const ElfExternal* e = elf.externAt(0x2010, &addend);
        CHECK(e != nullptr);
        if (e) {
            CHECK(e->name == "ext_fn");
            CHECK(e->function);
        }
        CHECK(addend == 0);
    }

    // R_RISCV_32_PCREL on defined data_obj: S + A - P = 0x2000 + 4 - 0x2014.
    CHECK(elf.readU32(0x2014) == 0xfffffff0u);
    CHECK(elf.externAt(0x2014) == nullptr);

    // COPY and TLS relocations are skipped: bytes stay zero and neither
    // creates an extern slot.
    CHECK(elf.readU32(0x2018) == 0);
    CHECK(elf.readU32(0x201c) == 0);
    CHECK(elf.externAt(0x2018) == nullptr);
    CHECK(elf.externAt(0x201c) == nullptr);

    // Second R_RISCV_64 on ext_data: S=0, writes A=0x20 (8 bytes, high
    // word zero), slot addend kept.
    CHECK(elf.readU32(0x2020) == 0x20);
    CHECK(elf.readU32(0x2024) == 0);
    {
        int32_t addend = -1;
        const ElfExternal* e = elf.externAt(0x2020, &addend);
        CHECK(e != nullptr);
        if (e) CHECK(e->name == "ext_data");
        CHECK(addend == 0x20);
    }

    // 32_PCREL against the undefined ext_fn: the extern is recorded (it
    // already exists) but NO slot is registered — S+A-P is not an absolute
    // address, so externAt must not resolve it. S+A-P = 0 + 8 - 0x2028.
    CHECK(elf.readU32(0x2028) == 0xffffdfe0u);
    CHECK(elf.externAt(0x2028) == nullptr);

    // Exactly two externs, in first-use order: ext_data (object) then
    // ext_fn (function, promoted by JUMP_SLOT).
    CHECK(elf.externals().size() == 2);
    if (elf.externals().size() == 2) {
        CHECK(elf.externals()[0].name == "ext_data");
        CHECK(!elf.externals()[0].function);
        CHECK(elf.externals()[1].name == "ext_fn");
        CHECK(elf.externals()[1].function);
    }
}

// ---------------------------------------------------------------------------
// Part 2: CFG discovery over hand-built RV32 images.
// ---------------------------------------------------------------------------

// Minimal two-region image: RX .text at `textAddr` plus an R-only .rodata
// at `roAddr` carrying `ro` bytes. entry() == textAddr.
BinaryImage makeViewImage(Addr textAddr, const std::vector<uint8_t>& text,
                          Addr roAddr, const std::vector<uint8_t>& ro) {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(textAddr);
    img.entryPoints.push_back(textAddr);
    {
        ImageSegment seg;
        seg.vaddr = textAddr;
        seg.memsz = text.size();
        seg.filesz = text.size();
        seg.perms = Perm::Read | Perm::Exec;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(text.data(), text.size()));
        ImageSection sec;
        sec.name = ".text";
        sec.addr = textAddr;
        sec.size = text.size();
        sec.perms = Perm::Read | Perm::Exec;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    }
    if (!ro.empty()) {
        ImageSegment seg;
        seg.vaddr = roAddr;
        seg.memsz = ro.size();
        seg.filesz = ro.size();
        seg.perms = Perm::Read;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(ro.data(), ro.size()));
        ImageSection sec;
        sec.name = ".rodata";
        sec.addr = roAddr;
        sec.size = ro.size();
        sec.perms = Perm::Read;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    }
    return img;
}

void emit32(std::vector<uint8_t>& code, uint32_t w) {
    for (int i = 0; i < 4; ++i) code.push_back(static_cast<uint8_t>(w >> (8 * i)));
}

// Encodings used below (RV32I):
//   LUI   t0, 0x8000      -> t0 = 0x00008000 (absolute jump-table base)
//   SLLI  a0, a0, 2       -> idx * 4
//   ADD   t0, t0, a0      -> table + idx*4
//   LW    t1, 0(t0)       -> absolute target
//   JALR  x0, 0(t1)       -> jr t1  (IndirectJump)
//   ADDI  a0, a0, N / ret -> case bodies
constexpr uint32_t kLuiT0_8000   = 0x000082b7;  // lui t0, 0x8
constexpr uint32_t kSlliA0_2     = 0x00251513;  // slli a0, a0, 2
constexpr uint32_t kAddT0T0A0    = 0x00a282b3;  // add t0, t0, a0
constexpr uint32_t kLwT1_0T0     = 0x0002a303;  // lw t1, 0(t0)
constexpr uint32_t kJalrX0T1     = 0x00030067;  // jalr x0, 0(t1)
constexpr uint32_t kLuiT2_1000   = 0x000013b7;  // lui t2, 0x1
constexpr uint32_t kAddT1T1T2    = 0x00730333;  // add t1, t1, t2
constexpr uint32_t kAddiA0_1     = 0x00150513;  // addi a0, a0, 1
constexpr uint32_t kAddiA0_2     = 0x00250513;  // addi a0, a0, 2
constexpr uint32_t kRet          = 0x00008067;  // jalr x0, 0(ra)
constexpr uint32_t kAddA0A1A2    = 0x00c58533;  // add a0, a1, a2
constexpr uint32_t kJalRaM2      = 0xfffff0ef;  // jal ra, -2

// Absolute jump table: entries are absolute code addresses. With working
// jumpTableBase detection the two case bodies are claimed under the entry
// function, so discovery yields exactly one symbol.
void testDiscoveryAbsoluteJumpTable() {
    std::vector<uint8_t> text;
    emit32(text, kLuiT0_8000);   // 0x1000
    emit32(text, kSlliA0_2);     // 0x1004
    emit32(text, kAddT0T0A0);    // 0x1008
    emit32(text, kLwT1_0T0);     // 0x100c
    emit32(text, kJalrX0T1);     // 0x1010  indirect jump
    emit32(text, kAddiA0_1);     // 0x1014  case 0
    emit32(text, kRet);          // 0x1018
    emit32(text, kAddiA0_2);     // 0x101c  case 1
    emit32(text, kRet);          // 0x1020
    // .rodata @ 0x8000: two absolute targets.
    std::vector<uint8_t> ro(8, 0);
    put32(ro, 0, 0x1014);
    put32(ro, 4, 0x101c);

    BinaryImage img = makeViewImage(0x1000, text, 0x8000, ro);
    ImageProgramView view(img);

    auto disc = discoverFunctions(view);
    CHECK(disc.ok);
    if (!disc) {
        std::fprintf(stderr, "  discoverFunctions failed: %s\n",
                     disc.error.c_str());
        return;
    }
    // Both case bodies belong to the entry function: a single discovery.
    CHECK(disc.value.size() == 1);
    if (!disc.value.empty()) {
        CHECK(disc.value[0].value == 0x1000);
        CHECK(disc.value[0].name == "sub_1000");
        CHECK(disc.value[0].size == text.size());
    }

    // buildFunction over the same extent must mark the indirect jump.
    ElfSymbol sym;
    sym.name = "jt";
    sym.value = 0x1000;
    sym.size = text.size();
    sym.info = 0x12;
    auto fn = buildFunction(view, sym);
    CHECK(fn.ok);
    if (fn) {
        CHECK(fn->hasIndirectJump);
        CHECK(fn->blocks.size() == 3);  // dispatch + two case bodies
    }
}

// PIC/PIE offset jump table: target = anchor + load(tableBase + idx*4),
// entries are offsets from `anchor` (0x1000 here: entries 0x14 / 0x1c).
void testDiscoveryOffsetJumpTable() {
    std::vector<uint8_t> text;
    emit32(text, kLuiT0_8000);   // 0x1000  table base
    emit32(text, kSlliA0_2);     // 0x1004
    emit32(text, kAddT0T0A0);    // 0x1008
    emit32(text, kLwT1_0T0);     // 0x100c  t1 = offset
    emit32(text, kLuiT2_1000);   // 0x1010  t2 = anchor 0x1000
    emit32(text, kAddT1T1T2);    // 0x1014  t1 = anchor + offset
    emit32(text, kJalrX0T1);     // 0x1018  indirect jump
    emit32(text, kAddiA0_1);     // 0x101c  case 0
    emit32(text, kRet);          // 0x1020
    emit32(text, kAddiA0_2);     // 0x1024  case 1
    emit32(text, kRet);          // 0x1028
    std::vector<uint8_t> ro(8, 0);
    put32(ro, 0, 0x1c);   // 0x101c - 0x1000 (case 0)
    put32(ro, 4, 0x24);   // 0x1024 - 0x1000 (case 1)

    BinaryImage img = makeViewImage(0x1000, text, 0x8000, ro);
    ImageProgramView view(img);

    auto disc = discoverFunctions(view);
    CHECK(disc.ok);
    if (!disc) return;
    if (disc.value.size() != 1) {
        for (const auto& s : disc.value) {
            std::fprintf(stderr, "  discovered sub_%llx size=%llu\n",
                         static_cast<unsigned long long>(s.value),
                         static_cast<unsigned long long>(s.size));
        }
    }
    CHECK(disc.value.size() == 1);
    if (!disc.value.empty()) {
        CHECK(disc.value[0].value == 0x1000);
        CHECK(disc.value[0].size == text.size());
    }
}

// A direct call whose target lands in the MIDDLE of a claimed instruction
// is not a function boundary: addStart's claimedContains guard must drop
// it, so discovery finds only the entry function and no sub_2002.
void testDiscoveryMidInsnCallTarget() {
    std::vector<uint8_t> text;
    emit32(text, kAddA0A1A2);  // 0x2000  4-byte insn covering 0x2002
    emit32(text, kJalRaM2);    // 0x2004  jal ra, 0x2002 (mid-insn!)
    emit32(text, kRet);        // 0x2008

    BinaryImage img = makeViewImage(0x2000, text, 0, {});
    ImageProgramView view(img);

    auto disc = discoverFunctions(view);
    CHECK(disc.ok);
    if (!disc) {
        std::fprintf(stderr, "  discoverFunctions failed: %s\n",
                     disc.error.c_str());
        return;
    }
    CHECK(disc.value.size() == 1);
    if (!disc.value.empty()) {
        CHECK(disc.value[0].value == 0x2000);
        CHECK(disc.value[0].name == "sub_2000");
        CHECK(disc.value[0].size == text.size());
    }
    for (const auto& s : disc.value) {
        CHECK(s.value != 0x2002);
    }
}

}  // namespace

int main() {
    testElfRelocations();
    testDiscoveryAbsoluteJumpTable();
    testDiscoveryOffsetJumpTable();
    testDiscoveryMidInsnCallTarget();

    if (failures == 0) {
        std::puts("dc_elf_cfg_unit_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_elf_cfg_unit_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
