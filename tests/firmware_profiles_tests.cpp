// Unit tests for dc::FirmwareProfile catalog (include/dc/firmware_profiles.hpp).

#include "dc/firmware_profiles.hpp"

#include <cstdio>
#include <string>
#include <unordered_set>

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

void testRequiredProfilesPresent() {
    const char* const kExpected[] = {
        "rv32",     "rv64",   "x64",      "aarch64", "cortex-m",
        "arm32",    "mips32", "mips32el", "ppc32",
        "xtensa",   "mips64", "mips64el", "ppc64",   "ppc64le",
        "m68k",     "avr",    "msp430",   "8051",    "sh4",
        "tricore",  "loongarch64", "sparc64",
        "arc",      "v850",   "rx",       "blackfin", "s390x",
        "6502",     "z80",    "pic32",
        "rl78",     "sh2",    "pic18",    "h8",      "hexagon",
        "alpha",    "hppa",   "ia64",     "sparc32", "vax",
        "sm83",     "65816",  "r5900",    "arm7tdmi",
        "cr16",     "tms320c6x", "68hc11", "6809",   "pic16",
        "cris",     "nios2",  "microblaze", "or1k",  "kvx",
        "pdp11",    "m32r",   "mn10300",  "st10",    "hc12",
        "z8000",    "propeller", "sbf",
    };
    for (const char* name : kExpected) {
        CHECK(dc::findFirmwareProfile(name) != nullptr);
    }
    CHECK(dc::listFirmwareProfiles().size() == 62);
}

void testFieldsAndUniqueness() {
    std::unordered_set<std::string> seen;
    for (const auto& p : dc::listFirmwareProfiles()) {
        CHECK(!p.name.empty());
        CHECK(seen.insert(std::string(p.name)).second);
        CHECK(!p.archLabel.empty());
        CHECK(p.endianness == "little" || p.endianness == "big");
        CHECK(p.pointerBits == 32 || p.pointerBits == 64);
        if (p.name != "m68k" && p.name != "avr" && p.name != "8051" &&
            p.name != "arc" && p.name != "v850" && p.name != "z80" &&
            p.name != "rl78" && p.name != "pic18" && p.name != "h8" &&
            p.name != "hexagon" && p.name != "hppa" && p.name != "vax" &&
            p.name != "cr16" && p.name != "pic16" && p.name != "cris" &&
            p.name != "nios2" && p.name != "microblaze" &&
            p.name != "m32r" && p.name != "mn10300" && p.name != "st10" &&
            p.name != "z8000" && p.name != "propeller" && p.name != "sbf") {
            CHECK(p.defaultLoadBase != 0);
        }
        CHECK(p.alignment == 1 || p.alignment == 2 || p.alignment == 4 ||
              p.alignment == 8 || p.alignment == 16);
        if (p.sleighRequired) {
            CHECK(!p.sleighSpecHint.empty());
        } else {
            CHECK(!p.cliArchArg.empty());
        }
        CHECK(!p.notes.empty());
    }
}

void testCaseInsensitiveLookup() {
    const auto* rv = dc::findFirmwareProfile("RV32");
    CHECK(rv != nullptr);
    CHECK(rv == dc::findFirmwareProfile("rv32"));

    const auto* cm = dc::findFirmwareProfile("Cortex-M");
    CHECK(cm != nullptr);
    CHECK(cm->sleighRequired);
    CHECK(cm->alignment == 2);
    CHECK(cm->notes.find("Thumb") != std::string_view::npos);

    const auto* mips = dc::findFirmwareProfile("MIPS32EL");
    CHECK(mips != nullptr);
    CHECK(mips->endianness == "little");

    CHECK(dc::findFirmwareProfile("") == nullptr);
    CHECK(dc::findFirmwareProfile("unknown-isa") == nullptr);
}

void testCliHintFormatting() {
    const auto* rv32 = dc::findFirmwareProfile("rv32");
    CHECK(rv32 != nullptr);
    CHECK(dc::formatCliHint(*rv32, "fw.bin") ==
          "crucible --image --raw 0x80000000 --arch rv32 fw.bin");

    const auto* a64 = dc::findFirmwareProfile("aarch64");
    CHECK(a64 != nullptr);
    CHECK(dc::formatCliHint(*a64, "boot image.bin") ==
          "crucible --image --raw 0x40000000 --arch arm64 \"boot image.bin\"");

    const auto* mips = dc::findFirmwareProfile("mips32");
    CHECK(mips != nullptr);
    CHECK(dc::formatCliHint(*mips, "") ==
          "crucible --image --raw 0x80000000 --sleigh mips32_be.slaspec firmware.bin");

    const auto* ppc = dc::findFirmwareProfile("ppc32");
    CHECK(ppc != nullptr);
    CHECK(dc::formatCliHint(*ppc, "rom.bin") ==
          "crucible --image --raw 0xfff00000 --sleigh ppc32_be.slaspec rom.bin");

    const auto* xt = dc::findFirmwareProfile("xtensa");
    CHECK(xt != nullptr);
    CHECK(xt->sleighRequired && xt->pointerBits == 32 && xt->alignment == 1);
    CHECK(dc::formatCliHint(*xt, "esp32.bin") ==
          "crucible --image --raw 0x400d0000 --sleigh xtensa_le.slaspec esp32.bin");

    const auto* mips64 = dc::findFirmwareProfile("mips64");
    CHECK(mips64 != nullptr);
    CHECK(mips64->sleighRequired && mips64->pointerBits == 64 && mips64->endianness == "big");
    CHECK(dc::formatCliHint(*mips64, "fw.bin") ==
          "crucible --image --raw 0xffffffff80000000 --sleigh mips64_be.slaspec fw.bin");

    const auto* mips64el = dc::findFirmwareProfile("mips64el");
    CHECK(mips64el != nullptr);
    CHECK(mips64el->sleighRequired && mips64el->pointerBits == 64 && mips64el->endianness == "little");
    CHECK(dc::formatCliHint(*mips64el, "fw.bin") ==
          "crucible --image --raw 0xffffffff80000000 --sleigh mips64_le.slaspec fw.bin");

    const auto* ppc64 = dc::findFirmwareProfile("ppc64");
    CHECK(ppc64 != nullptr);
    CHECK(ppc64->sleighRequired && ppc64->pointerBits == 64 && ppc64->endianness == "big");
    CHECK(dc::formatCliHint(*ppc64, "fw.bin") ==
          "crucible --image --raw 0x10000000 --sleigh ppc64_be.slaspec fw.bin");

    const auto* ppc64le = dc::findFirmwareProfile("ppc64le");
    CHECK(ppc64le != nullptr);
    CHECK(ppc64le->sleighRequired && ppc64le->pointerBits == 64 && ppc64le->endianness == "little");
    CHECK(dc::formatCliHint(*ppc64le, "fw.bin") ==
          "crucible --image --raw 0x10000000 --sleigh ppc64_le.slaspec fw.bin");

    const auto* m68k = dc::findFirmwareProfile("m68k");
    CHECK(m68k != nullptr);
    CHECK(m68k->sleighRequired && m68k->endianness == "big" && m68k->alignment == 2);
    CHECK(dc::formatCliHint(*m68k, "rom.bin") ==
          "crucible --image --raw 0x0 --sleigh m68k_be.slaspec rom.bin");

    const auto* avr = dc::findFirmwareProfile("avr");
    CHECK(avr != nullptr);
    CHECK(avr->sleighRequired && avr->endianness == "little" && avr->alignment == 2);
    CHECK(dc::formatCliHint(*avr, "flash.bin") ==
          "crucible --image --raw 0x0 --sleigh avr_le.slaspec flash.bin");

    const auto* msp = dc::findFirmwareProfile("msp430");
    CHECK(msp != nullptr);
    CHECK(msp->sleighRequired && msp->endianness == "little" && msp->alignment == 2);
    CHECK(dc::formatCliHint(*msp, "mcu.bin") ==
          "crucible --image --raw 0xc000 --sleigh msp430_le.slaspec mcu.bin");

    const auto* i8051 = dc::findFirmwareProfile("8051");
    CHECK(i8051 != nullptr);
    CHECK(i8051->sleighRequired && i8051->endianness == "big" && i8051->alignment == 1);
    CHECK(dc::formatCliHint(*i8051, "rom.bin") ==
          "crucible --image --raw 0x0 --sleigh 8051_be.slaspec rom.bin");

    const auto* sh4 = dc::findFirmwareProfile("sh4");
    CHECK(sh4 != nullptr);
    CHECK(sh4->sleighRequired && sh4->endianness == "little" && sh4->alignment == 2);
    CHECK(dc::formatCliHint(*sh4, "fw.bin") ==
          "crucible --image --raw 0x8c000000 --sleigh sh4_le.slaspec fw.bin");

    const auto* tc = dc::findFirmwareProfile("tricore");
    CHECK(tc != nullptr);
    CHECK(tc->sleighRequired && tc->endianness == "little" && tc->alignment == 2);
    CHECK(dc::formatCliHint(*tc, "ecu.bin") ==
          "crucible --image --raw 0x80000000 --sleigh tricore_le.slaspec ecu.bin");

    const auto* la64 = dc::findFirmwareProfile("loongarch64");
    CHECK(la64 != nullptr);
    CHECK(la64->sleighRequired && la64->pointerBits == 64 && la64->endianness == "little");
    CHECK(dc::formatCliHint(*la64, "fw.bin") ==
          "crucible --image --raw 0x1c000000 --sleigh loongarch64_le.slaspec fw.bin");

    const auto* sp64 = dc::findFirmwareProfile("sparc64");
    CHECK(sp64 != nullptr);
    CHECK(sp64->sleighRequired && sp64->pointerBits == 64 && sp64->endianness == "big");
    CHECK(dc::formatCliHint(*sp64, "fw.bin") ==
          "crucible --image --raw 0x100000 --sleigh sparc64_be.slaspec fw.bin");

    const auto* arc = dc::findFirmwareProfile("arc");
    CHECK(arc != nullptr);
    CHECK(arc->sleighRequired && arc->endianness == "little" && arc->alignment == 2);
    CHECK(dc::formatCliHint(*arc, "fw.bin") ==
          "crucible --image --raw 0x0 --sleigh arc_le.slaspec fw.bin");

    const auto* v850 = dc::findFirmwareProfile("v850");
    CHECK(v850 != nullptr);
    CHECK(v850->sleighRequired && v850->endianness == "little" && v850->alignment == 2);
    CHECK(dc::formatCliHint(*v850, "ecu.bin") ==
          "crucible --image --raw 0x0 --sleigh v850_le.slaspec ecu.bin");

    const auto* rx = dc::findFirmwareProfile("rx");
    CHECK(rx != nullptr);
    CHECK(rx->sleighRequired && rx->endianness == "little" && rx->alignment == 1);
    CHECK(dc::formatCliHint(*rx, "mcu.bin") ==
          "crucible --image --raw 0xfff80000 --sleigh rx_le.slaspec mcu.bin");

    const auto* bf = dc::findFirmwareProfile("blackfin");
    CHECK(bf != nullptr);
    CHECK(bf->sleighRequired && bf->endianness == "little" && bf->alignment == 2);
    CHECK(dc::formatCliHint(*bf, "dsp.bin") ==
          "crucible --image --raw 0xffa00000 --sleigh blackfin_le.slaspec dsp.bin");

    const auto* s390x = dc::findFirmwareProfile("s390x");
    CHECK(s390x != nullptr);
    CHECK(s390x->sleighRequired && s390x->pointerBits == 64 && s390x->endianness == "big");
    CHECK(dc::formatCliHint(*s390x, "fw.bin") ==
          "crucible --image --raw 0x1000000 --sleigh s390x_be.slaspec fw.bin");

    const auto* m6502 = dc::findFirmwareProfile("6502");
    CHECK(m6502 != nullptr);
    CHECK(m6502->sleighRequired && m6502->endianness == "little" && m6502->alignment == 1);
    CHECK(dc::formatCliHint(*m6502, "rom.bin") ==
          "crucible --image --raw 0x8000 --sleigh 6502_le.slaspec rom.bin");

    const auto* z80 = dc::findFirmwareProfile("z80");
    CHECK(z80 != nullptr);
    CHECK(z80->sleighRequired && z80->endianness == "little" && z80->alignment == 1);
    CHECK(dc::formatCliHint(*z80, "rom.bin") ==
          "crucible --image --raw 0x0 --sleigh z80_le.slaspec rom.bin");

    const auto* pic32 = dc::findFirmwareProfile("pic32");
    CHECK(pic32 != nullptr);
    CHECK(pic32->sleighRequired && pic32->endianness == "little" && pic32->alignment == 4);
    CHECK(dc::formatCliHint(*pic32, "fw.bin") ==
          "crucible --image --raw 0x9d000000 --sleigh pic32_le.slaspec fw.bin");

    const struct {
        const char* name;
        const char* expectedHint;
    } kWave5[] = {
        {"rl78", "crucible --image --raw 0x0 --sleigh rl78_le.slaspec fw.bin"},
        {"sh2", "crucible --image --raw 0x6000000 --sleigh sh2_be.slaspec fw.bin"},
        {"pic18", "crucible --image --raw 0x0 --sleigh pic18_le.slaspec fw.bin"},
        {"h8", "crucible --image --raw 0x0 --sleigh h8_be.slaspec fw.bin"},
        {"hexagon", "crucible --image --raw 0x0 --sleigh hexagon_le.slaspec fw.bin"},
        {"alpha", "crucible --image --raw 0x120000000 --sleigh alpha_le.slaspec fw.bin"},
        {"hppa", "crucible --image --raw 0x0 --sleigh hppa_be.slaspec fw.bin"},
        {"ia64", "crucible --image --raw 0x4000000000000000 --sleigh ia64_le.slaspec fw.bin"},
        {"sparc32", "crucible --image --raw 0x10000 --sleigh sparc32_be.slaspec fw.bin"},
        {"vax", "crucible --image --raw 0x0 --sleigh vax_le.slaspec fw.bin"},
        {"sm83", "crucible --image --raw 0x100 --sleigh sm83_le.slaspec fw.bin"},
        {"65816", "crucible --image --raw 0x8000 --sleigh 65816_le.slaspec fw.bin"},
        {"r5900", "crucible --image --raw 0x100000 --sleigh r5900_le.slaspec fw.bin"},
        {"arm7tdmi", "crucible --image --raw 0x8000000 --sleigh arm7tdmi_le.slaspec fw.bin"},
        {"cr16", "crucible --image --raw 0x0 --sleigh cr16_le.slaspec fw.bin"},
        {"tms320c6x", "crucible --image --raw 0x800000 --sleigh tms320c6x_le.slaspec fw.bin"},
        {"68hc11", "crucible --image --raw 0xe000 --sleigh 68hc11_be.slaspec fw.bin"},
        {"6809", "crucible --image --raw 0xc000 --sleigh 6809_be.slaspec fw.bin"},
        {"pic16", "crucible --image --raw 0x0 --sleigh pic16_le.slaspec fw.bin"},
        {"cris", "crucible --image --raw 0x0 --sleigh cris_le.slaspec fw.bin"},
        {"nios2", "crucible --image --raw 0x0 --sleigh nios2_le.slaspec fw.bin"},
        {"microblaze", "crucible --image --raw 0x0 --sleigh microblaze_be.slaspec fw.bin"},
        {"or1k", "crucible --image --raw 0x100 --sleigh or1k_be.slaspec fw.bin"},
        {"kvx", "crucible --image --raw 0x10000 --sleigh kvx_le.slaspec fw.bin"},
        {"pdp11", "crucible --image --raw 0x1000 --sleigh pdp11_le.slaspec fw.bin"},
        {"m32r", "crucible --image --raw 0x0 --sleigh m32r_be.slaspec fw.bin"},
        {"mn10300", "crucible --image --raw 0x0 --sleigh mn10300_le.slaspec fw.bin"},
        {"st10", "crucible --image --raw 0x0 --sleigh st10_le.slaspec fw.bin"},
        {"hc12", "crucible --image --raw 0x8000 --sleigh hc12_be.slaspec fw.bin"},
        {"z8000", "crucible --image --raw 0x0 --sleigh z8000_be.slaspec fw.bin"},
        {"propeller", "crucible --image --raw 0x0 --sleigh propeller_le.slaspec fw.bin"},
        {"sbf", "crucible --image --raw 0x0 --sleigh sbf_le.slaspec fw.bin"},
    };
    for (const auto& entry : kWave5) {
        const auto* p = dc::findFirmwareProfile(entry.name);
        CHECK(p != nullptr);
        if (p) {
            CHECK(p->sleighRequired);
            CHECK(dc::formatCliHint(*p, "fw.bin") == entry.expectedHint);
        }
    }
}

}  // namespace

int main() {
    testRequiredProfilesPresent();
    testFieldsAndUniqueness();
    testCaseInsensitiveLookup();
    testCliHintFormatting();
    if (failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    return 0;
}
