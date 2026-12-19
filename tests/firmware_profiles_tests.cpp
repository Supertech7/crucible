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
    };
    for (const char* name : kExpected) {
        CHECK(dc::findFirmwareProfile(name) != nullptr);
    }
    CHECK(dc::listFirmwareProfiles().size() == 9);
}

void testFieldsAndUniqueness() {
    std::unordered_set<std::string> seen;
    for (const auto& p : dc::listFirmwareProfiles()) {
        CHECK(!p.name.empty());
        CHECK(seen.insert(std::string(p.name)).second);
        CHECK(!p.archLabel.empty());
        CHECK(p.endianness == "little" || p.endianness == "big");
        CHECK(p.pointerBits == 32 || p.pointerBits == 64);
        CHECK(p.defaultLoadBase != 0);
        CHECK(p.alignment == 1 || p.alignment == 2 || p.alignment == 4);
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
