#include "dc/firmware_profiles.hpp"

#include <cctype>
#include <cstdio>

namespace dc {

namespace {

bool equalsIgnoreCaseAscii(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

std::string formatHexAddr(Addr addr) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(addr));
    return std::string(buf);
}

std::string quoteIfNeeded(std::string_view path) {
    const std::string_view effective = path.empty() ? std::string_view("firmware.bin") : path;
    bool needsQuotes = false;
    for (char ch : effective) {
        if (ch == ' ' || ch == '\t') {
            needsQuotes = true;
            break;
        }
    }
    if (!needsQuotes) return std::string(effective);
    std::string out;
    out.reserve(effective.size() + 2);
    out.push_back('"');
    out.append(effective);
    out.push_back('"');
    return out;
}

}  // namespace

const std::vector<FirmwareProfile>& listFirmwareProfiles() {
    static const std::vector<FirmwareProfile> kProfiles = {
        {
            "rv32",
            "RISC-V RV32IMC/RVC",
            ArchId::RV32,
            "little",
            32,
            0x80000000ULL,
            2,
            false,
            "rv32",
            "",
            "Native Tier-1 backend; supports RV32IMC with 2-byte compressed (RVC) alignment.",
        },
        {
            "rv64",
            "RISC-V RV64IMAC/RVC",
            ArchId::RV64,
            "little",
            64,
            0x80000000ULL,
            2,
            false,
            "rv64",
            "",
            "Native Tier-1 backend; pass --image so --arch rv64 is honored.",
        },
        {
            "x64",
            "x86-64 (AMD64)",
            ArchId::X64,
            "little",
            64,
            0x00400000ULL,
            1,
            false,
            "x64",
            "",
            "Native Tier-1 backend; variable-length instructions (1-byte alignment).",
        },
        {
            "aarch64",
            "AArch64 (ARMv8-A)",
            ArchId::AARCH64,
            "little",
            64,
            0x40000000ULL,
            4,
            false,
            "arm64",
            "",
            "Native Tier-1 backend; fixed 4-byte instructions (alias: aarch64).",
        },
        {
            "cortex-m",
            "ARM Cortex-M (ARMv7-M / Thumb-2)",
            ArchId::ARM,
            "little",
            32,
            0x08000000ULL,
            2,
            true,
            "",
            "cortex_m.slaspec",
            "SLEIGH Tier-2 profile: Thumb/ARMv7-M only (2-byte alignment); common STM32 flash base 0x08000000.",
        },
        {
            "arm32",
            "ARM32 (ARMv7-A LE)",
            ArchId::ARM,
            "little",
            32,
            0x00008000ULL,
            4,
            true,
            "",
            "arm32_le.slaspec",
            "SLEIGH Tier-2 profile: 32-bit ARM little-endian (4-byte alignment).",
        },
        {
            "mips32",
            "MIPS32 (BE)",
            ArchId::SLEIGH,
            "big",
            32,
            0x80000000ULL,
            4,
            true,
            "",
            "mips32_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian MIPS32 (common router/embedded kseg0 base).",
        },
        {
            "mips32el",
            "MIPS32EL (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x80000000ULL,
            4,
            true,
            "",
            "mips32_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian MIPS32 (common embedded kseg0 base).",
        },
        {
            "ppc32",
            "PowerPC 32-bit (BE)",
            ArchId::SLEIGH,
            "big",
            32,
            0xFFF00000ULL,
            4,
            true,
            "",
            "ppc32_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian 32-bit PowerPC (common boot ROM base).",
        },
        {
            "xtensa",
            "Xtensa (ESP32/ESP8266 LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x400D0000ULL,
            1,
            true,
            "",
            "xtensa_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian Xtensa (common ESP32 flash IROM base 0x400D0000).",
        },
        {
            "mips64",
            "MIPS64 (BE)",
            ArchId::SLEIGH,
            "big",
            64,
            0xFFFFFFFF80000000ULL,
            4,
            true,
            "",
            "mips64_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian 64-bit MIPS (common XKSEG/CKSEG0 base).",
        },
        {
            "mips64el",
            "MIPS64EL (LE)",
            ArchId::SLEIGH,
            "little",
            64,
            0xFFFFFFFF80000000ULL,
            4,
            true,
            "",
            "mips64_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian 64-bit MIPS (common XKSEG/CKSEG0 base).",
        },
        {
            "ppc64",
            "PowerPC 64-bit (BE)",
            ArchId::SLEIGH,
            "big",
            64,
            0x0000000010000000ULL,
            4,
            true,
            "",
            "ppc64_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian 64-bit PowerPC (ELFv1/ELFv2 typical load base).",
        },
        {
            "ppc64le",
            "PowerPC 64-bit (LE)",
            ArchId::SLEIGH,
            "little",
            64,
            0x0000000010000000ULL,
            4,
            true,
            "",
            "ppc64_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian 64-bit PowerPC (ELFv2 typical load base).",
        },
        {
            "m68k",
            "Motorola 68000 / ColdFire (BE)",
            ArchId::SLEIGH,
            "big",
            32,
            0x00000000ULL,
            2,
            true,
            "",
            "m68k_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian M68k/ColdFire (2-byte alignment, reset vector at 0x0).",
        },
        {
            "avr",
            "AVR 8-bit Harvard (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x00000000ULL,
            2,
            true,
            "",
            "avr_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian AVR Harvard flash (2-byte word alignment, base 0x0).",
        },
        {
            "msp430",
            "TI MSP430 (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x0000C000ULL,
            2,
            true,
            "",
            "msp430_le.slaspec",
            "SLEIGH Tier-2 profile: TI MSP430 16-bit ultra-low-power MCU (2-byte alignment, typical flash base 0xC000).",
        },
        {
            "8051",
            "Intel 8051 / MCS-51 (BE)",
            ArchId::SLEIGH,
            "big",
            32,
            0x00000000ULL,
            1,
            true,
            "",
            "8051_be.slaspec",
            "SLEIGH Tier-2 profile: Intel 8051/MCS-51 MCU (1-byte variable-length alignment, reset vector at 0x0).",
        },
        {
            "sh4",
            "SuperH SH-4 (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x8C000000ULL,
            2,
            true,
            "",
            "sh4_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian SuperH SH-4 (2-byte fixed instruction alignment).",
        },
        {
            "tricore",
            "Infineon TriCore (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x80000000ULL,
            2,
            true,
            "",
            "tricore_le.slaspec",
            "SLEIGH Tier-2 profile: Infineon TriCore automotive ECU (2/4-byte alignment, cached PFLASH base 0x80000000).",
        },
        {
            "loongarch64",
            "LoongArch64 (LE)",
            ArchId::SLEIGH,
            "little",
            64,
            0x000000001C000000ULL,
            4,
            true,
            "",
            "loongarch64_le.slaspec",
            "SLEIGH Tier-2 profile: little-endian 64-bit LoongArch (fixed 4-byte instructions, typical boot base).",
        },
        {
            "sparc64",
            "SPARC64 / SPARCv9 (BE)",
            ArchId::SLEIGH,
            "big",
            64,
            0x0000000000100000ULL,
            4,
            true,
            "",
            "sparc64_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian 64-bit SPARCv9 (fixed 4-byte instructions).",
        },
        {
            "arc",
            "Synopsys ARC 32-bit (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x00000000ULL,
            2,
            true,
            "",
            "arc_le.slaspec",
            "SLEIGH Tier-2 profile: Synopsys ARC 32-bit little-endian (2/4-byte ARCompact encoding).",
        },
        {
            "v850",
            "Renesas V850 (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x00000000ULL,
            2,
            true,
            "",
            "v850_le.slaspec",
            "SLEIGH Tier-2 profile: Renesas V850 automotive MCU (2-byte alignment, reset vector at 0x0).",
        },
        {
            "rx",
            "Renesas RX (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0xFFF80000ULL,
            1,
            true,
            "",
            "rx_le.slaspec",
            "SLEIGH Tier-2 profile: Renesas RX MCU (variable-length 1-byte alignment, typical flash base).",
        },
        {
            "blackfin",
            "Analog Devices Blackfin (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0xFFA00000ULL,
            2,
            true,
            "",
            "blackfin_le.slaspec",
            "SLEIGH Tier-2 profile: Blackfin DSP/MCU (2-byte alignment, L1 instruction SRAM base).",
        },
        {
            "s390x",
            "IBM Z s390x (BE)",
            ArchId::SLEIGH,
            "big",
            64,
            0x0000000001000000ULL,
            2,
            true,
            "",
            "s390x_be.slaspec",
            "SLEIGH Tier-2 profile: big-endian 64-bit IBM Z s390x Linux (2-byte halfword alignment).",
        },
        {
            "6502",
            "MOS 6502 (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x00008000ULL,
            1,
            true,
            "",
            "6502_le.slaspec",
            "SLEIGH Tier-2 profile: MOS 6502 retro/embedded CPU (1-byte alignment, typical ROM base 0x8000).",
        },
        {
            "z80",
            "Zilog Z80 (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x00000000ULL,
            1,
            true,
            "",
            "z80_le.slaspec",
            "SLEIGH Tier-2 profile: Zilog Z80 retro/embedded CPU (1-byte alignment, reset vector at 0x0).",
        },
        {
            "pic32",
            "Microchip PIC32 (LE)",
            ArchId::SLEIGH,
            "little",
            32,
            0x9D000000ULL,
            4,
            true,
            "",
            "pic32_le.slaspec",
            "SLEIGH Tier-2 profile: Microchip PIC32 MIPS-based MCU (4-byte alignment, program flash base).",
        },
    };
    return kProfiles;
}

const FirmwareProfile* findFirmwareProfile(std::string_view name) {
    if (name.empty()) return nullptr;
    for (const auto& p : listFirmwareProfiles()) {
        if (equalsIgnoreCaseAscii(p.name, name)) return &p;
    }
    return nullptr;
}

std::string formatCliHint(const FirmwareProfile& profile,
                          std::string_view path) {
    std::string cmd = "crucible --image --raw ";
    cmd += formatHexAddr(profile.defaultLoadBase);
    if (profile.sleighRequired) {
        cmd += " --sleigh ";
        cmd += profile.sleighSpecHint.empty()
                   ? std::string_view("<spec>.slaspec")
                   : profile.sleighSpecHint;
    } else {
        cmd += " --arch ";
        cmd += profile.cliArchArg.empty() ? profile.name : profile.cliArchArg;
    }
    cmd.push_back(' ');
    cmd += quoteIfNeeded(path);
    return cmd;
}

}  // namespace dc
