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
