#pragma once

// Out-of-the-box embedded firmware ISA profile catalog.
//
// Provides canonical metadata (endianness, pointer width, default raw load
// base hint, instruction alignment, native vs. SLEIGH backend status, and
// CLI invocation hints) for common embedded and bare-metal targets.

#include "dc/arch.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace dc {

struct FirmwareProfile {
    std::string_view name;           // canonical profile key, e.g. "rv32"
    std::string_view archLabel;      // human-readable ISA label
    ArchId archId = ArchId::RV32;    // matching dc::ArchId enum value
    std::string_view endianness;     // "little" or "big"
    uint8_t pointerBits = 32;        // 32 or 64
    Addr defaultLoadBase = 0;        // typical raw firmware flash/load address
    uint8_t alignment = 4;           // minimum instruction alignment in bytes
    bool sleighRequired = false;     // true when decoded via --sleigh spec
    std::string_view cliArchArg;     // --arch value for native backends
    std::string_view sleighSpecHint; // placeholder .slaspec name when SLEIGH-backed
    std::string_view notes;          // target-specific usage notes
};

// Returns the static catalog of supported embedded firmware ISA profiles.
const std::vector<FirmwareProfile>& listFirmwareProfiles();

// Case-insensitive lookup by canonical profile name. Returns nullptr when
// no profile matches.
const FirmwareProfile* findFirmwareProfile(std::string_view name);

// Formats a copy-pasteable Crucible CLI invocation hint for loading a raw
// firmware blob with the given profile. Empty paths default to
// "firmware.bin"; paths containing spaces are double-quoted.
std::string formatCliHint(const FirmwareProfile& profile,
                          std::string_view path = "firmware.bin");

}  // namespace dc
