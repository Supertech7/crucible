#pragma once

#include "dc/emit.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dc {

// Everything `--save` persists for one ELF so a later `--load` reproduces
// the same pseudo-C without re-deriving it. All maps are keyed by the same
// addresses emitProgram consumes; values are the post-processed forms
// (already sanitized/deduplicated by the DWARF merge in main.cpp).
//
// Serialized:
//   - symbolNames: final name of every function and STT_OBJECT symbol,
//     keyed by address (captures --rename results; applied via
//     ElfFile::renameSymbolAt on load).
//   - externalRenames: (name before rename, final name) pairs for
//     undefined externals, in application order. Externals have no
//     address so symbolNames cannot capture them; applied via
//     ElfFile::renameExternal on load BEFORE symbolNames.
//   - elfFingerprint: optional ElfFile::fingerprint() of the source ELF,
//     recorded at --save time; --load warns (but still applies) when it
//     does not match the loaded image. Absent in older project files.
//   - typeOverrides: the merged --type + DWARF signature overrides.
//   - structOverrides / regNames / frameSlots / sourceLocs / lineMarks:
//     the DWARF-derived emission maps.
//
// NOT serialized (re-derived deterministically from the ELF + built IR on
// every run): scalar object typing (ScalarObjectMap is computed inside
// emitProgram), pre-fold access widths, discovered string literals, and
// the raw DwarfInfo itself.
struct ProjectData {
    std::vector<std::pair<uint32_t, std::string>> symbolNames;
    // Order matters: chained renames (a->b then b->c) must replay in the
    // same sequence they were applied.
    std::vector<std::pair<std::string, std::string>> externalRenames;
    std::optional<uint64_t> elfFingerprint;
    TypeOverrides typeOverrides;
    StructOverrides structOverrides;
    FnRegNames regNames;
    FnFrameSlots frameSlots;
    FnSourceLocs sourceLocs;
    FnLineMarks lineMarks;
};

// Writes a versioned, deterministic (sorted keys/addresses) binary
// serialization. Returns false with `error` set on I/O failure.
bool saveProject(const std::string& path, const ProjectData& project,
                 std::string& error);

// Reads a project file written by saveProject. Returns nullopt with `error`
// set on any malformed/truncated input — every read is bounds-checked.
// Missing sections are treated as empty (forward-compatible); unknown
// section tags, duplicate sections, bad magic/version, and trailing bytes
// are errors.
std::optional<ProjectData> loadProject(const std::string& path,
                                       std::string& error);

}  // namespace dc
