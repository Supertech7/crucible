#pragma once

// GNU ar / COFF static archive (.a / .lib) parser (BUILD_PLAN Phase 1,
// "Core Binary Loaders" — Archives).
//
// Both .a (GNU ar) and MSVC .lib use the same container: a magic line
// followed by a sequence of 60-byte member headers
//   name[16] mtime[12] uid[6] gid[6] mode[8] size[10] fmag[2]="`\n"
// with member data padded to an even boundary.
//
// Coverage:
//   - "!<arch>\n" (SysV/GNU) and "!<thin>\n" (thin) magics.
//   - SysV long names via the "//" string-table member and "/<offset>"
//     name references.
//   - BSD-style "#1/<len>" extended names (name bytes embedded at the
//     start of member data; the header size field includes them).
//   - Symbol-table members ("/", "/SYM64/", "__.SYMDEF",
//     "__.SYMDEF SORTED") and the "//" name-table member are surfaced in
//     members() with flags so callers can skip or index them; their
//     bytes remain readable via memberBytes().
//   - Thin archives: member headers carry the member's size but the data
//     is NOT stored — each member's name is a filesystem path resolved
//     relative to the archive's directory (absolute paths used as-is).
//     memberBytes()/memberPath() perform that resolution lazily.
//
// Members of real archives are relocatable objects (ELF ET_REL, COFF
// .obj, Mach-O .o) which BinaryImage cannot represent, so this class is
// deliberately a container API — there is no BinaryImage produced.
// BinaryImage::load() recognizes the archive magics and fails with a
// pointer here.
//
// Robustness: every offset/size is bounds-checked; malformed headers
// (bad magic, truncated header, bad fmag, non-decimal/overflowing size
// field, member data overrunning the file) fail the parse with a
// Result error — never a crash or over-read.

#include "dc/result.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dc {

// One archive member as exposed by ArchiveFile::members(). `offset` and
// `size` always describe the member PAYLOAD: for BSD "#1/<len>" names
// the embedded name bytes are excluded (offset points past them).
struct ArchiveMemberInfo {
    std::string name;           // resolved member name ("" if unresolvable)
    uint64_t size = 0;          // payload byte count
    uint64_t offset = 0;        // payload offset within the archive file
    uint64_t headerOffset = 0;  // offset of the member's 60-byte header
    bool symbolTable = false;   // "/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"
    bool nameTable = false;     // "//" long-name string table member
    bool thin = false;          // thin archive: payload is a file path ref
};

class ArchiveFile {
public:
    // Loads and parses an archive from disk. Fails on I/O errors and on
    // any malformed structure (see header comment).
    static Result<ArchiveFile> load(const std::string& path);

    // Parses archive bytes already in memory. `sourcePath` (optional) is
    // the archive's filesystem location used to resolve thin-archive
    // member paths; pass {} for pure in-memory use (thin memberBytes()
    // then resolves names relative to the current directory).
    static Result<ArchiveFile> parse(std::vector<uint8_t> bytes,
                                     std::string sourcePath = {});

    // "!<thin>\n" archives reference member data by path instead of
    // embedding it.
    bool isThin() const { return thin_; }
    // Filesystem path the archive was loaded from ("" for parse()).
    const std::string& path() const { return path_; }
    const std::vector<ArchiveMemberInfo>& members() const { return members_; }
    size_t memberCount() const { return members_.size(); }

    // Payload bytes of the member at `index` (into members()). For thin
    // archives the member path is resolved relative to the archive's
    // directory and the referenced file is read. Fails on bad index,
    // out-of-range payload, or thin-path resolution/read errors.
    Result<std::vector<uint8_t>> memberBytes(size_t index) const;
    // Convenience: member with the first matching name.
    Result<std::vector<uint8_t>> memberBytes(const std::string& name) const;
    Result<std::vector<uint8_t>> memberBytes(const ArchiveMemberInfo& m) const;

    // The filesystem path a thin-archive member refers to (resolved
    // against the archive's directory; absolute member paths pass
    // through). Fails for non-thin members and empty names.
    Result<std::string> memberPath(const ArchiveMemberInfo& m) const;

private:
    std::vector<uint8_t> bytes_;   // archive file bytes (empty only if parse got none)
    std::string path_;             // source path ("" for in-memory parse)
    std::string dir_;              // parent directory of path_ for thin resolution
    bool thin_ = false;
    std::vector<ArchiveMemberInfo> members_;
};

}  // namespace dc
