// re-siggen — extract functions from .a/.lib archives (and plain .o/ELF
// objects) and emit a merged .resig signature bundle (FLIRT-2.0-style
// masked byte patterns; see include/dc/resig.hpp).
//
//   re-siggen [--target NAME]... [--max-bytes N] [--max-insns N]
//            --out FILE.resig INPUT...
//
// INPUT is an ar archive ("!<arch>\n"/"!<thin>\n"), a single ELF object
// (ET_REL/ET_EXEC/ET_DYN, ELF32 via ElfFile or ELF64 via BinaryImage),
// or any other format BinaryImage::load accepts (PE, Mach-O). Archive
// members are staged to a temp dir because the loaders are path-based.
// Non-object members (symbol tables, string tables, text) are skipped
// and counted; per-member load/build failures are non-fatal.
//
// Standalone tool — not part of the riscv-decomp binary.

#include "dc/archive.hpp"
#include "dc/arch_backend.hpp"
#include "dc/coff.hpp"
#include "dc/elf.hpp"
#include "dc/image.hpp"
#include "dc/resig.hpp"
#include "dc/sigdb.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <unordered_set>
#include <vector>

namespace {

constexpr size_t kMaxArchiveMembers = 100000;

void usage(const char* argv0) {
    std::cerr
        << "usage: " << argv0
        << " [--target NAME]... [--max-bytes N] [--max-insns N]"
        << " --out FILE.resig INPUT...\n"
        << "  INPUT: .a/.lib archive, .o/ELF object, or any image"
        << " BinaryImage::load accepts\n";
}

bool readHead(const std::string& path, uint8_t* buf, size_t n) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(n));
    return static_cast<size_t>(in.gcount()) == n;
}

bool hasMagic(const std::string& path, const char* magic, size_t n) {
    uint8_t buf[16] = {};
    if (!readHead(path, buf, n)) return false;
    for (size_t i = 0; i < n; ++i)
        if (buf[i] != static_cast<uint8_t>(magic[i])) return false;
    return true;
}

// RAII temp dir for archive-member staging; removed on every exit path.
struct TempDir {
    std::filesystem::path dir;
    TempDir() {
        std::error_code ec;
        const auto base = std::filesystem::temp_directory_path(ec);
        if (ec) return;
        static std::atomic<uint64_t> counter{0};
        dir = base / ("re-siggen-" +
                     std::to_string(
                         std::chrono::steady_clock::now()
                             .time_since_epoch()
                             .count()) +
                     "-" + std::to_string(counter.fetch_add(1)));
        std::filesystem::create_directories(dir, ec);
        if (ec) dir.clear();
    }
    ~TempDir() {
        if (!dir.empty()) std::filesystem::remove_all(dir);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

// One loaded object's ProgramView plus whatever keeps it alive.
struct ObjectView {
    std::unique_ptr<dc::ElfFile> elf;
    std::unique_ptr<dc::BinaryImage> image;
    std::unique_ptr<dc::ImageProgramView> view;  // aliases image

    const dc::ProgramView* programView() const {
        return elf ? static_cast<const dc::ProgramView*>(elf.get())
                   : static_cast<const dc::ProgramView*>(view.get());
    }
};

// Try the ELF32 pipeline loader first (keeps ElfFile's symbol/discovery
// semantics), then the format-sniffing BinaryImage dispatcher (ELF64,
// PE, Mach-O, firmware, raw), then the COFF object parser (.obj files
// and .lib members carry no magic — the COFF machine u16 plus header
// plausibility is the sniff).
bool loadObject(const std::string& path, ObjectView& out,
                std::string& err) {
    auto elfRes = dc::ElfFile::load(path);
    if (elfRes) {
        out.elf = std::make_unique<dc::ElfFile>(std::move(elfRes.value));
        return true;
    }
    auto imgRes = dc::BinaryImage::load(path);
    if (imgRes) {
        out.image =
            std::make_unique<dc::BinaryImage>(std::move(imgRes.value));
        out.view =
            std::make_unique<dc::ImageProgramView>(*out.image);
        return true;
    }
    // COFF objects carry no magic bytes; the parser's machine-type +
    // header-plausibility checks reject everything else cheaply.
    auto coffRes = dc::CoffObject::load(path);
    if (coffRes) {
        out.image =
            std::make_unique<dc::BinaryImage>(coffRes->toImage());
        out.view =
            std::make_unique<dc::ImageProgramView>(*out.image);
        return true;
    }
    err = elfRes.error + "; " + imgRes.error + "; coff: " +
          coffRes.error;
    return false;
}

// Collect explicit SigBuildTargets: prefer functions() (the defined-
// function table); fall back to symbols() filtered to defined STT_FUNC
// entries with nonzero size (ET_REL objects whose functions() view is
// empty). Deduped by entry address, first wins; order preserved.
std::vector<dc::SigBuildTarget> collectTargets(const dc::ProgramView& pv) {
    std::vector<dc::SigBuildTarget> out;
    std::unordered_set<dc::Addr> seen;
    auto add = [&](const dc::ElfSymbol* s) {
        if (!s || s->size == 0 || s->value == 0) return;
        if (!seen.insert(s->value).second) return;
        out.push_back({s->value, s->name, s->size});
    };
    const auto fns = pv.functions();
    if (!fns.empty()) {
        for (const dc::ElfSymbol* s : fns) add(s);
    } else {
        for (const auto& s : pv.symbols()) {
            // ELF st_info: bind = high nibble, type = low nibble;
            // STT_FUNC = 2. shndx 0 = SHN_UNDEF (undefined).
            if ((s.info & 0x0f) != 2 || s.shndx == 0) continue;
            add(&s);
        }
    }
    if (!fns.empty()) {
        // functions() may still miss sized symbols; top up from symbols()
        // for entries it didn't cover (keeps ET_REL fallbacks honest).
        for (const auto& s : pv.symbols()) {
            if ((s.info & 0x0f) != 2 || s.shndx == 0) continue;
            add(&s);
        }
    }
    return out;
}

struct Stats {
    size_t membersSeen = 0;
    size_t membersSkipped = 0;   // non-object magic
    size_t membersLoadFailed = 0;
    size_t objectsLoaded = 0;
    size_t entries = 0;
    size_t buildFailed = 0;
};

// Merge one object's bundle into `merged`, deduping on
// (arch, name, pattern bytes) — first occurrence wins.
void mergeBundle(dc::ResigBundle& merged,
                 const dc::ResigBundle& add,
                 std::set<std::tuple<int, std::string,
                                     std::vector<uint8_t>>>& seen) {
    for (const auto& e : add.entries) {
        auto key = std::make_tuple(static_cast<int>(e.arch), e.name,
                                   e.bytes);
        if (!seen.insert(std::move(key)).second) continue;
        merged.entries.push_back(e);
    }
}

bool buildFromObject(const std::string& label, ObjectView& obj,
                     const std::unordered_set<std::string>& onlyNames,
                     size_t maxBytes, size_t maxInsns,
                     dc::ResigBundle& merged,
                     std::set<std::tuple<int, std::string,
                                         std::vector<uint8_t>>>& seen,
                     Stats& stats) {
    const dc::ProgramView* pv = obj.programView();
    if (!pv) {
        ++stats.membersLoadFailed;
        std::cerr << "re-siggen: " << label << ": no program view\n";
        return false;
    }
    ++stats.objectsLoaded;

    auto targets = collectTargets(*pv);
    if (!onlyNames.empty()) {
        std::vector<dc::SigBuildTarget> filtered;
        for (auto& t : targets)
            if (onlyNames.count(t.name)) filtered.push_back(t);
        targets = std::move(filtered);
    }

    dc::ResigBuildOptions opt;
    opt.maxBytes = maxBytes;
    opt.maxInsns = maxInsns;
    auto bundle = dc::buildResig(*pv, targets, opt);
    if (!bundle) {
        ++stats.buildFailed;
        std::cerr << "re-siggen: " << label << ": buildResig failed: "
                  << bundle.error << "\n";
        return false;
    }
    stats.entries += bundle->entries.size();
    mergeBundle(merged, *bundle, seen);
    return true;
}

// Load `path` then build; load/build failures are counted, never fatal
// (archive-member path).
void processObject(const std::string& label, const std::string& path,
                   const std::unordered_set<std::string>& onlyNames,
                   size_t maxBytes, size_t maxInsns,
                   dc::ResigBundle& merged,
                   std::set<std::tuple<int, std::string,
                                       std::vector<uint8_t>>>& seen,
                   Stats& stats) {
    ObjectView obj;
    std::string err;
    if (!loadObject(path, obj, err)) {
        ++stats.membersLoadFailed;
        std::cerr << "re-siggen: " << label << ": load failed: " << err
                  << "\n";
        return;
    }
    buildFromObject(label, obj, onlyNames, maxBytes, maxInsns, merged, seen,
                    stats);
}

}  // namespace

int main(int argc, char** argv) {
    std::unordered_set<std::string> targetNames;
    std::string outPath;
    size_t maxBytes = 96;
    size_t maxInsns = 64;
    std::vector<std::string> inputs;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto needValue = [&](const char* flag) -> const char* {
            if (i + 1 >= argc) {
                std::cerr << "re-siggen: " << flag << " requires a value\n";
                usage(argv[0]);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--target") {
            targetNames.insert(needValue("--target"));
        } else if (a == "--out") {
            outPath = needValue("--out");
        } else if (a == "--max-bytes") {
            maxBytes = std::stoull(needValue("--max-bytes"));
        } else if (a == "--max-insns") {
            maxInsns = std::stoull(needValue("--max-insns"));
        } else if (a == "--help" || a == "-h") {
            usage(argv[0]);
            return 0;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "re-siggen: unknown option " << a << "\n";
            usage(argv[0]);
            return 2;
        } else {
            inputs.push_back(a);
        }
    }
    if (outPath.empty()) {
        std::cerr << "re-siggen: --out FILE.resig is required\n";
        usage(argv[0]);
        return 2;
    }
    if (inputs.empty()) {
        std::cerr << "re-siggen: no input files\n";
        usage(argv[0]);
        return 2;
    }

    // Force-link the foreign arch backends: X64 (dc_x86) and AARCH64
    // (dc_arm) self-register with backendFor() from static initializers
    // inside their own TUs, which static-linker dead-stripping drops
    // unless the symbols are referenced (same trick as
    // src/cli/imagepipe.cpp). RV32/RV64 are hardcoded in backendFor().
    (void)dc::x64Backend();
    (void)dc::arm64Backend();

    dc::ResigBundle merged;
    merged.version = 1;
    std::set<std::tuple<int, std::string, std::vector<uint8_t>>> seen;
    Stats stats;
    TempDir tmp;

    for (const std::string& input : inputs) {
        const bool isArchive =
            hasMagic(input, "!<arch>\n", 8) || hasMagic(input, "!<thin>\n", 8);
        if (!isArchive) {
            // Single object (ELF/PE/Mach-O/...); loader errors are fatal
            // here since the user named the file explicitly.
            ObjectView obj;
            std::string err;
            if (!loadObject(input, obj, err)) {
                std::cerr << "re-siggen: " << input
                          << ": cannot load: " << err << "\n";
                return 1;
            }
            if (!buildFromObject(input, obj, targetNames, maxBytes,
                                 maxInsns, merged, seen, stats)) {
                return 1;
            }
            continue;
        }

        // ---- archive input ----
        auto arcRes = dc::ArchiveFile::load(input);
        if (!arcRes) {
            std::cerr << "re-siggen: " << input << ": " << arcRes.error
                      << "\n";
            return 1;
        }
        const auto& members = arcRes->members();
        if (members.size() > kMaxArchiveMembers) {
            std::cerr << "re-siggen: " << input << ": archive has "
                      << members.size() << " members (cap "
                      << kMaxArchiveMembers << ")\n";
            return 1;
        }
        if (tmp.dir.empty()) {
            std::cerr << "re-siggen: cannot create temp directory for "
                         "archive members\n";
            return 1;
        }
        std::cerr << "re-siggen: " << input << ": " << members.size()
                  << " archive members\n";
        size_t idx = 0;
        for (const auto& m : members) {
            ++stats.membersSeen;
            const std::string label =
                input + "!" + (m.name.empty() ? std::to_string(idx)
                                              : m.name);
            ++idx;
            if (m.symbolTable || m.nameTable) continue;  // not objects
            auto bytes = arcRes->memberBytes(m);
            if (!bytes) {
                ++stats.membersSkipped;
                continue;
            }
            // Cheap object-magic sniff before staging a temp file.
            const uint8_t* b = bytes->data();
            const size_t n = bytes->size();
            const bool elf = n >= 4 && b[0] == 0x7f && b[1] == 'E' &&
                             b[2] == 'L' && b[3] == 'F';
            const bool mz = n >= 2 && b[0] == 'M' && b[1] == 'Z';
            const bool macho =
                n >= 4 &&
                ((b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfa &&
                  b[3] == 0xce) ||
                 (b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfa &&
                  b[3] == 0xcf) ||
                 (b[0] == 0xce && b[1] == 0xfa && b[2] == 0xed &&
                  b[3] == 0xfe) ||
                 (b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed &&
                  b[3] == 0xfe) ||
                 (b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba &&
                  (b[3] == 0xbe || b[3] == 0xbf)));
            const bool coff = dc::CoffObject::looksLikeCoff(b, n);
            if (!elf && !mz && !macho && !coff) {
                ++stats.membersSkipped;
                continue;
            }
            const auto tmpPath =
                tmp.dir / ("member_" + std::to_string(idx) + ".bin");
            {
                std::ofstream out(tmpPath, std::ios::binary);
                if (!out ||
                    !out.write(reinterpret_cast<const char*>(b),
                               static_cast<std::streamsize>(n))) {
                    ++stats.membersSkipped;
                    std::cerr << "re-siggen: " << label
                              << ": cannot stage temp file\n";
                    continue;
                }
            }
            processObject(label, tmpPath.generic_string(), targetNames,
                          maxBytes, maxInsns, merged, seen, stats);
        }
    }

    auto saved = dc::saveResigFile(outPath, merged);
    if (!saved) {
        std::cerr << "re-siggen: " << outPath << ": " << saved.error
                  << "\n";
        return 1;
    }
    std::cerr << "re-siggen: wrote " << outPath << ": " << merged.entries.size()
              << " entries (" << stats.objectsLoaded << " objects, "
              << stats.entries << " built, " << stats.membersSeen
              << " members seen, " << stats.membersSkipped
              << " skipped, " << stats.membersLoadFailed
              << " load-failed, " << stats.buildFailed << " build-failed)\n";
    if (merged.entries.empty()) {
        std::cerr << "re-siggen: warning: no signature entries produced\n";
    }
    return 0;
}
