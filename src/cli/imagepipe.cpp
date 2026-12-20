// --image pipeline: decompile any BinaryImage-loadable input (ELF64/RV64
// first; PE/Mach-O/IHex/SRec/raw once a backend exists for their arch)
// through ImageProgramView, bypassing the ELF32-bound PipelineContext.
//
// This is a deliberately slim sibling of runPipeline (pipeline.cpp):
// it reuses the same view-based passes (buildFunction,
// resolveIndirectCallTargets, prepareCalls, simplifyFunction,
// foldConstDataLoads, recoverFrame, foldConstCalls, foldPow2DivRem,
// foldGuardedElseReturn) and emitProgram, but skips every feature that
// is hard-wired to ElfFile:
//
//   * PDB metadata (loadImagePdb) and DWARF debug sections ARE
//     supported: BinaryImage::sectionBytes exposes .debug_* bytes from
//     the retained source image and the same parseDwarfSections /
//     emission-merge machinery the ELF32 path uses runs unchanged
//     (arch-generic register mapping included). --load/--save project
//     files remain rejected — they are fingerprint-bound to the ELF
//     pipeline.
//   * --trace/--replay/--rewind (.retrace files) work with --emulate on
//     AArch64, x86-64 and RV64 images: the engines' delta undo traces
//     serialize through the arch-generic section-5 payload
//     (src/retrace64.cpp). RV32 --image inputs reject them — the ELF32
//     retrace path is ElfFile-bound. --search and the call-graph queries
//     runSearch takes ElfFile&),
//     --xrefs/--refs, --db-decompile (db renames apply through
//     ElfFile::renameSymbolAt) — all rejected at entry.
//   * --emulate IS supported for arches with an execution engine:
//     AArch64 and x86-64 images run Arm64Emu/X64Emu over the
//     materialized segments plus a private stack; RV64 images run
//     Rv64Emu the same way; RV32 ELF/raw inputs reuse the ELF32
//     Emulator through a side ElfFile load. --gdb is supported for all
//     four arches: GdbRspServer is generic over the GdbEmu interface
//     (src/gdbrsp.cpp) with per-arch adapters in
//     src/gdbemu_adapters.cpp.
//
// Supported: --func/--all/--with-callees/--depth/--jobs/--progress/
// --stats/--output/--no-structure/--dump-ir/--dump-cfg/--dump-disasm,
// --list/--list-objects/--list-strings/--json/--fid, --rename, --type,
// --reproj (Analyzer already consumes ProgramView), and --raw ADDR
// (flat image via BinaryImage::loadRawImage).
//
// Known fidelity gaps vs the ELF32 path (inherited from
// ImageProgramView): no PLT-stub model (pltExternAt -> nullptr), no
// discovered-symbol registration on the view (with-callees expansion
// consults the local discovery list instead), and no heuristic
// main/sys_* naming (applyMainDetection/applyHeuristicNames are
// ElfFile-bound).

#include "cli_internal.hpp"

#include "dc/arch_backend.hpp"
#include "dc/arm32.hpp"
#include "dc/arm64_interp.hpp"
#include "dc/ehframe.hpp"
#include "dc/image.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/rtti.hpp"  // formatRttiMethodReport (--rtti vtable->fn section)
#include "dc/plugin.hpp"
#include "dc/sleigh.hpp"
#include "dc/sla.hpp"
#include "dc/sla_decode.hpp"
#include "dc/x64_interp.hpp"

#include <atomic>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <limits>
#include <thread>

namespace dc {
namespace clidetail {
namespace {

// First `maxBytes` of a file (less at EOF, empty on open failure) —
// feeds dc::sleigh::sleighLoaderKeysFromImage for .opinion matching.
// 1 MiB covers every realistic e_lfanew / fat-slice offset; a larger
// offset just yields ok=false and the deterministic selection runs.
std::vector<uint8_t> readImageHead(const std::string& path,
                                   size_t maxBytes = size_t{1} << 20) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return {};
    std::streamoff sz = f.tellg();
    if (sz < 0) return {};
    size_t n = static_cast<size_t>(sz);
    if (n > maxBytes) n = maxBytes;
    std::vector<uint8_t> buf(n);
    f.seekg(0);
    if (n)
        f.read(reinterpret_cast<char*>(buf.data()),
               static_cast<std::streamsize>(n));
    return buf;
}

// `size` bytes at absolute file offset `off` (short at EOF, empty on
// open/seek failure) — the targeted follow-up read behind
// dc::sleigh::SleighImageFetch for PE .opinion secondary probes whose
// section raw data sits past the readImageHead window.
std::vector<uint8_t> readImageRange(const std::string& path, uint64_t off,
                                    uint64_t size) {
    if (size == 0 || off > uint64_t{std::numeric_limits<int64_t>::max()} ||
        size > uint64_t{std::numeric_limits<int64_t>::max()})
        return {};
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    f.seekg(static_cast<std::streamoff>(off));
    if (!f) return {};
    std::vector<uint8_t> buf(static_cast<size_t>(size));
    f.read(reinterpret_cast<char*>(buf.data()),
           static_cast<std::streamsize>(size));
    buf.resize(static_cast<size_t>(f.gcount()));
    return buf;
}

// ---------------------------------------------------------------------------
// --image entry: reject ELF32-only flags before doing any work.
// ---------------------------------------------------------------------------
int rejectUnsupportedImageFlags(const CliOptions& opt) {
    const auto bad = [](const char* flag, const char* why) {
        std::cerr << "error: --image does not support " << flag << " (" << why
                  << ")\n";
        return 2;
    };
    if (!opt.loadPath.empty())
        return bad("--load", "project files are bound to the ELF32 pipeline");
    if (!opt.savePath.empty())
        return bad("--save", "project files are bound to the ELF32 pipeline");
    // --emulate is NOT rejected here: it is dispatched per-architecture
    // after the image loads (Arm64Emu/X64Emu/Rv64Emu for
    // AArch64/x86-64/RV64, the ELF32 Emulator for RV32 ELF/raw inputs;
    // other arches get a clean error in runImageEmulate).
    // --trace/--replay/--rewind are NOT rejected here either: they are
    // --emulate modifiers handled per-arch in runImageEmulate
    // (AArch64/x86-64/RV64 supported via the section-5 retrace payload;
    // the RV32 --image branch rejects them). runCliParsed already
    // enforces --emulate presence and flag mutual exclusion.
    if (opt.searchPattern)
        return bad("--search", "runSearch consumes ElfFile");
    if (opt.searchSection)
        return bad("--search-in", "runSearch consumes ElfFile");
    if (opt.xrefsOut || opt.refsTarget)
        return bad("--xrefs/--refs", "data-ref queries consume ElfFile");
    if (!opt.dbDecompilePath.empty())
        return bad("--db-decompile", "db renames apply through ElfFile");
    return 0;
}

// ---------------------------------------------------------------------------
// --rename over image records. ImageProgramView snapshots image.symbols/
// imports into Elf* records at construction, so renames must mutate the
// BinaryImage BEFORE the view is built. Stripped images have no image
// symbols: renames that match nothing there are deferred and applied to
// the discoverFunctions() result afterwards (same precedence as the ELF
// path — symbol tables first, discovered copies second).
// ---------------------------------------------------------------------------
struct ImageRenameHit {
    bool external = false;  // imports have no address; identity is name
    Addr value = 0;
    std::string name;
};

std::vector<ImageRenameHit> collectImageRenameHits(
    const BinaryImage& img, const std::string& oldName, bool byAddr,
    Addr addr) {
    std::vector<ImageRenameHit> hits;
    const auto scan = [&](const std::vector<ImageSymbol>& syms) {
        for (const auto& s : syms) {
            const bool match = byAddr ? s.value == addr : s.name == oldName;
            if (!match) continue;
            hits.push_back(
                {s.kind == SymbolKind::External, s.value, s.name});
        }
    };
    scan(img.symbols);
    scan(img.imports);
    // imports appear in both img.imports and img.symbols on some loaders;
    // dedup like the ELF path: externals by name, defined by value+name.
    std::unordered_set<std::string> seen;
    hits.erase(std::remove_if(hits.begin(), hits.end(),
                              [&](const ImageRenameHit& h) {
                                  const std::string key =
                                      h.external ? "x:" + h.name
                                                 : "s:" +
                                                       std::to_string(h.value) +
                                                       ":" + h.name;
                                  return !seen.insert(key).second;
                              }),
               hits.end());
    return hits;
}

// Every name currently taken by an image symbol/import (raw + sanitized),
// excluding records the pending rename will touch.
std::unordered_set<std::string> imageTakenNames(
    const BinaryImage& img, const std::string& oldName, bool byAddr,
    Addr addr) {
    std::unordered_set<std::string> taken;
    const auto add = [&](const std::vector<ImageSymbol>& syms) {
        for (const auto& s : syms) {
            const bool renamedAway =
                byAddr ? s.value == addr : s.name == oldName;
            if (renamedAway) continue;
            taken.insert(s.name);
            taken.insert(sanitizeName(s.name));
        }
    };
    add(img.symbols);
    add(img.imports);
    return taken;
}

// Validates NEW against the hit set + taken names; applies the rename to
// img.symbols/img.imports. Returns a process exit code (0 = ok).
int applyImageRename(BinaryImage& img, const std::string& oldName,
                     const std::string& newName,
                     const std::vector<ImageRenameHit>& hits, bool byAddr,
                     Addr addr) {
    if (hits.empty()) {
        std::cerr << "error: --rename: no symbol matches '" << oldName << "'\n";
        return 1;
    }
    if (hits.size() > 1) {
        std::cerr << "error: --rename: '" << oldName << "' matches multiple "
                     "symbols; rename them by address instead\n";
        return 2;
    }
    const std::string sanitized = sanitizeName(newName);
    if (isGeneratedSymbolName(newName) || isGeneratedSymbolName(sanitized)) {
        std::cerr << "error: --rename: target name '" << newName
                  << "' collides with generated names\n";
        return 2;
    }
    const auto taken = imageTakenNames(img, oldName, byAddr, addr);
    if (taken.count(newName) || taken.count(sanitized)) {
        std::cerr << "error: --rename: target name '" << newName
                  << "' is already used by another symbol\n";
        return 2;
    }
    const auto apply = [&](std::vector<ImageSymbol>& syms) {
        for (auto& s : syms) {
            const bool match =
                byAddr ? s.value == addr : s.name == oldName;
            if (match) s.name = newName;
        }
    };
    apply(img.symbols);
    apply(img.imports);
    return 0;
}

// Deferred phase: renames that matched no image symbol are resolved
// against the discoverFunctions() result (stripped images). Mirrors the
// name-then-address precedence of the image-table pass.
int applyDiscoveredRename(
    const std::vector<std::pair<std::string, std::string>>& deferred,
    std::vector<ElfSymbol>& discovered, const BinaryImage& img) {
    for (const auto& [oldName, newName] : deferred) {
        Addr addr = 0;
        const bool oldIsAddr = parseAddress(oldName, addr);
        std::vector<ImageRenameHit> hits;
        for (const auto& s : discovered) {
            if (s.name == oldName)
                hits.push_back({false, s.value, s.name});
        }
        const bool byAddr = hits.empty() && oldIsAddr;
        if (byAddr) {
            for (const auto& s : discovered) {
                if (s.value == addr) hits.push_back({false, s.value, s.name});
            }
        }
        if (hits.empty()) {
            std::cerr << "error: --rename: no symbol matches '" << oldName
                      << "'\n";
            return 1;
        }
        // Distinct (value,name) pairs only — same dedup as the image pass.
        std::unordered_set<std::string> seen;
        hits.erase(std::remove_if(hits.begin(), hits.end(),
                                  [&](const ImageRenameHit& h) {
                                      return !seen.insert(
                                          "s:" + std::to_string(h.value) +
                                          ":" + h.name)
                                          .second;
                                  }),
                   hits.end());
        const std::string sanitized = sanitizeName(newName);
        if (isGeneratedSymbolName(newName) ||
            isGeneratedSymbolName(sanitized)) {
            std::cerr << "error: --rename: target name '" << newName
                      << "' collides with generated names\n";
            return 2;
        }
        // Taken names: image tables plus discovered entries the rename
        // will not touch.
        std::unordered_set<std::string> taken =
            imageTakenNames(img, oldName, byAddr, addr);
        for (const auto& s : discovered) {
            const bool renamedAway = byAddr ? s.value == addr
                                            : s.name == oldName;
            if (renamedAway) continue;
            taken.insert(s.name);
            taken.insert(sanitizeName(s.name));
        }
        if (taken.count(newName) || taken.count(sanitized)) {
            std::cerr << "error: --rename: target name '" << newName
                      << "' is already used by another symbol\n";
            return 2;
        }
        for (auto& s : discovered) {
            const bool match = byAddr ? s.value == addr : s.name == oldName;
            if (match) s.name = newName;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Symbol resolution shared by --func selection and --type: name, numeric
// address (exact or containing function), or unique substring — the same
// precedence runPipeline's selection block uses.
// ---------------------------------------------------------------------------
const ElfSymbol* imageFunctionAt(const ProgramView& view,
                                 const std::vector<ElfSymbol>& discovered,
                                 Addr addr) {
    if (const ElfSymbol* s = view.functionAt(addr)) return s;
    for (const auto& s : discovered) {
        if (s.value == addr) return &s;
        if (s.size != 0 && addr > s.value && addr - s.value < s.size)
            return &s;
    }
    return nullptr;
}

// Returns the selected function, or nullptr with `code` set (2 = usage,
// 1 = not found; ambiguous matches print the candidate list).
const ElfSymbol* resolveImageFunction(
    const ProgramView& view, const std::vector<const ElfSymbol*>& functions,
    const std::vector<ElfSymbol>& discovered, const std::string& wanted,
    int& code) {
    code = 0;
    for (const auto* sym : functions) {
        if (sym->name == wanted) return sym;
    }
    Addr address = 0;
    if (parseAddress(wanted, address)) {
        for (const auto* sym : functions) {
            if (sym->value == address) return sym;
        }
        // Containment hit: imageFunctionAt returns a pointer into either
        // view.functions_ or `discovered` — both already back `functions`.
        return imageFunctionAt(view, discovered, address);
    }
    std::vector<const ElfSymbol*> matches;
    for (const auto* sym : functions) {
        if (sym->name.find(wanted) != std::string::npos) matches.push_back(sym);
    }
    if (matches.size() == 1) return matches.front();
    if (matches.size() > 1) {
        std::cerr << "error: ambiguous function name '" << wanted << "':\n";
        printList(matches);
        code = 2;
        return nullptr;
    }
    std::cerr << "error: no function matches '" << wanted << "'\n";
    code = 1;
    return nullptr;
}

// ---------------------------------------------------------------------------
// --emulate on --image inputs.
//
// AArch64 and x86-64 images run Arm64Emu/X64Emu (src/arm64_interp.cpp,
// src/x64_interp.cpp) directly over the image's materialized segments
// plus a private stack region; RV64 images run Rv64Emu
// (src/riscv64_interp.cpp) the same way. RV32 ELF/raw inputs reuse the
// ELF32 Emulator through a side ElfFile load (the same object the
// non-image path builds). Other arches have no engine and fail cleanly.
//
// Both new engines take flat mapped regions — BinaryImage's segment
// storage IS the flat memory image, so no ELF-specific fixup is needed
// (loaders already relocated what they support). Args are full-width
// Addr values primed per AAPCS64 (x0..x7) / SysV (rdi,rsi,rdx,rcx,r8,r9).
// ---------------------------------------------------------------------------

// Maps every materialized segment of `img` into `emu` (Arm64Emu/X64Emu
// share the map(base, data, size) shape). Mirrors Emulator::create's
// caps: 64 MiB per region, 512 MiB total; oversized regions are skipped
// so a crafted image cannot OOM the emulator.
template <typename Emu>
bool mapImageSegmentsForEmu(const BinaryImage& img, Emu& emu) {
    uint64_t totalBytes = 0;
    constexpr uint64_t kMaxRegionBytes = 64ull << 20;
    constexpr uint64_t kMaxTotalBytes = 512ull << 20;
    for (const auto& seg : img.segments) {
        if (seg.memsz == 0) continue;
        if (seg.memsz > kMaxRegionBytes ||
            totalBytes + seg.memsz > kMaxTotalBytes)
            continue;
        auto bytes = img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
        if (!bytes) return false;  // materialized segment unreadable
        if (!emu.map(seg.vaddr, bytes->data(), bytes->size())) return false;
        totalBytes += seg.memsz;
    }
    return true;
}

// Maps a private 1 MiB stack. mapStack() rejects overlaps with image
// segments, so walk candidate bases (high addresses first — typical
// image load bases are far below) until one sticks.
template <typename Emu>
bool mapEmuStackRegion(Emu& emu) {
    static constexpr Addr kBases[] = {
        0x7f000000, 0x60000000, 0x50000000, 0x40000000, 0x30000000,
        0x20000000, 0x10000000, 0x08000000};
    for (const Addr base : kBases) {
        if (emu.mapStack(base, 0x100000)) return true;
    }
    return false;
}

// Shared tail for the Arm64Emu/X64Emu runs: prints the architectural
// return register on halt (16 hex digits — these are 64-bit engines,
// unlike the RV32 a0 line's 8) and maps every stop class to the same
// stderr wording family runPipeline uses. The engines' step() codes
// surface honestly: -3 (syscall/exception/system insn) and -4
// (unsupported IR/intrinsic) both name the pc plus lastError().
int reportImageEmuResult(bool ok, bool faulted, bool unsupported,
                         bool sys, Addr pc, uint64_t steps,
                         const std::string& lastError, uint64_t ret,
                         const char* regName) {
    if (ok) {
        std::cout << regName << " = 0x" << std::hex << std::setw(16)
                  << std::setfill('0') << ret << std::dec
                  << std::setfill(' ') << "\n";
        return 0;
    }
    const char* what = unsupported ? "hit an unsupported instruction"
                  : sys           ? "stopped at a system/exception instruction"
                  : faulted       ? "faulted"
                                  : "exceeded step budget";
    std::cerr << "error: emulation " << what << " at pc=0x" << std::hex
              << pc << std::dec << " after " << steps << " steps";
    if (!lastError.empty()) std::cerr << ": " << lastError;
    std::cerr << "\n";
    return 1;
}

// ---------------------------------------------------------------------------
// --trace/--replay/--rewind on --image --emulate (AArch64/x86-64).
//
// Mirrors the RV32 --emulate block in runPipeline (pipeline.cpp) but
// over the 64-bit engines' delta traces: --trace records the run under
// startTrace and saves the ring via dc::saveTrace (section-5 .retrace);
// --replay re-runs the target to its end state (the live memory must
// match the trace's final state for rewind()'s write-undo), loads the
// file via loadArchTrace, installs the ring via replayTrace, prints a
// summary, and demonstrates --rewind/--rewind-to on the loaded history.
// ---------------------------------------------------------------------------

// Stop classification shared by the traced-run and replay-prep paths:
// the engines' step() codes map exactly like Arm64Emu::run/
// X64Emu::run's Result flags (1 halt, -3 syscall/exception, -4
// unsupported, -1/-2 fault/budget).
struct ImageEmuStop {
    bool ok = false;
    bool faulted = false;
    bool unsupported = false;
    bool sys = false;
    Addr pc = 0;
    uint64_t steps = 0;
    uint64_t ret = 0;   // architectural return register (x0/rax = id 1)
};

template <typename Emu>
ImageEmuStop imageEmuStopFromRun(const typename Emu::Result& res,
                                 const Emu& emu, uint32_t retId) {
    ImageEmuStop s;
    s.ok = res.ok;
    s.faulted = res.faulted;
    s.unsupported = res.unsupported;
    s.sys = res.syscall;
    s.pc = res.pc;
    s.steps = res.steps;
    s.ret = emu.reg(retId);
    return s;
}

template <typename Emu>
ImageEmuStop imageEmuStepAll(Emu& emu, uint32_t retId) {
    for (;;) {
        const int rc = emu.step();
        if (rc == 0) continue;
        ImageEmuStop s;
        s.ok = rc == 1;
        s.sys = rc == -3;
        s.unsupported = rc == -4;
        s.faulted = !(s.ok || s.sys || s.unsupported);
        s.pc = emu.pc();
        s.steps = emu.steps();
        s.ret = emu.reg(retId);
        return s;
    }
}

// Runs the --trace/--replay modifiers for one 64-bit engine. Returns
// -1 when neither flag is set (caller falls through to the plain
// emu.run() path); otherwise the process exit code. `retId` is the IR
// register id of the architectural return register (x0/rax = id 1 on
// AArch64/x86-64; a0 = id 10 on RV64).
template <typename Emu>
int runImageEmulateTrace(const CliOptions& opt, Emu& emu, Addr entry,
                         const char* retReg, uint32_t retId) {
    if (opt.tracePath.empty() && opt.replayPath.empty()) return -1;

    if (!opt.tracePath.empty()) {
        // Same shape as runPipeline's --trace block: reset + startTrace
        // + manual step loop (run() would clear the trace), then save.
        emu.reset(entry, opt.emuArgs);
        emu.startTrace(4096);
        const ImageEmuStop stop = imageEmuStepAll(emu, retId);
        const auto saved = dc::saveTrace(opt.tracePath, emu);
        if (!saved) {
            std::cerr << "error: --trace " << opt.tracePath << ": "
                      << saved.error << "\n";
            return 1;
        }
        std::cout << "trace: wrote " << emu.traceSize() << " records to "
                  << opt.tracePath << "\n";
        return reportImageEmuResult(stop.ok, stop.faulted, stop.unsupported,
                                    stop.sys, stop.pc, stop.steps,
                                    emu.lastError(), stop.ret, retReg);
    }

    // --replay FILE: run to the end state first (rewind's write-undo
    // assumes live memory == trace end state), then install the ring.
    const auto res = emu.run(entry, opt.emuArgs);
    auto td = dc::loadArchTrace(opt.replayPath);
    if (!td) {
        std::cerr << "error: --replay " << opt.replayPath << ": "
                  << td.error << "\n";
        return 1;
    }
    const auto rep = dc::replayTrace(emu, td.value);
    if (!rep) {
        std::cerr << "error: --replay " << opt.replayPath << ": "
                  << rep.error << "\n";
        return 1;
    }
    // Print the run result for context (its exit code is NOT used —
    // same as runPipeline: a faulted replay-prep run still replays).
    const ImageEmuStop stop = imageEmuStopFromRun(res, emu, retId);
    (void)reportImageEmuResult(stop.ok, stop.faulted, stop.unsupported,
                               stop.sys, stop.pc, stop.steps,
                               emu.lastError(), stop.ret, retReg);
    const auto& m = td->meta;
    static const char* kModeNames[] = {"PcOnly", "WritesOnly", "Full"};
    const char* modeName =
        m.traceMode < 3 ? kModeNames[m.traceMode] : "?";
    std::cout << "trace: " << m.recordCount << " records"
              << ", capacity " << m.capacity
              << ", mode " << modeName
              << ", baseSteps " << m.baseSteps
              << ", entryPc 0x" << std::hex << std::setw(16)
              << std::setfill('0') << m.entryPc << std::dec
              << std::setfill(' ')
              << ", baseState " << (m.hasBaseState ? "yes" : "no")
              << "\n";
    if (!m.comment.empty())
        std::cout << "trace: comment: " << m.comment << "\n";
    int rc = 0;
    if (opt.rewindSet) {
        const bool ok = emu.rewind(opt.rewindSteps);
        std::cout << "rewind: " << opt.rewindSteps << " -> "
                  << (ok ? "ok" : "failed") << " pc=0x" << std::hex
                  << std::setw(16) << std::setfill('0') << emu.pc()
                  << " steps=" << std::dec << emu.steps()
                  << std::setfill(' ') << "\n";
        if (!ok) rc = 1;
    }
    if (opt.rewindToSet) {
        const bool ok = emu.rewindTo(opt.rewindToAddr);
        std::cout << "rewind-to: 0x" << std::hex << std::setw(16)
                  << std::setfill('0') << opt.rewindToAddr << std::dec
                  << std::setfill(' ') << " -> " << (ok ? "ok" : "failed")
                  << " pc=0x" << std::hex << std::setw(16)
                  << std::setfill('0') << emu.pc() << " steps=" << std::dec
                  << emu.steps() << std::setfill(' ') << "\n";
        if (!ok) rc = 1;
    }
    return rc;
}

// Runs --emulateWanted on an --image input. `functions`/`discovered`
// are the same candidate set the decompile selection uses, so symbol
// and discovered (stripped) names resolve identically.
int runImageEmulate(const CliOptions& opt, const BinaryImage& img,
                    const ProgramView& view,
                    const std::vector<const ElfSymbol*>& functions,
                    const std::vector<ElfSymbol>& discovered,
                    const ArchInfo& arch) {
    // Target resolution mirrors runPipeline: a numeric operand is used
    // verbatim (any address is runnable), a name goes through the image
    // function tables.
    Addr entry = 0;
    if (Addr numeric = 0; parseAddress(opt.emulateWanted, numeric)) {
        entry = numeric;
    } else {
        int code = 0;
        const ElfSymbol* sym =
            resolveImageFunction(view, functions, discovered,
                                 opt.emulateWanted, code);
        if (!sym) return code;
        entry = sym->value;
    }

    if (img.arch() == ArchId::AARCH64) {
        dc::Arm64Emu emu;
        if (!mapImageSegmentsForEmu(img, emu) || !mapEmuStackRegion(emu)) {
            std::cerr << "error: --emulate: failed to map image memory\n";
            return 1;
        }
        if (int rc = runImageEmulateTrace(opt, emu, entry, "x0", 1); rc >= 0)
            return rc;
        const auto res = emu.run(entry, opt.emuArgs);
        return reportImageEmuResult(res.ok, res.faulted, res.unsupported,
                                    res.syscall, res.pc, res.steps,
                                    emu.lastError(), res.x0, "x0");
    }
    if (img.arch() == ArchId::X64) {
        dc::X64Emu emu;
        if (!mapImageSegmentsForEmu(img, emu) || !mapEmuStackRegion(emu)) {
            std::cerr << "error: --emulate: failed to map image memory\n";
            return 1;
        }
        if (int rc = runImageEmulateTrace(opt, emu, entry, "rax", 1); rc >= 0)
            return rc;
        const auto res = emu.run(entry, opt.emuArgs);
        return reportImageEmuResult(res.ok, res.faulted, res.unsupported,
                                    res.syscall, res.pc, res.steps,
                                    emu.lastError(), res.rax, "rax");
    }
    if (img.arch() == ArchId::RV64) {
        dc::Rv64Emu emu;
        if (!mapImageSegmentsForEmu(img, emu) || !mapEmuStackRegion(emu)) {
            std::cerr << "error: --emulate: failed to map image memory\n";
            return 1;
        }
        // a0 = x10 (IR id 10) is the RV64 return register.
        if (int rc = runImageEmulateTrace(opt, emu, entry, "a0", 10); rc >= 0)
            return rc;
        const auto res = emu.run(entry, opt.emuArgs);
        return reportImageEmuResult(res.ok, res.faulted, res.unsupported,
                                    res.syscall, res.pc, res.steps,
                                    emu.lastError(), res.a0, "a0");
    }
    if (img.arch() == ArchId::RV32) {
        // The RV32 --image path reuses the ELF32 Emulator whose retrace
        // API is bound to ElfFile inside runPipeline (pipeline.cpp) —
        // it is not reachable from here, so reject rather than silently
        // dropping the flags.
        if (!opt.tracePath.empty() || !opt.replayPath.empty() ||
            opt.rewindSet || opt.rewindToSet) {
            std::cerr << "error: --trace/--replay/--rewind: the rv32 --image "
                         "path has no retrace support (use the non-image "
                         "ELF32 --emulate path)\n";
            return 2;
        }
        // RV32: the ELF32 Emulator consumes ElfFile, so reload the input
        // through it (ELF32 via --image, or --raw flat binaries). IHex/
        // S-Record inputs also report arch RV32 but are not ELF — the
        // load below fails cleanly for them.
        dc::Result<dc::ElfFile> elfRes =
            opt.rawBase ? dc::ElfFile::loadRaw(opt.path, *opt.rawBase)
                        : dc::ElfFile::load(opt.path);
        if (!elfRes) {
            std::cerr << "error: --emulate: " << elfRes.error << "\n";
            return 1;
        }
        auto emu = dc::Emulator::create(elfRes.value);
        if (!emu) {
            std::cerr << "error: " << emu.error << "\n";
            return 1;
        }
        std::vector<uint32_t> args32;
        args32.reserve(opt.emuArgs.size());
        for (Addr a : opt.emuArgs)
            args32.push_back(static_cast<uint32_t>(a));
        const auto res = emu->run(entry, args32);
        if (res.ok) {
            std::cout << "a0 = 0x" << std::hex << std::setw(8)
                      << std::setfill('0') << res.a0 << std::dec
                      << std::setfill(' ') << "\n";
            return 0;
        }
        if (res.syscall) {
            std::cerr << "error: emulation stopped at ecall/ebreak "
                      << "at pc=0x" << std::hex << res.pc << std::dec
                      << " after " << res.steps << " steps\n";
            return 1;
        }
        std::cerr << "error: emulation "
                  << (res.faulted ? "faulted" : "exceeded step budget")
                  << " at pc=0x" << std::hex << res.pc << std::dec
                  << " after " << res.steps << " steps\n";
        return 1;
    }
    if (img.arch() == ArchId::ARM) {
        const bool isThumb = (entry & 1u) != 0;
        const Addr alignedEntry = entry & ~Addr{1};
        const Addr secEnd = view.sectionEnd(alignedEntry);
        const size_t codeLen =
            (secEnd > alignedEntry && secEnd - alignedEntry <= 0x100000)
                ? static_cast<size_t>(secEnd - alignedEntry)
                : 0x1000;
        auto codeSpan = img.view(alignedEntry, codeLen);
        if (!codeSpan || codeSpan->empty()) {
            codeSpan = img.view(alignedEntry, 0x100);
        }
        if (!codeSpan || codeSpan->empty()) {
            std::cerr << "error: --emulate: unreadable ARM32 entry 0x"
                      << std::hex << entry << std::dec << "\n";
            return 1;
        }
        const uint32_t base = static_cast<uint32_t>(alignedEntry);
        dc::arm32::EmuState st;
        for (size_t i = 0; i < opt.emuArgs.size() && i < 4; ++i) {
            st.regs[i] = static_cast<uint32_t>(opt.emuArgs[i]);
        }
        constexpr size_t kStackSize = 0x1000;
        std::vector<uint8_t> mem(codeSpan->size() + kStackSize, 0);
        std::copy(codeSpan->begin(), codeSpan->end(), mem.begin());
        st.regs[13] = base + static_cast<uint32_t>(mem.size() - 16);
        st.regs[14] = 0;  // return sentinel
        st.regs[15] = base;
        const bool ok = isThumb
            ? dc::arm32::emulateThumb(codeSpan->data(), codeSpan->size(), base, st, mem)
            : dc::arm32::emulateArm32(codeSpan->data(), codeSpan->size(), base, st, mem);
        return reportImageEmuResult(ok && st.halted, !ok, false, false,
                                    st.regs[15], st.steps,
                                    ok ? "" : "arm32 emulation did not halt",
                                    st.regs[0], "r0");
    }
    std::cerr << "error: --emulate: no execution engine for architecture '"
              << arch.name << "' on the --image path (supported: rv32 "
                 "ELF/raw, rv64, arm32/thumb, aarch64, x86-64)\n";
    return 1;
}

// ---------------------------------------------------------------------------
// DWARF debug sections on BinaryImage (ELF64 first; the ELF32-via---image
// path benefits too since fromElf records the same file offsets).
//
// ElfFile::sectionBytes has no BinaryImage counterpart historically, so
// parseDwarf(const ElfFile&) could never run here. BinaryImage::sectionBytes
// (elf64.cpp) slices the retained source image at each ImageSection's
// fileOffset, which is exactly what the DWARF sections need — they are
// non-alloc and never materialize into a segment. parseDwarfSections is
// already span-based, so NO dwarf.cpp change is required: this adapter
// only gathers the same 12 sections parseDwarf(ElfFile) picks, including
// the per-section ".dwo" split-DWARF fallback. Missing/malformed sections
// yield an empty DwarfInfo and every consumer below no-ops — identical
// degradation to an ELF without -g.
// ---------------------------------------------------------------------------

// Section bytes by name with the same plain-then-".dwo" fallback
// parseDwarf(ElfFile) applies per section.
std::optional<std::span<const uint8_t>> imageDwarfSection(
    const BinaryImage& img, const char* name) {
    if (auto s = img.sectionBytes(name)) return s;
    const std::string dwo = std::string(name) + ".dwo";
    if (auto s = img.sectionBytes(dwo)) return s;
    return std::nullopt;
}

// True when the image carries a .debug_info section (plain or .dwo) —
// the cheap probe gating the full DWARF parse.
bool imageHasDwarfInfo(const BinaryImage& img) {
    return img.sectionBytes(".debug_info") ||
           img.sectionBytes(".debug_info.dwo") ||
           img.sectionBytes(".debug_types") ||
           img.sectionBytes(".debug_types.dwo");
}

// Runs the span-based DWARF parser over the image's debug sections.
// Section order mirrors parseDwarf(ElfFile) exactly (dwarf.hpp documents
// the positional contract): info, abbrev, str, lineStr, line, loclists,
// addr, loc, strOffsets, rnglists, names, aranges.
DwarfInfo parseImageDwarf(const BinaryImage& img) {
    const auto pick = [&](const char* name) -> std::span<const uint8_t> {
        if (const auto s = imageDwarfSection(img, name)) return *s;
        return {};
    };
    const auto infoSec = pick(".debug_info");
    const auto abbrevSec = pick(".debug_abbrev");
    const auto strSec = pick(".debug_str");
    const auto lineStrSec = pick(".debug_line_str");
    const auto lineSec = pick(".debug_line");
    const auto loclistsSec = pick(".debug_loclists");
    const auto addrSec = pick(".debug_addr");
    const auto locSec = pick(".debug_loc");
    const auto strOffsetsSec = pick(".debug_str_offsets");
    const auto rnglistsSec = pick(".debug_rnglists");
    const auto namesSec = pick(".debug_names");
    const auto arangesSec = pick(".debug_aranges");
    // DWARF4 type units: .debug_types is a separate section (DWARF5 type
    // units arrive inside .debug_info via DW_UT_type). pick()'s ".dwo"
    // fallback covers .debug_types.dwo — mirrors parseDwarf(ElfFile).
    const auto typesSec = pick(".debug_types");
    // .dwp package index sections are never ".dwo"-suffixed; parse them
    // whenever present so DwarfInfo::cuIndex/tuIndex expose the tables
    // even when no .dwo DIE sections accompany them — mirrors
    // parseDwarf(ElfFile).
    std::span<const uint8_t> cuIndexSec;
    std::span<const uint8_t> tuIndexSec;
    if (const auto s = img.sectionBytes(".debug_cu_index"))
        cuIndexSec = *s;
    if (const auto s = img.sectionBytes(".debug_tu_index")) tuIndexSec = *s;
    // Split-DWARF second stream: only when a plain skeleton .debug_info
    // coexists with .debug_info.dwo in the same image. When the image IS
    // a .dwp (or a lone .dwo), pick() already routed the .dwo sections
    // into the primary spans — parsing them again as `dwo` would
    // double-harvest every unit.
    DwarfDwoSections dwo;
    if (img.sectionBytes(".debug_info") &&
        img.sectionBytes(".debug_info.dwo")) {
        const auto dpick = [&](const char* name) -> std::span<const uint8_t> {
            const auto s =
                img.sectionBytes(std::string(name) + ".dwo");
            return s ? *s : std::span<const uint8_t>{};
        };
        dwo.info = dpick(".debug_info");
        dwo.types = dpick(".debug_types");
        dwo.abbrev = dpick(".debug_abbrev");
        dwo.str = dpick(".debug_str");
        dwo.lineStr = dpick(".debug_line_str");
        dwo.line = dpick(".debug_line");
        dwo.loclists = dpick(".debug_loclists");
        dwo.addr = dpick(".debug_addr");
        dwo.loc = dpick(".debug_loc");
        dwo.strOffsets = dpick(".debug_str_offsets");
        dwo.rnglists = dpick(".debug_rnglists");
        dwo.names = dpick(".debug_names");
        dwo.aranges = dpick(".debug_aranges");
    }
    return parseDwarfSections(
        infoSec, abbrevSec, strSec, lineStrSec, lineSec, loclistsSec,
        addrSec, locSec, strOffsetsSec, rnglistsSec, namesSec, arangesSec,
        cuIndexSec, tuIndexSec, dwo, {}, typesSec);
}

// DWARF register number -> dc IR register id for `arch`. Returns -1 for
// registers with no IR id (or outside the integer/FP files the emitter
// can name). RV32/RV64 DWARF numbering is the architectural x0..t6
// order, identical to the IR ids. The other arches need translation:
//
//   x86-64 DWARF : 0=rax 1=rdx 2=rcx 3=rbx 4=rsi 5=rdi 6=rbp 7=rsp
//                  8-15=r8-r15, 17-32=xmm0-15 (16=rip unmapped)
//   dc_x86 ids   : rax=1 rcx=2 rdx=3 rbx=4 rsp=5 rbp=6 rsi=7 rdi=8
//                  r8-r15=9-16, xmm0-15=0x4000-0x400F
//
//   AArch64 DWARF: 0-30=x0-x30, 31=sp, 64-95=v0-v31
//   dc_arm ids   : x0-x30=1-31, sp=33, v0-v31=0x4000-0x401F
int dwarfRegToIR(ArchId arch, uint64_t dwreg) {
    switch (arch) {
        case ArchId::RV32:
        case ArchId::RV64:
            return dwreg < 32 ? static_cast<int>(dwreg) : -1;
        case ArchId::X64: {
            // Indexed by DWARF reg number -> dc_x86 GPR64 id.
            static constexpr uint8_t kGpr[16] = {
                1, 3, 2, 4, 7, 8, 6, 5, 9, 10, 11, 12, 13, 14, 15, 16};
            if (dwreg < 16) return kGpr[dwreg];
            if (dwreg >= 17 && dwreg <= 32)
                return 0x4000 + static_cast<int>(dwreg - 17);
            return -1;
        }
        case ArchId::AARCH64:
            if (dwreg <= 30) return static_cast<int>(dwreg) + 1;
            if (dwreg == 31) return 33;  // SP
            if (dwreg >= 64 && dwreg <= 95)
                return 0x4000 + static_cast<int>(dwreg - 64);
            return -1;
        default:
            return -1;
    }
}

}  // namespace

// Parses an --arch NAME operand (see cli_internal.hpp). Defined outside
// the anonymous namespace so main.cpp can validate the flag at parse
// time.
bool parseArchHint(const std::string& name, ArchId& out) {
    std::string n = name;
    for (char& c : n)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (n == "rv32") out = ArchId::RV32;
    else if (n == "rv64") out = ArchId::RV64;
    else if (n == "x86") out = ArchId::X86;
    else if (n == "x64" || n == "x86-64" || n == "x86_64") out = ArchId::X64;
    else if (n == "arm") out = ArchId::ARM;
    else if (n == "arm64" || n == "aarch64") out = ArchId::AARCH64;
    else if (n == "sleigh") out = ArchId::SLEIGH;
    else return false;
    return true;
}

bool isElf64File(const std::string& path) {
    if (path.empty()) return false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    unsigned char hdr[5] = {};
    in.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    return in.gcount() == static_cast<std::streamsize>(sizeof(hdr)) &&
           hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' &&
           hdr[3] == 'F' && hdr[4] == 2;  // ELFCLASS64
}

bool shouldUseImageEmuPath(const CliOptions& opt) {
    if (opt.imageMode) return true;
    if (opt.rawBase) {
        return opt.archHint && *opt.archHint != ArchId::RV32;
    }
    return isElf64File(opt.path);
}

int runImagePipeline(const CliOptions& opt,
                     const std::chrono::steady_clock::time_point started) {
    if (const int rc = rejectUnsupportedImageFlags(opt); rc != 0) return rc;

    // ---- --sleigh SPEC: parse the .slaspec/.sinc spec, build the
    // SLEIGH backend, and register it under ArchId::SLEIGH. Every
    // backendFor(view.arch()) call in cfg.cpp (buildFunction +
    // discoverFunctions) and the lift path resolves through that
    // registry slot, so this one registration covers decode, format,
    // and lift for the whole run. registerArchBackend() only borrows
    // the pointer — `sleighSpec`/`sleighBackend` are function-local and
    // MUST outlive every backendFor() call below (all pipeline work,
    // including worker-thread builds, happens inside this function).
    std::unique_ptr<dc::sleigh::SleighSpec> sleighSpec;
    std::unique_ptr<dc::sleigh::SlaDecodedSpec> slaSpec;
    std::unique_ptr<dc::IArchBackend> sleighBackend;
    bool slaFileHandled = false;
    if (!opt.sleighCspecPath.empty() && opt.sleighPath.empty()) {
        std::cerr << "error: --sleigh-cspec requires --sleigh\n";
        return 2;
    }
    if (!opt.sleighVariant.empty() && opt.sleighPath.empty()) {
        std::cerr << "error: --sleigh-variant requires --sleigh\n";
        return 2;
    }
    if (!opt.sleighPath.empty()) {
        if (opt.archHint && *opt.archHint != ArchId::SLEIGH) {
            std::cerr << "error: --arch conflicts with --sleigh (the spec "
                         "defines the architecture)\n";
            return 2;
        }
        // ---- .ldefs / .pspec resolution (v8): --sleigh also accepts a
        // Ghidra .ldefs language-definition file (the file-list layer:
        // maps each <language> to its .sla/.slaspec + .pspec + .cspec
        // files, resolved relative to the .ldefs dir) or a bare .pspec
        // (processor metadata only — no instruction spec; a sibling
        // <stem>.ldefs is consulted, else this is an error). The
        // resolved instruction-spec path feeds the same .sla-magic /
        // .slaspec pipeline below.
        std::string sleighSpecPath = opt.sleighPath;
        std::string sleighCspecPath = opt.sleighCspecPath;
        // Parsed .pspec program model (v9): attached to the decoded
        // spec below so register renames/programcounter/data_space
        // reach decode+lift. Sources, in precedence order: an
        // explicit --sleigh <file>.pspec, the selected .ldefs
        // language's processorspec attribute, then (direct .sla/
        // .slaspec inputs only) a same-basename sibling .pspec — the
        // same convention parseSleighSpecFileWithCspec uses for
        // .cspec.
        dc::sleigh::SleighPspec pspecInfo;
        bool havePspec = false;
        std::string pspecPathUsed;
        bool specViaLdefs = false;
        {
            namespace fs = std::filesystem;
            const std::string& sp = opt.sleighPath;
            const bool isLdefs = sp.size() >= 6 &&
                sp.compare(sp.size() - 6, 6, ".ldefs") == 0;
            const bool isPspec = !isLdefs && sp.size() >= 6 &&
                sp.compare(sp.size() - 6, 6, ".pspec") == 0;
            if (isLdefs || isPspec) {
                specViaLdefs = true;
                std::string ldefsPath = sp;
                if (isPspec) {
                    // Parse the pspec for diagnostics, then look for a
                    // sibling <stem>.ldefs that references it.
                    auto pr = dc::sleigh::parseSleighPspecFile(sp);
                    if (!pr) {
                        std::cerr << "error: --sleigh " << sp << ": "
                                  << pr.error << "\n";
                        return 1;
                    }
                    pspecInfo = std::move(pr.value);
                    havePspec = true;
                    pspecPathUsed = sp;
                    fs::path cand = fs::path(sp).parent_path() /
                                    (fs::path(sp).stem().string() +
                                     ".ldefs");
                    std::error_code ec;
                    if (!fs::exists(cand, ec)) {
                        std::cerr << "error: --sleigh " << sp << ": .pspec "
                                     "is processor metadata only (no "
                                     "instruction spec) and no sibling "
                                     "'" << cand.filename().string()
                                  << "' was found; point --sleigh at a "
                                     ".slaspec/.sla/.ldefs file\n";
                        return 1;
                    }
                    ldefsPath = cand.generic_string();
                }
                auto lr = dc::sleigh::parseSleighLdefsFile(ldefsPath);
                if (!lr) {
                    std::cerr << "error: --sleigh " << ldefsPath << ": "
                              << lr.error << "\n";
                    return 1;
                }
                if (lr->languages.empty()) {
                    std::cerr << "error: --sleigh " << ldefsPath
                              << ": no <language> definitions\n";
                    return 1;
                }
                // Language selection: --sleigh-variant is an exact
                // variant match (selectSleighLanguage's non-empty path);
                // when it is given the .pspec processorspec heuristic is
                // skipped — the explicit variant wins. With no variant,
                // prefer variant "default", else the first — same
                // convention as selectSleighLanguage(""). When a .pspec
                // was given (and no variant), prefer the language whose
                // processorspec resolves to that file.
                //
                // .opinion auto-discovery: with no explicit variant,
                // sniff the input container's loader keys (ELF e_machine/
                // e_flags, PE machine + compiler-family secondary,
                // Mach-O cputype/subtype + Go-section secondary) and scan the
                // .ldefs directory for *.opinion files. A match refines
                // BOTH the language (full processor:endian:size:variant
                // tuple) and — via compilerSpecID below — the compiler
                // spec. It outranks the .pspec processorspec heuristic
                // because it is keyed on the actual input binary; with
                // no opinion files, no match, or an unrecognized
                // container (--raw/firmware) the selection below is
                // byte-identical to the pre-opinion path.
                const dc::sleigh::SleighLdefLanguage* lang = nullptr;
                dc::sleigh::SleighOpinionChoice opinion;
                if (opt.sleighVariant.empty() && !opt.rawBase) {
                    const auto head = readImageHead(opt.path);
                    // PE secondary probes may need section raw data
                    // past the 1 MiB head (Go build-id/buildinfo, COM
                    // descriptor). The fetch callback supplies just
                    // those ranges — lazily, only when a probe actually
                    // misses inside `head` — bounded per-range and in
                    // total so the fast path stays cheap.
                    uint64_t fetchedBytes = 0;
                    constexpr uint64_t kMaxRangeFetch = size_t{1} << 20;
                    constexpr uint64_t kMaxTotalFetch = size_t{8} << 20;
                    const dc::sleigh::SleighImageFetch fetch =
                        [&](uint64_t off, uint64_t size,
                            std::vector<uint8_t>& out) {
                            if (size == 0 || size > kMaxRangeFetch ||
                                fetchedBytes + size > kMaxTotalFetch)
                                return false;
                            out = readImageRange(opt.path, off, size);
                            fetchedBytes += out.size();
                            return !out.empty();
                        };
                    const auto keys =
                        dc::sleigh::sleighLoaderKeysFromImageFetch(
                            std::span<const uint8_t>(head.data(),
                                                     head.size()),
                            fetch);
                    if (keys.ok)
                        opinion = dc::sleigh::matchSleighOpinionForLdefs(
                            *lr, lr->dir, keys.loader, keys.primary,
                            keys.secondary);
                }
                if (opinion.matched) {
                    lang = opinion.language;
                } else if (havePspec && opt.sleighVariant.empty()) {
                    for (const auto& l : lr->languages) {
                        if (l.processorspec == sp ||
                            fs::path(l.processorspec).filename() ==
                                fs::path(sp).filename()) {
                            lang = &l;
                            break;
                        }
                    }
                }
                if (!lang)
                    lang = dc::sleigh::selectSleighLanguage(
                        *lr, opt.sleighVariant);
                if (!lang) {
                    std::cerr << "error: --sleigh " << ldefsPath;
                    if (!opt.sleighVariant.empty()) {
                        std::cerr << ": no <language> with variant '"
                                  << opt.sleighVariant
                                  << "' (available:";
                        for (const auto& l : lr->languages)
                            std::cerr << " " << l.variant;
                        std::cerr << ")\n";
                    } else {
                        std::cerr << ": no matching <language>\n";
                    }
                    return 1;
                }
                sleighSpecPath = lang->specFile();
                // The selected language's processorspec attribute is
                // the pspec source when no explicit .pspec was given
                // (Ghidra reads it per-language; two variants may share
                // one pspec, e.g. 6502/65C02).
                if (!havePspec && !lang->processorspec.empty()) {
                    auto pr2 =
                        dc::sleigh::parseSleighPspecFile(lang->processorspec);
                    if (!pr2) {
                        std::cerr << "error: --sleigh "
                                  << lang->processorspec << ": "
                                  << pr2.error << "\n";
                        return 1;
                    }
                    pspecInfo = std::move(pr2.value);
                    havePspec = true;
                    pspecPathUsed = lang->processorspec;
                }
                // Compiler spec: an opinion compilerSpecID resolves to
                // a <compiler id> of the selected language and wins;
                // otherwise the first <compiler> stays the default
                // (unchanged pre-opinion behavior).
                if (sleighCspecPath.empty()) {
                    if (opinion.matched && opinion.compiler)
                        sleighCspecPath = opinion.compiler->spec;
                    else if (!lang->compilers.empty())
                        sleighCspecPath = lang->compilers.front().spec;
                }
                if (opinion.matched) {
                    std::cerr << "sleigh-opinion: " << opinion.opinionPath
                              << ": loader '" << opinion.rule.loader
                              << "' primary '" << opinion.rule.primary
                              << "' -> " << lang->id;
                    if (opinion.compiler)
                        std::cerr << " compiler '"
                                  << opinion.compiler->id << "'";
                    std::cerr << "\n";
                }
                std::cerr << "sleigh-ldefs: " << ldefsPath << ": language '"
                          << lang->id << "' (" << lang->description << ")"
                          << " -> " << sleighSpecPath;
                if (havePspec)
                    std::cerr << " [pspec: pc="
                              << (pspecInfo.hasProgramCounter
                                      ? pspecInfo.programCounter
                                      : std::string("?"))
                              << ", " << pspecInfo.registers.size()
                              << " registers, "
                              << pspecInfo.defaultSymbols.size()
                              << " symbols, "
                              << pspecInfo.memoryBlocks.size()
                              << " memory blocks]";
                if (lr->languages.size() > 1)
                    std::cerr << " (" << lr->languages.size()
                              << " languages defined; "
                              << lang->variant << " selected)";
                std::cerr << "\n";
                if (lang->specIsSlaBinary())
                    std::cerr << "sleigh-ldefs: no .slaspec source; using "
                                 "compiled .sla '" << lang->slafile << "'\n";
            }
        }
        if (!opt.sleighVariant.empty() && !specViaLdefs) {
            std::cerr << "error: --sleigh-variant only applies when "
                         "--sleigh names a .ldefs (or a .pspec resolved "
                         "through a sibling .ldefs)\n";
            return 1;
        }
        // Same-basename sibling .pspec for DIRECT .sla/.slaspec inputs
        // (no .ldefs involved): mirrors the .cspec auto-discovery in
        // parseSleighSpecFileWithCspec. "x.sla"/"x.slaspec"/"x.spec"
        // all map to "x.pspec"; an extensionless path maps to
        // "<path>.pspec".
        if (!havePspec && !specViaLdefs) {
            namespace fs = std::filesystem;
            fs::path cand = fs::path(sleighSpecPath);
            cand.replace_extension(".pspec");
            if (cand == fs::path(sleighSpecPath))
                cand += ".pspec";
            std::error_code ec;
            if (fs::exists(cand, ec) && !ec) {
                auto pr = dc::sleigh::parseSleighPspecFile(
                    cand.generic_string());
                if (!pr) {
                    std::cerr << "error: --sleigh " << cand.generic_string()
                              << ": " << pr.error << "\n";
                    return 1;
                }
                pspecInfo = std::move(pr.value);
                havePspec = true;
                pspecPathUsed = cand.generic_string();
            }
        }
        // Compiled .sla spec: inventory via the packed-element reader,
        // then decode constructors/decision trees/p-code templates via
        // dc/sla_decode.hpp and run the pipeline through SlaBackend.
        {
            std::ifstream slaProbe(sleighSpecPath, std::ios::binary);
            char magic[4] = {};
            slaProbe.read(magic, 4);
            if (slaProbe.gcount() == 4 && magic[0] == 's' &&
                magic[1] == 'l' && magic[2] == 'a') {
                auto slaRes = dc::sleigh::parseSlaFile(sleighSpecPath);
                if (!slaRes) {
                    std::cerr << "error: --sleigh " << sleighSpecPath
                              << ": compiled .sla spec — " << slaRes.error
                              << "\n";
                    return 1;
                }
                auto decRes = dc::sleigh::decodeSlaSpec(*slaRes);
                if (!decRes) {
                    std::cerr << "error: --sleigh " << sleighSpecPath
                              << ": .sla decode — " << decRes.error << "\n";
                    return 1;
                }
                slaSpec = std::make_unique<dc::sleigh::SlaDecodedSpec>(
                    std::move(decRes.value));
                // Attach the .pspec program model BEFORE the backend is
                // built: register renames feed the lazy per-spec
                // register file (slaArchInfo/lift regName), and
                // programcounter/data_space feed the lift.
                if (havePspec) {
                    slaSpec->hasPspec = true;
                    slaSpec->pspec = pspecInfo;
                }
                const auto& ds = *slaSpec;
                // Inventory: spaces, symbol-kind histogram, subtable
                // constructor counts, and a p-code op histogram over all
                // main templates.
                size_t nCtors = 0, nOps = 0, nSubtables = 0;
                std::unordered_map<int, size_t> opHist;
                for (const auto& s : ds.symbols) {
                    if (s.kind == dc::sleigh::SlaSymKind::Subtable) {
                        ++nSubtables;
                        nCtors += s.ctors.size();
                        for (const auto& c : s.ctors)
                            if (c.hasTempl) {
                                nOps += c.templ.ops.size();
                                for (const auto& o : c.templ.ops)
                                    ++opHist[o.opcode];
                            }
                    }
                }
                std::cerr << "sleigh: " << sleighSpecPath << ": "
                          << slaRes->describe() << "\n"
                          << "sleigh-sla: " << ds.spaces.size() << " spaces, "
                          << ds.symbols.size() << " symbols ("
                          << nSubtables << " subtables, " << nCtors
                          << " constructors, " << nOps << " p-code ops)\n";
                // Constructor listing (first 40).
                size_t shown = 0;
                for (const auto& s : ds.symbols) {
                    if (s.kind != dc::sleigh::SlaSymKind::Subtable)
                        continue;
                    for (size_t ci = 0; ci < s.ctors.size(); ++ci) {
                        if (shown >= 40) break;
                        const auto& c = s.ctors[ci];
                        std::cerr << "  " << s.name << "[" << ci << "]: "
                                  << c.operands.size() << " operands, min "
                                  << c.minLength << " bytes, "
                                  << (c.hasTempl ? c.templ.ops.size() : 0)
                                  << " ops, " << c.named.size()
                                  << " named sections\n";
                        ++shown;
                    }
                    if (shown >= 40) break;
                }
                if (nCtors > shown)
                    std::cerr << "  ... " << (nCtors - shown)
                              << " more constructors\n";
                // Top p-code opcodes.
                std::vector<std::pair<int, size_t>> tops(opHist.begin(),
                                                      opHist.end());
                std::sort(tops.begin(), tops.end(),
                          [](const auto& a, const auto& b) {
                              return a.second > b.second;
                          });
                std::cerr << "sleigh-sla p-code op histogram:";
                for (size_t i = 0; i < tops.size() && i < 12; ++i) {
                    const char* nm = dc::sleigh::SlaDecodedSpec::pcodeOpName(
                        tops[i].first);
                    std::cerr << " " << (nm ? nm : "?") << "=" << tops[i].second;
                }
                std::cerr << "\n";
                std::cerr << "sleigh-sla: lift covers the int/float/call/"
                             "branch p-code subset; unsupported ops and "
                             "delay-slot/cross-build/context-commit "
                             "directives decode to diagnostics/opaque "
                             "markers\n";
                sleighBackend = dc::sleigh::makeSlaBackend(*slaSpec);
                dc::registerArchBackend(ArchId::SLEIGH, *sleighBackend);
                slaFileHandled = true;
                // Fall through to the normal image load + decompile.
            }
        }
        if (!slaFileHandled) {
        auto specRes = sleighCspecPath.empty()
            ? dc::sleigh::parseSleighSpecFile(sleighSpecPath)
            : dc::sleigh::parseSleighSpecFileWithCspec(
                  sleighSpecPath, sleighCspecPath);
        if (!specRes) {
            // Parser diagnostics already carry file:line prefixes.
            std::cerr << "error: --sleigh " << sleighSpecPath << ": "
                      << specRes.error << "\n";
            return 1;
        }
        sleighSpec = std::make_unique<dc::sleigh::SleighSpec>(
            std::move(specRes.value));
        // Same .pspec attachment for the .slaspec path: archInfo()
        // applies register renames to RegisterFile names and to cspec
        // register-name resolution.
        if (havePspec)
            sleighSpec->pspec =
                std::make_shared<dc::sleigh::SleighPspec>(pspecInfo);
        sleighBackend = dc::sleigh::makeSleighBackend(*sleighSpec);
        dc::registerArchBackend(ArchId::SLEIGH, *sleighBackend);
        std::cerr << "sleigh: " << sleighSpecPath << ": "
                  << sleighSpec->tokens.size() << " tokens, "
                  << sleighSpec->patterns.size() << " patterns, "
                  << sleighSpec->registers.size() << " registers"
                  << (sleighSpec->hasCspec ? " +cspec" : "") << ", "
                  << (sleighSpec->bigEndian ? "big" : "little")
                  << "-endian " << sleighSpec->addrBits << "-bit\n";
        }
        // Report what the attached .pspec actually changes downstream.
        if (havePspec) {
            size_t nRename = 0, nAlias = 0, nHidden = 0;
            for (const auto& r : pspecInfo.registers) {
                if (!r.rename.empty()) ++nRename;
                if (!r.alias.empty()) ++nAlias;
                if (r.hidden) ++nHidden;
            }
            std::cerr << "sleigh-pspec: " << pspecPathUsed
                      << " attached: pc="
                      << (pspecInfo.hasProgramCounter
                              ? pspecInfo.programCounter
                              : std::string("-"))
                      << ", " << nRename << " renames, " << nAlias
                      << " aliases, " << nHidden << " hidden, "
                      << pspecInfo.defaultSymbols.size()
                      << " default symbols, "
                      << pspecInfo.memoryBlocks.size()
                      << " memory blocks\n";
        }
    }

    // ---- load: generic image dispatcher (ELF32 included — --image on an
    // ELF32 file goes through fromElf + ImageProgramView, which is a
    // supported reduced-feature path) ----
    Result<BinaryImage> imgRes;
    if (opt.rawBase) {
        RawImageOptions rawOpts;
        rawOpts.base = *opt.rawBase;
        if (opt.archHint) rawOpts.arch = *opt.archHint;
        imgRes = BinaryImage::loadRawImage(opt.path, rawOpts);
    } else {
        imgRes = BinaryImage::load(opt.path);
    }
    if (!imgRes) {
        std::cerr << "error: " << imgRes.error << "\n";
        return 1;
    }
    BinaryImage img = std::move(imgRes.value);

    // --sleigh: the spec IS the architecture — force the image's arch id
    // to SLEIGH regardless of what the container/raw hint recorded, so
    // ImageProgramView::arch() (and every backendFor() keyed on it)
    // resolves to the registered SleighBackend.
    if (sleighBackend) img.setArch(ArchId::SLEIGH);

    // ---- --rename phase A: image symbol/import tables (pre-view, so the
    // names flow into ImageProgramView's converted records). Runs before
    // plugin loading so the bridge's ScriptContext copy sees the renamed
    // names in its function queries. Stripped images have no image
    // symbols: renames that match nothing there are deferred and applied
    // to the discoverFunctions() result afterwards (same precedence as
    // the ELF path — symbol tables first, discovered copies second).
    std::vector<std::pair<std::string, std::string>> deferredRenames;
    for (const auto& [oldName, newName] : opt.renames) {
        Addr renameAddr = 0;
        const bool oldIsAddr = parseAddress(oldName, renameAddr);
        auto hits = collectImageRenameHits(img, oldName, false, 0);
        const bool byAddr = hits.empty() && oldIsAddr;
        if (byAddr) hits = collectImageRenameHits(img, oldName, true, renameAddr);
        if (hits.empty()) {
            deferredRenames.emplace_back(oldName, newName);
            continue;
        }
        if (const int rc =
                applyImageRename(img, oldName, newName, hits, byAddr,
                                 renameAddr);
            rc != 0)
            return rc;
    }

    // ---- --plugin FILE (repeatable): PluginBridge wraps a COPY of img
    // in a ScriptContext and binds the PluginManager to it BEFORE
    // loading, so dc_plugin_init sees a live host — image/function
    // queries, hook subscriptions, and the v2 mutation callbacks all
    // work, and API-v3 plugins can still call
    // register_arch_backend_v2 to land an IArchBackend in the
    // backendFor() registry (arch ids 7..15) ahead of the arch gate
    // below. Registered IR observer passes run per function just
    // before emitProgram (see the plugins.runFunction loop there);
    // mutations stay session-only on this path (--db-decompile is
    // ELF-only), so add_comment reports DC_PLUGIN_ERR_UNSUPPORTED.
    //
    // LIFETIME: `plugins` is function-local like sleighSpec/
    // sleighBackend — its destructor unloadAll()s the DLLs and
    // tombstones the leaked PluginArchBackend adapters, so it MUST
    // outlive every backendFor() call below (all worker-thread builds
    // join inside this function).
    PluginBridge plugins;
    if (!opt.pluginPaths.empty()) {
        const int pluginRc = plugins.init(img, opt.pluginPaths, "");
        if (pluginRc != 0) return pluginRc;
    }

    // ---- arch gate: ArchInfo descriptor (RV32/RV64/X64/AARCH64 have
    // static ones via archById). A missing descriptor means no STATIC
    // arch — but dynamic backends may still serve the id: ArchId::SLEIGH
    // resolves through the just-registered SleighBackend, and plugin
    // arch ids 7..15 resolve through the PluginArchBackend adapters
    // --plugin registered. backendFor() is the single lookup both go
    // through (it consults the self-registration registry for every id
    // the hardcoded switch doesn't cover), so one fallback covers both.
    const ArchInfo* archPtr = archById(img.arch());
    if (!archPtr) {
        if (const dc::IArchBackend* be = dc::backendFor(img.arch()))
            archPtr = &be->archInfo();
    }
    if (!archPtr) {
        const int archNum = static_cast<int>(img.arch());
        if (img.arch() == ArchId::SLEIGH) {
            std::cerr << "error: --image: arch 'sleigh' requires --sleigh "
                         "SPEC (a SLEIGH spec file)\n";
        } else if (archNum >= 7 && archNum <= 15) {
            std::cerr << "error: --image: no backend registered for plugin "
                         "arch id " << archNum << " in '" << opt.path
                      << "' (load one with --plugin FILE)\n";
        } else {
            std::cerr << "error: --image: unsupported architecture (arch id "
                      << archNum << ") in '" << opt.path << "'\n";
        }
        return 1;
    }
    const ArchInfo& arch = *archPtr;

    // dc_x86/dc_arm are static libraries: their IArchBackend TUs (and the
    // backendFor self-registration) are only linked when something
    // references them. Touch the singletons so images resolve through
    // backendFor() like every other architecture.
    if (img.arch() == ArchId::X64) (void)dc::x64Backend();
    if (img.arch() == ArchId::AARCH64) (void)dc::arm64Backend();

    // ---- --rename phase A already ran above (before plugin loading so
    // the bridge's ScriptContext copy sees the renamed names); deferred
    // renames resolve after the enrichment pass below so they can also
    // hit pclntab-added entries (explicit user intent always wins —
    // enrichment itself never touches non-fallback spellings).

    // ---- naming enrichment: pre-view consolidation ----
    // PE/Mach-O inventories are NEVER empty: .pdata and
    // LC_FUNCTION_STARTS mint fn_<hex> entries into img.symbols at load
    // time. Gating enrichment on an empty inventory (the previous
    // shape) therefore made it unreachable on exactly those formats,
    // and even ungated renames had nowhere to land — ImageProgramView
    // snapshots its symbol tables at construction and the CLI-local
    // `discovered` list is empty for symbolized images. So every
    // channel derives names inside one probe scope here and applies
    // them to img.symbols BEFORE the authoritative snapshot exists.
    // Renames touch fallback spellings only (fn_<hex>/sub_*/entry per
    // isSigFallbackName); explicit names — symtabs, exports, --rename —
    // always win. Precedence among channels is seeding order (first
    // emplace wins): pclntab > PDB > DWARF names > vtable/RTTI > --sig
    // > metadb.
    std::vector<ElfSymbol> discovered;  // traversal-discovery storage
    LanguageInfo lang;
    PdbImageInfo pdb;
    std::string pdbHint;
    std::vector<dc::VtableInfo> vtInfos;
    SigCorpusAny sigCorpus;
    std::vector<SigHit> sigHits;
    bool sigLoaded = false;
    SigCorpusAny metaCorpus;
    std::vector<SigHit> metaHits;
    size_t metaAmbiguous = 0;
    size_t metaRenamed = 0;
    size_t metaTypesApplied = 0;
    // addr -> serialized functions.proto extras, applied as
    // fallback-only seeds after the emission-metadata merge below.
    std::unordered_map<dc::Addr, std::vector<uint8_t>> metaTypeSeeds;
    bool metaLoaded = false;

    // ---- DWARF debug sections (ELF64/ELF32-via---image): parsed lazily,
    // once, and shared between the .debug_names seeding below and the
    // emission-metadata merge near the end. parseImageDwarf is a no-op
    // (empty DwarfInfo) when the image carries no usable .debug_* bytes.
    std::optional<dc::DwarfInfo> dwarfInfo;
    const auto ensureImageDwarf = [&img,
                                   &dwarfInfo]() -> const dc::DwarfInfo* {
        if (!dwarfInfo) dwarfInfo = parseImageDwarf(img);
        return dwarfInfo ? &*dwarfInfo : nullptr;
    };

    {
        // The probe view is a temporary read-only lens for the
        // table-driven channels — pclntab parsing, traversal discovery,
        // signature matching. It dies at the end of this scope; the
        // authoritative view below snapshots the enriched tables.
        ImageProgramView probe(img);

        // Language detection (Go pclntab / Rust fingerprint — see
        // heuristics.cpp). One stderr line per invocation, printed at
        // the bottom with the other hints; the Rust result also feeds
        // string-slice recovery below.
        lang = detectLanguage(probe);

        // PDB enrichment for PE images (no-op for every other format or
        // a missing PDB): publics/procedures seed the name map below
        // and LF_PROCEDURE signatures fill SigOverride fields later.
        pdb = loadImagePdb(img, opt.path);
        if (pdb.loaded) {
            pdbHint = "pdb: " + pdb.path + " (" +
                      std::to_string(pdb.publics) + " publics, " +
                      std::to_string(pdb.functions) + " functions, " +
                      std::to_string(pdb.modules) + " modules)";
        }

        // Inventory coverage: function-kind entries already in the
        // image table. pclntab entries nothing covers — leaf functions
        // without unwind info on PE — become additions below (a real
        // inventory gain, not just renames).
        std::unordered_set<Addr> covered;
        for (const auto& s : img.symbols) {
            if (s.kind == SymbolKind::Function) covered.insert(s.value);
        }

        // addr -> name seeds, precedence-resolved (first emplace wins);
        // provenance tracks which channel claimed each address for the
        // metadb report's rename count.
        std::unordered_map<Addr, std::string> wanted;
        std::unordered_map<Addr, int> seededBy;
        int seedChannel = 0;
        const auto seed = [&](Addr a, const std::string& n) {
            if (a == 0 || n.empty()) return;
            if (isGeneratedSymbolName(n) ||
                isGeneratedSymbolName(sanitizeName(n)))
                return;
            if (wanted.emplace(a, n).second) seededBy.emplace(a, seedChannel);
        };

        // Go pclntab — authoritative names + extents for Go images.
        std::vector<ElfSymbol> goAdditions;
        seedChannel = 1;
        if (lang.go) {
            std::vector<ElfSymbol> goSyms;
            goPclnFunctions(*lang.go, goSyms, probe);
            for (const ElfSymbol& g : goSyms) {
                seed(g.value, g.name);
                if (!covered.count(g.value)) {
                    covered.insert(g.value);
                    goAdditions.push_back(g);
                }
            }
        }

        // Traversal discovery — only when nothing else inventories the
        // image at all (stripped non-Go). Results stay CLI-local in
        // `discovered` (same as before); they carry no names beyond
        // sub_<hex> fallbacks.
        if (covered.empty()) {
            if (auto disc = discoverFunctions(probe); disc) {
                discovered = std::move(disc.value);
            }
        }

        // PDB publics/procedures.
        seedChannel = 2;
        if (pdb.loaded) {
            for (const auto& [addr, name] : pdb.names) seed(addr, name);
        }

        // DWARF5 .debug_names — same section probe as before so
        // non-DWARF5 images skip the parse entirely.
        seedChannel = 3;
        if (img.sectionBytes(".debug_names") ||
            img.sectionBytes(".debug_names.dwo")) {
            if (const dc::DwarfInfo* d = ensureImageDwarf()) {
                for (const auto& [addr, cands] : d->funcNames) {
                    seed(addr, pickDwarfFuncName(cands));
                }
            }
        }

        // RTTI vtable seeds; vtInfos is kept for emitProgram's vtable
        // devirtualization annotation.
        seedChannel = 4;
        {
            dc::RttiInventory rttiInv = dc::scanRtti(img);
            for (const dc::VtableNameSeed& s :
                 dc::vtableFunctionNames(rttiInv)) {
                seed(s.addr, s.name);
            }
            if (!rttiInv.vtables.empty())
                vtInfos = dc::collectVtables(rttiInv);
        }

        // Signature-match candidates the probe inventory does not
        // cover: pclntab additions plus traversal discovery.
        std::vector<ElfSymbol> matchExtras = goAdditions;
        matchExtras.insert(matchExtras.end(), discovered.begin(),
                           discovered.end());

        // ---- --sig FILE: signature-corpus matching. Hits arrive
        // score-sorted, so the first seed per address is the best one.
        // --reproj defers to reprojBuildCore (Sig-priority names inside
        // the database).
        seedChannel = 5;
        if (!opt.sigPath.empty() && opt.reprojPath.empty()) {
            int sigCode = 0;
            if (!loadSigCorpusAny(opt.sigPath, sigCorpus, sigCode))
                return sigCode;
            SigCandidateView sigView(probe, matchExtras);
            auto hits = matchSigCorpusAny(sigView, sigCorpus);
            if (!hits) {
                std::cerr << "error: --sig " << opt.sigPath << ": "
                          << hits.error << "\n";
                return 1;
            }
            for (const SigHit& h : *hits) seed(h.addr, h.name);
            sigHits = std::move(*hits);
            sigLoaded = true;
        }

        // ---- --meta-import FILE: function-metadata DB — same matching
        // as --sig, seeded last so every other channel keeps precedence.
        seedChannel = 6;
        if (!opt.metaImportPath.empty() && opt.reprojPath.empty()) {
            SigCandidateView metaView(probe, matchExtras);
            MetaImportOutcome mo;
            const int metaRc =
                runMetaImportMatch(opt.metaImportPath, metaView, mo);
            if (metaRc != 0) return metaRc;
            for (const SigHit& h : mo.hits) seed(h.addr, h.name);
            metaCorpus = std::move(mo.corpus);
            metaHits = std::move(mo.hits);
            metaAmbiguous = mo.ambiguous;
            for (const SigHit& h : metaHits) {
                if (h.entryIndex == static_cast<size_t>(-1) ||
                    h.entryIndex >= mo.typeSeeds.size())
                    continue;
                const std::vector<uint8_t>& blob = mo.typeSeeds[h.entryIndex];
                if (!blob.empty()) metaTypeSeeds.emplace(h.addr, blob);
            }
            metaLoaded = true;
        }

        // ---- application: rename fallback-spelled entries wherever
        // they live — image tables first, traversal discovery second —
        // then append pclntab additions to the image table so the
        // authoritative view inventories them like any other function.
        // taken/used dedup mirrors renameFallbackFunctions: a name
        // already carried by any live symbol is never duplicated, and
        // two addresses never receive the same name.
        {
            std::unordered_set<std::string> taken;
            const auto addTaken = [&](const std::string& n) {
                taken.insert(n);
                taken.insert(sanitizeName(n));
            };
            for (const auto& s : img.symbols) addTaken(s.name);
            for (const auto& s : img.imports) addTaken(s.name);
            for (const auto& s : discovered) addTaken(s.name);
            std::unordered_set<std::string> used;
            const auto tryRename = [&](std::string& cur, Addr value) {
                if (!isSigFallbackName(cur, value)) return;
                const auto it = wanted.find(value);
                if (it == wanted.end()) return;
                const std::string& n = it->second;
                const std::string san = sanitizeName(n);
                if (used.count(n) || used.count(san) || taken.count(n) ||
                    taken.count(san))
                    return;
                cur = n;
                used.insert(n);
                used.insert(san);
                const auto pit = seededBy.find(value);
                if (pit != seededBy.end() && pit->second == 6)
                    ++metaRenamed;
            };
            for (auto& s : img.symbols) {
                if (s.kind == SymbolKind::Function)
                    tryRename(s.name, s.value);
            }
            for (auto& d : discovered) tryRename(d.name, d.value);
        }
        for (const ElfSymbol& g : goAdditions) {
            ImageSymbol is;
            is.name = g.name;
            is.value = g.value;
            is.size = g.size;
            is.kind = SymbolKind::Function;
            img.symbols.push_back(std::move(is));
        }

        // ---- --rename phase B: deferred renames retry against the
        // enriched image tables first (pclntab-added entries included),
        // then the traversal-discovery list — same name-then-address
        // precedence as phase A. User renames are not fallback-gated:
        // they overwrite whatever they match, enrichment names included.
        if (!deferredRenames.empty()) {
            std::vector<std::pair<std::string, std::string>> stillDeferred;
            for (const auto& [oldName, newName] : deferredRenames) {
                Addr renameAddr = 0;
                const bool oldIsAddr = parseAddress(oldName, renameAddr);
                auto hits = collectImageRenameHits(img, oldName, false, 0);
                const bool byAddr = hits.empty() && oldIsAddr;
                if (byAddr)
                    hits = collectImageRenameHits(img, oldName, true,
                                                  renameAddr);
                if (!hits.empty()) {
                    if (const int rc =
                            applyImageRename(img, oldName, newName, hits,
                                             byAddr, renameAddr);
                        rc != 0)
                        return rc;
                } else {
                    stillDeferred.emplace_back(oldName, newName);
                }
            }
            if (!stillDeferred.empty()) {
                const int rc = applyDiscoveredRename(stillDeferred,
                                                     discovered, img);
                if (rc != 0) return rc;
            }
        }
    }

    // ---- authoritative view: snapshots the enriched image tables.
    // Every consumer below — inventories, buildFunction header names,
    // emission call-site naming, xrefs, call-graph queries — resolves
    // through this one object. ----
    ImageProgramView view(img);

    std::unique_ptr<ProgramView> rustView;
    if (lang.kind == LanguageInfo::Kind::Rust) {
        rustView = rustAugmentedView(view, lang.rust);
    }
    const ProgramView& stringView = rustView ? *rustView : view;

    // ---- function list: the enriched image inventory, else traversal
    // discovery, else the bare entry point (same fallback chain as
    // buildContext). ----
    std::vector<const ElfSymbol*> functions;
    {
        auto ptrs = view.functions();
        functions = std::move(ptrs);
    }
    ElfSymbol fallback;
    if (functions.empty()) {
        for (const auto& sym : discovered) functions.push_back(&sym);
        if (functions.empty()) {
            fallback.name = "entry";
            fallback.value = view.entry();
            fallback.size = 0;
            functions.push_back(&fallback);
        }
    }

    // ---- --sig-build FILE: corpus export over the same candidate set
    // --sig matches — SigCandidateView exposes the CLI-local discovery
    // list (ImageProgramView::discoveredSymbols() is always empty).
    // Independent of --func/--all: a corpus covers every discovered
    // function. Runs before the inventory early-returns and the --reproj
    // dispatch below, so it composes with both.
    {
        std::unique_ptr<SigCandidateView> buildView;
        const ProgramView* buildPv = &view;
        if (!discovered.empty()) {
            buildView =
                std::make_unique<SigCandidateView>(view, discovered);
            buildPv = buildView.get();
        }
        const int sigBuildRc = runSigBuildExport(opt, *buildPv);
        if (sigBuildRc != 0) return sigBuildRc;
    }

    // ---- --meta-export FILE: function-metadata DB over the same
    // post-naming candidate set (metadb.cpp). --reproj exports from the
    // database's own function names inside reprojBuildCore instead.
    // Inventory flags return before the --type/PDB/DWARF merge below, so
    // they keep this early (type-less) export; decompile-path runs defer
    // to the post-merge export further down, which carries the fully
    // merged type channels in each record's "types" payload.
    const bool metaExportInventory =
        opt.list || opt.jsonOut || opt.fidOut || opt.entropyReport ||
        opt.rttiReport || !opt.unpackEntry.empty() || opt.listObjects ||
        opt.listStrings || !opt.emulateWanted.empty();
    if (opt.reprojPath.empty() && metaExportInventory) {
        std::unique_ptr<SigCandidateView> metaBuildView;
        const ProgramView* metaPv = &view;
        if (!discovered.empty()) {
            metaBuildView =
                std::make_unique<SigCandidateView>(view, discovered);
            metaPv = metaBuildView.get();
        }
        const int metaRc = runMetaExport(opt, *metaPv, functions);
        if (metaRc != 0) return metaRc;
    }

    // ---- inventory flags (same precedence as runPipeline) ----
    if (opt.list) {
        printList(functions);
        return 0;
    }
    if (opt.jsonOut) {
        std::cout << "{\n  \"entry\": \"0x" << std::hex << std::setw(8)
                  << std::setfill('0') << view.entry() << std::dec
                  << std::setfill(' ') << "\",\n  \"functions\": [\n";
        for (size_t i = 0; i < functions.size(); ++i) {
            const ElfSymbol* sym = functions[i];
            std::cout << "    {\"name\": \"" << jsonEscape(sym->name)
                      << "\", \"addr\": \"0x" << std::hex << std::setw(8)
                      << std::setfill('0') << sym->value << std::dec
                      << std::setfill(' ') << "\", \"size\": " << sym->size
                      << "}" << (i + 1 < functions.size() ? "," : "")
                      << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }
    if (opt.fidOut) {
        for (const ElfSymbol* sym : functions) {
            uint64_t h = 14695981039346656037ull;
            if (auto bytes = view.view(sym->value, sym->size); bytes) {
                for (const uint8_t b : *bytes) {
                    h ^= b;
                    h *= 1099511628211ull;
                }
            }
            std::cout << sym->name << " @ 0x" << std::hex << sym->value
                      << std::dec << " (" << sym->size << " bytes) fid=0x"
                      << std::hex << std::setw(16) << std::setfill('0') << h
                      << std::dec << std::setfill(' ') << "\n";
        }
        return 0;
    }
    if (opt.entropyReport) {
        printEntropyReport(view);
        return 0;
    }

    // ---- call-graph queries: buildCallGraph/runCallGraphQueries consume
    // the ProgramView directly (same shared handling as the ELF
    // pipeline). The graph is built once here — unlike the ELF pipeline's
    // per-context cache there is exactly one query per invocation.
    if (opt.listCallees || opt.listCallers || opt.pathQuery || opt.dotOut) {
        CallGraph graph = buildCallGraph(view, functions);
        return runCallGraphQueries(opt, graph, view, functions);
    }
    if (opt.rttiReport) {
        // Native path: `img` is already the BinaryImage scanRtti wants
        // (string scan over materialized segments + symbol fold-in +
        // pointer-graph correlation).
        int rc = printRttiReport(img);
        // One inventory feeds both the vtable->function decoding section
        // (dc/rtti.cpp formatRttiMethodReport) and the per-function
        // this-type attribution below: each function symbol is lifted
        // and simplified so attributeThisType can prove a vtable store
        // through the entry this-pointer register. --rtti is an
        // inventory mode, so the extra per-function IR work only runs
        // under the flag.
        dc::RttiInventory rttiInv = dc::scanRtti(img);
        std::string methods = dc::formatRttiMethodReport(rttiInv);
        if (!methods.empty()) std::cout << methods;
        if (!rttiInv.vtables.empty()) {
            std::vector<dc::RttiThisAttribution> attrs;
            for (const ElfSymbol* sym : functions) {
                auto fn = dc::buildFunction(view, *sym);
                if (!fn) continue;
                dc::simplifyFunction(*fn, arch);
                if (auto a = dc::attributeThisType(*fn, rttiInv, arch)) {
                    a->functionName = sym->name;
                    attrs.push_back(std::move(*a));
                }
            }
            std::string tt = dc::formatRttiThisTypeReport(attrs);
            if (!tt.empty()) std::cout << tt;
        }
        return rc;
    }
    if (!opt.unpackEntry.empty()) {
        return runUnpackCli(opt, view);
    }
    if (opt.listObjects) {
        std::vector<const ElfSymbol*> objects;
        for (const auto& sym : view.objects()) objects.push_back(&sym);
        printList(objects);
        return 0;
    }
    if (opt.listStrings) {
        for (const auto& str : stringView.strings()) {
            std::cout << "0x" << std::hex << str.addr << std::dec << "  \"";
            for (const char ch : str.text) {
                switch (ch) {
                    case '\n': std::cout << "\\n"; break;
                    case '\t': std::cout << "\\t"; break;
                    case '\r': std::cout << "\\r"; break;
                    case '"': std::cout << "\\\""; break;
                    case '\\': std::cout << "\\\\"; break;
                    default: std::cout << ch; break;
                }
            }
            std::cout << "\"\n";
        }
        return 0;
    }

    // ---- --emulate: run the image under an execution engine. AArch64,
    // x86-64 and RV64 images run Arm64Emu/X64Emu/Rv64Emu over the
    // materialized segments; RV32 ELF/raw inputs reuse the ELF32
    // Emulator via a side ElfFile load; other arches fail cleanly.
    // Runs after the inventory flags (same precedence as runPipeline)
    // and before --reproj.
    if (!opt.emulateWanted.empty()) {
        return runImageEmulate(opt, img, view, functions, discovered, arch);
    }

    // ---- --reproj FILE: Analyzer consumes ProgramView directly; the
    // already-loaded BinaryImage supplies import + fingerprinting. ----
    if (!opt.reprojPath.empty()) {
        if (!opt.pluginPaths.empty()) {
            std::cerr << "note: --plugin passes/hooks/mutations run during "
                         "decompilation only; --reproj analyzes without "
                         "decompiling, so plugin passes do not run\n";
        }
        return runReprojBuildImage(
            opt, img, view, discovered.empty() ? nullptr : &discovered);
    }

    // ---- --retypes FILE: parse the archive so --type SIG tokens can
    // name its typedefs/tags; aggregate-typed params also produce
    // StructOverrides (no DWARF/PDB struct metadata exists on this
    // path, so --type-derived layouts apply unconditionally). ----
    std::optional<dc::RetypesArchive> retypes;
    RetypeVocab retypeVocab;
    const RetypeVocab* retypeVocabPtr = nullptr;
    if (!opt.retypesPath.empty()) {
        dc::RetypesArchive arch;
        int retypesCode = 0;
        if (!loadRetypesFile(opt.retypesPath, arch, retypesCode))
            return retypesCode;
        retypes.emplace(std::move(arch));
        buildRetypeVocab(*retypes, retypeVocab);
        retypeVocabPtr = &retypeVocab;
    }
    dc::StructOverrides structOverrides;
    std::unordered_map<Addr, std::vector<dc::TypeId>> retypeParamTypes;

    // ---- --type FUNC=SIG overrides (keyed by function address, same as
    // the ELF path) ----
    dc::TypeOverrides typeOverrides;
    for (const auto& [funcName, sigSpec] : opt.typeSpecs) {
        Addr addr = 0;
        int code = 0;
        const ElfSymbol* sym = nullptr;
        if (parseAddress(funcName, addr)) {
            if (const ElfSymbol* containing =
                    imageFunctionAt(view, discovered, addr)) {
                addr = containing->value;
            } else {
                std::cerr << "error: --type: no function at " << funcName
                          << "\n";
                return 1;
            }
        } else {
            sym = resolveImageFunction(view, functions, discovered, funcName,
                                       code);
            if (!sym) return code;
            addr = sym->value;
        }
        dc::SigOverride override;
        std::vector<dc::TypeId> paramTypes;
        std::string sigError;
        if (!parseSigOverride(sigSpec, override, sigError, retypeVocabPtr,
                              &paramTypes)) {
            std::cerr << "error: --type " << funcName << ": " << sigError
                      << "\n";
            return 2;
        }
        typeOverrides[addr] = override;
        if (override.hasParams && !paramTypes.empty())
            retypeParamTypes[addr] = std::move(paramTypes);
    }

    // --retypes-derived struct overrides: --type params naming archive
    // aggregates get member names/offsets for the emitter's recovered
    // structs (same StructOverride shape the ELF path's DWARF merge
    // produces). Register indices follow the image's calling conv.
    if (retypes) {
        for (const auto& [addr, tids] : retypeParamTypes) {
            for (size_t i = 0; i < tids.size() &&
                                i < arch.conv.intArgRegs.size(); ++i) {
                if (tids[i] == dc::kInvalidTypeId) continue;
                dc::StructOverride so;
                if (!retypeStructOverride(*retypes, tids[i], so)) continue;
                structOverrides[addr][arch.conv.intArgRegAt(
                    static_cast<int>(i))] = std::move(so);
            }
        }
    }

    // --retypes-out FILE: export the type vocabulary in effect. The
    // --image path has no DWARF lattice and PDB signatures are strings,
    // not TypeIds — the --retypes archive's factory is the whole
    // vocabulary (an empty header-only archive when --retypes is absent).
    // --reproj returned earlier: its type store is opaque blobs.
    if (!opt.retypesOutPath.empty()) {
        const int rc = exportRetypesFile(
            opt.retypesOutPath, retypes ? &*retypes : nullptr, nullptr);
        if (rc != 0) return rc;
    }

    // ---- PDB signatures: fill SigOverride fields --type left unset ----
    for (const auto& [addr, psig] : pdb.sigs) {
        if (typeOverrides.count(addr)) continue;  // explicit --type wins
        dc::SigOverride o;
        if (psig.hasRetType) {
            o.hasRetType = true;
            o.retType = psig.retType;
        }
        if (psig.returnsVoid) o.returnsValue = false;
        if (psig.paramsComplete) {
            o.hasParams = true;
            o.params = psig.params;
        }
        if (o.hasRetType || o.hasParams || !o.returnsValue)
            typeOverrides[addr] = o;
    }

    // ---- function selection (--func/--all; single-function images
    // default to that function, else list + hint — same as runPipeline) ----
    const bool all = opt.all;
    const bool withCallees = opt.withCallees;
    const bool dumpIr = opt.dumpIr;
    const bool dumpCfg = opt.dumpCfg;
    const bool dumpDisasmFlag = opt.dumpDisasmFlag;
    const bool structure = opt.structure;
    const bool stats = opt.stats;
    const bool progress = opt.progress;
    const std::string& outputPath = opt.outputPath;
    const unsigned jobs = opt.jobs;
    const int maxDepth = opt.maxDepth;
    const std::string& wanted = opt.wanted;

    std::vector<const ElfSymbol*> selected;
    // --sarif is a whole-program export like --xrefs on the ELF path:
    // with no --func/--all every discovered function is analyzed so the
    // report's findings cover the whole image.
    if (all || (!opt.sarifPath.empty() && wanted.empty())) {
        selected = functions;
    } else if (!wanted.empty()) {
        int code = 0;
        const ElfSymbol* sym = resolveImageFunction(
            view, functions, discovered, wanted, code);
        if (!sym) return code;
        selected = {sym};
    } else if (functions.size() == 1) {
        selected = functions;
    } else {
        printList(functions);
        std::cerr << "\n" << functions.size()
                  << " functions found; use --func NAME or --all to "
                     "decompile.\n";
        return 0;
    }

    // ---- recursive export queue (same shape as runPipeline) ----
    std::vector<QueueEntry> queue;
    queue.reserve(selected.size());
    for (const ElfSymbol* sym : selected) queue.push_back({sym, 0});
    std::unordered_set<Addr> enqueued;
    for (const QueueEntry& entry : queue) enqueued.insert(entry.sym->value);

    std::vector<Function> built;
    int failures = 0;
    // --sarif: per-function failure records for the SARIF report.
    std::vector<SarifDecompileFailure> sarifFailures;
    // Pre-fold object access widths for emitProgram's object typing
    // (foldConstDataLoads erases the load addresses it consumes).
    dc::ObjectAccessWidths preFoldAccesses;

    // Per-function build pipeline — identical pass order to runPipeline's
    // buildOne, with the view standing in for the ElfFile (both are
    // ProgramView).
    dc::CallArityCache buildArityCache;
    // Serial fixed-order whole-program arity facts before the parallel
    // build: without them every function's prepareCalls re-derives the
    // arities of its cyclic (context-dependent) transitive callees, which
    // multiplies the dominant pipeline cost by the scan count. The pass
    // analyzes each function once in address order and publishes completed
    // entries, so parallel refinement degrades to table lookups.
    {
        std::vector<dc::Addr> arityAddrs;
        arityAddrs.reserve(functions.size());
        for (const ElfSymbol* sym : functions)
            if (sym) arityAddrs.push_back(sym->value);
        dc::detail::precomputeProgramArities(arityAddrs, view, buildArityCache, arch);
    }
    const auto buildOne = [&](const ElfSymbol* sym) -> BuiltFunction {
        BuiltFunction out;
        auto fn = dc::buildFunction(view, *sym);
        if (!fn) {
            out.error = fn.error;
            return out;
        }
        dc::resolveIndirectCallTargets(*fn, view, nullptr, arch);
        dc::prepareCalls(*fn, view, arch, &buildArityCache);
        dc::simplifyFunction(*fn, arch);
        // Post-simplify rerun: simplification propagates x64 flag
        // definitions into guard conditions (cmp/jcc shapes), making
        // table-dispatch guards parseable that the raw-IR pass above
        // could not. The pass self-gates on remaining indirect calls,
        // so functions without them skip the dataflow entirely.
        dc::resolveIndirectCallTargets(*fn, view, nullptr, arch);
        dc::ObjectAccessWidths ownAccesses;
        dc::foldConstDataLoads(*fn, view, &ownAccesses, arch);
        dc::recoverFrame(*fn, arch);
        dc::sweepDeadFlagWrites(*fn, arch);
        out.objAccesses = std::move(ownAccesses);
        out.fn = std::move(*fn);
        return out;
    };

    const bool parallelBuild = jobs > 1 && !withCallees && queue.size() > 1;
    if (progress && !withCallees) {
        std::cerr << "progress: build_queue=" << queue.size() << "\n";
    }
    if (parallelBuild) {
        std::vector<BuiltFunction> results(queue.size());
        std::atomic<size_t> next{0};
        std::mutex progressMutex;
        const unsigned workers = std::min<unsigned>(jobs, queue.size());
        auto worker = [&]() {
            for (;;) {
                const size_t qi = next.fetch_add(1);
                if (qi >= queue.size()) break;
                const ElfSymbol* sym = queue[qi].sym;
                if (progress) {
                    std::lock_guard<std::mutex> lock(progressMutex);
                    std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                              << " @ " << hexAddr(sym->value) << "\n";
                }
                const auto buildStart = std::chrono::steady_clock::now();
                BuiltFunction out = buildOne(sym);
                if (progress) {
                    const double elapsedMs =
                        std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - buildStart)
                            .count();
                    std::lock_guard<std::mutex> lock(progressMutex);
                    std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                              << " @ " << hexAddr(sym->value)
                              << (out.fn ? " done" : " failed") << " ms="
                              << std::fixed << std::setprecision(1) << elapsedMs
                              << "\n";
                }
                out.index = qi;
                results[qi] = std::move(out);
            }
        };
        std::vector<std::thread> threads;
        threads.reserve(workers);
        for (unsigned i = 0; i < workers; ++i) threads.emplace_back(worker);
        for (auto& thread : threads) thread.join();
        for (auto& result : results) {
            for (const auto& [addr, ai] : result.objAccesses) {
                auto& dst = preFoldAccesses[addr];
                dst.widths.insert(ai.widths.begin(), ai.widths.end());
                dst.loadSignExt.insert(ai.loadSignExt.begin(),
                                       ai.loadSignExt.end());
            }
            if (!result.fn) {
                std::cerr << "error: " << result.error << "\n";
                ++failures;
                if (!opt.sarifPath.empty()) {
                    const ElfSymbol* sym = queue[result.index].sym;
                    sarifFailures.push_back(
                        {sym->name, sym->value, result.error});
                }
                continue;
            }
            Function fn = std::move(*result.fn);
            if (dumpIr) dumpIR(fn);
            if (dumpDisasmFlag) dumpDisasm(fn);
            if (dumpCfg) dumpCFG(fn);
            if (opt.dumpCfgDot) dumpCfgDot(fn);
            built.push_back(std::move(fn));
        }
    } else {
        for (size_t qi = 0; qi < queue.size(); ++qi) {
            const ElfSymbol* sym = queue[qi].sym;
            const int depth = queue[qi].depth;
            if (progress) {
                std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                          << " @ " << hexAddr(sym->value) << "\n";
            }
            const auto buildStart = std::chrono::steady_clock::now();
            BuiltFunction bf = buildOne(sym);
            if (progress) {
                const double elapsedMs =
                    std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - buildStart)
                        .count();
                std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                          << " @ " << hexAddr(sym->value)
                          << (bf.fn ? " done" : " failed") << " ms="
                          << std::fixed << std::setprecision(1) << elapsedMs
                          << "\n";
            }
            if (!bf.fn) {
                std::cerr << "error: " << bf.error << "\n";
                ++failures;
                if (!opt.sarifPath.empty()) {
                    sarifFailures.push_back({sym->name, sym->value,
                                             bf.error});
                }
                continue;
            }
            Function fn = std::move(*bf.fn);
            for (const auto& [addr, ai] : bf.objAccesses) {
                auto& dst = preFoldAccesses[addr];
                dst.widths.insert(ai.widths.begin(), ai.widths.end());
                dst.loadSignExt.insert(ai.loadSignExt.begin(),
                                       ai.loadSignExt.end());
            }
            if (withCallees) {
                const int nextDepth = depth + 1;
                const bool expand = maxDepth < 0 || nextDepth <= maxDepth;
                if (expand) {
                    std::vector<Addr> targets;
                    collectCallTargets(fn, targets);
                    for (Addr target : targets) {
                        if (enqueued.count(target)) continue;
                        // view.functionAt covers defined symbols;
                        // imageFunctionAt additionally resolves the
                        // local discovered list (stripped images).
                        const ElfSymbol* callee =
                            imageFunctionAt(view, discovered, target);
                        if (!callee || callee->value != target) continue;
                        enqueued.insert(target);
                        queue.push_back({callee, nextDepth});
                    }
                }
            }
            if (dumpIr) dumpIR(fn);
            if (dumpDisasmFlag) dumpDisasm(fn);
            if (dumpCfg) dumpCFG(fn);
            if (opt.dumpCfgDot) dumpCfgDot(fn);
            built.push_back(std::move(fn));
        }
    }

    // --sarif FILE: write the report once every attempted function's
    // outcome is known (before the emit path; also covers built.empty()).
    if (!opt.sarifPath.empty()) {
        const int sarifRc = writeSarifReport(
            opt.sarifPath, view, opt.path, sarifFailures, queue.size(),
            built.size(), built);
        if (sarifRc != 0) return sarifRc;
    }

    if (built.empty()) return 1;
    // Arity templates are needed only while lifting/preparing the queue;
    // release their large IR copies before whole-program transforms and emission.
    buildArityCache.calleeTemplates.clear();

    if (!withCallees || all) dc::foldConstCalls(built, arch);
    for (auto& fn : built) {
        dc::foldPow2DivRem(fn, arch);
        dc::foldGuardedElseReturn(fn, arch);
    }

    // Go pclntab -> file:line for the emitter (same FnSourceLocs/
    // FnLineMarks shapes the ELF pipeline fills from DWARF; --image has
    // no DWARF path, so the pclntab is the only source). Per-function
    // idempotent; empty maps pass nullptr like the other optional maps.
    dc::FnSourceLocs sourceLocs;
    dc::FnLineMarks lineMarks;

    // ---- DWARF debug info -> emission metadata. Mirrors the ELF32
    // pipeline's metaDone merge (pipeline.cpp): signatures merge
    // field-wise into typeOverrides (explicit --type/PDB entries win),
    // aggregate params/locals produce StructOverrides + FrameSlots,
    // parameter/register names produce RegNames, decl_file/line and
    // .debug_line rows produce SourceLocs/LineMarks, and inlined
    // subroutine sites produce InlineMarks. The only arch-specific
    // adaptation is register numbering: the ELF path hardcodes
    // rv::A0-based ids; here every register slot resolves through
    // arch.conv.intArgRegAt / dwarfRegToIR so RV32/RV64 keep identical
    // behavior while AArch64/x86-64 get their own ABI register files.
    dc::DwarfTypes emitTypes;
    bool haveEmitTypes = false;
    dc::FnRegNames regNames;
    dc::FnFrameSlots frameSlots;
    dc::FnInlineMarks inlineMarks;
    if (imageHasDwarfInfo(img)) {
        (void)ensureImageDwarf();
        // Non-const: the type lattice moves out (TypeFactory holds
        // unique_ptr nodes — copy is deleted), same as the ELF path's
        // `emitTypes = std::move(dwarf.types)`. Nothing reads dwarfInfo
        // afterwards.
        dc::DwarfInfo& dwarf = *dwarfInfo;
        emitTypes = std::move(dwarf.types);
        // Typedef-only debug info carries no tf nodes; the typedefs
        // table alone still warrants passing the lattice to emitProgram.
        haveEmitTypes =
            emitTypes.tf.count() > 1 || !emitTypes.typedefs.empty();
        // Register spellings of THIS arch's file — DWARF identifiers
        // must not collide with them (the shared abiRegSpellings() set
        // only covers RV32 spellings).
        std::unordered_set<std::string> archRegNames;
        for (const auto& ri : arch.regs.entries)
            archRegNames.insert(ri.name);
        const auto nameClash = [&](const std::string& nm) {
            return abiRegSpellings().count(nm) || archRegNames.count(nm) ||
                   isGeneratedSymbolName(nm);
        };
        const auto irRegName = [&](uint32_t r) -> std::string {
            if (const auto* ri = arch.regs.find(r)) return ri->name;
            return "r" + std::to_string(r);
        };
        const size_t nArgRegs = arch.conv.intArgRegs.size();
        for (const auto& [addr, df] : dwarf.funcs) {
            for (size_t i = 0; i < df.params.size() && i < nArgRegs; ++i) {
                const dc::DwarfParam& p = df.params[i];
                if (p.structName.empty()) continue;
                dc::StructOverride& so = structOverrides[addr]
                    [arch.conv.intArgRegAt(static_cast<int>(i))];
                so.name = p.structName;
                // Dedup member names: `p.x` resolves to the first `x` in
                // the emitted struct, so repeats at other offsets would
                // misname.
                std::unordered_set<std::string> memberNames;
                for (const auto& m : p.structMembers) {
                    dc::StructMemberOverride mo;
                    std::string mn = sanitizeName(m.name);
                    const std::string base = mn;
                    for (int n = 2; !memberNames.insert(mn).second; ++n)
                        mn = base + "_" + std::to_string(n);
                    mo.name = mn;
                    mo.offset = m.offset;
                    mo.width = m.width;
                    mo.type = m.type;
                    mo.bitOffset = m.bitOffset;
                    mo.bitSize = m.bitSize;
                    so.members.push_back(std::move(mo));
                }
            }
            // Parameter names: rename the ABI arg registers throughout
            // the body. Skip names colliding with register spellings or
            // earlier params (the register name remains the fallback).
            std::unordered_set<std::string> used;
            for (size_t i = 0; i < df.params.size() && i < nArgRegs; ++i) {
                const dc::DwarfParam& p = df.params[i];
                if (p.name.empty()) continue;
                const std::string nm = sanitizeName(p.name);
                if (nm.empty() || nameClash(nm) || used.count(nm))
                    continue;
                used.insert(nm);
                regNames[addr][arch.conv.intArgRegAt(static_cast<int>(i))] =
                    nm;
            }
        }
        // DWARF local/param home slots: `fp - N` accesses print the
        // source variable name. Param slots reuse the parameter's
        // effective printed name; other slots must not collide with
        // register spellings, renamed params, or earlier slots.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.locals.empty()) continue;
            std::unordered_set<std::string> slotUsed;
            std::unordered_set<std::string> emittedSlots;
            if (const auto nit = regNames.find(addr); nit != regNames.end())
                for (const auto& [r, nm] : nit->second) slotUsed.insert(nm);
            for (const dc::DwarfLocal& lv : df.locals) {
                // Register-resident locals (DW_OP_reg*, whole-function
                // coverage only): rename the register throughout the
                // body. Unmapped DWARF register numbers (PC, flags,
                // registers outside this arch's files) are skipped, as
                // are the stack/zero/frame pointers.
                if (lv.reg >= 0 && !lv.isParam) {
                    const int ir = dwarfRegToIR(img.arch(),
                                                static_cast<uint64_t>(lv.reg));
                    if (ir < 0) continue;
                    const uint32_t reg = static_cast<uint32_t>(ir);
                    if (reg == arch.conv.stackPointer ||
                        reg == arch.conv.zeroReg ||
                        reg == arch.conv.framePointer)
                        continue;
                    // Pointer-to-aggregate local living in a register
                    // for the whole function: the pointee layout names
                    // `reg->member` accesses directly — same shape as
                    // the ABI-register param overrides above.
                    if (!lv.pointeeName.empty() &&
                        !structOverrides[addr].count(reg)) {
                        dc::StructOverride so;
                        so.name = sanitizeName(lv.pointeeName);
                        appendDwarfStructMembers(so, lv.pointeeMembers);
                        if (!so.members.empty())
                            structOverrides[addr][reg] = std::move(so);
                    }
                    const std::string nm = sanitizeName(lv.name);
                    if (nm.empty() || nameClash(nm) || slotUsed.count(nm))
                        continue;
                    const auto ait = regNames[addr].find(reg);
                    if (ait != regNames[addr].end()) continue;
                    regNames[addr][reg] = nm;
                    slotUsed.insert(nm);
                    continue;
                }
                dc::FrameSlot fs;
                fs.fbreg = lv.fbreg;
                fs.type = lv.type;
                fs.width = lv.width;
                fs.isParam = lv.isParam;
                if (lv.isParam) {
                    if (lv.paramIndex < 0 ||
                        static_cast<size_t>(lv.paramIndex) >= nArgRegs)
                        continue;
                    const uint32_t areg = arch.conv.intArgRegAt(lv.paramIndex);
                    const auto nit = regNames[addr].find(areg);
                    fs.name = nit != regNames[addr].end()
                                  ? nit->second
                                  : irRegName(areg);
                    // Two locals sharing a paramIndex (malformed DWARF)
                    // would emit `type name;` twice — dedup against the
                    // names already emitted as frame slots.
                    if (emittedSlots.count(fs.name)) continue;
                } else {
                    const std::string nm = sanitizeName(lv.name);
                    if (nm.empty() || nameClash(nm) || slotUsed.count(nm))
                        continue;
                    fs.name = nm;
                }
                if (!lv.structName.empty()) {
                    fs.structName = sanitizeName(lv.structName);
                    fs.structSize = lv.structSize;
                    // Member names must be unique within the emitted
                    // struct declaration; crafted DWARF could repeat one.
                    std::unordered_set<std::string> memberNames;
                    for (const auto& m : lv.structMembers) {
                        dc::StructMemberOverride mo;
                        std::string mn = sanitizeName(m.name);
                        const std::string base = mn;
                        for (int n = 2; !memberNames.insert(mn).second;
                             ++n)
                            mn = base + "_" + std::to_string(n);
                        mo.name = mn;
                        mo.offset = m.offset;
                        mo.width = m.width;
                        mo.type = m.type;
                        mo.bitOffset = m.bitOffset;
                        mo.bitSize = m.bitSize;
                        fs.structMembers.push_back(std::move(mo));
                    }
                }
                slotUsed.insert(fs.name);
                emittedSlots.insert(fs.name);
                // Pointer-to-aggregate local (`struct S *p`): the
                // pointee layout rides a slot-keyed override —
                // recoverStructs resolves which registers provably load
                // this fbreg slot and applies the layout to their
                // `->member` accesses.
                if (!lv.pointeeName.empty()) {
                    const uint32_t skey = dc::dwarfPtrSlotKey(lv.fbreg);
                    if (!structOverrides[addr].count(skey)) {
                        dc::StructOverride so;
                        so.name = sanitizeName(lv.pointeeName);
                        appendDwarfStructMembers(so, lv.pointeeMembers);
                        if (!so.members.empty())
                            structOverrides[addr][skey] = std::move(so);
                    }
                }
                frameSlots[addr].push_back(std::move(fs));
            }
        }
        // DW_AT_decl_file/line -> `/* fn @ 0xADDR (file.c:12) */`.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.srcFile.empty()) continue;
            dc::SourceLoc loc;
            loc.file = df.srcFile;
            loc.line = df.srcLine;
            sourceLocs[addr] = std::move(loc);
        }
        // .debug_line program rows -> per-label `/* file.c:line */`
        // comments.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.lines.empty()) continue;
            auto& marks = lineMarks[addr];
            marks.reserve(df.lines.size());
            for (const auto& row : df.lines) {
                dc::LineMark m;
                m.addr = row.addr;
                m.file = row.file;
                m.line = row.line;
                marks.push_back(std::move(m));
            }
        }
        // Flat .debug_line coverage for functions whose DIE carried no
        // clipped line slice (missing high_pc, declaration-only DIEs, or
        // symbols with no DIE at all): DwarfInfo::lineRows still maps
        // their addresses. Bounded by the decoded Function::size; the
        // first row also seeds the header SourceLoc when the DIE had no
        // decl_file/line. Functions with no covering line rows fall back
        // to .debug_aranges CU attribution (source file, line 0).
        // Existing per-function entries win.
        for (const dc::Function& fn : built) {
            if (fn.size == 0) continue;
            const auto rows =
                dwarf.linesForRange(fn.address, fn.address + fn.size);
            if (rows.empty()) {
                if (!sourceLocs.count(fn.address)) {
                    if (const std::string* cuName =
                            dwarf.cuNameForAddr(fn.address);
                        cuName && !cuName->empty()) {
                        dc::SourceLoc loc;
                        loc.file = *cuName;
                        sourceLocs[fn.address] = std::move(loc);
                    }
                }
                continue;
            }
            if (!sourceLocs.count(fn.address)) {
                dc::SourceLoc loc;
                loc.file = rows.front().file;
                loc.line = rows.front().line;
                if (!loc.file.empty()) sourceLocs[fn.address] = loc;
            }
            if (lineMarks.count(fn.address)) continue;
            auto& marks = lineMarks[fn.address];
            marks.reserve(rows.size());
            for (const auto& row : rows) {
                dc::LineMark m;
                m.addr = row.addr;
                m.file = row.file;
                m.line = row.line;
                marks.push_back(std::move(m));
            }
        }
        // DW_TAG_inlined_subroutine instances -> per-function InlineMark
        // lists for `/* inlined: name */` region annotations (same owner
        // resolution as the ELF path: enclosing subprogram low_pc, else
        // span containment over bounded functions).
        {
            std::vector<std::pair<dc::Addr, dc::Addr>> fnWin;
            fnWin.reserve(dwarf.funcs.size());
            for (const auto& [addr, df] : dwarf.funcs)
                if (df.hasHighPc) fnWin.emplace_back(addr, df.highPc);
            std::sort(fnWin.begin(), fnWin.end());
            const auto siteOverlaps = [](const dc::DwarfFunc& df,
                                         const dc::DwarfInlineSite& s) {
                if (!df.hasHighPc) return true;  // can't disprove
                if (s.hasHighPc && s.lowPc < df.highPc && s.highPc > df.lowPc)
                    return true;
                for (const auto& r : s.ranges)
                    if (r.second > df.lowPc && r.first < df.highPc)
                        return true;
                return false;
            };
            for (const dc::DwarfInlineSite& s : dwarf.inlineSites) {
                dc::Addr owner = 0;
                if (s.callerLowPc && dwarf.funcs.count(s.callerLowPc) &&
                    siteOverlaps(dwarf.funcs.at(s.callerLowPc), s))
                    owner = s.callerLowPc;
                if (!owner) {
                    dc::Addr probe = s.lowPc;
                    if (probe == 0 && !s.ranges.empty())
                        probe = s.ranges.front().first;
                    if (probe != 0) {
                        size_t lo = 0, hi = fnWin.size();
                        while (lo < hi) {
                            const size_t mid = (lo + hi) / 2;
                            if (fnWin[mid].first <= probe) lo = mid + 1;
                            else hi = mid;
                        }
                        if (lo != 0) {
                            const auto& w = fnWin[lo - 1];
                            if (probe >= w.first && probe < w.second)
                                owner = w.first;
                        }
                    }
                }
                if (!owner) continue;
                dc::InlineMark m;
                m.lowPc = s.lowPc;
                m.highPc = s.hasHighPc ? s.highPc : 0;
                m.ranges = s.ranges;
                m.name = s.name;
                m.retType = s.retType;
                m.callFile = s.callFile;
                m.callLine = s.callLine;
                m.declFile = s.declFile;
                m.declLine = s.declLine;
                inlineMarks[owner].push_back(std::move(m));
            }
        }
        // Signature merge: field-wise, so explicit --type/PDB overrides
        // always win (same rules as the ELF path).
        for (const auto& [addr, df] : dwarf.funcs) {
            dc::SigOverride& ov = typeOverrides[addr];
            if (!ov.hasRetType && ov.returnsValue) {
                if (df.hasRetType) {
                    ov.hasRetType = true;
                    ov.retType = df.retType;
                } else if (df.returnsVoid) {
                    ov.returnsValue = false;
                }
            }
            if (df.paramsComplete && !ov.hasParams) {
                ov.hasParams = true;
                ov.params.clear();
                for (const auto& p : df.params) ov.params.push_back(p.type);
            }
            if (df.variadic) ov.variadic = true;
        }
    }
    // PDB TPI types -> DwarfTypes lattice: DWARF entries (merged above)
    // keep precedence on tag collisions. Populating emitTypes before the
    // spelling-seeding loop below also lets PDB struct/union tags seed
    // parameter StructOverrides automatically.
    if (pdb.pdbFile && !pdb.pdbFile->types().empty()) {
        mergePdbTypes(*pdb.pdbFile, emitTypes);
        haveEmitTypes = haveEmitTypes ||
                        emitTypes.tf.count() > 1 ||
                        !emitTypes.byName.empty() ||
                        !emitTypes.enums.empty() ||
                        !emitTypes.typedefs.empty();
    }
    // DWARF-lattice spelling seeding: recovered parameter spellings that
    // name a DWARF struct/union tag (`struct Point *`) but whose function
    // has no param/local DIE coverage still recover real member names
    // instead of S_<reg>/f_*. Runs after the DWARF param overrides and
    // only fills registers that have no override yet, so DWARF/--retypes
    // layouts always win.
    if (haveEmitTypes) {
        const size_t nArgRegs = arch.conv.intArgRegs.size();
        for (const auto& [addr, ov] : typeOverrides) {
            if (!ov.hasParams) continue;
            const size_t nargs = std::min<size_t>(ov.params.size(), nArgRegs);
            for (size_t i = 0; i < nargs; ++i) {
                if (ov.params[i].empty()) continue;
                const uint32_t reg =
                    arch.conv.intArgRegAt(static_cast<int>(i));
                if (const auto fit = structOverrides.find(addr);
                    fit != structOverrides.end() && fit->second.count(reg))
                    continue;
                dc::StructOverride so;
                if (!dwarfStructOverrideForSpelling(
                        emitTypes, ov.params[i], arch.addrBits, so))
                    continue;
                structOverrides[addr][reg] = std::move(so);
            }
        }
    }
    // --meta-import type seeds LAST (same slot as the ELF path's
    // metaDone merge): fill-if-absent so --type/PDB/DWARF/retypes data
    // always wins.
    for (const auto& [addr, blob] : metaTypeSeeds) {
        if (applyMetaTypeSeed(addr, blob, typeOverrides, structOverrides,
                              regNames, frameSlots))
            ++metaTypesApplied;
    }
    // ---- --meta-export FILE (decompile path): every type channel is now
    // final (--type, PDB sigs, --retypes layouts, DWARF, spelling seeds,
    // --meta-import fallback seeds). Inventory runs already exported
    // above; the post-plugin re-export below overwrites this file when
    // plugins mutated session state.
    if (opt.reprojPath.empty() && !metaExportInventory &&
        !opt.metaExportPath.empty()) {
        std::unique_ptr<SigCandidateView> metaBuildView;
        const ProgramView* metaPv = &view;
        if (!discovered.empty()) {
            metaBuildView =
                std::make_unique<SigCandidateView>(view, discovered);
            metaPv = metaBuildView.get();
        }
        MetaExportTypes metaTypes{&typeOverrides, &structOverrides,
                                  &regNames, &frameSlots};
        const int metaRc = runMetaExport(opt, *metaPv, functions,
                                         &metaTypes);
        if (metaRc != 0) return metaRc;
    }
    if (lang.go) {
        for (const dc::Function& fn : built)
            goPclnLineInfo(*lang.go, fn, sourceLocs, lineMarks);
    }
    // PDB C13 line info -> same FnSourceLocs/FnLineMarks shapes (PE
    // images with a discovered PDB only; pdbFile stays disengaged for
    // every other format/missing file). Runs after the Go pclntab pass
    // so Go-attributed functions keep precedence — both fill only
    // absent map keys.
    if (pdb.pdbFile) {
        for (const dc::Function& fn : built)
            pdbLineInfo(*pdb.pdbFile, img, fn, sourceLocs, lineMarks);
    }

    // ---- plugin IR observer passes (dc/plugin.hpp): run per function
    // after every built-in transform — the ScriptContext::decompile()
    // pass point. Serial (single-threaded loop; PluginManager is not
    // internally synchronized). flushMutations folds session mutations
    // (rename -> fn.name, set_type -> typeOverrides) back so they
    // affect THIS run's emission; there is no db on this path, so
    // add_comment mutations were refused UNSUPPORTED during the pass.
    if (plugins.active) {
        for (const dc::Function& fn : built) plugins.runFunction(fn, arch);
        plugins.flushMutations(built, typeOverrides);
    }

    // ---- --meta-export FILE (post-plugin): the export above ran before
    // plugin passes, so plugin v2 mutations (rename_function, set_type)
    // were missing. flushMutations folded them into `built` names and
    // `typeOverrides`; re-export once more — only when a plugin
    // actually mutated session state (buildResig per function is not
    // free). This path has no .reproj, so the file is the only record
    // of session plugin mutations; add_comment was refused UNSUPPORTED
    // during the pass and is not a funcmeta channel anyway.
    if (plugins.active && opt.reprojPath.empty() &&
        !opt.metaExportPath.empty() && !metaExportInventory) {
        const auto* pluginRenames = plugins.renameOverrides();
        const bool pluginMutated =
            pluginRenames != nullptr &&
            (!pluginRenames->empty() ||
             (plugins.ctx && !plugins.ctx->typeOverrides().empty()));
        if (pluginMutated) {
            std::unique_ptr<SigCandidateView> metaBuildView;
            const ProgramView* metaPv = &view;
            if (!discovered.empty()) {
                metaBuildView =
                    std::make_unique<SigCandidateView>(view, discovered);
                metaPv = metaBuildView.get();
            }
            MetaExportTypes metaTypes{&typeOverrides, &structOverrides,
                                      &regNames, &frameSlots};
            const int metaRc =
                runMetaExport(opt, *metaPv, functions, &metaTypes,
                              pluginRenames);
            if (metaRc != 0) return metaRc;
        }
    }

    // .eh_frame/.gcc_except_table -> LSDA call-site tables: C++ throws
    // route through landing pads recorded here; both sections are ALLOC
    // so sectionBytes reaches them through the retained image. Parsed
    // independently of DWARF (-g is not required for .eh_frame).
    dc::EhFrameInfo ehInfo;
    {
        std::span<const uint8_t> ehSec, etSec;
        Addr ehAddr = 0, etAddr = 0;
        for (const auto& s : img.sections) {
            if (s.name == ".eh_frame") {
                ehAddr = s.addr;
                if (auto b = img.sectionBytes(".eh_frame")) ehSec = *b;
            } else if (s.name == ".gcc_except_table") {
                etAddr = s.addr;
                if (auto b = img.sectionBytes(".gcc_except_table")) etSec = *b;
            }
        }
        ehInfo = dc::parseEhFrameSections(
            ehSec, ehAddr, etSec, etAddr,
            static_cast<uint32_t>(arch.addrBits / 8));
    }

    std::mutex emitProgressMutex;
    std::function<void(std::string_view)> emitProgress;
    if (progress) {
        emitProgress = [&](std::string_view msg) {
            std::lock_guard<std::mutex> lock(emitProgressMutex);
            std::cerr << "progress: " << msg << "\n";
        };
    }
    dc::AliasStats aliasStats;
    const dc::EmitDocument outputDoc = dc::emitProgram(
        built, stringView, structure,
        typeOverrides.empty() ? nullptr : &typeOverrides,
        structOverrides.empty() ? nullptr : &structOverrides,
        regNames.empty() ? nullptr : &regNames,
        frameSlots.empty() ? nullptr : &frameSlots,
        sourceLocs.empty() ? nullptr : &sourceLocs,
        lineMarks.empty() ? nullptr : &lineMarks,
        preFoldAccesses.empty() ? nullptr : &preFoldAccesses, arch, nullptr,
        inlineMarks.empty() ? nullptr : &inlineMarks,
        lang.kind == LanguageInfo::Kind::Rust ? &lang.rust : nullptr,
        haveEmitTypes ? &emitTypes : nullptr,
        ehInfo.ok ? &ehInfo : nullptr, jobs, &aliasStats,
        vtInfos.empty() ? nullptr : &vtInfos, emitProgress, &buildArityCache);
    const std::string& output = outputDoc.text;
    if (stats) {
        const double elapsedMs = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - started).count();
        printStats(built, failures, elapsedMs, lang.tag, &aliasStats);
    }
    if (outputPath.empty()) {
        std::cout << output;
    } else {
        std::ofstream out(outputPath, std::ios::binary);
        if (!out) {
            std::cerr << "error: cannot write '" << outputPath << "'\n";
            return 1;
        }
        out << output;
        if (!out) {
            std::cerr << "error: failed to write '" << outputPath << "'\n";
            return 1;
        }
    }
    // --sig + PDB + language hints last, on stderr — same ordering
    // rationale as runPipeline (stdout stays pure C; MCP capture stays
    // identical).
    if (sigLoaded) {
        printSigMatchesAny(opt.sigPath, sigCorpus, sigHits, view.arch());
    }
    if (metaLoaded) {
        printMetaMatchReport(opt.metaImportPath, metaCorpus, metaHits,
                             metaAmbiguous, metaRenamed, view.arch());
        if (metaTypesApplied)
            std::cerr << "meta: " << metaTypesApplied
                      << " type seed(s) applied\n";
    }
    if (!pdbHint.empty()) std::cerr << pdbHint << "\n";
    std::cerr << lang.hint << "\n";
    return failures == 0 ? 0 : 1;
}

}  // namespace clidetail
}  // namespace dc
