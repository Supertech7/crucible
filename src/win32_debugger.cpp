// Win32DebuggerBackend — native (real-process) implementation of
// IDebuggerBackend over the Win32 Debug API. See include/dc/debugger.hpp
// for the contract and the class-level honesty notes; the short version:
//
//   * attach via DebugActiveProcess + DebugBreakProcess, or launch via
//     CreateProcess(DEBUG_ONLY_THIS_PROCESS); the debuggee is always
//     left stopped at a pending debug event when a public method
//     returns (invariant: methods never run while threads are live).
//   * guests: x86-64 native (CONTEXT_AMD64), WOW64 32-bit x86
//     (WOW64_CONTEXT via Wow64Get/SetThreadContext, i386 GDB register
//     table), and ARM64 on ARM64 hosts (ARM64_NT_CONTEXT; brk #0
//     breakpoints, PSTATE.SS single-step, BL/BLR step-over decode,
//     LR step-out). ARM64 code is _ARM64_-guarded: it only compiles
//     into an ARM64 build of the tool (untested on hardware — see
//     debugger.hpp notes).
//   * breakpoints are real int3 (0xCC) patches with restore-on-hit and
//     re-arm after the restored instruction single-steps.
//   * single-step = EFlags.TF; stepOut = [rsp] return-address
//     heuristic; stepOver = call detect (E8 / FF /2 prefix scan) +
//     return-address int3 + free-run; watchpoints = DR0-DR3/DR7 on x86
//     guests and DBGWVR/DBGWCR context debug registers on ARM64 guests,
//     armed on every thread; rewind honestly unsupported.
//
// This file is _WIN32-guarded: on other platforms open() fails with a
// clean error and every method is a safe no-op/failure.

// peEntryRva reads the on-disk PE header with plain stdio (same
// pattern as the rest of the tree; the warning is noise here).
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "dc/debugger.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
// dbghelp.h supplies the SYMBOL_INFOW/callback TYPES only — every
// dbghelp entry point is resolved at runtime via LoadLibrary so a
// missing/broken dbghelp.dll degrades to export-table symbols instead
// of a hard link-time dependency.
#include <dbghelp.h>
#endif

namespace dc {

namespace {

#ifdef _WIN32

#if defined(_AMD64_)
// CONTEXT flags for x86-64: control + integer + segments + the XMM
// register file (CONTEXT_FLOATING_POINT) so xmm0..15/mxcsr are real.
constexpr DWORD kCtxFlags = CONTEXT_AMD64 | CONTEXT_CONTROL |
                            CONTEXT_INTEGER | CONTEXT_SEGMENTS |
                            CONTEXT_FLOATING_POINT |
                            CONTEXT_DEBUG_REGISTERS;
#endif

// EFlags.TF — the x86 per-instruction single-step trap (both the
// amd64 CONTEXT and the WOW64_CONTEXT carry it in EFlags).
constexpr DWORD kTrapFlag = 0x100;

// WOW64_CONTEXT ContextFlags: the WOW64_* values are numerically the
// CONTEXT_i386 set (0x00010000 base). CONTROL+INTEGER+SEGMENTS+
// FLOATING_POINT+DEBUG_REGISTERS for the cached state, plus
// EXTENDED_REGISTERS so the FXSAVE image (xmm0-7/mxcsr) is real.
constexpr DWORD kWow64CtxFlags =
    WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER |
    WOW64_CONTEXT_SEGMENTS | WOW64_CONTEXT_FLOATING_POINT |
    WOW64_CONTEXT_DEBUG_REGISTERS | WOW64_CONTEXT_EXTENDED_REGISTERS;

// ARM64 context flags. winnt.h only defines CONTEXT_ARM64_* under
// _ARM64_, but the values are stable ABI (CONTEXT_ARM64 base
// 0x00400000; CONTROL=base|1, INTEGER=base|2). Numeric literals keep
// this file compilable on every host.
constexpr DWORD kArm64CtxFlags = 0x00400003;  // CONTROL | INTEGER
// PSTATE.SS (software-step) is bit 21 of the CPSR/PSTATE field.
constexpr DWORD kArm64StepBit = 0x00200000;

// ARM64 hardware watchpoints live in the CONTEXT debug-register
// fields (Wcr[ARM64_MAX_WATCHPOINTS] / Wvr[...], fetched with
// CONTEXT_ARM64_DEBUG_REGISTERS) — the same user-mode mechanism
// LLDB (llvm PR #108072) and GDB (aarch64-windows support) use; no
// driver or undocumented info class is involved. Those SDK
// declarations only exist in Windows 11-era SDKs (the fields were
// added to ARM64_NT_CONTEXT alongside the flag); when the SDK lacks
// them this feature compiles out and supportsWatchpoints() honestly
// reports false for ARM64 guests. The whole ARM64 guest path is
// _ARM64_-gated and compile-verified only (untested on hardware).
#if defined(_ARM64_) && defined(ARM64_MAX_WATCHPOINTS) && \
    defined(CONTEXT_ARM64_DEBUG_REGISTERS)
#define DC_WIN32_ARM64_WATCHPOINTS 1
#endif

// Software-breakpoint encodings: x86 int3 (1 byte) vs AArch64
// `brk #0` (4 bytes, little-endian 0xD4200000).
const uint8_t kInt3Patch[1] = {0xCC};
const uint8_t kBrkPatch[4] = {0x00, 0x00, 0x20, 0xD4};

// Guest architecture of the debuggee, decided at open(): the host's
// native arch plus WOW64 detection. ARM64 guests are only reachable
// from an ARM64 build of this tool (Windows cannot run ARM64 code on
// x64 hosts, and ARM64EC is refused).
enum class GuestArch : uint8_t { X64, X86_32, ARM64 };

// Stop classification returned by the internal event pump.
enum class StopKind {
    StepDone,       // EXCEPTION_SINGLE_STEP for a stepped insn
    BpHit,          // our int3 fired (byte already restored, rip rewound)
    WatchHit,       // DR watchpoint fired (EXCEPTION_SINGLE_STEP + Dr6)
    Exception,      // exception we chose to surface (2nd chance / step)
    ForeignBp,      // int3 that is not one of ours
    ProcessExit,    // EXIT_PROCESS_DEBUG_EVENT
};

// One committed memory region for regionCount/Base/Size/Writable.
struct MemRegion {
    Addr base = 0;
    uint64_t size = 0;
    bool writable = false;
};

std::string win32Err(const char* what, DWORD code) {
    char buf[160];
    std::snprintf(buf, sizeof(buf), "%s failed (error %lu)", what,
                  static_cast<unsigned long>(code));
    return buf;
}

// Reads the PE AddressOfEntryPoint RVA + machine type straight from the
// file on disk (no dc image dependency — this file must stay usable
// from lib dc without pulling the image pipeline).
bool peEntryRva(const std::string& path, uint32_t& entryRva,
                uint16_t& machine) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](long off, void* out, size_t n) -> bool {
        return std::fseek(fp, off, SEEK_SET) == 0 &&
               std::fread(out, 1, n, fp) == n;
    };
    uint8_t dos[64];
    bool ok = rd(0, dos, sizeof(dos));
    uint32_t peOff = 0;
    if (ok && dos[0] == 'M' && dos[1] == 'Z') {
        std::memcpy(&peOff, dos + 0x3c, 4);
    } else {
        ok = false;
    }
    uint8_t sig[6];
    if (ok) ok = rd(static_cast<long>(peOff), sig, 6) &&
                 sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 &&
                 sig[3] == 0;
    uint16_t optMagic = 0;
    if (ok) {
        // COFF header: machine(2) + sections(2) + ... + sizeOpt(2) + chars(2)
        uint8_t coff[20];
        ok = rd(static_cast<long>(peOff) + 4, coff, sizeof(coff));
        if (ok) {
            std::memcpy(&machine, coff, 2);
            uint16_t sizeOpt = 0;
            std::memcpy(&sizeOpt, coff + 16, 2);
            uint8_t opt[24];
            // AddressOfEntryPoint sits at optional-header offset 16
            // (needs sizeOpt >= 20).
            ok = rd(static_cast<long>(peOff) + 24, opt, sizeof(opt)) &&
                 sizeOpt >= 20;
            if (ok) {
                std::memcpy(&optMagic, opt, 2);
                std::memcpy(&entryRva, opt + 16, 4);
            }
        }
    }
    std::fclose(fp);
    return ok && (optMagic == 0x10b || optMagic == 0x20b);
}

// ---- symbol support -------------------------------------------------------
//
// symbols() is filled from two independent lanes at open():
//
//   1. PE export tables — pure file parsing (no dbghelp, no PDB). Every
//      loaded module's exports become (name, imageBase + funcRva)
//      candidates. This lane always works while the module files are
//      readable, and it is what dbghelp itself falls back to for
//      exported functions when no PDB exists.
//   2. dbghelp.dll PDB publics for EVERY module loaded at open() —
//      resolved dynamically (LoadLibrary/GetProcAddress) so dbghelp
//      absence is a clean degradation, not a load failure.
//      SymInitialize honors _NT_SYMBOL_PATH (wide, via
//      GetEnvironmentVariableW): unset -> dbghelp's built-in default
//      search (module directories, no network server); set -> full
//      sympath syntax including srv*<cache>*<server> download paths.
//      There is deliberately NO implicit Microsoft symbol server:
//      silently fetching PDBs for system DLLs on every attach would
//      be slow and surprising. Modules loaded AFTER open() (runtime
//      LoadLibrary) are not covered — the module set is the
//      Toolhelp32 snapshot taken while the debuggee sits at its
//      initial stop.
//
//      Name collisions across modules resolve FIRST-WINS: symbols()
//      is a (name, addr) list and duplicate names would make
//      name -> addr resolution ambiguous. Lane order decides the
//      winner — PE exports (Toolhelp load order, exe first) precede
//      PDB publics (same order), so the earliest claim keeps the
//      name; duplicates are dropped in a final dedup pass. Per-module
//      enum failures are counted into symbolNote, never fatal.

// Appends every non-forwarded export of the PE at `path` to `out` as
// (name, imageBase + funcRva). Returns false only when the file cannot
// be opened/read as a PE; malformed tables just yield fewer entries.
// Handles both PE32 and PE32+ optional-header layouts.
bool peEnumerateExports(const std::string& path, uint64_t imageBase,
                        std::vector<std::pair<std::string, Addr>>& out,
                        size_t cap) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](uint64_t off, void* dst, size_t n) -> bool {
        return _fseeki64(fp, static_cast<__int64>(off), SEEK_SET) == 0 &&
               std::fread(dst, 1, n, fp) == n;
    };
    auto rd32 = [&](uint64_t off, uint32_t& v) { return rd(off, &v, 4); };

    struct Sec {
        uint32_t vaddr, span, rawptr;
    };
    std::vector<Sec> secs;
    uint32_t expRva = 0, expSize = 0;
    bool ok = false;
    do {
        uint8_t dos[64];
        uint64_t peOff = 0;
        if (!rd(0, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z')
            break;
        std::memcpy(&peOff, dos + 0x3c, 4);
        uint8_t sig[4];
        if (!rd(peOff, sig, 4) || sig[0] != 'P' || sig[1] != 'E')
            break;
        uint8_t coff[20];
        if (!rd(peOff + 4, coff, sizeof(coff))) break;
        const uint16_t machine =
            static_cast<uint16_t>(coff[0] | (coff[1] << 8));
        const uint16_t nsec =
            static_cast<uint16_t>(coff[2] | (coff[3] << 8));
        const uint16_t sizeOpt =
            static_cast<uint16_t>(coff[16] | (coff[17] << 8));
        if (machine != 0x14c && machine != 0x8664) break;  // i386/x64 only
        const uint64_t optOff = peOff + 24;
        std::vector<uint8_t> opt(sizeOpt);
        if (!rd(optOff, opt.data(), opt.size())) break;
        uint16_t magic = 0;
        std::memcpy(&magic, opt.data(), 2);
        const bool pe32plus = (magic == 0x20b);
        if (!pe32plus && magic != 0x10b) break;
        // DataDirectory[0] (export): PE32+ dirs start at opt+112,
        // NumberOfRvaAndSizes at opt+108; PE32: opt+96 / opt+92.
        const size_t dirBase = pe32plus ? 112 : 96;
        const size_t numDirOff = pe32plus ? 108 : 92;
        if (opt.size() < dirBase + 8) break;
        uint32_t numDirs = 0;
        std::memcpy(&numDirs, opt.data() + numDirOff, 4);
        if (numDirs < 1) break;
        std::memcpy(&expRva, opt.data() + dirBase, 4);
        std::memcpy(&expSize, opt.data() + dirBase + 4, 4);
        if (expRva == 0 || expSize == 0) { ok = true; break; }  // no exports
        // Section table -> RVA-to-file-offset map.
        const uint64_t secOff = optOff + sizeOpt;
        secs.reserve(nsec);
        for (uint16_t i = 0; i < nsec; ++i) {
            uint8_t sh[40];
            if (!rd(secOff + static_cast<uint64_t>(i) * 40, sh,
                   sizeof(sh)))
                break;
            Sec s{};
            uint32_t vsize = 0, rawsize = 0;
            std::memcpy(&vsize, sh + 8, 4);
            std::memcpy(&s.vaddr, sh + 12, 4);
            std::memcpy(&rawsize, sh + 16, 4);
            std::memcpy(&s.rawptr, sh + 20, 4);
            s.span = vsize > rawsize ? vsize : rawsize;
            secs.push_back(s);
        }
        ok = true;
    } while (false);
    if (!ok) {
        std::fclose(fp);
        return false;
    }
    if (expRva == 0 || expSize == 0) {
        std::fclose(fp);
        return true;  // valid PE, simply no export directory
    }
    auto rvaToOff = [&](uint32_t rva, uint64_t& off) -> bool {
        for (const Sec& s : secs) {
            if (rva >= s.vaddr && rva - s.vaddr < s.span) {
                off = static_cast<uint64_t>(s.rawptr) + (rva - s.vaddr);
                return true;
            }
        }
        if (!secs.empty() && rva < secs.front().vaddr) {
            off = rva;  // headers map 1:1
            return true;
        }
        return false;
    };
    // IMAGE_EXPORT_DIRECTORY (40 bytes).
    uint8_t ed[40];
    uint64_t edOff = 0;
    if (!rvaToOff(expRva, edOff) || !rd(edOff, ed, sizeof(ed))) {
        std::fclose(fp);
        return true;  // table unreadable: keep whatever we have (none)
    }
    uint32_t numFuncs = 0, numNames = 0, addrFuncs = 0, addrNames = 0,
             addrOrds = 0;
    std::memcpy(&numFuncs, ed + 20, 4);
    std::memcpy(&numNames, ed + 24, 4);
    std::memcpy(&addrFuncs, ed + 28, 4);
    std::memcpy(&addrNames, ed + 32, 4);
    std::memcpy(&addrOrds, ed + 36, 4);
    if (numNames == 0 || numNames > 0x100000 || numFuncs == 0 ||
        numFuncs > 0x100000) {
        std::fclose(fp);
        return true;  // implausible counts: bail, not a crash risk
    }
    std::vector<uint32_t> funcs(numFuncs);
    std::vector<uint32_t> names(numNames);
    std::vector<uint16_t> ords(numNames);
    uint64_t off = 0;
    const bool tablesOk =
        rvaToOff(addrFuncs, off) &&
        rd(off, funcs.data(), static_cast<size_t>(numFuncs) * 4) &&
        rvaToOff(addrNames, off) &&
        rd(off, names.data(), static_cast<size_t>(numNames) * 4) &&
        rvaToOff(addrOrds, off) &&
        rd(off, ords.data(), static_cast<size_t>(numNames) * 2);
    if (tablesOk) {
        for (uint32_t i = 0; i < numNames && out.size() < cap; ++i) {
            uint64_t noff = 0;
            if (!rvaToOff(names[i], noff)) continue;
            char nm[512] = {};
            if (!rd(noff, nm, sizeof(nm) - 1) || nm[0] == '\0') continue;
            if (ords[i] >= numFuncs) continue;
            const uint32_t frva = funcs[ords[i]];
            if (frva == 0) continue;
            // Forwarded exports point back inside the export dir —
            // they are aliases (e.g. kernel32->kernelbase), skip them:
            // the real target module exports the name itself.
            if (frva >= expRva && frva < expRva + expSize) continue;
            out.emplace_back(nm, static_cast<Addr>(imageBase + frva));
        }
    }
    std::fclose(fp);
    return true;
}

// Reads the PE exception directory (data directory 3) — the
// IMAGE_RUNTIME_FUNCTION_ENTRY (.pdata) array — into `out` as raw
// {BeginAddress, EndAddress, UnwindInfoAddress} entries. All three
// fields are RVAs relative to the module's preferred image base, kept
// verbatim: dbghelp StackWalk64 pairs them with the GetModuleBase
// callback to locate .xdata in the debuggee's address space, exactly
// like RtlLookupFunctionEntry. Entries are sorted by BeginAddress for
// binary search. Returns false only when the file cannot be opened or
// parsed as a PE; a PE with no/bad exception dir yields an empty `out`
// and true (module simply has no unwind info).
// Parsed PE exception-directory (.pdata) location + section table,
// shared by the x64 and ARM64 unwind-table readers below. ARM64 and
// x64 PEs lay out .pdata differently (8-byte vs 12-byte records), so
// the header walk is factored out once.
struct PeExcDir {
    bool ok = false;        // file opened & parsed as a supported PE
    uint16_t machine = 0;
    bool hasExc = false;    // exception directory present & nonempty
    uint32_t excRva = 0, excSize = 0;
    struct Sec {
        uint32_t vaddr, span, rawptr;
    };
    std::vector<Sec> secs;
};

bool peReadExceptionDir(const std::string& path, PeExcDir& out) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](uint64_t off, void* dst, size_t n) -> bool {
        return _fseeki64(fp, static_cast<__int64>(off), SEEK_SET) == 0 &&
               std::fread(dst, 1, n, fp) == n;
    };

    bool ok = false, hasExc = false;
    do {
        uint8_t dos[64];
        uint64_t peOff = 0;
        if (!rd(0, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z')
            break;
        std::memcpy(&peOff, dos + 0x3c, 4);
        uint8_t sig[4];
        if (!rd(peOff, sig, 4) || sig[0] != 'P' || sig[1] != 'E')
            break;
        uint8_t coff[20];
        if (!rd(peOff + 4, coff, sizeof(coff))) break;
        out.machine =
            static_cast<uint16_t>(coff[0] | (coff[1] << 8));
        const uint16_t nsec =
            static_cast<uint16_t>(coff[2] | (coff[3] << 8));
        const uint16_t sizeOpt =
            static_cast<uint16_t>(coff[16] | (coff[17] << 8));
        if (out.machine != 0x14c && out.machine != 0x8664 &&
            out.machine != 0xaa64)
            break;  // i386/x64/arm64 PEs carry pdata; others skipped
        const uint64_t optOff = peOff + 24;
        std::vector<uint8_t> opt(sizeOpt);
        if (!rd(optOff, opt.data(), opt.size())) break;
        uint16_t magic = 0;
        std::memcpy(&magic, opt.data(), 2);
        const bool pe32plus = (magic == 0x20b);
        if (!pe32plus && magic != 0x10b) break;
        // DataDirectory[3] (exception): PE32+ dirs at opt+112,
        // NumberOfRvaAndSizes at opt+108; PE32: opt+96 / opt+92.
        const size_t dirBase = pe32plus ? 112 : 96;
        const size_t numDirOff = pe32plus ? 108 : 92;
        if (opt.size() < dirBase + 3 * 8 + 8) break;
        uint32_t numDirs = 0;
        std::memcpy(&numDirs, opt.data() + numDirOff, 4);
        if (numDirs >= 4) {
            std::memcpy(&out.excRva, opt.data() + dirBase + 3 * 8, 4);
            std::memcpy(&out.excSize,
                        opt.data() + dirBase + 3 * 8 + 4, 4);
            if (out.excRva != 0 && out.excSize != 0) hasExc = true;
        }
        const uint64_t secOff = optOff + sizeOpt;
        out.secs.reserve(nsec);
        for (uint16_t i = 0; i < nsec; ++i) {
            uint8_t sh[40];
            if (!rd(secOff + static_cast<uint64_t>(i) * 40, sh,
                   sizeof(sh)))
                break;
            PeExcDir::Sec s{};
            uint32_t vsize = 0, rawsize = 0;
            std::memcpy(&vsize, sh + 8, 4);
            std::memcpy(&s.vaddr, sh + 12, 4);
            std::memcpy(&rawsize, sh + 16, 4);
            std::memcpy(&s.rawptr, sh + 20, 4);
            s.span = vsize > rawsize ? vsize : rawsize;
            out.secs.push_back(s);
        }
        ok = true;
    } while (false);
    std::fclose(fp);
    if (!ok) return false;
    out.ok = true;
    out.hasExc = hasExc;
    return true;
}

// Maps an RVA to a file offset through the section table (headers
// map 1:1 below the first section).
bool peRvaToOff(const PeExcDir& pe, uint32_t rva, uint64_t& off) {
    for (const auto& s : pe.secs) {
        if (rva >= s.vaddr && rva - s.vaddr < s.span) {
            off = static_cast<uint64_t>(s.rawptr) + (rva - s.vaddr);
            return true;
        }
    }
    if (!pe.secs.empty() && rva < pe.secs.front().vaddr) {
        off = rva;  // headers map 1:1
        return true;
    }
    return false;
}

// x64/i386 variant: reads the PE exception directory into `out` as
// raw IMAGE_RUNTIME_FUNCTION_ENTRY (.pdata) entries. All three
// fields are RVAs relative to the module's preferred image base,
// kept verbatim: dbghelp StackWalk64 pairs them with the GetModuleBase
// callback to locate .xdata in the debuggee's address space, exactly
// like RtlLookupFunctionEntry. Entries are sorted by BeginAddress for
// binary search. ARM64 PEs are handled by peEnumeratePdataArm64 —
// their .pdata records are 8 bytes, not RUNTIME_FUNCTION.
// Returns false only when the file cannot be opened or parsed as a
// PE; a PE with no/bad exception dir yields an empty `out` and true.
bool peEnumeratePdata(const std::string& path,
                      std::vector<RUNTIME_FUNCTION>& out) {
    PeExcDir pe;
    if (!peReadExceptionDir(path, pe)) return false;
    if (pe.machine == 0xaa64 || !pe.hasExc) return true;  // not ours
    uint64_t off = 0;
    if (!peRvaToOff(pe, pe.excRva, off)) return true;
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](uint64_t o, void* dst, size_t n) -> bool {
        return _fseeki64(fp, static_cast<__int64>(o), SEEK_SET) == 0 &&
               std::fread(dst, 1, n, fp) == n;
    };
    // IMAGE_RUNTIME_FUNCTION_ENTRY is 12 bytes {Begin,End,UnwindInfo}.
    constexpr size_t kEnt = sizeof(RUNTIME_FUNCTION);
    static_assert(kEnt == 12, "RUNTIME_FUNCTION layout changed");
    const uint64_t count = pe.excSize / kEnt;
    bool ok = true;
    if (count == 0 || count > (1ull << 20)) {  // ~1M entries cap
        ok = false;
    } else {
        out.resize(static_cast<size_t>(count));
        ok = rd(off, out.data(), static_cast<size_t>(count) * kEnt);
        if (!ok) out.clear();
    }
    std::fclose(fp);
    if (!ok) return true;  // truncated table: degrade to no unwind info
    // .pdata is sorted by BeginAddress by convention; sort anyway so
    // the binary search below never depends on file order.
    std::sort(out.begin(), out.end(),
              [](const RUNTIME_FUNCTION& a, const RUNTIME_FUNCTION& b) {
                  return a.BeginAddress < b.BeginAddress;
              });
    return true;
}

// ARM64 variant: reads the exception directory into `out` as raw
// 8-byte records {beginRva, unwindData} (winnt.h has no named struct
// for these; the second word's low 2 bits select .xdata / packed /
// fragment / link — see dc::win32dbg::arm64PdataKind). `pdataRva`/
// `pdataSize` receive the exception-directory RVA range, needed to
// resolve kind-3 link records (which store a .pdata record RVA, not
// a function RVA). Returns false only when the file cannot be opened
// or parsed; non-ARM64 or absent dirs yield an empty `out` + true.
bool peEnumeratePdataArm64(
    const std::string& path,
    std::vector<dc::win32dbg::Arm64PdataRec>& out, uint32_t* pdataRva,
    uint32_t* pdataSize) {
    PeExcDir pe;
    if (!peReadExceptionDir(path, pe)) return false;
    if (pdataRva) *pdataRva = pe.excRva;
    if (pdataSize) *pdataSize = pe.excSize;
    if (pe.machine != 0xaa64 || !pe.hasExc) return true;
    uint64_t off = 0;
    if (!peRvaToOff(pe, pe.excRva, off)) return true;
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](uint64_t o, void* dst, size_t n) -> bool {
        return _fseeki64(fp, static_cast<__int64>(o), SEEK_SET) == 0 &&
               std::fread(dst, 1, n, fp) == n;
    };
    constexpr size_t kEnt = 8;
    const uint64_t count = pe.excSize / kEnt;
    if (count == 0 || count > (1ull << 20) ||
        pe.excSize % kEnt != 0) {
        std::fclose(fp);
        return true;  // odd/truncated dir: degrade to no unwind info
    }
    std::vector<uint32_t> raw(static_cast<size_t>(count) * 2);
    const bool ok = rd(off, raw.data(), raw.size() * 4);
    std::fclose(fp);
    if (!ok) return true;
    out.resize(static_cast<size_t>(count));
    for (uint64_t i = 0; i < count; ++i) {
        out[static_cast<size_t>(i)].beginRva = raw[i * 2];
        out[static_cast<size_t>(i)].unwindData = raw[i * 2 + 1];
        out[static_cast<size_t>(i)].recRva =
            pe.excRva + static_cast<uint32_t>(i * 8);
    }
    std::sort(out.begin(), out.end(),
              [](const dc::win32dbg::Arm64PdataRec& a,
                 const dc::win32dbg::Arm64PdataRec& b) {
                  return a.beginRva < b.beginRva;
              });
    return true;
}


// dbghelp.dll function table, resolved lazily by SymFuncs::load().
// Every entry point dbghelp needs is fetched by name so partial or
// ancient dbghelp builds fail the load() check cleanly.
struct SymFuncs {
    decltype(&::SymSetOptions) SetOptions = nullptr;
    decltype(&::SymInitializeW) Initialize = nullptr;
    decltype(&::SymCleanup) Cleanup = nullptr;
    decltype(&::SymLoadModuleExW) LoadModuleEx = nullptr;
    decltype(&::SymEnumSymbolsW) EnumSymbols = nullptr;
    // Optional: only needed by stackTrace()'s unwind. Fetched by name
    // but NOT part of the required set — its absence degrades
    // stackTrace() to {} + unwindNote(), never the symbol lane.
    decltype(&::StackWalk64) StackWalk = nullptr;
    HMODULE mod = nullptr;

    bool load() {
        if (mod) return true;
        mod = LoadLibraryW(L"dbghelp.dll");
        if (!mod) return false;
        SetOptions = reinterpret_cast<decltype(SetOptions)>(
            GetProcAddress(mod, "SymSetOptions"));
        Initialize = reinterpret_cast<decltype(Initialize)>(
            GetProcAddress(mod, "SymInitializeW"));
        Cleanup = reinterpret_cast<decltype(Cleanup)>(
            GetProcAddress(mod, "SymCleanup"));
        LoadModuleEx = reinterpret_cast<decltype(LoadModuleEx)>(
            GetProcAddress(mod, "SymLoadModuleExW"));
        EnumSymbols = reinterpret_cast<decltype(EnumSymbols)>(
            GetProcAddress(mod, "SymEnumSymbolsW"));
        StackWalk = reinterpret_cast<decltype(StackWalk)>(
            GetProcAddress(mod, "StackWalk64"));
        if (!SetOptions || !Initialize || !Cleanup || !LoadModuleEx ||
            !EnumSymbols) {
            unload();
            return false;
        }
        return true;
    }
    void unload() {
        if (mod) FreeLibrary(mod);
        mod = nullptr;
        SetOptions = nullptr;
        Initialize = nullptr;
        Cleanup = nullptr;
        LoadModuleEx = nullptr;
        EnumSymbols = nullptr;
        StackWalk = nullptr;
    }
};

// Context + callback for SymEnumSymbolsW: appends (name, address)
// pairs until the shared cap, then stops enumeration (returning
// FALSE ends the walk; SymEnumSymbols reports success either way).
struct EnumSymCtx {
    std::vector<std::pair<std::string, Addr>>* out;
    size_t cap;
    bool truncated = false;
};

BOOL CALLBACK dbgSymEnumCb(PSYMBOL_INFOW sym, ULONG /*size*/,
                           PVOID user) {
    auto* ctx = static_cast<EnumSymCtx*>(user);
    if (!ctx || !ctx->out || !sym) return FALSE;
    if (ctx->out->size() >= ctx->cap) {
        ctx->truncated = true;
        return FALSE;
    }
    // SYMBOL_INFOW::Name is WCHAR; convert to UTF-8 like the rest of
    // the backend's string handling.
    const int wn = WideCharToMultiByte(CP_UTF8, 0, sym->Name, -1,
                                       nullptr, 0, nullptr, nullptr);
    if (wn <= 1) return TRUE;  // empty name: skip, keep enumerating
    std::string name(static_cast<size_t>(wn - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, sym->Name, -1, name.data(), wn,
                        nullptr, nullptr);
    ctx->out->emplace_back(std::move(name),
                           static_cast<Addr>(sym->Address));
    return TRUE;
}

// ---- stack-unwind support (threads()/stackTrace()) ---------------------
//
// StackWalk64 needs three callbacks; none receive a user pointer, so
// the active module table set is kept in the file-static `g_unwind`
// slot — it is only live for the duration of one stackTrace() call
// and the backend services one session per object (no concurrent
// unwinds).

// One loaded module's unwind + naming data.
struct Win32PdataMod {
    uint64_t base = 0;
    uint64_t size = 0;
    std::string name;   // module filename (Toolhelp szModule, UTF-8)
    std::vector<RUNTIME_FUNCTION> funcs;  // sorted by BeginAddress
    // ARM64 guests only: 8-byte .pdata records {beginRva, unwindData}
    // (packed/xdata/link — see dc::win32dbg) plus the exception-dir
    // RVA range used to resolve kind-3 link records.
    std::vector<dc::win32dbg::Arm64PdataRec> a64funcs;
    uint32_t pdataRva = 0;
    uint32_t pdataSize = 0;
};

struct UnwindCtx {
    const std::vector<std::unique_ptr<Win32PdataMod>>* mods = nullptr;
};

UnwindCtx g_unwind;

// ReadProcessMemory adapter for StackWalk64's ReadMemoryRoutine
// (PREAD_PROCESS_MEMORY_ROUTINE64: LPDWORD bytes-read, __stdcall).
BOOL CALLBACK unwindReadMem(HANDLE hProcess, DWORD64 base, PVOID buf,
                            DWORD size, LPDWORD read) {
    SIZE_T n = 0;
    const BOOL ok = ReadProcessMemory(
        hProcess,
        reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base)), buf,
        size, &n);
    if (read) *read = static_cast<DWORD>(n);
    return ok;
}

// Function-table access over our own .pdata tables
// (PFUNCTION_TABLE_ACCESS_ROUTINE64 returns PVOID). `addr` is a VA in
// the debuggee; entries store raw RVAs exactly like
// RtlLookupFunctionEntry results (StackWalk64 resolves the module base
// through unwindModuleBase for the .xdata read).
PVOID CALLBACK unwindFuncTable(HANDLE /*hProcess*/, DWORD64 addr) {
    const auto* mods = g_unwind.mods;
    if (!mods) return nullptr;
    for (const auto& m : *mods) {
        if (addr < m->base || addr >= m->base + m->size) continue;
        const uint32_t rva = static_cast<uint32_t>(addr - m->base);
        const auto& f = m->funcs;
        // Last entry with BeginAddress <= rva (funcs sorted).
        auto it = std::upper_bound(
            f.begin(), f.end(), rva,
            [](uint32_t v, const RUNTIME_FUNCTION& e) {
                return v < e.BeginAddress;
            });
        if (it == f.begin()) return nullptr;
        --it;
        if (rva >= it->EndAddress) return nullptr;
        return const_cast<RUNTIME_FUNCTION*>(&*it);
    }
    return nullptr;
}

// Module base for the module containing `addr` (0 when unknown) —
// StackWalk64 uses it to turn .pdata RVAs into debuggee VAs.
DWORD64 CALLBACK unwindModuleBase(HANDLE /*hProcess*/, DWORD64 addr) {
    const auto* mods = g_unwind.mods;
    if (!mods) return 0;
    for (const auto& m : *mods) {
        if (addr >= m->base && addr < m->base + m->size)
            return m->base;
    }
    return 0;
}

#endif  // _WIN32

}  // namespace

struct Win32DebuggerBackend::Impl {
#ifdef _WIN32
    HANDLE hProcess = nullptr;    // our own handle (VM/RPM/WPM/QUERY)
    DWORD pid = 0;
    bool alive = false;           // process has not exited
    bool running = false;         // threads resumed (transient, inside pumps)
    Addr entry = 0;
    uint64_t imageBase = 0;   // main module base (0 until known)
    std::vector<uint64_t> args;
    std::vector<std::pair<std::string, Addr>> symbols;
    // Symbol-lane diagnostics: "" when clean or when the dbghelp lane
    // was skipped silently; a short note when dbghelp/PDB lookup failed
    // (export-table symbols may still be present). Not an engine fault
    // — deliberately kept out of lastError.
    std::string symbolNote;
    // dbghelp.dll resolved lazily by loadSymbols(); freed there (or in
    // ~Impl if open() bailed mid-load).
    SymFuncs sym;
    bool symInitDone = false;  // SymInitialize without matching Cleanup
    std::string lastError;
    uint64_t steps = 0;

    // Thread bookkeeping: tid -> open handle (GET/SET_CONTEXT etc).
    std::unordered_map<DWORD, HANDLE> threads;
    DWORD curTid = 0;             // thread that produced the pending stop

    // Guest architecture (decided at open). The cached context below
    // is per-arch: `ctx` is the host-native CONTEXT — amd64 on x64
    // hosts, ARM64_NT_CONTEXT on ARM64 hosts — used iff tarch matches
    // the host native arch; `ctx32` is the WOW64_CONTEXT used iff
    // tarch == X86_32 (32-bit x86 guest on any host).
    GuestArch tarch = GuestArch::X64;
    CONTEXT ctx{};
    WOW64_CONTEXT ctx32{};
    bool ctxValid = false;

    // Dynamically-resolved WOW64/IsWow64Process2 entry points (kernel32
    // on Win10 1709+; WOW64 APIs absent on pure 32-bit Windows). Null
    // until resolveWow64Apis() runs; X86_32 guests fail honestly
    // without them.
    using Wow64GetCtxFn = BOOL(WINAPI*)(HANDLE, PWOW64_CONTEXT);
    using Wow64SetCtxFn = BOOL(WINAPI*)(HANDLE, const WOW64_CONTEXT*);
    using IsWow64Process2Fn =
        BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    Wow64GetCtxFn wow64GetCtx = nullptr;
    Wow64SetCtxFn wow64SetCtx = nullptr;
    IsWow64Process2Fn isWow64Process2 = nullptr;
    bool wow64ApisResolved = false;
    void resolveWow64Apis();

    // Per-arch context plumbing: getCtx/setCtx fetch+write the cached
    // context for the CURRENT tarch; curPc/curSp/curTrap*/curDr6 read
    // or modify the cached copy (no OS traffic).
    bool getCtx(HANDLE h);
    bool setCtx(HANDLE h);
    Addr curPc() const;
    void curSetPc(Addr pc);
    Addr curSp() const;
    bool curTrapSet() const;   // single-step flag armed in cached ctx
    void curSetTrap();         // arm it
    void curClearTrap();       // clear it
    uint32_t curDr6() const;   // x86 debug-status (0 on ARM64)
    void curClearDr6();        // clear sticky DR hit bits (x86 only)
    bool isX86Guest() const { return tarch != GuestArch::ARM64; }
    // Software-breakpoint encoding for the guest: 1-byte int3 on x86,
    // 4-byte `brk #0` on ARM64.
    size_t bpInsnLen() const { return tarch == GuestArch::ARM64 ? 4 : 1; }
    const uint8_t* bpInsnPatch() const {
        return tarch == GuestArch::ARM64 ? kBrkPatch : kInt3Patch;
    }
    // Guest detection: attach (IsWow64Process2) and launch (PE
    // machine). Both set tarch or fail with lastError.
    bool detectArchAttach();
    bool detectArchLaunch(uint16_t machine);

    // The pending debug event: while `pending` is true the debuggee is
    // frozen and this event still owes a ContinueDebugEvent.
    bool pending = false;
    DWORD pendingTid = 0;
    DWORD pendingStatus = DBG_CONTINUE;

    // int3/brk breakpoint state. bpOrig holds every known breakpoint's
    // original bytes (1 used on x86, up to 4 on ARM64); bpArmed =
    // currently patched; bpPendingRearm = hit, bytes restored, pc
    // rewound — the next resume must single-step the restored insn
    // before re-arming.
    std::unordered_map<Addr, std::array<uint8_t, 4>> bpOrig;
    std::unordered_map<Addr, DWORD> bpProtect;  // protect to restore
    std::vector<Addr> bpArmed;
    std::vector<Addr> bpPendingRearm;
    Addr lastBpHit = 0;
    // DebugBreakProcess's remote-breakin can leave ONE phantom
    // EXCEPTION_BREAKPOINT queued at the same address after attach;
    // waitForStop swallows a single matching foreign int3 inline.
    Addr consumedForeignBp = 0;

    // Hardware watchpoints (max 4 slots on x86 DRs, ARM64_MAX_
    // WATCHPOINTS on ARM64 DBGW regs). `watchpoints` is the armed
    // set in slot order; `drApplied` tracks which tids currently
    // have the registers programmed so threads created mid-session
    // get armed lazily.
    struct Watchpoint {
        Addr addr = 0;
        uint32_t size = 0;  // 1, 2, 4 or 8 (DR LEN / BAS encoding)
        WatchKind kind = WatchKind::Write;
    };
    std::vector<Watchpoint> watchpoints;
    std::deque<WatchHit> hits;
    std::unordered_set<DWORD> drApplied;
    // stepN() single-steps pendingTid: the tid that owns the TF flag
    // for the in-flight step (a SINGLE_STEP from any other thread is
    // NOT a completed step — it is that thread's own DR/TF trap).
    DWORD stepTid = 0;
    // Set by waitForStop when a reported WatchHit also completed the
    // in-flight TF step (trap came from stepTid itself).
    bool watchHitCompletedStep = false;

    // Lazily-enumerated committed regions (refreshed on each stop and
    // whenever memory-map-affecting events arrive).
    bool regionsValid = false;
    std::vector<MemRegion> regions;

    // Event pump + context helpers (defined below).
    StopKind waitForStop(bool stepping, EXCEPTION_DEBUG_INFO* excOut);
    bool refreshCtx();
    bool applyCtx();
    HANDLE threadHandle(DWORD tid);
    void noteThreadEvent(const DEBUG_EVENT& ev);
    // Debug-register watchpoint plumbing: program/clear Dr0-3+Dr7
    // (x86) or Wcr/Wvr slots (ARM64) on one thread (drApplied
    // bookkeeping included unless markApplied=false — used for the
    // best-effort CREATE_THREAD arm, whose debug registers the
    // kernel may discard at first run; the thread's first real
    // event re-arms via syncDrsFor), fan out to every debuggee
    // thread, lazily sync the reporting thread, record a hit.
    bool applyDrsToTid(DWORD tid, bool markApplied = true);
    void applyDrsAll();
    void syncDrsFor(DWORD tid);
    void noteWatchHits();
    // ARM64 only: match an EXCEPTION_BREAKPOINT's ExceptionInformation
    // (watchpoint hits carry the faulting data address in [1]) against
    // the armed set and record WatchHits. Returns true on a match.
    bool noteArm64WatchHits(const EXCEPTION_RECORD& rec);
    // Re-arms every bp parked in bpPendingRearm (the restored insn has
    // executed). Called by stepN() after each completed step.
    void rearmBreakpoints();
    // Fills `symbols` from PE export tables + (optionally) dbghelp PDB
    // publics for every module in the open()-time snapshot. Never
    // fails open(): problems land in `symbolNote` and symbols may be
    // empty. Duplicate names across modules are dropped first-wins
    // (exports before PDB publics; earlier-loaded modules first).
    void loadSymbols();

    // ---- threads()/stackTrace() support ----
    // Lazily-built per-module unwind tables: every loaded module's
    // .pdata (parsed from its file on disk) plus its VA range, used by
    // the StackWalk64 FunctionTableAccess/GetModuleBase callbacks and
    // by frame naming. `funcs` vectors stay put after the build (the
    // unique_ptr indirection keeps PdataMod objects stable too).
    std::vector<std::unique_ptr<Win32PdataMod>> pdataMods;
    bool pdataBuilt = false;
    void buildPdataTables();
    // pc/sp of an arbitrary (already-suspended) thread handle, per
    // guest arch. False when the context cannot be read.
    bool threadPcSp(HANDLE h, Addr& pc, Addr& sp);
    // Lazily-sorted (addr -> name) copy of `symbols` for nearest-
    // symbol frame naming.
    bool symIndexBuilt = false;
    std::vector<std::pair<Addr, std::string>> symIndex;
    void buildSymIndex();
    // Nearest symbol <= pcAddr with address inside [lo, hi); false
    // when the module range holds no symbol at or below pcAddr.
    bool lookupSymbolIn(Addr pcAddr, uint64_t lo, uint64_t hi,
                        std::string& name, Addr& symAddr);
    // Fills the module/moduleBase/function/functionAddr/offset fields
    // of `f` for `pc` from pdataMods + symIndex — shared by the
    // StackWalk64 (x86-64) and frame-pointer (ARM64) unwind paths.
    void nameFrame(uint64_t pc, Win32StackFrame& f);
    // Diagnostic for the most recent threads()/stackTrace() call
    // ("" when clean) — deliberately separate from lastError, which
    // tracks execution faults.
    std::string unwindNote;

    ~Impl() {
        // dbghelp state must be released before hProcess closes.
        if (symInitDone && sym.Cleanup && hProcess)
            sym.Cleanup(hProcess);
        symInitDone = false;
        sym.unload();
        for (auto& [tid, h] : threads)
            if (h) CloseHandle(h);
        threads.clear();
        if (hProcess) CloseHandle(hProcess);
        hProcess = nullptr;
    }
#endif
};

Win32DebuggerBackend::Win32DebuggerBackend() : impl_(new Impl) {}
// ~Win32DebuggerBackend is defined at the bottom of this file, after
// the Win32 helpers it calls (disarmBp et al.).

#ifdef _WIN32

namespace {

// ---- small Win32 helpers -------------------------------------------------

// VirtualQueryEx enumeration -> committed regions. Caller holds no
// locks; the debuggee is frozen while we run.
void enumerateRegions(HANDLE hProcess, std::vector<MemRegion>& out) {
    out.clear();
    MEMORY_BASIC_INFORMATION mbi{};
    for (uintptr_t addr = 0;;) {
        if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr),
                           &mbi, sizeof(mbi)) == 0)
            break;
        const uintptr_t next =
            reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && mbi.RegionSize != 0) {
            const DWORD p = mbi.Protect;
            const bool guard = (p & PAGE_GUARD) != 0;
            const bool writable =
                !guard &&
                (p & (PAGE_READWRITE | PAGE_WRITECOPY |
                      PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            out.push_back({static_cast<Addr>(
                               reinterpret_cast<uintptr_t>(mbi.BaseAddress)),
                           static_cast<uint64_t>(mbi.RegionSize), writable});
        }
        if (next <= addr) break;  // wrap guard
        addr = next;
    }
}

// Writes `len` bytes at `addr` in the debuggee via WPM (bypasses our
// read/writeMem granularity — used for int3 patching).
bool writeBytes(HANDLE hProcess, Addr addr, const void* data, size_t len) {
    SIZE_T n = 0;
    return WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(
                                             static_cast<uintptr_t>(addr)),
                              data, len, &n) &&
           n == len;
}

// Patches `len` bytes at `addr` with `patch` (0xCC int3 on x86, brk #0
// on ARM64). On success stores the original bytes in `origOut` and
// the page's previous protection in `protOut`.
bool armBp(HANDLE hProcess, Addr addr, const uint8_t* patch, size_t len,
           std::array<uint8_t, 4>& origOut, DWORD& protOut) {
    DWORD old = 0;
    if (!VirtualProtectEx(hProcess,
                          reinterpret_cast<LPVOID>(
                              static_cast<uintptr_t>(addr)),
                          static_cast<SIZE_T>(len),
                          PAGE_EXECUTE_READWRITE, &old))
        return false;
    std::array<uint8_t, 4> orig{};
    SIZE_T n = 0;
    if (!ReadProcessMemory(hProcess,
                           reinterpret_cast<LPCVOID>(
                               static_cast<uintptr_t>(addr)),
                           orig.data(), len, &n) ||
        n != len) {
        DWORD tmp;
        VirtualProtectEx(hProcess,
                         reinterpret_cast<LPVOID>(
                             static_cast<uintptr_t>(addr)),
                         static_cast<SIZE_T>(len), old, &tmp);
        return false;
    }
    SIZE_T wn = 0;
    const bool ok =
        WriteProcessMemory(hProcess,
                           reinterpret_cast<LPVOID>(
                               static_cast<uintptr_t>(addr)),
                           patch, len, &wn) &&
        wn == len;
    // Restore the page's original protection immediately — the bytes
    // stay patched but the page goes back to its prior ACL.
    DWORD tmp;
    VirtualProtectEx(hProcess,
                     reinterpret_cast<LPVOID>(
                         static_cast<uintptr_t>(addr)),
                     static_cast<SIZE_T>(len), old, &tmp);
    if (!ok) return false;
    origOut = orig;
    protOut = old;
    return true;
}

// Restores the original `len` bytes at `addr` and its recorded
// protection.
bool disarmBp(HANDLE hProcess, Addr addr, const std::array<uint8_t, 4>& orig,
              size_t len, DWORD prot) {
    DWORD old = 0;
    VirtualProtectEx(hProcess,
                     reinterpret_cast<LPVOID>(
                         static_cast<uintptr_t>(addr)),
                     static_cast<SIZE_T>(len), PAGE_EXECUTE_READWRITE,
                     &old);
    const bool ok = writeBytes(hProcess, addr, orig.data(), len);
    DWORD tmp;
    VirtualProtectEx(hProcess,
                     reinterpret_cast<LPVOID>(
                         static_cast<uintptr_t>(addr)),
                     static_cast<SIZE_T>(len), prot, &tmp);
    return ok;
}

bool addrIn(const std::vector<Addr>& v, Addr a) {
    for (Addr x : v)
        if (x == a) return true;
    return false;
}

void vecErase(std::vector<Addr>& v, Addr a) {
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == a) {
            v.erase(v.begin() + static_cast<long>(i));
            return;
        }
    }
}

// x86-64 instruction-prefix bytes for the stepOver call scan: legacy
// prefixes, operand/address-size overrides, and REX (0x40-0x4F is
// always a REX prefix in 64-bit mode).
bool isX86PrefixByte(uint8_t b) {
    switch (b) {
        case 0xF0: case 0xF2: case 0xF3:
        case 0x66: case 0x67:
        case 0x2E: case 0x36: case 0x3E:
        case 0x26: case 0x64: case 0x65:
            return true;
        default:
            return b >= 0x40 && b <= 0x4F;
    }
}

// 32-bit-mode variant: 0x40-0x4F are INC/DEC r32 opcodes in i386 code,
// NOT REX prefixes — the REX range must be excluded or the scan would
// skip past the real opcode.
bool isX86PrefixByte32(uint8_t b) {
    switch (b) {
        case 0xF0: case 0xF2: case 0xF3:
        case 0x66: case 0x67:
        case 0x2E: case 0x36: case 0x3E:
        case 0x26: case 0x64: case 0x65:
            return true;
        default:
            return false;
    }
}

}  // namespace

// ---- Impl event pump ------------------------------------------------------
//
// waitForStop() blocks in WaitForDebugEvent until a "reportable" stop:
// a completed single-step, one of our breakpoints, a surface-worthy
// exception, a foreign int3, or process exit. Bookkeeping events
// (thread/DLL create+exit, output debug strings, RIP events) are
// continued inline; first-chance exceptions are passed to the debuggee
// with DBG_EXCEPTION_NOT_HANDLED while running, but surface immediately
// while stepping (the stepped instruction faulted — the caller must
// see it). When a reportable stop is reached the event is LEFT pending:
// the caller decides the continue status, and `pending*` records it.
// The debuggee is therefore always suspended whenever control returns
// to a public method.

StopKind Win32DebuggerBackend::Impl::waitForStop(bool stepping,
                                               EXCEPTION_DEBUG_INFO* excOut) {
    watchHitCompletedStep = false;
    for (;;) {
        DEBUG_EVENT ev{};
        if (!WaitForDebugEvent(&ev, INFINITE)) {
            lastError = win32Err("WaitForDebugEvent", GetLastError());
            alive = false;
            return StopKind::ProcessExit;
        }
        if (ev.dwProcessId != pid) {
            // Event for ANOTHER process still attached to this
            // debugging thread (e.g. an earlier session whose
            // debuggee has not been detached yet). Answer it inline
            // — passing exceptions through to that debuggee — and
            // keep waiting for our own process.
            ContinueDebugEvent(
                ev.dwProcessId, ev.dwThreadId,
                ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT
                    ? DBG_EXCEPTION_NOT_HANDLED
                    : DBG_CONTINUE);
            continue;
        }
        const DWORD tid = ev.dwThreadId;
        curTid = tid;
        noteThreadEvent(ev);
        // Arm/disarm this thread's DR watchpoints on ANY of its debug
        // events: the CREATE_THREAD-time SetThreadContext does not
        // always survive the kernel's first-run context init, so a
        // thread that emits any event (breakpoint, output string, DLL
        // activity attributed to it, ...) gets (re)programmed here.
        // Cheap: a set lookup unless the arming state is stale. The
        // CREATE_THREAD event itself is excluded — its arm is
        // deliberately unmarked so the NEXT event re-arms for real.
        if (ev.dwDebugEventCode != CREATE_THREAD_DEBUG_EVENT)
            syncDrsFor(tid);
        DWORD contStatus = DBG_CONTINUE;
        StopKind kind = StopKind::ProcessExit;
        bool report = false;

        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                // lpBaseOfImage is the main module base (useful on
                // attach, where no prior event carried it).
                regionsValid = false;
                if (ev.u.CreateProcessInfo.hFile)
                    CloseHandle(ev.u.CreateProcessInfo.hFile);
                break;
            }
            case CREATE_THREAD_DEBUG_EVENT:
                regionsValid = false;  // thread count may have changed
                // The new thread is suspended at its create event —
                // arm its DR watchpoints now so it cannot slip a
                // watched access before its first reported stop.
                if (!watchpoints.empty()) {
                    // Best-effort only: the kernel may discard DRs
                    // programmed on a not-yet-started thread, so this
                    // does NOT mark drApplied — the thread's first
                    // real debug event re-arms via syncDrsFor.
                    applyDrsToTid(tid, false);
                }
                break;
            case EXIT_THREAD_DEBUG_EVENT:
                regionsValid = false;
                drApplied.erase(tid);  // DRs die with the thread
                break;
            case LOAD_DLL_DEBUG_EVENT:
            case UNLOAD_DLL_DEBUG_EVENT:
                regionsValid = false;
                break;
            case EXIT_PROCESS_DEBUG_EVENT:
                alive = false;
                // The exit event still owes a ContinueDebugEvent —
                // record it pending so the destructor (or a later op)
                // answers it cleanly.
                kind = StopKind::ProcessExit;
                report = true;
                break;
            case EXCEPTION_DEBUG_EVENT: {
                const DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
                if (excOut) *excOut = ev.u.Exception;
                // WOW64 guests: 32-bit int3 / TF traps reach this 64-bit
                // debugger as STATUS_WX86_BREAKPOINT (0x4000001F) /
                // STATUS_WX86_SINGLE_STEP (0x4000001E) instead of the
                // native codes — normalize them onto the same paths.
                const bool isBpExc =
                    code == EXCEPTION_BREAKPOINT ||
                    (tarch == GuestArch::X86_32 &&
                     code == 0x4000001Ful);  // STATUS_WX86_BREAKPOINT
                const bool isStepExc =
                    code == EXCEPTION_SINGLE_STEP ||
                    (tarch == GuestArch::X86_32 &&
                     code == 0x4000001Eu);  // STATUS_WX86_SINGLE_STEP
                static const bool wdbgTrace = [] {
#ifdef _MSC_VER
                    char* buf = nullptr;
                    size_t len = 0;
                    const bool set = (_dupenv_s(&buf, &len, "DC_WDBG_TRACE") == 0 && buf != nullptr);
                    std::free(buf);
                    return set;
#else
                    return getenv("DC_WDBG_TRACE") != nullptr;
#endif
                }();
                if (wdbgTrace)
                    std::fprintf(stderr,
                                 "[wdbg] exc code=0x%08lx addr=%p "
                                 "first=%lu stepping=%d tarch=%d\n",
                                 static_cast<unsigned long>(code),
                                 ev.u.Exception.ExceptionRecord
                                     .ExceptionAddress,
                                 static_cast<unsigned long>(
                                     ev.u.Exception.dwFirstChance),
                                 stepping ? 1 : 0,
                                 static_cast<int>(tarch));
                if (isBpExc) {  // int3 / wx86 breakpoint
                    // Ours? On x86 the trap insn is 1 byte (int3) and pc
                    // sits one past it; on ARM64 `brk #0` is 4 bytes and
                    // pc sits 4 past it. ExceptionAddress is the trap
                    // instruction itself on both — prefer it, fall back
                    // to pc - insnLen.
                    refreshCtx();
                    const Addr pcv = curPc();
                    const size_t blen = bpInsnLen();
                    Addr bpAddr =
                        pcv >= blen ? pcv - blen : 0;
                    const Addr excAddr =
                        reinterpret_cast<Addr>(
                            ev.u.Exception.ExceptionRecord
                                .ExceptionAddress);
                    if (excAddr != 0) bpAddr = excAddr;
                    if (excAddr != 0 && excAddr == consumedForeignBp) {
                        // Phantom breakin int3 left by the attach-time
                        // DebugBreakProcess — swallow it once and keep
                        // waiting (never reaches the debuggee).
                        consumedForeignBp = 0;
                        contStatus = DBG_CONTINUE;
                        break;
                    }
                    if (bpAddr == 0 ||
                        std::find(bpArmed.begin(), bpArmed.end(), bpAddr) ==
                            bpArmed.end()) {
                        // Not one of our software breakpoints. On
                        // ARM64 a hardware WATCHPOINT hit is also
                        // delivered as EXCEPTION_BREAKPOINT (a brk
                        // gives NumberParameters==1 with
                        // ExceptionInformation[0]==0; a watchpoint
                        // carries >=2 params with the faulting data
                        // address in [1]) — try that match before
                        // calling the breakpoint foreign.
                        if (tarch == GuestArch::ARM64 &&
                            noteArm64WatchHits(
                                ev.u.Exception.ExceptionRecord)) {
                            // Watchpoints are post-access traps: the
                            // accessing instruction already completed.
                            // If it was the SS-stepped instruction the
                            // step completed too — clear PSTATE.SS so
                            // execution does not keep stepping.
                            if (stepping && tid == stepTid &&
                                curTrapSet()) {
                                curClearTrap();
                                applyCtx();
                                watchHitCompletedStep = true;
                            }
                            kind = StopKind::WatchHit;
                            contStatus = DBG_CONTINUE;
                            report = true;
                        } else if (stepping) {
                            // initial system breakpoint,
                            // DebugBreakProcess, app int3/brk.
                            kind = StopKind::ForeignBp;
                            contStatus = DBG_EXCEPTION_NOT_HANDLED;
                            report = true;
                        } else {
                            contStatus = DBG_EXCEPTION_NOT_HANDLED;
                        }
                    } else {
                        // trap hit: restore the original bytes, rewind
                        // pc, park the bp in pendingRearm.
                        auto it = bpOrig.find(bpAddr);
                        const std::array<uint8_t, 4> orig =
                            it != bpOrig.end() ? it->second
                                               : std::array<uint8_t, 4>{};
                        auto pt = bpProtect.find(bpAddr);
                        const DWORD prot =
                            pt != bpProtect.end() ? pt->second : PAGE_EXECUTE_READ;
                        disarmBp(hProcess, bpAddr, orig, bpInsnLen(), prot);
                        vecErase(bpArmed, bpAddr);
                        if (!addrIn(bpPendingRearm, bpAddr))
                            bpPendingRearm.push_back(bpAddr);
                        curSetPc(bpAddr);
                        ctxValid = true;
                        applyCtx();
                        lastBpHit = bpAddr;
                        kind = StopKind::BpHit;
                        report = true;
                    }
                } else if (isStepExc) {  // single-step / wx86 step
                    refreshCtx();
                    // Dr6.B0-B3 record which DR watchpoint slots
                    // fired; BS (bit 14) is the TF step flag (x86).
                    // ARM64 has no Dr6 — its watchpoints arrive as
                    // EXCEPTION_BREAKPOINT (handled above), never as
                    // SINGLE_STEP, so drHit is always false there. A
                    // data watchpoint is a TRAP: the accessing
                    // instruction already completed.
                    const bool drHit = isX86Guest() && ctxValid &&
                                       !watchpoints.empty() &&
                                       (curDr6() & 0xFULL) != 0;
                    // The in-flight step only completes when the trap
                    // comes from the thread stepN() put the step flag
                    // on; a SINGLE_STEP from any other thread is that
                    // thread's own DR/SS/TF trap, not our step.
                    const bool ourStep = stepping && tid == stepTid;
                    if (ourStep) {
                        // Completed instruction: clear the step flag so
                        // a stray user-set trap cannot turn run() into
                        // an accidental single-step storm.
                        if (curTrapSet()) curClearTrap();
                        if (drHit) {
                            // The stepped insn ALSO hit a watchpoint:
                            // step completed AND watch fired.
                            noteWatchHits();
                            watchHitCompletedStep = true;
                            kind = StopKind::WatchHit;
                            contStatus = DBG_CONTINUE;
                            report = true;
                        } else {
                            // StepDone: write back the (possibly
                            // flag-cleared) context.
                            applyCtx();
                            kind = StopKind::StepDone;
                            report = true;
                        }
                    } else if (drHit) {
                        // Watchpoint hit outside an in-flight step
                        // (free run, or another thread while stepping).
                        noteWatchHits();
                        kind = StopKind::WatchHit;
                        contStatus = DBG_CONTINUE;
                        report = true;
                    } else if (ctxValid && curTrapSet()) {
                        // Stray TF/SS / foreign single-step: clear the
                        // trap flag on THIS thread and keep waiting —
                        // never our step, never a watch hit.
                        curClearTrap();
                        applyCtx();
                    }
                    // else: SINGLE_STEP with no DR hit and no TF —
                    // absorb with DBG_CONTINUE and keep waiting.
                } else if (tarch == GuestArch::X86_32 &&
                           (code == 0x4000001CUL ||  // WX86_UNSIMULATE
                            code == 0x4000001DUL)) {// WX86_CONTINUE
                    // WOW64-subsystem internal statuses: traps raised
                    // by the wx86 translation layer, never app
                    // exceptions — continue inline and keep waiting.
                    contStatus = DBG_CONTINUE;
                } else {
                    // Any other exception. Second-chance (or any
                    // exception while stepping) surfaces to the caller;
                    // first-chance during run() goes to the debuggee.
                    const bool second = ev.u.Exception.dwFirstChance == 0;
                    if (stepping || second) {
                        kind = StopKind::Exception;
                        contStatus = DBG_EXCEPTION_NOT_HANDLED;
                        report = true;
                    } else {
                        contStatus = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                break;
            }
            default:
                break;  // OUTPUT_DEBUG_STRING, RIP_EVENT, ...
        }

        if (report) {
            pending = true;
            pendingTid = tid;
            pendingStatus = contStatus;
            // BpHit already refreshed + rewound ctx.Rip and wrote it
            // back via applyCtx(); refetching would be redundant (and
            // would mask an applyCtx failure).
            if (kind != StopKind::BpHit) refreshCtx();
            // Make sure the reporting thread has the current DR
            // watchpoint set (covers threads whose create event
            // predates addWatchpoint or that we have not seen).
            syncDrsFor(curTid);
            regionsValid = false;
            return kind;
        }
        // Continue the event inline and keep waiting.
        ContinueDebugEvent(ev.dwProcessId, tid, contStatus);
    }
}


// ---- per-arch context plumbing ---------------------------------------------
//
// The cached context (`ctx` / `ctx32`) always mirrors curTid's state in
// the guest's own register file:
//   X64     -> CONTEXT (CONTEXT_AMD64) via Get/SetThreadContext
//   X86_32  -> WOW64_CONTEXT via Wow64Get/SetThreadContext (kernel32,
//              resolved lazily — absent on pure 32-bit Windows and on
//              ARM64 hosts where WOW64 does not exist)
//   ARM64   -> ARM64_NT_CONTEXT (== CONTEXT on _ARM64_ builds) via
//              Get/SetThreadContext; compile-guarded, untested on hw.

void Win32DebuggerBackend::Impl::resolveWow64Apis() {
    if (wow64ApisResolved) return;
    wow64ApisResolved = true;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return;
    wow64GetCtx = reinterpret_cast<Wow64GetCtxFn>(
        GetProcAddress(k32, "Wow64GetThreadContext"));
    wow64SetCtx = reinterpret_cast<Wow64SetCtxFn>(
        GetProcAddress(k32, "Wow64SetThreadContext"));
    isWow64Process2 = reinterpret_cast<IsWow64Process2Fn>(
        GetProcAddress(k32, "IsWow64Process2"));
}

bool Win32DebuggerBackend::Impl::getCtx(HANDLE h) {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        if (!wow64GetCtx) {
            lastError =
                "WOW64 context APIs unavailable "
                "(Wow64GetThreadContext not found)";
            return false;
        }
        ctx32.ContextFlags = kWow64CtxFlags;
        if (!wow64GetCtx(h, &ctx32)) {
            lastError = win32Err("Wow64GetThreadContext", GetLastError());
            return false;
        }
        return true;
    }
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) {
        ctx.ContextFlags = kArm64CtxFlags;
        if (!GetThreadContext(h, &ctx)) {
            lastError = win32Err("GetThreadContext(ARM64)", GetLastError());
            return false;
        }
        return true;
    }
#endif
#if defined(_AMD64_)
    ctx.ContextFlags = kCtxFlags;
    if (!GetThreadContext(h, &ctx)) {
        lastError = win32Err("GetThreadContext", GetLastError());
        return false;
    }
    return true;
#else
    (void)h;
    return false;
#endif
}

bool Win32DebuggerBackend::Impl::setCtx(HANDLE h) {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        if (!wow64SetCtx) {
            lastError =
                "WOW64 context APIs unavailable "
                "(Wow64SetThreadContext not found)";
            return false;
        }
        ctx32.ContextFlags = kWow64CtxFlags;
        if (!wow64SetCtx(h, &ctx32)) {
            lastError = win32Err("Wow64SetThreadContext", GetLastError());
            return false;
        }
        return true;
    }
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) {
        ctx.ContextFlags = kArm64CtxFlags;
        if (!SetThreadContext(h, &ctx)) {
            lastError = win32Err("SetThreadContext(ARM64)", GetLastError());
            return false;
        }
        return true;
    }
#endif
#if defined(_AMD64_)
    return SetThreadContext(h, &ctx) != 0;
#else
    (void)h;
    return false;
#endif
}

// Fetches (or refetches) the context of curTid in the guest's arch.
bool Win32DebuggerBackend::Impl::refreshCtx() {
    if (!alive || curTid == 0) {
        ctxValid = false;
        return false;
    }
    HANDLE h = threadHandle(curTid);
    if (!h) {
        ctxValid = false;
        return false;
    }
    if (!getCtx(h)) {
        ctxValid = false;
        return false;
    }
    ctxValid = true;
    return true;
}

// Writes the cached context back to curTid (call only while the
// debuggee is stopped).
bool Win32DebuggerBackend::Impl::applyCtx() {
    if (!ctxValid || curTid == 0) return false;
    HANDLE h = threadHandle(curTid);
    if (!h) return false;
    return setCtx(h);
}

Addr Win32DebuggerBackend::Impl::curPc() const {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) return ctx32.Eip;
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) return ctx.Pc;
#endif
#if defined(_AMD64_)
    return ctx.Rip;
#else
    return 0;
#endif
}

void Win32DebuggerBackend::Impl::curSetPc(Addr pc) {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        ctx32.Eip = static_cast<DWORD>(pc);
        return;
    }
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) {
        ctx.Pc = pc;
        return;
    }
#endif
#if defined(_AMD64_)
    ctx.Rip = pc;
#else
    (void)pc;
#endif
}

Addr Win32DebuggerBackend::Impl::curSp() const {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) return ctx32.Esp;
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) return ctx.Sp;
#endif
#if defined(_AMD64_)
    return ctx.Rsp;
#else
    return 0;
#endif
}

bool Win32DebuggerBackend::Impl::curTrapSet() const {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32)
        return (ctx32.EFlags & kTrapFlag) != 0;
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64)
        return (ctx.Cpsr & kArm64StepBit) != 0;
#endif
#if defined(_AMD64_)
    return (ctx.EFlags & kTrapFlag) != 0;
#else
    return false;
#endif
}

void Win32DebuggerBackend::Impl::curSetTrap() {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        ctx32.EFlags |= kTrapFlag;
        return;
    }
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) {
        ctx.Cpsr |= kArm64StepBit;  // PSTATE.SS
        return;
    }
#endif
#if defined(_AMD64_)
    ctx.EFlags |= kTrapFlag;
#else
#endif
}

void Win32DebuggerBackend::Impl::curClearTrap() {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        ctx32.EFlags &= ~kTrapFlag;
        return;
    }
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) {
        ctx.Cpsr &= ~kArm64StepBit;
        return;
    }
#endif
#if defined(_AMD64_)
    ctx.EFlags &= ~kTrapFlag;
#else
#endif
}

uint32_t Win32DebuggerBackend::Impl::curDr6() const {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) return ctx32.Dr6;
#endif
#if defined(_AMD64_)
    return static_cast<uint32_t>(ctx.Dr6 & 0xFull);
#else
    return 0;  // ARM64: no Dr6 — watchpoint hits arrive via
               // EXCEPTION_BREAKPOINT + ExceptionInformation instead
#endif
}

void Win32DebuggerBackend::Impl::curClearDr6() {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        ctx32.Dr6 &= ~static_cast<DWORD>(0xF);
        return;
    }
#endif
#if defined(_AMD64_)
    ctx.Dr6 &= ~0xFULL;
#else
#endif
}

// ---- guest-arch detection ---------------------------------------------------
//
// IMAGE_FILE_MACHINE_ARM64EC is 0xA641 (not always named in winnt.h).
constexpr uint16_t kMachineArm64Ec = 0xA641;

bool Win32DebuggerBackend::Impl::detectArchAttach() {
    resolveWow64Apis();
#if defined(_AMD64_)
    USHORT procMachine = 0;
    USHORT nativeMachine = 0;
    if (isWow64Process2 &&
        isWow64Process2(hProcess, &procMachine, &nativeMachine)) {
        switch (procMachine) {
            case IMAGE_FILE_MACHINE_AMD64:
                tarch = GuestArch::X64;
                return true;
            case IMAGE_FILE_MACHINE_I386:
                if (wow64GetCtx && wow64SetCtx) {
                    tarch = GuestArch::X86_32;
                    return true;
                }
                lastError =
                    "win32 attach: 32-bit (WOW64) target but "
                    "Wow64Get/SetThreadContext unavailable";
                return false;
            case IMAGE_FILE_MACHINE_ARM64:
                lastError =
                    "win32 attach: ARM64 target cannot be debugged by "
                    "an x64 build of this tool";
                return false;
            case kMachineArm64Ec:
                lastError =
                    "win32 attach: ARM64EC targets are not supported";
                return false;
            default:
                break;
        }
    }
    // Older fallback (pre-Win10 1709): IsWow64Process only distinguishes
    // WOW64 from native — good enough for the two x86 flavors.
    {
        BOOL wow = FALSE;
        if (IsWow64Process(hProcess, &wow)) {
            if (wow) {
                if (wow64GetCtx && wow64SetCtx) {
                    tarch = GuestArch::X86_32;
                    return true;
                }
                lastError =
                    "win32 attach: 32-bit (WOW64) target but "
                    "Wow64Get/SetThreadContext unavailable";
                return false;
            }
            tarch = GuestArch::X64;
            return true;
        }
    }
    // Cannot determine — assume the host-native arch rather than
    // guessing wrong on context layout.
    tarch = GuestArch::X64;
    return true;
#elif defined(_ARM64_)
    USHORT procMachine = 0;
    USHORT nativeMachine = 0;
    if (isWow64Process2 &&
        isWow64Process2(hProcess, &procMachine, &nativeMachine)) {
        if (procMachine == IMAGE_FILE_MACHINE_ARM64) {
            tarch = GuestArch::ARM64;
            return true;
        }
        lastError =
            "win32 attach: only ARM64 guests are supported by an ARM64 "
            "build of this tool";
        return false;
    }
    tarch = GuestArch::ARM64;
    return true;
#else
    // 32-bit host build: only i386 guests exist.
    tarch = GuestArch::X86_32;
    return true;
#endif
}

bool Win32DebuggerBackend::Impl::detectArchLaunch(uint16_t machine) {
    resolveWow64Apis();
#if defined(_AMD64_)
    switch (machine) {
        case IMAGE_FILE_MACHINE_AMD64:
            tarch = GuestArch::X64;
            return true;
        case IMAGE_FILE_MACHINE_I386:
            if (wow64GetCtx && wow64SetCtx) {
                tarch = GuestArch::X86_32;
                return true;
            }
            lastError =
                "win32 launch: 32-bit PE needs Wow64Get/SetThreadContext "
                "(unavailable on this system)";
            return false;
        case IMAGE_FILE_MACHINE_ARM64:
        case kMachineArm64Ec:
            lastError =
                "win32 launch: ARM64/ARM64EC PE cannot be debugged by "
                "an x64 build of this tool";
            return false;
        default:
            lastError = "win32 launch: unsupported PE machine type 0x";
            {
                char b[8];
                std::snprintf(b, sizeof(b), "%04x",
                              static_cast<unsigned>(machine));
                lastError += b;
            }
            return false;
    }
#elif defined(_ARM64_)
    if (machine == IMAGE_FILE_MACHINE_ARM64) {
        tarch = GuestArch::ARM64;
        return true;
    }
    lastError =
        "win32 launch: only ARM64 PE images are supported by an ARM64 "
        "build of this tool";
    return false;
#else
    if (machine == IMAGE_FILE_MACHINE_I386) {
        tarch = GuestArch::X86_32;
        return true;
    }
    lastError = "win32 launch: only i386 PE images are supported by a "
                "32-bit build of this tool";
    return false;
#endif
}

HANDLE Win32DebuggerBackend::Impl::threadHandle(DWORD tid) {
    auto it = threads.find(tid);
    if (it != threads.end()) return it->second;
    HANDLE h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                              THREAD_QUERY_INFORMATION,
                          FALSE, tid);
    if (h) threads.emplace(tid, h);
    return h;
}

void Win32DebuggerBackend::Impl::noteThreadEvent(const DEBUG_EVENT& ev) {
    // Keep the handle map honest: cache the event's thread handle when
    // the API hands us one, drop it on thread exit.
    switch (ev.dwDebugEventCode) {
        case CREATE_THREAD_DEBUG_EVENT:
            if (ev.u.CreateThread.hThread) {
                CloseHandle(ev.u.CreateThread.hThread);  // dup; we OpenThread
            }
            break;
        case EXIT_THREAD_DEBUG_EVENT: {
            auto it = threads.find(ev.dwThreadId);
            if (it != threads.end()) {
                CloseHandle(it->second);
                threads.erase(it);
            }
            drApplied.erase(ev.dwThreadId);
            break;
        }
        default:
            break;
    }
}

// ---- debug-register watchpoint plumbing -----------------------------------
//
// x86 guests (both X64 and WOW64) use Dr0-Dr3 + Dr7: Dr0-Dr3 hold the
// linear watch addresses, Dr7 packs per-slot {L-enable, RW, LEN} fields
// (4 bits per slot at bits 16-31: RW at +0/+1, LEN at +2/+3) and Dr6.B0-B3
// reports which slot fired. WOW64_CONTEXT carries the same registers as
// 32-bit DWORDs — addresses are already < 4 GiB so no truncation issue.
// Data breakpoints are TRAPS — the accessing instruction has already
// retired when EXCEPTION_SINGLE_STEP arrives.
//
// ARM64 guests use the CONTEXT debug registers instead (Windows 11+
// SDKs only — see DC_WIN32_ARM64_WATCHPOINTS): Wvr[i] holds the
// 8-byte-aligned watch base and Wcr[i] the DBGWCR encoding, fetched and
// written with CONTEXT_ARM64_DEBUG_REGISTERS via the same
// Get/SetThreadContext calls. ARM64_MAX_WATCHPOINTS is 2 in the SDK
// (WinDbg documents "at most two" data breakpoints); LLDB deliberately
// enables only slot 0 and a GDB RFC patch reports the second slot not
// firing on tested hardware — both slots are programmed here and the
// caveat is documented in debugger.hpp. A watchpoint hit arrives as
// EXCEPTION_BREAKPOINT (not SINGLE_STEP) with ExceptionInformation
// carrying the access type and faulting data address.
//
// DR7 watch-field mask: enable bits 0-7 (we use the L bits) plus the
// RW/LEN nibbles at bits 16-31. Everything else (LE/GE, GD, reserved)
// is preserved from the thread's existing Dr7.
namespace {

constexpr uint64_t kDr7WatchMask = 0xFFFF00FFull;

// LEN field encoding: 00->1, 01->2, 10->8, 11->4 bytes.
uint64_t drLenCode(uint32_t size) {
    switch (size) {
        case 1: return 0;
        case 2: return 1;
        case 8: return 2;
        default: return 3;  // 4
    }
}

#ifdef DC_WIN32_ARM64_WATCHPOINTS
// DBGWCR_EL1 encoding (same layout GDB's aarch64_point_encode_ctrl_reg
// and Linux's encode_ctrl_reg produce): E[0]=enable, PAC[2:1]=0b10
// (EL0/user accesses only), LSC[4:3]=1 load / 2 store / 3 both, and
// BAS[12:5] = one bit per watched byte inside the 8-byte aligned
// block addressed by Wvr. Wvr must be addr & ~7 and BAS covers the
// requested bytes at offset addr&7; a watch may not straddle two
// 8-byte blocks (enforced in addWatchpoint).
uint32_t arm64Wcr(uint32_t lsc, uint32_t basMask) {
    return (lsc << 3) | (basMask << 5) | (2u << 1) | 1u;
}

// True when a reported faulting data address `trap` could belong to
// watch `w`. The kernel reports the FIRST byte of the CPU's access,
// which for wide/straddling accesses (stp = 16 bytes) can start up to
// 8 bytes below the aligned watch base — same generous bound GDB's
// aarch64_stopped_data_addresses uses (aligned-8 .. addr+size).
bool arm64WatchCovers(Addr watchAddr, uint32_t size, Addr trap) {
    const Addr base = watchAddr & ~static_cast<Addr>(7);
    const Addr lo = base > 8 ? base - 8 : 0;
    const Addr hi = watchAddr + static_cast<Addr>(size);
    return trap >= lo && trap < hi;
}
#endif  // DC_WIN32_ARM64_WATCHPOINTS

}  // namespace

// Program the current `watchpoints` set into tid's debug registers.
// With an empty set this CLEARS all slots (used by
// clearWatchpoints/detach). x86 uses Dr0-3/Dr7; ARM64 uses the
// CONTEXT Wcr/Wvr debug-register fields (Windows 11+ SDKs only —
// see DC_WIN32_ARM64_WATCHPOINTS; older SDKs / non-ARM64 hosts get
// an honest false). Returns false when the thread is gone or the
// context calls fail; drApplied is only updated on success.
bool Win32DebuggerBackend::Impl::applyDrsToTid(DWORD tid,
                                               bool markApplied) {
    HANDLE h = threadHandle(tid);
    if (!h || !alive) return false;
#if defined(_ARM64_)
#ifdef DC_WIN32_ARM64_WATCHPOINTS
    if (tarch == GuestArch::ARM64) {
        // Fetch only the debug-register portion of the context;
        // SetThreadContext writes back just the flagged fields, so
        // the general-purpose state is untouched.
        CONTEXT c{};
        c.ContextFlags = CONTEXT_ARM64_DEBUG_REGISTERS;
        if (!GetThreadContext(h, &c)) return false;
        for (int i = 0; i < ARM64_MAX_WATCHPOINTS; ++i) {
            c.Wvr[i] = 0;
            c.Wcr[i] = 0;
        }
        const size_t n =
            watchpoints.size() < static_cast<size_t>(ARM64_MAX_WATCHPOINTS)
                ? watchpoints.size()
                : static_cast<size_t>(ARM64_MAX_WATCHPOINTS);
        for (size_t i = 0; i < n; ++i) {
            const Watchpoint& w = watchpoints[i];
            const Addr aligned = w.addr & ~static_cast<Addr>(7);
            const uint32_t off = static_cast<uint32_t>(w.addr & 7);
            // LSC: 1 = load (read), 2 = store (write), 3 = both.
            const uint32_t lsc =
                w.kind == WatchKind::Write ? 2u
                : w.kind == WatchKind::Read ? 1u
                                            : 3u;
            // BAS: contiguous byte mask at offset addr&7 inside the
            // 8-byte block (addWatchpoint guarantees off+size <= 8).
            const uint32_t bas = ((1u << w.size) - 1u) << off;
            c.Wvr[i] = aligned;
            c.Wcr[i] = arm64Wcr(lsc, bas);
        }
        c.ContextFlags = CONTEXT_ARM64_DEBUG_REGISTERS;
        if (!SetThreadContext(h, &c)) return false;
        if (markApplied) {
            if (watchpoints.empty()) {
                drApplied.erase(tid);
            } else {
                drApplied.insert(tid);
            }
        }
        return true;
    }
#endif  // DC_WIN32_ARM64_WATCHPOINTS
#endif  // _ARM64_
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        if (!wow64GetCtx || !wow64SetCtx) return false;
        WOW64_CONTEXT c{};
        c.ContextFlags = kWow64CtxFlags;
        if (!wow64GetCtx(h, &c)) return false;
        DWORD* drs[4] = {&c.Dr0, &c.Dr1, &c.Dr2, &c.Dr3};
        for (int i = 0; i < 4; ++i) *drs[i] = 0;
        c.Dr6 = 0;  // clear sticky B0-B3/BS so stale hits cannot re-fire
        DWORD dr7 = c.Dr7 & 0xFFFF00FFul;
        const size_t n = watchpoints.size() < 4 ? watchpoints.size() : 4;
        for (size_t i = 0; i < n; ++i) {
            const Watchpoint& w = watchpoints[i];
            *drs[i] = static_cast<DWORD>(w.addr);
            dr7 |= 1ul << i;  // L(i): local enable for slot i
            // RW: 01 = data writes, 11 = data reads+writes (read-only
            // is not expressible — addWatchpoint refuses WatchKind::Read).
            const DWORD rw = w.kind == WatchKind::Write ? 1ul : 3ul;
            dr7 |= rw << (16 + 4 * i);
            dr7 |= static_cast<DWORD>(drLenCode(w.size)) << (18 + 4 * i);
        }
        c.Dr7 = dr7;
        c.ContextFlags = kWow64CtxFlags;
        if (!wow64SetCtx(h, &c)) return false;
        if (markApplied) {
            if (watchpoints.empty()) {
                drApplied.erase(tid);
            } else {
                drApplied.insert(tid);
            }
        }
        return true;
    }
#endif
#if defined(_AMD64_)
    CONTEXT c{};
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c)) return false;
    DWORD64* drs[4] = {&c.Dr0, &c.Dr1, &c.Dr2, &c.Dr3};
    for (int i = 0; i < 4; ++i) *drs[i] = 0;
    c.Dr6 = 0;  // clear sticky B0-B3/BS so stale hits cannot re-fire
    uint64_t dr7 = c.Dr7 & ~kDr7WatchMask;
    const size_t n = watchpoints.size() < 4 ? watchpoints.size() : 4;
    for (size_t i = 0; i < n; ++i) {
        const Watchpoint& w = watchpoints[i];
        *drs[i] = w.addr;
        dr7 |= 1ull << i;  // L(i): local enable for slot i
        const uint64_t rw = w.kind == WatchKind::Write ? 1ull : 3ull;
        dr7 |= rw << (16 + 4 * i);
        dr7 |= drLenCode(w.size) << (18 + 4 * i);
    }
    c.Dr7 = dr7;
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!SetThreadContext(h, &c)) return false;
    if (markApplied) {
        if (watchpoints.empty()) {
            drApplied.erase(tid);
        } else {
            drApplied.insert(tid);
        }
    }
    return true;
#else
    (void)tid; (void)markApplied;
    return false;
#endif
}

// (Re)program every debuggee thread — existing handle-map entries
// plus a Toolhelp snapshot for threads we have never stopped on.
// Public mutators only run while the debuggee is frozen, so
// SetThreadContext always sees suspended threads.
void Win32DebuggerBackend::Impl::applyDrsAll() {
    if (!alive || !hProcess) return;
    for (const auto& [tid, h] : threads) {
        (void)h;
        applyDrsToTid(tid);
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (threads.count(te.th32ThreadID)) continue;  // done above
            applyDrsToTid(te.th32ThreadID);  // caches the handle too
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

// Lazily arm/disarm the reporting thread: apply when its DR state
// does not match whether watchpoints are currently set.
void Win32DebuggerBackend::Impl::syncDrsFor(DWORD tid) {
    if (tid == 0 || !alive) return;
    const bool want = !watchpoints.empty();
    const bool has = drApplied.count(tid) != 0;
    if (want != has) applyDrsToTid(tid);
}

// Record every set Dr6.B0-B3 bit as a WatchHit, then clear the sticky
// bits. ctx must be fresh for curTid (the reporting thread).
void Win32DebuggerBackend::Impl::noteWatchHits() {
    const unsigned bits = curDr6() & 0xFULL;
    for (int i = 0; i < 4; ++i) {
        if (!((bits >> i) & 1u)) continue;
        if (static_cast<size_t>(i) >= watchpoints.size()) continue;
        const Watchpoint& w = watchpoints[static_cast<size_t>(i)];
        WatchHit h{};
        h.watchAddr = w.addr;
        h.pc = curPc();  // trap: pc is PAST the accessing insn
        // Dr6 does not record the access direction; report it from
        // the armed kind (Read is refused, so only Write/ReadWrite).
        h.write = w.kind == WatchKind::Write;
        h.addr = w.addr;   // exact access address is not recoverable
        h.size = w.size;
        h.value = 0;
        hits.push_back(h);
    }
    if (hits.size() > 128) hits.erase(hits.begin(),
                                     hits.end() - 128);
    curClearDr6();
    applyCtx();
}

// ARM64 watchpoint-hit recognition. A hardware watchpoint hit on
// Windows ARM64 arrives as EXCEPTION_BREAKPOINT whose
// EXCEPTION_RECORD carries NumberParameters >= 2:
//   ExceptionInformation[0] = access-type flag (0 = read, nonzero =
//       write — inferred from the EXCEPTION_ACCESS_VIOLATION
//       convention; neither GDB nor LLDB consumes it, so the
//       read/write split for ReadWrite watchpoints is best-effort
//       and UNTESTED on hardware),
//   ExceptionInformation[1] = virtual address of the accessed data
//       (the FIRST byte of the CPU's access — may sit below the
//       watched range for wide accesses; arm64WatchCovers applies
//       GDB's generous bound).
// A `brk` instruction instead reports NumberParameters==1 with
// ExceptionInformation[0]==0, and RaiseException-style breakpoints
// carry 0 params — so requiring >=2 params plus a range match makes
// false positives essentially impossible. There is no per-slot hit
// status register in the ARM64 CONTEXT (unlike Dr6): the matching
// is done purely by data address, so overlapping watchpoints can
// each record a hit.
bool Win32DebuggerBackend::Impl::noteArm64WatchHits(
    const EXCEPTION_RECORD& rec) {
#ifdef DC_WIN32_ARM64_WATCHPOINTS
    if (tarch != GuestArch::ARM64 || watchpoints.empty() ||
        rec.NumberParameters < 2)
        return false;
    const Addr trap =
        static_cast<Addr>(rec.ExceptionInformation[1]);
    const DWORD access =
        static_cast<DWORD>(rec.ExceptionInformation[0]);
    bool any = false;
    for (const Watchpoint& w : watchpoints) {
        if (!arm64WatchCovers(w.addr, w.size, trap)) continue;
        WatchHit h{};
        h.watchAddr = w.addr;
        h.pc = curPc();  // trap: pc is PAST the accessing insn
        // Direction: deterministic from the armed kind for
        // Write/Read; ReadWrite disambiguates via the access flag
        // (see the encoding caveat above).
        h.write = w.kind == WatchKind::Write ||
                  (w.kind == WatchKind::ReadWrite && access != 0);
        h.addr = trap;    // ARM64 reports the exact data address
        h.size = w.size;
        h.value = 0;
        hits.push_back(h);
        any = true;
    }
    if (hits.size() > 128) hits.erase(hits.begin(),
                                     hits.end() - 128);
    return any;
#else
    (void)rec;
    return false;
#endif
}

// Re-arm every breakpoint parked by a hit: the restored instruction
// has now executed (single-stepped), so the breakpoint bytes can go
// back (int3 on x86, brk #0 on ARM64).
void Win32DebuggerBackend::Impl::rearmBreakpoints() {
    const size_t blen = bpInsnLen();
    const uint8_t* patch = bpInsnPatch();
    for (Addr a : bpPendingRearm) {
        std::array<uint8_t, 4> tmp{};
        DWORD tmpProt = 0;
        if (armBp(hProcess, a, patch, blen, tmp, tmpProt)) {
            bpArmed.push_back(a);
        } else {
            // Re-arm failed: drop the record so the bp does not
            // linger half-registered.
            bpOrig.erase(a);
            bpProtect.erase(a);
        }
    }
    bpPendingRearm.clear();
}
// Fill `symbols` (name -> VA candidates) from two lanes; see the block
// comment above peEnumerateExports for the coverage/honesty policy.
// Runs once at open() while the debuggee is frozen at its initial
// stop; every failure is recorded in `symbolNote`, never fatal.
void Win32DebuggerBackend::Impl::loadSymbols() {
    symbols.clear();
    symbolNote.clear();
    // Module list via Toolhelp32 (same snapshot style as threadCount).
    // The exe is always the FIRST module entry; imageBase (when known)
    // is the fallback matcher.
    struct Mod {
        std::wstring path;
        std::wstring name;
        uint64_t base = 0;
        uint32_t size = 0;
        bool main = false;
    };
    std::vector<Mod> mods;
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        bool first = true;
        for (BOOL okm = Module32FirstW(snap, &me); okm;
             okm = Module32NextW(snap, &me)) {
            Mod m;
            m.path = me.szExePath;
            m.name = me.szModule;
            m.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
            m.size = me.modBaseSize;
            m.main = first || (imageBase != 0 && m.base == imageBase);
            first = false;
            mods.push_back(std::move(m));
        }
        CloseHandle(snap);
    }

    // Lane 1: PE export tables for every module — always attempted,
    // needs no dbghelp and no PDB.
    constexpr size_t kSymCap = 262144;  // bounds PDB-publics blowup
    for (const Mod& m : mods) {
        if (symbols.size() >= kSymCap) break;
        if (m.path.empty() || m.base == 0) continue;
        int wn = WideCharToMultiByte(CP_UTF8, 0, m.path.c_str(), -1,
                                     nullptr, 0, nullptr, nullptr);
        if (wn <= 1) continue;
        std::string pathA(static_cast<size_t>(wn - 1), '\0');
        WideCharToMultiByte(CP_UTF8, 0, m.path.c_str(), -1,
                            pathA.data(), wn, nullptr, nullptr);
        peEnumerateExports(pathA, m.base, symbols, kSymCap);
    }

    // Lane 2: dbghelp PDB publics for EVERY module in the snapshot.
    if (!sym.load()) {
        symbolNote =
            "dbghelp.dll unavailable; export-table symbols only";
    } else {
        // UNDNAME: undecorated display names (matches ELF demangled
        // convention); DEFERRED_LOADS: SymLoadModuleEx only records
        // modules — each module's PDB loads on its first query (the
        // SymEnumSymbols below); DEBUG: dbghelp's own OutputDebugString
        // diagnostics (inert unless THIS process is debugged).
        sym.SetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS |
                       SYMOPT_DEBUG);
        // Symbol path: _NT_SYMBOL_PATH verbatim when set
        // (srv*cache*server syntax works); nullptr -> dbghelp
        // defaults (module dirs, no implicit network server). See the
        // policy comment above.
        wchar_t wpath[32768] = {};
        const DWORD wn = GetEnvironmentVariableW(L"_NT_SYMBOL_PATH",
                                                 wpath, 32767);
        const PCWSTR userPath =
            (wn > 0 && wn < 32767)
                ? static_cast<PCWSTR>(wpath)
                : nullptr;
        if (!sym.Initialize(hProcess, userPath, FALSE)) {
            symbolNote = "SymInitialize failed: " +
                         win32Err("SymInitialize", GetLastError());
            sym.unload();
        } else {
            symInitDone = true;
            // Register every module's base/size/path so dbghelp can
            // map addresses; deferred loading keeps this cheap (no
            // PDB fetch until a module is actually queried — every
            // module is queried below).
            for (const Mod& m : mods) {
                if (m.base == 0 || m.path.empty()) continue;
                sym.LoadModuleEx(hProcess, nullptr, m.path.c_str(),
                                 m.name.empty() ? nullptr
                                                : m.name.c_str(),
                                 m.base, m.size, nullptr, 0);
            }
            // Enumerate publics per module. `mods` is in Toolhelp
            // load order with the exe first; two passes put
            // `main`-flagged modules first so they win first-wins
            // name dedup (below) even if snapshot order surprises us.
            size_t pdbModules = 0, pdbFailed = 0;
            bool pdbTruncated = false;
            auto enumOne = [&](const Mod& m) {
                // Mirror the SymLoadModuleEx filter: a module dbghelp
                // never registered has no symbol lane to enumerate.
                if (m.base == 0 || m.path.empty() ||
                    symbols.size() >= kSymCap)
                    return;
                EnumSymCtx ec{&symbols, kSymCap};
                const BOOL ok = sym.EnumSymbols(hProcess, m.base,
                                                nullptr, &dbgSymEnumCb,
                                                &ec);
                ++pdbModules;
                if (ec.truncated) {
                    pdbTruncated = true;
                } else if (!ok && GetLastError() != ERROR_SUCCESS) {
                    // PDB-less modules normally still enumerate their
                    // export symbols and return TRUE; a hard FALSE +
                    // error means the module's symbol lane genuinely
                    // failed.
                    ++pdbFailed;
                }
            };
            for (const Mod& m : mods)
                if (m.main) enumOne(m);
            for (const Mod& m : mods)
                if (!m.main) enumOne(m);
            if (pdbTruncated)
                symbolNote = "symbol table truncated at entry cap";
            if (pdbFailed != 0) {
                if (!symbolNote.empty()) symbolNote += "; ";
                symbolNote += "dbghelp PDB enum failed for " +
                              std::to_string(pdbFailed) + " of " +
                              std::to_string(pdbModules) +
                              " module(s)";
            }
            sym.Cleanup(hProcess);
            symInitDone = false;
            sym.unload();
        }
    }

    // First-wins name dedup: symbols() is (name, addr); identical
    // names across modules (CRT/PDB publics like `main`, `printf`)
    // would make name -> addr resolution ambiguous. Lane order
    // decides the winner — PE exports precede PDB publics and
    // earlier-loaded modules precede later ones (exe first).
    {
        std::unordered_set<std::string> seen;
        seen.reserve(symbols.size());
        size_t w = 0;
        for (size_t i = 0; i < symbols.size(); ++i) {
            if (seen.insert(symbols[i].first).second)
                symbols[w++] = std::move(symbols[i]);
        }
        symbols.resize(w);
    }
}

// ---- threads()/stackTrace() implementation -------------------------------
//
// Thread enumeration is a Toolhelp32 snapshot + per-thread context
// reads; unwinding is dbghelp StackWalk64 fed by our own .pdata tables
// on x86-64 guests (no SymInitialize session needed — the callbacks
// below never touch dbghelp state) and an x29/x30 frame-pointer chain
// walk on ARM64 guests. Both only run while the debuggee is frozen at
// a
// pending debug event, which is the backend's state after every public
// call; no SuspendThread is ever issued (debug-event suspension is
// process-wide — see debugger.hpp).

void Win32DebuggerBackend::Impl::buildPdataTables() {
    pdataBuilt = true;
    pdataMods.clear();
    if (!alive || pid == 0 || !hProcess) return;
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    for (BOOL okm = Module32FirstW(snap, &me); okm;
         okm = Module32NextW(snap, &me)) {
        auto m = std::make_unique<Win32PdataMod>();
        m->base = static_cast<uint64_t>(
            reinterpret_cast<uintptr_t>(me.modBaseAddr));
        m->size = me.modBaseSize;
        // Module display name (UTF-8) for frame reporting.
        int wn = WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1,
                                     nullptr, 0, nullptr, nullptr);
        if (wn > 1) {
            m->name.resize(static_cast<size_t>(wn - 1));
            WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1,
                                m->name.data(), wn, nullptr, nullptr);
        }
        // Full path -> on-disk .pdata parse. Modules whose files are
        // unreadable (or PEs without an exception directory) simply
        // contribute an empty funcs table — module naming/base lookup
        // still works.
        int wp = WideCharToMultiByte(CP_UTF8, 0, me.szExePath, -1,
                                     nullptr, 0, nullptr, nullptr);
        if (wp > 1) {
            std::string pathA(static_cast<size_t>(wp - 1), '\0');
            WideCharToMultiByte(CP_UTF8, 0, me.szExePath, -1,
                                pathA.data(), wp, nullptr, nullptr);
            peEnumeratePdata(pathA, m->funcs);
            if (tarch == GuestArch::ARM64) {
                peEnumeratePdataArm64(pathA, m->a64funcs, &m->pdataRva,
                                      &m->pdataSize);
            }
        }
        pdataMods.push_back(std::move(m));
    }
    CloseHandle(snap);
}

bool Win32DebuggerBackend::Impl::threadPcSp(HANDLE h, Addr& pc,
                                            Addr& sp) {
#if defined(_WIN64)
    if (tarch == GuestArch::X86_32) {
        if (!wow64GetCtx) return false;
        WOW64_CONTEXT c{};
        c.ContextFlags = WOW64_CONTEXT_CONTROL |
                         WOW64_CONTEXT_INTEGER |
                         WOW64_CONTEXT_SEGMENTS;
        if (!wow64GetCtx(h, &c)) return false;
        pc = c.Eip;
        sp = c.Esp;
        return true;
    }
#endif
#if defined(_ARM64_)
    if (tarch == GuestArch::ARM64) {
        CONTEXT c{};
        c.ContextFlags = kArm64CtxFlags;
        if (!GetThreadContext(h, &c)) return false;
        pc = c.Pc;
        sp = c.Sp;
        return true;
    }
#endif
#if defined(_AMD64_)
    CONTEXT c{};
    c.ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL |
                     CONTEXT_INTEGER | CONTEXT_SEGMENTS;
    if (!GetThreadContext(h, &c)) return false;
    pc = c.Rip;
    sp = c.Rsp;
    return true;
#else
    (void)h;
    (void)pc;
    (void)sp;
    return false;
#endif
}

void Win32DebuggerBackend::Impl::buildSymIndex() {
    symIndex.clear();
    symIndex.reserve(symbols.size());
    for (const auto& s : symbols) symIndex.emplace_back(s.second, s.first);
    std::sort(symIndex.begin(), symIndex.end(),
              [](const std::pair<Addr, std::string>& a,
                 const std::pair<Addr, std::string>& b) {
                  return a.first < b.first;
              });
    symIndexBuilt = true;
}

bool Win32DebuggerBackend::Impl::lookupSymbolIn(
    Addr pcAddr, uint64_t lo, uint64_t hi, std::string& name,
    Addr& symAddr) {
    if (!symIndexBuilt) buildSymIndex();
    // First symbol with addr >= lo, then scan while addr < hi keeping
    // the last one <= pcAddr.
    auto it = std::lower_bound(
        symIndex.begin(), symIndex.end(),
        std::make_pair(static_cast<Addr>(lo), std::string()),
        [](const std::pair<Addr, std::string>& a,
           const std::pair<Addr, std::string>& b) {
            return a.first < b.first;
        });
    bool found = false;
    for (; it != symIndex.end() && it->first < hi; ++it) {
        if (it->first > pcAddr) break;
        name = it->second;
        symAddr = it->first;
        found = true;
    }
    return found;
}

void Win32DebuggerBackend::Impl::nameFrame(uint64_t pc,
                                           Win32StackFrame& f) {
    const Win32PdataMod* mod = nullptr;
    for (const auto& m : pdataMods) {
        if (pc >= m->base && pc < m->base + m->size) {
            mod = m.get();
            break;
        }
    }
    if (!mod) return;
    f.moduleBase = mod->base;
    f.module = mod->name;
    std::string fname;
    Addr faddr = 0;
    if (lookupSymbolIn(pc, mod->base, mod->base + mod->size, fname,
                        faddr)) {
        f.function = std::move(fname);
        f.functionAddr = faddr;
        f.offset = pc - faddr;
    } else {
        f.offset = pc - mod->base;
    }
}

#endif  // _WIN32
// ---- public API -----------------------------------------------------------

Result<std::unique_ptr<IDebuggerBackend>> Win32DebuggerBackend::open(
    const Win32OpenParams& params, Win32ImageInfo& info) {
#ifdef _WIN32
    using Out = Result<std::unique_ptr<IDebuggerBackend>>;
    if (params.pid != 0 && !params.exePath.empty()) {
        return Out::failure(
            "win32 open: give either pid (attach) or exePath (launch), "
            "not both");
    }
    if (params.pid == 0 && params.exePath.empty()) {
        return Out::failure("win32 open: neither pid nor exePath given");
    }

    // Private ctor — open() is a member so direct new is fine
    // (make_unique can't see the private constructor).
    std::unique_ptr<Win32DebuggerBackend> dbg(new Win32DebuggerBackend());
    Impl& im = *dbg->impl_;
    im.pid = params.pid;

    if (params.pid != 0) {
        // ---- attach ----
        if (!DebugActiveProcess(params.pid)) {
            return Out::failure(
                "win32 attach: DebugActiveProcess(" +
                std::to_string(params.pid) + ") failed: " +
                win32Err("DebugActiveProcess", GetLastError()));
        }
        im.alive = true;
        // Open our own process handle up front — DebugBreakProcess
        // demands PROCESS_ALL_ACCESS (error 5 with lesser rights),
        // which also covers everything the backend uses.
        im.hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, params.pid);
        if (!im.hProcess) {
            // Fall back to the limited set (skips DebugBreakProcess —
            // attach would stall, so fail honestly instead).
            DebugActiveProcessStop(params.pid);
            im.alive = false;
            im.pid = 0;
            return Out::failure(
                "win32 attach: OpenProcess(PROCESS_ALL_ACCESS) failed: " +
                win32Err("OpenProcess", GetLastError()));
        }
        // Reach a known stopped state: inject a breakpoint and wait
        // for it (the process is running free after attach).
        if (!DebugBreakProcess(im.hProcess)) {
            DebugActiveProcessStop(params.pid);
            im.alive = false;
            im.pid = 0;
            return Out::failure(
                "win32 attach: DebugBreakProcess failed: " +
                win32Err("DebugBreakProcess", GetLastError()));
        }
        // Pump until the injected breakpoint (or exit). Other events
        // are continued inline by waitForStop; the breakpoint itself
        // is foreign (not an armed int3) so it surfaces as ForeignBp —
        // but stepping=false would pass it to the debuggee instead.
        // Use a dedicated drain: treat ANY breakpoint as the stop.
        for (;;) {
            DEBUG_EVENT ev{};
            if (!WaitForDebugEvent(&ev, INFINITE)) {
                DebugActiveProcessStop(params.pid);
                im.alive = false;
                im.pid = 0;
                return Out::failure(
                    "win32 attach: WaitForDebugEvent failed: " +
                    win32Err("WaitForDebugEvent", GetLastError()));
            }
            if (ev.dwProcessId != params.pid) {
                // Event for another process still attached to this
                // debugging thread — answer it inline and keep
                // waiting for OUR target's breakin breakpoint.
                ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId,
                    ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT
                        ? DBG_EXCEPTION_NOT_HANDLED
                        : DBG_CONTINUE);
                continue;
            }
            im.curTid = ev.dwThreadId;
            bool done = false;
            DWORD status = DBG_CONTINUE;
            switch (ev.dwDebugEventCode) {
                case EXCEPTION_DEBUG_EVENT: {
                    // EXCEPTION_BREAKPOINT, plus STATUS_WX86_BREAKPOINT
                    // (0x4000001F) which is how a WOW64 target's breakin
                    // int3 reaches a 64-bit debugger.
                    const DWORD c =
                        ev.u.Exception.ExceptionRecord.ExceptionCode;
                    if (c == EXCEPTION_BREAKPOINT || c == 0x4000001Ful) {
                        done = true;
                    } else if (c >= 0x4000001Cul && c <= 0x4000001Eul) {
                        // WOW64-internal statuses (WX86_UNSIMULATE /
                        // WX86_CONTINUE / WX86_SINGLE_STEP) raised while
                        // the 32-bit side is still coming up — these are
                        // traps, not app exceptions; DBG_CONTINUE keeps
                        // the target alive (NOT_HANDLED can kill it
                        // during startup).
                        status = DBG_CONTINUE;
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                    break;
                }
                case EXIT_PROCESS_DEBUG_EVENT:
                    done = true;
                    status = DBG_CONTINUE;
                    break;
                default:
                    break;
            }
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId,
                                   DBG_CONTINUE);
                DebugActiveProcessStop(params.pid);
                im.alive = false;
                im.pid = 0;
                return Out::failure(
                    "win32 attach: process exited during attach");
            }
            if (done) {
                if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                    im.pending = true;
                    im.pendingTid = ev.dwThreadId;
                    im.pendingStatus = DBG_CONTINUE;
                    // Record the breakin int3's address so waitForStop
                    // can swallow the one phantom re-raise Windows
                    // sometimes delivers after DebugBreakProcess.
                    im.consumedForeignBp = reinterpret_cast<Addr>(
                        ev.u.Exception.ExceptionRecord.ExceptionAddress);
                    // Guest arch FIRST — refreshCtx/getCtx dispatch on
                    // tarch, so it must be known before any context
                    // fetch. IsWow64Process2 needs only hProcess.
                    if (!im.detectArchAttach()) {
                        DebugActiveProcessStop(params.pid);
                        im.alive = false;
                        im.pid = 0;
                        return Out::failure(im.lastError.empty()
                                                ? "win32 attach: "
                                                  "unsupported guest "
                                                  "architecture"
                                                : im.lastError);
                    }
                    im.refreshCtx();
                    im.regionsValid = false;
                    // Grab the image path + base via toolhelp modules.
                    HANDLE snap = CreateToolhelp32Snapshot(
                        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                        params.pid);
                    if (snap != INVALID_HANDLE_VALUE) {
                        MODULEENTRY32W me{};
                        me.dwSize = sizeof(me);
                        if (Module32FirstW(snap, &me)) {
                            char path[MAX_PATH * 2] = {};
                            WideCharToMultiByte(CP_UTF8, 0, me.szExePath,
                                                -1, path, sizeof(path),
                                                nullptr, nullptr);
                            info.exePath = path;
                            info.imageBase =
                                reinterpret_cast<uint64_t>(me.modBaseAddr);
                            im.imageBase = info.imageBase;
                        }
                        CloseHandle(snap);
                    }
                }
                break;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
        }
        im.alive = true;
        im.entry = 0;  // unknown on attach
        info.pid = params.pid;
        info.entry = 0;
        if (info.exePath.empty()) info.exePath = "<attached>";
    } else {
        // ---- launch ----
        const std::string& exe = params.exePath;
        // Quote each argument for the CreateProcess command line.
        std::string cmd = "\"" + exe + "\"";
        for (const std::string& a : params.cmdArgs) {
            cmd += " \"";
            for (char c : a) {
                if (c == '"') cmd += "\\\"";
                else cmd += c;
            }
            cmd += "\"";
        }
        // Guest arch from the PE machine type — decided BEFORE
        // CreateProcess so unsupported images fail without spawning.
        uint32_t entryRva = 0;
        uint16_t machine = 0;
        if (!peEntryRva(exe, entryRva, machine)) {
            return Out::failure(
                "win32 launch: cannot parse PE headers of '" + exe + "'");
        }
        if (!im.detectArchLaunch(machine)) {
            return Out::failure(im.lastError.empty()
                                    ? "win32 launch: unsupported guest "
                                      "architecture"
                                    : im.lastError);
        }

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> wcmd(cmd.size() + 1);
        MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(), -1, wcmd.data(),
                            static_cast<int>(wcmd.size()));
        std::vector<wchar_t> wexe(exe.size() + 1);
        MultiByteToWideChar(CP_UTF8, 0, exe.c_str(), -1, wexe.data(),
                            static_cast<int>(wexe.size()));
        if (!CreateProcessW(wexe.data(), wcmd.data(), nullptr, nullptr,
                            FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr,
                            nullptr, &si, &pi)) {
            return Out::failure(
                "win32 launch: CreateProcess('" + exe + "') failed: " +
                win32Err("CreateProcess", GetLastError()));
        }
        CloseHandle(pi.hThread);
        im.pid = pi.dwProcessId;
        im.hProcess = pi.hProcess;  // adopt the create handle
        im.alive = true;
        info.pid = pi.dwProcessId;
        info.exePath = exe;

        // Pump events until the initial system breakpoint — the
        // debuggee is suspended there, before AddressOfEntryPoint.
        uint64_t imageBase = 0;
        bool gotBp = false;
        for (;;) {
            DEBUG_EVENT ev{};
            if (!WaitForDebugEvent(&ev, INFINITE)) {
                TerminateProcess(pi.hProcess, 1);
                DebugActiveProcessStop(pi.dwProcessId);
                im.alive = false;
                return Out::failure(
                    "win32 launch: WaitForDebugEvent failed: " +
                    win32Err("WaitForDebugEvent", GetLastError()));
            }
            if (ev.dwProcessId != pi.dwProcessId) {
                // Event for another process still attached to this
                // debugging thread — answer it inline and keep
                // waiting for OUR debuggee's startup breakpoint.
                ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId,
                    ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT
                        ? DBG_EXCEPTION_NOT_HANDLED
                        : DBG_CONTINUE);
                continue;
            }
            im.curTid = ev.dwThreadId;
            DWORD status = DBG_CONTINUE;
            bool done = false;
            switch (ev.dwDebugEventCode) {
                case CREATE_PROCESS_DEBUG_EVENT:
                    imageBase = reinterpret_cast<uint64_t>(
                        ev.u.CreateProcessInfo.lpBaseOfImage);
                    if (ev.u.CreateProcessInfo.hFile)
                        CloseHandle(ev.u.CreateProcessInfo.hFile);
                    break;
                case EXCEPTION_DEBUG_EVENT: {
                    // EXCEPTION_BREAKPOINT, plus STATUS_WX86_BREAKPOINT
                    // (0x4000001F) which is how a WOW64 target's breakin
                    // int3 reaches a 64-bit debugger.
                    const DWORD c =
                        ev.u.Exception.ExceptionRecord.ExceptionCode;
                    if (c == EXCEPTION_BREAKPOINT || c == 0x4000001Ful) {
                        done = true;
                    } else if (c >= 0x4000001Cul && c <= 0x4000001Eul) {
                        // WOW64-internal statuses (WX86_UNSIMULATE /
                        // WX86_CONTINUE / WX86_SINGLE_STEP) raised while
                        // the 32-bit side is still coming up — these are
                        // traps, not app exceptions; DBG_CONTINUE keeps
                        // the target alive (NOT_HANDLED can kill it
                        // during startup).
                        status = DBG_CONTINUE;
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                    break;
                }
                case EXIT_PROCESS_DEBUG_EVENT:
                    done = true;
                    break;
                default:
                    break;
            }
            if (done) {
                if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                    // Only OUR pid reaches here (foreign events are
                    // filtered above). The exit event still owes a
                    // ContinueDebugEvent; detach so the dead process
                    // does not linger as a debuggee of this thread.
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId,
                                       DBG_CONTINUE);
                    DebugActiveProcessStop(im.pid);
                    im.alive = false;
                    return Out::failure(
                        "win32 launch: process exited during startup");
                }
                im.pending = true;
                im.pendingTid = ev.dwThreadId;
                im.pendingStatus = DBG_CONTINUE;
                im.refreshCtx();
                im.regionsValid = false;
                gotBp = true;
                break;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
        }
        (void)gotBp;
        im.entry = imageBase + entryRva;
        im.args = {};
        info.imageBase = imageBase;
        info.entry = im.entry;
        im.imageBase = imageBase;
    }

    if (!im.hProcess) {
        im.hProcess = OpenProcess(
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
                PROCESS_QUERY_INFORMATION,
            FALSE, im.pid);
    }
    if (!im.hProcess) {
        DebugActiveProcessStop(im.pid);
        im.alive = false;
        im.pid = 0;
        return Out::failure(
            "win32 open: OpenProcess failed: " +
            win32Err("OpenProcess", GetLastError()));
    }
    // Populate thread map for the initial thread.
    im.threadHandle(im.curTid);
    // Resolve name -> address candidates (PE exports always; dbghelp
    // PDB publics per module when PDBs are reachable). Runs
    // while the debuggee is still frozen at its initial stop; symbol
    // problems degrade to `symbolNote` + possibly-empty symbols, never
    // a failed open.
    im.loadSymbols();
    return Out::success(std::move(dbg));
#else
    (void)params;
    (void)info;
    return Result<std::unique_ptr<IDebuggerBackend>>::failure(
        "win32 debugger backend requires Windows (_WIN32)");
#endif
}

// ---- registers / machine state --------------------------------------------

const std::vector<GdbRegDesc>& Win32DebuggerBackend::regDesc() const {
    // Per-guest register tables, mirroring the emu adapters:
    //   X64     -> the 56-entry amd64 layout of X64GdbEmu
    //              (gdbemu_adapters.cpp) so emuRegs/emuRegWrite callers
    //              see identical names/order.
    //   X86_32  -> the i386 layout regReadX86/regWriteX86 index:
    //              eax..esp, eip, eflags, cs..gs, st0-7, fctrl block,
    //              xmm0-7, mxcsr (40 entries).
    //   ARM64   -> the 34-entry org.gnu.gdb.aarch64 layout of
    //              Arm64GdbEmu: x0..x30, sp, pc, pstate.
    Impl& im = *impl_;
    (void)im;  // consulted only on _WIN32 builds (see guards below)
#ifdef _WIN32
    if (im.tarch == GuestArch::X86_32) {
        static const std::vector<GdbRegDesc> kRegs32 = [] {
            std::vector<GdbRegDesc> v;
            v.reserve(40);
            static const char* kGpr32[8] = {
                "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
            };
            for (const char* n : kGpr32)
                v.push_back({n, 32, "int", "org.gnu.gdb.i386.core"});
            v.push_back({"eip", 32, "code_ptr", "org.gnu.gdb.i386.core"});
            v.push_back({"eflags", 32, "int", "org.gnu.gdb.i386.core"});
            for (const char* n : {"cs", "ss", "ds", "es", "fs", "gs"})
                v.push_back({n, 32, "int", "org.gnu.gdb.i386.core"});
            for (int i = 0; i < 8; ++i) {
                static char stNames[8][8];
                std::snprintf(stNames[i], sizeof(stNames[i]), "st%d", i);
                v.push_back({stNames[i], 80, "i387_ext",
                             "org.gnu.gdb.i386.i387"});
            }
            for (const char* n :
                 {"fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg",
                  "fooff"})
                v.push_back({n, 32, "int", "org.gnu.gdb.i386.i387"});
            for (int i = 0; i < 8; ++i) {
                static char xmmNames[8][8];
                std::snprintf(xmmNames[i], sizeof(xmmNames[i]),
                              "xmm%d", i);
                v.push_back({xmmNames[i], 128, "vec128",
                             "org.gnu.gdb.i386.sse"});
            }
            v.push_back({"mxcsr", 32, "int", "org.gnu.gdb.i386.sse"});
            return v;
        }();
        return kRegs32;
    }
#if defined(_ARM64_)
    if (im.tarch == GuestArch::ARM64) {
        static const std::vector<GdbRegDesc> kRegsArm = [] {
            std::vector<GdbRegDesc> v;
            v.reserve(34);
            static char xNames[31][8];
            for (int i = 0; i < 31; ++i) {
                std::snprintf(xNames[i], sizeof(xNames[i]), "x%d", i);
                v.push_back({xNames[i], 64, "int", "org.gnu.gdb.aarch64"});
            }
            v.push_back({"sp", 64, "data_ptr", "org.gnu.gdb.aarch64"});
            v.push_back({"pc", 64, "code_ptr", "org.gnu.gdb.aarch64"});
            v.push_back({"pstate", 32, "int", "org.gnu.gdb.aarch64"});
            return v;
        }();
        return kRegsArm;
    }
#endif  // _ARM64_
#endif  // _WIN32 — off Windows there is no guest arch; fall through
        // to the amd64 table (open() fails there, so this is unreachable
        // in practice but keeps regDesc() total).
    static const std::vector<GdbRegDesc> kRegs = [] {
        std::vector<GdbRegDesc> v;
        v.reserve(56);
        static const char* kGprNames[16] = {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        };
        for (const char* n : kGprNames)
            v.push_back({n, 64, "int", "org.gnu.gdb.i386.core"});
        v.push_back({"rip", 64, "code_ptr", "org.gnu.gdb.i386.core"});
        v.push_back({"eflags", 32, "int", "org.gnu.gdb.i386.core"});
        for (const char* n : {"cs", "ss", "ds", "es", "fs", "gs"})
            v.push_back({n, 32, "int", "org.gnu.gdb.i386.core"});
        for (int i = 0; i < 8; ++i) {
            static char stNames[8][8];
            std::snprintf(stNames[i], sizeof(stNames[i]), "st%d", i);
            v.push_back({stNames[i], 80, "i387_ext",
                         "org.gnu.gdb.i386.i387"});
        }
        for (const char* n :
             {"fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg",
              "fooff"})
            v.push_back({n, 32, "int", "org.gnu.gdb.i386.i387"});
        for (int i = 0; i < 16; ++i) {
            static char xmmNames[16][8];
            std::snprintf(xmmNames[i], sizeof(xmmNames[i]), "xmm%d", i);
            v.push_back({xmmNames[i], 128, "vec128",
                         "org.gnu.gdb.i386.sse"});
        }
        v.push_back({"mxcsr", 32, "int", "org.gnu.gdb.i386.sse"});
        return v;
    }();
    return kRegs;
}

namespace {

#if defined(_WIN32) && defined(_AMD64_)
// GdbRegDesc index -> CONTEXT storage. Returns false for indices with
// no backing store (x87 st regs — reported as zero like the emu).

enum class RegLoc {
    Gpr, Rip, EFlags, Seg, St, Fpu, xmm, MxCsr, None,
};

struct RegMap {
    RegLoc loc;
    int aux;  // gpr index / seg index / xmm index / fpu field index
};

RegMap regMap(int idx) {
    if (idx >= 0 && idx <= 15) return {RegLoc::Gpr, idx};
    if (idx == 16) return {RegLoc::Rip, 0};
    if (idx == 17) return {RegLoc::EFlags, 0};
    if (idx >= 18 && idx <= 23) return {RegLoc::Seg, idx - 18};
    if (idx >= 24 && idx <= 31) return {RegLoc::St, idx - 24};
    if (idx >= 32 && idx <= 38) return {RegLoc::Fpu, idx - 32};
    if (idx >= 39 && idx <= 54) return {RegLoc::xmm, idx - 39};
    if (idx == 55) return {RegLoc::MxCsr, 0};
    return {RegLoc::None, 0};
}

DWORD64* gprField(CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Rax;
        case 1: return &c.Rbx;
        case 2: return &c.Rcx;
        case 3: return &c.Rdx;
        case 4: return &c.Rsi;
        case 5: return &c.Rdi;
        case 6: return &c.Rbp;
        case 7: return &c.Rsp;
        case 8: return &c.R8;
        case 9: return &c.R9;
        case 10: return &c.R10;
        case 11: return &c.R11;
        case 12: return &c.R12;
        case 13: return &c.R13;
        case 14: return &c.R14;
        default: return &c.R15;
    }
}

DWORD segField(CONTEXT& c, int i) {
    switch (i) {
        case 0: return c.SegCs;
        case 1: return c.SegSs;
        case 2: return c.SegDs;
        case 3: return c.SegEs;
        case 4: return c.SegFs;
        default: return c.SegGs;
    }
}

void setSegField(CONTEXT& c, int i, DWORD v) {
    switch (i) {
        case 0: c.SegCs = static_cast<WORD>(v); break;
        case 1: c.SegSs = static_cast<WORD>(v); break;
        case 2: c.SegDs = static_cast<WORD>(v); break;
        case 3: c.SegEs = static_cast<WORD>(v); break;
        case 4: c.SegFs = static_cast<WORD>(v); break;
        default: c.SegGs = static_cast<WORD>(v); break;
    }
}

// fctrl block order in regDesc: fctrl fstat ftag fiseg fioff foseg fooff
uint32_t fpuField(const CONTEXT& c, int i) {
    const auto& f = c.FltSave;
    switch (i) {
        case 0: return f.ControlWord;
        case 1: return f.StatusWord;
        case 2: return f.TagWord;
        case 3: return f.ErrorSelector;
        case 4: return f.ErrorOffset;
        case 5: return f.DataSelector;
        default: return f.DataOffset;
    }
}

void setFpuField(CONTEXT& c, int i, uint32_t v) {
    auto& f = c.FltSave;
    switch (i) {
        case 0: f.ControlWord = static_cast<WORD>(v); break;
        case 1: f.StatusWord = static_cast<WORD>(v); break;
        case 2: f.TagWord = static_cast<BYTE>(v); break;
        case 3: f.ErrorSelector = static_cast<WORD>(v); break;
        case 4: f.ErrorOffset = v; break;
        case 5: f.DataSelector = static_cast<WORD>(v); break;
        default: f.DataOffset = v; break;
    }
}

const M128A* xmmField(const CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Xmm0; case 1: return &c.Xmm1;
        case 2: return &c.Xmm2; case 3: return &c.Xmm3;
        case 4: return &c.Xmm4; case 5: return &c.Xmm5;
        case 6: return &c.Xmm6; case 7: return &c.Xmm7;
        case 8: return &c.Xmm8; case 9: return &c.Xmm9;
        case 10: return &c.Xmm10; case 11: return &c.Xmm11;
        case 12: return &c.Xmm12; case 13: return &c.Xmm13;
        case 14: return &c.Xmm14; default: return &c.Xmm15;
    }
}

M128A* xmmFieldW(CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Xmm0; case 1: return &c.Xmm1;
        case 2: return &c.Xmm2; case 3: return &c.Xmm3;
        case 4: return &c.Xmm4; case 5: return &c.Xmm5;
        case 6: return &c.Xmm6; case 7: return &c.Xmm7;
        case 8: return &c.Xmm8; case 9: return &c.Xmm9;
        case 10: return &c.Xmm10; case 11: return &c.Xmm11;
        case 12: return &c.Xmm12; case 13: return &c.Xmm13;
        case 14: return &c.Xmm14; default: return &c.Xmm15;
    }
}
#endif  // _WIN32 && _AMD64_

#ifdef _WIN32
// ---- WOW64 (i386) register access ----------------------------------------
//
// i386 GdbRegDesc index -> WOW64_CONTEXT storage. x87 st regs are
// unmodeled (zeros, same policy as the amd64 path); xmm0-7/mxcsr live
// in the FXSAVE image inside ExtendedRegisters (mxcsr @ +24,
// xmmN @ +160+16N — the layout WinDbg/dbghelp use for WOW64).

DWORD* wowGpr(WOW64_CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Eax;
        case 1: return &c.Ebx;
        case 2: return &c.Ecx;
        case 3: return &c.Edx;
        case 4: return &c.Esi;
        case 5: return &c.Edi;
        case 6: return &c.Ebp;
        default: return &c.Esp;
    }
}

DWORD wowSeg(const WOW64_CONTEXT& c, int i) {
    switch (i) {
        case 0: return c.SegCs;
        case 1: return c.SegSs;
        case 2: return c.SegDs;
        case 3: return c.SegEs;
        case 4: return c.SegFs;
        default: return c.SegGs;
    }
}

void setWowSeg(WOW64_CONTEXT& c, int i, DWORD v) {
    const WORD w = static_cast<WORD>(v);
    switch (i) {
        case 0: c.SegCs = w; break;
        case 1: c.SegSs = w; break;
        case 2: c.SegDs = w; break;
        case 3: c.SegEs = w; break;
        case 4: c.SegFs = w; break;
        default: c.SegGs = w; break;
    }
}

// fctrl block order in the i386 regDesc: fctrl fstat ftag fiseg fioff
// foseg fooff -> WOW64_FLOATING_SAVE_AREA fields by name.
uint32_t wowFpu(const WOW64_CONTEXT& c, int i) {
    const WOW64_FLOATING_SAVE_AREA& f = c.FloatSave;
    switch (i) {
        case 0: return f.ControlWord;
        case 1: return f.StatusWord;
        case 2: return f.TagWord;
        case 3: return f.ErrorSelector;
        case 4: return f.ErrorOffset;
        case 5: return f.DataSelector;
        default: return f.DataOffset;
    }
}

void setWowFpu(WOW64_CONTEXT& c, int i, uint32_t v) {
    WOW64_FLOATING_SAVE_AREA& f = c.FloatSave;
    switch (i) {
        case 0: f.ControlWord = static_cast<DWORD>(v); break;
        case 1: f.StatusWord = static_cast<DWORD>(v); break;
        case 2: f.TagWord = static_cast<DWORD>(v); break;
        case 3: f.ErrorSelector = static_cast<DWORD>(v); break;
        case 4: f.ErrorOffset = v; break;
        case 5: f.DataSelector = static_cast<DWORD>(v); break;
        default: f.DataOffset = v; break;
    }
}

// FXSAVE layout inside ExtendedRegisters: MXCSR at +24, XMM0-7 at
// +160+16N (i386 has no xmm8-15).
const uint8_t* wowXmm(const WOW64_CONTEXT& c, int i) {
    return c.ExtendedRegisters + 160 + 16 * i;
}
uint8_t* wowXmmW(WOW64_CONTEXT& c, int i) {
    return c.ExtendedRegisters + 160 + 16 * i;
}

// i386 regRead: idx layout = 0-7 gpr, 8 eip, 9 eflags, 10-15 segs,
// 16-23 st (zeros), 24-30 fpu, 31-38 xmm, 39 mxcsr.
bool regReadX86(const WOW64_CONTEXT& c, int idx, uint8_t* out,
                size_t nbytes) {
    std::memset(out, 0, nbytes);
    auto put64 = [&](uint64_t v, size_t w) {
        for (size_t i = 0; i < w && i < nbytes; ++i)
            out[i] = static_cast<uint8_t>(v >> (8 * i));
    };
    if (idx >= 0 && idx <= 7) {
        put64(*wowGpr(const_cast<WOW64_CONTEXT&>(c), idx), nbytes);
    } else if (idx == 8) {
        put64(c.Eip, nbytes);
    } else if (idx == 9) {
        put64(c.EFlags, nbytes);
    } else if (idx >= 10 && idx <= 15) {
        put64(wowSeg(c, idx - 10), nbytes);
    } else if (idx >= 16 && idx <= 23) {
        // st0-7: unmodeled -> zeros
    } else if (idx >= 24 && idx <= 30) {
        put64(wowFpu(c, idx - 24), nbytes);
    } else if (idx >= 31 && idx <= 38) {
        const uint8_t* b = wowXmm(c, idx - 31);
        for (size_t i = 0; i < nbytes; ++i) out[i] = b[i];
    } else if (idx == 39) {
        uint32_t v = 0;
        std::memcpy(&v, c.ExtendedRegisters + 24, 4);
        put64(v, nbytes);
    } else {
        return false;
    }
    return true;
}

bool regWriteX86(WOW64_CONTEXT& c, int idx, const uint8_t* in,
                 size_t nbytes) {
    auto get64 = [&]() -> uint64_t {
        uint64_t v = 0;
        for (size_t i = 0; i < nbytes && i < 8; ++i)
            v |= static_cast<uint64_t>(in[i]) << (8 * i);
        return v;
    };
    if (idx >= 0 && idx <= 7) {
        *wowGpr(c, idx) = static_cast<DWORD>(get64());
    } else if (idx == 8) {
        c.Eip = static_cast<DWORD>(get64());
    } else if (idx == 9) {
        c.EFlags = static_cast<DWORD>(get64());
    } else if (idx >= 10 && idx <= 15) {
        setWowSeg(c, idx - 10, static_cast<DWORD>(get64()));
    } else if (idx >= 16 && idx <= 23) {
        // st0-7: unmodeled — accept-and-discard (emu parity)
    } else if (idx >= 24 && idx <= 30) {
        setWowFpu(c, idx - 24, static_cast<uint32_t>(get64()));
    } else if (idx >= 31 && idx <= 38) {
        uint8_t* b = wowXmmW(c, idx - 31);
        for (size_t i = 0; i < 16; ++i) b[i] = i < nbytes ? in[i] : 0;
    } else if (idx == 39) {
        const uint32_t v = static_cast<uint32_t>(get64());
        std::memcpy(c.ExtendedRegisters + 24, &v, 4);
    } else {
        return false;
    }
    return true;
}

#if defined(_ARM64_)
// ---- AArch64 register access ---------------------------------------------
// idx layout mirrors Arm64GdbEmu: 0-30 x0..x30 (x30 = LR), 31 sp,
// 32 pc, 33 pstate (Cpsr; writes masked to NZCV bits 31..28).

bool regReadA64(const CONTEXT& c, int idx, uint8_t* out, size_t nbytes) {
    if (idx < 0 || idx > 33 || nbytes > 8) return false;
    uint64_t v = 0;
    if (idx <= 30) {
        v = c.X[idx];
    } else if (idx == 31) {
        v = c.Sp;
    } else if (idx == 32) {
        v = c.Pc;
    } else {
        v = c.Cpsr;
    }
    for (size_t i = 0; i < nbytes; ++i)
        out[i] = static_cast<uint8_t>(v >> (8 * i));
    return true;
}

bool regWriteA64(CONTEXT& c, int idx, const uint8_t* in, size_t nbytes) {
    if (idx < 0 || idx > 33 || nbytes > 8) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes && i < 8; ++i)
        v |= static_cast<uint64_t>(in[i]) << (8 * i);
    if (idx <= 30) {
        c.X[idx] = v;
    } else if (idx == 31) {
        c.Sp = v;
    } else if (idx == 32) {
        c.Pc = v;
    } else {
        // pstate: only NZCV (bits 31..28) are writable — DAIF/ELM/etc
        // must not be corrupted through the register interface.
        c.Cpsr = (c.Cpsr & ~0xF0000000u) |
                 (static_cast<uint32_t>(v) & 0xF0000000u);
    }
    return true;
}
#endif  // _ARM64_
#endif  // _WIN32

}  // namespace

bool Win32DebuggerBackend::regRead(int idx, uint8_t* out,
                                   size_t nbytes) const {
#ifdef _WIN32
    Impl& im = *impl_;  // unique_ptr propagates mutability through const
    const size_t maxRegs = regDesc().size();
    if (idx < 0 || static_cast<size_t>(idx) >= maxRegs || nbytes > 16 ||
        !out)
        return false;
    if (!im.alive) return false;
    if (!im.ctxValid) im.refreshCtx();
    if (!im.ctxValid) return false;
    if (im.tarch == GuestArch::X86_32)
        return regReadX86(im.ctx32, idx, out, nbytes);
#if defined(_ARM64_)
    if (im.tarch == GuestArch::ARM64)
        return regReadA64(im.ctx, idx, out, nbytes);
#endif
#if defined(_AMD64_)
    const RegMap m = regMap(idx);
    const CONTEXT& c = im.ctx;
    std::memset(out, 0, nbytes);
    auto put64 = [&](uint64_t v, size_t w) {
        for (size_t i = 0; i < w && i < nbytes; ++i)
            out[i] = static_cast<uint8_t>(v >> (8 * i));
    };
    switch (m.loc) {
        case RegLoc::Gpr: put64(*gprField(const_cast<CONTEXT&>(c), m.aux), nbytes); break;
        case RegLoc::Rip: put64(c.Rip, nbytes); break;
        case RegLoc::EFlags: put64(c.EFlags, nbytes); break;
        case RegLoc::Seg: put64(segField(const_cast<CONTEXT&>(c), m.aux), nbytes); break;
        case RegLoc::St: break;  // unmodeled -> zeros (same as emu)
        case RegLoc::Fpu: put64(fpuField(c, m.aux), nbytes); break;
        case RegLoc::xmm: {
            const M128A* x = xmmField(c, m.aux);
            const uint8_t* b = reinterpret_cast<const uint8_t*>(x);
            for (size_t i = 0; i < nbytes; ++i) out[i] = b[i];
            break;
        }
        case RegLoc::MxCsr: put64(c.MxCsr, nbytes); break;
        case RegLoc::None: return false;
    }
    return true;
#else
    (void)idx; (void)out; (void)nbytes;
    return false;
#endif
#else
    (void)idx; (void)out; (void)nbytes;
    return false;
#endif
}

bool Win32DebuggerBackend::regWrite(int idx, const uint8_t* in,
                                    size_t nbytes) {
#ifdef _WIN32
    Impl& im = *impl_;
    const size_t maxRegs = regDesc().size();
    if (idx < 0 || static_cast<size_t>(idx) >= maxRegs || nbytes > 16 ||
        !in)
        return false;
    if (!im.alive || !im.ctxValid) return false;
    if (im.tarch == GuestArch::X86_32) {
        if (!regWriteX86(im.ctx32, idx, in, nbytes)) return false;
        return im.applyCtx();
    }
#if defined(_ARM64_)
    if (im.tarch == GuestArch::ARM64) {
        if (!regWriteA64(im.ctx, idx, in, nbytes)) return false;
        return im.applyCtx();
    }
#endif
#if defined(_AMD64_)
    const RegMap m = regMap(idx);
    auto get64 = [&]() -> uint64_t {
        uint64_t v = 0;
        for (size_t i = 0; i < nbytes && i < 8; ++i)
            v |= static_cast<uint64_t>(in[i]) << (8 * i);
        return v;
    };
    CONTEXT& c = im.ctx;
    switch (m.loc) {
        case RegLoc::Gpr: *gprField(c, m.aux) = get64(); break;
        case RegLoc::Rip: c.Rip = get64(); break;
        case RegLoc::EFlags: c.EFlags = static_cast<DWORD>(get64()); break;
        case RegLoc::Seg: setSegField(c, m.aux, static_cast<DWORD>(get64())); break;
        case RegLoc::St: break;  // unmodeled: accept-and-discard (emu parity)
        case RegLoc::Fpu: setFpuField(c, m.aux, static_cast<uint32_t>(get64())); break;
        case RegLoc::xmm: {
            M128A* x = xmmFieldW(c, m.aux);
            uint8_t* b = reinterpret_cast<uint8_t*>(x);
            for (size_t i = 0; i < 16; ++i) b[i] = i < nbytes ? in[i] : 0;
            break;
        }
        case RegLoc::MxCsr: c.MxCsr = static_cast<DWORD>(get64()); break;
        case RegLoc::None: return false;
    }
    return im.applyCtx();
#else
    (void)idx; (void)in; (void)nbytes;
    return false;
#endif
#else
    (void)idx; (void)in; (void)nbytes;
    return false;
#endif
}

Addr Win32DebuggerBackend::pc() const {
#ifdef _WIN32
    return impl_->ctxValid ? impl_->curPc() : 0;
#else
    return 0;
#endif
}

void Win32DebuggerBackend::setPc(Addr pc) {
#ifdef _WIN32
    Impl& im = *impl_;
    if (!im.alive || !im.ctxValid) return;
    im.curSetPc(pc);
    im.applyCtx();
#endif
}

uint64_t Win32DebuggerBackend::steps() const {
#ifdef _WIN32
    return impl_->steps;
#else
    return 0;
#endif
}

// ---- memory ---------------------------------------------------------------

bool Win32DebuggerBackend::readMem(Addr addr, uint32_t size,
                                   uint64_t& out) const {
#ifdef _WIN32
    if (size == 0 || size > 8 || !impl_->alive || !impl_->hProcess)
        return false;
    uint8_t buf[8] = {};
    SIZE_T n = 0;
    if (!ReadProcessMemory(impl_->hProcess,
                           reinterpret_cast<LPCVOID>(
                               static_cast<uintptr_t>(addr)),
                           buf, size, &n) ||
        n != size)
        return false;
    out = 0;
    for (uint32_t i = 0; i < size; ++i)
        out |= static_cast<uint64_t>(buf[i]) << (8 * i);
    return true;
#else
    (void)addr; (void)size; (void)out;
    return false;
#endif
}

bool Win32DebuggerBackend::writeMem(Addr addr, uint32_t size,
                                    uint64_t val) {
#ifdef _WIN32
    if (size == 0 || size > 8 || !impl_->alive || !impl_->hProcess)
        return false;
    uint8_t buf[8];
    for (uint32_t i = 0; i < size; ++i)
        buf[i] = static_cast<uint8_t>(val >> (8 * i));
    return writeBytes(impl_->hProcess, addr, buf, size);
#else
    (void)addr; (void)size; (void)val;
    return false;
#endif
}

size_t Win32DebuggerBackend::regionCount() const {
#ifdef _WIN32
    Impl& im = *impl_;  // cache mutation is logically const
    if (!im.regionsValid && im.alive && im.hProcess) {
        enumerateRegions(im.hProcess, im.regions);
        im.regionsValid = true;
    }
    return im.regions.size();
#else
    return 0;
#endif
}

Addr Win32DebuggerBackend::regionBase(size_t i) const {
#ifdef _WIN32
    const Impl& im = *impl_;
    return i < im.regions.size() ? im.regions[i].base : 0;
#else
    (void)i;
    return 0;
#endif
}

uint64_t Win32DebuggerBackend::regionSize(size_t i) const {
#ifdef _WIN32
    const Impl& im = *impl_;
    return i < im.regions.size() ? im.regions[i].size : 0;
#else
    (void)i;
    return 0;
#endif
}

bool Win32DebuggerBackend::regionWritable(size_t i) const {
#ifdef _WIN32
    const Impl& im = *impl_;
    return i < im.regions.size() && im.regions[i].writable;
#else
    (void)i;
    return false;
#endif
}

// ---- lifecycle ------------------------------------------------------------

void Win32DebuggerBackend::reset(Addr entry,
                                 const std::vector<uint64_t>& args) {
#ifdef _WIN32
    Impl& im = *impl_;
    im.entry = entry;
    im.args = args;
    clearBreakpoints();
    if (!im.alive || !im.ctxValid) return;
    // Best-effort re-prime per guest ABI:
    //   x86-64  : rip=entry, args -> rcx rdx r8 r9
    //   x86-32  : eip=entry, args pushed onto the stack (cdecl order)
    //   ARM64   : pc=entry, args -> x0..x3
    if (entry != 0) im.curSetPc(entry);
    if (im.tarch == GuestArch::X86_32) {
        if (!args.empty()) {
            // Win32 stdcall/cdecl: arg0 at lowest address. Keep the
            // stack 4-byte aligned and reserve a little slack.
            Addr sp = im.curSp();
            const size_t n = args.size() < 16 ? args.size() : 16;
            sp = (sp - 4 * n) & ~Addr(3);
            for (size_t i = 0; i < n; ++i) {
                const uint64_t v = args[i];
                writeBytes(im.hProcess, sp + 4 * i, &v, 4);
            }
            im.ctx32.Esp = static_cast<DWORD>(sp);
        }
    } else if (im.tarch == GuestArch::ARM64) {
#if defined(_ARM64_)
        for (size_t i = 0; i < args.size() && i < 4; ++i)
            im.ctx.X[i] = args[i];
#endif
    } else {
#if defined(_AMD64_)
        static const int kArgGpr[4] = {2, 3, 8, 9};  // rcx rdx r8 r9
        for (size_t i = 0; i < args.size() && i < 4; ++i)
            *gprField(im.ctx, kArgGpr[i]) = args[i];
#endif
    }
    im.applyCtx();
#endif
}

// ---- execution ------------------------------------------------------------

namespace {

#ifdef _WIN32
int stopRc(StopKind k) {
    switch (k) {
        case StopKind::StepDone: return 0;
        case StopKind::BpHit: return -6;
        case StopKind::WatchHit: return -5;
        case StopKind::Exception: return -1;
        case StopKind::ForeignBp: return -3;  // exception/syscall bucket
        case StopKind::ProcessExit: return 1;
    }
    return -1;
}
#endif

}  // namespace

DebugRunResult Win32DebuggerBackend::stepN(uint64_t n) {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    // Per-instruction loop: set the step flag, continue the pending
    // event, wait for the single-step (or an earlier stop).
    for (uint64_t i = 0; i < n; ++i) {
        if (!im.pending) {
            // Dead process or never-opened: nothing to continue.
            res.rc = im.alive ? -1 : 1;
            break;
        }
        // The step needs a writable context (the trap flag lives in
        // EFlags.TF on x86, PSTATE.SS on ARM64).
        if (!im.ctxValid && !im.refreshCtx()) {
            im.lastError = "stepN: cannot read thread context";
            res.rc = -1;
            break;
        }
        // Re-arm dance: if the last stop was a bp hit, the insn at the
        // bp has NOT run yet — this step executes it with the trap
        // flag set, then re-arms the breakpoint before reporting the
        // step done.
        im.curSetTrap();
        if (!im.applyCtx()) {
            im.lastError = win32Err("stepN: SetThreadContext",
                                    GetLastError());
            res.rc = -1;
            break;
        }
        // Remember which thread owns the step flag for this step (the
        // context we just modified = curTid) so waitForStop can tell
        // a completed step from another thread's own DR/SS/TF trap.
        im.stepTid = im.curTid;
        // Continue the pending event with ITS recorded status (an
        // exception stop owes the debuggee DBG_EXCEPTION_NOT_HANDLED).
        const bool ok = ContinueDebugEvent(im.pid, im.pendingTid,
                                           im.pendingStatus);
        im.pending = false;
        im.running = true;
        if (!ok) {
            im.lastError = win32Err("ContinueDebugEvent", GetLastError());
            res.rc = -1;
            break;
        }
        EXCEPTION_DEBUG_INFO exc{};
        const StopKind k = im.waitForStop(true, &exc);
        im.running = false;
        if (k == StopKind::StepDone) {
            ++im.steps;
            // The stepped insn has executed: safe to re-arm any bps
            // parked by a hit.
            im.rearmBreakpoints();
            res.rc = 0;
            continue;
        }
        if (k == StopKind::WatchHit) {
            // A DR watchpoint fired. When the trap came from the
            // TF-stepped thread the instruction also completed, so it
            // counts as a step and bp re-arms are safe; a hit on any
            // other thread leaves the in-flight step unfinished.
            if (im.watchHitCompletedStep) {
                ++im.steps;
                im.rearmBreakpoints();
            }
            res.rc = -5;
            break;
        }
        res.rc = stopRc(k);
        break;
    }
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    (void)n;
    return res;
#endif
}

DebugRunResult Win32DebuggerBackend::run(uint64_t maxSteps) {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    // maxSteps is accepted for contract compatibility but NOT
    // enforceable: the Debug API does not count executed instructions.
    // Documented in debugger.hpp.
    (void)maxSteps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    if (!im.pending) {
        res.rc = -1;
        return res;
    }
    // If the pending stop is a bp hit, the restored insn must execute
    // once (single-stepped) before the bp re-arms — same dance as
    // stepN. Reuse one step for that, then continue freely.
    if (!im.bpPendingRearm.empty()) {
        DebugRunResult s = stepN(1);
        if (s.rc != 0) return s;
        if (!im.pending) {
            res.rc = im.alive ? -1 : 1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
    }
    if (!ContinueDebugEvent(im.pid, im.pendingTid, im.pendingStatus)) {
        im.lastError = win32Err("ContinueDebugEvent", GetLastError());
        res.rc = -1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    im.pending = false;
    im.running = true;
    EXCEPTION_DEBUG_INFO exc{};
    const StopKind k = im.waitForStop(false, &exc);
    im.running = false;
    res.rc = stopRc(k);
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    (void)maxSteps;
    return res;
#endif
}

DebugRunResult Win32DebuggerBackend::stepOver() {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    if (!im.ctxValid && !im.refreshCtx()) {
        res.rc = -1;
        return res;
    }
    bool isCall = false;
    if (im.tarch == GuestArch::ARM64) {
#if defined(_ARM64_)
        // Minimal call decode: BL imm26 (0x94......) and BLR Xn
        // (0xD63F0000|Rn). Everything else degrades to a single step.
        uint64_t insn = 0;
        if (readMem(im.curPc(), 4, insn)) {
            const uint32_t op = static_cast<uint32_t>(insn);
            isCall = (op & 0xFC000000u) == 0x94000000u ||
                     (op & 0xFFFFFC1Fu) == 0xD63F0000u;
        }
#else
        res.rc = -4;
        res.pc = pc();
        res.steps = im.steps;
        return res;
#endif
    } else {
        // x86 (64-bit and WOW64): fetch up to 16 bytes at pc
        // (readMem caps at 8 per call).
        const Addr pcv = im.curPc();
        uint8_t buf[16];
        size_t have = 0;
        for (size_t off = 0; off < sizeof(buf); off += 8) {
            uint64_t v = 0;
            if (!readMem(pcv + off, 8, v)) break;
            std::memcpy(buf + off, &v, 8);
            have = off + 8;
        }
        // Prefix scan -> opcode. Only near calls are recognized: E8
        // rel32 and FF /2 (call r/m). FF /3 far calls and everything
        // else are treated as non-calls (plain step) — honest,
        // documented subset. i386 mode excludes 0x40-0x4F (INC/DEC
        // there, not REX).
        const bool is32 = im.tarch == GuestArch::X86_32;
        size_t i = 0;
        while (i < have &&
               (is32 ? isX86PrefixByte32(buf[i])
                     : isX86PrefixByte(buf[i])))
            ++i;
        if (i < have && buf[i] == 0xE8) {
            isCall = true;
        } else if (i + 1 < have && buf[i] == 0xFF &&
                   ((buf[i + 1] >> 3) & 7) == 2) {
            isCall = true;
        }
    }
    if (!isCall) {
        // Not a call: stepOver degrades to a single step (same
        // contract as the emu engines).
        return stepN(1);
    }
    // Execute the call instruction itself. Afterwards the return
    // address is available without instruction-length decode: [sp]
    // on x86 (the call pushed it), LR (x30) on ARM64.
    const DWORD callTid = im.curTid;
    DebugRunResult s = stepN(1);
    if (s.rc != 0) {
        res.rc = s.rc;
        res.pc = s.pc;
        res.steps = s.steps;
        return res;
    }
    Addr retAddr = 0;
    if (im.tarch == GuestArch::ARM64) {
#if defined(_ARM64_)
        if (!im.ctxValid || !im.refreshCtx()) {
            im.lastError = "stepOver: cannot read context after call";
            res.rc = -1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        retAddr = im.ctx.X[30];  // LR
#else
        res.rc = -4;
        res.pc = pc();
        res.steps = im.steps;
        return res;
#endif
    } else {
        const uint32_t sz = im.tarch == GuestArch::X86_32 ? 4 : 8;
        if (!im.ctxValid || !readMem(im.curSp(), sz, retAddr) ||
            retAddr == 0) {
            im.lastError = "stepOver: cannot read return address at sp";
            res.rc = -1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        if (im.tarch == GuestArch::X86_32) retAddr &= 0xFFFFFFFFull;
    }
    if (retAddr == 0) {
        im.lastError = "stepOver: null return address";
        res.rc = -1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    // One-shot breakpoint at the return address. If the user already
    // has a breakpoint there we do not add a second record — the run
    // loop below recognizes the address either way.
    bool addedTemp = false;
    if (im.bpOrig.find(retAddr) == im.bpOrig.end()) {
        if (!addBreakpoint(retAddr)) {
            im.lastError = "stepOver: cannot arm return breakpoint";
            res.rc = -1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        addedTemp = true;
    }
    // Free-run until the CALLING thread reaches the return address.
    // Other breakpoint hits are stepped over (emu parity: bps inside a
    // step-over are not surfaced); watchpoint hits (-5), exceptions,
    // foreign breakpoints and process exit surface immediately.
    for (;;) {
        DebugRunResult r = run(0);
        if (r.rc == -6) {
            if (r.pc == retAddr && im.pendingTid == callTid) {
                res.rc = 0;  // returned: pc rewound to retAddr
                break;
            }
            continue;  // user/foreign bp — keep going
        }
        res = r;
        break;
    }
    if (addedTemp) removeBreakpoint(retAddr);
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    res.rc = -4;
    res.pc = pc();
    res.steps = steps();
    return res;
#endif
}

DebugRunResult Win32DebuggerBackend::stepOut() {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive || !im.ctxValid) {
        res.rc = -1;
        return res;
    }
    // Return-address heuristic, per arch:
    //   x86    : [sp] holds the return address for a `call` frame.
    //   ARM64  : LR (x30) is the link/return register.
    uint64_t retAddr = 0;
    if (im.tarch == GuestArch::ARM64) {
#if defined(_ARM64_)
        retAddr = im.ctx.X[30];
        if (retAddr == 0) {
            im.lastError = "stepOut: link register is null";
            res.rc = -1;
            return res;
        }
#else
        res.rc = -4;
        return res;
#endif
    } else {
        const uint32_t sz = im.tarch == GuestArch::X86_32 ? 4 : 8;
        if (!readMem(im.curSp(), sz, retAddr) || retAddr == 0) {
            im.lastError = "stepOut: cannot read return address at sp";
            res.rc = -1;
            return res;
        }
        if (im.tarch == GuestArch::X86_32) retAddr &= 0xFFFFFFFFull;
    }
    // Already there (e.g. stopped right at the return site)?
    if (pc() == retAddr) {
        res.rc = 0;
        return res;
    }
    constexpr uint64_t kStepOutBudget = 262144;
    for (uint64_t i = 0; i < kStepOutBudget; ++i) {
        DebugRunResult s = stepN(1);
        if (s.rc != 0) {
            res.rc = s.rc;
            res.pc = s.pc;
            res.steps = s.steps;
            return res;
        }
        if (pc() == retAddr) {
            res.rc = 0;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
    }
    im.lastError = "stepOut: step budget exhausted before return address";
    res.rc = -2;
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    res.rc = -4;
    return res;
#endif
}

// ---- breakpoints ----------------------------------------------------------

bool Win32DebuggerBackend::addBreakpoint(Addr addr) {
#ifdef _WIN32
    Impl& im = *impl_;
    if (!im.alive || !im.hProcess) return false;
    if (im.bpOrig.count(addr)) return false;  // already known
    const size_t blen = im.bpInsnLen();
    const uint8_t* patch = im.bpInsnPatch();
    std::array<uint8_t, 4> orig{};
    DWORD prot = 0;
    if (!armBp(im.hProcess, addr, patch, blen, orig, prot)) {
        im.lastError = win32Err("addBreakpoint: VirtualProtectEx/WriteProcessMemory", GetLastError());
        return false;
    }
    im.bpOrig[addr] = orig;
    im.bpProtect[addr] = prot;
    im.bpArmed.push_back(addr);
    im.regionsValid = false;
    return true;
#else
    (void)addr;
    return false;
#endif
}

bool Win32DebuggerBackend::removeBreakpoint(Addr addr) {
#ifdef _WIN32
    Impl& im = *impl_;
    auto oi = im.bpOrig.find(addr);
    if (oi == im.bpOrig.end()) {
        im.lastBpHit = 0;  // contract: any removal clears last hit
        return false;
    }
    // Restore the bytes only when still armed; a pendingRearm bp is
    // already restored (its insn simply never ran — leaving it
    // disarmed is correct since the bp is gone).
    if (addrIn(im.bpArmed, addr)) {
        auto pi = im.bpProtect.find(addr);
        disarmBp(im.hProcess, addr, oi->second, im.bpInsnLen(),
                 pi != im.bpProtect.end() ? pi->second
                                          : PAGE_EXECUTE_READ);
        vecErase(im.bpArmed, addr);
    }
    vecErase(im.bpPendingRearm, addr);
    im.bpOrig.erase(oi);
    im.bpProtect.erase(addr);
    im.lastBpHit = 0;
    return true;
#else
    (void)addr;
    return false;
#endif
}

void Win32DebuggerBackend::clearBreakpoints() {
#ifdef _WIN32
    Impl& im = *impl_;
    const size_t blen = im.bpInsnLen();
    for (Addr a : im.bpArmed) {
        auto oi = im.bpOrig.find(a);
        auto pi = im.bpProtect.find(a);
        if (oi != im.bpOrig.end() && im.alive && im.hProcess) {
            disarmBp(im.hProcess, a, oi->second, blen,
                     pi != im.bpProtect.end() ? pi->second
                                              : PAGE_EXECUTE_READ);
        }
    }
    im.bpArmed.clear();
    im.bpPendingRearm.clear();
    im.bpOrig.clear();
    im.bpProtect.clear();
    im.lastBpHit = 0;
#endif
}

std::vector<Addr> Win32DebuggerBackend::breakpoints() const {
#ifdef _WIN32
    return impl_->bpArmed;
#else
    return {};
#endif
}

Addr Win32DebuggerBackend::lastBreakpointHit() const {
#ifdef _WIN32
    return impl_->lastBpHit;
#else
    return 0;
#endif
}

// ---- watchpoints (DR registers) / reverse (unsupported) -------------------

bool Win32DebuggerBackend::supportsWatchpoints() const {
#ifdef _WIN32
    // x86 guests: DR0-DR3/DR7 (limits documented in debugger.hpp).
    // ARM64 guests: DBGWVR/DBGWCR CONTEXT debug registers — wired up
    // when the SDK exposes them (DC_WIN32_ARM64_WATCHPOINTS), false
    // on older SDKs. Never reachable on non-ARM64 hosts anyway.
#ifdef DC_WIN32_ARM64_WATCHPOINTS
    return true;
#else
    return impl_->tarch != GuestArch::ARM64;
#endif
#else
    return false;
#endif
}

bool Win32DebuggerBackend::supportsStepOver() const {
#ifdef _WIN32
    // x86: E8 / FF /2 detect + return-address breakpoint.
    // ARM64: minimal BL/BLR decode + LR return breakpoint.
    return true;
#else
    return false;
#endif
}

std::string Win32DebuggerBackend::archName() const {
#ifdef _WIN32
    switch (impl_->tarch) {
        case GuestArch::X86_32: return "x86-32";
        case GuestArch::ARM64: return "aarch64";
        default: return "x86-64";
    }
#else
    return "";
#endif
}

bool Win32DebuggerBackend::addWatchpoint(Addr addr, uint32_t size,
                                         WatchKind kind) {
#ifdef _WIN32
    Impl& im = *impl_;
    if (!im.alive || !im.hProcess) return false;
    const bool isArm64 = im.tarch == GuestArch::ARM64;
    if (isArm64) {
#ifndef DC_WIN32_ARM64_WATCHPOINTS
        im.lastError =
            "win32 watchpoint: hardware watchpoints are not supported "
            "on aarch64 guests (SDK lacks the ARM64 CONTEXT "
            "debug-register fields)";
        return false;
#endif
    }
    // x86 DRs cannot express read-only data breakpoints; ARM64 DBGWCR
    // LSC=01 can, so WatchKind::Read is allowed there.
    if (!isArm64 && kind == WatchKind::Read) {
        im.lastError =
            "win32 watchpoint: read-only watchpoints are not supported "
            "by x86 debug registers (use readwrite)";
        return false;
    }
    // DR LEN / BAS both express exactly the sizes we accept.
    if (size != 1 && size != 2 && size != 4 && size != 8) {
        im.lastError =
            "win32 watchpoint: size must be 1, 2, 4 or 8 bytes";
        return false;
    }
#ifdef DC_WIN32_ARM64_WATCHPOINTS
    if (isArm64 && (addr & 7) + size > 8) {
        // One DBGW slot covers bytes inside a single 8-byte aligned
        // block only; spanning two blocks would need two slots and
        // is refused honestly rather than silently truncated.
        im.lastError =
            "win32 watchpoint: aarch64 watch must fit within one "
            "8-byte aligned block ((addr & 7) + size <= 8)";
        return false;
    }
#endif
    size_t maxSlots = 4;
#ifdef DC_WIN32_ARM64_WATCHPOINTS
    if (isArm64) maxSlots = ARM64_MAX_WATCHPOINTS;
#endif
    if (im.watchpoints.size() >= maxSlots) {
        im.lastError =
            "win32 watchpoint: all hardware debug-register slots in "
            "use (clearWatchpoints first)";
        return false;
    }
    im.watchpoints.push_back({addr, size, kind});
    im.applyDrsAll();  // arm every existing thread; new threads arm at
                       // CREATE_THREAD / their next reported stop
    return true;
#else
    (void)addr; (void)size; (void)kind;
    return false;
#endif
}

void Win32DebuggerBackend::clearWatchpoints() {
#ifdef _WIN32
    Impl& im = *impl_;
    if (im.watchpoints.empty()) return;
    im.watchpoints.clear();
    im.applyDrsAll();  // programs empty DR set -> disarms all threads
#endif
}

void Win32DebuggerBackend::clearWatchHits() {
#ifdef _WIN32
    impl_->hits.clear();
#endif
}

const std::deque<WatchHit>& Win32DebuggerBackend::watchHits() const {
#ifdef _WIN32
    return impl_->hits;
#else
    static const std::deque<WatchHit> kEmpty;
    return kEmpty;
#endif
}

bool Win32DebuggerBackend::rewind(uint64_t) { return false; }
bool Win32DebuggerBackend::rewindTo(Addr) { return false; }
bool Win32DebuggerBackend::enableReverse(uint64_t) { return false; }

// ---- session metadata -----------------------------------------------------

const std::vector<std::pair<std::string, Addr>>&
Win32DebuggerBackend::symbols() const {
#ifdef _WIN32
    // Filled at open() by Impl::loadSymbols: PE export-table symbols
    // for every module plus dbghelp PDB publics per module (empty
    // when neither lane produced anything — e.g. no readable module
    // files and no dbghelp.dll; see Impl::symbolNote).
    return impl_->symbols;
#else
    static const std::vector<std::pair<std::string, Addr>> kEmpty;
    return kEmpty;
#endif
}

Addr Win32DebuggerBackend::entry() const {
#ifdef _WIN32
    return impl_->entry;
#else
    return 0;
#endif
}

const std::vector<uint64_t>& Win32DebuggerBackend::args() const {
#ifdef _WIN32
    return impl_->args;
#else
    static const std::vector<uint64_t> kEmpty;
    return kEmpty;
#endif
}

std::string Win32DebuggerBackend::lastError() const {
#ifdef _WIN32
    return impl_->lastError;
#else
    return "";
#endif
}

std::string Win32DebuggerBackend::symbolNote() const {
#ifdef _WIN32
    return impl_->symbolNote;
#else
    return "";
#endif
}

// ---- misc Impl methods used above ------------------------------------------

#ifdef _WIN32
uint32_t Win32DebuggerBackend::threadCount() const {
    Impl& im = *impl_;
    if (!im.alive || im.pid == 0) return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    uint32_t count = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == im.pid) ++count;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return count;
}
#else
uint32_t Win32DebuggerBackend::threadCount() const { return 0; }
#endif

std::vector<Win32ThreadInfo> Win32DebuggerBackend::threads() const {
    std::vector<Win32ThreadInfo> out;
#ifdef _WIN32
    Impl& im = *impl_;
    im.unwindNote.clear();
    if (!im.alive || im.pid == 0) return out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        im.unwindNote =
            win32Err("threads: CreateToolhelp32Snapshot", GetLastError());
        return out;
    }
    // While `pending` is set the debuggee is frozen at a debug event
    // and that suspension is process-wide — every thread's context is
    // readable with no SuspendThread (see debugger.hpp notes). When no
    // event is pending (defensive path only) contexts are skipped and
    // contextOk stays false rather than reading a running thread.
    const bool frozen = im.pending;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    for (BOOL ok = Thread32First(snap, &te); ok;
         ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != im.pid) continue;
        Win32ThreadInfo ti{};
        ti.tid = te.th32ThreadID;
        ti.isCurrent = (ti.tid == im.curTid);
        if (frozen) {
            HANDLE h = im.threadHandle(ti.tid);
            if (h) {
                Addr pc = 0, sp = 0;
                ti.contextOk = im.threadPcSp(h, pc, sp);
                ti.pc = pc;
                ti.sp = sp;
            }
        }
        out.push_back(ti);
    }
    CloseHandle(snap);
#endif
    return out;
}

std::vector<Win32StackFrame> Win32DebuggerBackend::stackTrace(
    uint32_t tid, size_t maxFrames) const {
    std::vector<Win32StackFrame> out;
#ifdef _WIN32
    Impl& im = *impl_;
    im.unwindNote.clear();
    auto note = [&](const std::string& s) { im.unwindNote = s; };
    if (!im.alive || !im.hProcess || im.pid == 0) {
        note("stackTrace: no live debug session");
        return out;
    }
    if (!im.pending) {
        note("stackTrace: debuggee is not stopped at a debug event");
        return out;
    }
    if (maxFrames == 0) maxFrames = 64;
    if (maxFrames > 256) maxFrames = 256;
#if defined(_AMD64_)
    if (im.tarch != GuestArch::X64) {
        note("stackTrace: only x86-64 guests unwind on an x64 host "
             "(WOW64 i386 unsupported)");
        return out;
    }
    // dbghelp is only needed for StackWalk64 itself — the unwind
    // tables come from our own .pdata parse, so no SymInitialize
    // session, PDB, or symbol server is involved.
    if (!im.sym.load() || !im.sym.StackWalk) {
        note("stackTrace: dbghelp.dll StackWalk64 unavailable");
        return out;
    }
    if (!im.pdataBuilt) im.buildPdataTables();
    if (im.pdataMods.empty()) {
        note("stackTrace: no module unwind info (.pdata)");
        return out;
    }
    const DWORD target =
        tid != 0 ? tid
                 : (im.pendingTid != 0 ? im.pendingTid : im.curTid);
    HANDLE hThread = im.threadHandle(target);
    if (!hThread) {
        note("stackTrace: cannot open thread " +
             std::to_string(target));
        return out;
    }
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL |
                       CONTEXT_INTEGER | CONTEXT_SEGMENTS;
    if (!GetThreadContext(hThread, &ctx)) {
        note(win32Err("stackTrace: GetThreadContext", GetLastError()));
        return out;
    }
    // Publish the module table set for the StackWalk64 callbacks
    // (they receive no user pointer — see UnwindCtx/g_unwind).
    g_unwind.mods = &im.pdataMods;
    STACKFRAME64 sf{};
    sf.AddrPC.Offset = ctx.Rip;
    sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrReturn.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = ctx.Rbp;
    sf.AddrFrame.Mode = AddrModeFlat;
    sf.AddrStack.Offset = ctx.Rsp;
    sf.AddrStack.Mode = AddrModeFlat;
    sf.AddrBStore.Mode = AddrModeFlat;
    CONTEXT walkCtx = ctx;
    // StackWalk64 contract (mirrors RtlVirtualUnwind-style walking):
    // each successful call rewrites `sf` to describe the frame it just
    // produced — AddrPC = that frame's pc (live Rip for frame 0, the
    // caller's return address deeper down), AddrStack/AddrFrame the
    // frame's sp/fp, and AddrReturn the NEXT frame's pc (0 at the top
    // of the stack, which ends the walk on the following call).
    uint64_t prevPc = 0;
    for (size_t i = 0; i < maxFrames; ++i) {
        if (!im.sym.StackWalk(
                IMAGE_FILE_MACHINE_AMD64, im.hProcess, hThread, &sf,
                &walkCtx, &unwindReadMem, &unwindFuncTable,
                &unwindModuleBase, nullptr)) {
            if (i == 0) {
                note("stackTrace: StackWalk64 failed on the first "
                     "frame (error " +
                     std::to_string(GetLastError()) + ")");
            }
            break;
        }
        const uint64_t framePc = sf.AddrPC.Offset;
        if (framePc == 0 || framePc == prevPc) break;
        Win32StackFrame f;
        f.pc = framePc;
        f.sp = sf.AddrStack.Offset;
        f.fp = sf.AddrFrame.Offset;
        // Module + nearest-symbol naming for this pc.
        im.nameFrame(framePc, f);
        out.push_back(std::move(f));
        prevPc = framePc;
    }
    g_unwind.mods = nullptr;
    if (out.empty()) {
        note("stackTrace: StackWalk64 produced no frames "
             "(missing unwind info or unreadable memory)");
    }
#elif defined(_ARM64_)
    if (im.tarch != GuestArch::ARM64) {
        note("stackTrace: an ARM64 host build only debugs ARM64 "
             "guests");
        return out;
    }
    // ARM64 has no StackWalk64 path here. Unwind via the module's own
    // .pdata/.xdata using dc::win32dbg's ARM64 packed-unwind decoder
    // and unwind-code interpreter (8-byte .pdata records, kind-0
    // .xdata code streams, kind-1/2 packed canonical frames, kind-3
    // record links). When a pc has no usable unwind info — leaf
    // functions carry no .pdata record, modules may be unreadable,
    // or an opcode is reserved — that frame transition degrades to
    // the x29/x30 frame-pointer chain (arm64FpChain semantics), so
    // FPO code still walks as far as the chain holds.
    if (!im.pdataBuilt) im.buildPdataTables();
    const DWORD target =
        tid != 0 ? tid
                 : (im.pendingTid != 0 ? im.pendingTid : im.curTid);
    HANDLE hThread = im.threadHandle(target);
    if (!hThread) {
        note("stackTrace: cannot open thread " +
             std::to_string(target));
        return out;
    }
    CONTEXT ctx{};
    ctx.ContextFlags = kArm64CtxFlags;
    if (!GetThreadContext(hThread, &ctx)) {
        note(win32Err("stackTrace: GetThreadContext", GetLastError()));
        return out;
    }
    auto rpm = [&](uint64_t addr, void* buf, size_t n) -> bool {
        SIZE_T got = 0;
        return ReadProcessMemory(
                   im.hProcess,
                   reinterpret_cast<LPCVOID>(
                       static_cast<uintptr_t>(addr)),
                   buf, n, &got) &&
               got == n;
    };
    namespace wd = dc::win32dbg;
    // x29/x30 via the X[] array — same convention as regReadA64
    // (CONTEXT's named Fp/Lr members are not used elsewhere here).
    uint64_t pc = ctx.Pc, sp = ctx.Sp;
    uint64_t fp = ctx.X[29], lr = ctx.X[30];
    bool usedUnwindInfo = false;  // >=1 .pdata/.xdata-driven step
    bool usedFpFallback = false;  // >=1 x29/x30 chain step
    bool sawPartial = false;      // mid-prolog/epilog approximation
    for (size_t i = 0; i < maxFrames; ++i) {
        Win32StackFrame f;
        f.pc = pc;
        f.sp = sp;
        f.fp = fp;
        im.nameFrame(pc, f);
        out.push_back(std::move(f));
        // Resolve this pc's unwind info and compute the caller frame.
        wd::Arm64UnwindStep step;
        bool haveStep = false;
        bool island = false;
        const Win32PdataMod* mod = nullptr;
        for (const auto& m : im.pdataMods) {
            if (pc >= m->base && pc < m->base + m->size) {
                mod = m.get();
                break;
            }
        }
        if (mod && !mod->a64funcs.empty()) {
            const uint32_t rva = static_cast<uint32_t>(pc - mod->base);
            const int ei = wd::arm64FindEntry(mod->a64funcs, rva);
            if (ei >= 0) {
                wd::Arm64PdataRec rec = mod->a64funcs[ei];
                wd::Arm64PdataRec resolved;
                if (wd::arm64ResolveLink(mod->a64funcs, mod->pdataRva,
                                         mod->pdataSize, rec, resolved)) {
                    island = wd::arm64PdataKind(rec.unwindData) ==
                                 wd::Arm64PdataKind::kLink;
                    rec = resolved;
                }
                const auto kind = wd::arm64PdataKind(rec.unwindData);
                if (kind == wd::Arm64PdataKind::kPacked ||
                    kind == wd::Arm64PdataKind::kPackedFragment) {
                    step = wd::arm64UnwindPacked(mod->base, rec, pc, sp,
                                                 fp, rpm, island);
                    haveStep = step.ok;
                } else if (kind == wd::Arm64PdataKind::kXdata) {
                    // Link islands share the parent's frame: force a
                    // full body unwind (huge instr index skips both
                    // the partial-prolog and epilog selection).
                    step = wd::arm64UnwindXdata(
                        mod->base, rec, pc, sp, fp,
                        island ? INT64_MAX : -1, rpm);
                    haveStep = step.ok;
                }
            }
        }
        uint64_t npc = 0, nsp = 0, nfp = 0;
        if (haveStep) {
            usedUnwindInfo = true;
            if (step.partial) sawPartial = true;
            npc = step.haveCallerPc ? step.callerPc : 0;
            nsp = step.callerSp;
            nfp = step.callerFp;
            if (!step.haveCallerPc) {
                // No saved lr (leaf canonical / no lr save op): frame
                // 0 uses the live lr register; deeper frames try the
                // x29 frame record for the return address.
                if (i == 0) {
                    npc = lr;
                } else if (fp != 0) {
                    uint64_t frec[2] = {};
                    if (rpm(fp, frec, sizeof(frec))) {
                        npc = frec[1];
                        nfp = frec[0];
                    }
                }
            }
            if (step.pacSigned && npc != 0)
                npc &= 0x0000ffffffffffffull;  // strip PAC slot
        } else {
            // No usable unwind info: x29/x30 frame-record step, same
            // semantics as win32dbg::arm64FpChain.
            usedFpFallback = true;
            if (fp == 0) break;
            uint64_t frec[2] = {};
            if (!rpm(fp, frec, sizeof(frec))) break;
            npc = frec[1];
            nfp = frec[0];
            nsp = fp + 16;
            // Corrupt-chain guards (callers sit above on the stack).
            if (npc == 0 || (npc & 3) != 0) break;
            if (nfp != 0 && (nfp <= fp || (nfp & 7) != 0)) break;
        }
        if (npc == 0 || (npc & 3) != 0) break;
        if (npc == pc && nsp == sp && nfp == fp) break;  // no progress
        pc = npc;
        sp = nsp;
        fp = nfp;
        lr = npc;  // carried lr: only consumed by leaf frames, which
                   // cannot appear mid-stack (documented approximation)
    }
    if (out.empty()) {
        note("stackTrace: ARM64 unwind produced no frames "
             "(null pc or unreadable memory)");
    } else if (!usedUnwindInfo) {
        // Pure frame-pointer walk — the pre-.xdata behavior.
        note("stackTrace: ARM64 x29/x30 frame-pointer walk only — no "
             "usable .pdata/.xdata unwind info; leaf/FPO frames may be "
             "missing");
    } else {
        std::string m =
            "stackTrace: ARM64 .pdata/.xdata unwind";
        if (usedFpFallback)
            m += " with x29/x30 chain fallback for frames lacking "
                 "unwind info";
        if (sawPartial)
            m += " (mid-prolog/epilog positions are approximate)";
        m += "; SVE/custom-stack functions and PAC-signed returns may "
             "be inaccurate";
        note(m);
    }
#else
    (void)tid;
    (void)maxFrames;
    note("stackTrace: unsupported host architecture");
#endif
#else
    (void)tid;
    (void)maxFrames;
#endif
    return out;
}

std::string Win32DebuggerBackend::unwindNote() const {
#ifdef _WIN32
    return impl_->unwindNote;
#else
    return "";
#endif
}

Win32DebuggerBackend::~Win32DebuggerBackend() {
#ifdef _WIN32
    // Detach WITHOUT killing the debuggee. The public API always
    // returns with the debuggee suspended at a pending debug event, so
    // the normal path is: restore every armed breakpoint's bytes,
    // answer the pending event, DebugActiveProcessStop. If somehow no
    // event is pending (defensive — e.g. open() failed mid-pump),
    // inject a break first so restoration happens while threads are
    // frozen.
    Impl& im = *impl_;
    // Answer a pending event even when the process already exited —
    // the EXIT_PROCESS event still owes a ContinueDebugEvent.
    if (im.pending && !im.alive) {
        ContinueDebugEvent(im.pid, im.pendingTid, im.pendingStatus);
        im.pending = false;
    }
    if (!im.alive) return;
    if (!im.pending) {
        if (im.hProcess) DebugBreakProcess(im.hProcess);
        const DWORD deadline = GetTickCount() + 5000;
        for (;;) {
            DEBUG_EVENT ev{};
            const DWORD now = GetTickCount();
            const DWORD remain =
                deadline > now ? deadline - now : 0;
            if (remain == 0 || !WaitForDebugEvent(&ev, remain)) break;
            if (ev.dwProcessId != im.pid) {
                // Another still-attached debuggee's event — answer it
                // inline; it must not become OUR pending event.
                ContinueDebugEvent(
                    ev.dwProcessId, ev.dwThreadId,
                    ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT
                        ? DBG_EXCEPTION_NOT_HANDLED
                        : DBG_CONTINUE);
                continue;
            }
            im.pending = true;
            im.pendingTid = ev.dwThreadId;
            im.pendingStatus =
                ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                        ev.u.Exception.ExceptionRecord.ExceptionCode !=
                            EXCEPTION_BREAKPOINT &&
                        ev.u.Exception.ExceptionRecord.ExceptionCode !=
                            0x4000001Ful  // STATUS_WX86_BREAKPOINT
                    ? DBG_EXCEPTION_NOT_HANDLED
                    : DBG_CONTINUE;
            im.curTid = ev.dwThreadId;
            im.refreshCtx();
            break;
        }
    }
    if (im.pending) {
        const size_t blen = im.bpInsnLen();
        for (Addr a : im.bpArmed) {
            auto oi = im.bpOrig.find(a);
            auto pi = im.bpProtect.find(a);
            if (oi != im.bpOrig.end() && im.hProcess) {
                disarmBp(im.hProcess, a, oi->second, blen,
                         pi != im.bpProtect.end() ? pi->second
                                                  : PAGE_EXECUTE_READ);
            }
        }
        im.bpArmed.clear();
        im.bpPendingRearm.clear();
        im.bpOrig.clear();
        im.bpProtect.clear();
        // Disarm DR watchpoints on every thread before detaching —
        // debug registers would otherwise stay programmed in the
        // (now undebugged) process.
        im.watchpoints.clear();
        im.applyDrsAll();
        ContinueDebugEvent(im.pid, im.pendingTid, im.pendingStatus);
        im.pending = false;
    }
    DebugActiveProcessStop(im.pid);
    im.alive = false;
#endif
}

}  // namespace dc
