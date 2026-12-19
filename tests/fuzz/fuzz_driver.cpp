// Dependency-free mutation fuzz harness for the untrusted-input parsers
// (BUILD_PLAN §411: "parser crashes are P0 defects").
//
// No libFuzzer/clang toolchain is required: this is a standalone exe that
// mutates a seed corpus with a seeded RNG and feeds each mutant through
// every public parser entry point that accepts untrusted bytes:
//
//   BinaryImage::load(path)   ELF/PE/Mach-O/raw/IHex/SRec sniffing
//   ElfFile::load(path)       ELF32 pipeline loader (+ parseDwarf)
//   Emulator + GdbRspServer::dispatch   RSP command surface (ELF mutants
//                             that still load)
//   PdbFile::load(span)       PDB 7.0 MSF parser
//   ArchiveFile::parse(...)   GNU ar / COFF archive parser
//   GoPclnTab::parse(span)    Go pclntab parser (raw bytes)
//   GoPclnTab::parse(view)    pclntab location inside a loaded image
//   parseDwarfSections(...)   DWARF parser on raw section bytes
//   parseCHeader(...)         C11 header parser on mutant "text"
//   fingerprintRust /         Rust metadata heuristics over ProgramView
//   recoverStringSlices
//   ReprojDb::open(path)      .reproj SQLite database open + read/write
//                             query sweep
//   loadTrace(path)           .retrace TLV trace file (checksum re-fixed
//                             by the mutator so TLV mutations get deep)
//   parseRetypes(bytes)       .retypes binary type archive ("RTYP")
//   loadProject(path)         .reproj project file ("DCPJ" TLV sections)
//   SyncEngine::loadLog(path) .reops JSON-lines collab op log
//   parseSigText/loadSigFile  .sig signature corpus (text + binary "DCSG")
//                             plus sigCorpusToText/saveSigFile round-trips,
//                             mergeCorpora, matchSignatures and
//                             buildSignatures over loaded images
//   ScriptContext::open /     dc::script facade: image open + symbol
//   openReproj(path)          queries, attachDb fingerprint gate, one
//                             bounded decompile, image-less reproj ctx
//   GoPclnTab queries         functionAt/functionContaining/lineForPC
//   ArchiveFile members       memberBytes/memberPath sweep on parse hits
//   PdbFile read surface      streams/modules/C13 lines/types/typeName/
//                             collectImageFunctions on parse hits
//   Arm64Emu/X64Emu stepping  mutant bytes mapped as an instruction
//                             stream, decode -> lift -> exec (bounded),
//                             incl. EVEX masked-store/scatter encodings;
//                             ELF64 X64/AARCH64 images get their exec
//                             segment stepped too (loadElf64 e_machine)
//   Arm64GdbEmu/X64GdbEmu     GdbEmu adapter reg/mem/step glue plus a
//                             bounded RSP packet sweep (p/P/m/M/g/G/
//                             qXfer/s) — no unbounded run commands
//   decompile-smoke           the post-lift pipeline end-to-end:
//                             mutant bytes as an instruction stream
//                             behind a synthetic ProgramView (arch
//                             rotated RV32/RV64/X64/AARCH64) plus
//                             mutated ELF/ELF32 images' own symbol
//                             functions — buildFunction (CFG+SSA lift)
//                             -> resolveIndirectCallTargets ->
//                             prepareCalls -> simplifyFunction ->
//                             foldConstDataLoads -> recoverFrame ->
//                             foldPow2DivRem -> foldGuardedElseReturn
//                             -> emitProgram (structurer + C emit).
//                             Bounded: <=2 KiB fn extent, <=2 image
//                             functions, no discoverFunctions sweep.
//
// Crash policy: the parsers are total functions — any exception is
// swallowed (parse errors are expected). A hard crash (SEGV/OOM/abort)
// kills this process; the mutant that caused it is preserved in
// "fuzz-current.bin" in the current working directory, and the last
// printed "iter=" line identifies the RNG state. Reproduce with the
// same --seed/--iterations plus the corpus. For process isolation run
// under a job object / repeated short --iterations batches in CI.
//
// Usage:
//   dc_fuzz [--iterations N] [--max-len B] [--seed S]
//           [--corpus-dir DIR]... [file ...]
//
// Positional args and --corpus-dir entries may be files or directories
// (directories are scanned non-recursively, files up to --max-len bytes
// are loaded whole). With no corpus args, built-in synthetic seeds for
// every supported container magic are used, so the harness is useful
// out of the box.

#include "dc/arch_backend.hpp"
#include "dc/arm64_interp.hpp"
#include "dc/archive.hpp"
#include "dc/cfg.hpp"
#include "dc/cheader.hpp"
#include "dc/collab.hpp"
#include "dc/db.hpp"
#include "dc/dwarf.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/gdbrsp.hpp"
#include "dc/gopcln.hpp"
#include "dc/image.hpp"
#include "dc/interp.hpp"
#include "dc/passes.hpp"
#include "dc/pdb.hpp"
#include "dc/program_view.hpp"
#include "dc/project.hpp"
#include "dc/retrace.hpp"
#include "dc/retypes.hpp"
#include "dc/rpcproto.hpp"
#include "dc/rust.hpp"
#include "dc/script.hpp"
#include "dc/sig.hpp"
#include "dc/sigdb.hpp"
#include "dc/typefactory.hpp"
#include "dc/x64_interp.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")
#endif

namespace fs = std::filesystem;
using namespace dc;

namespace {

// ---------------------------------------------------------------- RNG ----

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x9E3779B97F4A7C15ull) {}
    uint64_t next() {
        // splitmix64
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    uint32_t u32() { return static_cast<uint32_t>(next() >> 32); }
    size_t below(size_t n) { return n ? static_cast<size_t>(next() % n) : 0; }
    bool chance(double p) { return (next() >> 11) * (1.0 / 9007199254740992.0) < p; }
};

// ------------------------------------------------------------- corpus ----

std::vector<uint8_t> readFile(const fs::path& p, size_t maxLen) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return {};
    f.seekg(0, std::ios::end);
    const auto sz = f.tellg();
    f.seekg(0, std::ios::beg);
    if (sz <= 0) return {};
    const size_t n = static_cast<size_t>(sz);
    if (n > maxLen) return {};  // oversized seeds skipped (keeps mutants fast)
    std::vector<uint8_t> buf(n);
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
    return buf;
}

void collectFrom(const fs::path& p, size_t maxLen,
                 std::vector<std::vector<uint8_t>>& out) {
    std::error_code ec;
    if (fs::is_directory(p, ec)) {
        for (const auto& e : fs::directory_iterator(p, ec)) {
            if (e.is_regular_file(ec)) {
                auto b = readFile(e.path(), maxLen);
                if (!b.empty()) out.push_back(std::move(b));
            }
        }
    } else {
        auto b = readFile(p, maxLen);
        if (!b.empty()) out.push_back(std::move(b));
    }
}

// Built-in synthetic seeds: minimal headers for every magic the sniffers
// recognize, plus small text seeds for the C-header parser.
std::vector<std::vector<uint8_t>> syntheticSeeds() {
    std::vector<std::vector<uint8_t>> seeds;
    auto add = [&](std::initializer_list<uint8_t> v) {
        seeds.emplace_back(v.begin(), v.end());
    };
    auto addBytes = [&](const std::vector<uint8_t>& v) { seeds.push_back(v); };

    // ELF32 little-endian header (52 bytes) + one PT_LOAD phdr.
    {
        std::vector<uint8_t> e(52 + 32, 0);
        e[0] = 0x7F; e[1] = 'E'; e[2] = 'L'; e[3] = 'F';
        e[4] = 1;                 // ELFCLASS32
        e[5] = 1;                 // ELFDATA2LSB
        e[6] = 1;                 // EV_CURRENT
        e[16] = 2;                // ET_EXEC
        auto put16 = [&](size_t o, uint16_t v) {
            e[o] = v & 0xFF; e[o + 1] = (v >> 8) & 0xFF;
        };
        auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) e[o + i] = (v >> (8 * i)) & 0xFF;
        };
        put16(18, 3);             // EM_386
        put32(24, 0x08048000);    // e_entry
        put32(28, 52);            // e_phoff
        put32(32, 0);             // e_shoff
        put16(40, 52);            // e_ehsize
        put16(42, 32);            // e_phentsize
        put16(44, 1);             // e_phnum
        put32(2 * 4 + 0, 1);      // phdr[0].p_type = PT_LOAD (off 52+0? see below)
        // phdr starts at offset 52: p_type@52, p_offset@56, p_vaddr@60,
        // p_paddr@64, p_filesz@68, p_memsz@72, p_flags@76, p_align@80.
        put32(52, 1);             // PT_LOAD
        put32(56, 0);
        put32(60, 0x08048000);
        put32(64, 0x08048000);
        put32(68, static_cast<uint32_t>(e.size() - 84));
        put32(72, static_cast<uint32_t>(e.size() - 84));
        put32(76, 5);             // PF_R|PF_X
        put32(80, 0x1000);
        addBytes(e);
    }
    // ELF64 little-endian header (64 bytes) + one PT_LOAD phdr.
    {
        std::vector<uint8_t> e(64 + 56, 0);
        e[0] = 0x7F; e[1] = 'E'; e[2] = 'L'; e[3] = 'F';
        e[4] = 2; e[5] = 1; e[6] = 1;
        e[16] = 2;
        auto put16 = [&](size_t o, uint16_t v) {
            e[o] = v & 0xFF; e[o + 1] = (v >> 8) & 0xFF;
        };
        auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) e[o + i] = (v >> (8 * i)) & 0xFF;
        };
        auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; i++) e[o + i] = (v >> (8 * i)) & 0xFF;
        };
        put16(18, 62);            // EM_X86_64
        put64(24, 0x400000);
        put64(32, 64);            // e_phoff
        put16(52, 64);            // e_ehsize
        put16(54, 56);            // e_phentsize
        put16(56, 1);             // e_phnum
        put32(64, 1);             // PT_LOAD
        put32(68, 5);
        put64(72, 0);             // p_offset
        put64(80, 0x400000);      // p_vaddr
        put64(88, 0x400000);
        put64(96, e.size() - 120);
        put64(104, e.size() - 120);
        put64(112, 0x1000);
        addBytes(e);
        // Multi-arch variants: loadElf64 accepts EM_X86_64 (62, the
        // base seed), EM_AARCH64 (183) and EM_RISCV (243) and maps each
        // to a different arch()/relocKind() path. Rejected machines
        // (0, EM_386=3, 0xFFFF) exercise the failure branch.
        for (uint16_t mach : {uint16_t(183), uint16_t(243),
                              uint16_t(3), uint16_t(0),
                              uint16_t(0xFFFF)}) {
            std::vector<uint8_t> v = e;
            v[18] = static_cast<uint8_t>(mach & 0xFF);
            v[19] = static_cast<uint8_t>(mach >> 8);
            addBytes(v);
        }
    }
    // PE: 'MZ' + e_lfanew -> 'PE\0\0' + COFF + optional header.
    {
        std::vector<uint8_t> p(0x200, 0);
        p[0] = 'M'; p[1] = 'Z';
        auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) p[o + i] = (v >> (8 * i)) & 0xFF;
        };
        put32(0x3C, 0x80);
        const size_t pe = 0x80;
        p[pe] = 'P'; p[pe + 1] = 'E'; p[pe + 2] = 0; p[pe + 3] = 0;
        auto put16 = [&](size_t o, uint16_t v) {
            p[o] = v & 0xFF; p[o + 1] = (v >> 8) & 0xFF;
        };
        put16(pe + 4, 0x8664);    // Machine AMD64
        put16(pe + 6, 1);         // NumberOfSections
        put16(pe + 20, 0xF0);     // SizeOfOptionalHeader
        put16(pe + 22, 0x22);     // Characteristics (EXEC|LARGE)
        p[pe + 24] = 0x20;        // PE32+
        put32(pe + 24 + 56, 0x400000);  // ImageBase
        put32(pe + 24 + 60, 0x1000);    // SectionAlignment
        put32(pe + 24 + 64, 0x200);     // FileAlignment
        put16(pe + 24 + 68, 6);         // MajorOS
        addBytes(p);
    }
    // Mach-O thin 32/64, both endians.
    add({0xCE, 0xFA, 0xED, 0xFE, 7, 3, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0});
    add({0xFE, 0xED, 0xFA, 0xCE, 1, 0, 0, 0, 7, 3, 3, 1, 0, 0, 0, 0});
    add({0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01, 0, 0, 0, 0});
    add({0xFE, 0xED, 0xFA, 0xCF, 0x01, 0x00, 0x00, 0x07, 0, 0, 0, 0});
    // Fat Mach-O.
    addBytes({0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2, 0, 0, 0, 7,
              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    // GNU ar archive.
    {
        std::vector<uint8_t> a = {'!', '<', 'a', 'r', 'c', 'h', '\n'};
        a.resize(8 + 60, ' ');
        addBytes(a);
    }
    // PDB 7.0 MSF header.
    {
        static const char kPdb[] =
            "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS";
        std::vector<uint8_t> d(kPdb, kPdb + sizeof(kPdb) - 1);
        d.resize(d.size() + 1024, 0);  // page size + stream dir room
        addBytes(d);
    }
    // Go pclntab magics (LE u32 at offset 0). quantum@6=1 and ptrSize@7=8
    // are set so the header passes the first sanity gate — previously
    // both were 0 and every seed died at "bad pc quantum".
    for (uint32_t m : {0xFFFFFFFBu, 0xFFFFFFFAu, 0xFFFFFFF0u, 0xFFFFFFF1u}) {
        std::vector<uint8_t> g(64, 0);
        g[0] = m & 0xFF; g[1] = (m >> 8) & 0xFF;
        g[2] = (m >> 16) & 0xFF; g[3] = (m >> 24) & 0xFF;
        g[6] = 1;   // minLC / pc quantum
        g[7] = 8;   // ptrSize
        addBytes(g);
    }
    // Go 1.20+ pclntab that fully parses: one function "f" @ textStart.
    // pcHeader: magic(4) pad(2) minLC ptrSize, then 8 ptr-sized words
    // (nfunc,nfiles,textStart,funcnameOff,cuOff,filetabOff,pctabOff,
    // pclnOff). Table offsets must satisfy funcname<=cu<=filetab<=pctab
    // <=pcln<=size; functab lives at pclnOff with 4-byte entry fields.
    {
        std::vector<uint8_t> g(0x100, 0);
        auto gu64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; i++) g[o + i] = uint8_t(v >> (8 * i));
        };
        auto gu32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) g[o + i] = uint8_t(v >> (8 * i));
        };
        g[0] = 0xF1; g[1] = 0xFF; g[2] = 0xFF; g[3] = 0xFF;  // go1.20 magic
        g[6] = 1; g[7] = 8;
        gu64(8, 1);        // nfunc
        gu64(16, 1);       // nfiles
        gu64(24, 0x1000);  // textStart
        gu64(32, 0x48);    // funcnameOff
        gu64(40, 0x4A);    // cuOff
        gu64(48, 0x4A);    // filetabOff (empty)
        gu64(56, 0x4A);    // pctabOff  (empty)
        gu64(64, 0x80);    // pclnOff -> functab
        // funcnametab @0x48: "f\0".
        g[0x48] = 'f'; g[0x49] = 0;
        // functab @0x80 (fsz=4): [entryOff=0, funcoff=0x20], terminator
        // entryOff=0x10 -> _func @ pclnOff+0x20 = 0xA0.
        gu32(0x80, 0);      // entry field (textStart + 0)
        gu32(0x84, 0x20);   // funcoff relative to pclnOff
        gu32(0x88, 0x10);   // terminator entry -> end = 0x1010
        // _func @0xA0 (Go120, >=44 bytes): entryOff u32 then 8 u32
        // fields (nameOff,args,deferret,pcsp,pcfile,pcln,npcdata,
        // cuOffset) + startLine/funcID/flag/nfuncdata tail.
        gu32(0xA0, 0);      // entryOff
        gu32(0xA4, 0);      // nameOff -> funcnametab[0] = "f"
        // rest already zero (args/deferret/pcsp/pcfile/pcln/npcdata/
        // cuOffset/startLine/funcID/flag/nfuncdata)
        addBytes(g);
    }
    // DWARF-ish: just marker bytes the section parser will chew on.
    addBytes(std::vector<uint8_t>(256, 0x01));
    // Text seeds for the C-header parser.
    {
        const char* t1 = "struct Node { int value; struct Node *next; };\n"
                         "typedef unsigned long size_t;\n"
                         "enum Color { RED, GREEN = 4, BLUE };\n"
                         "#define MAX(a,b) ((a)>(b)?(a):(b))\n";
        addBytes(std::vector<uint8_t>(t1, t1 + std::strlen(t1)));
        const char* t2 = "union U { char c[16]; uint64_t w; };\n"
                         "extern int printf(const char*, ...);\n"
                         "static inline int sq(int x){return x*x;}\n";
        addBytes(std::vector<uint8_t>(t2, t2 + std::strlen(t2)));
    }
    // .reproj-ish: SQLite header seed ("SQLite format 3\0").
    {
        const char* sq = "SQLite format 3\0";
        std::vector<uint8_t> s(sq, sq + 16);
        s.resize(4096, 0);
        addBytes(s);
    }
    // Intel HEX / S-record text seeds.
    {
        const char* ih = ":100000000C942B0000000000000000000000000000E\n"
                         ":00000001FF\n";
        addBytes(std::vector<uint8_t>(ih, ih + std::strlen(ih)));
        const char* sr = "S0030000FC\nS1130000285F245F2212226A000424290008237C2A\nS9030000FC\n";
        addBytes(std::vector<uint8_t>(sr, sr + std::strlen(sr)));
    }
    // ---- .retrace seeds (TLV trace files; see include/dc/retrace.hpp) ----
    // Helper: magic + version + 48-byte v1 header + TLV `body` + trailing
    // FNV-1a checksum, so seeds parse deep (mutations re-fix the checksum
    // — see mutate()). recordCount is patched before checksumming.
    auto retraceSeed = [](const std::vector<uint8_t>& body, uint64_t recordCount) {
        std::vector<uint8_t> f;
        f.reserve(body.size() + 80);
        auto u32 = [&](uint32_t v) {
            for (int i = 0; i < 4; i++) f.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        auto u64 = [&](uint64_t v) {
            for (int i = 0; i < 8; i++) f.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        f.insert(f.end(), {'D', 'C', 'R', 'T', 'R', 'A', 'C', 'E'});
        u32(1);      // version
        u32(48);     // headerLen (v1 fixed part)
        u32(0);      // archId (unknown)
        u32(0);      // traceMode
        u64(recordCount);
        u64(0);      // capacity
        u64(0);      // baseSteps
        u64(0);      // entryPc
        u32(0);      // hasBaseState
        u32(0);      // reserved
        f.insert(f.end(), body.begin(), body.end());
        uint32_t h = 0x811c9dc5u;
        for (uint8_t c : f) { h ^= c; h *= 0x01000193u; }
        u32(h);
        return f;
    };
    // Minimal valid .retrace: empty record section only.
    {
        std::vector<uint8_t> body;
        auto u32 = [&](uint32_t v) {
            for (int i = 0; i < 4; i++) body.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        auto u64 = [&](uint64_t v) {
            for (int i = 0; i < 8; i++) body.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        u32(3); u64(0);  // section 3 = records, empty payload
        addBytes(retraceSeed(body, 0));
    }
    // .retrace with one fixed-size record + comment section.
    {
        std::vector<uint8_t> body;
        auto u32 = [&](uint32_t v) {
            for (int i = 0; i < 4; i++) body.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        auto u64 = [&](uint64_t v) {
            for (int i = 0; i < 8; i++) body.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        // One record = kRecordFixed (444: fixed fields incl. writeCount
        // and csrIndex) + nw*20 write recs. nw=0 -> exactly 444 bytes:
        // 436 through fregs, u32 writeCount=0, u32 csrIndex=kCsrNone.
        const size_t payload = 444;
        u32(3); u64(payload);            // records section
        body.resize(body.size() + payload, 0);
        // writes count = 0, csrIndex = kCsrNone at the tail.
        body[body.size() - 4] = 0xFF; body[body.size() - 3] = 0xFF;
        body[body.size() - 2] = 0xFF; body[body.size() - 1] = 0xFF;
        // comment section: id 4, len = 4 + strlen, u32 len + bytes.
        const char* cmt = "fuzz seed";
        u32(4); u64(4 + std::strlen(cmt));
        u32(static_cast<uint32_t>(std::strlen(cmt)));
        body.insert(body.end(), cmt, cmt + std::strlen(cmt));
        addBytes(retraceSeed(body, 1));
    }
    // ---- .retypes seeds ("RTYP" binary type archive) ----
    {
        // Empty archive: magic + version 1 + count 0 + reserved 0.
        addBytes({'R', 'T', 'Y', 'P', 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
        // One Int record: kind=Int(2), sign=1, widthBits=32.
        addBytes({'R', 'T', 'Y', 'P', 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
                  2, 1, 0x20, 0x00});
        // One Void record.
        addBytes({'R', 'T', 'Y', 'P', 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0});
    }
    // ---- .reproj project-file seeds ("DCPJ" TLV sections) ----
    {
        // Bare header: magic + version 4, no sections.
        addBytes({'D', 'C', 'P', 'J', 4, 0, 0, 0});
        // Symbols section (tag 1): count=1, addr=0x1000, name="main".
        std::vector<uint8_t> p = {'D', 'C', 'P', 'J', 4, 0, 0, 0};
        auto u32 = [&](uint32_t v) {
            for (int i = 0; i < 4; i++) p.push_back(static_cast<uint8_t>(v >> (8 * i)));
        };
        u32(1);            // section tag: symbols
        u32(1);            // count
        u32(0x1000);       // addr
        u32(4);            // name length
        p.insert(p.end(), {'m', 'a', 'i', 'n'});
        u32(8);            // section tag: elf fingerprint
        u32(1);            // count
        for (int i = 0; i < 8; i++) p.push_back(0xA5);  // u64 fingerprint
        addBytes(p);
    }
    // ---- .reops collab sidecar seeds (JSON-lines op log) ----
    {
        const char* ops =
            "{\"v\":1,\"opId\":\"op-1\",\"author\":\"fuzz\",\"lamport\":1,"
            "\"ts\":0,\"seq\":1,\"kind\":\"renameFunction\",\"addr\":\"0x1000\","
            "\"str\":\"foo\"}\n"
            "{\"v\":1,\"opId\":\"op-2\",\"author\":\"fuzz\",\"lamport\":2,"
            "\"ts\":0,\"seq\":2,\"kind\":\"patchBytes\",\"addr\":\"0x2000\","
            "\"bytes\":\"90909090\",\"len\":4}\n"
            "{\"v\":1,\"opId\":\"op-3\",\"author\":\"fuzz\",\"lamport\":3,"
            "\"ts\":0,\"seq\":3,\"kind\":\"comment\",\"addr\":\"0x3000\","
            "\"str\":\"note\"}\n"
            "{\"v\":1,\"opId\":\"op-4\",\"author\":\"fuzz\",\"lamport\":4,"
            "\"ts\":0,\"seq\":4,\"kind\":\"addXref\",\"from\":\"0x1000\","
            "\"to\":\"0x2000\",\"xrefKind\":1}\n";
        addBytes(std::vector<uint8_t>(ops, ops + std::strlen(ops)));
    }
    // ---- --rpc JSON-lines seeds (newline-delimited request frames) ----
    // Exercises dc::rpcproto: JsonParser, param accessors, rpcHandleLine
    // frame building (result + error paths), jsonDump round-trip.
    {
        const char* rpc =
            "{\"id\":1,\"method\":\"ping\",\"params\":{}}\n"
            "{\"id\":2,\"method\":\"inventory\",\"params\":{\"elf\":\"a.elf\"}}\n"
            "{\"id\":3,\"method\":\"decompile\",\"params\":{\"elf\":\"a.elf\","
            "\"func\":\"main\",\"withCallees\":true}}\n"
            "{\"id\":4,\"method\":\"emulate\",\"params\":{\"elf\":\"a.elf\","
            "\"func\":\"f\",\"args\":[1,\"x\",true,null,1e3]}}\n"
            "{\"id\":5,\"method\":\"rename\",\"params\":{\"elf\":\"a.elf\","
            "\"old\":\"main\",\"new\":\"entry\",\"dbFile\":\"x.reproj\"}}\n"
            "{\"id\":6,\"method\":\"bogus\",\"params\":{}}\n"
            "{\"id\":7,\"method\":\"inventory\",\"params\":{}}\n"
            "{\"id\":8,\"params\":{}}\n"
            "{\"id\":9007199254740993,\"method\":\"ping\"}\n"
            "not json at all\n"
            "{\"id\":9,\"method\":\"ping\",\"params\":{\"deep\":[[[[[]]]]]}}\n";
        addBytes(std::vector<uint8_t>(rpc, rpc + std::strlen(rpc)));
    }
    // ---- PE32+ with a real import directory ----
    // One ".rdata" section (RVA 0x1000 == file off 0x200) carrying an
    // IMAGE_IMPORT_DESCRIPTOR for KERNEL32.dll!ExitProcess plus the
    // ILT/IAT thunk arrays and IMAGE_IMPORT_BY_NAME — exercises
    // pe.cpp parseImports/walkImportThunks and JumpSlot reloc emission
    // through BinaryImage::load. Data directory 1 (import) -> RVA 0x1000.
    {
        std::vector<uint8_t> p(0x600, 0);
        p[0] = 'M'; p[1] = 'Z';
        auto p16 = [&](size_t o, uint16_t v) {
            p[o] = v & 0xFF; p[o + 1] = (v >> 8) & 0xFF;
        };
        auto p32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) p[o + i] = (v >> (8 * i)) & 0xFF;
        };
        auto p64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; i++) p[o + i] = (v >> (8 * i)) & 0xFF;
        };
        p32(0x3C, 0x80);                    // e_lfanew
        const size_t pe = 0x80;
        p[pe] = 'P'; p[pe + 1] = 'E'; p[pe + 2] = 0; p[pe + 3] = 0;
        p16(pe + 4, 0x8664);                // Machine AMD64
        p16(pe + 6, 1);                     // NumberOfSections
        p16(pe + 20, 0xF0);                 // SizeOfOptionalHeader
        p16(pe + 22, 0x22);                 // Characteristics
        const size_t opt = pe + 24;         // 0x98
        p16(opt + 0, 0x20B);                // PE32+ magic
        p32(opt + 16, 0x1000);              // AddressOfEntryPoint
        p64(opt + 24, 0x400000);            // ImageBase
        p32(opt + 32, 0x1000);              // SectionAlignment
        p32(opt + 36, 0x200);               // FileAlignment
        p32(opt + 60, 0x200);               // SizeOfHeaders
        p32(opt + 108, 16);                 // NumberOfRvaAndSizes
        // Data directory[1] (import) at opt+112+8 = 0x110.
        p32(opt + 112 + 8 + 0, 0x1000);     // RVA
        p32(opt + 112 + 8 + 4, 40);         // size: 2 descriptors
        // Section header at opt+0xF0 = 0x188 (40 bytes).
        const size_t sh = opt + 0xF0;
        const char* sname = ".rdata";
        for (int i = 0; i < 6; i++) p[sh + i] = sname[i];
        p32(sh + 8, 0x200);                 // VirtualSize
        p32(sh + 12, 0x1000);               // VirtualAddress (RVA)
        p32(sh + 16, 0x200);                // SizeOfRawData
        p32(sh + 20, 0x200);                // PointerToRawData
        p32(sh + 36, 0x40000040);           // MEM_READ|MEM_WRITE|INIT_DATA
        // Raw section data at file off 0x200 == RVA 0x1000.
        const size_t raw = 0x200;
        auto rva2off = [&](uint32_t rva) { return raw + (rva - 0x1000); };
        // IMAGE_IMPORT_DESCRIPTOR @RVA 0x1000 (20 bytes), then a
        // 20-byte all-zero terminator descriptor.
        p32(rva2off(0x1000) + 0, 0x1060);   // OriginalFirstThunk (ILT)
        p32(rva2off(0x1000) + 12, 0x1040);  // Name (DLL)
        p32(rva2off(0x1000) + 16, 0x1070);  // FirstThunk (IAT)
        // IMAGE_IMPORT_BY_NAME @RVA 0x1030: u16 hint + "ExitProcess".
        p[rva2off(0x1030) + 0] = 0; p[rva2off(0x1030) + 1] = 0;
        const char* fn = "ExitProcess";
        for (size_t i = 0; i <= std::strlen(fn); i++)
            p[rva2off(0x1030) + 2 + i] = fn[i];
        // "KERNEL32.dll" @RVA 0x1040.
        const char* dll = "KERNEL32.dll";
        for (size_t i = 0; i <= std::strlen(dll); i++)
            p[rva2off(0x1040) + i] = dll[i];
        // ILT @RVA 0x1060 and IAT @RVA 0x1070: one u64 thunk -> 0x1030
        // each, then a zero terminator.
        p64(rva2off(0x1060), 0x1030);
        p64(rva2off(0x1070), 0x1030);
        addBytes(p);
    }
    // ---- Mach-O 64 (arm64) with real load commands ----
    // MH_MAGIC_64 header + LC_SEGMENT_64(__TEXT,__text) + LC_SYMTAB +
    // LC_LOAD_DYLIB — exercises macho.cpp's load-command walk, nlist_64
    // symbol parse, and dylib import naming.
    {
        std::vector<uint8_t> m(0x400, 0);
        auto m32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) m[o + i] = (v >> (8 * i)) & 0xFF;
        };
        auto m64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; i++) m[o + i] = (v >> (8 * i)) & 0xFF;
        };
        // mach_header_64 (32 bytes), little-endian.
        m[0] = 0xCF; m[1] = 0xFA; m[2] = 0xED; m[3] = 0xFE;
        m32(4, 0x0100000C);               // CPU_TYPE_ARM64
        m32(8, 0);                        // cpusubtype
        m32(12, 2);                       // MH_EXECUTE
        m32(16, 3);                       // ncmds
        m32(20, 152 + 24 + 56);           // sizeofcmds
        m32(24, 0);                       // flags
        m32(28, 0);                       // reserved
        size_t o = 32;
        // LC_SEGMENT_64 (cmdsize 72 + 80*1 section).
        m32(o + 0, 0x19);                 // LC_SEGMENT_64
        m32(o + 4, 152);
        const char* seg = "__TEXT";
        for (int i = 0; i < 6; i++) m[o + 8 + i] = seg[i];
        m64(o + 24, 0);                   // vmaddr
        m64(o + 32, 0x1000);              // vmsize
        m64(o + 40, 0);                   // fileoff
        m64(o + 48, 0x400);               // filesize
        m32(o + 56, 7);                   // maxprot
        m32(o + 60, 5);                   // initprot
        m32(o + 64, 1);                   // nsects
        m32(o + 68, 0);                   // flags
        // section_64 @ o+72.
        const char* sn = "__text";
        for (int i = 0; i < 6; i++) m[o + 72 + i] = sn[i];
        const char* sg = "__TEXT";
        for (int i = 0; i < 6; i++) m[o + 80 + i] = sg[i];
        m64(o + 96, 0);                   // addr
        m64(o + 104, 0x100);              // size
        m32(o + 112, 0x200);              // offset
        m32(o + 116, 4);                  // align
        m32(o + 120, 0);                  // reloff
        m32(o + 124, 0);                  // nreloc
        m32(o + 128, 0);                  // flags
        m32(o + 132, 0);                  // reserved1
        m32(o + 136, 0);                  // reserved2
        m32(o + 140, 0);                  // reserved3
        o += 152;
        // LC_SYMTAB: one nlist_64 "_main" at file off 0x300.
        m32(o + 0, 0x2);                  // LC_SYMTAB
        m32(o + 4, 24);
        m32(o + 8, 0x300);                // symoff
        m32(o + 12, 1);                   // nsyms
        m32(o + 16, 0x320);               // stroff
        m32(o + 20, 16);                  // strsize
        o += 24;
        // LC_LOAD_DYLIB: "/usr/lib/libSystem.B.dylib".
        m32(o + 0, 0xC);                  // LC_LOAD_DYLIB
        m32(o + 4, 56);
        m32(o + 8, 24);                   // name offset
        const char* lib = "/usr/lib/libSystem.B.dylib";
        for (size_t i = 0; i <= std::strlen(lib); i++)
            m[o + 24 + i] = lib[i];
        o += 56;
        // nlist_64 @0x300: strx=1 ("_main"), type=N_SECT|N_EXT, sect=1,
        // value=0.
        m32(0x300, 1);                    // n_strx
        m[0x304] = 0x0F;                  // N_SECT|N_EXT|N_PEXT
        m[0x305] = 1;                     // n_sect
        m[0x306] = 0; m[0x307] = 0;       // n_desc
        m64(0x308, 0);                    // n_value
        // string table @0x320: "\0_main\0..."
        const char* st = "\0_main\0";
        for (size_t i = 0; i < std::strlen(st) + 1; i++)
            m[0x320 + i] = st[i];
        addBytes(m);
    }
    // ---- DWARF4 seed: one buffer that is simultaneously a valid
    // .debug_info unit, .debug_abbrev table, and .debug_line program —
    // parseDwarfSections is fed the same span for all sections, so the
    // seed uses SHARED offsets: unit header's abbrev_offset and the CU
    // DIE's DW_AT_stmt_list index into the same buffer. Mutations that
    // preserve the three sub-structures reach deep into the DIE walk
    // and line-program interpreter.
    {
        std::vector<uint8_t> d(0x100, 0);
        auto u8 = [&](size_t o, uint8_t v) { d[o] = v; };
        auto u16 = [&](size_t o, uint16_t v) {
            d[o] = v & 0xFF; d[o + 1] = (v >> 8) & 0xFF;
        };
        auto u32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; i++) d[o + i] = (v >> (8 * i)) & 0xFF;
        };
        auto u64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; i++) d[o + i] = (v >> (8 * i)) & 0xFF;
        };
        size_t o = 0;
        // .debug_info @0: unit_length covers version..end of unit.
        // Header: version=4, abbrev_offset=0x48, addr_size=8.
        u32(o + 0, 0);                      // unit_length (patched below)
        u16(o + 4, 4);                     // DWARF version
        u32(o + 6, 0x48);                  // abbrev_offset -> 0x48
        u8(o + 10, 8);                     // addr_size
        o += 11;
        // CU DIE (abbrev code 1, HAS children): attrs in abbrev order —
        //   DW_AT_name      FORM_string      "main.c"
        //   DW_AT_stmt_list FORM_sec_offset  0x88
        //   DW_AT_low_pc    FORM_addr        0x1000
        //   DW_AT_high_pc   FORM_addr        0x1010
        u8(o++, 0x01);                     // abbrev code (uleb)
        const char* nm = "main.c";
        for (size_t i = 0; i <= std::strlen(nm); i++) d[o++] = nm[i];
        u32(o, 0x88); o += 4;               // stmt_list -> line @0x88
        u64(o, 0x1000); o += 8;             // low_pc
        u64(o, 0x1010); o += 8;             // high_pc
        // Child DIE (abbrev code 2 = DW_TAG_subprogram, no children):
        //   DW_AT_name      FORM_string  "main"
        //   DW_AT_low_pc    FORM_addr    0x1000
        //   DW_AT_high_pc   FORM_addr    0x1010
        //   DW_AT_decl_file FORM_data1   1
        //   DW_AT_decl_line FORM_data1   7
        u8(o++, 0x02);                     // abbrev code
        const char* fnm = "main";
        for (size_t i = 0; i <= std::strlen(fnm); i++) d[o++] = fnm[i];
        u64(o, 0x1000); o += 8;
        u64(o, 0x1010); o += 8;
        u8(o++, 1);                        // decl_file -> "main.c"
        u8(o++, 7);                        // decl_line
        u8(o++, 0x00);                     // end of CU children list
        u8(o++, 0x00);                     // top-level terminator
        // unit_length = bytes after the length field = o - 4.
        u32(0, static_cast<uint32_t>(o - 4));
        // .debug_abbrev @0x48: code 1 = DW_TAG_compile_unit WITH children,
        // code 2 = DW_TAG_subprogram, then code 0.
        o = 0x48;
        u8(o++, 0x01);                      // abbrev code 1
        u8(o++, 0x11);                      // DW_TAG_compile_unit
        u8(o++, 0x01);                      // children: yes
        u8(o++, 0x03); u8(o++, 0x08);       // DW_AT_name / FORM_string
        u8(o++, 0x10); u8(o++, 0x17);       // DW_AT_stmt_list / FORM_sec_offset
        u8(o++, 0x11); u8(o++, 0x01);       // DW_AT_low_pc / FORM_addr
        u8(o++, 0x12); u8(o++, 0x01);       // DW_AT_high_pc / FORM_addr
        u8(o++, 0x00); u8(o++, 0x00);       // attr terminator
        u8(o++, 0x02);                      // abbrev code 2
        u8(o++, 0x2E);                      // DW_TAG_subprogram
        u8(o++, 0x00);                      // no children
        u8(o++, 0x03); u8(o++, 0x08);       // DW_AT_name / FORM_string
        u8(o++, 0x11); u8(o++, 0x01);       // DW_AT_low_pc / FORM_addr
        u8(o++, 0x12); u8(o++, 0x01);       // DW_AT_high_pc / FORM_addr
        u8(o++, 0x3A); u8(o++, 0x0B);       // DW_AT_decl_file / FORM_data1
        u8(o++, 0x3B); u8(o++, 0x0B);       // DW_AT_decl_line / FORM_data1
        u8(o++, 0x00); u8(o++, 0x00);       // attr terminator
        u8(o++, 0x00);                      // abbrev table terminator
        // .debug_line @0x88: DWARF4 line unit — header then a tiny
        // program (set_address 0x1000, copy, end_sequence).
        o = 0x88;
        const size_t lineStart = o;
        u32(o + 0, 0);                      // unit_length (patched below)
        u16(o + 4, 4);                      // version
        const size_t hdrLenOff = o + 6;
        o += 10;                            // skip unit_length+version+header_length
        // header proper (counts toward header_length):
        u8(o++, 1);                         // minimum_instruction_length
        u8(o++, 1);                         // maximum_operations_per_instruction
        u8(o++, 1);                         // default_is_stmt
        u8(o++, 0xFB);                      // line_base (-5)
        u8(o++, 14);                        // line_range
        u8(o++, 13);                        // opcode_base
        // standard_opcode_lengths[12]
        static const uint8_t sol[12] = {0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1};
        for (uint8_t b : sol) u8(o++, b);
        // include_directories: empty terminator only.
        u8(o++, 0);
        // file_names: "main.c", dir=0, time=0, size=0, then terminator.
        const char* lf = "main.c";
        for (size_t i = 0; i <= std::strlen(lf); i++) d[o++] = lf[i];
        u8(o++, 0); u8(o++, 0); u8(o++, 0); // dir idx, mtime, size (uleb)
        u8(o++, 0);                         // file table terminator
        // program: header_length counts bytes from after the
        // header_length field to the first program byte.
        const size_t progStart = o;
        const size_t hdrLen = progStart - (lineStart + 10);
        u32(hdrLenOff, static_cast<uint32_t>(hdrLen));
        // DW_LNE_set_address 0x1000 (extended opcode, 8-byte addr).
        u8(o++, 0x00); u8(o++, 0x09); u8(o++, 0x02);
        u64(o, 0x1000); o += 8;
        u8(o++, 0x01);                      // DW_LNS_copy -> row @0x1000
        u8(o++, 0x00); u8(o++, 0x01); u8(o++, 0x01);  // end_sequence
        u32(lineStart, static_cast<uint32_t>(o - lineStart - 4));
        addBytes(d);
    }
    // ---- GNU ar archive seeds (real member tables) ----
    // Member header: name[16] mtime[12] uid[6] gid[6] mode[8] size[10]
    // fmag="`\n"; data padded to even. Covers "//" long-name table,
    // "/<off>" name references, and plain members so ArchiveFile::parse
    // succeeds and memberBytes()/memberPath() get exercised.
    auto arHeader = [](const std::string& name, uint64_t size) {
        std::string h(60, ' ');
        auto put = [&](size_t off, size_t len, const std::string& v) {
            for (size_t i = 0; i < v.size() && i < len; i++)
                h[off + i] = v[i];
        };
        put(0, 16, name);
        put(16, 12, "0");
        put(28, 6, "0");
        put(34, 6, "0");
        put(40, 8, "100644");
        std::string sz = std::to_string(size);
        put(48, 10, sz);
        h[58] = '`'; h[59] = '\n';
        return h;
    };
    {
        // SysV archive: "//" string table ("longname.o/\n") + member "/0"
        // referencing it + plain member "plain.o/" with 16 payload bytes.
        std::vector<uint8_t> a = {'!', '<', 'a', 'r', 'c', 'h', '\n'};
        const std::string names = "longname.o/\n";
        const std::string p0 = "ABCDEFGH";                 // 8 bytes
        const std::string p1(16, 'x');                     // 16 bytes
        auto emit = [&](const std::string& hdr,
                        const std::string& data) {
            a.insert(a.end(), hdr.begin(), hdr.end());
            a.insert(a.end(), data.begin(), data.end());
            if (data.size() & 1) a.push_back('\n');  // even pad
        };
        emit(arHeader("//", names.size()), names);
        emit(arHeader("/0", p0.size()), p0);
        emit(arHeader("plain.o/", p1.size()), p1);
        addBytes(a);
    }
    {
        // Thin archive: member headers only; payload lives in a file the
        // member name resolves to (memberBytes/memberPath error paths).
        std::vector<uint8_t> a = {'!', '<', 't', 'h', 'i', 'n', '\n'};
        const std::string nm = "thinmember.o";
        const std::string th = arHeader(nm, 4);
        a.insert(a.end(), th.begin(), th.end());
        addBytes(a);
    }
    // ---- .sig signature corpus seeds (text "DCSG 1" + binary "DCSG") ----
    {
        const char* sig =
            "DCSG 1\n"
            "# comment line\n"
            "sig rv64 7 main add|r64,r64 i5|0x10 mv|r64,r64 ret|\n"
            "sig x64 3 other push|r64 pop|r64 call|t nop|\n"
            "sig arm64 0 leafcb stp|m64,m64,m64 ldr|x,i ret|\n";
        addBytes(std::vector<uint8_t>(sig, sig + std::strlen(sig)));
    }
    {
        // Binary corpus: "DCSG" + u32 version + u32 count + records
        // (arch u8, features u32, nameLen u16, name, ntok u32,
        //  ntok x (u16 len + bytes)). Two records: RV64 + X64.
        std::vector<uint8_t> s = {'D', 'C', 'S', 'G'};
        auto u32 = [&](uint32_t v) {
            for (int i = 0; i < 4; i++) s.push_back(uint8_t(v >> (8 * i)));
        };
        auto u16 = [&](uint16_t v) {
            s.push_back(v & 0xFF); s.push_back((v >> 8) & 0xFF);
        };
        u32(1);   // version
        u32(2);   // count
        auto rec = [&](uint8_t arch, const char* name,
                       std::initializer_list<const char*> toks) {
            s.push_back(arch);
            u32(3);                    // features
            u16(static_cast<uint16_t>(std::strlen(name)));
            s.insert(s.end(), name, name + std::strlen(name));
            u32(static_cast<uint32_t>(toks.size()));
            for (const char* t : toks) {
                u16(static_cast<uint16_t>(std::strlen(t)));
                s.insert(s.end(), t, t + std::strlen(t));
            }
        };
        rec(1 /*RV64*/, "main", {"add|r64,r64", "i5|0x10", "mv|r64,r64",
                                 "ret|"});
        rec(3 /*X64*/, "other", {"push|r64", "pop|r64", "call|t", "nop|"});
        addBytes(s);
    }
    // ---- instruction-stream seeds: x86-64 EVEX masked stores/scatters
    // (encodings lifted verbatim from tests/x64_backend_tests.cpp) and
    // an A64 word stream. Feeds the decode -> formatDecoded ->
    // liftDecoded sweep AND the Arm64Emu/X64Emu stepping targets,
    // including Stmt::Store::mask (EVEX scatter) consumers end-to-end.
    // Control-flow terminators (ret / svc / brk) sit at the END of each
    // stream so stepping reaches the whole sequence first.
    {
        std::vector<uint8_t> c = {
            // x64: nop; mov rax,rbx; push rbp (keeps rax = primed data
            // ptr — a mov rax,[rax] here would load 0 and send every
            // following masked store to unmapped addr 0)
            0x90, 0x48, 0x89, 0xD8, 0x55,
            // vmovdqa64 [rax]{k1}, zmm0 — masked store
            0x62, 0xF1, 0xFD, 0x49, 0x7F, 0x00,
            // vmovdqu8 [rax]{k1}, zmm0 — masked store, 64B lanes
            0x62, 0xF1, 0x7F, 0x49, 0x7F, 0x00,
            // vpscatterdd zmm0{k1}, [rax+zmm2*4] — 16 masked lane stores
            0x62, 0xF2, 0x7D, 0x49, 0xA0, 0x04, 0x90,
            // vpscatterdd ymm0{k1}, [rax+ymm2*4] — 8 lanes
            0x62, 0xF2, 0x7D, 0x29, 0xA0, 0x04, 0x90,
            // vpscatterdd xmm0{k1}, [rax+xmm2*4] — 4 lanes
            0x62, 0xF2, 0x7D, 0x09, 0xA0, 0x04, 0x90,
            // vpscatterdq zmm0{k1}, [rax+zmm2*4] — qword data
            0x62, 0xF2, 0xFD, 0x49, 0xA0, 0x04, 0x90,
            // vpscatterqd zmm0{k1}, [rax+zmm2*8] — qword index
            0x62, 0xF2, 0x7D, 0x49, 0xA1, 0x04, 0x90,
            // vpscatterqq zmm0{k1}, [rax+zmm2*8]
            0x62, 0xF2, 0xFD, 0x49, 0xA1, 0x04, 0x90,
            // FP scatters: vscatterdps/dpd/qps/qpd
            0x62, 0xF2, 0x7D, 0x49, 0xA2, 0x04, 0x90,
            0x62, 0xF2, 0xFD, 0x49, 0xA2, 0x04, 0x90,
            0x62, 0xF2, 0x7D, 0x49, 0xA3, 0x04, 0x90,
            0x62, 0xF2, 0xFD, 0x49, 0xA3, 0x04, 0x90,
            // ret LAST: stepping runs the whole stream before halting.
            0xC3,
        };
        addBytes(c);
        // A64 stream: nop, movz x0,#1, add x0,x1,#8, str x0,[x1],
        // ldr x0,[x1], ret, then b +0 / svc / brk for the decode sweep.
        addBytes({0x1F, 0x20, 0x03, 0xD5, 0x20, 0x00, 0x80, 0xD2,
                  0x20, 0x00, 0x20, 0x91, 0x20, 0x00, 0x00, 0xF9,
                  0x20, 0x00, 0x40, 0xF9, 0xC0, 0x03, 0x5F, 0xD6,
                  0x00, 0x00, 0x00, 0x14, 0x01, 0x00, 0x00, 0xD4,
                  0x00, 0x00, 0x20, 0xD4});
        // RV64/RV32 base-ISA stream (LE words): nop; addi x1,x0,1;
        // add x2,x1,x3; addi x3,x2,4; beq x1,x0,+8 (not taken, x1=1);
        // bne x0,x0,+8 (never taken); lw x4,0(x1); sd x4,0(x1);
        // lui x5,0x40; ret LAST. Feeds the decompile-smoke target a
        // stream that survives decode into a real CFG + ret terminator.
        addBytes({0x13, 0x00, 0x00, 0x00, 0x93, 0x00, 0x10, 0x00,
                  0x33, 0x81, 0x30, 0x00, 0x93, 0x01, 0x41, 0x00,
                  0x63, 0x84, 0x00, 0x00, 0x63, 0x14, 0x00, 0x00,
                  0x03, 0xA2, 0x00, 0x00, 0x23, 0xB0, 0x40, 0x00,
                  0xB7, 0x02, 0x40, 0x00, 0x67, 0x80, 0x00, 0x00});
    }
    return seeds;
}

// ------------------------------------------------------------ mutation ----

constexpr uint64_t kInteresting64[] = {
    0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF,
    0x10000, 0x7FFFFFFF, 0x80000000ull, 0xFFFFFFFFull,
    0x100000000ull, 0x7FFFFFFFFFFFFFFFull, 0x8000000000000000ull,
    0xFFFFFFFFFFFFFFFFull,
};

void putLE(std::vector<uint8_t>& b, size_t off, uint64_t v, int width) {
    for (int i = 0; i < width && off + i < b.size(); i++)
        b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
void putBE(std::vector<uint8_t>& b, size_t off, uint64_t v, int width) {
    for (int i = 0; i < width && off + i < b.size(); i++)
        b[off + i] = static_cast<uint8_t>(v >> (8 * (width - 1 - i)));
}

const char* kMagics[] = {
    "\x7F" "ELF", "MZ", "PE\0\0", "!<arch>\n", "!<thin>\n",
    "\xCE\xFA\xED\xFE", "\xFE\xED\xFA\xCE",
    "\xCF\xFA\xED\xFE", "\xFE\xED\xFA\xCF",
    "\xCA\xFE\xBA\xBE", "\xBE\xBA\xFE\xCA",
    "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS",
    "SQLite format 3\0",
    "DCRTRACE", "RTYP", "DCPJ", "DCSG",
};
// Lengths must parallel kMagics exactly (17 entries). A previous
// revision carried a stray extra 4 here, shifting every length after
// index 10 — "DCRTRACE" was read with len 16 and "SQLite format 3\0"
// with len 28, overflowing the string literals in memcpy (ASan:
// global-buffer-overflow in mutate()).
constexpr size_t kMagicLens[] = {4, 2, 4, 8, 8, 4, 4, 4, 4, 4, 4, 28, 16,
                                 8, 4, 4, 4};
static_assert(
    sizeof(kMagics) / sizeof(kMagics[0]) ==
        sizeof(kMagicLens) / sizeof(kMagicLens[0]),
    "kMagics/kMagicLens length mismatch");

// Go pclntab magics as raw LE bytes.
const uint8_t kGoMagics[][4] = {
    {0xFB, 0xFF, 0xFF, 0xFF}, {0xFA, 0xFF, 0xFF, 0xFF},
    {0xF0, 0xFF, 0xFF, 0xFF}, {0xF1, 0xFF, 0xFF, 0xFF},
    {0xFB, 0xFF, 0xFF, 0xFF},  // BE variant space covered by byte writes
};

// Text-format tokens spliced into mutants: JSON keys/braces for the
// .reops lines + C-header tokens for parseCHeader.
const char* kTextTokens[] = {
    "{\"v\":1,\"opId\":\"x\",\"author\":\"y\",\"kind\":\"",
    "\"kind\":\"renameFunction\"", "\"kind\":\"patchBytes\"",
    "\"bytes\":\"", "\",\"addr\":\"0x", "0xFFFFFFFFFFFFFFFF",
    "\\uD800", "e+999999", "NaN", "null", "true",
    "struct ", "typedef ", "union ", "enum ", "#include <",
    "unsigned long long", "...", ";", "{", "}", "[", "]",
    "DCSG 1\n", "sig rv64 ", "sig x64 ", "sig arm64 ",
    "add|r64,r64", "ret|", "call|t",
};

// Instruction-stream blobs spliced into mutants (mutator op 28): real
// x86-64 EVEX masked-store/scatter encodings (from
// tests/x64_backend_tests.cpp) plus a handful of A64 words, so the
// decode -> lift -> Arm64Emu/X64Emu-step path sees genuine encodings
// instead of relying on random bytes to synthesize EVEX prefixes.
const uint8_t kInsnBlob[] = {
    // x64: nop; mov rax,rbx; push rbp; ret LAST so stepping reaches
    // the EVEX tail (see the seeds for the same stream).
    0x90, 0x48, 0x89, 0xD8, 0x55,
    // vmovdqa64 [rax]{k1}, zmm0 / vmovdqu8 [rax]{k1}, zmm0 (masked)
    0x62, 0xF1, 0xFD, 0x49, 0x7F, 0x00,
    0x62, 0xF1, 0x7F, 0x49, 0x7F, 0x00,
    // vpscatterdd zmm/ymm/xmm {k1}, [rax+{z,y,x}mm2*4] — masked Stores
    0x62, 0xF2, 0x7D, 0x49, 0xA0, 0x04, 0x90,
    0x62, 0xF2, 0x7D, 0x29, 0xA0, 0x04, 0x90,
    0x62, 0xF2, 0x7D, 0x09, 0xA0, 0x04, 0x90,
    0x62, 0xF2, 0xFD, 0x49, 0xA0, 0x04, 0x90,  // dq
    0x62, 0xF2, 0x7D, 0x49, 0xA1, 0x04, 0x90,  // qd
    0x62, 0xF2, 0xFD, 0x49, 0xA1, 0x04, 0x90,  // qq
    // FP scatters dps/dpd/qps/qpd
    0x62, 0xF2, 0x7D, 0x49, 0xA2, 0x04, 0x90,
    0x62, 0xF2, 0xFD, 0x49, 0xA2, 0x04, 0x90,
    0x62, 0xF2, 0x7D, 0x49, 0xA3, 0x04, 0x90,
    0x62, 0xF2, 0xFD, 0x49, 0xA3, 0x04, 0x90,
    0xC3,  // ret: end the x64 stream cleanly for stepping
    // A64: nop, movz x0,#1, add x0,x1,#8, str x0,[x1], ldr x0,[x1],
    // ret, b +0, svc #0, brk #0
    0x1F, 0x20, 0x03, 0xD5, 0x20, 0x00, 0x80, 0xD2,
    0x20, 0x00, 0x20, 0x91, 0x20, 0x00, 0x00, 0xF9,
    0x20, 0x00, 0x40, 0xF9, 0xC0, 0x03, 0x5F, 0xD6,
    0x00, 0x00, 0x00, 0x14, 0x01, 0x00, 0x00, 0xD4,
    0x00, 0x00, 0x20, 0xD4,
};

// RV32/RV64 base-ISA instruction stream (same 10 words as the synthetic
// seed above), spliced into mutants by mutator ops 30/31 so the
// decompile-smoke target sees real RISC-V encodings — including the
// beq/bne CFG edges and the ret terminator — instead of relying on
// random bytes to synthesize valid compressed/base encodings.
const uint8_t kInsnBlobRv[] = {
    0x13, 0x00, 0x00, 0x00,  // nop
    0x93, 0x00, 0x10, 0x00,  // addi x1,x0,1
    0x33, 0x81, 0x30, 0x00,  // add x2,x1,x3
    0x93, 0x01, 0x41, 0x00,  // addi x3,x2,4
    0x63, 0x84, 0x00, 0x00,  // beq x1,x0,+8 (not taken: x1=1)
    0x63, 0x14, 0x00, 0x00,  // bne x0,x0,+8 (never taken)
    0x03, 0xA2, 0x00, 0x00,  // lw x4,0(x1)
    0x23, 0xB0, 0x40, 0x00,  // sd x4,0(x1)
    0xB7, 0x02, 0x40, 0x00,  // lui x5,0x40
    0x67, 0x80, 0x00, 0x00,  // ret
};

// TLV-ish block: u32 section id + u64 length + small payload, for the
// sectioned formats (.retrace/.reproj/.retypes all use count/len fields).
const uint32_t kSecIds[] = {0, 1, 2, 3, 4, 5, 8, 9, 0xFFFFFFFFu};
const uint64_t kSecLens[] = {0, 1, 4, 8, 12, 16, 64, 256,
                             0x1000, 0xFFFFFFFFFFFFFFFFull};

std::vector<uint8_t> mutate(const std::vector<uint8_t>& seed, Rng& rng,
                            size_t maxLen) {
    std::vector<uint8_t> b = seed;
    const int ops = 1 + static_cast<int>(rng.below(7));
    for (int i = 0; i < ops; i++) {
        const int op = static_cast<int>(rng.below(32));
        switch (op) {
        case 0: {  // set random byte
            if (b.empty()) break;
            b[rng.below(b.size())] = static_cast<uint8_t>(rng.u32());
            break;
        }
        case 1: {  // xor random byte
            if (b.empty()) break;
            b[rng.below(b.size())] ^= static_cast<uint8_t>(1u << rng.below(8));
            break;
        }
        case 2: {  // flip random bit
            if (b.empty()) break;
            b[rng.below(b.size())] ^= static_cast<uint8_t>(1u << rng.below(8));
            break;
        }
        case 3: {  // write interesting integer, random width/endian
            if (b.size() < 2) break;
            const int w = 1 << rng.below(3);  // 1,2,4
            const uint64_t v = kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
            const size_t off = rng.below(b.size() - w + 1);
            if (rng.chance(0.5)) putLE(b, off, v, w);
            else putBE(b, off, v, w);
            break;
        }
        case 4: {  // write a container magic at offset 0 or random spot
            const int m = static_cast<int>(rng.below(
                sizeof(kMagics) / sizeof(kMagics[0])));
            const size_t mlen = kMagicLens[m];
            const size_t off = rng.chance(0.7) ? 0
                                               : rng.below(b.size() + 1);
            if (off + mlen > b.size()) {
                if (off > maxLen) break;
                b.resize(off, 0);
                if (b.size() > maxLen) { b.resize(maxLen); break; }
            }
            if (off + mlen > b.size()) b.resize(off + mlen, 0);
            std::memcpy(b.data() + off, kMagics[m], mlen);
            break;
        }
        case 5: {  // write Go pclntab magic
            const auto& gm = kGoMagics[rng.below(5)];
            const size_t off = rng.chance(0.7) ? 0 : rng.below(b.size() + 1);
            if (off + 4 > b.size()) {
                if (off > maxLen) break;
                b.resize(off, 0);
                if (b.size() > maxLen) { b.resize(maxLen); break; }
            }
            if (off + 4 > b.size()) b.resize(off + 4, 0);
            std::memcpy(b.data() + off, gm, 4);
            break;
        }
        case 6: {  // delete a chunk
            if (b.size() < 4) break;
            const size_t off = rng.below(b.size());
            const size_t len = 1 + rng.below(std::min<size_t>(b.size() - off, 512));
            b.erase(b.begin() + static_cast<long>(off),
                    b.begin() + static_cast<long>(off + len));
            break;
        }
        case 7: {  // duplicate a chunk
            if (b.empty()) break;
            const size_t off = rng.below(b.size());
            const size_t len = 1 + rng.below(std::min<size_t>(b.size() - off, 256));
            std::vector<uint8_t> chunk(b.begin() + static_cast<long>(off),
                                       b.begin() + static_cast<long>(off + len));
            const size_t dst = rng.below(b.size() + 1);
            b.insert(b.begin() + static_cast<long>(dst), chunk.begin(), chunk.end());
            break;
        }
        case 8: {  // insert random bytes
            const size_t off = rng.below(b.size() + 1);
            const size_t len = 1 + rng.below(64);
            std::vector<uint8_t> ins(len);
            for (auto& c : ins) c = static_cast<uint8_t>(rng.u32());
            b.insert(b.begin() + static_cast<long>(off), ins.begin(), ins.end());
            break;
        }
        case 9: {  // truncate
            if (b.size() > 4) b.resize(rng.below(b.size()));
            break;
        }
        case 10: {  // extend with fill byte
            if (b.size() >= maxLen) break;
            const size_t target = b.size() + rng.below(
                std::min<size_t>(maxLen - b.size(), 1024) + 1);
            const uint8_t fill = static_cast<uint8_t>(rng.u32());
            b.resize(target, fill);
            break;
        }
        case 11: {  // memset a run of 0x00 or 0xFF
            if (b.empty()) break;
            const size_t off = rng.below(b.size());
            const size_t len = 1 + rng.below(std::min<size_t>(b.size() - off, 256));
            const uint8_t fill = rng.chance(0.5) ? 0x00 : 0xFF;
            std::memset(b.data() + off, fill, len);
            break;
        }
        case 12: {  // swap two positions
            if (b.size() < 2) break;
            const size_t a = rng.below(b.size()), c = rng.below(b.size());
            std::swap(b[a], b[c]);
            break;
        }
        case 13: {  // arithmetic on a byte (add/sub small)
            if (b.empty()) break;
            auto& c = b[rng.below(b.size())];
            c = static_cast<uint8_t>(c + static_cast<int8_t>(rng.u32()));
            break;
        }
        case 14: {  // multi-byte field delta (u16/u32/u64 LE or BE)
            const int w = 2 << static_cast<int>(rng.below(3));  // 2,4,8
            if (b.size() < static_cast<size_t>(w)) break;
            const size_t off = rng.below(b.size() - w + 1);
            const bool le = rng.chance(0.5);
            uint64_t v = 0;
            if (le) {
                for (int k = 0; k < w; k++) v |= uint64_t(b[off + k]) << (8 * k);
            } else {
                for (int k = 0; k < w; k++) v = (v << 8) | b[off + k];
            }
            const int64_t d = static_cast<int64_t>(rng.below(1023)) - 511;
            v = static_cast<uint64_t>(static_cast<int64_t>(v) + d);
            for (int k = 0; k < w; k++) {
                const int shift = le ? 8 * k : 8 * (w - 1 - k);
                b[off + k] = static_cast<uint8_t>(v >> shift);
            }
            break;
        }
        case 15: {  // splice a text token (JSON/C-header keywords)
            const char* tok = kTextTokens[rng.below(
                sizeof(kTextTokens) / sizeof(kTextTokens[0]))];
            const size_t tlen = std::strlen(tok);
            const size_t off = rng.below(b.size() + 1);
            if (off + tlen > maxLen) break;
            b.insert(b.begin() + static_cast<long>(off), tok, tok + tlen);
            break;
        }
        case 16: {  // poke a TLV section header in a .retrace mutant
            // Layout: 8B magic + u32 ver + u32 headerLen + 48B header,
            // first section header (u32 id + u64 len) at offset 64.
            if (b.size() < 76 ||
                std::memcmp(b.data(), "DCRTRACE", 8) != 0)
                break;
            putLE(b, 64, kSecIds[rng.below(
                sizeof(kSecIds) / sizeof(kSecIds[0]))], 4);
            putLE(b, 68, kSecLens[rng.below(
                sizeof(kSecLens) / sizeof(kSecLens[0]))], 8);
            break;
        }
        case 17: {  // insert a TLV-ish block (u32 id + u64 len + payload)
            if (b.size() >= maxLen) break;
            const size_t off = rng.below(b.size() + 1);
            const uint64_t len = kSecLens[rng.below(6)];  // small lens only
            const uint32_t id = kSecIds[rng.below(
                sizeof(kSecIds) / sizeof(kSecIds[0]))];
            if (off + 12 + len > maxLen) break;
            std::vector<uint8_t> blk(12 + static_cast<size_t>(len));
            for (int k = 0; k < 4; k++) blk[k] = uint8_t(id >> (8 * k));
            for (int k = 0; k < 8; k++)
                blk[4 + k] = uint8_t(len >> (8 * k));
            for (size_t k = 12; k < blk.size(); k++)
                blk[k] = static_cast<uint8_t>(rng.u32());
            b.insert(b.begin() + static_cast<long>(off), blk.begin(), blk.end());
            break;
        }
        case 18: {  // ELF-aware poke: header offset/count fields
            if (b.size() < 52 || b[0] != 0x7F || b[1] != 'E' ||
                b[2] != 'L' || b[3] != 'F') break;
            const bool is64 = b[4] == 2;
            const bool be = b.size() > 5 && b[5] == 2;
            // Fields: e_phoff, e_shoff (addr-width) then the five u16
            // table descriptors (phentsize, phnum, shentsize, shnum,
            // shstrndx). 32/64-bit layouts differ.
            static const size_t kOff64[7] = {32, 40, 54, 56, 58, 60, 62};
            static const size_t kOff32[7] = {28, 32, 42, 44, 46, 48, 50};
            const int fi = static_cast<int>(rng.below(7));
            const size_t off = is64 ? kOff64[fi] : kOff32[fi];
            const int w = fi < 2 ? (is64 ? 8 : 4) : 2;
            if (off + static_cast<size_t>(w) > b.size()) break;
            const uint64_t v = kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
            if (be) putBE(b, off, v, w);
            else putLE(b, off, v, w);
            break;
        }
        case 19: {  // PE-aware poke: COFF/optional-header fields
            if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z') break;
            uint32_t lf = 0;
            for (int i = 0; i < 4; i++)
                lf |= uint32_t(b[0x3C + i]) << (8 * i);
            if (lf > b.size() || lf + 24 > b.size() ||
                b[lf] != 'P' || b[lf + 1] != 'E') break;
            const size_t opt = lf + 24;
            const int what = static_cast<int>(rng.below(10));
            auto w16 = [&](size_t o, uint16_t v) {
                if (o + 2 <= b.size()) {
                    b[o] = v & 0xFF; b[o + 1] = (v >> 8) & 0xFF;
                }
            };
            auto w32 = [&](size_t o, uint32_t v) {
                for (int i = 0; i < 4 && o + i < b.size(); i++)
                    b[o + i] = static_cast<uint8_t>(v >> (8 * i));
            };
            const uint32_t v = static_cast<uint32_t>(kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))]);
            switch (what) {
            case 0: w16(lf + 4, static_cast<uint16_t>(v)); break;   // Machine
            case 1: w16(lf + 6, static_cast<uint16_t>(v)); break;   // NumSections
            case 2: w16(lf + 20, static_cast<uint16_t>(v)); break;  // SizeOptHdr
            case 3: w16(lf + 22, static_cast<uint16_t>(v)); break;  // Charact.
            case 4: w16(opt + 0, static_cast<uint16_t>(v)); break;  // opt magic
            case 5: w32(opt + 16, v); break;                        // entry RVA
            case 6: w32(opt + 60, v); break;                        // SizeOfHeaders
            case 7: {  // NumberOfRvaAndSizes (PE32 +96 / PE32+ +108)
                const bool is64 = opt + 0 < b.size() &&
                                  b[opt] == 0x0B && b[opt + 1] == 0x20;
                w32(opt + (is64 ? 108 : 92), v);
                break;
            }
            case 8:
            case 9: {  // a data-directory RVA or size entry
                const bool is64 = opt + 0 < b.size() &&
                                  b[opt] == 0x0B && b[opt + 1] == 0x20;
                const size_t db = opt + (is64 ? 112 : 96);
                const size_t e = db + rng.below(16) * 8 +
                                 (what == 9 ? 4 : 0);
                if (e + 4 <= b.size()) w32(e, v);
                break;
            }
            }
            break;
        }
        case 20: {  // Mach-O-aware poke: ncmds/sizeofcmds + first cmd
            if (b.size() < 40) break;
            // Thin magics only: 0xCE/0xCF lead byte = little-endian file,
            // 0xFE lead = big-endian (CIGAM); fat headers start CA/BE.
            const bool le = b[0] == 0xCE || b[0] == 0xCF;
            if (!le && b[0] != 0xFE) break;
            const bool is64 = b[0] == 0xCF ||
                              (b[0] == 0xFE && b[3] == 0xCF);
            // Fields: ncmds@16, sizeofcmds@20 (always u32), then the
            // first load command's cmd@hdrSize and cmdsize@+4.
            const size_t hdrSize = is64 ? 32 : 28;
            static const size_t kRel[4] = {16, 20, 0, 4};
            const int fi = static_cast<int>(rng.below(4));
            const size_t off = fi < 2 ? kRel[fi] : hdrSize + kRel[fi];
            if (off + 4 > b.size()) break;
            const uint64_t v = kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
            if (le) putLE(b, off, v, 4);
            else putBE(b, off, v, 4);
            break;
        }
        case 21: {  // ar-aware poke: member header fields
            // "!<arch>\n"/"!<thin>\n" + 60-byte member headers:
            // name[16] mtime[12] uid[6] gid[6] mode[8] size[10] "`\n".
            // Walk headers (bounded), then poke name/size/fmag of one.
            if (b.size() < 68 ||
                (std::memcmp(b.data(), "!<arch>\n", 8) != 0 &&
                 std::memcmp(b.data(), "!<thin>\n", 8) != 0))
                break;
            const bool thin = b[2] == 't';
            std::vector<size_t> hdrs;
            size_t pos = 8;
            for (int k = 0; k < 24 && pos + 60 <= b.size(); k++) {
                if (b[pos + 58] != '`' || b[pos + 59] != '\n') break;
                hdrs.push_back(pos);
                if (thin) { pos += 60; continue; }
                // size[10] is ASCII decimal; parse conservatively.
                uint64_t sz = 0;
                bool digits = false;
                for (int i = 0; i < 10; i++) {
                    const uint8_t c = b[pos + 48 + i];
                    if (c >= '0' && c <= '9') {
                        sz = sz * 10 + (c - '0');
                        digits = true;
                    } else if (c != ' ' && !(i == 0 && c == '\t')) {
                        break;  // junk -> stop the walk here
                    }
                }
                if (!digits) break;
                pos += 60 + sz + (sz & 1);
            }
            if (hdrs.empty()) break;
            const size_t h = hdrs[rng.below(hdrs.size())];
            const int what = static_cast<int>(rng.below(6));
            if (what <= 2) {  // name field -> ar-special names
                static const char* kArNames[] = {
                    "//", "/", "/0", "/12", "#1/16", "/SYM64/",
                    "__.SYMDEF", "__.SYMDEF SORTED", "/ZZZZZZZZZZ",
                };
                const char* nm = kArNames[rng.below(9)];
                const size_t nl = std::strlen(nm);
                for (size_t i = 0; i < 16 && h + i < b.size(); i++)
                    b[h + i] = (i < nl) ? uint8_t(nm[i]) : uint8_t(' ');
            } else if (what == 3 || what == 4) {  // size field ASCII
                const uint64_t v = kInteresting64[rng.below(
                    sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
                char sz[16];
                std::snprintf(sz, sizeof(sz), "%llu",
                              static_cast<unsigned long long>(v));
                for (int i = 0; i < 10 && h + 48 + i < b.size(); i++)
                    b[h + 48 + i] =
                        (i < static_cast<int>(std::strlen(sz)))
                            ? uint8_t(sz[i])
                            : uint8_t(' ');
            } else {  // fmag or a middle numeric field
                if (what == 5) {
                    b[h + 58] = static_cast<uint8_t>(rng.u32());
                    b[h + 59] = static_cast<uint8_t>(rng.u32());
                } else {
                    // mtime/uid/gid/mode: poke with digits or junk.
                    const size_t fo = 16 + rng.below(4) * 6;
                    for (int i = 0; i < 6 && h + fo + i < b.size(); i++)
                        b[h + fo + i] =
                            static_cast<uint8_t>('0' + rng.below(10));
                }
            }
            break;
        }
        case 22: {  // sig-aware poke: .sig corpus fields
            // Binary "DCSG"+u32ver: count@8, then per-record
            // arch@12, features@13, nameLen@17, name, ntok, tokens.
            // Text form starts "DCSG 1"/"DCSG\n" — generic ops cover it.
            if (b.size() < 13 || std::memcmp(b.data(), "DCSG", 4) != 0)
                break;
            const bool bin = b[4] == 1 && b[5] == 0 && b[6] == 0 &&
                             b[7] == 0;
            if (bin) {
                const int what = static_cast<int>(rng.below(4));
                if (what == 0) {
                    putLE(b, 8, kInteresting64[rng.below(
                        sizeof(kInteresting64) /
                        sizeof(kInteresting64[0]))], 4);
                } else {
                    // Poke inside the first record: arch byte, features
                    // u32, or nameLen u16 at fixed offsets 12/13/17.
                    static const size_t kOff[3] = {12, 13, 17};
                    const size_t o = kOff[what - 1];
                    const int w = what == 1 ? 4 : (what == 3 ? 2 : 1);
                    if (o + w <= b.size()) {
                        const uint64_t v = kInteresting64[rng.below(
                            sizeof(kInteresting64) /
                            sizeof(kInteresting64[0]))];
                        putLE(b, o, v, w);
                    }
                }
            } else {
                // Text-ish: splice a sig line fragment near offset 0.
                static const char* kSigTok[] = {
                    "sig rv64 0 ", "sig x64 1 ", "DCSG 1\n",
                    "add|r64,r64 ", "ret|\n", " 0x",
                };
                const char* t = kSigTok[rng.below(6)];
                const size_t tl = std::strlen(t);
                const size_t off = rng.below(std::min<size_t>(b.size(), 64));
                if (off + tl <= b.size() + 64 && off + tl <= maxLen) {
                    if (off + tl > b.size()) b.resize(off + tl, ' ');
                    std::memcpy(b.data() + off, t, tl);
                }
            }
            break;
        }
        case 23: {  // Go pclntab-aware poke: pcHeader fields
            // magic(4) pad(2)==0 minLC@6 ptrSize@7 then ptr-sized words:
            // ver118/120: nfunc,nfiles,textStart,funcnameOff,cuOff,
            // filetabOff,pctabOff,pclnOff; ver116: same minus textStart;
            // ver12: nfunc then functab.
            if (b.size() < 16) break;
            const bool leMagic =
                (b[0] == 0xFB && b[1] == 0xFF && b[2] == 0xFF &&
                 b[3] == 0xFF) ||
                (b[0] == 0xFA && b[1] == 0xFF && b[2] == 0xFF &&
                 b[3] == 0xFF) ||
                (b[0] == 0xF0 && b[1] == 0xFF && b[2] == 0xFF &&
                 b[3] == 0xFF) ||
                (b[0] == 0xF1 && b[1] == 0xFF && b[2] == 0xFF &&
                 b[3] == 0xFF);
            const bool beMagic =
                (b[0] == 0xFF && b[1] == 0xFF && b[2] == 0xFF &&
                 (b[3] == 0xFB || b[3] == 0xFA || b[3] == 0xF0 ||
                  b[3] == 0xF1));
            if (!leMagic && !beMagic) break;
            if (b[4] != 0 || b[5] != 0) break;
            const int what = static_cast<int>(rng.below(4));
            if (what == 0) {  // minLC / ptrSize bytes
                b[6] = static_cast<uint8_t>(1u << rng.below(3));  // 1,2,4
                b[7] = rng.chance(0.5) ? 4 : 8;
            } else {          // one header word at 8 + i*ptrSize
                const int psz = b[7] == 4 ? 4 : 8;
                const int wi = static_cast<int>(rng.below(8));
                const size_t off = 8 + static_cast<size_t>(wi) * psz;
                const int w = psz;
                if (off + w <= b.size()) {
                    const uint64_t v = kInteresting64[rng.below(
                        sizeof(kInteresting64) /
                        sizeof(kInteresting64[0]))];
                    if (beMagic) putBE(b, off, v, w);
                    else putLE(b, off, v, w);
                }
            }
            break;
        }
        case 24: {  // ELF section-header poke (sh_name/type/offset/size)
            // parseDwarf(elf) finds sections by NAME through shstrtab;
            // mutating sh_name offsets and sh_type explores that lookup.
            if (b.size() < 64 || b[0] != 0x7F || b[1] != 'E' ||
                b[2] != 'L' || b[3] != 'F') break;
            const bool is64 = b[4] == 2;
            const bool be = b.size() > 5 && b[5] == 2;
            auto rd = [&](size_t o, int w) -> uint64_t {
                uint64_t v = 0;
                if (be) {
                    for (int i = 0; i < w && o + i < b.size(); i++)
                        v = (v << 8) | b[o + i];
                } else {
                    for (int i = 0; i < w && o + i < b.size(); i++)
                        v |= uint64_t(b[o + i]) << (8 * i);
                }
                return v;
            };
            const size_t shoffOff = is64 ? 40 : 32;
            const int shoffW = is64 ? 8 : 4;
            const size_t shnumOff = is64 ? 60 : 48;
            const size_t shentsOff = is64 ? 58 : 46;
            const uint64_t shoff = rd(shoffOff, shoffW);
            const uint64_t shents = rd(shentsOff, 2);
            const uint64_t shnum = rd(shnumOff, 2);
            if (shoff == 0 || shents < 40 || shents > 256 ||
                shnum == 0 || shnum > 4096) break;
            const uint64_t si = rng.below(static_cast<size_t>(shnum));
            const uint64_t sh = shoff + si * shents;
            if (sh + 16 > b.size()) break;
            // Field: sh_name@0(u32), sh_type@4(u32), or sh_offset/
            // sh_size (addr-width at +24/+32 for ELF64, +16/+20 ELF32).
            const int what = static_cast<int>(rng.below(5));
            size_t fo = 0;
            int w = 4;
            if (what <= 1) { fo = what * 4; w = 4; }
            else {
                static const size_t kOff64[3] = {24, 32, 40};  // offset,size,addr
                static const size_t kOff32[3] = {16, 20, 24};
                fo = (is64 ? kOff64 : kOff32)[what - 2];
                w = is64 ? 8 : 4;
            }
            if (sh + fo + w > b.size()) break;
            const uint64_t v = kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
            if (be) putBE(b, sh + fo, v, w);
            else putLE(b, sh + fo, v, w);
            break;
        }
        case 25: {  // SQLite-aware poke: .reproj header fields (BE)
            // "SQLite format 3\0" header: multibyte fields are
            // BIG-endian (page size@16 u16, counters/cookies u32).
            if (b.size() < 100 ||
                std::memcmp(b.data(), "SQLite format 3\0", 16) != 0)
                break;
            // (offset, width) pairs into the 100-byte header.
            static const size_t kSqOff[] = {
                16, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 68, 92,
            };
            static const int kSqW[] = {
                2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
            };
            const int fi = static_cast<int>(rng.below(14));
            const size_t o = kSqOff[fi];
            const int w = kSqW[fi];
            if (o + w > b.size()) break;
            const uint64_t v = kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
            putBE(b, o, v, w);
            break;
        }
        case 26: {  // DWARF-section-content poke for shared-offset seeds
            // The dwarf4_shared seed overlays .debug_info/.debug_abbrev/
            // .debug_line in one buffer; poke the unit_length fields at
            // the known offsets (0x00 info, 0x48 abbrev start is data,
            // 0x88 line) plus generic u32s in the first 0xA0 bytes so
            // length/offset fields get interesting values in BOTH the
            // shared and quartered parseDwarfSections layouts.
            if (b.size() < 0x90) break;
            const size_t o = rng.below(0x90 - 4);
            const uint64_t v = kInteresting64[rng.below(
                sizeof(kInteresting64) / sizeof(kInteresting64[0]))];
            putLE(b, o, v, 4);
            break;
        }
        case 27: {  // ELF ident/header poke: e_type/e_machine/EI_*
            // e_machine drives loadElf64's arch() selection
            // (EM_X86_64/EM_AARCH64/EM_RISCV accepted, others rejected)
            // and relocKind()'s per-machine switch — biased toward the
            // accepted values plus rejects.
            if (b.size() < 20 || b[0] != 0x7F || b[1] != 'E' ||
                b[2] != 'L' || b[3] != 'F') break;
            const bool be = b.size() > 5 && b[5] == 2;
            const int what = static_cast<int>(rng.below(4));
            if (what == 0) {          // e_type @16 (u16)
                const uint64_t v = kInteresting64[rng.below(
                    sizeof(kInteresting64) /
                    sizeof(kInteresting64[0]))];
                if (be) putBE(b, 16, v, 2); else putLE(b, 16, v, 2);
            } else if (what == 1) {   // e_machine @18 (u16)
                static const uint16_t kMach[] = {
                    0, 2, 3, 8, 20, 40, 62, 183, 243, 0xFFFF};
                const uint16_t v = kMach[rng.below(10)];
                if (be) putBE(b, 18, v, 2); else putLE(b, 18, v, 2);
            } else {                  // EI_CLASS/DATA/VERSION/OSABI/ABIVER
                static const size_t kIdentOff[] = {4, 5, 6, 7, 8, 9};
                b[kIdentOff[rng.below(6)]] =
                    static_cast<uint8_t>(rng.u32());
            }
            break;
        }
        case 28: {  // splice an instruction-stream blob (EVEX masked
            // stores/scatters + A64 words) at a random offset — gives
            // the x64/arm64 decode->lift->emu-step path real encodings.
            if (sizeof(kInsnBlob) < 8) break;
            const size_t start = rng.below(sizeof(kInsnBlob) - 4);
            const size_t len = 4 + rng.below(
                std::min<size_t>(sizeof(kInsnBlob) - start, 40));
            const size_t off = rng.below(b.size() + 1);
            if (off + len > maxLen) break;
            b.insert(b.begin() + static_cast<long>(off),
                     kInsnBlob + start, kInsnBlob + start + len);
            break;
        }
        case 29: {  // Mach-O cputype/cpusubtype poke -> arch() mapping
            // Thin headers only (fat CA/BE skipped): cputype@4,
            // cpusubtype@8 as u32 in the file's byte order.
            if (b.size() < 12) break;
            const bool le = b[0] == 0xCE || b[0] == 0xCF;
            const bool be = b[0] == 0xFE &&
                            (b.size() < 4 || b[3] == 0xCE ||
                             b[3] == 0xCF);
            if (!le && !be) break;
            static const uint32_t kCpu[] = {
                7, 12, 18, 0x01000007, 0x0100000C, 0x0200000C,
                0x010000F3, 0, 0xFFFFFFFFu};
            const uint32_t v = kCpu[rng.below(9)];
            const size_t off = rng.chance(0.7) ? 4 : 8;
            if (le) putLE(b, off, v, 4); else putBE(b, off, v, 4);
            break;
        }
        case 30: {  // splice an RV insn-stream slice (word-aligned lens)
            if (sizeof(kInsnBlobRv) < 8) break;
            const size_t start = rng.below(sizeof(kInsnBlobRv) - 4) & ~size_t{3};
            const size_t len = 4 * (1 + rng.below(
                std::min<size_t>((sizeof(kInsnBlobRv) - start) / 4, 10)));
            const size_t off = rng.below(b.size() + 1);
            if (off + len > maxLen) break;
            b.insert(b.begin() + static_cast<long>(off),
                     kInsnBlobRv + start, kInsnBlobRv + start + len);
            break;
        }
        case 31: {  // poke one RV/x64/A64 insn word into the mutant
            // (unaligned, in-place — mutates immediate fields of any
            // spliced instruction stream without changing its length)
            const bool rv = rng.chance(0.5);
            const uint8_t* blob = rv ? kInsnBlobRv : kInsnBlob;
            const size_t blobLen = rv ? sizeof(kInsnBlobRv)
                                      : sizeof(kInsnBlob);
            if (blobLen < 8 || b.size() < 4) break;
            const size_t woff =
                rng.below(blobLen / 4) * 4;
            const size_t off = rng.below(b.size() - 3);
            for (int k = 0; k < 4; k++) b[off + k] = blob[woff + k];
            break;
        }
        }
        if (b.size() > maxLen) b.resize(maxLen);
    }
    // .retrace carries a trailing FNV-1a checksum over all preceding
    // bytes; re-fix it so TLV/header mutations reach the section parser
    // instead of dying at the checksum gate.
    if (b.size() >= 20 &&
        std::memcmp(b.data(), "DCRTRACE", 8) == 0) {
        uint32_t h = 0x811c9dc5u;
        for (size_t i = 0; i + 4 < b.size(); i++) {
            h ^= b[i];
            h *= 0x01000193u;
        }
        const size_t off = b.size() - 4;
        for (int i = 0; i < 4; i++)
            b[off + i] = static_cast<uint8_t>(h >> (8 * i));
    }
    return b;
}

// ------------------------------------------------------------- targets ----

struct Stats {
    uint64_t parsedImage = 0, parsedElf = 0, parsedPdb = 0,
             parsedArchive = 0, parsedPcln = 0, parsedC = 0,
             parsedReproj = 0, gdbDispatches = 0,
             parsedTrace = 0, parsedProject = 0, parsedRetypes = 0,
             parsedReops = 0, parsedRpc = 0, insnsDecoded = 0,
             retypesRoundTrips = 0, parsedSig = 0, sigRoundTrips = 0,
             sigMatches = 0, sigBuilt = 0, parsedScript = 0,
             scriptDb = 0, emuSteps = 0, emuGdbDispatches = 0,
             emuRuns = 0, decompRuns = 0, decompEmits = 0,
             decompFails = 0, decompHash = 0, dwarfQueries = 0,
             reprojDeep = 0;
};

// Stub --rpc method dispatcher for fuzzing the wire format (dc::rpcproto):
// echoes extracted params back so rpcParam*/rpcRequestElf/rpcJsonScalar run
// on attacker-controlled values, and throws RpcError on the same paths the
// real RpcServer does (unknown method, missing elf, bad emulate args).
Json rpcStubDispatch(const std::string& method, const Json& params) {
    if (method == "ping") {
        Json r = Json::objectV();
        r.set("pong", Json::booleanV(true));
        return r;
    }
    if (method != "inventory" && method != "decompile" &&
        method != "disasm" && method != "xrefs" && method != "callers" &&
        method != "callees" && method != "emulate" && method != "rename" &&
        method != "setType") {
        throw RpcError("unknown method '" + method + "'");
    }
    Json r = Json::objectV();
    r.set("method", Json::stringV(method));
    // Forces rpcRequestElf (throws RpcError when no binary is named).
    r.set("elf", Json::stringV(rpcRequestElf(params, "")));
    r.set("func", Json::stringV(rpcParamString(params, "func")));
    r.set("dbFile", Json::stringV(rpcParamString(params, "dbFile")));
    r.set("flag", Json::booleanV(rpcParamBool(params, "withCallees")));
    if (method == "emulate") {
        if (const Json* a = rpcParam(params, "args");
            a && a->type == Json::Type::Arr) {
            Json out = Json::arrayV();
            for (const Json& v : a->arr) {
                out.arr.push_back(Json::stringV(rpcJsonScalar(v)));
            }
            r.set("args", std::move(out));
        }
    }
    if (method == "decompile" || method == "disasm" ||
        method == "callers" || method == "callees") {
        // The real server requires params.func for these.
        if (rpcParamString(params, "func").empty())
            throw RpcError(method + " requires params.func");
    }
    return r;
}

// ------------------------------------------------- 64-bit emu fuzzing ----

std::string toHexN(const uint8_t* p, size_t n) {
    static const char* kH = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s += kH[p[i] >> 4];
        s += kH[p[i] & 15];
    }
    return s;
}
std::string addrHex(Addr a) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx",
                  static_cast<unsigned long long>(a));
    return buf;
}

// Maps `code` at `base`, primes `prime` registers, steps up to 48
// instructions, then wraps the SAME engine in its GdbEmu adapter
// (GdbT) and drives a bounded set of RSP packets: fixed safe commands,
// mutant-derived p/P/m/M register+memory pokes sized to the adapter's
// own regDesc, g/G blobs, qXfer annexes, and two single-step `s`
// packets. Run commands that loop (`c`/`C`/`vCont` with actions) are
// deliberately never dispatched — a looping mutant would otherwise
// burn the engines' 10M-step budget per iteration.
// `data`/`dataBase`, when non-empty, map one extra writable region so
// image-derived runs (ELF64 exec segment) get real load/store targets.
template <typename EmuT, typename GdbT>
void fuzzImageEmu(std::span<const uint8_t> code, Addr base, Addr entry,
                  const std::vector<std::pair<uint32_t, uint64_t>>& prime,
                  std::span<const uint8_t> raw, Stats& st,
                  std::span<const uint8_t> data = {},
                  Addr dataBase = 0) {
    EmuT emu;
    constexpr Addr kData = 0x700000;    // fallback writable window
    constexpr Addr kStack = 0x780000;
    if (code.empty() || code.size() > (1u << 20) ||
        !emu.map(base, code.data(), code.size()))
        return;
    if (!data.empty()) {
        if (!emu.map(dataBase, data.data(), data.size())) return;
    } else {
        emu.mapZero(kData, 0x10000);
    }
    emu.mapStack(kStack, 0x8000);
    ++st.emuRuns;
    emu.reset(entry, {});
    for (const auto& [id, v] : prime) emu.setReg(id, v);

    // Raw stepping: most random mutants fault within a few insns; the
    // insn-blob seeds/mutator keep EVEX masked-store streams alive
    // longer (masked Stmt::Store execution lives in execStmt).
    for (int i = 0; i < 48; ++i) {
        if (emu.step(1u << 22) != 0) break;
        ++st.emuSteps;
    }

    // ---- GdbEmu adapter + RSP dispatch on the same machine ----
    GdbT gdb(emu);
    {
        GdbPipe pipe = GdbPipe::create();
        GdbRspServer server(*pipe.target, gdb);
        server.reset(entry, {});
        auto dispatch = [&](const std::string& pkt) {
            (void)server.dispatch(pkt);
            ++st.emuGdbDispatches;
        };
        dispatch("?");
        dispatch("qSupported");
        dispatch("Hg0");
        dispatch("qfThreadInfo");
        dispatch("qsThreadInfo");
        dispatch("qXfer:features:read:0,fff");
        dispatch("qXfer:memory-map:read:0,fff");
        dispatch("qXfer:auxv:read:0,fff");
        dispatch("qThreadExtraInfo,31");
        // g/G register blobs sized by the adapter's own regDesc.
        {
            std::string blob;
            for (const auto& d : gdb.regDesc())
                for (size_t i = 0; i < d.bits / 8; ++i) blob += '0';
            dispatch("g");
            dispatch("G" + blob);
        }
        // Direct adapter sweeps the RSP path doesn't reach: every
        // regDesc index read, a few writes, region extents, and
        // byte-granular memRead/memWrite at the mapped bases.
        const size_t nRegs = gdb.regDesc().size();
        uint8_t tmp[16];
        for (size_t i = 0; i < nRegs && i < 64; ++i) {
            const size_t nb = std::min<size_t>(
                gdb.regDesc()[i].bits / 8, sizeof(tmp));
            (void)gdb.regRead(static_cast<int>(i), tmp, nb);
        }
        for (size_t i = 0; i < gdb.regionCount(); ++i) {
            uint64_t v = 0;
            (void)gdb.readMem(gdb.regionBase(i), 4, v);
            (void)gdb.writeMem(gdb.regionBase(i), 4, v);
        }
        // Mutant-derived p/P register pokes: index and value bytes come
        // from the mutant; width follows the target register.
        for (int i = 0; i < 6 && !raw.empty(); ++i) {
            const size_t o = (i * 7) % raw.size();
            const uint32_t idx =
                raw[o] % static_cast<uint32_t>(nRegs);
            const size_t nb =
                std::min<size_t>(gdb.regDesc()[idx].bits / 8, 16);
            std::string hexs;
            for (size_t k = 0; k < nb; ++k)
                hexs += toHexN(&raw[(o + k) % raw.size()], 1);
            dispatch("P" + std::to_string(idx) + "=" + hexs);
            dispatch("p" + std::to_string(idx));
        }
        // Memory packets against the mapped data window.
        const Addr maddr = data.empty() ? kData + 0x100 : dataBase + 0x100;
        dispatch("m" + addrHex(maddr) + ",10");
        {
            std::string hexs;
            for (int k = 0; k < 8 && !raw.empty(); ++k)
                hexs += toHexN(&raw[(k * 3) % raw.size()], 1);
            dispatch("M" + addrHex(maddr) + ",4:" + hexs.substr(0, 8));
        }
        // Two single-step packets — bounded (one insn each).
        dispatch("s");
        dispatch("s");
        dispatch("?");
    }
}

// ------------------------------------------------- decompile pipeline ----
//
// Round-4 coverage: everything AFTER decode/lift — buildFunction (CFG +
// IR lift), the pass chain (resolveIndirectCallTargets -> prepareCalls
// -> simplifyFunction -> foldConstDataLoads -> recoverFrame ->
// foldPow2DivRem -> foldGuardedElseReturn), and emitProgram (structurer
// + C emit). Two feeders:
//   * decompileSmoke: raw mutant bytes as an instruction stream behind a
//     synthetic ProgramView, arch rotated across RV32/RV64/X64/AARCH64.
//   * decompileImageFunctions: real ELF/PE/Mach-O mutants loaded via
//     BinaryImage/ElfFile, decompiling up to N smallest in-bounds
//     symbol-table functions (bounded — no discoverFunctions sweep).

// Minimal ProgramView over two flat byte windows: an executable code
// region (one STT_FUNC symbol) plus an optional read-only data region
// (one STT_OBJECT) so foldConstDataLoads/object typing have somewhere
// to fold loads from. Every query is O(1); nothing allocates lazily.
class FuzzProgramView final : public ProgramView {
public:
    static constexpr Addr kCodeBase = 0x400000;
    static constexpr Addr kDataBase = 0x404000;

    FuzzProgramView(std::span<const uint8_t> code, Addr codeBase,
                    std::span<const uint8_t> data, Addr dataBase,
                    ArchId arch)
        : code_(code), codeBase_(codeBase), data_(data),
          dataBase_(dataBase), arch_(arch) {
        fnSym_.name = "fuzz_fn";
        fnSym_.value = codeBase_;
        fnSym_.size = static_cast<Addr>(code_.size());
        fnSym_.info = 0x12;  // STB_GLOBAL | STT_FUNC
        fnSym_.shndx = 1;
        syms_.push_back(fnSym_);
        fnPtrs_.push_back(&fnSym_);
        secs_.push_back(ElfSection{".text", 1 /*PROGBITS*/,
                                    0x2 | 0x4 /*ALLOC|EXECINSTR*/,
                                    codeBase_, 0,
                                    static_cast<Addr>(code_.size()),
                                    0, 0});
        if (!data_.empty()) {
            objSym_.name = "g_data";
            objSym_.value = dataBase_;
            objSym_.size = static_cast<Addr>(data_.size());
            objSym_.info = 0x11;  // STB_GLOBAL | STT_OBJECT
            objSym_.shndx = 2;
            objs_.push_back(objSym_);
            secs_.push_back(ElfSection{".rodata", 1 /*PROGBITS*/,
                                        0x2 /*ALLOC only: RO, non-exec*/,
                                        dataBase_, 0,
                                        static_cast<Addr>(data_.size()),
                                        0, 0});
        }
    }
    FuzzProgramView(const FuzzProgramView&) = delete;
    FuzzProgramView& operator=(const FuzzProgramView&) = delete;

    const ElfSymbol& fnSymbol() const { return fnSym_; }

    std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const override {
        if (length == 0) return std::span<const uint8_t>{};
        auto in = [](Addr base, size_t size, Addr a, size_t n) {
            return a >= base && n <= size && a - base <= size - n;
        };
        if (in(codeBase_, code_.size(), addr, length))
            return std::span<const uint8_t>(code_.data() + (addr - codeBase_),
                                            length);
        if (in(dataBase_, data_.size(), addr, length))
            return std::span<const uint8_t>(data_.data() + (addr - dataBase_),
                                            length);
        return std::nullopt;
    }
    std::optional<uint32_t> readU32(Addr addr) const override {
        auto v = view(addr, 4);
        if (!v) return std::nullopt;
        uint32_t r = 0;
        for (int i = 0; i < 4; i++) r |= uint32_t((*v)[i]) << (8 * i);
        return r;
    }
    std::optional<uint16_t> readU16(Addr addr) const override {
        auto v = view(addr, 2);
        if (!v) return std::nullopt;
        return uint16_t((*v)[0] | (uint16_t((*v)[1]) << 8));
    }
    bool isExecutableAddress(Addr addr) const override {
        return addr >= codeBase_ && addr - codeBase_ < code_.size();
    }
    Addr sectionEnd(Addr addr) const override {
        if (isExecutableAddress(addr)) return codeBase_ + code_.size();
        if (addr >= dataBase_ && addr - dataBase_ < data_.size())
            return dataBase_ + data_.size();
        return 0;
    }
    bool isReadOnlyData(Addr addr, size_t length) const override {
        return data_.size() >= length && addr >= dataBase_ &&
               addr - dataBase_ <= data_.size() - length;
    }
    Addr entry() const override { return codeBase_; }
    ArchId arch() const override { return arch_; }
    uint64_t fingerprint() const override {
        uint64_t h = 14695981039346656037ull;
        for (uint8_t c : code_) { h ^= c; h *= 1099511628211ull; }
        return h;
    }
    const std::vector<ElfSymbol>& symbols() const override { return syms_; }
    std::vector<const ElfSymbol*> functions() const override {
        return fnPtrs_;
    }
    const ElfSymbol* functionAt(Addr addr) const override {
        if (addr == fnSym_.value ||
            (fnSym_.size != 0 && addr > fnSym_.value &&
             addr - fnSym_.value < fnSym_.size))
            return &fnSym_;
        return nullptr;
    }
    const std::vector<ElfSymbol>& objects() const override { return objs_; }
    const ElfSymbol* objectAt(Addr addr) const override {
        if (objs_.empty()) return nullptr;
        if (addr == objSym_.value ||
            (objSym_.size != 0 && addr > objSym_.value &&
             addr - objSym_.value < objSym_.size))
            return &objSym_;
        return nullptr;
    }
    const std::vector<ElfString>& strings() const override {
        return strs_;
    }
    const ElfString* stringAt(Addr) const override { return nullptr; }
    const std::vector<ElfExternal>& externals() const override {
        return exts_;
    }
    const ElfExternal* externAt(Addr, int32_t*) const override {
        return nullptr;
    }
    const ElfExternal* pltExternAt(Addr) const override { return nullptr; }
    const std::vector<ElfSymbol>& discoveredSymbols() const override {
        return disc_;
    }
    const std::vector<ElfSection>& sections() const override {
        return secs_;
    }

private:
    std::span<const uint8_t> code_;
    Addr codeBase_ = 0;
    std::span<const uint8_t> data_;
    Addr dataBase_ = 0;
    ArchId arch_ = ArchId::RV32;
    ElfSymbol fnSym_;
    ElfSymbol objSym_;
    std::vector<ElfSymbol> syms_;
    std::vector<ElfSymbol> objs_;
    std::vector<ElfString> strs_;
    std::vector<ElfExternal> exts_;
    std::vector<ElfSymbol> disc_;
    std::vector<ElfSection> secs_;
    std::vector<const ElfSymbol*> fnPtrs_;
};

struct FuzzEnv {
    bool set = false;
    std::string val;
};

FuzzEnv fuzzEnv(const char* name) {
#ifdef _MSC_VER
    char* buf = nullptr;
    size_t len = 0;
    if (_dupenv_s(&buf, &len, name) != 0 || !buf) return {};
    FuzzEnv out{true, buf};
    std::free(buf);
    return out;
#else
    const char* s = std::getenv(name);
    if (!s) return {};
    return {true, s};
#endif
}

// One full decompile pass over (view, sym): the same chain the CLI
// buildOne + emitProgram run, minus program-level metadata the fuzz
// view cannot produce. Exceptions are swallowed (parsers are total);
// hard faults still kill the process and preserve fuzz-current.bin.
void decompileOneImpl(const ProgramView& view, const ElfSymbol& sym,
                      const ArchInfo& ai, Stats& st) {
    ++st.decompRuns;
    const bool trace = fuzzEnv("FUZZ_DECOMP_TRACE").set;
    auto markStage = [&](const char* s) {
        if (trace)
            std::cerr << "    [decomp " << static_cast<int>(ai.id) << "] "
                      << s << "\n";
    };
    try {
        markStage("buildFunction");
        auto fnRes = buildFunction(view, sym);
        if (!fnRes) {
            ++st.decompFails;
            return;
        }
        markStage("resolveIndirect");
        Function fn = std::move(fnRes.value);
        resolveIndirectCallTargets(fn, view, nullptr, ai);
        markStage("prepareCalls");
        prepareCalls(fn, view, ai);
        markStage("simplify");
        simplifyFunction(fn, ai);
        markStage("foldConstDataLoads");
        ObjectAccessWidths accesses;
        foldConstDataLoads(fn, view, &accesses, ai);
        markStage("recoverFrame");
        recoverFrame(fn, ai);
        markStage("foldPow2/foldGuarded");
        foldPow2DivRem(fn, ai);
        foldGuardedElseReturn(fn, ai);
        markStage("emitProgram");
        std::vector<Function> fns;
        fns.push_back(std::move(fn));
        EmitDocument doc = emitProgram(
            fns, view, /*structure=*/true, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr,
            accesses.empty() ? nullptr : &accesses, ai);
        if (!doc.text.empty()) {
            ++st.decompEmits;
            // Cheap output hash: accumulated for progress diagnostics
            // only — NOT an equality assertion (emit is free to vary
            // with pass internals; we only require no-crash).
            uint64_t h = 14695981039346656037ull;
            for (char c : doc.text) { h ^= uint8_t(c); h *= 1099511628211ull; }
            st.decompHash ^= h;
        }
    } catch (...) {
        ++st.decompFails;
    }
}

// Watchdog wrapper: the pass chain contains unbounded fixpoint/structurer
// loops, so a hostile CFG can spin forever (observed: X64 emitProgram on
// a 192-byte mutant stream — see build-sub/x64hang_192.bin repro). Run
// each decompile on a worker thread and treat exceeding
// FUZZ_DECOMP_TIMEOUT_MS (default 5000, 0 disables) like a crash: the
// mutant is already preserved in fuzz-current.bin by the main loop, so
// we print the arch and _Exit(3). Legit functions are normally fast,
// but bounded-slow paths exist (the Z3 switch-bound prover can spend
// ~7 s per function; -O0 builds are ~4x slower), so CTest sets a
// generous per-config watchdog — the timeout only fires on real hangs.
void decompileOne(const ProgramView& view, const ElfSymbol& sym,
                  const ArchInfo& ai, Stats& st) {
    static const int kTimeoutMs = [] {
        const FuzzEnv e = fuzzEnv("FUZZ_DECOMP_TIMEOUT_MS");
        return e.set ? std::atoi(e.val.c_str()) : 5000;
    }();
    if (kTimeoutMs <= 0) {
        decompileOneImpl(view, sym, ai, st);
        return;
    }
    std::atomic<bool> done{false};
    std::thread([&] {
        decompileOneImpl(view, sym, ai, st);
        done.store(true, std::memory_order_release);
    }).detach();
    for (int waited = 0; waited < kTimeoutMs &&
                        !done.load(std::memory_order_acquire);
         waited += 5) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    if (!done.load(std::memory_order_acquire)) {
        std::fprintf(stderr,
                     "\n*** DECOMPILE HANG arch=%d sym=%s @0x%llx "
                     "size=%llu — mutant preserved in fuzz-current.bin "
                     "(repro: FUZZ_FEED=fuzz-current.bin) ***\n",
                     static_cast<int>(ai.id), sym.name.c_str(),
                     static_cast<unsigned long long>(sym.value),
                     static_cast<unsigned long long>(sym.size));
        std::fflush(stderr);
        std::_Exit(3);
    }
}

// Decompile up to `maxFns` in-bounds symbol-table functions of an
// already-loaded image view. Deliberately does NOT run
// discoverFunctions — that CFG sweep is unbounded on stripped mutants;
// symbol-table functions are bounded by the image's own tables.
void decompileImageFunctions(const ProgramView& view,
                             const ArchInfo& ai, Stats& st,
                             int maxFns, Addr maxSize) {
    int attempts = 0;
    size_t scanned = 0;
    for (const ElfSymbol* sym : view.functions()) {
        if (attempts >= maxFns || scanned >= 64) break;
        ++scanned;
        const Addr sz = sym->size;
        if (sz == 0) {
            const Addr end = view.sectionEnd(sym->value);
            if (end <= sym->value || end - sym->value > maxSize) continue;
        } else if (sz > maxSize) {
            continue;
        }
        ++attempts;
        decompileOne(view, *sym, ai, st);
    }
}

// Raw-stream target: mutant bytes become the .text of a synthetic
// FuzzProgramView; the arch rotates over all four backends so each
// iteration exercises one, and large mutants get a second arch+offset
// slice for alignment diversity.
void decompileSmoke(const std::vector<uint8_t>& buf, Stats& st) {
    if (buf.size() < 16) return;
    static const ArchId kArchs[] = {ArchId::RV32, ArchId::RV64,
                                    ArchId::X64, ArchId::AARCH64};
    auto runSlice = [&](size_t off, ArchId aid) {
        const ArchInfo* ai = archById(aid);
        if (!ai || off >= buf.size()) return;
        const size_t codeLen =
            std::min<size_t>(buf.size() - off, 1024);
        if (codeLen < 8) return;
        const std::span<const uint8_t> code(buf.data() + off, codeLen);
        const size_t dOff = off + codeLen;
        const size_t dLen =
            dOff <= buf.size() ? std::min<size_t>(buf.size() - dOff, 512)
                               : 0;
        const std::span<const uint8_t> data(buf.data() + dOff, dLen);
        FuzzProgramView view(code, FuzzProgramView::kCodeBase, data,
                             FuzzProgramView::kDataBase, aid);
        decompileOne(view, view.fnSymbol(), *ai, st);
    };
    // Primary slice: offset derived from buf[1] so the code window is
    // never empty (buf.size() >= 16 -> off <= size-9, codeLen >= 9).
    runSlice(8 + (buf[1] % (buf.size() - 8)), kArchs[buf[0] & 3]);
    // Second arch on a different offset, sampled hard (~12% of large
    // mutants) — a full buildFunction+emit pass is the priciest target
    // in the harness and corpus timeouts are tight.
    if (buf.size() > 8192 && (buf[2] & 7) == 0) {
        runSlice(24 + (buf[3] % (buf.size() - 24)),
                 kArchs[(buf[0] + 1) & 3]);
    }
}

// Bounded DwarfInfo consumer sweep. parseDwarf() alone already exercises
// the section reader, but the production consumers chiefly use the
// derived query/type surface: line slices, aranges/CU attribution,
// .debug_names lookups, loc/range-list selection + expression rendering/
// evaluation, and the TypeFactory aggregate lattice. Keep every loop
// bounded; errors/Unknown results are expected and ignored.
uint64_t sweepDwarfInfo(const DwarfInfo& d) {
    uint64_t probes = 0;
    size_t n = 0;
    for (const auto& [addr, f] : d.funcs) {
        (void)addr;
        if (++n > 8) break;
        (void)d.lineForAddr(f.lowPc);
        if (f.hasHighPc) (void)d.lineForAddr(f.highPc);
        const Addr hi = (f.hasHighPc && f.highPc > f.lowPc)
                            ? f.highPc
                            : f.lowPc + 1;
        (void)d.linesForRange(f.lowPc, hi);
        ++probes;
    }
    if (!d.lineRows.empty()) {
        (void)d.lineForAddr(d.lineRows.front().addr);
        (void)d.lineForAddr(d.lineRows.back().addr);
        (void)d.lineForAddr(d.lineRows[d.lineRows.size() / 2].addr + 1);
        ++probes;
    }
    n = 0;
    for (const DwarfArange& a : d.aranges) {
        if (++n > 8) break;
        (void)d.arangeForAddr(a.begin);
        if (a.end > a.begin) (void)d.arangeForAddr(a.end - 1);
        (void)d.cuNameForAddr(a.begin);
        (void)d.streamIdForCu(a.cuOffset);
        ++probes;
    }
    n = 0;
    for (const auto& [cuOffset, stream] : d.cuStreamIds) {
        (void)stream;
        if (++n > 8) break;
        (void)d.streamIdForCu(cuOffset);
        ++probes;
    }

    DwarfLocEvalCtx locCtx;
    locCtx.addrSize = 4;
    locCtx.offsetSize = 4;
    n = 0;
    for (const DwarfLocList& ll : d.locLists) {
        if (++n > 8) break;
        (void)d.locListAt(ll.offset, ll.stream);
        if (!ll.entries.empty()) {
            const DwarfLocEntry& e = ll.entries.front();
            (void)locEntryForAddr(ll, e.begin);
            (void)locEntryForRange(ll, e.begin, e.end);
            (void)evalLocListAt(ll, e.begin, locCtx);
            (void)evalLocExpr(e.expr, locCtx);
            (void)formatLocExpr(e.expr, 4, 4);
        }
        ++probes;
    }
    n = 0;
    for (const DwarfRangeList& rl : d.rngLists) {
        if (++n > 8) break;
        (void)d.rngListAt(rl.offset, rl.stream);
        ++probes;
    }
    n = 0;
    for (const auto& [name, hits] : d.nameIndex) {
        (void)hits;
        if (++n > 8) break;
        (void)d.lookupName(name);
        (void)d.lookupLinkageName(name);
        ++probes;
    }
    n = 0;
    for (const auto& [name, id] : d.types.byName) {
        (void)name;
        if (++n > 8) break;
        if (!d.types.tf.valid(id)) continue;
        (void)d.types.tf.typeName(id);
        (void)d.types.tf.sizeOf(id, 32);
        (void)d.types.tf.alignOf(id, 32);
        if (d.types.tf.isAggregate(id))
            (void)d.types.tf.memberIndexAt(id, 0, 32);
        ++probes;
    }
    n = 0;
    for (const DwarfDwoRef& ref : d.dwoRefs) {
        if (++n > 8) break;
        if (ref.signature != 0) {
            (void)d.cuIndex.find(ref.signature);
            (void)d.tuIndex.find(ref.signature);
            (void)d.cuIndex.findByInfoOffset(ref.signature & 0xffff);
        }
        ++probes;
    }
    n = 0;
    for (const DwarfTypeUnit& tu : d.typeUnits) {
        if (++n > 8) break;
        if (tu.signature != 0) {
            (void)d.cuIndex.find(tu.signature);
            (void)d.tuIndex.find(tu.signature);
        }
        ++probes;
    }
    return probes;
}

// Canonical tiny image/project imported into every successfully opened
// mutant database. The database file supplies the hostile schema/content
// state; these inputs are deliberately valid so import/export reaches the
// deep row rewriting, proto serialization, image reconstruction, and
// patched-binary export logic instead of stopping at the input loader.
BinaryImage makeReprojSeedImage() {
    // addi a0, zero, 7; ret — semantically irrelevant, but a valid tiny
    // executable segment with one function symbol.
    static const uint8_t kCode[] = {
        0x13, 0x05, 0x70, 0x00, 0x67, 0x80, 0x00, 0x00,
    };
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);

    ImageSegment seg;
    seg.vaddr = 0x1000;
    seg.memsz = sizeof(kCode);
    seg.filesz = sizeof(kCode);
    seg.perms = Perm::Read | Perm::Exec;
    seg.space = AddrSpace::Ram;
    img.addSegment(seg, std::span<const uint8_t>(kCode, sizeof(kCode)));

    ImageSection sec;
    sec.name = ".text";
    sec.addr = 0x1000;
    sec.size = sizeof(kCode);
    sec.perms = Perm::Read | Perm::Exec;
    sec.fileBacked = true;
    sec.fileOffset = 0;
    img.sections.push_back(sec);

    ImageSymbol sym;
    sym.name = "fuzz_fn";
    sym.value = 0x1000;
    sym.size = sizeof(kCode);
    sym.kind = SymbolKind::Function;
    img.symbols.push_back(sym);
    img.exports.push_back(sym);

    img.setSourceFormat("raw");
    img.setSourceBytes(std::vector<uint8_t>(kCode, kCode + sizeof(kCode)));
    return img;
}

ProjectData makeReprojSeedProject() {
    ProjectData p;
    p.symbolNames.push_back({0x1000, "fuzz_fn_project"});
    p.externalRenames.push_back({"extern_old", "extern_new"});
    p.elfFingerprint = 0x1122334455667788ull;

    SigOverride sig;
    sig.hasRetType = true;
    sig.retType = "int32_t";
    sig.hasParams = true;
    sig.params.push_back("int32_t");
    p.typeOverrides[0x1000] = sig;

    StructMemberOverride member;
    member.name = "field";
    member.offset = 0;
    member.width = 4;
    member.type = "int32_t";
    StructOverride so;
    so.name = "FuzzStruct";
    so.members.push_back(member);
    p.structOverrides[0x1000][rv::A0] = so;
    p.regNames[0x1000][rv::A0] = "alpha";

    FrameSlot slot;
    slot.fbreg = -4;
    slot.name = "local";
    slot.type = "int32_t";
    slot.width = 4;
    p.frameSlots[0x1000].push_back(slot);

    SourceLoc loc;
    loc.file = "fuzz.c";
    loc.line = 7;
    p.sourceLocs[0x1000] = loc;
    LineMark mark;
    mark.addr = 0x1000;
    mark.file = "fuzz.c";
    mark.line = 7;
    p.lineMarks[0x1000].push_back(mark);
    return p;
}

void feedAll(const std::vector<uint8_t>& buf, Stats& st,
             bool reprojDeepSample) {
    const bool trace = fuzzEnv("FUZZ_TRACE").set;
    auto mark = [&](const char* tag) {
        if (trace) std::cerr << "  [" << tag << "]\n";
    };
    const std::string tmpBin = "fuzz-tmp.bin";
    const std::string tmpDb = "fuzz-tmp.reproj";
    const std::string tmpSig = "fuzz-tmp.sig";
    const std::string tmpSig2 = "fuzz-tmp2.sig";
    const std::string tmpExport = "fuzz-tmp-export.bin";

    // Write the mutant once; path-based loaders share it. The .sig
    // copy is only materialized when the mutant carries the "DCSG"
    // magic — loadSigFile cannot succeed otherwise, and skipping the
    // extra file write keeps per-iteration IO (and AV-scan jitter) down.
    const bool maybeSig = buf.size() >= 4 &&
                          std::memcmp(buf.data(), "DCSG", 4) == 0;
    {
        std::ofstream f(tmpBin, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(buf.data()),
                static_cast<std::streamsize>(buf.size()));
        if (maybeSig) {
            std::ofstream fs(tmpSig, std::ios::binary | std::ios::trunc);
            fs.write(reinterpret_cast<const char*>(buf.data()),
                     static_cast<std::streamsize>(buf.size()));
        }
    }

    // ---- .sig signature corpus (parsed BEFORE the image block so a
    // surviving corpus can drive matchSignatures/buildSignatures below).
    // Covers the text ("DCSG 1"/bare "DCSG") and binary ("DCSG"+u32ver)
    // loaders, sigCorpusToText serialization, saveSigFile->loadSigFile
    // round-trips, and mergeCorpora dedup/conflict resolution.
    std::optional<SigCorpus> sigs;
    const bool noSig = fuzzEnv("FUZZ_NO_SIG").set;
    mark(".sig corpus ");
    try {
      if (!noSig) {
        std::string_view sigText(
            reinterpret_cast<const char*>(buf.data()), buf.size());
        if (auto t = parseSigText(sigText)) {
            st.parsedSig++;
            sigs = std::move(t.value);
            // Text serialize->parse round-trip.
            const std::string canon = sigCorpusToText(*sigs);
            if (auto t2 = parseSigText(canon)) {
                st.sigRoundTrips++;
                SigMergeOptions mo;
                mo.minTokens = 0;
                (void)mergeCorpora(*sigs, *t2, mo);
            }
        }
        // loadSigFile auto-detects binary vs text on the same bytes.
        if (maybeSig) {
            if (auto lf = loadSigFile(tmpSig)) {
                st.parsedSig++;
                if (!sigs) sigs = lf.value;
                if (auto sv = saveSigFile(tmpSig2, *sigs)) {
                    (void)sv;
                    if (auto lf2 = loadSigFile(tmpSig2)) {
                        st.sigRoundTrips++;
                        SigMergeOptions mo;
                        mo.minTokens = 0;
                        (void)mergeCorpora(*sigs, *lf2, mo);
                    }
                }
            }
        }
      }
    } catch (...) {
    }

    mark("BinaryImage");
    // ---- BinaryImage::load: format sniffing + materialization ----
    try {
        Result<BinaryImage> img = BinaryImage::load(tmpBin);
        if (img) {
            st.parsedImage++;
            ImageProgramView view(*img);
            (void)view;
            // Go build-info recovery over the loaded view (ELF notes /
            // Mach-O & PE build-id markers / pclntab-adjacent blobs).
            (void)parseGoBuildInfo(view);
            // Signature matching against the fuzzed corpus — bounded so
            // mutant images with huge symbol tables stay fast.
            if (!noSig && sigs && !sigs->sigs.empty() &&
                sigs->sigs.size() <= 32) {
                SigMatchOptions mo;
                mo.maxFunctions = 16;
                mo.maxInsns = 128;
                mo.maxResults = 16;
                if (auto m = matchSignatures(view, *sigs, mo)) {
                    st.sigMatches += m->size();
                }
            }
            // sigdb: export a signature corpus from the mutant image
            // itself, then merge + serialize->parse round-trip.
            // Bounded hard: exportSignatureRange decodes+formats up to
            // maxInsns per candidate, and this runs on EVERY mutant
            // that loads as an image — keep the caps small so the
            // corpus smoke stays inside its timeout.
            if (!noSig) {
                SigBuildOptions bo;
                bo.maxFunctions = 4;
                bo.maxInsns = 48;
                SigBuildStats bs;
                if (auto built = buildSignatures(view, bo, &bs)) {
                    st.sigBuilt++;
                    if (sigs) {
                        SigMergeOptions mm;
                        mm.minTokens = 0;
                        (void)mergeCorpora(*built, *sigs, mm);
                    }
                    if (auto t = parseSigText(sigCorpusToText(*built))) {
                        st.sigRoundTrips++;
                    }
                }
            }
            // ELF64 multi-arch end-to-end: images whose arch() is X64
            // or AARCH64 (loadElf64's EM_X86_64/EM_AARCH64 e_machine
            // paths) get their first executable segment mapped and
            // stepped on the matching engine, with the first writable
            // segment as the data window — loader -> emu coverage the
            // raw-byte stepping below can't reach.
            const bool noEmuImg = fuzzEnv("FUZZ_NO_EMU").set;
            if (!noEmuImg &&
                (img->arch() == ArchId::X64 ||
                 img->arch() == ArchId::AARCH64)) {
                try {
                    const ImageSegment* execSeg = nullptr;
                    const ImageSegment* dataSeg = nullptr;
                    for (const ImageSegment& s : img->segments) {
                        if (!execSeg && hasPerm(s.perms, Perm::Exec) &&
                            s.memsz != 0)
                            execSeg = &s;
                        if (!dataSeg && hasPerm(s.perms, Perm::Write) &&
                            s.memsz != 0)
                            dataSeg = &s;
                        if (execSeg && dataSeg) break;
                    }
                    if (execSeg) {
                        const size_t n = static_cast<size_t>(std::min<
                            uint64_t>(execSeg->filesz, 8192));
                        auto code = img->view(execSeg->vaddr, n);
                        if (code && !code->empty()) {
                            Addr dataBase = 0;
                            std::span<const uint8_t> data;
                            if (dataSeg) {
                                const size_t dn = static_cast<size_t>(
                                    std::min<uint64_t>(dataSeg->filesz,
                                                       65536));
                                auto dv = img->view(dataSeg->vaddr, dn);
                                if (dv && !dv->empty()) {
                                    data = *dv;
                                    dataBase = dataSeg->vaddr;
                                }
                            }
                            Addr entry = img->entry();
                            if (entry < execSeg->vaddr ||
                                entry >= execSeg->vaddr + code->size())
                                entry = execSeg->vaddr;
                            const uint64_t d0 = dataBase ? dataBase
                                                         : 0x700800;
                            const std::vector<std::pair<uint32_t,
                                                         uint64_t>>
                                prime = {
                                    {1, d0}, {2, d0 + 0x800},
                                    {3, d0 + 0x400}, {4, d0},
                                    {6, d0 + 0x400}, {7, d0},
                                    {8, d0}, {9, d0},
                                    {0x680, ~0ull}, {0x681, ~0ull},
                                    {0x682, ~0ull}, {0x683, ~0ull},
                                };
                            if (img->arch() == ArchId::X64) {
                                fuzzImageEmu<X64Emu, X64GdbEmu>(
                                    *code, execSeg->vaddr, entry, prime,
                                    buf, st, data, dataBase);
                            } else {
                                fuzzImageEmu<Arm64Emu, Arm64GdbEmu>(
                                    *code, execSeg->vaddr, entry, prime,
                                    buf, st, data, dataBase);
                            }
                        }
                    }
                } catch (...) {
                }
            }
            // Mutated-image end-to-end decompile: the loaded image's own
            // symbol-table functions (bounded: <=2 fns, <=2 KiB each, no
            // discoverFunctions sweep) run the full buildFunction ->
            // passes -> emitProgram chain — ELF64 arch mutants included.
            // Sampled ~1/4: image decompiles are the most expensive
            // target (real functions -> full pass chain + structurer).
            const bool noDecImg =
                fuzzEnv("FUZZ_NO_DECOMPILE").set ||
                (buf[0] & 3) != 0;
            if (!noDecImg) {
                try {
                    if (const ArchInfo* ai = archById(img->arch())) {
                        ImageProgramView pview(*img);
                        decompileImageFunctions(pview, *ai, st, 2, 1536);
                    }
                } catch (...) {
                }
            }
        }
    } catch (...) {
    }

    mark("ElfFile");
    // ---- ElfFile::load + DWARF + emulator/GDB surface ----
    try {
        Result<ElfFile> elf = ElfFile::load(tmpBin);
        if (elf) {
            st.parsedElf++;
            try {
                DwarfInfo dw = parseDwarf(*elf);
                st.dwarfQueries += sweepDwarfInfo(dw);
            } catch (...) {
            }
            // RSP command parser: only reachable with a working emulator.
            try {
                Result<Emulator> emu = Emulator::create(*elf);
                if (emu) {
                    GdbPipe pipe = GdbPipe::create();
                    GdbRspServer server(*pipe.target, *emu);
                    // Derive an RSP payload from the mutant: keep printable
                    // bytes, cap length — dispatch() is fully synchronous.
                    std::string payload;
                    payload.reserve(256);
                    for (uint8_t c : buf) {
                        if (payload.size() >= 256) break;
                        payload.push_back((c >= 0x20 && c < 0x7F) ? c : ' ');
                    }
                    // Exercise a handful of fixed commands plus the mutant.
                    for (const char* cmd : {"?", "g", "qSupported", "Hg0"}) {
                        (void)server.dispatch(cmd);
                        st.gdbDispatches++;
                    }
                    if (!payload.empty()) {
                        (void)server.dispatch(payload);
                        st.gdbDispatches++;
                    }
                }
            } catch (...) {
            }
            // ELF32 end-to-end decompile: ElfFile IS a ProgramView
            // (RV32); symbol-table functions run the same bounded
            // buildFunction -> passes -> emit chain as the image path.
            const bool noDecElf =
                fuzzEnv("FUZZ_NO_DECOMPILE").set ||
                buf.empty() || (buf[0] & 3) != 0;
            if (!noDecElf) {
                try {
                    decompileImageFunctions(*elf, rv32Arch(), st, 2, 1536);
                } catch (...) {
                }
            }
        }
    } catch (...) {
    }

    mark("PDB 7.0 ");
    // ---- PDB 7.0 (MSF) ----
    // On a successful container parse, sweep the lazily-decoded read
    // surface: stream directory, DBI modules/contributions/FileInfo,
    // symbol streams (publics/functions/data), TPI types + typeName,
    // C13 module line programs (moduleLines/lineForOffset), PE-section
    // RVA mapping, and collectImageFunctions signature extraction.
    try {
        Result<PdbFile> pdb = PdbFile::load(std::span<const uint8_t>(buf));
        if (pdb) {
            st.parsedPdb++;
            const auto& streams = pdb->streams();
            for (size_t i = 0; i < streams.size() && i < 24; ++i) {
                (void)pdb->streamData(static_cast<uint32_t>(i));
            }
            const auto& mods = pdb->modules();
            const size_t nMod = std::min<size_t>(mods.size(), 8);
            for (size_t i = 0; i < nMod; ++i) {
                (void)pdb->moduleFileBegin(static_cast<uint32_t>(i));
                (void)pdb->moduleFileCount(static_cast<uint32_t>(i));
                (void)pdb->moduleSourceFiles(static_cast<uint32_t>(i));
                // Lazily decodes the module's C13 line program.
                if (const PdbModuleLines* ml =
                        pdb->moduleLines(static_cast<uint32_t>(i))) {
                    if (!ml->lines.empty()) {
                        const PdbLineEntry& e = ml->lines.front();
                        (void)pdb->lineForOffset(
                            static_cast<uint32_t>(i), e.section,
                            e.offset);
                    }
                }
            }
            (void)pdb->sourceFiles();
            for (const PdbSectionContribution& c : pdb->contributions()) {
                (void)pdb->rvaOf(c.section, c.offset);
                (void)pdb->imageOffsetOf(c.section, c.offset);
            }
            for (const PdbSymbol& s : pdb->publics()) {
                (void)PdbFile::identName(s.name);
            }
            for (const PdbSymbol& s : pdb->functions()) {
                (void)PdbFile::identName(s.name);
            }
            const auto& types = pdb->types();
            const size_t nTy = std::min<size_t>(types.size(), 16);
            for (size_t i = 0; i < nTy; ++i) {
                (void)pdb->typeName(static_cast<uint32_t>(i));
            }
            // Derived probe indices exercise out-of-range type lookups.
            uint32_t ti = 0;
            if (buf.size() >= 4) {
                for (int i = 0; i < 4; i++) ti |= uint32_t(buf[i]) << (8 * i);
            }
            (void)pdb->typeName(ti);
            (void)pdb->typeName(ti + 0x1000, 8);
            // collectImageFunctions: signature extraction over publics.
            std::unordered_map<uint64_t, std::string> fnames;
            std::unordered_map<uint64_t, PdbSignature> fsigs;
            pdb->collectImageFunctions(0x400000, fnames, fsigs);
        }
    } catch (...) {
    }

    mark("ar / COFF archive ----");
    // ---- ar / COFF archive ----
    // On a successful member-table parse, sweep memberBytes() (bounded)
    // and memberPath() for thin members — exercises BSD "#1/" names,
    // "//" string-table refs, symbol-table flags, and thin-path
    // resolution against the archive's directory.
    try {
        Result<ArchiveFile> ar = ArchiveFile::parse(
            std::vector<uint8_t>(buf.begin(), buf.end()), tmpBin);
        if (ar) {
            st.parsedArchive++;
            const auto& mem = ar->members();
            const size_t nMem = std::min<size_t>(mem.size(), 16);
            for (size_t i = 0; i < nMem; ++i) {
                (void)ar->memberBytes(i);
                if (mem[i].thin) (void)ar->memberPath(mem[i]);
            }
        }
    } catch (...) {
    }

    mark("Go pclntab ");
    // ---- Go pclntab (raw bytes) ----
    // On a successful decode, exercise the retained-region query API:
    // functionAt/functionContaining binary searches, lineForPC over
    // pcfile/pcln pc-value tables, and metadata accessors.
    try {
        Result<GoPclnTab> tab =
            GoPclnTab::parse(std::span<const uint8_t>(buf), std::nullopt);
        if (tab) {
            st.parsedPcln++;
            const auto& fns = tab->functions();
            const size_t nFn = std::min<size_t>(fns.size(), 8);
            for (size_t i = 0; i < nFn; ++i) {
                (void)tab->functionAt(fns[i].entry);
                (void)tab->functionContaining(fns[i].entry);
                (void)tab->lineForPC(fns[i].entry);
                if (fns[i].end > fns[i].entry)
                    (void)tab->lineForPC(fns[i].end - 1);
            }
            if (!fns.empty()) {
                (void)tab->functionAt(fns.back().entry + 1);
                (void)tab->lineForPC(fns.back().entry + 1);
            }
            (void)tab->version();
            (void)tab->quantum();
            (void)tab->ptrSize();
            (void)tab->textStart();
            (void)tab->nfunc();
            (void)tab->nfiles();
            (void)tab->bigEndian();
        }
    } catch (...) {
    }

    mark("DWARF sections ");
    // ---- DWARF sections (mutant bytes as .debug_info/.debug_abbrev/...) ----
    // Call 1 feeds the whole mutant as every section (shared-offset
    // seeds rely on this). Call 2 partitions the buffer into 11 slices
    // so every accepted section slot lives in an independent offset
    // domain — mutations then explore both layouts.
    try {
        (void)parseDwarfSections(
            std::span<const uint8_t>(buf), std::span<const uint8_t>(buf),
            std::span<const uint8_t>(buf), std::span<const uint8_t>(buf),
            std::span<const uint8_t>(buf));
        // Call 2 partitions the buffer into 11 slices so EVERY section
        // slot the parser accepts gets independent offset domains:
        // info/abbrev/str/lineStr/line plus the DWARF5 contribution
        // tables (loclists/addr/loc/strOffsets/rnglists) and the
        // .debug_names accelerator index — strx*/addrx*/loclistx*/
        // rnglistx* forms and the name-index lookup path all see
        // mutant-controlled bytes now.
        if (buf.size() >= 128) {
            const size_t q = buf.size() / 11;
            auto part = [&](size_t i) {
                return std::span<const uint8_t>(
                    buf.data() + i * q,
                    (i == 10) ? buf.size() - i * q : q);
            };
            (void)parseDwarfSections(part(0), part(1), part(2), part(3),
                                     part(4), part(5), part(6), part(7),
                                     part(8), part(9), part(10));
        }
    } catch (...) {
    }

    mark("C11 header parser ");
    // ---- C11 header parser (mutant bytes as "text") ----
    try {
        static TypeFactory tf;
        static bool seeded = [] {
            seedStandardCTypedefs(tf);
            return true;
        }();
        (void)seeded;
        std::string_view text(
            reinterpret_cast<const char*>(buf.data()), buf.size());
        (void)parseCHeader(text, tf);
        st.parsedC++;
    } catch (...) {
    }

    mark("Rust metadata heuristics + pclntab over ");
    // ---- Rust metadata heuristics + pclntab over ProgramView ----
    try {
        Result<BinaryImage> img = BinaryImage::load(tmpBin);
        if (img) {
            ImageProgramView view(*img);
            (void)fingerprintRust(view);
            (void)looksLikeRust(view);
            RustSliceOptions opts;
            (void)recoverStringSlices(view, opts);
            (void)GoPclnTab::parse(view);
        }
    } catch (...) {
    }

    mark(".reproj database ");
    // ---- .reproj database (SQLite via ReprojDb) ----
    // open() runs pragmas + schema DDL + the meta version probe; when the
    // mutant is a real database we also sweep the read surface (table
    // scans, point queries, undo-stack probes) and a bounded set of
    // analyst writes + undo/redo so loggedWrite/rowJson/applyDelta and the
    // prepared-statement readers see attacker-influenced rows.
    try {
        {
            std::ofstream f(tmpDb, std::ios::binary | std::ios::trunc);
            f.write(reinterpret_cast<const char*>(buf.data()),
                    static_cast<std::streamsize>(buf.size()));
        }
        Result<ReprojDb> db = ReprojDb::open(tmpDb);
        if (db) {
            st.parsedReproj++;
            // Derive probe addresses/strings from the mutant bytes.
            uint64_t a = 0;
            if (buf.size() >= 8) {
                for (int i = 0; i < 8; i++) a |= uint64_t(buf[i]) << (8 * i);
            }
            const Addr probe = static_cast<Addr>(a);
            std::string nm;
            nm.reserve(32);
            for (size_t i = 0; i < buf.size() && nm.size() < 32; i++) {
                const uint8_t c = buf[i];
                nm += (c >= 0x20 && c < 0x7F) ? char(c) : '_';
            }
            if (nm.empty()) nm = "fuzz";
            (void)db->tableCounts();
            (void)db->getMeta("schema_version");
            auto fnRows = db->functions();
            if (fnRows) {
                const size_t nFn = std::min<size_t>(fnRows->size(), 8);
                for (size_t i = 0; i < nFn; ++i) {
                    // Malformed functions.proto blobs are attacker-controlled
                    // input to the --db-decompile extras codec; parse the
                    // first few here as well as scanning the raw rows.
                    (void)db->functionExtras((*fnRows)[i].addr);
                }
            }
            (void)db->symbols();
            (void)db->items();
            (void)db->segments();
            (void)db->bookmarks();
            (void)db->patches();
            (void)db->canUndo();
            (void)db->canRedo();
            (void)db->undoName();
            (void)db->redoName();
            (void)db->getItem(probe);
            (void)db->getFunction(probe);
            (void)db->symbolsAt(probe);
            (void)db->xrefsFrom(probe);
            (void)db->xrefsTo(probe);
            (void)db->commentsAt(probe);
            (void)db->commentsInRange(0, ~uint64_t{0});
            (void)db->itemsInRange(0, ~uint64_t{0});
            (void)db->segmentBytes(1);
            (void)db->readBytes(probe, 16);
            // Bounded write surface: exercises transactions, undo logging
            // (rowJson/rowToJson/applyJsonRow) and delta replay.
            (void)db->addComment(probe, kCommentEol, nm);
            (void)db->addBookmark(probe, nm);
            (void)db->addXref(probe, probe + 4, kXrefCall);
            Symbol sym;
            sym.addr = probe;
            sym.name = nm;
            sym.kind = SymbolKind::Label;
            (void)db->upsertSymbol(sym);
            (void)db->setComment(probe, kCommentPre, nm);
            (void)db->undo();
            (void)db->redo();
            // Deep import/export surface, sampled because SQLite row
            // rewrites are the most expensive part of this block. The
            // mutant supplies the database state; canonical tiny inputs
            // carry the operation past the trivially-invalid-input gate:
            // importFromImage clears/repopulates every image-derived
            // table inside one logged transaction, toImage rebuilds
            // segments/symbols/relocations/source bytes, exportPatchedBinary
            // replays the patch layer, and importProject exercises the
            // functions.proto extras serializer. Errors are expected.
            if (reprojDeepSample) {
                ++st.reprojDeep;
                BinaryImage seedImg = makeReprojSeedImage();
                (void)db->importFromImage(seedImg);
                if (auto rebuilt = db->toImage()) {
                    (void)rebuilt->sha256();
                    (void)rebuilt->fingerprint();
                    (void)rebuilt->readU32(0x1000);
                    (void)rebuilt->sectionBytes(".text");
                }
                (void)db->exportPatchedBinary(tmpExport);
                std::remove(tmpExport.c_str());
                ProjectData seedProject = makeReprojSeedProject();
                (void)db->importProject(seedProject);
                if (auto fns = db->functions()) {
                    const size_t nFn = std::min<size_t>(fns->size(), 4);
                    for (size_t i = 0; i < nFn; ++i)
                        (void)db->functionExtras((*fns)[i].addr);
                }
            }
            (void)db->close();
        }
    } catch (...) {
    }

    mark(".retrace trace file ");
    // ---- .retrace trace file (TLV + FNV checksum; fuzz-hardened) ----
    // Mutations that keep the "DCRTRACE" magic get their checksum
    // re-fixed in mutate(), so these reach the TLV section parser.
    try {
        Result<TraceData> tr = loadTrace(tmpBin);
        if (tr) st.parsedTrace++;
    } catch (...) {
    }

    mark(".retypes type archive ");
    // ---- .retypes type archive ("RTYP" binary records) ----
    // On a successful parse, serialize the rebuilt TypeFactory back to
    // canonical bytes and re-parse: the serialize->parse->serialize
    // fixpoint claim plus materialization of fuzz-influenced records.
    try {
        Result<RetypesArchive> rt = parseRetypes(buf);
        if (rt) {
            st.parsedRetypes++;
            Result<std::vector<uint8_t>> ser = serializeRetypes(rt->tf);
            if (ser) {
                Result<RetypesArchive> rt2 = parseRetypes(*ser);
                if (rt2) st.retypesRoundTrips++;
            }
        }
    } catch (...) {
    }

    // Optional bisection knobs: FUZZ_NO_DECODE skips the multi-arch
    // decode/format/lift block, FUZZ_DECODE_ARCH=<id> limits it to one
    // backend (rv32|rv64|x64|arm64). For crash isolation only.
    mark("arch decode/format/lift ");
    // ---- IArchBackend decode -> formatDecoded -> liftDecoded ----
    // Streams the mutant bytes through every linked backend (RV32, RV64,
    // x86-64, AArch64): decode consumes insn-length bytes per step, so
    // truncated/garbage tails exercise the short-read and undecodable
    // paths. Capped per backend to keep the harness fast.
    try {
        const IArchBackend* all[] = {
            &rv32Backend(), &rv64Backend(), &x64Backend(), &arm64Backend()};
        const FuzzEnv onlyEnv = fuzzEnv("FUZZ_DECODE_ARCH");
        const char* only = onlyEnv.set ? onlyEnv.val.c_str() : nullptr;
        std::vector<const IArchBackend*> kBackends;
        for (const IArchBackend* be : all) {
            if (!only || std::strcmp(only, be->archInfo().name.c_str()) == 0)
                kBackends.push_back(be);
        }
        if (fuzzEnv("FUZZ_NO_DECODE").set) kBackends.clear();
        auto runStream = [&](std::span<const uint8_t> bytes, Addr base) {
            for (const IArchBackend* be : kBackends) {
                std::span<const uint8_t> rest = bytes;
                Addr pc = base;
                for (int n = 0; n < 24 &&
                                rest.size() >= be->minInsnBytes(); ++n) {
                    Result<DecodedInsn> d = be->decode(rest, pc);
                    if (!d) break;
                    const size_t used = d->bytes.size();
                    if (used == 0 || used > rest.size() ||
                        used > be->maxInsnBytes()) break;
                    (void)be->formatDecoded(*d);
                    (void)be->liftDecoded(*d);
                    st.insnsDecoded++;
                    rest = rest.subspan(used);
                    pc += used;
                }
            }
        };
        runStream(std::span<const uint8_t>(buf), 0x10000);
        // A second pass from a mutant-derived offset diversifies the
        // byte alignment each ISA sees.
        if (buf.size() > 96) {
            const size_t off = 16 + (buf[0] % (buf.size() - 80));
            runStream(std::span<const uint8_t>(buf.data() + off,
                                               buf.size() - off),
                      0x20000 + off);
        }
    } catch (...) {
    }

    mark("decompile smoke ");
    // ---- decompile-smoke: buildFunction -> passes -> structurer -> emit
    // on mutant bytes as an instruction stream (synthetic ProgramView,
    // arch rotated RV32/RV64/X64/AARCH64) — the post-lift pipeline the
    // decode sweep above never reaches. Bounded: <=2 KiB code, one fn.
    const bool noDec = fuzzEnv("FUZZ_NO_DECOMPILE").set;
    if (!noDec) {
        try {
            decompileSmoke(buf, st);
        } catch (...) {
        }
    }

    mark("emu step + gdb64 ");
    // ---- Arm64Emu / X64Emu stepping + 64-bit GdbEmu/RSP adapters ----
    // The RV32 Emulator/GdbRspServer surface is covered in the
    // ElfFile block above; these two engines had NO fuzz coverage.
    // Mutant bytes are mapped as an instruction stream and stepped
    // (decode -> lift -> exec per insn), then wrapped in
    // Arm64GdbEmu/X64GdbEmu for the adapter reg/mem/step glue plus a
    // bounded RSP packet sweep. Prime tables point the integer regs
    // and all k-mask regs into the mapped data window so loads/stores
    // — including EVEX masked Scatters — resolve rather than fault.
    const bool noEmu = fuzzEnv("FUZZ_NO_EMU").set;
    if (!noEmu && buf.size() >= 16) {
        try {
            const size_t cap = std::min<size_t>(buf.size(), 8192);
            const std::span<const uint8_t> code(buf.data(), cap);
            const std::vector<std::pair<uint32_t, uint64_t>> x64Prime = {
                // GPRs (Zydis order ids 1..16; id 5 = rsp left to
                // mapStack/reset) all aimed into the data window.
                {1, 0x700800}, {2, 0x701000}, {3, 0x700400},
                {4, 0x700800}, {6, 0x700C00}, {7, 0x700800},
                {8, 0x700800}, {9, 0x700800}, {10, 0x700800},
                {11, 0x700800}, {12, 0x700800}, {13, 0x700800},
                {14, 0x700800}, {15, 0x700800}, {16, 0x700800},
                // k0..k7 writemasks all-ones -> masked stores/scatters
                // take every lane.
                {0x680, ~0ull}, {0x681, ~0ull}, {0x682, ~0ull},
                {0x683, ~0ull}, {0x684, ~0ull}, {0x685, ~0ull},
                {0x686, ~0ull}, {0x687, ~0ull},
            };
            const std::vector<std::pair<uint32_t, uint64_t>> a64Prime = {
                // x0..x7 (ids 1..8) into the data window; sp comes
                // from mapStack/reset.
                {1, 0x700800}, {2, 0x701000}, {3, 0x700400},
                {4, 0x700800}, {5, 0x700800}, {6, 0x700C00},
                {7, 0x700800}, {8, 0x700800},
            };
            fuzzImageEmu<X64Emu, X64GdbEmu>(code, 0x400000, 0x400000,
                                           x64Prime, buf, st);
            fuzzImageEmu<Arm64Emu, Arm64GdbEmu>(code, 0x400000, 0x400000,
                                               a64Prime, buf, st);
            // Second slice from a mutant-derived offset for alignment
            // diversity (A64 fetch is unaligned-tolerant here but real
            // streams stay 4-aligned in practice).
            if (buf.size() > 96) {
                const size_t off = 8 + (buf[0] % (buf.size() - 64));
                const size_t n = std::min<size_t>(buf.size() - off, 8192);
                const std::span<const uint8_t> c2(buf.data() + off, n);
                fuzzImageEmu<X64Emu, X64GdbEmu>(c2, 0x400000 + off,
                                               0x400000 + off, x64Prime,
                                               buf, st);
                fuzzImageEmu<Arm64Emu, Arm64GdbEmu>(
                    c2, 0x400000 + (off & ~size_t{3}),
                    0x400000 + (off & ~size_t{3}), a64Prime, buf, st);
            }
        } catch (...) {
        }
    }

    mark(".reproj project file ");
    // ---- .reproj project file ("DCPJ" versioned TLV sections) ----
    try {
        Result<ProjectData> pj = loadProject(tmpBin);
        if (pj) st.parsedProject++;
    } catch (...) {
    }

    mark(".reops collab sidecar ");
    // ---- .reops collab sidecar (JSON-lines op log) ----
    // SyncEngine::loadLog parses every line (two-phase: a corrupt line
    // fails the whole load) and records valid ops without applying.
    try {
        SyncEngine eng("fuzz");
        Result<size_t> n = eng.loadLog(tmpBin);
        if (n) st.parsedReops++;
    } catch (...) {
    }

    mark("script engine ");
    // ---- dc::script ScriptContext facade (include/dc/script.hpp) ----
    // There is no --script file format; the untrusted surface is the
    // image/db the context opens. open() = BinaryImage::load + arch
    // gate; queries exercise symbol resolution, search, attachDb's
    // fingerprint gate, xrefs, and ONE bounded decompile (smallest
    // known function <= 4 KiB) so the pass chain sees mutant bytes
    // without unbounded runtime. openReproj() gives the image-less
    // ReprojDb-backed context over the same mutant bytes.
    const bool noScript = fuzzEnv("FUZZ_NO_SCRIPT").set;
    try {
        if (!noScript) {
        if (auto ctx = ScriptContext::open(tmpBin)) {
            st.parsedScript++;
            // Symbol-driven queries (functions/functionAt/findFunction/
            // decompile) all funnel into Impl::resolve -> functions() ->
            // ensureDiscovered(), which runs a full discoverFunctions
            // CFG traversal on STRIPPED images — unbounded on mutants.
            // Gate them on the image carrying a symbol table; the
            // cheap queries (search/xrefs/attachDb) still run always.
            // The gate mirrors ImageProgramView::functions() — only
            // kind==Function symbols with a nonzero value land in
            // functionPtrs_ (Labels are dropped there), so
            // ensureDiscovered() takes its early-out instead of
            // running discoverFunctions on mutant garbage.
            const bool hasSyms = std::any_of(
                ctx->image().symbols.begin(), ctx->image().symbols.end(),
                [](const ImageSymbol& s) {
                    return s.kind == SymbolKind::Function && s.value != 0;
                });
            std::vector<ScriptFunctionInfo> fns;
            if (hasSyms) {
                fns = ctx->functions();
                const size_t nf = std::min<size_t>(fns.size(), 8);
                for (size_t i = 0; i < nf; ++i) {
                    (void)ctx->functionAt(fns[i].addr);
                }
                (void)ctx->findFunction("main");
            }
            (void)ctx->search("str:main");
            // attachDb: exercises the image_sha256 fingerprint gate and
            // the db-open path against the same mutant as a database.
            // Each attempt is a full ReprojDb::open (sqlite open+DDL),
            // so sample on ~1/2 of mutants that reach this point.
            if ((buf.empty() || (buf[0] & 1) == 0)) {
                (void)ctx->attachDb(tmpDb);
            }
            if (ctx->hasDb()) {
                st.scriptDb++;
                (void)ctx->xrefs(Addr{0});
                if (hasSyms) {
                    // Bounded decompile: smallest nonzero-sized function.
                    uint64_t best = ~uint64_t{0};
                    std::string bestName;
                    for (const ScriptFunctionInfo& fi : fns) {
                        if (fi.size != 0 && fi.size < best) {
                            best = fi.size;
                            bestName = fi.name;
                        }
                    }
                    if (!bestName.empty() && best <= 0x1000) {
                        (void)ctx->decompile(bestName);
                    }
                }
            }
        }
        // openReproj() runs a full ReprojDb::open (sqlite open + schema
        // DDL) — the .reproj block above already pays that cost once per
        // mutant, so sample this path on ~1/8 of mutants (first byte)
        // to keep the smoke test inside its time budget.
        if (!buf.empty() && (buf[0] & 7) == 0) {
            if (auto rc = ScriptContext::openReproj(tmpDb)) {
                st.scriptDb++;
                (void)rc->functions();
                (void)rc->findFunction("main");
            }
        }
        }
    } catch (...) {
    }

    mark("--rpc JSON-lines wire format ");
    // ---- --rpc JSON-lines wire format (dc::rpcproto) ----
    // Each '\n'-separated line goes through rpcHandleLine with a stub
    // dispatcher that exercises the param accessors; the whole buffer is
    // also tried as a single line. Response frames are re-serialized via
    // jsonDump so the emitter sees fuzzed values too.
    try {
        const std::string text(
            reinterpret_cast<const char*>(buf.data()), buf.size());
        size_t start = 0;
        for (int i = 0; i < 64; ++i) {
            const size_t nl = text.find('\n', start);
            const std::string line =
                (nl == std::string::npos)
                    ? text.substr(start)
                    : text.substr(start, nl - start);
            start = (nl == std::string::npos) ? text.size() + 1 : nl + 1;
            if (line.find_first_not_of(" \t\r") == std::string::npos)
                continue;
            Json resp = rpcHandleLine(line, rpcStubDispatch);
            (void)jsonDump(resp);
            st.parsedRpc++;
            if (nl == std::string::npos) break;
        }
    } catch (...) {
    }

    std::remove(tmpBin.c_str());
    std::remove(tmpDb.c_str());
    std::remove(tmpSig.c_str());
    std::remove(tmpSig2.c_str());
    std::remove(tmpExport.c_str());
    std::remove((tmpDb + "-wal").c_str());
    std::remove((tmpDb + "-shm").c_str());
}

// Preserve the current mutant so a hard crash leaves a repro file.
void saveCurrent(const std::vector<uint8_t>& buf) {
    std::ofstream f("fuzz-current.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(buf.data()),
            static_cast<std::streamsize>(buf.size()));
}

uint64_t fnv1a(const std::vector<uint8_t>& b) {
    uint64_t h = 14695981039346656037ull;
    for (uint8_t c : b) { h ^= c; h *= 1099511628211ull; }
    return h;
}

#if defined(_WIN32)
// Last-resort crash reporter: prints the faulting address plus a
// symbolized stack so fuzz crashes are diagnosable without a debugger.
// Installed only when FUZZ_CRASHTRACE is set (keeps normal runs quiet).
LONG WINAPI fuzzCrashHandler(EXCEPTION_POINTERS* ep) {
    std::fprintf(stderr,
                 "\n*** CRASH code=0x%08lx addr=%p base=%p rva=0x%llx "
                 "info0=%p info1=%p ***\n",
                 ep->ExceptionRecord->ExceptionCode,
                 ep->ExceptionRecord->ExceptionAddress,
                 GetModuleHandleW(nullptr),
                 (unsigned long long)(
                     reinterpret_cast<uintptr_t>(
                         ep->ExceptionRecord->ExceptionAddress) -
                     reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr))),
                 ep->ExceptionRecord->NumberParameters > 0
                     ? reinterpret_cast<void*>(ep->ExceptionRecord
                                                   ->ExceptionInformation[0])
                     : nullptr,
                 ep->ExceptionRecord->NumberParameters > 1
                     ? reinterpret_cast<void*>(ep->ExceptionRecord
                                                   ->ExceptionInformation[1])
                     : nullptr);
    void* frames[64];
    const USHORT n = CaptureStackBackTrace(0, 64, frames, nullptr);
    HANDLE proc = GetCurrentProcess();
    SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_DEFERRED_LOADS |
                  SYMOPT_UNDNAME);
    if (SymInitialize(proc, nullptr, TRUE)) {
        for (USHORT i = 0; i < n; ++i) {
            char store[sizeof(SYMBOL_INFO) + 512];
            auto* si = reinterpret_cast<SYMBOL_INFO*>(store);
            si->SizeOfStruct = sizeof(SYMBOL_INFO);
            si->MaxNameLen = 512;
            DWORD64 disp = 0;
            if (SymFromAddr(proc, reinterpret_cast<DWORD64>(frames[i]),
                            &disp, si)) {
                std::fprintf(stderr, "  #%02u %s+0x%llx\n", i, si->Name,
                             (unsigned long long)disp);
            } else {
                std::fprintf(stderr, "  #%02u %p\n", i, frames[i]);
            }
        }
        SymCleanup(proc);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

void usage(const char* argv0) {
    std::cerr
        << "usage: " << argv0
        << " [--iterations N] [--max-len B] [--seed S]"
        << " [--corpus-dir DIR]... [file ...]\n"
        << "  Mutates corpus seeds and feeds each mutant through the\n"
        << "  untrusted-input parsers. A crash leaves fuzz-current.bin\n"
        << "  (the mutant) plus the last 'iter=' progress line.\n";
}

}  // namespace

int main(int argc, char** argv) {
#if defined(_WIN32)
    if (fuzzEnv("FUZZ_CRASHTRACE").set) {
        SetUnhandledExceptionFilter(fuzzCrashHandler);
    }
#endif
    uint64_t iterations = 10000;
    size_t maxLen = 1u << 20;
    uint64_t seed = 0xC0FFEE;
    std::vector<fs::path> corpusPaths;

    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto need = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                std::cerr << name << " requires a value\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--iterations") iterations = std::strtoull(need("--iterations"), nullptr, 10);
        else if (a == "--max-len") maxLen = std::strtoull(need("--max-len"), nullptr, 10);
        else if (a == "--seed") seed = std::strtoull(need("--seed"), nullptr, 10);
        else if (a == "--corpus-dir") corpusPaths.emplace_back(need("--corpus-dir"));
        else if (a == "--help" || a == "-h") { usage(argv[0]); return 0; }
        else corpusPaths.emplace_back(a);
    }

    // Build the corpus: synthetic seeds first, then user corpus.
    std::vector<std::vector<uint8_t>> corpus = syntheticSeeds();
    for (const auto& p : corpusPaths) collectFrom(p, maxLen, corpus);
    if (corpus.empty()) {
        std::cerr << "empty corpus\n";
        return 2;
    }
    std::cerr << "corpus: " << corpus.size() << " seeds, "
              << iterations << " iterations, seed=" << seed
              << ", max-len=" << maxLen << "\n";

    Rng rng(seed);
    Stats st;
    // FUZZ_FEED=<file>: bypass mutation and feed the exact bytes through
    // feedAll once per iteration (repro mode for a preserved mutant).
    std::vector<uint8_t> fed;
    const FuzzEnv feedEnv = fuzzEnv("FUZZ_FEED");
    if (feedEnv.set) {
        std::ifstream ff(feedEnv.val, std::ios::binary);
        fed.assign(std::istreambuf_iterator<char>(ff),
                   std::istreambuf_iterator<char>());
        iterations = 1;
        std::cerr << "FUZZ_FEED: " << fed.size() << " bytes\n";
    }
    for (uint64_t it = 0; it < iterations; it++) {
        std::vector<uint8_t> buf;
        if (!fed.empty() || feedEnv.set) {
            buf = fed;
        } else {
            const auto& s = corpus[static_cast<size_t>(rng.below(corpus.size()))];
            buf = mutate(s, rng, maxLen);
        }
        saveCurrent(buf);
        // Deep .reproj import/export is sampled deterministically every
        // fourth mutant. Do not key this on input bytes: valid SQLite
        // databases share a fixed magic/page layout, so byte-keyed
        // sampling can unintentionally make the deep path unreachable
        // for exactly the well-formed seeds it is meant to exercise.
        feedAll(buf, st, (it & 3) == 0);
        if ((it & 0xFF) == 0xFF || it + 1 == iterations) {
            std::cerr << "iter=" << (it + 1) << "/" << iterations
                      << " corpus=" << corpus.size()
                      << " img=" << st.parsedImage << " elf=" << st.parsedElf
                      << " pdb=" << st.parsedPdb << " ar=" << st.parsedArchive
                      << " pcln=" << st.parsedPcln << " reprot=" << st.parsedReproj
                      << " trace=" << st.parsedTrace
                      << " proj=" << st.parsedProject
                      << " retypes=" << st.parsedRetypes
                      << " reops=" << st.parsedReops
                      << " rpc=" << st.parsedRpc
                      << " insns=" << st.insnsDecoded
                      << " rtrt=" << st.retypesRoundTrips
                      << " sig=" << st.parsedSig
                      << " sigrt=" << st.sigRoundTrips
                      << " sigm=" << st.sigMatches
                      << " sigb=" << st.sigBuilt
                      << " script=" << st.parsedScript
                      << " sdb=" << st.scriptDb
                      << " gdb=" << st.gdbDispatches
                      << " emu=" << st.emuRuns
                      << " esteps=" << st.emuSteps
                      << " egdb=" << st.emuGdbDispatches
                      << " dec=" << st.decompRuns
                      << "/" << st.decompEmits
                      << " (fail " << st.decompFails << ")"
                      << " dwfq=" << st.dwarfQueries
                      << " rdeep=" << st.reprojDeep << "\n";
        }
    }
    std::remove("fuzz-current.bin");
    std::cerr << "done: " << iterations << " mutants, no crash\n";
    return 0;
}
