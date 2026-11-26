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
//   ReprojDb::open(path)      .reproj SQLite database open
//   loadTrace(path)           .retrace TLV trace file (checksum re-fixed
//                             by the mutator so TLV mutations get deep)
//   parseRetypes(bytes)       .retypes binary type archive ("RTYP")
//   loadProject(path)         .reproj project file ("DCPJ" TLV sections)
//   SyncEngine::loadLog(path) .reops JSON-lines collab op log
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

#include "dc/archive.hpp"
#include "dc/cheader.hpp"
#include "dc/collab.hpp"
#include "dc/db.hpp"
#include "dc/dwarf.hpp"
#include "dc/elf.hpp"
#include "dc/gdbrsp.hpp"
#include "dc/gopcln.hpp"
#include "dc/image.hpp"
#include "dc/interp.hpp"
#include "dc/pdb.hpp"
#include "dc/project.hpp"
#include "dc/retrace.hpp"
#include "dc/retypes.hpp"
#include "dc/rpcproto.hpp"
#include "dc/rust.hpp"
#include "dc/typefactory.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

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
    // Go pclntab magics (LE u32 at offset 0).
    for (uint32_t m : {0xFFFFFFFBu, 0xFFFFFFFAu, 0xFFFFFFF0u, 0xFFFFFFF1u}) {
        std::vector<uint8_t> g(64, 0);
        g[0] = m & 0xFF; g[1] = (m >> 8) & 0xFF;
        g[2] = (m >> 16) & 0xFF; g[3] = (m >> 24) & 0xFF;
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
    "DCRTRACE", "RTYP", "DCPJ",
};
constexpr size_t kMagicLens[] = {4, 2, 4, 8, 8, 4, 4, 4, 4, 4, 4, 4, 28, 16,
                                 8, 4, 4};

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
        const int op = static_cast<int>(rng.below(18));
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
             parsedReops = 0, parsedRpc = 0;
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

void feedAll(const std::vector<uint8_t>& buf, Stats& st) {
    const bool trace = std::getenv("FUZZ_TRACE") != nullptr;
    auto mark = [&](const char* tag) {
        if (trace) std::cerr << "  [" << tag << "]\n";
    };
    const std::string tmpBin = "fuzz-tmp.bin";
    const std::string tmpDb = "fuzz-tmp.reproj";

    // Write the mutant once; path-based loaders share it.
    {
        std::ofstream f(tmpBin, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(buf.data()),
                static_cast<std::streamsize>(buf.size()));
    }

    mark("BinaryImage");
    // ---- BinaryImage::load: format sniffing + materialization ----
    try {
        Result<BinaryImage> img = BinaryImage::load(tmpBin);
        if (img) {
            st.parsedImage++;
            ImageProgramView view(*img);
            (void)view;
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
                (void)parseDwarf(*elf);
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
        }
    } catch (...) {
    }

    mark("PDB 7.0 ");
    // ---- PDB 7.0 (MSF) ----
    try {
        Result<PdbFile> pdb = PdbFile::load(std::span<const uint8_t>(buf));
        if (pdb) st.parsedPdb++;
    } catch (...) {
    }

    mark("ar / COFF archive ----");
    // ---- ar / COFF archive ----
    try {
        Result<ArchiveFile> ar = ArchiveFile::parse(
            std::vector<uint8_t>(buf.begin(), buf.end()), tmpBin);
        if (ar) st.parsedArchive++;
    } catch (...) {
    }

    mark("Go pclntab ");
    // ---- Go pclntab (raw bytes) ----
    try {
        Result<GoPclnTab> tab =
            GoPclnTab::parse(std::span<const uint8_t>(buf), std::nullopt);
        if (tab) st.parsedPcln++;
    } catch (...) {
    }

    mark("DWARF sections ");
    // ---- DWARF sections (mutant bytes as .debug_info/.debug_abbrev/...) ----
    try {
        (void)parseDwarfSections(
            std::span<const uint8_t>(buf), std::span<const uint8_t>(buf),
            std::span<const uint8_t>(buf), std::span<const uint8_t>(buf),
            std::span<const uint8_t>(buf));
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
            (void)db->functions();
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
    try {
        Result<RetypesArchive> rt = parseRetypes(buf);
        if (rt) st.parsedRetypes++;
    } catch (...) {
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
    for (uint64_t it = 0; it < iterations; it++) {
        const auto& s = corpus[static_cast<size_t>(rng.below(corpus.size()))];
        std::vector<uint8_t> buf = mutate(s, rng, maxLen);
        saveCurrent(buf);
        feedAll(buf, st);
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
                      << " gdb=" << st.gdbDispatches << "\n";
        }
    }
    std::remove("fuzz-current.bin");
    std::cerr << "done: " << iterations << " mutants, no crash\n";
    return 0;
}
