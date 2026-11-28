// x86-64 execution-differential runner (oracle side of
// x64_exec_difftest).
//
// tests/x64_exec_difftest.py generates random x86-64 programs, writes
// them as binary case files, and executes each under TWO engines:
//   (a) Unicorn Engine (UC_ARCH_X86/UC_MODE_64) — the external
//       semantic oracle, and
//   (b) this runner — the libdc X64Emu interpreter
//       (src/x64_interp.cpp: decode -> x64Backend().liftDecoded ->
//       interpret) over a flat memory image.
// This program implements side (b). For every case file it prints the
// post-execution machine state (outcome class, pc, GPR file, packed
// EFLAGS subset, memory hash) in a fixed text format that the Python
// harness parses and compares.
//
// Case file format (all integers little-endian):
//   u32 magic        = 0x58363446 ("X64F")
//   u32 reserved     = 0
//   u64 mem_base     base address of the single flat memory region
//   u64 mem_size     region size in bytes
//   u64 code_off     offset inside the region where code bytes are placed
//   u64 code_len     code length in bytes
//   u64 gprs[16]     initial rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15
//                    (the X64Emu::gpr() index order; rsp is gprs[4].
//                    reset() zeroes every register first, so the lazy
//                    EFLAGS pseudos all start at 0 — matching the
//                    Python side's UC_X86_REG_EFLAGS = 0.)
//   u32 step_limit   max instructions to execute
//   u32 mem_seed     deterministic memory-fill seed (see fillPattern)
//   u64 exec_size    bytes at the region start that are executable
//                    (instruction fetches outside it fault, mirroring
//                    the Python side's RX-vs-RW Unicorn mappings)
//   u8  code[code_len]
//
// Memory fill (shared with the Python side): the region is filled with
// fmix64(seed + i * 0x9E3779B97F4A7C15) per 64-bit word i (an
// index-computable integer hash, identical in C++ and Python), then the
// code bytes are overlaid at mem_base + code_off.
//
// X64Emu has no execute-permission concept, so the runner enforces the
// exec window itself: before each step() it checks that pc is inside
// [mem_base, mem_base+exec_size); anything else is reported as a fetch
// FAULT (matching the Unicorn side's UC_PROT_EXEC mapping). The exec
// head outside the generated program is poisoned with 0x90 (NOP) on
// both engines, so wild control flow slides into a deterministic
// NOP sled -> BUDGET or exec-window FAULT identically on both sides.
// pc == haltPc (0x7fff0000) is checked first and reported as HALT,
// mirroring reset()'s sentinel-return convention (the generator's
// terminator pushes the sentinel and rets to it).
//
// Usage: x64_emu_run <case-file-or-dir> [...]
// A directory argument processes every regular file inside it (sorted by
// name). Output blocks are delimited by "=== <name>" / "END" lines.

#include "dc/arch_backend.hpp"
#include "dc/x64_interp.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kMagic = 0x58363446u;  // "X64F"
constexpr uint64_t kGolden = 0x9E3779B97F4A7C15ull;

uint64_t fmix64(uint64_t h) {
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ull;
    h ^= h >> 33;
    return h;
}

// Deterministic per-word fill shared with x64_exec_difftest.py.
uint64_t fillWord(uint32_t seed, uint64_t i) {
    return fmix64(static_cast<uint64_t>(seed) + i * kGolden);
}

uint64_t fnv1a(const std::vector<uint8_t>& v) {
    uint64_t h = 14695981039346656037ull;
    for (uint8_t b : v) {
        h ^= b;
        h *= 1099511628211ull;
    }
    return h;
}

struct CaseResult {
    std::string outcome;
    uint64_t pc = 0;
    uint64_t steps = 0;
    uint64_t regs[16] = {};   // rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15
    uint64_t eflags = 0;      // packed CF|PF<<2|ZF<<6|SF<<7|DF<<10|OF<<11
    uint64_t memhash = 0;
    bool smc = false;        // a store modified the exec region
};

bool g_trace = false;
bool g_dump = false;    // --dump: per-step full reg state on stderr
std::string g_dumpmem;  // --dumpmem <dir>: write <name>.mem per case
std::vector<uint8_t> g_lastImg;
uint64_t g_lastBase = 0;

// Refine a step() -1 stop into a subclass for diagnostics. The Python
// side compares only the coarse class (all of these are "fault"), so
// this is best-effort: FETCH = pc outside the exec window or bytes not
// readable, INSN = encoding x64Backend().decode rejects, DATA =
// everything else (bad load/store/fetch-adjacent address).
const char* faultClass(dc::X64Emu& emu, uint64_t pc,
                       uint64_t execLo, uint64_t execHi) {
    if (pc < execLo || pc >= execHi) return "FETCH";
    uint8_t buf[15];
    size_t n = 0;
    for (; n < sizeof(buf); ++n) {
        uint64_t b = 0;
        if (!emu.read(pc + n, 1, b)) break;
        buf[n] = static_cast<uint8_t>(b);
    }
    if (n == 0) return "FETCH";
    const auto decoded = dc::x64Backend().decode(
        std::span<const uint8_t>(buf, n), pc);
    if (!decoded.ok) return "INSN";
    return "DATA";
}

// Pack the six modeled EFLAGS bits into their architectural positions so
// the Python side can mask-compare against Unicorn's UC_X86_REG_EFLAGS
// (mask 0xCC5: CF|PF|ZF|SF|DF|OF — AF and the rest are unmodeled).
uint64_t packEflags(const dc::X64Emu& emu) {
    uint64_t f = 0;
    if (emu.flagCF()) f |= 0x001;
    if (emu.flagPF()) f |= 0x004;
    if (emu.flagZF()) f |= 0x040;
    if (emu.flagSF()) f |= 0x080;
    if (emu.flagDF()) f |= 0x400;
    if (emu.flagOF()) f |= 0x800;
    return f;
}

bool runCase(const std::string& path, CaseResult& res, std::string& err) {
    g_lastImg.clear();
    g_lastBase = 0;
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        err = "cannot open";
        return false;
    }
    std::vector<uint8_t> blob((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    // Header layout (offsets):
    //   0  u32 magic, 4 u32 reserved
    //   8  u64 mem_base, 16 u64 mem_size, 24 u64 code_off, 32 u64 code_len
    //   40 u64 gprs[16] (rax..r15 in gpr() order)
    //   168 u32 step_limit, 172 u32 mem_seed
    //   176 u64 exec_size
    //   184 code bytes
    constexpr size_t kOffBase = 8;
    constexpr size_t kOffSize = 16;
    constexpr size_t kOffCodeOff = 24;
    constexpr size_t kOffCodeLen = 32;
    constexpr size_t kOffRegs = 40;
    constexpr size_t kOffStepLimit = 168;
    constexpr size_t kOffMemSeed = 172;
    constexpr size_t kOffExecSize = 176;
    constexpr size_t kCodeOff = 184;
    if (blob.size() < kCodeOff) {
        err = "file too small";
        return false;
    }
    auto rd32 = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(blob[off]) |
               (static_cast<uint32_t>(blob[off + 1]) << 8) |
               (static_cast<uint32_t>(blob[off + 2]) << 16) |
               (static_cast<uint32_t>(blob[off + 3]) << 24);
    };
    auto rd64 = [&](size_t off) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<uint64_t>(blob[off + i]) << (8 * i);
        return v;
    };
    if (rd32(0) != kMagic) {
        err = "bad magic";
        return false;
    }
    const uint64_t memBase = rd64(kOffBase);
    const uint64_t memSize = rd64(kOffSize);
    const uint64_t codeOff = rd64(kOffCodeOff);
    const uint64_t codeLen = rd64(kOffCodeLen);
    if (memSize == 0 || codeOff + codeLen > memSize ||
        blob.size() < kCodeOff + codeLen) {
        err = "bad header";
        return false;
    }

    // Build the flat image: deterministic fill, code overlay, then poison
    // the executable head outside the program with 0x90 (NOP) so wild
    // branches slide through a deterministic sled into the exec-window
    // fault (or the step budget) identically on both engines — unlike
    // random fill bytes, a NOP can never decode differently.
    std::vector<uint8_t> img(memSize, 0);
    const uint32_t seed = rd32(kOffMemSeed);
    for (uint64_t i = 0; i < memSize / 8; ++i) {
        const uint64_t w = fillWord(seed, i);
        const size_t o = static_cast<size_t>(i) * 8;
        for (int b = 0; b < 8; ++b)
            img[o + b] = static_cast<uint8_t>(w >> (8 * b));
    }
    const uint8_t* code = blob.data() + kCodeOff;
    std::memcpy(img.data() + codeOff, code, codeLen);
    uint64_t execSize = rd64(kOffExecSize);
    if (execSize > memSize) execSize = memSize;
    const uint64_t execEnd = std::min<uint64_t>(execSize, memSize);
    for (uint64_t o = 0; o < execEnd; ++o) {
        if (o < codeOff || o >= codeOff + codeLen)
            img[static_cast<size_t>(o)] = 0x90;
    }

    dc::X64Emu emu;
    if (!emu.map(memBase, img.data(), img.size())) {
        err = "map failed";
        return false;
    }
    const uint64_t haltPc = emu.haltPc();   // 0x7fff0000 sentinel
    emu.reset(memBase + codeOff);           // clears regs, sets pc
    for (uint32_t i = 0; i < 16; ++i)
        emu.setGpr(i, rd64(kOffRegs + i * 8));  // rax..r15 (rsp = idx 4)
    const uint32_t limit = rd32(kOffStepLimit);
    const uint64_t execLo = memBase;
    const uint64_t execHi = memBase + execEnd;

    std::string outcome;
    while (true) {
        const uint64_t pc = emu.pc();
        // Budget is checked before the halt sentinel to mirror Unicorn's
        // emu_start(count=N): after exactly N instructions it stops with
        // BUDGET even if the next pc is the halt address.
        if (emu.steps() >= limit) {
            outcome = "BUDGET";
            break;
        }
        if (pc == haltPc) {
            outcome = "HALT";
            break;
        }
        // X64Emu has no exec permission: enforce the exec window here.
        // Unaligned pc is meaningless for x86 (any byte offset is a
        // valid instruction boundary), so only the window matters.
        if (pc < execLo || pc >= execHi) {
            outcome = faultClass(emu, pc, execLo, execHi);
            break;
        }
        if (g_dump) {
            std::fprintf(stderr, "DUMP %016llx",
                         static_cast<unsigned long long>(emu.pc()));
            for (uint32_t i = 0; i < 16; ++i)
                std::fprintf(stderr, " %016llx",
                             static_cast<unsigned long long>(emu.gpr(i)));
            std::fprintf(stderr, " %x\n",
                         static_cast<unsigned>(packEflags(emu)));
        }
        const int rc = emu.step(limit);
        if (g_trace)
            std::fprintf(stderr, "TRACE %llx -> rc=%d pc=%llx\n",
                         static_cast<unsigned long long>(pc), rc,
                         static_cast<unsigned long long>(emu.pc()));
        if (rc == 0) continue;
        switch (rc) {
            case 1:  outcome = "HALT"; break;
            case -2: outcome = "BUDGET"; break;
            case -3: outcome = "TRAP"; break;
            case -4: outcome = "UNSUP";
                     if (g_trace)
                         std::fprintf(stderr, "ERR %s\n",
                                      emu.lastError().c_str());
                     break;
            default: outcome = faultClass(emu, emu.pc(), execLo, execHi);
                     break;
        }
        break;
    }

    res.pc = emu.pc();
    res.steps = emu.steps();
    for (uint32_t i = 0; i < 16; ++i) res.regs[i] = emu.gpr(i);
    res.eflags = packEflags(emu);
    // Final memory image: map() copies into emu regions, so read the
    // post-execution bytes back (stores must be reflected in the hash).
    std::vector<uint8_t> finalImg;
    for (const auto& r : emu.regions()) {
        if (r.base == memBase && r.bytes.size() == img.size()) {
            finalImg = r.bytes;
            break;
        }
    }
    if (finalImg.empty()) finalImg = img;   // defensive; shouldn't happen
    // Self-modifying-code detector: any write into the exec head means
    // subsequent fetches saw different bytes than the generator intended.
    // dc has no translation blocks so it executes the modified bytes
    // once and "correctly", but Unicorn's TB restart makes the same
    // case diverge for harness reasons — the difftest skips these.
    if (finalImg.size() >= execEnd) {
        for (uint64_t o = 0; o < execEnd; ++o) {
            if (img[static_cast<size_t>(o)] !=
                finalImg[static_cast<size_t>(o)]) {
                res.smc = true;
                break;
            }
        }
    }
    res.memhash = fnv1a(finalImg);
    res.outcome = outcome;
    g_lastImg = finalImg;
    g_lastBase = memBase;
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: x64_emu_run <case-file-or-dir> [...]\n");
        return 2;
    }
    std::vector<std::string> files;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--trace") == 0) {
            g_trace = true;
            continue;
        }
        if (std::strcmp(argv[i], "--dump") == 0) {
            g_dump = true;
            continue;
        }
        if (std::strcmp(argv[i], "--dumpmem") == 0 && i + 1 < argc) {
            g_dumpmem = argv[++i];
            continue;
        }
        std::error_code ec;
        const std::filesystem::path p(argv[i]);
        if (std::filesystem::is_directory(p, ec)) {
            for (const auto& e : std::filesystem::directory_iterator(p, ec)) {
                if (e.is_regular_file(ec)) files.push_back(e.path().string());
            }
        } else {
            files.push_back(p.string());
        }
    }
    std::sort(files.begin(), files.end());
    if (files.empty()) {
        std::fprintf(stderr, "no case files found\n");
        return 2;
    }
    int failures = 0;
    for (const auto& path : files) {
        CaseResult r;
        std::string err;
        const std::string name =
            std::filesystem::path(path).filename().string();
        std::printf("=== %s\n", name.c_str());
        if (!runCase(path, r, err)) {
            std::printf("ERROR %s\n", err.c_str());
            ++failures;
        } else {
            std::printf("OUTCOME %s\n", r.outcome.c_str());
            std::printf("PC %016llx\n",
                        static_cast<unsigned long long>(r.pc));
            std::printf("STEPS %llu\n",
                        static_cast<unsigned long long>(r.steps));
            std::printf("REGS");
            for (uint64_t v : r.regs) std::printf(" %016llx",
                static_cast<unsigned long long>(v));
            std::printf(" %x\n", static_cast<unsigned>(r.eflags));
            std::printf("MEMHASH %016llx\n",
                        static_cast<unsigned long long>(r.memhash));
            std::printf("SMC %d\n", r.smc ? 1 : 0);
        }
        if (!g_dumpmem.empty() && !g_lastImg.empty()) {
            const std::filesystem::path out =
                std::filesystem::path(g_dumpmem) /
                (name + ".mem");
            std::ofstream mf(out, std::ios::binary);
            mf.write(reinterpret_cast<const char*>(g_lastImg.data()),
                     static_cast<std::streamsize>(g_lastImg.size()));
        }
        std::printf("END\n");
    }
    return failures == 0 ? 0 : 1;
}
