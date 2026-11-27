// RV32 execution-differential runner (oracle side of rv32_exec_difftest).
//
// tests/rv32_exec_difftest.py generates random RV32IMC program cases,
// writes them as binary case files, and executes each under TWO engines:
//   (a) Unicorn Engine (QEMU) RV32 — the external semantic oracle, and
//   (b) this runner — the libdc interpreter (src/interp.cpp stepInsn over a
//       flat memory image).
// This program implements side (b). For every case file it prints the
// post-execution machine state (outcome class, pc, GPR file, memory hash)
// in a fixed text format that the Python harness parses and compares.
//
// Case file format (all integers little-endian):
//   u32 magic        = 0x52564631 ("RVF1")
//   u32 mem_base     base address of the single flat memory region
//   u32 mem_size     region size in bytes (must be a multiple of 4)
//   u32 code_off     offset inside the region where code bytes are placed
//   u32 code_len     code length in bytes
//   u32 regs[32]     initial GPR file (x0 is forced to 0)
//   u32 step_limit   max instructions to execute
//   u32 mem_seed     deterministic memory-fill seed (see fillPattern)
//   u32 exec_size    bytes at the region start that are executable
//                    (instruction fetches beyond it fault, mirroring the
//                    Python side's UC_PROT_READ|WRITE-only mapping)
//   u8  code[code_len]
//
// Memory fill (shared with the Python side): the region is filled with
// fmix32(seed + i * 0x9E3779B9) per 32-bit word i (a index-computable
// integer hash, identical in C++ and Python), then the code bytes are
// overlaid at mem_base + code_off.
//
// Usage: rv32_emu_run <case-file-or-dir> [...]
// A directory argument processes every regular file inside it (sorted by
// name). Output blocks are delimited by "=== <name>" / "END" lines.

#include "dc/interp.hpp"
#include "dc/riscv.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kMagic = 0x52564631u;  // "RVF1"
constexpr uint32_t kGolden = 0x9E3779B9u;

uint32_t fmix32(uint32_t h) {
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    h *= 0xC2B2AE35u;
    h ^= h >> 16;
    return h;
}

// Deterministic per-word fill shared with rv32_exec_difftest.py.
uint32_t fillWord(uint32_t seed, uint32_t i) {
    return fmix32(seed + i * kGolden);
}

// Flat byte-addressed memory: one contiguous region, little-endian
// multi-byte accesses composed byte-by-byte (mirrors Emulator::read/write
// permissiveness — unaligned accesses are allowed).
struct FlatMem : dc::MemAccess {
    uint32_t base = 0;
    std::vector<uint8_t> bytes;
    // [0, execSize) of the region is executable; instruction fetches
    // (reads starting exactly at fetchPc) into the non-exec tail fail,
    // matching the Unicorn side's UC_PROT_READ|WRITE-only mapping. Data
    // reads/writes are unaffected. fetchPc is refreshed by the caller
    // before every stepInsn call.
    uint32_t execSize = 0;
    uint32_t fetchPc = 0;

    bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
        out = 0;
        if (size == 0 || size > 4) return false;
        if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
        const bool isFetch = addr == fetchPc;
        for (uint32_t i = 0; i < size; ++i) {
            const uint64_t a = static_cast<uint64_t>(addr) + i;
            if (a < base || a - base >= bytes.size()) return false;
            if (isFetch && execSize != 0 && a - base >= execSize)
                return false;  // fetch from non-executable memory
            out |= static_cast<uint32_t>(bytes[static_cast<size_t>(a - base)])
                   << (8 * i);
        }
        return true;
    }

    bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
        if (size == 0 || size > 4) return false;
        if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
        // Validate the whole range before committing (no partial stores).
        for (uint32_t i = 0; i < size; ++i) {
            const uint64_t a = static_cast<uint64_t>(addr) + i;
            if (a < base || a - base >= bytes.size()) return false;
        }
        for (uint32_t i = 0; i < size; ++i) {
            const uint64_t a = static_cast<uint64_t>(addr) + i;
            bytes[static_cast<size_t>(a - base)] =
                static_cast<uint8_t>(val >> (8 * i));
        }
        return true;
    }
};

uint64_t fnv1a(const std::vector<uint8_t>& v) {
    uint64_t h = 14695981039346656037ull;
    for (uint8_t b : v) {
        h ^= b;
        h *= 1099511628211ull;
    }
    return h;
}

// Refine a stepInsn -1 fault into a subclass for diagnostics. The Python
// side compares only the coarse class (all of these are "fault"), so this
// is best-effort: FETCH = insn bytes not readable, INSN = encoding the
// decompiler's decoder rejects, DATA = everything else (bad load/store).
const char* faultClass(dc::Sim& s, FlatMem& mem) {
    uint32_t hw;
    if (!mem.read(s.pc, 2, hw)) return "FETCH";
    if ((hw & 3u) == 3u) {
        uint32_t w;
        if (!mem.read(s.pc, 4, w)) return "FETCH";
        dc::Insn insn;
        if (!dc::decodeInsn(s.pc, w, insn).ok) return "INSN";
        return "DATA";
    }
    dc::Insn insn;
    if (!dc::decodeInsn(s.pc, hw, insn).ok) return "INSN";
    return "DATA";
}

struct CaseResult {
    std::string outcome;
    uint32_t pc = 0;
    uint64_t steps = 0;
    uint32_t regs[32] = {};
    uint64_t memhash = 0;
};

bool g_trace = false;

bool runCase(const std::string& path, CaseResult& res, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        err = "cannot open";
        return false;
    }
    std::vector<uint8_t> blob((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    // Header: magic + mem_base + mem_size + code_off + code_len (5 u32)
    // + regs[32] + step_limit + mem_seed + reserved = 40 u32 = 160 bytes.
    constexpr size_t kOffRegs = 20;
    constexpr size_t kOffStepLimit = 20 + 32 * 4;
    constexpr size_t kOffMemSeed = kOffStepLimit + 4;
    constexpr size_t kOffExecSize = kOffMemSeed + 4;
    constexpr size_t kCodeOff = kOffExecSize + 4;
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
    if (rd32(0) != kMagic) {
        err = "bad magic";
        return false;
    }
    const uint32_t memBase = rd32(4);
    const uint32_t memSize = rd32(8);
    const uint32_t codeOff = rd32(12);
    const uint32_t codeLen = rd32(16);
    if (memSize == 0 || memSize % 4 != 0 ||
        static_cast<uint64_t>(codeOff) + codeLen > memSize ||
        blob.size() < kCodeOff + codeLen) {
        err = "bad header";
        return false;
    }
    FlatMem mem;
    mem.base = memBase;
    mem.bytes.assign(memSize, 0);
    const uint32_t seed = rd32(kOffMemSeed);
    for (uint32_t i = 0; i < memSize / 4; ++i) {
        const uint32_t w = fillWord(seed, i);
        const size_t o = static_cast<size_t>(i) * 4;
        mem.bytes[o] = static_cast<uint8_t>(w);
        mem.bytes[o + 1] = static_cast<uint8_t>(w >> 8);
        mem.bytes[o + 2] = static_cast<uint8_t>(w >> 16);
        mem.bytes[o + 3] = static_cast<uint8_t>(w >> 24);
    }
    const uint8_t* code = blob.data() + kCodeOff;
    std::memcpy(mem.bytes.data() + codeOff, code, codeLen);
    mem.execSize = rd32(kOffExecSize);
    if (mem.execSize > memSize) mem.execSize = memSize;
    // Mirror the Python side: poison the executable head outside the
    // program with 0xFF (invalid encoding on both engines) so wild
    // branches fault identically instead of executing fill-pattern
    // garbage where the two decoders legitimately disagree on hints.
    const uint64_t execEnd = std::min<uint64_t>(mem.execSize, memSize);
    for (uint64_t o = 0; o < execEnd; ++o) {
        if (o < codeOff || o >= codeOff + codeLen)
            mem.bytes[static_cast<size_t>(o)] = 0xFF;
    }

    dc::Sim sim;
    for (uint32_t i = 0; i < 32; ++i)
        sim.regs[i] = rd32(kOffRegs + i * 4);
    sim.regs[0] = 0;
    sim.pc = static_cast<uint32_t>(static_cast<uint64_t>(memBase) + codeOff);
    const uint32_t limit = rd32(kOffStepLimit);

    int rc = 0;
    // stepInsn returns 0 per executed insn; the loop ends on halt/fault/
    // budget/syscall. Passing `limit` as the budget makes the (limit+1)-th
    // call return -2 without executing.
    while (true) {
        mem.fetchPc = static_cast<uint32_t>(sim.pc);
        const uint32_t pcBefore = static_cast<uint32_t>(sim.pc);
        rc = dc::stepInsn(sim, mem, limit);
        if (g_trace)
            std::fprintf(stderr, "TRACE %08x -> rc=%d pc=%08x\n",
                         pcBefore, rc, static_cast<uint32_t>(sim.pc));
        if (rc != 0) break;
    }

    res.pc = static_cast<uint32_t>(sim.pc);
    res.steps = sim.steps;
    std::memcpy(res.regs, sim.regs, sizeof(res.regs));
    res.regs[0] = 0;
    res.memhash = fnv1a(mem.bytes);
    switch (rc) {
        case 1: res.outcome = "HALT"; break;
        case -2: res.outcome = "BUDGET"; break;
        case -3: res.outcome = "TRAP"; break;
        default: res.outcome = faultClass(sim, mem); break;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: rv32_emu_run <case-file-or-dir> [...]\n");
        return 2;
    }
    std::vector<std::string> files;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--trace") == 0) {
            g_trace = true;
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
            std::printf("PC %08x\n", r.pc);
            std::printf("STEPS %llu\n",
                        static_cast<unsigned long long>(r.steps));
            std::printf("REGS");
            for (uint32_t v : r.regs) std::printf(" %08x", v);
            std::printf("\nMEMHASH %016llx\n",
                        static_cast<unsigned long long>(r.memhash));
        }
        std::printf("END\n");
    }
    return failures == 0 ? 0 : 1;
}
