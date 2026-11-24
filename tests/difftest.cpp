// Differential test: independent RV32IMC+Zbb/Zba/Zbs/Zbkb/Zbc/Zbkx/Zbp/
// Zicond interpreter vs the decompiled C.
//
// This file deliberately shares NO code with libdc: the ELF parser, decoder
// and interpreter are reimplemented from the RISC-V spec so a bug in the
// decompiler cannot cancel out against an identical bug in the reference.
//
// The decompiled fixture (decompiled.o, built by run_differential.py with
// -Dmain=dc_main) is linked in. Its `sp`/`ra` initializers are patched to read
// dc_sp_init/dc_ra_init, which this driver sets to a real low-address stack
// region so the emitted pointer arithmetic dereferences valid memory. Both
// execution sides share that region; after each case the return value (a0)
// and a hash of the stack window must match.
//
// Usage: difftest <fixture.elf> [--cases N] [--seed S]

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#endif

// ---------------------------------------------------------------------------
// Decompiled functions (C linkage; only `main` was renamed to dc_main).
// ---------------------------------------------------------------------------
extern "C" {
int32_t add(int32_t a0, int32_t a1);
int32_t max(int32_t a0, int32_t a1);
int32_t sum_to(int32_t a0);
int32_t dc_main(void);
int32_t wrap(void);
int32_t divzero(void);
int32_t mulhigh(int32_t a0, int32_t a1);
int32_t tail(void);
int32_t ifelse(int32_t a0, int32_t a1);
int32_t loopbreak(int32_t a0);
int32_t loopcont(int32_t a0);
int32_t nested(int32_t a0, int32_t a1, int32_t a2);
int32_t loopexit(int32_t a0);
int32_t locals(int32_t a0, int32_t a1);
int32_t keepslot(int32_t a0);
int32_t byteframe(int32_t a0);
int32_t rvc(int32_t a0, int32_t a1);
int32_t rvc2(void);
int32_t rvbranch(int32_t a0);
int32_t idioms(int32_t a0);
int32_t deadcall(int32_t a0);
void poke(int32_t a1, int32_t a2);
int32_t switchfn(int32_t a0);
int32_t swoff(int32_t a0);
int32_t computed(int32_t a0);
int32_t deadstore(int32_t a0);
int32_t livestore(int32_t a0);
int32_t callstore(int32_t a2);
int32_t xblock(int32_t a0, int32_t a1);
int32_t narrow(int32_t a1);
int32_t swjoin(int32_t a0);
int32_t parr(int32_t a0, int32_t a1);
uint8_t parrb(int32_t a1);
int32_t fldx(int32_t a0, int32_t a1);
int32_t catb(int32_t a0, int32_t a1);
int32_t swif(int32_t a0);
int32_t sdiv(int32_t a0);
int32_t guard(int32_t a0, int32_t a1);
uint32_t retu32(uint32_t a0);
uint32_t callu32(uint32_t a0);
int32_t absld(void);
uint8_t msgld(void);
int32_t callmax(void);
int32_t callsum(void);
int32_t mulhu(int32_t a0, int32_t a1);
int32_t mulhsu(int32_t a0, int32_t a1);
int32_t nestloop(int32_t a0);
int32_t structfn(int32_t a0, int32_t a1);
int32_t callmaxv(int32_t a0, int32_t a1);
uint32_t ustash(uint32_t a0, int32_t * a1);
uint32_t wrapustash(uint32_t a0, int32_t a1);
uint32_t tailustash(uint32_t a0, int32_t a1);
uint32_t midustash(uint32_t a0, int32_t a1);
uint32_t deepustash(uint32_t a0, int32_t a1);
extern int32_t dc_sp_init;
extern int32_t dc_ra_init;
}

int32_t dc_sp_init = 0;
int32_t dc_ra_init = 0;

namespace {

constexpr uint32_t STACK_SIZE = 0x10000;
constexpr uint32_t RA_SENTINEL = 0x7fff0000;  // interpreter halts when pc lands here
constexpr uint64_t STEP_BUDGET = 2000000;

uint8_t* g_stack = nullptr;
uint32_t g_stack_base = 0;
uint32_t g_stack_top = 0;

bool allocStack() {
#ifdef _WIN32
    const uint32_t hints[] = {0x20000000, 0x10000000, 0x30000000, 0x40000000};
    for (uint32_t h : hints) {
        void* p = VirtualAlloc(reinterpret_cast<LPVOID>(static_cast<uintptr_t>(h)), STACK_SIZE,
                               MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p && reinterpret_cast<uintptr_t>(p) + STACK_SIZE <= 0x80000000ull) {
            g_stack = static_cast<uint8_t*>(p);
            g_stack_base = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p));
            break;
        }
    }
#else
    void* p = mmap(reinterpret_cast<void*>(0x20000000), STACK_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (p != MAP_FAILED && reinterpret_cast<uintptr_t>(p) + STACK_SIZE <= 0x80000000ull) {
        g_stack = static_cast<uint8_t*>(p);
        g_stack_base = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p));
    }
#endif
    if (!g_stack) return false;
    g_stack_top = g_stack_base + STACK_SIZE - 16;
    dc_sp_init = static_cast<int32_t>(g_stack_top);
    dc_ra_init = static_cast<int32_t>(RA_SENTINEL);
    return true;
}

// ---------------------------------------------------------------------------
// Minimal independent ELF32 parser: loadable image + function symbols.
// ---------------------------------------------------------------------------
struct Image {
    uint32_t base = 0;
    std::vector<uint8_t> bytes;
    std::unordered_map<std::string, uint32_t> funcs;
};

Image g_img;

uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

bool loadImage(const char* path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::vector<uint8_t> d((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (d.size() < 52 || d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F' ||
        d[4] != 1 || d[5] != 1 || rd16(d.data() + 18) != 243) {
        return false;
    }
    const uint32_t shoff = rd32(d.data() + 32);
    const uint16_t shentsize = rd16(d.data() + 46);
    const uint16_t shnum = rd16(d.data() + 48);
    if (shentsize < 40 || shnum == 0 ||
        static_cast<size_t>(shoff) + static_cast<size_t>(shentsize) * shnum > d.size()) {
        return false;
    }
    struct Sec { uint32_t type, flags, addr, offset, size, link, entsize; };
    std::vector<Sec> secs;
    for (uint16_t i = 0; i < shnum; ++i) {
        const uint8_t* p = d.data() + shoff + static_cast<size_t>(i) * shentsize;
        secs.push_back({rd32(p + 4), rd32(p + 8), rd32(p + 12), rd32(p + 16), rd32(p + 20),
                        rd32(p + 24), rd32(p + 36)});
    }
    uint32_t lo = 0xffffffffu, hi = 0;
    for (const auto& s : secs) {
        if ((s.flags & 0x2) && s.type != 8 && s.addr != 0 && s.size != 0) {
            if (s.addr < lo) lo = s.addr;
            if (s.addr + s.size > hi) hi = s.addr + s.size;
        }
    }
    if (lo > hi || hi - lo > (64u << 20)) return false;  // refuse absurd images
    g_img.base = lo;
    g_img.bytes.assign(hi - lo, 0);
    for (const auto& s : secs) {
        if ((s.flags & 0x2) && s.type != 8 && s.addr != 0 && s.size != 0 &&
            static_cast<size_t>(s.offset) + s.size <= d.size()) {
            std::memcpy(g_img.bytes.data() + (s.addr - lo), d.data() + s.offset, s.size);
        }
    }
    for (const auto& s : secs) {
        if (s.type != 2 || s.link >= secs.size()) continue;  // SHT_SYMTAB
        const auto& str = secs[s.link];
        if (static_cast<size_t>(str.offset) + str.size > d.size()) continue;
        const uint32_t entsize = s.entsize ? s.entsize : 16;
        if (entsize < 16 || static_cast<size_t>(s.offset) + s.size > d.size()) continue;
        for (uint32_t off = 0; off + entsize <= s.size; off += entsize) {
            const uint8_t* p = d.data() + s.offset + off;
            if ((p[12] & 0x0f) != 2 || rd16(p + 14) == 0) continue;  // STT_FUNC
            const uint32_t nameOff = rd32(p);
            if (nameOff >= str.size) continue;
            // Bound the NUL scan: a non-terminated strtab tail must not
            // read past the image buffer.
            const char* nb = reinterpret_cast<const char*>(d.data() + str.offset + nameOff);
            const char* ne = reinterpret_cast<const char*>(d.data() + str.offset + str.size);
            const char* nul = static_cast<const char*>(
                memchr(nb, 0, static_cast<size_t>(ne - nb)));
            if (!nul) continue;
            std::string name(nb, nul);
            g_img.funcs[name] = rd32(p + 4);
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Interpreter memory: stack region is shared with the native side; the image
// is read-only. Anything else faults.
// ---------------------------------------------------------------------------
bool memRead(uint32_t addr, uint32_t size, uint32_t& out) {
    out = 0;
    for (uint32_t i = 0; i < size; ++i) {
        const uint32_t a = addr + i;
        uint8_t b;
        if (a >= g_stack_base && a < g_stack_base + STACK_SIZE) {
            b = g_stack[a - g_stack_base];
        } else if (a >= g_img.base && a < g_img.base + g_img.bytes.size()) {
            b = g_img.bytes[a - g_img.base];
        } else {
            return false;
        }
        out |= static_cast<uint32_t>(b) << (8 * i);
    }
    return true;
}

bool memWrite(uint32_t addr, uint32_t size, uint32_t val) {
    for (uint32_t i = 0; i < size; ++i) {
        const uint32_t a = addr + i;
        if (a >= g_stack_base && a < g_stack_base + STACK_SIZE) {
            g_stack[a - g_stack_base] = static_cast<uint8_t>(val >> (8 * i));
        } else {
            return false;  // no stores into the image in this fixture
        }
    }
    return true;
}

struct Sim {
    uint32_t regs[32] = {};
    uint32_t pc = 0;
    uint64_t steps = 0;
};

// Independent RV32C expander (reference side; deliberately written in a
// different style than the decompiler's). Returns false for reserved,
// RV64-only, and floating-point encodings.
bool expandC(uint16_t h, uint32_t& w) {
    const auto sext = [](uint32_t v, int bits) -> int32_t {
        return static_cast<int32_t>(v << (32 - bits)) >> (32 - bits);
    };
    const auto mkR = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto mkI = [](int32_t imm, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
        return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto mkS = [](int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
        const uint32_t u = imm & 0xfff;
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((u & 31) << 7) | 0x23;
    };
    const auto mkB = [](int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
        const uint32_t u = imm & 0x1fff;
        return (((u >> 12) & 1) << 31) | (((u >> 5) & 63) << 25) | (rs2 << 20) | (rs1 << 15) |
               (f3 << 12) | (((u >> 1) & 15) << 8) | (((u >> 11) & 1) << 7) | 0x63;
    };
    const auto mkJ = [](int32_t imm, uint32_t rd) {
        const uint32_t u = imm & 0x1fffff;
        return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) | (((u >> 11) & 1) << 20) |
               (((u >> 12) & 0xff) << 12) | (rd << 7) | 0x6f;
    };
    const auto jImm = [&]() -> int32_t {
        return sext((((h >> 12) & 1) << 11) | (((h >> 11) & 1) << 4) | (((h >> 9) & 3) << 8) |
                    (((h >> 8) & 1) << 10) | (((h >> 7) & 1) << 6) | (((h >> 6) & 1) << 7) |
                    (((h >> 3) & 7) << 1) | (((h >> 2) & 1) << 5), 12);
    };
    const uint32_t q = h & 3, f3 = (h >> 13) & 7;
    const uint32_t rdFull = (h >> 7) & 31, rs2Full = (h >> 2) & 31;
    const uint32_t rp = 8 + ((h >> 2) & 7);
    const uint32_t r1p = 8 + ((h >> 7) & 7);
    if (q == 0) {
        const uint32_t imm = (((h >> 10) & 7) << 3) | (((h >> 6) & 1) << 2) | (((h >> 5) & 1) << 6);
        switch (f3) {
            case 0: {
                const uint32_t u = (((h >> 11) & 3) << 4) | (((h >> 7) & 15) << 6) |
                                   (((h >> 6) & 1) << 2) | (((h >> 5) & 1) << 3);
                if (u == 0) return false;
                w = mkI(static_cast<int32_t>(u), 2, 0, rp, 0x13);
                return true;
            }
            case 2: w = mkI(static_cast<int32_t>(imm), r1p, 2, rp, 0x03); return true;
            case 6: w = mkS(static_cast<int32_t>(imm), rp, r1p, 2); return true;
            default: return false;
        }
    }
    if (q == 1) {
        switch (f3) {
            case 0:
                w = mkI(sext((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6), rdFull, 0, rdFull, 0x13);
                return true;
            case 1: w = mkJ(jImm(), 1); return true;
            case 2:
                w = mkI(sext((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6), 0, 0, rdFull, 0x13);
                return true;
            case 3: {
                if (rdFull == 2) {
                    const uint32_t v = (((h >> 12) & 1) << 9) | (((h >> 6) & 1) << 4) |
                                       (((h >> 5) & 1) << 6) | (((h >> 3) & 3) << 7) | (((h >> 2) & 1) << 5);
                    const int32_t imm = sext(v, 10);
                    if (imm == 0) return false;
                    w = mkI(imm, 2, 0, 2, 0x13);
                    return true;
                }
                const int32_t imm = sext((((h >> 12) & 1) << 5) | (((h >> 6) & 1) << 4) |
                                         (((h >> 5) & 1) << 3) | (((h >> 3) & 3) << 1) | ((h >> 2) & 1), 6);
                // c.lui nzimm == 0 is reserved (ratified C spec); only
                // rd == x0 with nonzero imm is a HINT. Matches riscv.cpp.
                if (imm == 0) return false;
                w = (static_cast<uint32_t>(imm) << 12) | (rdFull << 7) | 0x37;
                return true;
            }
            case 4: {
                const uint32_t sub = (h >> 10) & 3;
                const uint32_t sh = (((h >> 12) & 1) << 5) | ((h >> 2) & 31);
                if (sub == 0) {
                    if (h & 0x1000) return false;
                    w = mkI(static_cast<int32_t>(sh), r1p, 5, r1p, 0x13);
                    return true;
                }
                if (sub == 1) {
                    if (h & 0x1000) return false;
                    w = mkI(static_cast<int32_t>(0x400 | sh), r1p, 5, r1p, 0x13);
                    return true;
                }
                if (sub == 2) {
                    w = mkI(sext((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6), r1p, 7, r1p, 0x13);
                    return true;
                }
                if (h & 0x1000) return false;
                switch ((h >> 5) & 3) {
                    case 0: w = mkR(0x20, rp, r1p, 0, r1p, 0x33); return true;
                    case 1: w = mkR(0, rp, r1p, 4, r1p, 0x33); return true;
                    case 2: w = mkR(0, rp, r1p, 6, r1p, 0x33); return true;
                    default: w = mkR(0, rp, r1p, 7, r1p, 0x33); return true;
                }
            }
            case 5: w = mkJ(jImm(), 0); return true;
            case 6:
            case 7: {
                const int32_t imm = sext((((h >> 12) & 1) << 8) | (((h >> 10) & 3) << 3) |
                                         (((h >> 5) & 3) << 6) | (((h >> 3) & 3) << 1) |
                                         (((h >> 2) & 1) << 5), 9);
                w = mkB(imm, 0, r1p, f3 == 6 ? 0 : 1);
                return true;
            }
        }
    }
    if (q == 2) {
        switch (f3) {
            case 0:
                if (h & 0x1000) return false;
                w = mkI(static_cast<int32_t>((h >> 2) & 31), rdFull, 1, rdFull, 0x13);
                return true;
            case 2: {
                if (rdFull == 0) return false;
                const uint32_t imm = (((h >> 12) & 1) << 5) | (((h >> 4) & 7) << 2) | (((h >> 2) & 3) << 6);
                w = mkI(static_cast<int32_t>(imm), 2, 2, rdFull, 0x03);
                return true;
            }
            case 4: {
                if (!(h & 0x1000)) {
                    if (rs2Full == 0) {
                        if (rdFull == 0) return false;
                        w = mkI(0, rdFull, 0, 0, 0x67);
                        return true;
                    }
                    if (rdFull == 0) return false;  // c.mv rd=x0 reserved
                    w = mkR(0, rs2Full, 0, 0, rdFull, 0x33);
                    return true;
                }
                if (rdFull == 0 && rs2Full == 0) { w = 0x00100073; return true; }
                if (rs2Full == 0) { w = mkI(0, rdFull, 0, 1, 0x67); return true; }
                if (rdFull == 0) return false;  // c.add rd=x0 reserved
                w = mkR(0, rs2Full, rdFull, 0, rdFull, 0x33);
                return true;
            }
            case 6: {
                const uint32_t imm = (((h >> 9) & 15) << 2) | (((h >> 7) & 3) << 6);
                w = mkS(static_cast<int32_t>(imm), rs2Full, 2, 2);
                return true;
            }
            default: return false;
        }
    }
    return false;
}

// One instruction. Returns 0 = continue, 1 = halted at RA sentinel,
// -1 = fault, -2 = step budget exceeded.
int step(Sim& s) {
    if (s.pc == RA_SENTINEL) return 1;
    if (++s.steps > STEP_BUDGET) return -2;
    uint32_t hw;
    if (!memRead(s.pc, 2, hw)) return -1;
    uint32_t w;
    uint32_t len;
    if ((hw & 3) == 3) {
        if (!memRead(s.pc, 4, w)) return -1;
        len = 4;
    } else {
        if (!expandC(static_cast<uint16_t>(hw), w)) return -1;
        len = 2;
    }

    const uint32_t op = w & 0x7f;
    const uint32_t rd = (w >> 7) & 31, f3 = (w >> 12) & 7, rs1 = (w >> 15) & 31,
                   rs2 = (w >> 20) & 31, f7 = (w >> 25) & 127;
    const int32_t immI = static_cast<int32_t>(w) >> 20;
    const int32_t immS = ((static_cast<int32_t>(w) >> 20) & ~31) | static_cast<int32_t>((w >> 7) & 31);
    const int32_t immB = ((static_cast<int32_t>(w) >> 19) & ~0xfff) |
                         static_cast<int32_t>(((w >> 7) & 1) << 11) |
                         static_cast<int32_t>(((w >> 25) & 0x3f) << 5) |
                         static_cast<int32_t>(((w >> 8) & 0xf) << 1);
    const int32_t immU = static_cast<int32_t>(w & 0xfffff000u);
    const int32_t immJ = ((static_cast<int32_t>(w) >> 11) & ~0xfffff) |
                         static_cast<int32_t>(((w >> 12) & 0xff) << 12) |
                         static_cast<int32_t>(((w >> 20) & 1) << 11) |
                         static_cast<int32_t>(((w >> 21) & 0x3ff) << 1);

    uint32_t* R = s.regs;
    const uint32_t a = R[rs1], b = R[rs2];
    uint32_t next = s.pc + len;

    switch (op) {
        case 0x37: R[rd] = static_cast<uint32_t>(immU); break;
        case 0x17: R[rd] = s.pc + static_cast<uint32_t>(immU); break;
        case 0x6f:
            R[rd] = next;
            next = s.pc + static_cast<uint32_t>(immJ);
            break;
        case 0x67:
            if (f3 != 0) return -1;
            R[rd] = next;
            next = (a + static_cast<uint32_t>(immI)) & ~1u;
            break;
        case 0x63: {
            bool take = false;
            switch (f3) {
                case 0: take = a == b; break;
                case 1: take = a != b; break;
                case 4: take = static_cast<int32_t>(a) < static_cast<int32_t>(b); break;
                case 5: take = static_cast<int32_t>(a) >= static_cast<int32_t>(b); break;
                case 6: take = a < b; break;
                case 7: take = a >= b; break;
                default: return -1;
            }
            if (take) next = s.pc + static_cast<uint32_t>(immB);
            break;
        }
        case 0x03: {
            // RV32 load funct3: 0=lb 1=lh 2=lw 4=lbu 5=lhu; 3/6/7 are
            // reserved (they are the RV64 ld/lwu/ldu slots).
            if (f3 == 3 || f3 > 5) return -1;
            const uint32_t size = (f3 & 3) == 0 ? 1 : (f3 & 3) == 1 ? 2 : 4;
            uint32_t v;
            if (!memRead(a + static_cast<uint32_t>(immI), size, v)) return -1;
            if (!(f3 & 4) && size < 4 && (v & (1u << (size * 8 - 1)))) {
                v |= ~0u << (size * 8);
            }
            R[rd] = v;
            break;
        }
        case 0x23: {
            const uint32_t size = f3 == 0 ? 1 : f3 == 1 ? 2 : f3 == 2 ? 4 : 0;
            if (size == 0 || !memWrite(a + static_cast<uint32_t>(immS), size, b)) return -1;
            break;
        }
        case 0x13: {
            // Zbb/Zbs/Zbkb immediate and unary bitmanip encodings: funct7
            // plus the low 5 immediate bits select the operation (same
            // dispatch order as src/interp.cpp's stepInsn).
            const uint32_t imm12 = (w >> 20) & 0xfffu;
            const uint32_t sub = imm12 & 0x1fu;
            switch (f3) {
                case 0: R[rd] = a + static_cast<uint32_t>(immI); break;
                case 2: R[rd] = static_cast<int32_t>(a) < immI ? 1 : 0; break;
                case 3: R[rd] = a < static_cast<uint32_t>(immI) ? 1 : 0; break;
                case 4: R[rd] = a ^ static_cast<uint32_t>(immI); break;
                case 6: R[rd] = a | static_cast<uint32_t>(immI); break;
                case 7: R[rd] = a & static_cast<uint32_t>(immI); break;
                case 1:
                    if (f7 == 0) {
                        R[rd] = a << (immI & 31);
                    } else if (f7 == 0x30) {
                        // Zbb unary ops (clz/ctz of 0 yield XLEN = 32).
                        // sub 3 is reserved on RV32 (zext.b is an OP-32
                        // encoding); sext.b/sext.h sign-extend from the
                        // byte/halfword boundary.
                        switch (sub) {
                            case 0: {
                                uint32_t n = 0;
                                for (int i = 31; i >= 0 && !((a >> i) & 1u); --i) ++n;
                                R[rd] = n;
                                break;
                            }
                            case 1: {
                                uint32_t n = 0;
                                for (int i = 0; i < 32 && !((a >> i) & 1u); ++i) ++n;
                                R[rd] = n;
                                break;
                            }
                            case 2: {
                                uint32_t n = 0;
                                for (uint32_t t = a; t; t >>= 1) n += t & 1u;
                                R[rd] = n;
                                break;
                            }
                            case 4:
                                R[rd] = static_cast<uint32_t>(
                                    static_cast<int32_t>(a << 24) >> 24);
                                break;
                            case 5:
                                R[rd] = static_cast<uint32_t>(
                                    static_cast<int32_t>(a << 16) >> 16);
                                break;
                            default: return -1;
                        }
                    } else if (f7 == 0x24) {
                        R[rd] = a & ~(1u << sub);  // bclri
                    } else if (f7 == 0x34) {
                        R[rd] = a ^ (1u << sub);   // binvi
                    } else if (f7 == 0x14) {
                        R[rd] = a | (1u << sub);   // bseti
                    } else if (imm12 == 0x08f) {
                        // zip (Zbkb, RV32 only): rd[2i] = rs1[i],
                        // rd[2i+1] = rs1[i+16]. Spread each 16-bit half
                        // into even bit positions, shift the high half
                        // left by one into the odd positions.
                        auto spread = [](uint32_t v) {
                            v = (v | (v << 8)) & 0x00ff00ffu;
                            v = (v | (v << 4)) & 0x0f0f0f0fu;
                            v = (v | (v << 2)) & 0x33333333u;
                            return (v | (v << 1)) & 0x55555555u;
                        };
                        R[rd] = spread(a & 0xffffu) |
                                (spread((a >> 16) & 0xffffu) << 1);
                    } else {
                        return -1;
                    }
                    break;
                case 5:
                    if (f7 == 0) {
                        R[rd] = a >> (immI & 31);
                    } else if (f7 == 0x20) {
                        R[rd] = static_cast<uint32_t>(static_cast<int32_t>(a) >> (immI & 31));
                    } else if (f7 == 0x30) {
                        // rori: rotate right by shamt; shamt 0 is identity.
                        const uint32_t k = immI & 31;
                        R[rd] = k == 0 ? a : (a >> k) | (a << (32 - k));
                    } else if (f7 == 0x24) {
                        R[rd] = (a >> sub) & 1u;   // bexti
                    } else if (imm12 == 0x287) {
                        // orc.b: per-byte nonzero -> 0xFF mask (SWAR).
                        const uint32_t nib =
                            (a & 0x0f0f0f0fu) | ((a >> 4) & 0x0f0f0f0fu);
                        const uint32_t p = nib | (nib >> 1);
                        const uint32_t q = p | (p >> 2);
                        R[rd] = (q & 0x01010101u) * 0xffu;
                    } else if (imm12 == 0x698) {
                        // rev8: reverse byte order.
                        R[rd] = ((a & 0xffu) << 24) | ((a & 0xff00u) << 8) |
                                ((a >> 8) & 0xff00u) | ((a >> 24) & 0xffu);
                    } else if (imm12 == 0x687) {
                        // brev8 (Zbkb): reverse the bits inside each byte.
                        uint32_t t = ((a & 0x55555555u) << 1) |
                                     ((a >> 1) & 0x55555555u);
                        t = ((t & 0x33333333u) << 2) | ((t >> 2) & 0x33333333u);
                        R[rd] = ((t & 0x0f0f0f0fu) << 4) |
                               ((t >> 4) & 0x0f0f0f0fu);
                    } else if (imm12 == 0x08f) {
                        // unzip (Zbkb, RV32 only): rd[i] = rs1[2i],
                        // rd[i+16] = rs1[2i+1]. Gather even/odd bit pairs
                        // into the low/high halves (part1by2).
                        auto compress = [](uint32_t v) {
                            v = (v | (v >> 1)) & 0x33333333u;
                            v = (v | (v >> 2)) & 0x0f0f0f0fu;
                            v = (v | (v >> 4)) & 0x00ff00ffu;
                            return (v | (v >> 8)) & 0x0000ffffu;
                        };
                        R[rd] = compress(a & 0x55555555u) |
                                (compress((a >> 1) & 0x55555555u) << 16);
                    } else {
                        return -1;
                    }
                    break;
                default: return -1;
            }
            break;
        }
        case 0x33:
            if (f7 == 0) {
                switch (f3) {
                    case 0: R[rd] = a + b; break;
                    case 1: R[rd] = a << (b & 31); break;
                    case 2: R[rd] = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? 1 : 0; break;
                    case 3: R[rd] = a < b ? 1 : 0; break;
                    case 4: R[rd] = a ^ b; break;
                    case 5: R[rd] = a >> (b & 31); break;
                    case 6: R[rd] = a | b; break;
                    case 7: R[rd] = a & b; break;
                }
            } else if (f7 == 0x20) {
                switch (f3) {
                    case 0: R[rd] = a - b; break;
                    case 4: R[rd] = ~(a ^ b); break;          // xnor
                    case 5: R[rd] = static_cast<uint32_t>(static_cast<int32_t>(a) >> (b & 31)); break;
                    case 6: R[rd] = a | ~b; break;            // orn
                    case 7: R[rd] = a & ~b; break;            // andn
                    default: return -1;
                }
            } else if (f7 == 1) {
                const int64_t sa = static_cast<int32_t>(a), sb = static_cast<int32_t>(b);
                switch (f3) {
                    case 0: R[rd] = static_cast<uint32_t>(static_cast<uint64_t>(a) * b); break;
                    case 1: R[rd] = static_cast<uint32_t>((sa * sb) >> 32); break;
                    case 2: R[rd] = static_cast<uint32_t>((sa * static_cast<int64_t>(b)) >> 32); break;
                    case 3: R[rd] = static_cast<uint32_t>((static_cast<uint64_t>(a) * b) >> 32); break;
                    case 4:
                        R[rd] = b == 0 ? 0xffffffffu
                                : (sa == INT32_MIN && sb == -1) ? a
                                : static_cast<uint32_t>(sa / sb);
                        break;
                    case 5: R[rd] = b == 0 ? 0xffffffffu : a / b; break;
                    case 6:
                        R[rd] = b == 0 ? a
                                : (sa == INT32_MIN && sb == -1) ? 0
                                : static_cast<uint32_t>(sa % sb);
                        break;
                    case 7: R[rd] = b == 0 ? a : a % b; break;
                }
            } else if (f7 == 0x05) {
                // Zbc carry-less multiply (funct3 1-3) shares the row with
                // Zbb min/max (funct3 4-7); funct3 0 is reserved.
                if (f3 >= 1 && f3 <= 3) {
                    // 32x32 -> 64 carry-less (GF(2)) product via shift-xor.
                    uint64_t p = 0;
                    uint64_t x = a, y = b;
                    while (y) {
                        if (y & 1) p ^= x;
                        x <<= 1;
                        y >>= 1;
                    }
                    // clmul = bits [31:0], clmulr = bits [62:31],
                    // clmulh = bits [63:32] of the product.
                    R[rd] = f3 == 1 ? static_cast<uint32_t>(p)
                          : f3 == 2 ? static_cast<uint32_t>(p >> 31)
                                    : static_cast<uint32_t>(p >> 32);
                    break;
                }
                // Zbb min/max.
                switch (f3) {
                    case 4:  // min (signed)
                        R[rd] = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? a : b;
                        break;
                    case 5:  // minu
                        R[rd] = a < b ? a : b;
                        break;
                    case 6:  // max (signed)
                        R[rd] = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? b : a;
                        break;
                    case 7:  // maxu
                        R[rd] = a < b ? b : a;
                        break;
                    default: return -1;
                }
            } else if (f7 == 0x10) {
                // Zba shNadd: rd = rs2 + (rs1 << N).
                switch (f3) {
                    case 2: R[rd] = b + (a << 1); break;
                    case 4: R[rd] = b + (a << 2); break;
                    case 6: R[rd] = b + (a << 3); break;
                    default: return -1;
                }
            } else if (f7 == 0x30) {
                // Zbb rotates; shift amount is rs2 & 31, 0 is identity.
                const uint32_t k = b & 31;
                if (f3 == 1) {
                    R[rd] = k == 0 ? a : (a << k) | (a >> (32 - k));
                } else if (f3 == 5) {
                    R[rd] = k == 0 ? a : (a >> k) | (a << (32 - k));
                } else {
                    return -1;
                }
            } else if (f7 == 0x24) {
                // Zbs bclr/bext: bit index is rs2 & 31.
                const uint32_t k = b & 31;
                if (f3 == 1) {
                    R[rd] = a & ~(1u << k);
                } else if (f3 == 5) {
                    R[rd] = (a >> k) & 1u;
                } else {
                    return -1;
                }
            } else if (f7 == 0x34) {
                if (f3 != 1) return -1;
                R[rd] = a ^ (1u << (b & 31));   // binv
            } else if (f7 == 0x14) {
                if (f3 == 1) {
                    R[rd] = a | (1u << (b & 31));   // bset
                } else if (f3 == 2 || f3 == 4 || f3 == 6) {
                    // Zbkx/Zbp xperm.n/b/h: rs1 is a vector of
                    // XLEN/sz elements of sz bits; each sz-bit index
                    // element of rs2 selects the matching element of
                    // rs1, or 0 when the index is out of range.
                    const int szLog2 = f3 == 2 ? 2 : f3 == 4 ? 3 : 4;
                    const uint32_t sz = 1u << szLog2;
                    const uint32_t mask = (1u << sz) - 1;
                    uint32_t r = 0;
                    for (uint32_t i = 0; i < 32; i += sz) {
                        const uint32_t idx = (b >> i) & mask;
                        const uint32_t pos = idx << szLog2;
                        if (pos < 32)
                            r |= ((a >> pos) & mask) << i;
                    }
                    R[rd] = r;
                } else {
                    return -1;
                }
            } else if (f7 == 0x04) {
                // Zbkb pack/packh (zext.h is pack with rs2 = x0).
                if (f3 == 4) {
                    R[rd] = (a & 0xffffu) | ((b & 0xffffu) << 16);
                } else if (f3 == 7) {
                    R[rd] = (a & 0xffu) | ((b & 0xffu) << 8);
                } else {
                    return -1;
                }
            } else if (f7 == 0x07) {
                // Zicond czero.eqz/czero.nez. rs1 (a) is the value, rs2
                // (b) the condition: eqz writes 0 when b == 0, nez when
                // b != 0; otherwise the value passes through.
                if (f3 == 5) {
                    R[rd] = b == 0 ? 0 : a;
                } else if (f3 == 7) {
                    R[rd] = b != 0 ? 0 : a;
                } else {
                    return -1;
                }
            } else {
                return -1;
            }
            break;
        case 0x1b:
            // OP-IMM-32 (RV64 space): only slli.uw is meaningful on RV32 and
            // it is identical to slli (zero-extending a 32-bit value is a
            // no-op). funct6 = 0x02 -> funct7 = 0x04 for a 5-bit shamt.
            if (f3 == 1 && f7 == 0x04) {
                R[rd] = a << (immI & 31);
            } else {
                return -1;
            }
            break;
        case 0x3b:
            // OP-32 (RV64 space): Zba .uw forms; on RV32 the zero-extension
            // of a 32-bit register is a no-op, so they match the plain ops.
            // add.uw is funct7=0x04/f3=0; shNadd.uw is funct7=0x10.
            if (f7 == 0x04 && f3 == 0) {
                R[rd] = a + b;  // add.uw
            } else if (f7 == 0x10) {
                switch (f3) {
                    case 2: R[rd] = b + (a << 1); break;   // sh1add.uw
                    case 4: R[rd] = b + (a << 2); break;   // sh2add.uw
                    case 6: R[rd] = b + (a << 3); break;   // sh3add.uw
                    default: return -1;
                }
            } else {
                return -1;
            }
            break;
        case 0x0f:
            // FENCE.I: funct3 == 1 with every other field zero. FENCE:
            // funct3 == 0 with any pred/succ/fm bits; rs1/rd ignored per
            // spec. Other funct3 stay reserved — mirrors riscv.cpp.
            if (f3 == 1 && rd == 0 && rs1 == 0 && rs2 == 0 && f7 == 0)
                break;
            if (f3 != 0) return -1;
            break;
        default: return -1;
    }
    R[0] = 0;
    s.pc = next;
    return 0;
}

// Machine argument registers modeled by the harness: a0..a7 (x10..x17).
// The decompiler's signature recovery caps parameter lists at the same 8
// integer registers, so every register a function can consume as a
// parameter is exercised differentially.
constexpr int NARGS = 8;

// Returns 0 = returned normally, -1 = fault, -2 = budget.
// args[0..NARGS-1] map to a0..a7; registers the function never reads keep
// their interpreter-zeroed incoming values on both execution sides.
int runSim(Sim& s, uint32_t entry, const int32_t args[NARGS]) {
    std::memset(s.regs, 0, sizeof(s.regs));
    s.regs[2] = g_stack_top;
    s.regs[1] = RA_SENTINEL;
    for (int i = 0; i < NARGS; ++i) s.regs[10 + i] = static_cast<uint32_t>(args[i]);
    s.pc = entry;
    s.steps = 0;
    for (;;) {
        const int rc = step(s);
        if (rc != 0) return rc == 1 ? 0 : rc;
    }
}

uint64_t stackHash() {
    uint64_t h = 1469598103934665603ull;
    // Hash the whole committed stack window, not just the top 64 bytes —
    // frames deeper than 64 bytes must not hide store divergences.
    for (uint32_t a = g_stack_base; a < g_stack_top; ++a) {
        h ^= g_stack[a - g_stack_base];
        h *= 1099511628211ull;
    }
    return h;
}

// ---------------------------------------------------------------------------
// Native side
// ---------------------------------------------------------------------------
struct Target {
    const char* name;
    int arity;     // arity of the decompiled (native) function
    void* fn;
    bool bounded;  // loop function: restrict the input domain
    // Compare stack memory after the run. Functions whose frames are fully
    // promoted to locals (M5) no longer write the stack natively; their
    // machine-level frame writes are dead save/restore by construction, so
    // only the return value is compared.
    bool checkMem;
    // Compare the return value. Void functions (no meaningful a0) leave the
    // native return register undefined, so only their memory effects count.
    bool checkRet;
    // Argument register index (0 = a0) that receives a stack address instead
    // of a random value (-1 = none): pointer-taking functions must
    // dereference shared memory. May address any of a0..a7.
    int ptrArg;
    // Register number of the decompiled function's first C parameter (10 =
    // a0). Functions without an a0 parameter (e.g. void poke(a1, a2)) start
    // at a later register; the native call must shift its arguments to match.
    int argBase;
};

Target targets[] = {
    {"add", 2, reinterpret_cast<void*>(add), false, true, true, -1, 10},
    {"max", 2, reinterpret_cast<void*>(max), false, true, true, -1, 10},
    {"sum_to", 1, reinterpret_cast<void*>(sum_to), true, true, true, -1, 10},
    {"main", 0, reinterpret_cast<void*>(dc_main), false, false, true, -1, 10},
    {"wrap", 0, reinterpret_cast<void*>(wrap), false, true, true, -1, 10},
    {"divzero", 0, reinterpret_cast<void*>(divzero), false, true, true, -1, 10},
    {"mulhigh", 2, reinterpret_cast<void*>(mulhigh), false, true, true, -1, 10},
    {"tail", 0, reinterpret_cast<void*>(tail), false, true, true, -1, 10},
    {"ifelse", 2, reinterpret_cast<void*>(ifelse), false, true, true, -1, 10},
    {"loopbreak", 1, reinterpret_cast<void*>(loopbreak), true, true, true, -1, 10},
    {"loopcont", 1, reinterpret_cast<void*>(loopcont), true, true, true, -1, 10},
    {"nested", 3, reinterpret_cast<void*>(nested), false, true, true, -1, 10},
    {"loopexit", 1, reinterpret_cast<void*>(loopexit), true, true, true, -1, 10},
    {"locals", 2, reinterpret_cast<void*>(locals), false, false, true, -1, 10},
    {"keepslot", 1, reinterpret_cast<void*>(keepslot), false, false, true, -1, 10},
    {"byteframe", 1, reinterpret_cast<void*>(byteframe), false, true, true, -1, 10},
    {"rvc", 2, reinterpret_cast<void*>(rvc), false, false, true, -1, 10},
    // rvc2's frame writes are dead by construction: the slot store's only
    // reader is forwarded away and the ra save/restore pair is eliminated,
    // so the emitted `return add(7, 7)` touches no stack (checkMem false).
    {"rvc2", 0, reinterpret_cast<void*>(rvc2), false, false, true, -1, 10},
    {"rvbranch", 1, reinterpret_cast<void*>(rvbranch), false, true, true, -1, 10},
    {"idioms", 1, reinterpret_cast<void*>(idioms), false, true, true, -1, 10},
    {"deadcall", 1, reinterpret_cast<void*>(deadcall), false, false, true, -1, 10},
    {"poke", 2, reinterpret_cast<void*>(poke), false, true, false, 1, 11},
    {"switchfn", 1, reinterpret_cast<void*>(switchfn), false, true, true, -1, 10},
    // swoff's cases are 5..8; bounded mode feeds those values in its first
    // edge inputs so the offset case labels are exercised natively.
    {"swoff", 1, reinterpret_cast<void*>(swoff), true, true, true, -1, 10},
    // computed's tableless affine dispatch recovers through switch →
    // two-arm CondJump → `return a0 & 1 ? 222 : 111` — recompilable, so it
    // joins the differential harness (it was excluded while it emitted a
    // raw computed goto).
    {"computed", 1, reinterpret_cast<void*>(computed), false, true, true, -1, 10},
    // Memory-store DCE targets. deadstore/livestore write through a pointer
    // into the shared stack window and keep their memory effects (checkMem);
    // eliminating an overwritten store leaves final memory identical.
    // callstore's ra frame is fully promoted (checkMem false, like deadcall);
    // its return value reads the final store, so wrong elimination is caught.
    {"deadstore", 1, reinterpret_cast<void*>(deadstore), false, true, true, 0, 10},
    {"livestore", 1, reinterpret_cast<void*>(livestore), false, true, true, 0, 10},
    {"callstore", 1, reinterpret_cast<void*>(callstore), false, false, true, 2, 12},
    // xblock's a0 is a pointer (ptrArg 0); the store through it and the
    // cross-block forwarded load must agree with the interpreter.
    {"xblock", 2, reinterpret_cast<void*>(xblock), false, true, true, 0, 10},
    // narrow's a1 is a pointer to the shared stack window; its narrow loads
    // must observe the same bytes natively.
    {"narrow", 1, reinterpret_cast<void*>(narrow), false, true, true, 1, 11},
    {"swjoin", 1, reinterpret_cast<void*>(swjoin), false, true, true, -1, 10},
    // parr's a1 is a pointer; the masked index keeps stores inside the stack
    // window and the memory hash verifies the byte-offset address math.
    {"parr", 2, reinterpret_cast<void*>(parr), false, false, true, 1, 10},
    // parrb's a1 is a pointer; the odd byte offset keeps the char* address
    // form and the byte read must observe the shared stack window.
    {"parrb", 1, reinterpret_cast<void*>(parrb), false, true, true, 1, 11},
    // fldx's a0 is a pointer; the word store must forward the correct byte
    // ranges to the offset narrow loads (return value verifies extraction).
    {"fldx", 2, reinterpret_cast<void*>(fldx), false, true, true, 0, 10},
    // catb's a0 is a pointer; the halfword load must concatenate the two
    // adjacent byte-store facts (return value verifies the tiling).
    {"catb", 2, reinterpret_cast<void*>(catb), false, true, true, 0, 10},
    // swif's case 0 is a multi-block if/else diamond; the inlined body must
    // produce the same result as the interpreter's CFG walk.
    {"swif", 1, reinterpret_cast<void*>(swif), false, true, true, -1, 10},
    // sdiv's a/8 + a%8 exercises the signed pow2 div/rem rounding fixup;
    // the edge-case dividends (INT32_MIN, negatives) verify the bias term.
    {"sdiv", 1, reinterpret_cast<void*>(sdiv), false, true, true, -1, 10},
    // guard's && / || diamonds merge into single conditions; the return
    // value verifies both merged guards over the edge-case inputs.
    {"guard", 2, reinterpret_cast<void*>(guard), false, true, true, -1, 10},
    // retu32's srl recovers uint32_t; callu32 returns the call result
    // directly so interprocedural return-type propagation must type its a0
    // (and thus its own return) uint32_t — verified by identical results.
    {"retu32", 1, reinterpret_cast<void*>(retu32), false, true, true, -1, 10},
    // callu32's ra save/restore frame is fully promoted to the returned
    // call result; the emitted `return retu32(a0)` touches no stack
    // (checkMem false, like callmax/callsum).
    {"callu32", 1, reinterpret_cast<void*>(callu32), false, false, true, -1, 10},
    // absld reads named .rodata through absolute addresses; the emitted
    // uint8_t rodata[] initializer carries the real bytes, so the native
    // read matches the interpreter's view of the section.
    {"absld", 0, reinterpret_cast<void*>(absld), false, true, true, -1, 10},
    // msgld reads the first byte of the named string object `msg`; the
    // emitted char msg[] = "..." initializer carries the real bytes.
    {"msgld", 0, reinterpret_cast<void*>(msgld), false, true, true, -1, 10},
    // callmax's `return max(4, 9)` folds to `return 9` under --all; the
    // folded constant must match the interpreter's call result.
    {"callmax", 0, reinterpret_cast<void*>(callmax), false, false, true, -1, 10},
    // callsum's `return sum_to(4)` folds to `return 10` under --all; the
    // loop-callee evaluation must match the interpreter's summed result.
    {"callsum", 0, reinterpret_cast<void*>(callsum), false, false, true, -1, 10},
    // mulhu/mulhsu exercise the unsigned and mixed-sign high-word multiply
    // emission paths; edge-biased inputs (INT32_MIN, -1, large unsigned)
    // verify the operand reinterpretation in the 64-bit product.
    {"mulhu", 2, reinterpret_cast<void*>(mulhu), false, true, true, -1, 10},
    {"mulhsu", 2, reinterpret_cast<void*>(mulhsu), false, true, true, -1, 10},
    // nestloop nests an inner for-loop inside an outer one; the bounded
    // domain keeps the O(n^2) interpreter runs cheap.
    {"nestloop", 1, reinterpret_cast<void*>(nestloop), true, true, true, -1, 10},
    // structfn's a0 is a pointer to a mixed-width field set; the packed
    // struct layout must reproduce the machine byte offsets exactly.
    {"structfn", 2, reinterpret_cast<void*>(structfn), false, true, true, 0, 10},
    // callmaxv inlines max's two-arm diamond into `a0 >= a1 ? a0 : a1`
    // under --all; the symbolic Select must match max over edge-biased
    // inputs including equal operands.
    {"callmaxv", 2, reinterpret_cast<void*>(callmaxv), false, false, true, -1, 10},
    // ustash stores a0 >> 1 through pointer a1 and returns the shifted a0;
    // its uint32_t param and int32_t * param exercise unsigned recovery and
    // the store's memory effect is verified through the shared window.
    {"ustash", 2, reinterpret_cast<void*>(ustash), false, true, true, 1, 10},
    // wrapustash passes both params straight through to ustash; the callee's
    // uint32_t param type must flow back so its own a0 prints uint32_t. Its
    // ra frame is fully promoted (checkMem false, like callu32).
    {"wrapustash", 2, reinterpret_cast<void*>(wrapustash), false, false, true, 1, 10},
    // tailustash tail-calls ustash (`jal x0`), so its a0 reads are implicit
    // ABI argument reads — the uint32_t param type must flow back through the
    // TailCall terminator. No frame, so memory (ustash's *a1 store) is checked.
    {"tailustash", 2, reinterpret_cast<void*>(tailustash), false, true, true, 1, 10},
    // midustash/deepustash form a two-hop pass-through chain to ustash:
    // mid's uint32_t param type is itself interprocedural, so deep only
    // recovers it when the callee cache feeds each level its own feedback.
    // Both use checkMem false: midustash's ra frame is promoted away in the
    // emitted C, so the machine-level frame write has no native counterpart
    // (and deepustash observes it through the callee).
    {"midustash", 2, reinterpret_cast<void*>(midustash), false, false, true, 1, 10},
    {"deepustash", 2, reinterpret_cast<void*>(deepustash), false, false, true, 1, 10},
    // `udiv` is not diff-tested: a zero divisor yields an architecturally
    // defined quotient in the interpreter but is UB (SIGFPE) in native C.
    // Tableless indirect jumps whose index is not statically bounded still
    // emit raw computed gotos; those cannot recompile and stay regex-only.
};

int32_t callNative(const Target& t, const int32_t args[NARGS]) {
    // Map machine argument registers onto the decompiled C parameters, which
    // may start past a0 when a0 is not a parameter of the function.
    const int base = t.argBase - 10;
    // Parameters are passed as zero-extended intptr_t: a callee expecting a
    // pointer then reads a clean 64-bit value under both the SysV and MS x64
    // ABIs — including stack-passed arguments 5..8, where a 32-bit prototype
    // could leave garbage in the upper half of the slot. Callees expecting
    // int32_t/uint32_t read the same low 32 bits either way.
    intptr_t x[NARGS];
    for (int i = 0; i < NARGS; ++i) {
        const int r = base + i;
        x[i] = r >= 0 && r < NARGS
                   ? static_cast<intptr_t>(static_cast<uint32_t>(args[r]))
                   : 0;
    }
    const int n = t.arity < 0 ? 0 : (t.arity > NARGS ? NARGS : t.arity);
    if (!t.checkRet) {
        // Void function: the return register is undefined, ignore it.
        switch (n) {
            case 0: reinterpret_cast<void (*)()>(t.fn)(); break;
            case 1: reinterpret_cast<void (*)(intptr_t)>(t.fn)(x[0]); break;
            case 2: reinterpret_cast<void (*)(intptr_t, intptr_t)>(t.fn)(x[0], x[1]); break;
            case 3:
                reinterpret_cast<void (*)(intptr_t, intptr_t, intptr_t)>(t.fn)(x[0], x[1], x[2]);
                break;
            case 4:
                reinterpret_cast<void (*)(intptr_t, intptr_t, intptr_t, intptr_t)>(t.fn)(
                    x[0], x[1], x[2], x[3]);
                break;
            case 5:
                reinterpret_cast<void (*)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t)>(t.fn)(
                    x[0], x[1], x[2], x[3], x[4]);
                break;
            case 6:
                reinterpret_cast<void (*)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t,
                                          intptr_t)>(t.fn)(x[0], x[1], x[2], x[3], x[4], x[5]);
                break;
            case 7:
                reinterpret_cast<void (*)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t,
                                          intptr_t, intptr_t)>(t.fn)(
                    x[0], x[1], x[2], x[3], x[4], x[5], x[6]);
                break;
            default:
                reinterpret_cast<void (*)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t,
                                          intptr_t, intptr_t, intptr_t)>(t.fn)(
                    x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]);
                break;
        }
        return 0;
    }
    switch (n) {
        case 0: return reinterpret_cast<int32_t (*)()>(t.fn)();
        case 1: return reinterpret_cast<int32_t (*)(intptr_t)>(t.fn)(x[0]);
        case 2: return reinterpret_cast<int32_t (*)(intptr_t, intptr_t)>(t.fn)(x[0], x[1]);
        case 3:
            return reinterpret_cast<int32_t (*)(intptr_t, intptr_t, intptr_t)>(t.fn)(
                x[0], x[1], x[2]);
        case 4:
            return reinterpret_cast<int32_t (*)(intptr_t, intptr_t, intptr_t, intptr_t)>(t.fn)(
                x[0], x[1], x[2], x[3]);
        case 5:
            return reinterpret_cast<int32_t (*)(intptr_t, intptr_t, intptr_t, intptr_t,
                                                intptr_t)>(t.fn)(x[0], x[1], x[2], x[3], x[4]);
        case 6:
            return reinterpret_cast<int32_t (*)(intptr_t, intptr_t, intptr_t, intptr_t,
                                                intptr_t, intptr_t)>(t.fn)(
                x[0], x[1], x[2], x[3], x[4], x[5]);
        case 7:
            return reinterpret_cast<int32_t (*)(intptr_t, intptr_t, intptr_t, intptr_t,
                                                intptr_t, intptr_t, intptr_t)>(t.fn)(
                x[0], x[1], x[2], x[3], x[4], x[5], x[6]);
        default:
            return reinterpret_cast<int32_t (*)(intptr_t, intptr_t, intptr_t, intptr_t,
                                                intptr_t, intptr_t, intptr_t, intptr_t)>(t.fn)(
                x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]);
    }
}


// ---------------------------------------------------------------------------
// Bitmanip self-check: every encoding added for Zbb/Zba/Zbs/Zbkb/Zbc/
// Zbkx/Zbp/Zicond support is executed once through step() against an
// independently computed expectation. The words below were generated by a
// separate script (not by this interpreter), so an encoding or semantic
// slip in step() fails loudly at startup instead of silently passing the
// fixture comparison. Reserved variants must still fault (rc != 0).
// ---------------------------------------------------------------------------
struct BmCase {
    const char* name;
    uint32_t word;
    uint32_t rs1;
    uint32_t rs2;
    uint32_t expect;
};

const BmCase kBmCases[] = {
    {"clz", 0x60051293u, 0x12345678u, 0x00000000u, 0x00000003u},
    {"clz0", 0x60051293u, 0x00000000u, 0x00000000u, 0x00000020u},
    {"ctz", 0x60151293u, 0x00f0f0f0u, 0x00000000u, 0x00000004u},
    {"ctz0", 0x60151293u, 0x00000000u, 0x00000000u, 0x00000020u},
    {"cpop", 0x60251293u, 0x00f0f0f0u, 0x00000000u, 0x0000000cu},
    {"cpopff", 0x60251293u, 0xffffffffu, 0x00000000u, 0x00000020u},
    {"sextb", 0x60451293u, 0x00000080u, 0x00000000u, 0xffffff80u},
    {"sextb2", 0x60451293u, 0x12345678u, 0x00000000u, 0x00000078u},
    {"sexth", 0x60551293u, 0x00008000u, 0x00000000u, 0xffff8000u},
    {"sexth2", 0x60551293u, 0x9abcdef0u, 0x00000000u, 0xffffdef0u},
    {"bclri", 0x48351293u, 0x12345678u, 0x00000000u, 0x12345670u},
    {"bclri31", 0x49f51293u, 0x9abcdef0u, 0x00000000u, 0x1abcdef0u},
    {"binvi", 0x68351293u, 0x12345678u, 0x00000000u, 0x12345670u},
    {"binvi31", 0x69f51293u, 0x9abcdef0u, 0x00000000u, 0x1abcdef0u},
    {"bseti", 0x28351293u, 0x12345678u, 0x00000000u, 0x12345678u},
    {"bseti31", 0x29f51293u, 0x9abcdef0u, 0x00000000u, 0x9abcdef0u},
    {"zip", 0x08f51293u, 0xffff0000u, 0x00000000u, 0xaaaaaaaau},
    {"zip2", 0x08f51293u, 0x12345678u, 0x00000000u, 0x131c1f60u},
    {"rori", 0x60455293u, 0x12345678u, 0x00000000u, 0x81234567u},
    {"rori0", 0x60055293u, 0x12345678u, 0x00000000u, 0x12345678u},
    {"bexti", 0x48655293u, 0x12345678u, 0x00000000u, 0x00000001u},
    {"bexti2", 0x48255293u, 0x12345678u, 0x00000000u, 0x00000000u},
    {"orcb", 0x28755293u, 0x01020304u, 0x00000000u, 0xffffffffu},
    {"orcb2", 0x28755293u, 0x00010000u, 0x00000000u, 0x00ff0000u},
    {"orcb3", 0x28755293u, 0x00000000u, 0x00000000u, 0x00000000u},
    {"rev8", 0x69855293u, 0x12345678u, 0x00000000u, 0x78563412u},
    {"brev8", 0x68755293u, 0x0f0f0f0fu, 0x00000000u, 0xf0f0f0f0u},
    {"brev82", 0x68755293u, 0xff00ff00u, 0x00000000u, 0xff00ff00u},
    {"unzip", 0x08f55293u, 0x55555555u, 0x00000000u, 0x0000ffffu},
    {"unzip2", 0x08f55293u, 0xaaaaaaaau, 0x00000000u, 0xffff0000u},
    {"clmul", 0x0ab512b3u, 0x00000003u, 0x00000005u, 0x0000000fu},
    {"clmul2", 0x0ab512b3u, 0x80000000u, 0x80000000u, 0x00000000u},
    {"clmulr", 0x0ab522b3u, 0x80000000u, 0x80000000u, 0x80000000u},
    {"clmulh", 0x0ab532b3u, 0x80000000u, 0x80000000u, 0x40000000u},
    {"clmulh2", 0x0ab532b3u, 0x12345678u, 0x9abcdef0u, 0x08860e94u},
    {"min", 0x0ab542b3u, 0x12345678u, 0x9abcdef0u, 0x9abcdef0u},
    {"min2", 0x0ab542b3u, 0x80000000u, 0x00000001u, 0x80000000u},
    {"minu", 0x0ab552b3u, 0xffffffffu, 0x00000001u, 0x00000001u},
    {"max", 0x0ab562b3u, 0x12345678u, 0x9abcdef0u, 0x12345678u},
    {"max2", 0x0ab562b3u, 0x80000000u, 0x00000001u, 0x00000001u},
    {"maxu", 0x0ab572b3u, 0xffffffffu, 0x00000001u, 0xffffffffu},
    {"sh1add", 0x20b522b3u, 0x00000003u, 0x00000004u, 0x0000000au},
    {"sh2add", 0x20b542b3u, 0x00000003u, 0x00000004u, 0x00000010u},
    {"sh3add", 0x20b562b3u, 0x12345678u, 0x9abcdef0u, 0x2c5f92b0u},
    {"rol", 0x60b512b3u, 0x80000001u, 0x00000001u, 0x00000003u},
    {"rol2", 0x60b512b3u, 0x12345678u, 0x00000005u, 0x468acf02u},
    {"rol0", 0x60b512b3u, 0x12345678u, 0x00000020u, 0x12345678u},
    {"ror", 0x60b552b3u, 0x80000001u, 0x00000001u, 0xc0000000u},
    {"ror2", 0x60b552b3u, 0x12345678u, 0x00000005u, 0xc091a2b3u},
    {"ror0", 0x60b552b3u, 0x12345678u, 0x00000000u, 0x12345678u},
    {"bclr", 0x48b512b3u, 0xffffffffu, 0x00000000u, 0xfffffffeu},
    {"bclr2", 0x48b512b3u, 0x12345678u, 0x00000007u, 0x12345678u},
    {"bclr31", 0x48b512b3u, 0x12345678u, 0x00000025u, 0x12345658u},
    {"bext", 0x48b552b3u, 0x80000000u, 0x0000001fu, 0x00000001u},
    {"bext2", 0x48b552b3u, 0x12345678u, 0x00000006u, 0x00000001u},
    {"bext3", 0x48b552b3u, 0x12345678u, 0x0000003fu, 0x00000000u},
    {"binv", 0x68b512b3u, 0x00000000u, 0x00000005u, 0x00000020u},
    {"binv2", 0x68b512b3u, 0x12345678u, 0x0000001fu, 0x92345678u},
    {"bset", 0x28b512b3u, 0x00000000u, 0x00000005u, 0x00000020u},
    {"bset2", 0x28b512b3u, 0x12345678u, 0x00000021u, 0x1234567au},
    {"xpermn", 0x28b522b3u, 0x01234567u, 0x76543210u, 0x01234567u},
    {"xpermb", 0x28b542b3u, 0x11223344u, 0x03020100u, 0x11223344u},
    {"xpermb2", 0x28b542b3u, 0x11223344u, 0x04030201u, 0x00112233u},
    {"xpermh", 0x28b562b3u, 0xaaaa5555u, 0x00010000u, 0xaaaa5555u},
    {"xpermh2", 0x28b562b3u, 0xaaaa5555u, 0x00000001u, 0x5555aaaau},
    {"pack", 0x08b542b3u, 0x12345678u, 0x9abcdef0u, 0xdef05678u},
    {"packh", 0x08b572b3u, 0x12345678u, 0x9abcdef0u, 0x0000f078u},
    {"zexth", 0x080542b3u, 0x12345678u, 0x00000000u, 0x00005678u},
    {"cz_eqz_0", 0x0eb552b3u, 0x00000000u, 0x00000000u, 0x00000000u},
    {"cz_nez_0", 0x0eb572b3u, 0x00000000u, 0x00000000u, 0x00000000u},
    {"cz_eqz_1", 0x0eb552b3u, 0x00000000u, 0x00000001u, 0x00000000u},
    {"cz_nez_1", 0x0eb572b3u, 0x00000000u, 0x00000001u, 0x00000000u},
    {"cz_eqz_2", 0x0eb552b3u, 0x00000000u, 0xffffffffu, 0x00000000u},
    {"cz_nez_2", 0x0eb572b3u, 0x00000000u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_3", 0x0eb552b3u, 0x00000000u, 0x00000002u, 0x00000000u},
    {"cz_nez_3", 0x0eb572b3u, 0x00000000u, 0x00000002u, 0x00000000u},
    {"cz_eqz_4", 0x0eb552b3u, 0x00000000u, 0x80000000u, 0x00000000u},
    {"cz_nez_4", 0x0eb572b3u, 0x00000000u, 0x80000000u, 0x00000000u},
    {"cz_eqz_5", 0x0eb552b3u, 0x00000000u, 0x7fffffffu, 0x00000000u},
    {"cz_nez_5", 0x0eb572b3u, 0x00000000u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_6", 0x0eb552b3u, 0x00000000u, 0x12345678u, 0x00000000u},
    {"cz_nez_6", 0x0eb572b3u, 0x00000000u, 0x12345678u, 0x00000000u},
    {"cz_eqz_7", 0x0eb552b3u, 0x00000000u, 0x9abcdef0u, 0x00000000u},
    {"cz_nez_7", 0x0eb572b3u, 0x00000000u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_8", 0x0eb552b3u, 0x00000000u, 0xffffffffu, 0x00000000u},
    {"cz_nez_8", 0x0eb572b3u, 0x00000000u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_9", 0x0eb552b3u, 0x00000000u, 0x80000001u, 0x00000000u},
    {"cz_nez_9", 0x0eb572b3u, 0x00000000u, 0x80000001u, 0x00000000u},
    {"cz_eqz_10", 0x0eb552b3u, 0x00000001u, 0x00000000u, 0x00000000u},
    {"cz_nez_10", 0x0eb572b3u, 0x00000001u, 0x00000000u, 0x00000001u},
    {"cz_eqz_11", 0x0eb552b3u, 0x00000001u, 0x00000001u, 0x00000001u},
    {"cz_nez_11", 0x0eb572b3u, 0x00000001u, 0x00000001u, 0x00000000u},
    {"cz_eqz_12", 0x0eb552b3u, 0x00000001u, 0xffffffffu, 0x00000001u},
    {"cz_nez_12", 0x0eb572b3u, 0x00000001u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_13", 0x0eb552b3u, 0x00000001u, 0x00000002u, 0x00000001u},
    {"cz_nez_13", 0x0eb572b3u, 0x00000001u, 0x00000002u, 0x00000000u},
    {"cz_eqz_14", 0x0eb552b3u, 0x00000001u, 0x80000000u, 0x00000001u},
    {"cz_nez_14", 0x0eb572b3u, 0x00000001u, 0x80000000u, 0x00000000u},
    {"cz_eqz_15", 0x0eb552b3u, 0x00000001u, 0x7fffffffu, 0x00000001u},
    {"cz_nez_15", 0x0eb572b3u, 0x00000001u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_16", 0x0eb552b3u, 0x00000001u, 0x12345678u, 0x00000001u},
    {"cz_nez_16", 0x0eb572b3u, 0x00000001u, 0x12345678u, 0x00000000u},
    {"cz_eqz_17", 0x0eb552b3u, 0x00000001u, 0x9abcdef0u, 0x00000001u},
    {"cz_nez_17", 0x0eb572b3u, 0x00000001u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_18", 0x0eb552b3u, 0x00000001u, 0xffffffffu, 0x00000001u},
    {"cz_nez_18", 0x0eb572b3u, 0x00000001u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_19", 0x0eb552b3u, 0x00000001u, 0x80000001u, 0x00000001u},
    {"cz_nez_19", 0x0eb572b3u, 0x00000001u, 0x80000001u, 0x00000000u},
    {"cz_eqz_20", 0x0eb552b3u, 0xffffffffu, 0x00000000u, 0x00000000u},
    {"cz_nez_20", 0x0eb572b3u, 0xffffffffu, 0x00000000u, 0xffffffffu},
    {"cz_eqz_21", 0x0eb552b3u, 0xffffffffu, 0x00000001u, 0xffffffffu},
    {"cz_nez_21", 0x0eb572b3u, 0xffffffffu, 0x00000001u, 0x00000000u},
    {"cz_eqz_22", 0x0eb552b3u, 0xffffffffu, 0xffffffffu, 0xffffffffu},
    {"cz_nez_22", 0x0eb572b3u, 0xffffffffu, 0xffffffffu, 0x00000000u},
    {"cz_eqz_23", 0x0eb552b3u, 0xffffffffu, 0x00000002u, 0xffffffffu},
    {"cz_nez_23", 0x0eb572b3u, 0xffffffffu, 0x00000002u, 0x00000000u},
    {"cz_eqz_24", 0x0eb552b3u, 0xffffffffu, 0x80000000u, 0xffffffffu},
    {"cz_nez_24", 0x0eb572b3u, 0xffffffffu, 0x80000000u, 0x00000000u},
    {"cz_eqz_25", 0x0eb552b3u, 0xffffffffu, 0x7fffffffu, 0xffffffffu},
    {"cz_nez_25", 0x0eb572b3u, 0xffffffffu, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_26", 0x0eb552b3u, 0xffffffffu, 0x12345678u, 0xffffffffu},
    {"cz_nez_26", 0x0eb572b3u, 0xffffffffu, 0x12345678u, 0x00000000u},
    {"cz_eqz_27", 0x0eb552b3u, 0xffffffffu, 0x9abcdef0u, 0xffffffffu},
    {"cz_nez_27", 0x0eb572b3u, 0xffffffffu, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_28", 0x0eb552b3u, 0xffffffffu, 0xffffffffu, 0xffffffffu},
    {"cz_nez_28", 0x0eb572b3u, 0xffffffffu, 0xffffffffu, 0x00000000u},
    {"cz_eqz_29", 0x0eb552b3u, 0xffffffffu, 0x80000001u, 0xffffffffu},
    {"cz_nez_29", 0x0eb572b3u, 0xffffffffu, 0x80000001u, 0x00000000u},
    {"cz_eqz_30", 0x0eb552b3u, 0x00000002u, 0x00000000u, 0x00000000u},
    {"cz_nez_30", 0x0eb572b3u, 0x00000002u, 0x00000000u, 0x00000002u},
    {"cz_eqz_31", 0x0eb552b3u, 0x00000002u, 0x00000001u, 0x00000002u},
    {"cz_nez_31", 0x0eb572b3u, 0x00000002u, 0x00000001u, 0x00000000u},
    {"cz_eqz_32", 0x0eb552b3u, 0x00000002u, 0xffffffffu, 0x00000002u},
    {"cz_nez_32", 0x0eb572b3u, 0x00000002u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_33", 0x0eb552b3u, 0x00000002u, 0x00000002u, 0x00000002u},
    {"cz_nez_33", 0x0eb572b3u, 0x00000002u, 0x00000002u, 0x00000000u},
    {"cz_eqz_34", 0x0eb552b3u, 0x00000002u, 0x80000000u, 0x00000002u},
    {"cz_nez_34", 0x0eb572b3u, 0x00000002u, 0x80000000u, 0x00000000u},
    {"cz_eqz_35", 0x0eb552b3u, 0x00000002u, 0x7fffffffu, 0x00000002u},
    {"cz_nez_35", 0x0eb572b3u, 0x00000002u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_36", 0x0eb552b3u, 0x00000002u, 0x12345678u, 0x00000002u},
    {"cz_nez_36", 0x0eb572b3u, 0x00000002u, 0x12345678u, 0x00000000u},
    {"cz_eqz_37", 0x0eb552b3u, 0x00000002u, 0x9abcdef0u, 0x00000002u},
    {"cz_nez_37", 0x0eb572b3u, 0x00000002u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_38", 0x0eb552b3u, 0x00000002u, 0xffffffffu, 0x00000002u},
    {"cz_nez_38", 0x0eb572b3u, 0x00000002u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_39", 0x0eb552b3u, 0x00000002u, 0x80000001u, 0x00000002u},
    {"cz_nez_39", 0x0eb572b3u, 0x00000002u, 0x80000001u, 0x00000000u},
    {"cz_eqz_40", 0x0eb552b3u, 0x80000000u, 0x00000000u, 0x00000000u},
    {"cz_nez_40", 0x0eb572b3u, 0x80000000u, 0x00000000u, 0x80000000u},
    {"cz_eqz_41", 0x0eb552b3u, 0x80000000u, 0x00000001u, 0x80000000u},
    {"cz_nez_41", 0x0eb572b3u, 0x80000000u, 0x00000001u, 0x00000000u},
    {"cz_eqz_42", 0x0eb552b3u, 0x80000000u, 0xffffffffu, 0x80000000u},
    {"cz_nez_42", 0x0eb572b3u, 0x80000000u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_43", 0x0eb552b3u, 0x80000000u, 0x00000002u, 0x80000000u},
    {"cz_nez_43", 0x0eb572b3u, 0x80000000u, 0x00000002u, 0x00000000u},
    {"cz_eqz_44", 0x0eb552b3u, 0x80000000u, 0x80000000u, 0x80000000u},
    {"cz_nez_44", 0x0eb572b3u, 0x80000000u, 0x80000000u, 0x00000000u},
    {"cz_eqz_45", 0x0eb552b3u, 0x80000000u, 0x7fffffffu, 0x80000000u},
    {"cz_nez_45", 0x0eb572b3u, 0x80000000u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_46", 0x0eb552b3u, 0x80000000u, 0x12345678u, 0x80000000u},
    {"cz_nez_46", 0x0eb572b3u, 0x80000000u, 0x12345678u, 0x00000000u},
    {"cz_eqz_47", 0x0eb552b3u, 0x80000000u, 0x9abcdef0u, 0x80000000u},
    {"cz_nez_47", 0x0eb572b3u, 0x80000000u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_48", 0x0eb552b3u, 0x80000000u, 0xffffffffu, 0x80000000u},
    {"cz_nez_48", 0x0eb572b3u, 0x80000000u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_49", 0x0eb552b3u, 0x80000000u, 0x80000001u, 0x80000000u},
    {"cz_nez_49", 0x0eb572b3u, 0x80000000u, 0x80000001u, 0x00000000u},
    {"cz_eqz_50", 0x0eb552b3u, 0x7fffffffu, 0x00000000u, 0x00000000u},
    {"cz_nez_50", 0x0eb572b3u, 0x7fffffffu, 0x00000000u, 0x7fffffffu},
    {"cz_eqz_51", 0x0eb552b3u, 0x7fffffffu, 0x00000001u, 0x7fffffffu},
    {"cz_nez_51", 0x0eb572b3u, 0x7fffffffu, 0x00000001u, 0x00000000u},
    {"cz_eqz_52", 0x0eb552b3u, 0x7fffffffu, 0xffffffffu, 0x7fffffffu},
    {"cz_nez_52", 0x0eb572b3u, 0x7fffffffu, 0xffffffffu, 0x00000000u},
    {"cz_eqz_53", 0x0eb552b3u, 0x7fffffffu, 0x00000002u, 0x7fffffffu},
    {"cz_nez_53", 0x0eb572b3u, 0x7fffffffu, 0x00000002u, 0x00000000u},
    {"cz_eqz_54", 0x0eb552b3u, 0x7fffffffu, 0x80000000u, 0x7fffffffu},
    {"cz_nez_54", 0x0eb572b3u, 0x7fffffffu, 0x80000000u, 0x00000000u},
    {"cz_eqz_55", 0x0eb552b3u, 0x7fffffffu, 0x7fffffffu, 0x7fffffffu},
    {"cz_nez_55", 0x0eb572b3u, 0x7fffffffu, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_56", 0x0eb552b3u, 0x7fffffffu, 0x12345678u, 0x7fffffffu},
    {"cz_nez_56", 0x0eb572b3u, 0x7fffffffu, 0x12345678u, 0x00000000u},
    {"cz_eqz_57", 0x0eb552b3u, 0x7fffffffu, 0x9abcdef0u, 0x7fffffffu},
    {"cz_nez_57", 0x0eb572b3u, 0x7fffffffu, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_58", 0x0eb552b3u, 0x7fffffffu, 0xffffffffu, 0x7fffffffu},
    {"cz_nez_58", 0x0eb572b3u, 0x7fffffffu, 0xffffffffu, 0x00000000u},
    {"cz_eqz_59", 0x0eb552b3u, 0x7fffffffu, 0x80000001u, 0x7fffffffu},
    {"cz_nez_59", 0x0eb572b3u, 0x7fffffffu, 0x80000001u, 0x00000000u},
    {"cz_eqz_60", 0x0eb552b3u, 0x12345678u, 0x00000000u, 0x00000000u},
    {"cz_nez_60", 0x0eb572b3u, 0x12345678u, 0x00000000u, 0x12345678u},
    {"cz_eqz_61", 0x0eb552b3u, 0x12345678u, 0x00000001u, 0x12345678u},
    {"cz_nez_61", 0x0eb572b3u, 0x12345678u, 0x00000001u, 0x00000000u},
    {"cz_eqz_62", 0x0eb552b3u, 0x12345678u, 0xffffffffu, 0x12345678u},
    {"cz_nez_62", 0x0eb572b3u, 0x12345678u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_63", 0x0eb552b3u, 0x12345678u, 0x00000002u, 0x12345678u},
    {"cz_nez_63", 0x0eb572b3u, 0x12345678u, 0x00000002u, 0x00000000u},
    {"cz_eqz_64", 0x0eb552b3u, 0x12345678u, 0x80000000u, 0x12345678u},
    {"cz_nez_64", 0x0eb572b3u, 0x12345678u, 0x80000000u, 0x00000000u},
    {"cz_eqz_65", 0x0eb552b3u, 0x12345678u, 0x7fffffffu, 0x12345678u},
    {"cz_nez_65", 0x0eb572b3u, 0x12345678u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_66", 0x0eb552b3u, 0x12345678u, 0x12345678u, 0x12345678u},
    {"cz_nez_66", 0x0eb572b3u, 0x12345678u, 0x12345678u, 0x00000000u},
    {"cz_eqz_67", 0x0eb552b3u, 0x12345678u, 0x9abcdef0u, 0x12345678u},
    {"cz_nez_67", 0x0eb572b3u, 0x12345678u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_68", 0x0eb552b3u, 0x12345678u, 0xffffffffu, 0x12345678u},
    {"cz_nez_68", 0x0eb572b3u, 0x12345678u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_69", 0x0eb552b3u, 0x12345678u, 0x80000001u, 0x12345678u},
    {"cz_nez_69", 0x0eb572b3u, 0x12345678u, 0x80000001u, 0x00000000u},
    {"cz_eqz_70", 0x0eb552b3u, 0x9abcdef0u, 0x00000000u, 0x00000000u},
    {"cz_nez_70", 0x0eb572b3u, 0x9abcdef0u, 0x00000000u, 0x9abcdef0u},
    {"cz_eqz_71", 0x0eb552b3u, 0x9abcdef0u, 0x00000001u, 0x9abcdef0u},
    {"cz_nez_71", 0x0eb572b3u, 0x9abcdef0u, 0x00000001u, 0x00000000u},
    {"cz_eqz_72", 0x0eb552b3u, 0x9abcdef0u, 0xffffffffu, 0x9abcdef0u},
    {"cz_nez_72", 0x0eb572b3u, 0x9abcdef0u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_73", 0x0eb552b3u, 0x9abcdef0u, 0x00000002u, 0x9abcdef0u},
    {"cz_nez_73", 0x0eb572b3u, 0x9abcdef0u, 0x00000002u, 0x00000000u},
    {"cz_eqz_74", 0x0eb552b3u, 0x9abcdef0u, 0x80000000u, 0x9abcdef0u},
    {"cz_nez_74", 0x0eb572b3u, 0x9abcdef0u, 0x80000000u, 0x00000000u},
    {"cz_eqz_75", 0x0eb552b3u, 0x9abcdef0u, 0x7fffffffu, 0x9abcdef0u},
    {"cz_nez_75", 0x0eb572b3u, 0x9abcdef0u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_76", 0x0eb552b3u, 0x9abcdef0u, 0x12345678u, 0x9abcdef0u},
    {"cz_nez_76", 0x0eb572b3u, 0x9abcdef0u, 0x12345678u, 0x00000000u},
    {"cz_eqz_77", 0x0eb552b3u, 0x9abcdef0u, 0x9abcdef0u, 0x9abcdef0u},
    {"cz_nez_77", 0x0eb572b3u, 0x9abcdef0u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_78", 0x0eb552b3u, 0x9abcdef0u, 0xffffffffu, 0x9abcdef0u},
    {"cz_nez_78", 0x0eb572b3u, 0x9abcdef0u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_79", 0x0eb552b3u, 0x9abcdef0u, 0x80000001u, 0x9abcdef0u},
    {"cz_nez_79", 0x0eb572b3u, 0x9abcdef0u, 0x80000001u, 0x00000000u},
    {"cz_eqz_80", 0x0eb552b3u, 0xffffffffu, 0x00000000u, 0x00000000u},
    {"cz_nez_80", 0x0eb572b3u, 0xffffffffu, 0x00000000u, 0xffffffffu},
    {"cz_eqz_81", 0x0eb552b3u, 0xffffffffu, 0x00000001u, 0xffffffffu},
    {"cz_nez_81", 0x0eb572b3u, 0xffffffffu, 0x00000001u, 0x00000000u},
    {"cz_eqz_82", 0x0eb552b3u, 0xffffffffu, 0xffffffffu, 0xffffffffu},
    {"cz_nez_82", 0x0eb572b3u, 0xffffffffu, 0xffffffffu, 0x00000000u},
    {"cz_eqz_83", 0x0eb552b3u, 0xffffffffu, 0x00000002u, 0xffffffffu},
    {"cz_nez_83", 0x0eb572b3u, 0xffffffffu, 0x00000002u, 0x00000000u},
    {"cz_eqz_84", 0x0eb552b3u, 0xffffffffu, 0x80000000u, 0xffffffffu},
    {"cz_nez_84", 0x0eb572b3u, 0xffffffffu, 0x80000000u, 0x00000000u},
    {"cz_eqz_85", 0x0eb552b3u, 0xffffffffu, 0x7fffffffu, 0xffffffffu},
    {"cz_nez_85", 0x0eb572b3u, 0xffffffffu, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_86", 0x0eb552b3u, 0xffffffffu, 0x12345678u, 0xffffffffu},
    {"cz_nez_86", 0x0eb572b3u, 0xffffffffu, 0x12345678u, 0x00000000u},
    {"cz_eqz_87", 0x0eb552b3u, 0xffffffffu, 0x9abcdef0u, 0xffffffffu},
    {"cz_nez_87", 0x0eb572b3u, 0xffffffffu, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_88", 0x0eb552b3u, 0xffffffffu, 0xffffffffu, 0xffffffffu},
    {"cz_nez_88", 0x0eb572b3u, 0xffffffffu, 0xffffffffu, 0x00000000u},
    {"cz_eqz_89", 0x0eb552b3u, 0xffffffffu, 0x80000001u, 0xffffffffu},
    {"cz_nez_89", 0x0eb572b3u, 0xffffffffu, 0x80000001u, 0x00000000u},
    {"cz_eqz_90", 0x0eb552b3u, 0x80000001u, 0x00000000u, 0x00000000u},
    {"cz_nez_90", 0x0eb572b3u, 0x80000001u, 0x00000000u, 0x80000001u},
    {"cz_eqz_91", 0x0eb552b3u, 0x80000001u, 0x00000001u, 0x80000001u},
    {"cz_nez_91", 0x0eb572b3u, 0x80000001u, 0x00000001u, 0x00000000u},
    {"cz_eqz_92", 0x0eb552b3u, 0x80000001u, 0xffffffffu, 0x80000001u},
    {"cz_nez_92", 0x0eb572b3u, 0x80000001u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_93", 0x0eb552b3u, 0x80000001u, 0x00000002u, 0x80000001u},
    {"cz_nez_93", 0x0eb572b3u, 0x80000001u, 0x00000002u, 0x00000000u},
    {"cz_eqz_94", 0x0eb552b3u, 0x80000001u, 0x80000000u, 0x80000001u},
    {"cz_nez_94", 0x0eb572b3u, 0x80000001u, 0x80000000u, 0x00000000u},
    {"cz_eqz_95", 0x0eb552b3u, 0x80000001u, 0x7fffffffu, 0x80000001u},
    {"cz_nez_95", 0x0eb572b3u, 0x80000001u, 0x7fffffffu, 0x00000000u},
    {"cz_eqz_96", 0x0eb552b3u, 0x80000001u, 0x12345678u, 0x80000001u},
    {"cz_nez_96", 0x0eb572b3u, 0x80000001u, 0x12345678u, 0x00000000u},
    {"cz_eqz_97", 0x0eb552b3u, 0x80000001u, 0x9abcdef0u, 0x80000001u},
    {"cz_nez_97", 0x0eb572b3u, 0x80000001u, 0x9abcdef0u, 0x00000000u},
    {"cz_eqz_98", 0x0eb552b3u, 0x80000001u, 0xffffffffu, 0x80000001u},
    {"cz_nez_98", 0x0eb572b3u, 0x80000001u, 0xffffffffu, 0x00000000u},
    {"cz_eqz_99", 0x0eb552b3u, 0x80000001u, 0x80000001u, 0x80000001u},
    {"cz_nez_99", 0x0eb572b3u, 0x80000001u, 0x80000001u, 0x00000000u},
    {"xnor", 0x40b542b3u, 0x12345678u, 0x9abcdef0u, 0x77777777u},
    {"orn", 0x40b562b3u, 0x12345678u, 0x9abcdef0u, 0x7777777fu},
    {"andn", 0x40b572b3u, 0x12345678u, 0x9abcdef0u, 0x00000008u},
    {"slliuw", 0x0855129bu, 0x12345678u, 0x00000000u, 0x468acf00u},
    {"adduw", 0x08b502bbu, 0x12345678u, 0x9abcdef0u, 0xacf13568u},
    {"sh1adduw", 0x20b522bbu, 0x00000003u, 0x00000004u, 0x0000000au},
    {"sh2adduw", 0x20b542bbu, 0x00000003u, 0x00000004u, 0x00000010u},
    {"sh3adduw", 0x20b562bbu, 0x12345678u, 0x9abcdef0u, 0x2c5f92b0u},
};

// Reserved/unsupported encodings in the newly covered space: each must
// still return a fault from step() (mirrors src/interp.cpp's rejections).
const uint32_t kBmBadWords[] = {
    0x60351293u,  // unary f7=0x30 sub=3 (reserved on RV32)
    0x60b51293u,  // unary f7=0x30 sub=11 (reserved)
    0x0ab502b3u,  // f7=0x05 funct3=0 (reserved clmul/minmax slot)
    0x28b532b3u,  // f7=0x14 funct3=3 (reserved xperm slot)
    0x0eb502b3u,  // f7=0x07 funct3=0 (reserved czero slot)
    0x08b552b3u,  // f7=0x04 funct3=5 (reserved pack slot)
    0x0055129bu,  // opcode 0x1b f7=0x00 (only slli.uw f7=0x04 is valid)
    0x00b502bbu,  // opcode 0x3b f7=0x00 (only .uw forms are valid)
};

int selfCheckBitmanip() {
    // Scratch slot inside the committed stack window; the word is written
    // little-endian and executed as a single 4-byte instruction.
    const uint32_t pc = g_stack_top - 64;
    int fails = 0;
    for (const auto& c : kBmCases) {
        for (int i = 0; i < 4; ++i)
            g_stack[pc - g_stack_base + i] = static_cast<uint8_t>(c.word >> (8 * i));
        Sim sim;
        sim.pc = pc;
        sim.regs[10] = c.rs1;   // a0
        sim.regs[11] = c.rs2;   // a1
        sim.regs[5] = 0xdeadbeefu;  // rd sentinel: must be overwritten
        const int rc = step(sim);
        if (rc != 0 || sim.regs[5] != c.expect || sim.pc != pc + 4) {
            ++fails;
            if (fails <= 10) {
                std::fprintf(stderr,
                    "difftest: bitmanip self-check '%s' word=0x%08x: rc=%d rd=0x%08x want=0x%08x pc=0x%x\n",
                    c.name, c.word, rc, sim.regs[5], c.expect, sim.pc);
            }
        }
    }
    for (uint32_t w : kBmBadWords) {
        for (int i = 0; i < 4; ++i)
            g_stack[pc - g_stack_base + i] = static_cast<uint8_t>(w >> (8 * i));
        Sim sim;
        sim.pc = pc;
        sim.regs[10] = 0x12345678u;
        sim.regs[11] = 0x9abcdef0u;
        const int rc = step(sim);
        if (rc == 0) {
            ++fails;
            std::fprintf(stderr,
                "difftest: bitmanip self-check accepted reserved word 0x%08x\n", w);
        }
    }
    if (fails)
        std::fprintf(stderr, "difftest: %d bitmanip self-check failure(s)\n", fails);
    return fails;
}

}  // namespace

int main(int argc, char** argv) {
    const char* elfPath = nullptr;
    int cases = 300;
    uint32_t seed = 0xC0FFEE;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--cases" && i + 1 < argc) cases = std::atoi(argv[++i]);
        else if (arg == "--seed" && i + 1 < argc) seed = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        else if (!arg.empty() && arg[0] != '-') elfPath = argv[i];
    }
    if (!elfPath) {
        std::fprintf(stderr, "usage: difftest <fixture.elf> [--cases N] [--seed S]\n");
        return 2;
    }
    if (cases <= 0) {
        std::fprintf(stderr, "difftest: --cases must be positive (got %d)\n", cases);
        return 2;
    }
    if (!loadImage(elfPath)) {
        std::fprintf(stderr, "difftest: cannot load ELF image '%s'\n", elfPath);
        return 1;
    }
    if (!allocStack()) {
        std::fprintf(stderr, "difftest: no 32-bit-addressable stack region available; skipping\n");
        return 77;
    }
    // Exercise every bitmanip encoding the interpreter claims to support
    // before trusting it as the reference side of the comparison.
    if (selfCheckBitmanip() != 0) return 1;
    for (auto& t : targets) {
        auto it = g_img.funcs.find(t.name);
        if (it == g_img.funcs.end()) {
            std::fprintf(stderr, "difftest: symbol '%s' missing from fixture\n", t.name);
            return 1;
        }
    }

    std::mt19937 rng(seed);
    const int32_t edges[] = {0, 1, -1, 2, -2, INT32_MIN, INT32_MAX, 0x7fffffff,
                             static_cast<int32_t>(0x80000000u), 4095, -4096,
                             0x12345678, -0x12345678, 100, -100};
    constexpr int nEdges = static_cast<int>(sizeof(edges) / sizeof(edges[0]));
    const int32_t boundedEdges[] = {INT32_MIN, -1, 0, 1, 2, 100, 5000, INT32_MAX,
                                    5, 6, 7, 8};
    constexpr int nBoundedEdges = static_cast<int>(sizeof(boundedEdges) / sizeof(boundedEdges[0]));

    int total = 0, skipped = 0, failures = 0;
    for (const auto& t : targets) {
        const uint32_t entry = g_img.funcs[t.name];
        int funcFail = 0, funcSkip = 0;
        for (int i = 0; i < cases; ++i) {
            int32_t args[NARGS];
            if (t.bounded) {
                args[0] = i < nBoundedEdges ? boundedEdges[i]
                                            : static_cast<int32_t>(rng() % 6001) - 1000;
                for (int j = 1; j < NARGS; ++j) args[j] = static_cast<int32_t>(rng());
            } else if (i < nEdges * nEdges) {
                args[0] = edges[i / nEdges];
                args[1] = edges[i % nEdges];
                args[2] = edges[(i / nEdges + i % nEdges) % nEdges];
                // a3..a7 sweep consecutive edge values so functions with
                // wider signatures still see boundary inputs early.
                for (int j = 3; j < NARGS; ++j) args[j] = edges[(i + j) % nEdges];
            } else {
                for (int j = 0; j < NARGS; ++j) args[j] = static_cast<int32_t>(rng());
            }
            // Pointer arguments must address the shared stack window so both
            // execution sides dereference the same memory.
            if (t.ptrArg >= 0 && t.ptrArg < NARGS) {
                args[t.ptrArg] = static_cast<int32_t>(g_stack_top - 32);
            }

            std::memset(g_stack, 0, STACK_SIZE);
            Sim sim;
            const int rc = runSim(sim, entry, args);
            if (rc == -2) { ++funcSkip; continue; }
            if (rc != 0) {
                std::fprintf(stderr,
                             "difftest: interpreter fault in %s(a0=%d, a1=%d, a2=%d) at pc=0x%x\n",
                             t.name, args[0], args[1], args[2], sim.pc);
                ++funcFail;
                continue;
            }
            const uint32_t r1 = sim.regs[10];
            const uint64_t h1 = stackHash();

            std::memset(g_stack, 0, STACK_SIZE);
            const int32_t r2 = callNative(t, args);
            const uint64_t h2 = stackHash();

            ++total;
            if ((t.checkRet && r1 != static_cast<uint32_t>(r2)) || (t.checkMem && h1 != h2)) {
                if (funcFail < 10) {
                    std::fprintf(stderr,
                                 "MISMATCH %s(a0=%d, a1=%d, a2=%d): interpreter=%d native=%d (mem %s)\n",
                                 t.name, args[0], args[1], args[2],
                                 static_cast<int32_t>(r1), r2,
                                 h1 == h2 ? "equal" : "DIFFERS");
                }
                ++funcFail;
            }
        }
        skipped += funcSkip;
        failures += funcFail;
        std::printf("%-8s %4d cases, %d skipped, %d failures\n", t.name, cases, funcSkip, funcFail);
    }
    std::printf("differential: %d compared, %d skipped, %d failures (seed 0x%x)\n",
                total, skipped, failures, seed);
    return failures == 0 ? 0 : 1;
}
