// In-place RV32 assembler — see include/dc/riscv_asm.hpp for the operand
// conventions and coverage notes. Encoding tables mirror the decoder's
// field layout in src/riscv.cpp (decodeInsn/expandRvc); the unit tests
// in tests/tests.cpp round-trip every emitted word back through
// decodeInsn.

#include "dc/riscv_asm.hpp"

#include "dc/riscv.hpp"

#include <charconv>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// small utilities
// ---------------------------------------------------------------------------

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(
        static_cast<unsigned char>(c)));
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

// Strips '#' comments (everything from '#' to end of line).
std::string_view stripComment(std::string_view s) {
    const size_t hash = s.find('#');
    if (hash != std::string_view::npos) s = s.substr(0, hash);
    return s;
}

// Removes ALL whitespace inside an operand token (`4 (sp)` -> `4(sp)`).
std::string squash(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s)
        if (!std::isspace(static_cast<unsigned char>(c))) out += c;
    return out;
}

// Parses a numeric operand: optional '-', decimal or 0x-hex. Returns the
// signed 64-bit value; hex magnitudes up to UINT64_MAX are accepted and
// wrap through the sign application (callers range-check per context).
Result<int64_t> parseNum(std::string_view tok) {
    tok = trim(tok);
    if (tok.empty())
        return Result<int64_t>::failure("empty immediate");
    bool neg = false;
    if (tok.front() == '-') {
        neg = true;
        tok.remove_prefix(1);
    } else if (tok.front() == '+') {
        tok.remove_prefix(1);
    }
    if (tok.empty()) return Result<int64_t>::failure("bad immediate '" +
                                                     std::string(tok) + "'");
    const bool hex = tok.size() > 2 && tok[0] == '0' &&
                     (tok[1] == 'x' || tok[1] == 'X');
    const std::string_view digits = hex ? tok.substr(2) : tok;
    if (digits.empty())
        return Result<int64_t>::failure("bad immediate '" +
                                        std::string(tok) + "'");
    uint64_t mag = 0;
    const auto res = std::from_chars(
        digits.data(), digits.data() + digits.size(), mag,
        hex ? 16 : 10);
    if (res.ec != std::errc() || res.ptr != digits.data() + digits.size())
        return Result<int64_t>::failure("bad immediate '" +
                                        std::string(tok) + "'");
    if (neg) {
        // -(uint64) wraps correctly for every magnitude <= 2^63.
        if (mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) +
                      1ull)
            return Result<int64_t>::failure("immediate out of range '" +
                                            std::string(tok) + "'");
        return Result<int64_t>::success(
            mag == static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) +
                          1ull
                ? std::numeric_limits<int64_t>::min()
                : -static_cast<int64_t>(mag));
    }
    if (mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
        return Result<int64_t>::failure("immediate out of range '" +
                                        std::string(tok) + "'");
    return Result<int64_t>::success(static_cast<int64_t>(mag));
}

// Range-checks an already-parsed value.
Result<int64_t> needRange(int64_t v, int64_t lo, int64_t hi,
                          const char* what, std::string_view tok) {
    if (v < lo || v > hi)
        return Result<int64_t>::failure(
            std::string(what) + " out of range [" + std::to_string(lo) +
            "," + std::to_string(hi) + "]: '" + std::string(tok) + "'");
    return Result<int64_t>::success(v);
}

Result<int64_t> parseRange(std::string_view tok, int64_t lo, int64_t hi,
                           const char* what) {
    auto v = parseNum(tok);
    if (!v) return v;
    return needRange(*v, lo, hi, what, tok);
}

// ---------------------------------------------------------------------------
// registers
// ---------------------------------------------------------------------------

// x0-x31 plus the ABI aliases the decoder's regName() prints (s0 doubles
// as fp). Returns the architectural register number.
Result<uint32_t> parseReg(std::string_view tok) {
    const std::string s = lower(tok);
    if (s.empty()) return Result<uint32_t>::failure("empty register");
    // Numeric form x0..x31.
    if (s.size() >= 2 && s[0] == 'x') {
        bool digits = true;
        for (size_t i = 1; i < s.size(); ++i)
            if (!std::isdigit(static_cast<unsigned char>(s[i]))) {
                digits = false;
                break;
            }
        if (digits) {
            uint32_t n = 0;
            const auto r2 =
                std::from_chars(s.data() + 1, s.data() + s.size(), n, 10);
            if (r2.ec == std::errc() && n <= 31)
                return Result<uint32_t>::success(n);
        }
    }
    static const std::pair<const char*, uint32_t> kNames[] = {
        {"zero", 0},  {"ra", 1},    {"sp", 2},   {"gp", 3},
        {"tp", 4},    {"t0", 5},    {"t1", 6},   {"t2", 7},
        {"s0", 8},    {"fp", 8},    {"s1", 9},   {"a0", 10},
        {"a1", 11},   {"a2", 12},   {"a3", 13},  {"a4", 14},
        {"a5", 15},   {"a6", 16},   {"a7", 17},  {"s2", 18},
        {"s3", 19},   {"s4", 20},   {"s5", 21},  {"s6", 22},
        {"s7", 23},   {"s8", 24},   {"s9", 25},  {"s10", 26},
        {"s11", 27},  {"t3", 28},   {"t4", 29},  {"t5", 30},
        {"t6", 31},
    };
    for (const auto& [name, num] : kNames)
        if (s == name) return Result<uint32_t>::success(num);
    return Result<uint32_t>::failure("unknown register '" + s + "'");
}

// ---------------------------------------------------------------------------
// operand splitting
// ---------------------------------------------------------------------------

struct ParsedInsn {
    std::string mnem;
    // Operand substrings with their 1-based column in the source line.
    std::vector<std::pair<std::string_view, size_t>> ops;
};

// Splits a (comment-stripped, trimmed) instruction line into mnemonic +
// comma-separated operands. Whitespace inside operands is squashed later.
Result<ParsedInsn> parseInsn(std::string_view line, const char* ctx) {
    ParsedInsn out;
    line = trim(line);
    if (line.empty())
        return Result<ParsedInsn>::failure(std::string(ctx) +
                                           ": empty instruction");
    size_t i = 0;
    while (i < line.size() &&
           !std::isspace(static_cast<unsigned char>(line[i])) &&
           line[i] != ',')
        ++i;
    out.mnem = lower(line.substr(0, i));
    const std::string_view rest = line.substr(i);
    // Split `rest` on commas; each operand may contain spaces (squashed
    // at use). Track the 1-based column of each operand's first char.
    size_t pos = 0;
    while (pos <= rest.size()) {
        const size_t comma = rest.find(',', pos);
        std::string_view piece =
            rest.substr(pos, comma == std::string_view::npos
                                 ? std::string_view::npos : comma - pos);
        // column of piece start within the original line = i + pos + 1
        const size_t col = i + pos + 1;
        const std::string_view t = trim(piece);
        if (!t.empty()) out.ops.emplace_back(t, col);
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return Result<ParsedInsn>::success(std::move(out));
}

// Reports an operand error with line/col context.
template <typename T>
Result<T> opErr(std::string_view tok, size_t col, const char* lineCtx,
                const std::string& msg) {
    std::string where = lineCtx;
    if (!where.empty()) where += ", ";
    where += "col " + std::to_string(col);
    return Result<T>::failure(where + ": '" + std::string(tok) + "': " +
                              msg);
}

// Convenience: parse operand index `idx` (0-based) as a register.
Result<uint32_t> operandReg(const ParsedInsn& pi, size_t idx,
                            const char* lineCtx) {
    if (idx >= pi.ops.size())
        return Result<uint32_t>::failure(
            std::string(lineCtx) + ": missing operand " +
            std::to_string(idx + 1));
    auto r = parseReg(squash(pi.ops[idx].first));
    if (!r)
        return opErr<uint32_t>(pi.ops[idx].first, pi.ops[idx].second,
                               lineCtx, r.error);
    return r;
}

Result<int64_t> operandNum(const ParsedInsn& pi, size_t idx,
                           const char* lineCtx) {
    if (idx >= pi.ops.size())
        return Result<int64_t>::failure(
            std::string(lineCtx) + ": missing operand " +
            std::to_string(idx + 1));
    auto r = parseNum(squash(pi.ops[idx].first));
    if (!r)
        return opErr<int64_t>(pi.ops[idx].first, pi.ops[idx].second,
                              lineCtx, r.error);
    return r;
}

Result<int64_t> operandRange(const ParsedInsn& pi, size_t idx, int64_t lo,
                             int64_t hi, const char* what,
                             const char* lineCtx) {
    auto r = operandNum(pi, idx, lineCtx);
    if (!r) return r;
    if (*r < lo || *r > hi)
        return opErr<int64_t>(pi.ops[idx].first, pi.ops[idx].second,
                              lineCtx,
                              std::string(what) + " out of range [" +
                                  std::to_string(lo) + "," +
                                  std::to_string(hi) + "]");
    return r;
}

// Exactly `want` operands; errors otherwise.
Result<void> wantOps(const ParsedInsn& pi, size_t want,
                     const char* lineCtx) {
    if (pi.ops.size() != want)
        return Result<void>::failure(
            std::string(lineCtx) + ": '" + pi.mnem + "' expects " +
            std::to_string(want) + " operand(s), got " +
            std::to_string(pi.ops.size()));
    return Result<void>::success();
}

// ---------------------------------------------------------------------------
// memory / jalr operand: imm(reg) | (reg) | reg
// ---------------------------------------------------------------------------

struct MemOp {
    int64_t imm = 0;
    uint32_t base = 0;
};

Result<MemOp> parseMemOp(const ParsedInsn& pi, size_t idx,
                         int64_t lo, int64_t hi, const char* what,
                         const char* lineCtx) {
    if (idx >= pi.ops.size())
        return Result<MemOp>::failure(
            std::string(lineCtx) + ": missing operand " +
            std::to_string(idx + 1));
    const std::string tok = squash(pi.ops[idx].first);
    MemOp out;
    const size_t lp = tok.find('(');
    const size_t rp = tok.rfind(')');
    if (lp != std::string::npos) {
        if (rp != std::string::npos && rp == tok.size() - 1 && rp > lp &&
            tok.find_first_of("(),", lp + 1) == rp) {
            const std::string_view immTok =
                std::string_view(tok).substr(0, lp);
            const std::string_view regTok =
                std::string_view(tok).substr(lp + 1, rp - lp - 1);
            if (!immTok.empty()) {
                auto imm = parseNum(immTok);
                if (!imm)
                    return opErr<MemOp>(pi.ops[idx].first,
                                        pi.ops[idx].second, lineCtx,
                                        imm.error);
                if (*imm < lo || *imm > hi)
                    return opErr<MemOp>(pi.ops[idx].first,
                                        pi.ops[idx].second, lineCtx,
                                        std::string(what) +
                                            " out of range");
                out.imm = *imm;
            }
            auto reg = parseReg(regTok);
            if (!reg)
                return opErr<MemOp>(pi.ops[idx].first,
                                    pi.ops[idx].second, lineCtx, reg.error);
            out.base = *reg;
            return Result<MemOp>::success(out);
        }
        return opErr<MemOp>(pi.ops[idx].first, pi.ops[idx].second,
                            lineCtx, "malformed memory operand '" + tok +
                                         "' (want imm(reg))");
    }
    // Bare register -> imm = 0(reg).
    auto reg = parseReg(std::string_view(tok));
    if (!reg)
        return opErr<MemOp>(pi.ops[idx].first, pi.ops[idx].second,
                            lineCtx,
                            "expected imm(reg) or register, got '" + tok +
                                "': " + reg.error);
    out.base = *reg;
    return Result<MemOp>::success(out);
}

// c.lwsp/c.swsp operand: bare uimm (sp implicit) or uimm(sp).
Result<int64_t> parseSpImm(const ParsedInsn& pi, size_t idx, int64_t lo,
                           int64_t hi, const char* what,
                           const char* lineCtx) {
    if (idx >= pi.ops.size())
        return Result<int64_t>::failure(
            std::string(lineCtx) + ": missing operand " +
            std::to_string(idx + 1));
    const std::string tok = squash(pi.ops[idx].first);
    if (tok.find('(') != std::string::npos) {
        auto mem = parseMemOp(pi, idx, lo, hi, what, lineCtx);
        if (!mem) return Result<int64_t>::failure(mem.error);
        if (mem->base != 2)
            return Result<int64_t>::failure(
                std::string(lineCtx) + ": '" + tok +
                "': c.lwsp/c.swsp base must be sp");
        return Result<int64_t>::success(mem->imm);
    }
    return operandRange(pi, idx, lo, hi, what, lineCtx);
}

// ---------------------------------------------------------------------------
// encoders (field layout identical to decodeInsn's extraction)
// ---------------------------------------------------------------------------

uint32_t encR(uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3,
              uint32_t rd, uint32_t op) {
    return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           (rd << 7) | op;
}

uint32_t encI(uint32_t imm12, uint32_t rs1, uint32_t f3, uint32_t rd,
              uint32_t op) {
    return ((imm12 & 0xfffu) << 20) | (rs1 << 15) | (f3 << 12) |
           (rd << 7) | op;
}

uint32_t encS(uint32_t imm12, uint32_t rs2, uint32_t rs1, uint32_t f3) {
    const uint32_t u = imm12 & 0xfffu;
    return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           ((u & 0x1fu) << 7) | 0x23;
}

uint32_t encB(uint32_t imm13, uint32_t rs2, uint32_t rs1, uint32_t f3) {
    const uint32_t u = imm13 & 0x1fffu;
    return (((u >> 12) & 1u) << 31) | (((u >> 5) & 0x3fu) << 25) |
           (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           (((u >> 1) & 0xfu) << 8) | (((u >> 11) & 1u) << 7) | 0x63;
}

uint32_t encU(uint32_t imm20, uint32_t rd, uint32_t op) {
    return ((imm20 & 0xfffffu) << 12) | (rd << 7) | op;
}

uint32_t encJ(uint32_t imm21, uint32_t rd) {
    const uint32_t u = imm21 & 0x1fffffu;
    return (((u >> 20) & 1u) << 31) | (((u >> 1) & 0x3ffu) << 21) |
           (((u >> 11) & 1u) << 20) | (((u >> 12) & 0xffu) << 12) |
           (rd << 7) | 0x6f;
}

void appendWord(std::vector<uint8_t>& out, uint32_t w) {
    out.push_back(static_cast<uint8_t>(w));
    out.push_back(static_cast<uint8_t>(w >> 8));
    out.push_back(static_cast<uint8_t>(w >> 16));
    out.push_back(static_cast<uint8_t>(w >> 24));
}

void appendHalf(std::vector<uint8_t>& out, uint16_t h) {
    out.push_back(static_cast<uint8_t>(h));
    out.push_back(static_cast<uint8_t>(h >> 8));
}

// pc-relative target -> signed byte offset, range-checked and even.
Result<int64_t> pcOffset(Addr pc, int64_t target, int64_t lo, int64_t hi,
                         const char* what) {
    const int64_t off = target - static_cast<int64_t>(pc);
    if ((off & 1) != 0)
        return Result<int64_t>::failure(
            std::string(what) + ": target " + std::to_string(target) +
            " is not 2-byte aligned relative to pc " +
            std::to_string(pc));
    if (off < lo || off > hi)
        return Result<int64_t>::failure(
            std::string(what) + ": offset " + std::to_string(off) +
            " out of range [" + std::to_string(lo) + "," +
            std::to_string(hi) + "]");
    return Result<int64_t>::success(off);
}

// U-immediate operand (lui/auipc): accepts the GNU-as field value
// (signed 20-bit) or the already-shifted multiple-of-0x1000 value, so
// both `lui a0, 0x12345` and disasmText's `lui a0, 305418240` encode the
// same word. Returns the 20-bit field.
Result<uint32_t> parseUimm(const ParsedInsn& pi, size_t idx,
                           const char* lineCtx) {
    auto v = operandNum(pi, idx, lineCtx);
    if (!v) return Result<uint32_t>::failure(v.error);
    // Field interpretation: signed 20-bit value.
    if (*v >= -0x80000 && *v <= 0x7ffff)
        return Result<uint32_t>::success(
            static_cast<uint32_t>(*v) & 0xfffffu);
    // Shifted interpretation: multiple of 0x1000 whose field fits.
    if ((*v & 0xfff) == 0) {
        const int64_t f = *v >> 12;
        if (f >= -0x80000 && f <= 0x7ffff)
            return Result<uint32_t>::success(
                static_cast<uint32_t>(f) & 0xfffffu);
    }
    return opErr<uint32_t>(pi.ops[idx].first, pi.ops[idx].second, lineCtx,
                           "lui/auipc immediate out of range");
}

// ---------------------------------------------------------------------------
// mnemonic tables
// ---------------------------------------------------------------------------

// OP (0x33) / OP-IMM (0x13) funct3 tables shared by base + M extension.
struct RForm {
    const char* name;
    uint32_t funct7;
    uint32_t funct3;
};

const RForm kRForms[] = {
    {"add", 0x00, 0}, {"sll", 0x00, 1}, {"slt", 0x00, 2},
    {"sltu", 0x00, 3}, {"xor", 0x00, 4}, {"srl", 0x00, 5},
    {"or", 0x00, 6},  {"and", 0x00, 7},
    {"sub", 0x20, 0}, {"sra", 0x20, 5},
    {"mul", 0x01, 0}, {"mulh", 0x01, 1}, {"mulhsu", 0x01, 2},
    {"mulhu", 0x01, 3}, {"div", 0x01, 4}, {"divu", 0x01, 5},
    {"rem", 0x01, 6},  {"remu", 0x01, 7},
};

const RForm kIForms[] = {
    {"addi", 0, 0}, {"slti", 0, 2}, {"sltiu", 0, 3},
    {"xori", 0, 4}, {"ori", 0, 6}, {"andi", 0, 7},
};

// Shift-immediate forms: funct7 selects slli/srli/srai.
struct ShiftForm {
    const char* name;
    uint32_t funct7;
    uint32_t funct3;
};
const ShiftForm kShifts[] = {
    {"slli", 0x00, 1}, {"srli", 0x00, 5}, {"srai", 0x20, 5},
};

struct LoadForm {
    const char* name;
    uint32_t funct3;
    uint32_t bytes;
};
const LoadForm kLoads[] = {
    {"lb", 0, 1}, {"lh", 1, 2}, {"lw", 2, 4},
    {"lbu", 4, 1}, {"lhu", 5, 2},
};

struct StoreForm {
    const char* name;
    uint32_t funct3;
    uint32_t bytes;
};
const StoreForm kStores[] = {
    {"sb", 0, 1}, {"sh", 1, 2}, {"sw", 2, 4},
};

struct BranchForm {
    const char* name;
    uint32_t funct3;
};
const BranchForm kBranches[] = {
    {"beq", 0}, {"bne", 1}, {"blt", 4},
    {"bge", 5}, {"bltu", 6}, {"bgeu", 7},
};

// ---------------------------------------------------------------------------
// Zicsr CSR names (subset of csrName()'s table; numeric operands always
// work — names are convenience only).
// ---------------------------------------------------------------------------

uint32_t parseCsr(std::string_view tok) {
    const std::string s = lower(squash(tok));
    static const std::pair<const char*, uint32_t> kCsrs[] = {
        {"fflags", 0x001}, {"frm", 0x002}, {"fcsr", 0x003},
        {"sstatus", 0x100}, {"sie", 0x104}, {"stvec", 0x105},
        {"scounteren", 0x106}, {"sscratch", 0x140}, {"sepc", 0x141},
        {"scause", 0x142}, {"stval", 0x143}, {"sip", 0x144},
        {"satp", 0x180},
        {"mstatus", 0x300}, {"misa", 0x301}, {"medeleg", 0x302},
        {"mideleg", 0x303}, {"mie", 0x304}, {"mtvec", 0x305},
        {"mcounteren", 0x306}, {"mscratch", 0x340}, {"mepc", 0x341},
        {"mcause", 0x342}, {"mtval", 0x343}, {"mip", 0x344},
        {"cycle", 0xc00}, {"time", 0xc01}, {"instret", 0xc02},
        {"cycleh", 0xc80}, {"timeh", 0xc81}, {"instreth", 0xc82},
        {"mvendorid", 0xf11}, {"marchid", 0xf12}, {"mimpid", 0xf13},
        {"mhartid", 0xf14}, {"mconfigptr", 0xf15},
    };
    for (const auto& [name, num] : kCsrs)
        if (s == name) return num;
    // Numeric: decimal or 0x-hex, must fit 12 bits.
    auto v = parseNum(s);
    if (v && *v >= 0 && *v <= 0xfff) return static_cast<uint32_t>(*v);
    return 0xffffffffu;  // sentinel: unresolvable
}

// ---------------------------------------------------------------------------
// RV32C (compressed) encoders — emit the 16-bit halfword directly,
// mirroring expandRvc()'s field extraction in riscv.cpp.
// ---------------------------------------------------------------------------

// c.addi4spn: imm is the byte offset (mult of 4, 4..1020).
uint16_t encCAddi4spn(uint32_t imm, uint32_t rdp) {
    return static_cast<uint16_t>(
        (((imm >> 4) & 0x3u) << 11) | (((imm >> 6) & 0xfu) << 7) |
        (((imm >> 2) & 1u) << 6) | (((imm >> 3) & 1u) << 5) |
        ((rdp - 8u) << 2));
}

// Quadrant-0 lw/sw shared immediate: imm[5:3]->[12:10], imm[2]->[6],
// imm[6]->[5].
uint16_t cQuad0ImmBits(uint32_t imm) {
    return static_cast<uint16_t>((((imm >> 3) & 0x7u) << 10) |
                                 (((imm >> 2) & 1u) << 6) |
                                 (((imm >> 6) & 1u) << 5));
}

// Quadrant-1 c.j/c.jal immediate (imm11, even).
uint16_t encCJImm(uint32_t imm21) {
    const uint32_t u = imm21 & 0x1fffu;
    return static_cast<uint16_t>(
        (((u >> 11) & 1u) << 12) | (((u >> 4) & 1u) << 11) |
        (((u >> 8) & 0x3u) << 9) | (((u >> 10) & 1u) << 8) |
        (((u >> 6) & 1u) << 7) | (((u >> 7) & 1u) << 6) |
        (((u >> 1) & 0x7u) << 3) | (((u >> 5) & 1u) << 2));
}

// Quadrant-1 c.beqz/c.bnez immediate (imm9, even).
uint16_t encCBImm(uint32_t imm9) {
    const uint32_t u = imm9 & 0x1ffu;
    return static_cast<uint16_t>(
        (((u >> 8) & 1u) << 12) | (((u >> 3) & 0x3u) << 10) |
        (((u >> 6) & 0x3u) << 5) | (((u >> 1) & 0x3u) << 3) |
        (((u >> 5) & 1u) << 2));
}

// c.addi16sp nzimm (multiple of 16, nonzero, -512..496).
uint16_t encCAddi16sp(uint32_t imm10) {
    const uint32_t u = imm10 & 0x3ffu;
    return static_cast<uint16_t>(
        (((u >> 9) & 1u) << 12) | (((u >> 4) & 1u) << 6) |
        (((u >> 6) & 1u) << 5) | (((u >> 7) & 0x3u) << 3) |
        (((u >> 5) & 1u) << 2) | (2u << 7) | 0x6001u);
}

// c.lui nzimm6 (nonzero, -32..31): value loaded is imm << 12.
uint16_t encCLui(uint32_t imm6, uint32_t rd) {
    const uint32_t u = imm6 & 0x3fu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 (((u >> 4) & 1u) << 6) |
                                 (((u >> 3) & 1u) << 5) |
                                 (((u >> 1) & 0x3u) << 3) |
                                 ((u & 1u) << 2) | (rd << 7) | 0x6001u);
}

// c.srli/c.srai/c.andi quadrant-1 f3=100 forms.
uint16_t encCShiftAlu(uint32_t sub, uint32_t immOrShamt,
                      uint32_t rs1p) {
    const uint32_t u = immOrShamt & 0x3fu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 (sub << 10) | (((u >> 0) & 0x1fu) << 2) |
                                 ((rs1p - 8u) << 7) | 0x8001u);
}

// c.lwsp/c.swsp quadrant-2 immediates.
uint16_t encCLwspImm(uint32_t imm) {
    const uint32_t u = imm & 0x3ffu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 (((u >> 2) & 0x7u) << 4) |
                                 (((u >> 6) & 0x3u) << 2));
}
uint16_t encCSwspImm(uint32_t imm) {
    const uint32_t u = imm & 0x3ffu;
    return static_cast<uint16_t>((((u >> 2) & 0xfu) << 9) |
                                 (((u >> 6) & 0x3u) << 7));
}

// Compressed-register helpers: rd'/rs1'/rs2' live in x8..x15.
Result<uint32_t> parseCompressedReg(const ParsedInsn& pi, size_t idx,
                                    const char* lineCtx,
                                    const char* role) {
    auto r = operandReg(pi, idx, lineCtx);
    if (!r) return r;
    if (*r < 8 || *r > 15)
        return opErr<uint32_t>(pi.ops[idx].first, pi.ops[idx].second,
                               lineCtx,
                               std::string(role) +
                                   " must be x8-x15 for compressed "
                                   "instruction");
    return r;
}

// ---------------------------------------------------------------------------
// per-mnemonic assembly
// ---------------------------------------------------------------------------

// Assembles one parsed instruction at `pc`. `lineCtx` is the error
// context prefix ("line 3" or empty for single-insn calls).
Result<std::vector<uint8_t>> assembleParsed(const ParsedInsn& pi, Addr pc,
                                            const char* lineCtx) {
    const std::string& m = pi.mnem;
    std::vector<uint8_t> out;
    auto one = [&](uint32_t w) {
        appendWord(out, w);
        return Result<std::vector<uint8_t>>::success(out);
    };
    auto two = [&](uint16_t h) {
        appendHalf(out, h);
        return Result<std::vector<uint8_t>>::success(out);
    };

    // ---- alignment: 4-byte insns need pc%4==0, RVC needs pc%2==0 ----
    const bool isC = !m.empty() && m[0] == 'c' && m.size() > 1 &&
                     m[1] == '.';
    const bool isCBeqz = m == "beqz" || m == "bnez";
    if (pc & 1)
        return Result<std::vector<uint8_t>>::failure(
            std::string(lineCtx) + ": pc " + std::to_string(pc) +
            " is not even");
    if (!isC && !isCBeqz && (pc & 3) != 0)
        return Result<std::vector<uint8_t>>::failure(
            std::string(lineCtx) + ": pc " + std::to_string(pc) +
            " is not 4-byte aligned for a 32-bit instruction");

    // ---- U-type ----
    if (m == "lui" || m == "auipc") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto imm = parseUimm(pi, 1, lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        return one(encU(*imm, *rd, m == "lui" ? 0x37u : 0x17u));
    }

    // ---- jal ----
    if (m == "jal" || m == "j" || m == "call" || m == "tail") {
        // `jal` takes rd,target or just target (rd defaults ra); the jump
        // aliases take a single target operand.
        if (m == "jal" && (pi.ops.size() < 1 || pi.ops.size() > 2)) {
            return Result<std::vector<uint8_t>>::failure(
                std::string(lineCtx) + ": 'jal' expects [rd,] target");
        }
        if (m != "jal" && pi.ops.size() != 1) {
            return Result<std::vector<uint8_t>>::failure(
                std::string(lineCtx) + ": '" + m + "' expects a target");
        }
        uint32_t rd = 1;  // ra (jal/jalr link default)
        size_t targetIdx = 0;
        if (m == "jal" && pi.ops.size() == 2) {
            auto r = operandReg(pi, 0, lineCtx);
            if (!r) return Result<std::vector<uint8_t>>::failure(r.error);
            rd = *r;
            targetIdx = 1;
        } else if (m != "jal") {
            rd = (m == "call") ? 1u : 0u;  // call links ra; j/tail don't
        }
        auto target = operandNum(pi, targetIdx, lineCtx);
        if (!target) return Result<std::vector<uint8_t>>::failure(target.error);
        auto off = pcOffset(pc, *target, -0x100000, 0xffffe, "jal");
        if (!off) return Result<std::vector<uint8_t>>::failure(off.error);
        return one(encJ(static_cast<uint32_t>(*off), rd));
    }

    // ---- jalr ----
    if (m == "jalr" || m == "jr" || m == "ret") {
        if (m == "ret") {
            if (auto r = wantOps(pi, 0, lineCtx); !r)
                return Result<std::vector<uint8_t>>::failure(r.error);
            return one(encI(0, 1, 0, 0, 0x67));  // jalr x0, 0(ra)
        }
        // Forms: `jalr rd, mem` or `jalr mem` (rd defaults ra); `jr rs`.
        size_t memIdx = 0;
        uint32_t rd = 1;
        if (m == "jalr") {
            if (pi.ops.size() < 1 || pi.ops.size() > 2) {
                return Result<std::vector<uint8_t>>::failure(
                    std::string(lineCtx) + ": 'jalr' expects "
                    "[rd,] imm(rs1)");
            }
            if (pi.ops.size() == 2) {
                auto r = operandReg(pi, 0, lineCtx);
                if (!r)
                    return Result<std::vector<uint8_t>>::failure(r.error);
                rd = *r;
                memIdx = 1;
            }
        } else {  // jr rs
            if (auto r = wantOps(pi, 1, lineCtx); !r)
                return Result<std::vector<uint8_t>>::failure(r.error);
            auto rs = operandReg(pi, 0, lineCtx);
            if (!rs) return Result<std::vector<uint8_t>>::failure(rs.error);
            rd = 0;
            return one(encI(0, *rs, 0, rd, 0x67));
        }
        // unreachable
        auto mem = parseMemOp(pi, memIdx, -2048, 2047, "jalr offset",
                              lineCtx);
        if (!mem) return Result<std::vector<uint8_t>>::failure(mem.error);
        return one(encI(static_cast<uint32_t>(mem->imm), mem->base, 0, rd,
                        0x67));
    }

    // ---- branches ----
    for (const BranchForm& f : kBranches) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rs1 = operandReg(pi, 0, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto rs2 = operandReg(pi, 1, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        auto target = operandNum(pi, 2, lineCtx);
        if (!target)
            return Result<std::vector<uint8_t>>::failure(target.error);
        auto off = pcOffset(pc, *target, -4096, 4094, f.name);
        if (!off) return Result<std::vector<uint8_t>>::failure(off.error);
        return one(encB(static_cast<uint32_t>(*off), *rs2, *rs1, f.funct3));
    }

    // ---- loads ----
    for (const LoadForm& f : kLoads) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto mem = parseMemOp(pi, 1, -2048, 2047, "load offset", lineCtx);
        if (!mem) return Result<std::vector<uint8_t>>::failure(mem.error);
        return one(encI(static_cast<uint32_t>(mem->imm), mem->base,
                        f.funct3, *rd, 0x03));
    }

    // ---- stores ----
    for (const StoreForm& f : kStores) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rs2 = operandReg(pi, 0, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        auto mem = parseMemOp(pi, 1, -2048, 2047, "store offset",
                              lineCtx);
        if (!mem) return Result<std::vector<uint8_t>>::failure(mem.error);
        return one(encS(static_cast<uint32_t>(mem->imm), *rs2, mem->base,
                        f.funct3));
    }

    // ---- OP-IMM ----
    for (const RForm& f : kIForms) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto imm = operandRange(pi, 2, -2048, 2047, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        return one(encI(static_cast<uint32_t>(*imm), *rs1, f.funct3, *rd,
                        0x13));
    }
    for (const ShiftForm& f : kShifts) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto sh = operandRange(pi, 2, 0, 31, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        return one(encI(static_cast<uint32_t>(f.funct7 << 5 | *sh),
                        *rs1, f.funct3, *rd, 0x13));
    }

    // ---- OP (incl. M) ----
    for (const RForm& f : kRForms) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto rs2 = operandReg(pi, 2, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        return one(encR(f.funct7, *rs2, *rs1, f.funct3, *rd, 0x33));
    }

    // ---- Zicsr ----
    if (m == "csrrw" || m == "csrrs" || m == "csrrc" ||
        m == "csrrwi" || m == "csrrsi" || m == "csrrci") {
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        const uint32_t csr = parseCsr(pi.ops[1].first);
        if (csr == 0xffffffffu)
            return Result<std::vector<uint8_t>>::failure(
                std::string(lineCtx) + ": '" +
                std::string(pi.ops[1].first) + "': unknown CSR");
        // csrrw/s/c are 5 chars, the immediate forms 6 (trailing 'i');
        // the operation letter is the char before that final 'i'.
        const bool immForm = m.back() == 'i';
        const char opch = immForm ? m[m.size() - 2] : m.back();
        uint32_t f3;
        uint32_t src;
        if (immForm) {
            auto u = operandRange(pi, 2, 0, 31, "CSR immediate", lineCtx);
            if (!u) return Result<std::vector<uint8_t>>::failure(u.error);
            f3 = opch == 'w' ? 5 : opch == 's' ? 6 : 7;
            src = static_cast<uint32_t>(*u);
        } else {
            auto rs = operandReg(pi, 2, lineCtx);
            if (!rs)
                return Result<std::vector<uint8_t>>::failure(rs.error);
            f3 = opch == 'w' ? 1 : opch == 's' ? 2 : 3;
            src = *rs;
        }
        return one(encI(csr, src, f3, *rd, 0x73));
    }

    // ---- system ----
    if (m == "ecall") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return one(0x00000073);
    }
    if (m == "ebreak") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return one(0x00100073);
    }
    if (m == "mret" || m == "sret" || m == "uret" || m == "wfi") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        const uint32_t imm = m == "mret" ? 0x302 : m == "sret" ? 0x102
                              : m == "uret"                 ? 0x002
                                                             : 0x105;
        return one(encI(imm, 0, 0, 0, 0x73));
    }
    if (m == "fence.i") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return one(0x0000100f);
    }
    if (m == "pause") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return one(0x0100000f);
    }
    if (m == "fence") {
        // Optional pred/succ operands are ignored (any encoding decodes).
        return one(0x0ff0000f);  // fence rw, rw
    }
    if (m == "sfence.vma") {
        if (pi.ops.size() > 2)
            return Result<std::vector<uint8_t>>::failure(
                std::string(lineCtx) + ": 'sfence.vma' expects "
                "[rs1, rs2]");
        uint32_t rs1 = 0, rs2 = 0;
        if (!pi.ops.empty()) {
            auto r = operandReg(pi, 0, lineCtx);
            if (!r) return Result<std::vector<uint8_t>>::failure(r.error);
            rs1 = *r;
        }
        if (pi.ops.size() > 1) {
            auto r = operandReg(pi, 1, lineCtx);
            if (!r) return Result<std::vector<uint8_t>>::failure(r.error);
            rs2 = *r;
        }
        // funct12 = 0x09 << 5 | rs2; rd = 0, funct3 = 0.
        return one(encI((0x09u << 5) | rs2, rs1, 0, 0, 0x73));
    }

    // ---- pseudoinstructions ----
    if (m == "nop") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return one(encI(0, 0, 0, 0, 0x13));
    }
    if (m == "mv") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs = operandReg(pi, 1, lineCtx);
        if (!rs) return Result<std::vector<uint8_t>>::failure(rs.error);
        return one(encI(0, *rs, 0, *rd, 0x13));
    }
    if (m == "neg" || m == "not" || m == "seqz" || m == "snez" ||
        m == "sltz" || m == "sgtz") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs = operandReg(pi, 1, lineCtx);
        if (!rs) return Result<std::vector<uint8_t>>::failure(rs.error);
        if (m == "neg") return one(encR(0x20, *rs, 0, 0, *rd, 0x33));
        if (m == "not") return one(encI(0xfff, *rs, 4, *rd, 0x13));
        if (m == "seqz")
            return one(encI(1, *rs, 3, *rd, 0x13));  // sltiu rd,rs,1
        // snez rd,rs = sltu rd,x0,rs ; sltz = slt rd,rs,x0 ;
        // sgtz = slt rd,x0,rs.
        if (m == "snez") return one(encR(0, *rs, 0, 3, *rd, 0x33));
        if (m == "sltz") return one(encR(0, 0, *rs, 2, *rd, 0x33));
        return one(encR(0, *rs, 0, 2, *rd, 0x33));  // sgtz
    }
    if (m == "li") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd)
            return Result<std::vector<uint8_t>>::failure(rd.error);
        auto v = operandNum(pi, 1, lineCtx);
        if (!v) return Result<std::vector<uint8_t>>::failure(v.error);
        // Accept the full unsigned 32-bit range as raw bits.
        int64_t val = *v;
        if (val >= 0 && val <= 0xffffffffll && val > 0x7fffffffll)
            val -= 0x100000000ll;
        if (val < -0x80000000ll || val > 0x7fffffffll)
            return Result<std::vector<uint8_t>>::failure(
                std::string(lineCtx) + ": '" +
                std::string(pi.ops[1].first) +
                "': li immediate out of int32 range");
        const int32_t v32 = static_cast<int32_t>(val);
        if (v32 >= -2048 && v32 <= 2047)
            return one(encI(static_cast<uint32_t>(v32), 0, 0, *rd, 0x13));
        // lui+addi: hi = (v + 0x800) >> 12, lo = v - (hi << 12).
        const int32_t hi = (v32 + 0x800) >> 12;
        const int32_t lo = v32 - (hi << 12);
        appendWord(out, encU(static_cast<uint32_t>(hi) & 0xfffff, *rd,
                             0x37));
        appendWord(out, encI(static_cast<uint32_t>(lo), *rd, 0, *rd,
                             0x13));
        return Result<std::vector<uint8_t>>::success(out);
    }

    // =====================================================================
    // RV32C compressed forms (explicit `c.` mnemonics + beqz/bnez aliases)
    // =====================================================================
    auto cErr = [&](const std::string& msg) {
        return Result<std::vector<uint8_t>>::failure(
            std::string(lineCtx) + ": " + msg);
    };

    if (m == "c.nop") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return two(0x0001);
    }
    if (m == "c.ebreak") {
        if (auto r = wantOps(pi, 0, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        return two(0x9002);
    }

    // c.addi4spn rd', uimm  (quadrant 0, f3=0)
    if (m == "c.addi4spn") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = parseCompressedReg(pi, 0, lineCtx, "rd");
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto imm = operandRange(pi, 1, 4, 1020, "uimm", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        if ((*imm & 3) != 0)
            return cErr("c.addi4spn immediate must be a multiple of 4");
        return two(encCAddi4spn(static_cast<uint32_t>(*imm), *rd));
    }

    // c.lw / c.sw rd'/rs2', uimm(rs1')  (quadrant 0, f3=2/6)
    if (m == "c.lw" || m == "c.sw") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        const bool isLoad = m == "c.lw";
        size_t regIdx = isLoad ? 0 : 0;
        auto reg = parseCompressedReg(pi, regIdx, lineCtx,
                                      isLoad ? "rd" : "rs2");
        if (!reg) return Result<std::vector<uint8_t>>::failure(reg.error);
        // mem operand: uimm(rs1') — reuse parseMemOp then check base.
        auto mem = parseMemOp(pi, 1, 0, 124, "uimm", lineCtx);
        if (!mem) return Result<std::vector<uint8_t>>::failure(mem.error);
        if (mem->base < 8 || mem->base > 15)
            return cErr("c." + m.substr(2) +
                        " base register must be x8-x15");
        if ((mem->imm & 3) != 0)
            return cErr("c." + m.substr(2) +
                        " immediate must be a multiple of 4");
        const uint16_t immBits = cQuad0ImmBits(static_cast<uint32_t>(mem->imm));
        const uint16_t base =
            static_cast<uint16_t>((mem->base - 8u) << 7);
        const uint16_t regBits =
            static_cast<uint16_t>((*reg - 8u) << 2);
        return two(static_cast<uint16_t>(
            immBits | base | regBits | (isLoad ? 0x4000u : 0xc000u) |
            0x0000u));
    }

    // c.addi / c.nop(rd form) / c.li / c.lui / c.addi16sp / c.j / c.jal
    // (quadrant 1)
    if (m == "c.addi") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto imm = operandRange(pi, 1, -32, 31, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        const uint32_t u = static_cast<uint32_t>(*imm) & 0x3fu;
        return two(static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                         (((u & 0x1fu)) << 2) |
                                         ((*rd & 0x1fu) << 7) | 0x0001u));
    }
    if (m == "c.li") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0) return cErr("c.li rd must not be x0");
        auto imm = operandRange(pi, 1, -32, 31, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        const uint32_t u = static_cast<uint32_t>(*imm) & 0x3fu;
        return two(static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                         ((u & 0x1fu) << 2) |
                                         ((*rd & 0x1fu) << 7) | 0x4001u));
    }
    if (m == "c.lui") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0 || *rd == 2)
            return cErr("c.lui rd must not be x0 or sp");
        // imm6 field (-32..31, nonzero); also accept imm<<12 form.
        auto v = operandNum(pi, 1, lineCtx);
        if (!v) return Result<std::vector<uint8_t>>::failure(v.error);
        int64_t f = *v;
        if (f < -32 || f > 31 || f == 0) {
            if ((*v & 0xfff) == 0) {
                const int64_t g = *v >> 12;
                if (g >= -32 && g <= 31 && g != 0) f = g;
            }
        }
        if (f < -32 || f > 31 || f == 0)
            return cErr("c.lui immediate out of range (nzimm6)");
        return two(encCLui(static_cast<uint32_t>(f) & 0x3fu, *rd));
    }
    if (m == "c.addi16sp") {
        if (auto r = wantOps(pi, 1, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto imm = operandRange(pi, 0, -512, 496, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        if (*imm == 0 || (*imm & 15) != 0)
            return cErr("c.addi16sp immediate must be a nonzero "
                        "multiple of 16");
        return two(encCAddi16sp(static_cast<uint32_t>(*imm) & 0x3ffu));
    }
    if (m == "c.j" || m == "c.jal") {
        if (auto r = wantOps(pi, 1, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto target = operandNum(pi, 0, lineCtx);
        if (!target)
            return Result<std::vector<uint8_t>>::failure(target.error);
        auto off = pcOffset(pc, *target, -2048, 2046, m.c_str());
        if (!off) return Result<std::vector<uint8_t>>::failure(off.error);
        const uint16_t immBits = encCJImm(static_cast<uint32_t>(*off));
        // f3=001 c.jal / f3=101 c.j, quadrant 1.
        return two(static_cast<uint16_t>(immBits |
                                         (m == "c.jal" ? 0x2001u
                                                       : 0xa001u)));
    }

    // c.srli / c.srai / c.andi (quadrant 1, f3=100, bit12=0)
    if (m == "c.srli" || m == "c.srai" || m == "c.andi") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = parseCompressedReg(pi, 0, lineCtx, "rd/rs1");
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (m == "c.andi") {
            auto imm = operandRange(pi, 1, -32, 31, "immediate", lineCtx);
            if (!imm)
                return Result<std::vector<uint8_t>>::failure(imm.error);
            return two(encCShiftAlu(2, static_cast<uint32_t>(*imm) & 0x3fu,
                                    *rd));
        }
        auto sh = operandRange(pi, 1, 0, 31, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        return two(encCShiftAlu(m == "c.srai" ? 1 : 0,
                                static_cast<uint32_t>(*sh), *rd));
    }

    // NOTE: c.sub/c.xor/c.or/c.and are intentionally NOT supported —
    // expandRvc() rejects the quadrant-1 f3=100 bit12=1 space as
    // "RV64-only c.subw/c.addw", so those halfwords cannot round-trip
    // through decodeInsn. They fall through to the unsupported-mnemonic
    // error below (along with encCAluReg, which was removed with them).

    // c.beqz / c.bnez (+ unprefixed aliases)
    if (m == "c.beqz" || m == "c.bnez" || m == "beqz" || m == "bnez") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rs1 = parseCompressedReg(pi, 0, lineCtx, "rs1");
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto target = operandNum(pi, 1, lineCtx);
        if (!target)
            return Result<std::vector<uint8_t>>::failure(target.error);
        auto off = pcOffset(pc, *target, -256, 254, m.c_str());
        if (!off) return Result<std::vector<uint8_t>>::failure(off.error);
        const uint32_t f3 = (m == "c.beqz" || m == "beqz") ? 6u : 7u;
        return two(static_cast<uint16_t>(encCBImm(static_cast<uint32_t>(*off)) |
                                         ((*rs1 - 8u) << 7) |
                                         (f3 << 13) | 0x0001u));
    }

    // ---- quadrant 2 ----
    if (m == "c.slli") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0) return cErr("c.slli rd must not be x0");
        auto sh = operandRange(pi, 1, 0, 31, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        const uint32_t u = static_cast<uint32_t>(*sh) & 0x1fu;
        return two(static_cast<uint16_t>((u << 2) |
                                         ((*rd & 0x1fu) << 7) | 0x0002u));
    }
    if (m == "c.lwsp") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0) return cErr("c.lwsp rd must not be x0");
        auto imm = parseSpImm(pi, 1, 0, 1020, "uimm", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        if ((*imm & 3) != 0)
            return cErr("c.lwsp immediate must be a multiple of 4");
        return two(static_cast<uint16_t>(encCLwspImm(static_cast<uint32_t>(
                                                          *imm)) |
                                         ((*rd & 0x1fu) << 7) | 0x4002u));
    }
    if (m == "c.swsp") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rs2 = operandReg(pi, 0, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        auto imm = parseSpImm(pi, 1, 0, 252, "uimm", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        if ((*imm & 3) != 0)
            return cErr("c.swsp immediate must be a multiple of 4");
        return two(static_cast<uint16_t>(encCSwspImm(static_cast<uint32_t>(
                                                          *imm)) |
                                         ((*rs2 & 0x1fu) << 2) | 0xc002u));
    }
    if (m == "c.jr" || m == "c.jalr" || m == "c.mv" || m == "c.add") {
        const bool isJr = m == "c.jr" || m == "c.jalr";
        const size_t want = isJr ? 1 : 2;
        if (auto r = wantOps(pi, want, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (isJr) {
            if (*rd == 0) return cErr(m + " rs1 must not be x0");
            // Quadrant 2, f3=100: c.jr/c.mv have bit12=0, c.jalr/c.add
            // have bit12=1.
            const uint16_t bit12 = m == "c.jalr" || m == "c.add"
                                       ? 0x1000u
                                       : 0u;
            return two(static_cast<uint16_t>(((*rd & 0x1fu) << 7) |
                                             0x8002u | bit12));
        }
        auto rs2 = operandReg(pi, 1, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        if (*rd == 0 || *rs2 == 0)
            return cErr(m + " operands must not be x0");
        if (m == "c.mv")
            return two(static_cast<uint16_t>(((*rd & 0x1fu) << 7) |
                                             ((*rs2 & 0x1fu) << 2) |
                                             0x8002u));
        return two(static_cast<uint16_t>(((*rd & 0x1fu) << 7) |
                                         ((*rs2 & 0x1fu) << 2) |
                                         0x9002u));  // c.add: bit12=1
    }

    // Unknown / unsupported mnemonic.
    return Result<std::vector<uint8_t>>::failure(
        std::string(lineCtx) + ": unsupported mnemonic '" + m + "'");
}

// Assembles a single trimmed, comment-stripped line at `pc`.
Result<std::vector<uint8_t>> assembleLine(std::string_view line, Addr pc,
                                          int lineNo) {
    auto piRes = parseInsn(line, "");
    if (!piRes) return Result<std::vector<uint8_t>>::failure(piRes.error);
    const ParsedInsn& pi = *piRes;
    char ctx[64];
    if (lineNo > 0) {
        std::snprintf(ctx, sizeof(ctx), "line %d", lineNo);
    } else {
        std::snprintf(ctx, sizeof(ctx), "asm");
    }
    auto r = assembleParsed(pi, pc, ctx);
    if (!r && lineNo > 0 && r.error.rfind("line ", 0) != 0)
        r.error = std::string("line ") + std::to_string(lineNo) + ": " +
                  r.error;
    return r;
}

}  // namespace

Result<std::vector<uint8_t>> assembleInsn(std::string_view text, Addr pc) {
    if (text.find('\n') != std::string_view::npos ||
        text.find(';') != std::string_view::npos)
        return Result<std::vector<uint8_t>>::failure(
            "assembleInsn takes a single instruction; use assembleBlock "
            "for multi-line input");
    return assembleLine(stripComment(text), pc, 0);
}

Result<std::vector<uint8_t>> assembleBlock(std::string_view text, Addr pc) {
    std::vector<uint8_t> out;
    size_t pos = 0;
    int lineNo = 0;
    while (pos <= text.size()) {
        size_t end = text.find_first_of("\n;", pos);
        if (end == std::string_view::npos) end = text.size();
        ++lineNo;
        const std::string_view raw = stripComment(text.substr(pos, end - pos));
        const std::string_view line = trim(raw);
        if (!line.empty()) {
            auto bytes = assembleLine(line, pc, lineNo);
            if (!bytes)
                return Result<std::vector<uint8_t>>::failure(bytes.error);
            out.insert(out.end(), bytes->begin(), bytes->end());
            pc += bytes->size();
        }
        if (end == text.size()) break;
        pos = end + 1;
    }
    if (out.empty())
        return Result<std::vector<uint8_t>>::failure(
            "assembleBlock: no instructions found");
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

Result<std::vector<uint8_t>> assembleHexPatch(std::string_view hex) {
    // Scan: skip whitespace and 0x/0X prefixes; collect hex digit pairs.
    std::vector<uint8_t> out;
    int high = -1;  // pending high nibble
    size_t i = 0;
    auto isHex = [](char c) {
        return std::isxdigit(static_cast<unsigned char>(c)) != 0;
    };
    while (i < hex.size()) {
        const char c = hex[i];
        if (std::isspace(static_cast<unsigned char>(c))) {
            ++i;
            continue;
        }
        if (c == '0' && i + 1 < hex.size() &&
            (hex[i + 1] == 'x' || hex[i + 1] == 'X')) {
            i += 2;
            continue;
        }
        if (!isHex(c))
            return Result<std::vector<uint8_t>>::failure(
                "assembleHexPatch: unexpected character '" +
                std::string(1, c) + "'");
        const int nib =
            c <= '9'   ? c - '0'
            : c <= 'F' ? c - 'A' + 10
                       : c - 'a' + 10;
        if (high < 0) {
            high = nib;
        } else {
            out.push_back(static_cast<uint8_t>((high << 4) | nib));
            high = -1;
        }
        ++i;
    }
    if (high >= 0)
        return Result<std::vector<uint8_t>>::failure(
            "assembleHexPatch: odd number of hex digits");
    if (out.empty())
        return Result<std::vector<uint8_t>>::failure(
            "assembleHexPatch: no bytes given");
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

}  // namespace dc
