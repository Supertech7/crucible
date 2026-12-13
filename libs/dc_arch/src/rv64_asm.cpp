// In-place RV64 assembler — see libs/dc_arch/include/dc/rv64_asm.hpp for
// the operand conventions and coverage notes. Encoding tables mirror the
// decoder's field layout in libs/dc_arch/src/rv64_decode.cpp (the RV64
// counterpart of src/riscv_asm.cpp, whose helpers are duplicated here in
// an anonymous namespace because they are file-local there); the unit
// tests in tests/rv64_asm_tests.cpp round-trip every emitted word back
// through decodeInsnRv64.
//
// Every emitted word MUST decode cleanly via decodeInsnRv64: encodings
// the decoder rejects (FP, .d
// atomics, XLEN-dependent bitmanip, reserved compressed slots) are
// rejected here with a clean Result::error instead.

#include "dc/rv64_asm.hpp"

#include "dc/riscv.hpp"

#include <bit>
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

// Parses a `li` operand as raw 64-bit pattern bits: decimal or 0x-hex,
// full unsigned 64-bit range (values >= 2^63 are written as unsigned
// hex), optional leading '-'. Unlike parseNum the magnitude may use all
// 64 bits; a negative sign is applied modulo 2^64 and is limited to
// |v| <= 2^63 so `-0x8000000000000000` (INT64_MIN) is expressible.
Result<uint64_t> parseLiNum(std::string_view tok) {
    tok = trim(tok);
    if (tok.empty())
        return Result<uint64_t>::failure("empty immediate");
    bool neg = false;
    if (tok.front() == '-') {
        neg = true;
        tok.remove_prefix(1);
    } else if (tok.front() == '+') {
        tok.remove_prefix(1);
    }
    const bool hex = tok.size() > 2 && tok[0] == '0' &&
                     (tok[1] == 'x' || tok[1] == 'X');
    const std::string_view digits = hex ? tok.substr(2) : tok;
    if (digits.empty())
        return Result<uint64_t>::failure("bad immediate '" +
                                         std::string(tok) + "'");
    uint64_t mag = 0;
    const auto res = std::from_chars(
        digits.data(), digits.data() + digits.size(), mag,
        hex ? 16 : 10);
    if (res.ec != std::errc() || res.ptr != digits.data() + digits.size())
        return Result<uint64_t>::failure("bad immediate '" +
                                         std::string(tok) + "'");
    if (neg) {
        if (mag > (1ull << 63))
            return Result<uint64_t>::failure("immediate out of range '" +
                                             std::string(tok) + "'");
        return Result<uint64_t>::success(0ull - mag);
    }
    return Result<uint64_t>::success(mag);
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

// `li` operand: full 64-bit pattern (see parseLiNum).
Result<uint64_t> operandLi(const ParsedInsn& pi, size_t idx,
                           const char* lineCtx) {
    if (idx >= pi.ops.size())
        return Result<uint64_t>::failure(
            std::string(lineCtx) + ": missing operand " +
            std::to_string(idx + 1));
    auto r = parseLiNum(squash(pi.ops[idx].first));
    if (!r)
        return opErr<uint64_t>(pi.ops[idx].first, pi.ops[idx].second,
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

// c.lwsp/c.swsp/c.ldsp/c.sdsp operand: bare uimm (sp implicit) or
// uimm(sp).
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
                "': compressed stack operand base must be sp");
        return Result<int64_t>::success(mem->imm);
    }
    return operandRange(pi, idx, lo, hi, what, lineCtx);
}

// ---------------------------------------------------------------------------
// encoders (field layout identical to decodeInsnRv64's extraction)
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
// both `lui a0, 0x12345` and disasmTextRv64's `lui a0, 305418240` encode
// the same word. Returns the 20-bit field.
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

// OP (0x33) funct7/funct3 table covering RV64I base ops, RV64M, and the
// Zba/Zbb/Zbs/Zicond register-register forms the decoder implements.
// (zext.h is funct7=0x04/funct3=4 with rs2 == x0 and is handled
// separately as a 2-operand form; the decoder rejects rs2 != 0 there.)
struct RForm {
    const char* name;
    uint32_t funct7;
    uint32_t funct3;
};

const RForm kRForms[] = {
    // RV64I base.
    {"add", 0x00, 0}, {"sll", 0x00, 1}, {"slt", 0x00, 2},
    {"sltu", 0x00, 3}, {"xor", 0x00, 4}, {"srl", 0x00, 5},
    {"or", 0x00, 6},  {"and", 0x00, 7},
    {"sub", 0x20, 0}, {"sra", 0x20, 5},
    // RV64M (64-bit multiply/divide).
    {"mul", 0x01, 0}, {"mulh", 0x01, 1}, {"mulhsu", 0x01, 2},
    {"mulhu", 0x01, 3}, {"div", 0x01, 4}, {"divu", 0x01, 5},
    {"rem", 0x01, 6},  {"remu", 0x01, 7},
    // Zbb.
    {"orn", 0x20, 6}, {"xnor", 0x20, 4}, {"andn", 0x20, 7},
    {"min", 0x05, 4}, {"minu", 0x05, 5}, {"max", 0x05, 6},
    {"maxu", 0x05, 7},
    {"rol", 0x30, 1}, {"ror", 0x30, 5},
    // Zba shNadd.
    {"sh1add", 0x10, 2}, {"sh2add", 0x10, 4}, {"sh3add", 0x10, 6},
    // Zbs single-bit ops.
    {"bclr", 0x24, 1}, {"bext", 0x24, 5},
    {"binv", 0x34, 1}, {"bset", 0x14, 1},
    // Zicond.
    {"czero.eqz", 0x07, 5}, {"czero.nez", 0x07, 7},
};

const RForm kIForms[] = {
    {"addi", 0, 0}, {"slti", 0, 2}, {"sltiu", 0, 3},
    {"xori", 0, 4}, {"ori", 0, 6}, {"andi", 0, 7},
};

// OP-IMM shift-immediate forms: funct6 (bits [31:26]) selects the op.
// imm12 = funct6 << 6 | shamt6 — bit 25 of the word is shamt[5] on RV64.
struct ShiftForm {
    const char* name;
    uint32_t funct6;
    uint32_t funct3;
};
const ShiftForm kShifts[] = {
    {"slli", 0x00, 1}, {"srli", 0x00, 5}, {"srai", 0x10, 5},
};

// OP-IMM Zbb/Zbs immediate forms (rd, rs1, shamt 0..63):
// imm12 = funct6 << 6 | shamt.
struct BitImmForm {
    const char* name;
    uint32_t funct3;
    uint32_t funct6;
};
const BitImmForm kBitImms[] = {
    {"bclri", 1, 0x12}, {"binvi", 1, 0x1a}, {"bseti", 1, 0x0a},
    {"bexti", 5, 0x12}, {"rori", 5, 0x18},
};

// OP-IMM Zbb unary forms (rd, rs1 — the shamt field is the op select).
struct UnOpForm {
    const char* name;
    uint32_t funct3;
    uint32_t imm12;  // funct6 << 6 | shamt
};
const UnOpForm kUnOps[] = {
    {"clz", 1, 0x600},   // funct6 0x18, shamt 0
    {"ctz", 1, 0x601},   // shamt 1
    {"cpop", 1, 0x602},  // shamt 2
    {"sext.b", 1, 0x604},  // shamt 4
    {"sext.h", 1, 0x605},  // shamt 5
    {"orc.b", 5, 0x287},   // funct6 0x0a, shamt 7
    {"rev8", 5, 0x698},    // funct6 0x1a, shamt 24
};

// OP-32 (0x3b) register-register table: RV64 word ops, the word-width
// M-extension ops, and the Zba .uw address forms.
const RForm kR32Forms[] = {
    {"addw", 0x00, 0}, {"subw", 0x20, 0},
    {"sllw", 0x00, 1}, {"srlw", 0x00, 5}, {"sraw", 0x20, 5},
    {"mulw", 0x01, 0}, {"divw", 0x01, 4}, {"divuw", 0x01, 5},
    {"remw", 0x01, 6}, {"remuw", 0x01, 7},
    {"add.uw", 0x04, 0},
    {"sh1add.uw", 0x10, 2}, {"sh2add.uw", 0x10, 4},
    {"sh3add.uw", 0x10, 6},
};

struct LoadForm {
    const char* name;
    uint32_t funct3;
};
const LoadForm kLoads[] = {
    {"lb", 0}, {"lh", 1}, {"lw", 2}, {"ld", 3},
    {"lbu", 4}, {"lhu", 5}, {"lwu", 6},
};

struct StoreForm {
    const char* name;
    uint32_t funct3;
};
const StoreForm kStores[] = {
    {"sb", 0}, {"sh", 1}, {"sw", 2}, {"sd", 3},
};

struct BranchForm {
    const char* name;
    uint32_t funct3;
};
const BranchForm kBranches[] = {
    {"beq", 0}, {"bne", 1}, {"blt", 4},
    {"bge", 5}, {"bltu", 6}, {"bgeu", 7},
};

// RV64A atomics (opcode 0x2F): funct3 == 2 selects the .w width, 3 the
// .d width. f5 = funct7 >> 2; funct7 = f5 << 2 | aq << 1 | rl. lr forms
// have no rs2 operand (the field is reserved-zero); every other form
// takes rd, rs2, mem.
struct AtomicForm {
    const char* name;  // includes the ".w"/".d" suffix
    uint32_t f5;
    bool hasRs2;
    uint32_t funct3;
};
const AtomicForm kAtomics[] = {
    {"lr.w", 0x02, false, 2},
    {"sc.w", 0x03, true, 2},
    {"amoadd.w", 0x00, true, 2}, {"amoswap.w", 0x01, true, 2},
    {"amoxor.w", 0x04, true, 2}, {"amoor.w", 0x08, true, 2},
    {"amoand.w", 0x0c, true, 2}, {"amomin.w", 0x10, true, 2},
    {"amomax.w", 0x14, true, 2}, {"amominu.w", 0x18, true, 2},
    {"amomaxu.w", 0x1c, true, 2},
    {"lr.d", 0x02, false, 3},
    {"sc.d", 0x03, true, 3},
    {"amoadd.d", 0x00, true, 3}, {"amoswap.d", 0x01, true, 3},
    {"amoxor.d", 0x04, true, 3}, {"amoor.d", 0x08, true, 3},
    {"amoand.d", 0x0c, true, 3}, {"amomin.d", 0x10, true, 3},
    {"amomax.d", 0x14, true, 3}, {"amominu.d", 0x18, true, 3},
    {"amomaxu.d", 0x1c, true, 3},
};

// ---------------------------------------------------------------------------
// Zicsr CSR names (subset of csrName()'s table plus common RV64 CSRs;
// numeric operands always work — names are convenience only).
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
        {"mcounteren", 0x306}, {"mcountinhibit", 0x320},
        {"mscratch", 0x340}, {"mepc", 0x341},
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
// RV64C (compressed) encoders — emit the 16-bit halfword directly,
// mirroring expandRvcRv64()'s field extraction in rv64_decode.cpp.
// ---------------------------------------------------------------------------

// c.addi4spn: imm is the byte offset (mult of 4, 4..1020).
uint16_t encCAddi4spn(uint32_t imm, uint32_t rdp) {
    return static_cast<uint16_t>(
        (((imm >> 4) & 0x3u) << 11) | (((imm >> 6) & 0xfu) << 7) |
        (((imm >> 2) & 1u) << 6) | (((imm >> 3) & 1u) << 5) |
        ((rdp - 8u) << 2));
}

// Quadrant-0 c.lw/c.sw shared immediate: imm[5:3]->[12:10], imm[2]->[6],
// imm[6]->[5].
uint16_t cQuad0ImmBits(uint32_t imm) {
    return static_cast<uint16_t>((((imm >> 3) & 0x7u) << 10) |
                                 (((imm >> 2) & 1u) << 6) |
                                 (((imm >> 6) & 1u) << 5));
}

// Quadrant-0 RV64 c.ld/c.sd immediate: uimm[5:3]->inst[12:10],
// uimm[7:6]->inst[6:5] (byte offset mult of 8, 0..248).
uint16_t cQuad0LdSdImmBits(uint32_t imm) {
    return static_cast<uint16_t>((((imm >> 3) & 0x7u) << 10) |
                                 (((imm >> 6) & 0x3u) << 5));
}

// Quadrant-1 c.j immediate (imm11, even).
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

// Quadrant-1 6-bit immediate field shared by c.addi/c.li/c.addiw/
// c.andi/c.srli/c.srai/c.slli-style forms: imm[5]->inst[12],
// imm[4:0]->inst[6:2].
uint16_t cImm6Field(int64_t imm) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x3fu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 ((u & 0x1fu) << 2));
}

// c.srli/c.srai/c.andi quadrant-1 f3=100 forms. On RV64 bit12 is
// shamt[5] for the shifts (part of the 6-bit amount, not a qualifier).
uint16_t encCShiftAlu(uint32_t sub, uint32_t immOrShamt,
                      uint32_t rs1pIdx) {
    const uint32_t u = immOrShamt & 0x3fu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 (sub << 10) | (((u >> 0) & 0x1fu) << 2) |
                                 (rs1pIdx << 7) | 0x8001u);
}

// Quadrant-1 register-register ALU ops: c.sub/c.xor/c.or/c.and (bit12=0)
// and the RV64-only c.subw/c.addw (bit12=1). funct2 at inst[6:5],
// rd'/rs1' index at inst[9:7], rs2' index at inst[4:2].
uint16_t encCAluReg(uint32_t funct2, bool isWord, uint32_t rs1Idx,
                     uint32_t rs2Idx) {
    return static_cast<uint16_t>(0x8c01u | (isWord ? 0x1000u : 0u) |
                                 (funct2 << 5) | (rs1Idx << 7) |
                                 (rs2Idx << 2));
}

// Quadrant-2 c.lwsp/c.swsp/c.ldsp/c.sdsp immediates.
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

// c.ldsp uimm (mult of 8, 0..504): uimm[5]->inst[12],
// uimm[4:3]->inst[6:5], uimm[8:6]->inst[4:2].
uint16_t encCLdspImm(uint32_t imm) {
    const uint32_t u = imm & 0x1ffu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 (((u >> 3) & 0x3u) << 5) |
                                 (((u >> 6) & 0x7u) << 2));
}

// c.sdsp uimm (mult of 8, 0..504): uimm[5:3]->inst[12:10],
// uimm[8:6]->inst[9:7].
uint16_t encCSdspImm(uint32_t imm) {
    const uint32_t u = imm & 0x1ffu;
    return static_cast<uint16_t>((((u >> 3) & 0x7u) << 10) |
                                 (((u >> 6) & 0x7u) << 7));
}

// c.slli quadrant-2: shamt is 6 bits on RV64 — shamt[5]->inst[12],
// shamt[4:0]->inst[6:2].
uint16_t encCSlli(uint32_t shamt, uint32_t rd) {
    const uint32_t u = shamt & 0x3fu;
    return static_cast<uint16_t>((((u >> 5) & 1u) << 12) |
                                 ((u & 0x1fu) << 2) |
                                 (rd << 7) | 0x0002u);
}

// Compressed-register helpers: rd'/rs1'/rs2' live in x8..x15. The index
// (reg - 8) is what the encoders above want in the 3-bit fields.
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

// Two compressed-register operands for c.sub/c.xor/c.or/c.and/c.subw/
// c.addw: ops[0] is rd'/rs1', ops[1] is rs2'.
Result<std::pair<uint32_t, uint32_t>> parseCompressedRegPair(
    const ParsedInsn& pi, const char* lineCtx) {
    auto rs1 = parseCompressedReg(pi, 0, lineCtx, "rd'/rs1'");
    if (!rs1) return Result<std::pair<uint32_t, uint32_t>>::failure(rs1.error);
    auto rs2 = parseCompressedReg(pi, 1, lineCtx, "rs2'");
    if (!rs2) return Result<std::pair<uint32_t, uint32_t>>::failure(rs2.error);
    return Result<std::pair<uint32_t, uint32_t>>::success(
        {*rs1 - 8u, *rs2 - 8u});
}

// ---------------------------------------------------------------------------
// `li` expansion (full 64-bit range)
// ---------------------------------------------------------------------------

// Appends the RV64 `li` sequence for the 64-bit pattern `u` to `out`:
//   * 1 insn  — addi rd, x0, imm            (fits simm12)
//   * 2 insns — lui rd, hi ; addiw rd, rd, lo (sign-extended-32-bit value)
//   * otherwise a slli+addi Horner chain over signed 12-bit digits,
//     at most 11 instructions (6 digits -> 1 + 5*2).
void emitLi(uint32_t rd, uint64_t u, std::vector<uint8_t>& out) {
    const int64_t sv = std::bit_cast<int64_t>(u);
    if (sv >= -2048 && sv <= 2047) {
        appendWord(out, encI(static_cast<uint32_t>(sv), 0, 0, rd, 0x13));
        return;
    }
    const uint32_t lo32 = static_cast<uint32_t>(u);
    const int64_t sext = static_cast<int64_t>(static_cast<int32_t>(lo32));
    if (sext == sv) {
        // lui+addiw: hi = (v + 0x800) >> 12, lo = v - (hi << 12) keeps
        // lo inside simm12; the addiw sign-extends the low-32 sum back
        // to 64 bits, reproducing the sext32 value exactly.
        const int64_t hi = (sext + 0x800) >> 12;
        const int64_t lo = sext - (hi << 12);
        appendWord(out, encU(static_cast<uint32_t>(hi) & 0xfffffu, rd,
                             0x37));
        appendWord(out, encI(static_cast<uint32_t>(lo), rd, 0, rd, 0x1b));
        return;
    }
    // Horner chain: extract signed 12-bit digits little-endian. Each
    // step picks the in-range digit congruent to the remaining value
    // mod 4096 and carries the rest upward, so sum(d_i * 4096^i) == u
    // (mod 2^64) — and the 64-bit slli/addi wraparound reproduces the
    // exact bit pattern.
    int32_t digs[6] = {};
    uint64_t rem = u;
    for (int i = 0; i < 6; ++i) {
        const uint32_t low = static_cast<uint32_t>(rem & 0xfffu);
        int32_t d = static_cast<int32_t>(low);
        if (d >= 2048) d -= 4096;
        digs[i] = d;
        // rem - d is divisible by 4096 (d == low mod 4096); rem - d >= 0
        // holds because rem == q*4096 + low with q >= 0.
        rem = (rem - static_cast<uint64_t>(d)) >> 12;
    }
    int n = 6;
    while (n > 1 && digs[n - 1] == 0) --n;
    appendWord(out, encI(static_cast<uint32_t>(digs[n - 1]), 0, 0, rd,
                         0x13));
    for (int i = n - 2; i >= 0; --i) {
        appendWord(out, encI(12, rd, 1, rd, 0x13));  // slli rd, rd, 12
        appendWord(out,
                   encI(static_cast<uint32_t>(digs[i]), rd, 0, rd, 0x13));
    }
}

// ---------------------------------------------------------------------------
// per-mnemonic assembly
// ---------------------------------------------------------------------------

// Assembles one parsed instruction at `pc`. `lineCtx` is the error
// context prefix ("line 3" or "asm" for single-insn calls).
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

    // ---- OP-IMM (plain immediate forms) ----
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

    // ---- OP-IMM shifts: slli/srli/srai with 6-bit shamt (0..63) ----
    for (const ShiftForm& f : kShifts) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto sh = operandRange(pi, 2, 0, 63, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        return one(encI((f.funct6 << 6) | static_cast<uint32_t>(*sh),
                        *rs1, f.funct3, *rd, 0x13));
    }

    // ---- OP-IMM Zbb/Zbs immediate forms: bclri/binvi/bseti/bexti/rori --
    for (const BitImmForm& f : kBitImms) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto sh = operandRange(pi, 2, 0, 63, "bit index", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        return one(encI((f.funct6 << 6) | static_cast<uint32_t>(*sh),
                        *rs1, f.funct3, *rd, 0x13));
    }

    // ---- OP-IMM Zbb unary forms: clz/ctz/cpop/sext.b/sext.h/orc.b/rev8 --
    for (const UnOpForm& f : kUnOps) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        return one(encI(f.imm12, *rs1, f.funct3, *rd, 0x13));
    }

    // ---- OP-IMM-32 (0x1b): addiw/W-shifts + Zba slli.uw + Zbb word unary --
    // clzw/ctzw/cpopw share the OP-IMM encodings of clz/ctz/cpop but sit in
    // the OP-IMM-32 major opcode.
    if (m == "clzw" || m == "ctzw" || m == "cpopw") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        const uint32_t imm12 =
            m == "clzw" ? 0x600 : m == "ctzw" ? 0x601 : 0x602;
        return one(encI(imm12, *rs1, 1, *rd, 0x1b));
    }
    if (m == "addiw") {
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto imm = operandRange(pi, 2, -2048, 2047, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        return one(encI(static_cast<uint32_t>(*imm), *rs1, 0, *rd, 0x1b));
    }
    if (m == "slliw" || m == "srliw" || m == "sraiw") {
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto sh = operandRange(pi, 2, 0, 31, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        const uint32_t funct3 = m == "slliw" ? 1 : 5;
        const uint32_t funct7 = m == "sraiw" ? 0x20 : 0;
        return one(encI((funct7 << 5) | static_cast<uint32_t>(*sh),
                        *rs1, funct3, *rd, 0x1b));
    }
    if (m == "slli.uw") {
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto sh = operandRange(pi, 2, 0, 63, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        // funct6 = 0x02 -> imm12 = 0x02 << 6 | shamt.
        return one(encI(0x80u | static_cast<uint32_t>(*sh), *rs1, 1, *rd,
                        0x1b));
    }

    // ---- OP (incl. M + Zbb/Zba/Zbs/Zicond register forms) ----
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

    // ---- zext.h rd, rs1 (Zbb; rs2 field is reserved-zero) ----
    if (m == "zext.h") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        return one(encR(0x04, 0, *rs1, 4, *rd, 0x33));
    }

    // ---- OP-32 (0x3b): word ops + Zba .uw forms ----
    for (const RForm& f : kR32Forms) {
        if (m != f.name) continue;
        if (auto r = wantOps(pi, 3, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs1 = operandReg(pi, 1, lineCtx);
        if (!rs1) return Result<std::vector<uint8_t>>::failure(rs1.error);
        auto rs2 = operandReg(pi, 2, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        return one(encR(f.funct7, *rs2, *rs1, f.funct3, *rd, 0x3b));
    }

    // ---- RV64A .w atomics (optional .aq/.rl/.aqrl suffix) ----
    for (const AtomicForm& f : kAtomics) {
        const std::string base = f.name;
        uint32_t aq = 0, rl = 0;
        bool matched = m == base;
        if (!matched) {
            for (const char* suf : {".aqrl", ".aq", ".rl"}) {
                if (m == base + suf) {
                    matched = true;
                    // .aqrl -> both, .aq -> aq only, .rl -> rl only.
                    aq = suf[1] == 'a' ? 1u : 0u;
                    rl = (std::string_view(suf) == ".rl" ||
                          std::string_view(suf) == ".aqrl")
                             ? 1u
                             : 0u;
                    break;
                }
            }
        }
        if (!matched) continue;
        const size_t want = f.hasRs2 ? 3 : 2;
        if (auto r = wantOps(pi, want, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        uint32_t rs2 = 0;
        size_t memIdx = 1;
        if (f.hasRs2) {
            auto r2 = operandReg(pi, 1, lineCtx);
            if (!r2) return Result<std::vector<uint8_t>>::failure(r2.error);
            rs2 = *r2;
            memIdx = 2;
        }
        auto mem = parseMemOp(pi, memIdx, -2048, 2047, "atomic offset",
                              lineCtx);
        if (!mem) return Result<std::vector<uint8_t>>::failure(mem.error);
        // The A-extension encoding has no immediate field — the rs1
        // operand is a bare base register.
        if (mem->imm != 0)
            return Result<std::vector<uint8_t>>::failure(
                std::string(lineCtx) +
                ": RV64A atomics take a bare (rs1) address");
        // funct7 = f5 << 2 | aq << 1 | rl; rs2 field is zero for lr.
        const uint32_t funct7 = (f.f5 << 2) | (aq << 1) | rl;
        return one((funct7 << 25) | (rs2 << 20) | (mem->base << 15) |
                   (f.funct3 << 12) | (*rd << 7) | 0x2fu);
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
    if (m == "sext.w") {
        // addiw rd, rs, 0 — sign-extend the low 32 bits.
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs = operandReg(pi, 1, lineCtx);
        if (!rs) return Result<std::vector<uint8_t>>::failure(rs.error);
        return one(encI(0, *rs, 0, *rd, 0x1b));
    }
    if (m == "zext.w") {
        // add.uw rd, rs, x0 — zero-extend the low 32 bits.
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto rs = operandReg(pi, 1, lineCtx);
        if (!rs) return Result<std::vector<uint8_t>>::failure(rs.error);
        return one(encR(0x04, 0, *rs, 0, *rd, 0x3b));
    }
    if (m == "li") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd)
            return Result<std::vector<uint8_t>>::failure(rd.error);
        auto v = operandLi(pi, 1, lineCtx);
        if (!v) return Result<std::vector<uint8_t>>::failure(v.error);
        emitLi(*rd, *v, out);
        return Result<std::vector<uint8_t>>::success(std::move(out));
    }

    // =====================================================================
    // RV64C compressed forms (explicit `c.` mnemonics + beqz/bnez aliases)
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
        auto reg = parseCompressedReg(pi, 0, lineCtx,
                                      isLoad ? "rd" : "rs2");
        if (!reg) return Result<std::vector<uint8_t>>::failure(reg.error);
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
            immBits | base | regBits | (isLoad ? 0x4000u : 0xc000u)));
    }

    // c.ld / c.sd rd'/rs2', uimm(rs1')  (quadrant 0, f3=3/7 — RV64-only)
    if (m == "c.ld" || m == "c.sd") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        const bool isLoad = m == "c.ld";
        auto reg = parseCompressedReg(pi, 0, lineCtx,
                                      isLoad ? "rd" : "rs2");
        if (!reg) return Result<std::vector<uint8_t>>::failure(reg.error);
        auto mem = parseMemOp(pi, 1, 0, 248, "uimm", lineCtx);
        if (!mem) return Result<std::vector<uint8_t>>::failure(mem.error);
        if (mem->base < 8 || mem->base > 15)
            return cErr("c." + m.substr(2) +
                        " base register must be x8-x15");
        if ((mem->imm & 7) != 0)
            return cErr("c." + m.substr(2) +
                        " immediate must be a multiple of 8");
        const uint16_t immBits =
            cQuad0LdSdImmBits(static_cast<uint32_t>(mem->imm));
        const uint16_t base =
            static_cast<uint16_t>((mem->base - 8u) << 7);
        const uint16_t regBits =
            static_cast<uint16_t>((*reg - 8u) << 2);
        // f3=3 -> 0x6000 (c.ld), f3=7 -> 0xe000 (c.sd).
        return two(static_cast<uint16_t>(
            immBits | base | regBits | (isLoad ? 0x6000u : 0xe000u)));
    }

    // ---- quadrant 1 ----
    if (m == "c.addi") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        auto imm = operandRange(pi, 1, -32, 31, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        return two(static_cast<uint16_t>(cImm6Field(*imm) |
                                         ((*rd & 0x1fu) << 7) |
                                         0x0001u));
    }
    // c.addiw rd, imm — RV64-only (RV32's c.jal slot; c.jal does not
    // exist on RV64). imm=0 is the valid sext.w form.
    if (m == "c.addiw") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0) return cErr("c.addiw rd must not be x0");
        auto imm = operandRange(pi, 1, -32, 31, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        return two(static_cast<uint16_t>(cImm6Field(*imm) |
                                         ((*rd & 0x1fu) << 7) |
                                         0x2001u));
    }
    if (m == "c.li") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0) return cErr("c.li rd must not be x0");
        auto imm = operandRange(pi, 1, -32, 31, "immediate", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        return two(static_cast<uint16_t>(cImm6Field(*imm) |
                                         ((*rd & 0x1fu) << 7) |
                                         0x4001u));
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
    if (m == "c.j") {
        if (auto r = wantOps(pi, 1, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto target = operandNum(pi, 0, lineCtx);
        if (!target)
            return Result<std::vector<uint8_t>>::failure(target.error);
        auto off = pcOffset(pc, *target, -2048, 2046, m.c_str());
        if (!off) return Result<std::vector<uint8_t>>::failure(off.error);
        const uint16_t immBits = encCJImm(static_cast<uint32_t>(*off));
        // f3=101 c.j, quadrant 1.
        return two(static_cast<uint16_t>(immBits | 0xa001u));
    }

    // c.srli / c.srai / c.andi (quadrant 1, f3=100, sub=0/1/2). RV64:
    // the shift amount is 6 bits (bit12 = shamt[5]).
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
                                    *rd - 8u));
        }
        auto sh = operandRange(pi, 1, 0, 63, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        return two(encCShiftAlu(m == "c.srai" ? 1 : 0,
                                static_cast<uint32_t>(*sh), *rd - 8u));
    }

    // c.sub / c.xor / c.or / c.and (bit12=0) and the RV64-only
    // c.subw / c.addw (bit12=1, funct2 00/01). funct2 10/11 with
    // bit12=1 are reserved and are not accepted.
    if (m == "c.sub" || m == "c.xor" || m == "c.or" || m == "c.and" ||
        m == "c.subw" || m == "c.addw") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        const bool isWord = m == "c.subw" || m == "c.addw";
        auto regs = parseCompressedRegPair(pi, lineCtx);
        if (!regs)
            return Result<std::vector<uint8_t>>::failure(regs.error);
        uint32_t funct2;
        if (isWord) {
            funct2 = m == "c.subw" ? 0u : 1u;
        } else {
            funct2 = m == "c.sub" ? 0u : m == "c.xor" ? 1u
                     : m == "c.or"                 ? 2u
                                                   : 3u;
        }
        return two(encCAluReg(funct2, isWord, regs->first, regs->second));
    }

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
        auto sh = operandRange(pi, 1, 0, 63, "shift amount", lineCtx);
        if (!sh) return Result<std::vector<uint8_t>>::failure(sh.error);
        return two(encCSlli(static_cast<uint32_t>(*sh), *rd));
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
    // c.ldsp rd, uimm — RV64-only (RV32's c.flwsp slot)
    if (m == "c.ldsp") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rd = operandReg(pi, 0, lineCtx);
        if (!rd) return Result<std::vector<uint8_t>>::failure(rd.error);
        if (*rd == 0) return cErr("c.ldsp rd must not be x0");
        auto imm = parseSpImm(pi, 1, 0, 504, "uimm", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        if ((*imm & 7) != 0)
            return cErr("c.ldsp immediate must be a multiple of 8");
        return two(static_cast<uint16_t>(encCLdspImm(static_cast<uint32_t>(
                                                          *imm)) |
                                         ((*rd & 0x1fu) << 7) | 0x6002u));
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
    // c.sdsp rs2, uimm — RV64-only (RV32's c.fswsp slot); rs2 is the full
    // 5-bit CSS field.
    if (m == "c.sdsp") {
        if (auto r = wantOps(pi, 2, lineCtx); !r)
            return Result<std::vector<uint8_t>>::failure(r.error);
        auto rs2 = operandReg(pi, 0, lineCtx);
        if (!rs2) return Result<std::vector<uint8_t>>::failure(rs2.error);
        auto imm = parseSpImm(pi, 1, 0, 504, "uimm", lineCtx);
        if (!imm) return Result<std::vector<uint8_t>>::failure(imm.error);
        if ((*imm & 7) != 0)
            return cErr("c.sdsp immediate must be a multiple of 8");
        return two(static_cast<uint16_t>(encCSdspImm(static_cast<uint32_t>(
                                                          *imm)) |
                                         ((*rs2 & 0x1fu) << 2) | 0xe002u));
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

    // Unknown / unsupported mnemonic (includes FP forms,
    // XLEN-dependent bitmanip, c.jal).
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

Result<std::vector<uint8_t>> assembleInsnRv64(std::string_view text,
                                              Addr pc) {
    if (text.find('\n') != std::string_view::npos ||
        text.find(';') != std::string_view::npos)
        return Result<std::vector<uint8_t>>::failure(
            "assembleInsnRv64 takes a single instruction; use "
            "assembleBlockRv64 for multi-line input");
    return assembleLine(stripComment(text), pc, 0);
}

Result<std::vector<uint8_t>> assembleBlockRv64(std::string_view text,
                                               Addr pc) {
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
            "assembleBlockRv64: no instructions found");
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

}  // namespace dc
