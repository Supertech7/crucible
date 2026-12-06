#pragma once

// In-place AArch64 (A64) assembler for the dc_arm backend.
//
// API mirrors the RV64 assembler (dc/rv64_asm.hpp): assembleInsnArm64
// encodes ONE instruction line, assembleBlockArm64 lays out a multi-line
// block consecutively from `pc`. Arm64Backend::assemble/canAssemble
// delegate here.
//
// Operand conventions match the disassembler's output (arm64_decode.cpp)
// so assemble -> decode -> formatInsn round-trips:
//   * Branches (b/bl/b.cond/cbz/cbnz/tbz/tbnz) and PC-relative loads
//     (ldr literal) take an ABSOLUTE TARGET ADDRESS; `#imm` is also
//     accepted and treated as a byte offset from `pc`.
//   * adr/adrp take an absolute target address (adrp requires the
//     pc-page-relative delta to be a multiple of 4096).
//   * Memory operands: [xn], [xn, #imm], [xn, #imm]!, [xn], #imm,
//     [xn, xm{, ext #amt}] for scalar; the same bracket forms for pairs.
//     Literal loads take a bare address operand instead of brackets.
//   * '#' prefixed immediates are accepted everywhere an immediate is
//     expected (with or without the '#'). NOTE: unlike the RISC-V
//     assembler, '#' is NOT a comment character here — A64 uses it for
//     immediates. ';' separates block lines and '//' starts a comment.
//
// Coverage = the encodings arm64_decode.cpp accepts for the integer +
// branch + load/store + scalar-FP move subset. Anything else fails with
// a clean Result::error; every emitted word is decodable.

#include "dc/arch_backend.hpp"
#include "dc/arm64.hpp"
#include "dc/arm64_simd_tables.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace dc {
namespace arm64 {

// Assembles ONE A64 instruction. `pc` is the address the instruction
// will occupy (required for PC-relative operands). Returns the 4 emitted
// bytes little-endian. `text` must be a single line.
Result<std::vector<uint8_t>> assembleInsnArm64(std::string_view text,
                                                Addr pc);

// Assembles a multi-line block: lines separated by '\n' or ';', '//' and
// blank content skipped. Instructions are laid out consecutively from
// `pc` (each emitted insn advances pc by 4, so pc-relative operands in
// later lines resolve correctly). Errors report "line N".
Result<std::vector<uint8_t>> assembleBlockArm64(std::string_view text,
                                                 Addr pc);

namespace asm_detail {

// ---------------------------------------------------------------------------
// Small parsing helpers
// ---------------------------------------------------------------------------

inline std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' ||
                          s.front() == '\r' || s.front() == '\n'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                          s.back() == '\r' || s.back() == '\n'))
        s.remove_suffix(1);
    return s;
}

inline std::string lower(std::string_view s) {
    std::string r(s);
    for (char& c : r)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return r;
}

inline Result<std::vector<uint8_t>> asmFail(const std::string& m) {
    return Result<std::vector<uint8_t>>::failure("arm64 asm: " + m);
}
inline Result<std::vector<uint8_t>> asmFailAt(const std::string& m, int line) {
    return Result<std::vector<uint8_t>>::failure(
        "arm64 asm line " + std::to_string(line) + ": " + m);
}

// True if the last non-space character before position `pos` is `c`.
inline bool prevNonSpaceIs(std::string_view s, size_t pos, char c) {
    while (pos > 0) {
        --pos;
        if (s[pos] == ' ' || s[pos] == '\t') continue;
        return s[pos] == c;
    }
    return false;
}

// Split operand text on commas, ignoring commas inside [ ] / { } and the
// post-index comma that follows a closing memory ']' (e.g. "[x0], #8").
// Element indices "vN.e[i]" DO allow a following comma to split, so we track
// whether each '[' was an element index (".<bhsd>[" ) or a memory bracket.
inline std::vector<std::string> splitOps(std::string_view s) {
    std::vector<std::string> out;
    std::vector<char> kinds;   // 'm'=memory/other, 'e'=element index
    size_t start = 0;
    bool lastCloseElem = false;  // bracket closed at depth 0 was element
    for (size_t i = 0; i <= s.size(); ++i) {
        const char c = (i < s.size()) ? s[i] : ',';
        if (i == s.size() || (c == ',' && kinds.empty() &&
                              !(prevNonSpaceIs(s, i, ']') && !lastCloseElem))) {
            out.push_back(std::string(trim(s.substr(start, i - start))));
            start = i + 1;
            continue;
        }
        if (c == '[' || c == '{') {
            char kind = 'm';
            if (c == '[') {
                // element index iff preceded by ".<b|h|s|d>"
                size_t j = i;
                while (j > 0 && (s[j - 1] == ' ' || s[j - 1] == '\t')) --j;
                if (j >= 1 && (s[j - 1] == 'b' || s[j - 1] == 'h' ||
                               s[j - 1] == 's' || s[j - 1] == 'd')) {
                    size_t k = j - 1;
                    while (k > 0 && (s[k - 1] == ' ' || s[k - 1] == '\t')) --k;
                    if (k > 0 && s[k - 1] == '.') kind = 'e';
                }
                // "{v0.b}[8]" lane index after a brace list is also an
                // element index, not a memory bracket — otherwise the
                // following comma would merge into a post-index tail.
                if (kind == 'm' && j >= 1 && s[j - 1] == '}') kind = 'e';
            }
            kinds.push_back(kind);
        } else if (c == ']' || c == '}') {
            if (!kinds.empty()) {
                if (kinds.size() == 1) lastCloseElem = (kinds[0] == 'e');
                kinds.pop_back();
            }
        }
    }
    return out;
}

// Integer immediate: optional leading '#', sign, 0x-hex or decimal.
// Full 64-bit range accepted (wraps into int64_t).
inline bool parseImm(std::string_view s0, int64_t& out) {
    std::string_view s = trim(s0);
    if (!s.empty() && s.front() == '#') s.remove_prefix(1);
    s = trim(s);
    if (s.empty()) return false;
    bool neg = false;
    if (s.front() == '-') { neg = true; s.remove_prefix(1); }
    else if (s.front() == '+') { s.remove_prefix(1); }
    if (s.empty()) return false;
    int base = 10;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s.remove_prefix(2);
    }
    if (s.empty()) return false;
    uint64_t v = 0;
    for (char c : s) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (base == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        if (d >= base) return false;
        if (v > (UINT64_MAX - static_cast<uint64_t>(d)) /
                    static_cast<uint64_t>(base))
            return false;
        v = v * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
    }
    if (neg) v = 0 - v;
    out = static_cast<int64_t>(v);
    return true;
}

// Shift/extend spec operand: "name" or "name #amt" (space separated, as
// printed by the disassembler). Returns name lowercased; amt = 0 if the
// amount is absent.
inline bool parseSpec(const std::string& s0, std::string& name,
                      int64_t& amt) {
    std::string t = std::string(trim(s0));
    const size_t p = t.find_last_of(" \t");
    if (p == std::string::npos) {
        name = lower(t);
        amt = 0;
        return !name.empty();
    }
    name = lower(trim(t.substr(0, p)));
    return !name.empty() && parseImm(t.substr(p + 1), amt);
}

// Register token. k: 'w' (32-bit int), 'x' (64-bit int), 's'/'d'/'q' (FP
// scalar), 'p' (sp), 'z' (xzr), 'y' (wzr). n is the architectural field
// 0..31 (31 for sp/zr).
struct Reg {
    int n = -1;
    char k = 0;
};

inline bool parseReg(std::string_view s0, Reg& r) {
    std::string_view s = trim(s0);
    if (s == "sp") { r.n = 31; r.k = 'p'; return true; }
    if (s.size() < 2) return false;
    char c = s[0];
    std::string_view rest = s.substr(1);
    if (c == 'b' || c == 'h' || c == 's' || c == 'd' || c == 'q') {
        int64_t v;
        if (!parseImm(rest, v) || v < 0 || v > 31) return false;
        r.n = static_cast<int>(v);
        r.k = c;
        return true;
    }
    if (c == 'w' || c == 'x') {
        if (c == 'x' && rest == "sp") { r.n = 31; r.k = 'p'; return true; }
        if (rest == "zr") { r.n = 31; r.k = (c == 'x') ? 'z' : 'y'; return true; }
        int64_t v;
        if (!parseImm(rest, v) || v < 0 || v > 30) return false;
        r.n = static_cast<int>(v);
        r.k = c;
        return true;
    }
    return false;
}

// Data-processing register operand (field 31 = xzr/wzr). `ctx64` may pin
// the expected width (-1 = infer from the token).
inline bool dpReg(std::string_view s, int ctx64, bool& is64, uint32_t& field,
                  std::string& err) {
    Reg r;
    if (!parseReg(s, r)) {
        err = "bad register '" + std::string(s) + "'";
        return false;
    }
    switch (r.k) {
        case 'w': is64 = false; break;
        case 'x': is64 = true; break;
        case 'z': is64 = true; break;
        case 'y': is64 = false; break;
        case 'p':
            err = "sp is not valid in a data-processing operand";
            return false;
        default:
            err = "expected a general-purpose register, got '" +
                  std::string(s) + "'";
            return false;
    }
    if (ctx64 >= 0 && static_cast<int>(is64) != ctx64) {
        err = std::string("register width mismatch for '") + std::string(s) +
              "'";
        return false;
    }
    field = static_cast<uint32_t>(r.n);
    return true;
}

// Register operand for add/sub-immediate: field 31 = sp (64-bit) / wzr
// (32-bit). Accepts x/w/sp/xzr/wzr.
inline bool immReg(std::string_view s, bool& is64, uint32_t& field,
                   std::string& err) {
    Reg r;
    if (!parseReg(s, r)) {
        err = "bad register '" + std::string(s) + "'";
        return false;
    }
    switch (r.k) {
        case 'w': is64 = false; break;
        case 'x': is64 = true; break;
        case 'z': is64 = true; break;
        case 'y': is64 = false; break;
        case 'p': is64 = true; break;
        default:
            err = "expected a general-purpose register, got '" +
                  std::string(s) + "'";
            return false;
    }
    field = static_cast<uint32_t>(r.n);
    return true;
}

// Base register for memory operands: always 64-bit, field 31 = sp.
inline bool baseReg(std::string_view s, uint32_t& field, std::string& err) {
    Reg r;
    if (!parseReg(s, r) || (r.k != 'x' && r.k != 'p')) {
        err = "bad base register '" + std::string(s) + "'";
        return false;
    }
    field = static_cast<uint32_t>(r.n);
    return true;
}

// FP scalar register sN/dN -> field n; isD selects s vs d.
inline bool fpReg(std::string_view s, bool& isD, uint32_t& field,
                  std::string& err) {
    Reg r;
    if (!parseReg(s, r) || (r.k != 's' && r.k != 'd')) {
        err = "expected an s/d register, got '" + std::string(s) + "'";
        return false;
    }
    isD = (r.k == 'd');
    field = static_cast<uint32_t>(r.n);
    return true;
}

// Parse a PC-relative target operand: '#imm' = byte offset, otherwise an
// absolute address. Returns the signed byte offset from pc.
inline bool pcRelOff(std::string_view s, Addr pc, int64_t& off,
                     std::string& err) {
    std::string_view t = trim(s);
    if (!t.empty() && t.front() == '#') {
        int64_t v;
        if (!parseImm(t, v)) {
            err = "bad pc-relative offset '" + std::string(s) + "'";
            return false;
        }
        off = v;
        return true;
    }
    int64_t v;
    if (!parseImm(t, v)) {
        err = "bad branch target '" + std::string(s) + "'";
        return false;
    }
    off = v - static_cast<int64_t>(pc);
    return true;
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

inline void emit32(std::vector<uint8_t>& out, uint32_t w) {
    out.push_back(static_cast<uint8_t>(w));
    out.push_back(static_cast<uint8_t>(w >> 8));
    out.push_back(static_cast<uint8_t>(w >> 16));
    out.push_back(static_cast<uint8_t>(w >> 24));
}
inline bool inRange(int64_t v, int64_t lo, int64_t hi) {
    return v >= lo && v <= hi;
}
inline Result<std::vector<uint8_t>> one(uint32_t w) {
    std::vector<uint8_t> out;
    emit32(out, w);
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

// DecodeBitMasks (same algorithm as arm64_decode.cpp) — duplicated here so
// the assembler can invert logical immediates.
inline bool decodeBitMasksL(bool is64, uint32_t immN, uint32_t imms,
                            uint32_t immr, uint64_t& mask) {
    if (!is64 && immN != 0) return false;
    const uint32_t f = (immN << 6) | (~imms & 0x3f);
    int len = -1;
    for (int i = 6; i >= 0; --i)
        if (f & (1u << i)) { len = i; break; }
    if (len < 1) return false;
    const uint32_t levels = (1u << len) - 1;
    const uint32_t S = imms & levels;
    const uint32_t R = immr & levels;
    const uint32_t esize = 1u << len;
    if (S + 1 == esize) return false;
    const uint32_t rot = R % esize;
    uint64_t welem = (uint64_t{1} << (S + 1)) - 1;
    const uint64_t emask = esize == 64 ? ~uint64_t{0} : ((uint64_t{1} << esize) - 1);
    welem &= emask;
    uint64_t telem;
    if (rot == 0) telem = welem;
    else telem = ((welem >> rot) | (welem << (esize - rot))) & emask;
    mask = 0;
    for (uint32_t pos = 0; pos < (is64 ? 64u : 32u); pos += esize)
        mask |= telem << pos;
    if (!is64) mask &= 0xffffffffull;
    return true;
}

// Inverse of decodeBitMasksL: find (immN, immr, imms) producing `mask`.
inline bool encodeBitMask(uint64_t mask, bool is64, uint32_t& immN,
                          uint32_t& immr, uint32_t& imms) {
    const uint32_t nMax = is64 ? 2u : 1u;
    for (uint32_t n = 0; n < nMax; ++n)
        for (uint32_t s = 0; s < 64; ++s)
            for (uint32_t r = 0; r < 64; ++r) {
                uint64_t m = 0;
                if (decodeBitMasksL(is64, n, s, r, m) && m == mask) {
                    immN = n; immr = r; imms = s;
                    return true;
                }
            }
    return false;
}

inline const char* const kCondNames[16] = {
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
};
inline int condOf(std::string_view s) {
    for (int i = 0; i < 16; ++i)
        if (s == kCondNames[i]) return i;
    return -1;
}
inline const char* const kShiftNames[4] = {"lsl", "lsr", "asr", "ror"};
inline int shiftOf(std::string_view s) {
    for (int i = 0; i < 4; ++i)
        if (s == kShiftNames[i]) return i;
    return -1;
}
inline const char* const kExtNames[8] = {
    "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
};
inline int extOf(std::string_view s) {
    for (int i = 0; i < 8; ++i)
        if (s == kExtNames[i]) return i;
    if (s == "lsl") return 3;   // lsl == uxtx in extend contexts
    return -1;
}

// ---------------------------------------------------------------------------
// Memory operand parsing
// ---------------------------------------------------------------------------

struct MemOp {
    uint32_t rn = 0;        // base register field
    bool post = false;      // [xn], #imm
    bool pre = false;       // [xn, #imm]!
    bool hasImm = false;    // immediate present
    int64_t imm = 0;
    bool regOff = false;    // [xn, xm, ext]
    uint32_t rm = 0;
    int ext = -1;           // extend type, -1 = default
    int extAmt = 0;
    bool idx64 = false;     // index register is X (uxtx/sxtx)
};

// Parses "[ ... ]" plus optional trailing ", #imm" (post-index) or "!".
inline bool parseMem(std::string_view s0, MemOp& m, std::string& err) {
    std::string_view s = trim(s0);
    if (s.empty() || s.front() != '[') {
        err = "expected '[' memory operand, got '" + std::string(s0) + "'";
        return false;
    }
    size_t close = s.find(']');
    if (close == std::string_view::npos) {
        err = "unterminated '[' in memory operand";
        return false;
    }
    std::string_view inside = trim(s.substr(1, close - 1));
    std::string_view tail = trim(s.substr(close + 1));
    if (tail == "!") {
        m.pre = true;
    } else if (!tail.empty()) {
        if (tail.front() == ',') {
            int64_t v;
            if (!parseImm(tail.substr(1), v)) {
                err = "bad post-index immediate '" + std::string(tail) + "'";
                return false;
            }
            m.post = true;
            m.imm = v;
            m.hasImm = true;
        } else {
            err = "unexpected text after ']' in '" + std::string(s0) + "'";
            return false;
        }
    }
    auto parts = splitOps(inside);
    if (parts.empty() || parts[0].empty()) {
        err = "empty memory operand";
        return false;
    }
    if (!baseReg(parts[0], m.rn, err)) return false;
    if (parts.size() == 1) return true;
    if (parts.size() == 2) {
        if (parts[1].front() == '#') {
            int64_t v;
            if (!parseImm(parts[1], v)) {
                err = "bad memory immediate '" + parts[1] + "'";
                return false;
            }
            m.imm = v;
            m.hasImm = true;
            return true;
        }
        // Bare index register -> register offset, default extend by width.
        Reg r;
        if (!parseReg(parts[1], r) || (r.k != 'w' && r.k != 'x')) {
            err = "bad index register '" + parts[1] + "'";
            return false;
        }
        m.regOff = true;
        m.rm = static_cast<uint32_t>(r.n);
        m.idx64 = (r.k == 'x');
        m.ext = m.idx64 ? 3 : 2;    // uxtx / uxtw
        return true;
    }
    if (parts.size() == 3) {
        Reg r;
        if (!parseReg(parts[1], r) || (r.k != 'w' && r.k != 'x')) {
            err = "bad index register '" + parts[1] + "'";
            return false;
        }
        m.regOff = true;
        m.rm = static_cast<uint32_t>(r.n);
        std::string ename;
        int64_t eamt = 0;
        if (!parseSpec(parts[2], ename, eamt)) {
            err = "bad extend '" + parts[2] + "'";
            return false;
        }
        int e = extOf(ename);
        if (e < 0) {
            err = "bad extend '" + parts[2] + "'";
            return false;
        }
        m.ext = e;
        m.idx64 = (e == 3 || e == 7);
        if (eamt < 0 || eamt > 4) {
            err = "bad extend amount '" + parts[2] + "'";
            return false;
        }
        m.extAmt = static_cast<int>(eamt);
        return true;
    }
    err = "too many memory operands in '" + std::string(s0) + "'";
    return false;
}

// ---------------------------------------------------------------------------
// Scalar load/store spec + encoder
// ---------------------------------------------------------------------------

// mode: 0 = unsigned scaled imm (ldr/str family), 1 = unscaled imm9
// (ldur/stur family), 2 = unprivileged (ldtr/sttr family).
struct LdStSpec {
    bool isLoad;
    int size;        // 0=B 1=H 2=W 3=X (log2 access bytes for FP too)
    int opc;         // encoding bits[23:22]
    bool prfm;
    int mode;
};

inline bool ldstSpec(const std::string& mn, bool dest64, LdStSpec& sp) {
    auto set = [&](bool l, int sz, int opc, int md, bool pf = false) {
        sp.isLoad = l; sp.size = sz; sp.opc = opc; sp.mode = md; sp.prfm = pf;
        return true;
    };
    const int U = 0, S = 1, P = 2;
    if (mn == "str")  return set(false, dest64 ? 3 : 2, 0, U);
    if (mn == "stur") return set(false, dest64 ? 3 : 2, 0, S);
    if (mn == "sttr") return set(false, dest64 ? 3 : 2, 0, P);
    if (mn == "ldr")  return set(true,  dest64 ? 3 : 2, 1, U);
    if (mn == "ldur") return set(true,  dest64 ? 3 : 2, 1, S);
    if (mn == "ldtr") return set(true,  dest64 ? 3 : 2, 1, P);
    if (mn == "strb")  return set(false, 0, 0, U);
    if (mn == "sturb") return set(false, 0, 0, S);
    if (mn == "sttrb") return set(false, 0, 0, P);
    if (mn == "strh")  return set(false, 1, 0, U);
    if (mn == "sturh") return set(false, 1, 0, S);
    if (mn == "sttrh") return set(false, 1, 0, P);
    if (mn == "ldrb")  return set(true, 0, 1, U);
    if (mn == "ldurb") return set(true, 0, 1, S);
    if (mn == "ldtrb") return set(true, 0, 1, P);
    if (mn == "ldrh")  return set(true, 1, 1, U);
    if (mn == "ldurh") return set(true, 1, 1, S);
    if (mn == "ldtrh") return set(true, 1, 1, P);
    if (mn == "ldrsb") {
        int md = (mn == "ldursb") ? S : (mn == "ldtrsb") ? P : U;
        return set(true, 0, dest64 ? 2 : 3, md);
    }
    if (mn == "ldrsh") {
        int md = (mn == "ldursh") ? S : (mn == "ldtrsh") ? P : U;
        return set(true, 1, dest64 ? 2 : 3, md);
    }
    if (mn == "ldrsw" || mn == "ldursw" || mn == "ldtrsw") {
        if (!dest64) return false;
        int md = (mn == "ldursw") ? S : (mn == "ldtrsw") ? P : U;
        return set(true, 2, 2, md);
    }
    if (mn == "prfm")  return set(true, 3, 2, U, true);
    if (mn == "prfum") return set(true, 3, 2, S, true);
    return false;
}

// FP scalar load/store spec: size 2=S 3=D, opc 0=str 1=ldr.
inline void fpLdstSpec(bool isLoad, uint32_t ftype, LdStSpec& sp, int mode) {
    sp.isLoad = isLoad;
    sp.size = static_cast<int>(ftype);  // log2 access bytes (b/h/s/d/q)
    sp.opc = isLoad ? 1 : 0;
    sp.prfm = false;
    sp.mode = mode;
}

// Emit scalar load/store.
//   mem == nullptr  -> PC-relative literal (litOff = byte offset)
//   mem->regOff     -> register-offset addressing
//   mem->post/pre   -> post/pre-index writeback
//   otherwise       -> unsigned scaled imm (mode U) or unscaled/unpriv
//                      imm9 depending on `forceMode` (spec.mode).
inline Result<std::vector<uint8_t>> emitScalarLdSt(
    const LdStSpec& sp, const MemOp* mem, uint32_t rt, int64_t litOff,
    bool isFp, uint32_t ftype) {
    uint32_t size = static_cast<uint32_t>(sp.size);
    uint32_t opc = static_cast<uint32_t>(sp.opc);
    if (isFp) {
        // SIMD&FP B/H/S/D use size=log2(bytes), opc bit0 = load. The
        // 128-bit Q form is the special size==0, opc[1]==1 encoding.
        if (ftype > 4) return asmFail("bad SIMD&FP access width");
        if (ftype == 4) {
            size = 0;
            opc = sp.isLoad ? 3u : 2u;
        } else {
            size = ftype;
            opc = sp.isLoad ? 1u : 0u;
        }
    }
    const uint32_t base = isFp ? 0x3c000000u : 0x38000000u;
    const uint32_t uimmBase = isFp ? 0x3d000000u : 0x39000000u;
    uint32_t w;

    if (mem == nullptr) {
        // Literal load.
        uint32_t loc;
        if (isFp) {
            if (ftype == 2) loc = 0u;       // s
            else if (ftype == 3) loc = 1u;  // d
            else if (ftype == 4) loc = 2u;  // q
            else return asmFail("B/H SIMD&FP registers have no literal form");
        }
        else if (sp.prfm) loc = 3u;
        else if (!sp.isLoad) return asmFail("store has no literal form");
        else if (sp.opc == 2 && sp.size == 2) loc = 2u;   // ldrsw
        else loc = (sp.size == 3) ? 1u : 0u;
        if ((litOff & 3) != 0 ||
            !inRange(litOff >> 2, -(1 << 18), (1 << 18) - 1))
            return asmFail("literal offset out of range (4-aligned, +/-1MB)");
        w = (loc << 30) | (isFp ? 0x1c000000u : 0x18000000u) |
            (((static_cast<uint32_t>(litOff >> 2)) & 0x7ffffu) << 5) | rt;
        return one(w);
    }

    if (mem->regOff) {
        if (isFp) {
            // FP register offset: only options 2,3,6,7 (uxtw/uxtx/sxtw/sxtx).
            if (!(mem->ext == 2 || mem->ext == 3 || mem->ext == 6 ||
                  mem->ext == 7))
                return asmFail("bad FP register-offset extend");
            if (mem->extAmt > static_cast<int>(ftype))
                return asmFail("FP register-offset shift too large");
            const uint32_t S = (mem->extAmt != 0) ? 1u : 0u;
            // For FP the shift amount is encoded via the S bit + the
            // option field carries the extend; amount = log2(size) when
            // S=1? Decoder: extAmt = S ? log2bytes : 0 — so the printed
            // shift is always the access size. Only S=1 with matching
            // amount is encodable; require extAmt == ftype when S.
            if (S && mem->extAmt != static_cast<int>(ftype))
                return asmFail("FP register-offset shift must equal "
                               "log2(access size)");
            w = (size << 30) | 0x3c000000u | (opc << 22) | (1u << 21) |
                (mem->rm << 16) | (static_cast<uint32_t>(mem->ext) << 13) |
                (S << 12) | (0x2u << 10) | (mem->rn << 5) | rt;
            return one(w);
        }
        int opt = mem->ext;
        if (opt < 0) opt = mem->idx64 ? 3 : 2;
        // 64-bit data allows options {2,3,6,7}; sub-word allows all 8.
        if (size == 3 && !(opt == 2 || opt == 3 || opt == 6 || opt == 7))
            return asmFail("register-offset extend not valid for 64-bit "
                           "data");
        const uint32_t S = (mem->extAmt != 0) ? 1u : 0u;
        // Decoder derives the printed shift from S (always log2(size));
        // bits[11:10] must be 0b10 for the register-offset form.
        if (S && mem->extAmt != static_cast<int>(size))
            return asmFail("register-offset shift must equal log2(size)");
        w = (size << 30) | 0x38000000u | (opc << 22) | (1u << 21) |
            (mem->rm << 16) | (static_cast<uint32_t>(opt) << 13) |
            (S << 12) | (0x2u << 10) | (mem->rn << 5) | rt;
        return one(w);
    }

    if (mem->post || mem->pre) {
        if (isFp && sp.mode == 2)
            return asmFail("unprivileged has no post/pre-index form");
        if (!inRange(mem->imm, -256, 255))
            return asmFail("post/pre-index offset out of range (-256..255)");
        const uint32_t mode = mem->post ? 1u : 3u;
        const uint32_t m2 = isFp ? mode : mode;   // same encoding both
        (void)m2;
        w = (size << 30) | base | (opc << 22) |
            (static_cast<uint32_t>(mem->imm & 0x1ff) << 12) |
            (mem->rn << 5) | rt | (mode << 10);
        return one(w);
    }

    // Unscaled / unprivileged immediate (imm9).
    if (sp.mode == 1 || sp.mode == 2) {
        if (isFp && sp.mode == 2)
            return asmFail("unprivileged (ldtr/sttr) not valid for FP");
        if (!inRange(mem->imm, -256, 255))
            return asmFail("unscaled/unprivileged offset out of range "
                           "(-256..255)");
        const uint32_t mode = (sp.mode == 2) ? 2u : 0u;
        w = (size << 30) | base | (opc << 22) |
            (static_cast<uint32_t>(mem->imm & 0x1ff) << 12) |
            (mem->rn << 5) | rt | (mode << 10);
        return one(w);
    }

    // Unsigned scaled immediate: imm12 = byteoffset >> scale.
    const int scale = isFp ? static_cast<int>(ftype) : sp.size;
    const int64_t memImm = mem->hasImm ? mem->imm : 0;
    if (memImm < 0 || (memImm & ((1 << scale) - 1)) != 0 ||
        (memImm >> scale) > 4095) {
        // Fall back to unscaled imm9 when the mnemonic family allows it
        // and the offset fits — keeps `ldr x0, [x1, #-8]` usable (decodes
        // back as ldur/stur).
        if (inRange(memImm, -256, 255) && sp.mode == 0) {
            w = (size << 30) | base | (opc << 22) |
                (static_cast<uint32_t>(memImm & 0x1ff) << 12) |
                (mem->rn << 5) | rt;
            return one(w);
        }
        return asmFail("unsigned-offset out of range or unaligned "
                       "(must be a multiple of access size, 0..scale*4095)");
    }
    const uint32_t imm12 = static_cast<uint32_t>(memImm >> scale);
    w = (size << 30) | uimmBase | (opc << 22) | (imm12 << 10) |
        (mem->rn << 5) | rt;
    return one(w);
}

// ---------------------------------------------------------------------------
// Pair load/store encoder
// ---------------------------------------------------------------------------

// mn: stp/ldp/stnp/ldnp/ldpsw or FP pair (isFp). For int pairs the
// register width selects opc (w->0, x->2, ldpsw->1).
inline Result<std::vector<uint8_t>> emitPair(
    const std::string& mn, uint32_t rt, uint32_t rt2, const MemOp& mem,
    bool isFp, bool isD, bool is64pair, bool isQ = false) {
    uint32_t opc;
    bool isLoad;
    int scale;      // log2(access bytes)
    uint32_t L;
    if (isFp) {
        opc = isQ ? 2u : (isD ? 1u : 0u);
        scale = isQ ? 4 : (isD ? 3 : 2);
        isLoad = (mn[0] == 'l');
    } else {
        isLoad = (mn[0] == 'l');
        if (mn == "ldpsw") { opc = 1; scale = 2; }
        else if (is64pair) { opc = 2; scale = 3; }
        else { opc = 0; scale = 2; }
    }
    L = isLoad ? 1u : 0u;
    // NoAlloc pairs (stnp/ldnp) use mode 0 and do not write back.
    const bool noalloc = (mn == "stnp" || mn == "ldnp");
    int mode;
    if (noalloc) {
        if (mem.post || mem.pre)
            return asmFail("non-temporal pair has no writeback form");
        mode = 0;
    } else {
        mode = mem.pre ? 3 : (mem.post ? 1 : 2);
    }
    const int64_t pairImm = mem.imm;
    const int64_t scaleBytes = int64_t{1} << scale;
    if (pairImm % scaleBytes != 0)
        return asmFail("pair offset must be a multiple of access size");
    const int64_t imm7 = pairImm / scaleBytes;
    if (!inRange(imm7, -64, 63))
        return asmFail("pair offset out of range (-512..504 bytes)");
    const uint32_t base = isFp ? 0x2c000000u : 0x28000000u;
    const uint32_t w = (opc << 30) | base | (static_cast<uint32_t>(mode) << 23) |
                       (L << 22) | ((static_cast<uint32_t>(imm7) & 0x7f) << 15) |
                       (rt2 << 10) | (mem.rn << 5) | rt;
    return one(w);
}

// ---------------------------------------------------------------------------
// Main per-instruction encoder
// ---------------------------------------------------------------------------

// ---- AdvSIMD '01111' space (VecModImm / VecShiftImm / VecIndexed) ---------
// Operand-shape gate: only claims instructions whose first operand is a
// vector arrangement ("vN.<lanes><b|h|s|d>") — or "dN" for the scalar
// "movi d" form — so scalar orr/bic/fmov/mul/mla forms fall through.

struct VArr {
    uint32_t n = 0;    // register 0..31
    uint32_t lanes = 0;
    uint32_t esz = 0;  // 0=b 1=h 2=s 3=d
    uint32_t Q = 0;    // 128-bit arrangement
    uint32_t bits = 0; // total vector bits (may be 32 for fmlal src "2h")
};

// Parse "vN.<lanes><b|h|s|d>" e.g. v0.16b, v3.4s, v1.2d, v3.2h.
inline bool parseVArr(std::string_view s0, VArr& a) {
    std::string s = lower(trim(s0));
    if (s.size() < 5 || s[0] != 'v') return false;
    const size_t dot = s.find('.');
    if (dot == std::string::npos) return false;
    int64_t rn;
    if (!parseImm(s.substr(1, dot - 1), rn) || rn < 0 || rn > 31)
        return false;
    // NB: s is a std::string — s.substr() returns a NEW string, so a
    // string_view bound to it would dangle (broke all AdvSIMD parsing at
    // /Od; only survived by accident under /O2).
    const std::string t = s.substr(dot + 1);
    size_t i = 0;
    while (i < t.size() && t[i] >= '0' && t[i] <= '9') ++i;
    if (i == 0 || i + 1 != t.size()) return false;
    int64_t lanes;
    {
        std::string ds(t.substr(0, i));
        if (!parseImm(ds, lanes) || lanes <= 0) return false;
    }
    uint32_t esz;
    switch (t[i]) {
        case 'b': esz = 0; break;
        case 'h': esz = 1; break;
        case 's': esz = 2; break;
        case 'd': esz = 3; break;
        default: return false;
    }
    const uint32_t eb = 8u << esz;
    const uint32_t bits = static_cast<uint32_t>(lanes) * eb;
    // 32-bit arrangements only occur as the fp-widening indexed source
    // ("2h"); everything else the disassembler prints is 64 or 128-bit.
    if (bits != 32 && bits != 64 && bits != 128) return false;
    a.n = static_cast<uint32_t>(rn);
    a.lanes = static_cast<uint32_t>(lanes);
    a.esz = esz;
    a.bits = bits;
    a.Q = (bits == 128) ? 1u : 0u;
    return true;
}

// Indexed element operand "vN.<e>[i]" (e in b/h/s/d).
struct VIdxOp {
    uint32_t n = 0;
    char e = 0;
    int64_t idx = -1;
};
inline bool parseVIdx(std::string_view s0, VIdxOp& o) {
    std::string s = lower(trim(s0));
    const size_t lb = s.find('[');
    if (lb == std::string::npos || s.empty() || s.back() != ']')
        return false;
    const size_t dot = s.rfind('.', lb);
    if (dot == std::string::npos || dot + 2 != lb) return false;
    const char e = s[dot + 1];
    if (e != 'b' && e != 'h' && e != 's' && e != 'd') return false;
    int64_t rn;
    if (!parseImm(s.substr(1, dot - 1), rn) || rn < 0 || rn > 31)
        return false;
    int64_t idx;
    if (!parseImm(s.substr(lb + 1, s.size() - lb - 2), idx) || idx < 0)
        return false;
    o.n = static_cast<uint32_t>(rn);
    o.e = e;
    o.idx = idx;
    return true;
}

// Scalar "dN" (movi d immediate form).
inline bool parseDReg(std::string_view s0, uint32_t& n) {
    std::string s = lower(trim(s0));
    if (s.size() < 2 || s[0] != 'd') return false;
    int64_t v;
    if (!parseImm(s.substr(1), v) || v < 0 || v > 31) return false;
    n = static_cast<uint32_t>(v);
    return true;
}

// VFPExpandImm inverse: find the imm8 whose expansion equals `d`.
inline bool fmovImm8(double d, uint32_t& byte) {
    for (uint32_t b = 0; b < 256; ++b) {
        const uint32_t sign = (b >> 7) & 1;
        const uint32_t e = (b >> 4) & 7;
        const uint32_t exp8 = 124u + ((e + 4) & 7);
        const uint32_t frac = (b & 15) << 19;
        const uint32_t bits = (sign << 31) | (exp8 << 23) | frac;
        float f;
        std::memcpy(&f, &bits, sizeof(f));
        double df = f;
        double diff = df - d;
        if (diff < 0) diff = -diff;
        const double tol = 1e-6 * (1.0 + (d < 0 ? -d : d));
        if (diff <= tol) { byte = b; return true; }
    }
    return false;
}

// Names rejected by the decoder (dot-product / FP16 / crypto forms stay
// unallocated); mirrors simdReject() in arm64_decode.cpp.
inline bool vecAsmReject(const char* mn) {
    if (!mn || !*mn) return true;
    static const char* const kRej[] = {
        "sdot", "usdot", "udot", "smmla", "usmmla", "ummla",
        "fcmla", "fcadd", "bfdot", "bfmmla", "bfmlalt", "bfmlalb",
        "sha", "aes", "bcax", "eor3", "rax1", "xar", "sm3", "sm4",
        "sudot",
    };
    for (const char* r : kRej)
        if (std::strncmp(mn, r, std::strlen(r)) == 0) return true;
    return false;
}

// True when `name` is one of the indexed widening mnemonics (dst wider
// than src: smlal/smull families).
inline bool vecIdxIsWiden(const std::string& n) {
    static const char* const kW[] = {
        "smlal", "sqdmlal", "umlal", "smlsl", "sqdmlsl", "umlsl",
        "smull", "sqdmull", "umull",
    };
    for (const char* w : kW) if (n == w) return true;
    return false;
}
// FP widening indexed forms (fmlal/fmlsl + their "2" variants are literal
// table names).
inline bool vecIdxIsFpWiden(const std::string& n) {
    return n == "fmlal" || n == "fmlsl" || n == "fmlal2" ||
           n == "fmlsl2";
}

inline bool vecNameIn(const char* const tab[2][32][4], const std::string& mn,
                      uint32_t& U, uint32_t& op5, uint32_t& sz) {
    for (uint32_t u = 0; u < 2; ++u)
        for (uint32_t o = 0; o < 32; ++o)
            for (uint32_t s = 0; s < 4; ++s) {
                const char* n = tab[u][o][s];
                if (n && n[0] && mn == n) {
                    U = u; op5 = o; sz = s;
                    return true;
                }
            }
    return false;
}

// Attempt to encode an AdvSIMD '01111' instruction. Sets `handled` when
// the mnemonic+operands belong to this space (result may still be a
// failure); leaves handled=false so the caller can try other forms.
inline Result<std::vector<uint8_t>> vecSimdAsm(
    const std::string& mn, const std::vector<std::string>& ops,
    bool& handled) {
    handled = false;
    if (ops.empty()) return asmFail("missing operands");

    VArr dst;
    bool dstIsArr = parseVArr(ops[0], dst);
    if (dstIsArr && dst.bits == 32) dstIsArr = false;  // no 32-bit dst forms
    uint32_t dScalar = 0;
    const bool dstIsD = (mn == "movi") && parseDReg(ops[0], dScalar);
    if (!dstIsArr && !dstIsD) {
        // movi/mvni/orr/bic have no scalar-register forms here; other
        // mnemonics only claim vector-arrangement first operands.
        if (mn == "movi" || mn == "mvni")
            return asmFail("bad vector operand '" + ops[0] + "'");
        return Result<std::vector<uint8_t>>();
    }

    const uint32_t dstQ = dstIsArr ? dst.Q : 0;
    const uint32_t dstEsz = dstIsArr ? dst.esz : 3;

    // ---- VecModImm: movi/mvni/orr/bic/fmov -------------------------------
    if (mn == "movi" || mn == "mvni" || mn == "orr" || mn == "bic" ||
        mn == "fmov") {
        handled = true;
        if (mn == "fmov") {
            // fmov vD.<arr>, #fpimm  (cmode=15)
            if (!dstIsArr) return asmFail("fmov needs a vector destination");
            if (ops.size() != 2) return asmFail("fmov needs 2 operands");
            if (dst.esz == 0) return asmFail("no .b fmov form");
            if (dst.esz == 3 && !dst.Q)
                return asmFail("fmov .d needs .2d arrangement");
            std::string num = ops[1];
            if (!num.empty() && num[0] == '#') num.erase(0, 1);
            char* endp = nullptr;
            const double d = std::strtod(num.c_str(), &endp);
            if (endp == num.c_str() || *endp != '\0')
                return asmFail("bad fmov immediate '" + ops[1] + "'");
            uint32_t byte;
            if (!fmovImm8(d, byte))
                return asmFail("immediate not encodable as fmov imm8");
            const uint32_t U = (dst.esz == 3) ? 1u : 0u;
            const uint32_t b11 = (dst.esz == 1) ? 1u : 0u;
            return one(0x0f000000u | (dstQ << 30) | (U << 29) |
                       (static_cast<uint32_t>(byte >> 5) << 16) |
                       (15u << 12) | (b11 << 11) | (1u << 10) |
                       (static_cast<uint32_t>(byte & 31) << 5) | dst.n);
        }
        // movi/mvni/orr/bic (and scalar movi d)
        if (mn == "orr" || mn == "bic") {
            if (!dstIsArr) return asmFail(mn + " needs a vector destination");
        }
        // 64-bit modified immediate ("movi dN" scalar / "movi vN.2d"):
        // bit j of imm8 -> byte j of the lane pattern = 0xff.
        const bool bitmaskForm =
            dstIsD || (dstIsArr && dstEsz == 3);
        if (bitmaskForm) {
            if (mn != "movi") return asmFail("only 'movi' on .d/.2d");
            if (dstIsArr && !dst.Q)
                return asmFail("movi .d needs .2d arrangement");
            if (ops.size() != 2) return asmFail("movi d needs 2 operands");
            int64_t iv;
            if (!parseImm(ops[1], iv))
                return asmFail("bad movi immediate '" + ops[1] + "'");
            const uint64_t v = static_cast<uint64_t>(iv);
            uint32_t byte = 0;
            for (uint32_t j = 0; j < 8; ++j) {
                const uint32_t bj = static_cast<uint32_t>((v >> (8 * j)) & 0xff);
                if (bj == 0xff) byte |= 1u << j;
                else if (bj != 0)
                    return asmFail("movi d immediate must be a "
                                   "0xff-byte bitmask");
            }
            return one(0x0f000000u | (dstQ << 30) | (1u << 29) | // U=1
                       (static_cast<uint32_t>(byte >> 5) << 16) |
                       (14u << 12) | (1u << 10) |
                       (static_cast<uint32_t>(byte & 31) << 5) |
                       (dstIsD ? dScalar : dst.n));
        }
        if (ops.size() < 2 || ops.size() > 3)
            return asmFail(mn + " needs 2-3 operands");
        int64_t iv;
        if (!parseImm(ops[1], iv) || iv < 0 || iv > 255)
            return asmFail("bad modified-immediate byte '" + ops[1] + "'");
        const uint32_t byte = static_cast<uint32_t>(iv);
        // Optional "lsl #n" / "msl #n" modifier.
        std::string mod;
        int64_t mamt = 0;
        if (ops.size() == 3 &&
            (!parseSpec(ops[2], mod, mamt) ||
             (mod != "lsl" && mod != "msl")))
            return asmFail("bad shift modifier '" + ops[2] + "'");
        const bool isLogic = (mn == "orr" || mn == "bic");
        const uint32_t flag = isLogic ? 1u : 0u;
        uint32_t U = 0, cmode = 0;
        bool msl = false;
        if (mn == "fmov") { /* handled above */ }
        if (mod == "msl") {
            if (!(mamt == 8 || mamt == 16) || dstEsz != 2 || isLogic)
                return asmFail("msl only on .s movi/mvni #8/#16");
            cmode = (mamt == 8) ? 12u : 13u;
            U = (mn == "mvni") ? 1u : 0u;
            msl = true;
        } else {
            const int64_t sh = mamt;
            if (mod.empty() && ops.size() == 3)
                return asmFail("bad shift modifier '" + ops[2] + "'");
            if (dstEsz == 2) {           // .s: lsl 0/8/16/24
                if (sh != 0 && sh != 8 && sh != 16 && sh != 24)
                    return asmFail("bad .s lsl amount");
                cmode = static_cast<uint32_t>((sh >> 3) * 2) + flag;
                U = isLogic ? (mn == "bic" ? 1u : 0u)
                            : (mn == "mvni" ? 1u : 0u);
            } else if (dstEsz == 1) {    // .h: lsl 0/8
                if (sh != 0 && sh != 8)
                    return asmFail("bad .h lsl amount");
                cmode = 8u + (sh ? 2u : 0u) + flag;
                U = isLogic ? (mn == "bic" ? 1u : 0u)
                            : (mn == "mvni" ? 1u : 0u);
            } else {                     // .b (esz0) / .d (esz3): movi only
                if (mn != "movi" || sh != 0 || isLogic)
                    return asmFail("only 'movi' on .b/.d immediate");
                cmode = 14;
                U = (dstEsz == 3) ? 1u : 0u;
                if (dstEsz == 3 && !dst.Q)
                    return asmFail("movi .d needs .2d arrangement");
            }
        }
        if (cmode == 14 && dstEsz == 0 && mn != "movi")
            return asmFail("only 'movi' on .b");
        return one(0x0f000000u | (dstQ << 30) | (U << 29) |
                   (static_cast<uint32_t>(byte >> 5) << 16) |
                   (cmode << 12) | (1u << 10) |
                   (static_cast<uint32_t>(byte & 31) << 5) | dst.n);
    }

    // ---- VecShiftImm -----------------------------------------------------
    {
        uint32_t U = 0, op5 = 0, ec = 0;
        std::string base = mn;
        bool had2 = false;
        if (!base.empty() && base.back() == '2') {
            // Narrow/long Q=1 forms print a trailing '2' (op5 16..20).
            had2 = true;
            base.pop_back();
        }
        bool inTable = false;
        for (uint32_t u = 0; u < 2 && !inTable; ++u)
            for (uint32_t o = 0; o < 32 && !inTable; ++o)
                for (uint32_t e = 0; e < 4; ++e) {
                    const char* nname = kVecShiftImmName[u][o][e];
                    if (nname && nname[0] && base == nname) {
                        inTable = true; U = u; op5 = o; ec = e;
                    }
                }
        if (ops.size() == 3 && dstIsArr) {
            // Try every (U,op5,ec) whose name matches `base`; validate the
            // arrangement pair and shift amount per opcode group.
            VArr src;
            int64_t sh = 0;
            if (parseVArr(ops[1], src) && src.bits != 32 &&
                parseImm(ops[2], sh)) {
                for (uint32_t u = 0; u < 2; ++u)
                for (uint32_t o = 0; o < 32; ++o)
                for (uint32_t e = 0; e < 4; ++e) {
                    const char* nname = kVecShiftImmName[u][o][e];
                    if (!nname || !nname[0] || base != nname) continue;
                    if (vecAsmReject(nname)) continue;
                    const bool narrow = (o >= 16 && o <= 19);
                    const bool lng = (o == 20);
                    uint32_t Qw;
                    if (narrow) {
                        // dst = vecArrange(Q, e); src = vecArrange(true,e+1)
                        if (dst.esz != e || src.esz != e + 1 || src.Q != 1)
                            continue;
                        Qw = dst.Q;
                    } else if (lng) {
                        // dst = vecArrange(true, e+1); src = vecArrange(Q,e)
                        if (src.esz != e || dst.esz != e + 1 || dst.Q != 1)
                            continue;
                        Qw = src.Q;
                    } else {
                        // same-size: identical arrangements.
                        if (dst.esz != e || src.esz != e ||
                            dst.Q != src.Q || dst.lanes != src.lanes)
                            continue;
                        Qw = dst.Q;
                        if (e == 3 && !Qw) continue;   // no .d Q=0
                    }
                    // Disasm appends '2' iff Q==1 on narrow (16..19)/long(20).
                    const bool need2 = (narrow || lng) && Qw;
                    if (had2 != need2) continue;
                    const uint32_t E = 8u << e;
                    const bool left =
                        (o == 10 || o == 12 || o == 14 || o == 20);
                    int64_t v;
                    if (left) v = static_cast<int64_t>(E) + sh;
                    else v = static_cast<int64_t>(2 * E) - sh;
                    if (v < 8 || v > 127) continue;
                    // esize must be the highest power of two <= v.
                    uint32_t ec2 = 0;
                    for (uint32_t t = static_cast<uint32_t>(v);
                         t >= 16; t >>= 1) ++ec2;
                    if (ec2 != e) continue;
                    handled = true;
                    return one((Qw << 30) | (u << 29) | 0x0f000000u |
                               (static_cast<uint32_t>(v) << 16) |
                               (o << 11) | (1u << 10) |
                               (src.n << 5) | dst.n);
                }
            }
        }
        // If the mnemonic is a shiftimm name but operands are wrong, still
        // claim it (better error than "unknown mnemonic").
        if (inTable) {
            handled = true;
            return asmFail("bad VecShiftImm operands for '" + mn + "'");
        }
    }

    // ---- VecIndexed ------------------------------------------------------
    {
        std::string base = mn;
        bool stripped2 = false;
        if (base.size() > 2 && base.back() == '2') {
            // int-widen Q=1 forms print a trailing '2' (smlal2 etc.);
            // literal table names (fmlal2/fmlsl2) match exactly first.
            uint32_t tu, to, ts;
            if (!vecNameIn(kVecIdxName, base, tu, to, ts)) {
                base.pop_back();
                stripped2 = true;
            }
        }
        if (ops.size() == 3 && dstIsArr) {
            VArr src;
            VIdxOp idx;
            if (parseVArr(ops[1], src) && parseVIdx(ops[2], idx)) {
                for (uint32_t u = 0; u < 2; ++u)
                for (uint32_t o = 0; o < 32; ++o)
                for (uint32_t s = 0; s < 4; ++s) {
                    const char* nname = kVecIdxName[u][o][s];
                    if (!nname || !nname[0] || base != nname) continue;
                    if (vecAsmReject(nname)) continue;
                    const std::string nm(nname);
                    // Expected element letter + index packing by sz.
                    char wantElem;
                    uint32_t Qw = 0;
                    const bool fpW = vecIdxIsFpWiden(nm);
                    if (!fpW && src.bits == 32) continue;
                    if (vecIdxIsWiden(nm)) {
                        // dst = vecArrange(true, sz+1); src = vecArrange(Q,sz)
                        if (s < 1 || s > 2 || dst.esz != s + 1 ||
                            dst.Q != 1 || src.esz != s)
                            continue;
                        Qw = src.Q;
                        wantElem = (s == 1) ? 'h' : 's';
                    } else if (fpW) {
                        // fmlal/fmlsl(s z=2): dst .2s/.4s, src "2h"/"4h".
                        if (s != 2 || dst.esz != 2) continue;
                        Qw = dst.Q;
                        if (src.esz != 1 || src.Q != 0 ||
                            src.lanes != (Qw ? 4u : 2u))
                            continue;
                        wantElem = 'h';
                    } else {
                        // same-size: dst == src arrangement.
                        const uint32_t ea = (s == 3) ? 3u : (s == 2 ? 2u : 1u);
                        if (dst.esz != ea || src.esz != ea ||
                            dst.Q != src.Q || dst.lanes != src.lanes)
                            continue;
                        Qw = dst.Q;
                        wantElem = "hsd"[ea - 1];
                    }
                    // The '2' suffix is required iff this is an int-widen
                    // op with Q==1 (wide source arrangement).
                    if (stripped2 != (vecIdxIsWiden(nm) && Qw != 0))
                        continue;
                    if (idx.e != wantElem) continue;
                    // Index/Vm packing mirrors decodeAdvSimd.
                    uint32_t hb, L, M, rm4;
                    if (s == 3) {
                        if (idx.idx < 0 || idx.idx > 1) continue;
                        hb = static_cast<uint32_t>(idx.idx);
                        if ((o & 1) != hb) continue;
                        if (idx.n > 31) continue;
                        M = (idx.n >> 4) & 1; rm4 = idx.n & 15;
                        L = 0;
                    } else if (s == 2) {
                        if (idx.idx < 0 || idx.idx > 3) continue;
                        hb = static_cast<uint32_t>(idx.idx >> 1);
                        if ((o & 1) != hb) continue;
                        if (idx.n > 31) continue;
                        L = static_cast<uint32_t>(idx.idx & 1);
                        M = (idx.n >> 4) & 1; rm4 = idx.n & 15;
                    } else {  // s 0/1 -> .h
                        if (idx.idx < 0 || idx.idx > 7) continue;
                        hb = static_cast<uint32_t>(idx.idx >> 2);
                        if ((o & 1) != hb) continue;
                        if (idx.n > 15) continue;
                        L = static_cast<uint32_t>((idx.idx >> 1) & 1);
                        M = static_cast<uint32_t>(idx.idx & 1);
                        rm4 = idx.n;
                    }
                    handled = true;
                    return one((Qw << 30) | (u << 29) | 0x0f000000u |
                               (static_cast<uint32_t>(s) << 22) |
                               (static_cast<uint32_t>(L) << 21) |
                               (static_cast<uint32_t>(M) << 20) |
                               (rm4 << 16) | (o << 11) |
                               (src.n << 5) | dst.n);
                }
            }
        }
        // Recognized indexed mnemonic with bad operands -> claim + error.
        {
            std::string probe = base;
            uint32_t tu, to, ts;
            if (vecNameIn(kVecIdxName, probe, tu, to, ts) ||
                vecNameIn(kVecIdxName, mn, tu, to, ts)) {
                handled = true;
                return asmFail("bad VecIndexed operands for '" + mn + "'");
            }
        }
    }

    return Result<std::vector<uint8_t>>();
}

// ---- AdvSIMD '01110' space (VecThreeSame / VecMisc / VecPermute) ---------
// Arrangement helpers mirroring vecArrange()/fpVecArr() in the decoder.
inline const char* vArrName(uint32_t Q, uint32_t esz) {
    static const char* const kQ[4] = {"16b", "8h", "4s", "2d"};
    static const char* const kN[4] = {"8b", "4h", "2s", "1d"};
    return (Q ? kQ : kN)[esz & 3];
}
// Match a parsed arrangement against element size + Q (64/128-bit forms).
inline bool varrMatch(const VArr& a, uint32_t esz, uint32_t Q) {
    return a.esz == esz && a.Q == Q &&
           a.bits == (Q ? 128u : 64u);
}
// Arrangement string "<lanes><bhsd>" from a parsed VArr.
inline std::string varrText(const VArr& a) {
    return std::to_string(a.lanes) + "bhsd"[a.esz & 3];
}
// Parse a GPR operand "wN"/"xN" -> (is64, num).
inline bool parseGpr(std::string_view s0, uint32_t& is64, uint32_t& n) {
    std::string s = lower(trim(s0));
    if (s.size() < 2) return false;
    if (s[0] == 'w') is64 = 0;
    else if (s[0] == 'x') is64 = 1;
    else return false;
    int64_t v;
    if (!parseImm(s.substr(1), v) || v < 0 || v > 31) return false;
    n = static_cast<uint32_t>(v);
    return true;
}
// Reverse name lookup over a [2][4][32] mnemonic table.
inline bool vecFindTS(const std::string& mn, uint32_t& U, uint32_t& sz,
                      uint32_t& opc) {
    for (uint32_t u = 0; u < 2; ++u)
        for (uint32_t s = 0; s < 4; ++s)
            for (uint32_t o = 0; o < 32; ++o) {
                const char* n = kVecTSName[u][s][o];
                if (n && n[0] && mn == n) { U = u; sz = s; opc = o; return true; }
            }
    return false;
}
inline bool vecFindPerm(const std::string& mn, uint32_t& U, uint32_t& sz,
                        uint32_t& op6) {
    for (uint32_t u = 0; u < 2; ++u)
        for (uint32_t s = 0; s < 4; ++s)
            for (uint32_t o = 0; o < 64; ++o) {
                const char* n = kVecPermName[u][s][o];
                if (n && n[0] && mn == n) { U = u; sz = s; op6 = o; return true; }
            }
    return false;
}
// Misc reverse lookup: returns U,sz,opc and the b16 slot.
inline bool vecFindMisc(const std::string& mn, uint32_t& U, uint32_t& sz,
                        uint32_t& opc, uint32_t& b16) {
    for (uint32_t u = 0; u < 2; ++u)
        for (uint32_t s = 0; s < 4; ++s)
            for (uint32_t o = 0; o < 32; ++o)
                for (uint32_t b = 0; b < 32; ++b) {
                    const char* n = kVecMiscTab[u][s][o][b];
                    if (n && n[0] && mn == n) {
                        U = u; sz = s; opc = o; b16 = b; return true;
                    }
                }
    return false;
}
// Does the misc (U,sz,opc) row treat bits[20:16] as Rm (pure register row)?
// Mirrors miscRegRow() in the decoder: all of slots 0..2 share one name.
inline bool miscRowIsReg(uint32_t U, uint32_t sz, uint32_t opc) {
    const char* const* row = kVecMiscTab[U][sz][opc];
    return row[0] && row[1] && row[2] && *row[0] && *row[1] && *row[2] &&
           std::strcmp(row[0], row[1]) == 0 &&
           std::strcmp(row[0], row[2]) == 0;
}
// Strip a trailing Q-suffix '2' (never for rev32).
inline std::string vecStrip2(std::string m) {
    if (m.size() > 1 && m.back() == '2' && m != "rev32") m.pop_back();
    return m;
}
// Is this a Misc across-lane reduction (scalar dest)?
inline bool miscReduceNameA(const std::string& mn) {
    static const char* const kR[] = {
        "saddlv", "uaddlv", "smaxv", "sminv", "umaxv", "uminv", "addv",
        "fmaxv", "fminv", "fmaxnmv", "fminnmv",
    };
    for (const char* r : kR) if (mn == r) return true;
    return false;
}
// FP-ness for misc/permute mnemonics (incl. converts not starting 'f').
inline bool miscFpName(const std::string& mn) {
    return mn[0] == 'f' || mn == "scvtf" || mn == "ucvtf" ||
           mn == "urecpe";
}
// Scalar dest letter for a misc reduction.
inline char miscReduceScalarA(const std::string& mn, uint32_t U,
                              uint32_t sz) {
    if (mn[0] == 'f') return U ? 's' : 'h';
    if (mn.size() >= 5 && mn.compare(0, 5, "saddl") == 0)  // *addlv wider
        return "bhsd"[(sz + 1) & 3];
    return "bhsd"[sz & 3];
}
// FP arrangement for threesame/misc (fp64 needs Q; "" = invalid).
inline const char* fpArrA(bool Q, uint32_t sz) {
    if (sz & 1) return Q ? "2d" : "";
    return Q ? "4s" : "2s";
}

// Attempt to encode an AdvSIMD '01110' instruction.
inline Result<std::vector<uint8_t>> vecSimd10Asm(
    const std::string& mn0, const std::vector<std::string>& ops,
    bool& handled) {
    handled = false;
    if (ops.empty()) return Result<std::vector<uint8_t>>();
    const std::string mn = lower(mn0);
    if (vecAsmReject(mn.c_str())) return Result<std::vector<uint8_t>>();

    // Operand-shape gate: '01110' ops never take a leading scalar GPR
    // destination except smov/umov/mov-ins (handled below).
    VArr d0, s0, s1;
    VIdxOp didx, sidx;
    const bool o0arr = parseVArr(ops[0], d0);
    const bool o0idx = parseVIdx(ops[0], didx);
    uint32_t g64 = 0, gn = 0;
    const bool o0gpr = parseGpr(ops[0], g64, gn);

    // '01111' indexed forms are "vd.T, vn.T, vm.e[i]" -- three operands whose
    // last is an element index. Those belong to vecSimdAsm, not here.
    {
        VArr t1, t2;
        VIdxOp tidx;
        if (ops.size() == 3 && o0arr && parseVArr(ops[1], t1) &&
            parseVIdx(ops[2], tidx))
            return Result<std::vector<uint8_t>>();
    }

    // ---- VecPermute copy / 2-register forms (U sz = 00) ------------------
    // dup vd.T, vn.e[i] | dup vd.T, wN/xN | mov vd.e[i], wN/xN |
    // mov vd.e[i], vn.e[j] | smov/umov wN/xN, vn.e[i] | ext vd,vn,vm,#i
    // imm5 = bits[20:16]; op6 = bits[15:10]; Rn = bits[9:5]; Rd = bits[4:0].
    {
        const bool isCopy = (mn == "dup" || mn == "mov" || mn == "smov" ||
                             mn == "umov" || mn == "ext");
        // Only claim when an operand is actually vector-shaped; otherwise a
        // scalar mnemonic that shares the name (e.g. `mov x0, x1`) must fall
        // through to the scalar assembler.
        VIdxOp g1idx; VArr g1arr;
        const bool g1vec = ops.size() >= 2 &&
            (parseVIdx(ops[1], g1idx) || parseVArr(ops[1], g1arr));
        const bool copyPlausible =
            o0arr || o0idx || (o0gpr && ops.size() >= 2 &&
                               parseVIdx(ops[1], g1idx));
        if (isCopy && copyPlausible) {
            // imm5 for element (esz,idx): lowest set bit = esz, rest = idx.
            auto imm5Of = [](char e, int64_t idx) -> int64_t {
                const uint32_t es = e == 'b' ? 0 : e == 'h' ? 1 :
                    e == 's' ? 2 : 3;
                return static_cast<int64_t>(((idx & 0x1f) << (es + 1)) |
                                            (1u << es));
            };
            auto eszOf = [](char e) -> uint32_t {
                return e == 'b' ? 0 : e == 'h' ? 1 : e == 's' ? 2 : 3;
            };
            bool anyName = false;
            for (uint32_t u = 0; u < 2 && !handled; ++u)
            for (uint32_t s = 0; s < 4 && !handled; ++s) {
                if (s != 0) continue;   // copy/ext only exist at sz==0
                for (uint32_t o6 = 0; o6 < 64 && !handled; ++o6) {
                    const char* pn = kVecPermName[u][s][o6];
                    if (!pn || !pn[0]) continue;
                    // "mov wN, vn.s[i]" / "mov xN, vn.d[i]" are umov aliases.
                    const bool nameMatch =
                        (mn == pn) ||
                        (mn == "mov" && o6 == 15 &&
                         std::strcmp(pn, "umov") == 0);
                    if (!nameMatch) continue;
                    if (vecAsmReject(pn)) continue;
                    anyName = true;
                    uint32_t w = 0;
                    bool ok = false;
                    const bool isExt = (u == 1 && (o6 & 1) == 0);
                    const bool isIns = (u == 1 && (o6 & 1));
                    if (isExt) {
                        // ext vd.T, vn.T, vm.T, #idx ; idx = op6>>1 <= 15
                        if (ops.size() == 4 && o0arr &&
                            parseVArr(ops[1], s0) && parseVArr(ops[2], s1)) {
                            int64_t iv;
                            const uint32_t Q = d0.Q;
                            if (parseImm(ops[3], iv) && iv >= 0 && iv <= 15 &&
                                iv == static_cast<int64_t>(o6 >> 1) &&
                                varrMatch(d0, 0, Q) && varrMatch(s0, 0, Q) &&
                                varrMatch(s1, 0, Q)) {
                                w = (Q << 30) | (1u << 29) | 0x0e000000u |
                                    (s1.n << 16) | (o6 << 10) | (s0.n << 5) |
                                    d0.n;
                                ok = true;
                            }
                        }
                    } else if (isIns) {
                        // mov vd.e[i], vn.e[j] : imm5=dst elem, src idx=op6>>2.
                        // op6 = (srcIdx<<2)|3 (low bits are constant).
                        if (ops.size() == 2 && o0idx && parseVIdx(ops[1], sidx) &&
                            didx.e == sidx.e) {
                            const int64_t im = imm5Of(didx.e, didx.idx);
                            const uint32_t es = eszOf(didx.e);
                            const uint32_t wantO6 =
                                (static_cast<uint32_t>(sidx.idx) << 2) | 1u;
                            if (im > 0 && im <= 31 && wantO6 < 64 &&
                                o6 == wantO6) {
                                w = (1u << 30) | (1u << 29) | 0x0e000000u |
                                    (static_cast<uint32_t>(im) << 16) |
                                    (o6 << 10) | (sidx.n << 5) | didx.n;
                                ok = true;
                            }
                        }
                    } else if (u == 0) {
                        // U=0 sz=0: op6 1=dup elem, 3=dup gen, 7=mov gpr->elem,
                        // 11=smov, 15=umov.
                        if (o6 == 1) {           // dup vd.T, vn.e[i]
                            if (ops.size() == 2 && o0arr &&
                                parseVIdx(ops[1], sidx)) {
                                const int64_t im = imm5Of(sidx.e, sidx.idx);
                                const uint32_t es = eszOf(sidx.e);
                                const uint32_t Q = d0.Q;
                                if (im > 0 && im <= 31 &&
                                    (es != 3 || Q) && varrMatch(d0, es, Q)) {
                                    w = (Q << 30) | 0x0e000000u |
                                        (static_cast<uint32_t>(im) << 16) |
                                        (o6 << 10) | (sidx.n << 5) | d0.n;
                                    ok = true;
                                }
                            }
                        } else if (o6 == 3) {    // dup vd.T, wN/xN
                            uint32_t gg = 0, gi = 0;
                            if (ops.size() == 2 && o0arr &&
                                parseGpr(ops[1], gg, gi)) {
                                const uint32_t es = d0.esz;
                                const uint32_t Q = d0.Q;
                                const int64_t im = 1ll << es;  // index 0
                                if (im <= 31 && (es != 3 || Q) &&
                                    gg == (es == 3 ? 1u : 0u) &&
                                    varrMatch(d0, es, Q)) {
                                    w = (Q << 30) | 0x0e000000u |
                                        (static_cast<uint32_t>(im) << 16) |
                                        (o6 << 10) | (gi << 5) | d0.n;
                                    ok = true;
                                }
                            }
                        } else if (o6 == 7) {    // mov vd.e[i], wN/xN
                            uint32_t gg = 0, gi = 0;
                            if (ops.size() == 2 && o0idx &&
                                parseGpr(ops[1], gg, gi)) {
                                const int64_t im = imm5Of(didx.e, didx.idx);
                                const uint32_t es = eszOf(didx.e);
                                // .d element needs the Q=1 encoding (forced).
                                if (im > 0 && im <= 31 &&
                                    gg == (es == 3 ? 1u : 0u)) {
                                    w = (1u << 30) | 0x0e000000u |
                                        (static_cast<uint32_t>(im) << 16) |
                                        (o6 << 10) | (gi << 5) | didx.n;
                                    ok = true;
                                }
                            }
                        } else if (o6 == 11 || o6 == 15) {
                            // smov/umov: GPR dst, vector src element.
                            // g64/gn come from the ops[0] parse at top.
                            if (ops.size() == 2 && o0gpr &&
                                parseVIdx(ops[1], sidx)) {
                                const int64_t im = imm5Of(sidx.e, sidx.idx);
                                const uint32_t es = eszOf(sidx.e);
                                const uint32_t Q =
                                    (o6 == 11) ? g64 : (es == 3 ? 1u : 0u);
                                const bool good =
                                    im > 0 && im <= 31 &&
                                    (o6 == 15 ? ((es == 3) == (g64 != 0) &&
                                                  ((es == 3) == (Q != 0)))
                                              : (es != 3 && g64 == Q));
                                if (good) {
                                    w = (Q << 30) | 0x0e000000u |
                                        (static_cast<uint32_t>(im) << 16) |
                                        (o6 << 10) | (sidx.n << 5) | gn;
                                    ok = true;
                                }
                            }
                        }
                    }
                    if (ok) {
                        handled = true;
                        return one(w);
                    }
                }
            }
            if (!handled && anyName)
                return asmFail("bad '" + mn + "' operands");
        }
    }

    // ---- VecPermute 3-register forms (tbl/tbx/uzp/trn/zip/FP) ------------
    if (ops.size() >= 3) {
        // tbl/tbx vd.T, {vn.T, ...}, vm.T
        if ((mn == "tbl" || mn == "tbx") && ops.size() == 3) {
            // ops[1] is "{vN.T, vN+1.T, ...}" -- parse brace list manually.
            std::string br = lower(trim(ops[1]));
            if (br.size() >= 2 && br.front() == '{' && br.back() == '}') {
                br = br.substr(1, br.size() - 2);
                auto parts = splitOps(br);
                if (!parts.empty() && parts.size() <= 4) {
                    VArr first, idxv;
                    if (parseVArr(parts[0], first) &&
                        parseVArr(ops[2], idxv)) {
                        // all table regs consecutive from first.n, .16b
                        bool okc = true;
                        for (size_t i = 1; i < parts.size(); ++i) {
                            VArr t;
                            if (!parseVArr(parts[i], t) ||
                                t.n != ((first.n + i) & 31) ||
                                varrText(t) != "16b") { okc = false; break; }
                        }
                        // Table regs are always printed .16b; dst + index reg
                        // share the Q-selected byte arrangement.
                        const uint32_t Q = d0.Q;
                        if (okc && varrText(first) == "16b" &&
                            varrMatch(d0, 0, Q) && varrMatch(idxv, 0, Q)) {
                            const uint32_t nreg =
                                static_cast<uint32_t>(parts.size());
                            // Find op6 whose name matches and encodes nreg.
                            for (uint32_t o6 = 0; o6 < 64; ++o6) {
                                const char* tn = kVecPermName[0][0][o6];
                                if (!tn || !tn[0] || mn != tn) continue;
                                if ((o6 >> 3) + 1 != nreg) continue;
                                handled = true;
                                return one((Q << 30) | 0x0e000000u |
                                           (idxv.n << 16) | (o6 << 10) |
                                           (first.n << 5) | d0.n);
                            }
                            handled = true;
                            return asmFail("bad tbl/tbx register count");
                        }
                    }
                }
            }
            if (mn == "tbl" || mn == "tbx") {
                handled = true;
                return asmFail("bad tbl/tbx operands");
            }
        }
        // 3-register permute: uzp/trn/zip + FP forms.
        if (ops.size() == 3 && o0arr && parseVArr(ops[1], s0) &&
            parseVArr(ops[2], s1)) {
            for (uint32_t u = 0; u < 2 && !handled; ++u)
            for (uint32_t s = 0; s < 4 && !handled; ++s)
            for (uint32_t o6 = 0; o6 < 64 && !handled; ++o6) {
                const char* pn = kVecPermName[u][s][o6];
                if (!pn || !pn[0] || mn != pn) continue;
                if (vecAsmReject(pn)) continue;
                const bool isPerm3 =
                    (mn == "uzp1" || mn == "uzp2" || mn == "trn1" ||
                     mn == "trn2" || mn == "zip1" || mn == "zip2" ||
                     mn[0] == 'f');
                if (!isPerm3) continue;
                // Determine arrangement: fp permute -> .4h/.8h; int -> vecArrange(Q,sz).
                uint32_t Q;
                uint32_t es;
                if (mn[0] == 'f') { es = 1; Q = d0.Q; }
                else { es = s; Q = d0.Q; }
                if (s == 3 && !Q && mn[0] != 'f') continue;
                if (!varrMatch(d0, es, Q) || !varrMatch(s0, es, Q) ||
                    !varrMatch(s1, es, Q))
                    continue;
                // For int permute sz must equal element size; fp sz is 1/3.
                if (mn[0] != 'f' && d0.esz != s) continue;
                handled = true;
                return one((Q << 30) | (u << 29) | 0x0e000000u |
                           (s << 22) | (s1.n << 16) | (o6 << 10) |
                           (s0.n << 5) | d0.n);
            }
        }
    }

    // ---- VecThreeSame -----------------------------------------------------
    if (ops.size() == 3 && o0arr && parseVArr(ops[1], s0) &&
        parseVArr(ops[2], s1)) {
        for (uint32_t u = 0; u < 2 && !handled; ++u)
        for (uint32_t s = 0; s < 4 && !handled; ++s)
        for (uint32_t o = 0; o < 32 && !handled; ++o) {
            const char* tn = kVecTSName[u][s][o];
            if (!tn || !tn[0] || mn != tn) continue;
            if (vecAsmReject(tn)) continue;
            const bool fp = tn[0] == 'f';
            const bool fmlal = (mn == "fmlal" || mn == "fmlal2" ||
                                mn == "fmlsl" || mn == "fmlsl2");
            const bool logical = !fp &&
                ((tn[0] == 'a' && tn[1] == 'n') || tn[0] == 'b' ||
                 tn[0] == 'o' || tn[0] == 'e');
            const uint32_t Q = d0.Q;
            // Destination arrangement.
            uint32_t daEsz;
            if (fmlal) daEsz = 2;
            else if (fp) daEsz = (s & 1) ? 3 : 2;
            else if (logical) daEsz = 0;
            else daEsz = s;
            if (s == 3 && !Q) continue;
            if (fp && (s & 1) && !Q) continue;
            if (!varrMatch(d0, daEsz, Q)) continue;
            // Source arrangement.
            if (fmlal) {
                // srcs .2h/.4h (fp16 widen): esz1, lanes 2/4, bits 32/64.
                const uint32_t wantL = Q ? 4u : 2u;
                const uint32_t wantB = Q ? 64u : 32u;
                if (s0.esz != 1 || s1.esz != 1 || s0.lanes != wantL ||
                    s1.lanes != wantL || s0.bits != wantB ||
                    s1.bits != wantB)
                    continue;
            } else {
                if (!varrMatch(s0, daEsz, Q) || !varrMatch(s1, daEsz, Q))
                    continue;
                if (logical && (s0.lanes != d0.lanes ||
                                s1.lanes != d0.lanes))
                    continue;
            }
            handled = true;
            return one((Q << 30) | (u << 29) | 0x0e000000u | (1u << 21) |
                       (1u << 10) | (s << 22) | (o << 11) | (s1.n << 16) |
                       (s0.n << 5) | d0.n);
        }
        if (mn.size() && handled == false) {
            // Recognized threesame mnemonic with bad operands.
            uint32_t tu, ts2, to;
            if (vecFindTS(mn, tu, ts2, to)) {
                handled = true;
                return asmFail("bad VecThreeSame operands for '" + mn + "'");
            }
        }
    }

    // ---- VecMisc ---------------------------------------------------------
    // Only engage when an operand is vector-shaped; scalar mnemonics that
    // share a name (fneg/fabs/scvtf/fcvt*/rbit/rev*/clz/...) must fall
    // through to the scalar assembler.
    {
        VArr mchk;
        const bool miscPlausible =
            o0arr || (ops.size() >= 2 && parseVArr(ops[1], mchk));
        // Strip Q-suffix for base-name matching (rev32 exempt).
        std::string base = vecStrip2(mn);
        // Try every (U,sz,opc,b16) with matching table name.
        for (uint32_t u = 0; u < 2 && !handled; ++u)
        for (uint32_t s = 0; s < 4 && !handled; ++s)
        for (uint32_t o = 0; o < 32 && !handled; ++o)
        for (uint32_t b = 0; b < 32 && !handled; ++b) {
            const char* vn = kVecMiscTab[u][s][o][b];
            if (!vn || !vn[0]) continue;
            if (vecStrip2(vn) != base) continue;
            if (vecAsmReject(vn)) continue;
            const bool isReg = miscRowIsReg(u, s, o);
            const bool reduce = miscReduceNameA(base);
            // Q-suffix: table name has '2'; required iff Q==1 for the
            // long/narrow/fpconv forms (not for rev32).
            const bool nameHas2 = vn[std::strlen(vn) - 1] == '2';
            // Determine operand count/shape.
            if (reduce) {
                // scalar dst + vector src
                if (ops.size() != 2) continue;
                uint32_t rn;
                char sc;
                // parse scalar dest "h0"/"s0"/etc or wN? reductions print
                // bare letter+num e.g. "h0","s3","b1","d2".
                {
                    std::string d = lower(trim(ops[0]));
                    if (d.size() < 2) continue;
                    sc = d[0];
                    int64_t v;
                    if (!parseImm(d.substr(1), v) || v < 0 || v > 31)
                        continue;
                    rn = static_cast<uint32_t>(v);
                    (void)rn;
                }
                VArr src;
                if (!parseVArr(ops[1], src)) continue;
                // expected scalar letter + src arrangement.
                char wantSc;
                uint32_t wantEs;
                if (base[0] == 'f') {
                    wantSc = u ? 's' : 'h';
                    wantEs = u ? 2 : 1;
                } else {
                    wantSc = "bhsd"[(s + 1) & 3];
                    wantEs = s;
                }
                // int *addlv wider handled by wantSc above only for addlv;
                // recompute properly:
                if (base[0] != 'f' &&
                    (base == "saddlv" || base == "uaddlv"))
                    wantSc = "bhsd"[(s + 1) & 3];
                else if (base[0] != 'f')
                    wantSc = "bhsd"[s & 3];
                if (sc != wantSc) continue;
                const uint32_t Q = src.Q;
                if (s == 3) continue;
                if (base[0] != 'f' && s == 2 && !Q) continue;
                if (base[0] == 'f' && (s & 1)) continue;
                if (base[0] == 'f' && u && !Q) continue;
                if (!varrMatch(src, wantEs, Q)) continue;
                handled = true;
                return one((Q << 30) | (u << 29) | 0x0e000000u | (1u << 21) |
                           (s << 22) | (b << 16) | (o << 11) |
                           (src.n << 5) | gn /*dst*/);
            }
            // Non-reduction forms.
            if (isReg) {
                // 3-register long/narrow op.
                if (ops.size() != 3 || !o0arr || !parseVArr(ops[1], s0) ||
                    !parseVArr(ops[2], s1))
                    continue;
                const bool narrow = base.size() >= 2 &&
                    base.compare(base.size() - 2, 2, "hn") == 0;
                const bool widenW = base == "saddw" || base == "ssubw" ||
                    base == "uaddw" || base == "usubw";
                // Mirror vecDisasm reg-row arrangements exactly:
                //  narrow (*hn):      dst vecArrange(Q,sz); srcs vecArrange(1,sz+1)
                //  widenW (*addw):    dst+vn vecArrange(1,sz+1); vm vecArrange(Q,sz)
                //  other long:        dst vecArrange(1,sz+1); srcs vecArrange(Q,sz)
                // The encoding Q is the Q of the Q-selected (narrow) operand.
                uint32_t Qenc;
                if (narrow) {
                    Qenc = d0.Q;
                    if (!varrMatch(d0, s, Qenc) ||
                        !varrMatch(s0, s + 1, 1) || !varrMatch(s1, s + 1, 1))
                        continue;
                } else if (widenW) {
                    Qenc = s1.Q;   // narrow operand vm selects Q
                    if (!varrMatch(d0, s + 1, 1) ||
                        !varrMatch(s0, s + 1, 1) ||
                        !varrMatch(s1, s, Qenc))
                        continue;
                } else {
                    Qenc = s0.Q;   // both srcs share the Q-selected width
                    if (s1.Q != Qenc) continue;
                    if (!varrMatch(d0, s + 1, 1) ||
                        !varrMatch(s0, s, Qenc) || !varrMatch(s1, s, Qenc))
                        continue;
                }
                if (s == 3 && !Qenc) continue;
                // Trailing '2' is printed iff the table name has one AND the
                // encoding Q==1 (e.g. saddl2/saddw2; pairwise saddlp has none).
                if (nameHas2 && mn != "rev32" &&
                    ((mn.size() > 1 && mn.back() == '2') != (Qenc != 0)))
                    continue;
                handled = true;
                return one((Qenc << 30) | (u << 29) | 0x0e000000u |
                           (1u << 21) | (s << 22) | (s1.n << 16) |
                           (o << 11) | (s0.n << 5) | d0.n);
            }
            // Fixed-op rows: 2 operands (+ optional #0/#imm).
            const int form =
                (base == "saddlp" || base == "uaddlp" || base == "sadalp" ||
                 base == "uadalp") ? 1 :
                (base == "xtn" || base == "sqxtn" || base == "uqxtn" ||
                 base == "sqxtun" || base == "fcvtn" || base == "bfcvtn" ||
                 base == "fcvtxn") ? 2 :
                (base == "fcvtl") ? 3 :
                (base == "shll") ? 4 :
                (base == "cmgt" || base == "cmge" || base == "cmlt" ||
                 base == "cmle" || base == "cmeq" || base == "fcmgt" ||
                 base == "fcmge" || base == "fcmle" || base == "fcmeq" ||
                 base == "fcmlt") ? 6 : 0;
            if (form == 6) {
                // cmp-with-zero: vd.T, vn.T, #0 / #0.0
                if (ops.size() != 3 || !o0arr || !parseVArr(ops[1], s0))
                    continue;
                int64_t iv;
                if (!parseImm(ops[2], iv)) continue;
                const bool fp = base[0] == 'f';
                const uint32_t Q = d0.Q;
                const uint32_t es = fp ? ((s & 1) ? 3 : 2) : s;
                if (s == 3 && !Q) continue;
                if (fp && (s & 1) && !Q) continue;
                if (!varrMatch(d0, es, Q) || !varrMatch(s0, es, Q))
                    continue;
                if (iv != 0) continue;
                handled = true;
                return one((Q << 30) | (u << 29) | 0x0e000000u | (1u << 21) |
                           (s << 22) | (b << 16) | (o << 11) | (s0.n << 5) |
                           d0.n);
            }
            if (form == 4) {
                // shll vd.T, vn.T, #imm
                if (ops.size() != 3 || !o0arr || !parseVArr(ops[1], s0))
                    continue;
                int64_t iv;
                if (!parseImm(ops[2], iv)) continue;
                const uint32_t Q = s0.Q;
                const uint32_t wantImm = 8u << s;
                if (static_cast<uint32_t>(iv) != wantImm) continue;
                if (s == 3) continue;
                if (!varrMatch(d0, s + 1, 1) || !varrMatch(s0, s, Q))
                    continue;
                handled = true;
                return one((Q << 30) | (u << 29) | 0x0e000000u | (1u << 21) |
                           (s << 22) | (b << 16) | (o << 11) | (s0.n << 5) |
                           d0.n);
            }
            // 2-operand forms (unary, pairwise, narrow, widen).
            if (ops.size() != 2 || !o0arr || !parseVArr(ops[1], s0))
                continue;
            const uint32_t Q = d0.Q;
            if (s == 3 && !Q) continue;
            uint32_t de, se;
            bool wideDst = false;   // dst always 128-bit
            if (form == 1) { de = s + 1; se = s; }
            else if (form == 2) {
                if (base[0] == 'f' || base == "bfcvtn") {
                    if (s == 1) { de = 2; se = 3; }
                    else { de = 1; se = 2; }
                } else { de = s; se = s + 1; }
            }
            else if (form == 3) {
                if (s > 1) continue;   // fcvtl: only fp16->fp32 / fp32->fp64
                de = s + 2; se = s + 1; wideDst = true;
            }
            else {
                // unary: fp -> fp arrangement; rbit -> bytes; else vecArrange.
                if (miscFpName(base)) {
                    de = se = (s & 1) ? 3 : 2;
                    if ((s & 1) && !Q) continue;
                } else if (base == "rbit") {
                    de = se = 0;
                } else {
                    de = se = s;
                }
            }
            // Encoding Q: for forms whose dst is always 128-bit wide
            // (fcvtl form3, and xtn-family form2 src is wide) the Q bit is
            // selected by the Q-selected (narrow) operand.
            uint32_t Qemit = Q;
            uint32_t dQ = Q, sQf = Q;
            if (form == 3) { Qemit = s0.Q; dQ = 1; sQf = Qemit; }
            else if (form == 2) { dQ = Q; sQf = 1; }
            else if (wideDst) { dQ = 1; }
            // '2' suffix iff the table name has one AND Q==1 (pairwise
            // saddlp-family names carry no '2' and accept both Q values).
            if (form >= 1 && form <= 4 && nameHas2 && mn != "rev32") {
                const bool inHas2 = mn.size() > 1 && mn.back() == '2';
                if (inHas2 != (Qemit != 0)) continue;
            }
            if (!varrMatch(d0, de, dQ)) continue;
            if (!varrMatch(s0, se, sQf)) continue;
            handled = true;
            return one((Qemit << 30) | (u << 29) | 0x0e000000u | (1u << 21) |
                       (s << 22) | (b << 16) | (o << 11) | (s0.n << 5) |
                       d0.n);
        }
        // Recognized misc mnemonic with bad operands -> claim + error, but
        // only when the operands looked vector-shaped (else it's a scalar
        // mnemonic sharing the name -> let the scalar assembler have it).
        // Also skip when this is really a '01111' shift-immediate convert
        // ("scvtf vD.T, vN.T, #shift") -- that belongs to vecSimdAsm.
        bool shiftImmForm = false;
        if (miscPlausible && ops.size() >= 3) {
            int64_t imm;
            uint32_t tu, to, ts;
            if (parseImm(ops.back(), imm) &&
                (vecNameIn(kVecShiftImmName, base, tu, to, ts) ||
                 vecNameIn(kVecShiftImmName, mn, tu, to, ts)))
                shiftImmForm = true;
        }
        // An indexed operand ("vN.e[i]") means this is a '01111' form, not
        // misc -- never claim it here.
        bool hasIdx = false;
        for (const auto& op : ops)
            if (op.find('[') != std::string::npos) hasIdx = true;
        if (miscPlausible && !shiftImmForm && !hasIdx) {
            uint32_t tu, ts2, to, tb;
            if (vecFindMisc(base, tu, ts2, to, tb) ||
                vecFindMisc(mn, tu, ts2, to, tb)) {
                handled = true;
                return asmFail("bad VecMisc operands for '" + mn + "'");
            }
        }
    }

    return Result<std::vector<uint8_t>>();
}

// ---- AdvSIMD structure load/store assembler -------------------------------
// ld1..ld4 / st1..st4 (multiple + single structure) and ld1r..ld4r.
// Operand shapes mirror the disassembler (arm64_decode.cpp vecDisasm):
//   ld1 {v0.16b}, [x0]                          contiguous multi-register
//   ld1 {v0.16b, v1.16b, v2.16b}, [x0], #48     contiguous xN (still "ld1")
//   ld2 {v0.16b, v1.16b}, [x0], x3              interleaved
//   ld1 {v0.b}[8], [x0]                         single structure (lane idx)
//   ld3 {v0.h, v1.h, v2.h}[6], [x0], #6         single structure xN
//   ld1r {v0.16b}, [x0], #16                    broadcast replicate
// Post-index: "[xn], #bytes" (Rm=11111; imm must equal the total bytes
// transferred) or "[xn], xM" (register post-index). No pre-index form.
inline Result<std::vector<uint8_t>> vecLdstAsm(
    const std::string& mn0, const std::vector<std::string>& ops,
    bool& handled) {
    handled = false;
    const std::string mn = lower(mn0);
    // Claim only the AdvSIMD structure ld/st mnemonic shapes.
    if (mn.size() < 3 || mn.size() > 4 ||
        (mn[0] != 'l' && mn[0] != 's') ||
        (mn[1] != 'd' && mn[1] != 't') ||
        mn[2] < '1' || mn[2] > '4')
        return Result<std::vector<uint8_t>>();
    if (mn.size() == 4 && mn[3] != 'r')
        return Result<std::vector<uint8_t>>();   // e.g. "ld1x": not ours
    handled = true;
    const bool isLoad = (mn[0] == 'l');
    const uint32_t digit = static_cast<uint32_t>(mn[2] - '0');
    const bool bcast = (mn.size() == 4);
    auto fail = [&](const std::string& m) {
        return asmFail("bad '" + mn + "' operands: " + m);
    };
    if (bcast && !isLoad) return fail("broadcast forms are loads only");
    if (ops.size() != 2)
        return fail("expected '{v...}, [xn]...' operands");

    // ---- register list: "{v0.16b, ...}" optionally followed by "[lane]" --
    const std::string o0 = std::string(trim(ops[0]));
    if (o0.size() < 2 || o0.front() != '{')
        return fail("register list must be '{...}'");
    const size_t rb = o0.find('}');
    if (rb == std::string::npos)
        return fail("unterminated '{'");
    const std::string inner = o0.substr(1, rb - 1);
    const std::string tail = std::string(trim(o0.substr(rb + 1)));
    int64_t laneIdx = -1;
    if (!tail.empty()) {
        if (tail.size() < 2 || tail.front() != '[' || tail.back() != ']')
            return fail("unexpected text after '}'");
        std::string lv = tail.substr(1, tail.size() - 2);
        if (!parseImm(lv, laneIdx) || laneIdx < 0 || laneIdx > 15)
            return fail("bad lane index '" + lv + "'");
    }
    struct LElem {
        uint32_t n = 0;
        bool arr = false;      // true = "vN.<lanes><e>", false = "vN.<e>"
        VArr a;
        char e = 0;
    };
    std::vector<LElem> els;
    for (const auto& ep0 : splitOps(inner)) {
        const std::string ep = std::string(trim(ep0));
        if (ep.size() < 3 || ep[0] != 'v')
            return fail("bad register '" + ep + "'");
        const size_t dot = ep.find('.');
        if (dot == std::string::npos || dot + 2 > ep.size())
            return fail("bad register '" + ep + "'");
        int64_t rn;
        if (!parseImm(ep.substr(1, dot - 1), rn) || rn < 0 || rn > 31)
            return fail("bad register '" + ep + "'");
        LElem le;
        le.n = static_cast<uint32_t>(rn);
        const std::string rest = ep.substr(dot + 1);
        if (rest.size() == 1 &&
            (rest[0] == 'b' || rest[0] == 'h' || rest[0] == 's' ||
             rest[0] == 'd')) {
            le.e = rest[0];
        } else {
            VArr va;
            if (!parseVArr(ep, va) || va.bits == 32)
                return fail("bad arrangement '" + ep + "'");
            le.arr = true;
            le.a = va;
        }
        els.push_back(le);
    }
    if (els.empty()) return fail("empty register list");
    // Structure registers are consecutive from the first (mod 32).
    for (size_t i = 0; i < els.size(); ++i)
        if (els[i].n != ((els[0].n + i) & 31))
            return fail("registers must be consecutive");
    const uint32_t rt = els[0].n;

    bool anyArr = false, anyElem = false;
    for (const auto& le : els) (le.arr ? anyArr : anyElem) = true;
    if (anyArr && anyElem)
        return fail("mixed arrangement/element registers");

    // ---- memory operand: "[xn]" with optional ", #imm" / ", xM" tail -----
    const std::string m = std::string(trim(ops[1]));
    if (m.size() < 2 || m.front() != '[')
        return fail("expected '[' memory operand");
    const size_t close = m.find(']');
    if (close == std::string::npos)
        return fail("unterminated '['");
    std::string merr;
    uint32_t rn = 0;
    if (!baseReg(trim(m.substr(1, close - 1)), rn, merr))
        return fail(merr);
    std::string mtail = std::string(trim(m.substr(close + 1)));
    bool wb = false, postIsImm = false;
    int64_t postImm = 0;
    uint32_t postReg = 0;
    if (!mtail.empty()) {
        if (mtail.front() != ',')
            return fail("unexpected text after ']'");
        std::string pv = std::string(trim(mtail.substr(1)));
        if (!pv.empty() && pv.front() == '#') {
            if (!parseImm(pv, postImm))
                return fail("bad post-index immediate '" + pv + "'");
            postIsImm = true;
        } else {
            uint32_t is64 = 0, pr = 0;
            if (!parseGpr(pv, is64, pr) || !is64 || pr > 30)
                return fail("bad post-index register '" + pv + "'");
            postReg = pr;
        }
        wb = true;
    }

    // ---- classify + encode ----------------------------------------------
    const uint32_t count = static_cast<uint32_t>(els.size());
    uint32_t Q = 0, esz = 0;         // element size code / arrangement Q
    uint32_t opc4 = 0;               // multi-structure bits[15:12]
    uint32_t opc3 = 0, S = 0, sz2 = 0, R = 0;
    int64_t totalBytes = 0;
    bool single = false;

    if (anyArr) {
        // Multi-structure contiguous/interleaved, or broadcast.
        const std::string want = varrText(els[0].a);
        for (const auto& le : els)
            if (!le.arr || varrText(le.a) != want)
                return fail("registers must share one arrangement");
        esz = els[0].a.esz;
        Q = els[0].a.Q;
        if (bcast) {
            if (count != digit)
                return fail("register count does not match mnemonic");
            opc3 = (count <= 2) ? 6u : 7u;
            R = (count == 2 || count == 4) ? 1u : 0u;
            totalBytes = static_cast<int64_t>(count) << esz;
        } else {
            if (laneIdx >= 0)
                return fail("lane index only on single-structure forms");
            if (digit == 1) {
                // Contiguous: always prints "ld1"/"st1"; opc4 by count.
                if (count < 1 || count > 4)
                    return fail("contiguous forms take 1-4 registers");
                opc4 = (count == 1) ? 7u : (count == 2) ? 0xAu
                       : (count == 3) ? 6u : 2u;
            } else {
                // Interleaved: mnemonic digit == register count.
                if (count != digit)
                    return fail("register count does not match mnemonic");
                opc4 = (digit == 2) ? 8u : (digit == 3) ? 4u : 0u;
            }
            totalBytes = static_cast<int64_t>(count) * (Q ? 16 : 8);
        }
    } else {
        // Single structure: "vN.<e>" registers + "[lane]" index.
        single = true;
        if (count != digit)
            return fail("register count does not match mnemonic");
        if (laneIdx < 0) return fail("missing lane index");
        const char e = els[0].e;
        for (const auto& le : els)
            if (le.arr || le.e != e)
                return fail("registers must share one element size");
        uint32_t grp;
        const int64_t lane = laneIdx;
        if (e == 'b') {
            if (lane > 15) return fail("lane index out of range");
            grp = 0; Q = (lane >= 8) ? 1u : 0u;
            const uint32_t r = static_cast<uint32_t>(lane) & 7u;
            S = (r >> 2) & 1u; sz2 = r & 3u;
            esz = 0;
        } else if (e == 'h') {
            if (lane > 7) return fail("lane index out of range");
            grp = 1; Q = static_cast<uint32_t>(lane) >> 2;
            const uint32_t r = static_cast<uint32_t>(lane) & 3u;
            S = (r >> 1) & 1u; sz2 = (r & 1u) << 1;   // bit10 must be 0
            esz = 1;
        } else if (e == 's') {
            if (lane > 3) return fail("lane index out of range");
            grp = 2; Q = static_cast<uint32_t>(lane) >> 1;
            S = static_cast<uint32_t>(lane) & 1u; sz2 = 0;
            esz = 2;
        } else {                                   // 'd'
            if (lane > 1) return fail("lane index out of range");
            grp = 2; Q = static_cast<uint32_t>(lane);
            S = 0; sz2 = 1;                        // bit10 set, bit11 clear
            esz = 3;
        }
        opc3 = (grp << 1) | ((count >= 3) ? 1u : 0u);
        R = (count == 2 || count == 4) ? 1u : 0u;
        totalBytes = static_cast<int64_t>(count) << esz;
    }

    // Post-index: immediate must equal the total bytes transferred.
    uint32_t rm = 0;
    if (wb) {
        if (postIsImm) {
            if (postImm != totalBytes)
                return fail("post-index immediate must be " +
                            std::to_string(totalBytes));
            rm = 31;
        } else {
            rm = postReg;
        }
    }

    uint32_t w = (bcast || single) ? 0x0d000000u : 0x0c000000u;
    w |= (Q << 30) | (static_cast<uint32_t>(isLoad) << 22) |
         (static_cast<uint32_t>(wb) << 23) | (R << 21) | (rm << 16) |
         (rn << 5) | rt;
    if (bcast) {
        w |= (opc3 << 13) | (esz << 10);           // S=0, size=esz
    } else if (single) {
        w |= (opc3 << 13) | (S << 12) | (sz2 << 10);
    } else {
        w |= (opc4 << 12) | (esz << 10);           // R stays 0
    }
    return one(w);
}

inline Result<std::vector<uint8_t>> encode(std::string_view text, Addr pc) {
    std::string s = lower(text);
    // mnemonic = up to first whitespace
    size_t sp = s.find_first_of(" \t");
    std::string mn = (sp == std::string::npos) ? s : s.substr(0, sp);
    std::string rest = (sp == std::string::npos)
        ? std::string()
        : std::string(trim(s.substr(sp + 1)));
    auto ops = rest.empty() ? std::vector<std::string>{} : splitOps(rest);
    std::string err;

    // ---- AdvSIMD '01110': three-same / misc / permute --------------------
    // Runs BEFORE '01111': indexed forms ("..., vN.e[i]") fail the plain
    // VArr operand checks here and fall through to vecSimdAsm, while the
    // non-indexed long/narrow mnemonics (smlal/smull/scvtf/...) are claimed
    // here instead of being stolen by the indexed-name fallback there.
    {
        bool vec10Handled = false;
        auto vr = vecSimd10Asm(mn, ops, vec10Handled);
        if (vec10Handled) return vr;
    }

    // ---- AdvSIMD '01111': modified/shift/indexed immediates --------------
    {
        bool vecHandled = false;
        auto vr = vecSimdAsm(mn, ops, vecHandled);
        if (vecHandled) return vr;
    }

    // ---- AdvSIMD structure load/store: ld1..ld4/st1..st4, ld1r..ld4r -----
    {
        bool ldstHandled = false;
        auto vr = vecLdstAsm(mn, ops, ldstHandled);
        if (ldstHandled) return vr;
    }

    // ---- system / hints / exceptions (no register operands) ---------------
    static const struct { const char* n; uint32_t w; } kNoOps[] = {
        {"eret", 0xd69f03e0u}, {"drps", 0xd6bf03e0u},
    };
    for (auto& e : kNoOps)
        if (mn == e.n) {
            if (!ops.empty()) return asmFail(std::string(e.n) + " takes no operands");
            return one(e.w);
        }
    if (mn == "nop" || mn == "yield" || mn == "wfe" || mn == "wfi" ||
        mn == "sev" || mn == "sevl") {
        static const char* names[] = {"nop", "yield", "wfe", "wfi", "sev", "sevl"};
        int n = -1;
        for (int i = 0; i < 6; ++i) if (mn == names[i]) n = i;
        if (!ops.empty()) return asmFail("hint takes no operands");
        return one(0xd503201fu | (static_cast<uint32_t>(n) << 5));
    }
    if (mn == "hint") {
        int64_t n = 0;
        if (ops.empty()) n = 0;
        else if (ops.size() == 1 && parseImm(ops[0], n) && n >= 0 && n <= 127) {}
        else return asmFail("hint needs '#imm' in 0..127");
        return one(0xd503201fu | ((n & 7) << 5) | (((n >> 3) & 0xf) << 8));
    }
    if (mn == "dsb" || mn == "dmb" || mn == "isb" || mn == "clrex") {
        int64_t opt = 15;
        if (!ops.empty()) {
            if (ops[0] == "sy") opt = 15;
            else if (!parseImm(ops[0], opt) || opt < 0 || opt > 15)
                return asmFail("bad barrier option");
        }
        uint32_t op2;
        if (mn == "dsb") op2 = 4;
        else if (mn == "dmb") op2 = 5;
        else if (mn == "isb") op2 = 6;
        else op2 = 2;
        return one(0xd503301fu | (static_cast<uint32_t>(opt) << 8) |
                   (op2 << 5));
    }
    if (mn == "msr" && ops.size() == 2 &&
        (ops[0] == "daifset" || ops[0] == "daifclr")) {
        int64_t imm;
        if (!parseImm(ops[1], imm) || imm < 0 || imm > 15)
            return asmFail("bad daif mask");
        const uint32_t op2 = (ops[0] == "daifset") ? 6u : 7u;
        return one(0xd503401fu | (static_cast<uint32_t>(imm) << 8) | (op2 << 5));
    }
    if (mn == "svc" || mn == "hvc" || mn == "smc" || mn == "brk" ||
        mn == "hlt") {
        int64_t imm = 0;
        if (!ops.empty() && !(ops.size() == 1 && parseImm(ops[0], imm)))
            return asmFail(std::string(mn) + " needs optional '#imm16'");
        if (!inRange(imm, 0, 65535)) return asmFail("imm16 out of range");
        uint32_t base;
        if (mn == "svc") base = 0xd4000001u;
        else if (mn == "hvc") base = 0xd4000002u;
        else if (mn == "smc") base = 0xd4000003u;
        else if (mn == "brk") base = 0xd4200000u;
        else base = 0xd4400000u;
        return one(base | (static_cast<uint32_t>(imm) << 5));
    }
    if (mn.size() == 5 && mn.compare(0, 4, "dcps") == 0 &&
        mn[4] >= '1' && mn[4] <= '3') {
        if (!ops.empty()) return asmFail("dcps takes no operands");
        const uint32_t rt = static_cast<uint32_t>(mn[4] - '0');
        return one(0xd4a00000u | rt);
    }
    // mrs/msr with explicit sysreg name s<op0>_<op1>_c<crn>_c<crm>_<op2>.
    if (mn == "mrs" || mn == "msr") {
        if (ops.size() != 2) return asmFail("mrs/msr need 2 operands");
        bool isMrs = (mn == "mrs");
        std::string sys = isMrs ? ops[1] : ops[0];
        std::string reg = isMrs ? ops[0] : ops[1];
        // parse sA_B_cC_cD_E
        uint32_t op0, op1, crn, crm, op2;
        if (sscanf_s(sys.c_str(), "s%u_%u_c%u_c%u_%u", &op0, &op1, &crn, &crm,
                     &op2) != 5 || op0 > 3 || op1 > 7 || crn > 15 || crm > 15 ||
            op2 > 7)
            return asmFail("bad sysreg name '" + sys + "'");
        bool is64; uint32_t rf;
        if (!dpReg(reg, -1, is64, rf, err)) return asmFail(err);
        const uint32_t w = 0xd5000000u | (isMrs ? 0x200000u : 0u) |
                           (op0 << 19) | (op1 << 16) | (crn << 12) |
                           (crm << 8) | (op2 << 5) | rf;
        return one(w);
    }

    // ---- adr / adrp ---------------------------------------------------------
    if (mn == "adr" || mn == "adrp") {
        if (ops.size() != 2) return asmFail("adr/adrp need reg + target");
        bool is64; uint32_t rd;
        if (!immReg(ops[0], is64, rd, err) || !is64 || rd > 30)
            return asmFail("adr/adrp destination must be x0..x30");
        int64_t off;
        if (!pcRelOff(ops[1], pc, off, err)) return asmFail(err);
        int64_t imm;
        if (mn == "adr") {
            // adr's immediate field is the byte offset itself.
            imm = off;
            if (!inRange(imm, -(1 << 20), (1 << 20) - 1))
                return asmFail("adr offset out of range (+/-1MB)");
        } else {
            // pcRelOff yields a byte offset; recover the absolute target.
            const int64_t absTarget = static_cast<int64_t>(pc) + off;
            const int64_t page = static_cast<int64_t>(pc & ~uint64_t{0xfff});
            const int64_t delta = absTarget - page;
            if ((delta & 0xfff) != 0)
                return asmFail("adrp target not page-aligned relative to pc");
            imm = delta >> 12;
            if (!inRange(imm, -(1 << 20), (1 << 20) - 1))
                return asmFail("adrp offset out of range (+/-4GB)");
        }
        const uint32_t u = static_cast<uint32_t>(imm);
        const uint32_t w = (mn == "adr" ? 0x10000000u : 0x90000000u) |
                           ((u & 3u) << 29) | (((u >> 2) & 0x7ffffu) << 5) | rd;
        return one(w);
    }

    // ---- branches -----------------------------------------------------------
    if (mn == "b" || mn == "bl") {
        if (ops.size() != 1) return asmFail("b/bl need a target");
        int64_t off;
        if (!pcRelOff(ops[0], pc, off, err)) return asmFail(err);
        if ((off & 3) != 0 || !inRange(off >> 2, -(1 << 25), (1 << 25) - 1))
            return asmFail("branch offset out of range (+/-128MB, 4-aligned)");
        const uint32_t imm26 = static_cast<uint32_t>(off >> 2) & 0x3ffffffu;
        return one((mn == "b" ? 0x14000000u : 0x94000000u) | imm26);
    }
    if (mn.size() > 2 && mn[0] == 'b' && mn[1] == '.') {
        const int cond = condOf(mn.substr(2));
        if (cond < 0) return asmFail("unknown condition '" + mn.substr(2) + "'");
        if (ops.size() != 1) return asmFail("b.cond needs a target");
        int64_t off;
        if (!pcRelOff(ops[0], pc, off, err)) return asmFail(err);
        if ((off & 3) != 0 || !inRange(off >> 2, -(1 << 18), (1 << 18) - 1))
            return asmFail("b.cond offset out of range (+/-1MB)");
        const uint32_t imm19 = (static_cast<uint32_t>(off >> 2) & 0x7ffffu) << 5;
        return one(0x54000000u | imm19 | static_cast<uint32_t>(cond));
    }
    if (mn == "cbz" || mn == "cbnz") {
        if (ops.size() != 2) return asmFail("cbz/cbnz need reg + target");
        bool is64; uint32_t rt;
        if (!dpReg(ops[0], -1, is64, rt, err)) return asmFail(err);
        int64_t off;
        if (!pcRelOff(ops[1], pc, off, err)) return asmFail(err);
        if ((off & 3) != 0 || !inRange(off >> 2, -(1 << 18), (1 << 18) - 1))
            return asmFail("cbz/cbnz offset out of range (+/-1MB)");
        const uint32_t imm19 = (static_cast<uint32_t>(off >> 2) & 0x7ffffu) << 5;
        return one((is64 ? 0xB4000000u : 0x34000000u) |
                   ((mn == "cbnz" ? 1u : 0u) << 24) | imm19 | rt);
    }
    if (mn == "tbz" || mn == "tbnz") {
        if (ops.size() != 3) return asmFail("tbz/tbnz need reg + bit + target");
        bool is64; uint32_t rt;
        if (!dpReg(ops[0], -1, is64, rt, err)) return asmFail(err);
        int64_t bit, off;
        if (!parseImm(ops[1], bit) || bit < 0 || bit > (is64 ? 63 : 31))
            return asmFail("bad test bit");
        if (!pcRelOff(ops[2], pc, off, err)) return asmFail(err);
        if ((off & 3) != 0 || !inRange(off >> 2, -(1 << 14), (1 << 14) - 1))
            return asmFail("tbz/tbnz offset out of range (+/-32KB)");
        const uint32_t imm14 = (static_cast<uint32_t>(off >> 2) & 0x3fffu) << 5;
        const uint32_t b5 = (static_cast<uint32_t>(bit) >> 5) & 1u;
        const uint32_t b40 = static_cast<uint32_t>(bit) & 0x1fu;
        return one((b5 << 31) | 0x36000000u | ((mn == "tbnz" ? 1u : 0u) << 24) |
                   (b40 << 19) | imm14 | rt);
    }
    if (mn == "br" || mn == "blr") {
        if (ops.size() != 1) return asmFail("br/blr need a register");
        Reg r;
        // 'z' = xzr: field 31 reads as the zero register (branch to 0),
        // matching the lifter's breg() — 'p' (sp) shares the same field.
        if (!parseReg(ops[0], r) ||
            (r.k != 'x' && r.k != 'p' && r.k != 'z'))
            return asmFail("br/blr need an x register");
        return one((mn == "br" ? 0xd61f0000u : 0xd63f0000u) |
                   (static_cast<uint32_t>(r.n) << 5));
    }
    if (mn == "ret") {
        uint32_t rn = 30;
        if (!ops.empty()) {
            Reg r;
            if (!parseReg(ops[0], r) ||
                (r.k != 'x' && r.k != 'p' && r.k != 'z'))
                return asmFail("ret needs an x register");
            rn = static_cast<uint32_t>(r.n);
        }
        return one(0xd65f0000u | (rn << 5));
    }

    // ---- add/sub (immediate / shifted / extended) + cmp/cmn/neg -----------
    if (mn == "add" || mn == "sub" || mn == "adds" || mn == "subs" ||
        mn == "cmp" || mn == "cmn" || mn == "neg") {
        const bool alias = (mn == "cmp" || mn == "cmn");
        const bool isNeg = (mn == "neg");
        // Operand layout: [rd, rn, src (, spec)] or alias [rn, src (, spec)];
        // neg: [rd, rm (, spec)].
        const size_t minOps = isNeg ? 2 : (alias ? 2 : 3);
        if (ops.size() < minOps || ops.size() > minOps + 1)
            return asmFail("bad operand count");
        const size_t srcIdx = isNeg ? 1 : (alias ? 1 : 2);
        const size_t specIdx = srcIdx + 1;
        bool rd64 = false, rn64 = false, rm64 = false;
        uint32_t rd = 0, rn = 0, rm = 0;
        if (!isNeg && !alias) {
            if (!immReg(ops[0], rd64, rd, err)) return asmFail(err);
        } else if (alias) {
            rd = 31;
        } else {   // neg: rd is a normal DP register (xzr allowed)
            if (!dpReg(ops[0], -1, rd64, rd, err)) return asmFail(err);
        }
        const size_t rnIdx = alias ? 0 : 1;
        if (isNeg) {
            rn = 31; rn64 = rd64;   // sub rd, xzr, rm
        } else {
            if (!immReg(ops[rnIdx], rn64, rn, err)) return asmFail(err);
        }
        if (!alias && !isNeg && rd64 != rn64)
            return asmFail("operand width mismatch");
        if (alias || isNeg) rd64 = rn64;

        // Is the source operand an immediate?
        const std::string& srcTok = ops[srcIdx];
        const char sc = srcTok.empty() ? 0 : srcTok[0];
        const bool srcIsImm =
            sc == '#' || (sc >= '0' && sc <= '9') || sc == '-' || sc == '+';
        const bool isSub = (mn == "sub" || mn == "subs" || mn == "cmp" ||
                            isNeg);
        const bool setF = (mn == "adds" || mn == "subs" || mn == "cmp" ||
                           mn == "cmn" || alias);

        if (srcIsImm) {
            // Immediate form: optional "lsl #12" spec.
            bool sh = false;
            if (ops.size() > specIdx) {
                std::string snm;
                int64_t samt = 0;
                if (!parseSpec(ops[specIdx], snm, samt) || snm != "lsl" ||
                    samt != 12)
                    return asmFail("expected 'lsl #12' after immediate");
                sh = true;
            }
            int64_t imm;
            if (!parseImm(srcTok, imm)) return asmFail("bad immediate");
            uint32_t imm12;
            if (sh) {
                if (imm < 0 || (imm & 0xfff) != 0 || (imm >> 12) > 4095)
                    return asmFail("shifted immediate out of range");
                imm12 = static_cast<uint32_t>(imm >> 12);
            } else {
                if (imm < 0 || imm > 4095)
                    return asmFail("immediate out of range (0..4095, or "
                                   "multiple of 4096 with 'lsl #12')");
                imm12 = static_cast<uint32_t>(imm);
            }
            const uint32_t w = (rd64 ? 0x80000000u : 0u) |
                               (isSub ? 0x40000000u : 0u) |
                               (setF ? 0x20000000u : 0u) | 0x11000000u |
                               (sh ? 0x400000u : 0u) | (imm12 << 10) |
                               (rn << 5) | rd;
            return one(w);
        }

        // Register form: shifted (bit21=0) or extended (bit21=1). The
        // source may be W even with an X destination (extended forms).
        if (!dpReg(srcTok, -1, rm64, rm, err))
            return asmFail(err);
        int specKind = 0;    // 0 = none, 1 = shift, 2 = extend
        int specVal = 0, specAmt = 0;
        if (ops.size() > specIdx) {
            std::string snm;
            int64_t samt = 0;
            if (!parseSpec(ops[specIdx], snm, samt))
                return asmFail("bad shift/extend spec");
            const int sh = shiftOf(snm);
            const int ex = (snm == "lsl" || snm == "lsr" || snm == "asr" ||
                            snm == "ror") ? -1 : extOf(snm);
            if (sh >= 0) {
                if (sh == 3) return asmFail("ror not valid for add/sub");
                specKind = 1; specVal = sh;
            } else if (ex >= 0) {
                specKind = 2; specVal = ex;
            } else {
                return asmFail("bad shift/extend '" + snm + "'");
            }
            if (samt < 0 || samt > 63)
                return asmFail("bad shift/extend amount");
            specAmt = static_cast<int>(samt);
        } else {
            // No spec: W source -> extended uxtw; X source -> shifted lsl#0.
            Reg r;
            if (parseReg(srcTok, r) && (r.k == 'w' || r.k == 'y') && rd64) {
                specKind = 2; specVal = 2;   // uxtw
            }
        }
        if (specKind == 2) {
            // Index width must match the extend type (w-ext <-> W,
            // x-ext <-> X), mirroring the disassembler's operand print.
            const bool wExt = (specVal == 2 || specVal == 6);
            if (wExt == rm64)
                return asmFail("extend type does not match index "
                               "register width");
            if (specAmt > 4) return asmFail("extend amount out of range (0..4)");
            const uint32_t w = (rd64 ? 0x80000000u : 0u) |
                               (isSub ? 0x40000000u : 0u) |
                               (setF ? 0x20000000u : 0u) | 0x0b000000u |
                               (1u << 21) | (rm << 16) |
                               (static_cast<uint32_t>(specVal) << 13) |
                               (static_cast<uint32_t>(specAmt) << 10) |
                               (rn << 5) | rd;
            return one(w);
        }
        // Shifted register (default lsl #0): source width must match.
        if (rm64 != rd64) return asmFail("operand width mismatch");
        const int sh = (specKind == 1) ? specVal : 0;
        const int amt = (specKind == 1) ? specAmt : 0;
        const int maxAmt = rd64 ? 63 : 31;
        if (amt > maxAmt) return asmFail("shift amount out of range");
        const uint32_t w = (rd64 ? 0x80000000u : 0u) |
                           (isSub ? 0x40000000u : 0u) |
                           (setF ? 0x20000000u : 0u) | 0x0b000000u |
                           (static_cast<uint32_t>(sh) << 22) | (rm << 16) |
                           (static_cast<uint32_t>(amt) << 10) |
                           (rn << 5) | rd;
        return one(w);
    }

    // ---- mov / movz / movn / movk -------------------------------------------
    if (mn == "mov" || mn == "movz" || mn == "movn" || mn == "movk") {
        if (ops.size() < 2 || ops.size() > 3)
            return asmFail("bad operand count");
        bool d64 = false;
        uint32_t rd;
        if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        const std::string& srcTok = ops[1];
        const char sc = srcTok.empty() ? 0 : srcTok[0];
        const bool srcIsImm =
            sc == '#' || (sc >= '0' && sc <= '9') || sc == '-' || sc == '+';

        if (mn == "mov" && !srcIsImm) {
            // mov rd, rm (, shift) -> orr rd, xzr, rm
            bool t64; uint32_t rm;
            if (!dpReg(srcTok, static_cast<int>(d64), t64, rm, err))
                return asmFail(err);
            int sh = 0, amt = 0;
            if (ops.size() == 3) {
                std::string snm;
                int64_t samt = 0;
                if (!parseSpec(ops[2], snm, samt))
                    return asmFail("bad shift spec");
                sh = shiftOf(snm);
                if (sh < 0 || samt < 0 || samt > (d64 ? 63 : 31))
                    return asmFail("bad shift amount");
                amt = static_cast<int>(samt);
            }
            return one((d64 ? 0x80000000u : 0u) | (1u << 29) | 0x0a000000u |
                       (static_cast<uint32_t>(sh) << 22) | (rm << 16) |
                       (static_cast<uint32_t>(amt) << 10) | (31u << 5) | rd);
        }
        if (!srcIsImm)
            return asmFail("mov wide needs an immediate");

        int64_t imm;
        if (!parseImm(srcTok, imm)) return asmFail("bad immediate");
        const uint64_t wmask = d64 ? ~uint64_t{0} : 0xffffffffull;
        const uint64_t uimm = static_cast<uint64_t>(imm) & wmask;

        // Optional ", lsl #s" spec (ops[2]) — wide-move shift, multiple
        // of 16 in 0..48.
        int lslAmt = -1;
        if (ops.size() == 3) {
            std::string snm;
            int64_t samt = 0;
            if (!parseSpec(ops[2], snm, samt) || snm != "lsl")
                return asmFail("expected 'lsl #n' after operand");
            if (samt < 0 || samt > 48 || (samt & 15) != 0)
                return asmFail("bad lsl amount (multiple of 16, 0..48)");
            lslAmt = static_cast<int>(samt);
        }

        if (mn == "mov" && lslAmt < 0) {
            // Plain mov #imm: prefer a single movz/movn lane (canonical
            // encoding), then a bitmask-orr for replicated patterns.
            const int maxShift = d64 ? 48 : 16;
            for (int sh = 0; sh <= maxShift; sh += 16) {
                const uint64_t laneMask = uint64_t{0xffff} << sh;
                if ((uimm & ~laneMask & wmask) == 0) {
                    const uint32_t imm16 =
                        static_cast<uint32_t>((uimm >> sh) & 0xffff);
                    return one((d64 ? 0x80000000u : 0u) | (2u << 29) |
                               0x12800000u | (static_cast<uint32_t>(sh / 16) << 21) |
                               (imm16 << 5) | rd);
                }
            }
            const uint64_t inv = (~uimm) & wmask;
            for (int sh = 0; sh <= maxShift; sh += 16) {
                const uint64_t laneMask = uint64_t{0xffff} << sh;
                if ((inv & ~laneMask & wmask) == 0) {
                    const uint32_t imm16 =
                        static_cast<uint32_t>((inv >> sh) & 0xffff);
                    return one((d64 ? 0x80000000u : 0u) | (0u << 29) |
                               0x12800000u | (static_cast<uint32_t>(sh / 16) << 21) |
                               (imm16 << 5) | rd);
                }
            }
            uint32_t N, immr, imms;
            if (encodeBitMask(uimm, d64, N, immr, imms))
                return one((d64 ? 0x80000000u : 0u) | (1u << 29) |
                           0x12000000u | (N << 22) | (immr << 16) |
                           (imms << 10) | (31u << 5) | rd);
            return asmFail("mov immediate needs multiple instructions "
                           "(use movz/movk sequence)");
        }

        // movz/movn/movk (and `mov rd, #imm16, lsl #s`, which aliases
        // movz/movn): the immediate operand is the 16-bit lane value.
        int shift = lslAmt;
        if (shift < 0) shift = 0;
        const int maxShift = d64 ? 48 : 16;
        if (shift > maxShift || (shift & 15) != 0)
            return asmFail("lsl shift out of range for register width");
        if (mn == "mov" && lslAmt >= 0) {
            // `mov rd, #v, lsl #s`: accept either the lane value (fits in
            // 16 bits -> movz) or a full value that is a single lane.
            const uint64_t want = static_cast<uint64_t>(imm) & wmask;
            const uint64_t lane = uint64_t{0xffff} << shift;
            uint32_t v; uint32_t opc;
            if ((want & ~lane & wmask) == 0) {
                opc = 2; v = static_cast<uint32_t>((want >> shift) & 0xffff);
            } else if (imm >= 0 && imm <= 0xffff) {
                opc = 2; v = static_cast<uint32_t>(imm);
            } else {
                const uint64_t inv = (~want) & wmask;
                const uint64_t ilane = uint64_t{0xffff} << shift;
                if ((inv & ~ilane & wmask) == 0) {
                    opc = 0; v = static_cast<uint32_t>((inv >> shift) & 0xffff);
                } else return asmFail("mov immediate out of range");
            }
            return one((d64 ? 0x80000000u : 0u) | (opc << 29) | 0x12800000u |
                       (static_cast<uint32_t>(shift / 16) << 21) |
                       (v << 5) | rd);
        }
        uint64_t v = static_cast<uint64_t>(imm) & 0xffff;
        uint32_t opc;
        if (mn == "movz") opc = 2;
        else if (mn == "movn") opc = 0;
        else opc = 3;   // movk
        if (mn != "movk" &&
            (static_cast<uint64_t>(imm) & ~uint64_t{0xffff}) != 0)
            return asmFail("movz/movn immediate must fit in 16 bits");
        return one((d64 ? 0x80000000u : 0u) | (opc << 29) | 0x12800000u |
                   (static_cast<uint32_t>(shift / 16) << 21) |
                   (static_cast<uint32_t>(v & 0xffff) << 5) | rd);
    }

    // ---- logical (and/bic/orr/orn/eor/eon/ands/bics/tst) ---------------------
    if (mn == "and" || mn == "bic" || mn == "orr" || mn == "orn" ||
        mn == "eor" || mn == "eon" || mn == "ands" || mn == "bics" ||
        mn == "tst") {
        static const struct { const char* n; uint32_t o, i; } tab[] = {
            {"and", 0, 0}, {"bic", 0, 1}, {"orr", 1, 0}, {"orn", 1, 1},
            {"eor", 2, 0}, {"eon", 2, 1}, {"ands", 3, 0}, {"bics", 3, 1},
            {"tst", 3, 0},
        };
        uint32_t opc = 0, inv = 0;
        bool found = false;
        for (auto& t : tab)
            if (mn == t.n) { opc = t.o; inv = t.i; found = true; }
        if (!found) return asmFail("internal");
        const bool isTst = (mn == "tst");
        const size_t minOps = isTst ? 2 : 3;
        if (ops.size() < minOps || ops.size() > minOps + 1)
            return asmFail("bad operand count");
        bool d64 = false;
        uint32_t rd = isTst ? 31 : 0, rn = 0, rm = 0;
        if (!isTst && !dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        const size_t rnIdx = isTst ? 0 : 1;
        const size_t srcIdx = isTst ? 1 : 2;
        const size_t specIdx = srcIdx + 1;
        bool n64 = false;
        if (!dpReg(ops[rnIdx], -1, n64, rn, err)) return asmFail(err);
        if (!isTst && d64 != n64) return asmFail("operand width mismatch");
        if (isTst) d64 = n64;
        const std::string& srcTok = ops[srcIdx];
        const char sc = srcTok.empty() ? 0 : srcTok[0];
        const bool srcIsImm =
            sc == '#' || (sc >= '0' && sc <= '9') || sc == '-' || sc == '+';

        if (srcIsImm) {
            if (inv) return asmFail("no inverted logical-immediate form");
            int64_t imm;
            if (!parseImm(srcTok, imm)) return asmFail("bad immediate");
            const uint64_t wmask = d64 ? ~uint64_t{0} : 0xffffffffull;
            const uint64_t mask = static_cast<uint64_t>(imm) & wmask;
            uint32_t N, immr, imms;
            if (!encodeBitMask(mask, d64, N, immr, imms))
                return asmFail("immediate is not a valid logical bitmask");
            return one((d64 ? 0x80000000u : 0u) | (opc << 29) |
                       0x12000000u | (N << 22) | (immr << 16) | (imms << 10) |
                       (rn << 5) | rd);
        }

        // Register (shifted) form.
        bool r64;
        if (!dpReg(srcTok, static_cast<int>(d64), r64, rm, err))
            return asmFail(err);
        if (r64 != d64) return asmFail("operand width mismatch");
        int sh = 0, amt = 0;
        if (ops.size() > specIdx) {
            std::string snm;
            int64_t samt = 0;
            if (!parseSpec(ops[specIdx], snm, samt))
                return asmFail("bad shift spec");
            sh = shiftOf(snm);
            if (sh < 0 || samt < 0 || samt > (d64 ? 63 : 31))
                return asmFail("bad shift amount");
            amt = static_cast<int>(samt);
        }
        return one((d64 ? 0x80000000u : 0u) | (opc << 29) | 0x0a000000u |
                   (static_cast<uint32_t>(sh) << 22) | (inv << 21) |
                   (rm << 16) | (static_cast<uint32_t>(amt) << 10) |
                   (rn << 5) | rd);
    }

    // ---- mvn (orn rd, xzr, rm) -------------------------------------------------
    if (mn == "mvn") {
        if (ops.size() < 2 || ops.size() > 3) return asmFail("bad mvn");
        bool d64 = false, t64;
        uint32_t rd, rm;
        if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        if (!dpReg(ops[1], static_cast<int>(d64), t64, rm, err))
            return asmFail(err);
        int sh = 0, amt = 0;
        if (ops.size() == 3) {
            std::string snm;
            int64_t samt = 0;
            if (!parseSpec(ops[2], snm, samt))
                return asmFail("bad shift spec");
            sh = shiftOf(snm);
            if (sh < 0 || samt < 0 || samt > (d64 ? 63 : 31))
                return asmFail("bad shift amount");
            amt = static_cast<int>(samt);
        }
        return one((d64 ? 0x80000000u : 0u) | (1u << 29) | 0x0a000000u |
                   (static_cast<uint32_t>(sh) << 22) | (1u << 21) |
                   (rm << 16) | (static_cast<uint32_t>(amt) << 10) |
                   (31u << 5) | rd);
    }

    // ---- bitfield: ubfm/sbfm/bfm + aliases ------------------------------------
    if (mn == "ubfm" || mn == "sbfm" || mn == "bfm" || mn == "ubfx" ||
        mn == "sbfx" || mn == "bfi" || mn == "lsl" || mn == "lsr" ||
        mn == "asr" || mn == "sxtb" || mn == "sxth" || mn == "sxtw") {
        // Forms:
        //   ubfm/sbfm/bfm rd, rn, #immr, #imms
        //   ubfx/sbfx/bfi   rd, rn, #lsb, #width
        //   lsl/lsr/asr     rd, rn, #n
        //   sxtb/sxth/sxtw rd, rn
        bool d64 = false;
        uint32_t rd = 0, rn = 0;
        int opc;    // 0=sbfm 1=bfm 2=ubfm
        int64_t immr = 0, imms = 0;
        const int width = 0;   // set after regs parsed
        if (mn == "ubfm" || mn == "sbfm" || mn == "bfm") {
            if (ops.size() != 4) return asmFail("bitfield needs 4 operands");
            opc = (mn == "sbfm") ? 0 : (mn == "bfm") ? 1 : 2;
            if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
            bool t64;
            if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
                return asmFail(err);
            if (!parseImm(ops[2], immr) || !parseImm(ops[3], imms))
                return asmFail("bad bitfield immediates");
        } else {
            if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
            if (ops.size() < 2) return asmFail("bad operand count");
            bool t64;
            if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
                return asmFail(err);
            const int w = d64 ? 64 : 32;
            if (mn == "sxtb" || mn == "sxth" || mn == "sxtw") {
                if (ops.size() != 2) return asmFail("bad sxt operand count");
                opc = 0; immr = 0;
                imms = (mn == "sxtb") ? 7 : (mn == "sxth") ? 15 : 31;
                if (mn == "sxtw" && !d64)
                    return asmFail("sxtw needs a 64-bit destination");
            } else if (mn == "ubfx" || mn == "sbfx" || mn == "bfi") {
                if (ops.size() != 4) return asmFail("bad operand count");
                int64_t lsb, wid;
                if (!parseImm(ops[2], lsb) || !parseImm(ops[3], wid))
                    return asmFail("bad extract immediates");
                if (lsb < 0 || wid < 1 || lsb + wid > w)
                    return asmFail("extract field out of range");
                opc = (mn == "ubfx") ? 2 : (mn == "sbfx") ? 0 : 1;
                immr = lsb; imms = lsb + wid - 1;
            } else {   // lsl/lsr/asr
                if (ops.size() != 3) return asmFail("bad operand count");
                // Register form -> DataProc2Src (lsl=8 lsr=9 asr=10).
                Reg rr;
                if (parseReg(ops[2], rr) &&
                    (rr.k == 'w' || rr.k == 'x' || rr.k == 'y' || rr.k == 'z' ||
                     rr.k == 'p')) {
                    const uint32_t f1510 = (mn == "lsl") ? 8u
                                         : (mn == "lsr") ? 9u : 10u;
                    return one((d64 ? 0x80000000u : 0u) | 0x1ac00000u |
                               (static_cast<uint32_t>(rr.n) << 16) |
                               (f1510 << 10) | (rn << 5) | rd);
                }
                int64_t n;
                if (!parseImm(ops[2], n)) return asmFail("bad shift amount");
                if (n < 0 || n >= w) return asmFail("shift amount out of range");
                if (mn == "lsl") { opc = 2; immr = 0; imms = w - 1 - n; }
                else if (mn == "lsr") { opc = 2; immr = n; imms = w - 1; }
                else { opc = 0; immr = n; imms = w - 1; }
            }
        }
        const int w = d64 ? 64 : 32;
        (void)width;
        if (immr < 0 || imms < 0 || immr >= w || imms >= w)
            return asmFail("bitfield immediates out of range");
        // N bit: for ubfm/sbfm it is imms bit5 (element-size marker, 0 for
        // all valid 32-bit imms); for bfm it tracks sf (matches the
        // capstone-verified bfi encoding 0xB3483C20).
        const uint32_t N = (opc == 1) ? (d64 ? 1u : 0u)
                                    : ((imms >= 32) ? 1u : 0u);
        return one((d64 ? 0x80000000u : 0u) | (static_cast<uint32_t>(opc) << 29) |
                   0x13000000u | (N << 22) | (static_cast<uint32_t>(immr) << 16) |
                   (static_cast<uint32_t>(imms) << 10) | (rn << 5) | rd);
    }

    // ---- extr / ror -------------------------------------------------------------
    if (mn == "extr" || mn == "ror") {
        if (mn == "ror" && ops.size() == 3) {
            // Register form -> DataProc2Src ror (f1510 = 11); immediate
            // form -> EXTR alias handled below.
            Reg rr;
            if (parseReg(ops[2], rr) &&
                (rr.k == 'w' || rr.k == 'x' || rr.k == 'y' || rr.k == 'z' ||
                 rr.k == 'p')) {
                bool d64 = false;
                uint32_t rd, rn;
                if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
                bool t64;
                if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
                    return asmFail(err);
                return one((d64 ? 0x80000000u : 0u) | 0x1ac00000u |
                           (static_cast<uint32_t>(rr.n) << 16) |
                           (11u << 10) | (rn << 5) | rd);
            }
        }
        if (mn == "ror") {
            // ror rd, rn, #n -> extr rd, rn, rn, #n
            if (ops.size() != 3) return asmFail("ror needs 3 operands");
            bool d64 = false;
            uint32_t rd, rn;
            if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
            bool t64;
            if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
                return asmFail(err);
            int64_t n;
            if (!parseImm(ops[2], n)) return asmFail("bad ror amount");
            const int w = d64 ? 64 : 32;
            if (n < 0 || n >= w) return asmFail("ror amount out of range");
            return one((d64 ? 0x80000000u : 0u) | 0x13800000u |
                       (d64 ? 0x400000u : 0u) | (rn << 16) |
                       (static_cast<uint32_t>(n) << 10) | (rn << 5) | rd);
        }
        if (mn == "extr") {
            if (ops.size() != 4) return asmFail("extr needs 4 operands");
            bool d64 = false;
            uint32_t rd, rn, rm;
            if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
            bool t64;
            if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
                return asmFail(err);
            if (!dpReg(ops[2], static_cast<int>(d64), t64, rm, err))
                return asmFail(err);
            int64_t lsb;
            if (!parseImm(ops[3], lsb)) return asmFail("bad extract amount");
            const int w = d64 ? 64 : 32;
            if (lsb < 0 || lsb >= w)
                return asmFail("extract amount out of range");
            return one((d64 ? 0x80000000u : 0u) | 0x13800000u |
                       (d64 ? 0x400000u : 0u) | (rm << 16) |
                       (static_cast<uint32_t>(lsb) << 10) | (rn << 5) | rd);
        }
    }

    // ---- conditional select ------------------------------------------------------
    if (mn == "csel" || mn == "csinc" || mn == "csinv" || mn == "csneg") {
        if (ops.size() != 4) return asmFail("bad operand count");
        uint32_t opc;
        if (mn == "csel") opc = 0;
        else if (mn == "csinc") opc = 1;
        else if (mn == "csinv") opc = 2;
        else opc = 3;
        const uint32_t op = (opc >> 1) & 1, op2 = opc & 1;
        bool d64 = false;
        uint32_t rd, rn, rm;
        if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        bool t64;
        if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
            return asmFail(err);
        if (!dpReg(ops[2], static_cast<int>(d64), t64, rm, err))
            return asmFail(err);
        const int cond = condOf(lower(trim(ops[3])));
        if (cond < 0) return asmFail("bad condition");
        return one((d64 ? 0x80000000u : 0u) | (op << 30) | 0x1a800000u |
                   (rm << 16) | (static_cast<uint32_t>(cond) << 12) |
                   (op2 << 10) | (rn << 5) | rd);
    }

    // ---- conditional compare -----------------------------------------------------
    if (mn == "ccmp" || mn == "ccmn") {
        if (ops.size() != 4) return asmFail("bad operand count");
        bool d64 = false;
        uint32_t rn = 0, rm = 0;
        if (!dpReg(ops[0], -1, d64, rn, err)) return asmFail(err);
        const std::string& srcTok = ops[1];
        const char sc = srcTok.empty() ? 0 : srcTok[0];
        const bool srcIsImm =
            sc == '#' || (sc >= '0' && sc <= '9') || sc == '-' || sc == '+';
        uint32_t val;
        bool isImm;
        if (srcIsImm) {
            int64_t v;
            if (!parseImm(srcTok, v) || v < 0 || v > 31)
                return asmFail("ccmp immediate must be 0..31");
            val = static_cast<uint32_t>(v);
            isImm = true;
        } else {
            bool t64;
            if (!dpReg(srcTok, static_cast<int>(d64), t64, rm, err))
                return asmFail(err);
            val = rm;
            isImm = false;
        }
        int64_t nzcv;
        if (!parseImm(ops[2], nzcv) || nzcv < 0 || nzcv > 15)
            return asmFail("bad nzcv");
        const int cond = condOf(lower(trim(ops[3])));
        if (cond < 0) return asmFail("bad condition");
        const bool isSub = (mn == "ccmp");
        return one((d64 ? 0x80000000u : 0u) | (isSub ? 0x40000000u : 0u) |
                   0x20000000u | 0x1a400000u | (isImm ? 0x800u : 0u) |
                   (static_cast<uint32_t>(cond) << 12) | (val << 16) |
                   (static_cast<uint32_t>(nzcv)) | (rn << 5));
    }

    // ---- adc/sbc family -----------------------------------------------------------
    if (mn == "adc" || mn == "adcs" || mn == "sbc" || mn == "sbcs") {
        if (ops.size() != 3) return asmFail("bad operand count");
        bool d64 = false;
        uint32_t rd, rn, rm;
        if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        bool t64;
        if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
            return asmFail(err);
        if (!dpReg(ops[2], static_cast<int>(d64), t64, rm, err))
            return asmFail(err);
        const bool isSub = (mn == "sbc" || mn == "sbcs");
        const bool setF = (mn == "adcs" || mn == "sbcs");
        return one((d64 ? 0x80000000u : 0u) | (isSub ? 0x40000000u : 0u) |
                   (setF ? 0x20000000u : 0u) | 0x1a000000u |
                   (rm << 16) | (rn << 5) | rd);
    }

    // ---- data-processing 2-src: udiv/sdiv/lsl/lsr/asr/ror + crc32 --------------
    if (mn == "udiv" || mn == "sdiv" || mn == "lsl" || mn == "lsr" ||
        mn == "asr" || mn == "crc32b" || mn == "crc32h" || mn == "crc32w" ||
        mn == "crc32x" || mn == "crc32cb" || mn == "crc32ch" ||
        mn == "crc32cw" || mn == "crc32cx") {
        if (ops.size() != 3) return asmFail("bad operand count");
        uint32_t f1510;
        bool crc = false;
        int crcIdx = -1;
        if (mn == "udiv") f1510 = 2;
        else if (mn == "sdiv") f1510 = 3;
        else if (mn == "lsl") f1510 = 8;
        else if (mn == "lsr") f1510 = 9;
        else if (mn == "asr") f1510 = 10;
        else {
            crc = true;
            static const char* names[8] = {"crc32b", "crc32h", "crc32w",
                                           "crc32x", "crc32cb", "crc32ch",
                                           "crc32cw", "crc32cx"};
            for (int i = 0; i < 8; ++i)
                if (mn == names[i]) crcIdx = i;
            f1510 = static_cast<uint32_t>(16 + crcIdx);
        }
        uint32_t rd = 0, rn = 0, rm = 0;
        bool d64 = false;
        bool t64;
        if (crc) {
            const bool xsrc = ((crcIdx & 3) == 3);
            // rd/rn are W registers; rm is X for x/cx, W otherwise.
            bool rd64b, rn64b, rm64b;
            uint32_t rd2, rn2, rm2;
            if (!dpReg(ops[0], 0, rd64b, rd2, err)) return asmFail(err);
            if (!dpReg(ops[1], 0, rn64b, rn2, err)) return asmFail(err);
            if (!dpReg(ops[2], xsrc ? 1 : 0, rm64b, rm2, err))
                return asmFail(err);
            rd = rd2; rn = rn2; rm = rm2; d64 = xsrc;
        } else {
            if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
            if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
                return asmFail(err);
            if (!dpReg(ops[2], static_cast<int>(d64), t64, rm, err))
                return asmFail(err);
        }
        return one((d64 ? 0x80000000u : 0u) | 0x1ac00000u | (rm << 16) |
                   (f1510 << 10) | (rn << 5) | rd);
    }

    // ---- data-processing 1-src -----------------------------------------------------
    if (mn == "rbit" || mn == "rev16" || mn == "rev32" || mn == "rev" ||
        mn == "clz" || mn == "cls") {
        if (ops.size() != 2) return asmFail("bad operand count");
        bool d64 = false;
        uint32_t rd, rn;
        if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        bool t64;
        if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
            return asmFail(err);
        uint32_t code;
        if (mn == "rbit") code = 0;
        else if (mn == "rev16") code = 1;
        else if (mn == "rev32") code = 2;
        else if (mn == "rev") code = 3;
        else if (mn == "clz") code = 4;
        else code = 5;
        return one((d64 ? 0x80000000u : 0u) | 0x5ac00000u |
                   (code << 10) | (rn << 5) | rd);
    }

    // ---- multiply --------------------------------------------------------------------
    if (mn == "mul" || mn == "madd" || mn == "msub" || mn == "mneg") {
        const bool needRa = (mn == "madd" || mn == "msub");
        if (ops.size() != (needRa ? 4 : 3)) return asmFail("bad operand count");
        bool d64 = false;
        uint32_t rd, rn, rm, ra = 31;
        if (!dpReg(ops[0], -1, d64, rd, err)) return asmFail(err);
        bool t64;
        if (!dpReg(ops[1], static_cast<int>(d64), t64, rn, err))
            return asmFail(err);
        if (!dpReg(ops[2], static_cast<int>(d64), t64, rm, err))
            return asmFail(err);
        if (needRa) {
            if (!dpReg(ops[3], static_cast<int>(d64), t64, ra, err))
                return asmFail(err);
        }
        const uint32_t o0 = (mn == "msub" || mn == "mneg") ? 1u : 0u;
        return one((d64 ? 0x80000000u : 0u) | 0x1b000000u | (o0 << 15) |
                   (ra << 10) | (rm << 16) | (rn << 5) | rd);
    }

    // ---- long multiply ----------------------------------------------------------------
    if (mn == "smull" || mn == "umull" || mn == "smaddl" || mn == "umaddl" ||
        mn == "smsubl" || mn == "umsubl" || mn == "smnegl" || mn == "umnegl") {
        const bool hasRa = (mn == "smaddl" || mn == "umaddl" ||
                            mn == "smsubl" || mn == "umsubl");
        if (ops.size() != (hasRa ? 4 : 3)) return asmFail("bad operand count");
        bool d64, t64;
        uint32_t rd, rn, rm, ra = 31;
        if (!dpReg(ops[0], 1, d64, rd, err)) return asmFail(err);   // Xd
        if (!dpReg(ops[1], 0, t64, rn, err)) return asmFail(err);   // Wn
        if (!dpReg(ops[2], 0, t64, rm, err)) return asmFail(err);   // Wm
        if (hasRa && !dpReg(ops[3], 1, t64, ra, err)) return asmFail(err);
        const bool uns = (mn[0] == 'u');
        const bool neg = (mn == "smsubl" || mn == "umsubl" ||
                          mn == "smnegl" || mn == "umnegl");
        return one(0x9b200000u | (uns ? 0x800000u : 0u) | (neg ? 0x8000u : 0u) |
                   (ra << 10) | (rm << 16) | (rn << 5) | rd);
    }

    // ---- multiply high (64x64 -> hi64) -----------------------------------------
    if (mn == "smulh" || mn == "umulh") {
        if (ops.size() != 3) return asmFail("bad operand count");
        bool d64, t64;
        uint32_t rd, rn, rm;
        if (!dpReg(ops[0], 1, d64, rd, err)) return asmFail(err);   // Xd
        if (!dpReg(ops[1], 1, t64, rn, err)) return asmFail(err);   // Xn
        if (!dpReg(ops[2], 1, t64, rm, err)) return asmFail(err);   // Xm
        // bits[14:10] (Ra field) are ignored by the processor; the
        // canonical encoding assembles them as 11111 (LLVM fixMulHigh).
        return one(0x9b407c00u | (mn[0] == 'u' ? 0x800000u : 0u) |
                   (rm << 16) | (rn << 5) | rd);
    }

    // ---- scalar load/store -------------------------------------------------------
    {
        static const char* const kLdSt[] = {
            "ldr", "str", "ldur", "stur", "ldtr", "sttr",
            "ldrb", "strb", "ldurb", "sturb", "ldtrb", "sttrb",
            "ldrh", "strh", "ldurh", "sturh", "ldtrh", "sttrh",
            "ldrsb", "ldursb", "ldtrsb", "ldrsh", "ldursh", "ldtrsh",
            "ldrsw", "ldursw", "ldtrsw", "prfm",
        };
        bool isLdSt = false;
        for (auto* n : kLdSt) if (mn == n) { isLdSt = true; break; }
        if (isLdSt) {
            if (ops.size() != 2) return asmFail("load/store needs 2 operands");
            // FP path: destination is an s/d register.
            Reg r0;
            if (parseReg(ops[0], r0) &&
                (r0.k == 'b' || r0.k == 'h' || r0.k == 's' ||
                 r0.k == 'd' || r0.k == 'q')) {
                if (mn != "ldr" && mn != "str" && mn != "ldur" &&
                    mn != "stur")
                    return asmFail("FP load/store only via ldr/str/ldur/stur");
                const uint32_t ftype =
                    r0.k == 'b' ? 0u : r0.k == 'h' ? 1u :
                    r0.k == 's' ? 2u : r0.k == 'd' ? 3u : 4u;
                LdStSpec lspec;
                const int fmode =
                    (mn == "ldur" || mn == "stur") ? 1 : 0;
                fpLdstSpec(mn[0] == 'l', ftype, lspec, fmode);
                const std::string& memTok = ops[1];
                if (!memTok.empty() && memTok.front() != '[') {
                    int64_t litOff;
                    if (!pcRelOff(memTok, pc, litOff, err))
                        return asmFail(err);
                    return emitScalarLdSt(lspec, nullptr,
                                          static_cast<uint32_t>(r0.n), litOff,
                                          true, ftype);
                }
                MemOp mem;
                if (!parseMem(memTok, mem, err)) return asmFail(err);
                return emitScalarLdSt(lspec, &mem, static_cast<uint32_t>(r0.n),
                                      0, true, ftype);
            }
            LdStSpec lspec;
            bool dest64 = false;
            uint32_t rt = 0;
            bool prf = (mn == "prfm");
            if (prf) {
                static const char* const kPrf[6] = {
                    "pldl1keep", "pldl1strm", "pldl2keep",
                    "pldl2strm", "pldl3keep", "pldl3strm",
                };
                int64_t pv = -1;
                for (int i = 0; i < 6; ++i)
                    if (ops[0] == kPrf[i]) pv = i;
                if (pv < 0 && !parseImm(ops[0], pv))
                    return asmFail("bad prfop");
                if (pv < 0 || pv > 31) return asmFail("prfop out of range");
                rt = static_cast<uint32_t>(pv);
            } else {
                bool is64r;
                if (!dpReg(ops[0], -1, is64r, rt, err)) return asmFail(err);
                dest64 = is64r;
            }
            if (!ldstSpec(mn, prf ? true : dest64, lspec))
                return asmFail("unsupported load/store mnemonic");
            const std::string& memTok = ops[1];
            if (!memTok.empty() && memTok.front() != '[') {
                int64_t litOff;
                if (!pcRelOff(memTok, pc, litOff, err)) return asmFail(err);
                if (!lspec.isLoad) return asmFail("store has no literal form");
                return emitScalarLdSt(lspec, nullptr, rt, litOff, false, 0);
            }
            MemOp mem;
            if (!parseMem(memTok, mem, err)) return asmFail(err);
            return emitScalarLdSt(lspec, &mem, rt, 0, false, 0);
        }
    }

    // ---- load/store pair -------------------------------------------------------------
    if (mn == "ldp" || mn == "stp" || mn == "ldnp" || mn == "stnp" ||
        mn == "ldpsw") {
        if (ops.size() != 3) return asmFail("pair needs 3 operands");
        Reg r0, r1;
        if (!parseReg(ops[0], r0) || !parseReg(ops[1], r1))
            return asmFail("bad pair register");
        MemOp mem;
        if (!parseMem(ops[2], mem, err)) return asmFail(err);
        if (r0.k == 's' || r0.k == 'd' || r0.k == 'q') {
            if (r1.k != r0.k) return asmFail("pair registers must match");
            return emitPair(mn, static_cast<uint32_t>(r0.n),
                            static_cast<uint32_t>(r1.n), mem, true,
                            r0.k == 'd', false, r0.k == 'q');
        }
        if (mn == "ldpsw") {
            if (r0.k != 'x' || r1.k != 'x')
                return asmFail("ldpsw needs x registers");
            return emitPair(mn, static_cast<uint32_t>(r0.n),
                            static_cast<uint32_t>(r1.n), mem, false,
                            false, true);
        }
        if ((r0.k == 'w') != (r1.k == 'w') || r0.k == 'p' || r0.k == 'z' ||
            r0.k == 'y' || r1.k == 'p' || r1.k == 'z' || r1.k == 'y')
            return asmFail("pair registers must be matching w/x");
        const bool is64p = (r0.k == 'x');
        return emitPair(mn, static_cast<uint32_t>(r0.n),
                        static_cast<uint32_t>(r1.n), mem, false,
                        false, is64p);
    }

    // ---- scalar FP data processing -----------------------------------------------------
    {
        static const char* const kFpArith[] = {
            "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin",
        };
        static const char* const kFpCvt[] = {
            "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtns", "fcvtnu",
            "fcvtms", "fcvtmu", "fcvtps", "fcvtpu", "fcvtas", "fcvtau",
        };
        // frint family: mnemonic -> (misc group op2, opcode).
        static const struct { const char* mn; uint32_t op2, opc; } kFrint[] = {
            {"frintn", 4, 4},  {"frintm", 4, 5},  {"frinta", 4, 6},
            {"frintx", 4, 7},  {"frint32z", 4, 8}, {"frint64z", 4, 9},
            {"frintp", 12, 4}, {"frintz", 12, 5}, {"frinti", 12, 7},
            {"frint32x", 12, 8}, {"frint64x", 12, 9},
        };
        const char* frintMn = nullptr;
        uint32_t frintOp2 = 0, frintOpc = 0;
        for (const auto& f : kFrint)
            if (mn == f.mn) { frintMn = f.mn; frintOp2 = f.op2; frintOpc = f.opc; }
        bool isFpOp = (mn == "fmov" || mn == "fneg" || mn == "fabs" ||
                       mn == "fsqrt" || mn == "fcvt" || mn == "fcmp" ||
                       mn == "fcmpe" || mn == "fccmp" || mn == "fccmpe" ||
                       mn == "fcsel" || mn == "fjcvtzs" || frintMn != nullptr);
        if (!isFpOp) {
            for (auto* n : kFpArith) if (mn == n) { isFpOp = true; break; }
            for (auto* n : kFpCvt) if (mn == n) { isFpOp = true; break; }
            if (mn == "fmadd" || mn == "fmsub" || mn == "fnmadd" ||
                mn == "fnmsub") isFpOp = true;
        }
        if (isFpOp) {
            const uint32_t fpBase = 0x1e000000u | 0x200000u;
            if (mn == "fmov") {
                if (ops.size() != 2) return asmFail("fmov needs 2 operands");
                Reg a, b;
                if (!parseReg(ops[0], a))
                    return asmFail("bad fmov operand");
                const bool bIsReg = parseReg(ops[1], b);
                if (!bIsReg && (a.k != 's' && a.k != 'd')) {
                    // fmov w/x, s/d only — integer dest needs a reg source.
                    return asmFail("bad fmov operand");
                }
                if (a.k == 's' || a.k == 'd') {
                    const bool isD = (a.k == 'd');
                    const uint32_t ftype = isD ? 1u : 0u;
                    if (bIsReg) {
                        if (b.k == 's' || b.k == 'd') {
                            if ((b.k == 'd') != isD)
                                return asmFail("fmov needs matching widths "
                                               "(use fcvt)");
                            return one(fpBase | (ftype << 22) | (4u << 12) |
                                       (static_cast<uint32_t>(b.n) << 5) |
                                       static_cast<uint32_t>(a.n));
                        }
                        if (b.k == 'w' || b.k == 'x' || b.k == 'y' ||
                            b.k == 'z' || b.k == 'p') {
                            const bool i64 =
                                (b.k == 'x' || b.k == 'z' || b.k == 'p');
                            if (static_cast<int>(i64) !=
                                static_cast<int>(isD))
                                return asmFail("fmov width mismatch "
                                               "(w<->s, x<->d only)");
                            return one(fpBase |
                                       (static_cast<uint32_t>(i64) << 31) |
                                       (ftype << 22) | (7u << 16) |
                                       (static_cast<uint32_t>(b.n) << 5) |
                                       static_cast<uint32_t>(a.n));
                        }
                        return asmFail("bad fmov operand");
                    }
                    int64_t imm;
                    if (!parseImm(ops[1], imm))
                        return asmFail("bad fmov immediate");
                    const uint64_t want = static_cast<uint64_t>(imm);
                    for (uint32_t i = 0; i < 256; ++i) {
                        const uint32_t sign = (i >> 7) & 1;
                        const uint32_t e = (i >> 4) & 7;
                        const uint32_t frac = i & 0xf;
                        uint64_t bits64;
                        if (ftype == 0) {
                            bits64 =
                                (static_cast<uint64_t>(sign) << 31) |
                                (static_cast<uint64_t>(
                                     124u + ((e + 4) & 7)) << 23) |
                                (static_cast<uint64_t>(frac) << 19);
                            if ((bits64 & 0xffffffffull) !=
                                (want & 0xffffffffull))
                                continue;
                        } else {
                            bits64 =
                                (static_cast<uint64_t>(sign) << 63) |
                                (static_cast<uint64_t>(
                                     1020u + ((e + 4) & 7)) << 52) |
                                (static_cast<uint64_t>(frac) << 48);
                            if (bits64 != want) continue;
                        }
                        return one(fpBase | (ftype << 22) | (1u << 12) |
                                   (i << 13) |
                                   static_cast<uint32_t>(a.n));
                    }
                    return asmFail("fmov immediate not encodable");
                }
                if (bIsReg &&
                    (b.k == 's' || b.k == 'd') &&
                    (a.k == 'w' || a.k == 'x' || a.k == 'y' || a.k == 'z' ||
                     a.k == 'p')) {
                    const bool i64 = (a.k == 'x' || a.k == 'z' || a.k == 'p');
                    const bool isD = (b.k == 'd');
                    if (static_cast<int>(i64) != static_cast<int>(isD))
                        return asmFail("fmov width mismatch (w<->s, x<->d)");
                    return one(fpBase | (static_cast<uint32_t>(i64) << 31) |
                               ((isD ? 1u : 0u) << 22) | (6u << 16) |
                               (static_cast<uint32_t>(b.n) << 5) |
                               static_cast<uint32_t>(a.n));
                }
                return asmFail("bad fmov operands");
            }
            if (mn == "fneg" || mn == "fabs" || mn == "fsqrt" ||
                mn == "fcvt") {
                if (ops.size() != 2) return asmFail("bad operand count");
                bool ad, bd;
                uint32_t an, bn;
                if (!fpReg(ops[0], ad, an, err)) return asmFail(err);
                if (!fpReg(ops[1], bd, bn, err)) return asmFail(err);
                uint32_t op2, opc;
                uint32_t ftype = ad ? 1u : 0u;
                if (mn == "fneg") { op2 = 4; opc = 1; }
                else if (mn == "fabs") { op2 = 12; opc = 0; }
                else if (mn == "fsqrt") { op2 = 12; opc = 1; }
                else {
                    if (ad == bd) return asmFail("fcvt needs s<->d");
                    if (!ad) { op2 = 4; opc = 2; ftype = 1; }   // d -> s
                    else { op2 = 12; opc = 2; ftype = 0; }      // s -> d
                }
                if (mn != "fcvt" && ad != bd)
                    return asmFail("operand width mismatch");
                return one(fpBase | (ftype << 22) | (op2 << 12) |
                           (opc << 16) | (bn << 5) | an);
            }
            for (int i = 0; i < 6; ++i) {
                if (mn == kFpArith[i]) {
                    if (ops.size() != 3) return asmFail("bad operand count");
                    bool ad, nd, md;
                    uint32_t an, nn, mn2;
                    if (!fpReg(ops[0], ad, an, err)) return asmFail(err);
                    if (!fpReg(ops[1], nd, nn, err)) return asmFail(err);
                    if (!fpReg(ops[2], md, mn2, err)) return asmFail(err);
                    if (ad != nd || nd != md)
                        return asmFail("operand width mismatch");
                    const uint32_t ftype = ad ? 1u : 0u;
                    return one(fpBase | (ftype << 22) |
                               (static_cast<uint32_t>(i) << 12) |
                               (0x2u << 10) | (mn2 << 16) | (nn << 5) | an);
                }
            }
            if (mn == "fcmp" || mn == "fcmpe") {
                if (ops.size() != 2) return asmFail("bad operand count");
                bool nd, md;
                uint32_t nn, mn2 = 0;
                if (!fpReg(ops[0], nd, nn, err)) return asmFail(err);
                const std::string& t = ops[1];
                bool isZero = (t == "#0.0" || t == "0.0" || t == "#0" ||
                               t == "0");
                if (!isZero) {
                    if (!fpReg(t, md, mn2, err)) return asmFail(err);
                    if (nd != md) return asmFail("operand width mismatch");
                }
                const uint32_t ftype = nd ? 1u : 0u;
                const uint32_t E = (mn == "fcmpe") ? 1u : 0u;
                return one(fpBase | (ftype << 22) | (2u << 12) |
                           (mn2 << 16) | (nn << 5) | (E << 4) |
                           (isZero ? 8u : 0u));
            }
            if (mn == "fccmp" || mn == "fccmpe") {
                if (ops.size() != 4) return asmFail("bad operand count");
                bool nd, md;
                uint32_t nn, mn2;
                if (!fpReg(ops[0], nd, nn, err)) return asmFail(err);
                if (!fpReg(ops[1], md, mn2, err)) return asmFail(err);
                if (nd != md) return asmFail("operand width mismatch");
                int64_t nzcv;
                if (!parseImm(ops[2], nzcv) || nzcv < 0 || nzcv > 15)
                    return asmFail("bad nzcv");
                const int cond = condOf(lower(trim(ops[3])));
                if (cond < 0) return asmFail("bad condition");
                const uint32_t ftype = nd ? 1u : 0u;
                const uint32_t E = (mn == "fccmpe") ? 1u : 0u;
                return one(fpBase | (ftype << 22) | (static_cast<uint32_t>(cond) << 12) |
                           (0x1u << 10) | (mn2 << 16) | (nn << 5) |
                           (static_cast<uint32_t>(nzcv)) | (E << 4));
            }
            if (mn == "fcsel") {
                if (ops.size() != 4) return asmFail("bad operand count");
                bool ad, nd, md;
                uint32_t an, nn, mn2;
                if (!fpReg(ops[0], ad, an, err)) return asmFail(err);
                if (!fpReg(ops[1], nd, nn, err)) return asmFail(err);
                if (!fpReg(ops[2], md, mn2, err)) return asmFail(err);
                if (ad != nd || nd != md)
                    return asmFail("operand width mismatch");
                const int cond = condOf(lower(trim(ops[3])));
                if (cond < 0) return asmFail("bad condition");
                const uint32_t ftype = ad ? 1u : 0u;
                return one(fpBase | (ftype << 22) | (static_cast<uint32_t>(cond) << 12) |
                           (0x3u << 10) | (mn2 << 16) | (nn << 5) | an);
            }
            // Scalar fused multiply-add: fmadd/fmsub/fnmadd/fnmsub
            // fd, fn, fm, fa — all same width (s or d).
            if (mn == "fmadd" || mn == "fmsub" || mn == "fnmadd" ||
                mn == "fnmsub") {
                if (ops.size() != 4) return asmFail("bad operand count");
                bool ad, nd, md, aad;
                uint32_t an, nn, mn2, aan;
                if (!fpReg(ops[0], ad, an, err)) return asmFail(err);
                if (!fpReg(ops[1], nd, nn, err)) return asmFail(err);
                if (!fpReg(ops[2], md, mn2, err)) return asmFail(err);
                if (!fpReg(ops[3], aad, aan, err)) return asmFail(err);
                if (ad != nd || nd != md || md != aad)
                    return asmFail("operand width mismatch");
                const uint32_t ftype = ad ? 1u : 0u;
                // (o1,o0): fmadd=00 fmsub=01 fnmadd=10 fnmsub=11.
                const uint32_t o1 = (mn == "fnmadd" || mn == "fnmsub") ? 1u : 0u;
                const uint32_t o0 = (mn == "fmsub" || mn == "fnmsub") ? 1u : 0u;
                return one(0x1f000000u | (ftype << 22) | (o1 << 21) |
                           (mn2 << 16) | (o0 << 15) | (aan << 10) |
                           (nn << 5) | an);
            }
            // fjcvtzs wd, dn — W dest, D source only.
            if (mn == "fjcvtzs") {
                if (ops.size() != 2) return asmFail("bad operand count");
                Reg g;
                if (!parseReg(ops[0], g) ||
                    !(g.k == 'w' || g.k == 'y'))
                    return asmFail("fjcvtzs needs a W destination");
                bool fd; uint32_t fr;
                if (!fpReg(ops[1], fd, fr, err) || !fd)
                    return asmFail("fjcvtzs needs a D source");
                return one(0x1e7e0000u | (fr << 5) |
                           static_cast<uint32_t>(g.n));
            }
            // frint*: fd, fn — same width.
            if (frintMn) {
                if (ops.size() != 2) return asmFail("bad operand count");
                bool ad, nd;
                uint32_t an, nn;
                if (!fpReg(ops[0], ad, an, err)) return asmFail(err);
                if (!fpReg(ops[1], nd, nn, err)) return asmFail(err);
                if (ad != nd) return asmFail("operand width mismatch");
                const uint32_t ftype = ad ? 1u : 0u;
                return one(fpBase | (ftype << 22) | (frintOp2 << 12) |
                           (frintOpc << 16) | (nn << 5) | an);
            }
            for (int i = 0; i < 12; ++i) {
                if (mn != kFpCvt[i]) continue;
                // Fixed-point forms take a third "#fbits" operand (1..64);
                // only scvtf/ucvtf/fcvtzs/fcvtzu exist (i <= 3).
                int64_t fbits = 0;
                if (ops.size() == 3) {
                    if (i > 3) return asmFail("no fixed-point form");
                    if (!parseImm(ops[2], fbits) || fbits < 1 || fbits > 64)
                        return asmFail("bad fixed-point scale");
                } else if (ops.size() != 2) {
                    return asmFail("bad operand count");
                }
                uint32_t opc, rmode;
                if (i == 0) { opc = 2; rmode = 0; }
                else if (i == 1) { opc = 3; rmode = 0; }
                else if (i <= 9) {
                    // fcvt{z,n,m,p}{s,u}: idx 0..7 = z,n,m,p x s,u.
                    // rmode = {z:3,n:0,m:2,p:1}; opc 0=s 1=u.
                    static const uint32_t rm_[4] = {3, 0, 2, 1};
                    const int idx = i - 2;
                    rmode = rm_[idx >> 1];
                    opc = (idx & 1) ? 1u : 0u;
                } else {
                    opc = (i == 10) ? 4u : 5u;
                    rmode = 0;
                }
                if (fbits != 0) {
                    // Fixed-point: bit21=0, scale = 64 - fbits at [15:10];
                    // only fcvtzs/fcvtzu (rmode 3) and scvtf/ucvtf (rmode 0).
                    if (i > 3) return asmFail("no fixed-point form");
                    rmode = (i <= 1) ? 0u : 3u;
                }
                const bool toFp = (opc == 2 || opc == 3);
                const uint32_t b21 = (fbits != 0) ? 0u : 0x200000u;
                const uint32_t scale =
                    (fbits != 0) ? static_cast<uint32_t>(64 - fbits) << 10 : 0u;
                if (toFp) {
                    bool fd; uint32_t fr;
                    if (!fpReg(ops[0], fd, fr, err)) return asmFail(err);
                    Reg g;
                    if (!parseReg(ops[1], g) ||
                        !(g.k == 'w' || g.k == 'x' || g.k == 'y' || g.k == 'z' ||
                          g.k == 'p'))
                        return asmFail("expected int register");
                    const bool i64 = (g.k == 'x' || g.k == 'z' || g.k == 'p');
                    if (fbits != 0 && !i64 && fbits > 32)
                        return asmFail("fbits out of range for W");
                    return one(0x1e000000u | b21 | (static_cast<uint32_t>(i64) << 31) |
                               ((fd ? 1u : 0u) << 22) | (opc << 16) |
                               (rmode << 19) | scale |
                               (static_cast<uint32_t>(g.n) << 5) |
                               fr);
                }
                Reg g;
                if (!parseReg(ops[0], g) ||
                    !(g.k == 'w' || g.k == 'x' || g.k == 'y' || g.k == 'z' ||
                      g.k == 'p'))
                    return asmFail("expected int register");
                bool fd; uint32_t fr;
                if (!fpReg(ops[1], fd, fr, err)) return asmFail(err);
                const bool i64 = (g.k == 'x' || g.k == 'z' || g.k == 'p');
                if (fbits != 0 && !i64 && fbits > 32)
                    return asmFail("fbits out of range for W");
                return one(0x1e000000u | b21 | (static_cast<uint32_t>(i64) << 31) |
                           ((fd ? 1u : 0u) << 22) | (opc << 16) |
                           (rmode << 19) | scale | (fr << 5) |
                           static_cast<uint32_t>(g.n));
            }
            return asmFail("unhandled FP mnemonic");
        }
    }

    return asmFail("unknown mnemonic '" + mn + "'");
}

}  // namespace asm_detail

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

inline Result<std::vector<uint8_t>> assembleInsnArm64(std::string_view text,
                                                       Addr pc) {
    std::string s = std::string(text);
    const auto cpos = s.find("//");
    if (cpos != std::string::npos) s.resize(cpos);
    s = std::string(asm_detail::trim(s));
    if (s.empty()) return asm_detail::asmFail("empty instruction");
    if (s.find('\n') != std::string::npos || s.find(';') != std::string::npos)
        return asm_detail::asmFail("assembleInsnArm64 takes a single line "
                                   "(use assembleBlockArm64 for blocks)");
    return asm_detail::encode(s, pc);
}

inline Result<std::vector<uint8_t>> assembleBlockArm64(std::string_view text,
                                                        Addr pc) {
    std::vector<uint8_t> out;
    Addr cur = pc;
    int line = 0;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        std::string_view raw = text.substr(pos, end - pos);
        // Split on ';' as well.
        size_t p = 0;
        while (p <= raw.size()) {
            size_t e = raw.find(';', p);
            if (e == std::string_view::npos) e = raw.size();
            std::string chunk = std::string(raw.substr(p, e - p));
            const auto cpos = chunk.find("//");
            if (cpos != std::string::npos) chunk.resize(cpos);
            chunk = std::string(asm_detail::trim(chunk));
            ++line;
            if (!chunk.empty()) {
                auto r = assembleInsnArm64(chunk, cur);
                if (!r.ok)
                    return asm_detail::asmFailAt(r.error, line);
                out.insert(out.end(), r.value.begin(), r.value.end());
                cur += 4;
            }
            if (e == raw.size()) break;
            p = e + 1;
        }
        if (end == text.size()) break;
        pos = end + 1;
        if (pos > text.size()) break;
    }
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

}  // namespace arm64
}  // namespace dc
