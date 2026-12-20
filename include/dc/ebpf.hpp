#pragma once

// Standalone header-only eBPF decode, format, and IR lift vertical slice.
//
// Standard fixed 8-byte eBPF instruction format (little-endian):
//   byte 0:    opcode (class | source/size/mode | op)
//   byte 1:    dst_reg (low nibble) | src_reg (high nibble)
//   bytes 2-3: signed 16-bit offset
//   bytes 4-7: signed 32-bit immediate
// Wide 16-byte LD_IMM64 (opcode 0x18) pairs two 8-byte slots to form a
// 64-bit immediate in imm64.
//
// Register-id scheme (non-zero IR ids matching Crucible convention):
//   r0..r10 -> 1..11 (r0 = return value, r1..r5 = args, r10 = read-only FP)

#include "dc/ir.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace ebpf {

// eBPF instruction classes (opcode & 0x07).
inline constexpr uint8_t kClassLd    = 0x00;
inline constexpr uint8_t kClassLdx   = 0x01;
inline constexpr uint8_t kClassSt    = 0x02;
inline constexpr uint8_t kClassStx   = 0x03;
inline constexpr uint8_t kClassAlu   = 0x04;
inline constexpr uint8_t kClassJmp   = 0x05;
inline constexpr uint8_t kClassJmp32 = 0x06;
inline constexpr uint8_t kClassAlu64 = 0x07;

// Source operand modifier (opcode & 0x08).
inline constexpr uint8_t kSrcK = 0x00;  // immediate
inline constexpr uint8_t kSrcX = 0x08;  // register

// Memory sizes (opcode & 0x18).
inline constexpr uint8_t kSizeW  = 0x00;  // 32-bit
inline constexpr uint8_t kSizeH  = 0x08;  // 16-bit
inline constexpr uint8_t kSizeB  = 0x10;  // 8-bit
inline constexpr uint8_t kSizeDw = 0x18;  // 64-bit

// Memory modes (opcode & 0xe0).
inline constexpr uint8_t kModeImm = 0x00;
inline constexpr uint8_t kModeMem = 0x60;

// ALU opcodes (opcode & 0xf0).
inline constexpr uint8_t kAluAdd  = 0x00;
inline constexpr uint8_t kAluSub  = 0x10;
inline constexpr uint8_t kAluMul  = 0x20;
inline constexpr uint8_t kAluDiv  = 0x30;
inline constexpr uint8_t kAluOr   = 0x40;
inline constexpr uint8_t kAluAnd  = 0x50;
inline constexpr uint8_t kAluLsh  = 0x60;
inline constexpr uint8_t kAluRsh  = 0x70;
inline constexpr uint8_t kAluNeg  = 0x80;
inline constexpr uint8_t kAluMod  = 0x90;
inline constexpr uint8_t kAluXor  = 0xa0;
inline constexpr uint8_t kAluMov  = 0xb0;
inline constexpr uint8_t kAluArsh = 0xc0;

// JMP / JMP32 opcodes (opcode & 0xf0).
inline constexpr uint8_t kJmpJa   = 0x00;
inline constexpr uint8_t kJmpJeq  = 0x10;
inline constexpr uint8_t kJmpJgt  = 0x20;
inline constexpr uint8_t kJmpJge  = 0x30;
inline constexpr uint8_t kJmpJset = 0x40;
inline constexpr uint8_t kJmpJne  = 0x50;
inline constexpr uint8_t kJmpJsgt = 0x60;
inline constexpr uint8_t kJmpJsge = 0x70;
inline constexpr uint8_t kJmpCall = 0x80;
inline constexpr uint8_t kJmpExit = 0x90;
inline constexpr uint8_t kJmpJlt  = 0xa0;
inline constexpr uint8_t kJmpJle  = 0xb0;
inline constexpr uint8_t kJmpJslt = 0xc0;
inline constexpr uint8_t kJmpJsle = 0xd0;

// Wide LD_IMM64 opcode.
inline constexpr uint8_t kOpLdImm64 = kClassLd | kSizeDw | kModeImm;  // 0x18

// Non-zero IR register ids for eBPF r0..r10.
inline constexpr uint32_t kRegBase = 1;
inline constexpr uint32_t kFramePointer = kRegBase + 10;  // r10 -> 11

inline constexpr uint32_t regId(uint8_t r) {
    return kRegBase + static_cast<uint32_t>(r & 0x0fu);
}

inline std::string regName(uint8_t r) {
    return "r" + std::to_string(r & 0x0fu);
}

struct Insn {
    uint8_t code = 0;
    uint8_t dst = 0;
    uint8_t src = 0;
    uint8_t length = 8;  // 8 normally, 16 for LD_IMM64, 0 if invalid
    int16_t off = 0;
    int32_t imm = 0;
    uint64_t imm64 = 0;
    bool valid = false;

    uint8_t cls() const { return static_cast<uint8_t>(code & 0x07u); }
    uint8_t op() const { return static_cast<uint8_t>(code & 0xf0u); }
    uint8_t srcKind() const { return static_cast<uint8_t>(code & 0x08u); }
    uint8_t memSize() const { return static_cast<uint8_t>(code & 0x18u); }
    uint8_t memMode() const { return static_cast<uint8_t>(code & 0xe0u); }

    uint32_t byteWidth() const {
        switch (memSize()) {
            case kSizeB:  return 1;
            case kSizeH:  return 2;
            case kSizeW:  return 4;
            case kSizeDw: return 8;
            default:      return 4;
        }
    }
};

inline uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u) |
           (static_cast<uint32_t>(p[3]) << 24u);
}

inline uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(
        static_cast<uint16_t>(p[0]) |
        (static_cast<uint16_t>(p[1]) << 8u));
}

inline Insn decodeEbpf(const uint8_t* bytes, size_t len) {
    Insn insn;
    if (!bytes || len < 8) return insn;

    insn.code = bytes[0];
    insn.dst = static_cast<uint8_t>(bytes[1] & 0x0fu);
    insn.src = static_cast<uint8_t>((bytes[1] >> 4u) & 0x0fu);
    insn.off = static_cast<int16_t>(readLe16(bytes + 2));
    insn.imm = static_cast<int32_t>(readLe32(bytes + 4));
    insn.length = 8;

    if (insn.code == kOpLdImm64) {
        if (len < 16) {
            insn.length = 0;
            return insn;
        }
        const uint32_t lo = readLe32(bytes + 4);
        const uint32_t hi = readLe32(bytes + 12);
        insn.imm64 = static_cast<uint64_t>(lo) |
                     (static_cast<uint64_t>(hi) << 32u);
        insn.length = 16;
    } else {
        insn.imm64 = static_cast<uint64_t>(static_cast<int64_t>(insn.imm));
    }

    insn.valid = true;
    return insn;
}

inline const char* aluMnemonic(uint8_t op) {
    switch (op) {
        case kAluAdd:  return "add";
        case kAluSub:  return "sub";
        case kAluMul:  return "mul";
        case kAluDiv:  return "div";
        case kAluOr:   return "or";
        case kAluAnd:  return "and";
        case kAluLsh:  return "lsh";
        case kAluRsh:  return "rsh";
        case kAluNeg:  return "neg";
        case kAluMod:  return "mod";
        case kAluXor:  return "xor";
        case kAluMov:  return "mov";
        case kAluArsh: return "arsh";
        default:       return "alu?";
    }
}

inline const char* jmpMnemonic(uint8_t op) {
    switch (op) {
        case kJmpJa:   return "ja";
        case kJmpJeq:  return "jeq";
        case kJmpJgt:  return "jgt";
        case kJmpJge:  return "jge";
        case kJmpJset: return "jset";
        case kJmpJne:  return "jne";
        case kJmpJsgt: return "jsgt";
        case kJmpJsge: return "jsge";
        case kJmpCall: return "call";
        case kJmpExit: return "exit";
        case kJmpJlt:  return "jlt";
        case kJmpJle:  return "jle";
        case kJmpJslt: return "jslt";
        case kJmpJsle: return "jsle";
        default:       return "jmp?";
    }
}

inline const char* memSuffix(uint8_t size) {
    switch (size) {
        case kSizeB:  return "b";
        case kSizeH:  return "h";
        case kSizeW:  return "w";
        case kSizeDw: return "dw";
        default:      return "?";
    }
}

inline std::string hex64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(v));
    return buf;
}

inline std::string formatOffset(int16_t off) {
    if (off == 0) return "";
    if (off > 0) return "+" + std::to_string(off);
    return std::to_string(off);
}

inline std::string formatInsn(const Insn& insn) {
    if (!insn.valid) return "invalid";
    const uint8_t c = insn.cls();

    if (insn.code == kOpLdImm64) {
        return "lddw " + regName(insn.dst) + ", " + hex64(insn.imm64);
    }

    switch (c) {
        case kClassAlu:
        case kClassAlu64: {
            const bool is64 = (c == kClassAlu64);
            std::string mnem = std::string(aluMnemonic(insn.op())) +
                               (is64 ? "64" : "32");
            if (insn.op() == kAluNeg) {
                return mnem + " " + regName(insn.dst);
            }
            std::string rhs = (insn.srcKind() == kSrcX)
                                  ? regName(insn.src)
                                  : std::to_string(insn.imm);
            return mnem + " " + regName(insn.dst) + ", " + rhs;
        }
        case kClassLdx:
        case kClassLd: {
            return std::string("ldx") + memSuffix(insn.memSize()) + " " +
                   regName(insn.dst) + ", [" + regName(insn.src) +
                   formatOffset(insn.off) + "]";
        }
        case kClassStx: {
            return std::string("stx") + memSuffix(insn.memSize()) + " [" +
                   regName(insn.dst) + formatOffset(insn.off) + "], " +
                   regName(insn.src);
        }
        case kClassSt: {
            return std::string("st") + memSuffix(insn.memSize()) + " [" +
                   regName(insn.dst) + formatOffset(insn.off) + "], " +
                   std::to_string(insn.imm);
        }
        case kClassJmp:
        case kClassJmp32: {
            const uint8_t op = insn.op();
            if (op == kJmpExit) return "exit";
            if (op == kJmpCall) {
                return "call " + std::to_string(insn.imm);
            }
            if (op == kJmpJa) {
                return "ja " + formatOffset(insn.off);
            }
            const bool is32 = (c == kClassJmp32);
            std::string mnem = std::string(jmpMnemonic(op)) +
                               (is32 ? "32" : "");
            std::string rhs = (insn.srcKind() == kSrcX)
                                  ? regName(insn.src)
                                  : std::to_string(insn.imm);
            return mnem + " " + regName(insn.dst) + ", " + rhs + ", " +
                   (insn.off >= 0 ? "+" : "") + std::to_string(insn.off);
        }
        default:
            return "op " + hex64(insn.code);
    }
}

namespace detail {

inline ExprPtr ebpfAddr(uint8_t baseReg, int16_t off) {
    ExprPtr base = Expr::makeReg(regId(baseReg));
    if (off == 0) return base;
    return Expr::makeBin(BinOp::Add, base, Expr::makeImm(off));
}

inline ExprPtr ebpfAluExpr(const Insn& insn) {
    ExprPtr lhs = Expr::makeReg(regId(insn.dst));
    ExprPtr rhs = (insn.srcKind() == kSrcX)
                      ? Expr::makeReg(regId(insn.src))
                      : Expr::makeImm(insn.imm);
    switch (insn.op()) {
        case kAluAdd:  return Expr::makeBin(BinOp::Add, lhs, rhs);
        case kAluSub:  return Expr::makeBin(BinOp::Sub, lhs, rhs);
        case kAluMul:  return Expr::makeBin(BinOp::Mul, lhs, rhs);
        case kAluDiv:  return Expr::makeBin(BinOp::DivU, lhs, rhs);
        case kAluOr:   return Expr::makeBin(BinOp::Or, lhs, rhs);
        case kAluAnd:  return Expr::makeBin(BinOp::And, lhs, rhs);
        case kAluLsh:  return Expr::makeBin(BinOp::Shl, lhs, rhs);
        case kAluRsh:  return Expr::makeBin(BinOp::Shr, lhs, rhs);
        case kAluNeg:  return Expr::makeUn(UnOp::Neg, lhs);
        case kAluMod:  return Expr::makeBin(BinOp::RemU, lhs, rhs);
        case kAluXor:  return Expr::makeBin(BinOp::Xor, lhs, rhs);
        case kAluMov:  return rhs;
        case kAluArsh: return Expr::makeBin(BinOp::Sar, lhs, rhs);
        default:       return Expr::makeOpaque();
    }
}

inline ExprPtr ebpfJmpCond(const Insn& insn) {
    ExprPtr lhs = Expr::makeReg(regId(insn.dst));
    ExprPtr rhs = (insn.srcKind() == kSrcX)
                      ? Expr::makeReg(regId(insn.src))
                      : Expr::makeImm(insn.imm);
    switch (insn.op()) {
        case kJmpJeq:  return Expr::makeBin(BinOp::Eq, lhs, rhs);
        case kJmpJne:  return Expr::makeBin(BinOp::Ne, lhs, rhs);
        case kJmpJgt:  return Expr::makeBin(BinOp::GtU, lhs, rhs);
        case kJmpJge:  return Expr::makeBin(BinOp::GeU, lhs, rhs);
        case kJmpJlt:  return Expr::makeBin(BinOp::LtU, lhs, rhs);
        case kJmpJle:  return Expr::makeBin(BinOp::LeU, lhs, rhs);
        case kJmpJsgt: return Expr::makeBin(BinOp::Gt, lhs, rhs);
        case kJmpJsge: return Expr::makeBin(BinOp::Ge, lhs, rhs);
        case kJmpJslt: return Expr::makeBin(BinOp::Lt, lhs, rhs);
        case kJmpJsle: return Expr::makeBin(BinOp::Le, lhs, rhs);
        case kJmpJset:
            return Expr::makeBin(BinOp::Ne,
                                 Expr::makeBin(BinOp::And, lhs, rhs),
                                 Expr::makeImm(0));
        default:
            return Expr::makeImm(1);
    }
}

inline bool isTerminator(const Insn& insn) {
    const uint8_t c = insn.cls();
    if (c != kClassJmp && c != kClassJmp32) return false;
    return insn.op() != kJmpCall;
}

}  // namespace detail

// Decodes an eBPF bytecode stream into a dc::Function with basic blocks,
// ALU/memory IR statements, helper calls, and CFG terminators.
inline Function liftEbpf(const uint8_t* bytes, size_t len, Addr baseAddr,
                         const std::string& name = "bpf_prog") {
    Function fn;
    fn.name = name;
    fn.address = baseAddr;
    fn.size = len;
    if (!bytes || len < 8) return fn;

    struct Decoded {
        Addr addr = 0;
        Insn insn;
    };
    std::vector<Decoded> stream;
    size_t pos = 0;
    while (pos + 8 <= len) {
        Insn d = decodeEbpf(bytes + pos, len - pos);
        if (!d.valid || d.length == 0) break;
        stream.push_back({baseAddr + static_cast<Addr>(pos), d});
        pos += d.length;
    }
    if (stream.empty()) return fn;

    // Collect basic-block leader addresses.
    std::set<Addr> leaders;
    leaders.insert(stream.front().addr);
    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        if (!detail::isTerminator(item.insn)) continue;
        const Addr fallAddr = item.addr + item.insn.length;
        if (i + 1 < stream.size()) {
            leaders.insert(fallAddr);
        }
        if (item.insn.op() != kJmpExit) {
            const int64_t tgt =
                static_cast<int64_t>(fallAddr) +
                static_cast<int64_t>(item.insn.off) * 8;
            if (tgt >= static_cast<int64_t>(baseAddr)) {
                leaders.insert(static_cast<Addr>(tgt));
            }
        }
    }

    // Build basic blocks partitioned at leader boundaries.
    std::unordered_map<Addr, size_t> blockIdByAddr;
    for (Addr a : leaders) {
        const size_t idx = fn.blocks.size();
        BasicBlock bb;
        bb.id = static_cast<int>(idx);
        bb.start = a;
        bb.end = a;
        blockIdByAddr.emplace(a, idx);
        fn.blocks.push_back(std::move(bb));
    }

    BasicBlock* cur = nullptr;
    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        if (auto it = blockIdByAddr.find(item.addr); it != blockIdByAddr.end()) {
            if (cur && cur->term.kind == TermKind::Fall) {
                cur->term.kind = TermKind::Jump;
                cur->term.target = item.addr;
            }
            cur = &fn.blocks[it->second];
        }
        if (!cur) continue;
        const Insn& insn = item.insn;
        cur->end = item.addr + insn.length;

        if (insn.code == kOpLdImm64) {
            cur->stmts.push_back(Stmt::makeAssign(
                regId(insn.dst),
                Expr::makeImm(static_cast<int64_t>(insn.imm64))));
            continue;
        }

        const uint8_t c = insn.cls();
        switch (c) {
            case kClassAlu:
            case kClassAlu64:
                cur->stmts.push_back(Stmt::makeAssign(
                    regId(insn.dst), detail::ebpfAluExpr(insn)));
                break;
            case kClassLdx:
            case kClassLd:
                cur->stmts.push_back(Stmt::makeAssign(
                    regId(insn.dst),
                    Expr::makeLoad(detail::ebpfAddr(insn.src, insn.off),
                                   insn.byteWidth(), false)));
                break;
            case kClassStx:
                cur->stmts.push_back(Stmt::makeStore(
                    detail::ebpfAddr(insn.dst, insn.off),
                    Expr::makeReg(regId(insn.src)), insn.byteWidth()));
                break;
            case kClassSt:
                cur->stmts.push_back(Stmt::makeStore(
                    detail::ebpfAddr(insn.dst, insn.off),
                    Expr::makeImm(insn.imm), insn.byteWidth()));
                break;
            case kClassJmp:
            case kClassJmp32: {
                const Addr fallAddr = item.addr + insn.length;
                if (insn.op() == kJmpCall) {
                    cur->stmts.push_back(Stmt::makeCall(
                        Expr::makeImm(insn.imm), {}));
                } else if (insn.op() == kJmpExit) {
                    cur->term.kind = TermKind::Return;
                    cur->term.retVal = Expr::makeReg(regId(0));
                } else if (insn.op() == kJmpJa) {
                    cur->term.kind = TermKind::Jump;
                    cur->term.target = static_cast<Addr>(
                        static_cast<int64_t>(fallAddr) +
                        static_cast<int64_t>(insn.off) * 8);
                } else {
                    cur->term.kind = TermKind::CondJump;
                    cur->term.cond = detail::ebpfJmpCond(insn);
                    cur->term.target = static_cast<Addr>(
                        static_cast<int64_t>(fallAddr) +
                        static_cast<int64_t>(insn.off) * 8);
                    cur->term.fallthrough = fallAddr;
                }
                break;
            }
            default:
                break;
        }
    }

    // Remove any trailing empty synthetic blocks for out-of-range jump targets.
    fn.blocks.erase(
        std::remove_if(fn.blocks.begin(), fn.blocks.end(),
                       [](const BasicBlock& b) {
                           return b.end == b.start && b.stmts.empty() &&
                                  b.term.kind == TermKind::Fall;
                       }),
        fn.blocks.end());

    return fn;
}

}  // namespace ebpf
}  // namespace dc
