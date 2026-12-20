#pragma once

// Standalone header-only Lua 5.4 VM bytecode decode, format, and IR lift
// vertical slice. Fixed 32-bit little-endian instruction words. All
// functions are `inline` so multiple TUs can include this header cleanly.

#include "dc/ir.hpp"

#include <cstdint>
#include <cstdio>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace luavm {

enum class Op : uint8_t {
    Invalid,
    Move,
    LoadI,
    LoadK,
    Add,
    Sub,
    Mul,
    Mod,
    Div,
    Band,
    Bor,
    Bxor,
    Shl,
    Shr,
    Unm,
    Bnot,
    Not,
    Jmp,
    Eq,
    Lt,
    Le,
    Call,
    Return,
};

struct Insn {
    Op op = Op::Invalid;
    uint8_t rawOp = 0;
    uint8_t a = 0;
    uint8_t k = 0;
    uint8_t b = 0;
    uint8_t c = 0;
    uint32_t bx = 0;
    int32_t sBx = 0;  // Bx - 65535
    int32_t sJ = 0;   // 25-bit signed jump offset (bias 16777215)
};

// Map Lua register R(n) (0..255) to Crucible's non-zero IR register id.
inline uint32_t regId(uint32_t r) { return r + 1u; }

inline uint32_t readU32Le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

// Encode helpers for tests / tooling.
inline uint32_t encodeABC(uint8_t op, uint8_t a, uint8_t b, uint8_t c, uint8_t k = 0) {
    return (static_cast<uint32_t>(op) & 0x7Fu) |
           ((static_cast<uint32_t>(a) & 0xFFu) << 7) |
           ((static_cast<uint32_t>(k) & 0x1u) << 15) |
           ((static_cast<uint32_t>(b) & 0xFFu) << 16) |
           ((static_cast<uint32_t>(c) & 0xFFu) << 24);
}

inline uint32_t encodeABx(uint8_t op, uint8_t a, uint32_t bx) {
    return (static_cast<uint32_t>(op) & 0x7Fu) |
           ((static_cast<uint32_t>(a) & 0xFFu) << 7) |
           ((bx & 0x1FFFFu) << 15);
}

inline uint32_t encodeAsBx(uint8_t op, uint8_t a, int32_t sBx) {
    return encodeABx(op, a, static_cast<uint32_t>(sBx + 65535));
}

inline uint32_t encodeSJ(uint8_t op, int32_t sJ) {
    return (static_cast<uint32_t>(op) & 0x7Fu) |
           ((static_cast<uint32_t>(sJ + 16777215) & 0x1FFFFFFu) << 7);
}

inline const char* opName(Op op) {
    switch (op) {
        case Op::Move:   return "MOVE";
        case Op::LoadI:  return "LOADI";
        case Op::LoadK:  return "LOADK";
        case Op::Add:    return "ADD";
        case Op::Sub:    return "SUB";
        case Op::Mul:    return "MUL";
        case Op::Mod:    return "MOD";
        case Op::Div:    return "DIV";
        case Op::Band:   return "BAND";
        case Op::Bor:    return "BOR";
        case Op::Bxor:   return "BXOR";
        case Op::Shl:    return "SHL";
        case Op::Shr:    return "SHR";
        case Op::Unm:    return "UNM";
        case Op::Bnot:   return "BNOT";
        case Op::Not:    return "NOT";
        case Op::Jmp:    return "JMP";
        case Op::Eq:     return "EQ";
        case Op::Lt:     return "LT";
        case Op::Le:     return "LE";
        case Op::Call:   return "CALL";
        case Op::Return: return "RETURN";
        default:         return "INVALID";
    }
}

inline Insn decodeLua54(const uint8_t* bytes, size_t len) {
    Insn out;
    if (!bytes || len < 4) return out;
    const uint32_t w = readU32Le(bytes);
    out.rawOp = static_cast<uint8_t>(w & 0x7Fu);
    out.a = static_cast<uint8_t>((w >> 7) & 0xFFu);
    out.k = static_cast<uint8_t>((w >> 15) & 0x1u);
    out.b = static_cast<uint8_t>((w >> 16) & 0xFFu);
    out.c = static_cast<uint8_t>((w >> 24) & 0xFFu);
    out.bx = (w >> 15) & 0x1FFFFu;
    out.sBx = static_cast<int32_t>(out.bx) - 65535;
    out.sJ = static_cast<int32_t>((w >> 7) & 0x1FFFFFFu) - 16777215;

    switch (out.rawOp) {
        case 0:  out.op = Op::Move;   break;
        case 1:  out.op = Op::LoadI;  break;
        case 3:  out.op = Op::LoadK;  break;
        case 34: out.op = Op::Add;    break;
        case 35: out.op = Op::Sub;    break;
        case 36: out.op = Op::Mul;    break;
        case 37: out.op = Op::Mod;    break;
        case 39: out.op = Op::Div;    break;
        case 41: out.op = Op::Band;   break;
        case 42: out.op = Op::Bor;    break;
        case 43: out.op = Op::Bxor;   break;
        case 44: out.op = Op::Shl;    break;
        case 45: out.op = Op::Shr;    break;
        case 52: out.op = Op::Unm;    break;
        case 53: out.op = Op::Bnot;   break;
        case 54: out.op = Op::Not;    break;
        case 56: out.op = Op::Jmp;    break;
        case 57: out.op = Op::Eq;     break;
        case 58: out.op = Op::Lt;     break;
        case 59: out.op = Op::Le;     break;
        case 68: out.op = Op::Call;   break;
        case 70: out.op = Op::Return; break;
        default: out.op = Op::Invalid; break;
    }
    return out;
}

inline std::string formatInsn(const Insn& insn) {
    char buf[96];
    switch (insn.op) {
        case Op::Move:
        case Op::Unm:
        case Op::Bnot:
        case Op::Not:
            std::snprintf(buf, sizeof(buf), "%s R%u R%u",
                          opName(insn.op), insn.a, insn.b);
            return buf;
        case Op::LoadI:
            std::snprintf(buf, sizeof(buf), "LOADI R%u %d", insn.a, insn.sBx);
            return buf;
        case Op::LoadK:
            std::snprintf(buf, sizeof(buf), "LOADK R%u K%u", insn.a, insn.bx);
            return buf;
        case Op::Add:
        case Op::Sub:
        case Op::Mul:
        case Op::Mod:
        case Op::Div:
        case Op::Band:
        case Op::Bor:
        case Op::Bxor:
        case Op::Shl:
        case Op::Shr:
            std::snprintf(buf, sizeof(buf), "%s R%u R%u R%u",
                          opName(insn.op), insn.a, insn.b, insn.c);
            return buf;
        case Op::Jmp:
            std::snprintf(buf, sizeof(buf), "JMP %+d", insn.sJ);
            return buf;
        case Op::Eq:
        case Op::Lt:
        case Op::Le:
            std::snprintf(buf, sizeof(buf), "%s R%u R%u k=%u",
                          opName(insn.op), insn.a, insn.b, insn.k);
            return buf;
        case Op::Call:
        case Op::Return:
            std::snprintf(buf, sizeof(buf), "%s R%u %u %u",
                          opName(insn.op), insn.a, insn.b, insn.c);
            return buf;
        default:
            std::snprintf(buf, sizeof(buf), "INVALID %u", insn.rawOp);
            return buf;
    }
}

inline Function liftLua54(const uint8_t* bytes, size_t len, Addr baseAddr,
                          const std::string& name = "lua_chunk") {
    Function fn;
    fn.name = name;
    fn.address = baseAddr;
    if (!bytes || len < 4) return fn;

    const size_t count = len / 4;
    std::vector<Insn> insns;
    insns.reserve(count);
    std::set<Addr> leaders;
    leaders.insert(baseAddr);

    for (size_t i = 0; i < count; ++i) {
        const Insn insn = decodeLua54(bytes + i * 4, 4);
        insns.push_back(insn);
        const Addr pc = baseAddr + i * 4;
        const Addr nextPc = pc + 4;
        if (insn.op == Op::Jmp) {
            const Addr target = static_cast<Addr>(
                static_cast<int64_t>(nextPc) + static_cast<int64_t>(insn.sJ) * 4);
            leaders.insert(target);
            if (i + 1 < count) leaders.insert(nextPc);
        } else if (insn.op == Op::Eq || insn.op == Op::Lt || insn.op == Op::Le) {
            if (i + 1 < count) leaders.insert(nextPc);
            if (i + 2 < count) leaders.insert(nextPc + 4);
        } else if (insn.op == Op::Return) {
            if (i + 1 < count) leaders.insert(nextPc);
        }
    }

    std::unordered_map<Addr, int> addrToBlock;
    for (size_t i = 0; i < count; ++i) {
        const Addr pc = baseAddr + i * 4;
        const Insn& insn = insns[i];
        if (fn.blocks.empty() || leaders.count(pc)) {
            BasicBlock bb;
            bb.id = static_cast<int>(fn.blocks.size());
            bb.start = pc;
            bb.end = pc + 4;
            addrToBlock[pc] = bb.id;
            fn.blocks.push_back(std::move(bb));
        }
        BasicBlock& cur = fn.blocks.back();
        cur.end = pc + 4;

        switch (insn.op) {
            case Op::Move:
                cur.stmts.push_back(
                    Stmt::makeAssign(regId(insn.a), Expr::makeReg(regId(insn.b))));
                break;
            case Op::LoadI:
                cur.stmts.push_back(
                    Stmt::makeAssign(regId(insn.a), Expr::makeImm(insn.sBx)));
                break;
            case Op::LoadK:
                cur.stmts.push_back(
                    Stmt::makeAssign(regId(insn.a), Expr::makeImm(insn.bx)));
                break;
            case Op::Add:
            case Op::Sub:
            case Op::Mul:
            case Op::Mod:
            case Op::Div:
            case Op::Band:
            case Op::Bor:
            case Op::Bxor:
            case Op::Shl:
            case Op::Shr: {
                BinOp bop = BinOp::Add;
                switch (insn.op) {
                    case Op::Add:  bop = BinOp::Add; break;
                    case Op::Sub:  bop = BinOp::Sub; break;
                    case Op::Mul:  bop = BinOp::Mul; break;
                    case Op::Mod:  bop = BinOp::Rem; break;
                    case Op::Div:  bop = BinOp::Div; break;
                    case Op::Band: bop = BinOp::And; break;
                    case Op::Bor:  bop = BinOp::Or;  break;
                    case Op::Bxor: bop = BinOp::Xor; break;
                    case Op::Shl:  bop = BinOp::Shl; break;
                    case Op::Shr:  bop = BinOp::Shr; break;
                    default: break;
                }
                cur.stmts.push_back(Stmt::makeAssign(
                    regId(insn.a),
                    Expr::makeBin(bop, Expr::makeReg(regId(insn.b)),
                                  Expr::makeReg(regId(insn.c)))));
                break;
            }
            case Op::Unm:
                cur.stmts.push_back(Stmt::makeAssign(
                    regId(insn.a),
                    Expr::makeUn(UnOp::Neg, Expr::makeReg(regId(insn.b)))));
                break;
            case Op::Bnot:
                cur.stmts.push_back(Stmt::makeAssign(
                    regId(insn.a),
                    Expr::makeUn(UnOp::BitNot, Expr::makeReg(regId(insn.b)))));
                break;
            case Op::Not:
                cur.stmts.push_back(Stmt::makeAssign(
                    regId(insn.a),
                    Expr::makeUn(UnOp::LogNot, Expr::makeReg(regId(insn.b)))));
                break;
            case Op::Jmp:
                cur.term.kind = TermKind::Jump;
                cur.term.target = static_cast<Addr>(
                    static_cast<int64_t>(pc + 4) + static_cast<int64_t>(insn.sJ) * 4);
                break;
            case Op::Eq:
            case Op::Lt:
            case Op::Le: {
                BinOp cmp = BinOp::Eq;
                if (insn.op == Op::Lt) cmp = BinOp::Lt;
                else if (insn.op == Op::Le) cmp = BinOp::Le;
                ExprPtr cond = Expr::makeBin(
                    cmp, Expr::makeReg(regId(insn.a)), Expr::makeReg(regId(insn.b)));
                if (insn.k == 0) cond = Expr::makeUn(UnOp::LogNot, std::move(cond));
                cur.term.kind = TermKind::CondJump;
                cur.term.cond = std::move(cond);
                cur.term.target = pc + 8;       // skip next instruction when taken
                cur.term.fallthrough = pc + 4;  // execute next instruction when not taken
                break;
            }
            case Op::Call: {
                std::vector<ExprPtr> callArgs;
                if (insn.b > 1) {
                    const uint32_t argc = static_cast<uint32_t>(insn.b - 1);
                    callArgs.reserve(argc);
                    for (uint32_t k = 0; k < argc; ++k)
                        callArgs.push_back(Expr::makeReg(regId(insn.a + 1u + k)));
                }
                cur.stmts.push_back(
                    Stmt::makeCall(Expr::makeReg(regId(insn.a)), std::move(callArgs)));
                break;
            }
            case Op::Return:
                cur.term.kind = TermKind::Return;
                if (insn.b != 1) {
                    cur.term.retVal = Expr::makeReg(regId(insn.a));
                }
                break;
            default:
                cur.stmts.push_back(Stmt::makeSyscall(0xFFFFu));
                break;
        }
    }

    for (size_t i = 0; i < fn.blocks.size(); ++i) {
        BasicBlock& bb = fn.blocks[i];
        if (bb.term.kind == TermKind::Jump) {
            auto it = addrToBlock.find(bb.term.target);
            if (it != addrToBlock.end()) bb.succ.push_back(it->second);
        } else if (bb.term.kind == TermKind::CondJump) {
            auto itT = addrToBlock.find(bb.term.target);
            if (itT != addrToBlock.end()) bb.succ.push_back(itT->second);
            auto itF = addrToBlock.find(bb.term.fallthrough);
            if (itF != addrToBlock.end()) bb.succ.push_back(itF->second);
        } else if (bb.term.kind == TermKind::Fall && i + 1 < fn.blocks.size()) {
            bb.succ.push_back(fn.blocks[i + 1].id);
        }
    }
    return fn;
}

}  // namespace luavm
}  // namespace dc
