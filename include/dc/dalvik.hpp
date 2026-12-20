#pragma once

// Standalone header-only Dalvik (DEX bytecode) decode, format, and IR lift
// vertical slice. All functions are `inline` so multiple translation units
// can include this header without linker conflicts.

#include "dc/ir.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace dalvik {

enum class Op : uint8_t {
    Invalid,
    Nop,
    Move,
    MoveFrom16,
    ReturnVoid,
    Return,
    Const4,
    Const16,
    Const,
    Goto,
    Goto16,
    IfEq,
    IfNe,
    IfLt,
    IfGe,
    IfGt,
    IfLe,
    Aget,
    Aput,
    InvokeVirtual,
    InvokeStatic,
    AddInt,
    SubInt,
    MulInt,
    DivInt,
    AndInt,
    OrInt,
    XorInt,
    ShlInt,
    ShrInt,
};

struct Insn {
    Op op = Op::Invalid;
    uint8_t opcode = 0;
    uint8_t length = 0;     // length in bytes (always a multiple of 2)
    uint16_t dst = 0;       // vA / vAA
    uint16_t src1 = 0;      // vB / vBB
    uint16_t src2 = 0;      // vC / vCC
    int32_t imm = 0;        // signed immediate or branch offset (in 16-bit code units)
    uint16_t methodIdx = 0; // invoke-* method@BBBB
    uint8_t argCount = 0;   // 35c argument count
    uint8_t args[5] = {};   // 35c argument registers (vC..vG)
};

// Map Dalvik register vN (0..255) to Crucible's non-zero IR register id.
inline uint32_t regId(uint32_t v) { return v + 1u; }

inline uint16_t readU16Le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

inline int32_t readI32Le(const uint8_t* p) {
    const uint32_t u = static_cast<uint32_t>(p[0]) |
                       (static_cast<uint32_t>(p[1]) << 8) |
                       (static_cast<uint32_t>(p[2]) << 16) |
                       (static_cast<uint32_t>(p[3]) << 24);
    return static_cast<int32_t>(u);
}

inline int32_t signExt4(uint8_t n) {
    return (n & 0x8u) ? static_cast<int32_t>(n | 0xFFFFFFF0u)
                      : static_cast<int32_t>(n & 0xFu);
}

inline const char* opName(Op op) {
    switch (op) {
        case Op::Nop:           return "nop";
        case Op::Move:          return "move";
        case Op::MoveFrom16:    return "move/from16";
        case Op::ReturnVoid:    return "return-void";
        case Op::Return:        return "return";
        case Op::Const4:        return "const/4";
        case Op::Const16:       return "const/16";
        case Op::Const:         return "const";
        case Op::Goto:          return "goto";
        case Op::Goto16:        return "goto/16";
        case Op::IfEq:          return "if-eq";
        case Op::IfNe:          return "if-ne";
        case Op::IfLt:          return "if-lt";
        case Op::IfGe:          return "if-ge";
        case Op::IfGt:          return "if-gt";
        case Op::IfLe:          return "if-le";
        case Op::Aget:          return "aget";
        case Op::Aput:          return "aput";
        case Op::InvokeVirtual: return "invoke-virtual";
        case Op::InvokeStatic:  return "invoke-static";
        case Op::AddInt:        return "add-int";
        case Op::SubInt:        return "sub-int";
        case Op::MulInt:        return "mul-int";
        case Op::DivInt:        return "div-int";
        case Op::AndInt:        return "and-int";
        case Op::OrInt:         return "or-int";
        case Op::XorInt:        return "xor-int";
        case Op::ShlInt:        return "shl-int";
        case Op::ShrInt:        return "shr-int";
        default:                return "invalid";
    }
}

inline Insn decodeDalvik(const uint8_t* bytes, size_t len) {
    Insn out;
    if (!bytes || len < 2) return out;
    const uint16_t u0 = readU16Le(bytes);
    const uint8_t opcode = static_cast<uint8_t>(u0 & 0xFFu);
    const uint8_t hiByte = static_cast<uint8_t>(u0 >> 8);
    out.opcode = opcode;

    auto decode23x = [&](Op op) {
        if (len < 4) return;
        const uint16_t u1 = readU16Le(bytes + 2);
        out.op = op;
        out.length = 4;
        out.dst = hiByte;
        out.src1 = static_cast<uint8_t>(u1 & 0xFFu);
        out.src2 = static_cast<uint8_t>(u1 >> 8);
    };
    auto decode22t = [&](Op op) {
        if (len < 4) return;
        out.op = op;
        out.length = 4;
        out.src1 = static_cast<uint8_t>(hiByte & 0x0Fu);
        out.src2 = static_cast<uint8_t>(hiByte >> 4);
        out.imm = static_cast<int16_t>(readU16Le(bytes + 2));
    };
    auto decode35c = [&](Op op) {
        if (len < 6) return;
        const uint16_t method = readU16Le(bytes + 2);
        const uint16_t regs = readU16Le(bytes + 4);
        out.op = op;
        out.length = 6;
        out.methodIdx = method;
        out.argCount = static_cast<uint8_t>(hiByte >> 4);
        if (out.argCount > 5) out.argCount = 5;
        out.args[0] = static_cast<uint8_t>(regs & 0x0Fu);
        out.args[1] = static_cast<uint8_t>((regs >> 4) & 0x0Fu);
        out.args[2] = static_cast<uint8_t>((regs >> 8) & 0x0Fu);
        out.args[3] = static_cast<uint8_t>((regs >> 12) & 0x0Fu);
        out.args[4] = static_cast<uint8_t>(hiByte & 0x0Fu);
    };

    switch (opcode) {
        case 0x00:
            out.op = Op::Nop;
            out.length = 2;
            break;
        case 0x01:  // move vA, vB (12x)
            out.op = Op::Move;
            out.length = 2;
            out.dst = static_cast<uint8_t>(hiByte & 0x0Fu);
            out.src1 = static_cast<uint8_t>(hiByte >> 4);
            break;
        case 0x02:  // move/from16 vAA, vBBBB (22x)
            if (len < 4) break;
            out.op = Op::MoveFrom16;
            out.length = 4;
            out.dst = hiByte;
            out.src1 = readU16Le(bytes + 2);
            break;
        case 0x0E:  // return-void (10x)
            out.op = Op::ReturnVoid;
            out.length = 2;
            break;
        case 0x0F:  // return vAA (11x)
            out.op = Op::Return;
            out.length = 2;
            out.src1 = hiByte;
            break;
        case 0x12:  // const/4 vA, #+B (11n)
            out.op = Op::Const4;
            out.length = 2;
            out.dst = static_cast<uint8_t>(hiByte & 0x0Fu);
            out.imm = signExt4(static_cast<uint8_t>(hiByte >> 4));
            break;
        case 0x13:  // const/16 vAA, #+BBBB (21s)
            if (len < 4) break;
            out.op = Op::Const16;
            out.length = 4;
            out.dst = hiByte;
            out.imm = static_cast<int16_t>(readU16Le(bytes + 2));
            break;
        case 0x14:  // const vAA, #+BBBBBBBB (31i)
            if (len < 6) break;
            out.op = Op::Const;
            out.length = 6;
            out.dst = hiByte;
            out.imm = readI32Le(bytes + 2);
            break;
        case 0x28:  // goto +AA (10t)
            out.op = Op::Goto;
            out.length = 2;
            out.imm = static_cast<int8_t>(hiByte);
            break;
        case 0x29:  // goto/16 +AAAA (20t)
            if (len < 4) break;
            out.op = Op::Goto16;
            out.length = 4;
            out.imm = static_cast<int16_t>(readU16Le(bytes + 2));
            break;
        case 0x32: decode22t(Op::IfEq); break;
        case 0x33: decode22t(Op::IfNe); break;
        case 0x34: decode22t(Op::IfLt); break;
        case 0x35: decode22t(Op::IfGe); break;
        case 0x36: decode22t(Op::IfGt); break;
        case 0x37: decode22t(Op::IfLe); break;
        case 0x44: decode23x(Op::Aget); break;
        case 0x4B: decode23x(Op::Aput); break;
        case 0x6E: decode35c(Op::InvokeVirtual); break;
        case 0x71: decode35c(Op::InvokeStatic); break;
        case 0x90: decode23x(Op::AddInt); break;
        case 0x91: decode23x(Op::SubInt); break;
        case 0x92: decode23x(Op::MulInt); break;
        case 0x93: decode23x(Op::DivInt); break;
        case 0x95: decode23x(Op::AndInt); break;
        case 0x96: decode23x(Op::OrInt); break;
        case 0x97: decode23x(Op::XorInt); break;
        case 0x98: decode23x(Op::ShlInt); break;
        case 0x99: decode23x(Op::ShrInt); break;
        default:
            out.op = Op::Invalid;
            out.length = 2;
            break;
    }
    return out;
}

inline std::string formatInsn(const Insn& insn) {
    char buf[128];
    switch (insn.op) {
        case Op::Nop:
        case Op::ReturnVoid:
            return opName(insn.op);
        case Op::Return:
            std::snprintf(buf, sizeof(buf), "return v%u", insn.src1);
            return buf;
        case Op::Move:
        case Op::MoveFrom16:
            std::snprintf(buf, sizeof(buf), "%s v%u, v%u",
                          opName(insn.op), insn.dst, insn.src1);
            return buf;
        case Op::Const4:
        case Op::Const16:
        case Op::Const:
            std::snprintf(buf, sizeof(buf), "%s v%u, #%d",
                          opName(insn.op), insn.dst, insn.imm);
            return buf;
        case Op::Goto:
        case Op::Goto16:
            std::snprintf(buf, sizeof(buf), "%s %+d", opName(insn.op), insn.imm);
            return buf;
        case Op::IfEq:
        case Op::IfNe:
        case Op::IfLt:
        case Op::IfGe:
        case Op::IfGt:
        case Op::IfLe:
            std::snprintf(buf, sizeof(buf), "%s v%u, v%u, %+d",
                          opName(insn.op), insn.src1, insn.src2, insn.imm);
            return buf;
        case Op::Aget:
        case Op::Aput:
        case Op::AddInt:
        case Op::SubInt:
        case Op::MulInt:
        case Op::DivInt:
        case Op::AndInt:
        case Op::OrInt:
        case Op::XorInt:
        case Op::ShlInt:
        case Op::ShrInt:
            std::snprintf(buf, sizeof(buf), "%s v%u, v%u, v%u",
                          opName(insn.op), insn.dst, insn.src1, insn.src2);
            return buf;
        case Op::InvokeVirtual:
        case Op::InvokeStatic: {
            std::string s = opName(insn.op);
            s += " {";
            for (uint8_t i = 0; i < insn.argCount; ++i) {
                if (i) s += ", ";
                s += "v" + std::to_string(insn.args[i]);
            }
            std::snprintf(buf, sizeof(buf), "}, method@%u", insn.methodIdx);
            s += buf;
            return s;
        }
        default:
            std::snprintf(buf, sizeof(buf), "invalid 0x%02x", insn.opcode);
            return buf;
    }
}

inline Function liftDalvik(const uint8_t* bytes, size_t len, Addr baseAddr,
                           const std::string& name = "dalvik_method") {
    Function fn;
    fn.name = name;
    fn.address = baseAddr;
    if (!bytes || len < 2) return fn;

    struct DecodedAt {
        Addr addr = 0;
        Insn insn;
    };
    std::vector<DecodedAt> stream;
    std::set<Addr> leaders;
    leaders.insert(baseAddr);

    size_t off = 0;
    while (off + 2 <= len) {
        const Addr pc = baseAddr + off;
        const Insn insn = decodeDalvik(bytes + off, len - off);
        if (insn.length == 0) break;
        stream.push_back({pc, insn});
        const Addr nextPc = pc + insn.length;
        switch (insn.op) {
            case Op::Goto:
            case Op::Goto16: {
                const Addr target = static_cast<Addr>(
                    static_cast<int64_t>(pc) + static_cast<int64_t>(insn.imm) * 2);
                leaders.insert(target);
                if (off + insn.length < len) leaders.insert(nextPc);
                break;
            }
            case Op::IfEq:
            case Op::IfNe:
            case Op::IfLt:
            case Op::IfGe:
            case Op::IfGt:
            case Op::IfLe: {
                const Addr target = static_cast<Addr>(
                    static_cast<int64_t>(pc) + static_cast<int64_t>(insn.imm) * 2);
                leaders.insert(target);
                if (off + insn.length < len) leaders.insert(nextPc);
                break;
            }
            case Op::ReturnVoid:
            case Op::Return:
                if (off + insn.length < len) leaders.insert(nextPc);
                break;
            default:
                break;
        }
        off += insn.length;
    }

    if (stream.empty()) return fn;

    std::unordered_map<Addr, int> addrToBlock;
    for (size_t i = 0; i < stream.size(); ++i) {
        const Addr pc = stream[i].addr;
        const Insn& insn = stream[i].insn;
        if (fn.blocks.empty() || leaders.count(pc)) {
            BasicBlock bb;
            bb.id = static_cast<int>(fn.blocks.size());
            bb.start = pc;
            bb.end = pc + insn.length;
            addrToBlock[pc] = bb.id;
            fn.blocks.push_back(std::move(bb));
        }
        BasicBlock& cur = fn.blocks.back();
        cur.end = pc + insn.length;

        switch (insn.op) {
            case Op::Nop:
                break;
            case Op::Move:
            case Op::MoveFrom16:
                cur.stmts.push_back(
                    Stmt::makeAssign(regId(insn.dst), Expr::makeReg(regId(insn.src1))));
                break;
            case Op::Const4:
            case Op::Const16:
            case Op::Const:
                cur.stmts.push_back(
                    Stmt::makeAssign(regId(insn.dst), Expr::makeImm(insn.imm)));
                break;
            case Op::AddInt:
            case Op::SubInt:
            case Op::MulInt:
            case Op::DivInt:
            case Op::AndInt:
            case Op::OrInt:
            case Op::XorInt:
            case Op::ShlInt:
            case Op::ShrInt: {
                BinOp bop = BinOp::Add;
                switch (insn.op) {
                    case Op::AddInt: bop = BinOp::Add; break;
                    case Op::SubInt: bop = BinOp::Sub; break;
                    case Op::MulInt: bop = BinOp::Mul; break;
                    case Op::DivInt: bop = BinOp::Div; break;
                    case Op::AndInt: bop = BinOp::And; break;
                    case Op::OrInt:  bop = BinOp::Or;  break;
                    case Op::XorInt: bop = BinOp::Xor; break;
                    case Op::ShlInt: bop = BinOp::Shl; break;
                    case Op::ShrInt: bop = BinOp::Shr; break;
                    default: break;
                }
                cur.stmts.push_back(Stmt::makeAssign(
                    regId(insn.dst),
                    Expr::makeBin(bop, Expr::makeReg(regId(insn.src1)),
                                  Expr::makeReg(regId(insn.src2)))));
                break;
            }
            case Op::Aget: {
                ExprPtr idx = Expr::makeBin(
                    BinOp::Mul, Expr::makeReg(regId(insn.src2)), Expr::makeImm(4));
                ExprPtr addr = Expr::makeBin(
                    BinOp::Add, Expr::makeReg(regId(insn.src1)), std::move(idx));
                cur.stmts.push_back(Stmt::makeAssign(
                    regId(insn.dst), Expr::makeLoad(std::move(addr), 4, false)));
                break;
            }
            case Op::Aput: {
                ExprPtr idx = Expr::makeBin(
                    BinOp::Mul, Expr::makeReg(regId(insn.src2)), Expr::makeImm(4));
                ExprPtr addr = Expr::makeBin(
                    BinOp::Add, Expr::makeReg(regId(insn.src1)), std::move(idx));
                cur.stmts.push_back(Stmt::makeStore(
                    std::move(addr), Expr::makeReg(regId(insn.dst)), 4));
                break;
            }
            case Op::InvokeVirtual:
            case Op::InvokeStatic: {
                std::vector<ExprPtr> callArgs;
                callArgs.reserve(insn.argCount);
                for (uint8_t k = 0; k < insn.argCount; ++k)
                    callArgs.push_back(Expr::makeReg(regId(insn.args[k])));
                cur.stmts.push_back(
                    Stmt::makeCall(Expr::makeImm(insn.methodIdx), std::move(callArgs)));
                break;
            }
            case Op::Goto:
            case Op::Goto16:
                cur.term.kind = TermKind::Jump;
                cur.term.target = static_cast<Addr>(
                    static_cast<int64_t>(pc) + static_cast<int64_t>(insn.imm) * 2);
                break;
            case Op::IfEq:
            case Op::IfNe:
            case Op::IfLt:
            case Op::IfGe:
            case Op::IfGt:
            case Op::IfLe: {
                BinOp cmp = BinOp::Eq;
                switch (insn.op) {
                    case Op::IfEq: cmp = BinOp::Eq; break;
                    case Op::IfNe: cmp = BinOp::Ne; break;
                    case Op::IfLt: cmp = BinOp::Lt; break;
                    case Op::IfGe: cmp = BinOp::Ge; break;
                    case Op::IfGt: cmp = BinOp::Gt; break;
                    case Op::IfLe: cmp = BinOp::Le; break;
                    default: break;
                }
                cur.term.kind = TermKind::CondJump;
                cur.term.cond = Expr::makeBin(
                    cmp, Expr::makeReg(regId(insn.src1)),
                    Expr::makeReg(regId(insn.src2)));
                cur.term.target = static_cast<Addr>(
                    static_cast<int64_t>(pc) + static_cast<int64_t>(insn.imm) * 2);
                cur.term.fallthrough = pc + insn.length;
                break;
            }
            case Op::ReturnVoid:
                cur.term.kind = TermKind::Return;
                break;
            case Op::Return:
                cur.term.kind = TermKind::Return;
                cur.term.retVal = Expr::makeReg(regId(insn.src1));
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

}  // namespace dalvik
}  // namespace dc
