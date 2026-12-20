#pragma once

// Standalone header-only JVM bytecode decode, format, and IR lift slice.
//
// Register-id scheme:
//   JVM local slots -> 1 + slot (non-zero IR ids)
//   Synthetic stack temporaries -> 0x1000 + slot

#include "dc/ir.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace jvm {

inline constexpr uint32_t kLocalRegBase = 1;
inline constexpr uint32_t kStackTempBase = 0x1000;

inline constexpr uint32_t localRegId(uint32_t slot) {
    return kLocalRegBase + slot;
}

enum class Op : uint8_t {
    Invalid,
    Nop,
    AconstNull,
    Iconst,
    Bipush,
    Sipush,
    Iload,
    Istore,
    Pop,
    Dup,
    Swap,
    Iadd, Isub, Imul, Idiv, Irem, Ineg,
    Iand, Ior, Ixor, Ishl, Ishr, Iushr,
    Ifeq, Ifne, Iflt, Ifge, Ifgt, Ifle,
    IfIcmpeq, IfIcmpne, IfIcmplt, IfIcmpge, IfIcmpgt, IfIcmple,
    Goto,
    InvokeVirtual,
    InvokeStatic,
    Ireturn,
    Return,
};

struct Insn {
    uint8_t opcode = 0;
    Op op = Op::Invalid;
    size_t length = 0;
    bool valid = false;
    uint16_t index = 0;   // local slot or constant-pool index
    int32_t imm = 0;      // iconst/bipush/sipush value or branch offset
};

inline int16_t readBeI16(const uint8_t* p) {
    return static_cast<int16_t>(
        (static_cast<uint16_t>(p[0]) << 8u) |
        static_cast<uint16_t>(p[1]));
}

inline uint16_t readBeU16(const uint8_t* p) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(p[0]) << 8u) |
        static_cast<uint16_t>(p[1]));
}

inline Insn decodeJvm(const uint8_t* bytes, size_t len) {
    Insn insn;
    if (!bytes || len == 0) return insn;

    const uint8_t op = bytes[0];
    insn.opcode = op;
    insn.length = 1;

    switch (op) {
        case 0x00: insn.op = Op::Nop; break;
        case 0x01: insn.op = Op::AconstNull; break;
        case 0x02: case 0x03: case 0x04: case 0x05:
        case 0x06: case 0x07: case 0x08:
            insn.op = Op::Iconst;
            insn.imm = static_cast<int32_t>(op) - 3;  // -1..5
            break;
        case 0x10:  // bipush
            if (len < 2) return insn;
            insn.op = Op::Bipush;
            insn.imm = static_cast<int8_t>(bytes[1]);
            insn.length = 2;
            break;
        case 0x11:  // sipush
            if (len < 3) return insn;
            insn.op = Op::Sipush;
            insn.imm = readBeI16(bytes + 1);
            insn.length = 3;
            break;
        case 0x15:  // iload
            if (len < 2) return insn;
            insn.op = Op::Iload;
            insn.index = bytes[1];
            insn.length = 2;
            break;
        case 0x1a: case 0x1b: case 0x1c: case 0x1d:
            insn.op = Op::Iload;
            insn.index = static_cast<uint16_t>(op - 0x1a);
            break;
        case 0x36:  // istore
            if (len < 2) return insn;
            insn.op = Op::Istore;
            insn.index = bytes[1];
            insn.length = 2;
            break;
        case 0x3b: case 0x3c: case 0x3d: case 0x3e:
            insn.op = Op::Istore;
            insn.index = static_cast<uint16_t>(op - 0x3b);
            break;
        case 0x57: insn.op = Op::Pop; break;
        case 0x59: insn.op = Op::Dup; break;
        case 0x5f: insn.op = Op::Swap; break;
        case 0x60: insn.op = Op::Iadd; break;
        case 0x64: insn.op = Op::Isub; break;
        case 0x68: insn.op = Op::Imul; break;
        case 0x6c: insn.op = Op::Idiv; break;
        case 0x70: insn.op = Op::Irem; break;
        case 0x74: insn.op = Op::Ineg; break;
        case 0x78: insn.op = Op::Ishl; break;
        case 0x7a: insn.op = Op::Ishr; break;
        case 0x7c: insn.op = Op::Iushr; break;
        case 0x7e: insn.op = Op::Iand; break;
        case 0x80: insn.op = Op::Ior; break;
        case 0x82: insn.op = Op::Ixor; break;
        case 0x99: case 0x9a: case 0x9b: case 0x9c: case 0x9d: case 0x9e:
        case 0x9f: case 0xa0: case 0xa1: case 0xa2: case 0xa3: case 0xa4:
        case 0xa7:
            if (len < 3) return insn;
            insn.imm = readBeI16(bytes + 1);
            insn.length = 3;
            switch (op) {
                case 0x99: insn.op = Op::Ifeq; break;
                case 0x9a: insn.op = Op::Ifne; break;
                case 0x9b: insn.op = Op::Iflt; break;
                case 0x9c: insn.op = Op::Ifge; break;
                case 0x9d: insn.op = Op::Ifgt; break;
                case 0x9e: insn.op = Op::Ifle; break;
                case 0x9f: insn.op = Op::IfIcmpeq; break;
                case 0xa0: insn.op = Op::IfIcmpne; break;
                case 0xa1: insn.op = Op::IfIcmplt; break;
                case 0xa2: insn.op = Op::IfIcmpge; break;
                case 0xa3: insn.op = Op::IfIcmpgt; break;
                case 0xa4: insn.op = Op::IfIcmple; break;
                case 0xa7: insn.op = Op::Goto; break;
            }
            break;
        case 0xb6:  // invokevirtual
            if (len < 3) return insn;
            insn.op = Op::InvokeVirtual;
            insn.index = readBeU16(bytes + 1);
            insn.length = 3;
            break;
        case 0xb8:  // invokestatic
            if (len < 3) return insn;
            insn.op = Op::InvokeStatic;
            insn.index = readBeU16(bytes + 1);
            insn.length = 3;
            break;
        case 0xac: insn.op = Op::Ireturn; break;
        case 0xb1: insn.op = Op::Return; break;
        default:
            return insn;
    }

    insn.valid = true;
    return insn;
}

inline std::string formatInsn(const Insn& insn) {
    if (!insn.valid) return "invalid";
    switch (insn.op) {
        case Op::Nop:           return "nop";
        case Op::AconstNull:    return "aconst_null";
        case Op::Iconst:
            return insn.imm == -1 ? "iconst_m1"
                                  : ("iconst_" + std::to_string(insn.imm));
        case Op::Bipush:        return "bipush " + std::to_string(insn.imm);
        case Op::Sipush:        return "sipush " + std::to_string(insn.imm);
        case Op::Iload:         return "iload " + std::to_string(insn.index);
        case Op::Istore:        return "istore " + std::to_string(insn.index);
        case Op::Pop:           return "pop";
        case Op::Dup:           return "dup";
        case Op::Swap:          return "swap";
        case Op::Iadd:          return "iadd";
        case Op::Isub:          return "isub";
        case Op::Imul:          return "imul";
        case Op::Idiv:          return "idiv";
        case Op::Irem:          return "irem";
        case Op::Ineg:          return "ineg";
        case Op::Iand:          return "iand";
        case Op::Ior:           return "ior";
        case Op::Ixor:          return "ixor";
        case Op::Ishl:          return "ishl";
        case Op::Ishr:          return "ishr";
        case Op::Iushr:         return "iushr";
        case Op::Ifeq:          return "ifeq " + std::to_string(insn.imm);
        case Op::Ifne:          return "ifne " + std::to_string(insn.imm);
        case Op::Iflt:          return "iflt " + std::to_string(insn.imm);
        case Op::Ifge:          return "ifge " + std::to_string(insn.imm);
        case Op::Ifgt:          return "ifgt " + std::to_string(insn.imm);
        case Op::Ifle:          return "ifle " + std::to_string(insn.imm);
        case Op::IfIcmpeq:      return "if_icmpeq " + std::to_string(insn.imm);
        case Op::IfIcmpne:      return "if_icmpne " + std::to_string(insn.imm);
        case Op::IfIcmplt:      return "if_icmplt " + std::to_string(insn.imm);
        case Op::IfIcmpge:      return "if_icmpge " + std::to_string(insn.imm);
        case Op::IfIcmpgt:      return "if_icmpgt " + std::to_string(insn.imm);
        case Op::IfIcmple:      return "if_icmple " + std::to_string(insn.imm);
        case Op::Goto:          return "goto " + std::to_string(insn.imm);
        case Op::InvokeVirtual: return "invokevirtual #" + std::to_string(insn.index);
        case Op::InvokeStatic:  return "invokestatic #" + std::to_string(insn.index);
        case Op::Ireturn:       return "ireturn";
        case Op::Return:        return "return";
        default:                return "invalid";
    }
}

namespace detail {

inline bool isBranch(Op op) {
    switch (op) {
        case Op::Ifeq: case Op::Ifne: case Op::Iflt:
        case Op::Ifge: case Op::Ifgt: case Op::Ifle:
        case Op::IfIcmpeq: case Op::IfIcmpne: case Op::IfIcmplt:
        case Op::IfIcmpge: case Op::IfIcmpgt: case Op::IfIcmple:
        case Op::Goto:
            return true;
        default:
            return false;
    }
}

inline BinOp cmpBinOp(Op op) {
    switch (op) {
        case Op::Ifeq: case Op::IfIcmpeq: return BinOp::Eq;
        case Op::Ifne: case Op::IfIcmpne: return BinOp::Ne;
        case Op::Iflt: case Op::IfIcmplt: return BinOp::Lt;
        case Op::Ifge: case Op::IfIcmpge: return BinOp::Ge;
        case Op::Ifgt: case Op::IfIcmpgt: return BinOp::Gt;
        case Op::Ifle: case Op::IfIcmple: return BinOp::Le;
        default: return BinOp::Ne;
    }
}

}  // namespace detail

inline Function liftJvm(const uint8_t* bytes, size_t len, Addr baseAddr,
                        const std::string& name = "jvm_method") {
    Function fn;
    fn.name = name;
    fn.address = baseAddr;
    fn.size = len;
    if (!bytes || len == 0) return fn;

    struct Decoded {
        Addr addr = 0;
        Insn insn;
    };
    std::vector<Decoded> stream;
    size_t pos = 0;
    while (pos < len) {
        Insn d = decodeJvm(bytes + pos, len - pos);
        if (!d.valid || d.length == 0) break;
        stream.push_back({baseAddr + static_cast<Addr>(pos), d});
        pos += d.length;
    }
    if (stream.empty()) return fn;

    std::set<Addr> leaders;
    leaders.insert(stream.front().addr);
    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        if (detail::isBranch(item.insn.op)) {
            const int64_t tgt = static_cast<int64_t>(item.addr) + item.insn.imm;
            if (tgt >= static_cast<int64_t>(baseAddr)) {
                leaders.insert(static_cast<Addr>(tgt));
            }
            if (i + 1 < stream.size()) {
                leaders.insert(stream[i + 1].addr);
            }
        } else if (item.insn.op == Op::Ireturn || item.insn.op == Op::Return) {
            if (i + 1 < stream.size()) {
                leaders.insert(stream[i + 1].addr);
            }
        }
    }

    std::unordered_map<Addr, size_t> blockIdx;
    for (Addr a : leaders) {
        BasicBlock bb;
        bb.id = static_cast<int>(fn.blocks.size());
        bb.start = a;
        bb.end = a;
        blockIdx.emplace(a, fn.blocks.size());
        fn.blocks.push_back(std::move(bb));
    }

    BasicBlock* cur = nullptr;
    std::vector<ExprPtr> stack;
    uint32_t nextTemp = 0;

    auto popOrZero = [&]() -> ExprPtr {
        if (stack.empty()) return Expr::makeImm(0);
        ExprPtr e = std::move(stack.back());
        stack.pop_back();
        return e;
    };
    auto pushBin = [&](BinOp bop) {
        ExprPtr rhs = popOrZero();
        ExprPtr lhs = popOrZero();
        stack.push_back(Expr::makeBin(bop, std::move(lhs), std::move(rhs)));
    };

    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        if (auto it = blockIdx.find(item.addr); it != blockIdx.end()) {
            if (cur && cur->term.kind == TermKind::Fall) {
                cur->term.kind = TermKind::Jump;
                cur->term.target = item.addr;
            }
            cur = &fn.blocks[it->second];
        }
        if (!cur) continue;
        const Insn& insn = item.insn;
        cur->end = item.addr + insn.length;

        switch (insn.op) {
            case Op::Nop:
                break;
            case Op::AconstNull:
                stack.push_back(Expr::makeImm(0));
                break;
            case Op::Iconst:
            case Op::Bipush:
            case Op::Sipush:
                stack.push_back(Expr::makeImm(insn.imm));
                break;
            case Op::Iload:
                stack.push_back(Expr::makeReg(localRegId(insn.index)));
                break;
            case Op::Istore: {
                ExprPtr v = popOrZero();
                cur->stmts.push_back(
                    Stmt::makeAssign(localRegId(insn.index), std::move(v)));
                break;
            }
            case Op::Pop:
                (void)popOrZero();
                break;
            case Op::Dup: {
                ExprPtr v = stack.empty() ? Expr::makeImm(0) : stack.back();
                stack.push_back(std::move(v));
                break;
            }
            case Op::Swap:
                if (stack.size() >= 2) {
                    std::swap(stack[stack.size() - 1], stack[stack.size() - 2]);
                }
                break;
            case Op::Iadd:  pushBin(BinOp::Add); break;
            case Op::Isub:  pushBin(BinOp::Sub); break;
            case Op::Imul:  pushBin(BinOp::Mul); break;
            case Op::Idiv:  pushBin(BinOp::Div); break;
            case Op::Irem:  pushBin(BinOp::Rem); break;
            case Op::Iand:  pushBin(BinOp::And); break;
            case Op::Ior:   pushBin(BinOp::Or); break;
            case Op::Ixor:  pushBin(BinOp::Xor); break;
            case Op::Ishl:  pushBin(BinOp::Shl); break;
            case Op::Ishr:  pushBin(BinOp::Sar); break;
            case Op::Iushr: pushBin(BinOp::Shr); break;
            case Op::Ineg: {
                ExprPtr a = popOrZero();
                stack.push_back(Expr::makeUn(UnOp::Neg, std::move(a)));
                break;
            }
            case Op::Goto: {
                cur->term.kind = TermKind::Jump;
                cur->term.target = static_cast<Addr>(
                    static_cast<int64_t>(item.addr) + insn.imm);
                break;
            }
            case Op::Ifeq: case Op::Ifne: case Op::Iflt:
            case Op::Ifge: case Op::Ifgt: case Op::Ifle: {
                ExprPtr v = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = Expr::makeBin(
                    detail::cmpBinOp(insn.op), std::move(v), Expr::makeImm(0));
                cur->term.target = static_cast<Addr>(
                    static_cast<int64_t>(item.addr) + insn.imm);
                cur->term.fallthrough = item.addr + insn.length;
                break;
            }
            case Op::IfIcmpeq: case Op::IfIcmpne: case Op::IfIcmplt:
            case Op::IfIcmpge: case Op::IfIcmpgt: case Op::IfIcmple: {
                ExprPtr rhs = popOrZero();
                ExprPtr lhs = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = Expr::makeBin(
                    detail::cmpBinOp(insn.op), std::move(lhs), std::move(rhs));
                cur->term.target = static_cast<Addr>(
                    static_cast<int64_t>(item.addr) + insn.imm);
                cur->term.fallthrough = item.addr + insn.length;
                break;
            }
            case Op::InvokeVirtual:
            case Op::InvokeStatic: {
                cur->stmts.push_back(Stmt::makeCall(
                    Expr::makeImm(static_cast<int64_t>(insn.index)), {}));
                const uint32_t tmp = kStackTempBase + nextTemp++;
                stack.push_back(Expr::makeReg(tmp));
                break;
            }
            case Op::Ireturn:
                cur->term.kind = TermKind::Return;
                cur->term.retVal = popOrZero();
                break;
            case Op::Return:
                cur->term.kind = TermKind::Return;
                cur->term.retVal = Expr::makeImm(0);
                break;
            case Op::Invalid:
                break;
        }
    }

    return fn;
}

}  // namespace jvm
}  // namespace dc
