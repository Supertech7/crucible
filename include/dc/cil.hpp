#pragma once

// Standalone header-only .NET CIL (ECMA-335) decode, format, and IR lift slice.
//
// Register-id scheme:
//   arguments  -> 1 + idx (1..256)
//   locals     -> 0x200 + idx
//   stack tmps -> 0x1000 + slot

#include "dc/ir.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace cil {

inline constexpr uint32_t kArgRegBase   = 1;
inline constexpr uint32_t kLocalRegBase = 0x200;
inline constexpr uint32_t kStackTempBase = 0x1000;

inline constexpr uint32_t argRegId(uint32_t idx) { return kArgRegBase + idx; }
inline constexpr uint32_t localRegId(uint32_t idx) { return kLocalRegBase + idx; }

enum class Op : uint8_t {
    Invalid,
    Nop,
    Ldarg,
    Ldloc,
    Stloc,
    LdcI4,
    Add, Sub, Mul, Div, Rem,
    And, Or, Xor, Shl, Shr,
    Neg, Not,
    Ceq, Cgt, Clt,
    Br, Brfalse, Brtrue,
    Call, Callvirt,
    Pop, Dup, Ret,
};

struct Insn {
    uint16_t opcode = 0;   // single-byte or 0xfeXX two-byte opcode
    Op op = Op::Invalid;
    size_t length = 0;
    bool valid = false;
    uint32_t index = 0;    // arg/local index or metadata token
    int32_t imm = 0;       // constant or relative branch offset
};

inline int32_t readLeI32(const uint8_t* p) {
    const uint32_t v = static_cast<uint32_t>(p[0]) |
                       (static_cast<uint32_t>(p[1]) << 8u) |
                       (static_cast<uint32_t>(p[2]) << 16u) |
                       (static_cast<uint32_t>(p[3]) << 24u);
    return static_cast<int32_t>(v);
}

inline uint32_t readLeU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u) |
           (static_cast<uint32_t>(p[3]) << 24u);
}

inline Insn decodeCil(const uint8_t* bytes, size_t len) {
    Insn insn;
    if (!bytes || len == 0) return insn;

    const uint8_t op = bytes[0];
    insn.opcode = op;
    insn.length = 1;

    // Two-byte 0xfe prefix opcodes (ceq, cgt, clt).
    if (op == 0xfe) {
        if (len < 2) return insn;
        const uint8_t op2 = bytes[1];
        insn.opcode = static_cast<uint16_t>(0xfe00u | op2);
        insn.length = 2;
        switch (op2) {
            case 0x01: insn.op = Op::Ceq; break;
            case 0x02: insn.op = Op::Cgt; break;
            case 0x04: insn.op = Op::Clt; break;
            default:   return insn;
        }
        insn.valid = true;
        return insn;
    }

    switch (op) {
        case 0x00: insn.op = Op::Nop; break;
        case 0x02: case 0x03: case 0x04: case 0x05:
            insn.op = Op::Ldarg;
            insn.index = static_cast<uint32_t>(op - 0x02);
            break;
        case 0x06: case 0x07: case 0x08: case 0x09:
            insn.op = Op::Ldloc;
            insn.index = static_cast<uint32_t>(op - 0x06);
            break;
        case 0x0a: case 0x0b: case 0x0c: case 0x0d:
            insn.op = Op::Stloc;
            insn.index = static_cast<uint32_t>(op - 0x0a);
            break;
        case 0x0e:  // ldarg.s
            if (len < 2) return insn;
            insn.op = Op::Ldarg;
            insn.index = bytes[1];
            insn.length = 2;
            break;
        case 0x11:  // ldloc.s
            if (len < 2) return insn;
            insn.op = Op::Ldloc;
            insn.index = bytes[1];
            insn.length = 2;
            break;
        case 0x13:  // stloc.s
            if (len < 2) return insn;
            insn.op = Op::Stloc;
            insn.index = bytes[1];
            insn.length = 2;
            break;
        case 0x15: case 0x16: case 0x17: case 0x18: case 0x19:
        case 0x1a: case 0x1b: case 0x1c: case 0x1d: case 0x1e:
            insn.op = Op::LdcI4;
            insn.imm = static_cast<int32_t>(op) - 0x16;  // -1..8
            break;
        case 0x1f:  // ldc.i4.s
            if (len < 2) return insn;
            insn.op = Op::LdcI4;
            insn.imm = static_cast<int8_t>(bytes[1]);
            insn.length = 2;
            break;
        case 0x20:  // ldc.i4
            if (len < 5) return insn;
            insn.op = Op::LdcI4;
            insn.imm = readLeI32(bytes + 1);
            insn.length = 5;
            break;
        case 0x25: insn.op = Op::Dup; break;
        case 0x26: insn.op = Op::Pop; break;
        case 0x28:  // call
            if (len < 5) return insn;
            insn.op = Op::Call;
            insn.index = readLeU32(bytes + 1);
            insn.length = 5;
            break;
        case 0x2a: insn.op = Op::Ret; break;
        case 0x2b:  // br.s
            if (len < 2) return insn;
            insn.op = Op::Br;
            insn.imm = static_cast<int8_t>(bytes[1]);
            insn.length = 2;
            break;
        case 0x2c:  // brfalse.s
            if (len < 2) return insn;
            insn.op = Op::Brfalse;
            insn.imm = static_cast<int8_t>(bytes[1]);
            insn.length = 2;
            break;
        case 0x2d:  // brtrue.s
            if (len < 2) return insn;
            insn.op = Op::Brtrue;
            insn.imm = static_cast<int8_t>(bytes[1]);
            insn.length = 2;
            break;
        case 0x38:  // br
            if (len < 5) return insn;
            insn.op = Op::Br;
            insn.imm = readLeI32(bytes + 1);
            insn.length = 5;
            break;
        case 0x39:  // brfalse
            if (len < 5) return insn;
            insn.op = Op::Brfalse;
            insn.imm = readLeI32(bytes + 1);
            insn.length = 5;
            break;
        case 0x3a:  // brtrue
            if (len < 5) return insn;
            insn.op = Op::Brtrue;
            insn.imm = readLeI32(bytes + 1);
            insn.length = 5;
            break;
        case 0x58: insn.op = Op::Add; break;
        case 0x59: insn.op = Op::Sub; break;
        case 0x5a: insn.op = Op::Mul; break;
        case 0x5b: insn.op = Op::Div; break;
        case 0x5d: insn.op = Op::Rem; break;
        case 0x5f: insn.op = Op::And; break;
        case 0x60: insn.op = Op::Or; break;
        case 0x61: insn.op = Op::Xor; break;
        case 0x62: insn.op = Op::Shl; break;
        case 0x63: insn.op = Op::Shr; break;
        case 0x65: insn.op = Op::Neg; break;
        case 0x66: insn.op = Op::Not; break;
        case 0x6f:  // callvirt
            if (len < 5) return insn;
            insn.op = Op::Callvirt;
            insn.index = readLeU32(bytes + 1);
            insn.length = 5;
            break;
        default:
            return insn;
    }

    insn.valid = true;
    return insn;
}

inline std::string formatInsn(const Insn& insn) {
    if (!insn.valid) return "invalid";
    switch (insn.op) {
        case Op::Nop:      return "nop";
        case Op::Ldarg:    return "ldarg " + std::to_string(insn.index);
        case Op::Ldloc:    return "ldloc " + std::to_string(insn.index);
        case Op::Stloc:    return "stloc " + std::to_string(insn.index);
        case Op::LdcI4:    return "ldc.i4 " + std::to_string(insn.imm);
        case Op::Add:      return "add";
        case Op::Sub:      return "sub";
        case Op::Mul:      return "mul";
        case Op::Div:      return "div";
        case Op::Rem:      return "rem";
        case Op::And:      return "and";
        case Op::Or:       return "or";
        case Op::Xor:      return "xor";
        case Op::Shl:      return "shl";
        case Op::Shr:      return "shr";
        case Op::Neg:      return "neg";
        case Op::Not:      return "not";
        case Op::Ceq:      return "ceq";
        case Op::Cgt:      return "cgt";
        case Op::Clt:      return "clt";
        case Op::Br:       return "br " + std::to_string(insn.imm);
        case Op::Brfalse:  return "brfalse " + std::to_string(insn.imm);
        case Op::Brtrue:   return "brtrue " + std::to_string(insn.imm);
        case Op::Call:     return "call " + std::to_string(insn.index);
        case Op::Callvirt: return "callvirt " + std::to_string(insn.index);
        case Op::Pop:      return "pop";
        case Op::Dup:      return "dup";
        case Op::Ret:      return "ret";
        default:           return "invalid";
    }
}

inline Function liftCil(const uint8_t* bytes, size_t len, Addr baseAddr,
                        const std::string& name = "cil_method") {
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
        Insn d = decodeCil(bytes + pos, len - pos);
        if (!d.valid || d.length == 0) break;
        stream.push_back({baseAddr + static_cast<Addr>(pos), d});
        pos += d.length;
    }
    if (stream.empty()) return fn;

    std::set<Addr> leaders;
    leaders.insert(stream.front().addr);
    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        const Addr fall = item.addr + item.insn.length;
        if (item.insn.op == Op::Br || item.insn.op == Op::Brfalse ||
            item.insn.op == Op::Brtrue) {
            const int64_t tgt = static_cast<int64_t>(fall) + item.insn.imm;
            if (tgt >= static_cast<int64_t>(baseAddr)) {
                leaders.insert(static_cast<Addr>(tgt));
            }
            if (i + 1 < stream.size()) leaders.insert(fall);
        } else if (item.insn.op == Op::Ret) {
            if (i + 1 < stream.size()) leaders.insert(fall);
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
        const Addr fall = item.addr + insn.length;
        cur->end = fall;

        switch (insn.op) {
            case Op::Nop:
                break;
            case Op::Ldarg:
                stack.push_back(Expr::makeReg(argRegId(insn.index)));
                break;
            case Op::Ldloc:
                stack.push_back(Expr::makeReg(localRegId(insn.index)));
                break;
            case Op::Stloc: {
                ExprPtr v = popOrZero();
                cur->stmts.push_back(
                    Stmt::makeAssign(localRegId(insn.index), std::move(v)));
                break;
            }
            case Op::LdcI4:
                stack.push_back(Expr::makeImm(insn.imm));
                break;
            case Op::Dup:
                stack.push_back(stack.empty() ? Expr::makeImm(0) : stack.back());
                break;
            case Op::Pop:
                (void)popOrZero();
                break;
            case Op::Add: pushBin(BinOp::Add); break;
            case Op::Sub: pushBin(BinOp::Sub); break;
            case Op::Mul: pushBin(BinOp::Mul); break;
            case Op::Div: pushBin(BinOp::Div); break;
            case Op::Rem: pushBin(BinOp::Rem); break;
            case Op::And: pushBin(BinOp::And); break;
            case Op::Or:  pushBin(BinOp::Or); break;
            case Op::Xor: pushBin(BinOp::Xor); break;
            case Op::Shl: pushBin(BinOp::Shl); break;
            case Op::Shr: pushBin(BinOp::Sar); break;
            case Op::Ceq: pushBin(BinOp::Eq); break;
            case Op::Cgt: pushBin(BinOp::Gt); break;
            case Op::Clt: pushBin(BinOp::Lt); break;
            case Op::Neg: {
                ExprPtr a = popOrZero();
                stack.push_back(Expr::makeUn(UnOp::Neg, std::move(a)));
                break;
            }
            case Op::Not: {
                ExprPtr a = popOrZero();
                stack.push_back(Expr::makeUn(UnOp::BitNot, std::move(a)));
                break;
            }
            case Op::Br:
                cur->term.kind = TermKind::Jump;
                cur->term.target = static_cast<Addr>(
                    static_cast<int64_t>(fall) + insn.imm);
                break;
            case Op::Brfalse: {
                ExprPtr c = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = Expr::makeBin(BinOp::Eq, std::move(c),
                                               Expr::makeImm(0));
                cur->term.target = static_cast<Addr>(
                    static_cast<int64_t>(fall) + insn.imm);
                cur->term.fallthrough = fall;
                break;
            }
            case Op::Brtrue: {
                ExprPtr c = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = Expr::makeBin(BinOp::Ne, std::move(c),
                                               Expr::makeImm(0));
                cur->term.target = static_cast<Addr>(
                    static_cast<int64_t>(fall) + insn.imm);
                cur->term.fallthrough = fall;
                break;
            }
            case Op::Call:
            case Op::Callvirt: {
                cur->stmts.push_back(Stmt::makeCall(
                    Expr::makeImm(static_cast<int64_t>(insn.index)), {}));
                stack.push_back(Expr::makeReg(kStackTempBase + nextTemp++));
                break;
            }
            case Op::Ret:
                cur->term.kind = TermKind::Return;
                if (!stack.empty()) cur->term.retVal = popOrZero();
                break;
            case Op::Invalid:
                break;
        }
    }

    return fn;
}

}  // namespace cil
}  // namespace dc
