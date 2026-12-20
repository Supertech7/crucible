#pragma once

// Standalone header-only CPython 3.11-3.13 wordcode (.pyc) decode, format,
// and IR lift slice.
//
// Each instruction is a fixed 2-byte wordcode pair: (opcode, oparg).
// Register-id scheme:
//   FAST locals -> 1 + slot (non-zero IR ids)
//   globals/names -> 0x200 + slot
//   stack tmps -> 0x1000 + slot

#include "dc/ir.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace pyc {

inline constexpr uint32_t kFastRegBase   = 1;
inline constexpr uint32_t kGlobalRegBase = 0x200;
inline constexpr uint32_t kStackTempBase = 0x1000;

inline constexpr uint32_t fastRegId(uint8_t idx) {
    return kFastRegBase + static_cast<uint32_t>(idx);
}

enum class Op : uint8_t {
    Invalid,
    Cache,
    PopTop,
    Copy,
    Swap,
    Resume,
    ReturnValue,
    ReturnConst,
    LoadConst,
    LoadFast,
    StoreFast,
    LoadGlobal,
    LoadName,
    StoreName,
    BinaryOp,
    CompareOp,
    JumpForward,
    PopJumpIfFalse,
    PopJumpIfTrue,
    Call,
    PushNull,
};

struct Insn {
    uint8_t opcode = 0;
    uint8_t oparg = 0;
    Op op = Op::Invalid;
    size_t length = 2;
    bool valid = false;
};

inline const char* binaryOpSymbol(uint8_t arg) {
    switch (arg) {
        case 0:  return "+";
        case 1:  return "&";
        case 2:  return "//";
        case 3:  return "<<";
        case 4:  return "@";
        case 5:  return "*";
        case 6:  return "%";
        case 7:  return "|";
        case 8:  return "**";
        case 9:  return ">>";
        case 10: return "-";
        case 11: return "/";
        case 12: return "^";
        default: return "?";
    }
}

inline const char* compareOpSymbol(uint8_t arg) {
    switch (arg) {
        case 0:  return "<";
        case 1:  return "<=";
        case 2:  return "==";
        case 3:  return "!=";
        case 4:  return ">";
        case 5:  return ">=";
        default: return "?";
    }
}

// CPython 3.11-3.12 canonical opcode numbers for core slice.
inline Insn decodePyc(const uint8_t* bytes, size_t len) {
    Insn insn;
    if (!bytes || len < 2) return insn;

    insn.opcode = bytes[0];
    insn.oparg = bytes[1];
    insn.length = 2;

    switch (insn.opcode) {
        case 0:   insn.op = Op::Cache; break;
        case 1:   insn.op = Op::PopTop; break;
        case 2:   insn.op = Op::PushNull; break;
        case 83:  insn.op = Op::ReturnValue; break;
        case 90:  insn.op = Op::StoreName; break;
        case 99:  insn.op = Op::Swap; break;
        case 100: insn.op = Op::LoadConst; break;
        case 101: insn.op = Op::LoadName; break;
        case 107: insn.op = Op::CompareOp; break;
        case 110: insn.op = Op::JumpForward; break;
        case 114: insn.op = Op::PopJumpIfFalse; break;
        case 115: insn.op = Op::PopJumpIfTrue; break;
        case 116: insn.op = Op::LoadGlobal; break;
        case 120: insn.op = Op::Copy; break;
        case 121: insn.op = Op::ReturnConst; break;
        case 122: insn.op = Op::BinaryOp; break;
        case 124: insn.op = Op::LoadFast; break;
        case 125: insn.op = Op::StoreFast; break;
        case 151: insn.op = Op::Resume; break;
        case 171: insn.op = Op::Call; break;
        default:  return insn;
    }

    insn.valid = true;
    return insn;
}

inline std::string formatInsn(const Insn& insn) {
    if (!insn.valid) return "INVALID";
    switch (insn.op) {
        case Op::Cache:          return "CACHE";
        case Op::PopTop:         return "POP_TOP";
        case Op::PushNull:       return "PUSH_NULL";
        case Op::Copy:           return "COPY " + std::to_string(insn.oparg);
        case Op::Swap:           return "SWAP " + std::to_string(insn.oparg);
        case Op::Resume:         return "RESUME " + std::to_string(insn.oparg);
        case Op::ReturnValue:    return "RETURN_VALUE";
        case Op::ReturnConst:    return "RETURN_CONST " + std::to_string(insn.oparg);
        case Op::LoadConst:      return "LOAD_CONST " + std::to_string(insn.oparg);
        case Op::LoadFast:       return "LOAD_FAST " + std::to_string(insn.oparg);
        case Op::StoreFast:      return "STORE_FAST " + std::to_string(insn.oparg);
        case Op::LoadGlobal:     return "LOAD_GLOBAL " + std::to_string(insn.oparg);
        case Op::LoadName:       return "LOAD_NAME " + std::to_string(insn.oparg);
        case Op::StoreName:      return "STORE_NAME " + std::to_string(insn.oparg);
        case Op::BinaryOp:
            return std::string("BINARY_OP ") + std::to_string(insn.oparg) +
                   " (" + binaryOpSymbol(insn.oparg) + ")";
        case Op::CompareOp:
            return std::string("COMPARE_OP ") + std::to_string(insn.oparg) +
                   " (" + compareOpSymbol(insn.oparg) + ")";
        case Op::JumpForward:
            return "JUMP_FORWARD " + std::to_string(insn.oparg);
        case Op::PopJumpIfFalse:
            return "POP_JUMP_IF_FALSE " + std::to_string(insn.oparg);
        case Op::PopJumpIfTrue:
            return "POP_JUMP_IF_TRUE " + std::to_string(insn.oparg);
        case Op::Call:
            return "CALL " + std::to_string(insn.oparg);
        default:
            return "INVALID";
    }
}

namespace detail {

inline BinOp mapBinaryOp(uint8_t arg) {
    switch (arg) {
        case 0:  return BinOp::Add;
        case 1:  return BinOp::And;
        case 3:  return BinOp::Shl;
        case 5:  return BinOp::Mul;
        case 6:  return BinOp::Rem;
        case 7:  return BinOp::Or;
        case 9:  return BinOp::Sar;
        case 10: return BinOp::Sub;
        case 11: return BinOp::Div;
        case 12: return BinOp::Xor;
        default: return BinOp::Add;
    }
}

inline BinOp mapCompareOp(uint8_t arg) {
    switch (arg) {
        case 0:  return BinOp::Lt;
        case 1:  return BinOp::Le;
        case 2:  return BinOp::Eq;
        case 3:  return BinOp::Ne;
        case 4:  return BinOp::Gt;
        case 5:  return BinOp::Ge;
        default: return BinOp::Eq;
    }
}

}  // namespace detail

inline Function liftPyc(const uint8_t* bytes, size_t len, Addr baseAddr,
                        const std::string& name = "py_fn") {
    Function fn;
    fn.name = name;
    fn.address = baseAddr;
    fn.size = len;
    if (!bytes || len < 2) return fn;

    struct Decoded {
        Addr addr = 0;
        Insn insn;
    };
    std::vector<Decoded> stream;
    for (size_t pos = 0; pos + 2 <= len; pos += 2) {
        Insn d = decodePyc(bytes + pos, len - pos);
        if (!d.valid) break;
        stream.push_back({baseAddr + static_cast<Addr>(pos), d});
    }
    if (stream.empty()) return fn;

    std::set<Addr> leaders;
    leaders.insert(stream.front().addr);
    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        const Addr fall = item.addr + 2;
        if (item.insn.op == Op::JumpForward ||
            item.insn.op == Op::PopJumpIfFalse ||
            item.insn.op == Op::PopJumpIfTrue) {
            leaders.insert(fall + static_cast<Addr>(item.insn.oparg) * 2u);
            if (i + 1 < stream.size()) leaders.insert(fall);
        } else if (item.insn.op == Op::ReturnValue ||
                   item.insn.op == Op::ReturnConst) {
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
        const Addr fall = item.addr + 2;
        cur->end = fall;

        switch (insn.op) {
            case Op::Cache:
            case Op::Resume:
                break;
            case Op::PushNull:
                stack.push_back(Expr::makeImm(0));
                break;
            case Op::PopTop:
                (void)popOrZero();
                break;
            case Op::Copy: {
                const size_t n = insn.oparg;
                if (n > 0 && stack.size() >= n) {
                    stack.push_back(stack[stack.size() - n]);
                } else {
                    stack.push_back(Expr::makeImm(0));
                }
                break;
            }
            case Op::Swap: {
                const size_t n = insn.oparg;
                if (n > 0 && stack.size() >= n) {
                    std::swap(stack.back(), stack[stack.size() - n]);
                }
                break;
            }
            case Op::LoadConst:
                stack.push_back(Expr::makeImm(insn.oparg));
                break;
            case Op::LoadFast:
                stack.push_back(Expr::makeReg(fastRegId(insn.oparg)));
                break;
            case Op::StoreFast: {
                ExprPtr v = popOrZero();
                cur->stmts.push_back(
                    Stmt::makeAssign(fastRegId(insn.oparg), std::move(v)));
                break;
            }
            case Op::LoadGlobal:
            case Op::LoadName:
                stack.push_back(Expr::makeReg(kGlobalRegBase + insn.oparg));
                break;
            case Op::StoreName: {
                ExprPtr v = popOrZero();
                cur->stmts.push_back(
                    Stmt::makeAssign(kGlobalRegBase + insn.oparg, std::move(v)));
                break;
            }
            case Op::BinaryOp: {
                ExprPtr rhs = popOrZero();
                ExprPtr lhs = popOrZero();
                stack.push_back(Expr::makeBin(detail::mapBinaryOp(insn.oparg),
                                              std::move(lhs), std::move(rhs)));
                break;
            }
            case Op::CompareOp: {
                ExprPtr rhs = popOrZero();
                ExprPtr lhs = popOrZero();
                stack.push_back(Expr::makeBin(detail::mapCompareOp(insn.oparg),
                                              std::move(lhs), std::move(rhs)));
                break;
            }
            case Op::JumpForward:
                cur->term.kind = TermKind::Jump;
                cur->term.target = fall + static_cast<Addr>(insn.oparg) * 2u;
                break;
            case Op::PopJumpIfFalse: {
                ExprPtr c = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = Expr::makeBin(BinOp::Eq, std::move(c),
                                               Expr::makeImm(0));
                cur->term.target = fall + static_cast<Addr>(insn.oparg) * 2u;
                cur->term.fallthrough = fall;
                break;
            }
            case Op::PopJumpIfTrue: {
                ExprPtr c = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = Expr::makeBin(BinOp::Ne, std::move(c),
                                               Expr::makeImm(0));
                cur->term.target = fall + static_cast<Addr>(insn.oparg) * 2u;
                cur->term.fallthrough = fall;
                break;
            }
            case Op::Call: {
                std::vector<ExprPtr> args;
                args.reserve(insn.oparg);
                for (uint8_t k = 0; k < insn.oparg; ++k) {
                    args.push_back(popOrZero());
                }
                ExprPtr callee = popOrZero();
                cur->stmts.push_back(
                    Stmt::makeCall(std::move(callee), std::move(args)));
                stack.push_back(Expr::makeReg(kStackTempBase + nextTemp++));
                break;
            }
            case Op::ReturnValue:
                cur->term.kind = TermKind::Return;
                cur->term.retVal = popOrZero();
                break;
            case Op::ReturnConst:
                cur->term.kind = TermKind::Return;
                cur->term.retVal = Expr::makeImm(insn.oparg);
                break;
            case Op::Invalid:
                break;
        }
    }

    return fn;
}

}  // namespace pyc
}  // namespace dc
