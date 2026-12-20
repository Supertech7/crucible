#pragma once

// Standalone header-only Ethereum Virtual Machine (EVM) decode, format, and
// IR lift slice.
//
// Stack-based 256-bit VM (modeled on Crucible's 64-bit integer IR for the
// scalar slice; PUSH1..PUSH32 retain the full big-endian immediate bytes in
// `immBytes` and low 64 bits in `imm64`).
//
// Stack/temp convention:
//   Synthetic stack temporaries -> 0x1000 + slot

#include "dc/ir.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace evm {

inline constexpr uint32_t kStackTempBase = 0x1000;

enum class Op : uint8_t {
    Invalid,
    Stop,
    Add, Mul, Sub, Div, Mod, Exp,
    Lt, Gt, Slt, Sgt, Eq, IsZero,
    And, Or, Xor, Not, Byte,
    Shl, Shr, Sar,
    Mload, Mstore, Sload, Sstore,
    Jump, Jumpi, Jumpdest,
    Push,   // PUSH0..PUSH32 (pushWidth = 0..32)
    Dup,    // DUP1..DUP16   (dupSwapIndex = 1..16)
    Swap,   // SWAP1..SWAP16 (dupSwapIndex = 1..16)
    Call, DelegateCall, StaticCall,
    Return, Revert,
};

struct Insn {
    uint8_t opcode = 0;
    Op op = Op::Invalid;
    uint8_t pushWidth = 0;     // 0..32 for Op::Push
    uint8_t dupSwapIndex = 0;  // 1..16 for Op::Dup / Op::Swap
    size_t length = 0;
    bool valid = false;
    uint64_t imm64 = 0;        // low 64 bits of PUSH immediate (big-endian)
    std::vector<uint8_t> immBytes;
};

inline Insn decodeEvm(const uint8_t* bytes, size_t len) {
    Insn insn;
    if (!bytes || len == 0) return insn;

    const uint8_t op = bytes[0];
    insn.opcode = op;
    insn.length = 1;

    if (op >= 0x60 && op <= 0x7f) {
        const uint8_t w = static_cast<uint8_t>(op - 0x5f);
        if (len < 1u + w) return insn;
        insn.op = Op::Push;
        insn.pushWidth = w;
        insn.length = 1u + w;
        insn.immBytes.assign(bytes + 1, bytes + 1 + w);
        uint64_t lo = 0;
        const size_t start = w > 8 ? static_cast<size_t>(w - 8) : 0;
        for (size_t i = start; i < w; ++i) {
            lo = (lo << 8u) | static_cast<uint64_t>(insn.immBytes[i]);
        }
        insn.imm64 = lo;
        insn.valid = true;
        return insn;
    }

    if (op >= 0x80 && op <= 0x8f) {
        insn.op = Op::Dup;
        insn.dupSwapIndex = static_cast<uint8_t>(op - 0x7f);
        insn.valid = true;
        return insn;
    }

    if (op >= 0x90 && op <= 0x9f) {
        insn.op = Op::Swap;
        insn.dupSwapIndex = static_cast<uint8_t>(op - 0x8f);
        insn.valid = true;
        return insn;
    }

    switch (op) {
        case 0x00: insn.op = Op::Stop; break;
        case 0x01: insn.op = Op::Add; break;
        case 0x02: insn.op = Op::Mul; break;
        case 0x03: insn.op = Op::Sub; break;
        case 0x04: insn.op = Op::Div; break;
        case 0x06: insn.op = Op::Mod; break;
        case 0x0a: insn.op = Op::Exp; break;
        case 0x10: insn.op = Op::Lt; break;
        case 0x11: insn.op = Op::Gt; break;
        case 0x12: insn.op = Op::Slt; break;
        case 0x13: insn.op = Op::Sgt; break;
        case 0x14: insn.op = Op::Eq; break;
        case 0x15: insn.op = Op::IsZero; break;
        case 0x16: insn.op = Op::And; break;
        case 0x17: insn.op = Op::Or; break;
        case 0x18: insn.op = Op::Xor; break;
        case 0x19: insn.op = Op::Not; break;
        case 0x1a: insn.op = Op::Byte; break;
        case 0x1b: insn.op = Op::Shl; break;
        case 0x1c: insn.op = Op::Shr; break;
        case 0x1d: insn.op = Op::Sar; break;
        case 0x51: insn.op = Op::Mload; break;
        case 0x52: insn.op = Op::Mstore; break;
        case 0x54: insn.op = Op::Sload; break;
        case 0x55: insn.op = Op::Sstore; break;
        case 0x56: insn.op = Op::Jump; break;
        case 0x57: insn.op = Op::Jumpi; break;
        case 0x5b: insn.op = Op::Jumpdest; break;
        case 0x5f:
            insn.op = Op::Push;
            insn.pushWidth = 0;
            insn.imm64 = 0;
            break;
        case 0xf1: insn.op = Op::Call; break;
        case 0xf4: insn.op = Op::DelegateCall; break;
        case 0xfa: insn.op = Op::StaticCall; break;
        case 0xf3: insn.op = Op::Return; break;
        case 0xfd: insn.op = Op::Revert; break;
        case 0xfe:
            insn.op = Op::Invalid;
            insn.valid = true;
            return insn;
        default:
            return insn;
    }

    insn.valid = true;
    return insn;
}

inline std::string formatInsn(const Insn& insn) {
    if (!insn.valid) return "INVALID";
    if (insn.op == Op::Push) {
        if (insn.pushWidth == 0) return "PUSH0";
        std::string out = "PUSH" + std::to_string(insn.pushWidth) + " 0x";
        if (insn.immBytes.empty()) {
            out += "0";
            return out;
        }
        bool started = false;
        for (uint8_t b : insn.immBytes) {
            if (!started && b == 0) continue;
            char buf[4];
            if (!started) {
                std::snprintf(buf, sizeof(buf), "%x", b);
                started = true;
            } else {
                std::snprintf(buf, sizeof(buf), "%02x", b);
            }
            out += buf;
        }
        if (!started) out += "0";
        return out;
    }
    if (insn.op == Op::Dup) return "DUP" + std::to_string(insn.dupSwapIndex);
    if (insn.op == Op::Swap) return "SWAP" + std::to_string(insn.dupSwapIndex);
    switch (insn.op) {
        case Op::Stop:         return "STOP";
        case Op::Add:          return "ADD";
        case Op::Mul:          return "MUL";
        case Op::Sub:          return "SUB";
        case Op::Div:          return "DIV";
        case Op::Mod:          return "MOD";
        case Op::Exp:          return "EXP";
        case Op::Lt:           return "LT";
        case Op::Gt:           return "GT";
        case Op::Slt:          return "SLT";
        case Op::Sgt:          return "SGT";
        case Op::Eq:           return "EQ";
        case Op::IsZero:       return "ISZERO";
        case Op::And:          return "AND";
        case Op::Or:           return "OR";
        case Op::Xor:          return "XOR";
        case Op::Not:          return "NOT";
        case Op::Byte:         return "BYTE";
        case Op::Shl:          return "SHL";
        case Op::Shr:          return "SHR";
        case Op::Sar:          return "SAR";
        case Op::Mload:        return "MLOAD";
        case Op::Mstore:       return "MSTORE";
        case Op::Sload:        return "SLOAD";
        case Op::Sstore:       return "SSTORE";
        case Op::Jump:         return "JUMP";
        case Op::Jumpi:        return "JUMPI";
        case Op::Jumpdest:     return "JUMPDEST";
        case Op::Call:         return "CALL";
        case Op::DelegateCall: return "DELEGATECALL";
        case Op::StaticCall:   return "STATICCALL";
        case Op::Return:       return "RETURN";
        case Op::Revert:       return "REVERT";
        case Op::Invalid:      return "INVALID";
        default:               return "INVALID";
    }
}

inline Function liftEvm(const uint8_t* bytes, size_t len, Addr baseAddr,
                        const std::string& name = "evm_fn") {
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
        Insn d = decodeEvm(bytes + pos, len - pos);
        if (!d.valid || d.length == 0) break;
        stream.push_back({baseAddr + static_cast<Addr>(pos), std::move(d)});
        pos += stream.back().insn.length;
    }
    if (stream.empty()) return fn;

    // Partition basic blocks at JUMPDEST and after terminators.
    std::set<Addr> leaders;
    leaders.insert(stream.front().addr);
    for (size_t i = 0; i < stream.size(); ++i) {
        const auto& item = stream[i];
        if (item.insn.op == Op::Jumpdest) {
            leaders.insert(item.addr);
        } else if (item.insn.op == Op::Jump || item.insn.op == Op::Jumpi ||
                   item.insn.op == Op::Return || item.insn.op == Op::Revert ||
                   item.insn.op == Op::Stop) {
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
        ExprPtr a = popOrZero();
        ExprPtr b = popOrZero();
        stack.push_back(Expr::makeBin(bop, std::move(a), std::move(b)));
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
            case Op::Jumpdest:
                break;
            case Op::Push:
                stack.push_back(Expr::makeImm(static_cast<int64_t>(insn.imm64)));
                break;
            case Op::Dup: {
                const size_t n = insn.dupSwapIndex;
                if (n > 0 && stack.size() >= n) {
                    stack.push_back(stack[stack.size() - n]);
                } else {
                    stack.push_back(Expr::makeImm(0));
                }
                break;
            }
            case Op::Swap: {
                const size_t n = insn.dupSwapIndex;
                if (n > 0 && stack.size() > n) {
                    std::swap(stack.back(), stack[stack.size() - 1 - n]);
                }
                break;
            }
            case Op::Add:    pushBin(BinOp::Add); break;
            case Op::Sub:    pushBin(BinOp::Sub); break;
            case Op::Mul:    pushBin(BinOp::Mul); break;
            case Op::Div:    pushBin(BinOp::DivU); break;
            case Op::Mod:    pushBin(BinOp::RemU); break;
            case Op::Exp:    pushBin(BinOp::Mul); break;
            case Op::Lt:     pushBin(BinOp::LtU); break;
            case Op::Gt:     pushBin(BinOp::GtU); break;
            case Op::Slt:    pushBin(BinOp::Lt); break;
            case Op::Sgt:    pushBin(BinOp::Gt); break;
            case Op::Eq:     pushBin(BinOp::Eq); break;
            case Op::And:    pushBin(BinOp::And); break;
            case Op::Or:     pushBin(BinOp::Or); break;
            case Op::Xor:    pushBin(BinOp::Xor); break;
            case Op::Shl: {
                ExprPtr shift = popOrZero();
                ExprPtr val = popOrZero();
                stack.push_back(Expr::makeBin(BinOp::Shl, std::move(val),
                                              std::move(shift)));
                break;
            }
            case Op::Shr: {
                ExprPtr shift = popOrZero();
                ExprPtr val = popOrZero();
                stack.push_back(Expr::makeBin(BinOp::Shr, std::move(val),
                                              std::move(shift)));
                break;
            }
            case Op::Sar: {
                ExprPtr shift = popOrZero();
                ExprPtr val = popOrZero();
                stack.push_back(Expr::makeBin(BinOp::Sar, std::move(val),
                                              std::move(shift)));
                break;
            }
            case Op::IsZero: {
                ExprPtr a = popOrZero();
                stack.push_back(Expr::makeBin(BinOp::Eq, std::move(a),
                                              Expr::makeImm(0)));
                break;
            }
            case Op::Not: {
                ExprPtr a = popOrZero();
                stack.push_back(Expr::makeUn(UnOp::BitNot, std::move(a)));
                break;
            }
            case Op::Byte: {
                ExprPtr idx = popOrZero();
                ExprPtr val = popOrZero();
                stack.push_back(Expr::makeBin(BinOp::And, std::move(val),
                                              Expr::makeImm(0xff)));
                (void)idx;
                break;
            }
            case Op::Mload:
            case Op::Sload: {
                ExprPtr addr = popOrZero();
                stack.push_back(Expr::makeLoad(std::move(addr), 8, false));
                break;
            }
            case Op::Mstore:
            case Op::Sstore: {
                ExprPtr addr = popOrZero();
                ExprPtr val = popOrZero();
                cur->stmts.push_back(
                    Stmt::makeStore(std::move(addr), std::move(val), 8));
                break;
            }
            case Op::Call:
            case Op::DelegateCall:
            case Op::StaticCall: {
                const size_t popCount = (insn.op == Op::Call) ? 7u : 6u;
                std::vector<ExprPtr> args;
                args.reserve(popCount);
                for (size_t k = 0; k < popCount; ++k) {
                    args.push_back(popOrZero());
                }
                ExprPtr target = args.size() > 1 ? args[1] : Expr::makeImm(0);
                cur->stmts.push_back(
                    Stmt::makeCall(std::move(target), std::move(args)));
                const uint32_t tmp = kStackTempBase + nextTemp++;
                stack.push_back(Expr::makeReg(tmp));
                break;
            }
            case Op::Jump: {
                ExprPtr dest = popOrZero();
                if (dest->kind == Expr::Kind::Imm) {
                    cur->term.kind = TermKind::Jump;
                    cur->term.target = baseAddr + static_cast<Addr>(dest->imm);
                } else {
                    cur->term.kind = TermKind::IndirectJump;
                    cur->term.targetExpr = std::move(dest);
                }
                break;
            }
            case Op::Jumpi: {
                ExprPtr dest = popOrZero();
                ExprPtr cond = popOrZero();
                cur->term.kind = TermKind::CondJump;
                cur->term.cond = std::move(cond);
                cur->term.target = (dest->kind == Expr::Kind::Imm)
                                       ? (baseAddr + static_cast<Addr>(dest->imm))
                                       : 0;
                cur->term.fallthrough = item.addr + insn.length;
                break;
            }
            case Op::Stop:
                cur->term.kind = TermKind::Return;
                cur->term.retVal = Expr::makeImm(0);
                break;
            case Op::Return: {
                (void)popOrZero();  // offset
                (void)popOrZero();  // size
                cur->term.kind = TermKind::Return;
                cur->term.retVal = Expr::makeImm(0);
                break;
            }
            case Op::Revert: {
                (void)popOrZero();  // offset
                (void)popOrZero();  // size
                cur->stmts.push_back(Stmt::makeSyscall(0xfd));
                cur->term.kind = TermKind::Return;
                cur->term.retVal = Expr::makeImm(-1);
                break;
            }
            case Op::Invalid:
                cur->stmts.push_back(Stmt::makeSyscall(0xfe));
                break;
        }
    }

    return fn;
}

}  // namespace evm
}  // namespace dc
