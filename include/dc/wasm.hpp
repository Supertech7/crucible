#pragma once

// Standalone header-only WebAssembly (Wasm) decode, format, and IR lift slice.
//
// Covers LEB128 decoding (u32, i32, i64), core MVP control/variable/memory/
// ALU opcodes, WAT-style formatting, and operand-stack simulation into
// Crucible dc::Function / dc::Stmt / dc::Expr IR.
//
// Register-id scheme:
//   Wasm locals -> 1 + localIndex (non-zero IR ids)
//   Synthetic stack temporaries -> 0x1000 + slot

#include "dc/ir.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dc {
namespace wasm {

inline constexpr uint32_t kLocalRegBase = 1;
inline constexpr uint32_t kStackTempBase = 0x1000;

inline constexpr uint32_t localRegId(uint32_t idx) {
    return kLocalRegBase + idx;
}

inline bool readLeb128U32(const uint8_t* p, size_t len, uint32_t& out,
                           size_t& consumed) {
    out = 0;
    consumed = 0;
    if (!p || len == 0) return false;
    uint32_t result = 0;
    unsigned shift = 0;
    for (size_t i = 0; i < len && i < 5; ++i) {
        const uint8_t byte = p[i];
        result |= static_cast<uint32_t>(byte & 0x7fu) << shift;
        consumed = i + 1;
        if ((byte & 0x80u) == 0) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

inline bool readLeb128I32(const uint8_t* p, size_t len, int32_t& out,
                           size_t& consumed) {
    out = 0;
    consumed = 0;
    if (!p || len == 0) return false;
    uint32_t result = 0;
    unsigned shift = 0;
    uint8_t byte = 0;
    for (size_t i = 0; i < len && i < 5; ++i) {
        byte = p[i];
        result |= static_cast<uint32_t>(byte & 0x7fu) << shift;
        shift += 7;
        consumed = i + 1;
        if ((byte & 0x80u) == 0) {
            if (shift < 32 && (byte & 0x40u) != 0) {
                result |= (~0u << shift);
            }
            out = static_cast<int32_t>(result);
            return true;
        }
    }
    return false;
}

inline bool readLeb128I64(const uint8_t* p, size_t len, int64_t& out,
                           size_t& consumed) {
    out = 0;
    consumed = 0;
    if (!p || len == 0) return false;
    uint64_t result = 0;
    unsigned shift = 0;
    uint8_t byte = 0;
    for (size_t i = 0; i < len && i < 10; ++i) {
        byte = p[i];
        result |= static_cast<uint64_t>(byte & 0x7fu) << shift;
        shift += 7;
        consumed = i + 1;
        if ((byte & 0x80u) == 0) {
            if (shift < 64 && (byte & 0x40u) != 0) {
                result |= (~uint64_t{0} << shift);
            }
            out = static_cast<int64_t>(result);
            return true;
        }
    }
    return false;
}

enum class Op : uint8_t {
    Invalid,
    Unreachable,
    Nop,
    Block,
    Loop,
    If,
    Else,
    End,
    Br,
    BrIf,
    Return,
    Call,
    Drop,
    LocalGet,
    LocalSet,
    LocalTee,
    I32Load,
    I64Load,
    I32Store,
    I64Store,
    I32Const,
    I64Const,
    I32Eqz,
    I32Eq,
    I32Ne,
    I32LtS,
    I32LtU,
    I32GtS,
    I32GtU,
    I32Add,
    I32Sub,
    I32Mul,
    I32And,
    I32Or,
    I32Xor,
    I32Shl,
    I32ShrS,
    I32ShrU,
    I64Eqz,
    I64Add,
    I64Sub,
    I64Mul,
    I64And,
    I64Or,
    I64Xor,
};

struct Insn {
    uint8_t opcode = 0;
    Op op = Op::Invalid;
    size_t length = 0;
    bool valid = false;
    uint32_t index = 0;   // local/func/label/blocktype
    uint32_t align = 0;   // memarg align (log2 bytes)
    uint32_t offset = 0;  // memarg offset
    int64_t imm64 = 0;    // i32.const (sign-ext) / i64.const
};

inline const char* opName(Op op) {
    switch (op) {
        case Op::Invalid:     return "invalid";
        case Op::Unreachable: return "unreachable";
        case Op::Nop:         return "nop";
        case Op::Block:       return "block";
        case Op::Loop:        return "loop";
        case Op::If:          return "if";
        case Op::Else:        return "else";
        case Op::End:         return "end";
        case Op::Br:          return "br";
        case Op::BrIf:        return "br_if";
        case Op::Return:      return "return";
        case Op::Call:        return "call";
        case Op::Drop:        return "drop";
        case Op::LocalGet:    return "local.get";
        case Op::LocalSet:    return "local.set";
        case Op::LocalTee:    return "local.tee";
        case Op::I32Load:     return "i32.load";
        case Op::I64Load:     return "i64.load";
        case Op::I32Store:    return "i32.store";
        case Op::I64Store:    return "i64.store";
        case Op::I32Const:    return "i32.const";
        case Op::I64Const:    return "i64.const";
        case Op::I32Eqz:      return "i32.eqz";
        case Op::I32Eq:       return "i32.eq";
        case Op::I32Ne:       return "i32.ne";
        case Op::I32LtS:      return "i32.lt_s";
        case Op::I32LtU:      return "i32.lt_u";
        case Op::I32GtS:      return "i32.gt_s";
        case Op::I32GtU:      return "i32.gt_u";
        case Op::I32Add:      return "i32.add";
        case Op::I32Sub:      return "i32.sub";
        case Op::I32Mul:      return "i32.mul";
        case Op::I32And:      return "i32.and";
        case Op::I32Or:       return "i32.or";
        case Op::I32Xor:      return "i32.xor";
        case Op::I32Shl:      return "i32.shl";
        case Op::I32ShrS:     return "i32.shr_s";
        case Op::I32ShrU:     return "i32.shr_u";
        case Op::I64Eqz:      return "i64.eqz";
        case Op::I64Add:      return "i64.add";
        case Op::I64Sub:      return "i64.sub";
        case Op::I64Mul:      return "i64.mul";
        case Op::I64And:      return "i64.and";
        case Op::I64Or:       return "i64.or";
        case Op::I64Xor:      return "i64.xor";
    }
    return "invalid";
}

inline Insn decodeWasm(const uint8_t* bytes, size_t len) {
    Insn insn;
    if (!bytes || len == 0) return insn;

    const uint8_t op = bytes[0];
    insn.opcode = op;
    size_t pos = 1;

    auto readU32 = [&](uint32_t& dst) -> bool {
        size_t n = 0;
        if (!readLeb128U32(bytes + pos, len - pos, dst, n)) return false;
        pos += n;
        return true;
    };
    auto readMemArg = [&]() -> bool {
        return readU32(insn.align) && readU32(insn.offset);
    };

    switch (op) {
        case 0x00: insn.op = Op::Unreachable; break;
        case 0x01: insn.op = Op::Nop; break;
        case 0x02:
            insn.op = Op::Block;
            if (pos >= len) return insn;
            insn.index = bytes[pos++];
            break;
        case 0x03:
            insn.op = Op::Loop;
            if (pos >= len) return insn;
            insn.index = bytes[pos++];
            break;
        case 0x04:
            insn.op = Op::If;
            if (pos >= len) return insn;
            insn.index = bytes[pos++];
            break;
        case 0x05: insn.op = Op::Else; break;
        case 0x0b: insn.op = Op::End; break;
        case 0x0c:
            insn.op = Op::Br;
            if (!readU32(insn.index)) return insn;
            break;
        case 0x0d:
            insn.op = Op::BrIf;
            if (!readU32(insn.index)) return insn;
            break;
        case 0x0f: insn.op = Op::Return; break;
        case 0x10:
            insn.op = Op::Call;
            if (!readU32(insn.index)) return insn;
            break;
        case 0x1a: insn.op = Op::Drop; break;
        case 0x20:
            insn.op = Op::LocalGet;
            if (!readU32(insn.index)) return insn;
            break;
        case 0x21:
            insn.op = Op::LocalSet;
            if (!readU32(insn.index)) return insn;
            break;
        case 0x22:
            insn.op = Op::LocalTee;
            if (!readU32(insn.index)) return insn;
            break;
        case 0x28:
            insn.op = Op::I32Load;
            if (!readMemArg()) return insn;
            break;
        case 0x29:
            insn.op = Op::I64Load;
            if (!readMemArg()) return insn;
            break;
        case 0x36:
            insn.op = Op::I32Store;
            if (!readMemArg()) return insn;
            break;
        case 0x37:
            insn.op = Op::I64Store;
            if (!readMemArg()) return insn;
            break;
        case 0x41: {
            insn.op = Op::I32Const;
            int32_t v = 0;
            size_t n = 0;
            if (!readLeb128I32(bytes + pos, len - pos, v, n)) return insn;
            pos += n;
            insn.imm64 = v;
            break;
        }
        case 0x42: {
            insn.op = Op::I64Const;
            size_t n = 0;
            if (!readLeb128I64(bytes + pos, len - pos, insn.imm64, n)) return insn;
            pos += n;
            break;
        }
        case 0x45: insn.op = Op::I32Eqz; break;
        case 0x46: insn.op = Op::I32Eq; break;
        case 0x47: insn.op = Op::I32Ne; break;
        case 0x48: insn.op = Op::I32LtS; break;
        case 0x49: insn.op = Op::I32LtU; break;
        case 0x4a: insn.op = Op::I32GtS; break;
        case 0x4b: insn.op = Op::I32GtU; break;
        case 0x50: insn.op = Op::I64Eqz; break;
        case 0x6a: insn.op = Op::I32Add; break;
        case 0x6b: insn.op = Op::I32Sub; break;
        case 0x6c: insn.op = Op::I32Mul; break;
        case 0x71: insn.op = Op::I32And; break;
        case 0x72: insn.op = Op::I32Or; break;
        case 0x73: insn.op = Op::I32Xor; break;
        case 0x74: insn.op = Op::I32Shl; break;
        case 0x75: insn.op = Op::I32ShrS; break;
        case 0x76: insn.op = Op::I32ShrU; break;
        case 0x7c: insn.op = Op::I64Add; break;
        case 0x7d: insn.op = Op::I64Sub; break;
        case 0x7e: insn.op = Op::I64Mul; break;
        case 0x83: insn.op = Op::I64And; break;
        case 0x84: insn.op = Op::I64Or; break;
        case 0x85: insn.op = Op::I64Xor; break;
        default:
            return insn;
    }

    insn.length = pos;
    insn.valid = true;
    return insn;
}

inline std::string formatInsn(const Insn& insn) {
    if (!insn.valid) return "invalid";
    const std::string name = opName(insn.op);
    switch (insn.op) {
        case Op::Br:
        case Op::BrIf:
        case Op::Call:
        case Op::LocalGet:
        case Op::LocalSet:
        case Op::LocalTee:
            return name + " " + std::to_string(insn.index);
        case Op::I32Const:
        case Op::I64Const:
            return name + " " + std::to_string(insn.imm64);
        case Op::I32Load:
        case Op::I64Load:
        case Op::I32Store:
        case Op::I64Store: {
            std::string out = name;
            if (insn.offset != 0) out += " offset=" + std::to_string(insn.offset);
            if (insn.align != 0) out += " align=" + std::to_string(insn.align);
            return out;
        }
        default:
            return name;
    }
}

// Simulate the Wasm operand stack over a single function body to emit a
// clean dc::Function IR block.
inline Function liftWasm(const uint8_t* bytes, size_t len, Addr baseAddr,
                         const std::string& name = "wasm_fn") {
    Function fn;
    fn.name = name;
    fn.address = baseAddr;
    fn.size = len;

    BasicBlock bb;
    bb.id = 0;
    bb.start = baseAddr;
    bb.end = baseAddr + len;
    bb.term.kind = TermKind::Fall;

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
    auto addOffset = [](ExprPtr base, uint32_t off) -> ExprPtr {
        if (off == 0) return base;
        return Expr::makeBin(BinOp::Add, std::move(base),
                             Expr::makeImm(static_cast<int64_t>(off)));
    };

    size_t pos = 0;
    while (pos < len) {
        const Insn insn = decodeWasm(bytes + pos, len - pos);
        if (!insn.valid || insn.length == 0) break;
        pos += insn.length;

        switch (insn.op) {
            case Op::Nop:
            case Op::Block:
            case Op::Loop:
            case Op::If:
            case Op::Else:
                break;
            case Op::Unreachable:
                bb.stmts.push_back(Stmt::makeSyscall(0));
                break;
            case Op::Drop:
                (void)popOrZero();
                break;
            case Op::LocalGet:
                stack.push_back(Expr::makeReg(localRegId(insn.index)));
                break;
            case Op::LocalSet: {
                ExprPtr v = popOrZero();
                bb.stmts.push_back(
                    Stmt::makeAssign(localRegId(insn.index), std::move(v)));
                break;
            }
            case Op::LocalTee: {
                ExprPtr v = popOrZero();
                const uint32_t r = localRegId(insn.index);
                bb.stmts.push_back(Stmt::makeAssign(r, v));
                stack.push_back(Expr::makeReg(r));
                break;
            }
            case Op::I32Const:
            case Op::I64Const:
                stack.push_back(Expr::makeImm(insn.imm64));
                break;
            case Op::I32Load:
            case Op::I64Load: {
                const uint32_t w = (insn.op == Op::I64Load) ? 8u : 4u;
                ExprPtr addr = addOffset(popOrZero(), insn.offset);
                stack.push_back(Expr::makeLoad(std::move(addr), w, false));
                break;
            }
            case Op::I32Store:
            case Op::I64Store: {
                const uint32_t w = (insn.op == Op::I64Store) ? 8u : 4u;
                ExprPtr val = popOrZero();
                ExprPtr addr = addOffset(popOrZero(), insn.offset);
                bb.stmts.push_back(
                    Stmt::makeStore(std::move(addr), std::move(val), w));
                break;
            }
            case Op::Call: {
                bb.stmts.push_back(Stmt::makeCall(
                    Expr::makeImm(static_cast<int64_t>(insn.index)), {}));
                const uint32_t tmp = kStackTempBase + nextTemp++;
                stack.push_back(Expr::makeReg(tmp));
                break;
            }
            case Op::I32Eqz:
            case Op::I64Eqz: {
                ExprPtr a = popOrZero();
                stack.push_back(Expr::makeBin(BinOp::Eq, std::move(a),
                                              Expr::makeImm(0)));
                break;
            }
            case Op::I32Eq:   pushBin(BinOp::Eq); break;
            case Op::I32Ne:   pushBin(BinOp::Ne); break;
            case Op::I32LtS:  pushBin(BinOp::Lt); break;
            case Op::I32LtU:  pushBin(BinOp::LtU); break;
            case Op::I32GtS:  pushBin(BinOp::Gt); break;
            case Op::I32GtU:  pushBin(BinOp::GtU); break;
            case Op::I32Add:
            case Op::I64Add:  pushBin(BinOp::Add); break;
            case Op::I32Sub:
            case Op::I64Sub:  pushBin(BinOp::Sub); break;
            case Op::I32Mul:
            case Op::I64Mul:  pushBin(BinOp::Mul); break;
            case Op::I32And:
            case Op::I64And:  pushBin(BinOp::And); break;
            case Op::I32Or:
            case Op::I64Or:   pushBin(BinOp::Or); break;
            case Op::I32Xor:
            case Op::I64Xor:  pushBin(BinOp::Xor); break;
            case Op::I32Shl:  pushBin(BinOp::Shl); break;
            case Op::I32ShrS: pushBin(BinOp::Sar); break;
            case Op::I32ShrU: pushBin(BinOp::Shr); break;
            case Op::Return:
                bb.term.kind = TermKind::Return;
                if (!stack.empty()) bb.term.retVal = popOrZero();
                pos = len;
                break;
            case Op::End:
                if (pos == len) {
                    bb.term.kind = TermKind::Return;
                    if (!stack.empty()) bb.term.retVal = popOrZero();
                }
                break;
            case Op::Br:
            case Op::BrIf:
            case Op::Invalid:
                break;
        }
    }

    fn.blocks.push_back(std::move(bb));
    return fn;
}

}  // namespace wasm
}  // namespace dc
