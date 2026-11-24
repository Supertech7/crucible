#include "emit_internal.hpp"

namespace dc {
namespace detail {


// Speculative SSA-version splitting for dual-use registers: keep the split
// only when it recovers more pointer types — or, at equal pointer count,
// reveals a scalar returned version (`str_len`'s counter separating from
// the pointer param). Shared by emitProgram's prototype pass,
// emitFunction's body pass, and CalleeTypes::info so callers, prototypes,
// and bodies all derive signatures from the same IR shape.
void speculativeSplitRegVersions(
    Function& fn, const ElfFile& elf,
    const std::unordered_map<uint32_t, std::string>* callReturns,
    const std::unordered_map<uint32_t,
        std::unordered_map<uint32_t, std::string>>* callParams) {
    const auto ptrCount = [](const std::unordered_map<uint32_t, std::string>& types) {
        size_t n = 0;
        for (const auto& kv : types)
            if (kv.second.find('*') != std::string::npos) ++n;
        return n;
    };
    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, callReturns, callParams, &blocked);
    if (blocked.empty()) return;
    const auto typesBefore = inferRegTypes(fn, callReturns, callParams);
    const size_t before = ptrCount(typesBefore);
    Function split = fn;
    splitRegVersions(split, blocked, analyzeSignature(split).fpReturn);
    const auto typesAfter = inferRegTypes(split, callReturns, callParams);
    const size_t after = ptrCount(typesAfter);
    bool keep = after > before;
    if (!keep && after == before) {
        const Signature sig = analyzeSignature(fn);
        const bool retPtrBefore = sig.returnsValue &&
            returnTypeName(fn, &typesBefore, true, &elf).find('*') !=
                std::string::npos;
        const bool retPtrAfter = sig.returnsValue &&
            returnTypeName(split, &typesAfter, true, &elf).find('*') !=
                std::string::npos;
        keep = retPtrBefore && !retPtrAfter;
    }
    if (keep) {
        fn = std::move(split);
        coalescePseudoRegs(fn, callReturns, callParams);
    }
}


const CalleeTypes::Info* CalleeTypes::info(const ElfFile& elf, uint32_t addr) {
    const auto it = infos.find(addr);
    if (it != infos.end()) return &it->second;
    if (!active.insert(addr).second) {
        static const Info unknown;
        return &unknown;
    }
    Info result;
    if (const ElfSymbol* sym = elf.functionAt(addr)) {
        if (sym->value == addr) {
            std::string error;
            if (auto fn = buildFunction(elf, *sym, error)) {
                resolveIndirectCallTargets(*fn, elf);
                prepareCalls(*fn, elf);
                simplifyFunction(*fn);
                foldConstDataLoads(*fn, elf);
                recoverFrame(*fn);
                // Match emitProgram's signature-relevant transforms so the
                // cached signature agrees with the emitted prototype/body:
                // CSE and tail-call folding run there before type analysis.
                eliminateCommonSubexprs(*fn);
                eliminateCrossBlockCse(*fn);
                foldTailCallArgs(*fn);
                // Feed the callee its own interprocedural feedback so types
                // propagate through multi-hop call chains: this callee's
                // param types can depend on the param types of ITS callees,
                // which this same cache resolves recursively.
                auto callReturns = callReturnsFor(*fn, elf, *this);
                auto callParams = callArgTypesFor(*fn, elf, *this);
                speculativeSplitRegVersions(*fn, elf, &callReturns, &callParams);
                const Signature sig = analyzeSignature(*fn);
                const auto types =
                    inferRegTypes(*fn, &callReturns, &callParams);
                result.ok = true;
                result.returnsValue = sig.returnsValue;
                result.variadic = sig.variadic;
                // sret: the hidden pointer arrives in a0 and comes back in
                // a0 — report void so call sites drop the `a0 =` assignment.
                // A --type/DWARF override applied below still wins.
                if (!overrides || overrides->find(addr) == overrides->end()) {
                    if (detectSretReturn(*fn, sig, &types))
                        result.returnsValue = false;
                }
                result.retType = result.returnsValue
                                     ? returnTypeName(*fn, &types, true, &elf,
                                                      sig.fpReturn, this)
                                     : std::string("void");
                for (uint32_t r : sig.params) {
                    const auto t = types.find(r);
                    // FP registers always emit as double regardless of the
                    // scalar lattice (which only models integer types).
                    const std::string pt = rv::isFpReg(r)
                        ? std::string("double")
                        : (t != types.end() ? t->second
                                            : std::string("int32_t"));
                    result.regTypes[r] = pt;
                    result.params.push_back(pt);
                }
            }
        }
    }
    if (overrides) {
        if (const auto it = overrides->find(addr); it != overrides->end()) {
            const SigOverride& o = it->second;
            result.ok = true;
            result.returnsValue = o.returnsValue;
            if (o.hasRetType) result.retType = scalarType(o.retType);
            if (o.hasParams) {
                result.params.clear();
                result.regTypes.clear();
                for (size_t i = 0; i < o.params.size() && i < 8; ++i) {
                    result.params.push_back(o.params[i]);
                    result.regTypes[rv::A0 + static_cast<uint32_t>(i)] = o.params[i];
                }
                // An authoritative parameter list replaces inference —
                // including the variadic marker.
                result.variadic = false;
            }
        }
    }
    active.erase(addr);
    return &infos.emplace(addr, std::move(result)).first->second;
}


int precedenceOf(BinOp op) {
    switch (op) {
        case BinOp::Mul:
        case BinOp::MulH:
        case BinOp::MulHSU:
        case BinOp::MulHU:
        case BinOp::Div:
        case BinOp::DivU:
        case BinOp::Rem:
        case BinOp::RemU:
            return 80;
        case BinOp::Add:
        case BinOp::Sub:
            return 70;
        case BinOp::Shl:
        case BinOp::Shr:
        case BinOp::Sar:
            return 60;
        case BinOp::Lt:
        case BinOp::Le:
        case BinOp::Gt:
        case BinOp::Ge:
        case BinOp::LtU:
        case BinOp::LeU:
        case BinOp::GtU:
        case BinOp::GeU:
            return 50;
        case BinOp::Eq:
        case BinOp::Ne:
            return 40;
        case BinOp::And:
            return 35;
        case BinOp::Xor:
            return 34;
        case BinOp::Or:
            return 33;
        // FP ops are printed before this table is consulted (isFpBinOp
        // branch above) and always use fully-parenthesized/helper forms;
        // 100 keeps them atomic if a future path does query them.
        case BinOp::FAddS: case BinOp::FSubS:
        case BinOp::FMulS: case BinOp::FDivS:
        case BinOp::FMinS: case BinOp::FMaxS:
        case BinOp::FSGnjS: case BinOp::FSGnjnS: case BinOp::FSGnjxS:
        case BinOp::FEqS: case BinOp::FLtS: case BinOp::FLeS:
        case BinOp::FAddD: case BinOp::FSubD:
        case BinOp::FMulD: case BinOp::FDivD:
        case BinOp::FMinD: case BinOp::FMaxD:
        case BinOp::FSGnjD: case BinOp::FSGnjnD: case BinOp::FSGnjxD:
        case BinOp::FEqD: case BinOp::FLtD: case BinOp::FLeD:
            return 100;
        // dc_clmul* helper calls print before precedenceOf is consulted;
        // 100 keeps them atomic if a future path does query them.
        case BinOp::Clmul: case BinOp::ClmulH: case BinOp::ClmulR:
            return 100;
    }
    return 100;
}


// Bit width in bits of a canonical integer type name (0 when not a plain
// integer type — pointers, floats, aggregates).
int ctypeBitWidth(const std::string& t) {
    if (t == "int8_t" || t == "uint8_t") return 8;
    if (t == "int16_t" || t == "uint16_t") return 16;
    if (t == "int32_t" || t == "uint32_t") return 32;
    return 0;
}


// Declarator type for a DWARF bitfield member: keeps the DWARF signedness
// when the canonical type is wide enough for `bits`, else widens to the
// smallest unsigned type that fits. Returns "" when `bits` exceeds 32 —
// the canonical vocabulary has no wider integer type.
std::string bitfieldCtype(const std::string& t, int bits) {
    if (bits <= 0 || bits > 32) return {};
    if (!t.empty() && ctypeBitWidth(t) >= bits) return t;
    if (bits <= 8) return "uint8_t";
    if (bits <= 16) return "uint16_t";
    return "uint32_t";
}


// recoverFrame's promoted stack-slot pseudo-register range
// (passes.cpp SLOT_REG_BASE=0x100 + FRAME_BUDGET=1024): 0x101..0x500.
// Mirrors the range recoverConstInitRegions' SlotAssigns detection uses.
bool isFrameSlotPseudoReg(uint32_t r) {
    return r > 0x100 && r <= 0x100 + 1024;
}

}  // namespace detail
}  // namespace dc
