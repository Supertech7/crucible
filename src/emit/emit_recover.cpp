#include "emit_internal.hpp"

#include "dc/ir_path_emu.hpp"
#include "dc/vtable.hpp"

namespace dc {
namespace detail {


// Speculative SSA-version splitting for dual-use registers: keep the split
// only when it recovers more pointer types — or, at equal pointer count,
// reveals a scalar returned version (`str_len`'s counter separating from
// the pointer param). Shared by emitProgram's prototype pass,
// emitFunction's body pass, and CalleeTypes::info so callers, prototypes,
// and bodies all derive signatures from the same IR shape.
void speculativeSplitRegVersions(
    Function& fn, const ProgramView& elf,
    const std::unordered_map<Addr, std::string>* callReturns,
    const std::unordered_map<Addr,
        std::unordered_map<uint32_t, std::string>>* callParams,
    const ArchInfo& arch, const RustFingerprint* rustFp) {
    const auto ptrCount = [](const std::unordered_map<uint32_t, std::string>& types) {
        size_t n = 0;
        for (const auto& kv : types)
            if (kv.second.find('*') != std::string::npos) ++n;
        return n;
    };
    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, callReturns, callParams, &blocked, arch, rustFp);
    if (blocked.empty()) return;
    const auto typesBefore = inferRegTypes(fn, callReturns, callParams, nullptr, arch, rustFp);
    const size_t before = ptrCount(typesBefore);
    Function split = fn;
    splitRegVersions(split, blocked, analyzeSignature(split, arch).fpReturn, arch);
    const auto typesAfter = inferRegTypes(split, callReturns, callParams, nullptr, arch, rustFp);
    const size_t after = ptrCount(typesAfter);
    bool keep = after > before;
    if (!keep && after == before) {
        const Signature sig = analyzeSignature(fn, arch);
        const bool retPtrBefore = sig.returnsValue &&
            returnTypeName(fn, &typesBefore, true, &elf, false, nullptr, arch).find('*') !=
                std::string::npos;
        const bool retPtrAfter = sig.returnsValue &&
            returnTypeName(split, &typesAfter, true, &elf, false, nullptr, arch).find('*') !=
                std::string::npos;
        keep = retPtrBefore && !retPtrAfter;
    }
    if (keep) {
        fn = std::move(split);
        coalescePseudoRegs(fn, callReturns, callParams, arch, rustFp);
    }
}


const CalleeTypes::Info* CalleeTypes::info(const ProgramView& elf, Addr addr) {
    // Prefer the injected arch; otherwise derive from the view so RV64
    // images get 64-bit callee signatures (rv32Arch() only as the
    // last-resort default for descriptor-less arch ids).
    const ArchInfo* viewAi = archById(elf.arch());
    const ArchInfo& ai = this->arch ? *this->arch
                          : (viewAi ? *viewAi : rv32Arch());
    const auto it = infos.find(addr);
    if (it != infos.end()) return &it->second;
    if (!active.insert(addr).second) {
        static const Info unknown;
        return &unknown;
    }
    Info result;
    if (const ElfSymbol* sym = elf.functionAt(addr)) {
        if (sym->value == addr) {
            if (auto fn = buildFunction(elf, *sym)) {
                resolveIndirectCallTargets(*fn, elf, nullptr, ai);
                prepareCalls(*fn, elf, ai);
                simplifyFunction(*fn, ai);
                foldConstDataLoads(*fn, elf, nullptr, ai);
                recoverFrame(*fn, ai);
                // Match emitProgram's signature-relevant transforms so the
                // cached signature agrees with the emitted prototype/body:
                // CSE and tail-call folding run there before type analysis.
                eliminateCommonSubexprs(*fn, ai);
                eliminateCrossBlockCse(*fn, ai);
                foldTailCallArgs(*fn, ai);
                // Feed the callee its own interprocedural feedback so types
                // propagate through multi-hop call chains: this callee's
                // param types can depend on the param types of ITS callees,
                // which this same cache resolves recursively.
                auto callReturns = callReturnsFor(*fn, elf, *this);
                auto callParams = callArgTypesFor(*fn, elf, *this);
                speculativeSplitRegVersions(*fn, elf, &callReturns, &callParams, ai, rustFp);
                const Signature sig = analyzeSignature(*fn, ai);
                const auto types =
                    inferRegTypes(*fn, &callReturns, &callParams, nullptr, ai, rustFp);
                result.ok = true;
                result.returnsValue = sig.returnsValue;
                result.variadic = sig.variadic;
                // sret: the hidden pointer arrives in a0 and comes back in
                // a0 — report void so call sites drop the `a0 =` assignment.
                // A --type/DWARF override applied below still wins.
                if (!overrides || overrides->find(addr) == overrides->end()) {
                    if (detectSretReturn(*fn, sig, &types, ai))
                        result.returnsValue = false;
                }
                result.retType = result.returnsValue
                                     ? returnTypeName(*fn, &types, true, &elf,
                                                      sig.fpReturn, this, ai)
                                     : std::string("void");
                for (uint32_t r : sig.params) {
                    const auto t = types.find(r);
                    // FP registers always emit as double regardless of the
                    // scalar lattice (which only models integer types).
                    const std::string pt = ai.regs.isFp(r)
                        ? std::string("double")
                        : (t != types.end() ? t->second
                                            : std::string(wordIntType(ai)));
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
                    result.regTypes[ai.conv.intArgRegAt(i)] = o.params[i];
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
    if (t == "int64_t" || t == "uint64_t") return 64;
    return 0;
}


// Declarator type for a DWARF bitfield member: keeps the DWARF signedness
// when the canonical type is wide enough for `bits`, else widens to the
// smallest unsigned type that fits. Returns "" when `bits` exceeds 32 —
// bitfield members are at most a machine word and the access idioms only
// model <=32-bit extracts.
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


// Indirect-call target annotation (see emit_internal.hpp). One
// resolveIndirectTargets run on the final IR yields every proven Call
// site; the engine's all-or-nothing contract means site.targets is
// already sorted, deduplicated, and all-executable. Stmt::callTargets is
// cleared first so a re-emitted Function never carries stale sets.
void annotateIndirectCallTargets(Function& fn, const ProgramView& elf,
                                 const ArchInfo& arch) {
    for (auto& b : fn.blocks)
        for (auto& s : b.stmts)
            if (s.kind == StmtKind::Call) s.callTargets.clear();

    bool need = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind != Expr::Kind::Imm) {
                need = true;
                break;
            }
        }
        if (need) break;
    }
    if (!need) return;

    const IrPathSites sites = resolveIndirectTargets(fn, elf, arch);
    if (sites.empty()) return;
    std::unordered_map<const Stmt*, const std::vector<Addr>*> proven;
    for (const auto& site : sites) {
        if (site.kind == IrPathSite::Kind::Call && site.call &&
            !site.targets.empty()) {
            proven[site.call] = &site.targets;
        }
    }
    if (proven.empty()) return;
    for (auto& b : fn.blocks) {
        for (auto& s : b.stmts) {
            const auto it = proven.find(&s);
            if (it != proven.end()) s.callTargets = *it->second;
        }
    }
}

namespace {

// `base + Imm(off)` / `Imm(off) + base` / bare base -> (base, off).
// Splits a slot-load address into its vptr expression and constant byte
// offset. Exactly one Imm operand is required — a both-Imm Add is left
// for constant folding and rejected here rather than mis-split.
bool splitBaseOffset(const ExprPtr& addr, ExprPtr& base, int64_t& off) {
    off = 0;
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Imm) {
        base = addr;
        return true;
    }
    if (addr->kind != Expr::Kind::Bin || addr->binOp != BinOp::Add)
        return false;
    const bool lhsImm = addr->lhs && addr->lhs->kind == Expr::Kind::Imm;
    const bool rhsImm = addr->rhs && addr->rhs->kind == Expr::Kind::Imm;
    if (lhsImm == rhsImm) return false;
    const ExprPtr& immE = lhsImm ? addr->lhs : addr->rhs;
    const ExprPtr& baseE = lhsImm ? addr->rhs : addr->lhs;
    if (!baseE) return false;
    base = baseE;
    off = immE->imm;
    return true;
}

// Reads `width` little-endian bytes at `addr` through the view.
bool readAddrWord(const ProgramView& elf, Addr addr, unsigned width,
                  uint64_t& out) {
    const auto bytes = elf.view(addr, width);
    if (!bytes || bytes->size() < width) return false;
    uint64_t w = 0;
    for (unsigned i = 0; i < width; ++i)
        w |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
    out = w;
    return true;
}

// Proves that the (register-resolved) expression `e` holds the address
// point of a discovered vtable, at one of two evidence tiers:
//   * Imm constant equal to a vtable address point — proven;
//   * a word-width Load whose address is a constant object address
//     storing a vtable address point:
//       - isReadOnlyData => the byte value is a constant, so the loaded
//         vptr is a must-fact — proven;
//       - any other mapped, file-backed word => CANDIDATE only
//         (proven=false): writable object memory (.data/.bss) could
//         have been overwritten by a constructor or store before the
//         call, so the class attribution is heuristic. NOBITS/zero-fill
//         and unmapped addresses yield no candidate at all.
// Returns the vtable address point, or 0 when no tier applies;
// `proven` reports which tier matched.
Addr proveVtablePtr(const ExprPtr& e, const ProgramView& elf,
                    const std::unordered_map<Addr, size_t>& apToVt,
                    const ArchInfo& arch, bool& proven) {
    proven = false;
    if (!e) return 0;
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    Addr v = 0;
    if (e->kind == Expr::Kind::Imm) {
        v = maskAddr(static_cast<Addr>(e->imm), arch);
        proven = true;
    } else if (e->kind == Expr::Kind::Load && e->width == wb &&
               e->fpSize == 0) {
        ExprPtr base;
        int64_t off = 0;
        if (!splitBaseOffset(e->lhs, base, off) || !base ||
            base->kind != Expr::Kind::Imm)
            return 0;
        const int64_t objS = base->imm + off;
        if (objS < 0 ||
            (arch.addrBits < 64 &&
             (static_cast<uint64_t>(objS) >> arch.addrBits)))
            return 0;
        const Addr obj = maskAddr(static_cast<Addr>(objS), arch);
        uint64_t w = 0;
        if (!readAddrWord(elf, obj, wb, w)) return 0;
        v = maskAddr(static_cast<Addr>(w), arch);
        // Read-only backing upgrades the candidate to a must-fact; any
        // other readable word stays a candidate (see header comment).
        proven = elf.isReadOnlyData(obj, wb);
    } else {
        return 0;
    }
    const auto it = apToVt.find(v);
    return it != apToVt.end() ? v : 0;
}

// Attempts the vtable-slot proof for one Call statement under the
// reaching-def environment `defs` (same-block Assign values, clobbers
// already applied — the PathEmu model). On success fills `out`.
bool tryVcallProof(const Stmt& s,
                   const std::unordered_map<uint32_t, ExprPtr>& defs,
                   const ProgramView& elf,
                   const std::unordered_map<Addr, size_t>& apToVt,
                   const std::vector<VtableInfo>& vtables,
                   const ArchInfo& arch, VcallTarget& out) {
    if (!s.callee || s.callee->kind == Expr::Kind::Imm) return false;
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    const ExprPtr resolved = resolveRegExprs(s.callee, defs);
    if (!resolved || resolved->kind != Expr::Kind::Load ||
        resolved->width != wb || resolved->fpSize != 0)
        return false;
    ExprPtr base;
    int64_t off = 0;
    if (!splitBaseOffset(resolved->lhs, base, off) || off < 0 || !base)
        return false;
    bool proven = false;
    const Addr ap = proveVtablePtr(base, elf, apToVt, arch, proven);
    if (ap == 0) return false;
    const uint64_t slot = static_cast<uint64_t>(ap) +
                          static_cast<uint64_t>(off);
    if (arch.addrBits < 64 && (slot >> arch.addrBits)) return false;
    const Addr slotAddr = maskAddr(static_cast<Addr>(slot), arch);
    const VtableInfo& vt = vtables[apToVt.at(ap)];
    for (const VtableInfo::Method& m : vt.methods) {
        // slotAddr equality is the whole proof: the vptr is a proven vtable
        // address point and the slot offset lands exactly on a decoded
        // method slot, so the loaded word IS that slot's target (the
        // inventory read the same image bytes).
        if (m.slotAddr == slotAddr && m.target != 0 &&
            elf.isExecutableAddress(m.target)) {
            out.target = m.target;
            out.name = vtableSlotDisplayName(vt, m);
            out.proven = proven;
            return true;
        }
    }
    return false;
}

}  // namespace

// Vtable devirtualization annotation (see emit_internal.hpp). Runs the
// same per-block reaching-def scan as PathEmu but proves a different
// fact: the callee register is a word load at a constant offset from a
// pointer whose loaded word equals a discovered vtable address point.
// Two evidence tiers (Stmt::vcallTargets::proven): must-facts — Imm
// vptr constants and vptr words read from isReadOnlyData image bytes —
// and clearly-marked candidates — vptr words read from writable image
// memory, where a constructor/store may have changed the value before
// the call. Anything ambiguous (unmapped/NOBITS object words,
// cross-block defs, non-vtable loads, non-constant object addresses)
// stays unannotated.
void annotateVtableCalls(Function& fn, const ProgramView& elf,
                         const std::vector<VtableInfo>& vtables,
                         const ArchInfo& arch) {
    // Cleared unconditionally first (same contract as
    // annotateIndirectCallTargets): a re-emitted Function must never
    // carry stale vcall sets even when this run has no vtable data.
    for (auto& b : fn.blocks)
        for (auto& s : b.stmts)
            if (s.kind == StmtKind::Call) s.vcallTargets.clear();
    if (vtables.empty()) return;
    // addressPoint -> vtable index; first record wins on duplicates,
    // matching vtableFunctionNames' first-attribution-wins rule.
    std::unordered_map<Addr, size_t> apToVt;
    for (size_t i = 0; i < vtables.size(); ++i)
        if (vtables[i].addressPoint != 0)
            apToVt.emplace(vtables[i].addressPoint, i);
    if (apToVt.empty()) return;

    for (auto& b : fn.blocks) {
        // Same-block reaching defs, mirroring PathEmu's transfer: an
        // Assign records its value, Call/Syscall drop clobbered
        // registers. Defs never cross a block boundary — a vptr loaded
        // in a predecessor block is deliberately unproven (v1 scope).
        std::unordered_map<uint32_t, ExprPtr> defs;
        for (auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind != Expr::Kind::Imm) {
                VcallTarget hit;
                if (tryVcallProof(s, defs, elf, apToVt, vtables, arch, hit))
                    s.vcallTargets.push_back(std::move(hit));
            }
            switch (s.kind) {
                case StmtKind::Assign:
                    if (s.dst != arch.conv.zeroReg) defs[s.dst] = s.value;
                    break;
                case StmtKind::Call:
                    for (uint32_t r : arch.regs.intIds())
                        if (isCallerSaved(r, arch)) defs.erase(r);
                    break;
                case StmtKind::Syscall:
                    for (uint32_t r : arch.conv.intArgRegs) defs.erase(r);
                    for (uint32_t r : arch.conv.scratchRegs) defs.erase(r);
                    break;
                case StmtKind::Store:
                    break;
            }
        }
    }
}

}  // namespace dc
