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
// for constant folding and rejected here rather than mis-split. A bare
// Reg or Imm address is its own base at offset 0 (Reg support is what
// lets the this-param proof see `lw vptr, 0(this)`).
bool splitBaseOffset(const ExprPtr& addr, ExprPtr& base, int64_t& off) {
    off = 0;
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Imm || addr->kind == Expr::Kind::Reg) {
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

// Attempts the constant-object vtable-slot proof for one Call under the
// register-resolved callee expression `resolved` (same-block reaching
// defs and certified cross-block defs already substituted by the
// caller). On success fills `out`.
bool tryVcallProof(const ExprPtr& resolved,
                   const ProgramView& elf,
                   const std::unordered_map<Addr, size_t>& apToVt,
                   const std::vector<VtableInfo>& vtables,
                   const ArchInfo& arch, VcallTarget& out) {
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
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

// ---------------------------------------------------------------------------
// Cross-block certified reaching-defs + clobber reachability — a compact
// port of PathEmu's certifyReg (src/ir_path_emu.cpp) restricted to what
// annotateVtableCalls needs. A register the same-block scan cannot
// resolve may still be substituted when exactly one assign reaches the
// use, that assign's block dominates the use block, and no clobbering
// statement sits between def and use. Only built on a clean CFG (no
// unknown indirect edges, no decode gap) so dominance really is
// dominance; anything else stays same-block-only.
// ---------------------------------------------------------------------------
struct VcallFlow {
    static constexpr int kMaxBlocks = 1024;
    static constexpr size_t kMaxRegion = 2048;

    const Function& fn;
    const ArchInfo& arch;
    int n = 0;
    bool tried = false;
    bool usable = false;
    std::vector<std::vector<int>> preds, succs;
    std::vector<char> reachable;
    int domWords = 0;
    std::vector<std::vector<uint64_t>> dom;
    bool domDone = false;
    mutable std::unordered_map<int, std::vector<char>> reachCache;

    VcallFlow(const Function& f, const ArchInfo& a) : fn(f), arch(a) {}

    void build() {
        if (tried) return;
        tried = true;
        n = static_cast<int>(fn.blocks.size());
        if (n == 0 || n > kMaxBlocks) return;
        // Same cleanliness bar as PathEmu::computeGuardsOk: a non-switch
        // IndirectJump has unknown successors that could bypass any
        // dominator, and a decode gap means blocks (and edges) are
        // missing entirely.
        if (fn.decodeHaltPc != 0) return;
        for (const auto& b : fn.blocks) {
            if (b.term.kind == TermKind::IndirectJump && !b.term.isSwitch)
                return;
        }
        // succ entries are block ids; map them to positions. Hand-built
        // IR keeps id == position, and the positional fallback covers
        // the same convention when ids are unset.
        std::unordered_map<int, int> posOfId;
        for (int i = 0; i < n; ++i)
            if (fn.blocks[i].id >= 0) posOfId[fn.blocks[i].id] = i;
        auto posOf = [&](int sid) -> int {
            const auto it = posOfId.find(sid);
            if (it != posOfId.end()) return it->second;
            return (sid >= 0 && sid < n) ? sid : -1;
        };
        preds.assign(n, {});
        succs.assign(n, {});
        for (int i = 0; i < n; ++i) {
            for (int sid : fn.blocks[i].succ) {
                const int s = posOf(sid);
                if (s < 0) continue;
                succs[i].push_back(s);
                preds[s].push_back(i);
            }
        }
        const int entry = (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
        reachable.assign(n, 0);
        std::vector<int> wl{entry};
        reachable[entry] = 1;
        for (size_t h = 0; h < wl.size(); ++h) {
            for (int s : succs[wl[h]])
                if (!reachable[s]) {
                    reachable[s] = 1;
                    wl.push_back(s);
                }
        }
        usable = true;
    }

    // Dominator bitsets over block positions (PathEmu::computeDom).
    void ensureDom() {
        if (domDone) return;
        domDone = true;
        domWords = (n + 63) / 64;
        dom.assign(n, std::vector<uint64_t>(domWords, 0));
        const int entry = (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
        std::vector<uint64_t> all(domWords, 0);
        for (int i = 0; i < n; ++i)
            if (reachable[i]) all[i >> 6] |= uint64_t{1} << (i & 63);
        for (int i = 0; i < n; ++i) {
            if (!reachable[i]) continue;
            dom[i] = (i == entry) ? std::vector<uint64_t>(domWords, 0) : all;
            dom[i][i >> 6] |= uint64_t{1} << (i & 63);
        }
        bool changed = true;
        for (int iter = 0; iter < n && changed; ++iter) {
            changed = false;
            for (int b = 0; b < n; ++b) {
                if (!reachable[b] || b == entry) continue;
                std::vector<uint64_t> acc = all;
                bool first = true;
                for (int p : preds[b]) {
                    if (!reachable[p]) continue;
                    if (first) {
                        acc = dom[p];
                        first = false;
                    } else {
                        for (int w = 0; w < domWords; ++w)
                            acc[w] &= dom[p][w];
                    }
                }
                if (first) acc.assign(domWords, 0);
                acc[b >> 6] |= uint64_t{1} << (b & 63);
                if (acc != dom[b]) {
                    dom[b] = std::move(acc);
                    changed = true;
                }
            }
        }
    }

    // Proper-dominator membership: d dominates b (d != b), both reachable.
    bool dominates(int d, int b) {
        if (d == b || d < 0 || b < 0 || d >= n || b >= n) return false;
        if (!reachable[d] || !reachable[b]) return false;
        ensureDom();
        return (dom[b][d >> 6] >> (d & 63)) & 1;
    }

    // Blocks that can reach `b` (inclusive), over the position CFG.
    const std::vector<char>& reachTo(int b) const {
        const auto it = reachCache.find(b);
        if (it != reachCache.end()) return it->second;
        std::vector<char> r(n, 0);
        std::vector<int> wl{b};
        r[b] = 1;
        for (size_t h = 0; h < wl.size(); ++h) {
            for (int p : preds[wl[h]])
                if (!r[p]) {
                    r[p] = 1;
                    wl.push_back(p);
                }
        }
        return reachCache.emplace(b, std::move(r)).first->second;
    }

    // True when stmt clobbers/defines leaf reg r (PathEmu::stmtKillsReg).
    bool stmtKillsReg(const Stmt& s, uint32_t r) const {
        if (s.kind == StmtKind::Assign) return s.dst == r;
        if (s.kind == StmtKind::Call) return isCallerSaved(r, arch);
        if (s.kind == StmtKind::Syscall)
            return arch.conv.isArgReg(r) || arch.conv.isScratchReg(r);
        return false;
    }

    // Certifies that reg r has a single reaching definition dominating
    // the use point — PathEmu::certifyReg verbatim semantics.
    bool certifyReg(uint32_t r, int useBlock, int prefixEnd,
                    ExprPtr& defOut) {
        if (!usable || r == arch.conv.zeroReg || useBlock < 0 ||
            useBlock >= n)
            return false;
        const std::vector<char>& reach = reachTo(useBlock);
        // Locate the unique assign block inside the reach set.
        int defBlock = -1;
        size_t defIdx = 0;
        ExprPtr defVal;
        int assignBlocks = 0;
        for (int b = 0; b < n; ++b) {
            if (!reach[b]) continue;
            bool has = false;
            size_t last = 0;
            ExprPtr val;
            for (size_t i = 0; i < fn.blocks[b].stmts.size(); ++i) {
                const Stmt& s = fn.blocks[b].stmts[i];
                if (s.kind == StmtKind::Assign && s.dst == r) {
                    has = true;
                    last = i;
                    val = s.value;
                }
            }
            if (!has) continue;
            ++assignBlocks;
            if (assignBlocks > 1) return false;
            defBlock = b;
            defIdx = last;
            defVal = val;
        }
        if (assignBlocks != 1 || defBlock < 0) return false;
        if (!dominates(defBlock, useBlock)) return false;
        // Within the def block, nothing after the assign may clobber r.
        const auto& dstmts = fn.blocks[defBlock].stmts;
        for (size_t i = defIdx + 1; i < dstmts.size(); ++i)
            if (stmtKillsReg(dstmts[i], r)) return false;
        // Within the use block prefix, nothing may clobber/define r.
        const auto& ustmts = fn.blocks[useBlock].stmts;
        const int pe = std::min<int>(prefixEnd,
                                     static_cast<int>(ustmts.size()));
        for (int i = 0; i < pe; ++i)
            if (stmtKillsReg(ustmts[i], r)) return false;
        // Between def and use: every block reachable from the def that can
        // still reach the use must not clobber r.
        std::unordered_set<int> between;
        {
            std::vector<int> wl;
            for (int s : succs[defBlock])
                if (s != defBlock && reach[s]) {
                    between.insert(s);
                    wl.push_back(s);
                }
            for (size_t h = 0; h < wl.size() &&
                 between.size() <= kMaxRegion;
                 ++h) {
                for (int s : succs[wl[h]])
                    if (!between.count(s) && s != defBlock && reach[s]) {
                        between.insert(s);
                        wl.push_back(s);
                    }
            }
            if (between.size() > kMaxRegion) return false;
        }
        for (int b : between) {
            if (b == useBlock) continue;  // prefix already checked
            for (const auto& s : fn.blocks[b].stmts)
                if (stmtKillsReg(s, r)) return false;
        }
        defOut = defVal;
        return true;
    }

    // Substitutes certified single-def registers inside `e` — the
    // PathEmu::substituteCertified analogue. Returns `e` unchanged when
    // nothing certifies (or the flow is unusable).
    ExprPtr substituteCertified(const ExprPtr& e, int useBlock,
                                int prefixEnd) {
        if (!e || !usable) return e;
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        std::unordered_map<uint32_t, ExprPtr> cdefs;
        for (uint32_t r : reads) {
            ExprPtr d;
            if (certifyReg(r, useBlock, prefixEnd, d)) cdefs[r] = d;
        }
        if (cdefs.empty()) return e;
        return resolveRegExprs(e, cdefs);
    }

    // Blocks reachable via >=1 CFG edge from any block flagged in
    // `hasClobber` (block granularity — callers add the same-block
    // prefix check for statement precision). A clobber block that is
    // itself on a cycle lands in the result through its own successors,
    // so a loop re-entering it counts as poisoned.
    std::vector<char> reachFromClobbers(
        const std::vector<char>& hasClobber) const {
        std::vector<char> out(n, 0);
        std::vector<int> wl;
        for (int c = 0; c < n; ++c) {
            if (!hasClobber[c]) continue;
            for (int s : succs[c])
                if (!out[s]) {
                    out[s] = 1;
                    wl.push_back(s);
                }
        }
        for (size_t h = 0; h < wl.size(); ++h) {
            for (int s : succs[wl[h]])
                if (!out[s]) {
                    out[s] = 1;
                    wl.push_back(s);
                }
        }
        return out;
    }
};

// True when `e` is exactly `thisReg` or `thisReg + 0` (either operand
// order) — the address of the vptr slot for an Itanium-style `this`.
// Mirrors attributeThisType's isThisVptrAddr (src/rtti.cpp).
bool isThisVptrAddr(const ExprPtr& e, uint32_t thisReg) {
    if (!e) return false;
    if (e->kind == Expr::Kind::Reg) return e->reg == thisReg;
    if (e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add) return false;
    const auto isReg = [&](const ExprPtr& x) {
        return x && x->kind == Expr::Kind::Reg && x->reg == thisReg;
    };
    const auto isZero = [&](const ExprPtr& x) {
        return x && x->kind == Expr::Kind::Imm && x->imm == 0;
    };
    return (isReg(e->lhs) && isZero(e->rhs)) ||
           (isReg(e->rhs) && isZero(e->lhs));
}

// Attempts the this-param vtable-slot proof for one Call under the
// register-resolved callee expression `resolved`. Matches the dominant
// C++ shape
//     call * ( *this + slotOff )
// — the callee is a word load at a constant byte offset from a word
// load at offset 0 of the entry this-pointer register. `fnVts` lists
// the vtable indices whose decoded method slots target this very
// function: the class(es) `this` provably belongs to. Every matching
// slot yields a CANDIDATE VcallTarget (proven=false, appended to `out`):
// the object's dynamic type may be a subclass overriding the slot (or a
// secondary-vtable layout), so the stored target word is never a
// must-fact. The caller is responsible for the this-register safety
// proof (unredefined entry param, no clobbering call/syscall on any
// path to the use).
void tryThisVcallProof(const ExprPtr& resolved, uint32_t thisReg,
                       const std::vector<int>& fnVts,
                       const std::vector<VtableInfo>& vtables,
                       const ProgramView& elf, const ArchInfo& arch,
                       std::vector<VcallTarget>& out) {
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    if (!resolved || resolved->kind != Expr::Kind::Load ||
        resolved->width != wb || resolved->fpSize != 0 || fnVts.empty())
        return;
    ExprPtr slotBase;
    int64_t slotOff = 0;
    if (!splitBaseOffset(resolved->lhs, slotBase, slotOff) || slotOff < 0 ||
        !slotBase)
        return;
    // The vptr producer must itself be a word load through `this`+0.
    if (slotBase->kind != Expr::Kind::Load ||
        slotBase->width != wb || slotBase->fpSize != 0 ||
        !isThisVptrAddr(slotBase->lhs, thisReg))
        return;
    for (int vi : fnVts) {
        const VtableInfo& vt = vtables[static_cast<size_t>(vi)];
        for (const VtableInfo::Method& m : vt.methods) {
            const int64_t delta =
                static_cast<int64_t>(m.slotAddr) -
                static_cast<int64_t>(vt.addressPoint);
            if (delta != slotOff || m.target == 0 ||
                !elf.isExecutableAddress(m.target))
                continue;
            VcallTarget hit;
            hit.target = m.target;
            hit.name = vtableSlotDisplayName(vt, m);
            hit.proven = false;
            bool dup = false;
            for (const VcallTarget& h : out)
                if (h.target == hit.target && h.name == hit.name &&
                    h.proven == hit.proven) {
                    dup = true;
                    break;
                }
            if (!dup) out.push_back(std::move(hit));
        }
    }
}

// Per-thread memo of the vtable method-target -> vtable-index map used
// for this-param attribution. emitProgram invokes annotateVtableCalls
// once per function against the same VtableInfo vector; rebuilding the
// index per call would be O(functions x slots). Keyed on the vector's
// address and size — callers treat `vtables` as read-only inventory
// output (dc::collectVtables), so identity is stable across a program
// emission.
struct VtTargetIndex {
    const std::vector<VtableInfo>* vts = nullptr;
    size_t size = 0;
    std::unordered_map<Addr, std::vector<int>> targetToVts;
};

const std::unordered_map<Addr, std::vector<int>>& vtableTargetIndex(
    const std::vector<VtableInfo>& vtables) {
    thread_local VtTargetIndex cache;
    if (cache.vts != &vtables || cache.size != vtables.size()) {
        cache.vts = &vtables;
        cache.size = vtables.size();
        cache.targetToVts.clear();
        for (size_t i = 0; i < vtables.size(); ++i)
            for (const VtableInfo::Method& m : vtables[i].methods)
                if (m.target != 0)
                    cache.targetToVts[m.target].push_back(
                        static_cast<int>(i));
    }
    return cache.targetToVts;
}

}  // namespace

// Vtable devirtualization annotation (see emit_internal.hpp). Two
// proofs run per indirect Call, in order:
//
//   1. Constant-object vtable slot (tryVcallProof): the callee register
//      resolves to a word load at a constant offset from a pointer
//      whose loaded word equals a discovered vtable address point —
//      Imm vptr constant or image-read vptr word (read-only bytes =
//      proven, writable bytes = candidate). Two evidence tiers
//      (Stmt::vcallTargets::proven): must-facts and clearly-marked
//      candidates.
//
//   2. This-param vtable slot (tryThisVcallProof): the callee resolves
//      to `*(*this + slotOff)` — a word load at a constant offset from
//      a word load at offset 0 of the entry this-pointer register —
//      and this function is itself a decoded method target of one or
//      more vtables, so `this` provably belongs to those classes. Every
//      match is a CANDIDATE (proven=false): the dynamic type may be a
//      subclass overriding the slot. Enabled only on a clean CFG with
//      the this register never redefined and no clobbering
//      call/syscall able to reach the use — see the safety argument at
//      the thisOk computation below.
//
// Register resolution combines the same-block reaching-def scan
// (PathEmu's transfer model) with certified cross-block single
// definitions (VcallFlow::certifyReg, tried only when the in-block
// proofs fail). Anything still ambiguous — unmapped/NOBITS object
// words, multiply-defined or clobbered registers, non-vtable loads,
// non-constant object addresses — stays unannotated.
void annotateVtableCalls(Function& fn, const ProgramView& elf,
                         const std::vector<VtableInfo>& vtables,
                         const ArchInfo& arch) {
    // Cleared unconditionally first (same contract as
    // annotateIndirectCallTargets): a re-emitted Function must never
    // carry stale vcall sets even when this run has no vtable data.
    for (auto& b : fn.blocks)
        for (auto& s : b.stmts)
            if (s.kind == StmtKind::Call) s.vcallTargets.clear();
    if (vtables.empty() || fn.blocks.empty()) return;
    // addressPoint -> vtable index; first record wins on duplicates,
    // matching vtableFunctionNames' first-attribution-wins rule.
    std::unordered_map<Addr, size_t> apToVt;
    for (size_t i = 0; i < vtables.size(); ++i)
        if (vtables[i].addressPoint != 0)
            apToVt.emplace(vtables[i].addressPoint, i);

    VcallFlow flow(fn, arch);
    flow.build();

    // ---- this-param attribution setup ---------------------------------
    // The entry this-pointer is intArgRegAt(0) (a0 on the RISC-V psABI).
    // It may be used for the `*(*this + off)` proof only when:
    //   * it is never the destination of an Assign anywhere in fn —
    //     a redefined a0 is no longer provably the entry argument;
    //   * the CFG is clean enough for clobber reachability (flow.usable);
    //   * this function is a decoded vtable method target, giving the
    //     class attribution fnVts.
    uint32_t thisReg = 0;
    if (!arch.conv.intArgRegs.empty()) thisReg = arch.conv.intArgRegAt(0);
    std::vector<int> fnVts;
    bool thisParamEnabled = false;
    if (thisReg != 0 && thisReg != arch.conv.zeroReg && flow.usable) {
        bool redefined = false;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst == thisReg) {
                    redefined = true;
                    break;
                }
            }
            if (redefined) break;
        }
        if (!redefined) {
            // vtable method target -> vtable indices claiming fn.address.
            const auto& targetToVts = vtableTargetIndex(vtables);
            const auto it = targetToVts.find(fn.address);
            if (it != targetToVts.end()) fnVts = it->second;
            std::sort(fnVts.begin(), fnVts.end());
            fnVts.erase(std::unique(fnVts.begin(), fnVts.end()),
                        fnVts.end());
            thisParamEnabled = !fnVts.empty();
        }
    }
    // Clobber predicate for the this register: Call kills it when it is
    // caller-saved; Syscall kills the argument+scratch set (the IR's
    // syscall clobber model, mirroring syscallClobbers).
    const auto clobbersThis = [&](const Stmt& s) -> bool {
        if (s.kind == StmtKind::Call) return isCallerSaved(thisReg, arch);
        if (s.kind == StmtKind::Syscall)
            return arch.conv.isArgReg(thisReg) ||
                   arch.conv.isScratchReg(thisReg);
        return false;
    };
    // postClobber[b]: some clobbering statement can execute before
    // block b's statements on a path (a clobber block reaching b via
    // >=1 edge, incl. cycles). Combined with the same-block prefix
    // check during the scan this yields the thisOk test below.
    std::vector<char> postClobber;
    if (thisParamEnabled) {
        std::vector<char> hasClobber(flow.n, 0);
        for (int i = 0; i < flow.n; ++i)
            for (const Stmt& s : fn.blocks[i].stmts)
                if (clobbersThis(s)) {
                    hasClobber[i] = 1;
                    break;
                }
        postClobber = flow.reachFromClobbers(hasClobber);
    }

    const int nb = static_cast<int>(fn.blocks.size());
    for (int bi = 0; bi < nb; ++bi) {
        auto& b = fn.blocks[bi];
        // Same-block reaching defs, mirroring PathEmu's transfer: an
        // Assign records its value, Call/Syscall drop clobbered
        // registers.
        std::unordered_map<uint32_t, ExprPtr> defs;
        // True while no this-clobbering statement has been seen earlier
        // in THIS block. Cross-block clobbers are covered by postClobber.
        bool thisLivePrefix = true;
        int si = 0;
        for (auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind != Expr::Kind::Imm) {
                const ExprPtr resolved = resolveRegExprs(s.callee, defs);
                std::vector<VcallTarget> hits;
                VcallTarget hit;
                if (tryVcallProof(resolved, elf, apToVt, vtables, arch,
                                  hit))
                    hits.push_back(std::move(hit));
                // thisOk: the entry this-pointer must still hold `this`
                // at every point the `*this` vptr load could execute.
                // The load's def either precedes the call in this block
                // (thisLivePrefix covers it) or dominates the call block
                // (certified defs only), so "no clobber reaches the call
                // site" covers both: a clobber reaching the call site
                // also reaches the dominating def site, and any clobber
                // before the def site would reach the call site through
                // it. Sound because thisReg is never redefined — its
                // value is the entry argument unless a call/syscall
                // clobbered it.
                const bool thisOk =
                    thisParamEnabled && thisLivePrefix &&
                    (postClobber.empty() || !postClobber[bi]);
                if (thisOk)
                    tryThisVcallProof(resolved, thisReg, fnVts, vtables,
                                      elf, arch, hits);
                // Cross-block certified defs: only when the same-block
                // proofs found nothing (keeps the common case cheap).
                if (hits.empty() && flow.usable) {
                    const ExprPtr cx =
                        flow.substituteCertified(resolved, bi, si);
                    if (cx.get() != resolved.get()) {
                        VcallTarget hit2;
                        if (tryVcallProof(cx, elf, apToVt, vtables, arch,
                                          hit2))
                            hits.push_back(std::move(hit2));
                        if (thisOk)
                            tryThisVcallProof(cx, thisReg, fnVts,
                                              vtables, elf, arch, hits);
                    }
                }
                for (VcallTarget& h : hits) {
                    bool dup = false;
                    for (const VcallTarget& e : s.vcallTargets)
                        if (e.target == h.target && e.name == h.name &&
                            e.proven == h.proven) {
                            dup = true;
                            break;
                        }
                    if (!dup && s.vcallTargets.size() < 8)
                        s.vcallTargets.push_back(std::move(h));
                }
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
            if (thisParamEnabled && thisLivePrefix && clobbersThis(s))
                thisLivePrefix = false;
            ++si;
        }
    }
}

}  // namespace dc
