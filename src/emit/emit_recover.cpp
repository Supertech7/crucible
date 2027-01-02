#include "emit_internal.hpp"

#include "dc/perf.hpp"

#include "dc/demangle.hpp"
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
    PERF_SCOPE(dc::perf::specSplit);
    const auto ptrCount = [](const std::unordered_map<uint32_t, std::string>& types) {
        size_t n = 0;
        for (const auto& kv : types)
            if (kv.second.find('*') != std::string::npos) ++n;
        return n;
    };
    std::unordered_set<uint32_t> blocked;
    // ptrBlocked is a pure output: the returned type map is identical to
    // what a nullptr-blocked recomputation would produce, so reuse it as
    // typesBefore instead of paying a second full inference.
    const auto typesBefore = inferRegTypes(fn, callReturns, callParams, &blocked, arch, rustFp);
    if (blocked.empty()) return;
    if (dc::perf::enabled()) dc::perf::specFullPath.fetch_add(1, std::memory_order_relaxed);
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
        if (dc::perf::enabled()) dc::perf::specKept.fetch_add(1, std::memory_order_relaxed);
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
    if (finalInfos) {
        const auto fit = finalInfos->find(addr);
        if (fit != finalInfos->end()) return &fit->second;
    }
    const auto it = infos.find(addr);
    if (it != infos.end()) return &it->second;
    // Frozen program-wide snapshot fallback: any target the serial scan
    // recovered is served from the shared entries instead of recomputing
    // the callee pipeline in this local cache. Placed before the recursion
    // guard on purpose — a complete serially recovered entry is strictly
    // better than the unknown a cyclic in-progress query would produce,
    // and identical to what constructor seeding would have copied.
    if (sharedInfos && addr != sharedExclude) {
        const auto sit = sharedInfos->find(addr);
        if (sit != sharedInfos->end()) {
            if (dc::perf::enabled()) dc::perf::snapshotHits.fetch_add(1, std::memory_order_relaxed);
            return &infos.emplace(addr, sit->second).first->second;
        }
    }
    if (!active.insert(addr).second) {
        static const Info unknown;
        return &unknown;
    }
    PERF_SCOPE(dc::perf::calleeInfo);
    if (dc::perf::enabled()) dc::perf::calleeInfoMisses.fetch_add(1, std::memory_order_relaxed);
    Info result;
    const ElfSymbol* sym = elf.functionAt(addr);
    const bool exactSymbol = sym && sym->value == addr;
    const bool inProgram = programFunctions && programFunctions->count(addr);
    // Whole-program emission discovers raw-image callees that are not in
    // the underlying symbol view (ImageProgramView::discoveredSymbols is
    // intentionally empty). Those functions are still authoritative program
    // entries, so do not gate the programFunctions fast path on functionAt;
    // doing so makes callers clamp to a callee prototype their constructor
    // could not query.
    if (exactSymbol || inProgram) {
        {
            std::optional<Function> fn;
            if (programFunctions) {
                if (const auto pit = programFunctions->find(addr);
                    pit != programFunctions->end()) {
                    fn = *pit->second;
                }
            }
            if (!fn && exactSymbol) {
                if (auto built = buildFunction(elf, *sym)) {
                    fn = std::move(*built);
                    resolveIndirectCallTargets(*fn, elf, nullptr, ai);
                    prepareCalls(*fn, elf, ai, arityCache);
                    simplifyFunction(*fn, ai);
                    // Post-simplify rerun (same rationale as the
                    // pipeline build path): simplified guard shapes let
                    // table dispatches resolve where raw x64 flag forms
                    // could not; self-gated on remaining indirect calls.
                    resolveIndirectCallTargets(*fn, elf, nullptr, ai);
                    foldConstDataLoads(*fn, elf, nullptr, ai);
                    recoverFrame(*fn, ai);
                    // Match emitProgram's signature-relevant transforms so the
                    // cached signature agrees with the emitted prototype/body:
                    // CSE and tail-call folding run there before type analysis.
                    eliminateCommonSubexprs(*fn, ai);
                    eliminateCrossBlockCse(*fn, ai);
                    foldTailCallArgs(*fn, ai);
                }
            }
            if (fn) {
                if (dc::perf::enabled()) dc::perf::computeWithFn.fetch_add(1, std::memory_order_relaxed);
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
    if (dc::perf::enabled() && !result.ok) dc::perf::computeEmpty.fetch_add(1, std::memory_order_relaxed);
    if (overrides) {
        if (const auto oit = overrides->find(addr);
            oit != overrides->end()) {
            const SigOverride& o = oit->second;
            result.ok = true;
            result.returnsValue = o.returnsValue;
            if (o.hasRetType) result.retType = scalarType(o.retType);
            if (o.hasParams) {
                result.params.clear();
                result.regTypes.clear();
                for (size_t i = 0; i < o.params.size() && i < 8; ++i) {
                    result.params.push_back(o.params[i]);
                    result.regTypes[ai.conv.intArgRegAt(static_cast<int>(i))] =
                        o.params[i];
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
// Reg, Imm, or Load address is its own base at offset 0 (Reg support is
// what lets the this-param proof see `lw vptr, 0(this)`; Load support
// lets slot-0 calls `call *(vptr)` — vptr + 0 folds to the bare vptr
// load — reach the proofs instead of being rejected for lacking an
// Add).
bool splitBaseOffset(const ExprPtr& addr, ExprPtr& base, int64_t& off) {
    off = 0;
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Imm || addr->kind == Expr::Kind::Reg ||
        addr->kind == Expr::Kind::Load) {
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

struct ThunkResolver;
void vcallMethodHit(const VtableInfo& vt, const VtableInfo::Method& m,
                    const ProgramView& elf, ThunkResolver& thunks,
                    bool proven, VcallTarget& out);

// Attempts the constant-object vtable-slot proof for one Call under the
// register-resolved callee expression `resolved` (same-block reaching
// defs and certified cross-block defs already substituted by the
// caller). On success fills `out`.
bool tryVcallProof(const ExprPtr& resolved,
                   const ProgramView& elf,
                   const std::unordered_map<Addr, size_t>& apToVt,
                   const std::vector<VtableInfo>& vtables,
                   const ArchInfo& arch, ThunkResolver& thunks,
                   VcallTarget& out) {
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
            vcallMethodHit(vt, m, elf, thunks, proven, out);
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
        if (s.kind == StmtKind::Syscall) {
            std::unordered_set<uint32_t> sysDefs;
            collectSyscallDefs(s.syscallNum, sysDefs, arch);
            return sysDefs.count(r) != 0;
        }
        return false;
    }

    // A certified definition plus WHERE it sits, for callers that need
    // the def's program point (vptr-store promotion orders the vptr
    // load against the store, not just the call).
    struct CertDef {
        ExprPtr expr;
        int block = -1;
        int stmt = -1;
    };

    // Certifies that reg r has a single reaching definition dominating
    // the use point — PathEmu::certifyReg verbatim semantics. When
    // defBlockOut/defIdxOut are non-null they receive the definition's
    // position (block index, statement index).
    bool certifyReg(uint32_t r, int useBlock, int prefixEnd,
                    ExprPtr& defOut, int* defBlockOut = nullptr,
                    size_t* defIdxOut = nullptr) {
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
        if (defBlockOut) *defBlockOut = defBlock;
        if (defIdxOut) *defIdxOut = defIdx;
        return true;
    }

    // certifyReg plus the definition's position, for vptr-store
    // promotion's load-position proof.
    bool certifyRegPos(uint32_t r, int useBlock, int prefixEnd,
                       CertDef& out) {
        ExprPtr e;
        int b = -1;
        size_t i = 0;
        if (!certifyReg(r, useBlock, prefixEnd, e, &b, &i)) return false;
        out.expr = std::move(e);
        out.block = b;
        out.stmt = static_cast<int>(i);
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

// `e` is a compile-time integer constant (Imm, or Add/Sub of
// constants) -> its value, else false. Used for this-adjustment deltas.
bool immConst(const ExprPtr& e, int64_t& v, int depth = 0) {
    if (!e || depth > 8) return false;
    if (e->kind == Expr::Kind::Imm) {
        v = e->imm;
        return true;
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Add || e->binOp == BinOp::Sub)) {
        int64_t a = 0, b = 0;
        if (!immConst(e->lhs, a, depth + 1) ||
            !immConst(e->rhs, b, depth + 1))
            return false;
        v = e->binOp == BinOp::Add ? a + b : a - b;
        return true;
    }
    return false;
}

// `e` denotes `thisReg + K` for a compile-time constant K (K may be
// negative; nested Add/Sub of constants folds). Bare `thisReg` gives
// K == 0. Anything else — a different base, a non-constant offset, a
// non-this register — returns false. The caller guarantees thisReg is
// the unredefined entry this-pointer.
bool thisVptrOffset(const ExprPtr& e, uint32_t thisReg, int64_t& k,
                    int depth = 0) {
    if (!e || depth > 8) return false;
    if (e->kind == Expr::Kind::Reg) {
        if (e->reg != thisReg) return false;
        k = 0;
        return true;
    }
    if (e->kind != Expr::Kind::Bin) return false;
    int64_t a = 0, b = 0;
    if (e->binOp == BinOp::Add) {
        if (thisVptrOffset(e->lhs, thisReg, a, depth + 1) &&
            immConst(e->rhs, b)) {
            k = a + b;
            return true;
        }
        if (thisVptrOffset(e->rhs, thisReg, b, depth + 1) &&
            immConst(e->lhs, a)) {
            k = a + b;
            return true;
        }
        return false;
    }
    if (e->binOp == BinOp::Sub &&
        thisVptrOffset(e->lhs, thisReg, a, depth + 1) &&
        immConst(e->rhs, b)) {
        k = a - b;
        return true;
    }
    return false;
}

// Compile-time constant address evaluation (Imm plus Add/Sub of
// constants), masked to the address width. Used to key absolute-object
// vptr stores and loads.
bool constAddrEval(const ExprPtr& e, const ArchInfo& arch, uint64_t& out,
                   int depth = 0) {
    if (!e || depth > 8) return false;
    if (e->kind == Expr::Kind::Imm) {
        out = maskAddr(static_cast<Addr>(e->imm), arch);
        return true;
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Add || e->binOp == BinOp::Sub)) {
        uint64_t a = 0, b = 0;
        if (!constAddrEval(e->lhs, arch, a, depth + 1) ||
            !constAddrEval(e->rhs, arch, b, depth + 1))
            return false;
        out = maskAddr(static_cast<Addr>(e->binOp == BinOp::Add ? a + b
                                                                 : a - b),
                       arch);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// v3: secondary vptrs, this-adjustment thunks, vptr-store promotion.
// ---------------------------------------------------------------------------

// Signed offset-to-top word of an Itanium-layout vtable: the
// pointer-sized value at addressPoint - 2*ptrBytes (primary vtables
// carry 0; secondary-vtable groups carry the negated subobject offset).
// nullopt when the word is unreadable or the layout does not fit.
std::optional<int64_t> vtableOffsetToTop(const ProgramView& elf,
                                         const VtableInfo& vt,
                                         const ArchInfo& arch) {
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    if (vt.addressPoint < 2 * static_cast<Addr>(wb)) return std::nullopt;
    uint64_t raw = 0;
    if (!readAddrWord(elf, vt.addressPoint - 2 * static_cast<Addr>(wb),
                      wb, raw))
        return std::nullopt;
    if (wb == 4) return static_cast<int64_t>(static_cast<int32_t>(raw));
    return static_cast<int64_t>(raw);
}

// True when two located vtables plausibly belong to the same class's
// vtable group (Itanium emits one group per base subobject; every group
// of a class shares its typeinfo object — and thus typeInfoAddr — and
// class spelling). Used to find a class's SECONDARY vtables from a
// primary-vtable attribution.
bool sameVtableGroup(const VtableInfo& a, const VtableInfo& b) {
    if (a.typeInfoAddr != 0 && a.typeInfoAddr == b.typeInfoAddr)
        return true;
    return !a.className.empty() && a.className == b.className;
}

// This-adjustment thunk resolution. Secondary-vtable slots (and some
// primary ones) point at tiny trampolines that adjust the this-pointer
// by a constant and tail-jump to the real method. Decoding the slot
// target and recognizing that shape lets the annotation name the REAL
// method instead of the positional slot spelling. Per-call cache: a
// thunk is decoded once per annotateVtableCalls run.
struct ThunkResolver {
    const ProgramView& elf;
    const ArchInfo& arch;
    // Vtable inventory for jalr-thunk proofs (virtual dispatches inside
    // a thunk resolve against the owner vtable's group; GOT-style
    // loaded targets may name a known slot target). Set by
    // annotateVtableCalls before first use.
    const std::vector<VtableInfo>* vtables = nullptr;
    // slot target -> (owner vtable, real target); 0 = not a thunk. The
    // owner is part of the key because a jalr thunk's virtual dispatch
    // resolves against the class of the vtable that contained it.
    std::unordered_map<Addr, std::unordered_map<const VtableInfo*, Addr>>
        cache;

    // Returns the real method address `a` tail-jumps to through any
    // chain of thunks, or 0 when `a` is not a recognized thunk.
    // `owner` is the vtable whose slot named `a` (null when unknown) —
    // only used by the jalr virtual-dispatch proof.
    Addr resolve(Addr a, const VtableInfo* owner = nullptr) {
        auto& per = cache[a];
        const auto it = per.find(owner);
        if (it != per.end()) return it->second;
        Addr r = decodeChain(a, owner);
        per.emplace(owner, r);
        return r;
    }

private:
    // One thunk step: returns the tail-jump target when `a` decodes to
    // "optional argument-adjust assigns; unconditional transfer to the
    // real method". v4 generalizes v3's single-block shape: the body
    // may span several basic blocks joined by unconditional Jumps
    // (this += K in one block, the tail jump in another), and the
    // terminal may be a jalr IndirectJump resolved by jalrThunkTarget.
    // Kept deliberately strict so ordinary functions never qualify:
    // every statement must be an Assign, argument registers other than
    // the this-register may only be written by a pure `reg +/- const`
    // self-adjustment (secondary-base thunks nudging a1..a7), a
    // this-register write must be `this +/- const`, and no conditional
    // branch, call, or store may appear anywhere on the chain.
    Addr thunkStep(Addr a, const VtableInfo* owner) {
        if (a == 0) return 0;
        const ElfSymbol* sym = elf.functionAt(a);
        if (!sym || sym->value != a) return 0;
        // Thunks are a handful of instructions; a large extent means a
        // real function body — skip the decode entirely.
        if (functionEnd(elf, *sym) - a > 2048) return 0;
        auto fn = buildFunction(elf, *sym);
        if (!fn || fn->blocks.empty()) return 0;
        const uint32_t thisReg = arch.conv.intArgRegAt(0);
        if (thisReg == 0 || thisReg == arch.conv.zeroReg) return 0;

        // Block lookup by start address for the unconditional-Jump
        // chain walk.
        std::unordered_map<Addr, int> blockAt;
        for (int i = 0; i < static_cast<int>(fn->blocks.size()); ++i)
            blockAt[fn->blocks[i].start] = i;
        const auto entryIt = blockAt.find(a);
        if (entryIt == blockAt.end()) return 0;
        const Addr fend = functionEnd(elf, *sym);

        // Recorded intra-function predecessors (succ holds block
        // positions for buildFunction IR). A chain block must have
        // exactly one — the previous chain block — and the entry none:
        // a second recorded path into the body makes the reaching defs
        // ambiguous. Edges out of blocks unreachable from the entry
        // are recorded too, so dead code jumping into the chain is
        // caught here as well.
        const int nb = static_cast<int>(fn->blocks.size());
        std::vector<int> predCount(static_cast<size_t>(nb), 0);
        std::vector<int> pred(static_cast<size_t>(nb), -1);
        for (int i = 0; i < nb; ++i) {
            for (int s : fn->blocks[i].succ) {
                if (s < 0 || s >= nb) continue;
                ++predCount[s];
                pred[s] = i;
            }
        }

        // Reaching defs along the chain for jalr target resolution.
        // Only Assign statements survive the check below and the chain
        // is single-path, so last-write-wins is exact.
        std::unordered_map<uint32_t, ExprPtr> defs;
        std::unordered_set<int> seen;
        int bi = entryIt->second;
        int prevBi = -1;
        for (int steps = 0; steps < nb; ++steps) {
            if (!seen.insert(bi).second) return 0;  // loop: not a thunk
            if (prevBi < 0) {
                if (predCount[bi] != 0) return 0;
            } else if (predCount[bi] != 1 || pred[bi] != prevBi) {
                return 0;
            }
            const BasicBlock& blk = fn->blocks[bi];
            for (const Stmt& s : blk.stmts) {
                if (s.kind != StmtKind::Assign) return 0;
                if (s.dst == thisReg) {
                    int64_t d = 0;
                    if (!thisAdjustDelta(s.value, thisReg, d)) return 0;
                } else if (arch.conv.isArgReg(s.dst)) {
                    int64_t d = 0;
                    if (!thisAdjustDelta(s.value, s.dst, d)) return 0;
                }
                // Resolve each value through the defs BEFORE storing:
                // a reg reused as both load address and destination
                // (`lw t0, off(t0)`) would otherwise self-reference
                // and never reach the earlier def (e.g. the `lui`
                // feeding a GOT-style jalr thunk).
                if (s.dst != arch.conv.zeroReg)
                    defs[s.dst] = resolveRegExprs(s.value, defs);
            }
            const Terminator& t = blk.term;
            if (t.kind == TermKind::Jump) {
                const auto it = blockAt.find(t.target);
                if (it == blockAt.end()) return 0;
                prevBi = bi;
                bi = it->second;
                continue;
            }
            if (t.kind == TermKind::Fall) {
                // Unconditional fallthrough to the next block (the
                // CFG keeps Fall + a single succ edge).
                if (blk.succ.size() != 1) return 0;
                const int nx = blk.succ[0];
                if (nx < 0 || nx >= nb) return 0;
                prevBi = bi;
                bi = nx;
                continue;
            }
            if (t.kind == TermKind::TailCall)
                return (t.target != 0 &&
                        elf.isExecutableAddress(t.target))
                           ? t.target
                           : 0;
            if (t.kind == TermKind::IndirectJump && !t.cond &&
                !t.isSwitch) {
                const Addr r =
                    jalrThunkTarget(t.targetExpr, defs, thisReg, owner);
                if (r == 0) return 0;
                if (r >= a && r < fend) {
                    // A constant target inside the thunk's own extent
                    // is only meaningful as a jump to another chain
                    // block — mid-block or non-block addresses are
                    // not thunk transfers.
                    const auto bit = blockAt.find(r);
                    if (bit == blockAt.end()) return 0;
                    prevBi = bi;
                    bi = bit->second;
                    continue;
                }
                return r;
            }
            return 0;
        }
        return 0;
    }

    // `thisReg +/- const` as a Bin(Add|Sub) — validates (but does not
    // use) the adjustment amount. Also used for non-this argument
    // registers, where `thisReg` is the register being adjusted: the
    // base must be that same register, so only a pure self-relative
    // `dst = dst +/- K` qualifies.
    static bool thisAdjustDelta(const ExprPtr& e, uint32_t thisReg,
                                int64_t& delta) {
        if (!e || e->kind != Expr::Kind::Bin) return false;
        int64_t k = 0;
        if (!thisVptrOffset(e, thisReg, k)) return false;
        delta = k;
        return true;
    }

    // v4: jalr-terminated thunk. The terminator's target expression is
    // resolved through the chain's reaching defs, then accepted only in
    // three provable shapes:
    //   * Imm constant -> an executable address;
    //   * `*(const)` — a constant image address (GOT-style function
    //     pointer) whose word is a discovered function or a known
    //     vtable slot target;
    //   * `*(*(thisReg + K) + slot)` — a virtual dispatch inside the
    //     thunk, resolved against the owner vtable's group.
    // Every other shape (this-relative data loads, computed targets)
    // returns 0 — the slot spelling stands.
    Addr jalrThunkTarget(
        const ExprPtr& targetExpr,
        const std::unordered_map<uint32_t, ExprPtr>& defs,
        uint32_t thisReg, const VtableInfo* owner) {
        ExprPtr e = resolveRegExprs(targetExpr, defs);
        if (!e) return 0;
        const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
        if (e->kind == Expr::Kind::Imm) {
            const Addr t = maskAddr(static_cast<Addr>(e->imm), arch);
            return elf.isExecutableAddress(t) ? t : 0;
        }
        if (e->kind != Expr::Kind::Load || e->width != wb ||
            e->fpSize != 0)
            return 0;
        uint64_t obj = 0;
        if (constAddrEval(e->lhs, arch, obj)) {
            uint64_t w = 0;
            if (!readAddrWord(elf, obj, wb, w)) return 0;
            const Addr t = maskAddr(static_cast<Addr>(w), arch);
            if (!elf.isExecutableAddress(t)) return 0;
            const ElfSymbol* fs = elf.functionAt(t);
            if (fs && fs->value == t) return t;
            if (vtables) {
                for (const VtableInfo& vt : *vtables)
                    for (const VtableInfo::Method& m : vt.methods)
                        if (m.target == t &&
                            elf.isExecutableAddress(m.target))
                            return t;
            }
            return 0;
        }
        return virtualJalrTarget(e, thisReg, owner);
    }

    // `*(*(thisReg + K) + slotOff)` virtual dispatch inside a thunk:
    // the vptr word at (adjusted) this+K must come from a vtable in
    // the OWNER's group whose offset-to-top is -K (K == 0 -> the
    // primary vtable, offset-to-top 0). Exactly one matching method
    // slot may answer — ambiguity stays unresolved.
    Addr virtualJalrTarget(const ExprPtr& slotLoad, uint32_t thisReg,
                           const VtableInfo* owner) {
        if (!owner || !vtables) return 0;
        const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
        ExprPtr slotBase;
        int64_t slotOff = 0;
        if (!splitBaseOffset(slotLoad->lhs, slotBase, slotOff) ||
            slotOff < 0 || !slotBase)
            return 0;
        if (slotBase->kind != Expr::Kind::Load ||
            slotBase->width != wb || slotBase->fpSize != 0)
            return 0;
        int64_t k = 0;
        if (!thisVptrOffset(slotBase->lhs, thisReg, k)) return 0;
        Addr found = 0;
        bool ambiguous = false;
        for (const VtableInfo& vt : *vtables) {
            // The owner itself always belongs to its own group even
            // when both typeinfo links are empty (sameVtableGroup
            // needs one non-empty key).
            if (vt.addressPoint == 0 ||
                (vt.addressPoint != owner->addressPoint &&
                 !sameVtableGroup(*owner, vt)))
                continue;
            const auto ott = vtableOffsetToTop(elf, vt, arch);
            if (!ott || *ott != -k) continue;
            if (vt.typeInfoAddr != 0) {
                uint64_t tiw = 0;
                if (!readAddrWord(
                        elf,
                        vt.addressPoint - static_cast<Addr>(wb), wb,
                        tiw) ||
                    maskAddr(static_cast<Addr>(tiw), arch) !=
                        vt.typeInfoAddr)
                    continue;
            }
            for (const VtableInfo::Method& m : vt.methods) {
                const int64_t delta =
                    static_cast<int64_t>(m.slotAddr) -
                    static_cast<int64_t>(vt.addressPoint);
                if (delta != slotOff || m.target == 0 ||
                    !elf.isExecutableAddress(m.target))
                    continue;
                if (found != 0 && found != m.target) {
                    ambiguous = true;
                    break;
                }
                found = m.target;
            }
            if (ambiguous) break;
        }
        return ambiguous ? 0 : found;
    }

    Addr decodeChain(Addr a, const VtableInfo* owner) {
        Addr cur = a;
        bool any = false;
        for (int depth = 0; depth < 8; ++depth) {
            const Addr next = thunkStep(cur, owner);
            if (next == 0) break;
            if (next == cur) return 0;  // self-loop: not a thunk
            any = true;
            cur = next;
        }
        return any ? cur : 0;
    }
};

// Display name for a thunk-resolved real target: a cleanly demangling
// Itanium _Z method symbol wins ("A::foo"), mirroring
// vtable.cpp::symbolMethodName. Anything else yields "" so the caller
// falls back to the slot's own display spelling.
std::string thunkMethodName(const ProgramView& elf, Addr real) {
    const ElfSymbol* sym = elf.functionAt(real);
    if (!sym) return {};
    const std::string& s = sym->name;
    if (s.size() < 3 || s.rfind("_Z", 0) != 0) return {};
    std::string d = demangle(s);
    if (d == s || d.empty()) return {};
    const size_t paren = d.find('(');
    if (paren != std::string::npos) d.resize(paren);
    return d;
}

// Fills a VcallTarget for one decoded vtable method slot, resolving
// this-adjustment thunks through to the real method: `target` becomes
// the through-thunk address (what the slot semantically dispatches
// to) and `name` prefers the real method's demangled symbol over the
// slot's positional spelling.
void vcallMethodHit(const VtableInfo& vt, const VtableInfo::Method& m,
                    const ProgramView& elf, ThunkResolver& thunks,
                    bool proven, VcallTarget& out) {
    const Addr real = thunks.resolve(m.target, &vt);
    out.target = real != 0 ? real : m.target;
    out.proven = proven;
    std::string name;
    if (real != 0) name = thunkMethodName(elf, real);
    if (name.empty()) name = vtableSlotDisplayName(vt, m);
    out.name = std::move(name);
}

// The vptr slot a vcall loads through, in the two shapes the proofs
// recognize: `*(this + thisOff)` (dynamic this-pointer; requires the
// entry this-register to be stable) or `*(immObj)` (absolute object
// address).
struct VptrVa {
    bool isThis = false;
    int64_t thisOff = 0;    // byte offset of the vptr word from `this`
    uint64_t immObj = 0;    // absolute address of the vptr word
    int64_t slotOff = 0;    // byte offset of the method slot from the vptr
};

// Parses `resolved` (a register-resolved Call callee) as
// `Load( Load(vptrAddr) + slotOff )` where vptrAddr is `this + K`
// (thisStable required) or a constant object address. Returns nullopt
// for every other shape.
std::optional<VptrVa> parseVcallShape(const ExprPtr& resolved,
                                      bool thisStable, uint32_t thisReg,
                                      const ArchInfo& arch) {
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    if (!resolved || resolved->kind != Expr::Kind::Load ||
        resolved->width != wb || resolved->fpSize != 0)
        return std::nullopt;
    ExprPtr slotBase;
    int64_t slotOff = 0;
    if (!splitBaseOffset(resolved->lhs, slotBase, slotOff) || slotOff < 0 ||
        !slotBase)
        return std::nullopt;
    if (slotBase->kind != Expr::Kind::Load || slotBase->width != wb ||
        slotBase->fpSize != 0)
        return std::nullopt;
    VptrVa va;
    va.slotOff = slotOff;
    int64_t k = 0;
    if (thisStable &&
        thisVptrOffset(slotBase->lhs, thisReg, k)) {
        va.isThis = true;
        va.thisOff = k;
        return va;
    }
    uint64_t obj = 0;
    if (constAddrEval(slotBase->lhs, arch, obj)) {
        va.isThis = false;
        va.immObj = obj;
        return va;
    }
    return std::nullopt;
}

// One Store statement classified by a provable vptr-slot address:
// `this + K` (thisStores) or an absolute constant address (immStores).
struct VptrStoreEnt {
    int block = -1;
    int stmt = -1;
    uint32_t width = 0;   // bytes
    ExprPtr value;
};

struct VptrStoreIdx {
    bool built = false;
    std::unordered_map<int64_t, std::vector<VptrStoreEnt>> thisStores;
    std::unordered_map<uint64_t, std::vector<VptrStoreEnt>> immStores;
};

// Indexes every Store in `fn` by provable vptr-slot address. Stores
// whose address is neither `this + const` nor a constant are not
// indexed — they can still veto a promotion through the window scan.
void buildVptrStoreIdx(const Function& fn, const ArchInfo& arch,
                       bool thisStable, uint32_t thisReg,
                       VptrStoreIdx& idx) {
    idx.built = true;
    for (int b = 0; b < static_cast<int>(fn.blocks.size()); ++b) {
        const auto& stmts = fn.blocks[b].stmts;
        for (int i = 0; i < static_cast<int>(stmts.size()); ++i) {
            const Stmt& s = stmts[i];
            if (s.kind != StmtKind::Store || !s.addr) continue;
            VptrStoreEnt ent;
            ent.block = b;
            ent.stmt = i;
            ent.width = s.width;
            ent.value = s.value;
            int64_t k = 0;
            if (thisStable && thisVptrOffset(s.addr, thisReg, k)) {
                idx.thisStores[k].push_back(ent);
                continue;
            }
            uint64_t obj = 0;
            if (constAddrEval(s.addr, arch, obj))
                idx.immStores[obj].push_back(ent);
        }
    }
}

// True when store `s` (width `sw` bytes at address `addr` described by
// `va`) can write the vptr slot [va, va+wb). Anything not provably
// disjoint counts as overlapping — the conservative direction.
bool storeOverlapsVa(const Stmt& s, const VptrVa& va, unsigned wb,
                     uint32_t thisReg, const ArchInfo& arch) {
    if (s.width == 0) return true;
    const uint64_t sw = s.width;
    if (va.isThis) {
        int64_t c = 0;
        if (!thisVptrOffset(s.addr, thisReg, c)) return true;
        // [c, c+sw) vs [thisOff, thisOff+wb), all int64 — no overflow.
        return c < va.thisOff + static_cast<int64_t>(wb) &&
               va.thisOff < c + static_cast<int64_t>(sw);
    }
    uint64_t v = 0;
    if (!constAddrEval(s.addr, arch, v)) return true;
    // [v, v+sw) vs [immObj, immObj+wb) as unsigned distances (no wrap).
    if (sw >= (uint64_t{1} << 40) || wb >= (uint64_t{1} << 40)) return true;
    if (v <= va.immObj)
        return va.immObj - v < wb;
    return v - va.immObj < sw;
}

// Memory-clobber window check for vptr-store promotion: between the
// fact store at (fromB, fromI) and the vptr load at (toB, toI) no Call
// or Syscall may execute (a callee could write through an escaped
// pointer) and no Store may touch the vptr slot. Mirrors
// VcallFlow::certifyReg's between-region construction.
bool vptrWindowClean(const Function& fn, VcallFlow& flow, int fromB,
                     int fromI, int toB, int toI, const VptrVa& va,
                     unsigned wb, uint32_t thisReg, const ArchInfo& arch) {
    const auto badStmt = [&](const Stmt& s) -> bool {
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall)
            return true;
        if (s.kind != StmtKind::Store) return false;
        return storeOverlapsVa(s, va, wb, thisReg, arch);
    };
    if (fromB == toB) {
        if (fromI < 0 || toI < 0 || fromI >= toI) return false;
        const auto& stmts = fn.blocks[fromB].stmts;
        const int pe = std::min<int>(toI,
                                     static_cast<int>(stmts.size()));
        for (int i = fromI + 1; i < pe; ++i)
            if (badStmt(stmts[i])) return false;
        return true;
    }
    // Suffix of the store's own block after the store.
    {
        const auto& stmts = fn.blocks[fromB].stmts;
        for (size_t i = static_cast<size_t>(fromI) + 1; i < stmts.size();
             ++i)
            if (badStmt(stmts[i])) return false;
    }
    // Blocks strictly between store and load (reachable from the store,
    // able to reach the load block). Re-entering fromB re-executes the
    // store, and toB's prefix is checked separately — both excluded.
    const std::vector<char>& reach = flow.reachTo(toB);
    std::unordered_set<int> between;
    std::vector<int> wl;
    for (int s : flow.succs[fromB]) {
        if (s == fromB || s == toB || !reach[s]) continue;
        if (between.insert(s).second) wl.push_back(s);
    }
    for (size_t h = 0; h < wl.size() &&
                     between.size() <= VcallFlow::kMaxRegion;
         ++h) {
        for (int s : flow.succs[wl[h]]) {
            if (s == fromB || s == toB || between.count(s) || !reach[s])
                continue;
            between.insert(s);
            wl.push_back(s);
        }
    }
    if (between.size() > VcallFlow::kMaxRegion) return false;
    for (int b : between)
        for (const auto& s : fn.blocks[b].stmts)
            if (badStmt(s)) return false;
    // Prefix of the load's block before the load statement.
    {
        const auto& stmts = fn.blocks[toB].stmts;
        const int pe = std::min<int>(toI,
                                     static_cast<int>(stmts.size()));
        for (int i = 0; i < pe; ++i)
            if (badStmt(stmts[i])) return false;
    }
    return true;
}

// Position of the statement that evaluates the vptr-slot load feeding
// `callee` — the program point the vptr word is actually READ, which
// is what the store must precede (not the call itself: the loaded
// value is consumed later). Walks the register-def chain with the same
// same-block + certified-cross-block resolution the callee proofs use.
// Returns nullopt when no unique VA-load position can be proven.
struct VcallLoadPos {
    const Function& fn;
    VcallFlow& flow;
    const ArchInfo& arch;
    int useB, useI;                 // call site (position, stmt index)
    const std::unordered_map<uint32_t, ExprPtr>& defs;
    const std::unordered_map<uint32_t, int>& defPos;
    const VptrVa& va;
    unsigned wb;
    uint32_t thisReg;
    std::vector<std::pair<int, int>> found;

    bool isTargetLoad(const ExprPtr& e) const {
        if (!e || e->kind != Expr::Kind::Load || e->width != wb ||
            e->fpSize != 0)
            return false;
        if (va.isThis) {
            int64_t k = 0;
            return thisVptrOffset(e->lhs, thisReg, k) && k == va.thisOff;
        }
        uint64_t obj = 0;
        return constAddrEval(e->lhs, arch, obj) && obj == va.immObj;
    }

    // Looks up the reaching definition of `reg` valid at program point
    // (b, i): same-block defs only when b == useB (the scan's snapshot
    // is for that block alone), certified cross-block defs otherwise.
    bool lookupDef(uint32_t reg, int b, int i, VcallFlow::CertDef& out,
                   int depth) {
        if (b == useB) {
            const auto it = defPos.find(reg);
            if (it != defPos.end() && it->second < i) {
                const auto di = defs.find(reg);
                if (di != defs.end()) {
                    out.expr = di->second;
                    out.block = b;
                    out.stmt = it->second;
                    return true;
                }
            }
        }
        if (depth > 24) return false;
        return flow.certifyRegPos(reg, b, i, out);
    }

    void search(const ExprPtr& e, int inlineB, int inlineI, int depth) {
        if (!e || depth > 24) return;
        if (e->kind == Expr::Kind::Reg) {
            VcallFlow::CertDef d;
            if (lookupDef(e->reg, inlineB, inlineI, d, depth))
                search(d.expr, d.block, d.stmt, depth + 1);
            return;
        }
        if (isTargetLoad(e)) {
            found.emplace_back(inlineB, inlineI);
            // The load's address may itself nest another target load;
            // keep searching its children too.
        }
        if (e->lhs) search(e->lhs, inlineB, inlineI, depth + 1);
        if (e->rhs) search(e->rhs, inlineB, inlineI, depth + 1);
        if (e->selElse) search(e->selElse, inlineB, inlineI, depth + 1);
        for (const ExprPtr& a : e->args)
            search(a, inlineB, inlineI, depth + 1);
    }

    // Unique (block, stmt) position of the vptr load, or nullopt.
    std::optional<std::pair<int, int>> run(const ExprPtr& callee) {
        found.clear();
        search(callee, useB, useI, 0);
        std::sort(found.begin(), found.end());
        found.erase(std::unique(found.begin(), found.end()),
                    found.end());
        if (found.size() != 1) return std::nullopt;
        return found.front();
    }
};

// Resolves a store's value expression at its own program point
// (same-block reaching defs plus certified cross-block defs).
ExprPtr resolveStoreExpr(const Function& fn, VcallFlow& flow,
                         const ArchInfo& arch, int b, int i,
                         const ExprPtr& value) {
    std::unordered_map<uint32_t, ExprPtr> defs;
    const auto& stmts = fn.blocks[b].stmts;
    const int pe = std::min<int>(i, static_cast<int>(stmts.size()));
    for (int k = 0; k < pe; ++k) {
        const Stmt& s = stmts[k];
        if (s.kind == StmtKind::Assign) {
            if (s.dst != arch.conv.zeroReg) defs[s.dst] = s.value;
        } else if (s.kind == StmtKind::Call) {
            for (uint32_t r : arch.regs.intIds())
                if (isCallerSaved(r, arch)) defs.erase(r);
        } else if (s.kind == StmtKind::Syscall) {
            std::unordered_set<uint32_t> sysDefs;
            collectSyscallDefs(s.syscallNum, sysDefs, arch);
            for (uint32_t r : sysDefs) defs.erase(r);
        }
    }
    ExprPtr v = resolveRegExprs(value, defs);
    v = flow.substituteCertified(v, b, i);
    v = resolveRegExprs(v, defs);
    return v;
}

// vptr-store promotion: proves `*(*(this+K)+slot)` or
// `*(*(obj)+slot)` by exhibiting a Store that writes the vptr word a
// discovered vtable address point — an Imm constant, or (v4) a word
// proven to load that address point from read-only image data —
// ordered before the vptr LOAD (not
// just the call) with a clean clobber window. On success fills `out`
// with a PROVEN hit and returns true; the caller then supersedes any
// candidate-tier hits (the store fact is stronger than the static
// image-byte guess a writable-object candidate rests on).
bool tryVptrStorePromotion(const ExprPtr& resolved, const Stmt& call,
                           int bi, int si, const Function& fn,
                           VcallFlow& flow, bool thisStable,
                           uint32_t thisReg,
                           const std::unordered_map<Addr, size_t>& apToVt,
                           const std::vector<VtableInfo>& vtables,
                           const ProgramView& elf, const ArchInfo& arch,
                           VptrStoreIdx& storeIdx, ThunkResolver& thunks,
                           const std::unordered_map<uint32_t, ExprPtr>& defs,
                           const std::unordered_map<uint32_t, int>& defPos,
                           VcallTarget& out) {
    if (!flow.usable) return false;
    std::optional<VptrVa> shape =
        parseVcallShape(resolved, thisStable, thisReg, arch);
    if (!shape) return false;
    const VptrVa& va = *shape;
    if (!storeIdx.built)
        buildVptrStoreIdx(fn, arch, thisStable, thisReg, storeIdx);
    const auto& ents = va.isThis ? storeIdx.thisStores[va.thisOff]
                                 : storeIdx.immStores[va.immObj];
    // Exactly one store may write the vptr word in the whole function —
    // a second writer makes the reaching value ambiguous.
    if (ents.size() != 1) return false;
    const VptrStoreEnt& ent = ents.front();
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    if (ent.width != wb) return false;
    // The stored word must be a must-fact vtable address point:
    // proveVtablePtr applies exactly the proven-tier rules — an Imm
    // constant, or (v4) a word loaded from read-only image data, so
    // `*(this) = *ro_ptr` constructor copies promote too. A
    // writable-source load stays candidate-tier and cannot promote.
    ExprPtr stored = resolveStoreExpr(fn, flow, arch, ent.block,
                                      ent.stmt, ent.value);
    bool apProven = false;
    const Addr ap = proveVtablePtr(stored, elf, apToVt, arch, apProven);
    if (ap == 0 || !apProven) return false;
    // The vptr word must be read AFTER the store: locate the load's
    // program point through the callee's def chain.
    VcallLoadPos pos{fn,   flow, arch, bi, si, defs,  defPos,
                     va,   wb,   thisReg, {}};
    const auto loadPos = pos.run(call.callee);
    if (!loadPos) return false;
    const int lb = loadPos->first, li = loadPos->second;
    // Ordering: same block -> store index before load index; otherwise
    // the store's block must dominate the load's block.
    if (ent.block == lb) {
        if (ent.stmt >= li) return false;
    } else if (!flow.dominates(ent.block, lb)) {
        return false;
    }
    if (!vptrWindowClean(fn, flow, ent.block, ent.stmt, lb, li, va, wb,
                         thisReg, arch))
        return false;
    // Slot lookup on the proven vtable, identical to tryVcallProof's
    // tail: slotOff bytes past the address point must land on a
    // decoded method slot.
    const VtableInfo& vt = vtables[apToVt.at(ap)];
    const uint64_t slot = static_cast<uint64_t>(ap) +
                          static_cast<uint64_t>(va.slotOff);
    if (arch.addrBits < 64 && (slot >> arch.addrBits)) return false;
    const Addr slotAddr = maskAddr(static_cast<Addr>(slot), arch);
    for (const VtableInfo::Method& m : vt.methods) {
        if (m.slotAddr == slotAddr && m.target != 0 &&
            elf.isExecutableAddress(m.target)) {
            vcallMethodHit(vt, m, elf, thunks, true, out);
            return true;
        }
    }
    return false;
}

// Clobber predicate for a register under the IR's call/syscall model:
// Call kills caller-saved registers; Syscall uses the exact kernel ABI
// clobber set. Shared by annotateVtableCalls' this-pointer tracking and
// the v5 hoisted-this proof.
bool stmtClobbersReg(const Stmt& s, uint32_t reg, const ArchInfo& arch) {
    if (s.kind == StmtKind::Call) return isCallerSaved(reg, arch);
    if (s.kind == StmtKind::Syscall) {
        std::unordered_set<uint32_t> sysDefs;
        collectSyscallDefs(s.syscallNum, sysDefs, arch);
        return sysDefs.count(reg) != 0;
    }
    return false;
}

// Parses the this-param vcall shape out of a register-resolved Call
// callee: `Load( Load(thisReg + vptrOff) + slotOff )` — a word load at
// a non-negative constant slot offset from a word load through the
// entry this-pointer at constant offset vptrOff. On success returns
// the two offsets; every other shape returns false.
bool parseThisVcallShape(const ExprPtr& resolved, uint32_t thisReg,
                         const ArchInfo& arch, int64_t& vptrOff,
                         int64_t& slotOff) {
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    if (!resolved || resolved->kind != Expr::Kind::Load ||
        resolved->width != wb || resolved->fpSize != 0)
        return false;
    ExprPtr slotBase;
    if (!splitBaseOffset(resolved->lhs, slotBase, slotOff) || slotOff < 0 ||
        !slotBase)
        return false;
    // The vptr producer must itself be a word load through `this`+K.
    if (slotBase->kind != Expr::Kind::Load ||
        slotBase->width != wb || slotBase->fpSize != 0)
        return false;
    return thisVptrOffset(slotBase->lhs, thisReg, vptrOff);
}

// Slot matching for the this-param proofs, shared by the call-site
// (v2) and hoisted-this (v5) entries: every decoded method slot at
// `slotOff` past the vptr yields a CANDIDATE VcallTarget (proven=false
// — the dynamic type may be a subclass overriding the slot).
//
// vptrOff == 0 matches slots of the fnVts vtables directly (a secondary
// vtable that lists this function — e.g. through a thunk — is itself
// in fnVts, so subobject `this` is covered too). vptrOff != 0 is a
// secondary-vptr dispatch: the vtable at this+vptrOff must be a SIBLING
// of an fnVts class (same vtable group — shared typeinfo or class
// spelling) whose Itanium offset-to-top word equals -vptrOff, proving
// the subobject layout.
void thisVcallSlotHits(int64_t vptrOff, int64_t slotOff,
                       const std::vector<int>& fnVts,
                       const std::vector<VtableInfo>& vtables,
                       const ProgramView& elf, const ArchInfo& arch,
                       ThunkResolver& thunks,
                       std::vector<VcallTarget>& out) {
    const unsigned wb = static_cast<unsigned>(arch.addrBits / 8);
    const auto pushHit = [&](const VtableInfo& vt,
                             const VtableInfo::Method& m) {
        VcallTarget hit;
        vcallMethodHit(vt, m, elf, thunks, false, hit);
        for (const VcallTarget& h : out)
            if (h.target == hit.target && h.name == hit.name &&
                h.proven == hit.proven)
                return;
        out.push_back(std::move(hit));
    };
    const auto slotMatch = [&](const VtableInfo& vt,
                               const VtableInfo::Method& m) {
        const int64_t delta =
            static_cast<int64_t>(m.slotAddr) -
            static_cast<int64_t>(vt.addressPoint);
        return delta == slotOff && m.target != 0 &&
               elf.isExecutableAddress(m.target);
    };

    if (vptrOff == 0) {
        for (int vi : fnVts) {
            const VtableInfo& vt = vtables[static_cast<size_t>(vi)];
            for (const VtableInfo::Method& m : vt.methods)
                if (slotMatch(vt, m)) pushHit(vt, m);
        }
        return;
    }

    // Secondary vptr: find sibling vtables of the attributed classes
    // whose offset-to-top proves the this+K subobject layout.
    for (int vi : fnVts) {
        const VtableInfo& prim = vtables[static_cast<size_t>(vi)];
        for (size_t wi = 0; wi < vtables.size(); ++wi) {
            const VtableInfo& sec = vtables[wi];
            if (sec.addressPoint == 0 ||
                sec.addressPoint == prim.addressPoint ||
                !sameVtableGroup(prim, sec))
                continue;
            const auto ott = vtableOffsetToTop(elf, sec, arch);
            if (!ott || *ott != -vptrOff) continue;
            // Consistency: the slot before the address point must still
            // name the same typeinfo object (Itanium layout).
            if (sec.typeInfoAddr != 0) {
                uint64_t tiw = 0;
                if (!readAddrWord(elf,
                                  sec.addressPoint - static_cast<Addr>(wb),
                                  wb, tiw) ||
                    maskAddr(static_cast<Addr>(tiw), arch) !=
                        sec.typeInfoAddr)
                    continue;
            }
            for (const VtableInfo::Method& m : sec.methods)
                if (slotMatch(sec, m)) pushHit(sec, m);
        }
    }
}

// Attempts the this-param vtable-slot proof for one Call under the
// register-resolved callee expression `resolved` — the call-site-grain
// variant (v2). `fnVts` lists the vtable indices whose decoded method
// slots target this very function: the class(es) `this` provably
// belongs to. The caller is responsible for the this-register safety
// proof (unredefined entry param, no clobbering call/syscall on any
// path to the use). See thisVcallSlotHits for the matching rules.
void tryThisVcallProof(const ExprPtr& resolved, uint32_t thisReg,
                       const std::vector<int>& fnVts,
                       const std::vector<VtableInfo>& vtables,
                       const ProgramView& elf, const ArchInfo& arch,
                       ThunkResolver& thunks,
                       std::vector<VcallTarget>& out) {
    if (fnVts.empty()) return;
    int64_t vptrOff = 0, slotOff = 0;
    if (!parseThisVcallShape(resolved, thisReg, arch, vptrOff, slotOff))
        return;
    thisVcallSlotHits(vptrOff, slotOff, fnVts, vtables, elf, arch, thunks,
                      out);
}

// ---------------------------------------------------------------------------
// v5: hoisted-this this-param proof. The call-site thisOk test requires
// no this-clobbering statement to reach the CALL — but the vptr word is
// actually READ earlier, at the vptr-load statement. When `this` is
// spilled to a callee-saved register before an intervening call (the
// dominant real-world shape for non-leaf methods), the load still saw
// the entry object and the slot dispatch is provable at candidate tier.
// ThisPosResolve re-runs the proofs' def resolution with positions
// attached: same-block defs via the scan's defs/defPos snapshot,
// certified cross-block single defs via VcallFlow::certifyRegPos — and
// records every (block, stmt) whose evaluated expression reads thisReg.
// Those read points are where entry-this must still be live; everything
// after them (including the call itself) is irrelevant to which vtable
// the vptr word held.
// ---------------------------------------------------------------------------
struct ThisPosResolve {
    const Function& fn;
    VcallFlow& flow;
    const ArchInfo& arch;
    int useB, useI;   // call-site position (block index, stmt index)
    const std::unordered_map<uint32_t, ExprPtr>& defs;
    const std::unordered_map<uint32_t, int>& defPos;
    uint32_t thisReg;
    std::vector<std::pair<int, int>> thisReads;
    int budget = 4096;

    // Same reaching-def lookup as VcallLoadPos::lookupDef: same-block
    // defs only at the call's own block (the snapshot covers that block
    // alone), certified cross-block single defs elsewhere.
    bool lookupDef(uint32_t reg, int b, int i, VcallFlow::CertDef& out,
                   int depth) const {
        if (b == useB) {
            const auto it = defPos.find(reg);
            if (it != defPos.end() && it->second < i) {
                const auto di = defs.find(reg);
                if (di != defs.end()) {
                    out.expr = di->second;
                    out.block = b;
                    out.stmt = it->second;
                    return true;
                }
            }
        }
        if (depth > 24) return false;
        return flow.certifyRegPos(reg, b, i, out);
    }

    // resolveRegExprs analogue that carries the def's program point:
    // Reg leaves resolve through lookupDef and the def expression is
    // re-resolved at the def's own (block, stmt); every other node is
    // rebuilt with children resolved at the same position. Any node
    // whose expression reads thisReg records the position — that is a
    // point where the entry this-pointer value is consumed.
    ExprPtr resolve(const ExprPtr& e, int b, int i, int depth) {
        if (!e || depth > 16 || budget <= 0) return e;
        --budget;
        if (exprReadsReg(e, thisReg)) thisReads.emplace_back(b, i);
        switch (e->kind) {
            case Expr::Kind::Reg: {
                VcallFlow::CertDef d;
                if (lookupDef(e->reg, b, i, d, depth))
                    return resolve(d.expr, d.block, d.stmt, depth + 1);
                return e;
            }
            case Expr::Kind::Bin:
                return Expr::makeBin(
                    e->binOp, resolve(e->lhs, b, i, depth + 1),
                    resolve(e->rhs, b, i, depth + 1));
            case Expr::Kind::Un:
                return remakeUn(e,
                                    resolve(e->lhs, b, i, depth + 1));
            case Expr::Kind::Load:
                return Expr::makeLoad(
                    resolve(e->lhs, b, i, depth + 1), e->width,
                    e->signExt, e->fpSize);
            case Expr::Kind::Fma:
                return Expr::makeFma(
                    e->fmaOp, e->width,
                    resolve(e->lhs, b, i, depth + 1),
                    resolve(e->rhs, b, i, depth + 1),
                    resolve(e->selElse, b, i, depth + 1));
            case Expr::Kind::Select:
                return Expr::makeSelect(
                    resolve(e->lhs, b, i, depth + 1),
                    resolve(e->rhs, b, i, depth + 1),
                    resolve(e->selElse, b, i, depth + 1));
            case Expr::Kind::Extract:
                return Expr::makeExtract(
                    resolve(e->lhs, b, i, depth + 1), e->loBit, e->bits);
            case Expr::Kind::Concat:
                return remakeConcat(
                    e, resolve(e->lhs, b, i, depth + 1),
                    resolve(e->rhs, b, i, depth + 1));
            case Expr::Kind::ZeroExt:
                return Expr::makeZeroExt(
                    resolve(e->lhs, b, i, depth + 1), e->bits);
            case Expr::Kind::SignExt:
                return Expr::makeSignExt(
                    resolve(e->lhs, b, i, depth + 1), e->bits,
                    signExtSourceWidth(e));
            case Expr::Kind::Flag:
                return Expr::makeFlag(
                    static_cast<FlagOp>(e->auxOp),
                    resolve(e->lhs, b, i, depth + 1),
                    resolve(e->rhs, b, i, depth + 1));
            case Expr::Kind::Intrinsic: {
                std::vector<ExprPtr> args;
                args.reserve(e->args.size());
                for (const ExprPtr& a : e->args)
                    args.push_back(resolve(a, b, i, depth + 1));
                return Expr::makeIntrinsic(e->auxOp, std::move(args));
            }
            default:
                return e;
        }
    }
};

// v5 entry point: the call-site thisOk test failed (or was not
// attempted), but the vptr may still have been loaded while `this`
// was live. Resolves the callee with positions, parses the this-param
// shape on the result, and requires EVERY thisReg read point to be
// clobber-free: no clobbering statement in a block that can reach the
// read's block (postClobber) and none earlier in the read's own block.
// On success appends candidate-tier hits via thisVcallSlotHits.
void tryThisVcallProofHoisted(
    const Stmt& call, int bi, int si, const Function& fn, VcallFlow& flow,
    uint32_t thisReg, const std::vector<int>& fnVts,
    const std::vector<VtableInfo>& vtables, const ProgramView& elf,
    const ArchInfo& arch, ThunkResolver& thunks,
    const std::vector<char>& postClobber,
    const std::unordered_map<uint32_t, ExprPtr>& defs,
    const std::unordered_map<uint32_t, int>& defPos,
    std::vector<VcallTarget>& out) {
    if (fnVts.empty() || !call.callee || !flow.usable) return;
    ThisPosResolve res{fn,   flow, arch, bi, si, defs,
                       defPos, thisReg};
    const ExprPtr presolved = res.resolve(call.callee, bi, si, 0);
    int64_t vptrOff = 0, slotOff = 0;
    if (!parseThisVcallShape(presolved, thisReg, arch, vptrOff, slotOff))
        return;
    if (res.thisReads.empty()) return;
    std::sort(res.thisReads.begin(), res.thisReads.end());
    res.thisReads.erase(
        std::unique(res.thisReads.begin(), res.thisReads.end()),
        res.thisReads.end());
    for (const auto& [rb, ri] : res.thisReads) {
        if (rb < 0 || rb >= flow.n) return;
        // A clobbering statement able to execute before the read's
        // block (postClobber) or earlier in the read's own block means
        // thisReg may no longer hold the entry this-pointer there.
        if (!postClobber.empty() && postClobber[rb]) return;
        const auto& stmts = fn.blocks[rb].stmts;
        const int pe = std::min<int>(ri, static_cast<int>(stmts.size()));
        for (int k = 0; k < pe; ++k)
            if (stmtClobbersReg(stmts[k], thisReg, arch)) return;
    }
    thisVcallSlotHits(vptrOff, slotOff, fnVts, vtables, elf, arch, thunks,
                      out);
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

// Vtable devirtualization annotation (see emit_internal.hpp). Three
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
//      the thisOk computation below. Secondary vptrs (`*(this + K)`)
//      match sibling vtables of the attributed classes whose
//      offset-to-top equals -K — still candidate tier.
//      v5 (tryThisVcallProofHoisted): when the call-site thisOk test
//      fails, a position-tracked re-resolution of the callee still
//      proves the site when EVERY program point that reads the this
//      register is clobber-free — the vptr word was already captured
//      while `this` was live (e.g. `this` spilled to a callee-saved
//      register before an intervening call). Still candidate tier.
//
//   3. Vptr-store promotion (tryVptrStorePromotion): a Store writing a
//      discovered vtable address point into the vptr word — an Imm
//      constant, or (v4) a word proven to load that address point from
//      read-only image data — proven to execute before the vptr LOAD
//      with a clean clobber window, upgrades the site to PROVEN and
//      supersedes candidates. Covers both `this + K` and
//      absolute-object vptr words.
//
// Slot targets that are this-adjustment thunks (arg-register
// `reg +/- const` self-adjustments — this-pointer and, since v4, other
// argument registers — then an unconditional transfer) are resolved
// THROUGH to the real method for target/name display (ThunkResolver).
// v4 thunks may span multiple basic blocks joined by unconditional
// Jumps and may terminate in a jalr whose target is an Imm constant,
// a constant-address loaded word naming a discovered function/vtable
// slot, or a `*(*(this + K) + slot)` virtual dispatch resolvable
// against the owner vtable's group.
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
    ThunkResolver thunks{elf, arch};
    thunks.vtables = &vtables;
    VptrStoreIdx storeIdx;

    // ---- this-param attribution setup ---------------------------------
    // The entry this-pointer is intArgRegAt(0) (a0 on the RISC-V psABI).
    // `thisStable` requires it to be never redefined by an Assign and
    // the CFG clean enough for clobber/dominance reasoning; it gates
    // both the this-param candidate proof (which additionally needs the
    // class attribution fnVts) and the vptr-store promotion's
    // `this + K` address matching.
    uint32_t thisReg = 0;
    if (!arch.conv.intArgRegs.empty()) thisReg = arch.conv.intArgRegAt(0);
    bool thisStable = false;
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
        thisStable = !redefined;
    }
    std::vector<int> fnVts;
    bool thisParamEnabled = false;
    if (thisStable) {
        // vtable method target -> vtable indices claiming fn.address.
        const auto& targetToVts = vtableTargetIndex(vtables);
        const auto it = targetToVts.find(fn.address);
        if (it != targetToVts.end()) fnVts = it->second;
        std::sort(fnVts.begin(), fnVts.end());
        fnVts.erase(std::unique(fnVts.begin(), fnVts.end()), fnVts.end());
        thisParamEnabled = !fnVts.empty();
    }
    // Clobber predicate for the this register: Call kills it when it is
    // caller-saved; Syscall uses the exact kernel ABI clobber set.
    const auto clobbersThis = [&](const Stmt& s) -> bool {
        return stmtClobbersReg(s, thisReg, arch);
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
        // Same-block def positions for the vptr-store promotion's
        // load-position proof (defs[] alone loses WHERE a reg was
        // defined).
        std::unordered_map<uint32_t, int> defPos;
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
                                  thunks, hit))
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
                                      elf, arch, thunks, hits);
                // Cross-block certified defs: only when the same-block
                // proofs found nothing (keeps the common case cheap).
                ExprPtr cx;
                if (hits.empty() && flow.usable) {
                    cx = flow.substituteCertified(resolved, bi, si);
                    if (cx.get() != resolved.get()) {
                        VcallTarget hit2;
                        if (tryVcallProof(cx, elf, apToVt, vtables, arch,
                                          thunks, hit2))
                            hits.push_back(std::move(hit2));
                        if (thisOk)
                            tryThisVcallProof(cx, thisReg, fnVts,
                                              vtables, elf, arch, thunks,
                                              hits);
                    }
                }
                // v5 hoisted-this: the call-site thisOk test failed, but
                // the vptr may have been loaded while `this` was still
                // live (spilled to a callee-saved register before the
                // clobbering call). Position-tracked resolution proves
                // the site when every thisReg read point is
                // clobber-free. Candidate tier, same as thisOk.
                if (!thisOk)
                    tryThisVcallProofHoisted(
                        s, bi, si, fn, flow, thisReg, fnVts, vtables,
                        elf, arch, thunks, postClobber, defs, defPos,
                        hits);
                // vptr-store promotion: a Store proving the vptr word
                // reaches the vptr LOAD upgrades the site to the proven
                // tier and supersedes candidates — the store fact is
                // stronger than the static image-byte guess a
                // writable-object candidate rests on. Skipped when a
                // proven hit already exists (read-only object bytes
                // cannot be overwritten, so nothing can improve it).
                bool haveProven = false;
                for (const VcallTarget& h : hits) haveProven |= h.proven;
                if (!haveProven) {
                    VcallTarget promo;
                    if (tryVptrStorePromotion(
                            resolved, s, bi, si, fn, flow, thisStable,
                            thisReg, apToVt, vtables, elf, arch, storeIdx,
                            thunks, defs, defPos, promo)) {
                        hits.clear();
                        hits.push_back(std::move(promo));
                    } else if (cx && cx.get() != resolved.get() &&
                               tryVptrStorePromotion(
                                   cx, s, bi, si, fn, flow, thisStable,
                                   thisReg, apToVt, vtables, elf, arch,
                                   storeIdx, thunks, defs, defPos, promo)) {
                        hits.clear();
                        hits.push_back(std::move(promo));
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
                    if (s.dst != arch.conv.zeroReg) {
                        defs[s.dst] = s.value;
                        defPos[s.dst] = si;
                    }
                    break;
                case StmtKind::Call:
                    for (uint32_t r : arch.regs.intIds())
                        if (isCallerSaved(r, arch)) {
                            defs.erase(r);
                            defPos.erase(r);
                        }
                    break;
                case StmtKind::Syscall: {
                    std::unordered_set<uint32_t> sysDefs;
                    collectSyscallDefs(s.syscallNum, sysDefs, arch);
                    for (uint32_t r : sysDefs) {
                        defs.erase(r);
                        defPos.erase(r);
                    }
                    break;
                }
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
