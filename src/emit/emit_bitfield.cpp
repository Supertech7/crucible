#include "emit_internal.hpp"

#include <tuple>

namespace dc {
namespace detail {


// ---- Bitfield recovery ---------------------------------------------------
// `(w >> n) & ((1 << k) - 1)` extracts bits [n, n+k) of the container word;
// `w = (w & ~mask) | ((v & mask) << n)` — or the `(v << n) & maskAtN` and
// `w & mask`-at-bit-0 variants — inserts them back. When EVERY load/store
// at a recovered aggregate field participates in one of these idioms, the
// byte field is replaced by C bitfield members for the observed bit
// ranges: extracts print `s->f_0_b3_5`, inserts
// `s->f_0_b3_5 = v & 7;`. Fields with any plain (non-idiom) access keep
// their byte form — a full-word access cannot be expressed through a
// bitfield without a union, which is deferred.

// Mask of the form 2^k - 1 (k in [1,32]); k is returned through `kOut`.
bool lowOnesMask(uint32_t m, int& kOut) {
    if (m == 0 || (m & (m + 1)) != 0) return false;
    int k = 0;
    for (uint32_t t = m; t; t >>= 1) ++k;
    if (k < 1 || k > 32) return false;
    kOut = k;
    return true;
}


// And-expr split: returns (non-immediate operand, immediate) when exactly
// one side is an Imm.
std::optional<std::pair<ExprPtr, uint32_t>> andImmParts(const ExprPtr& e) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::And)
        return std::nullopt;
    if (e->rhs->kind == Expr::Kind::Imm && e->lhs->kind != Expr::Kind::Imm)
        return std::make_pair(e->lhs, static_cast<uint32_t>(e->rhs->imm));
    if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind != Expr::Kind::Imm)
        return std::make_pair(e->rhs, static_cast<uint32_t>(e->lhs->imm));
    return std::nullopt;
}


// Resolves an expression position that must be the container Load: a
// direct Load node, or a qualified load temp (Reg -> defining Load).
// Returns nullptr for anything else.
const ExprPtr* bitContainer(const ExprPtr& x, const BitTempLookup* temps) {
    if (!x) return nullptr;
    if (x->kind == Expr::Kind::Load) return &x;
    if (temps && x->kind == Expr::Kind::Reg)
        return (*temps)(x->reg);
    return nullptr;
}


// Imm operand as u32, or nullopt for non-Imm expressions.
std::optional<uint32_t> immU32(const ExprPtr& x) {
    if (x && x->kind == Expr::Kind::Imm)
        return static_cast<uint32_t>(x->imm);
    return std::nullopt;
}


// Follows a register through qualified value temps to its defining
// expression (depth-capped; temp-of-temp chains are allowed now, so the
// cap is a real bound, not just defensive).
ExprPtr resolveValueTemp(const ExprPtr& x, const BitTempLookup* temps) {
    ExprPtr cur = x;
    for (int d = 0; d < 8 && cur && cur->kind == Expr::Kind::Reg && temps;
         ++d) {
        const ExprPtr* ep = temps->valueTemp(cur->reg);
        if (!ep) break;
        cur = *ep;
    }
    return cur;
}


// Matches `lhs >> n` extract idioms where `lhs` may hide qualified value
// temps and nested logical shifts: `(t) >> n` with `t = E` observes
// `(E) >> n`, and `(w >> a) >> b` == `w >> (a + b)`. Returns the
// container-bit range [lo, hi] (always zero-extending) or nullopt.
std::optional<BitExtract> matchShrExtract(const ExprPtr& lhs, int n,
                                        const BitTempLookup* temps) {
    ExprPtr m = lhs;
    int shift = n;
    for (int d = 0; d < 8; ++d) {
        if (m->kind == Expr::Kind::Reg && temps) {
            if (const ExprPtr* ep = temps->valueTemp(m->reg)) {
                m = *ep;
                continue;
            }
        }
        if (m->kind == Expr::Kind::Bin && m->binOp == BinOp::Shr) {
            const auto n2 = immU32(m->rhs);
            if (n2 && shift + static_cast<int>(*n2) <= 31) {
                shift += static_cast<int>(*n2);
                m = m->lhs;
                continue;
            }
        }
        break;
    }
    if (shift < 1 || shift > 31) return std::nullopt;
    // `(L & M) >> shift`: M's set bits at positions >= shift must form a
    // contiguous run [shift, shift+k); bits below shift are shifted out
    // and do not matter.
    if (m->kind == Expr::Kind::Bin && m->binOp == BinOp::And) {
        auto parts = andImmParts(m);
        if (parts) {
            const ExprPtr core = resolveValueTemp(parts->first, temps);
            if (const ExprPtr* lp = bitContainer(core, temps)) {
                const uint32_t fm = parts->second;
                const uint32_t shifted = fm >> shift;
                int k = 0;
                if (lowOnesMask(shifted, k) &&
                    static_cast<uint64_t>(k) + shift <= 32)
                    return BitExtract{*lp, shift, shift + k - 1};
            }
        }
    }
    // Bare `L >> shift`: the logical shift fills zeros, so the result is
    // exactly bits [shift, 31] of the container.
    if (const ExprPtr* lp = bitContainer(m, temps))
        return BitExtract{*lp, shift, 31};
    return std::nullopt;
}


// Recognizes bitfield extract idioms on an expression:
//   (x >> n) & ((1<<k)-1)     -> bits [n, n+k), zero-extended
//   x & ((1<<k)-1)            -> bits [0, k), zero-extended
//   (x & (M << n)) >> n       -> bits [n, n+k), zero-extended
//   x >> n (bare logical shr)-> bits [n, 31]  (x's high bits only)
//   (x << s) >>s s            -> bits [0, 31-s], SIGN-extended
// The container must be a Load node (or a qualified load temp resolving
// to one); qualified value temps are seen through wherever a register
// sits in container/value position. Anything else returns nullopt.
std::optional<BitExtract> matchBitExtract(const ExprPtr& e,
                                           const BitTempLookup* temps) {
    if (!e || e->kind != Expr::Kind::Bin) return std::nullopt;
    const auto immOf = [](const ExprPtr& x) -> std::optional<uint32_t> {
        if (x && x->kind == Expr::Kind::Imm)
            return static_cast<uint32_t>(x->imm);
        return std::nullopt;
    };
    if (e->binOp == BinOp::And) {
        ExprPtr x;
        uint32_t mask = 0;
        if (auto mr = immOf(e->rhs)) {
            x = e->lhs;
            mask = *mr;
        } else if (auto ml = immOf(e->lhs)) {
            x = e->rhs;
            mask = *ml;
        } else {
            return std::nullopt;
        }
        // See through qualified value temps and fold nested `& imm`
        // masks: `(t & m)` where `t = E` observes `(E & m)`, and
        // `(y & m1) & m2` observes `y & (m1 & m2)`.
        for (int d = 0; d < 8; ++d) {
            if (auto ap = andImmParts(x)) {
                mask &= ap->second;
                x = ap->first;
                continue;
            }
            if (x->kind == Expr::Kind::Reg && temps) {
                if (const ExprPtr* ep = temps->valueTemp(x->reg)) {
                    x = *ep;
                    continue;
                }
            }
            break;
        }
        int k = 0;
        if (!lowOnesMask(mask, k)) return std::nullopt;
        if (x->kind == Expr::Kind::Bin && x->binOp == BinOp::Shr) {
            const auto n = immOf(x->rhs);
            if (!n || *n < 1 || *n > 31) return std::nullopt;
            // `(X >> n) & (2^k - 1)` keeps the low k bits of the shifted
            // value: container bits [lo, lo + min(k, width) - 1].
            if (auto r = matchShrExtract(x->lhs, static_cast<int>(*n),
                                         temps)) {
                const int keep =
                    std::min(k, r->hi - r->lo + 1);
                return BitExtract{r->load, r->lo, r->lo + keep - 1};
            }
            return std::nullopt;
        }
        if (const ExprPtr* lp = bitContainer(x, temps))
            return BitExtract{*lp, 0, k - 1};
        return std::nullopt;
    }
    if (e->binOp == BinOp::Shr) {
        const auto n = immOf(e->rhs);
        if (!n || *n < 1 || *n > 31) return std::nullopt;
        return matchShrExtract(e->lhs, static_cast<int>(*n), temps);
    }
    if (e->binOp == BinOp::Sar) {
        // `(x << s) >>s s`: sign-extension idiom. The logical left shift
        // moves container bit (31-s) to the sign position and the
        // arithmetic right shift sign-extends the low (32-s) bits, so the
        // result is the signed field [0, 31-s] — always anchored at bit 0.
        const auto s = immOf(e->rhs);
        if (!s || *s < 1 || *s > 31) return std::nullopt;
        const ExprPtr& sh = e->lhs;
        if (!sh || sh->kind != Expr::Kind::Bin || sh->binOp != BinOp::Shl)
            return std::nullopt;
        const auto s2 = immOf(sh->rhs);
        if (!s2 || *s2 != *s) return std::nullopt;
        // The shifted operand may hide qualified value temps and `& imm`
        // layers: `(t << s) >>s s` with `t = E` observes `(E << s) >>s s`,
        // and `(w & M)` keeps container bits [0, 31-s] exactly when M's
        // low (32-s) bits are all set — mask bits above 31-s shift out,
        // while a masked-off low bit would read as zero instead of the
        // container bit, so anything less vetoes.
        const int keep = 32 - static_cast<int>(*s);
        const uint32_t need = (uint32_t(1) << keep) - 1;
        ExprPtr x = resolveValueTemp(sh->lhs, temps);
        uint32_t m = 0xFFFFFFFFu;
        for (int d = 0; d < 8; ++d) {
            if (auto ap = andImmParts(x)) {
                m &= ap->second;
                x = ap->first;
                continue;
            }
            if (x->kind == Expr::Kind::Reg && temps) {
                if (const ExprPtr* ep = temps->valueTemp(x->reg)) {
                    x = *ep;
                    continue;
                }
            }
            break;
        }
        if ((m & need) != need) return std::nullopt;
        if (const ExprPtr* lp = bitContainer(x, temps)) {
            BitExtract ex{*lp, 0, keep - 1};
            ex.signExt = true;
            return ex;
        }
        return std::nullopt;
    }
    return std::nullopt;
}


std::optional<InsertShape> insertShape(const ExprPtr& ins) {
    if (!ins || ins->kind != Expr::Kind::Bin) return std::nullopt;
    if (ins->binOp == BinOp::Shl && ins->rhs->kind == Expr::Kind::Imm) {
        const int64_t n = ins->rhs->imm;
        if (n < 0 || n > 31) return std::nullopt;
        return InsertShape{static_cast<int>(n), ins->lhs, false, 0};
    }
    if (ins->binOp == BinOp::And) {
        auto parts = andImmParts(ins);
        if (!parts) return std::nullopt;
        // `(v << n) & maskAtN`
        if (parts->first->kind == Expr::Kind::Bin &&
            parts->first->binOp == BinOp::Shl &&
            parts->first->rhs->kind == Expr::Kind::Imm) {
            const int64_t n = parts->first->rhs->imm;
            if (n >= 0 && n <= 31)
                return InsertShape{static_cast<int>(n), parts->first->lhs,
                                   true, parts->second};
            return std::nullopt;
        }
        // `v & fieldMask` at bit position 0.
        return InsertShape{0, parts->first, true, parts->second};
    }
    return std::nullopt;
}


// True when `v` provably has no set bits outside `fieldMask` (a
// contiguous low-ones mask): the value can be shifted/ored into the
// field's bit range without disturbing neighboring bits. Recognized
// proofs: immediates, `x & m` with m ⊆ fieldMask, selects of fitting
// arms, and zero-extending bitfield extracts no wider than the field.
// Sign-extending extracts never qualify (their value can be negative,
// i.e. have high bits set).
bool exprFitsMask(const ExprPtr& v, uint32_t fieldMask,
                  const BitTempLookup* temps, int depth) {
    if (!v || depth > 8) return false;
    if (v->kind == Expr::Kind::Imm)
        return (static_cast<uint32_t>(v->imm) & ~fieldMask) == 0;
    if (v->kind == Expr::Kind::Select)
        return exprFitsMask(v->lhs, fieldMask, temps, depth + 1) &&
               exprFitsMask(v->rhs, fieldMask, temps, depth + 1) &&
               exprFitsMask(v->selElse, fieldMask, temps, depth + 1);
    if (auto ap = andImmParts(v))
        return (ap->second & ~fieldMask) == 0;
    if (auto ex = matchBitExtract(v, temps)) {
        if (ex->signExt) return false;
        int k = 0;
        if (!lowOnesMask(fieldMask, k)) return false;
        return ex->hi - ex->lo + 1 <= k;
    }
    // Qualified value temp: `t = E` fits exactly when E does.
    if (v->kind == Expr::Kind::Reg && temps) {
        if (const ExprPtr* ep = temps->valueTemp(v->reg))
            return exprFitsMask(*ep, fieldMask, temps, depth + 1);
    }
    return false;
}


// Recognizes the read-modify-write bitfield store idiom:
//   addr = (addr & ~fieldMask) | inserted        (also + or ^)
// where the combine operator is bitwise Or, Add, or Xor — all three are
// equivalent to Or here because the preserve mask and the inserted bits
// are provably disjoint (inserted ⊆ field, preserve ⊆ ~field). `inserted`
// is `(v & mask) << n`, `(v << n) & maskAtN`, `v & mask` at bit 0, or a
// bare `v << n` whose value provably fits the field (or whose field
// reaches the container's most-significant bit, where out-of-range value
// bits shift out of the word exactly like the bitfield assignment's
// mask). The preserve load reads the store's own address (or is a
// qualified load temp of it). Returns nullopt for any other shape.
std::optional<BitInsert> matchBitInsert(const ExprPtr& e, const ExprPtr& addr,
                                        uint32_t width,
                                        const BitTempLookup* temps) {
    if (!e || e->kind != Expr::Kind::Bin || !addr ||
        (e->binOp != BinOp::Or && e->binOp != BinOp::Add &&
         e->binOp != BinOp::Xor))
        return std::nullopt;
    const int wbits = static_cast<int>(width) * 8;
    for (int side = 0; side < 2; ++side) {
        const ExprPtr& preserve = side == 0 ? e->lhs : e->rhs;
        const ExprPtr& inserted = side == 0 ? e->rhs : e->lhs;
        auto pp = andImmParts(preserve);
        if (!pp) continue;
        const ExprPtr* lp = bitContainer(pp->first, temps);
        if (!lp || (*lp)->width != width || !(*lp)->lhs ||
            !sameExpr((*lp)->lhs, addr))
            continue;
        auto sh = insertShape(inserted);
        if (!sh && temps) {
            // Value temp: `t = E` supplies the inserted bits — match E's
            // shape (its value expression is what the member store
            // prints, proven stable by the temp's qualification).
            const ExprPtr resolved = resolveValueTemp(inserted, temps);
            if (resolved != inserted) sh = insertShape(resolved);
        }
        if (!sh) continue;
        // The preserve mask's zero bits are exactly the field's bit range:
        // fm = ~pm must be a contiguous run starting at sh->n.
        const uint32_t fm = ~pp->second;
        if (sh->n > 0 && (fm & ((uint32_t(1) << sh->n) - 1)) != 0) continue;
        const uint32_t fieldMask = fm >> sh->n;
        int k = 0;
        if (!lowOnesMask(fieldMask, k) ||
            static_cast<uint64_t>(sh->n) + k > 32)
            continue;
        if (sh->hasAndMask) {
            const uint32_t expect =
                sh->n ? (fieldMask << sh->n) : fieldMask;
            if (sh->andMask != expect) continue;
        } else {
            // Bare `v << n`: the inserted bits are only confined to the
            // field when v's high bits are provably clear, or when the
            // field runs to the container's top so v's excess bits shift
            // out of the word — exactly what the bitfield assignment's
            // `v & fieldMask` does.
            const bool topField = sh->n + k == wbits;
            if (!topField &&
                !exprFitsMask(sh->value, fieldMask, temps))
                continue;
        }
        // Unwrap a redundant `& fieldMask` on the source value — the
        // bitfield assignment re-applies it.
        ExprPtr value = sh->value;
        if (auto vp = andImmParts(value); vp && vp->second == fieldMask)
            value = vp->first;
        return BitInsert{*lp, value, sh->n, sh->n + k - 1};
    }
    return std::nullopt;
}


// Resolves an address expression (`base + constoff`) to a recovered
// struct field of the given access width. Returns false when the base has
// no struct or no field sits at that offset with that width.
bool structFieldAt(const StructMap& structs, const ExprPtr& addr,
                   uint32_t width, uint32_t& baseOut, int64_t& offOut,
                   const ArchInfo& arch) {
    if (!addr) return false;
    uint32_t base = 0;
    bool baseSet = false;
    int64_t off = 0;
    if (!constOffsetAddr(addr, base, baseSet, off, 0, arch) || !baseSet || off < 0)
        return false;
    const auto it = structs.find(base);
    if (it == structs.end()) return false;
    for (const auto& f : it->second.fields) {
        if (f.offset == off && f.width == static_cast<int>(width)) {
            baseOut = base;
            offOut = off;
            return true;
        }
    }
    return false;
}


// Frame-container candidacy for stack-object bitfield recovery: `addr`
// must decompose to `reg + const` with a signed byte delta (unlike
// structFieldAt's non-negative field offsets — `s0 - 20` yields
// (s0, -20), `sp + 8` yields (sp, 8)). Any base register qualifies:
// the emitted member access recomputes the byte address through
// `(intptr_t)reg +/- delta`, which is faithful for frame pointers,
// post-recoverFrame sp-relative survivors, and ordinary pointer bases
// alike. Rejected when the base already owns a register-recovered
// StructDef (that path is authoritative — including this pass's own
// in-progress isFrame defs, which do qualify), when a DWARF aggregate
// frame slot covers the byte range (DWARF member names win), or when
// the access width is not a plain integer width.
bool frameContainerKey(const StructMap& structs, const FrameSlots* slots,
                       const ExprPtr& addr, uint32_t width,
                       uint32_t& regOut, int64_t& deltaOut,
                       const ArchInfo& arch) {
    if (!addr || (width != 1 && width != 2 && width != 4)) return false;
    uint32_t base = 0;
    bool baseSet = false;
    int64_t off = 0;
    if (!constOffsetAddr(addr, base, baseSet, off, 0, arch) || !baseSet ||
        off < -4096 || off > 4096)
        return false;
    const auto it = structs.find(base);
    if (it != structs.end() && !it->second.isFrame) return false;
    if (slots && base == arch.conv.framePointer) {
        for (const FrameSlot& s : *slots) {
            // DWARF aggregate locals name their members through
            // frameSlotBitfieldName; synthesized groups must not compete
            // for the same bytes. Plain (non-aggregate) slots do not
            // veto — every access there is still idiom-gated.
            if (s.structName.empty()) continue;
            const int64_t span =
                s.structSize > 0 ? s.structSize : s.width;
            if (off < s.fbreg + span && s.fbreg < off + width)
                return false;
        }
    }
    regOut = base;
    deltaOut = off;
    return true;
}


// Records the container width on a frame OffInfo; a conflicting second
// width at the same (reg, delta) is ambiguous and vetoes the container.
void noteFrameWidth(BitfieldScan::OffInfo& oi, uint32_t width) {
    if (oi.width == 0) oi.width = static_cast<int>(width);
    else if (oi.width != static_cast<int>(width)) oi.bad = true;
}


// Merges an extract's proven extension behavior into a range record;
// returns false on a zero/sign conflict.
bool noteExtractSign(BitRangeAcc& acc, bool signExt) {
    const int s = signExt ? 2 : 1;
    if (acc.sign != 0 && acc.sign != s) return false;
    acc.sign = s;
    return true;
}


void scanBitfieldExpr(const ExprPtr& e, StructMap& structs,
                      BitfieldScan& scan, const BitTempLookup* temps,
                      const FrameSlots* slots, int depth,
                      const ArchInfo& arch, bool tempDefLoads) {
    if (!e || depth > 24) return;
    if (e->kind == Expr::Kind::Bin) {
        if (auto ex = matchBitExtract(e, temps)) {
            uint32_t base = 0;
            int64_t off = 0;
            bool hit = false, frame = false;
            if (structFieldAt(structs, ex->load->lhs, ex->load->width,
                              base, off, arch)) {
                hit = true;
            } else if (!ex->load->fpSize &&
                       frameContainerKey(structs, slots, ex->load->lhs,
                                         ex->load->width, base, off, arch)) {
                hit = true;
                frame = true;
            }
            if (hit) {
                auto& oi = scan.byBase[base][off];
                if (frame) noteFrameWidth(oi, ex->load->width);
                const int wbits = static_cast<int>(ex->load->width) * 8;
                if (ex->lo >= 0 && ex->hi >= ex->lo && ex->hi < wbits) {
                    if (!noteExtractSign(oi.ranges[{ex->lo, ex->hi}],
                                         ex->signExt))
                        oi.bad = true;
                } else {
                    oi.bad = true;
                }
                // The container load is consumed; only its address may
                // hide further accesses.
                scanBitfieldExpr(ex->load->lhs, structs, scan, temps,
                                 slots, depth + 1, arch, tempDefLoads);
                return;
            }
        }
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1,
                         arch, tempDefLoads);
        scanBitfieldExpr(e->rhs, structs, scan, temps, slots, depth + 1,
                         arch, tempDefLoads);
        return;
    }
    if (e->kind == Expr::Kind::Un) {
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1,
                         arch, tempDefLoads);
        return;
    }
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma) {
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1,
                         arch, tempDefLoads);
        scanBitfieldExpr(e->rhs, structs, scan, temps, slots, depth + 1,
                         arch, tempDefLoads);
        scanBitfieldExpr(e->selElse, structs, scan, temps, slots,
                         depth + 1, arch, tempDefLoads);
        return;
    }
    if (e->kind == Expr::Kind::Load) {
        uint32_t base = 0;
        int64_t off = 0;
        if (structFieldAt(structs, e->lhs, e->width, base, off, arch)) {
            // Inside a qualified value temp's defining expr the load is
            // consumed by the temp (uses re-read through member
            // accesses), so it records tempDef rather than plain —
            // exactly like a load temp's defining load.
            if (tempDefLoads)
                scan.byBase[base][off].tempDef = true;
            else
                scan.byBase[base][off].plain = true;
        } else if (!e->fpSize &&
                   frameContainerKey(structs, slots, e->lhs, e->width,
                                     base, off, arch)) {
            auto& oi = scan.byBase[base][off];
            noteFrameWidth(oi, e->width);
            if (tempDefLoads)
                oi.tempDef = true;
            else
                oi.plain = true;
        }
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1,
                         arch, tempDefLoads);
        return;
    }
}


void scanBitfieldStmt(const Stmt& stmt, StructMap& structs,
                      BitfieldScan& scan, const BitTempLookup* temps,
                      const FrameSlots* slots, const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign: {
            // The defining load of a qualified load temp is the split-temp
            // case: its plain uses read the register, not memory, so this
            // one raw container load does not count as a plain access.
            if (temps && temps->flat && stmt.value &&
                stmt.value->kind == Expr::Kind::Load) {
                const auto tit = temps->flat->find(stmt.dst);
                if (tit != temps->flat->end() && stmt.value == tit->second) {
                    uint32_t base = 0;
                    int64_t off = 0;
                    bool hit = false, frame = false;
                    if (structFieldAt(structs, stmt.value->lhs,
                                      stmt.value->width, base, off, arch)) {
                        hit = true;
                    } else if (!stmt.value->fpSize &&
                               frameContainerKey(structs, slots,
                                                 stmt.value->lhs,
                                                 stmt.value->width,
                                                 base, off, arch)) {
                        hit = true;
                        frame = true;
                    }
                    if (hit) {
                        auto& oi = scan.byBase[base][off];
                        if (frame)
                            noteFrameWidth(oi, stmt.value->width);
                        oi.tempDef = true;
                        scanBitfieldExpr(stmt.value->lhs, structs, scan,
                                         temps, slots, 0, arch);
                        break;
                    }
                }
            }
            // Qualified value temp: the defining expr's container loads
            // are consumed by the temp — its (barrier-checked) uses
            // re-read them through bitfield member accesses, so they
            // record tempDef rather than plain, like a load temp's def.
            if (temps && temps->vflat && stmt.value) {
                const auto vit = temps->vflat->find(stmt.dst);
                if (vit != temps->vflat->end()) {
                    scanBitfieldExpr(stmt.value, structs, scan, temps,
                                     slots, 0, arch, true);
                    break;
                }
            }
            scanBitfieldExpr(stmt.value, structs, scan, temps, slots, 0, arch);
            break;
        }
        case StmtKind::Store: {
            bool consumed = false;
            if (!stmt.atomic && !stmt.mask && !stmt.fpSize && stmt.width >= 1 &&
                stmt.width <= 4 &&
                !(stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                  stmt.addr->unOp == UnOp::CsrAddr)) {
                if (auto ins = matchBitInsert(stmt.value, stmt.addr,
                                              stmt.width, temps)) {
                    uint32_t base = 0;
                    int64_t off = 0;
                    bool hit = false, frame = false;
                    if (structFieldAt(structs, ins->load->lhs,
                                      ins->load->width, base, off, arch)) {
                        hit = true;
                    } else if (!ins->load->fpSize &&
                               frameContainerKey(structs, slots,
                                                 ins->load->lhs,
                                                 ins->load->width,
                                                 base, off, arch)) {
                        hit = true;
                        frame = true;
                    }
                    if (hit) {
                        auto& oi = scan.byBase[base][off];
                        if (frame)
                            noteFrameWidth(oi, ins->load->width);
                        const int wbits =
                            static_cast<int>(ins->load->width) * 8;
                        if (ins->lo >= 0 && ins->hi >= ins->lo &&
                            ins->hi < wbits)
                            oi.ranges[{ins->lo, ins->hi}].insert = true;
                        else
                            oi.bad = true;
                        scanBitfieldExpr(ins->value, structs, scan, temps,
                                         slots, 0, arch);
                        scanBitfieldExpr(ins->load->lhs, structs, scan,
                                         temps, slots, 0, arch);
                        consumed = true;
                    }
                }
            }
            if (!consumed) {
                uint32_t base = 0;
                int64_t off = 0;
                if (structFieldAt(structs, stmt.addr, stmt.width, base,
                                  off, arch)) {
                    scan.byBase[base][off].plain = true;
                } else if (!stmt.fpSize &&
                           frameContainerKey(structs, slots, stmt.addr,
                                             stmt.width, base, off, arch)) {
                    auto& oi = scan.byBase[base][off];
                    noteFrameWidth(oi, stmt.width);
                    oi.plain = true;
                }
                scanBitfieldExpr(stmt.addr, structs, scan, temps, slots, 0, arch);
                scanBitfieldExpr(stmt.value, structs, scan, temps, slots, 0, arch);
                scanBitfieldExpr(stmt.mask, structs, scan, temps, slots, 0, arch);
            }
            break;
        }
        case StmtKind::Call:
            scanBitfieldExpr(stmt.cond, structs, scan, temps, slots, 0, arch);
            scanBitfieldExpr(stmt.callee, structs, scan, temps, slots, 0, arch);
            for (const auto& a : stmt.args)
                scanBitfieldExpr(a, structs, scan, temps, slots, 0, arch);
            break;
        case StmtKind::Syscall:
            break;
    }
}


// A memory-writing statement position: stores (except read-only lr.w),
// calls, and syscalls may change what a later container load observes.
bool bitMemBarrier(const Stmt& stmt) {
    switch (stmt.kind) {
        case StmtKind::Store:
            return !stmt.atomic || stmt.atomicOp != AtomicOp::Lr;
        case StmtKind::Call:
        case StmtKind::Syscall:
            return true;
        default:
            return false;
    }
}


// Records every explicit register read in `e` at position (block, stmt).
void collectRegUsePos(const ExprPtr& e, int block, int stmt, uint32_t reg,
                      std::vector<std::pair<int, int>>& out, int depth) {
    if (!e || depth > 24) return;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == reg) out.emplace_back(block, stmt);
            return;
        case Expr::Kind::Bin:
            collectRegUsePos(e->lhs, block, stmt, reg, out, depth + 1);
            collectRegUsePos(e->rhs, block, stmt, reg, out, depth + 1);
            return;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            collectRegUsePos(e->lhs, block, stmt, reg, out, depth + 1);
            return;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            collectRegUsePos(e->lhs, block, stmt, reg, out, depth + 1);
            collectRegUsePos(e->rhs, block, stmt, reg, out, depth + 1);
            collectRegUsePos(e->selElse, block, stmt, reg, out, depth + 1);
            return;
        default:
            return;
    }
}


void collectStmtRegUsePos(const Stmt& stmt, int block, int stmtIdx,
                          uint32_t reg,
                          std::vector<std::pair<int, int>>& out) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            collectRegUsePos(stmt.value, block, stmtIdx, reg, out);
            break;
        case StmtKind::Store:
            collectRegUsePos(stmt.addr, block, stmtIdx, reg, out);
            collectRegUsePos(stmt.value, block, stmtIdx, reg, out);
            collectRegUsePos(stmt.mask, block, stmtIdx, reg, out);
            break;
        case StmtKind::Call:
            collectRegUsePos(stmt.cond, block, stmtIdx, reg, out);
            collectRegUsePos(stmt.callee, block, stmtIdx, reg, out);
            for (const auto& a : stmt.args)
                collectRegUsePos(a, block, stmtIdx, reg, out);
            break;
        default:
            break;
    }
}


// True when `e` mentions register `reg` anywhere (any Reg leaf).
bool exprMentionsReg(const ExprPtr& e, uint32_t reg, int depth) {
    if (!e || depth > 24) return false;
    switch (e->kind) {
        case Expr::Kind::Reg:
            return e->reg == reg;
        case Expr::Kind::Bin:
            return exprMentionsReg(e->lhs, reg, depth + 1) ||
                   exprMentionsReg(e->rhs, reg, depth + 1);
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            return exprMentionsReg(e->lhs, reg, depth + 1);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return exprMentionsReg(e->lhs, reg, depth + 1) ||
                   exprMentionsReg(e->rhs, reg, depth + 1) ||
                   exprMentionsReg(e->selElse, reg, depth + 1);
        default:
            return false;
    }
}


// True when `e` contains a use of `reg` that a bitfield matcher could
// resolve through the temp lookup — i.e. the reg sits in container-load
// position of a nested extract idiom. Mirrors the recursion
// scanBitfieldExpr performs, so "exposed" here means exactly "the scan
// (and later the emitter) will look through this register to memory".
// A bare `Reg` leaf by itself is NOT exposed: plain register reads never
// re-read memory, so intervening stores cannot change what they observe.
bool exprExposesTemp(const ExprPtr& e, uint32_t reg,
                     const BitTempLookup& lookup, int depth) {
    if (!e || depth > 24) return false;
    if (e->kind == Expr::Kind::Bin) {
        if (exprMentionsReg(e, reg) && matchBitExtract(e, &lookup))
            return true;
        return exprExposesTemp(e->lhs, reg, lookup, depth + 1) ||
               exprExposesTemp(e->rhs, reg, lookup, depth + 1);
    }
    if (e->kind == Expr::Kind::Un || e->kind == Expr::Kind::Load)
        return exprExposesTemp(e->lhs, reg, lookup, depth + 1);
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma)
        return exprExposesTemp(e->lhs, reg, lookup, depth + 1) ||
               exprExposesTemp(e->rhs, reg, lookup, depth + 1) ||
               exprExposesTemp(e->selElse, reg, lookup, depth + 1);
    return false;
}


// Store-level variant: the store's value may BE an insert idiom whose
// preserve side resolves the temp (or whose inserted value hides nested
// extracts), and either address or value may hide nested extract idioms.
bool stmtExposesTemp(const Stmt& stmt, uint32_t reg,
                     const BitTempLookup& lookup) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            return exprExposesTemp(stmt.value, reg, lookup);
        case StmtKind::Store: {
            if (!stmt.atomic && !stmt.mask && !stmt.fpSize && stmt.width >= 1 &&
                stmt.width <= 4 &&
                !(stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                  stmt.addr->unOp == UnOp::CsrAddr) &&
                stmt.value &&
                matchBitInsert(stmt.value, stmt.addr, stmt.width, &lookup) &&
                exprMentionsReg(stmt.value, reg))
                return true;
            return exprExposesTemp(stmt.addr, reg, lookup) ||
                   exprExposesTemp(stmt.value, reg, lookup);
        }
        case StmtKind::Call:
            if (exprExposesTemp(stmt.cond, reg, lookup)) return true;
            if (exprExposesTemp(stmt.callee, reg, lookup)) return true;
            for (const auto& a : stmt.args)
                if (exprExposesTemp(a, reg, lookup)) return true;
            return false;
        default:
            return false;
    }
}


// Finds "load temps": registers defined exactly once by `r = *addr`
// (width 1-4, non-FP), used at least once, where every use that a
// bitfield matcher could resolve through the register sits in the same
// basic block after the definition with no memory-writing statement in
// between. Plain register uses are unconstrained — they read the
// register, not memory. For qualified temps, re-reading the container
// through a bitfield member at each exposed use observes the same word
// the register holds, so extract and preserve-load idioms may look
// through the register. Qualified temps are recorded both in the flat
// map (for the scan) and inside the StructDef of the base their load
// targets (for the emitter).
LoadTempMap collectLoadTemps(const Function& fn, StructMap& structs,
                             const FrameSlots* slots, const ArchInfo& arch) {
    LoadTempMap temps;
    // Pass 1: definition counts (collectStmtDefs models Assign dst plus
    // call/syscall register clobbers) and the single Assign-of-Load shape.
    std::unordered_map<uint32_t, int> defCount;
    std::unordered_map<uint32_t, std::pair<int, int>> loadDef;  // reg -> (block, stmt)
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            const Stmt& s = blk.stmts[i];
            if (s.kind == StmtKind::Assign && s.dst != arch.conv.zeroReg &&
                s.dst != arch.conv.stackPointer && !arch.regs.isFp(s.dst) && s.value &&
                s.value->kind == Expr::Kind::Load && !s.value->fpSize &&
                s.value->width >= 1 && s.value->width <= 4) {
                loadDef.emplace(s.dst, std::make_pair(
                    static_cast<int>(b), static_cast<int>(i)));
            }
            std::unordered_set<uint32_t> defs;
            collectStmtDefs(s, defs);
            for (uint32_t r : defs) ++defCount[r];
        }
    }
    // Candidate regs: exactly one def overall and it is the Assign-Load.
    std::unordered_set<uint32_t> cands;
    for (const auto& [reg, pos] : loadDef) {
        const auto dit = defCount.find(reg);
        if (dit != defCount.end() && dit->second == 1) cands.insert(reg);
    }
    if (cands.empty()) return temps;
    // Per-block memory-barrier flags.
    std::vector<std::vector<char>> barriers(fn.blocks.size());
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        barriers[b].assign(blk.stmts.size(), 0);
        for (size_t i = 0; i < blk.stmts.size(); ++i)
            barriers[b][i] = bitMemBarrier(blk.stmts[i]) ? 1 : 0;
    }
    // Candidate loads for exposure tests: EVERY candidate resolves, not
    // just already-accepted temps. Over-approximating exposure is the
    // safe direction — a use that only looks exposed through a temp that
    // is later rejected merely gets an unnecessary barrier check, while
    // under-approximating could let a barrier-separated idiom use slip
    // through and re-read stale memory.
    LoadTempMap candLoads;
    for (const auto& [reg, pos] : loadDef) {
        if (cands.count(reg)) candLoads.emplace(reg, fn.blocks[pos.first].stmts[pos.second].value);
    }
    const BitTempLookup candLookup{&candLoads, nullptr};
    // Pass 2: the temp needs at least one use, and every EXPOSED use (one
    // a bitfield matcher could resolve through the register) must sit in
    // the def's block strictly after the definition with no memory-writing
    // statement in between — the use's own statement evaluates its
    // expressions before any store it performs, so the barrier window is
    // (def, use). Plain register uses are always safe: they observe the
    // register, which the single definition pins to the load's value.
    for (const auto& [reg, pos] : loadDef) {
        if (!cands.count(reg)) continue;
        const int db = pos.first, di = pos.second;
        const Stmt& def = fn.blocks[db].stmts[di];
        const ExprPtr& load = def.value;
        uint32_t base = 0;
        int64_t off = 0;
        StructDef* target = nullptr;
        if (structFieldAt(structs, load->lhs, load->width, base, off, arch)) {
            target = &structs[base];
        } else {
            uint32_t fb = 0;
            int64_t fd = 0;
            if (!frameContainerKey(structs, slots, load->lhs, load->width,
                                   fb, fd, arch))
                continue;
            StructDef& fsd = structs[fb];
            fsd.isFrame = true;
            target = &fsd;
        }
        const BitTempLookup& lookup = candLookup;
        bool ok = true;
        bool sawUse = false;
        for (size_t b = 0; b < fn.blocks.size() && ok; ++b) {
            const auto& blk = fn.blocks[b];
            const int nStmts = static_cast<int>(blk.stmts.size());
            for (int i = 0; i < nStmts && ok; ++i) {
                std::vector<std::pair<int, int>> uses;
                collectStmtRegUsePos(blk.stmts[i], static_cast<int>(b), i,
                                     reg, uses);
                if (uses.empty()) continue;
                sawUse = true;
                if (!stmtExposesTemp(blk.stmts[i], reg, lookup)) continue;
                if (static_cast<int>(b) != db || i <= di) {
                    ok = false;
                    break;
                }
                for (int k = di + 1; k < i; ++k) {
                    if (barriers[b][static_cast<size_t>(k)]) {
                        ok = false;
                        break;
                    }
                }
            }
            // Terminator expressions sit after every statement.
            if (ok) {
                const Terminator& t = blk.term;
                std::vector<ExprPtr> texprs{t.cond, t.targetExpr, t.retVal,
                                            t.switchIndex};
                texprs.insert(texprs.end(), t.tailArgs.begin(),
                              t.tailArgs.end());
                for (const auto& e : texprs) {
                    if (!e || !exprMentionsReg(e, reg)) continue;
                    sawUse = true;
                    if (!exprExposesTemp(e, reg, lookup)) continue;
                    if (static_cast<int>(b) != db) { ok = false; break; }
                    for (int k = di + 1; k < nStmts; ++k) {
                        if (barriers[b][static_cast<size_t>(k)]) {
                            ok = false;
                            break;
                        }
                    }
                    if (!ok) break;
                }
            }
        }
        if (!ok || !sawUse) continue;
        temps.emplace(reg, load);
        target->loadTemps.emplace(reg, load);
    }
    return temps;
}


// Container declarator types for bitfield groups — named by the
// container's byte width, so a 64-bit container spells int64_t/uint64_t.
std::string unsignedContainerCtype(int widthBytes) {
    return uintTypeForWidth(widthBytes * 8);
}


std::string signedContainerCtype(int widthBytes) {
    return intTypeForWidth(widthBytes * 8);
}


bool isSignedIntCtype(const std::string& t) {
    return t == "int8_t" || t == "int16_t" || t == "int32_t" ||
           t == "int64_t";
}


// ---- Multi-store insert sequences ---------------------------------------
// Stripped code often builds one container word across several statements
// instead of reloading it for every field write:
//   t0 = *p;                  // qualified load temp
//   r1 = (t0 & ~m1) | i1;      // update temp: container word + pending insert
//   *p = r1;                  // commit store: publishes the running word
//   r2 = (r1 & ~m2) | i2;
//   *p = r2;
// Each commit store writes the WHOLE running word, so it is not itself a
// mask/shift insert idiom — today it marks the container `plain` and vetoes
// bitfield recovery for every field in the chain.
//
// This pass recognizes the chain: a register defined exactly once by
// `r = (base & ~m) | ins` (the same Or/Add/Xor + insertShape idiom
// matchBitInsert proves for stores) whose preserve side resolves through
// qualified temps to a container Load. Such "update temps" join the temp
// lookup so extracts and later inserts still print as bitfield members.
// Safety is tracked per block by simulating the divergence between each
// temp's register value and memory (`pending` = bit ranges where they
// differ):
//  - an extract use of range R requires pending ∩ R = ∅;
//  - an insert-store use of field F requires pending ⊆ F (the store
//    overwrites every pending bit anyway);
//  - a commit store `*C = r` publishes r: its pending ranges become
//    recorded insert accesses, r's pending clears, and every other temp of
//    the same container inherits them (its value now differs from memory
//    on the union);
//  - any other memory write kills the affected container's temps (an
//    unresolvable store/call/syscall kills all) — after which member
//    accesses would observe different bits than the register holds.
// Commit stores keep their raw full-word emission (semantically exact);
// only the scan accounting changes.

// One discovered update temp: `reg = <insert update of container>`.
struct ChainCand {
    uint32_t reg = 0;
    int block = -1, stmt = -1;   // definition position
    ExprPtr load;                // container Load the chain resolves to
    uint32_t width = 0;          // container access width in bytes
    uint32_t cbase = 0;          // container key (structFieldAt/frameContainerKey)
    int64_t coff = 0;
    bool frame = false;
    int lo = 0, hi = 0;          // inserted field range within the container
    uint32_t baseReg = 0;        // preserve-side register (0 = inline Load)
    ExprPtr value;               // ins->value (insert source, for scanning)
    ExprPtr addrExpr;            // ins->load->lhs (container address, scan)
};

// Per-statement scan dispatch + commit accounting produced by
// collectChainTemps; consumed by recoverBitfields' scan loop.
struct ChainScan {
    // Update-def positions -> candidate (the Assign itself touches no
    // memory; only its non-idiom subexpressions are scanned).
    std::map<std::pair<int, int>, ChainCand> defs;
    // Qualified update temps by register: the pending-state info
    // collectValueTemps needs when a value temp's defining expr
    // mentions a chain update temp (see the value-temp block comment).
    std::unordered_map<uint32_t, ChainCand> candsByReg;
    // Commit-store positions -> recorded pending writes. `reg` is the
    // stored temp: its pending clears at the commit while every other
    // temp of the container inherits the published ranges.
    struct CommitInfo {
        uint32_t reg = 0;
        uint32_t cbase = 0;
        int64_t coff = 0;
        bool frame = false;
        uint32_t width = 0;
        std::vector<std::pair<int, int>> writes;
    };
    std::map<std::pair<int, int>, CommitInfo> commits;
};

// A memory-observing access through a container temp, in bit ranges of the
// container word: `isInsert` marks the preserve-read side of an insert
// idiom (reads every bit outside [lo,hi]); otherwise it is an extract read
// of exactly [lo,hi].
struct ChainAccess {
    bool isInsert = false;
    int lo = 0, hi = 0;
    // Container Load the access resolves to (ex->load / ins->load):
    // lets callers key the access to a container for pending checks.
    ExprPtr load;
};

// Mirrors exprExposesTemp but records the accessed bit ranges. Any Bin
// node that is a recognized extract idiom mentioning `reg` is one access;
// everything else recurses exactly like the exposure test.
void collectChainExprAccesses(const ExprPtr& e, uint32_t reg,
                              const BitTempLookup& lk,
                              std::vector<ChainAccess>& out, int depth) {
    if (!e || depth > 24) return;
    if (e->kind == Expr::Kind::Bin) {
        if (exprMentionsReg(e, reg)) {
            if (auto ex = matchBitExtract(e, &lk)) {
                out.push_back(ChainAccess{false, ex->lo, ex->hi, ex->load});
                return;
            }
        }
        collectChainExprAccesses(e->lhs, reg, lk, out, depth + 1);
        collectChainExprAccesses(e->rhs, reg, lk, out, depth + 1);
        return;
    }
    if (e->kind == Expr::Kind::Un || e->kind == Expr::Kind::Load) {
        collectChainExprAccesses(e->lhs, reg, lk, out, depth + 1);
        return;
    }
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma) {
        collectChainExprAccesses(e->lhs, reg, lk, out, depth + 1);
        collectChainExprAccesses(e->rhs, reg, lk, out, depth + 1);
        collectChainExprAccesses(e->selElse, reg, lk, out, depth + 1);
    }
}


// Mirrors stmtExposesTemp but records access ranges. A matched insert
// idiom contributes its field range as an insert (preserve) access; the
// value/address/mask subexpressions are still scanned for nested extract
// accesses (a superset of the exposure test — only adds constraints).
void collectChainStmtAccesses(const Stmt& stmt, uint32_t reg,
                              const BitTempLookup& lk,
                              std::vector<ChainAccess>& out) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            collectChainExprAccesses(stmt.value, reg, lk, out, 0);
            break;
        case StmtKind::Store: {
            if (!stmt.atomic && !stmt.mask && !stmt.fpSize &&
                stmt.width >= 1 && stmt.width <= 4 &&
                !(stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                  stmt.addr->unOp == UnOp::CsrAddr) &&
                stmt.value &&
                matchBitInsert(stmt.value, stmt.addr, stmt.width, &lk) &&
                exprMentionsReg(stmt.value, reg)) {
                const auto ins =
                    matchBitInsert(stmt.value, stmt.addr, stmt.width, &lk);
                out.push_back(
                    ChainAccess{true, ins->lo, ins->hi, ins->load});
                collectChainExprAccesses(stmt.addr, reg, lk, out, 0);
                collectChainExprAccesses(stmt.value, reg, lk, out, 0);
                collectChainExprAccesses(stmt.mask, reg, lk, out, 0);
                return;
            }
            collectChainExprAccesses(stmt.addr, reg, lk, out, 0);
            collectChainExprAccesses(stmt.value, reg, lk, out, 0);
            collectChainExprAccesses(stmt.mask, reg, lk, out, 0);
            break;
        }
        case StmtKind::Call:
            collectChainExprAccesses(stmt.cond, reg, lk, out, 0);
            collectChainExprAccesses(stmt.callee, reg, lk, out, 0);
            for (const auto& a : stmt.args)
                collectChainExprAccesses(a, reg, lk, out, 0);
            break;
        default:
            break;
    }
}


// True when any pending (register-vs-memory divergent) range conflicts
// with the access: extracts may not touch pending bits; insert preserve
// reads may only leave pending bits inside the overwritten field.
bool chainPendingConflict(const std::vector<std::pair<int, int>>& pending,
                          const ChainAccess& a) {
    for (const auto& p : pending) {
        if (a.isInsert) {
            if (!(p.first >= a.lo && p.second <= a.hi)) return true;
        } else if (p.first <= a.hi && a.lo <= p.second) {
            return true;
        }
    }
    return false;
}


// Per-block simulation state for one container temp (load temp or update
// temp): the container key, access width, and the bit ranges where the
// register value differs from memory.
struct ChainState {
    ExprPtr load;
    uint32_t width = 0;
    uint32_t cbase = 0;
    int64_t coff = 0;
    bool frame = false;
    uint32_t candReg = 0;  // nonzero for update temps
    std::vector<std::pair<int, int>> pending;
    bool dead = false;
};


// Resolves `addr` (an access of `width` bytes) to a container key using
// the same structFieldAt/frameContainerKey split the scan uses.
bool chainKeyAt(const StructMap& structs, const FrameSlots* slots,
                const ExprPtr& addr, uint32_t width, uint32_t& base,
                int64_t& off, bool& frame, const ArchInfo& arch) {
    if (structFieldAt(structs, addr, width, base, off, arch)) {
        frame = false;
        return true;
    }
    uint32_t fb = 0;
    int64_t fd = 0;
    if (frameContainerKey(structs, slots, addr, width, fb, fd, arch)) {
        base = fb;
        off = fd;
        frame = true;
        return true;
    }
    return false;
}


// Recognizes register-chained bitfield insert sequences (see the block
// comment above). `temps` carries the qualified load temps on entry and
// gains the qualified update temps on exit (both the flat map used by the
// scan and each target StructDef's loadTemps used by the emitter).
// Returns the per-statement dispatch info recoverBitfields needs.
ChainScan collectChainTemps(const Function& fn, StructMap& structs,
                            const FrameSlots* slots, LoadTempMap& temps,
                            const ArchInfo& arch) {
    ChainScan result;
    // Pass 1: single-definition positions for every register (same
    // collectStmtDefs model as collectLoadTemps — call/syscall clobbers
    // count as defs).
    std::unordered_map<uint32_t, int> defCount;
    std::unordered_map<uint32_t, std::pair<int, int>> defPos;
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            const Stmt& s = blk.stmts[i];
            std::unordered_set<uint32_t> defs;
            collectStmtDefs(s, defs);
            for (uint32_t r : defs) ++defCount[r];
            if (s.kind == StmtKind::Assign)
                defPos[s.dst] = {static_cast<int>(b),
                                 static_cast<int>(i)};
        }
    }
    // Load-temp definition positions (only qualified temps can seed a
    // chain; the same shape collectLoadTemps accepts).
    std::map<std::pair<int, int>, uint32_t> loadDefAt;
    for (const auto& [reg, pos] : defPos) {
        if (!temps.count(reg)) continue;
        const Stmt& s = fn.blocks[pos.first].stmts[pos.second];
        if (s.kind == StmtKind::Assign && s.value &&
            s.value->kind == Expr::Kind::Load && !s.value->fpSize &&
            s.value->width >= 1 && s.value->width <= 4 &&
            s.dst != arch.conv.zeroReg && s.dst != arch.conv.stackPointer &&
            !arch.regs.isFp(s.dst))
            loadDefAt[pos] = reg;
    }

    // Pass 2 (candidate discovery, in definition order): a reg qualifies
    // as an update-temp candidate when its single def is a bitfield-update
    // expression over a container that resolves through the temp lookup.
    // The lookup grows with each accepted candidate so chains of any
    // length are discovered; qualification is decided by the simulation.
    LoadTempMap pa = temps;  // over-approximation for exposure/matching
    std::vector<ChainCand> cands;
    std::unordered_map<uint32_t, size_t> candIndex;
    const BitTempLookup paLookup{&pa, nullptr};
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            const Stmt& s = blk.stmts[i];
            if (s.kind != StmtKind::Assign || !s.value ||
                s.value->kind != Expr::Kind::Bin)
                continue;
            const auto dit = defCount.find(s.dst);
            if (dit == defCount.end() || dit->second != 1 ||
                defPos[s.dst] != std::make_pair(static_cast<int>(b),
                                               static_cast<int>(i)))
                continue;
            const ExprPtr& v = s.value;
            if (v->binOp != BinOp::Or && v->binOp != BinOp::Add &&
                v->binOp != BinOp::Xor)
                continue;
            // Probe both sides for the preserve load, then validate the
            // whole idiom with matchBitInsert (addr/width come from the
            // resolved container itself — there is no store address yet).
            bool found = false;
            for (int side = 0; side < 2 && !found; ++side) {
                const ExprPtr& pres = side == 0 ? v->lhs : v->rhs;
                auto pp = andImmParts(pres);
                if (!pp) continue;
                const ExprPtr* lp = bitContainer(pp->first, &paLookup);
                if (!lp || !(*lp)->lhs) continue;
                const auto ins = matchBitInsert(v, (*lp)->lhs,
                                                (*lp)->width, &paLookup);
                if (!ins) continue;
                uint32_t cb = 0;
                int64_t co = 0;
                bool fr = false;
                if (!chainKeyAt(structs, slots, ins->load->lhs,
                                ins->load->width, cb, co, fr, arch))
                    break;  // container not recoverable: skip candidate
                ChainCand c;
                c.reg = s.dst;
                c.block = static_cast<int>(b);
                c.stmt = static_cast<int>(i);
                c.load = ins->load;
                c.width = ins->load->width;
                c.cbase = cb;
                c.coff = co;
                c.frame = fr;
                c.lo = ins->lo;
                c.hi = ins->hi;
                c.value = ins->value;
                c.addrExpr = ins->load->lhs;
                // Preserve-side register for the simulation's base lookup:
                // the operand bitContainer resolved through the temp map.
                if (pp->first->kind == Expr::Kind::Reg)
                    c.baseReg = pp->first->reg;
                cands.push_back(std::move(c));
                candIndex.emplace(s.dst, cands.size() - 1);
                pa.emplace(s.dst, ins->load);
                found = true;
            }
        }
    }
    if (cands.empty()) return result;

    // Pass 3 (per-block forward simulation): track each container temp's
    // pending (register-vs-memory divergent) bit ranges; validate every
    // exposed use, commit store, and memory barrier in statement order.
    const BitTempLookup simLookup{&pa, nullptr};
    std::unordered_set<uint32_t> failed;
    std::unordered_set<uint32_t> definedOk;
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        const int nStmts = static_cast<int>(blk.stmts.size());
        std::unordered_map<uint32_t, ChainState> live;
        // Seed qualified load temps at their definitions.
        for (const auto& [pos, reg] : loadDefAt) {
            if (pos.first != static_cast<int>(b)) continue;
            const ExprPtr& load = temps[reg];
            uint32_t cb = 0;
            int64_t co = 0;
            bool fr = false;
            if (!chainKeyAt(structs, slots, load->lhs, load->width, cb, co,
                            fr, arch))
                continue;
            ChainState st;
            st.load = load;
            st.width = load->width;
            st.cbase = cb;
            st.coff = co;
            st.frame = fr;
            live.emplace(reg, std::move(st));
        }
        auto killContainer = [&](uint32_t kb, int64_t ko, bool kf,
                                 uint32_t kw) {
            for (auto& [r, st] : live) {
                if (st.cbase == kb && st.coff == ko && st.frame == kf &&
                    st.width == kw)
                    st.dead = true;
            }
        };
        auto killAll = [&]() {
            for (auto& [r, st] : live) st.dead = true;
        };
        for (int i = 0; i < nStmts; ++i) {
            const Stmt& s = blk.stmts[i];
            const auto pos =
                std::make_pair(static_cast<int>(b), static_cast<int>(i));
            // (a) Validate every exposed container access this statement
            // performs through a candidate temp.
            for (const auto& [creg, ci] : candIndex) {
                std::vector<ChainAccess> accs;
                collectChainStmtAccesses(s, creg, simLookup, accs);
                if (accs.empty()) continue;
                auto it = live.find(creg);
                if (it == live.end() || it->second.dead) {
                    failed.insert(creg);
                    continue;
                }
                for (const auto& a : accs) {
                    if (chainPendingConflict(it->second.pending, a)) {
                        it->second.dead = true;
                        failed.insert(creg);
                        break;
                    }
                }
            }
            // (b) Candidate definition: spawn a state whose pending set is
            // the base temp's pending plus this insert's field — but only
            // when the base value still tracks memory at this point.
            const auto cdi = candIndex.find(s.dst);
            if (s.kind == StmtKind::Assign && cdi != candIndex.end() &&
                pos == std::make_pair(cands[cdi->second].block,
                                      cands[cdi->second].stmt)) {
                const ChainCand& c = cands[cdi->second];
                ChainState st;
                st.load = c.load;
                st.width = c.width;
                st.cbase = c.cbase;
                st.coff = c.coff;
                st.frame = c.frame;
                st.candReg = c.reg;
                bool based = false;
                if (c.baseReg == 0) {
                    st.pending.push_back({c.lo, c.hi});
                    based = true;
                } else {
                    auto bit = live.find(c.baseReg);
                    if (bit != live.end() && !bit->second.dead) {
                        st.pending = bit->second.pending;
                        st.pending.push_back({c.lo, c.hi});
                        based = true;
                    }
                }
                if (based) {
                    live[c.reg] = std::move(st);
                    definedOk.insert(c.reg);
                }
            }
            // (c) Memory effects.
            if (s.kind == StmtKind::Store) {
                bool handled = false;
                // Commit store: `*C = r` where r is a live container temp
                // of the same container and width.
                if (!s.atomic && !s.mask && !s.fpSize && s.width >= 1 &&
                    s.width <= 4 && s.value &&
                    s.value->kind == Expr::Kind::Reg &&
                    !(s.addr && s.addr->kind == Expr::Kind::Un &&
                      s.addr->unOp == UnOp::CsrAddr)) {
                    uint32_t kb = 0;
                    int64_t ko = 0;
                    bool kf = false;
                    auto vit = live.find(s.value->reg);
                    if (vit != live.end() && !vit->second.dead &&
                        chainKeyAt(structs, slots, s.addr, s.width, kb, ko,
                                   kf, arch) &&
                        vit->second.cbase == kb && vit->second.coff == ko &&
                        vit->second.frame == kf &&
                        vit->second.width == s.width) {
                        ChainScan::CommitInfo ci;
                        ci.reg = s.value->reg;
                        ci.cbase = kb;
                        ci.coff = ko;
                        ci.frame = kf;
                        ci.width = s.width;
                        ci.writes = vit->second.pending;
                        result.commits.emplace(pos, std::move(ci));
                        const auto pub = vit->second.pending;
                        for (auto& [r2, st2] : live) {
                            if (r2 == s.value->reg) continue;
                            if (st2.cbase == kb && st2.coff == ko &&
                                st2.frame == kf && st2.width == s.width)
                                st2.pending.insert(st2.pending.end(),
                                                   pub.begin(), pub.end());
                        }
                        vit->second.pending.clear();
                        handled = true;
                    }
                }
                if (!handled) {
                    // Recognized insert store: the container's written
                    // field joins every live temp's pending set (its value
                    // no longer tracks the new memory there).
                    if (!s.atomic && !s.mask && !s.fpSize && s.width >= 1 &&
                        s.width <= 4 &&
                        !(s.addr && s.addr->kind == Expr::Kind::Un &&
                          s.addr->unOp == UnOp::CsrAddr)) {
                        if (auto ins =
                                matchBitInsert(s.value, s.addr, s.width,
                                               &simLookup)) {
                            uint32_t kb = 0;
                            int64_t ko = 0;
                            bool kf = false;
                            if (chainKeyAt(structs, slots, ins->load->lhs,
                                           ins->load->width, kb, ko, kf,
                                           arch)) {
                                for (auto& [r2, st2] : live) {
                                    if (!st2.dead && st2.cbase == kb &&
                                        st2.coff == ko && st2.frame == kf &&
                                        st2.width == ins->load->width)
                                        st2.pending.push_back(
                                            {ins->lo, ins->hi});
                                }
                            } else {
                                killAll();
                            }
                            handled = true;
                        }
                    }
                    if (!handled) {
                        // lr.w observes but does not write — not a barrier.
                        if (!(s.atomic && s.atomicOp == AtomicOp::Lr)) {
                            uint32_t kb = 0;
                            int64_t ko = 0;
                            bool kf = false;
                            if (chainKeyAt(structs, slots, s.addr, s.width,
                                           kb, ko, kf, arch))
                                killContainer(kb, ko, kf, s.width);
                            else
                                killAll();
                        }
                    }
                }
            } else if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                killAll();
            }
        }
        // Terminator expressions sit after every statement.
        const Terminator& t = blk.term;
        std::vector<ExprPtr> texprs{t.cond, t.targetExpr, t.retVal,
                                    t.switchIndex};
        texprs.insert(texprs.end(), t.tailArgs.begin(), t.tailArgs.end());
        for (const auto& e : texprs) {
            for (const auto& [creg, ci] : candIndex) {
                std::vector<ChainAccess> accs;
                collectChainExprAccesses(e, creg, simLookup, accs, 0);
                if (accs.empty()) continue;
                auto it = live.find(creg);
                if (it == live.end() || it->second.dead) {
                    failed.insert(creg);
                    continue;
                }
                for (const auto& a : accs) {
                    if (chainPendingConflict(it->second.pending, a)) {
                        it->second.dead = true;
                        failed.insert(creg);
                        break;
                    }
                }
            }
        }
    }

    // Qualified update temps: defined, never observed an unsafe access.
    // Merge into the flat lookup (scan) and the per-struct maps (emitter).
    for (const auto& c : cands) {
        if (failed.count(c.reg) || !definedOk.count(c.reg)) continue;
        temps.emplace(c.reg, c.load);
        StructDef& sd = structs[c.cbase];
        if (c.frame) sd.isFrame = true;
        sd.loadTemps.emplace(c.reg, c.load);
        result.candsByReg.emplace(c.reg, c);
        result.defs[{c.block, c.stmt}] = c;
    }
    return result;
}


// ---- Chain-update-temp pending state --------------------------------------
// A qualified chain update temp `u = (base & ~m) | ins` carries pending
// insert bits: on its field range the register holds the NEW value while
// memory still holds the OLD one until a commit store publishes it. The
// collectChainTemps simulation proves every DIRECT use of `u` safe; a
// value temp `v = f(u)` hides those uses behind one more resolution
// layer, so collectValueTemps re-derives the same proof here.
//
// Under the barrier-free window the value-temp qualification enforces
// (no memory-writing statement between the seed load's definition and
// the use), pending(u) is FIXED at u's definition: it is the union of
// the field ranges of every chain-update ancestor in u's preserve
// chain. A pure load temp base contributes nothing — with no intervening
// store its pending set is empty. Inline-load preserves (baseReg == 0)
// terminate the walk: the load evaluated in u's own def statement.

// Appends the pending bit ranges of chain temp `reg` (see above).
void chainPendingRanges(uint32_t reg, const ChainScan& chains,
                        std::vector<std::pair<int, int>>& out, int depth) {
    if (depth > 8) return;
    const auto it = chains.candsByReg.find(reg);
    if (it == chains.candsByReg.end()) return;
    const ChainCand& c = it->second;
    out.push_back({c.lo, c.hi});
    if (c.baseReg == 0) return;
    if (chains.candsByReg.count(c.baseReg))
        chainPendingRanges(c.baseReg, chains, out, depth + 1);
    // Otherwise the base is a pure load temp: pending is empty once the
    // use window is proven barrier-free back to its definition.
}


// Earliest definition position in `reg`'s preserve ancestry: every
// chain-update ancestor's def plus the terminal pure load temp's def
// (inline-load preserves terminate at the cand's own def). The value
// temp's stability window must reach this far back so no store can
// intervene between the seed observation and the use — that is what
// makes the pending set computed above exact. Returns false when the
// ancestry leaves `block` (defensive: qualified chains are same-block,
// but a violation must veto, not guess).
bool chainRootStmt(uint32_t reg, int block, const ChainScan& chains,
                   const std::unordered_map<uint32_t,
                                             std::pair<int, int>>& defPos,
                   int& rootOut, int depth) {
    if (depth > 8) return false;
    const auto it = chains.candsByReg.find(reg);
    if (it == chains.candsByReg.end()) return false;
    const ChainCand& c = it->second;
    if (c.block != block) return false;
    rootOut = std::min(rootOut, c.stmt);
    if (c.baseReg == 0) return true;
    if (chains.candsByReg.count(c.baseReg))
        return chainRootStmt(c.baseReg, block, chains, defPos, rootOut,
                             depth + 1);
    const auto pit = defPos.find(c.baseReg);
    if (pit == defPos.end() || pit->second.first != block) return false;
    rootOut = std::min(rootOut, pit->second.second);
    return true;
}


// Container keys of every Load node in `e` that resolves to a known
// container — the "fragile" set used to decide whether a commit store
// inside a value temp's use window may be excused as a pending resync.
void collectExprLoadKeys(
    const ExprPtr& e, StructMap& structs, const FrameSlots* slots,
    const ArchInfo& arch,
    std::set<std::tuple<uint32_t, int64_t, bool, uint32_t>>& out,
    int depth = 0) {
    if (!e || depth > 24) return;
    if (e->kind == Expr::Kind::Load) {
        uint32_t b = 0;
        int64_t o = 0;
        bool f = false;
        if (chainKeyAt(structs, slots, e->lhs, e->width, b, o, f, arch))
            out.insert({b, o, f, e->width});
    }
    switch (e->kind) {
        case Expr::Kind::Bin:
            collectExprLoadKeys(e->lhs, structs, slots, arch, out,
                                depth + 1);
            collectExprLoadKeys(e->rhs, structs, slots, arch, out,
                                depth + 1);
            return;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            collectExprLoadKeys(e->lhs, structs, slots, arch, out,
                                depth + 1);
            return;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            collectExprLoadKeys(e->lhs, structs, slots, arch, out,
                                depth + 1);
            collectExprLoadKeys(e->rhs, structs, slots, arch, out,
                                depth + 1);
            collectExprLoadKeys(e->selElse, structs, slots, arch, out,
                                depth + 1);
            return;
        default:
            return;
    }
}


// ---- Value-temp splitting -------------------------------------------------
// Bitfield idioms often compute the inserted/extracted value in a separate
// statement: `t = x & mask; *p = (w & ~mask) | (t << n)` or
// `t = w & maskAtN; y = (t >> n) & fieldMask`. The register `t` is defined
// exactly once by an Assign whose expr is not a container load, so the
// load/chain temp machinery cannot see through it — today the matcher
// hits a bare `Reg` leaf and the whole container vetoes back to a byte
// field.
//
// A "value temp" qualifies under the same veto discipline as load temps:
// every use a bitfield matcher could resolve through the register (an
// "exposed" use — the matchers look through `t` to `t`'s defining expr)
// must sit in the definition's block after it with no memory-writing
// statement and no redefinition of any register the defining expr
// mentions in between. The last check matters because a resolved insert
// prints the defining expr's registers/loads at the use site: they must
// still hold definition-time values. Plain (non-exposed) uses just read
// the register and are always safe.
//
// Transitivity is allowed only along provable chains: a candidate's
// defining expr may mention another value-temp CANDIDATE when that
// candidate is defined strictly earlier in the same block (single
// definition => one deterministic resolution path). Each link is then
// qualified independently, and the outer temp's use window is extended
// to the chain's earliest definition and transitive register set, so a
// use resolving through several temp layers still observes memory and
// register values pinned since the innermost definition. Def exprs may
// also mention a PURE LOAD TEMP (a qualified temp whose defining
// statement's value IS the recorded Load) or a QUALIFIED CHAIN UPDATE
// TEMP (see the pending-state helpers above): the chain temp's register
// carries pending insert bits memory does not have yet, so each use's
// resolved container accesses are checked against the dep's def-time
// pending ranges — extracts must not touch pending bits and insert
// preserve reads may only leave pending bits inside the overwritten
// field, exactly the collectChainTemps discipline. The load temp's
// own def->use window is folded into the candidate's: its definition
// must sit strictly earlier in the same block, the stability window
// reaches back to it, and the container address registers its Load
// mentions join the stable set — so the member access printed at the
// candidate's use site re-reads memory proven unchanged since the load
// observed it. Mentions of any other temp-shaped register — chain
// update temps or single-def assigns that are not candidates — still
// veto: those were qualified under windows that never saw this use.

// Saturating node count for the qualification size bound.
int exprCost(const ExprPtr& e, int depth) {
    if (!e || depth > 24) return 0;
    int c = 1;
    switch (e->kind) {
        case Expr::Kind::Bin:
            c += exprCost(e->lhs, depth + 1) + exprCost(e->rhs, depth + 1);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            c += exprCost(e->lhs, depth + 1);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            c += exprCost(e->lhs, depth + 1) +
                 exprCost(e->rhs, depth + 1) +
                 exprCost(e->selElse, depth + 1);
            break;
        default:
            break;
    }
    return c > 64 ? 64 : c;
}


// Every Reg leaf in `e`.
void collectExprRegs(const ExprPtr& e, std::unordered_set<uint32_t>& out,
                     int depth = 0) {
    if (!e || depth > 24) return;
    switch (e->kind) {
        case Expr::Kind::Reg:
            out.insert(e->reg);
            return;
        case Expr::Kind::Bin:
            collectExprRegs(e->lhs, out, depth + 1);
            collectExprRegs(e->rhs, out, depth + 1);
            return;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            collectExprRegs(e->lhs, out, depth + 1);
            return;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            collectExprRegs(e->lhs, out, depth + 1);
            collectExprRegs(e->rhs, out, depth + 1);
            collectExprRegs(e->selElse, out, depth + 1);
            return;
        default:
            return;
    }
}


// Reg leaves of a statement's evaluated expressions (same positions
// collectStmtRegUsePos walks, without the position bookkeeping).
void exprRegLeaves(const ExprPtr& e, std::vector<uint32_t>& out,
                   int depth = 0) {
    if (!e || depth > 24) return;
    switch (e->kind) {
        case Expr::Kind::Reg:
            out.push_back(e->reg);
            return;
        case Expr::Kind::Bin:
            exprRegLeaves(e->lhs, out, depth + 1);
            exprRegLeaves(e->rhs, out, depth + 1);
            return;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
            exprRegLeaves(e->lhs, out, depth + 1);
            return;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            exprRegLeaves(e->lhs, out, depth + 1);
            exprRegLeaves(e->rhs, out, depth + 1);
            exprRegLeaves(e->selElse, out, depth + 1);
            return;
        default:
            return;
    }
}


void stmtRegLeaves(const Stmt& stmt, std::vector<uint32_t>& out) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            exprRegLeaves(stmt.value, out);
            break;
        case StmtKind::Store:
            exprRegLeaves(stmt.addr, out);
            exprRegLeaves(stmt.value, out);
            exprRegLeaves(stmt.mask, out);
            break;
        case StmtKind::Call:
            exprRegLeaves(stmt.cond, out);
            exprRegLeaves(stmt.callee, out);
            for (const auto& a : stmt.args) exprRegLeaves(a, out);
            break;
        default:
            break;
    }
}


// One use of a value-temp candidate: a statement position (sp set, stmt
// is the index) or a terminator expression (stmt == -1, term set).
struct VTempUse {
    int block = 0;
    int stmt = -1;
    const Stmt* sp = nullptr;
    ExprPtr term;
};


// Qualifies value temps (see the block comment above). `temps` is the
// final load/chain temp map; `chains` carries the qualified update
// temps' pending info; candidates already in `temps` are skipped.
LoadTempMap collectValueTemps(const Function& fn, StructMap& structs,
                              const FrameSlots* slots,
                              const LoadTempMap& temps,
                              const ChainScan* chains,
                              const ArchInfo& arch) {
    LoadTempMap vtemps;
    // Pass 1: definition counts and single-Assign positions (same
    // collectStmtDefs model as collectLoadTemps/collectChainTemps).
    std::unordered_map<uint32_t, int> defCount;
    std::unordered_map<uint32_t, std::pair<int, int>> defPos;
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            const Stmt& s = blk.stmts[i];
            std::unordered_set<uint32_t> defs;
            collectStmtDefs(s, defs);
            for (uint32_t r : defs) ++defCount[r];
            if (s.kind == StmtKind::Assign)
                defPos[s.dst] = {static_cast<int>(b),
                                 static_cast<int>(i)};
        }
    }
    // Temp-shaped registers: exactly one definition, an Assign. See the
    // block comment for why candidate exprs may not mention them.
    std::unordered_set<uint32_t> tempShaped;
    for (const auto& [reg, pos] : defPos)
        if (defCount[reg] == 1) tempShaped.insert(reg);
    struct Cand {
        uint32_t reg = 0;
        int block = -1, stmt = -1;
        ExprPtr expr;
        std::unordered_set<uint32_t> regs;  // direct Reg leaves
        // Candidate registers this expr mentions (temp-of-temp chains).
        std::vector<uint32_t> deps;
        // Pure load temps this expr mentions (reg -> defining Load in
        // `temps` whose def stmt value IS that Load). Each must be
        // defined strictly earlier in the same block; the use window
        // extends back to the earliest one and the load's address
        // registers join stableRegs.
        std::vector<uint32_t> loadDeps;
        // Qualified chain update temps this expr mentions. Each must be
        // defined strictly earlier in the same block; the use window
        // extends back through its preserve ancestry to the seed load,
        // and its def-time pending ranges gate every exposed use (see
        // chainPendingRanges/chainRootStmt above).
        std::vector<uint32_t> chainDeps;
        // Every dep must be defined strictly earlier in the same block;
        // mentions of any other temp-shaped register still veto.
        bool depOrderOk = true;
        // Filled when the candidate qualifies. Deps qualify first —
        // they are defined earlier, so deps form a DAG by statement
        // order and the sorted validation pass decides them in time.
        std::unordered_set<uint32_t> stableRegs;  // non-candidate leaves
        int rootStmt = -1;                       // earliest def in closure
        // Def-time pending state per chain dep (own deps plus, through
        // the deps merge below, every qualified value dep's): the dep
        // register, its container key, and the bit ranges where its
        // register value differs from memory at its definition. Fixed
        // under the proven barrier-free span; commit stores inside the
        // use window resync it per use (see the validation loop).
        struct ChainPending {
            uint32_t reg = 0;
            uint32_t cbase = 0;
            int64_t coff = 0;
            bool frame = false;
            uint32_t width = 0;
            std::vector<std::pair<int, int>> ranges;
        };
        std::vector<ChainPending> chainPending;
        // Container keys (cbase, coff, frame, width) whose memory
        // consistency the candidate depends on through NON-chain paths:
        // pure load-temp deps, inline Loads inside the def exprs, and
        // (transitively) the same inside qualified value deps. A commit
        // store on one of these cannot be excused as a resync — the
        // printed member access would re-read changed memory.
        std::set<std::tuple<uint32_t, int64_t, bool, uint32_t>>
            fragileKeys;
        bool qualified = false;
    };
    std::vector<Cand> cands;
    std::unordered_map<uint32_t, size_t> candIndex;
    LoadTempMap candMap;  // over-approximation for exposure tests
    for (const auto& [reg, pos] : defPos) {
        if (defCount[reg] != 1 || temps.count(reg)) continue;
        const Stmt& s = fn.blocks[pos.first].stmts[pos.second];
        if (!s.value || s.dst == arch.conv.zeroReg ||
            s.dst == arch.conv.stackPointer || arch.regs.isFp(s.dst))
            continue;
        if (exprCost(s.value, 0) > 48) continue;
        std::unordered_set<uint32_t> rs;
        collectExprRegs(s.value, rs);
        candIndex.emplace(reg, cands.size());
        candMap.emplace(reg, s.value);
        cands.push_back(Cand{reg, pos.first, pos.second, s.value,
                             std::move(rs), {}, {}, {}, true, {}, -1, {},
                             {}, false});
    }
    if (cands.empty()) return vtemps;
    // Dependency edges (see the block comment): a candidate may mention
    // another candidate only when that candidate is defined strictly
    // earlier in the same block — single-definition registers give one
    // deterministic resolution path, and the ordering lets each link's
    // qualification gate the next. A mention of a PURE LOAD TEMP is
    // allowed under the same earlier-same-block rule: the temp's def
    // statement value must be pointer-identical to the Load recorded in
    // `temps` (this excludes chain update temps, whose recorded Load is
    // the container inside their update expr — their register value
    // carries pending insert bits this pass cannot prove stable at the
    // candidate's use site). Any OTHER temp-shaped register (chain
    // update temps, single-def assigns that are not candidates) still
    // vetoes, as do self references and forward/cross-block deps.
    for (auto& c : cands) {
        for (uint32_t r : c.regs) {
            if (r == c.reg) {
                c.depOrderOk = false;
                break;
            }
            const auto it = candIndex.find(r);
            if (it != candIndex.end()) {
                const Cand& d = cands[it->second];
                if (d.block != c.block || d.stmt >= c.stmt) {
                    c.depOrderOk = false;
                    break;
                }
                c.deps.push_back(r);
            } else if (tempShaped.count(r)) {
                // Qualified chain update temp: allowed under the same
                // earlier-same-block rule, with pending-state threading
                // decided at validation time (chainDeps/pendingByKey).
                if (chains && chains->candsByReg.count(r)) {
                    const ChainCand& cc = chains->candsByReg.at(r);
                    if (cc.block != c.block || cc.stmt >= c.stmt) {
                        c.depOrderOk = false;
                        break;
                    }
                    c.chainDeps.push_back(r);
                    continue;
                }
                const auto tit = temps.find(r);
                const auto pit = defPos.find(r);
                bool pureLoad = false;
                if (tit != temps.end() && pit != defPos.end() &&
                    pit->second.first == c.block &&
                    pit->second.second < c.stmt) {
                    const Stmt& ls =
                        fn.blocks[pit->second.first]
                            .stmts[pit->second.second];
                    pureLoad = ls.kind == StmtKind::Assign && ls.value &&
                               ls.value == tit->second;
                }
                if (pureLoad) {
                    c.loadDeps.push_back(r);
                } else {
                    c.depOrderOk = false;
                    break;
                }
            }
        }
    }
    const BitTempLookup candLookup{&temps, nullptr, &candMap};
    // Per-block memory barriers and per-statement def sets for the
    // (def, use) window checks.
    std::vector<std::vector<char>> barriers(fn.blocks.size());
    std::vector<std::vector<std::unordered_set<uint32_t>>> stmtDefs(
        fn.blocks.size());
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        barriers[b].assign(blk.stmts.size(), 0);
        stmtDefs[b].resize(blk.stmts.size());
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            barriers[b][i] = bitMemBarrier(blk.stmts[i]) ? 1 : 0;
            collectStmtDefs(blk.stmts[i], stmtDefs[b][i]);
        }
    }
    // Use positions for every candidate in one pass over the function.
    std::unordered_map<uint32_t, std::vector<VTempUse>> uses;
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            std::vector<uint32_t> rs;
            stmtRegLeaves(blk.stmts[i], rs);
            for (uint32_t r : rs) {
                if (candMap.count(r))
                    uses[r].push_back(
                        VTempUse{static_cast<int>(b), static_cast<int>(i),
                                 &blk.stmts[i], ExprPtr{}});
            }
        }
        const Terminator& t = blk.term;
        std::vector<ExprPtr> texprs{t.cond, t.targetExpr, t.retVal,
                                    t.switchIndex};
        texprs.insert(texprs.end(), t.tailArgs.begin(), t.tailArgs.end());
        for (const auto& e : texprs) {
            if (!e) continue;
            std::vector<uint32_t> rs;
            exprRegLeaves(e, rs);
            for (uint32_t r : rs) {
                if (candMap.count(r))
                    uses[r].push_back(
                        VTempUse{static_cast<int>(b), -1, nullptr, e});
            }
        }
    }
    // Validate in definition order so deps are decided before their
    // users. Each candidate still gets its own same-block/post-def/
    // barrier-free window — extended to the chain's EARLIEST definition
    // (where the innermost expr's loads observed memory) and to the
    // transitive register set, so a use that resolves through several
    // temp layers only re-reads memory and register values proven stable
    // since the innermost definition.
    std::vector<size_t> order(cands.size());
    for (size_t i = 0; i < cands.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(),
              [&cands](size_t a, size_t b) {
                  return cands[a].block != cands[b].block
                             ? cands[a].block < cands[b].block
                             : cands[a].stmt < cands[b].stmt;
              });
    for (size_t oi : order) {
        Cand& c = cands[oi];
        if (!c.depOrderOk) continue;
        bool depsOk = true;
        for (uint32_t d : c.deps) {
            if (!cands[candIndex[d]].qualified) {
                depsOk = false;
                break;
            }
        }
        if (!depsOk) continue;
        // Transitive closure over qualified deps: the registers that
        // must stay stable are every non-candidate leaf in the chain's
        // def exprs (candidate regs are single-definition and cannot be
        // redefined anyway), and the stability window starts at the
        // earliest def in the closure. Pure load temps mentioned by the
        // def exprs extend the window the same way: their container
        // load observed memory at THEIR definition, and the member
        // access printed at this candidate's use site re-reads it, so
        // the barrier/redef-free span must reach back to the earliest
        // load-temp def — and the address registers inside each load's
        // Load expr must stay stable for the re-computed access to
        // name the same container.
        c.stableRegs.clear();
        c.rootStmt = c.stmt;
        for (uint32_t r : c.regs) {
            if (!candIndex.count(r)) c.stableRegs.insert(r);
        }
        for (uint32_t ld : c.loadDeps) {
            // The load temp itself is single-definition — it cannot be
            // redefined — and its own def statement sits inside the
            // extended window, so it must not trip the redef check.
            c.stableRegs.erase(ld);
            const auto pit = defPos.find(ld);
            if (pit != defPos.end())
                c.rootStmt = std::min(c.rootStmt, pit->second.second);
            const auto tit = temps.find(ld);
            if (tit != temps.end()) {
                collectExprRegs(tit->second, c.stableRegs);
                // The load temp's container is fragile: a commit store
                // on it inside the use window cannot be excused — the
                // member access would re-read post-commit memory the
                // register snapshot does not hold.
                uint32_t kb = 0;
                int64_t ko = 0;
                bool kf = false;
                if (chainKeyAt(structs, slots, tit->second->lhs,
                               tit->second->width, kb, ko, kf, arch))
                    c.fragileKeys.insert({kb, ko, kf, tit->second->width});
            }
        }
        // Inline Loads inside the def exprs are fragile the same way:
        // they observed memory at the def, and the member access
        // printed at the use site re-reads it.
        collectExprLoadKeys(c.expr, structs, slots, arch, c.fragileKeys);
        // Chain update-temp deps: the container Load's address registers
        // join the stable set (the printed member access recomputes the
        // byte address at the use site), the window extends through the
        // preserve ancestry to the seed load's definition, and the dep's
        // def-time pending ranges are recorded per dep. An ancestry that
        // leaves the block vetoes — pending state would be unprovable.
        bool chainOk = true;
        for (uint32_t cd : c.chainDeps) {
            const auto tit = temps.find(cd);
            if (tit == temps.end()) {
                chainOk = false;
                break;
            }
            // The dep is single-definition — it cannot be redefined —
            // and its own def statement sits inside the extended
            // window, so it must not trip the redef check.
            c.stableRegs.erase(cd);
            collectExprRegs(tit->second, c.stableRegs);
            int rs = c.stmt;
            if (!chainRootStmt(cd, c.block, *chains, defPos, rs, 0)) {
                chainOk = false;
                break;
            }
            c.rootStmt = std::min(c.rootStmt, rs);
            std::vector<std::pair<int, int>> pr;
            chainPendingRanges(cd, *chains, pr, 0);
            if (!pr.empty()) {
                const ChainCand& cc = chains->candsByReg.at(cd);
                Cand::ChainPending cp;
                cp.reg = cd;
                cp.cbase = cc.cbase;
                cp.coff = cc.coff;
                cp.frame = cc.frame;
                cp.width = cc.width;
                cp.ranges = std::move(pr);
                c.chainPending.push_back(std::move(cp));
            }
        }
        for (uint32_t d : c.deps) {
            const Cand& dc = cands[candIndex[d]];
            c.stableRegs.insert(dc.stableRegs.begin(),
                                dc.stableRegs.end());
            c.rootStmt = std::min(c.rootStmt, dc.rootStmt);
            // Inherited chain pending and fragile containers (transitively,
            // through the dep's own deps) merge the same way.
            c.chainPending.insert(c.chainPending.end(),
                                  dc.chainPending.begin(),
                                  dc.chainPending.end());
            c.fragileKeys.insert(dc.fragileKeys.begin(),
                                 dc.fragileKeys.end());
        }
        if (!chainOk) continue;
        const auto uit = uses.find(c.reg);
        if (uit == uses.end()) continue;  // unused: nothing to qualify
        const int nStmts =
            static_cast<int>(fn.blocks[c.block].stmts.size());
        bool ok = true;
        for (const VTempUse& u : uit->second) {
            const bool exposed =
                u.stmt >= 0 ? stmtExposesTemp(*u.sp, c.reg, candLookup)
                            : exprExposesTemp(u.term, c.reg, candLookup);
            if (!exposed) continue;
            if (u.block != c.block ||
                (u.stmt >= 0 && u.stmt <= c.stmt)) {
                ok = false;
                break;
            }
            const int hi = u.stmt >= 0 ? u.stmt : nStmts;
            // Pending state as of THIS use: the chain deps' def-time
            // pending ranges, replayed through the commit stores inside
            // the window. A commit of the dep's OWN temp resyncs the
            // container (memory becomes exactly the register value); a
            // commit of a LATER chain temp on the same container leaves
            // memory carrying inserts the dep's register lacks, so its
            // published writes join the dep's forbidden ranges. A commit
            // on a fragile container vetoes — a non-chain reader would
            // observe memory the def-time snapshot never saw.
            std::vector<std::vector<std::pair<int, int>>> cpRanges =
                [&] {
                    std::vector<std::vector<std::pair<int, int>>> v(
                        c.chainPending.size());
                    for (size_t pi = 0; pi < c.chainPending.size(); ++pi)
                        v[pi] = c.chainPending[pi].ranges;
                    return v;
                }();
            std::vector<char> cpCleared(c.chainPending.size(), 0);
            for (int k = c.rootStmt + 1; k < hi && ok; ++k) {
                for (uint32_t d : stmtDefs[c.block][static_cast<size_t>(k)]) {
                    if (c.stableRegs.count(d)) {
                        ok = false;
                        break;
                    }
                }
                if (!ok) break;
                if (!barriers[c.block][static_cast<size_t>(k)]) continue;
                const Stmt& bst =
                    fn.blocks[c.block].stmts[static_cast<size_t>(k)];
                if (bst.kind != StmtKind::Store) {
                    ok = false;
                    break;
                }
                static const ChainScan kNoChains;
                const ChainScan& cs = chains ? *chains : kNoChains;
                const auto cit = cs.commits.find(
                    {c.block, static_cast<int>(k)});
                if (cit == cs.commits.end()) {
                    // Non-commit store: harmless only when it resolves to
                    // a container disjoint (by exact key, mirroring
                    // collectChainTemps' killContainer) from every
                    // container this candidate's uses can read — the
                    // chain-dep containers plus the fragile set.
                    uint32_t sb = 0;
                    int64_t so = 0;
                    bool sf = false;
                    if (!chainKeyAt(structs, slots, bst.addr, bst.width,
                                    sb, so, sf, arch)) {
                        ok = false;
                        break;
                    }
                    const auto skey =
                        std::make_tuple(sb, so, sf, bst.width);
                    if (c.fragileKeys.count(skey)) {
                        ok = false;
                        break;
                    }
                    bool hitsPending = false;
                    for (const Cand::ChainPending& cp : c.chainPending) {
                        if (cp.cbase == sb && cp.coff == so &&
                            cp.frame == sf && cp.width == bst.width) {
                            hitsPending = true;
                            break;
                        }
                    }
                    if (hitsPending) {
                        ok = false;
                        break;
                    }
                    continue;
                }
                const ChainScan::CommitInfo& ci = cit->second;
                const auto fkey = std::make_tuple(ci.cbase, ci.coff,
                                                  ci.frame, ci.width);
                if (c.fragileKeys.count(fkey)) {
                    ok = false;
                    break;
                }
                for (size_t pi = 0; pi < c.chainPending.size(); ++pi) {
                    if (cpCleared[pi]) continue;
                    const Cand::ChainPending& cp = c.chainPending[pi];
                    if (cp.cbase != ci.cbase || cp.coff != ci.coff ||
                        cp.frame != ci.frame || cp.width != ci.width)
                        continue;
                    if (ci.reg == cp.reg) {
                        cpCleared[pi] = 1;
                        cpRanges[pi].clear();
                    } else {
                        cpRanges[pi].insert(cpRanges[pi].end(),
                                            ci.writes.begin(),
                                            ci.writes.end());
                    }
                }
            }
            // Pending-state threading: every container access this use
            // resolves through the candidate is checked against the
            // pending ranges still live at the use — the same discipline
            // collectChainTemps applies to direct temp uses. Extracts may
            // not touch pending bits; insert preserve reads may only
            // leave pending bits inside the overwritten field.
            if (ok && !c.chainPending.empty()) {
                std::vector<ChainAccess> accs;
                if (u.stmt >= 0)
                    collectChainStmtAccesses(*u.sp, c.reg, candLookup,
                                             accs);
                else
                    collectChainExprAccesses(u.term, c.reg, candLookup,
                                             accs, 0);
                for (const ChainAccess& a : accs) {
                    uint32_t kb = 0;
                    int64_t ko = 0;
                    bool kf = false;
                    if (!a.load ||
                        !chainKeyAt(structs, slots, a.load->lhs,
                                    a.load->width, kb, ko, kf, arch))
                        continue;
                    for (size_t pi = 0;
                         pi < c.chainPending.size() && ok; ++pi) {
                        if (cpCleared[pi] || cpRanges[pi].empty())
                            continue;
                        const Cand::ChainPending& cp =
                            c.chainPending[pi];
                        if (cp.cbase != kb || cp.coff != ko ||
                            cp.frame != kf || cp.width != a.load->width)
                            continue;
                        if (chainPendingConflict(cpRanges[pi], a)) {
                            ok = false;
                            break;
                        }
                    }
                    if (!ok) break;
                }
            }
            if (!ok) break;
        }
        if (ok) {
            c.qualified = true;
            vtemps.emplace(c.reg, c.expr);
        }
    }
    return vtemps;
}


void applyFrameSlotBitfieldNames(StructMap& structs,
                                 const FrameSlots* slots,
                                 const ArchInfo& arch);


void recoverBitfields(const Function& fn, StructMap& structs,
                      const FrameSlots* slots, const ArchInfo& arch) {
    LoadTempMap temps = collectLoadTemps(fn, structs, slots, arch);
    const ChainScan chains =
        collectChainTemps(fn, structs, slots, temps, arch);
    const LoadTempMap vtemps =
        collectValueTemps(fn, structs, slots, temps, &chains, arch);
    const BitTempLookup tlookup{&temps, nullptr, &vtemps};
    BitfieldScan scan;
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            const Stmt& s = blk.stmts[i];
            const auto pos = std::make_pair(static_cast<int>(b),
                                            static_cast<int>(i));
            // Update-temp definition: the Assign writes no memory — scan
            // only the insert source and container address for OTHER
            // containers' accesses (mirrors the consumed-store path).
            const auto dit = chains.defs.find(pos);
            if (dit != chains.defs.end()) {
                const ChainCand& c = dit->second;
                scanBitfieldExpr(c.value, structs, scan, &tlookup, slots,
                                 0, arch);
                scanBitfieldExpr(c.addrExpr, structs, scan, &tlookup,
                                 slots, 0, arch);
                continue;
            }
            // Commit store `*C = r`: records the temp's pending bit ranges
            // as insert accesses instead of marking the offset plain. The
            // store itself still emits raw (full-word) — scan its address
            // and value normally minus the plain marking.
            const auto cit = chains.commits.find(pos);
            if (cit != chains.commits.end()) {
                const ChainScan::CommitInfo& ci = cit->second;
                auto& oi = scan.byBase[ci.cbase][ci.coff];
                if (ci.frame) noteFrameWidth(oi, ci.width);
                const int wbits = static_cast<int>(ci.width) * 8;
                for (const auto& wr : ci.writes) {
                    if (wr.first >= 0 && wr.second >= wr.first &&
                        wr.second < wbits)
                        oi.ranges[{wr.first, wr.second}].insert = true;
                    else
                        oi.bad = true;
                }
                scanBitfieldExpr(s.addr, structs, scan, &tlookup, slots, 0,
                                 arch);
                scanBitfieldExpr(s.value, structs, scan, &tlookup, slots,
                                 0, arch);
                continue;
            }
            scanBitfieldStmt(s, structs, scan, &tlookup, slots, arch);
        }
        const Terminator& t = blk.term;
        for (const ExprPtr& e :
             {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            scanBitfieldExpr(e, structs, scan, &tlookup, slots, 0, arch);
        for (const auto& a : t.tailArgs)
            scanBitfieldExpr(a, structs, scan, &tlookup, slots, 0, arch);
    }
    if (scan.byBase.empty()) return;
    for (auto& [reg, sd] : structs) {
        const auto sit = scan.byBase.find(reg);
        if (sit == scan.byBase.end()) continue;
        std::vector<StructField> kept;
        std::vector<BitfieldGroup> groups;
        for (const auto& f : sd.fields) {
            const auto oit = sit->second.find(f.offset);
            bool ok = oit != sit->second.end() && !oit->second.plain &&
                      !oit->second.bad && !oit->second.ranges.empty();
            if (ok) {
                std::vector<std::pair<int, int>> rs;
                for (const auto& [rg, acc] : oit->second.ranges)
                    rs.push_back(rg);
                std::sort(rs.begin(), rs.end());
                const int wbits = f.width * 8;
                for (size_t i = 0; i < rs.size() && ok; ++i) {
                    if (rs[i].first < 0 || rs[i].second >= wbits ||
                        rs[i].second < rs[i].first ||
                        (i > 0 && rs[i].first <= rs[i - 1].second))
                        ok = false;
                }
                if (ok) {
                    BitfieldGroup g;
                    g.offset = f.offset;
                    g.widthBytes = f.width;
                    const std::string prefix =
                        f.name.empty()
                            ? "f_" + std::to_string(f.offset)
                            : f.name;
                    const int64_t fbit0 = f.offset * 8;
                    // DWARF bitfield members inside this field's bit range
                    // are authoritative: they contribute real names/types
                    // for the observed extract/insert ranges they match,
                    // plus declarators for ranges the idioms never touch.
                    struct DwarfBit {
                        int lo = 0, hi = 0;
                        std::string name, ctype;
                    };
                    std::vector<DwarfBit> dbits;
                    for (const auto& dm : sd.dwarfBits) {
                        if (dm.bitOffset < fbit0 ||
                            dm.bitOffset + dm.bitSize >
                                fbit0 + f.width * 8)
                            continue;
                        DwarfBit db;
                        db.lo = static_cast<int>(dm.bitOffset - fbit0);
                        db.hi = db.lo + dm.bitSize - 1;
                        db.name = sanitizeName(dm.name);
                        db.ctype = bitfieldCtype(dm.type, dm.bitSize);
                        if (db.name.empty() || db.ctype.empty()) continue;
                        dbits.push_back(std::move(db));
                    }
                    std::vector<std::pair<int, int>> covered;
                    for (const auto& r : rs) {
                        const BitRangeAcc& acc =
                            oit->second.ranges.at(r);
                        const bool signExt = acc.sign == 2;
                        BitfieldMember m;
                        m.lo = r.first;
                        m.hi = r.second;
                        const DwarfBit* hit = nullptr;
                        for (const auto& db : dbits) {
                            if (db.lo == m.lo && db.hi == m.hi) {
                                hit = &db;
                                break;
                            }
                        }
                        if (hit) {
                            m.name = hit->name;
                            m.ctype = hit->ctype;
                            if (signExt) {
                                // The idiom proves SIGN-extension: keep a
                                // signed declarator. A signed DWARF type
                                // that fits is authoritative; an unsigned
                                // one contradicts the observed sar idiom,
                                // so fall back to the signed container.
                                if (!isSignedIntCtype(m.ctype))
                                    m.ctype = signedContainerCtype(f.width);
                            } else {
                                // The matched idiom only proves
                                // ZERO-extending (logical) accesses; a
                                // signed DWARF member type would
                                // sign-extend on read and change values
                                // for bit patterns at/above the sign bit.
                                // Prefer the unsigned spelling — it models
                                // the observed machine behavior.
                                if (m.ctype == "int8_t")
                                    m.ctype = "uint8_t";
                                else if (m.ctype == "int16_t")
                                    m.ctype = "uint16_t";
                                else if (m.ctype == "int32_t")
                                    m.ctype = "uint32_t";
                                else if (m.ctype == "int64_t")
                                    m.ctype = "uint64_t";
                            }
                        } else {
                            m.name = sanitizeName(prefix + "_b" +
                                                  std::to_string(r.first) +
                                                  "_" +
                                                  std::to_string(r.second));
                            // Synthesized members spell the container type
                            // explicitly: sign-proven ranges get the signed
                            // spelling so reads sign-extend like the sar
                            // idiom; unsigned-proven ranges keep the
                            // zero-extending unsigned spelling.
                            m.ctype = signExt
                                          ? signedContainerCtype(f.width)
                                          : unsignedContainerCtype(f.width);
                        }
                        if (signExt) g.hasSigned = true;
                        g.members.push_back(std::move(m));
                        covered.push_back(r);
                    }
                    // DWARF members with no observed access still get
                    // declared so their bits stay allocated; skip any that
                    // intersect an observed range (already declared above).
                    for (const auto& db : dbits) {
                        bool overlaps = false;
                        for (const auto& r : covered) {
                            if (db.lo <= r.second && r.first <= db.hi) {
                                overlaps = true;
                                break;
                            }
                        }
                        if (overlaps) continue;
                        BitfieldMember m;
                        m.lo = db.lo;
                        m.hi = db.hi;
                        m.name = db.name;
                        m.ctype = db.ctype;
                        g.members.push_back(std::move(m));
                    }
                    std::sort(g.members.begin(), g.members.end(),
                              [](const BitfieldMember& a,
                                 const BitfieldMember& b) {
                                  return a.lo < b.lo;
                              });
                    // Enforce the group's non-overlap invariant: drop any
                    // member that collides with its predecessor.
                    std::vector<BitfieldMember> clean;
                    int prevHi = -1;
                    for (const auto& m : g.members) {
                        if (m.lo <= prevHi || m.hi >= f.width * 8) continue;
                        clean.push_back(m);
                        prevHi = m.hi;
                    }
                    if (clean.empty()) {
                        kept.push_back(f);
                        continue;
                    }
                    g.members = std::move(clean);
                    groups.push_back(std::move(g));
                }
            }
            if (!ok) kept.push_back(f);
        }
        sd.fields = std::move(kept);
        sd.bitfields = std::move(groups);
    }
    buildFrameBitfieldGroups(scan, structs);
    applyFrameSlotBitfieldNames(structs, slots, arch);
    // Publish qualified value temps to every struct: they are
    // function-wide (a temp's defining expr may load from several
    // containers), so the printer's per-struct lookup finds them no
    // matter which struct the temp's uses target.
    if (!vtemps.empty()) {
        for (auto& [b, sd] : structs) {
            for (const auto& [r, e] : vtemps) sd.valueTemps.emplace(r, e);
        }
    }
}


// DWARF scalar-slot naming for synthesized frame bitfield members: a
// frame container whose byte range is covered by a non-aggregate
// FrameSlot (a DWARF local/param home slot like `unsigned flags`) gets
// member names derived from the variable — `flags_b35_37` — with bit
// positions absolute within the slot (little-endian LSB-first, matching
// DwarfMember::bitOffset) so sub-word containers of wider slots stay
// unique. Aggregate slots never reach here: their accesses were vetoed
// from the scan and their bitfields already print `slot.member`. A
// container only partially inside a slot keeps synthesized names.
void applyFrameSlotBitfieldNames(StructMap& structs,
                                 const FrameSlots* slots,
                                 const ArchInfo& arch) {
    if (!slots || slots->empty()) return;
    for (auto& [reg, sd] : structs) {
        // FrameSlots describe fbreg offsets relative to the frame
        // pointer only; containers on other bases (sp-relative survivors,
        // pointer bases) have no DWARF slot to name from.
        if (!sd.isFrame || reg != arch.conv.framePointer ||
            sd.bitfields.empty())
            continue;
        // Member names share the struct's namespace across bitfield
        // groups (and with any named byte fields): seed the used set so
        // DWARF-derived names cannot collide.
        std::unordered_set<std::string> used;
        for (const auto& f : sd.fields)
            if (!f.name.empty()) used.insert(f.name);
        for (const auto& g : sd.bitfields)
            for (const auto& m : g.members) used.insert(m.name);
        for (auto& g : sd.bitfields) {
            // Group offsets are rebased to frameAnchor; recover the
            // container's absolute fbreg delta.
            const int64_t delta = g.offset + sd.frameAnchor;
            const FrameSlot* hit = nullptr;
            for (const FrameSlot& s : *slots) {
                if (s.structName.empty() && s.structMembers.empty() &&
                    !s.name.empty() && s.width > 0 &&
                    s.fbreg <= delta &&
                    delta + g.widthBytes <= s.fbreg + s.width) {
                    hit = &s;
                    break;
                }
            }
            if (!hit) continue;
            const std::string prefix = sanitizeName(hit->name);
            if (prefix.empty()) continue;
            const int64_t bitBase = (delta - hit->fbreg) * 8;
            for (auto& m : g.members) {
                const std::string base = prefix + "_b" +
                                         std::to_string(bitBase + m.lo) +
                                         "_" + std::to_string(bitBase + m.hi);
                std::string nm = base;
                for (int n = 2; !used.insert(nm).second; ++n)
                    nm = base + "_" + std::to_string(n);
                m.name = std::move(nm);
            }
        }
    }
}


// Frame-slot aggregate bitfield recovery: stack objects (and any other
// constant-offset memory) accessed through `reg + delta` addresses get
// the same mask/shift idiom treatment as register aggregates. Each
// surviving (reg, delta, width) container becomes one bitfield group in
// a synthesized `struct S_frame_<reg>_<anchor>` whose base sits at
// `reg + frameAnchor`; group offsets are rebased to the smallest kept
// delta. A container forms only when every access at its (reg, delta)
// is a recognized idiom access — plain/bad/width-conflicted records
// veto exactly like the register path. Frame defs that produce no
// members are erased: they carry no fields, so nothing else references
// them.
void buildFrameBitfieldGroups(BitfieldScan& scan, StructMap& structs) {
    for (auto& [reg, offs] : scan.byBase) {
        struct Cand {
            int64_t delta;
            int width;
            const BitfieldScan::OffInfo* oi;
        };
        std::vector<Cand> cands;
        for (auto& [delta, oi] : offs) {
            if (oi.plain || oi.bad || oi.ranges.empty() ||
                oi.width < 1 || oi.width > 4)
                continue;
            cands.push_back({delta, oi.width, &oi});
        }
        if (cands.empty()) continue;
        std::sort(cands.begin(), cands.end(),
                  [](const Cand& a, const Cand& b) {
                      return a.delta < b.delta;
                  });
        // Validate each container's ranges (same non-overlap rule as the
        // register path) before committing to a group.
        std::vector<const Cand*> kept;
        for (const Cand& c : cands) {
            const int wbits = c.width * 8;
            std::vector<std::pair<int, int>> rs;
            for (const auto& [rg, acc] : c.oi->ranges) rs.push_back(rg);
            std::sort(rs.begin(), rs.end());
            bool ok = true;
            for (size_t i = 0; i < rs.size() && ok; ++i) {
                if (rs[i].first < 0 || rs[i].second >= wbits ||
                    rs[i].second < rs[i].first ||
                    (i > 0 && rs[i].first <= rs[i - 1].second))
                    ok = false;
            }
            if (ok) kept.push_back(&c);
        }
        if (kept.empty()) continue;
        StructDef& sd = structs[reg];
        sd.isFrame = true;
        sd.frameAnchor = kept.front()->delta;
        std::vector<BitfieldGroup> groups;
        for (const Cand* c : kept) {
            BitfieldGroup g;
            g.offset = c->delta - sd.frameAnchor;
            g.widthBytes = c->width;
            const std::string prefix =
                "f_" + std::to_string(g.offset);
            std::vector<std::pair<int, int>> rs;
            for (const auto& [rg, acc] : c->oi->ranges) rs.push_back(rg);
            std::sort(rs.begin(), rs.end());
            for (const auto& r : rs) {
                const BitRangeAcc& acc = c->oi->ranges.at(r);
                const bool signExt = acc.sign == 2;
                BitfieldMember m;
                m.lo = r.first;
                m.hi = r.second;
                m.name = sanitizeName(prefix + "_b" +
                                      std::to_string(r.first) + "_" +
                                      std::to_string(r.second));
                m.ctype = signExt ? signedContainerCtype(c->width)
                                  : unsignedContainerCtype(c->width);
                if (signExt) g.hasSigned = true;
                g.members.push_back(std::move(m));
            }
            groups.push_back(std::move(g));
        }
        sd.name = "S_frame_" + sanitizeName(regName(reg)) + "_" +
                  (sd.frameAnchor >= 0
                       ? std::to_string(sd.frameAnchor)
                       : "m" + std::to_string(-sd.frameAnchor));
        sd.bitfields = std::move(groups);
    }
    for (auto it = structs.begin(); it != structs.end();) {
        if (it->second.isFrame && it->second.bitfields.empty() &&
            it->second.fields.empty())
            it = structs.erase(it);
        else
            ++it;
    }
}

}  // namespace detail
}  // namespace dc
