#include "emit_internal.hpp"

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


// Recognizes bitfield extract idioms on an expression:
//   (x >> n) & ((1<<k)-1)     -> bits [n, n+k), zero-extended
//   x & ((1<<k)-1)            -> bits [0, k), zero-extended
//   (x & (M << n)) >> n       -> bits [n, n+k), zero-extended
//   x >> n (bare logical shr)-> bits [n, 31]  (x's high bits only)
//   (x << s) >>s s            -> bits [0, 31-s], SIGN-extended
// The container must be a Load node (or a qualified load temp resolving
// to one); callers verify it lands on a recovered struct field. Anything
// else returns nullopt.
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
        int k = 0;
        if (!lowOnesMask(mask, k)) return std::nullopt;
        if (x->kind == Expr::Kind::Bin && x->binOp == BinOp::Shr) {
            const auto n = immOf(x->rhs);
            const ExprPtr* lp = n ? bitContainer(x->lhs, temps) : nullptr;
            if (!n || *n < 1 || *n > 31 || !lp)
                return std::nullopt;
            return BitExtract{*lp, static_cast<int>(*n),
                              static_cast<int>(*n) + k - 1};
        }
        if (const ExprPtr* lp = bitContainer(x, temps))
            return BitExtract{*lp, 0, k - 1};
        return std::nullopt;
    }
    if (e->binOp == BinOp::Shr) {
        const auto n = immOf(e->rhs);
        if (!n || *n < 1 || *n > 31) return std::nullopt;
        // `(L & (M << n)) >> n`: the mask sits at the field's bit position.
        const ExprPtr& m = e->lhs;
        if (m->kind == Expr::Kind::Bin && m->binOp == BinOp::And) {
            auto parts = andImmParts(m);
            if (parts) {
                if (const ExprPtr* lp =
                        bitContainer(parts->first, temps)) {
                    const uint32_t fm = parts->second;
                    const uint32_t low = (uint32_t(1) << *n) - 1;
                    const uint32_t shifted = fm >> *n;
                    int k = 0;
                    if ((fm & low) == 0 && lowOnesMask(shifted, k) &&
                        static_cast<uint64_t>(k) + *n <= 32)
                        return BitExtract{*lp, static_cast<int>(*n),
                                          static_cast<int>(*n) + k - 1};
                }
            }
        }
        // Bare `L >> n`: the logical shift fills zeros, so the result is
        // exactly bits [n, 31] of the container.
        if (const ExprPtr* lp = bitContainer(m, temps))
            return BitExtract{*lp, static_cast<int>(*n), 31};
        return std::nullopt;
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
        if (const ExprPtr* lp = bitContainer(sh->lhs, temps)) {
            BitExtract ex{*lp, 0, 31 - static_cast<int>(*s)};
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
                      const ArchInfo& arch) {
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
                                 slots, depth + 1, arch);
                return;
            }
        }
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1, arch);
        scanBitfieldExpr(e->rhs, structs, scan, temps, slots, depth + 1, arch);
        return;
    }
    if (e->kind == Expr::Kind::Un) {
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1, arch);
        return;
    }
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma) {
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1, arch);
        scanBitfieldExpr(e->rhs, structs, scan, temps, slots, depth + 1, arch);
        scanBitfieldExpr(e->selElse, structs, scan, temps, slots, depth + 1, arch);
        return;
    }
    if (e->kind == Expr::Kind::Load) {
        uint32_t base = 0;
        int64_t off = 0;
        if (structFieldAt(structs, e->lhs, e->width, base, off, arch)) {
            scan.byBase[base][off].plain = true;
        } else if (!e->fpSize &&
                   frameContainerKey(structs, slots, e->lhs, e->width,
                                     base, off, arch)) {
            auto& oi = scan.byBase[base][off];
            noteFrameWidth(oi, e->width);
            oi.plain = true;
        }
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1, arch);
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


void recoverBitfields(const Function& fn, StructMap& structs,
                      const FrameSlots* slots, const ArchInfo& arch) {
    const LoadTempMap temps = collectLoadTemps(fn, structs, slots, arch);
    const BitTempLookup tlookup{&temps, nullptr};
    BitfieldScan scan;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts)
            scanBitfieldStmt(s, structs, scan, &tlookup, slots, arch);
        const Terminator& t = b.term;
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
