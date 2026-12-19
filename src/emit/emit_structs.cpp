#include "emit_internal.hpp"
#include "dc/pdb.hpp"

namespace dc {
namespace detail {

// Defined in emit_types.cpp.
std::string pdbTypeSpelling(const PdbFile& pdb, uint32_t typeIndex,
                            int depth = 0);


// Byte size a member's declared type occupies inside the packed struct —
// used only for padding so offsetof() stays honest for narrow field types.
// Pointers occupy the arch word size (4 on RV32, 8 on 64-bit targets);
// canonical scalar names size themselves via ctypeBitWidth.
int frameFieldSize(const std::string& t, const ArchInfo& arch) {
    if (!t.empty() && t.back() == '*') return arch.addrBits / 8;
    const int w = ctypeBitWidth(t);
    if (w > 0) return w / 8;
    if (t.find("16") != std::string::npos) return 2;
    if (t.find('8') != std::string::npos) return 1;
    return 4;
}


// Decompose `base + const` where base is a single register: Add/Sub with
// immediates only and exactly one register leaf. Returns false for indexed
// or multi-register shapes.
bool constOffsetAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     int64_t& off, int depth, const ArchInfo& arch) {
    if (!e || depth > 16) return false;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == arch.conv.zeroReg || baseSet) return false;
            base = e->reg;
            baseSet = true;
            return true;
        case Expr::Kind::Imm:
            off += e->imm;
            return true;
        case Expr::Kind::Bin: {
            if (e->binOp == BinOp::Add)
                return constOffsetAddr(e->lhs, base, baseSet, off, depth + 1, arch) &&
                       constOffsetAddr(e->rhs, base, baseSet, off, depth + 1, arch);
            if (e->binOp == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm) {
                if (!constOffsetAddr(e->lhs, base, baseSet, off, depth + 1, arch))
                    return false;
                off -= e->rhs->imm;
                return true;
            }
            return false;
        }
        default:
            return false;
    }
}


void noteConstAccess(const ExprPtr& addr, AccessTable& acc, bool isStore,
                     uint32_t storeWidth, uint32_t fpSize,
                     const ArchInfo& arch) {
    uint32_t base = 0;
    bool baseSet = false;
    int64_t off = 0;
    if (!constOffsetAddr(addr, base, baseSet, off, 0, arch) || !baseSet || off < 0 ||
        off > 4096)
        return;
    auto& slot = acc[base][off];
    if (!isStore) return;
    // FP stores (fsw/fsd) record into the FP lane so they can form
    // float/double members or veto an integer field at the same offset.
    if (fpSize) slot.fpStoreWidths.insert(static_cast<int>(storeWidth));
    else slot.storeWidths.insert(static_cast<int>(storeWidth));
}


void collectExprAccesses(const ExprPtr& e, AccessTable& acc, int depth,
                         const ArchInfo& arch) {
    if (!e || depth > 24) return;
    if (e->kind == Expr::Kind::Load) {
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (constOffsetAddr(e->lhs, base, baseSet, off, 0, arch) && baseSet && off >= 0 &&
            off <= 4096) {
            // FP loads (flw/fld) track their own lane: signExt is an
            // integer-load concept and must not leak into FP fields.
            if (e->fpSize)
                acc[base][off].fpLoadWidths.insert(static_cast<int>(e->width));
            else {
                acc[base][off].loadKinds.emplace(static_cast<int>(e->width),
                                                 e->signExt);
            }
        }
        collectExprAccesses(e->lhs, acc, depth + 1, arch);
        return;
    }
    if (e->kind == Expr::Kind::Bin || e->kind == Expr::Kind::Select ||
        e->kind == Expr::Kind::Fma) {
        collectExprAccesses(e->lhs, acc, depth + 1, arch);
        collectExprAccesses(e->rhs, acc, depth + 1, arch);
        if (e->kind != Expr::Kind::Bin)
            collectExprAccesses(e->selElse, acc, depth + 1, arch);
    } else if (e->kind == Expr::Kind::Un) {
        collectExprAccesses(e->lhs, acc, depth + 1, arch);
    }
}


void collectStmtAccesses(const Stmt& stmt, AccessTable& acc,
                         const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            collectExprAccesses(stmt.value, acc, 0, arch);
            break;
        case StmtKind::Store:
            // lr.w only reads; sc.w/AMOs do write (conditionally for sc.w,
            // which still counts as a potential store access).
            if (!stmt.atomic || stmt.atomicOp != AtomicOp::Lr)
                noteConstAccess(stmt.addr, acc, true, stmt.width, stmt.fpSize,
                                arch);
            collectExprAccesses(stmt.value, acc, 0, arch);
            collectExprAccesses(stmt.mask, acc, 0, arch);
            break;
        case StmtKind::Call:
            collectExprAccesses(stmt.cond, acc, 0, arch);
            collectExprAccesses(stmt.callee, acc, 0, arch);
            for (const auto& a : stmt.args) collectExprAccesses(a, acc, 0, arch);
            break;
        default:
            break;
    }
}


// Scan every load/store address in the function; group accesses by base
// register and constant offset. A struct is synthesized per base register
// when at least two consistent, non-overlapping fields remain — and only
// when the pattern is not already expressible as uniform element indexing
// (`a1[0]`, `a1[1]`, ... reads better than `->f_0`, `->f_4`, ...).
StructMap recoverStructs(const Function& fn, const TypeMap* types,
                        const std::unordered_map<uint32_t, StructOverride>* ov,
                        const ArchInfo& arch) {
    AccessTable acc;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) collectStmtAccesses(s, acc, arch);
        collectExprAccesses(b.term.cond, acc, 0, arch);
        collectExprAccesses(b.term.targetExpr, acc, 0, arch);
        collectExprAccesses(b.term.switchIndex, acc, 0, arch);
        collectExprAccesses(b.term.retVal, acc, 0, arch);
        for (const auto& a : b.term.tailArgs) collectExprAccesses(a, acc, 0, arch);
    }

    // Pointer-to-aggregate frame slots: the DWARF merge plants pointee
    // layouts in `ov` under dwarfPtrSlotKey(fbreg) — top-bit keys no
    // register id can collide with. A register whose EVERY definition is
    // a pointer-width load of the same `framePointer ± k` slot provably
    // carries that slot's pointer, so member accesses through it take
    // the pointee layout (the local-variable counterpart of the
    // ABI-register param overrides). Direct register overrides stay
    // authoritative.
    std::unordered_map<uint32_t, int64_t> slotPtrRegs;
    if (ov) {
        struct SlotDef {
            bool seen = false;
            bool ok = true;
            int64_t fb = 0;
        };
        std::unordered_map<uint32_t, SlotDef> defs;
        const uint32_t ptrBytes =
            static_cast<uint32_t>(arch.addrBits / 8);
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind != StmtKind::Assign) continue;
                int64_t fb = 0;
                bool isSlot = false;
                if (s.value && s.value->kind == Expr::Kind::Load &&
                    s.value->lhs &&
                    s.value->width == ptrBytes) {
                    const ExprPtr& a = s.value->lhs;
                    if (a->kind == Expr::Kind::Bin) {
                        if (a->binOp == BinOp::Sub && a->lhs && a->rhs &&
                            a->lhs->kind == Expr::Kind::Reg &&
                            a->lhs->reg == arch.conv.framePointer &&
                            a->rhs->kind == Expr::Kind::Imm) {
                            fb = -a->rhs->imm;
                            isSlot = true;
                        } else if (a->binOp == BinOp::Add && a->lhs &&
                                   a->rhs &&
                                   a->lhs->kind == Expr::Kind::Reg &&
                                   a->lhs->reg == arch.conv.framePointer &&
                                   a->rhs->kind == Expr::Kind::Imm) {
                            fb = a->rhs->imm;
                            isSlot = true;
                        }
                    }
                }
                auto& d = defs[s.dst];
                const int64_t key = isSlot ? fb : INT64_MIN;
                if (!d.seen) {
                    d.seen = true;
                    d.fb = key;
                } else if (d.fb != key) {
                    d.ok = false;
                }
            }
        }
        for (const auto& [r, d] : defs)
            if (d.ok && d.fb != INT64_MIN) slotPtrRegs.emplace(r, d.fb);
    }

    // --- Copy-provenance clustering --------------------------------------
    // `dst = src` as the function's ONLY definition of dst makes dst an
    // alias of src's pointee: every access through dst hits the same
    // object src points at, so access clusters split across alias
    // registers merge into one candidate layout instead of several
    // partial ones (or none). All gates required:
    //  * dst has exactly one Assign def and it is a bare `Reg(src)` copy
    //    (a second def — e.g. `dst = dst + k` — breaks the alias);
    //  * the chain root is never assigned in the function (live-in
    //    value: params and untouched temporaries — a written root could
    //    point at a different object by the time dst is used);
    //  * when the function contains Call/Syscall statements, every
    //    register on the alias chain must be non-caller-saved — calls
    //    clobber caller-saved registers implicitly, which would break
    //    the alias between the copy and a later access;
    //  * chains resolve transitively; cycles are rejected.
    std::unordered_map<uint32_t, uint32_t> copyRoot;
    {
        struct CopyDef {
            int defs = 0;
            bool bare = false;
            uint32_t src = 0;
        };
        std::unordered_map<uint32_t, CopyDef> cdefs;
        bool hasCall = false;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall)
                    hasCall = true;
                if (s.kind != StmtKind::Assign) continue;
                auto& c = cdefs[s.dst];
                ++c.defs;
                c.bare = s.value && s.value->kind == Expr::Kind::Reg &&
                         s.value->reg != s.dst &&
                         s.value->reg != arch.conv.zeroReg;
                if (c.bare) c.src = s.value->reg;
            }
        }
        std::unordered_map<uint32_t, uint32_t> raw;
        for (const auto& [d, c] : cdefs)
            if (c.defs == 1 && c.bare) raw.emplace(d, c.src);
        for (const auto& [d, ignored] : raw) {
            (void)ignored;
            std::vector<uint32_t> chain;
            uint32_t cur = d;
            bool ok = true;
            std::unordered_set<uint32_t> seen;
            while (true) {
                const auto it = raw.find(cur);
                if (it == raw.end()) break;
                if (!seen.insert(cur).second || chain.size() >= 64) {
                    ok = false;
                    break;
                }
                chain.push_back(cur);
                cur = it->second;
            }
            if (!ok) continue;
            // The root must never be written: it is either absent from
            // cdefs entirely or present only via non-copy assigns — both
            // mean "not a stable live-in", so reject.
            const auto ri = cdefs.find(cur);
            if (ri != cdefs.end() && ri->second.defs > 0) continue;
            if (hasCall && isCallerSaved(cur, arch)) continue;
            bool chainOk = true;
            for (uint32_t n : chain) {
                if (hasCall && isCallerSaved(n, arch)) {
                    chainOk = false;
                    break;
                }
            }
            if (!chainOk) continue;
            for (uint32_t n : chain) copyRoot.emplace(n, cur);
        }
    }

    // Effective StructOverride for an access base: the register's own
    // override (or its DWARF pointer-slot pointee layout) wins; alias
    // registers then fall back to the provenance root's override so a
    // DWARF/--type layout named on `a0` also covers `t0 = a0` accesses.
    auto lookupSov = [&](uint32_t reg, uint32_t root)
        -> const StructOverride* {
        const auto probe = [&](uint32_t key) -> const StructOverride* {
            if (ov) {
                const auto it = ov->find(key);
                if (it != ov->end()) return &it->second;
            }
            const auto lit = slotPtrRegs.find(key);
            if (lit != slotPtrRegs.end() && ov) {
                const auto sit = ov->find(dwarfPtrSlotKey(lit->second));
                if (sit != ov->end()) return &sit->second;
            }
            return nullptr;
        };
        if (const StructOverride* s = probe(reg)) return s;
        if (root != reg) return probe(root);
        return nullptr;
    };

    // Field extraction + acceptance checks + StructDef construction,
    // factored out so provenance clusters and the per-register fallback
    // share identical rules. `nameReg` supplies the pointer-element type
    // for the uniform-indexing rejection and the synthesized tag name.
    auto buildDef = [&](uint32_t nameReg, const OffsetMap& offs,
                        const StructOverride* sov)
        -> std::optional<StructDef> {
        struct Cand {
            int64_t off;
            int width;
            std::string ctype;
        };
        std::vector<Cand> cands;
        for (auto& [off, info] : offs) {
            const bool hasInt =
                !info.loadKinds.empty() || !info.storeWidths.empty();
            const bool hasFp =
                !info.fpLoadWidths.empty() || !info.fpStoreWidths.empty();
            // Union-shaped conflict: integer and FP accesses at the same
            // byte offset cannot share one member — drop the field (the
            // accesses keep their raw casts) rather than guess.
            if (hasInt && hasFp) continue;
            int width = 0;
            std::string ctype;
            bool ok = true;
            if (hasFp) {
                // FP field: loads of one width (4 = float, 8 = double);
                // stores, when present, must agree on the same width.
                if (!info.fpLoadWidths.empty()) {
                    if (info.fpLoadWidths.size() != 1) continue;
                    width = *info.fpLoadWidths.begin();
                    for (int sw : info.fpStoreWidths) {
                        if (sw != width) { ok = false; break; }
                    }
                } else if (info.fpStoreWidths.size() == 1) {
                    // Store-only FP field: any FP value truncates
                    // identically, so signedness is irrelevant.
                    width = *info.fpStoreWidths.begin();
                } else {
                    continue;
                }
                if (!ok || (width != 4 && width != 8)) continue;
                ctype = width == 4 ? "float" : "double";
                cands.push_back({off, width, ctype});
                continue;
            }
            if (!info.loadKinds.empty()) {
                if (info.loadKinds.size() != 1) {
                    ok = false;
                } else {
                    const auto [w, s] = *info.loadKinds.begin();
                    width = w;
                    ctype = loadType(static_cast<uint32_t>(w), s);
                }
            } else if (info.storeWidths.size() == 1) {
                // Store-only field: any signedness truncates identically.
                width = *info.storeWidths.begin();
                ctype = loadType(static_cast<uint32_t>(width), true);
            } else {
                ok = false;
            }
            // Byte widths 1/2/4/8 cover every integer load/store the
            // lifter emits (8-byte only reachable on 64-bit targets).
            if (!ok || (width != 1 && width != 2 && width != 4 && width != 8))
                continue;
            for (int sw : info.storeWidths) {
                if (sw != width) { ok = false; break; }
            }
            if (ok) cands.push_back({off, width, ctype});
        }
        if (cands.size() < 2) return std::nullopt;
        std::sort(cands.begin(), cands.end(),
                  [](const Cand& a, const Cand& b) { return a.off < b.off; });
        // Reject overlapping field intervals (e.g. lw@4 beside lh@6).
        int64_t cursor = -1;
        bool overlap = false;
        for (const auto& c : cands) {
            if (c.off < cursor) { overlap = true; break; }
            cursor = c.off + c.width;
        }
        if (overlap) return std::nullopt;
        // Uniform element-indexing pattern: `a1[i]`/`a1[0]` already expresses
        // it when every field matches the pointer's element size and stays
        // element-aligned. Scalar (non-pointer) bases never qualify. A DWARF
        // aggregate override overrides this: `p->x`/`p->y` beats `p[0]`/`p[1]`.
        const int elem = ptrElemSize(typeName(types, nameReg, arch));
        bool uniform = elem > 0;
        for (const auto& c : cands) {
            if (c.width != elem || c.off % elem != 0) uniform = false;
        }
        if (uniform && !sov) return std::nullopt;

        StructDef sd;
        sd.name = sov && !sov->name.empty() ? sanitizeName(sov->name)
                                          : "S_" + regName(nameReg, arch);
        // An override that names nothing still leaves a synthetic `S_*`
        // tag — mark it inferred like the pure-guess case.
        sd.heuristic = (sov == nullptr || sov->name.empty());
        for (const auto& c : cands) {
            StructField f;
            f.offset = c.off;
            f.ctype = c.ctype;
            f.width = c.width;
            if (sov) {
                for (const auto& m : sov->members) {
                    // DWARF bitfield members share their container's byte
                    // offset; they never name the byte field — recoverBitfields
                    // turns them into named bitfield declarators instead.
                    if (m.bitSize > 0) continue;
                    if (m.offset == c.off &&
                        (m.width == 0 || m.width == c.width) &&
                        !m.name.empty()) {
                        f.name = sanitizeName(m.name);
                        break;
                    }
                }
            }
            sd.fields.push_back(std::move(f));
        }
        if (sov) {
            for (const auto& m : sov->members) {
                if (m.bitSize <= 0 || m.bitSize > 32 || m.bitOffset < 0 ||
                    m.name.empty())
                    continue;
                sd.dwarfBits.push_back(m);
            }
            std::sort(sd.dwarfBits.begin(), sd.dwarfBits.end(),
                      [](const StructMemberOverride& a,
                         const StructMemberOverride& b) {
                          return a.bitOffset < b.bitOffset;
                      });
        }
        return sd;
    };

    // Group access bases by provenance root; singleton clusters behave
    // exactly like the historical per-register scan.
    std::unordered_map<uint32_t, std::vector<uint32_t>> clusterMembers;
    for (const auto& [reg, offs] : acc) {
        (void)offs;
        const auto it = copyRoot.find(reg);
        clusterMembers[it == copyRoot.end() ? reg : it->second]
            .push_back(reg);
    }
    for (auto& [root, mems] : clusterMembers)
        std::sort(mems.begin(), mems.end());

    StructMap out;
    for (auto& [root, mems] : clusterMembers) {
        // Merge every alias's offset accesses into one candidate layout.
        OffsetMap merged;
        for (uint32_t r : mems) {
            const auto ait = acc.find(r);
            if (ait == acc.end()) continue;
            for (auto& [off, oa] : ait->second) {
                auto& slot = merged[off];
                slot.loadKinds.insert(oa.loadKinds.begin(),
                                      oa.loadKinds.end());
                slot.storeWidths.insert(oa.storeWidths.begin(),
                                        oa.storeWidths.end());
                slot.fpLoadWidths.insert(oa.fpLoadWidths.begin(),
                                         oa.fpLoadWidths.end());
                slot.fpStoreWidths.insert(oa.fpStoreWidths.begin(),
                                          oa.fpStoreWidths.end());
            }
        }
        const StructOverride* rootSov = lookupSov(root, root);
        auto clusterDef = buildDef(root, merged, rootSov);
        if (!clusterDef) {
            // No merged layout: each alias keeps its own historical scan.
            for (uint32_t r : mems) {
                const auto ait = acc.find(r);
                if (ait == acc.end()) continue;
                auto sd = buildDef(r, ait->second, lookupSov(r, r));
                if (sd) out.emplace(r, std::move(*sd));
            }
            continue;
        }
        for (uint32_t r : mems) {
            const StructOverride* sov = lookupSov(r, root);
            StructDef sd;
            if (sov == rootSov) {
                sd = *clusterDef;
            } else {
                auto alt = buildDef(root, merged, sov);
                if (!alt) continue;
                sd = std::move(*alt);
            }
            if (r != root && !sov) {
                // Deterministic per-alias tag (`S_a0_t0` style); the
                // layout-key dedup in emitProgram still shares one
                // file-scope declaration across identical layouts.
                sd.name = "S_" + regName(root, arch) + "_" +
                          regName(r, arch);
            }
            out.emplace(r, std::move(sd));
        }
    }
    // Two parameter registers may share one DWARF struct type; identical
    // block-scope redefinitions would not compile, so suffix collisions.
    {
        std::unordered_map<std::string, int> nameCount;
        for (const auto& [reg, sd] : out) ++nameCount[sd.name];
        for (auto& [reg, sd] : out) {
            if (nameCount[sd.name] > 1) sd.name += "_" + regName(reg, arch);
        }
    }
    return out;
}


// See emit_internal.hpp. The key covers every field the declaration
// printer consumes: byte fields (offset, declared type, width, member
// name) and bitfield groups (container offset/width, filler signedness,
// and each member's bit range, name, and declarator type). Field order
// is already canonical (sorted by offset / by lo), so equal layouts
// serialize identically. The unit-separator keeps type/name text from
// ever colliding with the delimiters.
std::string structLayoutKey(const StructDef& sd) {
    std::string k;
    k.reserve(256);
    const auto sep = [&k]() { k += '\x1f'; };
    for (const StructField& f : sd.fields) {
        k += "F";
        k += std::to_string(f.offset);
        sep();
        k += f.ctype;
        sep();
        k += std::to_string(f.width);
        sep();
        k += f.name;
        sep();
    }
    for (const BitfieldGroup& g : sd.bitfields) {
        k += "B";
        k += std::to_string(g.offset);
        sep();
        k += std::to_string(g.widthBytes);
        sep();
        k += g.hasSigned ? 's' : 'u';
        sep();
        for (const BitfieldMember& m : g.members) {
            k += "M";
            k += std::to_string(m.lo);
            k += '-';
            k += std::to_string(m.hi);
            sep();
            k += m.name;
            sep();
            k += m.ctype;
            sep();
        }
        k += 'g';
        sep();
    }
    return k;
}


// See emit_internal.hpp. Byte fields and bitfield groups interleave by
// offset; bitfield groups emit `: gap` padding so the observed bit
// ranges land at their container positions (LSB-first on little-endian
// targets, matching the RV32 word order).
void appendStructDefDecl(std::string& out, const StructDef& sd,
                         const DwarfTypes* dwarfTypes,
                         const std::string& indent) {
    out += indent + "struct __attribute__((packed)) " + sd.name + " {";
    if (sd.heuristic || sd.isFrame) {
        // Honest provenance: this tag is a guess synthesized from
        // load/store offset patterns — no DWARF DIE or --type override
        // named the layout (member names may still come from DWARF
        // bitfield metadata, but the aggregate itself is inferred).
        out += "  // inferred layout: " +
               std::to_string(sd.fields.size() + sd.bitfields.size()) +
               " access-derived member(s)";
    }
    out += "\n";
    const std::string mem = indent + "  ";
    size_t fi = 0, bi = 0;
    int64_t cursor = 0;
    const auto padTo = [&](int64_t target) {
        if (target > cursor) {
            out += mem + "uint8_t _pad_" + std::to_string(cursor) + "[" +
                   std::to_string(target - cursor) + "];\n";
            cursor = target;
        }
    };
    while (fi < sd.fields.size() || bi < sd.bitfields.size()) {
        const bool useField =
            bi >= sd.bitfields.size() ||
            (fi < sd.fields.size() &&
             sd.fields[fi].offset < sd.bitfields[bi].offset);
        if (useField) {
            const StructField& f = sd.fields[fi++];
            padTo(f.offset);
            const std::string fname =
                f.name.empty() ? "f_" + std::to_string(f.offset) : f.name;
            out += mem + dwarfTypeSpelling(dwarfTypes, f.ctype) + " " +
                   fname + ";\n";
            cursor = f.offset + f.width;
        } else {
            const BitfieldGroup& g = sd.bitfields[bi++];
            padTo(g.offset);
            // Groups with a sign-proven member spell fillers with the
            // signed container type so the whole run shares one
            // declarator signedness class.
            const char* bt = g.hasSigned
                                  ? (g.widthBytes == 1   ? "int8_t"
                                     : g.widthBytes == 2 ? "int16_t"
                                     : g.widthBytes == 4 ? "int32_t"
                                                         : "int64_t")
                                  : (g.widthBytes == 1   ? "uint8_t"
                                     : g.widthBytes == 2 ? "uint16_t"
                                     : g.widthBytes == 4 ? "uint32_t"
                                                         : "uint64_t");
            int bitCur = 0;
            for (const auto& m : g.members) {
                if (m.lo > bitCur)
                    out += mem + std::string(bt) + " : " +
                           std::to_string(m.lo - bitCur) + ";\n";
                // DWARF members carry their real declarator type
                // (signedness matters on read); synthesized members fall
                // back to the container type.
                const std::string mt =
                    dwarfTypeSpelling(dwarfTypes, m.ctype.empty() ? bt
                                                                   : m.ctype);
                out += mem + mt + " " + m.name + " : " +
                       std::to_string(m.hi - m.lo + 1) + ";\n";
                bitCur = m.hi + 1;
            }
            if (bitCur < g.widthBytes * 8)
                out += mem + std::string(bt) + " : " +
                       std::to_string(g.widthBytes * 8 - bitCur) + ";\n";
            cursor = g.offset + g.widthBytes;
        }
    }
    out += indent + "};\n";
}


namespace {

constexpr int kMaxPdbStructDepth = 8;
constexpr size_t kMaxPdbStructMembers = 256;

int pdbSimpleWidth(uint32_t typeIndex, const ArchInfo& arch) {
    std::string s = PdbFile::simpleTypeName(typeIndex);
    if (s.empty() || s == "void" || s == "<untranslated>") return 0;
    if (s.size() >= 2 && s.compare(s.size() - 2, 2, " *") == 0)
        return static_cast<int>(arch.addrBits / 8);
    if (s == "bool" || s == "char" || s == "signed char" ||
        s == "unsigned char" || s == "int8_t" || s == "uint8_t")
        return 1;
    if (s == "short" || s == "unsigned short" || s == "int16_t" ||
        s == "uint16_t" || s == "char16_t" || s == "wchar_t")
        return 2;
    if (s == "int" || s == "unsigned int" || s == "long" ||
        s == "unsigned long" || s == "int32_t" || s == "uint32_t" ||
        s == "float" || s == "HRESULT" || s == "char32_t")
        return 4;
    if (s == "long long" || s == "unsigned long long" || s == "int64_t" ||
        s == "uint64_t" || s == "double" || s == "long double")
        return 8;
    if (s == "__int128" || s == "unsigned __int128") return 16;
    return 0;
}

int pdbMemberWidthImpl(const PdbFile& pdb, uint32_t typeIndex, int depth,
                       const ArchInfo& arch,
                       std::unordered_set<uint32_t>& visiting) {
    if (depth > kMaxPdbStructDepth) return 0;
    const PdbType* t = pdb.findType(typeIndex);
    if (!t) return pdbSimpleWidth(typeIndex, arch);
    if (!visiting.insert(typeIndex).second) return 0;
    struct Guard {
        std::unordered_set<uint32_t>& set;
        uint32_t id;
        ~Guard() { set.erase(id); }
    } guard{visiting, typeIndex};

    switch (t->kind) {
    case PdbTypeKind::Void:
        return 0;
    case PdbTypeKind::Simple:
        return pdbSimpleWidth(typeIndex, arch);
    case PdbTypeKind::Pointer:
        return t->size > 0 && t->size <= 16
                   ? static_cast<int>(t->size)
                   : static_cast<int>(arch.addrBits / 8);
    case PdbTypeKind::Modifier:
    case PdbTypeKind::BitField:
        return pdbMemberWidthImpl(pdb, t->referent, depth + 1, arch, visiting);
    case PdbTypeKind::Enum:
        if (t->size > 0 && t->size <= 16) return static_cast<int>(t->size);
        return pdbMemberWidthImpl(pdb, t->underlyingType, depth + 1, arch,
                                  visiting);
    case PdbTypeKind::Struct:
    case PdbTypeKind::Union:
        if (t->isForwardRef && !t->name.empty()) {
            const PdbType* full = pdb.findTypeByName(t->name);
            if (full && !full->isForwardRef && full->size > 0 &&
                full->size <= 1024) {
                return static_cast<int>(full->size);
            }
        }
        return (t->size > 0 && t->size <= 1024) ? static_cast<int>(t->size)
                                                : 0;
    case PdbTypeKind::Array:
        return (t->size > 0 && t->size <= 4096) ? static_cast<int>(t->size)
                                                : 0;
    default:
        return 0;
    }
}

const PdbType* unwrapPdbAggregate(const PdbFile& pdb, uint32_t typeIndex,
                                  std::unordered_set<uint32_t>& visiting) {
    uint32_t cur = typeIndex;
    for (int depth = 0; depth < kMaxPdbStructDepth; ++depth) {
        if (!visiting.insert(cur).second) return nullptr;
        const PdbType* t = pdb.findType(cur);
        if (!t) return nullptr;
        if (t->kind == PdbTypeKind::Modifier ||
            t->kind == PdbTypeKind::Pointer) {
            cur = t->referent;
            continue;
        }
        if (t->kind == PdbTypeKind::Struct || t->kind == PdbTypeKind::Union) {
            if (t->isForwardRef && !t->name.empty()) {
                const PdbType* full = pdb.findTypeByName(t->name);
                if (full && !full->isForwardRef) return full;
            }
            return t;
        }
        return nullptr;
    }
    return nullptr;
}

}  // namespace


// Converts a PDB TPI Struct/Union (or pointer/modifier to one) into a
// StructOverride that recoverStructs consumes identically to DWARF
// aggregate overrides. Forward references resolve via findTypeByName;
// cycles and oversized member lists are strictly bounded.
std::optional<StructOverride> pdbTypeToStructOverride(
    const PdbFile& pdb, uint32_t typeIndex, size_t maxMembers,
    const ArchInfo& arch) {
    std::unordered_set<uint32_t> visiting;
    const PdbType* agg = unwrapPdbAggregate(pdb, typeIndex, visiting);
    if (!agg || agg->isForwardRef || agg->members.empty())
        return std::nullopt;

    StructOverride ov;
    ov.name = agg->name.empty() ? "" : sanitizeName(agg->name);
    const size_t cap = std::min(maxMembers, kMaxPdbStructMembers);
    size_t count = 0;
    for (const PdbTypeMember& m : agg->members) {
        if (count >= cap) break;
        if (m.isStatic || m.isMethod || m.name.empty()) continue;
        if (m.offset > (uint64_t{1} << 20)) continue;

        StructMemberOverride mo;
        mo.name = sanitizeName(m.name);
        mo.offset = static_cast<int64_t>(m.offset);
        mo.type = pdbTypeSpelling(pdb, m.typeIndex);
        std::unordered_set<uint32_t> wvisit;
        mo.width = pdbMemberWidthImpl(pdb, m.typeIndex, 0, arch, wvisit);

        const PdbType* raw = pdb.findType(m.typeIndex);
        if (raw && raw->kind == PdbTypeKind::BitField &&
            raw->bitSize > 0 && raw->bitSize <= 32) {
            mo.bitOffset = static_cast<int64_t>(m.offset) * 8 + raw->bitOffset;
            mo.bitSize = static_cast<int>(raw->bitSize);
        }
        ov.members.push_back(std::move(mo));
        ++count;
    }
    if (ov.members.empty()) return std::nullopt;
    return ov;
}


// Convenience overload: resolves an aggregate tag name via
// PdbFile::findTypeByName and converts it to a StructOverride.
std::optional<StructOverride> pdbTypeToStructOverrideByName(
    const PdbFile& pdb, const std::string& name, size_t maxMembers,
    const ArchInfo& arch) {
    const PdbType* t = pdb.findTypeByName(name);
    if (!t) return std::nullopt;
    return pdbTypeToStructOverride(pdb, t->index, maxMembers, arch);
}

}  // namespace detail
}  // namespace dc
