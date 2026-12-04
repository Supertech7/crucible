#include "dc/cfg.hpp"

#include "dc/arch_backend.hpp"
#include "dc/riscv.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace dc {
namespace {

std::string hex(Addr value) {
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}

// Decode/lift backend for a program view, or nullptr when the image's
// architecture has no backend yet (backendFor covers RV32/RV64 today).
const IArchBackend* viewBackend(const ProgramView& view) {
    return backendFor(view.arch());
}

// Display name for diagnostics ("rv64", "x86", ...; "arch<N>" when the
// id has no descriptor yet).
std::string archLabel(ArchId id) {
    if (const ArchInfo* ai = archById(id)) return ai->name;
    return "arch" + std::to_string(static_cast<int>(id));
}

// Address-space width used for maskAddr() wrap arithmetic. Prefers the
// arch descriptor; falls back to the historical RV32 width for ids with
// no descriptor (they fail at decode before masking matters).
uint8_t viewAddrBits(const ProgramView& view) {
    if (const ArchInfo* ai = archById(view.arch())) return ai->addrBits;
    return rv32Arch().addrBits;
}

}  // namespace

Addr functionEnd(const ProgramView& elf, const ElfSymbol& symbol) {
    const Addr start = symbol.value;
    // Mask the extent to the image's address width: RV32 wraps at 32
    // bits (a crafted extent crossing 4 GiB wrapped and failed the
    // extent check in buildFunction); RV64 passes through unchanged.
    const uint8_t addrBits = viewAddrBits(elf);
    Addr end = maskAddr(start + symbol.size, addrBits);
    if (symbol.size == 0) {
        end = elf.sectionEnd(start);
        for (const auto& s : elf.symbols()) {
            if (s.value > start && s.value < end) {
                end = s.value;
                break;
            }
        }
    }
    const Addr sectionEnd = elf.sectionEnd(start);
    if (sectionEnd != 0 && end > sectionEnd) end = sectionEnd;
    return end;
}

Result<Function> buildFunction(const ProgramView& elf, const ElfSymbol& symbol) {
    // Decode/lift/format all dispatch through the arch backend selected
    // by the view's ProgramView::arch() (RV32 for ELF32, RV64 for ELF64,
    // the loader's arch hint for raw images, ...).
    const IArchBackend* backend = viewBackend(elf);
    if (!backend) {
        return Result<Function>::failure("unsupported architecture '" +
                                         archLabel(elf.arch()) +
                                         "' for function " + symbol.name +
                                         " at " + hex(symbol.value));
    }
    const uint8_t addrBits = backend->archInfo().addrBits;
    const Addr start = symbol.value;
    const Addr end = functionEnd(elf, symbol);
    // Alignment floor = the backend's smallest instruction: RISC-V
    // needs 2-byte alignment (compressed halfwords), x86-64 has no
    // alignment requirement at all (minInsnBytes == 1).
    if (backend->minInsnBytes() > 1 && start % 2 != 0) {
        return Result<Function>::failure("function " + symbol.name + " is not 2-byte aligned at " + hex(start));
    }
    if (end <= start || end - start > 16u * 1024u * 1024u) {
        return Result<Function>::failure("invalid extent for function " + symbol.name + " at " + hex(start));
    }

    struct Decoded {
        Insn insn;
        LiftedInsn lifted;
    };
    std::vector<Decoded> decoded;
    std::unordered_map<Addr, size_t> index;
    // Cap the reservation: (end-start)/2 assumes 2-byte insns, but LiftedInsn
    // is heavy — a huge symbol extent could reserve >1 GiB for nothing.
    decoded.reserve(std::min<size_t>(static_cast<size_t>((end - start) / 2),
                                     size_t{1} << 20));

    // Instruction width is backend-defined: RISC-V is 4 bytes or 2 when
    // compressed (RVC); x86-64 is 1..15 bytes. The fetch window is sized
    // by the backend (maxInsnBytes) and shrunk until ProgramView::view
    // backs it — view() requires the WHOLE range, so instructions near
    // a section/segment edge still decode from whatever tail remains.
    // The loop bound uses minInsnBytes so a 1-byte x86 insn at the very
    // end of the extent is attempted (RISC-V keeps its 2-byte floor).
    const size_t fetchHint = backend->maxInsnBytes();
    const size_t minFetch = backend->minInsnBytes();
    Addr haltPc = 0;  // first undecoded address, 0 = fully decoded
    for (Addr pc = start; pc + minFetch <= end;) {
        std::optional<std::span<const uint8_t>> bytes;
        size_t want = std::min<size_t>(fetchHint,
                                       static_cast<size_t>(end - pc));
        for (; want >= minFetch; --want) {
            bytes = elf.view(pc, want);
            if (bytes) break;
        }
        if (!bytes || bytes->empty()) { haltPc = pc; break; }
        auto dec = backend->decode(*bytes, pc);
        if (!dec.ok) {
            if (decoded.empty()) {
                return Result<Function>::failure(dec.error);
            }
            haltPc = pc;
            break;
        }
        index[pc] = decoded.size();
        // liftDecoded keeps the DecodedInsn (raw bytes) so variable-
        // length backends do not depend on the Insn-only cache path.
        decoded.push_back(Decoded{dec->insn, backend->liftDecoded(*dec)});
        // Wrap pc advance to the image's address width (RV32 wraps at
        // 32 bits; RV64 is a no-op).
        pc = maskAddr(pc + dec->insn.length, addrBits);
    }

    if (decoded.empty()) {
        return Result<Function>::failure("no decodable instructions in function " + symbol.name + " at " + hex(start));
    }

    // An indirect jump hides its targets (jump tables, computed gotos). When
    // one is present, split blocks at every terminator fallthrough so code
    // reachable only through the indirect edge still forms blocks.
    bool hasIndirect = false;
    for (const auto& item : decoded) {
        if (item.lifted.term.kind == TermKind::IndirectJump) {
            hasIndirect = true;
            break;
        }
    }

    std::set<Addr> leaders;
    leaders.insert(start);
    for (const auto& item : decoded) {
        const auto& term = item.lifted.term;
        const Addr pc = item.insn.pc;
        if (term.kind == TermKind::Jump || term.kind == TermKind::CondJump) {
            if (term.target >= start && term.target < end && index.count(term.target)) {
                leaders.insert(term.target);
            }
        }
        if (term.kind == TermKind::CondJump) {
            const Addr fall = term.fallthrough;
            if (fall >= start && fall < end && index.count(fall)) leaders.insert(fall);
        }
        if (term.kind == TermKind::Return || term.kind == TermKind::IndirectJump ||
            (hasIndirect && term.kind == TermKind::Jump)) {
            const Addr fall = maskAddr(pc + item.insn.length, addrBits);
            if (fall >= start && fall < end && index.count(fall)) leaders.insert(fall);
        }
    }

    Function fn;
    fn.address = start;
    fn.size = end - start;
    fn.decodeHaltPc = haltPc;
    fn.name = symbol.name.empty() ? "sub_" + std::to_string(start) : symbol.name;

    std::vector<Addr> sortedLeaders(leaders.begin(), leaders.end());
    for (size_t li = 0; li < sortedLeaders.size(); ++li) {
        const Addr leader = sortedLeaders[li];
        const auto startIt = index.find(leader);
        if (startIt == index.end()) continue;
        const Addr nextLeader = (li + 1 < sortedLeaders.size()) ? sortedLeaders[li + 1] : end;

        BasicBlock block;
        block.start = leader;
        block.id = static_cast<int>(fn.blocks.size());

        size_t i = startIt->second;
        for (; i < decoded.size(); ++i) {
            const Addr pc = decoded[i].insn.pc;
            if (pc >= nextLeader) break;
            block.stmts.insert(block.stmts.end(), decoded[i].lifted.stmts.begin(), decoded[i].lifted.stmts.end());
            block.disasm.push_back(backend->formatInsn(decoded[i].insn));
            block.term = decoded[i].lifted.term;
            // Wrap block end to the image's address width.
            block.end = maskAddr(pc + decoded[i].insn.length, addrBits);
            if (block.term.kind != TermKind::Fall) break;
        }

        if (block.end == 0) continue;
        // Keep empty-statement Fall blocks: a nop/fence/x0-only insn on a
        // leader boundary must not sever predecessor fallthrough edges or
        // jump targets (dropping it rewrote Fall to Return / lost edges).
        fn.blocks.push_back(std::move(block));
    }

    if (fn.blocks.empty() || fn.blocks.front().start != start) {
        return Result<Function>::failure("failed to construct a basic block at the entry of " + fn.name);
    }
    fn.entry = 0;

    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;

    const auto addEdge = [&](int from, Addr target) {
        auto it = blockAt.find(target);
        if (it == blockAt.end()) return;
        auto& succ = fn.blocks[from].succ;
        if (std::find(succ.begin(), succ.end(), it->second) == succ.end()) succ.push_back(it->second);
    };

    for (auto& block : fn.blocks) {
        switch (block.term.kind) {
            case TermKind::Fall:
                if (blockAt.count(block.end)) {
                    addEdge(block.id, block.end);
                } else {
                    // Falling off the function extent returns a0. Model it
                    // as a bare Return so every read/liveness/DCE consumer
                    // sees the implicit a0 read via the canonical
                    // terminator models (collectTermReadsAll etc.).
                    block.term.kind = TermKind::Return;
                    // When decoding stopped early this Return is
                    // synthetic: reaching it means the machine faults
                    // fetching the undecodable bytes at decodeHaltPc,
                    // not a real ret. Flag it so IR walkers/validators
                    // can tell the two apart (a real ret as the last
                    // decoded insn also ends at decodeHaltPc, so the
                    // address alone cannot discriminate). Only the
                    // decode-truncated tail block can satisfy this —
                    // no decoded insn exists past haltPc.
                    block.term.decodeHalt =
                        haltPc != 0 && block.end == haltPc;
                }
                break;
            case TermKind::Jump:
                if (blockAt.count(block.term.target)) {
                    addEdge(block.id, block.term.target);
                } else if (block.term.target < start || block.term.target >= end) {
                    block.term.kind = TermKind::TailCall;
                } else {
                    // Target lies inside the function but was not decoded as an
                    // instruction boundary. Preserve it as an indirect jump.
                    block.term.kind = TermKind::IndirectJump;
                    block.term.targetExpr =
                        Expr::makeImm(static_cast<int64_t>(block.term.target));
                    fn.hasIndirectJump = true;
                }
                break;
            case TermKind::CondJump:
                addEdge(block.id, block.term.target);
                addEdge(block.id, block.term.fallthrough);
                break;
            case TermKind::IndirectJump:
                fn.hasIndirectJump = true;
                // Conditional indirect (`if (cond) goto *targetExpr`): the
                // taken edge is dynamic, but the not-taken fallthrough is a
                // real CFG edge — wire it like a CondJump fallthrough.
                if (block.term.cond) addEdge(block.id, block.term.fallthrough);
                break;
            case TermKind::Return:
            case TermKind::TailCall:
                break;
        }
    }

    // Drop blocks that are unreachable from the entry. Compilers leave padding
    // and dead code inside symbol extents; keeping it would only add noise.
    // Exception: with an indirect jump the edges through it are unknown, so
    // every block is kept (jump-table case bodies have no static predecessor).
    std::vector<bool> reachable(fn.blocks.size(), fn.hasIndirectJump);
    if (!fn.hasIndirectJump) {
        std::vector<int> stack{fn.entry};
        while (!stack.empty()) {
            const int id = stack.back();
            stack.pop_back();
            if (id < 0 || id >= static_cast<int>(fn.blocks.size()) || reachable[id]) continue;
            reachable[id] = true;
            for (int succ : fn.blocks[id].succ) stack.push_back(succ);
        }
    }

    std::vector<int> remap(fn.blocks.size(), -1);
    std::vector<BasicBlock> kept;
    for (size_t i = 0; i < fn.blocks.size(); ++i) {
        if (!reachable[i]) continue;
        remap[i] = static_cast<int>(kept.size());
        kept.push_back(std::move(fn.blocks[i]));
    }
    for (auto& block : kept) {
        std::vector<int> succ;
        for (int old : block.succ) {
            if (old >= 0 && old < static_cast<int>(remap.size()) && remap[old] >= 0) succ.push_back(remap[old]);
        }
        block.succ = std::move(succ);
    }
    for (size_t i = 0; i < kept.size(); ++i) kept[i].id = static_cast<int>(i);
    fn.blocks = std::move(kept);
    fn.entry = 0;

    return Result<Function>::success(std::move(fn));
}

namespace {

// One claimed instruction: which discovered function owns it, and its length.
struct Claim {
    Addr owner = 0;
    uint32_t length = 0;
};

// Resolve register reads through a definition map (bounded; rebuilds via the
// folding factories so constant offsets collapse). Used to reconstruct the
// target of an indirect jump from the instructions claimed so far.
ExprPtr resolveExpr(const ExprPtr& e, const std::unordered_map<uint32_t, ExprPtr>& defs,
                    int depth = 0) {
    return resolveRegExprs(e, defs, depth);
}

// Upper bound on the value of a computed-goto index expression, or -1 when
// unbounded. Only shapes whose maximum is statically known are handled:
// constants, `x & mask` (result <= mask), shifts, multiplies, and sums of
// bounded terms. Anything else (registers, loads, ...) is unbounded.
int64_t maxIndex(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 8) return -1;
    switch (e->kind) {
        case Expr::Kind::Imm:
            return e->imm >= 0 ? e->imm : -1;
        case Expr::Kind::Bin: {
            auto bounded = [&](const ExprPtr& x) { return maxIndex(x, depth + 1); };
            switch (e->binOp) {
                case BinOp::And: {
                    const ExprPtr* m = nullptr;
                    if (e->rhs && e->rhs->kind == Expr::Kind::Imm) m = &e->rhs;
                    else if (e->lhs && e->lhs->kind == Expr::Kind::Imm) m = &e->lhs;
                    if (m && (*m)->imm >= 0) return (*m)->imm;
                    return -1;
                }
                case BinOp::Shl: {
                    if (!e->rhs || e->rhs->kind != Expr::Kind::Imm || e->rhs->imm < 0 ||
                        e->rhs->imm > 24)
                        return -1;
                    const int64_t base = bounded(e->lhs);
                    if (base < 0 || base > (INT64_MAX >> e->rhs->imm)) return -1;
                    return base << e->rhs->imm;
                }
                case BinOp::Mul: {
                    int64_t a = bounded(e->lhs), b = bounded(e->rhs);
                    if (a < 0 || b < 0) return -1;
                    if (a != 0 && b > INT64_MAX / a) return -1;
                    return a * b;
                }
                case BinOp::Add: {
                    const int64_t a = bounded(e->lhs), b = bounded(e->rhs);
                    if (a < 0 || b < 0 || a > INT64_MAX - b) return -1;
                    return a + b;
                }
                default:
                    return -1;
            }
        }
        default:
            return -1;
    }
}

// If `e` is `base + index` (either operand order) with a constant base and a
// bounded index, return the highest address the jump can reach. `base` is
// masked to the image's address width (uint32_t truncation on RV32).
bool jumpArmLimit(const ExprPtr& e, Addr& limit, uint8_t addrBits) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add) return false;
    const ExprPtr* baseE = nullptr;
    const ExprPtr* indexE = nullptr;
    if (e->lhs && e->lhs->kind == Expr::Kind::Imm) { baseE = &e->lhs; indexE = &e->rhs; }
    else if (e->rhs && e->rhs->kind == Expr::Kind::Imm) { baseE = &e->rhs; indexE = &e->lhs; }
    else return false;
    const int64_t mx = maxIndex(*indexE);
    if (mx < 0) return false;
    const uint64_t base =
        maskAddr(static_cast<Addr>((*baseE)->imm), addrBits);
    if (static_cast<uint64_t>(mx) >
        std::numeric_limits<uint64_t>::max() - base) {
        return false;
    }
    const uint64_t lim = base + static_cast<uint64_t>(mx);
    // The sum must still fit the address space (RV32: <= 0xffffffff).
    if (addrBits < 64 && (lim >> addrBits) != 0) return false;
    limit = static_cast<Addr>(lim);
    return true;
}

// If `e` is a word load from base + idx*4 (either operand order), return the
// jump-table base address.
bool jumpTableBase(const ExprPtr& e, Addr& base, uint8_t addrBits) {
    if (!e || e->kind != Expr::Kind::Load || e->width != 4) return false;
    const ExprPtr addr = e->lhs;
    if (!addr || addr->kind != Expr::Kind::Bin || addr->binOp != BinOp::Add) return false;
    ExprPtr baseE, scaled;
    if (addr->lhs && addr->lhs->kind == Expr::Kind::Imm) { baseE = addr->lhs; scaled = addr->rhs; }
    else if (addr->rhs && addr->rhs->kind == Expr::Kind::Imm) { baseE = addr->rhs; scaled = addr->lhs; }
    else return false;
    if (!scaled || scaled->kind != Expr::Kind::Bin || scaled->binOp != BinOp::Shl) return false;
    if (!scaled->rhs || scaled->rhs->kind != Expr::Kind::Imm || scaled->rhs->imm != 2) return false;
    base = maskAddr(static_cast<Addr>(baseE->imm), addrBits);
    return true;
}

// PIC/PIE offset jump tables: the indirect target has the shape
// `anchor + load(tableBase + idx*4)` where table entries are offsets from
// `anchor` rather than absolute addresses. Returns the anchor and the
// table base on match.
bool jumpTableOffset(const ExprPtr& e, Addr& anchor, Addr& tableBase,
                     uint8_t addrBits) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add) return false;
    const ExprPtr* immE = nullptr;
    const ExprPtr* loadE = nullptr;
    if (e->lhs && e->lhs->kind == Expr::Kind::Imm) { immE = &e->lhs; loadE = &e->rhs; }
    else if (e->rhs && e->rhs->kind == Expr::Kind::Imm) { immE = &e->rhs; loadE = &e->lhs; }
    else return false;
    if (!jumpTableBase(*loadE, tableBase, addrBits)) return false;
    anchor = maskAddr(static_cast<Addr>((*immE)->imm), addrBits);
    return true;
}

// Stripped-binary function discovery: recursive traversal from known starts
// (entry, call targets, tail-jump targets) claims reachable instructions, then
// a linear sweep starts candidate functions at unclaimed executable bytes.
//
// Sweep candidates are validated before being committed: inline data (jump
// tables, literal pools, string bytes, alignment padding) inside executable
// sections decodes as plausible instruction streams, so each candidate is
// first traversed under a journal. The trial is kept only when the decoded
// stream has function shape — a real terminator (ret / indirect jump /
// jump out of the claimed region) reachable within a bounded entry block and
// without an excessive nop-equivalent fraction. Rejected trials roll back
// every claim, synthesized start, and pending entry so the bytes stay
// available to later, better-placed candidates.
class Discovery {
public:
    explicit Discovery(const ProgramView& elf)
        : elf_(elf),
          backend_(viewBackend(elf)),
          addrBits_(backend_ ? backend_->archInfo().addrBits
                             : viewAddrBits(elf)) {}

    void addStart(Addr addr) {
        if (!elf_.isExecutableAddress(addr)) return;
        // A target landing inside a claimed instruction is not a function
        // boundary — decoding from it would claim overlapping bytes.
        if (claimedContains(addr)) return;
        if (starts_.insert(addr).second) {
            if (trialActive_) trialStarts_.push_back(addr);
            pending_.push_back(addr);
        }
    }

    void drain() {
        while (!pending_.empty() && !trialAbort_) {
            const Addr start = pending_.back();
            pending_.pop_back();
            traverse(start);
        }
    }

    void sweep() {
        for (const auto& s : elf_.sections()) {
            if (s.type == 8 || !(s.flags & 0x4) || s.size == 0) continue;  // NOBITS / non-exec
            Addr pc = s.addr;
            // Wrap the sweep end to the image's address width (RV32
            // wrapped at 32 bits on crafted section headers).
            const Addr end = maskAddr(s.addr + s.size, addrBits_);
            while (pc + 2 <= end) {
                const auto it = claimed_.find(pc);
                if (it != claimed_.end()) {
                    pc = maskAddr(pc + it->second.length, addrBits_);
                    continue;
                }
                // Skip over the tail of a claimed instruction when the sweep
                // lands mid-insn (e.g. after an undecodable gap).
                if (const Addr insnEnd = claimedInsnEnd(pc)) {
                    pc = insnEnd;
                    continue;
                }
                Insn insn;
                if (!decodeAt(pc, insn)) {
                    pc += 2;  // undecodable bytes: not code (RVC granularity)
                    continue;
                }
                // Nop-equivalent insns (c.nop, addi x0, fence, ...) are
                // alignment padding or hint bytes, never function starts.
                // Skipping them also keeps a padding run from merging with
                // the function that follows it.
                if (isNopEquivalent(insn)) {
                    pc = maskAddr(pc + insn.length, addrBits_);
                    continue;
                }
                if (!trial(pc)) {
                    // Rejected: not function-shaped (inline data). Step at
                    // RVC granularity — a rejected 4-byte decode may hide a
                    // real 2-byte function start at pc+2.
                    pc += 2;
                    continue;
                }
                const auto after = claimed_.find(pc);
                pc = maskAddr(pc + (after != claimed_.end() ? after->second.length
                                                          : insn.length),
                              addrBits_);
            }
        }
    }

    std::vector<ElfSymbol> results() const {
        std::vector<Addr> valid;
        for (Addr s : starts_) {
            const auto it = claimed_.find(s);
            if (it != claimed_.end() && it->second.owner == s) valid.push_back(s);
        }
        std::sort(valid.begin(), valid.end());
        // Last claimed-instruction end per owner: the code frontier used
        // to tell inter-function padding (trim) from inline data (keep).
        std::unordered_map<Addr, Addr> lastClaimEnd;
        for (const auto& [pc, c] : claimed_) {
            const Addr e = maskAddr(pc + c.length, addrBits_);
            auto& cur = lastClaimEnd[c.owner];
            if (cur == 0 || e > cur) cur = e;
        }
        std::vector<ElfSymbol> syms;
        syms.reserve(valid.size());
        for (size_t i = 0; i < valid.size(); ++i) {
            const Addr addr = valid[i];
            // Explicit extent: next discovered start in the same section,
            // else the section end. Never size 0 (functionEnd would then run
            // to the section end and overlap everything after it).
            Addr end = elf_.sectionEnd(addr);
            if (i + 1 < valid.size() && elf_.sectionEnd(valid[i + 1]) == end) end = valid[i + 1];
            // Trim trailing inter-function padding: the sweep skips
            // nop-equivalent and undecodable bytes between functions, but
            // the extent still runs to the next start. Scan the gap after
            // this function's last claimed insn forward — only when EVERY
            // byte decodes as padding (undecodable halfword or
            // nop-equivalent insn) does the extent end at that frontier.
            // Any real instruction in the gap is inline data or dead code
            // belonging to the extent (st_size semantics) and is kept.
            const auto lc = lastClaimEnd.find(addr);
            if (lc != lastClaimEnd.end() && lc->second < end) {
                Addr probe = lc->second;
                bool allPad = true;
                while (probe + 2 <= end) {
                    Insn insn;
                    if (!decodeAt(probe, insn)) {
                        probe = maskAddr(probe + 2, addrBits_);
                        continue;
                    }
                    if (maskAddr(probe + insn.length, addrBits_) > end ||
                        !isNopEquivalent(insn)) {
                        allPad = false;
                        break;
                    }
                    probe = maskAddr(probe + insn.length, addrBits_);
                }
                if (allPad) end = lc->second;
            }
            ElfSymbol sym;
            std::ostringstream name;
            name << "sub_" << std::hex << addr;
            sym.name = name.str();
            sym.value = addr;
            sym.size = end - addr;
            sym.info = 0x12;  // STB_GLOBAL | STT_FUNC
            const auto& sections = elf_.sections();
            for (size_t k = 0; k < sections.size(); ++k) {
                // Wrap the section-end comparison to the image's width.
                if (addr >= sections[k].addr &&
                    addr < maskAddr(sections[k].addr + sections[k].size,
                                    addrBits_)) {
                    sym.shndx = static_cast<uint16_t>(k);
                    break;
                }
            }
            syms.push_back(std::move(sym));
        }
        return syms;
    }

private:
    // One instruction claimed while a trial traversal was active, with just
    // enough lifted information for post-hoc validation.
    struct TrialInsn {
        Addr pc = 0;
        Addr owner = 0;
        TermKind term = TermKind::Fall;
        Addr target = 0;  // meaningful for TermKind::Jump/CondJump
        bool nopLike = false;
        // A direct call (jal ra / c.jal) whose immediate target is not in an
        // executable section: real code never calls into data, so this is a
        // reliable inline-data tell.
        bool badCall = false;
    };

    // Rollback record for a claimed_ slot touched during a trial: either the
    // slot did not exist (erase on rollback) or it held `prior`.
    struct TrialClaim {
        Addr pc = 0;
        bool hadPrior = false;
        Claim prior;
    };

    // Backend decode: fetch up to maxInsnBytes (4 for RISC-V — falling
    // back so a compressed insn at a section/segment edge still decodes,
    // 15 for x86-64) bounded by the section end, shrinking until the
    // view backs the range, and let the arch backend pick the encoding
    // width. A decoded insn longer than 2 bytes may not run past the
    // section end: the tail could be unrelated data.
    bool decodeAt(Addr pc, Insn& insn) const {
        if (!backend_) return false;
        const Addr send = elf_.sectionEnd(pc);
        size_t want = backend_->maxInsnBytes();
        if (send > pc && send - pc < want)
            want = static_cast<size_t>(send - pc);
        const size_t minFetch = backend_->minInsnBytes();
        std::optional<std::span<const uint8_t>> bytes;
        for (; want >= minFetch; --want) {
            bytes = elf_.view(pc, want);
            if (bytes) break;
        }
        if (!bytes || bytes->empty()) return false;
        Insn decoded;
        auto dec = backend_->decode(*bytes, pc);
        if (!dec.ok) return false;
        if (dec->insn.length > 2) {
            if (send <= pc || send - pc < dec->insn.length) return false;
        }
        insn = dec->insn;
        return true;
    }

    // An address is internal to the function being traversed when it lies in
    // the same executable section, at or after the function start (a back
    // edge below the start is a tail jump, not a loop), and is not already
    // claimed by — or the start of — another function.
    bool internal(Addr addr, Addr start) const {
        if (!elf_.isExecutableAddress(addr)) return false;
        if (elf_.sectionEnd(addr) != elf_.sectionEnd(start)) return false;
        if (addr < start) return false;
        if (addr != start && starts_.count(addr)) return false;
        const auto it = claimed_.find(addr);
        if (it != claimed_.end()) return it->second.owner == start;
        // A target inside a claimed instruction (any owner) is not a valid
        // instruction boundary — decoding there claims overlapping bytes.
        return claimedInsnEnd(addr) == 0;
    }

    // End address of the claimed instruction strictly containing `addr`,
    // or 0 when `addr` is not inside any claim. Exact starts are handled by
    // callers via claimed_.find; this covers mid-instruction addresses.
    Addr claimedInsnEnd(Addr addr) const {
        auto it = claimed_.upper_bound(addr);
        if (it == claimed_.begin()) return 0;
        --it;
        // Wrap the claim end to the image's address width.
        const Addr end = maskAddr(it->first + it->second.length, addrBits_);
        return addr < end ? end : 0;
    }

    bool claimedContains(Addr addr) const { return claimedInsnEnd(addr) != 0; }

    // True when the insn has no semantic effect and falls through: the
    // signature of alignment nops, c.nop, and hint encodings. Used both to
    // skip padding in the sweep and to score trial candidates for
    // data-likeness.
    bool isNopEquivalent(const Insn& insn) const {
        if (!backend_) return false;
        const LiftedInsn lifted = backend_->lift(insn);
        return lifted.stmts.empty() && lifted.term.kind == TermKind::Fall;
    }

    // Direct calls with an immediate target outside every executable
    // section cannot occur in real code — their bytes are data that happened
    // to decode as a call.
    bool hasBadCall(const LiftedInsn& lifted) const {
        for (const auto& stmt : lifted.stmts) {
            if (stmt.kind == StmtKind::Call && stmt.callee &&
                stmt.callee->kind == Expr::Kind::Imm &&
                !elf_.isExecutableAddress(
                    maskAddr(static_cast<Addr>(stmt.callee->imm), addrBits_))) {
                return true;
            }
        }
        return false;
    }

    void claimFields(Addr pc, Addr owner, uint32_t length, TermKind term,
                     Addr target, bool nopLike, bool badCall = false) {
        if (trialActive_) {
            TrialClaim tc;
            tc.pc = pc;
            const auto it = claimed_.find(pc);
            if (it != claimed_.end()) {
                tc.hadPrior = true;
                tc.prior = it->second;
            }
            trialClaims_.push_back(tc);
            TrialInsn ti;
            ti.pc = pc;
            ti.owner = owner;
            ti.term = term;
            ti.target = target;
            ti.nopLike = nopLike;
            ti.badCall = badCall;
            trialInsns_.push_back(ti);
        }
        claimed_[pc] = Claim{owner, length};
    }

    // Record a claim, journaling it when a trial traversal is active so the
    // sweep can validate (and roll back) speculative function discoveries.
    void claimInsn(Addr pc, Addr owner, uint32_t length, const LiftedInsn& lifted) {
        claimFields(pc, owner, length, lifted.term.kind, lifted.term.target,
                    lifted.stmts.empty() && lifted.term.kind == TermKind::Fall,
                    hasBadCall(lifted));
    }

    void traverse(Addr start) {
        std::vector<Addr> work{start};
        std::set<Addr> visited;
        while (!work.empty()) {
            if (trialAbort_) return;
            const Addr pc = work.back();
            work.pop_back();
            if (!visited.insert(pc).second) continue;         // loop guard
            if (claimed_.count(pc)) continue;                 // another function's code
            if (pc != start && starts_.count(pc)) continue;   // another function's start
            Insn insn;
            if (!decodeAt(pc, insn)) continue;
            if (trialActive_ && --trialBudget_ <= 0) {
                trialAbort_ = true;
                return;
            }
            // Wrap the fallthrough to the image's address width.
            const Addr fall = maskAddr(pc + insn.length, addrBits_);
            const LiftedInsn lifted = backend_->lift(insn);
            claimInsn(pc, start, insn.length, lifted);
            // Direct calls (jal ra / c.jal) mark their target as a new
            // function start, so the sweep cannot merge it into a neighbor.
            for (const auto& stmt : lifted.stmts) {
                if (stmt.kind == StmtKind::Call && stmt.callee &&
                    stmt.callee->kind == Expr::Kind::Imm) {
                    addStart(maskAddr(static_cast<Addr>(stmt.callee->imm),
                                      addrBits_));
                }
            }
            switch (lifted.term.kind) {
                case TermKind::Fall:
                    if (internal(fall, start)) work.push_back(fall);
                    break;
                case TermKind::Jump:
                    if (internal(lifted.term.target, start)) {
                        work.push_back(lifted.term.target);
                    } else {
                        // External tail jump: its target starts a function.
                        addStart(lifted.term.target);
                    }
                    break;
                case TermKind::CondJump:
                    if (internal(lifted.term.target, start)) work.push_back(lifted.term.target);
                    if (internal(fall, start)) work.push_back(fall);
                    break;
                case TermKind::IndirectJump: {
                    // A conditional indirect still reaches its fallthrough
                    // when the condition is false — keep it on the worklist
                    // like a CondJump's not-taken edge.
                    if (lifted.term.cond && internal(fall, start))
                        work.push_back(fall);
                    // Jump-table case bodies and computed-goto arms belong to
                    // this function even though no static edge reaches them.
                    const ExprPtr target = resolveTarget(start, pc, lifted.term.targetExpr);
                    Addr base;
                    if (jumpTableBase(target, base, addrBits_)) {
                        for (int64_t i = 0; i < 1024; ++i) {
                            // Wrap the table address to the image's width.
                            const auto w = elf_.readU32(maskAddr(
                                base + static_cast<Addr>(i) * 4,
                                addrBits_));
                            if (!w || !internal(*w, start)) break;
                            work.push_back(*w);
                        }
                    } else {
                        // PIC/PIE offset tables: target = anchor +
                        // load(tableBase + idx*4); entries are offsets from
                        // the anchor rather than absolute addresses.
                        Addr anchor = 0, tableBase = 0;
                        if (jumpTableOffset(target, anchor, tableBase,
                                            addrBits_)) {
                            for (int64_t i = 0; i < 1024; ++i) {
                                const auto w = elf_.readU32(maskAddr(
                                    tableBase + static_cast<Addr>(i) * 4,
                                    addrBits_));
                                if (!w) break;
                                // Wrap anchor+offset to the image's width.
                                const Addr t = maskAddr(anchor + *w, addrBits_);
                                if (!internal(t, start)) break;
                                work.push_back(t);
                            }
                        } else {
                            claimArms(start, fall, target);
                        }
                    }
                    break;
                }
                default:
                    break;  // Return / TailCall end the path
            }
        }
    }

    // Reconstruct an indirect-jump target from the instructions claimed for
    // this function so far (address order, last definition wins). Only defs
    // before the jump instruction itself may fold — instructions claimed
    // later through other traversal paths cannot reach the jump.
    ExprPtr resolveTarget(Addr start, Addr jumpPc, const ExprPtr& targetExpr) {
        std::vector<Addr> pcs;
        for (const auto& kv : claimed_)
            if (kv.second.owner == start && kv.first < jumpPc) pcs.push_back(kv.first);
        std::sort(pcs.begin(), pcs.end());
        std::unordered_map<uint32_t, ExprPtr> defs;
        for (Addr pc : pcs) {
            Insn insn;
            if (!decodeAt(pc, insn)) continue;
            const LiftedInsn lifted = backend_->lift(insn);
            for (const auto& stmt : lifted.stmts) {
                if (stmt.kind == StmtKind::Assign && stmt.dst != rv::X0)
                    defs[stmt.dst] = resolveExpr(stmt.value, defs);
                else if (stmt.kind == StmtKind::Call || stmt.kind == StmtKind::Syscall)
                    defs.clear();
            }
        }
        return resolveExpr(targetExpr, defs);
    }

    // A non-table computed jump (e.g. `goto base + (a&1)*stride`): its arms are
    // the ret-terminated blocks that follow. Claim them linearly under this
    // function up to the next known function start or the section end.
    // Returns true if the block starting at `pc` is a short ret-terminated
    // arm: a ret is reached within a few instructions and no store/call is
    // seen before it. Used to distinguish computed-jump arms from the
    // first instruction of a separate function (e.g. deadstore).
    bool isRetArm(Addr pc, Addr end) const {
        for (int i = 0; i < 6 && pc + 2 <= end; ++i) {
            Insn insn;
            if (!decodeAt(pc, insn)) return false;
            const LiftedInsn lifted = backend_->lift(insn);
            for (const auto& s : lifted.stmts)
                if (s.kind == StmtKind::Store || s.kind == StmtKind::Call ||
                    s.kind == StmtKind::Syscall)
                    return false;  // memory effect: not a pure arm
            pc = maskAddr(pc + insn.length, addrBits_);
            if (lifted.term.kind == TermKind::Return) return true;
        }
        return false;
    }

    void claimArms(Addr start, Addr from, const ExprPtr& target) {
        const Addr end = elf_.sectionEnd(from);
        // When the jump target has the form `base + index` with a bounded
        // index (e.g. `base + (a & 3) * 8`), only the arms it can actually
        // reach belong to this function; anything past the limit is a
        // separate function the sweep will claim on its own.
        Addr armLimit = 0;
        const bool bounded = jumpArmLimit(target, armLimit, addrBits_);
        Addr pc = from;
        while (pc + 2 <= end) {
            if (bounded && pc > armLimit) break;
            if (pc != start && starts_.count(pc)) break;
            auto it = claimed_.find(pc);
            if (it != claimed_.end() && it->second.owner != start) break;
            Insn insn;
            if (!decodeAt(pc, insn)) break;
            // Claim one ret-terminated arm into a staging list; claims are
            // committed only when the arm validates, so a failed arm leaves
            // no partial ownership behind.
            struct Staged {
                Addr pc;
                uint32_t length;
                TermKind term;
                Addr target;
                bool nopLike;
                bool badCall;
            };
            std::vector<Staged> staged;
            bool armEnded = false;
            while (pc + 2 <= end) {
                if (trialAbort_) break;
                // An arm running into another function's start, claimed
                // code, or the middle of a claimed instruction is not a
                // computed-goto arm.
                if (pc != start && starts_.count(pc)) break;
                const auto cit = claimed_.find(pc);
                if (cit != claimed_.end() && cit->second.owner != start) break;
                if (claimedInsnEnd(pc) != 0) break;
                if (trialActive_ && --trialBudget_ <= 0) {
                    trialAbort_ = true;
                    break;
                }
                const LiftedInsn lifted = backend_->lift(insn);
                staged.push_back(Staged{pc, insn.length, lifted.term.kind,
                                        lifted.term.target,
                                        lifted.stmts.empty() &&
                                            lifted.term.kind == TermKind::Fall,
                                        hasBadCall(lifted)});
                pc = maskAddr(pc + insn.length, addrBits_);
                if (lifted.term.kind == TermKind::Return) { armEnded = true; break; }
                if (!decodeAt(pc, insn)) break;
            }
            if (!armEnded) break;  // arm did not end in ret
            for (const auto& c : staged)
                claimFields(c.pc, start, c.length, c.term, c.target, c.nopLike,
                            c.badCall);
            if (trialAbort_) break;
            if (!isRetArm(pc, end)) break;  // next block is not another arm
        }
    }

    // Run the traversal for a sweep candidate under a journal and decide
    // whether the decoded stream has function shape. On accept all claims,
    // synthesized starts, and pending entries stay; on reject they are rolled
    // back so the bytes remain available to later candidates.
    bool trial(Addr root) {
        // Anything pending outside a trial is committed work; flush it first
        // (unjournaled) so the journal only covers this candidate's traversal.
        trialAbort_ = false;
        drain();
        trialActive_ = true;
        trialBudget_ = kTrialInsnBudget;
        trialInsns_.clear();
        trialClaims_.clear();
        trialStarts_.clear();
        trialRoot_ = root;
        pendingMark_ = pending_.size();

        addStart(root);
        // Traverse only the root: call/jump targets discovered along the
        // way queue in pending_ (journaled in trialStarts_) but are NOT
        // drained inside the trial — draining them would claim foreign
        // functions speculatively and rollback would lose real functions
        // behind the sweep cursor. They commit on the next unjournaled
        // drain, matching pre-trial call-edge trust.
        traverse(root);

        const bool accept = !trialAbort_ && validateTrial(root);
        trialActive_ = false;
        if (accept) {
            trialInsns_.clear();
            trialClaims_.clear();
            trialStarts_.clear();
        } else {
            rollbackTrial();
        }
        return accept;
    }

    // Function-shape check over the instructions a trial claimed for `root`:
    // at least one plausible terminator, a bounded straight-line entry block,
    // and a low nop-equivalent fraction. Data decoded as code fails at least
    // one of these.
    bool validateTrial(Addr root) const {
        std::vector<const TrialInsn*> mine;
        for (const auto& t : trialInsns_) {
            if (t.owner == root) mine.push_back(&t);
        }
        if (mine.empty()) return false;
        std::sort(mine.begin(), mine.end(),
                  [](const TrialInsn* a, const TrialInsn* b) { return a->pc < b->pc; });

        // Direct branches and calls to non-executable addresses are
        // impossible in real code — anywhere in the trial, not just the
        // root's own stream: the whole traversal is speculative.
        for (const auto& t : trialInsns_) {
            if (t.badCall) return false;
            if ((t.term == TermKind::Jump || t.term == TermKind::CondJump) &&
                !elf_.isExecutableAddress(t.target)) {
                return false;
            }
        }

        bool hasTerm = false;
        bool hasInternalEdge = false;  // jump/condjump into same-owner code
        int nops = 0;
        int firstControl = -1;  // index of first non-Fall insn in address order
        for (size_t i = 0; i < mine.size(); ++i) {
            const TrialInsn& t = *mine[i];
            if (t.nopLike) ++nops;
            switch (t.term) {
                case TermKind::Return:
                case TermKind::IndirectJump:
                    hasTerm = true;
                    break;
                case TermKind::Jump:
                case TermKind::CondJump: {
                    // Internal when the target is claimed by this same
                    // function; anything else is a tail call / exit edge.
                    const auto it = claimed_.find(t.target);
                    if (it == claimed_.end() || it->second.owner != root) {
                        hasTerm = true;
                    } else {
                        hasInternalEdge = true;
                    }
                    break;
                }
                default:
                    break;
            }
            if (firstControl < 0 && t.term != TermKind::Fall) firstControl = static_cast<int>(i);
        }

        if (!hasTerm && hasInternalEdge) {
            // Non-returning functions (infinite loops, `j self`, halt loops)
            // have only internal edges: valid when the highest-address insn
            // cannot fall through into unclaimed space.
            const TrialInsn& last = *mine.back();
            if (last.term != TermKind::Fall) hasTerm = true;
        }

        if (!hasTerm) {
            // No hard terminator: still plausible when the function's last
            // insn falls through into another function's claimed code or
            // known start (contiguous stripped layout, no explicit ret).
            const TrialInsn& last = *mine.back();
            if (last.term == TermKind::Fall) {
                const Addr lastEnd = maskAddr(
                    last.pc + claimed_.at(last.pc).length, addrBits_);
                const auto it = claimed_.find(lastEnd);
                if ((it != claimed_.end() && it->second.owner != root) ||
                    starts_.count(lastEnd)) {
                    hasTerm = true;
                }
            }
        }
        if (!hasTerm) return false;

        // The entry block (straight-line prefix up to the first branch or
        // terminator) must be bounded: data runs that merely happen to
        // contain a ret deep inside still fail here.
        if (firstControl >= 0 && firstControl > kMaxEntryInsns) return false;

        // Nop/hint-equivalent insns dominate decoded data but are rare in
        // real code; allow a couple unconditionally for tiny functions.
        if (nops > 1 && nops * 4 > static_cast<int>(mine.size())) return false;

        return true;
    }

    void rollbackTrial() {
        for (auto it = trialClaims_.rbegin(); it != trialClaims_.rend(); ++it) {
            if (it->hadPrior) {
                claimed_[it->pc] = it->prior;
            } else {
                claimed_.erase(it->pc);
            }
        }
        // Only the trial root's start is speculative. Foreign starts
        // discovered through call/jump edges during the trial are kept —
        // call-edge discovery is trusted (same as before trials existed),
        // and dropping them would permanently lose real functions that
        // sit behind the forward-only sweep cursor.
        for (const Addr s : trialStarts_) {
            if (s == trialRoot_) starts_.erase(s);
        }
        // pending_[pendingMark_] is the root entry added by addStart(root);
        // foreign entries pushed after it stay queued for the next drain.
        if (pendingMark_ < pending_.size())
            pending_.erase(pending_.begin() + static_cast<long>(pendingMark_));
        trialInsns_.clear();
        trialClaims_.clear();
        trialStarts_.clear();
    }

    static constexpr long kTrialInsnBudget = 16384;  // insns claimed per trial
    static constexpr int kMaxEntryInsns = 64;        // entry block bound

    const ProgramView& elf_;
    // Decode/lift backend for the view's arch (nullptr = unsupported;
    // decodeAt then fails and discovery finds nothing) plus the address
    // width used for all maskAddr() wrap arithmetic.
    const IArchBackend* backend_ = nullptr;
    uint8_t addrBits_ = 32;
    bool trialActive_ = false;
    bool trialAbort_ = false;
    long trialBudget_ = 0;
    Addr trialRoot_ = 0;
    size_t pendingMark_ = 0;
    std::vector<TrialInsn> trialInsns_;
    std::vector<TrialClaim> trialClaims_;
    std::vector<Addr> trialStarts_;
    std::set<Addr> starts_;
    std::vector<Addr> pending_;
    // Ordered so claimedInsnEnd can range-check mid-instruction addresses.
    std::map<Addr, Claim> claimed_;
};

}  // namespace

Result<std::vector<ElfSymbol>> discoverFunctions(const ProgramView& elf) {
    if (!viewBackend(elf)) {
        return Result<std::vector<ElfSymbol>>::failure(
            "unsupported architecture '" + archLabel(elf.arch()) +
            "' for function discovery");
    }
    Discovery discovery(elf);
    discovery.addStart(elf.entry());
    discovery.drain();
    discovery.sweep();
    // The sweep's last trial may have queued call/jump targets discovered
    // late (pending_ is only drained at a trial's start); flush them so no
    // discovered function is dropped by results().
    discovery.drain();
    return Result<std::vector<ElfSymbol>>::success(discovery.results());
}

}  // namespace dc
