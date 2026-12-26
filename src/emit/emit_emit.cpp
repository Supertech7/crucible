#include "emit_internal.hpp"
#include "dc/perf.hpp"

#include "dc/ehframe.hpp"
#include "dc/vtable.hpp"

#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <mutex>
#include <thread>

namespace dc {
using namespace detail;

namespace {

// `.eh_frame` landing-pad note for one statement: when the function's
// LSDA call-site table covers the statement's machine address with a
// nonzero landing pad, returns ` /* may throw -> 0x<pad> */`; else "".
// Only meaningful for StmtKind::Call — callers gate on that.
std::string ehCallSiteSuffix(const EhFde* fde, Addr insnAddr) {
    if (!fde || insnAddr == 0) return {};
    const EhCallSite* cs = EhFrameInfo::callSiteCovering(*fde, insnAddr);
    if (!cs || cs->landingPad == 0) return {};
    return " /* may throw -> 0x" + hexDigits(cs->landingPad) + " */";
}


// Effective ArchInfo for emission: an explicit non-default arch argument
// wins; the rv32Arch() default yields to the view's descriptor so RV64
// images emit 64-bit types and address masking without callers opting
// in. &arch == &rv32Arch() detects the default — rv32Arch() returns the
// same singleton whether it came from the default argument or an
// explicit pass-through (an explicit rv32Arch() on a non-RV32 view is
// indistinguishable and treated as "derive from the view", which is the
// only sensible reading anyway).
const ArchInfo& emitViewArch(const ProgramView& elf, const ArchInfo& arch) {
    if (&arch != &rv32Arch()) return arch;
    if (const ArchInfo* ai = archById(elf.arch())) return *ai;
    return arch;
}


struct LoopRegion {
    std::set<int> body;
    int exit = -1;  // canonical exit block (the `break` target); -1 = infinite loop
    std::set<int> exits;  // every block outside the body a body edge targets
    bool structurable = false;
    int preHeader = -1;  // block immediately before header (for-loop init), -1 = none
    int latch = -1;      // block that jumps back to header (for-loop step), -1 = none
};

// Bounds for the transactional emission probes (Structurer::probeRet's
// return-ternary arms and emitElseIf's else-if flattening): each re-emits
// a region and rolls back on failure, so on dense branchy CFGs — e.g. a
// function of nothing but conditional branches whose immediate
// postdominator is the virtual exit — nested probes multiply into
// exponential re-emission. kMaxSpecDepth caps probe->emitSeq->probe
// nesting (also bounds recursion); the per-function specBudget_ caps the
// total emitSeq entries spent under any probe; kMaxTernaryRegion caps the
// combined arm-region size the ternary probe will speculate on (a region
// that emits a lone `return <expr>;` is inherently tiny).
constexpr int kMaxSpecDepth = 8;
constexpr size_t kMaxTernaryRegion = 32;

// Detailed emitter internals are diagnostic-only and can dwarf the cost of
// normal --progress output on thousand-function static binaries. Keep the
// stable phase/per-function lines always available; gate per-block and
// per-statement instrumentation behind DC_PROGRESS_DETAIL=1.
bool emitDetailProgressEnabled() {
    static const bool enabled = [] {
#ifdef _MSC_VER
        char* buf = nullptr;
        size_t len = 0;
        const bool on = (_dupenv_s(&buf, &len, "DC_PROGRESS_DETAIL") == 0 &&
                         buf && buf[0] != 0 && buf[0] != '0');
        std::free(buf);
        return on;
#else
        const char* v = std::getenv("DC_PROGRESS_DETAIL");
        return v && v[0] != 0 && v[0] != '0';
#endif
    }();
    return enabled;
}

// Demand-driven helper-prelude selection. The vector/memory/FP helpers are
// generated as one-line definitions into a side buffer because helper use
// is a print-time property of the finished bodies, which do not exist when
// the prelude is first assembled. After body emission, identifier tokens
// in the fixed prelude plus body text seed a dependency closure over the
// helper definitions (for example dc_store128 itself needs dc_memcpy).
// Unused helper definitions are then left out entirely. False positives
// are safe (they only retain a helper); false negatives would be a syntax
// bug, so matching deliberately uses whole identifier tokens rather than
// trying to parse C call syntax.
bool helperIdentChar(unsigned char c) {
    return std::isalnum(c) || c == '_';
}

void collectHelperTokens(const std::string& text,
                         std::unordered_set<std::string>& tokens) {
    size_t i = 0;
    while (i < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (!std::isalpha(c) && c != '_') {
            ++i;
            continue;
        }
        const size_t start = i++;
        while (i < text.size() &&
               helperIdentChar(static_cast<unsigned char>(text[i])))
            ++i;
        const size_t len = i - start;
        if ((len >= 3 && text.compare(start, 3, "dc_") == 0) ||
            (len >= 5 && text.compare(start, 5, "__dc_") == 0))
            tokens.insert(text.substr(start, len));
    }
}

std::string helperDefName(const std::string& line) {
    size_t pos = std::string::npos;
    if (line.find("#define ") != std::string::npos) {
        pos = line.find("#define ") + 8;
    } else if (line.find("static inline ") != std::string::npos) {
        const size_t paren = line.find('(');
        if (paren == std::string::npos) return {};
        pos = paren;
        while (pos > 0 && line[pos - 1] != ' ' && line[pos - 1] != '\t')
            --pos;
    } else {
        return {};
    }
    size_t end = pos;
    while (end < line.size() &&
           helperIdentChar(static_cast<unsigned char>(line[end])))
        ++end;
    if (end == pos) return {};
    const std::string name = line.substr(pos, end - pos);
    if (name.rfind("dc_", 0) == 0 || name.rfind("__dc_", 0) == 0)
        return name;
    return {};
}

struct HelperPreludeDef {
    std::string name;
    std::string text;
};

std::vector<HelperPreludeDef> parseHelperPreludeDefs(
        const std::string& defs) {
    std::vector<HelperPreludeDef> parsed;
    size_t pos = 0;
    while (pos < defs.size()) {
        size_t end = defs.find('\n', pos);
        if (end == std::string::npos) end = defs.size();
        const std::string line = defs.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty()) continue;
        const std::string name = helperDefName(line);
        if (!name.empty()) parsed.push_back({name, line + '\n'});
    }
    return parsed;
}

std::string selectHelperPrelude(
        const std::string& defs,
        const std::unordered_set<std::string>& seedTokens) {
    const std::vector<HelperPreludeDef> parsed = parseHelperPreludeDefs(defs);
    std::unordered_map<std::string, size_t> index;
    for (size_t i = 0; i < parsed.size(); ++i)
        index.emplace(parsed[i].name, i);

    std::vector<bool> used(parsed.size(), false);
    std::vector<size_t> work;
    for (size_t i = 0; i < parsed.size(); ++i) {
        if (!seedTokens.count(parsed[i].name)) continue;
        used[i] = true;
        work.push_back(i);
    }
    while (!work.empty()) {
        const size_t cur = work.back();
        work.pop_back();
        std::unordered_set<std::string> deps;
        collectHelperTokens(parsed[cur].text, deps);
        for (const std::string& dep : deps) {
            const auto it = index.find(dep);
            if (it == index.end() || used[it->second]) continue;
            used[it->second] = true;
            work.push_back(it->second);
        }
    }

    std::string out;
    for (size_t i = 0; i < parsed.size(); ++i)
        if (used[i]) out += parsed[i].text;
    if (!out.empty()) out += '\n';
    return out;
}


// Last line-program mark at or before `addr` (marks are address-sorted),
// or nullptr. Shared by the label comments and the per-statement
// SourceSpan file/srcLine resolution.
const LineMark* findLineMark(const std::vector<LineMark>* marks, Addr addr) {
    if (!marks) return nullptr;
    const LineMark* best = nullptr;
    for (const LineMark& m : *marks) {
        if (m.addr > addr) break;
        best = &m;
    }
    return best;
}

// Source comment for a goto-target label at machine address `addr`: the
// file:line of the last line-program row at or before it ("" when absent).
std::string lineCommentText(const std::vector<LineMark>* marks, Addr addr) {
    const LineMark* best = findLineMark(marks, addr);
    if (!best || best->file.empty()) return "";
    return " /* " + best->file + ":" + std::to_string(best->line) + " */";
}

// Inline-site note for a block starting at machine address `addr`: marks
// where an inlined callee's code begins. Only span ENTRY addresses
// (low_pc / range begins) qualify, so each site annotates once. Multiple
// sites may share an entry (nested inlines); their notes join with "; ".
std::string inlineNoteText(const std::vector<InlineMark>* marks, Addr addr) {
    if (!marks) return "";
    std::string out;
    for (const InlineMark& m : *marks) {
        bool hit = false;
        for (const Addr e : m.entries())
            if (e == addr) { hit = true; break; }
        if (!hit) continue;
        if (!out.empty()) out += "; ";
        out += "inlined: ";
        out += m.name.empty() ? "<anonymous>" : m.name;
        if (!m.callFile.empty()) {
            out += " @ " + m.callFile;
            if (m.callLine > 0) out += ":" + std::to_string(m.callLine);
        }
    }
    return out;
}

// Distinct inlined-callee names for the function header comment
// (`[inlined: foo, bar]`), capped so pathological inputs stay readable.
std::string inlineNamesText(const std::vector<InlineMark>* marks) {
    if (!marks) return "";
    std::vector<std::string> names;
    for (const InlineMark& m : *marks) {
        if (m.name.empty()) continue;
        if (std::find(names.begin(), names.end(), m.name) == names.end())
            names.push_back(m.name);
    }
    if (names.empty()) return "";
    std::string out;
    const size_t shown = names.size() < 4 ? names.size() : 4;
    for (size_t i = 0; i < shown; ++i) {
        if (i) out += ", ";
        out += names[i];
    }
    if (names.size() > shown)
        out += ", +" + std::to_string(names.size() - shown) + " more";
    return out;
}


// Enum recovery for dense jump-table switches (Hex-Rays/Ghidra style).
// A recovered switch whose distinct case values form a small, near-dense
// range gets a block-scope `enum` inside the function body and its `case`
// labels print enumerator names instead of bare integers.
//
// Admission (kept deliberately narrow so small or wildly-sparse switches
// stay readable as integers and existing fixtures are unaffected):
//   * 5..24 distinct case values — fewer arms gain little from names,
//   * values within a span of 1024 — covers offset/ranged switches (case
//     labels like 300..305) and negative affine offsets, while rejecting
//     tables scattered across the whole int32 range,
//   * a non-null switch index — every recovered switch is already
//     bounds-checked by construction, so the enum faithfully covers the
//     in-range cases while `default:` keeps covering everything else.
// Naming: tag `E_<fn>_<n>` (n counts qualifying switches in block order),
// enumerator `E_<fn>_<n>_<value>` — the value suffix keeps affine-based
// labels (e.g. case 5..8) distinct and collision-free. Negative values
// print as `m<abs>` (`E_f_0_m5` for -5) so the identifier stays a valid,
// sanitizeName-clean C name.
struct SwitchEnum {
    int blockId = -1;
    std::string tag;
    std::vector<std::pair<int64_t, std::string>> members;  // sorted by value
    std::unordered_map<int64_t, std::string> labelOf;
};


// Block-scope enum declarations for every qualifying switch in `fn`, in
// block order. Deterministic: both the structurer and the flat emitter
// recompute it from the same IR.
std::vector<SwitchEnum> recoverSwitchEnums(const Function& fn) {
    std::vector<SwitchEnum> out;
    const std::string fnTag = sanitizeName(fn.name);
    int n = 0;
    for (const auto& b : fn.blocks) {
        const Terminator& t = b.term;
        if (t.kind != TermKind::IndirectJump || !t.isSwitch || !t.switchIndex)
            continue;
        std::set<int64_t> vals;
        for (const auto& [v, tgt] : t.switchCases) vals.insert(v);
        const size_t count = vals.size();
        if (count < 5 || count > 24) continue;
        const int64_t lo = *vals.begin();
        const int64_t hi = *vals.rbegin();
        // Near-dense span check: ranged/offset switches (values like
        // 300..305 or negative affine labels) still qualify because only
        // the SPAN is bounded, not the absolute range; tables whose cases
        // are scattered across a wide span stay bare integers.
        if (hi - lo + 1 > 32) continue;
        SwitchEnum e;
        e.blockId = b.id;
        e.tag = "E_" + fnTag + "_" + std::to_string(n++);
        for (int64_t v : vals) {
            // Negative values cannot appear in an identifier: encode them
            // as `m<abs>` so the enumerator stays a valid C name.
            const std::string en =
                e.tag + "_" + (v >= 0 ? std::to_string(v)
                                      : "m" + std::to_string(-v));
            e.members.emplace_back(v, en);
            e.labelOf[v] = en;
        }
        out.push_back(std::move(e));
    }
    return out;
}


// `enum E_x { ... };` lines (function-body indent) for the recovered
// switch enums; empty string when there are none.
std::string switchEnumDeclText(const std::vector<SwitchEnum>& enums) {
    if (enums.empty()) return "";
    std::string out;
    for (const SwitchEnum& e : enums) {
        out += "  enum " + e.tag + " {\n";
        int64_t prev = -1;
        bool first = true;
        for (const auto& [v, name] : e.members) {
            out += "    " + name;
            // Sequential members need no initializer; the first always
            // does (an enum starts at 0, not at `lo`), and gaps print
            // their explicit value so sparse members stay faithful.
            if (first || v != prev + 1)
                out += " = " + std::to_string(v);
            out += ",\n";
            prev = v;
            first = false;
        }
        out += "  };\n";
    }
    out += "\n";
    return out;
}


// Consumption plan for dc::recoverConstInitRegions: the emitter detects
// constant-initializer regions on the final IR (inside Emitter::emit, after
// foldEntryConstInits — the only remaining statement-erasing step — so the
// recorded statement indices stay valid through emission) and records which
// statements to skip plus the text emitted in their place. SlotAssigns
// regions carry no payload: their values move into the frame-struct
// initializer / scalar decl-init. Store regions carry one `memcpy(...)`
// line emitted at the position of the first covered statement.
struct ConstInitPlan {
    // block index -> covered [first, first+count) statement ranges.
    std::unordered_map<int, std::vector<std::pair<size_t, size_t>>> covered;
    // (block, firstStmt) -> payload lines emitted where the run started.
    std::unordered_map<uint64_t, std::vector<std::string>> payloads;

    static uint64_t key(int block, size_t stmt) {
        return (static_cast<uint64_t>(static_cast<uint32_t>(block)) << 32) |
               static_cast<uint32_t>(stmt);
    }
    bool skips(int block, size_t stmt) const {
        const auto it = covered.find(block);
        if (it == covered.end()) return false;
        for (const auto& [lo, hi] : it->second)
            if (stmt >= lo && stmt < hi) return true;
        return false;
    }
    const std::vector<std::string>* payload(int block, size_t stmt) const {
        const auto it = payloads.find(key(block, stmt));
        return it == payloads.end() ? nullptr : &it->second;
    }
};


// Addresses the emitted text can honestly name back to machine code:
// function/block start addresses, decode-halt PCs, ELF symbol/object/
// string addresses, and direct branch/call targets. finalizeEmitDocument
// gates insnAddr provenance on this set so only genuinely address-derived
// tokens (L_<hex> labels, sub_<hex>/str_<hex> names, `/* name @ 0x<addr> */`
// comments) get tagged — a coincidental identifier never does.
void collectEmitAddrs(const Function& fn, const ProgramView& elf,
                      std::unordered_set<Addr>& out) {
    if (fn.address) out.insert(fn.address);
    if (fn.decodeHaltPc) out.insert(fn.decodeHaltPc);
    for (const BasicBlock& b : fn.blocks) {
        if (b.start) out.insert(b.start);
        const Terminator& t = b.term;
        if (t.target) out.insert(t.target);
        if (t.fallthrough) out.insert(t.fallthrough);
        if (t.switchDefault) out.insert(t.switchDefault);
        for (const auto& [v, tgt] : t.switchCases)
            if (tgt) out.insert(tgt);
        for (const Stmt& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind == Expr::Kind::Imm)
                out.insert(static_cast<Addr>(s.callee->imm));
        }
    }
    for (const ElfSymbol& sym : elf.symbols())
        if (sym.value) out.insert(sym.value);
    for (const ElfSymbol& obj : elf.objects())
        if (obj.value) out.insert(obj.value);
    for (const ElfString& str : elf.strings())
        if (str.addr) out.insert(str.addr);
}


// True when emitted text `t` is exactly one `if` statement — the
// precondition for else-if flattening (`} else { if (c) ... }` ->
// `} else if (c) ...`). The emitter puts every statement on its own
// line and braces on their own lines (`} else {` nets to zero on one
// line), so tracking {} depth per line — outside string/char literals
// and comments — decides: the first non-space text must be `if (`,
// depth may never go negative, and the first line that returns depth
// to 0 must be the last line of text. Anything else (sibling
// statements, loops, labels, trailing comments) stays a braced else.
bool isSingleIfStmt(const std::string& t) {
    const size_t first = t.find_first_not_of(' ');
    if (first == std::string::npos || t.compare(first, 4, "if (") != 0)
        return false;
    int depth = 0;
    bool inBlockComment = false;
    const size_t n = t.size();
    size_t pos = 0;
    while (pos < n) {
        size_t e = t.find('\n', pos);
        if (e == std::string::npos) e = n;
        int delta = 0;
        for (size_t i = pos; i < e; ++i) {
            const char c = t[i];
            if (inBlockComment) {
                if (c == '*' && i + 1 < e && t[i + 1] == '/') {
                    inBlockComment = false;
                    ++i;
                }
                continue;
            }
            if (c == '/' && i + 1 < e && t[i + 1] == '/') break;  // line comment
            if (c == '/' && i + 1 < e && t[i + 1] == '*') {
                inBlockComment = true;
                ++i;
                continue;
            }
            if (c == '"' || c == '\'') {
                const char q = c;
                ++i;
                while (i < e && t[i] != q) {
                    if (t[i] == '\\') ++i;
                    ++i;
                }
                continue;
            }
            if (c == '{') ++delta;
            else if (c == '}') --delta;
        }
        depth += delta;
        if (depth < 0) return false;
        if (depth == 0) {
            // The statement ends on this line — only whitespace may
            // follow (the trailing newline emitSeq always appends).
            for (size_t j = e; j < n; ++j) {
                const char c = t[j];
                if (c != '\n' && c != ' ' && c != '\t' && c != '\r')
                    return false;
            }
            return true;
        }
        if (e == n) break;
        pos = e + 1;
    }
    return false;
}


class Structurer {
    struct ScopedTimer {
        explicit ScopedTimer(double& out) : out(out) {}
        ~ScopedTimer() {
            out += std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - start).count();
        }
        double& out;
        const std::chrono::steady_clock::time_point start =
            std::chrono::steady_clock::now();
    };

public:
    Structurer(Function& fn, const ProgramView& elf, bool returnsValue,
               const TypeMap* types = nullptr, CalleeTypes* calleeTypes = nullptr,
               const StructMap* structs = nullptr,
               const ScalarObjectMap* scalarObjs = nullptr,
               const RegNames* names = nullptr,
               const FrameSlots* slots = nullptr,
               const std::vector<LineMark>* lineMarks = nullptr,
               bool fpReturn = false,
               const ConstInitPlan* constInit = nullptr,
               const ArchInfo& arch = rv32Arch(),
               const std::vector<InlineMark>* inlineMarks = nullptr,
               const EhFde* ehFde = nullptr,
               std::function<void(std::string_view)> progress = nullptr)
        : fn_(fn), elf_(elf), returnsValue_(returnsValue), types_(types),
          calleeTypes_(calleeTypes), structs_(structs), scalarObjs_(scalarObjs),
          names_(names), slots_(slots), lineMarks_(lineMarks),
          inlineMarks_(inlineMarks), ehFde_(ehFde), progress_(progress),
          fpReturn_(fpReturn), cip_(constInit), arch_(arch) {
        const int n = static_cast<int>(fn_.blocks.size());
        virtualExit_ = n;
        for (const auto& b : fn_.blocks) blockAt_[b.start] = b.id;

        rsucc_.resize(n);
        rpreds_.resize(n);
        fsucc_.resize(n + 1);
        for (const auto& b : fn_.blocks) {
            rsucc_[b.id] = b.succ;
            for (int s : b.succ) {
                if (s >= 0 && s < n) rpreds_[s].push_back(b.id);
            }
            bool exitsFunction = b.succ.empty();
            if (b.term.kind == TermKind::CondJump &&
                (!blockAt_.count(b.term.target) || !blockAt_.count(b.term.fallthrough))) {
                exitsFunction = true;
            }
            if (b.term.kind == TermKind::Fall && !blockAt_.count(b.end)) exitsFunction = true;
            fsucc_[b.id] = b.succ;
            if (exitsFunction) fsucc_[b.id].push_back(virtualExit_);
        }

        rpo_ = rpoOf(rsucc_, fn_.entry);
        // TraceDAG bad-edge selection runs before loop analysis: it picks
        // the edges to cut so the remaining graph is reducible, and leaves
        // the filtered adjacency in gsucc_/gpreds_ (plus a super-source at
        // index n feeding the entry and any bad-edge target unreachable
        // in the filtered graph — control re-enters through a goto, so
        // those targets are genuine extra entries).
        selectBadEdges();
        // Dominance for loop detection runs on the filtered graph rooted
        // at the super-source so regions only reachable via bad edges
        // still get natural-loop analysis.
        const int gn = static_cast<int>(fn_.blocks.size()) + 1;
        idom_ = domOf(gpreds_, gn - 1, rpoOf(gsucc_, gn - 1));

        // Postdominators: dominators of the reversed graph rooted at the
        // virtual exit node.
        std::vector<std::vector<int>> radj(n + 1), rpredsPost(n + 1);
        for (int b = 0; b <= n; ++b) {
            for (int s : fsucc_[b]) {
                if (s >= 0 && s <= n) {
                    radj[s].push_back(b);
                    rpredsPost[b].push_back(s);
                }
            }
        }
        const auto rpoPost = rpoOf(radj, virtualExit_);
        ipdom_ = domOf(rpredsPost, virtualExit_, rpoPost);

        findLoops();
        switchEnums_ = recoverSwitchEnums(fn_);
        consumed_.assign(n, false);
        guardMerged_.clear();
        // Speculation allowance scales with function size: legitimate
        // ternary/else-if probes touch only small regions, so this is
        // generous headroom — it exists to bound adversarial re-emission,
        // not to ration normal output.
        specBudget_ = 4096 + 32L * n;
    }

    void setExpectedRetType(std::string t) { expectedRetType_ = std::move(t); }

    std::string emit() {
        const auto detail = [&](const std::string& stage) {
            if (progress_ && emitDetailProgressEnabled())
                progress_("emit detail " + fn_.name + " structurer-" + stage);
        };
        for (int b : rpo_) {
            if (!consumed_[b]) {
                const std::string tag = "emit-block-" + std::to_string(b) +
                    "-0x" + hexDigits(fn_.blocks[b].start);
                detail(tag);
                const auto startedAt = std::chrono::steady_clock::now();
                emitSeq(b, {});
                if (progress_ && emitDetailProgressEnabled()) {
                    const double ms = std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - startedAt).count();
                    detail(tag + " done ms=" + std::to_string(ms));
                }
            }
        }
        // With an indirect jump, buildFunction keeps every block because
        // reachability is unknowable — but blocks with no static
        // predecessor (computed-goto arms, unresolved jump-table bodies)
        // never enter the RPO. Emit them too or their statements
        // silently vanish, and label them since nothing falls through.
        if (fn_.hasIndirectJump) {
            for (size_t b = 0; b < fn_.blocks.size(); ++b) {
                const int id = static_cast<int>(b);
                if (!consumed_[id]) {
                    needLabel_.insert(id);
                    emitSeq(id, {});
                }
            }
        }
        // Retrofit labels at the recorded emission positions of goto targets.
        // L_cont_ labels join the same pass: needLoopLabel_ may be set after
        // a loop closes (top-level goto emission), so they can't be emitted
        // inline at pop time.
        std::vector<std::pair<size_t, std::string>> inserts;
        for (int b : needLabel_) {
            auto it = blockPos_.find(b);
            if (it != blockPos_.end())
                inserts.emplace_back(it->second,
                                     "L_" + hexDigits(fn_.blocks[b].start) + ": ;" +
                                         lineCommentText(lineMarks_, fn_.blocks[b].start) +
                                         inlineLabelSuffix(fn_.blocks[b].start) + "\n");
        }
        for (const auto& [h, pos] : contLabelPos_) {
            if (needLoopLabel_.count(h))
                inserts.emplace_back(pos, "L_cont_" + hexDigits(fn_.blocks[h].start) + ": ;\n");
        }
        std::sort(inserts.begin(), inserts.end(),
                  [](const auto& a, const auto& b) { return a.first > b.first; });
        for (const auto& [pos, text] : inserts) out_.insert(pos, text);
        // Statement-source marks were recorded in pre-insert coordinates;
        // every inserted label line shifts the marks at or after its
        // position right by the inserted length.
        for (SourceSpan& m : stmtMarks_) {
            size_t shift = 0;
            for (const auto& [pos, text] : inserts)
                if (pos <= m.offset) shift += text.size();
            m.offset += shift;
        }
        detail("summary emitSeq=" + std::to_string(emitSeqEntries_) +
               " specSeq=" + std::to_string(specSeqEntries_) +
               " specBudget=" + std::to_string(specBudget_) +
               " reachCalls=" + std::to_string(reachCalls_) +
               " reachSteps=" + std::to_string(reachSteps_) +
               " elseIf=" + std::to_string(elseIfCommits_) + "/" + std::to_string(elseIfAttempts_) +
               " retProbe=" + std::to_string(retProbeHits_) + "/" + std::to_string(retProbeAttempts_) +
               " ifGoto=" + std::to_string(ifGotoCommits_) + "/" + std::to_string(ifGotoAttempts_) +
               " msStmt=" + std::to_string(emitStmtsMs_) +
               " msReach=" + std::to_string(reachMs_) +
               " msGuardedWhile=" + std::to_string(guardedWhileMs_) +
               " msCond=" + std::to_string(emitCondMs_) +
               " msLoop=" + std::to_string(emitLoopMs_) +
               " outBytes=" + std::to_string(out_.size()));
        return out_;
    }

    // Statement-level provenance marks recorded by line() while emitting
    // (offsets are in the returned text's coordinates). Consumed by the
    // Emitter, which rebases them onto the function text.
    const std::vector<SourceSpan>& stmtMarks() const { return stmtMarks_; }

    // Plans decl-init -> for-init folding. A local whose entry-block first
    // def was folded into its declaration (`int32_t t1 = 1;`) may instead be
    // initialized by the `for` clause (`for (t1 = 1; ...)`) when every read
    // and write of the register stays inside one for-emittable loop body —
    // the for-init then dominates all uses exactly like the decl-init did.
    // Init exprs may read other registers only when every write to those
    // regs also stays inside the body (value unchanged since entry) and the
    // read regs are not themselves for-init candidates (their declarations
    // would be uninitialized). When zeroDrops is non-null it also receives
    // regs whose fallback `= 0` initializer is dead: every read is dominated
    // by a write in some single-entry loop's pre-header, so the declaration
    // can print uninitialized like a folded for-init. Returns the regs whose
    // declarations must print without an initializer.
    const std::unordered_set<uint32_t>& forDeclRegs() const { return forDeclRegs_; }

    std::unordered_set<uint32_t> planForInits(
        const std::unordered_map<uint32_t, ExprPtr>& declInits,
        const std::vector<uint32_t>& locals,
        std::unordered_set<uint32_t>* zeroDrops = nullptr) {
        plannedForInits_.clear();
        forDeclRegs_.clear();
        preDecls_.clear();
        std::unordered_set<uint32_t> planned;
        if (locals.empty()) return planned;
        if (zeroDrops) zeroDrops->clear();

        // Per-block register reads and writes, using the shared ABI-complete
        // models: implicit syscall/call-arg reads, full call/syscall clobber
        // sets, and terminator implicit reads (bare return, tail-call and
        // function-leaving CondJump ABI slots).
        std::unordered_set<Addr> blkStarts;
        for (const auto& b : fn_.blocks) blkStarts.insert(b.start);
        std::unordered_map<int, std::unordered_set<uint32_t>> blkReads, blkWrites;
        for (const auto& b : fn_.blocks) {
            auto& R = blkReads[b.id];
            auto& W = blkWrites[b.id];
            for (const auto& s : b.stmts) {
                collectStmtReadsAll(s, R);
                collectStmtDefs(s, W);
            }
            const Terminator& t = b.term;
            const bool condLeaves =
                t.kind == TermKind::CondJump &&
                (!blkStarts.count(t.target) || !blkStarts.count(t.fallthrough));
            collectTermReadsAll(t, R, condLeaves);
        }

        // Per loop: is the region single-entry (every body block's preds are
        // inside the body or its pre-header)? Required so the for-init
        // dominates every use.
        std::unordered_map<int, bool> singleEntry;
        auto singleEntryOf = [&](int h, const LoopRegion& L) {
            auto it = singleEntry.find(h);
            if (it != singleEntry.end()) return it->second;
            bool ok = true;
            for (int b : L.body) {
                for (int p : rpreds_[b]) {
                    if (!L.body.count(p) && p != L.preHeader) { ok = false; break; }
                }
                if (!ok) break;
            }
            singleEntry[h] = ok;
            return ok;
        };

        // Init-expr register reads, cached per reg. A read reg q is safe when
        // every write to q stays inside the same loop body — then q's value
        // at the for-init equals its entry value. q must also not end up
        // for-init-planned itself (checked in pass 2) so its declaration
        // keeps a defined value.
        std::unordered_map<uint32_t, std::unordered_set<uint32_t>> ereadsOf;
        for (uint32_t r : locals) {
            const auto dit = declInits.find(r);
            if (dit == declInits.end()) continue;
            std::unordered_set<uint32_t> ereads;
            collectReads(dit->second, ereads);
            ereadsOf[r] = std::move(ereads);
        }
        const auto readsSubsetOf = [&](uint32_t q, const std::set<int>& body) {
            for (const auto& [bid, ws] : blkWrites) {
                if (ws.count(q) && !body.count(bid)) return false;
            }
            return true;
        };

        // Pass 0: dead `= 0` suppression. A local with no entry init keeps the
        // interpreter-zero fallback — but when every read is dominated by a
        // write in a single-entry loop's pre-header (and all writes stay in
        // the body or that pre-header), the first executed write always
        // precedes any read, so the initializer is dead and the declaration
        // can print uninitialized.
        if (zeroDrops) {
            for (uint32_t r : locals) {
                if (declInits.count(r)) continue;
                for (const auto& [h, L] : loops_) {
                    if (L.preHeader < 0 || !singleEntryOf(h, L)) continue;
                    const auto pw = blkWrites.find(L.preHeader);
                    if (pw == blkWrites.end() || !pw->second.count(r)) continue;
                    bool ok = true;
                    for (const auto& [bid, rs] : blkReads) {
                        if (rs.count(r) && !L.body.count(bid)) { ok = false; break; }
                    }
                    if (!ok) break;
                    for (const auto& [bid, ws] : blkWrites) {
                        if (ws.count(r) && !L.body.count(bid) && bid != L.preHeader) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) { zeroDrops->insert(r); break; }
                }
            }
        }

        // Pass 1: for each reg find the outermost eligible loop (largest
        // body) — an outer for-init runs once like the decl-init did; an
        // inner one would re-initialize every outer iteration.
        std::unordered_map<uint32_t, int> owner;
        std::unordered_map<uint32_t, size_t> ownerSize;
        for (const auto& [h, L] : loops_) {
            if (!forEmittable(h, L) || !singleEntryOf(h, L)) continue;
            for (uint32_t r : locals) {
                if (!ereadsOf.count(r)) continue;
                // Impure init exprs (Load/Opaque/CSR) observe memory or
                // privileged state at their original entry position; the
                // register read/write analysis below cannot see intervening
                // stores or calls, so moving the eval into the for clause
                // could observe different state. Keep those at the decl.
                if (!isPure(declInits.at(r))) continue;
                auto oit = owner.find(r);
                if (oit != owner.end() && L.body.size() <= ownerSize[r]) continue;
                bool ok = true;
                for (const auto& [bid, rs] : blkReads) {
                    if (rs.count(r) && !L.body.count(bid)) { ok = false; break; }
                }
                if (!ok) continue;
                for (const auto& [bid, ws] : blkWrites) {
                    if (ws.count(r) && !L.body.count(bid)) { ok = false; break; }
                }
                if (!ok) continue;
                for (uint32_t q : ereadsOf[r]) {
                    if (!readsSubsetOf(q, L.body)) { ok = false; break; }
                }
                if (!ok) continue;
                owner[r] = h;
                ownerSize[r] = L.body.size();
            }
        }
        if (owner.empty()) return planned;

        // Init exprs may only read regs that are not for-init candidates
        // themselves — a planned reg's declaration is uninitialized, so any
        // for-init reading it (in any clause order or loop) could observe
        // garbage. Non-candidate regs keep defined decl-inits/`= 0`/params.
        std::unordered_set<uint32_t> ownedRegs;
        for (const auto& [r, h] : owner) ownedRegs.insert(r);

        // Pass 2: group approved regs by owner loop (locals order inside each
        // group for determinism). A loop whose pre-header is statement-free
        // and whose planned regs share one type name can carry typed
        // decl-inits (`for (int32_t t1 = 1, t2 = 0; ...)`) — the declarations
        // then move into the for clause entirely. Mixed-type or non-empty
        // pre-headers keep the untyped `name = expr` form plus an
        // uninitialized top-level declaration.
        std::unordered_map<int, std::vector<uint32_t>> byLoop;
        for (uint32_t r : locals) {
            const auto oit = owner.find(r);
            if (oit == owner.end()) continue;
            bool conflict = false;
            for (uint32_t q : ereadsOf[r]) {
                if (ownedRegs.count(q)) { conflict = true; break; }
            }
            if (conflict) continue;
            byLoop[oit->second].push_back(r);
        }
        for (const auto& [h, regs] : byLoop) {
            const auto lit = loops_.find(h);
            if (lit == loops_.end()) continue;
            const LoopRegion& L = lit->second;
            bool typed = L.preHeader >= 0 &&
                         fn_.blocks[L.preHeader].stmts.empty();
            if (typed) {
                const std::string tn = typeName(types_, regs.front(), arch_);
                for (uint32_t r : regs) {
                    if (typeName(types_, r, arch_) != tn) { typed = false; break; }
                }
            }
            for (uint32_t r : regs) {
                if (typed) forDeclRegs_.insert(r);
                plannedForInits_[h].push_back({r, declInits.at(r)});
                planned.insert(r);
            }
        }

        // Pass 3: typed decl-in-for for zero-drop pre-header assigns. When
        // every pre-header stmt is a plain assign to a distinct zero-drop
        // local (never read in the pre-header, all uses inside the loop) and
        // the whole init clause — these plus any planned decl-inits — shares
        // one type name with no clause expr reading a clause-declared reg,
        // the declarations move into the for clause as well.
        if (zeroDrops && !zeroDrops->empty()) {
            std::unordered_set<uint32_t> localSet(locals.begin(), locals.end());
            for (const auto& [h, L] : loops_) {
                if (L.preHeader < 0 || !forEmittable(h, L) ||
                    !singleEntryOf(h, L))
                    continue;
                auto& pre = fn_.blocks[L.preHeader].stmts;
                if (pre.empty()) continue;
                const auto pit = plannedForInits_.find(h);
                std::unordered_set<uint32_t> plannedHere;
                if (pit != plannedForInits_.end())
                    for (const auto& [r, e] : pit->second) plannedHere.insert(r);

                std::vector<std::pair<uint32_t, ExprPtr>> decls;
                std::unordered_set<uint32_t> declRegs;
                bool ok = true;
                for (const auto& s : pre) {
                    if (s.kind != StmtKind::Assign || s.dst == arch_.conv.zeroReg ||
                        !localSet.count(s.dst) || !zeroDrops->count(s.dst) ||
                        plannedHere.count(s.dst) || declRegs.count(s.dst) ||
                        !s.value) {
                        ok = false;
                        break;
                    }
                    decls.push_back({s.dst, s.value});
                    declRegs.insert(s.dst);
                }
                if (!ok || decls.empty()) continue;
                if (pit != plannedForInits_.end())
                    for (const auto& [r, e] : pit->second) declRegs.insert(r);

                const std::string tn = typeName(types_, decls.front().first, arch_);
                for (uint32_t r : declRegs) {
                    if (typeName(types_, r, arch_) != tn) { ok = false; break; }
                }
                if (!ok) continue;
                // No clause expr may read a clause-declared reg: a later
                // declarator would be used before its declaration.
                auto readsClauseReg = [&](const ExprPtr& e) {
                    std::unordered_set<uint32_t> reads;
                    collectReads(e, reads);
                    for (uint32_t r : reads)
                        if (declRegs.count(r)) return true;
                    return false;
                };
                for (const auto& [r, e] : decls) {
                    if (readsClauseReg(e)) { ok = false; break; }
                }
                if (ok && pit != plannedForInits_.end()) {
                    for (const auto& [r, e] : pit->second) {
                        if (readsClauseReg(e)) { ok = false; break; }
                    }
                }
                if (!ok) continue;
                forDeclRegs_.insert(declRegs.begin(), declRegs.end());
                preDecls_[h] = std::move(decls);
            }
        }
        return planned;
    }

private:
    struct LoopCtx {
        int header;
        int exit;
        const std::set<int>* body;
        int latch = -1;  // for-loops only: consumed step block == continue
        // All exit blocks of a multi-exit loop (nullptr for single-exit
        // shapes): region checks treat edges to any of them like the
        // canonical exit — they emit `goto`, never `break`.
        const std::set<int>* exits = nullptr;
    };
    struct Region {
        std::set<int> set;
        bool valid = true;
    };

    Function& fn_;
    const ProgramView& elf_;
    bool returnsValue_;
    const TypeMap* types_ = nullptr;
    CalleeTypes* calleeTypes_ = nullptr;
    const StructMap* structs_ = nullptr;
    const ScalarObjectMap* scalarObjs_ = nullptr;
    const RegNames* names_ = nullptr;
    const FrameSlots* slots_ = nullptr;
    const std::vector<LineMark>* lineMarks_ = nullptr;
    const std::vector<InlineMark>* inlineMarks_ = nullptr;
    const EhFde* ehFde_ = nullptr;
    std::function<void(std::string_view)> progress_;
    // Per-statement source marks (byte offsets into out_, pre-insert
    // coordinates until emit() retrofits labels). See stmtMarks().
    std::vector<SourceSpan> stmtMarks_;
    bool fpReturn_ = false;
    std::string expectedRetType_;
    int virtualExit_ = 0;
    std::unordered_map<Addr, int> blockAt_;
    std::vector<std::vector<int>> rsucc_, rpreds_, fsucc_;
    std::vector<int> rpo_, idom_, ipdom_;
    std::unordered_map<int, LoopRegion> loops_;
    std::vector<bool> consumed_;
    std::set<int> guardMerged_;
    // Speculative-emission accounting (see kMaxSpecDepth above):
    // specDepth_ > 0 while emitSeq runs inside a transactional probe;
    // specBudget_ is the remaining emitSeq-entry allowance under probes,
    // initialized in the constructor. Committed emission is never charged.
    int specDepth_ = 0;
    // Live emitSeq nesting; real binaries in the realbench corpus stay
    // below 80.
    static constexpr int kMaxSeqDepth = 128;
    int seqDepth_ = 0;
    // swArmDepth_ > 0 while emitSeq runs inside a switch arm. Inside a
    // switch arm a `break` binds the switch, not any enclosing loop, so
    // loop-exit edges must lower to plain gotos instead (continue is
    // unaffected — C's continue passes through switches).
    int swArmDepth_ = 0;
    long specBudget_ = 0;
    // Single-line probe accounting (probeRet): while specLineProbe_ is
    // set, line() counts emitted lines and sets specLineBad_ as soon as
    // the emission can no longer collapse to one `return <expr>;` line
    // (a second line, or a first line of any other shape). Once bad,
    // line() suppresses further output and emitStmts skips stmtText —
    // the expensive part of re-emission — while emitSeq/advance/emitCond
    // keep walking so speculation-budget consumption and every
    // control-flow decision stay identical to the unaborted probe (the
    // post-hoc tail check in probeRet remains authoritative and the
    // whole probe rolls back on failure anyway). The three transactional
    // emitters save/restore specLineCount_/specLineBad_ alongside out_
    // so rolled-back lines don't poison the enclosing probe's count.
    bool specLineProbe_ = false;
    int specLineCount_ = 0;
    bool specLineBad_ = false;
    // Structural profiling counters (reported only through progress_).
    long emitSeqEntries_ = 0;
    long specSeqEntries_ = 0;
    long reachCalls_ = 0;
    long reachSteps_ = 0;
    long elseIfAttempts_ = 0;
    long elseIfCommits_ = 0;
    long retProbeAttempts_ = 0;
    long retProbeHits_ = 0;
    long ifGotoAttempts_ = 0;
    long ifGotoCommits_ = 0;
    double emitStmtsMs_ = 0;
    double reachMs_ = 0;
    double guardedWhileMs_ = 0;
    double emitCondMs_ = 0;
    double emitLoopMs_ = 0;
    std::set<int> needLabel_;
    std::unordered_map<int, size_t> blockPos_;
    // Loop header -> decl-init exprs to fold into the `for` init clause
    // (populated by planForInits, consumed by emitLoop).
    std::unordered_map<int, std::vector<std::pair<uint32_t, ExprPtr>>> plannedForInits_;
    // Subset of planned for-init regs whose declarations move into the for
    // clause as typed decls (`for (int32_t t1 = 1; ...)`) — only when the
    // pre-header is statement-free and every planned reg shares one type, so
    // the clause stays a valid single decl-specifier.
    std::unordered_set<uint32_t> forDeclRegs_;
    // Zero-drop pre-header assigns promoted to typed decl-inits, per loop
    // header (populated by planForInits pass 3, consumed by emitLoop). When
    // present for a loop, ALL its pre-header stmts are covered — they print
    // as `type reg = expr` instead of plain assigns.
    std::unordered_map<int, std::vector<std::pair<uint32_t, ExprPtr>>> preDecls_;
    // Dense-switch enums recovered for this function (see recoverSwitchEnums);
    // case labels on the matching blocks print enumerator names.
    std::vector<SwitchEnum> switchEnums_;
    std::vector<LoopCtx> ctx_;
    // Loop headers (block ids) that need a synthetic `L_cont_<addr>:` label
    // at the end of their body: emitted when a nested region contains an
    // edge to an *enclosing* loop's header/latch, which C cannot express as
    // continue/break (those bind the innermost loop only). Bit 1 = cont.
    std::unordered_map<int, int> needLoopLabel_;
    // out_ offset just before each structured loop's closing brace — where
    // a deferred L_cont_ label is retrofitted (needLoopLabel_ may be set
    // after the loop closes, e.g. by top-level goto emission).
    std::unordered_map<int, size_t> contLabelPos_;
    // Blocks folded into a `for` header clause (pre-header init, latch step,
    // header cond) map to their loop's header id: they have no real label —
    // blockPos_ sits before `for (`, so a goto there would re-run init.
    std::unordered_map<int, int> clauseOwner_;
    // TraceDAG-style bad-edge selection (see selectBadEdges): edges whose
    // removal leaves a reducible remainder. Each bad edge emits as a plain
    // `goto` (the target keeps its label via needLabel_/blockPos_) while
    // the rest of the graph structures normally. Keys are (src<<32)|dst
    // block ids. gsucc_/gpreds_ are the bad-edge-filtered adjacency plus a
    // synthetic super-source at index n feeding the entry and any bad
    // target unreachable in the filtered graph — used ONLY by
    // findLoops/dominance; emission still follows rsucc_/rpreds_ (machine
    // truth).
    std::unordered_set<uint64_t> badEdges_;
    std::vector<std::vector<int>> gsucc_, gpreds_;
    // Recovered constant-initializer regions (see ConstInitPlan): covered
    // statements are skipped and store-region payloads (memcpy lines) are
    // emitted at the run's first statement. Null when none were recovered.
    const ConstInitPlan* cip_ = nullptr;
    const ArchInfo& arch_;
    std::string out_;
    int depth_ = 1;

    static std::vector<int> rpoOf(const std::vector<std::vector<int>>& adj, int entry) {
        const int n = static_cast<int>(adj.size());
        std::vector<bool> seen(n, false);
        std::vector<int> order;
        std::vector<std::pair<int, size_t>> stack;
        if (entry >= 0 && entry < n) {
            seen[entry] = true;
            stack.emplace_back(entry, 0);
        }
        while (!stack.empty()) {
            const size_t top = stack.size() - 1;
            const int id = stack[top].first;
            if (stack[top].second < adj[id].size()) {
                const int s = adj[id][stack[top].second++];
                if (s >= 0 && s < n && !seen[s]) {
                    seen[s] = true;
                    stack.emplace_back(s, 0);
                }
            } else {
                order.push_back(id);
                stack.pop_back();
            }
        }
        std::reverse(order.begin(), order.end());
        return order;
    }

    static std::vector<int> domOf(const std::vector<std::vector<int>>& preds, int entry,
                                  const std::vector<int>& rpo) {
        const int n = static_cast<int>(preds.size());
        std::vector<int> idom(n, -1), rpoNum(n, -1);
        for (size_t i = 0; i < rpo.size(); ++i) rpoNum[rpo[i]] = static_cast<int>(i);
        if (entry >= 0 && entry < n) idom[entry] = entry;
        const auto intersect = [&](int a, int b) {
            while (a != b) {
                while (rpoNum[a] > rpoNum[b]) a = idom[a];
                while (rpoNum[b] > rpoNum[a]) b = idom[b];
            }
            return a;
        };
        bool changed = true;
        while (changed) {
            changed = false;
            for (int b : rpo) {
                if (b == entry) continue;
                int newIdom = -1;
                for (int p : preds[b]) {
                    if (p < 0 || p >= n || idom[p] == -1) continue;
                    newIdom = newIdom == -1 ? p : intersect(p, newIdom);
                }
                if (newIdom != -1 && idom[b] != newIdom) {
                    idom[b] = newIdom;
                    changed = true;
                }
            }
        }
        return idom;
    }

    bool dominates(int a, int b) const {
        while (b >= 0 && b < static_cast<int>(idom_.size())) {
            if (b == a) return true;
            if (idom_[b] == b || idom_[b] == -1) break;
            b = idom_[b];
        }
        return false;
    }

    // Picks the canonical exit block for a (possibly multi-exit) loop: the
    // target `break` reaches and emission continues at once the loop
    // closes. Preference order, all deterministic:
    //   1. a header successor — lets emitLoop take the while(c)/for/
    //      do-while/split-while forms instead of `while (1)`;
    //   2. the header's immediate postdominator when it is itself an exit
    //      (the point every exit path funnels through);
    //   3. an exit reachable from every other exit (a reconvergence join
    //      that is itself an exit target);
    //   4. the smallest block id.
    // The choice only decides break-vs-goto for each exit edge — every
    // candidate is correct, so reachability may be approximate.
    int chooseLoopExit(int h, const std::set<int>& exits) const {
        int best = -1;
        for (int s : rsucc_[h]) {
            if (exits.count(s) && (best < 0 || s < best)) best = s;
        }
        if (best >= 0) return best;
        const int ip = ipdom_[h];
        if (ip >= 0 && ip < static_cast<int>(ipdom_.size()) && exits.count(ip))
            return ip;
        const int n = static_cast<int>(fn_.blocks.size());
        const auto reaches = [&](int from, int to) {
            if (from == to) return true;
            std::vector<int> wl{from};
            std::unordered_set<int> seen{from};
            while (!wl.empty()) {
                const int x = wl.back();
                wl.pop_back();
                for (int s : rsucc_[x]) {
                    if (s == to) return true;
                    if (s < 0 || s >= n || !seen.insert(s).second) continue;
                    wl.push_back(s);
                }
            }
            return false;
        };
        for (int e : exits) {
            bool all = true;
            for (int o : exits) {
                if (o != e && !reaches(o, e)) {
                    all = false;
                    break;
                }
            }
            if (all) return e;
        }
        return *exits.begin();
    }

    // ------------------------------------------------------------------
    // Irreducible-edge marking — a port of Ghidra's
    // BlockGraph::findSpanningTree + findIrreducible (block.cc), which is
    // Tarjan's reducibility test.
    //
    // A DFS spanning tree labels every edge tree or back (forward/cross
    // edges are irrelevant to the test). Processing vertices in reverse
    // preorder, each back edge u->h defines a "reachunder" region: the
    // loop tail's ancestors that reach u without passing h. Walking that
    // region backwards, any incoming edge whose source lies outside h's
    // DFS subtree is an irreducible ENTRY edge — a second way into the
    // cycle — and is marked. Marking a tree edge forces a spanning-tree
    // rebuild; the fixpoint leaves a set of edges whose removal makes
    // the remaining graph reducible. Emission then structures that
    // remainder normally and prints each marked edge as a `goto`;
    // correctness never depends on the choice — a bad edge is only ever
    // a heuristic for WHERE to put gotos.
    // ------------------------------------------------------------------
    static uint64_t edgeKey(int u, int v) {
        return (static_cast<uint64_t>(static_cast<uint32_t>(u)) << 32) |
               static_cast<uint32_t>(v);
    }

    bool edgeIsBad(int u, int v) const {
        return badEdges_.find(edgeKey(u, v)) != badEdges_.end();
    }

    // Filtered adjacency for bad-edge analysis: rsucc_/rpreds_ minus `bad`,
    // plus synthetic root `root` = block count whose successors are the
    // entry plus every bad-edge target that is NOT reachable from the
    // entry in the filtered graph. Control re-enters the remainder
    // through gotos, so a target with no filtered path from the entry is
    // a genuine extra entry and gets dominance analysis; a target still
    // reachable through filtered edges must NOT get a root edge — that
    // would give it a path bypassing its natural loop header and destroy
    // the dominance the loop detection needs.
    void buildFilteredAdj(const std::unordered_set<uint64_t>& bad,
                          std::vector<std::vector<int>>& succ,
                          std::vector<std::vector<int>>& pred,
                          int& root) const {
        const int n = static_cast<int>(fn_.blocks.size());
        root = n;
        succ.assign(n + 1, {});
        pred.assign(n + 1, {});
        for (int u = 0; u < n; ++u) {
            for (int v : rsucc_[u]) {
                if (v < 0 || v >= n || bad.count(edgeKey(u, v))) continue;
                succ[u].push_back(v);
                pred[v].push_back(u);
            }
        }
        // Reachability from the entry in the filtered graph (root's succ
        // list is still empty, so this is the real-node subgraph only).
        std::vector<char> seen(n, 0);
        std::vector<int> bfs{fn_.entry};
        if (fn_.entry >= 0 && fn_.entry < n) seen[fn_.entry] = 1;
        for (size_t q = 0; q < bfs.size(); ++q) {
            for (int v : succ[bfs[q]]) {
                if (v >= 0 && v < n && !seen[v]) {
                    seen[v] = 1;
                    bfs.push_back(v);
                }
            }
        }
        std::vector<int> entries{fn_.entry};
        for (uint64_t k : bad) {
            const int t = static_cast<int>(k & 0xffffffffull);
            if (t >= 0 && t < n && !seen[t]) entries.push_back(t);
        }
        std::sort(entries.begin(), entries.end());
        entries.erase(std::unique(entries.begin(), entries.end()),
                      entries.end());
        for (int e : entries) {
            succ[root].push_back(e);
            pred[e].push_back(root);
        }
    }

    // findIrreducible (below) — see the comment block above
    // selectBadEdges for the algorithm. The analysis adjacency is the
    // full rsucc_/rpreds_ graph minus already-marked irreducible edges.
    void selectBadEdges() {
        badEdges_.clear();
        const int n = static_cast<int>(fn_.blocks.size());
        if (n < 4) {  // smallest irreducible cycle needs >= 4 blocks
            int root;
            buildFilteredAdj(badEdges_, gsucc_, gpreds_, root);
            return;
        }

        // Edge flag bits, parallel to the per-node analysis succ lists.
        constexpr uint8_t EF_TREE = 1, EF_BACK = 2, EF_IRRED = 4;
        std::unordered_set<uint64_t> irred;
        std::vector<int> pre(n), numdesc(n), copymap(n);
        std::vector<char> done(n), mark(n);
        std::vector<int> preorder;
        preorder.reserve(n);
        int rebuilds = 0;
        bool needRebuild = true;

        // Iterative find with path compression over copymap.
        auto find = [&](int a) {
            int r = a;
            while (copymap[r] != r) r = copymap[r];
            while (copymap[a] != a) {
                const int p = copymap[a];
                copymap[a] = r;
                a = p;
            }
            return r;
        };

        while (needRebuild && rebuilds < 512) {
            ++rebuilds;
            needRebuild = false;

            // --- findSpanningTree: DFS over the graph minus irreducible
            // edges. Roots are blocks with no in-edges (entry visited
            // last so it lands first in reverse postorder); unreachable
            // leftovers are appended as extra roots. Only tree/back
            // flags matter to findIrreducible. ---
            std::vector<std::vector<int>> as(n), ap(n);
            std::vector<std::unordered_map<int, uint8_t>> efl(n);
            for (int u = 0; u < n; ++u) {
                std::unordered_set<int> seen;
                for (int v : rsucc_[u]) {
                    if (v < 0 || v >= n || !seen.insert(v).second) continue;
                    if (irred.count(edgeKey(u, v))) continue;
                    as[u].push_back(v);
                    ap[v].push_back(u);
                }
            }
            std::fill(pre.begin(), pre.end(), -1);
            std::fill(done.begin(), done.end(), static_cast<char>(0));
            std::fill(mark.begin(), mark.end(), static_cast<char>(0));
            for (int i = 0; i < n; ++i) {
                copymap[i] = i;
                numdesc[i] = 1;
            }
            for (auto& m : efl) m.clear();
            preorder.clear();

            std::vector<int> roots;
            for (int i = 0; i < n; ++i)
                if (ap[i].empty() && i != fn_.entry) roots.push_back(i);
            if (ap[fn_.entry].empty()) roots.push_back(fn_.entry);

            // Iterative DFS: stack of (node, next child slot).
            std::vector<std::pair<int, size_t>> st;
            auto dfs = [&](int s) {
                pre[s] = static_cast<int>(preorder.size());
                preorder.push_back(s);
                st.emplace_back(s, 0);
                while (!st.empty()) {
                    const int u = st.back().first;
                    size_t& ci = st.back().second;
                    if (ci >= as[u].size()) {
                        done[u] = 1;
                        st.pop_back();
                        if (!st.empty())
                            numdesc[st.back().first] += numdesc[u];
                        continue;
                    }
                    const int v = as[u][ci++];
                    uint8_t& fl = efl[u][v];
                    if (pre[v] == -1) {
                        fl |= EF_TREE;
                        pre[v] = static_cast<int>(preorder.size());
                        preorder.push_back(v);
                        st.emplace_back(v, 0);
                    } else if (!done[v]) {
                        fl |= EF_BACK;  // v is an ancestor on the stack
                    }
                    // forward/cross edges need no flag for the test
                }
            };
            for (int r : roots) {
                if (pre[r] == -1) dfs(r);
            }
            for (int i = 0; i < n; ++i) {
                if (pre[i] == -1) dfs(i);  // extra root: dead region
            }

            // --- findIrreducible: reverse-preorder reachunder walk. ---
            std::vector<int> reachunder;
            reachunder.reserve(n);
            for (int xi = static_cast<int>(preorder.size()) - 1; xi >= 0;
                 --xi) {
                const int x = preorder[xi];
                reachunder.clear();
                // Back edges INTO x: in-edges y->x flagged EF_BACK.
                for (int y : ap[x]) {
                    auto it = efl[y].find(x);
                    if (it == efl[y].end() || !(it->second & EF_BACK))
                        continue;
                    if (y == x) continue;
                    const int yr = find(y);
                    if (!mark[yr]) {
                        mark[yr] = 1;
                        reachunder.push_back(yr);
                    }
                }
                for (size_t q = 0; q < reachunder.size(); ++q) {
                    const int t = reachunder[q];
                    for (int y : ap[t]) {
                        auto it = efl[y].find(t);
                        if (it == efl[y].end() ||
                            (it->second & EF_IRRED))
                            continue;
                        const int yp = find(y);
                        // y' outside x's DFS subtree => irreducible entry.
                        if (pre[x] > pre[yp] ||
                            pre[x] + numdesc[x] <= pre[yp]) {
                            it->second |= EF_IRRED;
                            irred.insert(edgeKey(y, t));
                            if (it->second & EF_TREE) needRebuild = true;
                        } else if (!mark[yp] && yp != x) {
                            mark[yp] = 1;
                            reachunder.push_back(yp);
                        }
                    }
                }
                // Collapse reachunder into x (union-find rep = x).
                for (int s : reachunder) {
                    mark[s] = 0;
                    copymap[s] = x;
                }
            }
        }

        for (uint64_t k : irred) badEdges_.insert(k);
        int root;
        buildFilteredAdj(badEdges_, gsucc_, gpreds_, root);
    }

    void findLoops() {
        const int n = static_cast<int>(fn_.blocks.size());
        const int root = n;  // gsucc_/gpreds_ carry a synthetic super-source
        for (int u = 0; u < n; ++u) {
            for (int h : gsucc_[u]) {
                if (h == root || h < 0 || h >= n) continue;
                if (!dominates(h, u)) continue;  // backedge h <- u
                std::set<int> body;
                body.insert(h);
                std::vector<int> stack{u};
                while (!stack.empty()) {
                    const int x = stack.back();
                    stack.pop_back();
                    if (body.count(x)) continue;
                    body.insert(x);
                    for (int p : gpreds_[x]) {
                        if (p != root) stack.push_back(p);
                    }
                }
                auto& L = loops_[h];
                L.body.insert(body.begin(), body.end());
            }
        }
        for (auto& [h, L] : loops_) {
            std::set<int> exits;
            for (int x : L.body) {
                for (int s : rsucc_[x]) {
                    if (!L.body.count(s)) exits.insert(s);
                }
            }
            // Returns/external calls inside the body are fine; only real
            // block exits constrain structuring. Every exit edge is
            // expressible: the canonical exit emits `break` and each
            // additional exit emits `goto L_<addr>` (advance/actionText
            // treat any non-body successor that way), so multi-exit loops
            // structure exactly like single-exit ones — the loop wrapper
            // (while/for/do-while/while(1)) is purely syntactic and the
            // back-edge `continue` keeps machine semantics. This replaces
            // the old bail-to-flat-gotos behaviour for exits.size() > 1.
            L.exits = exits;
            if (exits.empty()) {
                L.exit = -1;
            } else {
                L.exit = chooseLoopExit(h, exits);
            }
            L.structurable = true;

            // For-loop induction recovery: a pre-header block whose only
            // successor is the loop header (the init) plus a latch block that
            // jumps back to the header (the step) identify a `for` shape.
            // Candidates come from the FILTERED preds (bad-edge sources
            // into the header are goto entries, not pre-headers) but the
            // single-successor check stays on the machine graph: folding
            // p's statements into the for-init is only faithful when p has
            // no other real successor.
            L.preHeader = -1;
            L.latch = -1;
            for (int p : gpreds_[h]) {
                if (p == root || p < 0 || p >= n || L.body.count(p)) continue;
                if (rsucc_[p].size() != 1 || rsucc_[p][0] != h) continue;
                L.preHeader = p;
                break;
            }
            // Latch: body block with a (non-bad) back-edge to the header —
            // a bad edge to h emits `goto`, never the for-step `continue`.
            for (int x : L.body) {
                for (int s : gsucc_[x]) {
                    if (s == h) {
                        L.latch = x;
                        break;
                    }
                }
                if (L.latch != -1) break;
            }
        }
    }

    // Emits one output line. `insnAddr` is the machine address the line's
    // content was emitted from (Stmt/Terminator::insnAddr); nonzero values
    // record a SourceSpan mark (with DWARF file:line resolved through
    // lineMarks_ when available) for EmitDocument::sources.
    void line(const std::string& s, Addr insnAddr = 0) {
        if (s.empty() || specLineBad_) return;  // suppressed statements (e.g. spill self-assigns)
        if (specLineProbe_) {
            ++specLineCount_;
            // Mirror probeRet's post-hoc check: the (single) emitted line
            // must be `return <expr>;` — first non-space char starts the
            // keyword and the line ends with ';'.
            const size_t first = s.find_first_not_of(' ');
            if (specLineCount_ > 1 || first == std::string::npos ||
                s.size() < first + 8 ||
                s.compare(first, 7, "return ") != 0 || s.back() != ';') {
                specLineBad_ = true;
                return;
            }
        }
        out_.append(static_cast<size_t>(depth_) * 2, ' ');
        const size_t off = out_.size();
        out_ += s;
        out_ += '\n';
        if (insnAddr != 0) noteSource(off, insnAddr);
    }

    // Records a SourceSpan mark at byte `off` of out_ for machine address
    // `insnAddr`, resolving the DWARF file:line through lineMarks_. Marks
    // are appended in offset order (out_ only grows between erases, which
    // dropMarksFrom keeps consistent).
    void noteSource(size_t off, Addr insnAddr) {
        SourceSpan sp;
        sp.offset = off;
        sp.insnAddr = insnAddr;
        if (lineMarks_) {
            if (const LineMark* lm = findLineMark(lineMarks_, insnAddr)) {
                sp.file = lm->file;
                sp.srcLine = lm->line;
            }
        }
        stmtMarks_.push_back(std::move(sp));
    }

    // Drops marks inside text erased from the tail of out_ (the implied
    // `continue;` removals). `pos` is the byte offset where the erased
    // region began — marks are offset-ordered so only the tail can match.
    void dropMarksFrom(size_t pos) {
        while (!stmtMarks_.empty() && stmtMarks_.back().offset >= pos)
            stmtMarks_.pop_back();
    }

    // ` /* inlined: name @ file:line */` suffix for a label at `addr`, or ""
    // when no inlined-instance span starts there.
    std::string inlineLabelSuffix(Addr addr) const {
        const std::string note = inlineNoteText(inlineMarks_, addr);
        return note.empty() ? std::string() : " /* " + note + " */";
    }
    // Same note as a standalone comment line for unlabeled blocks.
    std::string inlineNoteLine(Addr addr) const {
        const std::string note = inlineNoteText(inlineMarks_, addr);
        return note.empty() ? std::string() : "/* " + note + " */";
    }

    // Emits a block's statements, skipping statements covered by a recovered
    // constant-initializer region and emitting the region's payload (a
    // memcpy line for store runs) where the run started. Every site that
    // prints a block's stmt list must go through here so covered statements
    // cannot leak into the output twice (once as payload, once as stmts).
    void emitStmts(int blockId) {
        ScopedTimer timer(emitStmtsMs_);
        const BasicBlock& block = fn_.blocks[blockId];
        for (size_t i = 0; i < block.stmts.size(); ++i) {
            if (specLineBad_) return;
            if (cip_) {
                // Payload lines implement the covered store run anchored
                // at this statement — attribute them to its insnAddr.
                if (const auto* pl = cip_->payload(blockId, i))
                    for (const std::string& t : *pl)
                        line(t, block.stmts[i].insnAddr);
                if (cip_->skips(blockId, i)) continue;
            }
            const Stmt& st = block.stmts[i];
            const auto stmtStart = std::chrono::steady_clock::now();
            std::string stText = stmtText(st, elf_, types_, calleeTypes_,
                                          structs_, scalarObjs_, names_,
                                          slots_, arch_);
            if (progress_ && emitDetailProgressEnabled()) {
                const double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - stmtStart).count();
                if (ms >= 20.0) {
                    progress_("emit detail " + fn_.name + " slow-stmt b" +
                              std::to_string(blockId) + ":" + std::to_string(i) +
                              " kind=" + std::to_string(static_cast<int>(st.kind)) +
                              " ms=" + std::to_string(ms) +
                              " len=" + std::to_string(stText.size()));
                }
            }
            if (st.kind == StmtKind::Call)
                stText += ehCallSiteSuffix(ehFde_, st.insnAddr);
            line(stText, st.insnAddr);
        }
    }

    void gotoLabel(int b, Addr insnAddr = 0) {
        line(gotoTargetText(b), insnAddr);
    }

    bool regionClean(const std::set<int>& body, const std::set<int>& stop) const {
        for (int x : body) {
            if (consumed_[x] || stop.count(x)) return false;
        }
        return true;
    }

    // Case-label text for a switch value: the enumerator name when the
    // block's switch qualified for enum recovery, else the bare integer.
    std::string caseValueText(int blockId, int64_t value) const {
        for (const SwitchEnum& e : switchEnums_) {
            if (e.blockId != blockId) continue;
            const auto it = e.labelOf.find(value);
            if (it != e.labelOf.end()) return it->second;
            break;
        }
        return std::to_string(value);
    }

    // Emits starting at cur (which the caller guarantees is fresh). Returns
    // the stop block reached, or -1 when every path ended explicitly.
    int emitSeq(int cur, const std::set<int>& stop) {
        ++emitSeqEntries_;
        // emitSeq/advance/emitCond recurse once per block along a chain,
        // at roughly 3 KiB of stack per level in Release. Past the cap the
        // block is left unconsumed behind a goto and emit()'s RPO sweep
        // emits it at top level, so a long chain cannot overflow a 1 MiB
        // worker-thread stack.
        if (seqDepth_ >= kMaxSeqDepth) {
            gotoLabel(cur);
            return -1;
        }
        struct SeqDepthGuard {
            int& d;
            explicit SeqDepthGuard(int& depth) : d(depth) { ++d; }
            ~SeqDepthGuard() { --d; }
        } seqDepthGuard(seqDepth_);
        // Charge transactional probes against the shared budget; once it
        // is spent the probes refuse to start, so speculation degenerates
        // to the ordinary (always-correct) structured paths.
        if (specDepth_ > 0) {
            --specBudget_;
            ++specSeqEntries_;
        }
        // Skip pre-headers of unconsumed structurable loops that have a clean
        // for-loop shape: emitLoop will consume the init and emit a `for`.
        for (auto& [h, L] : loops_) {
            if (L.preHeader == cur && !consumed_[h] && L.structurable &&
                !stop.count(h) && regionClean(L.body, stop)) {
                if (forEmittable(h, L)) {
                    consumed_[cur] = true;
                    if (fn_.blocks[cur].succ.size() == 1) {
                        return advance(fn_.blocks[cur].succ[0], stop,
                                       fn_.blocks[cur].term.insnAddr);
                    }
                    return -1;
                }
            }
        }
        auto lit = loops_.find(cur);
        if (lit != loops_.end() && lit->second.structurable && !stop.count(cur) &&
            regionClean(lit->second.body, stop)) {
            return emitLoop(cur, lit->second, stop);
        }
        consumed_[cur] = true;
        blockPos_[cur] = out_.size();
        const BasicBlock& block = fn_.blocks[cur];
        const Terminator& term = block.term;
        // Inline-instance marker: a comment line where an inlined callee's
        // span begins. Skipped for return/tail-call blocks — the
        // if-conversion probe (probeRet) requires the probed emission to
        // be exactly one `return` line, and an extra comment would defeat
        // it (the label/header annotations still cover those sites).
        if (term.kind != TermKind::Return && term.kind != TermKind::TailCall) {
            const std::string note = inlineNoteLine(block.start);
            if (!note.empty()) line(note);
        }
        emitStmts(cur);
        switch (term.kind) {
            case TermKind::Return:
                if (!returnsViaCall(block, elf_, calleeTypes_))
                    line(returnStmt(term, returnsValue_, types_, &elf_, structs_, scalarObjs_, names_, slots_, fpReturn_, arch_, expectedRetType_),
                         term.insnAddr);
                return -1;
            case TermKind::TailCall:
                line(retCallText(elf_, calleeTypes_, term.target, term.argCount,
                                 term.fpArgCount, types_,
                                 term.tailArgs.empty() ? nullptr : &term.tailArgs,
                                 structs_, scalarObjs_, names_, slots_, fpReturn_, arch_, expectedRetType_),
                     term.insnAddr);
                return -1;
            case TermKind::IndirectJump: {
                ExprPrinter printer(types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_);
                if (term.isSwitch) {
                    line("switch (" + printer.print(term.switchIndex, 0) + ") {",
                         term.insnAddr);
                    depth_++;
                    // Inline-case switch structuring (M7): emit each case body
                    // inline when it is a single block that nothing else needs
                    // a label for; otherwise emit a `case N: goto L_x;` arm.
                    // Per-body classification keeps common shapes working —
                    // e.g. a default block shared with a bounds-check guard
                    // stays a goto arm while the other cases inline.
                    struct SwitchBody {
                        int64_t value;
                        Addr addr;
                        int id;
                        bool isDefault;
                    };
                    std::vector<SwitchBody> bodies;
                    for (const auto& c : term.switchCases) {
                        auto it = blockAt_.find(c.second);
                        bodies.push_back({c.first, c.second,
                                          it != blockAt_.end() ? it->second : -1, false});
                    }
                    {
                        auto defIt = blockAt_.find(term.switchDefault);
                        bodies.push_back({0, term.switchDefault,
                                          defIt != blockAt_.end() ? defIt->second : -1, true});
                    }

                    const int nb = static_cast<int>(bodies.size());
                    // Case values may share one target block. Only the
                    // FIRST occurrence of a duplicated id may inline: the
                    // later `case N: goto L_<addr>` arms jump to the label
                    // retrofitted at the representative's blockPos_ (both
                    // inline paths record it), so the shared body is still
                    // emitted exactly once. Emitting it under every label —
                    // or inlining a non-first occurrence — would consume
                    // the block repeatedly and corrupt blockPos_.
                    std::unordered_map<int, int> bodyIdCount;
                    for (const auto& b : bodies)
                        if (b.id >= 0) ++bodyIdCount[b.id];
                    std::unordered_set<int> dupBodyIds;
                    for (const auto& [id, cnt] : bodyIdCount)
                        if (cnt > 1) dupBodyIds.insert(id);
                    // dupLater[i]: bodies[i] is a NON-first occurrence of a
                    // duplicated id — it stays a pure `goto` arm even when
                    // the representative inlines.
                    std::vector<char> dupLater(nb, 0);
                    {
                        std::unordered_set<int> seenDup;
                        for (int i = 0; i < nb; ++i) {
                            const int id = bodies[i].id;
                            if (id >= 0 && dupBodyIds.count(id) &&
                                !seenDup.insert(id).second)
                                dupLater[i] = 1;
                        }
                    }
                    // Bodies that stay pure `goto` arms: unresolved or
                    // self-referential targets, already-emitted blocks,
                    // outer-stop members, and non-first occurrences of
                    // duplicated ids (the representative inlines; the
                    // `goto L_<addr>` arms land on its recorded position).
                    // Every other body inlines through emitSeq with a
                    // per-body stop set: Jump/Fall/Return bodies keep
                    // their old shapes (break / fallthrough / return),
                    // CondJump and nested-switch bodies now structure
                    // inline as well, and exits that are not
                    // join-compatible become `goto L_<exit>` stops — the
                    // target is still emitted exactly once, which covers
                    // shared tails with outside predecessors and jumps
                    // into non-adjacent case bodies.
                    std::vector<char> arm(nb, 0);
                    for (int i = 0; i < nb; ++i) {
                        const int id = bodies[i].id;
                        if (id < 0 || id == cur || consumed_[id] || stop.count(id) ||
                            dupLater[i]) {
                            arm[i] = 1;
                        }
                    }

                    int joinBlock = -1;
                    std::vector<std::set<int>> bstop(nb);
                    // Private region each inlinable body expanded to —
                    // kept for the tiny shared-body duplication probe,
                    // which re-emits exactly this set under a later
                    // `goto` arm's own label.
                    std::vector<std::set<int>> regionOf(nb);
                    const auto nextBody = [&](int i) -> int {
                        return i + 1 < nb ? bodies[i + 1].id : -1;
                    };
                    {
                        const int nB = static_cast<int>(fn_.blocks.size());
                        std::set<int> bodyIdSet;
                        for (const auto& b : bodies) {
                            if (b.id >= 0) bodyIdSet.insert(b.id);
                        }
                        // Private-region expansion + exit computation for
                        // every inlinable body: a successor joins the
                        // region only when ALL its preds are already
                        // inside, which rejects shared tails, other case
                        // entries, the join itself, and the dispatch
                        // block — those become exits instead. Exits are
                        // not vetoes: each lands in the body's emitSeq
                        // stop set and prints as `break` (the join),
                        // verified fallthrough (the next case entry), or
                        // `goto L_<exit>` — the shared tail is still
                        // emitted exactly once by the outer walk.
                        std::vector<std::set<int>> exitsOf(nb);
                        for (int i = 0; i < nb; ++i) {
                            if (arm[i] || bodies[i].id < 0) continue;
                            std::set<int> region{bodies[i].id};
                            std::set<int>& exits = exitsOf[i];
                            std::vector<int> wl{bodies[i].id};
                            while (!wl.empty()) {
                                const int x = wl.back();
                                wl.pop_back();
                                for (int s : rsucc_[x]) {
                                    if (s < 0 || s >= nB || region.count(s)) continue;
                                    if (bodyIdSet.count(s) || consumed_[s] || s == cur) {
                                        exits.insert(s);
                                        continue;
                                    }
                                    bool priv = true;
                                    for (int p : rpreds_[s]) {
                                        if (!region.count(p)) {
                                            priv = false;
                                            break;
                                        }
                                    }
                                    if (priv) {
                                        region.insert(s);
                                        wl.push_back(s);
                                    } else {
                                        exits.insert(s);
                                    }
                                }
                            }
                            regionOf[i] = region;
                        }
                        // Join-forwarding: an exit block that reaches the join
                        // through only single-continuation edges (straight-line
                        // code, or blocks whose every edge lands on the same
                        // successor — shared `goto join` tails) is
                        // join-compatible: emitSeq inlines it inside the arm
                        // and the chain stops at the join like any other
                        // path. Bodies whose exits resolve to DIFFERENT joins
                        // still stay goto arms — emitSeq can only express one
                        // continuation per body.
                        //
                        // fwdToJoin(e, J): true when e == J's forward cone —
                        // walking unique-successor edges from e reaches J
                        // without branching, cycling, or crossing a case entry,
                        // the dispatch block, or an already-emitted block
                        // (those emit gotos/labels instead of inlining).
                        const auto singleSucc = [&](int x, int& next) -> bool {
                            next = -1;
                            for (int s : rsucc_[x]) {
                                if (s < 0 || s >= nB) return false;
                                if (next == -1) next = s;
                                else if (next != s) return false;
                            }
                            return next != -1;
                        };
                        const auto fwdToJoin = [&](int e, int J) -> bool {
                            int x = e;
                            std::unordered_set<int> seen;
                            for (int steps = 0; steps < nB + 8; ++steps) {
                                if (x == J) return true;
                                if (x < 0 || x >= nB || seen.count(x) ||
                                    bodyIdSet.count(x) || x == cur ||
                                    consumed_[x]) {
                                    return false;
                                }
                                seen.insert(x);
                                int next = -1;
                                if (!singleSucc(x, next)) return false;
                                x = next;
                            }
                            return false;
                        };
                        // Ultimate single-continuation sink of e: the first
                        // block where the forward chain diverges (multi-edge
                        // or no successors). Only used to PROPOSE join
                        // candidates — viability is rechecked per exit by
                        // fwdToJoin, so a bogus sink just loses the vote.
                        const auto sinkOf = [&](int e) -> int {
                            int x = e;
                            std::unordered_set<int> seen;
                            for (int steps = 0; steps < nB + 8; ++steps) {
                                if (x < 0 || x >= nB || seen.count(x)) return -1;
                                seen.insert(x);
                                int next = -1;
                                if (!singleSucc(x, next)) return x;
                                x = next;
                            }
                            return -1;
                        };
                        // Blocks belonging to ANY recovered loop (header,
                        // pre-header, latch, exit, body): emitSeq structures
                        // them as for/while/do-while whose break/continue
                        // bind the LOOP — inside a switch arm those keywords
                        // would bind the SWITCH instead, so a cone touching
                        // loop machinery must stay a goto arm. The machinery
                        // blocks are tracked separately from body blocks:
                        // inside a loop context the innermost loop's own
                        // body blocks are the cone's natural material (the
                        // case-arm-internal diamonds), and swArmDepth_'s
                        // exit-edge lowering plus C's continue-through-switch
                        // semantics make their emission exact — what must
                        // keep vetoing is loop machinery of ANY loop (a
                        // header/latch inline would break the loop's own
                        // structuring) and body blocks of loops NESTED inside
                        // the innermost (they belong to the nested loop's
                        // structuring, not to this cone).
                        std::unordered_set<int> loopBlocks;
                        std::unordered_set<int> loopMachinery;
                        // Loop headers and pre-headers are NOT valid goto
                        // exits: a `goto L_<header>` lands before the
                        // `for (`/`while (` line and re-runs the init (or
                        // re-tests a while — only accidentally correct),
                        // and a pre-header edge re-runs the init stmts.
                        // Bodies exiting to them stay goto arms.
                        std::unordered_set<int> loopEntry;
                        for (const auto& [h, L] : loops_) {
                            loopBlocks.insert(h);
                            loopBlocks.insert(L.preHeader);
                            loopBlocks.insert(L.latch);
                            loopBlocks.insert(L.exit);
                            for (int b : L.body) loopBlocks.insert(b);
                            if (h >= 0) loopMachinery.insert(h);
                            if (L.preHeader >= 0) loopMachinery.insert(L.preHeader);
                            if (L.latch >= 0) loopMachinery.insert(L.latch);
                            if (L.exit >= 0) loopMachinery.insert(L.exit);
                            if (h >= 0) loopEntry.insert(h);
                            if (L.preHeader >= 0) loopEntry.insert(L.preHeader);
                        }
                        // Cone admissibility of a loop-affiliated block when
                        // a loop context is active: the block must belong to
                        // the innermost loop's body, must not be machinery of
                        // any loop, and must not belong to the body of any
                        // loop nested inside the innermost one (its header
                        // lies inside the innermost body — natural nesting is
                        // a tree, so this exactly captures strict nesting;
                        // outer-loop bodies contain the innermost body but
                        // their headers do not lie inside it).
                        const auto coneLoopOk = [&](int x) -> bool {
                            if (!loopBlocks.count(x)) return true;
                            if (ctx_.empty()) return false;
                            if (loopMachinery.count(x)) return false;
                            const LoopCtx& inner = ctx_.back();
                            if (inner.body == nullptr ||
                                !inner.body->count(x)) return false;
                            for (const auto& [h2, L2] : loops_) {
                                if (h2 == inner.header) continue;
                                if (!inner.body->count(h2)) continue;
                                if (L2.body.count(x)) return false;
                            }
                            return true;
                        };
                        // Bounded branching-cone proof (the deferred
                        // multi-exit case): true when EVERY path from exit
                        // block e reaches J, through a small region emitSeq
                        // can structure inline — conditional diamonds and
                        // nested if/else, NOT loops or nested switches. A
                        // cone block vetoes when it is a case entry (would
                        // be consumed twice), the dispatch block, already
                        // emitted, an outer stop (the arm's stop set
                        // replaces, not unions, the outer one — emitSeq
                        // would inline post-region code inside the arm),
                        // loop machinery (break/continue would bind the
                        // switch), an IndirectJump (goto * can't be proven),
                        // or has NO successors — a return/tail-call/function
                        // exit does NOT reach J, same rule fwdToJoin applies
                        // (its single-continuation walk dies at a
                        // terminator), so shared return-tails keep the
                        // bodies as goto arms rather than vacuously
                        // "reaching" every candidate join. A back-edge cycle
                        // that never reaches J also vetoes (gray revisit),
                        // as do cones larger than kMaxConeBlocks. Inside a
                        // loop context the proof is admitted for the
                        // innermost loop's own non-machinery body blocks
                        // (coneLoopOk): advance()/actionText() lower
                        // loop-exit edges inside switch arms to plain gotos
                        // via swArmDepth_, and `continue` passes through
                        // switches to bind the enclosing loop in C — the two
                        // exactness properties the historical blanket veto
                        // predates (it was written before swArmDepth_
                        // existed). The cap is a compile-time
                        // bound only — every correctness condition is a
                        // separate explicit veto above, so a larger budget
                        // cannot mis-structure; it merely spends more time
                        // on big regions (each query is memoized linear in
                        // the cone, and real compiler-generated case cones
                        // from -O0/-O1 if-chains sit in the 24..96 range).
                        constexpr int kMaxConeBlocks = 96;
                        const auto coneToJoin = [&](int e, int J) -> bool {
                            if (e == J || fwdToJoin(e, J)) return true;
                            int budget = kMaxConeBlocks;
                            std::unordered_map<int, char> memo;
                            std::unordered_set<int> onstack;
                            const std::function<bool(int)> reachJ =
                                [&](int x) -> bool {
                                    if (x == J) return true;
                                    if (x < 0 || x >= nB ||
                                        bodyIdSet.count(x) || x == cur ||
                                        consumed_[x] || stop.count(x) ||
                                        !coneLoopOk(x)) {
                                        return false;
                                    }
                                    const auto mi = memo.find(x);
                                    if (mi != memo.end()) return mi->second == 1;
                                    if (!onstack.insert(x).second ||
                                        --budget < 0) {
                                        return false;
                                    }
                                    const BasicBlock& bb = fn_.blocks[x];
                                    bool ok = bb.term.kind !=
                                                  TermKind::IndirectJump &&
                                              !rsucc_[x].empty();
                                    if (ok) {
                                        for (int s : rsucc_[x]) {
                                            if (!reachJ(s)) {
                                                ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    onstack.erase(x);
                                    memo[x] = ok ? 1 : 2;
                                    return ok;
                                };
                            return reachJ(e);
                        };
                        // Exits that cannot be goto targets keep the body
                        // a goto arm: loop headers/pre-headers (a goto
                        // there re-runs the init clause or mis-binds
                        // break/continue) and consumed blocks with no
                        // recorded emission position (the label retrofit
                        // would dangle). Unconditional Jumps whose target
                        // is not a known block would throw inside emitSeq.
                        // Loop-entry exits are not automatically fatal
                        // inside a loop context: advance() emits
                        // `continue` for an edge to the innermost loop's
                        // header/latch — which correctly binds the loop
                        // even inside a switch arm, since C's continue
                        // passes through switches — and a plain goto to
                        // the continuation label for an outer loop's
                        // header/latch. Both are exact, and neither needs
                        // a block label on the target (so the
                        // consumed-without-position veto does not apply
                        // either). Loop EXIT edges keep the veto class:
                        // advance() would emit `break`, which inside a
                        // switch binds the switch, not the loop — as do
                        // pre-header edges (a goto there re-runs init).
                        const auto loopExact = [&](int e) -> bool {
                            if (ctx_.empty()) return false;
                            const LoopCtx& L = ctx_.back();
                            if (e == L.header ||
                                (L.latch != -1 && e == L.latch)) {
                                return true;
                            }
                            return outerLoopTarget(e);
                        };
                        for (int i = 0; i < nb; ++i) {
                            if (arm[i] || bodies[i].id < 0) continue;
                            bool bad = false;
                            for (int e : exitsOf[i]) {
                                if ((loopEntry.count(e) != 0 ||
                                     (consumed_[e] && !blockPos_.count(e))) &&
                                    !loopExact(e)) {
                                    bad = true;
                                    break;
                                }
                            }
                            if (!bad) {
                                const Terminator& bt =
                                    fn_.blocks[bodies[i].id].term;
                                if (bt.kind == TermKind::Jump &&
                                    blockAt_.find(bt.target) ==
                                        blockAt_.end()) {
                                    bad = true;
                                }
                            }
                            if (bad) arm[i] = 1;
                        }

                        // An exit is "joinable" when it is not already
                        // handled by a goto/fallthrough stop: case entries,
                        // the dispatch block, consumed blocks, and outer
                        // stops are excluded — coneToJoin would veto them
                        // anyway, and skipping them here keeps a single
                        // inter-case edge from poisoning the global join.
                        const auto joinable = [&](int e) -> bool {
                            return e >= 0 && e < nB &&
                                   !bodyIdSet.count(e) && e != cur &&
                                   !consumed_[e] && !stop.count(e);
                        };

                        // Join candidates for one body's exit set: raw
                        // exits first (stopping earlier inlines less),
                        // then each exit's ultimate single-continuation
                        // sink, then immediate-postdominator candidates
                        // (only proposals — coneToJoin still decides).
                        const auto ipdomCand = [&](int x,
                                                   std::set<int>& ipdoms) {
                            if (x < 0 ||
                                x >= static_cast<int>(ipdom_.size()))
                                return;
                            const int d = ipdom_[x];
                            if (d >= 0 && d < nB && !bodyIdSet.count(d) &&
                                d != cur)
                                ipdoms.insert(d);
                        };
                        // Join candidacy is wider than joinability: blocks
                        // in the enclosing stop set may still serve as the
                        // join even though bodies must not consume them.
                        // Soundness is the break-cascade — when the join
                        // is stopped, advance() returns it UNCONSUMED as
                        // this emission's continuation, so every enclosing
                        // level re-bridges it independently (break, goto,
                        // or exact fallthrough): an arm's `break` exits
                        // one switch level and control lands wherever the
                        // enclosing emission continues, which is exactly
                        // the bridging for the same target. Without this,
                        // nested switches whose arms exit to an outer
                        // continuation can never establish a join at all.
                        const auto candidable = [&](int e) -> bool {
                            if (joinable(e)) return true;
                            return e >= 0 && e < nB &&
                                   !bodyIdSet.count(e) && e != cur &&
                                   !consumed_[e] && stop.count(e);
                        };
                        const auto candidatesFor =
                            [&](int i, std::set<int>& raw,
                                std::set<int>& sinks,
                                std::set<int>& ipdoms) {
                                for (int e : exitsOf[i]) {
                                    if (!candidable(e)) continue;
                                    raw.insert(e);
                                    const int s = sinkOf(e);
                                    if (s != -1) sinks.insert(s);
                                }
                                ipdomCand(bodies[i].id, ipdoms);
                                for (int e : exitsOf[i])
                                    ipdomCand(e, ipdoms);
                            };

                        // Global join: a candidate that EVERY joinable exit
                        // of EVERY inlinable body reaches (itself or
                        // through the bounded cone proof). This is the
                        // block the switch's `break`s exit to.
                        int joinG = -1;
                        {
                            // The gate uses candidacy, not strict
                            // joinability: a nested switch whose every
                            // arm exits to the enclosing continuation
                            // (stop-set blocks) still establishes a join —
                            // the break-cascade carries control outward.
                            bool anyJoinable = false;
                            for (int i = 0; i < nb && !anyJoinable; ++i) {
                                if (arm[i] || bodies[i].id < 0) continue;
                                for (int e : exitsOf[i]) {
                                    if (candidable(e)) {
                                        anyJoinable = true;
                                        break;
                                    }
                                }
                            }
                            if (anyJoinable) {
                                std::set<int> gRaw, gSink, gIpdom;
                                for (int i = 0; i < nb; ++i) {
                                    if (arm[i] || bodies[i].id < 0)
                                        continue;
                                    candidatesFor(i, gRaw, gSink, gIpdom);
                                }
                                const auto viableAll = [&](int c) {
                                    for (int i = 0; i < nb; ++i) {
                                        if (arm[i] || bodies[i].id < 0)
                                            continue;
                                        for (int e : exitsOf[i]) {
                                            if (!joinable(e)) continue;
                                            if (e != c &&
                                                !coneToJoin(e, c))
                                                return false;
                                        }
                                    }
                                    return true;
                                };
                                for (int c : gRaw) {
                                    if (viableAll(c)) { joinG = c; break; }
                                }
                                if (joinG == -1) {
                                    for (int c : gSink) {
                                        if (viableAll(c)) {
                                            joinG = c;
                                            break;
                                        }
                                    }
                                }
                                if (joinG == -1) {
                                    for (int c : gIpdom) {
                                        if (viableAll(c)) {
                                            joinG = c;
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        // Per-body join: prefer the global join when this
                        // body's exits all reach it (the common case —
                        // cones inline and `break` exits the switch);
                        // otherwise search this body's own candidates so a
                        // body with a private merge still inlines its cone
                        // even when siblings disagree.
                        std::vector<int> joinOf(nb, -1);
                        for (int i = 0; i < nb; ++i) {
                            if (arm[i] || bodies[i].id < 0) continue;
                            bool hasJoinable = false;
                            for (int e : exitsOf[i]) {
                                if (candidable(e)) {
                                    hasJoinable = true;
                                    break;
                                }
                            }
                            if (!hasJoinable) continue;
                            if (joinG != -1) {
                                bool ok = true;
                                for (int e : exitsOf[i]) {
                                    if (joinable(e) && e != joinG &&
                                        !coneToJoin(e, joinG)) {
                                        ok = false;
                                        break;
                                    }
                                }
                                if (ok) {
                                    joinOf[i] = joinG;
                                    continue;
                                }
                            }
                            std::set<int> raw, sinks, ipdoms;
                            candidatesFor(i, raw, sinks, ipdoms);
                            const auto viable = [&](int c) {
                                for (int e : exitsOf[i]) {
                                    if (joinable(e) && e != c &&
                                        !coneToJoin(e, c))
                                        return false;
                                }
                                return true;
                            };
                            int j = -1;
                            for (int c : raw) {
                                if (viable(c)) { j = c; break; }
                            }
                            if (j == -1) {
                                for (int c : sinks) {
                                    if (viable(c)) { j = c; break; }
                                }
                            }
                            if (j == -1) {
                                for (int c : ipdoms) {
                                    if (viable(c)) { j = c; break; }
                                }
                            }
                            joinOf[i] = j;
                        }

                        // Stop sets. joinOf[i] is always a stop (emitSeq
                        // halts there and the arm prints break/goto);
                        // joinable exits that coneToJoin it inline their
                        // cone instead; every other exit — case entries,
                        // consumed blocks, outer stops — is a goto stop.
                        for (int i = 0; i < nb; ++i) {
                            if (arm[i] || bodies[i].id < 0) continue;
                            const int j = joinOf[i];
                            std::set<int> st;
                            if (j != -1) st.insert(j);
                            for (int e : exitsOf[i]) {
                                if (e == j) continue;
                                if (j != -1 && joinable(e) &&
                                    coneToJoin(e, j))
                                    continue;
                                st.insert(e);
                            }
                            bstop[i] = std::move(st);
                        }
                        joinBlock = joinG;
                        static const bool kTraceJoin = [] {
#ifdef _MSC_VER
                            char* buf = nullptr;
                            size_t len = 0;
                            const bool on =
                                (_dupenv_s(&buf, &len, "DC_JOIN_TRACE") == 0 &&
                                 buf != nullptr);
                            std::free(buf);
                            return on;
#else
                            return std::getenv("DC_JOIN_TRACE") != nullptr;
#endif
                        }();
                        if (kTraceJoin) {
                            std::fprintf(stderr,
                                         "jointrace[cur=%x] nb=%d joinG=%d "
                                         "joinBlock(pre-vote)=%d\n",
                                         static_cast<unsigned>(fn_.blocks[cur].start),
                                         nb, joinG, joinBlock);
                            for (int i = 0; i < nb; ++i) {
                                if (arm[i] || bodies[i].id < 0) {
                                    std::fprintf(stderr,
                                                 "  body%d id=%d ARM\n", i,
                                                 bodies[i].id);
                                    continue;
                                }
                                std::string ex;
                                for (int e : exitsOf[i]) {
                                    char b[64];
                                    std::snprintf(b, sizeof b, " %d(j%d s%d)",
                                                  e, joinable(e) ? 1 : 0,
                                                  stop.count(e) ? 1 : 0);
                                    ex += b;
                                }
                                std::fprintf(stderr, "  body%d id=%d exits:%s\n",
                                           i, bodies[i].id, ex.c_str());
                            }
                        }
                        if (joinBlock == -1) {
                            // No global merge: `break` targets the most
                            // common per-body join (any choice is correct
                            // — arms whose join differs emit `goto`).
                            std::unordered_map<int, int> votes;
                            std::vector<int> order;
                            for (int i = 0; i < nb; ++i) {
                                const int j = joinOf[i];
                                if (j < 0 || arm[i]) continue;
                                if (!votes.count(j)) order.push_back(j);
                                ++votes[j];
                            }
                            int best = 0;
                            for (int j : order) {
                                if (votes[j] > best) {
                                    best = votes[j];
                                    joinBlock = j;
                                }
                            }
                        }
                    }

                    // Consecutive bodies aliasing one target block share a
                    // single emission: `case 2: case 3: <body>` is C's own
                    // idiom for grouped labels, so a run of adjacent
                    // same-id bodies prints every label then the body (or
                    // one `goto`) once — strictly better than a `goto`
                    // arm per extra label and exact, since every entry
                    // lands on the same block either way. runAbsorb marks
                    // non-first members of a run (skipped entirely);
                    // runLast[i] is the last index of the run starting at
                    // i, or -1 for singletons.
                    std::vector<int> runAbsorb(nb, 0), runLast(nb, -1);
                    for (int i = 0; i < nb;) {
                        int j = i;
                        if (bodies[i].id >= 0) {
                            while (j + 1 < nb &&
                                   bodies[j + 1].id == bodies[i].id)
                                ++j;
                        }
                        if (j > i) {
                            runLast[i] = j;
                            for (int k = i + 1; k <= j; ++k)
                                runAbsorb[k] = 1;
                        }
                        i = j + 1;
                    }

                    // Tiny shared-body duplication: a NON-adjacent
                    // `dupLater` arm (`case N: goto L_x;`) whose target
                    // body is a small private region can repeat the
                    // body's statements under its own label instead —
                    // every aliased entry ran the same machine code, so
                    // the copy is semantics-exact. The probe is
                    // transactional like the inverted-guard one: the
                    // representative's region blocks are briefly
                    // unmarked so emitSeq re-emits them fresh, and the
                    // attempt commits only when the emitted tail is
                    // goto/label-free, stays inside the region, fits the
                    // size cap, and its continuation resolves to
                    // break/fallthrough/return — never another goto.
                    constexpr size_t kMaxDupBodyBytes = 384;
                    constexpr int kMaxDupBodyLines = 8;
                    const auto dupArm = [&](int i) -> bool {
                        const SwitchBody& body = bodies[i];
                        if (body.id < 0 || !dupLater[i] || runLast[i] >= 0 ||
                            specDepth_ >= kMaxSpecDepth || specBudget_ <= 0)
                            return false;
                        int rep = -1;
                        for (int k = 0; k < i; ++k) {
                            if (bodies[k].id == body.id) {
                                rep = k;
                                break;
                            }
                        }
                        if (rep < 0 || arm[rep]) return false;
                        const std::set<int>& region = regionOf[rep];
                        if (region.empty()) return false;
                        const std::string savedOut = out_;
                        const auto savedPos = blockPos_;
                        const auto savedNeed = needLabel_;
                        const auto savedConsumed = consumed_;
                        const auto savedMerged = guardMerged_;
                        const auto savedContPos = contLabelPos_;
                        const auto savedLoopLbl = needLoopLabel_;
                        const auto savedClause = clauseOwner_;
                        const auto savedCtx = ctx_;
                        const int savedDepth = depth_;
                        const size_t savedMarks = stmtMarks_.size();
                        const int savedLineCount = specLineCount_;
                        const bool savedLineBad = specLineBad_;
                        const auto rollback = [&]() {
                            out_ = savedOut;
                            blockPos_ = savedPos;
                            needLabel_ = savedNeed;
                            consumed_ = savedConsumed;
                            guardMerged_ = savedMerged;
                            contLabelPos_ = savedContPos;
                            needLoopLabel_ = savedLoopLbl;
                            clauseOwner_ = savedClause;
                            ctx_ = savedCtx;
                            depth_ = savedDepth;
                            stmtMarks_.resize(savedMarks);
                            specLineCount_ = savedLineCount;
                            specLineBad_ = savedLineBad;
                        };
                        for (int x : region) consumed_[x] = false;
                        line(body.isDefault ? "default:"
                                            : "case " + caseValueText(cur, body.value) + ":",
                             term.insnAddr);
                        const size_t bodyOff = out_.size();
                        depth_++;
                        ++specDepth_;
                        ++swArmDepth_;
                        const int r = emitSeq(body.id, bstop[rep]);
                        --swArmDepth_;
                        --specDepth_;
                        depth_--;
                        const std::string tail = out_.substr(bodyOff);
                        bool ok = tail.size() <= kMaxDupBodyBytes &&
                                  std::count(tail.begin(), tail.end(), '\n') <=
                                      kMaxDupBodyLines &&
                                  tail.find("goto") == std::string::npos &&
                                  tail.find("continue") == std::string::npos &&
                                  tail.find("break") == std::string::npos &&
                                  tail.find("case ") == std::string::npos &&
                                  tail.find("default:") == std::string::npos &&
                                  tail.find("switch (") == std::string::npos;
                        // The continuation must be expressible without a
                        // goto: the global join (break), this arm's own
                        // next case entry (C fallthrough), or full
                        // termination (-1).
                        if (ok && !(r == -1 || r == joinBlock || r == nextBody(i)))
                            ok = false;
                        // The copy may re-emit ONLY the representative's
                        // region: every region block must be consumed
                        // again and nothing outside it may be newly
                        // consumed (that would drag post-body code —
                        // or another case — into the arm).
                        if (ok) {
                            for (int x : region) {
                                if (!consumed_[x]) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if (ok) {
                            const int nB = static_cast<int>(fn_.blocks.size());
                            for (int b = 0; b < nB && ok; ++b) {
                                if (consumed_[b] && !savedConsumed[b] &&
                                    !region.count(b)) {
                                    ok = false;
                                }
                            }
                        }
                        if (!ok) {
                            rollback();
                            return false;
                        }
                        // Commit: keep the emitted copy. blockPos_/
                        // needLabel_ stay at the representative's positions
                        // so any pending `goto L_<addr>` still lands on
                        // the first (identical) copy; nothing needs a
                        // label for this arm's own id.
                        blockPos_ = savedPos;
                        needLabel_ = savedNeed;
                        if (r >= 0 && r == joinBlock)
                            line("break;", term.insnAddr);
                        return true;
                    };

                    auto armGoto = [&](const std::string& prefix, const SwitchBody& body) {
                        out_.append(static_cast<size_t>(depth_) * 2, ' ');
                        if (body.id >= 0) {
                            needLabel_.insert(body.id);
                            out_ += prefix + "goto L_" + hexDigits(body.addr) + ";\n";
                        } else {
                            // No block backs this arm (switch recovery
                            // verifies every target, so this is a latent
                            // path): never emit a goto to a label that
                            // cannot exist.
                            out_ += prefix + "/* unresolved switch arm -> 0x" +
                                   hexDigits(body.addr) + " */\n";
                        }
                    };

                    for (int i = 0; i < nb; ++i) {
                        if (runAbsorb[i]) continue;
                        const SwitchBody& body = bodies[i];
                        const int last = runLast[i] >= 0 ? runLast[i] : i;
                        if (arm[i]) {
                            // A tiny non-adjacent duplicate may repeat its
                            // body inline; anything else stays a goto arm
                            // (grouped runs share one goto).
                            if (dupArm(i)) continue;
                            std::string prefix;
                            for (int k = i; k <= last; ++k) {
                                const SwitchBody& mb = bodies[k];
                                prefix += mb.isDefault
                                              ? "default: "
                                              : "case " + caseValueText(cur, mb.value) + ": ";
                            }
                            armGoto(prefix, body);
                            continue;
                        }
                        for (int k = i; k <= last; ++k) {
                            const SwitchBody& mb = bodies[k];
                            line(mb.isDefault
                                     ? "default:"
                                     : "case " + caseValueText(cur, mb.value) + ":");
                        }
                        depth_++;
                        ++swArmDepth_;
                        const int r = emitSeq(body.id, bstop[i]);
                        --swArmDepth_;
                        depth_--;
                        // Fallthrough is only exact into the case entry
                        // after the WHOLE run — for a grouped run the
                        // absorbed labels share this body's continuation.
                        const int after = last + 1 < nb ? bodies[last + 1].id : -1;
                        if (r >= 0) {
                            if (r == joinBlock) {
                                line("break;", term.insnAddr);
                            } else if (r != after) {
                                // Shared tail, non-adjacent case entry,
                                // outer code: the target is emitted once
                                // elsewhere, so a goto preserves the edge.
                                line(gotoTargetText(r), term.insnAddr);
                            }
                            // r == after: the CFG edge lands on the next
                            // case entry — C fallthrough into the next
                            // `case`/`default` label is exact (the label
                            // is emitted immediately after, whatever shape
                            // that body takes).
                        }
                        // r == -1 means every path returned or looped away.
                    }
                    depth_--;
                    line("}");
                    // `break` exits to whatever is emitted next, so the join
                    // block must be emitted immediately after the switch.
                    if (joinBlock != -1) return advance(joinBlock, stop, term.insnAddr);
                    return -1;
                }
                if (term.cond) {
                    // Conditional indirect (`if (cond) goto *targetExpr`):
                    // the taken edge is dynamic; control continues on the
                    // static fall-through edge.
                    line("if (" + printer.print(tidyCond(term.cond), 0) +
                         ") goto *((void *)" +
                         (printer.printsPtrConvertible(term.targetExpr)
                              ? "("
                              : "(intptr_t)(") +
                         printer.print(term.targetExpr, 0) +
                         "));  /* conditional indirect */",
                         term.insnAddr);
                    auto fIt = blockAt_.find(term.fallthrough);
                    if (fIt == blockAt_.end()) {
                        // Fall-through leaves the function extent: same
                        // convention as a CondJump edge — model it as a
                        // tail call so the not-taken path still returns.
                        line(retCallText(elf_, calleeTypes_, term.fallthrough,
                                         term.argCount, term.fpArgCount, types_,
                                         nullptr, structs_, scalarObjs_, names_,
                                         slots_, fpReturn_, arch_, expectedRetType_),
                             term.insnAddr);
                        return -1;
                    }
                    const int F = fIt->second;
                    if (!stop.count(F) && edgeIsBad(cur, F)) {
                        gotoLabel(F, term.insnAddr);
                        return -1;
                    }
                    return advance(F, stop, term.insnAddr);
                }
                line("goto *((void *)" +
                         std::string(
                             printer.printsPtrConvertible(term.targetExpr)
                                 ? "("
                                 : "(intptr_t)(") +
                         printer.print(term.targetExpr, 0) +
                         "));  /* indirect */", term.insnAddr);
                return -1;
            }
            case TermKind::Fall: {
                auto it = blockAt_.find(block.end);
                if (it == blockAt_.end()) {
                    line(returnStmt(block.term, returnsValue_, types_, &elf_, structs_, scalarObjs_, names_, slots_, fpReturn_, arch_, expectedRetType_),
                         term.insnAddr);
                    return -1;
                }
                // Bad edge: emit `goto` and leave the target for the outer
                // walk (it keeps its label through needLabel_/blockPos_).
                // A stop-bound target is a region join, not a goto.
                if (!stop.count(it->second) && edgeIsBad(cur, it->second)) {
                    gotoLabel(it->second, term.insnAddr);
                    return -1;
                }
                return advance(it->second, stop, term.insnAddr);
            }
            case TermKind::Jump: {
                const int S = blockAt_.at(term.target);
                if (!stop.count(S) && edgeIsBad(cur, S)) {
                    gotoLabel(S, term.insnAddr);
                    return -1;
                }
                return advance(S, stop, term.insnAddr);
            }
            case TermKind::CondJump:
                return emitCond(cur, stop);
        }
        return -1;
    }

    // `goto` for an edge from a nested region to an enclosing loop's header
    // or latch. The label sits at the loop's body end, so reaching it runs
    // the loop's continue semantics: the for-step + condition for `for`,
    // the condition re-test for `while`/`do-while`. (A `for` header edge is
    // unreachable — forEmittable pins header preds to {preHeader, latch} —
    // and a do-while header edge is excluded by its single-pred check.)
    std::string outerLoopGoto(int ctxIdx) {
        const LoopCtx& O = ctx_[ctxIdx];
        needLoopLabel_[O.header] |= 1;
        return "goto L_cont_" + hexDigits(fn_.blocks[O.header].start) + ";";
    }

    // Records where this loop's deferred L_cont_ label belongs (end of its
    // body, before the closing brace). The label itself is retrofitted by
    // emit() only if needLoopLabel_ ends up referencing it.
    void emitContLabel(int h) { contLabelPos_[h] = out_.size(); }

    // Text for `goto <block>`: for-clause blocks have no real label — their
    // blockPos_ sits before `for (`, so a goto there re-runs the init.
    // Redirect to the owning loop's continue label (continue semantics:
    // for-step + condition, or condition re-test for while/do-while).
    std::string gotoTargetText(int S) {
        const auto it = clauseOwner_.find(S);
        if (it != clauseOwner_.end()) {
            needLoopLabel_[it->second] |= 1;
            return "goto L_cont_" + hexDigits(fn_.blocks[it->second].start) + ";";
        }
        needLabel_.insert(S);
        return "goto L_" + hexDigits(fn_.blocks[S].start) + ";";
    }

    // True when S is the header or latch of any enclosing (non-innermost)
    // loop context — the goto-target cases advance/actionText must emit.
    bool outerLoopTarget(int S) const {
        for (size_t i = ctx_.size() - 1; i-- > 0;) {
            const LoopCtx& O = ctx_[i];
            if (S == O.header || (O.latch != -1 && S == O.latch)) return true;
        }
        return false;
    }

    // Move control to S: break/continue inside loops, silent stop at region
    // joins, goto for anything already emitted or outside the loop body.
    // `edgeAddr` is the terminator address of the edge being taken — it
    // annotates any break/continue/goto line this emits.
    int advance(int S, const std::set<int>& stop, Addr edgeAddr = 0) {
        if (!ctx_.empty()) {
            const LoopCtx& L = ctx_.back();
            if (S == L.header || (L.latch != -1 && S == L.latch)) {
                line("continue;", edgeAddr);
                return -1;
            }
            if (S == L.exit) {
                // Inside a switch arm `break` would bind the switch, not
                // the loop — the loop-exit edge lowers to a plain goto
                // onto the exit block's label (emitted after the loop).
                if (swArmDepth_ > 0) {
                    gotoLabel(S, edgeAddr);
                    return -1;
                }
                line("break;", edgeAddr);
                return -1;
            }
            if (outerLoopTarget(S)) {
                for (size_t i = ctx_.size() - 1; i-- > 0;) {
                    const LoopCtx& O = ctx_[i];
                    if (S == O.header || (O.latch != -1 && S == O.latch)) {
                        line(outerLoopGoto(static_cast<int>(i)), edgeAddr);
                        return -1;
                    }
                }
            }
            if (!L.body->count(S)) {
                gotoLabel(S, edgeAddr);
                return -1;
            }
        }
        if (stop.count(S)) return S;
        if (consumed_[S]) {
            gotoLabel(S, edgeAddr);
            return -1;
        }
        return emitSeq(S, stop);
    }

    bool isAction(int S, const std::set<int>& stop) const {
        if (!ctx_.empty()) {
            const LoopCtx& L = ctx_.back();
            if (S == L.header || S == L.exit || (L.latch != -1 && S == L.latch)) return true;
            if (!L.body->count(S) || outerLoopTarget(S)) return true;
        }
        if (stop.count(S)) return false;
        return consumed_[S];
    }

    std::string actionText(int S) {
        if (!ctx_.empty()) {
            const LoopCtx& L = ctx_.back();
            if (S == L.header || (L.latch != -1 && S == L.latch)) return "continue;";
            if (S == L.exit) {
                if (swArmDepth_ > 0) return gotoTargetText(S);
                return "break;";
            }
            if (outerLoopTarget(S)) {
                for (size_t i = ctx_.size() - 1; i-- > 0;) {
                    const LoopCtx& O = ctx_[i];
                    if (S == O.header || (O.latch != -1 && S == O.latch))
                        return outerLoopGoto(static_cast<int>(i));
                }
            }
        }
        return gotoTargetText(S);
    }

    // consumedIsExit: blocks already emitted bound the region instead of
    // invalidating it. Only for callers that probe transactionally and
    // accept the region leaving through `goto L_<addr>` to earlier code.
    Region reach(int start, int J, const std::set<int>& stop, int cur,
                 bool consumedIsExit = false) {
        ScopedTimer timer(reachMs_);
        ++reachCalls_;
        Region r;
        if (start == J) return r;
        const int n = static_cast<int>(fn_.blocks.size());
        // Inside a multi-exit loop, sibling exit blocks bound the region
        // exactly like J: an arm may leave through `goto L_<exit>` without
        // dragging post-loop code into the region.
        const std::set<int>* lexits =
            !ctx_.empty() ? ctx_.back().exits : nullptr;
        std::vector<int> stack{start};
        while (!stack.empty()) {
            ++reachSteps_;
            const int x = stack.back();
            stack.pop_back();
            if (x == J || r.set.count(x) ||
                (lexits && lexits->count(x))) {
                continue;
            }
            if (consumedIsExit && x >= 0 && x < n && x != start &&
                consumed_[x] && x != cur && !stop.count(x)) {
                continue;
            }
            if (x < 0 || x >= n || consumed_[x] || x == cur || stop.count(x)) {
                r.valid = false;
                continue;
            }
            r.set.insert(x);
            for (int s : rsucc_[x]) {
                // Bad edges are region boundaries: the target is reached
                // by `goto`, not by structured fall-through, so it must
                // not be dragged into the region (exitsOk whitelists the
                // edge itself).
                if (edgeIsBad(x, s)) continue;
                stack.push_back(s);
            }
        }
        return r;
    }

    bool exitsOk(const Region& r, int J, const std::set<int>& stop) const {
        for (int x : r.set) {
            for (int s : rsucc_[x]) {
                if (r.set.count(s) || s == J || stop.count(s)) continue;
                // A bad edge exits the region as `goto L_<addr>` — the
                // same shape as a sibling-loop exit, always expressible.
                if (edgeIsBad(x, s)) continue;
                if (!ctx_.empty()) {
                    const LoopCtx& L = ctx_.back();
                    if (s == L.header || s == L.exit) continue;
                    // Multi-exit loop: sibling exits are valid arm exits —
                    // they emit `goto L_<addr>` inside the region.
                    if (L.exits && L.exits->count(s)) continue;
                }
                return false;
            }
        }
        return true;
    }

    bool sealed(const Region& r) const {
        for (int x : r.set) {
            for (int s : rsucc_[x]) {
                if (!r.set.count(s)) return false;
            }
        }
        return true;
    }

    static bool disjoint(const std::set<int>& a, const std::set<int>& b) {
        for (int x : a) {
            if (b.count(x)) return false;
        }
        return true;
    }

    static std::set<int> stopPlus(const std::set<int>& stop, int J) {
        std::set<int> s = stop;
        s.insert(J);
        return s;
    }

    // Guarded do-while -> while absorption: `if (c) { do { B } while (c); }`
    // where the guard's other edge is the loop exit and the do-while's
    // continue condition equals the entering condition is exactly
    // `while (c) { B }`. h is the loop-header candidate on the entering
    // edge, exitBlk the block on the other edge (must be L.exit), and
    // enterCond the condition under which the loop is entered. Returns the
    // emitSeq-style next block, or -2 when the shape does not match.
    int emitGuardedWhile(int cur, int h, int exitBlk, const ExprPtr& enterCond,
                         const std::set<int>& stop) {
        ScopedTimer timer(guardedWhileMs_);
        auto lit = loops_.find(h);
        if (lit == loops_.end()) return -2;
        const LoopRegion& L = lit->second;
        if (!L.structurable || L.exit != exitBlk || L.exit < 0) return -2;
        if (consumed_[h] || stop.count(h)) return -2;
        if (!regionClean(L.body, stop)) return -2;
        const BasicBlock& header = fn_.blocks[h];
        if (header.term.kind != TermKind::CondJump) return -2;
        auto tIt = blockAt_.find(header.term.target);
        auto fIt = blockAt_.find(header.term.fallthrough);
        const int T = tIt != blockAt_.end() ? tIt->second : -1;
        const int F = fIt != blockAt_.end() ? fIt->second : -1;
        const bool tExit = T == L.exit, fExit = F == L.exit;
        if (tExit == fExit) return -2;
        const int bodyNext = tExit ? F : T;
        if (bodyNext < 0 || bodyNext == h || !L.body.count(bodyNext)) return -2;
        // Single-entry: the header's only outside predecessor is this guard.
        for (int p : rpreds_[h]) {
            if (p != cur && !L.body.count(p)) return -2;
        }
        ExprPtr cont = tidyCond(header.term.cond);
        if (tExit) cont = negateCond(cont);  // exit on true -> continue on false
        if (!sameExpr(cont, enterCond)) return -2;

        // The machine evaluates the header test before the bodyNext path
        // runs; `while (enterCond)` re-tests after the whole body. The
        // rotation is only faithful when no statement on the body path
        // (every loop block except the header, whose own stmts feed both
        // tests on the same schedule) redefines a register the condition
        // reads. Calls/syscalls clobber all caller-saved registers.
        std::unordered_set<uint32_t> condReads;
        collectReads(enterCond, condReads);
        auto clobbersCondRead = [&](const Stmt& s) {
            if (s.kind == StmtKind::Assign)
                return condReads.count(s.dst) != 0;
            if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                for (uint32_t r = 0; r < arch_.conv.intRegCount; ++r)
                    if (isCallerSaved(r, arch_) && condReads.count(r))
                        return true;
                for (uint32_t r : arch_.regs.fpIds())
                    if (isCallerSaved(r, arch_) && condReads.count(r))
                        return true;
            }
            return false;
        };
        if (!condReads.empty()) {
            for (int b : L.body) {
                if (b == h) continue;
                for (const Stmt& s : fn_.blocks[b].stmts) {
                    if (clobbersCondRead(s)) return -2;
                }
            }
            // Header stmts run before the machine's exit test but inside
            // the emitted while body — after the test. When they redefine
            // a condition register the two evaluations diverge (the machine
            // may skip the body on the failing iteration while C already
            // ran it), so the rotation is only safe if the body path is
            // statement-free and its extra run is unobservable.
            bool headerClobbers = false;
            for (const Stmt& s : header.stmts) {
                if (clobbersCondRead(s)) { headerClobbers = true; break; }
            }
            if (headerClobbers) {
                for (int b : L.body) {
                    if (b != h && !fn_.blocks[b].stmts.empty()) return -2;
                }
            }
        }
        // Memory dimension: when the condition loads memory, a header
        // Store/Call/Syscall changes what the rotated `while` test observes
        // — the machine's exit test runs AFTER header.stmts while C's
        // `while (enterCond)` test runs before them. (Independent of
        // condReads: an absolute-address load reads no registers.)
        if (exprHasLoad(enterCond)) {
            for (const Stmt& s : header.stmts) {
                if (s.kind == StmtKind::Store || s.kind == StmtKind::Call ||
                    s.kind == StmtKind::Syscall) return -2;
            }
        }

        std::set<int> innerStop = stop;
        innerStop.insert(h);
        innerStop.insert(L.exit);
        consumed_[h] = true;
        blockPos_[h] = out_.size();
        ctx_.push_back({h, L.exit, &L.body, -1, &L.exits});
        ExprPrinter printer(types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_);
        line("while (" + printer.print(enterCond, 0) + ") {",
             header.term.insnAddr);
        depth_++;
        emitStmts(h);
        emitSeq(bodyNext, innerStop);
        const std::string tail =
            std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
        if (out_.size() >= tail.size() &&
            out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
            out_.erase(out_.size() - tail.size());
            dropMarksFrom(out_.size());
        }
        emitContLabel(h);
        depth_--;
        line("}");
        ctx_.pop_back();
        return advance(L.exit, stop, header.term.insnAddr);
    }

    // Else-if flattening: `} else { if (c2) ... }` collapses to
    // `} else if (c2) ...` when the else arm's whole region emits as a
    // single `if` statement — the same flattening Ghidra's
    // ConditionalJump else-if edge performs, and what a chain of
    // statement-free guards naturally structures into. Probed
    // transactionally like probeRet: F is emitted at the if's own
    // depth behind a `} else ` prefix (the prefix supplies the
    // then-arm's closing brace), isSingleIfStmt vets the emitted text,
    // and every piece of emission state rolls back on failure so the
    // braced `} else { ... }` path runs byte-identically.
    //
    // cur is the CondJump block owning the if/else; inner is the
    // region stop set (stop + join).
    bool emitElseIf(int cur, int F, const std::set<int>& inner) {
        // Transactional probe (rolls back on failure): charge it against
        // the shared speculation budget like probeRet.
        if (F < 0 || consumed_[F] || specBudget_ <= 0) return false;
        ++elseIfAttempts_;
        const std::string savedOut = out_;
        const auto savedPos = blockPos_;
        const auto savedNeed = needLabel_;
        const auto savedConsumed = consumed_;
        const auto savedMerged = guardMerged_;
        const auto savedContPos = contLabelPos_;
        const auto savedLoopLbl = needLoopLabel_;
        const auto savedClause = clauseOwner_;
        const auto savedCtx = ctx_;
        const int savedDepth = depth_;
        const size_t savedMarks = stmtMarks_.size();
        const int savedLineCount = specLineCount_;
        const bool savedLineBad = specLineBad_;
        const auto rollback = [&]() {
            out_ = savedOut;
            blockPos_ = savedPos;
            needLabel_ = savedNeed;
            consumed_ = savedConsumed;
            guardMerged_ = savedMerged;
            contLabelPos_ = savedContPos;
            needLoopLabel_ = savedLoopLbl;
            clauseOwner_ = savedClause;
            ctx_ = savedCtx;
            depth_ = savedDepth;
            stmtMarks_.resize(savedMarks);
            specLineCount_ = savedLineCount;
            specLineBad_ = savedLineBad;
        };

        out_.append(static_cast<size_t>(depth_) * 2, ' ');
        out_ += "} else ";
        const size_t prefixEnd = out_.size();
        const size_t indent = static_cast<size_t>(depth_) * 2;
        ++specDepth_;
        emitSeq(F, inner);
        --specDepth_;
        const std::string text = out_.substr(prefixEnd);
        bool ok = isSingleIfStmt(text);
        if (ok) {
            // The first emitted line must be the `if (` opener at this
            // depth — its indent is the gap between `} else ` and `if`
            // that gets erased below. Anything else means the probe did
            // not produce the expected shape.
            const size_t first = text.find_first_not_of(' ');
            ok = first == indent && text.compare(first, 4, "if (") == 0;
        }
        if (ok) {
            // Every block the probe consumed must be reachable only from
            // inside the else region (or from `cur`/merged guards): an
            // outside predecessor would need a label at the `} else if`
            // seam — between `else` and `if` — which C cannot express.
            // (Same closure rule as the ternary probeRet.)
            std::unordered_set<int> region;
            for (size_t bi = 0; bi < fn_.blocks.size(); ++bi)
                if (consumed_[bi] && !savedConsumed[bi])
                    region.insert(static_cast<int>(bi));
            for (int rb : region) {
                if (rb == F && needLabel_.count(rb)) { ok = false; break; }
                for (int p : rpreds_[rb]) {
                    if (p != cur && !guardMerged_.count(p) &&
                        !region.count(p)) {
                        ok = false;
                        break;
                    }
                }
                if (!ok) break;
            }
        }
        if (!ok) {
            rollback();
            return false;
        }

        // Success: erase the redundant indent between `} else ` and
        // `if`, shifting every position recorded past the prefix left
        // by `indent` bytes. blockPos_[F] sits exactly at prefixEnd —
        // kept: a label there would land inside `else`, but the
        // needLabel_/predecessor checks above guarantee none is needed.
        out_.erase(prefixEnd, indent);
        for (auto& [id, pos] : blockPos_)
            if (pos > prefixEnd) pos -= indent;
        for (auto& [h, pos] : contLabelPos_)
            if (pos > prefixEnd) pos -= indent;
        for (SourceSpan& m : stmtMarks_)
            if (m.offset > prefixEnd) m.offset -= indent;
        ++elseIfCommits_;
        return true;
    }

    int emitCond(int cur, const std::set<int>& stop) {
        ScopedTimer timer(emitCondMs_);
        const Terminator& term = fn_.blocks[cur].term;
        ExprPrinter printer(types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_);
        auto trueIt = blockAt_.find(term.target);
        auto falseIt = blockAt_.find(term.fallthrough);
        int T = trueIt != blockAt_.end() ? trueIt->second : -1;
        int F = falseIt != blockAt_.end() ? falseIt->second : -1;
        std::string cond = printer.print(tidyCond(term.cond), 0);
        std::string ncond = printer.print(negateCond(tidyCond(term.cond)), 0);

        // Edges leaving the function become conditional tail calls.
        if (T == -1 && F == -1) {
            line("if (" + cond + ") " +
                 condCallText(elf_, calleeTypes_, term.target, term.argCount,
                              term.fpArgCount, types_, structs_, scalarObjs_,
                              names_, slots_, fpReturn_, arch_, expectedRetType_),
                 term.insnAddr);
            line(retCallText(elf_, calleeTypes_, term.fallthrough,
                             term.argCount, term.fpArgCount, types_, nullptr,
                             structs_, scalarObjs_, names_, slots_, fpReturn_, arch_, expectedRetType_),
                 term.insnAddr);
            return -1;
        }
        if (T == -1) {
            line("if (" + cond + ") " +
                 condCallText(elf_, calleeTypes_, term.target, term.argCount,
                              term.fpArgCount, types_, structs_, scalarObjs_,
                              names_, slots_, fpReturn_, arch_, expectedRetType_),
                 term.insnAddr);
            return advance(F, stop, term.insnAddr);
        }
        if (F == -1) {
            line("if (" + ncond + ") " +
                 condCallText(elf_, calleeTypes_, term.fallthrough,
                              term.argCount, term.fpArgCount, types_, structs_,
                              scalarObjs_, names_, slots_, fpReturn_, arch_, expectedRetType_),
                 term.insnAddr);
            return advance(T, stop, term.insnAddr);
        }

        // Bad edges (TraceDAG selection): a bad successor is emitted as a
        // `goto` while the good side continues structurally. A stop-bound
        // target is a region join, not a goto — keep the normal path.
        const bool badT = !stop.count(T) && edgeIsBad(cur, T);
        const bool badF = !stop.count(F) && edgeIsBad(cur, F);
        if (badT || badF) {
            if (badT) line("if (" + cond + ") " + gotoTargetText(T), term.insnAddr);
            if (badF) {
                if (badT) {
                    line(gotoTargetText(F), term.insnAddr);  // T branched away
                    return -1;
                }
                line("if (" + ncond + ") " + gotoTargetText(F), term.insnAddr);
            }
            return advance(badT ? F : T, stop, term.insnAddr);
        }

        // Guarded do-while absorption: `if (c) { do {...} while (c) } exit`
        // is a while loop. Try the true edge as header (enter on cond) and
        // the false edge (enter on !cond) before generic if/else handling.
        {
            const ExprPtr enterT = tidyCond(term.cond);
            const int r1 = emitGuardedWhile(cur, T, F, enterT, stop);
            if (r1 != -2) return r1;
            const ExprPtr enterF = negateCond(enterT);
            const int r2 = emitGuardedWhile(cur, F, T, enterF, stop);
            if (r2 != -2) return r2;
        }

        // Guard merging: an arm that is itself a statement-free conditional
        // branching back to the same outcome folds into the condition —
        // `if (c1) { if (c2) A } else B` with shared B becomes
        // `if (c1 && c2) A else B`, and the dual gives `||`. Only blocks with
        // no statements merge: a block computing values for its branch must
        // stay a nested if so those assignments are emitted. Short-circuit
        // `&&`/`||` matches the machine exactly — the second condition (and
        // any loads inside it) evaluates only when the first guard passes.
        //
        // Iterated innermost-first to a fixpoint (Ghidra ConditionalJoin):
        // after folding one guard, the next link's only predecessor is the
        // guard just consumed, so the single-entry check must accept
        // predecessors that are `cur` or guards already merged into THIS
        // condition — `if (a && b && c)` collapses to one flat condition
        // instead of `if (a && b) { if (c) ... }`. The set is local to this
        // merge loop: a guardMerged_ block from an unrelated earlier branch
        // can never legitimize a new candidate here.
        bool merged = false;
        std::set<int> mergedHere;
        for (;;) {
            const auto guardBlock = [&](int arm) -> const BasicBlock* {
                if (arm < 0 || arm == cur || consumed_[arm] || stop.count(arm)) return nullptr;
                const BasicBlock& b = fn_.blocks[arm];
                if (b.term.kind != TermKind::CondJump || !b.stmts.empty()) return nullptr;
                for (int p : rpreds_[arm]) {
                    if (p != cur && !mergedHere.count(p)) return nullptr;
                }
                return &b;
            };
            const auto succId = [&](const Terminator& t, bool truth) -> int {
                const auto it = blockAt_.find(truth ? t.target : t.fallthrough);
                return it != blockAt_.end() ? it->second : -1;
            };
            const BasicBlock* gb = nullptr;
            bool asAnd = false;
            int arm = -1, nextArm = -1;
            if (const BasicBlock* g = guardBlock(T)) {
                if (succId(g->term, false) == F) {
                    gb = g; asAnd = true; arm = T; nextArm = succId(g->term, true);
                }
            }
            if (!gb) {
                if (const BasicBlock* g = guardBlock(F)) {
                    if (succId(g->term, true) == T) {
                        gb = g; asAnd = false; arm = F; nextArm = succId(g->term, false);
                    }
                }
            }
            if (!gb || nextArm < 0) break;
            const std::string c2 = printer.print(tidyCond(gb->term.cond), 0);
            cond = "(" + cond + ")" + (asAnd ? " && " : " || ") + "(" + c2 + ")";
            if (asAnd) T = nextArm; else F = nextArm;
            consumed_[arm] = true;
            guardMerged_.insert(arm);
            mergedHere.insert(arm);
            merged = true;
        }
        if (merged) ncond = "!(" + cond + ")";

        // One-sided branches: break / continue / goto.
        if (isAction(T, stop)) {
            line("if (" + cond + ") " + actionText(T), term.insnAddr);
            return advance(F, stop, term.insnAddr);
        }
        if (isAction(F, stop)) {
            line("if (" + ncond + ") " + actionText(F), term.insnAddr);
            return advance(T, stop, term.insnAddr);
        }

        // Continue-arm: inside a loop, one branch can be a self-contained
        // region whose only exits jump back to the header/latch — the
        // collatz odd-block shape, laid out after the exit so the
        // postdominator join swallows the whole loop and generic if/else
        // cannot form. Emit `if (c) { ...; continue; }` and let the other
        // side fall through. The region must be single-entry (only the
        // branch edge enters it) so no outside predecessor loses its
        // target to a consumed block.
        if (!ctx_.empty()) {
            const LoopCtx& L = ctx_.back();
            const auto contArm = [&](int arm, int other) -> bool {
                if (arm < 0 || arm == cur || arm == other || arm == L.header ||
                    arm == L.exit || consumed_[arm] || stop.count(arm))
                    return false;
                const Region r = reach(arm, L.header, stop, cur);
                if (!r.valid || r.set.empty() || r.set.count(other)) return false;
                for (int x : r.set) {
                    for (int p : rpreds_[x]) {
                        if (r.set.count(p)) continue;
                        if (x == arm && p == cur) continue;
                        return false;
                    }
                    for (int s : rsucc_[x]) {
                        if (r.set.count(s) || s == L.header ||
                            (L.latch != -1 && s == L.latch))
                            continue;
                        return false;
                    }
                }
                return true;
            };
            if (contArm(T, F)) {
                line("if (" + cond + ") {", term.insnAddr);
                depth_++;
                emitSeq(T, stop);
                depth_--;
                line("}");
                return advance(F, stop, term.insnAddr);
            }
            if (contArm(F, T)) {
                line("if (" + ncond + ") {", term.insnAddr);
                depth_++;
                emitSeq(F, stop);
                depth_--;
                line("}");
                return advance(T, stop, term.insnAddr);
            }
        }

        // if / if-else around the immediate postdominator.
        const int J = ipdom_[cur];
        if (J == virtualExit_) {
            // Ternary: both arms are bare `return <expr>` blocks — no
            // statements, a single predecessor (this branch), and a folded
            // retVal. `if (c) return x; else return y` collapses to
            // `return c ? x : y`.
            const auto retExpr = [&](int b) -> ExprPtr {
                if (b < 0 || b == cur || consumed_[b] || stop.count(b) ||
                    !returnsValue_) {
                    return nullptr;
                }
                const BasicBlock& bb = fn_.blocks[b];
                if (!bb.stmts.empty() || bb.term.kind != TermKind::Return ||
                    bb.term.trap) {
                    return nullptr;
                }
                for (int p : rpreds_[b]) {
                    // A merged &&/|| guard block is folded into this
                    // branch's condition, so its edge to `b` is subsumed.
                    if (p != cur && !guardMerged_.count(p)) return nullptr;
                }
                // No retVal means the conventional `return a0`.
                return bb.term.retVal ? bb.term.retVal
                                          : Expr::makeReg(arch_.conv.retReg);
            };
            // An arm can also be a whole region that emits exactly one
            // `return <expr>;` line (e.g. a nested return-diamond). Probe it
            // transactionally: emit into out_, keep the consumed-block marks
            // on success, roll everything back on failure.
            const auto probeRet = [&](int b, std::string& exprOut) -> bool {
                if (!returnsValue_ || b < 0 || b == cur || consumed_[b] ||
                    stop.count(b) || specDepth_ >= kMaxSpecDepth ||
                    specBudget_ <= 0) {
                    return false;
                }
                ++retProbeAttempts_;
                const std::string savedOut = out_;
                const auto savedPos = blockPos_;
                const auto savedNeed = needLabel_;
                const auto savedConsumed = consumed_;
                const auto savedMerged = guardMerged_;
                const size_t savedMarks = stmtMarks_.size();
                ++specDepth_;
                const bool savedLineProbe = specLineProbe_;
                const int savedLineCount = specLineCount_;
                const bool savedLineBad = specLineBad_;
                specLineProbe_ = true;
                specLineCount_ = 0;
                specLineBad_ = false;
                emitSeq(b, stop);
                --specDepth_;
                const bool lineOverflow = specLineBad_;
                specLineProbe_ = savedLineProbe;
                specLineCount_ = savedLineCount;
                specLineBad_ = savedLineBad;
                const std::string tail = out_.substr(savedOut.size());
                const size_t nl = tail.find('\n');
                bool ok = !lineOverflow && nl != std::string::npos &&
                          tail.find('\n', nl + 1) == std::string::npos;
                std::string text;
                if (ok) {
                    std::string_view ln(tail.data(), nl);
                    const size_t first = ln.find_first_not_of(' ');
                    if (first == std::string_view::npos ||
                        ln.substr(first, 7) != "return " ||
                        ln.size() < first + 8 || ln.back() != ';') {
                        ok = false;
                    } else {
                        text = std::string(ln.substr(first + 7, ln.size() - first - 8));
                    }
                }
                if (ok) {
                    exprOut = text;
                    out_ = savedOut;
                    blockPos_ = savedPos;
                    needLabel_ = savedNeed;
                    stmtMarks_.resize(savedMarks);
                    // Keep consumed_/guardMerged_ — the ternary covers every
                    // block the probe emitted.
                    ++retProbeHits_;
                    return true;
                }
                out_ = savedOut;
                blockPos_ = savedPos;
                needLabel_ = savedNeed;
                stmtMarks_.resize(savedMarks);
                consumed_ = savedConsumed;
                guardMerged_ = savedMerged;
                return false;
            };
            const auto armText = [&](int b) -> std::optional<std::string> {
                if (ExprPtr e = retExpr(b)) return printer.print(e, 0);
                std::string s;
                if (probeRet(b, s)) return s;
                return std::nullopt;
            };
            // Arm regions for both the speculation gate and the sealed
            // if/else check below (computed once, up front — the probe
            // transaction restores consumed_ anyway, so the pre-probe
            // state is what these see either way).
            const Region thenR = reach(T, -1, stop, cur);
            const Region elseR = reach(F, -1, stop, cur);
            // The probes below re-emit whole arm regions transactionally;
            // nested probes on dense branchy CFGs multiply into
            // exponential re-emission, so speculate only on small combined
            // regions while the shared budget/depth allow. A region that
            // emits a lone `return <expr>;` is inherently tiny; larger
            // shapes take the ordinary if/else paths, which are correct.
            const bool mayProbe =
                specDepth_ < kMaxSpecDepth && specBudget_ > 0 &&
                thenR.set.size() + elseR.set.size() <= kMaxTernaryRegion;
            std::optional<std::string> tt, ft;
            if (mayProbe) {
                // Probe both arms under one outer transaction: a successful
                // probe keeps its consumed-block marks, so if either arm
                // fails the whole attempt must roll back or the fallback
                // path would skip blocks.
                const std::string savedOut = out_;
                const auto savedPos = blockPos_;
                const auto savedNeed = needLabel_;
                const auto savedConsumed = consumed_;
                const auto savedMerged = guardMerged_;
                const size_t savedMarks = stmtMarks_.size();
                tt = armText(T);
                ft = armText(F);
                if (tt && ft && *tt != *ft) {
                    // Every block the probes consumed must be reachable only
                    // from inside the ternary region (or from `cur`/merged
                    // guards): an outside predecessor would later emit a `goto`
                    // onto the shared `return c ? x : y;` line — or onto a
                    // probed block that has no recorded emission position.
                    std::unordered_set<int> region;
                    region.insert(T);
                    region.insert(F);
                    for (size_t bi = 0; bi < fn_.blocks.size(); ++bi)
                        if (consumed_[bi] && !savedConsumed[bi])
                            region.insert(static_cast<int>(bi));
                    bool predsOk = true;
                    for (int rb : region) {
                        // A pending `goto L_x` into any probed block can never
                        // be satisfied: internal blocks get no blockPos_, and
                        // T/F's position is the shared ternary return itself.
                        if (needLabel_.count(rb)) predsOk = false;
                        for (int p : rpreds_[rb]) {
                            if (p != cur && !guardMerged_.count(p) &&
                                !region.count(p)) {
                                predsOk = false;
                                break;
                            }
                        }
                        if (!predsOk) break;
                    }
                    if (predsOk) {
                        consumed_[T] = true;
                        consumed_[F] = true;
                        blockPos_[T] = out_.size();
                        blockPos_[F] = out_.size();
                        // Parenthesize a nested ternary arm for readability.
                        const auto arm = [](const std::string& s) {
                            return s.find('?') != std::string::npos ? "(" + s + ")" : s;
                        };
                        line("return " + cond + " ? " + arm(*tt) + " : " + arm(*ft) + ";",
                             term.insnAddr);
                        return -1;
                    }
                }
                out_ = savedOut;
                blockPos_ = savedPos;
                needLabel_ = savedNeed;
                stmtMarks_.resize(savedMarks);
                consumed_ = savedConsumed;
                guardMerged_ = savedMerged;
            }
            if (thenR.valid && elseR.valid && disjoint(thenR.set, elseR.set) &&
                sealed(thenR) && sealed(elseR)) {
                // Both arms are sealed regions ending at the virtual exit —
                // every path terminates explicitly, so the else is always
                // redundant: `if (c) { ... return x; } <else body>`.
                line("if (" + cond + ") {", term.insnAddr);
                depth_++;
                emitSeq(T, stop);
                depth_--;
                line("}");
                emitSeq(F, stop);
                return -1;
            }
        } else if (J >= 0 && J != cur && !consumed_[J]) {
            const Region thenR = T == J ? Region{} : reach(T, J, stop, cur);
            const Region elseR = F == J ? Region{} : reach(F, J, stop, cur);
            if (thenR.valid && elseR.valid && disjoint(thenR.set, elseR.set) &&
                exitsOk(thenR, J, stop) && exitsOk(elseR, J, stop)) {
                const std::set<int> inner = stopPlus(stop, J);
                if (T == J) {
                    line("if (" + ncond + ") {", term.insnAddr);
                    depth_++;
                    emitSeq(F, inner);
                    depth_--;
                    line("}");
                } else if (F == J) {
                    line("if (" + cond + ") {", term.insnAddr);
                    depth_++;
                    emitSeq(T, inner);
                    depth_--;
                    line("}");
                } else {
                    // An arm with no edge to the join can never fall
                    // through, so wrapping the other side in `else` is
                    // redundant — `if (!a1) return 0; <rest>` reads
                    // cleaner. Emit the exiting arm under the negated
                    // condition when it is the else side.
                    const auto reachesJoin = [&](const Region& r) {
                        for (int x : r.set)
                            for (int s : rsucc_[x])
                                if (s == J) return true;
                        return false;
                    };
                    const bool tJ = reachesJoin(thenR);
                    const bool fJ = reachesJoin(elseR);
                    if (!tJ) {
                        line("if (" + cond + ") {", term.insnAddr);
                        depth_++;
                        emitSeq(T, inner);
                        depth_--;
                        line("}");
                        emitSeq(F, inner);
                        return advance(J, stop, term.insnAddr);
                    }
                    if (!fJ) {
                        line("if (" + ncond + ") {", term.insnAddr);
                        depth_++;
                        emitSeq(F, inner);
                        depth_--;
                        line("}");
                        emitSeq(T, inner);
                        return advance(J, stop, term.insnAddr);
                    }
                    line("if (" + cond + ") {", term.insnAddr);
                    depth_++;
                    emitSeq(T, inner);
                    depth_--;
                    // Else-if flattening: a lone `if` statement as the
                    // whole else body prints as `} else if (...)` —
                    // recursively, so else-if chains collapse fully.
                    if (emitElseIf(cur, F, inner))
                        return advance(J, stop, term.insnAddr);
                    line("} else {");
                    depth_++;
                    emitSeq(F, inner);
                    depth_--;
                    line("}");
                }
                return advance(J, stop, term.insnAddr);
            }
        }

        // Guarded-continuation structuring: the fallback `if (c) goto L_T`
        // is `if (!c) { <F region> } <T code>` whenever F's whole forward
        // region terminates at T (or explicitly), and symmetrically
        // `if (c) { <T region> } <F code>` whenever T's whole forward region
        // terminates at F (or explicitly). Probe transactionally like
        // probeRet/emitElseIf: emitSeq's return value is the authoritative
        // continuation, so the transform commits only when every arm path
        // ends at `cont` or terminates on its own. A cheap reach() pre-filter
        // keeps the probe off regions that cannot possibly qualify (outer
        // stops, oversize cones). Already-emitted blocks do not disqualify
        // it: the region leaves to them through an ordinary `goto L_<addr>`
        // inside the guard body.
        //
        // `cont` must be ordinary continuation code, not an edge the goto
        // form would have reinterpreted: clauseOwner_ blocks redirect to a
        // loop's L_cont_ label (continue semantics), loopMachineryEdge
        // covers header/latch/pre-header/exit targets of loops containing
        // cur (break/continue), and ctx_ must be able to continue into `cont`
        // structurally — inside a loop body or at top level — or advance()
        // would just emit the goto again.
        const auto tryGuardedCont = [&](int arm, int cont,
                                        const std::string& guardCond) -> bool {
            if (arm < 0 || cont < 0 || arm == cont || arm == cur ||
                cont == cur || consumed_[arm] || consumed_[cont] ||
                stop.count(arm) ||
                clauseOwner_.find(cont) != clauseOwner_.end() ||
                (!ctx_.empty() && !ctx_.back().body->count(cont)) ||
                loopMachineryEdge(cur, cont) ||
                specBudget_ <= 0 || specDepth_ >= kMaxSpecDepth) {
                return false;
            }
            constexpr size_t kMaxIfGotoRegion = 32;
            const Region areach = reach(arm, cont, stop, cur, true);
            if (!areach.valid || areach.set.empty() ||
                areach.set.size() > kMaxIfGotoRegion) {
                return false;
            }
            ++ifGotoAttempts_;
            const std::string savedOut = out_;
            const auto savedPos = blockPos_;
            const auto savedNeed = needLabel_;
            const auto savedConsumed = consumed_;
            const auto savedMerged = guardMerged_;
            const auto savedContPos = contLabelPos_;
            const auto savedLoopLbl = needLoopLabel_;
            const auto savedClause = clauseOwner_;
            const auto savedCtx = ctx_;
            const int savedDepth = depth_;
            const size_t savedMarks = stmtMarks_.size();
            const int savedLineCount = specLineCount_;
            const bool savedLineBad = specLineBad_;
            const auto rollback = [&]() {
                out_ = savedOut;
                blockPos_ = savedPos;
                needLabel_ = savedNeed;
                consumed_ = savedConsumed;
                guardMerged_ = savedMerged;
                contLabelPos_ = savedContPos;
                needLoopLabel_ = savedLoopLbl;
                clauseOwner_ = savedClause;
                ctx_ = savedCtx;
                depth_ = savedDepth;
                stmtMarks_.resize(savedMarks);
                specLineCount_ = savedLineCount;
                specLineBad_ = savedLineBad;
            };

            const std::set<int> innerCont = stopPlus(stop, cont);
            line("if (" + guardCond + ") {", term.insnAddr);
            depth_++;
            ++specDepth_;
            const int r = emitSeq(arm, innerCont);
            --specDepth_;
            depth_--;
            // Commit only when the arm region's continuation is `cont`
            // itself (fall through into it) or nothing (-1: every path
            // returned/goto'd/looped away). `cont` must also still be
            // unconsumed — a nested loop could have folded it into a
            // for-clause during the probe.
            if ((r == cont || r == -1) && !consumed_[cont]) {
                line("}");
                ++ifGotoCommits_;
                return true;
            }
            rollback();
            return false;
        };
        if (tryGuardedCont(F, T, ncond))
            return advance(T, stop, term.insnAddr);
        if (tryGuardedCont(T, F, cond))
            return advance(F, stop, term.insnAddr);

        // Fallback: conditional goto; the fallthrough path continues here and
        // the target is emitted (with a label) by the outer walk.
        line("if (" + cond + ") " + gotoTargetText(T), term.insnAddr);
        return advance(F, stop, term.insnAddr);
    }

    // True when T is loop machinery (header, pre-header, latch, or exit)
    // of a loop whose body contains `from`: an edge from->T is then a
    // break/continue (or init re-run), not a plain forward branch, so the
    // inverted-guard probe must not treat T as ordinary continuation code.
    bool loopMachineryEdge(int from, int T) const {
        for (const auto& [h, L] : loops_) {
            if (!L.body.count(from)) continue;
            if (T == h || T == L.preHeader || T == L.latch || T == L.exit)
                return true;
        }
        return false;
    }

    // True when block b belongs to a loop nested inside L (a back-edge loop
    // other than L whose header lies in L's body). Edges from such blocks to
    // consumed loop parts cannot be expressed as break/continue — those bind
    // the inner loop — so the enclosing loop must not take the for/do-while
    // form; the while/goto fallbacks label the parts correctly instead.
    bool inNestedLoop(int b, int h, const LoopRegion& L) const {
        for (const auto& [nh, NL] : loops_) {
            if (nh == h || !L.body.count(nh)) continue;
            if (NL.body.count(b)) return true;
        }
        return false;
    }

    // True when the loop will actually emit as `for (...)`: clean for-shape
    // plus assignment-only pre-header and latch clauses. emitSeq's
    // pre-header skip and emitLoop's for-branch must agree on this — a
    // pre-header consumed on forShape alone would lose its statements when
    // the clause check later fails.
    bool forEmittable(int h, const LoopRegion& L) const {
        int bodyStart = -1;
        std::string condOut;
        if (!forShape(h, L, bodyStart, condOut)) return false;
        const auto& pre = fn_.blocks[L.preHeader];
        const auto& latch = fn_.blocks[L.latch];
        if (latch.stmts.empty()) return false;
        for (const auto& s : pre.stmts)
            if (s.kind != StmtKind::Assign) return false;
        for (const auto& s : latch.stmts)
            if (s.kind != StmtKind::Assign) return false;
        // The `for` clause is only faithful with the canonical predecessor
        // shape: the header's ONLY predecessors are the pre-header (init)
        // and the latch (step). A second body->header backedge would print
        // `continue` (which runs the step) where the machine skipped it;
        // any other header predecessor is a multi-entry edge whose `goto`
        // would land before the `for` and re-run the init. Likewise every
        // latch predecessor must stay inside the loop body — an outside
        // edge would `goto` the position before `for (` and re-run init.
        if (rpreds_[h].size() != 2 ||
            !std::count(rpreds_[h].begin(), rpreds_[h].end(), L.preHeader) ||
            !std::count(rpreds_[h].begin(), rpreds_[h].end(), L.latch)) {
            return false;
        }
        // NB: a nested loop's normal exit edge to the latch is a legitimate
        // predecessor (it is sequential fall-through, not `continue outer`),
        // so nested-loop membership is NOT rejected here — only the
        // do-while header check below uses inNestedLoop.
        for (int p : rpreds_[L.latch])
            if (!L.body.count(p)) return false;
        return true;
    }

    bool forShape(int h, const LoopRegion& L, int& bodyStart,
                  std::string& condOut) const {
        if (L.preHeader < 0 || L.latch < 0 || L.exit < 0) return false;
        const BasicBlock& header = fn_.blocks[h];
        // For clean for-loop, header should have no statements (cond in term only).
        if (!header.stmts.empty()) return false;
        if (header.term.kind != TermKind::CondJump) return false;
        auto tIt = blockAt_.find(header.term.target);
        auto fIt = blockAt_.find(header.term.fallthrough);
        int T = tIt != blockAt_.end() ? tIt->second : -1;
        int F = fIt != blockAt_.end() ? fIt->second : -1;
        int exit = L.exit;
        // Determine body start: the fallthrough successor (the body block),
        // if it's not the same as the latch (step must be separate).
        if (T == exit && F != -1 && L.body.count(F)) {
            bodyStart = F;
        } else if (F == exit && T != -1 && L.body.count(T)) {
            bodyStart = T;
        } else {
            return false;
        }
        // The step (latch) must be a distinct block from the body.
        if (bodyStart == L.latch) return false;
        // Latch must have an unconditional jump back to header.
        const auto& latch = fn_.blocks[L.latch];
        if (latch.term.kind != TermKind::Jump ||
            !blockAt_.count(latch.term.target) ||
            blockAt_.at(latch.term.target) != h) {
            return false;
        }
        ExprPtr cond = tidyCond(header.term.cond);
        // The `for` condition is the body-entry test: when the exit edge is
        // the cond-true successor, the body runs on cond-false and the
        // printed condition must be negated (same polarity rule as `while`).
        if (T == exit) cond = negateCond(cond);
        condOut = ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_}.print(cond, 0);
        return true;
    }

    int emitLoop(int h, const LoopRegion& L, const std::set<int>& stop) {
        ScopedTimer timer(emitLoopMs_);
        const BasicBlock& header = fn_.blocks[h];
        std::set<int> innerStop = stop;
        innerStop.insert(h);
        if (L.exit != -1) innerStop.insert(L.exit);

        // Clean while: no header statements, exit condition at the top.
        bool clean = false;
        int inside = -1;
        std::string condText;
        if (header.stmts.empty() && header.term.kind == TermKind::CondJump && L.exit != -1) {
            auto tIt = blockAt_.find(header.term.target);
            auto fIt = blockAt_.find(header.term.fallthrough);
            const int T = tIt != blockAt_.end() ? tIt->second : -1;
            const int F = fIt != blockAt_.end() ? fIt->second : -1;
            if (T == L.exit && F != -1 && L.body.count(F)) {
                clean = true;
                inside = F;
                condText = ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_}.print(negateCond(tidyCond(header.term.cond)), 0);
            } else if (F == L.exit && T != -1 && L.body.count(T)) {
                clean = true;
                inside = T;
                condText = ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_}.print(tidyCond(header.term.cond), 0);
            }
        }

        // ------------------------------------------------------------------
        // For-loop induction-variable recovery.
        // Shape: pre-header (init) -> header (cond) -> body -> latch (step) -> header.
        // Only a clean, separable shape is recovered; otherwise fall back to `while`.
        // ------------------------------------------------------------------
        int forBody = -1;
        std::string forCond;
        // forEmittable adds the predecessor invariants forShape lacks
        // (header preds == {preHeader,latch}, latch preds inside body and
        // outside nested loops); emitSeq's pre-header skip and this branch
        // must agree or the init is emitted twice / continue skips the step.
        if (forEmittable(h, L) && forShape(h, L, forBody, forCond)) {
            const auto& pre = fn_.blocks[L.preHeader];
            const auto& latch = fn_.blocks[L.latch];
            // Only assignment statements can appear in the for-header clauses.
            // stmtText also renders `x = x + y` as `x += y`.
            auto assignText = [&](const Stmt& stmt, std::string& out) {
                if (stmt.kind != StmtKind::Assign) return false;
                std::string t = stmtText(stmt, elf_, types_, calleeTypes_, structs_, scalarObjs_, names_, slots_, arch_);
                if (!t.empty() && t.back() == ';') t.pop_back();
                out += t;
                return true;
            };
            std::string initText;
            // An empty preheader is fine: `for (; cond; step)` — decl-init or
            // earlier blocks already established the loop variables.
            bool initOk = true;
            const auto pdi = preDecls_.find(h);
            if (pdi != preDecls_.end()) {
                // Pass-3 promoted zero-drop pre-header assigns: every stmt
                // became a typed decl-init sharing the clause's
                // decl-specifier.
                for (size_t i = 0; i < pdi->second.size(); ++i) {
                    if (i != 0) initText += ", ";
                    const auto& [dreg, dexpr] = pdi->second[i];
                    ExprPrinter p{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_};
                    std::string rhs = p.print(dexpr, 0);
                    rhs = ptrObjAssignRhs(dexpr, rhs, types_, dreg, arch_);
                    rhs = ptrArithIntDstRhs(dexpr, rhs, p, types_, dreg, arch_);
                    // Only the first declarator carries the decl-specifier;
                    // every promoted assign shares the clause's type.
                    if (i == 0)
                        initText += typeName(types_, dreg, arch_) + " ";
                    initText += nameOfReg(dreg, names_, arch_) + " = " + rhs;
                }
            } else {
                for (size_t i = 0; i < pre.stmts.size() && initOk; ++i) {
                    if (i != 0) initText += ", ";
                    initOk = assignText(pre.stmts[i], initText);
                }
            }
            // Decl-inits planned by planForInits move into the for clause;
            // their declarations print uninitialized since every use is
            // dominated by this init.
            if (const auto pit = plannedForInits_.find(h);
                pit != plannedForInits_.end()) {
                // Typed decl-inits (`for (int32_t t1 = 1, t2 = 0; ...)`) are
                // only planned when the pre-header is statement-free and all
                // regs share a type — the first declarator carries the
                // decl-specifier, the rest are plain declarators. When
                // preDecls_ already opened the clause with a decl-specifier,
                // planned regs are additional declarators of the same type.
                bool typedDecl = pdi == preDecls_.end() &&
                                 !pit->second.empty() &&
                                 forDeclRegs_.count(pit->second.front().first);
                bool firstDecl = true;
                for (const auto& [reg, expr] : pit->second) {
                    if (!initText.empty()) initText += ", ";
                    if (typedDecl && firstDecl) {
                        initText += typeName(types_, reg, arch_) + " ";
                        firstDecl = false;
                    }
                    ExprPrinter p{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_};
                    std::string rhs = p.print(expr, 0);
                    rhs = ptrObjAssignRhs(expr, rhs, types_, reg, arch_);
                    rhs = ptrArithIntDstRhs(expr, rhs, p, types_, reg, arch_);
                    initText += nameOfReg(reg, names_, arch_) + " = " + rhs;
                }
            }
            std::string stepText;
            bool stepOk = !latch.stmts.empty();
            for (size_t i = 0; i < latch.stmts.size() && stepOk; ++i) {
                if (i != 0) stepText += ", ";
                stepOk = assignText(latch.stmts[i], stepText);
            }

            if (initOk && stepOk) {
                consumed_[L.preHeader] = true;
                consumed_[L.latch] = true;
                consumed_[h] = true;
                // The init/step text is folded into the `for (...)` header, so
                // these blocks emit no body of their own; still record positions
                // so a goto targeting them can be labeled (before the `for`).
                blockPos_[L.preHeader] = out_.size();
                blockPos_[L.latch] = out_.size();
                blockPos_[h] = out_.size();
                clauseOwner_[L.preHeader] = h;
                clauseOwner_[L.latch] = h;
                clauseOwner_[h] = h;
                ctx_.push_back({h, L.exit, &L.body, L.latch, &L.exits});
                line("for (" + initText + "; " + forCond + "; " + stepText + ") {",
                     header.term.insnAddr);
                depth_++;
                emitSeq(forBody, innerStop);
                // A trailing `continue;` is implied by falling off the body.
                const std::string tail = std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
                if (out_.size() >= tail.size() && out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
                    out_.erase(out_.size() - tail.size());
                    dropMarksFrom(out_.size());
                }
                emitContLabel(h);
                depth_--;
                line("}");
                ctx_.pop_back();
                return advance(L.exit, stop, header.term.insnAddr);
            }
        }

        // Rotated do-while: the header fuses body statements with a bottom
        // exit test — `header stmts; if (exitCond) goto exit; <body>; goto
        // header`. Emits `do { ... } while (contCond);` where contCond is the
        // non-exit edge's condition. Requires exactly one successor to be the
        // loop exit and the other to stay inside the body.
        if (!clean && L.exit != -1 && header.term.kind == TermKind::CondJump) {
            auto tIt = blockAt_.find(header.term.target);
            auto fIt = blockAt_.find(header.term.fallthrough);
            const int T = tIt != blockAt_.end() ? tIt->second : -1;
            const int F = fIt != blockAt_.end() ? fIt->second : -1;
            const bool tExit = T == L.exit, fExit = F == L.exit;
            if (tExit != fExit) {
                const int bodyNext = tExit ? F : T;
                // Sound when the body is the header's own statements
                // (self-loop) or when every block between the exit test and
                // the back-edge is statement-free — then statements+check
                // still keep their machine order per iteration. A body with
                // real statements would move the exit test after them: the
                // check gates the wrong iteration (off by one) and reads
                // post-body register values — fill's counter check emitted
                // `while (ptr)` and never terminated.
                auto emptyLatchPath = [&](int start) {
                    std::vector<int> stack{start};
                    std::unordered_set<int> seen;
                    while (!stack.empty()) {
                        const int b = stack.back();
                        stack.pop_back();
                        if (b == h) return true;
                        if (b < 0 || b >= static_cast<int>(fn_.blocks.size()) ||
                            !seen.insert(b).second)
                            continue;
                        const BasicBlock& bb = fn_.blocks[b];
                        if (!bb.stmts.empty() || bb.term.kind != TermKind::Jump)
                            return false;
                        const auto it = blockAt_.find(bb.term.target);
                        if (it == blockAt_.end()) return false;
                        stack.push_back(it->second);
                    }
                    return false;
                };
                // Every in-body predecessor of the header must be the single
                // stmt-free latch tail validated by emptyLatchPath (or the
                // header itself for a self-loop). Any other back-edge would
                // emit continue/goto whose C semantics run the exit test
                // BEFORE header.stmts — the machine runs the statements
                // first — and an edge from inside a nested loop cannot be
                // expressed as continue at all.
                int headerPreds = 0, headerPred = -1;
                for (int p : rpreds_[h])
                    if (L.body.count(p)) { ++headerPreds; headerPred = p; }
                bool headerPredsOk = false;
                if (headerPreds == 1) {
                    if (headerPred == h) {
                        headerPredsOk = (bodyNext == h);
                    } else {
                        const BasicBlock& tp = fn_.blocks[headerPred];
                        headerPredsOk =
                            tp.stmts.empty() &&
                            tp.term.kind == TermKind::Jump &&
                            blockAt_.count(tp.term.target) &&
                            blockAt_.at(tp.term.target) == h &&
                            !inNestedLoop(headerPred, h, L);
                    }
                }
                const bool doWhileOk =
                    headerPredsOk &&
                    (bodyNext == h ||
                     (bodyNext >= 0 && L.body.count(bodyNext) &&
                      emptyLatchPath(bodyNext)));
                if (bodyNext >= 0 && doWhileOk &&
                    (bodyNext == h || L.body.count(bodyNext))) {
                    ExprPtr cont = tidyCond(header.term.cond);
                    if (tExit) cont = negateCond(cont);  // exit on true
                    consumed_[h] = true;
                    blockPos_[h] = out_.size();
                    ctx_.push_back({h, L.exit, &L.body, -1, &L.exits});
                    line("do {");
                    depth_++;
                    emitStmts(h);
                    if (bodyNext != h) emitSeq(bodyNext, innerStop);
                    // A trailing top-level `continue;` is implied by falling
                    // off the body.
                    const std::string tail =
                        std::string(static_cast<size_t>(depth_) * 2, ' ') +
                        "continue;\n";
                    if (out_.size() >= tail.size() &&
                        out_.compare(out_.size() - tail.size(), tail.size(),
                                     tail) == 0) {
                        out_.erase(out_.size() - tail.size());
                        dropMarksFrom(out_.size());
                    }
                    emitContLabel(h);
                    depth_--;
                    line("} while (" +
                         ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_}.print(cont, 0) + ");",
                         header.term.insnAddr);
                    ctx_.pop_back();
                    return advance(L.exit, stop, header.term.insnAddr);
                }
            }
        }

        // Split-condition while: the header performs the zero-trip entry
        // check (`if (!c) goto latch`) and a dedicated latch block performs
        // the back-edge check (`if (c) goto h; goto exit`) — together
        // `while (c) { body }` (zpend shape). Requires empty header/latch
        // (their statements would have to move inside the body), the
        // latch's only in-body predecessors to be the header plus a single
        // unconditional tail block (no mid-body edge may skip to the
        // back-edge check), and the two conditions to match up to
        // commutativity. Re-evaluating the condition at both checks is
        // harmless: the latch->header edge carries no statements, so the
        // second evaluation always observes the value the first approved.
        if (!clean && L.exit != -1 && header.term.kind == TermKind::CondJump &&
            header.stmts.empty()) {
            auto tIt = blockAt_.find(header.term.target);
            auto fIt = blockAt_.find(header.term.fallthrough);
            const int T = tIt != blockAt_.end() ? tIt->second : -1;
            const int F = fIt != blockAt_.end() ? fIt->second : -1;
            static const auto commutative = [](BinOp op) {
                switch (op) {
                    case BinOp::Add: case BinOp::Mul: case BinOp::MulH:
                    case BinOp::MulHU: case BinOp::And: case BinOp::Or:
                    case BinOp::Xor: case BinOp::Eq: case BinOp::Ne:
                        return true;
                    default: return false;
                }
            };
            const std::function<bool(const ExprPtr&, const ExprPtr&)>
                sameCond = [&](const ExprPtr& a, const ExprPtr& b) -> bool {
                if (sameExpr(a, b)) return true;
                return a && b && a->kind == Expr::Kind::Bin &&
                       b->kind == Expr::Kind::Bin && a->binOp == b->binOp &&
                       commutative(a->binOp) && sameExpr(a->lhs, b->rhs) &&
                       sameExpr(a->rhs, b->lhs);
            };
            const auto tryLatch = [&](int X) -> bool {
                if (X < 0 || X == h || X == L.exit || !L.body.count(X))
                    return false;
                const BasicBlock& lb = fn_.blocks[X];
                if (lb.term.kind != TermKind::CondJump || !lb.stmts.empty())
                    return false;
                auto lt = blockAt_.find(lb.term.target);
                auto lf = blockAt_.find(lb.term.fallthrough);
                const int LT = lt != blockAt_.end() ? lt->second : -1;
                const int LF = lf != blockAt_.end() ? lf->second : -1;
                if (!((LT == h && LF == L.exit) || (LF == h && LT == L.exit)))
                    return false;
                // Preds of X: the header plus exactly one in-body tail block
                // whose sole successor is X.
                int tails = 0;
                for (int p : rpreds_[X]) {
                    if (p == h) continue;
                    if (!L.body.count(p)) return false;
                    if (rsucc_[p].size() != 1 || rsucc_[p][0] != X)
                        return false;
                    ++tails;
                }
                return tails == 1;
            };
            for (int ori = 0; ori < 2 && !clean; ++ori) {
                const int B = ori == 0 ? T : F;
                const int X = ori == 0 ? F : T;
                if (B < 0 || B == h || B == X || B == L.exit ||
                    !L.body.count(B) || !tryLatch(X))
                    continue;
                const BasicBlock& lb = fn_.blocks[X];
                const bool bTrue = ori == 0;   // B is the true edge of h
                const bool hBack = lb.term.target == fn_.blocks[h].start;
                ExprPtr proceed = tidyCond(header.term.cond);
                if (!bTrue) proceed = negateCond(proceed);
                ExprPtr cont = tidyCond(lb.term.cond);
                if (!hBack) cont = negateCond(cont);
                if (!sameCond(proceed, cont)) continue;

                std::set<int> innerStopX = innerStop;
                innerStopX.insert(X);
                consumed_[h] = true;
                consumed_[X] = true;
                blockPos_[h] = out_.size();
                blockPos_[X] = out_.size();
                ctx_.push_back({h, L.exit, &L.body, -1, &L.exits});
                ExprPrinter printer{types_, &elf_, structs_, scalarObjs_, names_, slots_, arch_};
                line("while (" + printer.print(proceed, 0) + ") {",
                     header.term.insnAddr);
                depth_++;
                emitSeq(B, innerStopX);
                const std::string tail =
                    std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
                if (out_.size() >= tail.size() &&
                    out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
                    out_.erase(out_.size() - tail.size());
                    dropMarksFrom(out_.size());
                }
                emitContLabel(h);
                depth_--;
                line("}");
                ctx_.pop_back();
                return advance(L.exit, stop, header.term.insnAddr);
            }
        }

        consumed_[h] = true;
        blockPos_[h] = out_.size();
        ctx_.push_back({h, L.exit, &L.body, -1, &L.exits});
        line(clean ? "while (" + condText + ") {" : "while (1) {",
             header.term.insnAddr);
        depth_++;
        emitSeq(clean ? inside : h, innerStop);
        // A trailing top-level `continue;` is implied by falling off the body.
        const std::string tail = std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
        if (out_.size() >= tail.size() && out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
            out_.erase(out_.size() - tail.size());
            dropMarksFrom(out_.size());
        }
        emitContLabel(h);
        depth_--;
        line("}");
        ctx_.pop_back();

        if (L.exit == -1) return -1;
        return advance(L.exit, stop, header.term.insnAddr);
    }
};


// Count the integer/FP ABI parameter slots a non-variadic callee prototype
// occupies. This mirrors callText's consistency clamp: regTypes is the
// authoritative register-keyed shape, while override/legacy entries that only
// carry the flat params vector still count as integer parameters.
static void calleeAbiParamCounts(const CalleeTypes::Info& info,
                                 const ArchInfo& arch,
                                 size_t& intParams, size_t& fpParams) {
    intParams = 0;
    fpParams = 0;
    for (const auto& kv : info.regTypes) {
        if (arch.regs.isFp(kv.first))
            ++fpParams;
        else
            ++intParams;
    }
    if (intParams == 0 && info.regTypes.empty() && !info.params.empty())
        intParams = info.params.size();
}

class Emitter {
public:
    Emitter(Function& fn, const ProgramView& elf, bool structure,
            const std::unordered_map<Addr, std::string>* callReturns = nullptr,
            const std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>* callParams = nullptr,
            const TypeOverrides* typeOverrides = nullptr,
            const ScalarObjectMap* scalarObjs = nullptr,
            const StructOverrides* structOverrides = nullptr,
            const FnRegNames* regNames = nullptr,
            const FnFrameSlots* frameSlots = nullptr,
            const FnSourceLocs* sourceLocs = nullptr,
            const FnLineMarks* lineMarks = nullptr,
            const ArchInfo& arch = rv32Arch(),
            const FnComments* comments = nullptr,
            const FnInlineMarks* inlineMarks = nullptr,
            const RustFingerprint* rustFp = nullptr,
            const DwarfTypes* dwarfTypes = nullptr,
            const EhFrameInfo* ehInfo = nullptr,
            std::function<void(std::string_view)> progress = nullptr,
            const CalleeTypes* sharedCalleeTypes = nullptr,
            CallArityCache* arityCache = nullptr)
        : fn_(fn), elf_(elf), structure_(structure), scalarObjs_(scalarObjs),
          arch_(arch), rustFp_(rustFp), dwarfTypes_(dwarfTypes),
          progress_(progress) {
        if (comments) {
            const auto cit = comments->find(fn_.address);
            if (cit != comments->end()) fnComments_ = &cit->second;
        }
        if (regNames) {
            const auto nit = regNames->find(fn_.address);
            if (nit != regNames->end()) names_ = &nit->second;
        }
        if (frameSlots) {
            const auto sit = frameSlots->find(fn_.address);
            if (sit != frameSlots->end()) slots_ = &sit->second;
        }
        if (sourceLocs) {
            const auto sit = sourceLocs->find(fn_.address);
            if (sit != sourceLocs->end()) srcLoc_ = &sit->second;
        }
        if (lineMarks) {
            const auto lit = lineMarks->find(fn_.address);
            if (lit != lineMarks->end()) lineMarks_ = &lit->second;
        }
        if (inlineMarks) {
            const auto iit = inlineMarks->find(fn_.address);
            if (iit != inlineMarks->end()) inlineMarks_ = &iit->second;
        }
        if (ehInfo) ehFde_ = ehInfo->fdeFor(fn_.address);
        const auto ctorStage = [&](const char* name, const auto& run) {
            if (!progress_ || !emitDetailProgressEnabled()) {
                run();
                return;
            }
            const auto started = std::chrono::steady_clock::now();
            run();
            const double ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - started).count();
            progress_("emit detail " + fn_.name + " ctor-" + name +
                      " ms=" + std::to_string(ms));
        };
        if (arityCache)
            detail::prepareCallsWithCache(fn_, elf_, *arityCache, arch_);
        else
            prepareCalls(fn_, elf_, arch_);
        for (const auto& block : fn_.blocks) blockAt_[block.start] = block.id;
        // Call-site argument casts must honor the same --type/DWARF
        // overrides the program-wide prototype pass applies, or callers
        // can cast to a different signature than the callee declares.
        calleeTypes_.overrides = typeOverrides;
        calleeTypes_.arch = &arch_;
        calleeTypes_.rustFp = rustFp;
        calleeTypes_.arityCache = arityCache;
        // emitProgram resolves direct callees while building its shared
        // interprocedural feedback maps, before emitter construction becomes
        // parallel. Seed the entries this function can call into the local
        // cache. Do not expose sharedCalleeTypes->programFunctions to the
        // local lazy cache here: those pointers refer to functions other
        // emitter workers are still mutating. The serially recovered entries
        // are safe to copy; a rare newly exposed target may stay unknown
        // until final program adoption, which is conservative and race-free.
        if (sharedCalleeTypes) {
            const auto seed = [&](Addr addr) {
                // Never seed this function's own entry: the shared cache was
                // computed before constructor-time canonicalization. The
                // constructor publishes its final self-signature below.
                if (addr == fn_.address) return;
                const auto it = sharedCalleeTypes->infos.find(addr);
                if (it != sharedCalleeTypes->infos.end())
                    calleeTypes_.infos.emplace(addr, it->second);
            };
            if (callReturns)
                for (const auto& [addr, type] : *callReturns) seed(addr);
            if (callParams)
                for (const auto& [addr, types] : *callParams) seed(addr);
            std::unordered_set<Addr> blockStarts;
            for (const auto& b : fn_.blocks) blockStarts.insert(b.start);
            const auto seedTarget = [&](Addr target, bool leaves) {
                if (leaves) seed(target);
            };
            for (const auto& b : fn_.blocks) {
                for (const auto& st : b.stmts)
                    if (st.kind == StmtKind::Call && st.callee &&
                        st.callee->kind == Expr::Kind::Imm)
                        seed(static_cast<Addr>(st.callee->imm));
                const Terminator& t = b.term;
                if (t.kind == TermKind::TailCall)
                    seedTarget(t.target, true);
                if ((t.kind == TermKind::Jump || t.kind == TermKind::CondJump) &&
                    !blockStarts.count(t.target))
                    seedTarget(t.target, true);
                if (t.kind == TermKind::CondJump &&
                    !blockStarts.count(t.fallthrough))
                    seedTarget(t.fallthrough, true);
            }
            // Frozen snapshot fallback for targets the serial scan recovered
            // but the seeds above did not copy (the constructor's transforms
            // can expose new direct targets, and seeded resolutions recurse
            // into transitive callees). emitProgram never mutates the shared
            // cache once emitter construction becomes parallel, so concurrent
            // reads are race-free. The emitter's own entry is excluded: its
            // shared entry predates constructor-time canonicalization.
            calleeTypes_.sharedInfos = &sharedCalleeTypes->infos;
            calleeTypes_.sharedExclude = fn_.address;
        }
        // Before signature recovery, make direct call sites agree with the
        // best callee prototype information available to this emitter. The
        // printer already treats a non-variadic prototype as authoritative;
        // reflecting that shape in the IR is what lets analyzeSignature see
        // padded/missing argument slots as live-in ABI reads (rather than
        // printing undeclared ABI registers or losing a true parameter).
        // Unknown and variadic callees intentionally keep prepareCalls'
        // conservative watermark.
        const auto clampDirectCallToPrototype = [&](Addr target, int& intArgs,
                                                    int& fpArgs,
                                                    std::vector<ExprPtr>* args) {
            const CalleeTypes::Info* info = calleeTypes_.info(elf_, target);
            if (!info || !info->ok || info->variadic) return;
            size_t intParams = 0, fpParams = 0;
            calleeAbiParamCounts(*info, arch_, intParams, fpParams);
            intArgs = static_cast<int>(std::min<int>(
                static_cast<int>(intParams), 8));
            fpArgs = static_cast<int>(std::min<int>(
                static_cast<int>(fpParams), 8));
            if (args) {
                const size_t count = static_cast<size_t>(
                    std::clamp(intArgs, 0, 8));
                if (args->size() > count) args->resize(count);
            }
        };
        for (auto& b : fn_.blocks) {
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind == Expr::Kind::Imm)
                    clampDirectCallToPrototype(static_cast<Addr>(s.callee->imm),
                                               s.argCount, s.fpArgCount,
                                               &s.args);
            }
            Terminator& t = b.term;
            if (t.kind == TermKind::TailCall)
                clampDirectCallToPrototype(t.target, t.argCount, t.fpArgCount,
                                           nullptr);
            if ((t.kind == TermKind::Jump || t.kind == TermKind::CondJump) &&
                !blockAt_.count(t.target))
                clampDirectCallToPrototype(t.target, t.argCount, t.fpArgCount,
                                           nullptr);
            if (t.kind == TermKind::CondJump && !blockAt_.count(t.fallthrough))
                clampDirectCallToPrototype(t.fallthrough, t.argCount,
                                           t.fpArgCount, nullptr);
        }
        ctorStage("analyze-signature", [&] { sig_ = analyzeSignature(fn_, arch_); });
        override_ = findOverride(typeOverrides, fn_.address);
        // A `void` override flips the whole emission path to the void
        // convention (bare `return;`, void prototype) just like an
        // inferred void signature.
        if (override_ && !override_->returnsValue) sig_.returnsValue = false;
        // Void-callee tail calls emit `f(); return a0;` — declare a0 when
        // nothing else does (analyzeSignature can't see callee voidness).
        // FP returns use `return fa0` instead.
        const uint32_t retReg = sig_.fpReturn ? arch_.conv.fpRetReg
                                              : arch_.conv.retReg;
        if (sig_.returnsValue &&
            std::find(sig_.params.begin(), sig_.params.end(), retReg) ==
                sig_.params.end() &&
            std::find(sig_.locals.begin(), sig_.locals.end(), retReg) ==
                sig_.locals.end() &&
            voidTailCallNeedsA0(fn_, elf_, &calleeTypes_)) {
            sig_.locals.push_back(retReg);
        }
        // Syscall helpers name their number register plus only the proven
        // live argument prefix (ignored slots print as zero). Declare the
        // union required by all syscall sites in the function; params
        // already count as declared.
        {
            int rvSyscallMaxArgs = -2;   // -2: no ecall; unknown arity widens to 6
            int x64SyscallMaxArgs = -2;  // -2: no syscall; unknown arity widens to 6
            int a64SyscallMaxArgs = -2;  // -2: no svc; unknown arity widens to 6
            for (const auto& b : fn_.blocks)
                for (const auto& s : b.stmts) {
                    if (s.kind != StmtKind::Syscall) continue;
                    if (s.syscallNum == kScRvEcall) {
                        const int count = s.syscallArgCount < 0 ? 6 : s.syscallArgCount;
                        rvSyscallMaxArgs = std::max(rvSyscallMaxArgs, count);
                    }
                    if (s.syscallNum == kScX64Syscall) {
                        const int count = s.syscallArgCount < 0 ? 6 : s.syscallArgCount;
                        x64SyscallMaxArgs = std::max(x64SyscallMaxArgs, count);
                    }
                    if (s.syscallNum == kScA64Syscall) {
                        const int count = s.syscallArgCount < 0 ? 6 : s.syscallArgCount;
                        a64SyscallMaxArgs = std::max(a64SyscallMaxArgs, count);
                    }
                }
            if (rvSyscallMaxArgs >= 0) {
                // dc_ecall always names a7, plus a0..a{count-1}. a6 is not
                // a Linux syscall input register and is never in the helper.
                static const uint32_t kSyscallArgIds[] =
                    {rv::A7, rv::A0, rv::A1, rv::A2, rv::A3, rv::A4, rv::A5};
                for (uint32_t i = 0; i < 7; ++i) {
                    if (i != 0 && static_cast<int>(i) > rvSyscallMaxArgs) continue;
                    const uint32_t r = kSyscallArgIds[i];
                    const bool isParam =
                        std::find(sig_.params.begin(), sig_.params.end(), r) !=
                        sig_.params.end();
                    if (!isParam &&
                        std::find(sig_.locals.begin(), sig_.locals.end(), r) ==
                            sig_.locals.end())
                        sig_.locals.push_back(r);
                }
            }
            if (x64SyscallMaxArgs >= 0) {
                // dc_x64_syscall always names rax, plus only the proven live
                // argument prefix (ignored slots print as zero). Declare the
                // union required by all syscall sites in the function.
                static const uint32_t kSyscallArgIds[] = {1, 8, 7, 3, 11, 9, 10};
                for (uint32_t i = 0; i < 7; ++i) {
                    if (i != 0 && static_cast<int>(i) > x64SyscallMaxArgs) continue;
                    const uint32_t r = kSyscallArgIds[i];
                    const bool isParam =
                        std::find(sig_.params.begin(), sig_.params.end(), r) !=
                        sig_.params.end();
                    if (!isParam &&
                        std::find(sig_.locals.begin(), sig_.locals.end(), r) ==
                            sig_.locals.end())
                        sig_.locals.push_back(r);
                }
            }
            if (a64SyscallMaxArgs >= 0) {
                // dc_a64_syscall always names x8, plus only the proven live
                // argument prefix (ignored slots print as zero). Declare the
                // union required by all syscall sites in the function.
                static const uint32_t kSyscallArgIds[] = {9, 1, 2, 3, 4, 5, 6};
                for (uint32_t i = 0; i < 7; ++i) {
                    if (i != 0 && static_cast<int>(i) > a64SyscallMaxArgs) continue;
                    const uint32_t r = kSyscallArgIds[i];
                    const bool isParam =
                        std::find(sig_.params.begin(), sig_.params.end(), r) !=
                        sig_.params.end();
                    if (!isParam &&
                        std::find(sig_.locals.begin(), sig_.locals.end(), r) ==
                            sig_.locals.end())
                        sig_.locals.push_back(r);
                }
            }
        }
        // Known direct-callee prototypes are authoritative at call sites:
        // emit's consistency layer pads missing argument slots with the ABI
        // register the callee would observe. Those padded registers may have
        // no other use in the caller (arity refinement originally under-
        // approximated the watermark), so declare them as locals here.
        const auto declarePrototypeArgs = [&](Addr calleeAddr,
                                               int observedIntArgs,
                                               int observedFpArgs) {
            const auto* info = calleeTypes_.info(elf_, calleeAddr);
            size_t intParams = 0;
            size_t fpParams = 0;
            if (!info || !info->ok || info->variadic) {
                intParams = static_cast<size_t>(
                    std::max(0, observedIntArgs));
                fpParams = static_cast<size_t>(
                    std::max(0, observedFpArgs));
            } else if (!info->variadic) {
            for (const auto& kv : info->regTypes)
                if (!arch_.regs.isFp(kv.first)) ++intParams;
            if (intParams == 0 && info->regTypes.empty() &&
                !info->params.empty())
                intParams = info->params.size();
            }
            for (size_t i = 0; i < intParams && i < 8; ++i) {
                const uint32_t r = arch_.conv.intArgRegAt(static_cast<int>(i));
                if (std::find(sig_.params.begin(), sig_.params.end(), r) ==
                        sig_.params.end() &&
                    std::find(sig_.locals.begin(), sig_.locals.end(), r) ==
                        sig_.locals.end())
                    sig_.locals.push_back(r);
            }
            if (info && info->ok && !info->variadic) {
                for (const auto& kv : info->regTypes)
                    if (arch_.regs.isFp(kv.first)) ++fpParams;
            }
            for (size_t i = 0; i < fpParams && i < 8; ++i) {
                const uint32_t r = arch_.conv.fpArgRegAt(static_cast<int>(i));
                if (std::find(sig_.params.begin(), sig_.params.end(), r) ==
                        sig_.params.end() &&
                    std::find(sig_.locals.begin(), sig_.locals.end(), r) ==
                        sig_.locals.end())
                    sig_.locals.push_back(r);
            }
        };
        std::unordered_set<Addr> blockStarts;
        for (const auto& b : fn_.blocks) blockStarts.insert(b.start);
        for (const auto& b : fn_.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind == Expr::Kind::Imm)
                    declarePrototypeArgs(static_cast<Addr>(s.callee->imm),
                                           s.argCount, s.fpArgCount);
            }
            const Terminator& t = b.term;
            if (t.kind == TermKind::TailCall)
                declarePrototypeArgs(t.target, t.argCount, t.fpArgCount);
            if ((t.kind == TermKind::Jump || t.kind == TermKind::CondJump) &&
                !blockStarts.count(t.target))
                declarePrototypeArgs(t.target, t.argCount, t.fpArgCount);
            if (t.kind == TermKind::CondJump &&
                !blockStarts.count(t.fallthrough))
                declarePrototypeArgs(t.fallthrough, t.argCount, t.fpArgCount);
        }
        ctorStage("infer-reg-types", [&] {
            types_ = inferRegTypes(fn_, callReturns, callParams, nullptr, arch_, rustFp_);
        });
        // Authoritative param types (--type / DWARF) also type the ABI
        // registers in the body: the signature already declares them, so
        // dereference forms and p[i] indexing must agree with it.
        if (override_ && override_->hasParams) {
            for (size_t i = 0; i < override_->params.size() && i < 8; ++i)
                if (!override_->params[i].empty())
                    // Canonicalize named spellings (`Point *` ->
                    // `struct Point *`) so body casts print the same
                    // spelling the signature does.
                    types_[arch_.conv.intArgRegAt(static_cast<int>(i))] =
                        dwarfTypeSpelling(dwarfTypes_,
                                          override_->params[i]);
        }
        // sret: a0 is the hidden struct-return pointer — the function
        // returns void and a0 prints as `sret` unless a DWARF name exists.
        // Skipped under --type/DWARF overrides, which stay authoritative.
        if (!override_ && sig_.returnsValue &&
            detectSretReturn(fn_, sig_, &types_, arch_)) {
            sig_.returnsValue = false;
            ownNames_ = names_ ? *names_ : RegNames{};
            if (!ownNames_.count(arch_.conv.intArgRegAt(0)))
                ownNames_[arch_.conv.intArgRegAt(0)] = "sret";
            names_ = &ownNames_;
        }
        // Recursive tail calls query the callee cache while the body is
        // emitted. The generic recursion guard intentionally reports an
        // in-progress SCC as unknown, but at this point the constructor has
        // already recovered the exact final signature/types used by the
        // definition. Publish that final self-signature locally so direct
        // recursive calls are clamped/cast against the same prototype the
        // file emits instead of against a stale pre-transform analysis.
        {
            CalleeTypes::Info self;
            self.ok = true;
            self.returnsValue = override_ ? override_->returnsValue
                                          : sig_.returnsValue;
            self.variadic = override_ ? override_->variadic : sig_.variadic;
            self.retType = self.returnsValue
                ? (sig_.fpReturn ? std::string("double")
                                 : scalarType(typeName(
                                       &types_, arch_.conv.retReg, arch_)))
                : std::string("void");
            if (override_ && override_->hasRetType)
                self.retType = scalarType(dwarfTypeSpelling(
                    dwarfTypes_, override_->retType));
            if (override_ && override_->hasParams) {
                for (size_t pi = 0; pi < override_->params.size() && pi < 8; ++pi) {
                    const uint32_t r = arch_.conv.intArgRegAt(static_cast<int>(pi));
                    const std::string pt = dwarfTypeSpelling(
                        dwarfTypes_, override_->params[pi]);
                    self.params.push_back(pt);
                    self.regTypes[r] = pt;
                }
            } else {
                for (uint32_t r : sig_.params) {
                    const std::string pt = arch_.regs.isFp(r)
                        ? std::string("double")
                        : typeName(&types_, r, arch_);
                    self.params.push_back(pt);
                    self.regTypes[r] = pt;
                }
            }
            calleeTypes_.infos[fn_.address] = std::move(self);
        }
        const std::unordered_map<uint32_t, StructOverride>* fnStructs = nullptr;
        if (structOverrides) {
            const auto sit = structOverrides->find(fn_.address);
            if (sit != structOverrides->end()) fnStructs = &sit->second;
        }
        ctorStage("recover-structs", [&] {
            structs_ = recoverStructs(fn_, &types_, fnStructs, arch_);
        });
        ctorStage("recover-bitfields", [&] {
            recoverBitfields(fn_, structs_, slots_, arch_);
        });
        ctorStage("recover-frame-structs", [&] { recoverFrameStructs(); });
        ctorStage("compute-order", [&] { computeOrder(); });
        // Dense-switch enum recovery runs last: prepareCalls above has
        // finalized the switch case lists this scans.
        ctorStage("recover-switch-enums", [&] { switchEnums_ = recoverSwitchEnums(fn_); });
    }

    // Groups promoted frame-slot pseudo-registers (0x100 + depth, printed
    // `local_N`) into inferred aggregates. A maximal run of slots at
    // consecutive 4-byte depths with at least two members becomes one packed
    // struct; member registers print as `<var>.f_<off>` through the merged
    // name map and leave sig_.locals so no scalar declaration is emitted
    // for them. DWARF always wins: functions with DWARF frame slots and
    // registers already named through regNames are never regrouped. Member
    // registers keep their inferred type, so pointer-typed slots stay
    // pointers. Single slots and gapped runs stay scalar `local_N`.
    void recoverFrameStructs() {
        frameStructs_.clear();
        frameMemberNames_.clear();
        if (slots_ && !slots_->empty()) return;

        std::vector<uint32_t> depths;
        for (uint32_t r : sig_.locals) {
            if (r < 0x100 || r > 0x100 + 1024) continue;
            if (names_ && names_->find(r) != names_->end()) continue;
            depths.push_back(r - 0x100);
        }
        if (depths.size() < 2) return;
        std::sort(depths.begin(), depths.end());

        std::unordered_set<std::string> usedNames;
        if (names_)
            for (const auto& [r, nm] : *names_) usedNames.insert(nm);

        std::unordered_set<uint32_t> memberRegs;
        for (size_t i = 0; i < depths.size();) {
            size_t j = i + 1;
            while (j < depths.size() && depths[j] == depths[j - 1] + 4) ++j;
            if (j - i >= 2) {
                std::string var;
                for (int k = 0;; ++k) {
                    var = k == 0 ? "s" : "s_" + std::to_string(k);
                    if (!usedNames.count(var)) break;
                }
                usedNames.insert(var);
                FrameStructDef fs;
                fs.var = var;
                fs.tag = "S_frame_" + std::to_string(depths[i]);
                const int64_t base = depths[i];
                for (size_t k = i; k < j; ++k) {
                    const uint32_t reg = 0x100 + depths[k];
                    FrameStructMember m;
                    m.reg = reg;
                    m.off = depths[k] - base;
                    m.ctype = typeName(&types_, reg, arch_);
                    m.name = "f_" + std::to_string(m.off);
                    memberRegs.insert(reg);
                    frameMemberNames_[reg] = var + "." + m.name;
                    fs.members.push_back(std::move(m));
                }
                frameStructs_.push_back(std::move(fs));
            }
            i = j;
        }
        if (frameStructs_.empty()) return;
        sig_.locals.erase(
            std::remove_if(sig_.locals.begin(), sig_.locals.end(),
                           [&](uint32_t r) { return memberRegs.count(r) != 0; }),
            sig_.locals.end());
        // Member registers print through the same name channel DWARF param
        // names use, so every read/write site (`s.f_0 = ...`, `x + s.f_4`)
        // needs no special casing.
        ownNames_ = names_ ? *names_ : RegNames{};
        for (const auto& [r, nm] : frameMemberNames_) ownNames_[r] = nm;
        names_ = &ownNames_;
    }

    // Local declarations initialize every local, so a leading `dst = <expr>`
    // in the entry block can move into the declaration itself when dst has
    // no earlier read or definition — the decl-init plays the role of that
    // first def. The expr must evaluate identically at function entry: it
    // cannot read dst, no earlier entry stmt may redefine a register it
    // reads, every local it reads must be declared before dst, and an
    // impure expr (containing a load) requires no intervening
    // store/call/syscall. Registers defined by folded assigns count as
    // defined at position 0, so later candidates may read them.
    void foldEntryConstInits() {
        declInitExprs_.clear();
        if (fn_.blocks.empty() || sig_.locals.empty()) return;
        const std::unordered_set<uint32_t> locals(sig_.locals.begin(), sig_.locals.end());
        std::unordered_map<uint32_t, size_t> localIdx;
        for (size_t i = 0; i < sig_.locals.size(); ++i) localIdx[sig_.locals[i]] = i;
        BasicBlock* entry = nullptr;
        for (auto& b : fn_.blocks)
            if (b.id == fn_.entry) { entry = &b; break; }
        if (!entry) return;
        std::unordered_set<uint32_t> seen;
        std::unordered_set<uint32_t> definedEarly;
        bool memBarrier = false;
        std::vector<size_t> drop;
        for (size_t k = 0; k < entry->stmts.size(); ++k) {
            const Stmt& s = entry->stmts[k];
            bool folded = false;
            if (s.kind == StmtKind::Assign && locals.count(s.dst) &&
                s.value && !seen.count(s.dst)) {
                std::unordered_set<uint32_t> ereads;
                collectReads(s.value, ereads);
                bool ok = !ereads.count(s.dst) &&
                          !(memBarrier && !isPure(s.value));
                // Architectural 128-bit vector registers must NOT fold the
                // first assignment into the scalar declaration: the
                // declaration initializer prints through plain print() and
                // cannot initialize the high-half companion, while the body
                // assignment path (vtmp) splits both lanes exactly.
                if ((arch_.id == ArchId::X64 || arch_.id == ArchId::AARCH64) &&
                    arch_.regs.isFp(s.dst))
                    ok = false;
                for (uint32_t r : ereads) {
                    if (!ok) break;
                    if (definedEarly.count(r)) { ok = false; break; }
                    const auto li = localIdx.find(r);
                    if (li != localIdx.end() && li->second >= localIdx[s.dst]) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    declInitExprs_[s.dst] = s.value;
                    drop.push_back(k);
                    folded = true;
                }
            }
            std::unordered_set<uint32_t> reads;
            collectStmtReadsAll(s, reads);
            seen.insert(reads.begin(), reads.end());
            switch (s.kind) {
                case StmtKind::Assign:
                    seen.insert(s.dst);
                    if (!folded) definedEarly.insert(s.dst);
                    break;
                case StmtKind::Call:
                case StmtKind::Syscall: {
                    // Emitted-C locals survive calls, but the IR models arg
                    // regs as clobbered; treat every clobbered register as
                    // defined to stay safe (full caller-saved/syscall sets,
                    // not just a0..a7).
                    std::unordered_set<uint32_t> defs;
                    collectStmtDefs(s, defs);
                    for (uint32_t r : defs) {
                        seen.insert(r);
                        definedEarly.insert(r);
                    }
                    memBarrier = true;
                    break;
                }
                case StmtKind::Store:
                    memBarrier = true;
                    break;
            }
        }
        if (drop.empty()) return;
        std::vector<Stmt> kept;
        kept.reserve(entry->stmts.size() - drop.size());
        for (size_t k = 0; k < entry->stmts.size(); ++k)
            if (std::find(drop.begin(), drop.end(), k) == drop.end())
                kept.push_back(entry->stmts[k]);
        entry->stmts = std::move(kept);
    }

    // Detects constant-initializer regions on the final IR and records how
    // to consume them (see ConstInitPlan). SlotAssigns values move into the
    // frame-struct designated initializers (fsInitVals_) or scalar decl
    // inits (declInitExprs_); store runs become one memcpy payload emitted
    // at the run's first statement. A region is consumed only when every
    // covered statement can be represented — anything else keeps the
    // original per-store emission.
    void buildConstInitPlan() {
        constPlan_ = ConstInitPlan{};
        fsInitVals_.clear();
        const std::vector<ConstInitRegion> regions =
            recoverConstInitRegions(fn_, elf_);
        if (regions.empty()) return;

        // Frame-struct member lookup: slot pseudo-reg -> struct index.
        std::unordered_map<uint32_t, int> memberFs;
        for (size_t fi = 0; fi < frameStructs_.size(); ++fi)
            for (const FrameStructMember& m : frameStructs_[fi].members)
                memberFs[m.reg] = static_cast<int>(fi);

        const std::unordered_set<uint32_t> locals(sig_.locals.begin(),
                                                  sig_.locals.end());
        ExprPrinter printer{&types_, &elf_, &structs_, scalarObjs_, names_,
                            slots_, arch_};

        for (const ConstInitRegion& r : regions) {
            if (r.block < 0 || r.block >= static_cast<int>(fn_.blocks.size()))
                continue;
            const size_t ns = fn_.blocks[r.block].stmts.size();
            if (r.stmtCount == 0 || r.firstStmt >= ns ||
                r.firstStmt + r.stmtCount > ns)
                continue;
            // Re-validate the covered statements still have the region's
            // shape — the indices were recorded on this exact IR, so this is
            // belt-and-braces against a future statement-erasing step.
            bool shapeOk = true;
            for (size_t k = 0; k < r.stmtCount; ++k) {
                const Stmt& s = fn_.blocks[r.block].stmts[r.firstStmt + k];
                if (r.kind == ConstInitKind::SlotAssigns) {
                    if (s.kind != StmtKind::Assign ||
                        !isFrameSlotPseudoReg(s.dst)) {
                        shapeOk = false;
                        break;
                    }
                } else if (s.kind != StmtKind::Store || s.atomic || s.mask ||
                           s.fpSize != 0) {
                    shapeOk = false;
                    break;
                }
            }
            if (!shapeOk) continue;

            if (r.kind == ConstInitKind::SlotAssigns) {
                // Every covered dst must land somewhere an initializer can
                // reach: a frame-struct member (designated init) or a
                // declared scalar local (declInitExprs_). Pointer-typed
                // locals cannot take a bare integer initializer, and a dst
                // already holding a folded entry init would be written
                // twice — reject the whole region in those cases.
                std::vector<std::pair<uint32_t, uint32_t>> localInits;
                std::unordered_map<int,
                                   std::unordered_map<uint32_t, uint32_t>>
                    fsVals;
                bool ok = true;
                for (const ConstInitElem& e : r.elems) {
                    const auto mit = memberFs.find(e.dst);
                    if (mit != memberFs.end()) {
                        fsVals[mit->second][e.dst] = e.value;
                        continue;
                    }
                    if (locals.count(e.dst) && !declInitExprs_.count(e.dst) &&
                        !isPtrType(typeName(&types_, e.dst, arch_))) {
                        localInits.push_back({e.dst, e.value});
                        continue;
                    }
                    ok = false;
                    break;
                }
                if (!ok) continue;
                for (const auto& [reg, v] : localInits)
                    declInitExprs_[reg] = Expr::makeImm(
                        static_cast<int64_t>(static_cast<int32_t>(v)));
                for (auto& [fi, vals] : fsVals)
                    for (auto& [reg, v] : vals) fsInitVals_[fi][reg] = v;
            } else {
                // Store run: one memcpy payload replaces the whole tile.
                // Covered statements are consecutive with no effects
                // between them, the address root is pure, and the image is
                // contiguous — evaluating the base once at the first
                // statement is faithful. Bytes use fixed-width octal escapes
                // so no escape can consume a following character.
                std::string base;
                if (r.kind == ConstInitKind::RegStores) {
                    if (!r.baseExpr) continue;
                    // Frame-pointer-relative runs keep their per-store
                    // emission: the dedicated slot printers render them as
                    // named locals/struct members (`p.x = 1;`), which a raw
                    // memcpy through s0 would lose.
                    std::unordered_set<uint32_t> bread;
                    collectReads(r.baseExpr, bread);
                    if (bread.count(arch_.conv.stackPointer) ||
                        bread.count(arch_.conv.framePointer))
                        continue;
                    base = printer.print(r.baseExpr, 0);
                    if (base.empty()) continue;
                    // Byte arithmetic: the intptr_t hop is load-bearing
                    // for pointer-typed or wide-container bases, a
                    // textual no-op for scalar integers.
                    const bool scalarBase =
                        printer.scalarIntText(r.baseExpr, base);
                    base = (scalarBase ? "(" : "(intptr_t)(") + base + ")" +
                           (r.baseOffset != 0 ? " + " + immText(r.baseOffset)
                                              : "");
                } else {
                    base = "(intptr_t)(" + immText(r.baseOffset) + ")";
                }
                std::string lit = "\"";
                char oct[5];
                for (uint8_t b : r.bytes) {
                    std::snprintf(oct, sizeof(oct), "\\%03o", b);
                    lit += oct;
                }
                lit += '"';
                constPlan_.payloads[ConstInitPlan::key(r.block, r.firstStmt)]
                    .push_back("dc_memcpy((void *)(" + base + "), " + lit + ", " +
                               std::to_string(r.bytes.size()) + ");");
            }
            constPlan_.covered[r.block].push_back(
                {r.firstStmt, r.firstStmt + r.stmtCount});
        }
    }

    std::string emit() {
        const auto detail = [&](const char* stage) {
            if (progress_ && emitDetailProgressEnabled())
                progress_("emit detail " + fn_.name + " " + stage);
        };
        detail("fold-entry-const-inits");
        foldEntryConstInits();
        // Constant-store-sequence recovery runs on the final IR: this is
        // the last point where statement indices are stable (nothing below
        // erases statements), so the recorded regions stay valid through
        // both the structured and flat emission paths.
        buildConstInitPlan();
        std::string out;
        out += "/* " + sanitizeName(fn_.name) + " @ 0x" + hexDigits(fn_.address);
        if (srcLoc_ && !srcLoc_->file.empty()) {
            out += " (" + srcLoc_->file;
            if (srcLoc_->line > 0) out += ":" + std::to_string(srcLoc_->line);
            out += ")";
        }
        const std::string inlNames = inlineNamesText(inlineMarks_);
        if (!inlNames.empty()) out += " [inlined: " + inlNames + "]";
        out += " */";
        if (fn_.decodeHaltPc)
            out += "\n/* WARNING: decode halted at 0x" + hexDigits(fn_.decodeHaltPc) +
                   " — bytes past it are not represented in this output */";
        out += "\n";
        // Analyst comments (db-supplied) print as `//` lines between the
        // header comment and the signature. Embedded newlines are folded
        // to spaces so one db row always occupies one output line.
        if (fnComments_) {
            for (const std::string& c : *fnComments_) {
                out += "// ";
                for (const char ch : c)
                    out += (ch == '\n' || ch == '\r') ? ' ' : ch;
                out += "\n";
            }
        }
        const ElfSymbol* fnSym = elf_.functionAt(fn_.address);
        std::string emittedName = sanitizeName(fn_.name);
        if (fnSym && fnSym->value == fn_.address) {
            // Canonicalization handles duplicate symbol names in static
            // binaries. An explicitly renamed Function (ScriptContext,
            // database replay, caller-supplied IR) has a different sanitized
            // local name and is authoritative; otherwise use the canonical
            // collision-safe spelling.
            const std::string localName = sanitizeName(fn_.name);
            emittedName = !localName.empty() &&
                                  localName != sanitizeName(fnSym->name)
                              ? localName
                              : canonicalFunctionName(elf_, *fnSym);
        }
        if (override_ && !override_->returnsValue) {
            expectedRetType_ = "void";
        } else if (!sig_.returnsValue) {
            expectedRetType_ = "void";
        } else if (override_ && override_->hasRetType) {
            expectedRetType_ = scalarType(dwarfTypeSpelling(
                dwarfTypes_, override_->retType));
        } else {
            expectedRetType_ = returnTypeName(
                fn_, &types_, true, &elf_, sig_.fpReturn, &calleeTypes_, arch_);
        }
        out += signatureText(sig_, &types_, override_, emittedName,
                             &fn_, names_, &elf_, &calleeTypes_, arch_,
                             dwarfTypes_) + " {\n";

        // Recovered aggregates: packed structs whose explicit byte padding
        // reproduces the machine field offsets exactly. emitProgram moves
        // shared layouts to file scope (programStructRegs_); the rest keep
        // their block-scope declarations.
        if (!structs_.empty()) {
            std::vector<const StructDef*> defs;
            for (const auto& [reg, sd] : structs_)
                if (!programStructRegs_.count(reg)) defs.push_back(&sd);
            std::sort(defs.begin(), defs.end(),
                      [](const StructDef* a, const StructDef* b) {
                          return a->name < b->name;
                      });
            for (const StructDef* sd : defs)
                appendStructDefDecl(out, *sd, dwarfTypes_, "  ");
            if (!defs.empty()) out += "\n";
        }

        // Heuristic frame aggregates: packed structs backing the `s.f_<off>`
        // member names for promoted stack slots. Explicit byte padding keeps
        // offsetof() aligned with the machine slot offsets. The objects are
        // declared here — before the locals — because a folded local
        // decl-init may read a member (`int32_t t = s.f_0 + 1;`). `= {0}`
        // preserves the interpreter-zero contract every scalar local gets.
        for (const FrameStructDef& fs : frameStructs_) {
            out += "  struct __attribute__((packed)) " + fs.tag + " {\n";
            int64_t cursor = 0;
            for (const auto& m : fs.members) {
                if (m.off > cursor)
                    out += "    uint8_t _pad_" + std::to_string(cursor) + "[" +
                           std::to_string(m.off - cursor) + "];\n";
                const std::string mct =
                    dwarfTypeSpelling(dwarfTypes_, m.ctype);
                out += "    " + mct + " " + m.name + ";\n";
                cursor = m.off + frameFieldSize(mct, arch_);
            }
            out += "  };\n";
        }
        for (size_t fi = 0; fi < frameStructs_.size(); ++fi) {
            const FrameStructDef& fs = frameStructs_[fi];
            out += "  struct " + fs.tag + " " + fs.var + " = ";
            const auto vit = fsInitVals_.find(static_cast<int>(fi));
            if (vit == fsInitVals_.end() || vit->second.empty()) {
                out += "{0};\n";
                continue;
            }
            // Covered members carry their recovered constants as designated
            // initializers in declaration order (positional init cannot skip
            // the _pad_ members); uncovered members keep the zero fill.
            out += "{ ";
            bool firstInit = true;
            for (const FrameStructMember& m : fs.members) {
                const auto mit = vit->second.find(m.reg);
                if (mit == vit->second.end()) continue;
                if (!firstInit) out += ", ";
                firstInit = false;
                const int32_t sv = static_cast<int32_t>(mit->second);
                std::string v = immText(static_cast<int64_t>(sv));
                if (isPtrType(m.ctype))
                    v = "(" + m.ctype + ")(intptr_t)(" + v + ")";
                out += "." + m.name + " = " + v;
            }
            out += " };\n";
        }
        if (!frameStructs_.empty()) out += "\n";

        // The structurer runs before locals print so planForInits can move
        // eligible decl-inits into `for` clauses; those declarations then
        // print uninitialized (every use is dominated by the for-init).
        // zeroDropRegs are locals whose `= 0` fallback is dead for the same
        // reason: a loop pre-header write dominates every read.
        std::unique_ptr<Structurer> structurer;
        std::unordered_set<uint32_t> forInitRegs, zeroDropRegs;
        if (structure_) {
            detail("structurer-construct");
            structurer = std::make_unique<Structurer>(fn_, elf_, sig_.returnsValue,
                                                      &types_, &calleeTypes_,
                                                      &structs_, scalarObjs_, names_, slots_,
                                                      lineMarks_, sig_.fpReturn,
                                                      &constPlan_, arch_,
                                                      inlineMarks_, ehFde_, progress_);
            structurer->setExpectedRetType(expectedRetType_);
            detail("structurer-plan-for-inits");
            forInitRegs = structurer->planForInits(declInitExprs_, sig_.locals,
                                                   &zeroDropRegs);
        }

        detail("local-declarations");
        if (!sig_.locals.empty()) {
            static const std::unordered_set<uint32_t> emptyDeclRegs;
            ExprPrinter printer{&types_, &elf_, &structs_, scalarObjs_, names_, slots_, arch_};
            const auto& forDecls = structure_ ? structurer->forDeclRegs()
                                              : emptyDeclRegs;
            for (uint32_t reg : sig_.locals) {
                if (forDecls.count(reg)) continue;  // declared in the for clause
                if (forInitRegs.count(reg) || zeroDropRegs.count(reg)) {
                    out += "  " + typeName(&types_, reg, arch_) + " " + nameOfReg(reg, names_, arch_) + ";";
                    // Keep the ABI markers on the no-init path too —
                    // patch_reg_inits and reviewers rely on them.
                    if (reg == arch_.conv.stackPointer) out += "  /* stack pointer */";
                    else if (reg == arch_.conv.linkRegister) out += "  /* return address */";
                    else if (reg == arch_.conv.framePointer) out += "  /* frame pointer */";
                    out += "\n";
                    continue;
                }
                // No foldable entry-init means the register keeps its incoming
                // (interpreter-zeroed) value — `= 0` is load-bearing for the
                // differential contract, not a claim about real callers.
                std::string init = "0";
                if (const auto it = declInitExprs_.find(reg); it != declInitExprs_.end()) {
                    // Unsplit 128-bit containers (lane pseudos, extended xmm
                    // chunks) can hold an over-wide initializer here:
                    // foldRedundantMasks drops the redundant low-lane extract
                    // because the container truncates anyway. Re-materialize
                    // it at print time -- the extract printer navigates the
                    // wide structure exactly instead of emitting the zero
                    // placeholder through the scalar path.
                    ExprPtr initE = it->second;
                    if (printer.vector128Reg(reg) &&
                        !printer.vectorSplitReg(reg) &&
                        printer.exprWidth(initE) > 128)
                        initE = Expr::makeExtract(std::move(initE), 0, 128);
                    init = printer.print(initE, 0);
                    init = ptrObjAssignRhs(it->second, init, &types_, reg, arch_);
                    init = ptrArithIntDstRhs(it->second, init, printer, &types_, reg, arch_);
                    init = reconcilePtrScalarRhs(it->second, init, printer,
                                                 &types_, reg, arch_);
                    init = fpBitcastAssignRhs(it->second, init, printer,
                                              typeName(&types_, reg, arch_));
                }
                out += "  " + typeName(&types_, reg, arch_) + " " + nameOfReg(reg, names_, arch_) + " = " + init + ";";
                if (reg == arch_.conv.stackPointer) out += "  /* stack pointer */";
                else if (reg == arch_.conv.linkRegister) out += "  /* return address */";
                else if (reg == arch_.conv.framePointer) out += "  /* frame pointer */";
                out += "\n";
            }
            out += "\n";
        }

        // High halves of architectural 128-bit vector registers. The low
        // lane remains the historical float/double-typed local (or scalar
        // parameter), while this companion carries bits [127:64]. It is
        // declared even for vector parameters because the C prototype can
        // only express the scalar low lane.
        {
            std::unordered_set<uint32_t> vecSeen;
            ExprPrinter printer{&types_, &elf_, &structs_, scalarObjs_, names_, slots_, arch_};
            const auto emitHigh = [&](uint32_t reg) {
                if (!printer.vectorSplitReg(reg) || !vecSeen.insert(reg).second)
                    return;
                out += "  uint64_t " + printer.vectorHighName(reg) + " = 0;\n";
            };
            for (uint32_t reg : sig_.params) emitHigh(reg);
            for (uint32_t reg : sig_.locals) emitHigh(reg);
            if (!vecSeen.empty()) out += "\n";
        }

        // DWARF-named stack slots: `type name;` declarations for local
        // variables whose fbreg home the body accesses through s0. Param
        // home slots reuse the parameter name and need no redeclaration.
        // Aggregate locals first get their packed struct declaration so
        // `struct point p;` and `p.x` accesses are well-formed.
        if (slots_ && !slots_->empty()) {
            std::unordered_map<std::string, const FrameSlot*> structDecls;
            for (const FrameSlot& s : *slots_) {
                if (s.isParam || s.structName.empty()) continue;
                structDecls.emplace(s.structName, &s);
            }
            for (const auto& [sname, s] : structDecls) {
                out += "  struct __attribute__((packed)) " + sname + " {\n";
                std::vector<StructMemberOverride> members = s->structMembers;
                // Byte members and DWARF bitfield members interleave by bit
                // position: a bitfield's startBit is its absolute
                // LSB-first bitOffset, a byte member's is offset * 8.
                const auto startBit = [](const StructMemberOverride& m) {
                    return m.bitSize > 0 && m.bitOffset >= 0
                               ? m.bitOffset
                               : m.offset * 8;
                };
                std::sort(members.begin(), members.end(),
                          [&](const StructMemberOverride& a,
                             const StructMemberOverride& b) {
                              const int64_t sa = startBit(a), sb = startBit(b);
                              if (sa != sb) return sa < sb;
                              return a.offset < b.offset;
                          });
                int64_t cursor = 0;  // fully-allocated byte count (_pad base)
                int64_t bitCur = 0;  // next unallocated bit in the struct
                // Allocates `target - bitCur` anonymous bits. Whole bytes
                // become `_pad_N` arrays (only at byte boundaries, where a
                // byte member can legally resume); sub-byte or unaligned
                // gaps become unnamed `uint32_t :k` bitfield fillers,
                // which pack contiguously under GCC's little-endian
                // bitfield allocation.
                const auto padBitsTo = [&](int64_t target) {
                    while (bitCur < target) {
                        const int64_t gap = target - bitCur;
                        if (bitCur % 8 == 0 && gap >= 8 &&
                            cursor == bitCur / 8) {
                            const int64_t bytes = gap / 8;
                            out += "    uint8_t _pad_" +
                                   std::to_string(cursor) + "[" +
                                   std::to_string(bytes) + "];\n";
                            cursor += bytes;
                            bitCur += bytes * 8;
                        } else {
                            const int k = static_cast<int>(
                                std::min<int64_t>(gap, 32));
                            out += "    uint32_t : " + std::to_string(k) +
                                   ";\n";
                            bitCur += k;
                            cursor = bitCur / 8;
                        }
                    }
                };
                const auto bitPad = [&](int64_t bits) {
                    int64_t rem = bits;
                    while (rem > 0) {
                        const int k = static_cast<int>(
                            std::min<int64_t>(rem, 32));
                        out += "    uint32_t : " + std::to_string(k) + ";\n";
                        bitCur += k;
                        rem -= k;
                    }
                    cursor = bitCur / 8;
                };
                for (const auto& m : members) {
                    if (m.bitSize > 0 && m.bitOffset >= 0) {
                        // DWARF bitfield: `ctype name:bits;` at its
                        // absolute bit position. Bogus ranges (>32 bits or
                        // beyond any plausible aggregate) degrade to
                        // anonymous bit padding so the layout survives.
                        if (m.bitSize > 32 || m.bitOffset + m.bitSize >
                                                 (int64_t{1} << 23)) {
                            if (m.bitOffset > bitCur) padBitsTo(m.bitOffset);
                            bitPad(m.bitSize);
                            continue;
                        }
                        padBitsTo(m.bitOffset);
                        std::string ft = bitfieldCtype(
                            dwarfTypeSpelling(dwarfTypes_, m.type),
                            m.bitSize);
                        if (ft.empty()) {
                            bitPad(m.bitSize);
                            continue;
                        }
                        // Access printing only recognizes zero-extending
                        // (logical) extract idioms, so a signed member type
                        // would sign-extend `s.x` reads the machine never
                        // performs. Declare the unsigned spelling.
                        if (ft == "int8_t") ft = "uint8_t";
                        else if (ft == "int16_t") ft = "uint16_t";
                        else if (ft == "int32_t") ft = "uint32_t";
                        else if (ft == "int64_t") ft = "uint64_t";
                        out += "    " + ft + " " + m.name + " : " +
                               std::to_string(m.bitSize) + ";\n";
                        bitCur = m.bitOffset + m.bitSize;
                        cursor = bitCur / 8;
                        continue;
                    }
                    // Byte member (existing path, now bit-aware).
                    if (m.offset < 0 || m.offset > (int64_t{1} << 20))
                        continue;
                    const int64_t mbit = m.offset * 8;
                    if (mbit < bitCur) continue;  // overlaps bitfield bits
                    padBitsTo(mbit);
                    std::string ft = dwarfTypeSpelling(dwarfTypes_, m.type);
                    if (ft.empty())
                        ft = intTypeForWidth(m.width * 8);
                    out += "    " + ft + " " + m.name + ";\n";
                    cursor = m.offset +
                             std::max<int64_t>(
                                 std::max<int64_t>(m.width, 0),
                                 frameFieldSize(ft, arch_));
                    bitCur = cursor * 8;
                }
                out += "  };\n";
            }
            if (!structDecls.empty()) out += "\n";
            bool any = false;
            for (const FrameSlot& s : *slots_) {
                if (s.isParam) continue;
                out += "  " + dwarfTypeSpelling(dwarfTypes_, s.type) + " " +
                       s.name + ";\n";
                any = true;
            }
            if (any) out += "\n";
        }

        // Dense-switch enums: block-scope declarations so the enumerator
        // names used by `case` labels below are declared before use.
        out += switchEnumDeclText(switchEnums_);

        if (structure_) {
            detail("structurer-emit");
            const std::string body = structurer->emit();
            const size_t bodyBase = out.size();
            out += body;
            // Rebase the structurer's statement marks (recorded against its
            // own out_ buffer) onto the function text.
            for (const SourceSpan& m : structurer->stmtMarks()) {
                SourceSpan sp = m;
                sp.offset += bodyBase;
                stmtMarks_.push_back(std::move(sp));
            }
        } else {
            detail("flat-emit");
            for (size_t pos = 0; pos < order_.size(); ++pos) {
                const int id = order_[pos];
                BasicBlock& block = fn_.blocks[id];
                if (labels_.count(id)) {
                    out += "L_" + hexDigits(block.start) + ": ;" +
                           lineCommentFor(block.start) +
                           inlineSuffixFor(block.start) + "\n";
                } else {
                    // Unlabeled block that starts an inlined-instance span:
                    // mark the region entry with a standalone comment.
                    const std::string inote = inlineNoteText(inlineMarks_, block.start);
                    if (!inote.empty()) out += "  /* " + inote + " */\n";
                }

                bool emitted = false;
                for (size_t si = 0; si < block.stmts.size(); ++si) {
                    if (const auto* pl = constPlan_.payload(id, si))
                        for (const std::string& t : *pl) {
                            const size_t off = out.size() + 2;
                            out += "  " + t + "\n";
                            noteSource(off, block.stmts[si].insnAddr);
                        }
                    if (constPlan_.skips(id, si)) continue;
                    std::string st = stmtText(block.stmts[si], elf_, &types_, &calleeTypes_, &structs_, scalarObjs_, names_, slots_, arch_);
                    if (block.stmts[si].kind == StmtKind::Call)
                        st += ehCallSiteSuffix(ehFde_, block.stmts[si].insnAddr);
                    if (!st.empty()) {
                        const size_t off = out.size() + 2;
                        out += "  " + st + "\n";
                        noteSource(off, block.stmts[si].insnAddr);
                    }
                    emitted = true;
                }
                const std::string term = termText(block, pos);
                if (!term.empty()) {
                    // termText lines carry a two-space indent; mark the
                    // first content character of the first emitted line.
                    const size_t off = out.size() + 2;
                    out += term;
                    noteSource(off, block.term.insnAddr);
                    emitted = true;
                }
                if (!emitted) out += "  ;\n";
                out += "\n";
            }

            if (!out.empty() && out.back() == '\n') out.pop_back();
        }

        // A `return;` as a void function's last top-level statement is
        // redundant — falling off the end returns anyway. Only strip a
        // final line that is exactly `return;` or `  return;`: deeper-
        // indented returns inside nested arms are load-bearing.
        if (!sig_.returnsValue) {
            std::string trimmed = out;
            while (!trimmed.empty() && trimmed.back() == '\n') trimmed.pop_back();
            const std::string_view tv(trimmed);
            const size_t nl = tv.rfind('\n');
            const std::string_view lastLine = tv.substr(nl == std::string_view::npos ? 0 : nl + 1);
            if (lastLine == "return;" || lastLine == "  return;") {
                out = trimmed.substr(0, nl == std::string::npos ? 0 : nl);
                while (!out.empty() && out.back() == '\n') out.pop_back();
                out += "\n";
            }
        }

        out += "}\n";
        return out;
    }

    // Statement-level provenance marks recorded during emit() (see
    // stmtMarks_). Valid only after emit() has run.
    const std::vector<SourceSpan>& stmtMarks() const { return stmtMarks_; }

    // Program-scope aggregate sharing (emitProgram only): rename the
    // listed base registers' StructDefs to their canonical file-scope
    // tags and mark them so emit() skips their block-scope declarations
    // — emitProgram prints one shared decl before the bodies. Registers
    // absent from `names` keep their block-scope decls, so a function
    // may mix hoisted and local aggregates safely.
    void adoptProgramStructs(
        const std::unordered_map<uint32_t, std::string>& names) {
        for (const auto& [reg, name] : names) {
            const auto it = structs_.find(reg);
            if (it == structs_.end() || name.empty()) continue;
            it->second.name = name;
            programStructRegs_.insert(reg);
        }
    }
    // Replace pre-transform callee cache entries with the exact signatures
    // emitProgram finally emitted. Constructor seeding is a performance
    // approximation; call-site clamping must agree with the final prototypes.
    void adoptProgramCalleeTypes(
        const std::unordered_map<Addr, CalleeTypes::Info>& infos) {
        calleeTypes_.finalInfos = &infos;

        // Constructor-time callee queries are sometimes still unknown: the
        // authoritative whole-program prototypes are fixed only after every
        // emitter has been constructed. Once those final entries are adopted,
        // callText may pad a missing integer slot with the ABI register the
        // callee observes (and FP arguments always print as ABI registers).
        // Those fallback reads were not visible to analyzeSignature or the
        // constructor's declaration scan, so declare the needed registers
        // here before body emission. They remain zero-initialized locals
        // under the emitter's machine-register model; leaving them
        // undeclared would make otherwise valid pseudo-C fail to compile.
        std::unordered_set<Addr> blockStarts;
        for (const auto& b : fn_.blocks) blockStarts.insert(b.start);
        const auto declareLocal = [&](uint32_t r) {
            if (std::find(sig_.params.begin(), sig_.params.end(), r) ==
                    sig_.params.end() &&
                std::find(sig_.locals.begin(), sig_.locals.end(), r) ==
                    sig_.locals.end())
                sig_.locals.push_back(r);
        };
        const auto declareCalleeFallbacks = [&](Addr target,
                                                size_t explicitIntArgs) {
            const CalleeTypes::Info* info = calleeTypes_.info(elf_, target);
            if (!info || !info->ok || info->variadic) return;
            size_t intParams = 0, fpParams = 0;
            calleeAbiParamCounts(*info, arch_, intParams, fpParams);
            for (size_t i = 0; i < intParams && i < 8; ++i) {
                // Explicit non-null IR argument expressions print instead of
                // the ABI fallback. Null/missing slots are the ones that read
                // the register at the call site.
                if (i < explicitIntArgs) continue;
                declareLocal(arch_.conv.intArgRegAt(static_cast<int>(i)));
            }
            for (size_t i = 0; i < fpParams &&
                                i < arch_.conv.fpArgRegs.size(); ++i)
                declareLocal(arch_.conv.fpArgRegAt(static_cast<int>(i)));
        };
        for (const auto& b : fn_.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind != StmtKind::Call || !s.callee ||
                    s.callee->kind != Expr::Kind::Imm)
                    continue;
                // A null hole still falls back to its ABI register. Because
                // a hole can occur before a later explicit expression, use
                // the first uncovered position rather than the total
                // non-null count when deciding which slots need declarations.
                size_t firstUncovered = 0;
                while (firstUncovered < s.args.size() &&
                       s.args[firstUncovered])
                    ++firstUncovered;
                declareCalleeFallbacks(static_cast<Addr>(s.callee->imm),
                                       firstUncovered);
            }
            const Terminator& t = b.term;
            if (t.kind == TermKind::TailCall)
                declareCalleeFallbacks(t.target, 0);
            if ((t.kind == TermKind::Jump || t.kind == TermKind::CondJump) &&
                !blockStarts.count(t.target))
                declareCalleeFallbacks(t.target, 0);
            if (t.kind == TermKind::CondJump &&
                !blockStarts.count(t.fallthrough))
                declareCalleeFallbacks(t.fallthrough, 0);
        }
    }
    // Read-only recovery views for emitProgram's dedup pass; valid after
    // construction, before emit().
    const StructMap& structDefs() const { return structs_; }
    const std::vector<FrameStructDef>& frameStructDefs() const {
        return frameStructs_;
    }

private:
    Function& fn_;
    const ProgramView& elf_;
    bool structure_;
    const ArchInfo& arch_;
    Signature sig_;
    std::string expectedRetType_;
    const SigOverride* override_ = nullptr;
    TypeMap types_;
    StructMap structs_;
    // Base registers whose StructDef was adopted into emitProgram's
    // file-scope aggregate table: their decls are not re-printed
    // block-scope (see adoptProgramStructs).
    std::unordered_set<uint32_t> programStructRegs_;
    CalleeTypes calleeTypes_;
    const ScalarObjectMap* scalarObjs_ = nullptr;
    const RegNames* names_ = nullptr;
    const FrameSlots* slots_ = nullptr;
    const SourceLoc* srcLoc_ = nullptr;
    const std::vector<LineMark>* lineMarks_ = nullptr;
    const std::vector<InlineMark>* inlineMarks_ = nullptr;
    // FDE covering this function from the caller-supplied EhFrameInfo
    // (nullptr = no .eh_frame data or no covering FDE).
    const EhFde* ehFde_ = nullptr;
    // Rust fingerprint forwarded to inferRegTypes (nullptr = no Rust
    // evidence; keeps the integer/pointer lattice unchanged).
    const RustFingerprint* rustFp_ = nullptr;
    // DWARF aggregate lattice for type-spelling canonicalization
    // (dwarfTypeSpelling); nullptr prints override/member spellings
    // verbatim.
    const DwarfTypes* dwarfTypes_ = nullptr;
    std::function<void(std::string_view)> progress_;
    const std::vector<std::string>* fnComments_ = nullptr;
    // Statement-level source marks in emit() output coordinates: structurer
    // marks rebased onto the function text plus flat-path marks recorded
    // directly. Handed to finalizeEmitDocument as EmitDocument::sources.
    std::vector<SourceSpan> stmtMarks_;
    // Heuristic frame aggregates (see recoverFrameStructs): packed struct
    // declarations plus the reg -> `var.f_<off>` print names merged into
    // names_ (ownNames_ owns the merged map names_ points at).
    std::vector<FrameStructDef> frameStructs_;
    std::unordered_map<uint32_t, std::string> frameMemberNames_;
    RegNames ownNames_;
    // Recovered constant-initializer regions (see ConstInitPlan), built by
    // buildConstInitPlan() at the top of emit() on the final statement
    // indices; consumed by the Structurer and the flat emission path.
    ConstInitPlan constPlan_;
    // Frame-struct index -> member reg -> constant value, collected from
    // SlotAssigns regions; printed as designated initializers.
    std::unordered_map<int, std::unordered_map<uint32_t, uint32_t>>
        fsInitVals_;

    // Source comment for a goto-target label at machine address `addr`.
    std::string lineCommentFor(Addr addr) const {
        return lineCommentText(lineMarks_, addr);
    }
    // Records a SourceSpan mark at byte `off` of the function text for
    // machine address `insnAddr`, resolving DWARF file:line through
    // lineMarks_. No-op for unattributed (0) addresses.
    void noteSource(size_t off, Addr insnAddr) {
        if (insnAddr == 0) return;
        SourceSpan sp;
        sp.offset = off;
        sp.insnAddr = insnAddr;
        if (lineMarks_) {
            if (const LineMark* lm = findLineMark(lineMarks_, insnAddr)) {
                sp.file = lm->file;
                sp.srcLine = lm->line;
            }
        }
        stmtMarks_.push_back(std::move(sp));
    }
    // ` /* inlined: name @ file:line */` suffix for a label at `addr`.
    std::string inlineSuffixFor(Addr addr) const {
        const std::string note = inlineNoteText(inlineMarks_, addr);
        return note.empty() ? std::string() : " /* " + note + " */";
    }
    // Constant initializers recovered from the entry block's first-def
    // assigns, keyed by register; printed in place of the default `= 0`.
    std::unordered_map<uint32_t, ExprPtr> declInitExprs_;
    std::unordered_map<Addr, int> blockAt_;
    std::vector<int> order_;
    std::unordered_set<int> labels_;
    // Dense-switch enums recovered for this function (see recoverSwitchEnums);
    // their declarations print at the top of the body and `case` labels on
    // the matching blocks use the enumerator names.
    std::vector<SwitchEnum> switchEnums_;

    // Case-label text for a switch value: enumerator name when the block's
    // switch qualified, else the bare integer.
    std::string caseValueText(int blockId, int64_t value) const {
        for (const SwitchEnum& e : switchEnums_) {
            if (e.blockId != blockId) continue;
            const auto it = e.labelOf.find(value);
            if (it != e.labelOf.end()) return it->second;
            break;
        }
        return std::to_string(value);
    }

    void computeOrder() {
        // Iterative postorder DFS (a recursive walk can overflow the stack on
        // very large functions), reversed into an RPO-like layout.
        std::vector<bool> seen(fn_.blocks.size(), false);
        const int blockCount = static_cast<int>(fn_.blocks.size());
        const auto dfs = [&](int root) {
            if (root < 0 || root >= blockCount || seen[root]) return;
            std::vector<std::pair<int, size_t>> stack;
            seen[root] = true;
            stack.emplace_back(root, 0);
            while (!stack.empty()) {
                const size_t top = stack.size() - 1;
                const int id = stack[top].first;
                const auto& succ = fn_.blocks[id].succ;
                if (stack[top].second < succ.size()) {
                    const int s = succ[stack[top].second++];
                    if (s >= 0 && s < blockCount && !seen[s]) {
                        seen[s] = true;
                        stack.emplace_back(s, 0);
                    }
                } else {
                    order_.push_back(id);
                    stack.pop_back();
                }
            }
        };
        dfs(fn_.entry);
        for (int i = 0; i < blockCount; ++i) dfs(i);
        std::reverse(order_.begin(), order_.end());

        // A label is only required when the emitter will actually produce a
        // goto to the block. Fallthrough successors that are already next in
        // the emission order need no label.
        const auto mark = [&](size_t pos, Addr target) {
            auto it = blockAt_.find(target);
            if (it != blockAt_.end() && it->second != nextBlock(pos)) labels_.insert(it->second);
        };
        for (size_t pos = 0; pos < order_.size(); ++pos) {
            const BasicBlock& block = fn_.blocks[order_[pos]];
            switch (block.term.kind) {
                case TermKind::Fall:
                    mark(pos, block.end);
                    break;
                case TermKind::Jump:
                case TermKind::TailCall:
                    mark(pos, block.term.target);
                    break;
                case TermKind::CondJump:
                    mark(pos, block.term.target);
                    mark(pos, block.term.fallthrough);
                    break;
                case TermKind::Return:
                    break;
                case TermKind::IndirectJump:
                    if (block.term.cond) {
                        // Conditional indirect: the fall-through edge is a
                        // real CFG edge and may need a label.
                        mark(pos, block.term.fallthrough);
                    } else if (block.term.isSwitch) {
                        for (const auto& c : block.term.switchCases) {
                            auto it = blockAt_.find(c.second);
                            if (it != blockAt_.end()) labels_.insert(it->second);
                        }
                        auto it = blockAt_.find(block.term.switchDefault);
                        if (it != blockAt_.end()) labels_.insert(it->second);
                    }
                    break;
            }
        }
    }

    int nextBlock(size_t pos) const {
        return pos + 1 < order_.size() ? order_[pos + 1] : -1;
    }

    std::string labelFor(int id) const {
        return "L_" + hexDigits(fn_.blocks[id].start);
    }

    std::string gotoIfNotNext(int targetBlock, size_t pos) const {
        if (targetBlock == nextBlock(pos)) return {};
        return "  goto " + labelFor(targetBlock) + ";\n";
    }

    std::string termText(const BasicBlock& block, size_t pos) {
        ExprPrinter printer(&types_, &elf_, &structs_, scalarObjs_, names_, slots_, arch_);
        switch (block.term.kind) {
            case TermKind::Fall: {
                auto it = blockAt_.find(block.end);
                if (it == blockAt_.end()) {
                    // Falls off the function extent: emit the return inline.
                    // Doing nothing here would let control fall through into
                    // whatever block computeOrder placed next.
                    return "  " + returnStmt(block.term, sig_.returnsValue,
                                             &types_, &elf_, &structs_,
                                             scalarObjs_, names_, slots_,
                                             sig_.fpReturn, arch_, expectedRetType_) + "\n";
                }
                return gotoIfNotNext(it->second, pos);
            }
            case TermKind::Jump: {
                auto it = blockAt_.find(block.term.target);
                if (it != blockAt_.end()) return gotoIfNotNext(it->second, pos);
                return "  " +
                       retCallText(elf_, &calleeTypes_, block.term.target,
                                   block.term.argCount, block.term.fpArgCount,
                                   &types_, nullptr,
                                   &structs_, scalarObjs_, names_, slots_,
                                   sig_.fpReturn, arch_, expectedRetType_) +
                       "\n";
            }
            case TermKind::TailCall:
                return "  " +
                       retCallText(elf_, &calleeTypes_, block.term.target,
                                   block.term.argCount, block.term.fpArgCount,
                                   &types_,
                                   block.term.tailArgs.empty()
                                       ? nullptr
                                       : &block.term.tailArgs,
                                   &structs_, scalarObjs_, names_, slots_,
                                   sig_.fpReturn, arch_, expectedRetType_) +
                       "\n";
            case TermKind::Return:
                if (returnsViaCall(block, elf_, &calleeTypes_)) return {};
                return "  " + returnStmt(block.term, sig_.returnsValue, &types_, &elf_, &structs_, scalarObjs_, names_, slots_, sig_.fpReturn, arch_, expectedRetType_) + "\n";
            case TermKind::IndirectJump: {
                if (block.term.cond) {
                    // `if (cond) goto *expr;` then the static fall-through.
                    auto fIt = blockAt_.find(block.term.fallthrough);
                    std::string out =
                        "  if (" + printer.print(block.term.cond, 0) +
                        ") goto *((void *)" +
                        (printer.printsPtrConvertible(block.term.targetExpr)
                             ? "("
                             : "(intptr_t)(") +
                        printer.print(block.term.targetExpr, 0) +
                        "));  /* conditional indirect */\n";
                    if (fIt != blockAt_.end()) {
                        out += gotoIfNotNext(fIt->second, pos);
                    } else {
                        // Fall-through leaves the function: tail-call
                        // convention, same as the CondJump flat path.
                        out += "  " +
                               retCallText(elf_, &calleeTypes_,
                                           block.term.fallthrough,
                                           block.term.argCount,
                                           block.term.fpArgCount, &types_,
                                           nullptr, &structs_, scalarObjs_,
                                           names_, slots_, sig_.fpReturn,
                                           arch_) +
                               "\n";
                    }
                    return out;
                }
                if (block.term.isSwitch) {
                    std::string out = "  switch (" + printer.print(block.term.switchIndex, 0) + ") {\n";
                    for (const auto& c : block.term.switchCases) {
                        auto it = blockAt_.find(c.second);
                        if (it == blockAt_.end()) continue;
                        out += "  case " + caseValueText(block.id, c.first) + ": goto " +
                               labelFor(it->second) + ";\n";
                    }
                    auto defIt = blockAt_.find(block.term.switchDefault);
                    if (defIt != blockAt_.end()) {
                        out += "  default: goto " + labelFor(defIt->second) + ";\n";
                    }
                    out += "  }\n";
                    return out;
                }
                return "  goto *((void *)" +
                       std::string(
                           printer.printsPtrConvertible(block.term.targetExpr)
                               ? "("
                               : "(intptr_t)(") +
                       printer.print(block.term.targetExpr, 0) +
                       "));  /* indirect */\n";
            }
            case TermKind::CondJump: {
                auto trueIt = blockAt_.find(block.term.target);
                auto falseIt = blockAt_.find(block.term.fallthrough);
                const std::string cond = printer.print(block.term.cond, 0);
                std::string out;

                if (trueIt != blockAt_.end() && falseIt != blockAt_.end()) {
                    if (trueIt->second == falseIt->second) {
                        // Both edges converge (e.g. `beq a0, a0, +4`): an
                        // unconditional branch. Emitting `if (!cond) goto`
                        // here could reference a label `mark` suppressed.
                        return gotoIfNotNext(trueIt->second, pos);
                    }
                    if (nextBlock(pos) == trueIt->second) {
                        out += "  if (!(" + cond + ")) goto " + labelFor(falseIt->second) + ";\n";
                    } else if (nextBlock(pos) == falseIt->second) {
                        out += "  if (" + cond + ") goto " + labelFor(trueIt->second) + ";\n";
                    } else {
                        out += "  if (" + cond + ") goto " + labelFor(trueIt->second) + ";\n";
                        out += "  goto " + labelFor(falseIt->second) + ";\n";
                    }
                    return out;
                }

                if (trueIt != blockAt_.end()) {
                    out += "  if (" + cond + ") goto " + labelFor(trueIt->second) + ";\n";
                    out += "  " +
                           retCallText(elf_, &calleeTypes_, block.term.fallthrough,
                                       block.term.argCount, block.term.fpArgCount,
                                       &types_, nullptr,
                                       &structs_, scalarObjs_, names_, slots_,
                                       sig_.fpReturn, arch_, expectedRetType_) +
                           "\n";
                    return out;
                }
                if (falseIt != blockAt_.end()) {
                    out += "  if (!(" + cond + ")) goto " + labelFor(falseIt->second) + ";\n";
                    out += "  " +
                           retCallText(elf_, &calleeTypes_, block.term.target,
                                       block.term.argCount, block.term.fpArgCount,
                                       &types_, nullptr,
                                       &structs_, scalarObjs_, names_, slots_,
                                       sig_.fpReturn, arch_, expectedRetType_) +
                           "\n";
                    return out;
                }
                out += "  if (" + cond + ") " +
                       condCallText(elf_, &calleeTypes_, block.term.target,
                                    block.term.argCount, block.term.fpArgCount,
                                    &types_, &structs_,
                                    scalarObjs_, names_, slots_, sig_.fpReturn, arch_, expectedRetType_) + "\n";
                out += "  " +
                       retCallText(elf_, &calleeTypes_, block.term.fallthrough,
                                   block.term.argCount, block.term.fpArgCount,
                                   &types_, nullptr,
                                   &structs_, scalarObjs_, names_, slots_,
                                   sig_.fpReturn, arch_, expectedRetType_) +
                       "\n";
                return out;
            }
        }
        return {};
    }
};

}  // namespace

// InlineMark span helpers (declared in emit.hpp).
std::vector<Addr> InlineMark::entries() const {
    std::vector<Addr> out;
    out.push_back(lowPc);  // 0 is harmless: no emitted block starts there
    for (const auto& r : ranges) out.push_back(r.first);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool InlineMark::contains(Addr addr) const {
    if (highPc > lowPc && addr >= lowPc && addr < highPc) return true;
    for (const auto& r : ranges)
        if (addr >= r.first && addr < r.second) return true;
    return false;
}

EmitDocument emitFunction(Function& fn, const ProgramView& elf, bool structure,
                         const std::unordered_map<Addr, std::string>* callReturns,
                         const std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>* callParams,
                         const TypeOverrides* typeOverrides,
                         const ScalarObjectMap* scalarObjects,
                         const StructOverrides* structOverrides,
                         const FnRegNames* regNames,
                         const FnFrameSlots* frameSlots,
                         const FnSourceLocs* sourceLocs,
                         const FnLineMarks* lineMarks,
                         const ArchInfo& archIn,
                         const FnComments* comments,
                         const FnInlineMarks* inlineMarks,
                         const RustFingerprint* rustFp,
                         const DwarfTypes* dwarfTypes,
                         const EhFrameInfo* ehInfo,
                         const std::vector<VtableInfo>* vtables) {
    const ArchInfo& arch = emitViewArch(elf, archIn);
    foldTailCallArgs(fn, arch);
    splitLoopSteps(fn, arch);
    // Finalize call arities before the SSA probe: implicit a0..aN argument
    // reads depend on argCount (the Emitter re-runs this idempotently).
    CallArityCache arityCache;
    detail::prepareCallsWithCache(fn, elf, arityCache, arch);
    // SSA-version splitting for dual-use registers — speculative: keep the
    // split only when it recovers more pointer types (idempotent — a fn
    // already split by emitProgram compares equal and is kept as-is).
    speculativeSplitRegVersions(fn, elf, callReturns, callParams, arch, rustFp);
    // Last IR transform: idiom recovery emits raw Div nodes that any
    // later makeBin rebuild would canonicalize back into shifts.
    recoverArithIdioms(fn, arch);
    // IR-path-emulation jump recovery: consumes resolveIndirectTargets
    // Jump sites (indexed slot->target pairs) the table/compare
    // recoveries cannot prove — non-contiguous env sets, guard-intersected
    // ranges, PIC offset tables. Runs before compare-chain recovery so
    // its simplifyFunction sweep cannot disturb freshly recovered
    // compare switches.
    recoverIrPathSwitches(fn, elf, arch);
    // Compare-chain switches run truly last: they rewrite CondJump chains
    // into the same isSwitch terminators jump-table recovery produces, and
    // nothing downstream may rebuild the removed compare blocks' edges.
    recoverCompareSwitches(fn, arch);
    // Indirect-call target annotation: resolveIndirectTargets Call sites
    // (proven bounded index -> table target set, incl. guard-range
    // proofs) recorded on Stmt::callTargets for the emitter's
    // `/* targets: ... */` display. Runs after every IR transform so the
    // sets describe exactly the IR being emitted.
    annotateIndirectCallTargets(fn, elf, arch);
    // Vtable devirtualization annotation: same post-transform slot —
    // records proven vtable-slot call targets on Stmt::vcallTargets for
    // the `/* vcall: ... */` display. Runs unconditionally so stale
    // vcall sets are cleared on re-emission.
    static const std::vector<VtableInfo> kNoVtables;
    annotateVtableCalls(fn, elf, vtables ? *vtables : kNoVtables, arch);
    // Irreducible-entry node splitting runs truly last: it analyzes the
    // final CFG (post compare-switch recovery) and only appends blocks /
    // retargets edges, which no later transform depends on.
    // Join-arm entry splitting: trampolines arm entries that double as
    // continuation targets so the convergence block can establish as the
    // switch join. Runs before tail duplication so its reach analysis sees
    // the final arm structure.
    if (structure) splitJoinArmEntries(fn, arch);
    // Jump-threading reversal for switch arms: duplicates partially-shared
    // case-tail regions per arm so the structurer's cone reasoning sees
    // disjoint per-case regions. Runs before irreducible-entry splitting so
    // that pass analyzes the post-duplication graph.
    if (structure) duplicateThreadedTails(fn, arch);
    // Out-of-switch arm-entry tail duplication: handles pre-switch special
    // cases threaded into small non-postdominating arm entries, after the
    // intra-switch threading pass and before irreducible-entry analysis.
    if (structure) duplicateExternalArmEntryTails(fn, arch);
    if (structure) splitIrreducibleEntries(fn, arch);
    // Provably-redundant mask/extension cleanup is the final expression
    // transform: it only deletes or narrows And/ZeroExt/Extract nodes whose
    // range proof is exact, so it cannot disturb the CFG work above.
    foldRedundantMasks(fn, arch);
    // Opaque-predicate elimination runs after every CFG transform so the
    // solver sees the final condition expressions; folded CondJumps become
    // unconditional edges the structurer then treats like any other.
    foldOpaquePredicates(fn, arch);
    // Control-flow deobfuscation runs last among the CFG folds: it
    // collapses trampoline edges, folds CondJumps whose conditions are
    // provably constant under an established single-predecessor edge
    // fact, and resolves constant-state switch dispatchers. Folded edges
    // become plain Jumps the structurer then treats like any other.
    deobfuscateControlFlow(fn, arch);
    Emitter emitter(fn, elf, structure, callReturns, callParams, typeOverrides,
                    scalarObjects, structOverrides, regNames, frameSlots,
                    sourceLocs, lineMarks, arch, comments, inlineMarks, rustFp,
                    dwarfTypes, ehInfo, nullptr, nullptr, &arityCache);
    const std::string text = emitter.emit();
    std::unordered_set<Addr> addrs;
    collectEmitAddrs(fn, elf, addrs);
    return finalizeEmitDocument(text, addrs, emitter.stmtMarks());
}

EmitDocument emitProgram(std::vector<Function>& functions, const ProgramView& elf, bool structure,
                        const TypeOverrides* typeOverrides,
                        const StructOverrides* structOverrides,
                        const FnRegNames* regNames,
                        const FnFrameSlots* frameSlots,
                        const FnSourceLocs* sourceLocs,
                        const FnLineMarks* lineMarks,
                        const ObjectAccessWidths* preFoldAccesses,
                        const ArchInfo& archIn,
                        const FnComments* comments,
                        const FnInlineMarks* inlineMarks,
                        const RustFingerprint* rustFp,
                        const DwarfTypes* dwarfTypes,
                        const EhFrameInfo* ehInfo,
                        unsigned jobs,
                        AliasStats* aliasStats,
                        const std::vector<VtableInfo>* vtables,
                        std::function<void(std::string_view)> progress,
                        CallArityCache* externalArityCache) {
    const ArchInfo& arch = emitViewArch(elf, archIn);
    std::string activePhase;
    std::chrono::steady_clock::time_point phaseStarted;
    const auto closePhase = [&] {
        if (activePhase.empty()) return;
        const double ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - phaseStarted).count();
        if (progress)
            progress("emit phase " + activePhase + " done ms=" +
                     std::to_string(ms));
        activePhase.clear();
    };
    const auto note = [&](const std::string& msg) {
        constexpr std::string_view prefix = "emit phase ";
        if (msg.rfind(std::string(prefix), 0) == 0) {
            closePhase();
            activePhase = msg.substr(prefix.size());
            phaseStarted = std::chrono::steady_clock::now();
        }
        if (progress) progress(msg);
    };
    // The view's symbol tables are read-only for the whole emission, so
    // name-collision answers are indexed once and shared with the workers.
    const FunctionNameIndex fnNameIndex = buildFunctionNameIndex(elf);
    const FunctionNameIndexScope fnNameScope(&fnNameIndex);
    std::string out;
    // Statement-source marks merged across functions: each emitFunction
    // document's SourceSpans are rebased onto the concatenated text before
    // the program-wide finalize pass derives their line/col spans.
    std::vector<SourceSpan> allSources;
    // Per-function emission work is independent once the whole-program
    // passes have prepared the IR: workers write disjoint indexed slots and
    // results are consumed in index order, so --jobs N output is
    // byte-identical to --jobs 1. Shared inputs (the elf view, override
    // maps, scalar objects, DWARF data, and call-type maps) are read-only
    // inside the pool; progress callbacks are serialized by the caller.
    const bool parEmit = jobs > 1 && functions.size() > 1;
    const unsigned emitWorkers =
        parEmit ? std::min<unsigned>(jobs, static_cast<unsigned>(functions.size())) : 1;
    const auto runEmitPool = [&](const auto& fn) {
        if (!parEmit) {
            for (size_t i = 0; i < functions.size(); ++i) fn(i);
            return;
        }
        std::atomic<size_t> next{0};
        auto worker = [&]() {
            const FunctionNameIndexScope workerNameScope(&fnNameIndex);
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= functions.size()) break;
                fn(i);
            }
        };
        std::vector<std::thread> threads;
        threads.reserve(emitWorkers);
        for (unsigned t = 0; t < emitWorkers; ++t)
            threads.emplace_back(worker);
        for (auto& thread : threads) thread.join();
    };
    // Demand-scan the final IR for pseudo-op helpers before writing the
    // prelude. These definitions are type-agnostic macros, so emitting the
    // full x64/AArch64/IR-v2 helper battery into every tiny RV32 function is
    // noisy and can even trip consumer-side lint/tests. Only helpers whose
    // corresponding IR nodes survive to emission are defined.
    bool anyWidthIrv2 = false;
    bool anyFlagIrv2 = false;
    std::set<uint32_t> usedIntrinsics;
    std::unordered_set<const Expr*> helperScanSeen;
    const auto scanHelperExpr = [&](const ExprPtr& e, auto&& self) -> void {
        if (!e || !helperScanSeen.insert(e.get()).second) return;
        switch (e->kind) {
        case Expr::Kind::Extract:
        case Expr::Kind::Concat:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            anyWidthIrv2 = true;
            break;
        case Expr::Kind::Flag:
            anyFlagIrv2 = true;
            break;
        case Expr::Kind::Intrinsic:
            usedIntrinsics.insert(e->auxOp);
            break;
        default:
            break;
        }
        for (const auto& arg : e->args) self(arg, self);
        self(e->lhs, self);
        self(e->rhs, self);
        self(e->selElse, self);
    };
    const auto scanHelpers = [&](const ExprPtr& e) {
        scanHelperExpr(e, scanHelperExpr);
    };
    for (const auto& fn : functions) {
        for (const auto& b : fn.blocks) {
            for (const auto& st : b.stmts) {
                scanHelpers(st.value);
                scanHelpers(st.addr);
                scanHelpers(st.mask);
                scanHelpers(st.callee);
                scanHelpers(st.cond);
                for (const auto& arg : st.args) scanHelpers(arg);
            }
            scanHelpers(b.term.cond);
            scanHelpers(b.term.targetExpr);
            scanHelpers(b.term.retVal);
            scanHelpers(b.term.switchIndex);
            for (const auto& arg : b.term.tailArgs) scanHelpers(arg);
        }
    }

    out += "/* Generated by riscv-decomp (" +
           std::string(arch.id == ArchId::RV32 ? "RV32I" : "RV64I") +
           "). Pseudocode, not guaranteed to recompile. */\n";
    out += "#include <stdint.h>\n#include <math.h>\n\n";
    // Memory/vector/FP helper definitions are collected off to the
    // side here. Which ones are needed is a print-time property of
    // the finished bodies, so the actual prelude is selected after
    // body emission and inserted at helperPreludeSentinel below.
    std::string demandHelperDefs;
    demandHelperDefs += "static inline void dc_memcpy(void *d, const void *s, uint64_t n){"
           "unsigned char *dd=(unsigned char *)d;const unsigned char *ss=(const unsigned char *)s;"
           "for(uint64_t i=0;i<n;++i)dd[i]=ss[i];}\n\n";
    // 128-bit memory access helpers are candidates for every architecture:
    // wide-slice printing (vector memory decomposition) can reference them
    // on any target whose lifter produces >64-bit memory accesses.
    demandHelperDefs += "static inline unsigned __int128 dc_load128(uintptr_t a){"
           "uint64_t lo,hi;dc_memcpy(&lo,(const void *)a,8);"
           "dc_memcpy(&hi,(const void *)(a+8),8);"
           "return ((unsigned __int128)hi<<64)|(unsigned __int128)lo;}\n";
    demandHelperDefs += "static inline void dc_store128(uintptr_t a,unsigned __int128 v){"
           "uint64_t lo=(uint64_t)v,hi=(uint64_t)(v>>64);"
           "dc_memcpy((void *)a,&lo,8);dc_memcpy((void *)(a+8),&hi,8);}\n\n";
    // Split-vector lane compression: architectural 128-bit vector registers
    // are represented as a scalar-FP low lane plus a uint64 high companion.
    // dc_v128 rebuilds the wide bit container from the lanes (replacing the
    // ~76-char shift/or reconstruction at every wide read) and dc_vsplit128
    // distributes a wide value into the lanes (replacing the braced
    // vtmp-ceremony at every vector assignment). Both evaluate their wide
    // argument exactly once, matching the expanded forms bit-for-bit.
    demandHelperDefs += "static inline unsigned __int128 dc_v128(double lo,uint64_t hi){"
           "uint64_t u;dc_memcpy(&u,&lo,8);"
           "return ((unsigned __int128)hi<<64)|(unsigned __int128)u;}\n";
    demandHelperDefs += "static inline void dc_vsplit128(unsigned __int128 w,double *lo,uint64_t *hi){"
           "uint64_t u=(uint64_t)w;dc_memcpy(lo,&u,8);*hi=(uint64_t)(w>>64);}\n";
    if (arch.id == ArchId::X64 || arch.id == ArchId::AARCH64) {
        demandHelperDefs += "static inline unsigned __int128 dc_splat8(uint64_t x){"
               "unsigned __int128 v=(uint8_t)x;v|=v<<8;v|=v<<16;v|=v<<32;v|=v<<64;return v;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_splat16(uint64_t x){"
               "unsigned __int128 v=(uint16_t)x;v|=v<<16;v|=v<<32;v|=v<<64;return v;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_splat32(uint64_t x){"
               "unsigned __int128 v=(uint32_t)x;v|=v<<32;v|=v<<64;return v;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_splat64(uint64_t x){"
               "unsigned __int128 v=x;return v|(v<<64);}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpeq8x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<16;++i){"
               "unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;"
               "unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;"
               "r|=((x==y)?(unsigned __int128)0xff:(unsigned __int128)0)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpeq16x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<8;++i){"
               "unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;"
               "unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;"
               "r|=((x==y)?(unsigned __int128)0xffff:(unsigned __int128)0)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpeq32x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<4;++i){"
               "unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffff;"
               "unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffff;"
               "r|=((x==y)?(unsigned __int128)0xffffffff:(unsigned __int128)0)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpeq64x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<2;++i){"
               "unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;"
               "unsigned __int128 y=(b>>(i*64))&(unsigned __int128)0xffffffffffffffffull;"
               "r|=((x==y)?(unsigned __int128)0xffffffffffffffffull:(unsigned __int128)0)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpgt8x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<16;++i){"
               "int8_t x=(int8_t)(uint8_t)(a>>(i*8));int8_t y=(int8_t)(uint8_t)(b>>(i*8));"
               "r|=((x>y)?(unsigned __int128)0xff:(unsigned __int128)0)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpgt16x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<8;++i){"
               "int16_t x=(int16_t)(uint16_t)(a>>(i*16));int16_t y=(int16_t)(uint16_t)(b>>(i*16));"
               "r|=((x>y)?(unsigned __int128)0xffff:(unsigned __int128)0)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpgt32x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<4;++i){"
               "int32_t x=(int32_t)(uint32_t)(a>>(i*32));int32_t y=(int32_t)(uint32_t)(b>>(i*32));"
               "r|=((x>y)?(unsigned __int128)0xffffffffull:(unsigned __int128)0)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pcmpgt64x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<2;++i){"
               "int64_t x=(int64_t)(uint64_t)(a>>(i*64));int64_t y=(int64_t)(uint64_t)(b>>(i*64));"
               "r|=((x>y)?(unsigned __int128)0xffffffffffffffffull:(unsigned __int128)0)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pminu8x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;r|=((x<y)?x:y)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmins8x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<16;++i){int8_t x=(int8_t)(uint8_t)(a>>(i*8));int8_t y=(int8_t)(uint8_t)(b>>(i*8));r|=((x<y)?(unsigned __int128)(uint8_t)x:(unsigned __int128)(uint8_t)y)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmaxu8x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;r|=((x>y)?x:y)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmaxs8x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<16;++i){int8_t x=(int8_t)(uint8_t)(a>>(i*8));int8_t y=(int8_t)(uint8_t)(b>>(i*8));r|=((x>y)?(unsigned __int128)(uint8_t)x:(unsigned __int128)(uint8_t)y)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pminu16x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;r|=((x<y)?x:y)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmins16x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<8;++i){int16_t x=(int16_t)(uint16_t)(a>>(i*16));int16_t y=(int16_t)(uint16_t)(b>>(i*16));r|=((x<y)?(unsigned __int128)(uint16_t)x:(unsigned __int128)(uint16_t)y)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmaxu16x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;r|=((x>y)?x:y)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmaxs16x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<8;++i){int16_t x=(int16_t)(uint16_t)(a>>(i*16));int16_t y=(int16_t)(uint16_t)(b>>(i*16));r|=((x>y)?(unsigned __int128)(uint16_t)x:(unsigned __int128)(uint16_t)y)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pminu32x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;r|=((x<y)?x:y)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmins32x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<4;++i){int32_t x=(int32_t)(uint32_t)(a>>(i*32));int32_t y=(int32_t)(uint32_t)(b>>(i*32));r|=((x<y)?(unsigned __int128)(uint32_t)x:(unsigned __int128)(uint32_t)y)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmaxu32x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;r|=((x>y)?x:y)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmaxs32x128(unsigned __int128 a,unsigned __int128 b){"
               "unsigned __int128 r=0;for(int i=0;i<4;++i){int32_t x=(int32_t)(uint32_t)(a>>(i*32));int32_t y=(int32_t)(uint32_t)(b>>(i*32));r|=((x>y)?(unsigned __int128)(uint32_t)x:(unsigned __int128)(uint32_t)y)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_padd8x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;r|=((x+y)&(unsigned __int128)0xff)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_padd16x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;r|=((x+y)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_padd32x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;r|=((x+y)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_padd64x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 y=(b>>(i*64))&(unsigned __int128)0xffffffffffffffffull;r|=((x+y)&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psub8x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;r|=((x-y)&(unsigned __int128)0xff)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psub16x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;r|=((x-y)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psub32x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;r|=((x-y)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psub64x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 y=(b>>(i*64))&(unsigned __int128)0xffffffffffffffffull;r|=((x-y)&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmuldq32x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int j=0;j<2;++j){int64_t x=(int32_t)(uint32_t)(a>>(j*64));int64_t y=(int32_t)(uint32_t)(b>>(j*64));r|=((unsigned __int128)(uint64_t)(x*y))<<(j*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmuludq32x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int j=0;j<2;++j){uint64_t x=(uint32_t)(a>>(j*64));uint64_t y=(uint32_t)(b>>(j*64));r|=((unsigned __int128)(x*y))<<(j*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmull16x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;r|=((x*y)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_pmull32x128(unsigned __int128 a,unsigned __int128 b){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;r|=((x*y)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psll16x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 s=(unsigned __int128)(c>=16?0:((x<<c)&(unsigned __int128)0xffff));r|=(s&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psrl16x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 s=(unsigned __int128)(c>=16?0:(x>>c));r|=(s&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psra16x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 s=(c>=16?((((int16_t)x)<0)?(unsigned __int128)0xffff:(unsigned __int128)0):(unsigned __int128)(((int16_t)x)>>c));r|=(s&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psll32x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 s=(unsigned __int128)(c>=32?0:((x<<c)&(unsigned __int128)0xffffffffull));r|=(s&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psrl32x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 s=(unsigned __int128)(c>=32?0:(x>>c));r|=(s&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psra32x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 s=(c>=32?((((int32_t)x)<0)?(unsigned __int128)0xffffffffull:(unsigned __int128)0):(unsigned __int128)(((int32_t)x)>>c));r|=(s&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psll64x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 s=(unsigned __int128)(c>=64?0:((x<<c)&(unsigned __int128)0xffffffffffffffffull));r|=(s&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psrl64x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 s=(unsigned __int128)(c>=64?0:(x>>c));r|=(s&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_psra64x128(unsigned __int128 a,unsigned c){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 s=(c>=64?((((int64_t)x)<0)?(unsigned __int128)0xffffffffffffffffull:(unsigned __int128)0):(unsigned __int128)(((int64_t)x)>>c));r|=(s&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kmerge8x128(unsigned __int128 a,unsigned __int128 b,uint64_t k){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;r|=(((k>>i)&1?x:y)&(unsigned __int128)0xff)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kzero8x128(unsigned __int128 a,uint64_t k){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;r|=(((k>>i)&1?x:(unsigned __int128)0)&(unsigned __int128)0xff)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_bblend8x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 m){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 x=(a>>(i*8))&(unsigned __int128)0xff;unsigned __int128 y=(b>>(i*8))&(unsigned __int128)0xff;unsigned __int128 mm=(m>>(i*8))&(unsigned __int128)0xff;r|=((mm?x:y)&(unsigned __int128)0xff)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kmerge16x128(unsigned __int128 a,unsigned __int128 b,uint64_t k){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;r|=(((k>>i)&1?x:y)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kzero16x128(unsigned __int128 a,uint64_t k){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;r|=(((k>>i)&1?x:(unsigned __int128)0)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_bblend16x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 m){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 x=(a>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 y=(b>>(i*16))&(unsigned __int128)0xffff;unsigned __int128 mm=(m>>(i*16))&(unsigned __int128)0xffff;r|=((mm?x:y)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kmerge32x128(unsigned __int128 a,unsigned __int128 b,uint64_t k){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;r|=(((k>>i)&1?x:y)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kzero32x128(unsigned __int128 a,uint64_t k){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;r|=(((k>>i)&1?x:(unsigned __int128)0)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_bblend32x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 m){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 x=(a>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 y=(b>>(i*32))&(unsigned __int128)0xffffffffull;unsigned __int128 mm=(m>>(i*32))&(unsigned __int128)0xffffffffull;r|=((mm?x:y)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kmerge64x128(unsigned __int128 a,unsigned __int128 b,uint64_t k){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 y=(b>>(i*64))&(unsigned __int128)0xffffffffffffffffull;r|=(((k>>i)&1?x:y)&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_kzero64x128(unsigned __int128 a,uint64_t k){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;r|=(((k>>i)&1?x:(unsigned __int128)0)&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_bblend64x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 m){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 x=(a>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 y=(b>>(i*64))&(unsigned __int128)0xffffffffffffffffull;unsigned __int128 mm=(m>>(i*64))&(unsigned __int128)0xffffffffffffffffull;r|=((mm?x:y)&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
        demandHelperDefs += "    static inline uint64_t dc_vpcmpb8x128_msk(unsigned __int128 a,unsigned __int128 b,uint64_t k){uint64_t r=0;for(int i=0;i<16;++i)if((k>>i)&1)r|=(uint64_t)(((uint8_t)(a>>(i*8)))==((uint8_t)(b>>(i*8))))<<i;return r;}\n\nstatic inline unsigned __int128 dc_pshufb8x128(unsigned __int128 t,unsigned __int128 c){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 cb=(c>>(i*8))&(unsigned __int128)0xff;if(!(cb&(unsigned __int128)0x80)){unsigned __int128 b=(t>>((cb&(unsigned __int128)0xf)*8))&(unsigned __int128)0xff;r|=b<<(i*8);}}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_vpermt2w8x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 ix){unsigned __int128 r=0;for(int i=0;i<16;++i){unsigned __int128 s=(ix>>(i*8))&(unsigned __int128)0xff;unsigned __int128 src=(s&(unsigned __int128)0x10)?b:a;unsigned sh=(unsigned)(s&(unsigned __int128)0xf)*8;r|=((src>>sh)&(unsigned __int128)0xff)<<(i*8);}return r;}\n";
        demandHelperDefs += "static inline uint64_t dc_pmovmskb8x128(unsigned __int128 a){uint64_t r=0;for(int i=0;i<16;++i)r|=((a>>(i*8+7))&(unsigned __int128)1)<<i;return r;}\n";
        demandHelperDefs += "static inline uint64_t dc_pmovmskb8x256(unsigned __int128 lo,unsigned __int128 hi){uint64_t r=0;for(int i=0;i<16;++i)r|=((lo>>(i*8+7))&(unsigned __int128)1)<<i;for(int i=0;i<16;++i)r|=((hi>>(i*8+7))&(unsigned __int128)1)<<(i+16);return r;}\n";
        demandHelperDefs += "static inline uint64_t dc_cmpmaskg8x256(unsigned __int128 alo,unsigned __int128 ahi,unsigned __int128 blo,unsigned __int128 bhi,int op,uint64_t km){uint64_t r=0;for(int i=0;i<32;++i){unsigned __int128 av=i<16?alo:ahi;unsigned __int128 bv=i<16?blo:bhi;unsigned sh=(unsigned)(i&15)*8;int x,y;if(op>=6){x=(int)(int8_t)((av>>sh)&(unsigned __int128)0xff);y=(int)(int8_t)((bv>>sh)&(unsigned __int128)0xff);}else{x=(int)(uint8_t)((av>>sh)&(unsigned __int128)0xff);y=(int)(uint8_t)((bv>>sh)&(unsigned __int128)0xff);}int c;if(op==0)c=(x==y);else if(op==1)c=(x!=y);else if(op==2)c=(x<y);else if(op==3)c=(x<=y);else if(op==4)c=(x>y);else if(op==5)c=(x>=y);else if(op==6)c=(x<y);else if(op==7)c=(x<=y);else if(op==8)c=(x>y);else c=(x>=y);r|=(uint64_t)(((km>>i)&1)?c:0)<<i;}return r;}\n";
        demandHelperDefs += "static inline uint64_t dc_cmpmaskg8x128(unsigned __int128 a,unsigned __int128 b,int op,uint64_t km){uint64_t r=0;for(int i=0;i<16;++i){unsigned sh=(unsigned)i*8;unsigned __int128 av=a,bv=b;int x,y;if(op>=6){x=(int)(int8_t)((av>>sh)&(unsigned __int128)0xff);y=(int)(int8_t)((bv>>sh)&(unsigned __int128)0xff);}else{x=(int)(uint8_t)((av>>sh)&(unsigned __int128)0xff);y=(int)(uint8_t)((bv>>sh)&(unsigned __int128)0xff);}int c;if(op==0)c=(x==y);else if(op==1)c=(x!=y);else if(op==2)c=(x<y);else if(op==3)c=(x<=y);else if(op==4)c=(x>y);else if(op==5)c=(x>=y);else if(op==6)c=(x<y);else if(op==7)c=(x<=y);else if(op==8)c=(x>y);else c=(x>=y);r|=(uint64_t)(((km>>i)&1)?c:0)<<i;}return r;}\n";
        demandHelperDefs += "static inline uint64_t dc_cmpmask8x256(unsigned __int128 alo,unsigned __int128 ahi,unsigned __int128 blo,unsigned __int128 bhi,int op){uint64_t r=0;for(int i=0;i<32;++i){unsigned __int128 av=i<16?alo:ahi;unsigned __int128 bv=i<16?blo:bhi;unsigned sh=(unsigned)(i&15)*8;int x=(int)(int8_t)((av>>sh)&(unsigned __int128)0xff);int y=(int)(int8_t)((bv>>sh)&(unsigned __int128)0xff);int c=op==0?(x==y):(x!=y);r|=(uint64_t)(c&1)<<i;}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_vpermt2w16x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 ix){unsigned __int128 r=0;for(int i=0;i<8;++i){unsigned __int128 s=(ix>>(i*8))&(unsigned __int128)0xff;unsigned __int128 src=(s&(unsigned __int128)0x10)?b:a;unsigned sh=(unsigned)(s&(unsigned __int128)0xf)*16;r|=((src>>sh)&(unsigned __int128)0xffff)<<(i*16);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_vpermt2w32x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 ix){unsigned __int128 r=0;for(int i=0;i<4;++i){unsigned __int128 s=(ix>>(i*8))&(unsigned __int128)0xff;unsigned __int128 src=(s&(unsigned __int128)0x10)?b:a;unsigned sh=(unsigned)(s&(unsigned __int128)0xf)*32;r|=((src>>sh)&(unsigned __int128)0xffffffffull)<<(i*32);}return r;}\n";
        demandHelperDefs += "static inline unsigned __int128 dc_vpermt2w64x128(unsigned __int128 a,unsigned __int128 b,unsigned __int128 ix){unsigned __int128 r=0;for(int i=0;i<2;++i){unsigned __int128 s=(ix>>(i*8))&(unsigned __int128)0xff;unsigned __int128 src=(s&(unsigned __int128)0x10)?b:a;unsigned sh=(unsigned)(s&(unsigned __int128)0xf)*64;r|=((src>>sh)&(unsigned __int128)0xffffffffffffffffull)<<(i*64);}return r;}\n";
    }
    // Placeholder replaced after body emission with only the helper
    // definitions whose names survive in the fixed prelude or body
    // text (plus their helper-internal dependencies).
    const std::string helperPreludeSentinel =
        "/*__DC_HELPER_PRELUDE__*/\n";
    out += helperPreludeSentinel;

    // Width/vector placeholders: exact arbitrary-width semantics cannot be
    // represented in portable scalar C. These definitions keep the emitted
    // pseudocode syntactically self-contained; narrow cases are printed as
    // exact native bit operations whenever their widths are known.
    if (anyWidthIrv2) {
        demandHelperDefs += "#define __dc_zext(x,b) ((uint64_t)(uintptr_t)(x) & ((b)>=64?~(uint64_t)0:((1ull<<(b))-1ull)))\n";
        demandHelperDefs += "#define __dc_sext(x,b) ((uint64_t)(uintptr_t)(x))\n";
        demandHelperDefs += "#define __dc_extract(x,lo,b) (((uint64_t)(uintptr_t)(x)>>(lo))&((b)>=64?~(uint64_t)0:((1ull<<(b))-1ull)))\n";
        demandHelperDefs += "#define __dc_concat(hi,lo) ((uint64_t)(uintptr_t)(hi)|(uint64_t)(uintptr_t)(lo))\n";
        demandHelperDefs += "#define __dc_wide_vector() (0 /* wide vector expression not recovered */)\n";
    }
    if (anyFlagIrv2) {
        demandHelperDefs += "#define __dc_flag_carry_add(a,b) (((uint64_t)(uintptr_t)(a)+(uint64_t)(uintptr_t)(b))<(uint64_t)(uintptr_t)(a))\n";
        demandHelperDefs += "#define __dc_flag_carry_sub(a,b) ((uint64_t)(uintptr_t)(a)<(uint64_t)(uintptr_t)(b))\n";
        demandHelperDefs += "#define __dc_flag_overflow_add(a,b) ((((uint64_t)(uintptr_t)(a)^((uint64_t)(uintptr_t)(a)+(uint64_t)(uintptr_t)(b)))&((uint64_t)(uintptr_t)(b)^((uint64_t)(uintptr_t)(a)+(uint64_t)(uintptr_t)(b))))>>63)\n";
        demandHelperDefs += "#define __dc_flag_overflow_sub(a,b) ((((uint64_t)(uintptr_t)(a)^(uint64_t)(uintptr_t)(b))&((uint64_t)(uintptr_t)(a)^((uint64_t)(uintptr_t)(a)-(uint64_t)(uintptr_t)(b))))>>63)\n";
    }
    // x64 widening multiply/divide intrinsics. The 128-bit forms use GCC's
    // integer extension in emitted pseudocode; narrow div inputs are already
    // sign/zero-extended by the lifter, with overflow/fault behavior remaining
    // an interpreter concern rather than a host-C concern. Each definition is
    // emitted only when that intrinsic survives in the final IR.
    if (usedIntrinsics.count(1))
        out += "#define __dc_intrinsic_1(a,b) ((uint64_t)((((__int128)(int64_t)(a))*((__int128)(int64_t)(b)))>>64))\n";
    if (usedIntrinsics.count(2))
        out += "#define __dc_intrinsic_2(a,b) ((uint64_t)((((unsigned __int128)(uint64_t)(a))*((unsigned __int128)(uint64_t)(b)))>>64))\n";
    if (usedIntrinsics.count(3))
        out += "#define __dc_intrinsic_3(lo,hi,d) ((uint64_t)(((((unsigned __int128)(uint64_t)(hi))<<64)|(uint64_t)(lo))/(uint64_t)(d)))\n";
    if (usedIntrinsics.count(4))
        out += "#define __dc_intrinsic_4(lo,hi,d) ((uint64_t)(((((unsigned __int128)(uint64_t)(hi))<<64)|(uint64_t)(lo))%(uint64_t)(d)))\n";
    if (usedIntrinsics.count(5))
        out += "#define __dc_intrinsic_5(lo,hi,d) ((uint64_t)(((__int128)((((unsigned __int128)(uint64_t)(hi))<<64)|(uint64_t)(lo)))/(__int128)(int64_t)(d)))\n";
    if (usedIntrinsics.count(6))
        out += "#define __dc_intrinsic_6(lo,hi,d) ((uint64_t)(((__int128)((((unsigned __int128)(uint64_t)(hi))<<64)|(uint64_t)(lo)))%(__int128)(int64_t)(d)))\n";
    if (usedIntrinsics.count(19))
        out += "#define __dc_intrinsic_19(v,d,w,s) ((s)?(uint64_t)((int64_t)(v)/(int64_t)(d)):(uint64_t)((uint64_t)(v)/(uint64_t)(d)))\n";
    if (usedIntrinsics.count(20))
        out += "#define __dc_intrinsic_20(v,d,w,s) ((s)?(uint64_t)((int64_t)(v)%(int64_t)(d)):(uint64_t)((uint64_t)(v)%(uint64_t)(d)))\n";
    // pcmpistri/vpcmpistri byte-mode string compare — the re-raised matrix
    // form. Returns packed bits: [15:0] IntRes2 after polarity, 16/17 the
    // any-null evidence for src1/src2, [22:18] the index-scan result.
    // A real function (not a macro) since the matrix needs loops; the
    // semantics mirror X64Emu evalIntrinsic case 21 exactly.
    if (usedIntrinsics.count(21))
        out += "static inline uint64_t __dc_intrinsic_21(unsigned __int128 a,unsigned __int128 b,uint64_t c){"
               "uint8_t ab[16],bb[16];int va_[16],vb_[16],i,j;unsigned res2=0,idx=16;"
               "for(i=0;i<16;i++){ab[i]=(uint8_t)(a>>(i*8));bb[i]=(uint8_t)(b>>(i*8));}"
               "for(i=0;i<16;i++){va_[i]=ab[i]!=0&&(i==0||va_[i-1]);vb_[i]=bb[i]!=0&&(i==0||vb_[i-1]);}"
               "{int agg=(c>>2)&3,negM=((c>>4)&3)==3,negP=((c>>4)&3)==1;"
               "for(i=0;i<16;i++){int bit;"
               "if(agg==0){int anyJ=0;for(j=0;j<16;j++)anyJ=anyJ||(va_[j]&&bb[i]==ab[j]);bit=vb_[i]&&anyJ;}"
               "else{int both=va_[i]&&vb_[i],none=!va_[i]&&!vb_[i];bit=both?(ab[i]==bb[i]):none;}"
               "if(negP)bit=!bit;else if(negM){if(vb_[i])bit=!bit;}"
               "if(bit)res2|=1u<<i;}"
               "if((c>>6)&1){for(i=0;i<16;i++){if(res2&(1u<<i))idx=(unsigned)i;}}"
               "else{for(i=15;i>=0;i--){if(res2&(1u<<i))idx=(unsigned)i;}}}"
               "return (uint64_t)res2|((uint64_t)(!va_[15])<<16)|((uint64_t)(!vb_[15])<<17)|((uint64_t)idx<<18);}\n";
    // x64 conversion intrinsics whose input IR value is already represented
    // as a C floating value. These are exact for finite in-range inputs;
    // x86's invalid-input indefinite value remains pseudocode-only.
    if (usedIntrinsics.count(7))
        out += "#define __dc_intrinsic_7(x) ((int32_t)(float)(x))\n";
    if (usedIntrinsics.count(8))
        out += "#define __dc_intrinsic_8(x) ((int32_t)(double)(x))\n";
    if (usedIntrinsics.count(9))
        out += "#define __dc_intrinsic_9(x) ((int64_t)(float)(x))\n";
    if (usedIntrinsics.count(10))
        out += "#define __dc_intrinsic_10(x) ((int64_t)(double)(x))\n";
    if (usedIntrinsics.count(11))
        out += "#define __dc_intrinsic_11(x) ((float)(int64_t)(x))\n";
    if (usedIntrinsics.count(12))
        out += "#define __dc_intrinsic_12(x) ((double)(int64_t)(x))\n";
    // AArch64 packed vector/bit intrinsics are architecture-specific pseudo-ops.
    // Preserve the first input as an opaque value so emitted pseudocode stays
    // syntactically self-contained even when no scalar expansion exists yet.
    if (usedIntrinsics.count(512))
        out += "#define __dc_intrinsic_512(x,...) ((uint64_t)(uintptr_t)(x))\n";
    if (!usedIntrinsics.empty()) out += "\n";

    // DWARF enum declarations: only enums actually named by a recovered
    // type spelling are emitted (demand-driven like the FP/atomic
    // helpers below). Spellings come from every channel that can carry
    // an `enum X` type: signature overrides (DWARF/--type params and
    // return types), struct-member overrides, and frame slots.
    if (dwarfTypes) {
        std::vector<std::string> enumSpellings;
        if (typeOverrides) {
            for (const auto& [addr, o] : *typeOverrides) {
                (void)addr;
                if (!o.retType.empty()) enumSpellings.push_back(o.retType);
                for (const auto& p : o.params)
                    if (!p.empty()) enumSpellings.push_back(p);
            }
        }
        if (structOverrides) {
            for (const auto& [addr, regs] : *structOverrides) {
                (void)addr;
                for (const auto& [reg, so] : regs) {
                    (void)reg;
                    for (const auto& m : so.members)
                        if (!m.type.empty()) enumSpellings.push_back(m.type);
                }
            }
        }
        if (frameSlots) {
            for (const auto& [addr, slots] : *frameSlots) {
                (void)addr;
                for (const auto& s : slots) {
                    if (!s.type.empty()) enumSpellings.push_back(s.type);
                    for (const auto& m : s.structMembers)
                        if (!m.type.empty()) enumSpellings.push_back(m.type);
                }
            }
        }
        // Typedef aliases referenced by any recovered spelling get
        // `typedef <underlying> <name>;` declarations (dependency order);
        // their underlying spellings join the enum scan so
        // `typedef enum E TE;` still sees the `enum E { ... };` decl.
        const std::vector<std::string> tdUsed =
            dwarfTypedefsUsed(dwarfTypes, enumSpellings);
        if (!tdUsed.empty()) {
            std::vector<std::string> withUnderlying = enumSpellings;
            for (const std::string& n : tdUsed) {
                const auto it = dwarfTypes->typedefs.find(n);
                if (it != dwarfTypes->typedefs.end())
                    withUnderlying.push_back(it->second.underlying);
            }
            out += dwarfEnumDeclText(dwarfTypes, withUnderlying);
            out += dwarfTypedefDeclText(dwarfTypes, tdUsed);
        } else {
            out += dwarfEnumDeclText(dwarfTypes, enumSpellings);
        }
    }

    // FP helpers are emitted only when some function actually uses the FP
    // register file or FP-typed memory ops — keeps integer-only output clean.
    const auto exprUsesFp = [](const ExprPtr& e, auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::FImm || e->kind == Expr::Kind::Fma) return true;
        if (e->kind == Expr::Kind::Load && e->fpSize) return true;
        if (e->kind == Expr::Kind::Bin && isFpBinOp(e->binOp)) return true;
        if (e->kind == Expr::Kind::Un && isFpUnOp(e->unOp)) return true;
        for (const auto& arg : e->args)
            if (self(arg, self)) return true;
        return self(e->lhs, self) || self(e->rhs, self) || self(e->selElse, self);
    };
    bool anyFp = false;
    bool anyAtomic = false;
    bool anyAtomicD = false;
    bool anySyscall = false;
    bool anyX64Syscall = false;
    bool anyA64Syscall = false;
    bool anyClmul = false;
    // Zbc clmul ops print as dc_clmul* helper calls; the helpers are emitted
    // only when some expression actually uses them.
    const auto exprUsesClmul = [](const ExprPtr& e, auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Bin &&
            (e->binOp == BinOp::Clmul || e->binOp == BinOp::ClmulH ||
             e->binOp == BinOp::ClmulR))
            return true;
        for (const auto& arg : e->args)
            if (self(arg, self)) return true;
        return self(e->lhs, self) || self(e->rhs, self) || self(e->selElse, self);
    };
    for (const auto& fn : functions) {
        if (anyFp && anyAtomic && anySyscall && anyClmul) break;
        for (const auto& b : fn.blocks) {
            if (anyFp && anyAtomic && anySyscall && anyClmul) break;
            for (const auto& st : b.stmts) {
                if (st.kind == StmtKind::Store && st.atomic) {
                    anyAtomic = true;
                    if (st.width == 8) anyAtomicD = true;
                }
                if (st.kind == StmtKind::Syscall &&
                    st.syscallNum == kScRvEcall)
                    anySyscall = true;
                if (st.kind == StmtKind::Syscall &&
                    st.syscallNum == kScX64Syscall)
                    anyX64Syscall = true;
                if (st.kind == StmtKind::Syscall &&
                    st.syscallNum == kScA64Syscall)
                    anyA64Syscall = true;
                if (!anyClmul &&
                    (exprUsesClmul(st.value, exprUsesClmul) ||
                     exprUsesClmul(st.addr, exprUsesClmul) ||
                     exprUsesClmul(st.callee, exprUsesClmul) ||
                     std::any_of(st.args.begin(), st.args.end(),
                                 [&](const ExprPtr& a) {
                                     return exprUsesClmul(a, exprUsesClmul);
                                 })))
                    anyClmul = true;
                if (anyFp && anyAtomic && anyClmul) break;
                if (st.fpSize || arch.regs.isFp(st.dst) || exprUsesFp(st.value, exprUsesFp)) {
                    anyFp = true;
                    break;
                }
                if (st.kind == StmtKind::Call &&
                    (exprUsesFp(st.callee, exprUsesFp) ||
                     exprUsesFp(st.cond, exprUsesFp) ||
                     std::any_of(st.args.begin(), st.args.end(),
                                 [&](const ExprPtr& a) {
                                     return exprUsesFp(a, exprUsesFp);
                                 }))) {
                    anyFp = true;
                    break;
                }
                if (st.kind == StmtKind::Store &&
                    (st.fpSize || exprUsesFp(st.value, exprUsesFp))) {
                    anyFp = true;
                    break;
                }
            }
            const Terminator& t = b.term;
            if (!anyFp &&
                (exprUsesFp(t.cond, exprUsesFp) || exprUsesFp(t.targetExpr, exprUsesFp) ||
                 exprUsesFp(t.retVal, exprUsesFp) || exprUsesFp(t.switchIndex, exprUsesFp)))
                anyFp = true;
            if (!anyFp)
                for (const auto& a : t.tailArgs)
                    if (exprUsesFp(a, exprUsesFp)) { anyFp = true; break; }
            if (!anyClmul &&
                (exprUsesClmul(t.cond, exprUsesClmul) ||
                 exprUsesClmul(t.targetExpr, exprUsesClmul) ||
                 exprUsesClmul(t.retVal, exprUsesClmul) ||
                 exprUsesClmul(t.switchIndex, exprUsesClmul)))
                anyClmul = true;
            if (!anyClmul)
                for (const auto& a : t.tailArgs)
                    if (exprUsesClmul(a, exprUsesClmul)) { anyClmul = true; break; }
        }
    }
    if (anyFp) {
        // FP helper candidates: raw bit moves, fclass, and conversion
        // routines. Demand selection below keeps only the ones printed.
        demandHelperDefs += "static inline uint32_t dc_f2u32(float f){uint32_t u;dc_memcpy(&u,&f,4);return u;}\n";
        demandHelperDefs += "static inline float dc_u32f(uint32_t u){float f;dc_memcpy(&f,&u,4);return f;}\n";
        demandHelperDefs += "static inline double dc_u64d(uint64_t u){double d;dc_memcpy(&d,&u,8);return d;}\n";
        demandHelperDefs += "static inline uint64_t dc_d64u(double d){uint64_t u;dc_memcpy(&u,&d,8);return u;}\n";
        demandHelperDefs += "static inline int dc_fclass_s(float f){uint32_t u=dc_f2u32(f);"
               "uint32_t e=(u>>23)&0xff,fr=u&0x7fffff;int s=u>>31;"
               "if(e==0xff){if(fr)return (fr&0x400000)?512:256;return s?1:128;}"
               "if(e==0){if(!fr)return s?8:16;return s?4:32;}"
               "return s?2:64;}\n";
        demandHelperDefs += "static inline int dc_fclass_d(double d){uint64_t u;dc_memcpy(&u,&d,8);"
               "uint64_t e=(u>>52)&0x7ff,fr=u&0xfffffffffffffull;int s=(int)(u>>63);"
               "if(e==0x7ff){if(fr)return (fr&0x8000000000000ull)?512:256;return s?1:128;}"
               "if(e==0){if(!fr)return s?8:16;return s?4:32;}"
               "return s?2:64;}\n";
        // fp16/bf16 <-> fp32 and round-to-odd narrows (IR UnOps FCvtSH/HS/
        // SB/BS/TO). Helpers take and return raw bit patterns — vector lanes
        // carry bits, not host floats.
        demandHelperDefs += "static inline uint32_t dc_f16_to_f32_bits(uint32_t h){"
               "uint32_t s=(h&0x8000u)<<16,e=(h>>10)&31u,f=h&1023u;"
               "if(e==0){if(!f)return s;int p=0;uint32_t m=f;"
               "while(m>>=1)++p;return s|((uint32_t)(p+103)<<23)|"
               "((f-(1u<<p))<<(23-p));}"
               "if(e==31)return s|0x7f800000u|(f?0x00400000u|(f<<13):0u);"
               "return s|((e+112u)<<23)|(f<<13);}\n";
        demandHelperDefs += "static inline uint32_t dc_f32_to_f16_bits(uint32_t u){"
               "uint32_t s=(u>>16)&0x8000u,e=(u>>23)&0xffu,f=u&0x7fffffu;"
               "if(e==0xffu)return s|(f?0x7e00u:0x7c00u);"
               "if(e==0)return s;"
               "int eh=(int)e-127+15;"
               "if(eh>=31)return s|0x7c00u;"
               "uint32_t mant=f|0x800000u;"
               "if(eh<=0){int sh=14-eh;uint32_t kept=0;"
               "if(sh<=24){kept=mant>>sh;uint32_t rem=mant&((1u<<sh)-1u),"
               "hf=1u<<(sh-1);if(rem>hf||(rem==hf&&(kept&1u)))++kept;}"
               "if(kept>=0x400u)return s|0x0400u;return s|kept;}"
               "uint32_t top=mant>>13,rem=mant&0x1fffu;"
               "if(rem>0x1000u||(rem==0x1000u&&(top&1u)))++top;"
               "if(top==0x800u){top=0;++eh;}"
               "if(eh>=31)return s|0x7c00u;"
               "return s|((uint32_t)eh<<10)|(top&0x3ffu);}\n";
        demandHelperDefs += "static inline uint32_t dc_bf16_to_f32_bits(uint32_t b){return b<<16;}\n";
        demandHelperDefs += "static inline uint32_t dc_f32_to_bf16_bits(uint32_t u){"
               "if((u&0x7f800000u)==0x7f800000u){uint32_t s=(u>>16)&0x8000u;"
               "return s|((u&0x7fffffu)?0x7fc0u:0x7f80u);}"
               "uint32_t kept=u>>16,rem=u&0xffffu;"
               "if(rem>0x8000u||(rem==0x8000u&&(kept&1u)))return kept+1;"
               "return kept;}\n";
        demandHelperDefs += "static inline uint32_t dc_f64_to_f32_rto_bits(uint64_t u){"
               "uint32_t s=(uint32_t)((u>>32)&0x80000000ull);"
               "uint32_t e=(uint32_t)((u>>52)&0x7ffu);"
               "uint64_t fr=u&0xfffffffffffffull;"
               "if(e==0x7ffu)return s|(fr?0x7fc00000u:0x7f800000u);"
               "int unb=e?(int)e-1023:-1022;"
               "uint64_t sig=fr|(e?0x10000000000000ull:0ull);"
               "int eF=unb+127;"
               "if(eF>=255)return s|0x7f800000u;"
               "if(eF<=0){int sh=-unb-97;uint32_t frac=0;"
               "if(sh<64){uint64_t kp=sig>>sh,dg=sig&((1ull<<sh)-1ull);"
               "frac=(uint32_t)kp|(dg?1u:0u);}"
               "if(frac>=0x800000u)return s|0x00800000u;return s|frac;}"
               "uint64_t kr=sig>>29,dg=sig&0x1fffffffull;"
               "if(eF==254&&sig>=(1ull<<53)-(1ull<<28))return s|0x7f800000u;"
               "uint64_t kp=kr|(dg?1ull:0ull);"
               "return s|((uint32_t)eF<<23)|(uint32_t)(kp&0x7fffffull);}\n\n";
    }

    // RVA helpers, emitted only when some function uses atomics — the
    // width-8 dc_*_d variants only when some atomic cell is width 8.
    // Single-hart reservation model (mirrors the interpreter): lr records
    // the reserved address, sc succeeds iff it still matches and clears
    // the reservation unconditionally (spec: the reservation is consumed
    // by any sc regardless of outcome). Limitation: plain emitted stores
    // (`*p = v`) and the AMO helpers write through raw pointers and do not
    // invalidate dc_resv — only lr/sc manage the reservation word.
    // aq/rl ordering bits have no single-hart effect and are not modeled.
    if (anyAtomic) {
        out += "static void* volatile dc_resv;\n";
        out += "static inline uint32_t dc_lr_w(uint32_t* p){dc_resv=p;return *p;}\n";
        out += "static inline uint32_t dc_sc_w(uint32_t* p,uint32_t v){"
               "uint32_t ok=(dc_resv==p)?0:1;dc_resv=0;"
               "if(!ok)*p=v;return ok;}\n";
        out += "static inline uint32_t dc_amo_swapw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=v;return o;}\n";
        out += "static inline uint32_t dc_amo_addw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o+v;return o;}\n";
        out += "static inline uint32_t dc_amo_xorw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o^v;return o;}\n";
        out += "static inline uint32_t dc_amo_andw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o&v;return o;}\n";
        out += "static inline uint32_t dc_amo_orw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o|v;return o;}\n";
        out += "static inline uint32_t dc_amo_minw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=(int32_t)o<(int32_t)v?o:v;return o;}\n";
        out += "static inline uint32_t dc_amo_maxw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=(int32_t)o>(int32_t)v?o:v;return o;}\n";
        out += "static inline uint32_t dc_amo_minuw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o<v?o:v;return o;}\n";
        out += "static inline uint32_t dc_amo_maxuw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o>v?o:v;return o;}\n";
        if (anyAtomicD) {
            // RV64A .d forms: same single-hart model over width-8 cells.
            out += "static inline uint64_t dc_lr_d(uint64_t* p){dc_resv=p;return *p;}\n";
            out += "static inline uint64_t dc_sc_d(uint64_t* p,uint64_t v){"
                   "uint64_t ok=(dc_resv==p)?0:1;dc_resv=0;"
                   "if(!ok)*p=v;return ok;}\n";
            out += "static inline uint64_t dc_amo_swapd(uint64_t* p,uint64_t v){uint64_t o=*p;*p=v;return o;}\n";
            out += "static inline uint64_t dc_amo_addd(uint64_t* p,uint64_t v){uint64_t o=*p;*p=o+v;return o;}\n";
            out += "static inline uint64_t dc_amo_xord(uint64_t* p,uint64_t v){uint64_t o=*p;*p=o^v;return o;}\n";
            out += "static inline uint64_t dc_amo_andd(uint64_t* p,uint64_t v){uint64_t o=*p;*p=o&v;return o;}\n";
            out += "static inline uint64_t dc_amo_ord(uint64_t* p,uint64_t v){uint64_t o=*p;*p=o|v;return o;}\n";
            out += "static inline uint64_t dc_amo_mind(uint64_t* p,uint64_t v){uint64_t o=*p;*p=(int64_t)o<(int64_t)v?o:v;return o;}\n";
            out += "static inline uint64_t dc_amo_maxd(uint64_t* p,uint64_t v){uint64_t o=*p;*p=(int64_t)o>(int64_t)v?o:v;return o;}\n";
            out += "static inline uint64_t dc_amo_minud(uint64_t* p,uint64_t v){uint64_t o=*p;*p=o<v?o:v;return o;}\n";
            out += "static inline uint64_t dc_amo_maxud(uint64_t* p,uint64_t v){uint64_t o=*p;*p=o>v?o:v;return o;}\n";
        }
        out += "\n";
    }

    // Zbc carry-less multiply helpers, emitted only when some function uses
    // clmul/clmulh/clmulr. dc_clmul64 computes the full 64-bit GF(2)
    // product by shift-and-xor; the three entry points select the
    // architectural XLEN-bit windows (clmul = [31:0], clmulh = [63:32],
    // clmulr = [62:31]).
    if (anyClmul) {
        out += "static inline uint64_t dc_clmul64(uint32_t a, uint32_t b) {"
               "uint64_t p = 0, x = a, y = b;"
               "while (y) { if (y & 1) p ^= x; x <<= 1; y >>= 1; }"
               "return p; }\n";
        out += "static inline uint32_t dc_clmul(uint32_t a, uint32_t b) {"
               "return (uint32_t)dc_clmul64(a, b); }\n";
        out += "static inline uint32_t dc_clmulh(uint32_t a, uint32_t b) {"
               "return (uint32_t)(dc_clmul64(a, b) >> 32); }\n";
        out += "static inline uint32_t dc_clmulr(uint32_t a, uint32_t b) {"
               "return (uint32_t)(dc_clmul64(a, b) >> 31); }\n\n";
    }

    // RISC-V Linux ECALL helper, emitted only when some function contains a
    // real syscall. Syscall semantics are kernel-defined; the helper is a
    // bare side-effect sink. The lifter separately models the a0 result as
    // opaque rather than pretending the inputs compute it. ebreak is a trap
    // marker/comment, not a helper with a fake register contract.
    if (anySyscall) {
        // Helper boundary uses the machine word type: int32_t on RV32,
        // int64_t on 64-bit targets.
        const std::string wi = wordIntType(arch);
        out += "static inline void dc_ecall(" + wi + " nr," + wi +
               " a1," + wi + " a2," + wi + " a3," + wi + " a4," + wi +
               " a5," + wi + " a6){(void)nr;(void)a1;(void)a2;(void)a3;" +
               "(void)a4;(void)a5;(void)a6;}\n\n";
    }
    // x86-64 Linux SYSCALL marker: the register contract (result rax,
    // rcx/r11 clobbered) is modeled by the lifter's own assignments, so
    // the helper is a bare void sink for the kernel side effect.
    if (anyX64Syscall) {
        const std::string wi = wordIntType(arch);
        out += "static inline void dc_x64_syscall(" + wi + " nr," + wi +
               " a1," + wi + " a2," + wi + " a3," + wi + " a4," + wi +
               " a5," + wi + " a6){(void)nr;(void)a1;(void)a2;(void)a3;" +
               "(void)a4;(void)a5;(void)a6;}\n\n";
    }
    // AArch64 Linux SVC #0 marker: x8=nr, x0..x5=args, result x0. The
    // result modeling lives in the lifter's assignments; Linux restores
    // all other user registers.
    if (anyA64Syscall) {
        const std::string wi = wordIntType(arch);
        out += "static inline void dc_a64_syscall(" + wi + " nr," + wi +
               " a1," + wi + " a2," + wi + " a3," + wi + " a4," + wi +
               " a5," + wi + " a6){(void)nr;(void)a1;(void)a2;(void)a3;" +
               "(void)a4;(void)a5;(void)a6;}\n\n";
    }

    // CSR state is global machine state: declare every referenced CSR once
    // at program scope so `csr_<name>` lvalues compile and stay shared
    // across functions.
    {
        std::set<uint32_t> csrs;
        for (const auto& fn : functions) collectFnCsr(fn, csrs);
        // CSR state is XLEN bits wide: uint32_t on RV32, uint64_t on
        // 64-bit targets.
        const std::string wu = wordUintType(arch);
        for (uint32_t c : csrs)
            out += "static volatile " + wu + " " + csrLvalue(c) + ";\n";
        if (!csrs.empty()) out += "\n";
    }

    // Bounded interprocedural constant propagation: direct call sites
    // whose argument slots are all proven constants seed the callee's
    // parameter registers for the callee's own folding passes. Runs before
    // arity finalization and signature analysis so every consumer sees
    // the specialized IR; the pass verifies whole-program coverage and
    // keeps each callee's signature stable (partial exports are skipped).
    note("emit phase propagate-call-constants");
    propagateCallConstants(functions, arch, &elf);

    // Mirror for return values: callees proven to return one constant on
    // every path let callers fold uses of the call result (the call
    // itself stays — it may have side effects). Runs after argument
    // seeding so return facts already reflect propagated constants.
    note("emit phase propagate-return-constants");
    propagateReturnConstants(functions, arch, &elf);

    note("emit phase alias-lite");
    // Bounded alias-lite must-analysis + resolved-alias load dedup. Runs
    // after whole-program constant propagation (the IR is final for these
    // functions) and before arity finalization/CSE/type inference so every
    // downstream consumer sees the deduplicated form. Per-function and
    // semantics-preserving; non-converged functions keep their IR.
    if (aliasStats) *aliasStats = AliasStats{};
    for (auto& fn : functions) {
        AliasStats s = aliasLite(fn, arch);
        if (aliasStats) {
            aliasStats->provenFacts += s.provenFacts;
            aliasStats->resolvedAddrs += s.resolvedAddrs;
            aliasStats->escaped += s.escaped;
            aliasStats->nonConverged += s.nonConverged;
        }
    }

    CallArityCache localArityCache;
    CallArityCache& sharedArityCache =
        externalArityCache ? *externalArityCache : localArityCache;
    note("emit phase arity-precompute");
    // Serial fixed-order whole-program arity facts. Cyclic (context-dependent)
    // callees are otherwise re-analyzed on every per-function scan — a static
    // binary recomputes each function dozens of times. This pass analyzes
    // every program function once in address order and publishes completed
    // entries as cross-scan facts, so the parallel refinement below degrades
    // to table lookups. Runs serially before the parallel phase: deterministic
    // by construction, race-free.
    {
        std::vector<Addr> arityAddrs;
        arityAddrs.reserve(functions.size());
        for (const auto& fn : functions) {
            if (elf.pltExternAt(fn.address)) continue;
            arityAddrs.push_back(fn.address);
        }
        detail::precomputeProgramArities(arityAddrs, elf, sharedArityCache, arch);
    }

    note("emit phase call-arity-cse");
    // Finalize call arities everywhere first, so prototypes and the bodies
    // emitted below are derived from identical argument counts. CSE runs
    // after it so extracted temps can never disturb argument setup.
    const auto arityOne = [&](size_t fnIndex) {
        auto& fn = functions[fnIndex];
        const auto startedAt = std::chrono::steady_clock::now();
        if (progress) {
            progress("emit arity [" + std::to_string(fnIndex + 1) + "] " +
                     fn.name + " start");
        }
        detail::prepareCallsWithCache(fn, elf, sharedArityCache, arch);
        eliminateCommonSubexprs(fn, arch);
        eliminateCrossBlockCse(fn, arch);
        // Fold tail-call arg setup before signature/type analysis so every
        // consumer sees the same IR (tailArgs are scanned like other
        // terminator expressions).
        foldTailCallArgs(fn, arch);
        if (progress) {
            const double ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - startedAt).count();
            progress("emit arity [" + std::to_string(fnIndex + 1) + "] " +
                     fn.name + " done ms=" + std::to_string(ms));
        }
    };
    runEmitPool(arityOne);

    note("emit phase scalar-object-types");
    // Objects accessed only as a single scalar width emit as scalars; the
    // map is shared by the global declarations and every function body.
    const ScalarObjectMap scalarObjs =
        scalarObjectTypes(functions, elf, preFoldAccesses, arch);

    note("emit phase callee-types");
    // Interprocedural return types: resolve every direct-call target once
    // (shared callee cache) so prototypes and bodies agree on a0's type.
    CalleeTypes callTypes;
    std::unordered_map<Addr, const Function*> programFunctions;
    for (const auto& fn : functions) programFunctions[fn.address] = &fn;
    callTypes.overrides = typeOverrides;
    callTypes.arch = &arch;
    callTypes.rustFp = rustFp;
    callTypes.programFunctions = &programFunctions;
    callTypes.arityCache = &sharedArityCache;
    std::unordered_map<Addr, std::unordered_map<Addr, std::string>> fnCallReturns;
    std::unordered_map<Addr, std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>> fnCallParams;
    for (auto& fn : functions) {
        fnCallReturns[fn.address] = callReturnsFor(fn, elf, callTypes);
        fnCallParams[fn.address] = callArgTypesFor(fn, elf, callTypes);
    }

    // SSA-version splitting: registers dual-used as pointer and scalar lose
    // pointer candidacy under one global type. Split their SSA versions into
    // pseudo-registers before prototypes/bodies so each range types on its
    // own — but only keep the split when it actually recovers more pointer
    // types; otherwise the extra versions are pure noise (and can break
    // comparison-anchor evidence). Runs before signature analysis so
    // prototypes and bodies agree.
    note("emit phase speculative-split");
    for (auto& fn : functions) {
        speculativeSplitRegVersions(fn, elf, &fnCallReturns[fn.address],
                                    &fnCallParams[fn.address], arch, rustFp);
    }

    note("emit phase prototypes");
    std::unordered_map<Addr, CalleeTypes::Info> finalCalleeInfos;
    const auto prototypesText = [&] {
        std::string protoOut;
    for (auto& fn : functions) {
        // PLT stubs that resolve to undefined symbols emit as the extern
        // name at call sites; the stub body itself is not real code.
        if (elf.pltExternAt(fn.address)) continue;
        const Signature sig0 = analyzeSignature(fn, arch);
        const auto types = inferRegTypes(fn, &fnCallReturns[fn.address], &fnCallParams[fn.address], nullptr, arch, rustFp);
        Signature sig = sig0;
        const SigOverride* ov = findOverride(typeOverrides, fn.address);
        const RegNames* fnNames = nullptr;
        if (regNames) {
            const auto nit = regNames->find(fn.address);
            if (nit != regNames->end()) fnNames = &nit->second;
        }
        // sret: hidden pointer in a0, void return — mirrors the Emitter's
        // body-side flip so prototype and definition agree. The a0 param
        // prints as `sret` unless DWARF/--type named it.
        RegNames sretNames;
        if (!ov && sig.returnsValue && detectSretReturn(fn, sig, &types, arch)) {
            sig.returnsValue = false;
            sretNames = fnNames ? *fnNames : RegNames{};
            if (!sretNames.count(arch.conv.intArgRegAt(0)))
                sretNames[arch.conv.intArgRegAt(0)] = "sret";
            fnNames = &sretNames;
        }
        const std::string emittedName =
            elf.functionAt(fn.address) &&
                    elf.functionAt(fn.address)->value == fn.address
                ? canonicalFunctionName(elf, *elf.functionAt(fn.address))
                : sanitizeName(fn.name);
        // Record the exact interface this prototype emits. The lazy callee
        // cache was populated before constructor-time canonicalization and can
        // otherwise disagree with the final body/prototype pair.
        CalleeTypes::Info finalInfo;
        finalInfo.ok = true;
        finalInfo.returnsValue = ov ? ov->returnsValue : sig.returnsValue;
        finalInfo.variadic =
            (ov && ov->hasParams) ? ov->variadic
                                  : (sig.variadic || (ov && ov->variadic));
        if (finalInfo.returnsValue) {
            if (ov && ov->hasRetType)
                finalInfo.retType = scalarType(dwarfTypeSpelling(
                    dwarfTypes, ov->retType));
            else
                finalInfo.retType = returnTypeName(
                    fn, &types, true, &elf, sig.fpReturn, &callTypes, arch);
        } else {
            finalInfo.retType = "void";
        }
        if (ov && ov->hasParams) {
            for (size_t pi = 0; pi < ov->params.size(); ++pi) {
                const std::string pt =
                    dwarfTypeSpelling(dwarfTypes, ov->params[pi]);
                finalInfo.params.push_back(pt);
                finalInfo.regTypes[arch.conv.intArgRegAt(
                    static_cast<int>(pi))] = pt;
            }
        } else {
            for (uint32_t r : sig.params) {
                const std::string pt = typeName(&types, r, arch);
                finalInfo.params.push_back(pt);
                finalInfo.regTypes[r] = pt;
            }
        }
        finalCalleeInfos[fn.address] = std::move(finalInfo);
        protoOut += signatureText(sig, &types, ov,
                                  emittedName, &fn, fnNames, &elf,
                                  &callTypes, arch, dwarfTypes) + ";\n";
    }
        return protoOut;
    };
    const std::string protoSentinel = "/*__DC_PROTOTYPE_INSERT__*/";
    out += protoSentinel + "\n";

    const std::string externProtoSentinel = "/*__DC_EXTERNAL_PROTOTYPE_INSERT__*/";
    out += externProtoSentinel + "\n";

    // External/out-of-range prototype emission is deferred until after
    // emitter construction: constructor-time canonicalization can change
    // the final call-site watermarks. Unknown machine entry points have no
    // truthful fixed C signature, and modern C no longer treats `f()` as an
    // arity-erased declaration. Use the maximum observed per-target
    // watermark as one consistent pseudo-prototype; call-site adoption below
    // pads/clamps every use to that same shape, so the output remains
    // compilable and internally consistent even when the target is only a
    // jump-in/unknown address such as sub_0.
    std::unordered_map<Addr, CalleeTypes::Info> externalCalleeInfos;
    const auto externalPrototypesText = [&] {
        std::string externOut;
        std::unordered_set<Addr> selected;
        for (const auto& fn : functions) selected.insert(fn.address);

        struct ExternalShape {
            int intArgs = 0;
            int fpArgs = 0;
        };
        std::set<Addr> externals;
        std::unordered_map<Addr, ExternalShape> shapes;
        const auto noteExternal = [&](Addr target, int intArgs, int fpArgs) {
            if (selected.count(target)) return;
            externals.insert(target);
            ExternalShape& shape = shapes[target];
            shape.intArgs = std::max(shape.intArgs,
                                     std::clamp(intArgs, 0, 8));
            shape.fpArgs = std::max(shape.fpArgs,
                                    std::clamp(fpArgs, 0, 8));
        };
        for (const auto& fn : functions) {
            std::unordered_set<Addr> blockStarts;
            for (const auto& block : fn.blocks) blockStarts.insert(block.start);
            for (const auto& block : fn.blocks) {
                for (const auto& stmt : block.stmts) {
                    if (stmt.kind == StmtKind::Call && stmt.callee &&
                        stmt.callee->kind == Expr::Kind::Imm)
                        noteExternal(static_cast<Addr>(stmt.callee->imm),
                                     stmt.argCount, stmt.fpArgCount);
                }
                if (block.term.kind == TermKind::TailCall) {
                    noteExternal(block.term.target, block.term.argCount,
                                 block.term.fpArgCount);
                } else if (block.term.kind == TermKind::Jump ||
                           block.term.kind == TermKind::CondJump) {
                    // A direct edge with no target block in the final CFG is
                    // printed as a tail call whether the address is outside the
                    // extent or merely inside bytes omitted by a decode halt.
                    // Declare that opaque target too; otherwise static binaries
                    // with partial instruction coverage produce implicit C
                    // declarations for sub_<addr> continuations.
                    if (!blockStarts.count(block.term.target))
                        noteExternal(block.term.target, block.term.argCount,
                                     block.term.fpArgCount);
                    if (block.term.kind == TermKind::CondJump &&
                        !blockStarts.count(block.term.fallthrough))
                        noteExternal(block.term.fallthrough, block.term.argCount,
                                     block.term.fpArgCount);
                } else if (block.term.kind == TermKind::IndirectJump &&
                           block.term.cond) {
                    // Conditional indirect: only the fall-through edge is
                    // static; when it leaves the function it is emitted as a
                    // tail call and needs an extern declaration like a
                    // CondJump edge.
                    const uint64_t lo = fn.address;
                    const uint64_t hi = static_cast<uint64_t>(fn.address) + fn.size;
                    const Addr edge = block.term.fallthrough;
                    if (edge < lo || edge >= hi)
                        noteExternal(edge, block.term.argCount,
                                     block.term.fpArgCount);
                }
            }
        }

        std::set<std::string> declarations;
        std::set<std::string> declaredNames;
        for (Addr addr : externals) {
            // PLT-stub targets print the undefined symbol's name instead; the
            // extern decl emitted below is their prototype.
            if (elf.pltExternAt(addr)) continue;
            std::string name = "sub_" + hexDigits(addr);
            bool returnsValue = true;
            bool variadic = false;
            std::string retType = wordIntType(arch);
            std::vector<std::string> paramTypes;
            std::vector<uint32_t> paramRegs;
            bool recovered = false;
            if (const ElfSymbol* sym = elf.functionAt(addr)) {
                if (sym->value == addr) {
                    name = canonicalFunctionName(elf, *sym);
                    const CalleeTypes::Info* callee = callTypes.info(elf, addr);
                    if (callee->ok) {
                        recovered = true;
                        returnsValue = callee->returnsValue;
                        retType = callee->retType;
                        paramTypes = callee->params;
                        variadic = callee->variadic;
                        // Parameter names follow ABI argument order, matching
                        // analyzeSignature's integer-then-FP ordering (numeric
                        // register ids are not the ABI order on x64).
                        std::unordered_set<uint32_t> usedRegs;
                        const auto addAbiRegs = [&](const std::vector<uint32_t>& regs) {
                            for (uint32_t r : regs) {
                                if (callee->regTypes.count(r) &&
                                    usedRegs.insert(r).second)
                                    paramRegs.push_back(r);
                            }
                        };
                        addAbiRegs(arch.conv.intArgRegs);
                        addAbiRegs(arch.conv.fpArgRegs);
                        for (const auto& kv : callee->regTypes)
                            if (usedRegs.insert(kv.first).second)
                                paramRegs.push_back(kv.first);
                    }
                }
            }
            if (!recovered) {
                const ExternalShape shape = shapes[addr];
                returnsValue = true;
                variadic = false;
                retType = wordIntType(arch);
                paramTypes.clear();
                paramRegs.clear();
                for (int i = 0; i < shape.intArgs; ++i) {
                    const uint32_t r = arch.conv.intArgRegAt(i);
                    paramTypes.push_back(wordIntType(arch));
                    paramRegs.push_back(r);
                }
                for (int i = 0; i < shape.fpArgs; ++i) {
                    const uint32_t r = arch.conv.fpArgRegAt(i);
                    paramTypes.push_back("double");
                    paramRegs.push_back(r);
                }
            }

            CalleeTypes::Info externalInfo;
            externalInfo.ok = true;
            externalInfo.returnsValue = returnsValue;
            externalInfo.retType = retType;
            externalInfo.params = paramTypes;
            externalInfo.variadic = variadic;
            for (size_t i = 0; i < paramTypes.size() && i < paramRegs.size(); ++i)
                externalInfo.regTypes[paramRegs[i]] = paramTypes[i];
            externalCalleeInfos[addr] = externalInfo;

            const int arity = static_cast<int>(paramTypes.size());
            std::string declaration =
                (returnsValue
                     ? dwarfTypeSpelling(dwarfTypes, retType) + " "
                     : "void ") +
                name + "(";
            if (arity == 0) {
                declaration += variadic ? "...);" : "void);";
            } else {
                for (int i = 0; i < arity && i < 16; ++i) {
                    if (i != 0) declaration += ", ";
                    const std::string pt = dwarfTypeSpelling(
                        dwarfTypes,
                        i < static_cast<int>(paramTypes.size())
                            ? paramTypes[i]
                            : std::string(wordIntType(arch)));
                    const uint32_t reg = i < static_cast<int>(paramRegs.size())
                                             ? paramRegs[i]
                                             : arch.conv.intArgRegAt(i);
                    declaration += pt + " " + regName(reg, arch);
                }
                if (variadic) declaration += ", ...";
                declaration += ");";
            }
            declarations.insert(declaration);
            declaredNames.insert(name);
        }
        for (const auto& declaration : declarations) externOut += declaration + "\n";
        // Undefined dynamic symbols referenced by applied relocations: file-
        // scope extern decls so call sites (`name(...)`) and data refs
        // (`&name` / `(intptr_t)name`) have a declaration to bind to. Unprototyped
        // `()` mirrors the existing external-prototype style.
        for (const auto& ext : elf.externals()) {
            const std::string name = sanitizeName(ext.name);
            // A resolved call-target declaration already supplies this symbol's
            // prototype; repeating it as an unprototyped extern is both noisy and
            // can conflict with the recovered fixed arity.
            if (declaredNames.count(name)) continue;
            externOut += ext.function
                       ? "extern " + std::string(wordIntType(arch)) + " " + name +
                             "();\n"
                       : "extern " + std::string(wordIntType(arch)) + " " + name +
                             ";\n";
        }
        return externOut;
    };

    // Named data objects referenced by absolute accesses get a byte-array
    // definition so the output links when recompiled. File-backed contents
    // are emitted as an initializer (NOBITS/bss and oversized objects stay
    // zero-initialized, matching their semantics). Objects that look like
    // strings become `char name[] = "..."` instead of a byte list.
    constexpr uint32_t kMaxObjectInit = 4096;
    for (const auto& obj : elf.objects()) {
        const std::string name = canonicalObjectName(elf, obj);
        const uint32_t size = static_cast<uint32_t>(obj.size != 0 ? obj.size : 1);
        std::optional<std::span<const uint8_t>> bytes;
        if (obj.size != 0 && obj.size <= kMaxObjectInit) {
            bytes = elf.view(obj.value, obj.size);
        }
        if (objectLooksLikeString(elf, obj)) {
            // The literal's implicit NUL needs one slot beyond the emitted
            // text: a trailing-NUL object fits in `size`, a NUL-less one
            // needs `size + 1` or the initializer overflows the array.
            const size_t emitLen = bytes->back() == 0
                ? bytes->size() - 1 : bytes->size();
            out += "char " + name + "[" +
                   std::to_string(bytes->back() == 0 ? size : size + 1) + "] = \"";
            appendCStringBody(out, std::string_view(
                reinterpret_cast<const char*>(bytes->data()), emitLen));
            out += "\";\n";
            continue;
        }
        if (const auto sit = scalarObjs.find(obj.value);
        sit != scalarObjs.end() && !sit->second.type.empty()) {
            const ScalarObject& so = sit->second;
            if (so.isArray) {
                out += so.type + " " + name + "[" +
                       std::to_string(so.count) + "]";
                if (bytes && !bytes->empty()) {
                    // Element initializer: little-endian w-byte chunks,
                    // sign-extended to the element width for clean literals.
                    const uint32_t w = so.elemWidth;
                    const size_t n =
                        std::min<size_t>(so.count, bytes->size() / w);
                    out += " = {";
                    for (size_t i = 0; i < n; ++i) {
                        uint64_t v = 0;
                        for (uint32_t j = 0; j < w; ++j)
                            v |= static_cast<uint64_t>((*bytes)[i * w + j])
                                 << (8 * j);
                        const int bits = static_cast<int>(w * 8);
                        const int64_t sv =
                            static_cast<int64_t>(v << (64 - bits)) >>
                            (64 - bits);
                        // Unsigned element types print the zero-extended
                        // value (`0x8001`), not the sign-extended literal.
                        const bool uns = so.type.rfind("uint", 0) == 0;
                        if (i != 0) out += ", ";
                        out += immText(uns ? static_cast<int64_t>(v) : sv);
                    }
                    out += "}";
                }
                out += ";\n";
                continue;
            }
            out += so.type + " " + name;
            if (bytes && !bytes->empty()) {
                uint64_t v = 0;
                for (size_t i = 0; i < bytes->size() && i < 8; ++i)
                    v |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
                out += " = " + immText(static_cast<int64_t>(v));
            }
            out += ";\n";
            continue;
        }
        out += "uint8_t " + name + "[" + std::to_string(size) + "]";
        if (bytes && !bytes->empty()) {
            out += " = {";
            static const char* kHex = "0123456789abcdef";
            for (size_t i = 0; i < bytes->size(); ++i) {
                if (i != 0) out += ", ";
                const uint8_t b = (*bytes)[i];
                out += "0x";
                out += kHex[b >> 4];
                out += kHex[b & 0xf];
            }
            out += "}";
        }
        out += ";\n";
    }
    // Strings discovered in read-only data outside every named object get
    // `char str_<addr>[]` globals so absolute references have a name.
    for (const auto& str : elf.strings()) {
        out += "char str_" + hexDigits(str.addr) + "[" +
               std::to_string(str.text.size() + 1) + "] = \"";
        appendCStringBody(out, str.text);
        out += "\";\n";
    }
    if (!functions.empty() || !elf.objects().empty() ||
        !elf.strings().empty() || !elf.externals().empty()) out += "\n";

    // Program-scope aggregate dedup: run emitFunction's IR preamble and
    // construct every Emitter up front so recovered StructDefs can be
    // merged across functions before any body text is produced. The merge
    // proof is the printed layout itself — byte fields and bitfield
    // groups including member names (they appear in `->name` accesses) —
    // via structLayoutKey; printer-only state (loadTemps/valueTemps) is
    // excluded. Only groups spanning multiple recovered defs hoist to
    // file scope; singletons keep their block-scope declarations.
    // Per-function emission is independent once the whole-program passes
    // above have run: each Emitter binds one Function, owns its signature
    // types and lazy CalleeTypes cache, and every shared input (the elf
    // view, override maps, scalar objects, DWARF data, call-type maps) is
    // read-only from here on. The whole-program passes
    // (constant propagation, callee-type resolution, prototype/extern
    // emission, program-scope aggregate dedup) deliberately stay serial.

    note("emit phase emitter-construction");
    std::vector<std::unique_ptr<Emitter>> emitters(functions.size());
    std::mutex stageTotalMu;
    std::map<std::string, double> stageTotals;
    const auto buildEmitter = [&](size_t i) {
        const auto startedAt = std::chrono::steady_clock::now();
        Function& fn = functions[i];
        // Skip PLT stubs bound to undefined symbols (see the prototype
        // loop): their calls print the extern name.
        if (elf.pltExternAt(fn.address)) return;
        const auto stage = [&](const char* name, const auto& run) {
            const auto st = std::chrono::steady_clock::now();
            run();
            const double ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - st).count();
            {
                std::lock_guard<std::mutex> lock(stageTotalMu);
                stageTotals[name] += ms;
            }
            if (progress && emitDetailProgressEnabled()) {
                progress("emit detail " + fn.name + " build-stage-" + name +
                         " ms=" + std::to_string(ms));
            }
        };
        // Same transform chain emitFunction runs before constructing its
        // Emitter — kept in lockstep so bodies stay byte-identical.
        stage("tail-call-args", [&] { foldTailCallArgs(fn, arch); });
        stage("split-loop-steps", [&] { splitLoopSteps(fn, arch); });
        stage("prepare-calls", [&] { detail::prepareCallsWithCache(fn, elf, sharedArityCache, arch); });
        stage("speculative-split-repeat", [&] {
            speculativeSplitRegVersions(fn, elf, &fnCallReturns[fn.address],
                                        &fnCallParams[fn.address], arch, rustFp);
        });
        stage("arith-idioms", [&] { recoverArithIdioms(fn, arch); });
        stage("irpath-switches", [&] { recoverIrPathSwitches(fn, elf, arch); });
        stage("compare-switches", [&] { recoverCompareSwitches(fn, arch); });
        stage("indirect-targets", [&] { annotateIndirectCallTargets(fn, elf, arch); });
        // Same vtable devirtualization annotation emitFunction runs —
        // kept in lockstep so bodies stay byte-identical. Runs
        // unconditionally so stale vcall sets are cleared on re-emission.
        static const std::vector<VtableInfo> kNoVtables;
        stage("vtable-calls", [&] { annotateVtableCalls(fn, elf, vtables ? *vtables : kNoVtables, arch); });
        // Same join-arm splitting + jump-threading reversal emitFunction
        // runs — kept in lockstep so bodies stay byte-identical.
        stage("join-arm-entries", [&] { if (structure) splitJoinArmEntries(fn, arch); });
        stage("threaded-tails", [&] { if (structure) duplicateThreadedTails(fn, arch); });
        stage("external-arm-tails", [&] { if (structure) duplicateExternalArmEntryTails(fn, arch); });
        stage("irreducible-entries", [&] { if (structure) splitIrreducibleEntries(fn, arch); });
        // Same final expression cleanup emitFunction runs — kept in
        // lockstep so bodies stay byte-identical.
        stage("redundant-masks", [&] { foldRedundantMasks(fn, arch); });
        // Same opaque-predicate fold emitFunction runs — kept in lockstep.
        stage("opaque-predicates", [&] { foldOpaquePredicates(fn, arch); });
        // Same control-flow deobfuscation emitFunction runs — kept in
        // lockstep so bodies stay byte-identical.
        stage("deobfuscate-cfg", [&] { deobfuscateControlFlow(fn, arch); });
        stage("emitter-ctor", [&] {
            emitters[i] = std::make_unique<Emitter>(
                fn, elf, structure, &fnCallReturns[fn.address],
                &fnCallParams[fn.address], typeOverrides, &scalarObjs,
                structOverrides, regNames, frameSlots, sourceLocs, lineMarks,
                arch, comments, inlineMarks, rustFp, dwarfTypes, ehInfo,
                progress, &callTypes, &sharedArityCache);
        });
        if (progress) {
            const double ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - startedAt).count();
            progress("emit build [" + std::to_string(i + 1) + "] " + fn.name +
                     " done ms=" + std::to_string(ms));
        }
    };
    runEmitPool(buildEmitter);
    if (progress) {
        for (const auto& [name, ms] : stageTotals)
            progress("emit stage-total " + name + " ms=" + std::to_string(ms));
    }

    // Constructor-time canonicalization/deobfuscation can expose pointer
    // uses that were invisible when the early whole-program type pass ran.
    // Prototypes are part of the C interface of the emitted bodies, so
    // compute them only after every function has reached its final emitted
    // IR; otherwise definitions and declarations can disagree.
    {
        const std::string protos = prototypesText();
        const size_t pos = out.find(protoSentinel);
        if (pos != std::string::npos) out.replace(pos, protoSentinel.size(), protos);
        const std::string externProtos = externalPrototypesText();
        const size_t epos = out.find(externProtoSentinel);
        if (epos != std::string::npos)
            out.replace(epos, externProtoSentinel.size(), externProtos);
        for (const auto& [addr, info] : externalCalleeInfos)
            finalCalleeInfos.emplace(addr, info);
    }
    for (auto& emitter : emitters)
        if (emitter) emitter->adoptProgramCalleeTypes(finalCalleeInfos);

    note("emit phase struct-dedup");
    struct StructInst {
        Addr fn;
        uint32_t reg;
        const StructDef* sd;
    };
    std::vector<StructInst> insts;
    for (size_t i = 0; i < functions.size(); ++i) {
        if (!emitters[i]) continue;
        for (const auto& [reg, sd] : emitters[i]->structDefs())
            insts.push_back({functions[i].address, reg, &sd});
    }
    std::map<std::string, std::vector<size_t>> groups;
    for (size_t i = 0; i < insts.size(); ++i)
        groups[structLayoutKey(*insts[i].sd)].push_back(i);

    // Tag names that must keep binding `struct NAME` inside a function:
    // heuristic frame aggregates, DWARF slot structs, and singleton
    // (non-hoisted) recovered aggregates all stay block-scope, so a
    // shared tag colliding with one would capture its references.
    std::unordered_map<Addr, std::unordered_set<std::string>> localTags;
    for (size_t i = 0; i < functions.size(); ++i) {
        if (!emitters[i]) continue;
        const Addr addr = functions[i].address;
        std::unordered_set<std::string>& tags = localTags[addr];
        for (const FrameStructDef& fs : emitters[i]->frameStructDefs())
            tags.insert(fs.tag);
        if (frameSlots) {
            const auto sit = frameSlots->find(addr);
            if (sit != frameSlots->end())
                for (const FrameSlot& s : sit->second)
                    if (!s.isParam && !s.structName.empty())
                        tags.insert(s.structName);
        }
    }
    for (const auto& [key, idxs] : groups) {
        (void)key;
        if (idxs.size() < 2)  // singleton: stays block-scope
            for (size_t i : idxs) localTags[insts[i].fn].insert(insts[i].sd->name);
    }
    // Tag names already defined at file scope (the DWARF enum decls above):
    // tags share one C namespace, so a shared struct tag must not collide.
    std::unordered_set<std::string> fileTags;
    {
        for (const char* kw : {"enum ", "struct ", "union "}) {
            const std::string needle = kw;
            size_t pos = 0;
            while ((pos = out.find(needle, pos)) != std::string::npos) {
                const bool boundary =
                    pos == 0 ||
                    !(std::isalnum(static_cast<unsigned char>(out[pos - 1])) ||
                      out[pos - 1] == '_');
                if (boundary) {
                    const size_t s = pos + needle.size();
                    size_t e = s;
                    while (e < out.size() &&
                           (std::isalnum(static_cast<unsigned char>(out[e])) ||
                            out[e] == '_'))
                        ++e;
                    // Only declarations (`enum Tag {`) reserve the tag —
                    // prototype spellings like `struct Point *` merely use
                    // it and must not block a same-named shared struct.
                    size_t p = e;
                    while (p < out.size() &&
                           (out[p] == ' ' || out[p] == '\t'))
                        ++p;
                    if (!out.substr(s, e - s).empty() && p < out.size() &&
                        out[p] == '{')
                        fileTags.insert(out.substr(s, e - s));
                }
                ++pos;
            }
        }
    }

    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>
        renames;
    std::vector<StructDef> sharedDefs;
    std::unordered_set<std::string> claimed;
    int synthN = 0;
    for (const auto& [key, idxs] : groups) {
        (void)key;
        if (idxs.size() < 2) continue;  // singletons keep block decls
        // Candidate tags: member names by frequency, then lexicographic —
        // keeps the most common spelling and stays deterministic.
        std::map<std::string, int> freq;
        for (size_t i : idxs) ++freq[insts[i].sd->name];
        std::vector<std::string> cands;
        for (const auto& [n, c] : freq) cands.push_back(n);
        std::sort(cands.begin(), cands.end(),
                  [&](const std::string& a, const std::string& b) {
                      if (freq[a] != freq[b]) return freq[a] > freq[b];
                      return a < b;
                  });
        const auto usable = [&](const std::string& n) {
            if (n.empty() || claimed.count(n) || fileTags.count(n))
                return false;
            for (size_t i : idxs)
                if (localTags[insts[i].fn].count(n)) return false;
            return true;
        };
        std::string canon;
        for (const std::string& c : cands)
            if (usable(c)) { canon = c; break; }
        while (canon.empty()) {
            canon = "S_sh" + std::to_string(synthN++);
            if (!usable(canon)) canon.clear();
        }
        claimed.insert(canon);
        for (size_t i : idxs)
            renames[insts[i].fn][insts[i].reg] = canon;
        StructDef decl = *insts[idxs.front()].sd;
        decl.name = canon;
        sharedDefs.push_back(std::move(decl));
    }
    for (size_t i = 0; i < functions.size(); ++i) {
        if (!emitters[i]) continue;
        const auto it = renames.find(functions[i].address);
        if (it != renames.end()) emitters[i]->adoptProgramStructs(it->second);
    }
    // One file-scope declaration per distinct layout, before the bodies.
    if (!sharedDefs.empty()) {
        std::sort(sharedDefs.begin(), sharedDefs.end(),
                  [](const StructDef& a, const StructDef& b) {
                      return a.name < b.name;
                  });
        for (const StructDef& sd : sharedDefs)
            appendStructDefDecl(out, sd, dwarfTypes, "");
        out += "\n";
    }

    note("emit phase body-emission");
    // Body emission + per-function finalize: same per-index independence
    // as the construction pool above (each Emitter's emit() touches only
    // its own Function and its own lazy CalleeTypes cache).
    std::vector<EmitDocument> fnDocs(functions.size());
    const auto emitOne = [&](size_t i) {
        const auto startedAt = std::chrono::steady_clock::now();
        // Skip PLT stubs bound to undefined symbols (see the prototype
        // loop): their calls print the extern name.
        if (elf.pltExternAt(functions[i].address)) return;
        if (progress) {
            progress("emit body [" + std::to_string(i + 1) + "] " +
                     functions[i].name + " start");
        }
        Emitter& emitter = *emitters[i];
        const std::string text = emitter.emit();
        std::unordered_set<Addr> addrs;
        collectEmitAddrs(functions[i], elf, addrs);
        fnDocs[i] =
            finalizeEmitDocument(text, addrs, emitter.stmtMarks());
        if (progress) {
            const double ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - startedAt).count();
            progress("emit body [" + std::to_string(i + 1) + "] " +
                     functions[i].name + " done ms=" + std::to_string(ms));
        }
    };
    runEmitPool(emitOne);

    // Select the memory/vector/FP helper prelude only after every body has
    // been printed: helper use is introduced by print-time compression and
    // wide-slice emission, not by a stable IR-node kind. The fixed prelude
    // is scanned too so file-scope uses participate in the same dependency
    // closure. This replacement happens before bodies
    // are concatenated, so SourceSpan offsets below still describe the final
    // byte layout.
    std::unordered_set<std::string> helperTokens;
    collectHelperTokens(out, helperTokens);
    for (const EmitDocument& doc : fnDocs)
        collectHelperTokens(doc.text, helperTokens);
    const std::string helperPrelude =
        selectHelperPrelude(demandHelperDefs, helperTokens);
    const size_t helperPos = out.find(helperPreludeSentinel);
    if (helperPos != std::string::npos) {
        out.replace(helperPos, helperPreludeSentinel.size(), helperPrelude);
    }

    note("emit phase concatenate");
    // Concatenation stays serial and index-ordered: byte-identical to the
    // historical single pass regardless of worker scheduling.
    for (size_t i = 0; i < functions.size(); ++i) {
        if (elf.pltExternAt(functions[i].address)) continue;
        const size_t fnBase = out.size();
        out += fnDocs[i].text;
        for (SourceSpan& sp : fnDocs[i].sources) {
            sp.offset += fnBase;
            allSources.push_back(std::move(sp));
        }
        if (i + 1 < functions.size()) out += "\n";
    }
    std::unordered_set<Addr> addrs;
    for (const Function& fn : functions) collectEmitAddrs(fn, elf, addrs);
    closePhase();
    perf::report();
    return finalizeEmitDocument(std::move(out), addrs, std::move(allSources));
}

}  // namespace dc
