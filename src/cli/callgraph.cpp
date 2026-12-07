#include "cli_internal.hpp"

#include "dc/passes.hpp"

namespace dc {
namespace clidetail {

// Direct call targets worth including in a recursive export. Indirect calls
// stay unresolved; conditional tail calls carry their external target in the
// CondJump target/fallthrough when either edge leaves the function.
void collectCallTargets(const dc::Function& fn, std::vector<Addr>& targets) {
    std::unordered_set<Addr> blockStarts;
    for (const auto& block : fn.blocks) blockStarts.insert(block.start);
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == dc::StmtKind::Call && stmt.callee &&
                stmt.callee->kind == dc::Expr::Kind::Imm) {
                targets.push_back(static_cast<Addr>(stmt.callee->imm));
            }
        }
        const dc::Terminator& term = block.term;
        if (term.kind == dc::TermKind::TailCall) {
            targets.push_back(term.target);
        } else if (term.kind == dc::TermKind::CondJump) {
            // A CondJump edge that is not a block start jumps out of the
            // function body (shared epilogue / out-of-line path); treat it
            // as a conditional tail-call edge so recursive export pulls the
            // target in as a callee.
            if (!blockStarts.count(term.target)) targets.push_back(term.target);
            if (!blockStarts.count(term.fallthrough)) targets.push_back(term.fallthrough);
        } else if (term.kind == dc::TermKind::IndirectJump && term.cond) {
            // Conditional indirect: the taken edge is computed, but a
            // fall-through leaving the function is the same kind of
            // out-of-body edge a CondJump fallthrough is.
            if (!blockStarts.count(term.fallthrough))
                targets.push_back(term.fallthrough);
        }
    }
}

std::string hexAddr(Addr addr) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08x", static_cast<uint32_t>(addr));
    return buf;
}

std::string hexPlain(Addr addr) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%x", static_cast<uint32_t>(addr));
    return buf;
}

DataRef describeDataRef(const dc::ProgramView& elf, Addr addr) {
    DataRef ref;
    if (const dc::ElfSymbol* obj = elf.objectAt(addr)) {
        ref.obj = obj;
        ref.text = obj->name;
        if (addr != obj->value)
            ref.text += "+" + std::to_string(addr - obj->value);
        ref.text += " @ " + hexAddr(addr);
        return ref;
    }
    if (const dc::ElfString* str = elf.stringAt(addr)) {
        ref.str = str;
        ref.text = "str_" + hexPlain(str->addr) + " @ " + hexAddr(str->addr);
    }
    return ref;
}
CallGraph buildCallGraph(const dc::ProgramView& elf,
                         const std::vector<const dc::ElfSymbol*>& functions) {
    CallGraph graph;
    std::vector<Addr> pendingIndirect;  // callers with indirect call sites
    for (const dc::ElfSymbol* sym : functions) graph.byAddr[sym->value] = sym;
    for (const dc::ElfSymbol* sym : functions) {
        auto fn = dc::buildFunction(elf, *sym);
        if (!fn) continue;
        dc::IndirectCallTargets multiTargets;
        // Resolve through the view's arch descriptor so RV64/x64 images
        // resolve call targets with the right address width.
        const dc::ArchInfo* viewAi = dc::archById(elf.arch());
        const dc::ArchInfo& arch = viewAi ? *viewAi : dc::rv32Arch();
        dc::resolveIndirectCallTargets(*fn, elf, &multiTargets, arch);
        // Post-simplify rerun: raw x64 IR keeps cmp results in flag
        // pseudo-registers, so table-dispatch guards only become
        // parseable after copy propagation. Unlike the db xref path the
        // whole fn object is mutable here and every multiTargets consumer
        // below scans the final IR, so simplification can run in place:
        // the pass-1 map is discarded (its Stmt* keys die with the
        // restructured statements) and re-resolution on simplified IR is
        // authoritative. Only functions with still-unresolved indirect
        // calls pay for it — the pass self-gates cheaply either way.
        bool anyUnresolved = false;
        for (const auto& b : fn->blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == dc::StmtKind::Call && s.callee &&
                    s.callee->kind != dc::Expr::Kind::Imm &&
                    multiTargets.find(&s) == multiTargets.end()) {
                    anyUnresolved = true;
                    break;
                }
            }
            if (anyUnresolved) break;
        }
        if (anyUnresolved) {
            dc::simplifyFunction(*fn, arch);
            multiTargets.clear();
            dc::resolveIndirectCallTargets(*fn, elf, &multiTargets, arch);
        }
        std::vector<Addr> targets;
        collectCallTargets(*fn, targets);
        std::unordered_set<Addr> seen;
        for (Addr target : targets) {
            const dc::ElfSymbol* callee = elf.functionAt(target);
            const Addr calleeAddr = callee ? callee->value : target;
            if (calleeAddr == 0) continue;
            // Direct calls to executable addresses without a symbol still get
            // a node (printed as sub_<hex>); indirect calls never reach here.
            if (!callee && !elf.isExecutableAddress(target)) continue;
            if (callee && !graph.byAddr.count(calleeAddr)) graph.byAddr[calleeAddr] = callee;
            if (!seen.insert(calleeAddr).second) continue;
            graph.callees[sym->value].push_back(calleeAddr);
            graph.callers[calleeAddr].push_back(sym->value);
        }
        // Indirect calls have no static target. Defer site-id allocation:
        // a later function may introduce a real (possibly unsymbolled)
        // callee at any address, so synthetic ids are chosen only after all
        // real edge endpoints are known. Calls whose callee register
        // resolves to a provable multi-target set get real edges to every
        // candidate instead of the ?indirect? placeholder.
        std::unordered_set<Addr> seenIndirect;
        for (const auto& block : fn->blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == dc::StmtKind::Call && stmt.callee &&
                    stmt.callee->kind != dc::Expr::Kind::Imm) {
                    const auto mi = multiTargets.find(&stmt);
                    if (mi == multiTargets.end()) {
                        pendingIndirect.push_back(sym->value);
                        continue;
                    }
                    for (Addr target : mi->second) {
                        const dc::ElfSymbol* callee = elf.functionAt(target);
                        const Addr calleeAddr = callee ? callee->value : target;
                        if (calleeAddr == 0 || !seenIndirect.insert(calleeAddr).second)
                            continue;
                        if (callee && !graph.byAddr.count(calleeAddr))
                            graph.byAddr[calleeAddr] = callee;
                        graph.callees[sym->value].push_back(calleeAddr);
                        graph.callers[calleeAddr].push_back(sym->value);
                    }
                }
            }
        }
    }
    // Every real edge endpoint — including unsymbolled direct-call targets
    // absent from byAddr — is off-limits for synthetic ids.
    std::unordered_set<Addr> realTargets;
    for (const auto& [_, edges] : graph.callees)
        for (Addr t : edges) realTargets.insert(t);
    for (const auto& [_, edges] : graph.callers)
        for (Addr t : edges) realTargets.insert(t);
    for (const auto& [addr, _] : graph.byAddr) realTargets.insert(addr);
    for (Addr caller : pendingIndirect) {
        Addr site = graph.nextIndirect++;
        while (realTargets.count(site) || graph.labels.count(site))
            site = graph.nextIndirect++;
        graph.labels[site] = "?indirect?";
        graph.callees[caller].push_back(site);
        graph.callers[site].push_back(caller);
    }
    for (auto& [_, edges] : graph.callees) {
        std::sort(edges.begin(), edges.end());
        edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
    }
    for (auto& [_, edges] : graph.callers) {
        std::sort(edges.begin(), edges.end());
        edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
    }
    return graph;
}

// Shared call-graph query handling for the ELF and --image pipelines.
// Answers --dot/--list-callees/--list-callers/--path against an
// already-built graph; returns the process exit code. The graph build
// stays at the call sites because the ELF pipeline caches it per
// context while --image builds it once.
int runCallGraphQueries(const CliOptions& opt, CallGraph& graph,
                        const dc::ProgramView& view,
                        const std::vector<const dc::ElfSymbol*>& functions) {
    if (opt.dotOut) {
        std::cout << "digraph calls {\n  rankdir=LR;\n";
        for (const auto& [addr, edges] : graph.callees) {
            const std::string from = "n" + hexPlain(addr);
            std::cout << "  \"" << from << "\" [label=\""
                      << dotEscape(nodeName(graph, addr)) << "\\n0x" << hexPlain(addr)
                      << "\"];\n";
            for (Addr callee : edges) {
                const std::string to = "n" + hexPlain(callee);
                std::cout << "  \"" << from << "\" -> \"" << to
                          << "\" [label=\"" << dotEscape(nodeName(graph, callee))
                          << "\"];\n";
            }
        }
        // Callee-only nodes (no outgoing edges) still need declarations.
        for (const auto& [addr, sym] : graph.byAddr) {
            if (!graph.callees.count(addr)) {
                std::cout << "  \"n" << hexPlain(addr) << "\" [label=\""
                          << dotEscape(nodeName(graph, addr)) << "\\n0x" << hexPlain(addr)
                          << "\"];\n";
            }
        }
        for (const auto& [site, label] : graph.labels) {
            std::cout << "  \"n" << hexPlain(site) << "\" [label=\""
                      << dotEscape(label) << "\", shape=box];\n";
        }
        std::cout << "}\n";
        return 0;
    }
    if (opt.listCallees) {
        std::vector<const dc::ElfSymbol*> query;
        if (opt.all) {
            query = functions;
        } else if (!opt.wanted.empty()) {
            int code = 0;
            if (const dc::ElfSymbol* sym = resolveFunction(functions, view, opt.wanted, code)) {
                graph.byAddr[sym->value] = sym;
                query = {sym};
            } else {
                return code;
            }
        } else if (functions.size() == 1) {
            query = functions;
        } else {
            std::cerr << "error: --list-callees requires --func or --all\n";
            return 2;
        }
        if (opt.transitive && !opt.all) {
            std::unordered_set<Addr> seen;
            std::vector<std::pair<Addr, int>> queue;
            for (const dc::ElfSymbol* sym : query) {
                seen.insert(sym->value);
                queue.push_back({sym->value, 0});
            }
            for (size_t qi = 0; qi < queue.size(); ++qi) {
                const Addr cur = queue[qi].first;
                const int depth = queue[qi].second;
                if (opt.maxDepth >= 0 && depth >= opt.maxDepth) continue;
                const auto it = graph.callees.find(cur);
                if (it == graph.callees.end()) continue;
                for (Addr next : it->second) {
                    if (seen.insert(next).second) {
                        queue.push_back({next, depth + 1});
                        std::cout << nodeName(graph, next) << " @ " << hexAddr(next) << "\n";
                    }
                }
            }
            return 0;
        }
        for (const dc::ElfSymbol* sym : query) {
            const auto it = graph.callees.find(sym->value);
            if (it == graph.callees.end()) continue;
            for (Addr callee : it->second) printEdge(graph, sym->value, callee);
        }
        return 0;
    }
    if (opt.listCallers) {
        if (opt.wanted.empty()) {
            std::cerr << "error: --list-callers requires --func NAME|ADDR\n";
            return 2;
        }
        int code = 0;
        const dc::ElfSymbol* target = resolveFunction(functions, view, opt.wanted, code);
        if (!target) return code;
        graph.byAddr[target->value] = target;
        if (opt.transitive) {
            std::unordered_set<Addr> seen{target->value};
            std::vector<std::pair<Addr, int>> queue{{target->value, 0}};
            for (size_t qi = 0; qi < queue.size(); ++qi) {
                const Addr cur = queue[qi].first;
                const int depth = queue[qi].second;
                if (opt.maxDepth >= 0 && depth >= opt.maxDepth) continue;
                const auto it = graph.callers.find(cur);
                if (it == graph.callers.end()) continue;
                for (Addr next : it->second) {
                    if (seen.insert(next).second) {
                        queue.push_back({next, depth + 1});
                        std::cout << nodeName(graph, next) << " @ " << hexAddr(next) << "\n";
                    }
                }
            }
            return 0;
        }
        const auto it = graph.callers.find(target->value);
        if (it != graph.callers.end()) {
            for (Addr caller : it->second) printEdge(graph, caller, target->value);
        }
        return 0;
    }

    int code = 0;
    const dc::ElfSymbol* from = resolveFunction(functions, view, opt.pathFrom, code);
    if (!from) return code;
    graph.byAddr[from->value] = from;
    const dc::ElfSymbol* to = resolveFunction(functions, view, opt.pathTo, code);
    if (!to) return code;
    graph.byAddr[to->value] = to;

    std::unordered_map<Addr, Addr> parent;
    std::unordered_set<Addr> seen;
    std::vector<Addr> queue{from->value};
    seen.insert(from->value);
    parent[from->value] = from->value;
    bool found = false;
    for (size_t qi = 0; qi < queue.size() && !found; ++qi) {
        const Addr cur = queue[qi];
        if (cur == to->value) {
            found = true;
            break;
        }
        const auto it = graph.callees.find(cur);
        if (it == graph.callees.end()) continue;
        for (Addr next : it->second) {
            if (seen.insert(next).second) {
                parent[next] = cur;
                queue.push_back(next);
            }
        }
    }
    if (!found) {
        std::cout << "no path from " << nodeName(graph, from->value)
                  << " to " << nodeName(graph, to->value) << "\n";
        return 1;
    }
    std::vector<Addr> path;
    for (Addr cur = to->value;; cur = parent[cur]) {
        path.push_back(cur);
        if (cur == from->value) break;
    }
    std::reverse(path.begin(), path.end());
    for (size_t i = 0; i < path.size(); ++i) {
        if (i != 0) std::cout << " -> ";
        std::cout << nodeName(graph, path[i]);
    }
    std::cout << "\n";
    return 0;
}

std::string nodeName(const CallGraph& graph, Addr addr) {
    const auto label = graph.labels.find(addr);
    if (label != graph.labels.end()) return label->second;
    const auto it = graph.byAddr.find(addr);
    if (it != graph.byAddr.end()) return it->second->name;
    return "sub_" + hexPlain(addr);
}

void printEdge(const CallGraph& graph, Addr from, Addr to) {
    std::cout << nodeName(graph, from) << " -> " << nodeName(graph, to)
              << "  # " << hexAddr(from) << " -> " << hexAddr(to) << "\n";
}

bool parseAddress(const std::string& text, Addr& value) {
    if (text.empty()) return false;
    // Base 0 would read "010" as octal; accept only explicit 0x hex,
    // everything else is decimal.
    const bool hex = text.size() > 2 && text[0] == '0' &&
                     (text[1] == 'x' || text[1] == 'X');
    const char* const first = text.data() + (hex ? 2 : 0);
    const char* const last = text.data() + text.size();
    // u64 width: 64-bit emu/native debugger sessions address the full
    // address space (was uint32_t — silently rejected >4 GiB addrs).
    uint64_t parsed = 0;
    const auto result = std::from_chars(first, last, parsed, hex ? 16 : 10);
    if (result.ec != std::errc() || result.ptr != last) return false;
    value = parsed;
    return true;
}

std::string trimSpaces(const std::string& s) {
    const size_t b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    const size_t e = s.find_last_not_of(" \t");
    return s.substr(b, e - b + 1);
}
// Shared selector for call-graph queries: exact name, numeric address,
// functionAt fallback, then unique substring. Returns nullptr with exitCode
// set (2 ambiguous after printing matches, 1 no match).
const dc::ElfSymbol* resolveFunction(const std::vector<const dc::ElfSymbol*>& functions,
                                     const dc::ProgramView& elf, const std::string& wanted,
                                     int& exitCode) {
    exitCode = 0;
    Addr address = 0;
    const bool numeric = parseAddress(wanted, address);
    for (const dc::ElfSymbol* sym : functions) {
        if (sym->name == wanted) return sym;
    }
    if (numeric) {
        for (const dc::ElfSymbol* sym : functions) {
            if (sym->value == address) return sym;
        }
        if (const dc::ElfSymbol* sym = elf.functionAt(address)) return sym;
    }
    std::vector<const dc::ElfSymbol*> matches;
    for (const dc::ElfSymbol* sym : functions) {
        if (sym->name.find(wanted) != std::string::npos) matches.push_back(sym);
    }
    if (matches.size() == 1) return matches[0];
    if (matches.size() > 1) {
        std::cerr << "error: ambiguous function name '" << wanted << "':\n";
        printList(matches);
        exitCode = 2;
        return nullptr;
    }
    std::cerr << "error: no function matches '" << wanted << "'\n";
    exitCode = 1;
    return nullptr;
}

// ---------------------------------------------------------------------------
// --retypes FILE: .retypes archive loading and the --type SIG vocabulary
// ---------------------------------------------------------------------------

namespace {

// Whitespace-stripped form used for vocabulary keys (same compaction the
// builtin --type table applies).
std::string compactTypeTok(const std::string& tok) {
    std::string out;
    out.reserve(tok.size());
    for (char c : tok) {
        if (c != ' ' && c != '\t') out += c;
    }
    return out;
}

// Byte width of a member's declared type when it is unambiguous; 0 means
// "unknown / arch-dependent" (pointers, aggregates, unsized) and becomes
// the wildcard StructMemberOverride::width the DWARF path also uses.
int retypeMemberWidthBytes(const dc::TypeFactory& tf, dc::TypeId id) {
    id = tf.resolve(id);
    if (!tf.valid(id)) return 0;
    const dc::TypeNode& n = tf.type(id);
    switch (n.kind) {
        case dc::TypeKind::Bool: return 1;
        case dc::TypeKind::Int:
            return (n.widthBits % 8 == 0) ? n.widthBits / 8 : 0;
        case dc::TypeKind::Float: return 4;
        case dc::TypeKind::Double: return 8;
        default: return 0;
    }
}

}  // namespace

bool loadRetypesFile(const std::string& path, dc::RetypesArchive& out,
                     int& exitCode) {
    exitCode = 0;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "error: --retypes: cannot open '" << path << "'\n";
        exitCode = 1;
        return false;
    }
    const std::string bytes((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
    auto parsed = dc::parseRetypes(bytes);
    if (!parsed) {
        std::cerr << "error: --retypes " << path << ": " << parsed.error
                  << "\n";
        exitCode = 1;
        return false;
    }
    // Report what the archive carries. FuncProto records have no name or
    // address binding, so they cannot be matched to functions — counted
    // here for transparency but deliberately not applied.
    size_t typedefs = 0, tags = 0, protos = 0;
    const size_t recordCount = parsed->tf.count() - 1;
    for (dc::TypeId id = 1; id < parsed->tf.count(); ++id) {
        if (!parsed->tf.valid(id)) continue;
        switch (parsed->tf.kind(id)) {
            case dc::TypeKind::Typedef: ++typedefs; break;
            case dc::TypeKind::Struct:
            case dc::TypeKind::Union:
            case dc::TypeKind::Enum: ++tags; break;
            case dc::TypeKind::FuncProto: ++protos; break;
            default: break;
        }
    }
    out = std::move(parsed.value);
    std::cerr << "retypes: " << path << ": "
              << recordCount << " records, " << typedefs
              << " typedefs, " << tags << " tags";
    if (protos)
        std::cerr << ", " << protos
                  << " funcprotos (unapplied: archives carry no "
                     "name/address binding)";
    std::cerr << "\n";
    return true;
}

void buildRetypeVocab(const dc::RetypesArchive& arch, RetypeVocab& vocab) {
    vocab.archive = &arch;
    vocab.spellings.clear();
    vocab.ids.clear();
    const auto& tf = arch.tf;
    // Tags first: bare-name keys go in only when no typedef claims them
    // later (typedef pass overwrites). The "structS" spelling form
    // (typeName minus its space) is inserted for every tag so `struct S`
    // and `S` tokens both reach the aggregate.
    for (const auto& [name, id] : arch.tags) {
        if (!tf.valid(id) || name.empty()) continue;
        const std::string spelled = tf.typeName(id);  // "struct S" etc.
        const std::string bare = compactTypeTok(name);
        const std::string squashed = compactTypeTok(spelled);
        vocab.spellings.emplace(bare, spelled);
        vocab.spellings.emplace(squashed, spelled);
        vocab.ids.emplace(bare, id);
        vocab.ids.emplace(squashed, id);
    }
    for (const auto& [name, id] : arch.typedefs) {
        if (!tf.valid(id) || name.empty()) continue;
        const std::string key = compactTypeTok(name);
        vocab.spellings[key] = tf.typeName(id);  // the alias name itself
        vocab.ids[key] = id;                     // typedef wins collisions
    }
}

bool resolveTypeToken(const std::string& tok, const RetypeVocab* vocab,
                      std::string& canon, dc::TypeId* tid) {
    if (tid) *tid = dc::kInvalidTypeId;
    // Canonical type names accepted by --type (the emitter's own
    // vocabulary). Builtin spellings win over archive names.
    static const std::unordered_map<std::string, std::string> kTypes = {
        {"int8_t", "int8_t"},       {"uint8_t", "uint8_t"},
        {"int16_t", "int16_t"},     {"uint16_t", "uint16_t"},
        {"int32_t", "int32_t"},     {"uint32_t", "uint32_t"},
        {"int64_t", "int64_t"},     {"uint64_t", "uint64_t"},
        {"int32_t*", "int32_t *"},  {"uint8_t*", "uint8_t *"},
        {"uint16_t*", "uint16_t *"},
        {"int64_t*", "int64_t *"},  {"uint64_t*", "uint64_t *"},
    };
    const std::string compact = compactTypeTok(tok);
    const auto it = kTypes.find(compact);
    if (it != kTypes.end()) {
        canon = it->second;
        return true;
    }
    if (!vocab) return false;
    // Archive names may carry trailing '*'s (`Foo*`, `structS**`): strip
    // them, resolve the base name, then re-append " *" per pointer.
    std::string base = compact;
    size_t stars = 0;
    while (!base.empty() && base.back() == '*') {
        base.pop_back();
        ++stars;
    }
    if (base.empty()) return false;
    const auto iit = vocab->ids.find(base);
    if (iit == vocab->ids.end()) return false;
    const auto sit = vocab->spellings.find(base);
    if (sit == vocab->spellings.end()) return false;
    canon = sit->second;
    for (size_t i = 0; i < stars; ++i) canon += " *";
    if (tid) *tid = iit->second;
    return true;
}

// SIG grammar: `void` | TYPE | TYPE(p0,p1,...) | void(p0,...)
// A bare TYPE overrides only the return type; the parenthesized list
// replaces the whole parameter list (`()` means zero params). Shared
// by --type (pipeline.cpp/imagepipe.cpp) and the --db-decompile retype
// path (dbemit.cpp) — declared in cli_internal.hpp. TYPE tokens resolve
// through resolveTypeToken: builtin canonical names plus, when `vocab`
// is given, typedef/tag names from a --retypes archive.
bool parseSigOverride(const std::string& spec, dc::SigOverride& out,
                      std::string& error, const RetypeVocab* vocab,
                      std::vector<dc::TypeId>* paramTypes) {
    const size_t paren = spec.find('(');
    std::string retTok;
    std::string paramsPart;
    bool hasParams = false;
    if (paren == std::string::npos) {
        retTok = trimSpaces(spec);
    } else {
        if (spec.back() != ')') {
            error = "missing ')' in signature";
            return false;
        }
        retTok = trimSpaces(spec.substr(0, paren));
        paramsPart = spec.substr(paren + 1, spec.size() - paren - 2);
        hasParams = true;
    }
    if (retTok == "void") {
        out.returnsValue = false;
    } else {
        std::string canon;
        if (!resolveTypeToken(retTok, vocab, canon)) {
            error = "unknown return type '" + retTok + "'";
            return false;
        }
        out.returnsValue = true;
        out.hasRetType = true;
        out.retType = canon;
    }
    if (hasParams) {
        out.hasParams = true;
        const std::string inner = trimSpaces(paramsPart);
        if (!inner.empty()) {
            size_t start = 0;
            while (true) {
                const size_t comma = paramsPart.find(',', start);
                const std::string tok =
                    trimSpaces(paramsPart.substr(start, comma == std::string::npos
                                                       ? std::string::npos
                                                       : comma - start));
                std::string canon;
                dc::TypeId ptid = dc::kInvalidTypeId;
                if (!resolveTypeToken(tok, vocab, canon, &ptid)) {
                    error = "unknown parameter type '" + tok + "'";
                    return false;
                }
                out.params.push_back(canon);
                if (paramTypes) paramTypes->push_back(ptid);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }
    }
    return true;
}

bool retypeStructOverride(const dc::RetypesArchive& arch, dc::TypeId tid,
                          dc::StructOverride& out) {
    const dc::TypeFactory& tf = arch.tf;
    // Peel typedef chains and pointer layers: `S`, `S*`, `MyAlias*`
    // (typedef -> struct) all denote the same aggregate parameter.
    dc::TypeId cur = tf.resolve(tid);
    for (int hops = 0; hops < 16; ++hops) {
        if (!tf.valid(cur)) return false;
        if (tf.kind(cur) != dc::TypeKind::Ptr) break;
        cur = tf.resolve(tf.type(cur).child);
    }
    if (!tf.valid(cur)) return false;
    const dc::TypeNode& n = tf.type(cur);
    if ((n.kind != dc::TypeKind::Struct && n.kind != dc::TypeKind::Union) ||
        n.forwardDeclared || n.members.empty() || n.name.empty())
        return false;
    out.name = n.name;  // emitter sanitizeNames + prints `struct <name>`
    std::unordered_set<std::string> memberNames;
    for (const dc::StructMember& m : n.members) {
        dc::StructMemberOverride mo;
        std::string mn = sanitizeName(m.name);
        const std::string base = mn;
        for (int k = 2; !memberNames.insert(mn).second; ++k)
            mn = base + "_" + std::to_string(k);
        mo.name = mn;
        mo.type = tf.typeName(m.type);
        mo.width = retypeMemberWidthBytes(tf, m.type);
        if (m.bitWidth > 0 && m.bitWidth <= 32 && m.offsetBits != kNoMemberOffset) {
            // Bitfield: absolute bit offset like the DWARF path's
            // DW_OP_bit_piece offsets; byte offset for container math.
            mo.bitOffset = static_cast<int64_t>(m.offsetBits);
            mo.bitSize = static_cast<int>(m.bitWidth);
            mo.offset = static_cast<int64_t>(m.offsetBits / 8);
        } else {
            // Byte member: needs a byte-aligned explicit offset. Members
            // without one (kNoMemberOffset) have no honest mapping onto
            // observed access offsets — skip them rather than guess.
            if (m.offsetBits == kNoMemberOffset || (m.offsetBits % 8) != 0)
                continue;
            mo.offset = static_cast<int64_t>(m.offsetBits / 8);
        }
        out.members.push_back(std::move(mo));
    }
    return !out.members.empty();
}

// ---------------------------------------------------------------------------
// --retypes-out FILE: merged-vocabulary .retypes export
// ---------------------------------------------------------------------------

namespace {

// Deep-copies every record of `src` into `dst` through the dst get*()
// API. TypeIds are factory-local, so each src node is rebuilt and
// re-interned; names ride on the TypeNode and survive the copy. This is
// the only merge primitive available — TypeFactory has no bulk import —
// so identical structures intern to shared dst records for free.
struct TypeFactoryMerger {
    const dc::TypeFactory& src;
    dc::TypeFactory& dst;
    std::vector<dc::TypeId> map;   // src id -> dst id
    std::vector<uint8_t> state;    // 0 = new, 1 = shell open, 2 = done
    bool ok = true;

    TypeFactoryMerger(const dc::TypeFactory& s, dc::TypeFactory& d)
        : src(s), dst(d), map(s.count(), dc::kInvalidTypeId),
          state(s.count(), 0) {}

    dc::TypeId ensure(dc::TypeId id, unsigned depth) {
        if (!src.valid(id)) return dc::kInvalidTypeId;
        if (state[id] != 0) return map[id];
        if (depth > 512) { ok = false; return dc::kInvalidTypeId; }
        const dc::TypeNode& n = src.type(id);
        const bool agg = n.kind == dc::TypeKind::Struct ||
                         n.kind == dc::TypeKind::Union;
        if (agg) {
            // Reserve the incomplete shell before member subtrees so
            // recursive aggregates (struct Node { Node *next; }) merge
            // exactly like they serialize/parse.
            state[id] = 1;
            map[id] = n.kind == dc::TypeKind::Struct
                          ? dst.getIncompleteStruct(n.name)
                          : dst.getIncompleteUnion(n.name);
            if (!n.forwardDeclared && !n.members.empty()) {
                std::vector<dc::StructMember> mem;
                mem.reserve(n.members.size());
                for (const dc::StructMember& m : n.members) {
                    dc::StructMember dm;
                    dm.name = m.name;
                    dm.type = ensure(m.type, depth + 1);
                    dm.offsetBits = m.offsetBits;
                    dm.bitWidth = m.bitWidth;
                    mem.push_back(std::move(dm));
                }
                const dc::TypeId done =
                    n.kind == dc::TypeKind::Struct
                        ? dst.completeStruct(map[id], std::move(mem))
                        : dst.completeUnion(map[id], std::move(mem));
                // complete* can return a different id when an identical
                // complete record already exists; keep the better one.
                if (dst.valid(done)) map[id] = done;
            }
        } else {
            switch (n.kind) {
                case dc::TypeKind::Void:     map[id] = dst.getVoid(); break;
                case dc::TypeKind::Bool:     map[id] = dst.getBool(); break;
                case dc::TypeKind::Int:
                    map[id] = dst.getInt(n.widthBits, n.isSigned); break;
                case dc::TypeKind::Float:    map[id] = dst.getFloat(); break;
                case dc::TypeKind::Double:   map[id] = dst.getDouble(); break;
                case dc::TypeKind::LongDouble:
                    map[id] = dst.getLongDouble(n.widthBits); break;
                case dc::TypeKind::Opaque:
                    map[id] = dst.getOpaque(n.name); break;
                case dc::TypeKind::Ptr:
                    map[id] = dst.getPointer(ensure(n.child, depth + 1),
                                             n.addrSpace);
                    break;
                case dc::TypeKind::Array:
                    map[id] = dst.getArray(ensure(n.child, depth + 1),
                                           n.arrayCount);
                    break;
                case dc::TypeKind::Enum:
                    map[id] = dst.getEnum(n.name, ensure(n.child, depth + 1));
                    break;
                case dc::TypeKind::Typedef:
                    map[id] = dst.getTypedef(n.name,
                                             ensure(n.child, depth + 1));
                    break;
                case dc::TypeKind::FuncProto: {
                    const dc::TypeId ret = ensure(n.ret, depth + 1);
                    std::vector<dc::TypeId> params;
                    params.reserve(n.params.size());
                    for (dc::TypeId p : n.params)
                        params.push_back(ensure(p, depth + 1));
                    map[id] = dst.getFuncProto(ret, std::move(params),
                                               n.callConv, n.variadic,
                                               n.noreturn);
                    break;
                }
                default:
                    map[id] = dst.getOpaque(n.name);
                    break;
            }
        }
        state[id] = 2;
        return map[id];
    }
};

void mergeFactory(dc::TypeFactory& dst, const dc::TypeFactory& src,
                  bool& ok) {
    if (src.count() <= 1) return;  // sentinel only — nothing to merge
    TypeFactoryMerger m(src, dst);
    for (dc::TypeId id = 1; id < src.count(); ++id) m.ensure(id, 0);
    ok = ok && m.ok;
}

}  // namespace

// --retypes-out FILE: the vocabulary "in effect" is whatever the run
// accumulated in TypeFactory form — the --retypes archive (typedefs,
// tags, and every type its --type signatures named) plus, on the ELF
// path, the DWARF aggregate/typedef/enum lattice (DwarfTypes::tf, whose
// nodes carry the same names byName indexes). Both merge into one
// factory and serialize canonically, so the output re-imports through
// --retypes unchanged.
//
// Documented fidelity gaps (the export is a TypeFactory DAG snapshot,
// not a lossless record of every CLI type channel):
//   * SigOverride/StructOverride spellings that never became TypeIds
//     (--type builtin types like uint32_t, DWARF per-parameter struct
//     member tables, --db-decompile retype blobs, PDB signatures) are
//     emitter-facing strings — only names that resolved into a factory
//     record are exported.
//   * --reproj's type store is opaque signature blobs (db.hpp "types"
//     table), not a TypeFactory — there is nothing to export on that
//     path, so --reproj returns before this runs.
//   * FuncProto records export but carry no name/address binding, so a
//     re-import cannot re-attach them to functions (same limitation
//     loadRetypesFile already reports).
int exportRetypesFile(const std::string& path,
                      const dc::RetypesArchive* archive,
                      const dc::DwarfTypes* dwarfTypes) {
    dc::TypeFactory merged;
    bool ok = true;
    if (archive) mergeFactory(merged, archive->tf, ok);
    if (dwarfTypes && dwarfTypes->tf.count() > 1)
        mergeFactory(merged, dwarfTypes->tf, ok);
    if (!ok) {
        std::cerr << "error: --retypes-out " << path
                  << ": type DAG too deep to merge\n";
        return 1;
    }
    auto bytes = dc::serializeRetypes(merged);
    if (!bytes) {
        std::cerr << "error: --retypes-out " << path << ": "
                  << bytes.error << "\n";
        return 1;
    }
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        std::cerr << "error: --retypes-out: cannot write '" << path << "'\n";
        return 1;
    }
    out.write(reinterpret_cast<const char*>(bytes->data()),
              static_cast<std::streamsize>(bytes->size()));
    if (!out) {
        std::cerr << "error: --retypes-out: failed to write '" << path
                  << "'\n";
        return 1;
    }
    // Same summary shape as loadRetypesFile so export/import logs pair up.
    size_t typedefs = 0, tags = 0, protos = 0;
    const size_t recordCount = merged.count() - 1;
    for (dc::TypeId id = 1; id < merged.count(); ++id) {
        if (!merged.valid(id)) continue;
        switch (merged.kind(id)) {
            case dc::TypeKind::Typedef: ++typedefs; break;
            case dc::TypeKind::Struct:
            case dc::TypeKind::Union:
            case dc::TypeKind::Enum: ++tags; break;
            case dc::TypeKind::FuncProto: ++protos; break;
            default: break;
        }
    }
    std::cerr << "retypes-out: " << path << ": " << recordCount
              << " records, " << typedefs << " typedefs, " << tags
              << " tags";
    if (protos)
        std::cerr << ", " << protos
                  << " funcprotos (unapplied: archives carry no "
                     "name/address binding)";
    std::cerr << "\n";
    return 0;
}

}  // namespace clidetail
}  // namespace dc
