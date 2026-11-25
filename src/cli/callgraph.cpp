#include "cli_internal.hpp"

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
            if (!blockStarts.count(term.target)) targets.push_back(term.target);
            if (!blockStarts.count(term.fallthrough)) targets.push_back(term.fallthrough);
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

DataRef describeDataRef(const dc::ElfFile& elf, Addr addr) {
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
CallGraph buildCallGraph(const dc::ElfFile& elf,
                         const std::vector<const dc::ElfSymbol*>& functions) {
    CallGraph graph;
    std::vector<Addr> pendingIndirect;  // callers with indirect call sites
    for (const dc::ElfSymbol* sym : functions) graph.byAddr[sym->value] = sym;
    for (const dc::ElfSymbol* sym : functions) {
        auto fn = dc::buildFunction(elf, *sym);
        if (!fn) continue;
        dc::IndirectCallTargets multiTargets;
        // ElfFile inputs are RV32 today; resolve through archById anyway
        // so the call-graph pass follows the view's descriptor.
        const dc::ArchInfo* viewAi = dc::archById(elf.arch());
        const dc::ArchInfo& arch = viewAi ? *viewAi : dc::rv32Arch();
        dc::resolveIndirectCallTargets(*fn, elf, &multiTargets, arch);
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
    uint32_t parsed = 0;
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
                                     const dc::ElfFile& elf, const std::string& wanted,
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

}  // namespace clidetail
}  // namespace dc
