#include "cli_internal.hpp"
#include "dc/jsonutil.hpp"

namespace dc {
namespace clidetail {

namespace {

const char* termName(dc::TermKind kind) {
    switch (kind) {
        case dc::TermKind::Fall: return "fall";
        case dc::TermKind::Jump: return "jump";
        case dc::TermKind::CondJump: return "condjump";
        case dc::TermKind::Return: return "return";
        case dc::TermKind::IndirectJump: return "indirect-jump";
        case dc::TermKind::TailCall: return "tailcall";
    }
    return "?";
}

}  // namespace

void dumpIR(const dc::Function& fn) {
    std::cout << "function " << fn.name << " @ 0x" << std::hex << fn.address << std::dec
              << " (" << fn.size << " bytes, " << fn.blocks.size() << " blocks)\n";
    for (const auto& block : fn.blocks) {
        std::cout << "  block " << block.id << " [0x" << std::hex << block.start << "..0x"
                  << block.end << std::dec << "] succ:";
        for (int succ : block.succ) std::cout << ' ' << succ;
        std::cout << "\n";
        for (const auto& stmt : block.stmts) {
            std::cout << "    " << dc::formatStmt(stmt) << "\n";
        }
        std::cout << "    term: " << termName(block.term.kind);
        switch (block.term.kind) {
            case dc::TermKind::Jump:
            case dc::TermKind::TailCall:
                std::cout << " 0x" << std::hex << block.term.target << std::dec;
                break;
            case dc::TermKind::CondJump:
                std::cout << " if (" << dc::formatExpr(block.term.cond) << ") 0x" << std::hex
                          << block.term.target << " else 0x" << block.term.fallthrough << std::dec;
                break;
            case dc::TermKind::IndirectJump:
                if (block.term.cond) {
                    std::cout << " if (" << dc::formatExpr(block.term.cond)
                              << ") *" << dc::formatExpr(block.term.targetExpr)
                              << " else 0x" << std::hex << block.term.fallthrough
                              << std::dec;
                } else {
                    std::cout << ' ' << dc::formatExpr(block.term.targetExpr);
                }
                break;
            default:
                break;
        }
        std::cout << "\n";
    }
    std::cout << "\n";
}

void dumpCFG(const dc::Function& fn) {
    std::cout << "CFG " << fn.name << " @ 0x" << std::hex << fn.address << std::dec << "\n";
    for (const auto& block : fn.blocks) {
        std::cout << "  0x" << std::hex << block.start << std::dec << " ->";
        if (block.succ.empty()) std::cout << " (exit)";
        for (int succ : block.succ) {
            std::cout << " 0x" << std::hex << fn.blocks[succ].start << std::dec;
        }
        std::cout << "\n";
    }
    std::cout << "\n";
}

void dumpCfgDot(const dc::Function& fn) {
    std::unordered_map<Addr, int> blockByStart;
    for (size_t i = 0; i < fn.blocks.size(); ++i) {
        blockByStart[fn.blocks[i].start] = static_cast<int>(i);
    }
    std::cout << "digraph \"cfg_" << dotEscape(fn.name) << "\" {\n";
    std::cout << "  node [shape=box, fontname=\"monospace\"];\n";
    for (const auto& block : fn.blocks) {
        std::string label = "b" + std::to_string(block.id) + " [" +
                            hexAddr(block.start) + ".." + hexAddr(block.end) +
                            "]\n" + std::to_string(block.stmts.size()) +
                            " stmts, " + termName(block.term.kind);
        std::cout << "  b" << block.id << " [label=\"" << dotEscape(label)
                  << "\"];\n";
    }
    for (const auto& block : fn.blocks) {
        const dc::Terminator& term = block.term;
        if (term.kind == dc::TermKind::CondJump) {
            const auto tIt = blockByStart.find(term.target);
            const auto fIt = blockByStart.find(term.fallthrough);
            if (tIt != blockByStart.end()) {
                std::cout << "  b" << block.id << " -> b"
                          << fn.blocks[static_cast<size_t>(tIt->second)].id
                          << " [color=\"green\", label=\"T\"];\n";
            }
            if (fIt != blockByStart.end()) {
                std::cout << "  b" << block.id << " -> b"
                          << fn.blocks[static_cast<size_t>(fIt->second)].id
                          << " [color=\"red\", label=\"F\"];\n";
            }
            continue;
        }
        if (term.kind == dc::TermKind::IndirectJump && term.isSwitch) {
            std::unordered_set<int> emitted;
            for (const auto& [val, addr] : term.switchCases) {
                (void)val;
                const auto it = blockByStart.find(addr);
                if (it != blockByStart.end() && emitted.insert(it->second).second) {
                    std::cout << "  b" << block.id << " -> b"
                              << fn.blocks[static_cast<size_t>(it->second)].id
                              << " [color=\"blue\", label=\"case\"];\n";
                }
            }
            if (term.switchDefault != 0) {
                const auto it = blockByStart.find(term.switchDefault);
                if (it != blockByStart.end() && emitted.insert(it->second).second) {
                    std::cout << "  b" << block.id << " -> b"
                              << fn.blocks[static_cast<size_t>(it->second)].id
                              << " [color=\"blue\", style=\"dashed\", label=\"default\"];\n";
                }
            }
            continue;
        }
        for (int succ : block.succ) {
            if (succ >= 0 && static_cast<size_t>(succ) < fn.blocks.size()) {
                std::cout << "  b" << block.id << " -> b"
                          << fn.blocks[static_cast<size_t>(succ)].id << ";\n";
            }
        }
    }
    std::cout << "}\n";
}

void dumpDisasm(const dc::Function& fn) {
    std::cout << "DISASM " << fn.name << " @ 0x" << std::hex << fn.address << std::dec
              << " (" << fn.size << " bytes, " << fn.blocks.size() << " blocks)\n";
    for (const auto& block : fn.blocks) {
        std::cout << "  block " << block.id << " [0x" << std::hex << block.start << "..0x"
                  << block.end << std::dec << "]\n";
        for (const auto& line : block.disasm) {
            std::cout << "    " << line << "\n";
        }
    }
    std::cout << "\n";
}

std::string jsonEscape(const std::string& s) {
    return dc::jsonutil::escape(s);
}

// Escapes a string for embedding in a DOT quoted label/ID.
std::string dotEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

void printList(const std::vector<const dc::ElfSymbol*>& functions) {
    for (const auto* sym : functions) {
        std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << sym->value
                  << "  0x" << std::setw(8) << sym->size << std::dec << std::setfill(' ')
                  << "  " << sym->name << "\n";
    }
}

void printStats(const std::vector<dc::Function>& built, int failures,
                double elapsedMs, const std::string& languageTag,
                const dc::AliasStats* alias) {
    size_t blocks = 0;
    size_t statements = 0;
    size_t calls = 0;
    size_t indirectCalls = 0;
    size_t tailCalls = 0;
    size_t switches = 0;
    size_t indirect = 0;
    size_t syscalls = 0;
    size_t bytes = 0;
    for (const auto& fn : built) {
        blocks += fn.blocks.size();
        bytes += fn.size;
        for (const auto& block : fn.blocks) {
            statements += block.stmts.size();
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == dc::StmtKind::Call) {
                    ++calls;
                    if (stmt.callee && stmt.callee->kind != dc::Expr::Kind::Imm) {
                        ++indirectCalls;
                    }
                }
                if (stmt.kind == dc::StmtKind::Syscall) ++syscalls;
            }
            const dc::Terminator& term = block.term;
            if (term.kind == dc::TermKind::TailCall) ++tailCalls;
            if (term.kind == dc::TermKind::IndirectJump) {
                if (term.isSwitch) ++switches;
                else ++indirect;
            }
        }
    }
    std::cerr << "stats: functions=" << built.size()
              << " blocks=" << blocks
              << " statements=" << statements
              << " calls=" << calls
              << " indirect_calls=" << indirectCalls
              << " tail_calls=" << tailCalls
              << " switches=" << switches
              << " indirect=" << indirect
              << " syscalls=" << syscalls
              << " bytes=" << bytes
              << " failures=" << failures
              << " language=" << (languageTag.empty() ? "unknown" : languageTag)
              << " elapsed_ms=" << std::fixed << std::setprecision(1) << elapsedMs;
    if (alias) {
        std::cerr << " alias_facts=" << alias->provenFacts
                  << " alias_addrs=" << alias->resolvedAddrs
                  << " alias_escaped=" << alias->escaped
                  << " alias_nonconverged=" << alias->nonConverged;
    }
    std::cerr << "\n";
}

}  // namespace clidetail
}  // namespace dc
