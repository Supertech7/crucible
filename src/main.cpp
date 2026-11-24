#include "dc/cfg.hpp"
#include "dc/dwarf.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/interp.hpp"
#include "dc/ir.hpp"
#include "dc/mcp.hpp"
#include "dc/passes.hpp"
#include "dc/project.hpp"
#include "dc/riscv.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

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
                std::cout << ' ' << dc::formatExpr(block.term.targetExpr);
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

// Direct call targets worth including in a recursive export. Indirect calls
// stay unresolved; conditional tail calls carry their external target in the
// CondJump target/fallthrough when either edge leaves the function.
void collectCallTargets(const dc::Function& fn, std::vector<uint32_t>& targets) {
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& block : fn.blocks) blockStarts.insert(block.start);
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == dc::StmtKind::Call && stmt.callee &&
                stmt.callee->kind == dc::Expr::Kind::Imm) {
                targets.push_back(static_cast<uint32_t>(stmt.callee->imm));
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

std::string hexAddr(uint32_t addr) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08x", addr);
    return buf;
}

std::string hexPlain(uint32_t addr) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%x", addr);
    return buf;
}

// Resolves an absolute address to the data item it denotes: a named object
// (interior addresses report `name+off`) or a discovered string. Used by
// --xrefs (per-function outgoing refs) and --refs (incoming references to a
// target). obj/str identify the owner for --refs matching.
struct DataRef {
    std::string text;
    const dc::ElfSymbol* obj = nullptr;
    const dc::ElfString* str = nullptr;
};

DataRef describeDataRef(const dc::ElfFile& elf, uint32_t addr) {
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

struct CallGraph {
    std::unordered_map<uint32_t, std::vector<uint32_t>> callees;
    std::unordered_map<uint32_t, std::vector<uint32_t>> callers;
    std::unordered_map<uint32_t, const dc::ElfSymbol*> byAddr;
    std::unordered_map<uint32_t, std::string> labels;
    uint32_t nextIndirect = 0x80000000;
};

CallGraph buildCallGraph(const dc::ElfFile& elf,
                         const std::vector<const dc::ElfSymbol*>& functions) {
    CallGraph graph;
    std::vector<uint32_t> pendingIndirect;  // callers with indirect call sites
    for (const dc::ElfSymbol* sym : functions) graph.byAddr[sym->value] = sym;
    for (const dc::ElfSymbol* sym : functions) {
        std::string error;
        auto fn = dc::buildFunction(elf, *sym, error);
        if (!fn) continue;
        dc::IndirectCallTargets multiTargets;
        dc::resolveIndirectCallTargets(*fn, elf, &multiTargets);
        std::vector<uint32_t> targets;
        collectCallTargets(*fn, targets);
        std::unordered_set<uint32_t> seen;
        for (uint32_t target : targets) {
            const dc::ElfSymbol* callee = elf.functionAt(target);
            const uint32_t calleeAddr = callee ? callee->value : target;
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
        std::unordered_set<uint32_t> seenIndirect;
        for (const auto& block : fn->blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == dc::StmtKind::Call && stmt.callee &&
                    stmt.callee->kind != dc::Expr::Kind::Imm) {
                    const auto mi = multiTargets.find(&stmt);
                    if (mi == multiTargets.end()) {
                        pendingIndirect.push_back(sym->value);
                        continue;
                    }
                    for (uint32_t target : mi->second) {
                        const dc::ElfSymbol* callee = elf.functionAt(target);
                        const uint32_t calleeAddr = callee ? callee->value : target;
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
    std::unordered_set<uint32_t> realTargets;
    for (const auto& [_, edges] : graph.callees)
        for (uint32_t t : edges) realTargets.insert(t);
    for (const auto& [_, edges] : graph.callers)
        for (uint32_t t : edges) realTargets.insert(t);
    for (const auto& [addr, _] : graph.byAddr) realTargets.insert(addr);
    for (uint32_t caller : pendingIndirect) {
        uint32_t site = graph.nextIndirect++;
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

std::string nodeName(const CallGraph& graph, uint32_t addr) {
    const auto label = graph.labels.find(addr);
    if (label != graph.labels.end()) return label->second;
    const auto it = graph.byAddr.find(addr);
    if (it != graph.byAddr.end()) return it->second->name;
    return "sub_" + hexPlain(addr);
}

void printEdge(const CallGraph& graph, uint32_t from, uint32_t to) {
    std::cout << nodeName(graph, from) << " -> " << nodeName(graph, to)
              << "  # " << hexAddr(from) << " -> " << hexAddr(to) << "\n";
}

bool parseAddress(const std::string& text, uint32_t& value) {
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

// ---------------------------------------------------------------------------
// --search: byte-pattern scan over allocated section bytes
// ---------------------------------------------------------------------------
// Pattern syntax: hex byte pairs, whitespace optional, '?' wildcards one
// nibble — "de ad ?? be ef", "deadbeef", "d? ad" are all valid. Each byte
// is exactly two characters; "??" wildcards the whole byte.

struct SearchPattern {
    std::vector<uint8_t> value;  // pattern bits (wildcard nibbles read as 0)
    std::vector<uint8_t> mask;   // per-nibble significance (0xF = exact)
};

int hexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parseSearchPattern(const std::string& spec, SearchPattern& out,
                        std::string& error) {
    std::string digits;
    digits.reserve(spec.size());
    for (char c : spec) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        digits += c;
    }
    if (digits.empty()) {
        error = "empty pattern";
        return false;
    }
    if (digits.size() % 2 != 0) {
        error = "pattern has an odd number of hex digits";
        return false;
    }
    if (digits.size() / 2 > 4096) {
        error = "pattern too long (max 4096 bytes)";
        return false;
    }
    out.value.clear();
    out.mask.clear();
    for (size_t i = 0; i < digits.size(); i += 2) {
        const char hi = digits[i];
        const char lo = digits[i + 1];
        const bool hiWild = hi == '?';
        const bool loWild = lo == '?';
        const int hv = hiWild ? 0 : hexDigitValue(hi);
        const int lv = loWild ? 0 : hexDigitValue(lo);
        if ((!hiWild && hv < 0) || (!loWild && lv < 0)) {
            error = "invalid pattern character(s) '" + digits.substr(i, 2) + "'";
            return false;
        }
        out.value.push_back(static_cast<uint8_t>((hv << 4) | lv));
        out.mask.push_back(static_cast<uint8_t>(
            (hiWild ? 0x0 : 0xF) << 4 | (loWild ? 0x0 : 0xF)));
    }
    return true;
}

constexpr size_t kSearchHitCap = 1000;

// Scans every allocated, file-backed section (optionally restricted to one
// section name) and prints `0xADDR: <bytes>  [section] <symbol>` per hit.
// Output is capped at kSearchHitCap lines plus a "... N more" trailer; the
// hit count is still exact.
void runByteSearch(const dc::ElfFile& elf, const SearchPattern& pat,
                   const std::optional<std::string>& onlySection) {
    const size_t len = pat.value.size();
    uint64_t hits = 0;
    size_t printed = 0;
    for (const auto& sec : elf.sections()) {
        if (onlySection && sec.name != *onlySection) continue;
        auto bytes = elf.sectionImage(sec);
        if (!bytes || bytes->size() < len) continue;
        const uint8_t* data = bytes->data();
        const size_t last = bytes->size() - len;
        for (size_t i = 0; i <= last; ++i) {
            bool match = true;
            for (size_t j = 0; j < len; ++j) {
                if (((data[i + j] ^ pat.value[j]) & pat.mask[j]) != 0) {
                    match = false;
                    break;
                }
            }
            if (!match) continue;
            ++hits;
            if (printed >= kSearchHitCap) continue;
            ++printed;
            const uint32_t addr =
                static_cast<uint32_t>(static_cast<uint64_t>(sec.addr) + i);
            std::cout << hexAddr(addr) << ": ";
            for (size_t j = 0; j < len; ++j) {
                char buf[4];
                std::snprintf(buf, sizeof(buf), "%02x ", data[i + j]);
                std::cout << buf;
            }
            // Resolve the containing symbol the same way --xrefs does:
            // function, then named object, then a discovered string.
            std::string symName;
            uint32_t symAddr = 0;
            if (const dc::ElfSymbol* sym = elf.functionAt(addr)) {
                symName = sym->name;
                symAddr = sym->value;
            } else if (const dc::ElfSymbol* obj = elf.objectAt(addr)) {
                symName = obj->name;
                symAddr = obj->value;
            } else if (const dc::ElfString* str = elf.stringAt(addr)) {
                symName = "str_" + hexPlain(str->addr);
                symAddr = str->addr;
            }
            std::cout << " [" << sec.name << ']';
            if (!symName.empty()) {
                std::cout << ' ' << symName;
                if (addr != symAddr)
                    std::cout << '+' << hexPlain(addr - symAddr);
            }
            std::cout << "\n";
        }
    }
    if (hits > printed) {
        std::cout << "... " << (hits - printed) << " more\n";
    }
}

// Canonical type names accepted by --type (the emitter's own vocabulary).
bool canonicalType(const std::string& tok, std::string& canon) {
    static const std::unordered_map<std::string, std::string> kTypes = {
        {"int8_t", "int8_t"},       {"uint8_t", "uint8_t"},
        {"int16_t", "int16_t"},     {"uint16_t", "uint16_t"},
        {"int32_t", "int32_t"},     {"uint32_t", "uint32_t"},
        {"int32_t*", "int32_t *"},  {"uint8_t*", "uint8_t *"},
        {"uint16_t*", "uint16_t *"},
    };
    std::string compact;
    for (char c : tok) {
        if (c != ' ' && c != '\t') compact += c;
    }
    const auto it = kTypes.find(compact);
    if (it == kTypes.end()) return false;
    canon = it->second;
    return true;
}

// SIG grammar: `void` | TYPE | TYPE(p0,p1,...) | void(p0,...)
// A bare TYPE overrides only the return type; the parenthesized list
// replaces the whole parameter list (`()` means zero params).
bool parseSigOverride(const std::string& spec, dc::SigOverride& out,
                      std::string& error) {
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
        if (!canonicalType(retTok, canon)) {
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
                if (!canonicalType(tok, canon)) {
                    error = "unknown parameter type '" + tok + "'";
                    return false;
                }
                out.params.push_back(canon);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }
    }
    return true;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20 ||
                    static_cast<unsigned char>(c) >= 0x80) {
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
                double elapsedMs) {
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
              << " elapsed_ms=" << std::fixed << std::setprecision(1) << elapsedMs
              << "\n";
}

struct BuiltFunction {
    size_t index = 0;
    std::optional<dc::Function> fn;
    std::string error;
    // Object access widths captured while foldConstDataLoads still had the
    // load addresses (folded loads leave no trace in the final IR).
    dc::ObjectAccessWidths objAccesses;
    // Address immediates collected during the build; merged into dataRefs
    // serially after the worker join (concurrent unordered_map inserts race).
    std::unordered_set<uint32_t> imms;
};

struct QueueEntry {
    const dc::ElfSymbol* sym;
    int depth;
};

// Shared selector for call-graph queries: exact name, numeric address,
// functionAt fallback, then unique substring. Returns nullptr with exitCode
// set (2 ambiguous after printing matches, 1 no match).
const dc::ElfSymbol* resolveFunction(const std::vector<const dc::ElfSymbol*>& functions,
                                     const dc::ElfFile& elf, const std::string& wanted,
                                     int& exitCode) {
    exitCode = 0;
    uint32_t address = 0;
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

void usage() {
    std::cout << "usage: riscv-decomp <elf32-riscv> [options]\n"
                 "  --list            list function symbols and exit\n"
                 "  --list-objects    list STT_OBJECT data symbols and exit\n"
                 "  --list-strings    list discovered string literals and exit\n"
                 "  --search PAT       scan section bytes for a hex pattern and exit\n"
                 "                     (e.g. \"de ad ?? be ef\"; ??/?x/x? wildcard)\n"
                 "  --search-in SEC    restrict --search to one section\n"
                 "  --json            emit a JSON function inventory and exit\n"
                 "  --fid             print a per-function FNV-1a hash and exit\n"
                 "  --raw ADDR        treat input as a flat binary loaded at ADDR\n"
                 "  --xrefs           list data references (objects/strings) per function\n"
                 "  --refs TARGET     list functions referencing TARGET (name or address)\n"
                 "  --list-callees    list callee edges (--func/--all)\n"
                 "  --list-callers    list direct callers of the --func target\n"
                 "  --path FROM TO    print a call path between two functions\n"
                 "  --dot             export the call graph as Graphviz DOT\n"
                 "  --emulate FUNC [ARG ...]\n"
                 "                    run FUNC in the RV32IMC interpreter;\n"
                 "                    up to 8 numeric args go to a0..a7\n"
                 "  --rename OLD=NEW   rename a symbol (repeatable)\n"
                 "  --save FILE        write a project file with all recovered\n"
                 "                    metadata (names, signatures, struct layouts)\n"
                 "  --load FILE        apply a --save project file instead of\n"
                 "                    re-deriving DWARF metadata (works without -g)\n"
                 "  --type FUNC=SIG    override a function signature (repeatable);\n"
                 "                    SIG is [ret][(p0,p1,...)] e.g. uint32_t(uint32_t,int32_t *)\n"
                 "  --transitive      list reachable callees/callers instead of direct edges\n"
                 "  --func NAME|ADDR  decompile one function (name, 0xADDR, or decimal)\n"
                 "  --all             decompile every function symbol\n"
                 "  --dump-ir         print the lifted IR before the C output\n"
                 "  --dump-cfg        print the control-flow graph before the C output\n"
                 "  --dump-disasm     print the disassembly before the C output\n"
                 "  --no-structure    emit labels/gotos instead of if/else and loops\n"
                 "  --with-callees    include direct callees recursively (--func)\n"
                 "  --output FILE     write pseudo-C to FILE instead of stdout\n"
                 "  --stats           print decompilation statistics to stderr\n"
                 "  --progress        print per-function progress to stderr\n"
                 "  --jobs N          use up to N worker threads for non-recursive builds (default: auto)\n"
                 "  --depth N         limit --with-callees/--transitive depth (0 = roots only)\n"
                 "  DWARF: -g binaries also recover signatures, names, layouts,\n"
                 "                    and /* file:line */ source marks automatically\n"
                 "  --mcp             run as an MCP server (JSON-RPC 2.0 over\n"
                 "                    stdin/stdout); the input path becomes the\n"
                 "                    default target for tool calls\n"
                 "  -h, --help        show this help\n";
}

// ---------------------------------------------------------------------------
// Heuristic function naming for stripped binaries
// ---------------------------------------------------------------------------
// Functions without a symbol (discovered `sub_<hex>` names, or the `sub_<dec>`
// names elf.cpp synthesizes for unnamed symtab entries) get one conservative
// upgrade: a body that is essentially `li a7, N; ecall; ret` — possibly with
// pure register-immediate argument shuffling in front — is an RV32 Linux
// syscall wrapper and is named `sys_<name>` from the asm-generic table.
//
// Precedence: this runs AFTER --load and --rename, and only fires on the
// exact synthesized fallback names, so every explicit naming channel
// (symbols, DWARF-derived names via --load, --rename) always wins.

// asm-generic (RV32/RV64 Linux) syscall table, sorted by number. Compat
// suffixes are normalized to the common spelling (80 -> fstat, not fstat64;
// 62 -> lseek, not llseek; 222 -> mmap, not mmap2). Numbers 245-259 and
// 295-402 are reserved holes and are simply absent.
const std::pair<int32_t, const char*> kRv32Syscalls[] = {
    {0, "io_setup"}, {1, "io_destroy"}, {2, "io_submit"}, {3, "io_cancel"},
    {4, "io_getevents"}, {5, "setxattr"}, {6, "lsetxattr"}, {7, "fsetxattr"},
    {8, "getxattr"}, {9, "lgetxattr"}, {10, "fgetxattr"}, {11, "listxattr"},
    {12, "llistxattr"}, {13, "flistxattr"}, {14, "removexattr"},
    {15, "lremovexattr"}, {16, "fremovexattr"}, {17, "getcwd"},
    {18, "lookup_dcookie"}, {19, "eventfd2"}, {20, "epoll_create1"},
    {21, "epoll_ctl"}, {22, "epoll_pwait"}, {23, "dup"}, {24, "dup3"},
    {25, "fcntl"}, {26, "inotify_init1"}, {27, "inotify_add_watch"},
    {28, "inotify_rm_watch"}, {29, "ioctl"}, {30, "ioprio_set"},
    {31, "ioprio_get"}, {32, "flock"}, {33, "mknodat"}, {34, "mkdirat"},
    {35, "unlinkat"}, {36, "symlinkat"}, {37, "linkat"}, {38, "renameat"},
    {39, "umount2"}, {40, "mount"}, {41, "pivot_root"}, {42, "nfsservctl"},
    {43, "statfs"}, {44, "fstatfs"}, {45, "truncate"}, {46, "ftruncate"},
    {47, "fallocate"}, {48, "faccessat"}, {49, "chdir"}, {50, "fchdir"},
    {51, "chroot"}, {52, "fchmod"}, {53, "fchmodat"}, {54, "fchownat"},
    {55, "fchown"}, {56, "openat"}, {57, "close"}, {58, "vhangup"},
    {59, "pipe2"}, {60, "quotactl"}, {61, "getdents64"}, {62, "lseek"},
    {63, "read"}, {64, "write"}, {65, "readv"}, {66, "writev"},
    {67, "pread64"}, {68, "pwrite64"}, {69, "preadv"}, {70, "pwritev"},
    {71, "sendfile"}, {72, "pselect6"}, {73, "ppoll"}, {74, "signalfd4"},
    {75, "vmsplice"}, {76, "splice"}, {77, "tee"}, {78, "readlinkat"},
    {79, "fstatat"}, {80, "fstat"}, {81, "sync"}, {82, "fsync"},
    {83, "fdatasync"}, {84, "sync_file_range"}, {85, "timerfd_create"},
    {86, "timerfd_settime"}, {87, "timerfd_gettime"}, {88, "utimensat"},
    {89, "acct"}, {90, "capget"}, {91, "capset"}, {92, "personality"},
    {93, "exit"}, {94, "exit_group"}, {95, "waitid"}, {96, "set_tid_address"},
    {97, "unshare"}, {98, "futex"}, {99, "set_robust_list"},
    {100, "get_robust_list"}, {101, "nanosleep"}, {102, "getitimer"},
    {103, "setitimer"}, {104, "kexec_load"}, {105, "init_module"},
    {106, "delete_module"}, {107, "timer_create"}, {108, "timer_gettime"},
    {109, "timer_getoverrun"}, {110, "timer_settime"}, {111, "timer_delete"},
    {112, "clock_settime"}, {113, "clock_gettime"}, {114, "clock_getres"},
    {115, "clock_nanosleep"}, {116, "syslog"}, {117, "ptrace"},
    {118, "sched_setparam"}, {119, "sched_setscheduler"},
    {120, "sched_getscheduler"}, {121, "sched_getparam"},
    {122, "sched_setaffinity"}, {123, "sched_getaffinity"},
    {124, "sched_yield"}, {125, "sched_get_priority_max"},
    {126, "sched_get_priority_min"}, {127, "sched_rr_get_interval"},
    {128, "restart_syscall"}, {129, "kill"}, {130, "tkill"}, {131, "tgkill"},
    {132, "sigaltstack"}, {133, "rt_sigsuspend"}, {134, "rt_sigaction"},
    {135, "rt_sigprocmask"}, {136, "rt_sigpending"},
    {137, "rt_sigtimedwait"}, {138, "rt_sigqueueinfo"}, {139, "rt_sigreturn"},
    {140, "setpriority"}, {141, "getpriority"}, {142, "reboot"},
    {143, "setregid"}, {144, "setgid"}, {145, "setreuid"}, {146, "setuid"},
    {147, "setresuid"}, {148, "getresuid"}, {149, "setresgid"},
    {150, "getresgid"}, {151, "setfsuid"}, {152, "setfsgid"}, {153, "times"},
    {154, "setpgid"}, {155, "getpgid"}, {156, "getsid"}, {157, "setsid"},
    {158, "getgroups"}, {159, "setgroups"}, {160, "uname"},
    {161, "sethostname"}, {162, "setdomainname"}, {163, "getrlimit"},
    {164, "setrlimit"}, {165, "getrusage"}, {166, "umask"}, {167, "prctl"},
    {168, "getcpu"}, {169, "gettimeofday"}, {170, "settimeofday"},
    {171, "adjtimex"}, {172, "getpid"}, {173, "getppid"}, {174, "getuid"},
    {175, "geteuid"}, {176, "getgid"}, {177, "getegid"}, {178, "gettid"},
    {179, "sysinfo"}, {180, "mq_open"}, {181, "mq_unlink"},
    {182, "mq_timedsend"}, {183, "mq_timedreceive"}, {184, "mq_notify"},
    {185, "mq_getsetattr"}, {186, "msgget"}, {187, "msgctl"}, {188, "msgrcv"},
    {189, "msgsnd"}, {190, "semget"}, {191, "semctl"}, {192, "semtimedop"},
    {193, "semop"}, {194, "shmget"}, {195, "shmctl"}, {196, "shmat"},
    {197, "shmdt"}, {198, "socket"}, {199, "socketpair"}, {200, "bind"},
    {201, "listen"}, {202, "accept"}, {203, "connect"},
    {204, "getsockname"}, {205, "getpeername"}, {206, "sendto"},
    {207, "recvfrom"}, {208, "setsockopt"}, {209, "getsockopt"},
    {210, "shutdown"}, {211, "sendmsg"}, {212, "recvmsg"},
    {213, "readahead"}, {214, "brk"}, {215, "munmap"}, {216, "mremap"},
    {217, "add_key"}, {218, "request_key"}, {219, "keyctl"}, {220, "clone"},
    {221, "execve"}, {222, "mmap"}, {223, "fadvise64"}, {224, "swapon"},
    {225, "swapoff"}, {226, "mprotect"}, {227, "msync"}, {228, "mlock"},
    {229, "munlock"}, {230, "mlockall"}, {231, "munlockall"}, {232, "mincore"},
    {233, "madvise"}, {234, "remap_file_pages"}, {235, "mbind"},
    {236, "get_mempolicy"}, {237, "set_mempolicy"}, {238, "migrate_pages"},
    {239, "move_pages"}, {240, "rt_tgsigqueueinfo"}, {241, "perf_event_open"},
    {242, "accept4"}, {243, "recvmmsg"}, {260, "wait4"}, {261, "prlimit64"},
    {262, "fanotify_init"}, {263, "fanotify_mark"},
    {264, "name_to_handle_at"}, {265, "open_by_handle_at"},
    {266, "clock_adjtime"}, {267, "syncfs"}, {268, "setns"},
    {269, "sendmmsg"}, {270, "process_vm_readv"}, {271, "process_vm_writev"},
    {272, "kcmp"}, {273, "finit_module"}, {274, "sched_setattr"},
    {275, "sched_getattr"}, {276, "renameat2"}, {277, "seccomp"},
    {278, "getrandom"}, {279, "memfd_create"}, {280, "bpf"},
    {281, "execveat"}, {282, "userfaultfd"}, {283, "membarrier"},
    {284, "mlock2"}, {285, "copy_file_range"}, {286, "preadv2"},
    {287, "pwritev2"}, {288, "pkey_mprotect"}, {289, "pkey_alloc"},
    {290, "pkey_free"}, {291, "statx"}, {292, "io_pgetevents"},
    {293, "rseq"}, {294, "kexec_file_load"},
    // 32-bit time64 variants (403-423, with 415 reserved).
    {403, "clock_gettime64"}, {404, "clock_settime64"},
    {405, "clock_adjtime64"}, {406, "clock_getres_time64"},
    {407, "clock_nanosleep_time64"}, {408, "timer_gettime64"},
    {409, "timer_settime64"}, {410, "timerfd_gettime64"},
    {411, "timerfd_settime64"}, {412, "utimensat_time64"},
    {413, "pselect6_time64"}, {414, "ppoll_time64"},
    {416, "io_pgetevents_time64"}, {417, "recvmmsg_time64"},
    {418, "mq_timedsend_time64"}, {419, "mq_timedreceive_time64"},
    {420, "semtimedop_time64"}, {421, "rt_sigtimedwait_time64"},
    {422, "futex_time64"}, {423, "sched_rr_get_interval_time64"},
    {424, "pidfd_send_signal"}, {425, "io_uring_setup"},
    {426, "io_uring_enter"}, {427, "io_uring_register"},
    {428, "open_tree"}, {429, "move_mount"}, {430, "fsopen"},
    {431, "fsconfig"}, {432, "fsmount"}, {433, "fspick"}, {434, "pidfd_open"},
    {435, "clone3"}, {436, "close_range"}, {437, "openat2"},
    {438, "pidfd_getfd"}, {439, "faccessat2"}, {440, "process_madvise"},
    {441, "epoll_pwait2"}, {442, "mount_setattr"}, {443, "quotactl_fd"},
    {444, "landlock_create_ruleset"}, {445, "landlock_add_rule"},
    {446, "landlock_restrict_self"}, {447, "memfd_secret"},
    {448, "process_mrelease"}, {449, "futex_waitv"},
    {450, "set_mempolicy_home_node"}, {451, "cachestat"},
    {452, "fchmodat2"}, {453, "map_shadow_stack"}, {454, "futex_wake"},
    {455, "futex_wait"}, {456, "futex_requeue"}, {457, "statmount"},
    {458, "listmount"}, {459, "lsm_get_self_attr"}, {460, "lsm_set_self_attr"},
    {461, "lsm_list_modules"}, {462, "mseal"}, {463, "setxattrat"},
    {464, "getxattrat"}, {465, "listxattrat"}, {466, "removexattrat"},
    {467, "open_tree_attr"}, {468, "file_getattr"}, {469, "file_setattr"},
    {470, "listns"}, {471, "rseq_slice_yield"}, {472, "fchroot"},
};

const char* rv32SyscallName(int64_t nr) {
    const auto it = std::lower_bound(
        std::begin(kRv32Syscalls), std::end(kRv32Syscalls), nr,
        [](const std::pair<int32_t, const char*>& e, int64_t v) {
            return e.first < v;
        });
    if (it == std::end(kRv32Syscalls) || it->first != nr) return nullptr;
    return it->second;
}

// Pure integer register computation: no memory access, no control flow, no
// FP, no fences. Everything else in the pre-ecall prefix rejects the match.
bool isPureRegInsn(dc::InsnId id) {
    switch (id) {
        case dc::InsnId::Lui:
        case dc::InsnId::Addi: case dc::InsnId::Slti: case dc::InsnId::Sltiu:
        case dc::InsnId::Xori: case dc::InsnId::Ori: case dc::InsnId::Andi:
        case dc::InsnId::Slli: case dc::InsnId::Srli: case dc::InsnId::Srai:
        case dc::InsnId::Add: case dc::InsnId::Sub: case dc::InsnId::Sll:
        case dc::InsnId::Slt: case dc::InsnId::Sltu: case dc::InsnId::Xor:
        case dc::InsnId::Srl: case dc::InsnId::Sra: case dc::InsnId::Or:
        case dc::InsnId::And:
        case dc::InsnId::Mul: case dc::InsnId::Mulh: case dc::InsnId::Mulhsu:
        case dc::InsnId::Mulhu: case dc::InsnId::Div: case dc::InsnId::Divu:
        case dc::InsnId::Rem: case dc::InsnId::Remu:
        case dc::InsnId::Andn: case dc::InsnId::Orn: case dc::InsnId::Xnor:
        case dc::InsnId::Clz: case dc::InsnId::Ctz: case dc::InsnId::CPop:
        case dc::InsnId::Max: case dc::InsnId::Maxu:
        case dc::InsnId::Min: case dc::InsnId::Minu:
        case dc::InsnId::SextB: case dc::InsnId::SextH: case dc::InsnId::ZextH:
        case dc::InsnId::Rol: case dc::InsnId::Ror: case dc::InsnId::Rori:
        case dc::InsnId::Orcb: case dc::InsnId::Rev8:
        case dc::InsnId::Sh1Add: case dc::InsnId::Sh2Add:
        case dc::InsnId::Sh3Add: case dc::InsnId::AddUw:
        case dc::InsnId::SlliUw: case dc::InsnId::Sh1AddUw:
        case dc::InsnId::Sh2AddUw: case dc::InsnId::Sh3AddUw:
        case dc::InsnId::Bclr: case dc::InsnId::Bclri:
        case dc::InsnId::Bext: case dc::InsnId::Bexti:
        case dc::InsnId::Binv: case dc::InsnId::Binvi:
        case dc::InsnId::Bset: case dc::InsnId::Bseti:
        case dc::InsnId::Pack: case dc::InsnId::Packh:
        case dc::InsnId::Brev8: case dc::InsnId::Zip:
        case dc::InsnId::Unzip:
        case dc::InsnId::XpermN: case dc::InsnId::XpermB:
        case dc::InsnId::XpermH:
        case dc::InsnId::Clmul: case dc::InsnId::ClmulR:
        case dc::InsnId::ClmulH:
            return true;
        default:
            return false;
    }
}

// Exact minimal wrapper shape, decoded straight from the image bytes so IR
// passes cannot obscure it: a (possibly empty) prefix of pure register
// computation with at most one constant write to a7, then `ecall` and an
// immediate `ret` (`jalr x0, 0(ra)` — covers c.jr/c.ret via RVC expansion).
// No prologue, no memory ops, no branches/calls, no second ecall, and no
// writes to ra/sp. Returns "sys_<name>" or "".
std::string syscallWrapperName(const dc::ElfFile& elf, const dc::ElfSymbol& sym) {
    const uint32_t start = sym.value;
    if (start == 0 || !elf.isExecutableAddress(start)) return "";
    const uint32_t end = dc::functionEnd(elf, sym);
    if (end <= start || end - start > 4096) return "";

    bool a7Set = false;
    int64_t a7Val = 0;
    bool sawEcall = false;
    int insns = 0;
    for (uint32_t pc = start; pc + 2 <= end && insns < 64;) {
        const auto half = elf.readU16(pc);
        if (!half) return "";
        uint32_t word = *half;
        if ((*half & 3u) == 3u) {
            if (pc + 4 > end) return "";
            const auto full = elf.readU32(pc);
            if (!full) return "";
            word = *full;
        }
        dc::Insn insn;
        std::string decodeError;
        if (!dc::decodeInsn(pc, word, insn, decodeError)) return "";
        ++insns;
        pc += insn.length;

        if (sawEcall) {
            // Only an immediate ret may follow the ecall.
            if (insn.id == dc::InsnId::Jalr && insn.rd == dc::rv::X0 &&
                insn.rs1 == dc::rv::RA && insn.imm == 0) {
                const char* name = rv32SyscallName(a7Val);
                return name ? std::string("sys_") + name : "";
            }
            return "";
        }
        if (insn.id == dc::InsnId::Ecall) {
            if (!a7Set) return "";
            sawEcall = true;
            continue;
        }
        if (!isPureRegInsn(insn.id)) return "";
        if (insn.rd == dc::rv::RA || insn.rd == dc::rv::SP) return "";
        if (insn.rd == dc::rv::A7) {
            // The syscall number must be a single immediate `li`/`addi
            // a7, zero, N` (covers c.li via RVC expansion).
            if (a7Set || insn.id != dc::InsnId::Addi ||
                insn.rs1 != dc::rv::X0)
                return "";
            a7Set = true;
            a7Val = insn.imm;
        }
    }
    return "";
}

// Names already taken by any symbol/object/extern (raw or sanitized) or by
// an entry in `discovered`. Used by the heuristic naming passes so generated
// names never collide with existing or earlier-renamed symbols.
std::unordered_set<std::string> collectTakenNames(
    const dc::ElfFile& elf, const std::vector<dc::ElfSymbol>& discovered) {
    std::unordered_set<std::string> taken;
    const auto add = [&](const std::string& name) {
        taken.insert(name);
        taken.insert(dc::sanitizeName(name));
    };
    for (const auto& s : elf.symbols()) add(s.name);
    for (const auto& s : elf.objects()) add(s.name);
    for (const auto& e : elf.externals()) add(e.name);
    for (const auto& s : discovered) add(s.name);
    return taken;
}

// Rename synthesized fallback names that match the syscall-wrapper shape.
// `functions` holds the pointers buildFunction will read names from;
// `discovered` is the mutable local copy for stripped binaries (patched
// directly, mirroring --rename); elf.renameSymbolAt covers the symbol,
// object, and discovered_ tables so call sites (functionAt) agree.
// Names already taken are skipped, keeping the sub_<hex> fallback.
void applyHeuristicNames(std::vector<const dc::ElfSymbol*>& functions,
                         std::vector<dc::ElfSymbol>& discovered,
                         dc::ElfFile& elf) {
    std::unordered_set<std::string> taken =
        collectTakenNames(elf, discovered);

    for (const dc::ElfSymbol* sym : functions) {
        // Only the synthesized fallbacks qualify: "sub_<hex>" (discovered
        // functions, cfg.cpp) or "sub_<dec>" (unnamed symtab entries,
        // elf.cpp). Anything else is an explicit name and wins.
        const bool fallback =
            sym->name == "sub_" + hexPlain(sym->value) ||
            sym->name == "sub_" + std::to_string(sym->value);
        if (!fallback) continue;
        const std::string heuristic = syscallWrapperName(elf, *sym);
        if (heuristic.empty() || taken.count(heuristic)) continue;
        taken.insert(heuristic);
        elf.renameSymbolAt(sym->value, heuristic);
        for (auto& d : discovered) {
            if (d.value == sym->value) d.name = heuristic;
        }
    }
}

// Heuristic `main` detection for stripped _start images. On RV32 the entry
// point materializes the address of `main` into a0 — typically a
// `lui`+`addi` or `auipc`+`addi` pair, possibly through `mv`/`li` chains —
// shortly before calling __libc_start_main(main, argc, argv, ...), where
// `main` is the first argument (a0). We decode the entry function linearly
// and track a simple per-register constant (only LUI/AUIPC/ADDI/ADD with
// known operands produce one); at every call instruction the constant in a0
// is a candidate when it names a function start.
//
// Deliberately strict — a wrong "main" is worse than "sub_<hex>":
//  - scanning stops at the first conditional branch, unconditional jump, or
//    return (linear constant tracking is unsound past control flow);
//  - after a call all caller-saved registers lose their constant;
//  - a rename happens only when exactly ONE distinct candidate address was
//    seen at calls, it is an exact-start function, and it still carries a
//    synthesized sub_<hex>/sub_<dec> fallback name.
// Not handled (documented limits): GOT/lw-based address materialization
// (PIE/relocatable images), main passed in a register other than a0, and
// bare-metal `call main(argc, argv)` where a0 holds argc — indistinguishable
// from any other call without symbol names.
std::optional<uint32_t> mainCandidate(const dc::ElfFile& elf,
                                      const dc::ElfSymbol& entry) {
    const uint32_t end = dc::functionEnd(elf, entry);
    if (end <= entry.value || end - entry.value > 8192) return std::nullopt;

    std::optional<uint32_t> known[32];
    std::unordered_set<uint32_t> candidates;
    const auto invalidate = [&](uint32_t r) {
        if (r != dc::rv::X0 && r < 32) known[r].reset();
    };
    const auto clearCallerSaved = [&] {
        for (const uint32_t r : {dc::rv::RA, dc::rv::T0, dc::rv::T1,
                                 dc::rv::T2, dc::rv::A0, dc::rv::A1,
                                 dc::rv::A2, dc::rv::A3, dc::rv::A4,
                                 dc::rv::A5, dc::rv::A6, dc::rv::A7,
                                 dc::rv::T3, dc::rv::T4, dc::rv::T5,
                                 dc::rv::T6}) {
            known[r].reset();
        }
    };
    const auto noteCall = [&] {
        if (known[dc::rv::A0] && elf.isExecutableAddress(*known[dc::rv::A0])) {
            const dc::ElfSymbol* target = elf.functionAt(*known[dc::rv::A0]);
            if (target && target->value == *known[dc::rv::A0]) {
                candidates.insert(target->value);
            }
        }
        clearCallerSaved();
    };

    int insns = 0;
    bool stop = false;
    for (uint32_t pc = entry.value; pc + 2 <= end && insns < 512 && !stop;) {
        const auto half = elf.readU16(pc);
        if (!half) break;  // undecodable tail: keep any candidate seen
        uint32_t word = *half;
        if ((*half & 3u) == 3u) {
            if (pc + 4 > end) break;
            const auto full = elf.readU32(pc);
            if (!full) break;
            word = *full;
        }
        dc::Insn insn;
        std::string decodeError;
        if (!dc::decodeInsn(pc, word, insn, decodeError)) break;
        ++insns;
        pc += insn.length;

        switch (insn.id) {
            case dc::InsnId::Lui:
                if (insn.rd != dc::rv::X0)
                    known[insn.rd] = static_cast<uint32_t>(insn.imm);
                break;
            case dc::InsnId::Auipc:
                if (insn.rd != dc::rv::X0)
                    known[insn.rd] = insn.pc + static_cast<uint32_t>(insn.imm);
                break;
            case dc::InsnId::Addi:
                if (insn.rd != dc::rv::X0) {
                    if (insn.rs1 == dc::rv::X0) {
                        known[insn.rd] = static_cast<uint32_t>(insn.imm);
                    } else if (known[insn.rs1]) {
                        known[insn.rd] = *known[insn.rs1] +
                                         static_cast<uint32_t>(insn.imm);
                    } else {
                        known[insn.rd].reset();
                    }
                }
                break;
            case dc::InsnId::Add:
                if (insn.rd != dc::rv::X0) {
                    const bool lo = insn.rs2 == dc::rv::X0 && known[insn.rs1];
                    const bool both = known[insn.rs1] && known[insn.rs2];
                    const bool hi = insn.rs1 == dc::rv::X0 && known[insn.rs2];
                    if (lo) {
                        known[insn.rd] = *known[insn.rs1];
                    } else if (both) {
                        known[insn.rd] = *known[insn.rs1] + *known[insn.rs2];
                    } else if (hi) {
                        known[insn.rd] = *known[insn.rs2];
                    } else {
                        known[insn.rd].reset();
                    }
                }
                break;
            case dc::InsnId::Jal:
                if (insn.rd == dc::rv::RA) {
                    noteCall();  // `jal ra, target`: direct call
                } else {
                    stop = true;  // jump or nonstandard link
                }
                break;
            case dc::InsnId::Jalr:
                if (insn.rd == dc::rv::RA) {
                    noteCall();  // `jalr ra, off(rs1)`: indirect call
                } else {
                    stop = true;  // ret (rd=x0) or odd link target
                }
                break;
            case dc::InsnId::Beq: case dc::InsnId::Bne:
            case dc::InsnId::Blt: case dc::InsnId::Bge:
            case dc::InsnId::Bltu: case dc::InsnId::Bgeu:
                stop = true;  // control flow: linear tracking ends
                break;
            default:
                // Any other instruction may write rd (loads, ALU ops; for
                // stores the rd field aliases rs2 — clearing it is merely
                // conservative). Never track through it.
                invalidate(insn.rd);
                break;
        }
        if (candidates.size() > 1) return std::nullopt;  // ambiguous
    }
    if (candidates.size() != 1) return std::nullopt;
    return *candidates.begin();
}

// Rename the single _start candidate to "main". Runs before
// applyHeuristicNames so the more specific naming wins; the sys_* pass then
// skips it because the name is no longer a sub_<hex> fallback. Explicit
// symbols, --load names, and --rename always win: we bail when any "main"
// name already exists and only rename a function still carrying a
// synthesized fallback name.
void applyMainDetection(const std::vector<const dc::ElfSymbol*>& functions,
                        std::vector<dc::ElfSymbol>& discovered,
                        dc::ElfFile& elf) {
    std::unordered_set<std::string> taken =
        collectTakenNames(elf, discovered);
    if (taken.count("main") || taken.count(dc::sanitizeName("main"))) return;

    const dc::ElfSymbol* entrySym = nullptr;
    for (const dc::ElfSymbol* sym : functions) {
        if (sym->value == elf.entry()) {
            entrySym = sym;
            break;
        }
    }
    if (!entrySym) return;

    const std::optional<uint32_t> candidate = mainCandidate(elf, *entrySym);
    if (!candidate) return;

    const dc::ElfSymbol* target = elf.functionAt(*candidate);
    if (!target || target->value != *candidate) return;
    // Only synthesized fallbacks qualify; an explicit name always wins.
    const bool fallback =
        target->name == "sub_" + hexPlain(target->value) ||
        target->name == "sub_" + std::to_string(target->value);
    if (!fallback) return;

    elf.renameSymbolAt(target->value, "main");
    for (auto& d : discovered) {
        if (d.value == target->value) d.name = "main";
    }
}

// ABI register spellings (x0-x31 plus the FP ABI names ft0-11/fs0-11/
// fa0-7, live in RV32FD bodies) that generated variable names must not
// collide with. Shared by the DWARF-name filter below and the --rename
// target validation.
const std::unordered_set<std::string>& abiRegSpellings() {
    static const std::unordered_set<std::string> spellings = [] {
        std::unordered_set<std::string> s;
        for (uint32_t r = 0; r < 32; ++r) s.insert(dc::regName(r));
        for (uint32_t i = 0; i < dc::rv::FP_COUNT; ++i)
            s.insert(dc::regName(dc::rv::fpRegAt(i)));
        return s;
    }();
    return spellings;
}

// Generated variable-namespace names a user/DWARF identifier must not
// collide with: CSE temps (`tmp_N`/`tmpN`), frame-slot pseudo-regs
// (`local_N`), `csr`/`csr_*`, and SSA-split names (`<arch>_<seq>` where
// the base is an ABI/FP register spelling or a `tmp` prefix). `S_`/`L_`
// prefixes are struct-tag/label namespaces — no collision. Used for
// DWARF param/local names and to reject --rename targets in that
// namespace.
bool isGeneratedSymbolName(const std::string& nm) {
    const auto& regSpellings = abiRegSpellings();
    if (regSpellings.count(nm)) return true;
    if (nm == "csr" || nm.rfind("csr_", 0) == 0 ||
        nm.rfind("tmp_", 0) == 0 ||
        nm.rfind("local_", 0) == 0 ||
        nm.rfind("dc_", 0) == 0)
        return true;
    // Emitter-synthesized globals: str_<addr> string objects, sub_<addr>
    // external prototypes. Both use lowercase hexDigits.
    for (const char* p : {"str_", "sub_"}) {
        const size_t plen = std::strlen(p);
        if (nm.rfind(p, 0) == 0 && nm.size() > plen &&
            std::all_of(nm.begin() + static_cast<long>(plen), nm.end(),
                        [](char c) {
                            return (c >= '0' && c <= '9') ||
                                   (c >= 'a' && c <= 'f');
                        }))
            return true;
    }
    const auto us = nm.rfind('_');
    if (us != std::string::npos && us + 1 < nm.size() &&
        std::all_of(nm.begin() + static_cast<long>(us) + 1, nm.end(),
                    [](char c) { return c >= '0' && c <= '9'; })) {
        const std::string base = nm.substr(0, us);
        // Covers x-register and FP-register SSA-split bases.
        if (regSpellings.count(base)) return true;
        if (base.rfind("tmp", 0) == 0) return true;
    }
    return nm.rfind("tmp", 0) == 0 && nm.size() > 3 &&
           std::all_of(nm.begin() + 3, nm.end(),
                       [](char c) { return c >= '0' && c <= '9'; });
}

// Parsed command-line options (see parseCliArgs). `jobs`/`maxDepth` are
// computed by runCliParsed; everything else comes straight from argv.
struct CliOptions {
    std::string path;
    std::string wanted;
    bool list = false;
    bool listObjects = false;
    bool listStrings = false;
    bool jsonOut = false;
    bool fidOut = false;
    std::optional<std::string> searchPattern;
    std::optional<std::string> searchSection;
    bool all = false;
    bool dumpIr = false;
    bool dumpCfg = false;
    bool dumpDisasmFlag = false;
    bool structure = true;
    bool withCallees = false;
    std::string outputPath;
    bool listCallees = false;
    bool listCallers = false;
    bool dotOut = false;
    bool pathQuery = false;
    bool transitive = false;
    bool stats = false;
    bool progress = false;
    std::string jobsArg;
    std::string depthArg;
    bool jobsSet = false;
    bool depthSet = false;
    bool funcSet = false;
    std::string pathFrom;
    std::string pathTo;
    std::string emulateWanted;
    std::vector<uint32_t> emuArgs;
    std::vector<std::pair<std::string, std::string>> renames;
    std::vector<std::pair<std::string, std::string>> typeSpecs;
    std::optional<uint32_t> rawBase;
    bool xrefsOut = false;
    std::optional<std::string> refsTarget;
    std::string savePath;
    std::string loadPath;
    bool mcpMode = false;
    unsigned jobs = 0;
    int maxDepth = -1;
};

// Everything the decompile pipeline derives once per (path, --raw, --load,
// --rename, --type) combination: the loaded ELF, function discovery, the
// --load project, applied renames (both discovered copies — see the
// renameSymbolAt + local-`discovered` patching below), heuristic names,
// --type overrides, and the lazily merged DWARF/project emission maps.
// The MCP server caches one of these across tool calls; per-call flags
// (--func/--all/dumps/--output/...) never touch it, so renames and type
// overrides always replay exactly like fresh CLI invocations.
//
// Lifetime note: `functions` holds pointers into `elf`'s symbol tables,
// `discovered`, and `fallback`, so a PipelineContext must never move once
// built — always heap-allocate (unique_ptr) and fill in place.
struct PipelineContext {
    std::optional<dc::ElfFile> elf;
    std::vector<const dc::ElfSymbol*> functions;
    std::vector<dc::ElfSymbol> discovered;  // storage for stripped binaries
    dc::ElfSymbol fallback;
    std::optional<dc::ProjectData> project;
    std::vector<std::pair<std::string, std::string>> externalRenames;
    dc::TypeOverrides typeOverrides;
    // DWARF/project emission maps, merged once on first emit-path call.
    bool metaDone = false;
    dc::StructOverrides structOverrides;
    dc::FnRegNames regNames;
    dc::FnFrameSlots frameSlots;
    dc::FnSourceLocs sourceLocs;
    dc::FnLineMarks lineMarks;

    // Lazily-built whole-program call graph for the callees/callers/path/
    // dot queries. Depends only on elf + functions, both fixed for the
    // context's lifetime; the query sites' byAddr inserts are idempotent.
    std::optional<CallGraph> callGraph;

    // Per-function build cache (the buildOne lambda in runPipeline): the
    // buildFunction -> recoverFrame pipeline output plus the per-function
    // imms and pre-fold object-access side tables, keyed by symbol identity
    // (pointers into the ELF symbol tables are stable for the context's
    // lifetime; keying by value would wrongly share IR between same-address
    // aliases whose names/sizes differ). Program-level passes
    // (foldConstCalls, foldPow2DivRem, emission) mutate only the per-call
    // copies handed out — never the cached entry. Expr trees are
    // shared_ptr<const Expr>, so cloning a Function shares them; the mutex
    // covers only the map itself. Only populated when retainBuiltCache is
    // set (persistent MCP sessions); one-shot CLI contexts skip it so --all
    // does not hold a second copy of every function's IR.
    bool retainBuiltCache = false;
    std::unordered_map<const dc::ElfSymbol*, BuiltFunction> builtCache;
    std::mutex builtCacheMu;
};

static bool parseCliArgs(int argc, char** argv, CliOptions& opt,
                           int& exitCode) {
    std::string path;
    std::string wanted;
    bool list = false;
    bool listObjects = false;
    bool listStrings = false;
    std::optional<std::string> searchPattern;
    std::optional<std::string> searchSection;
    bool jsonOut = false;
    bool fidOut = false;
    bool all = false;
    bool dumpIr = false;
    bool dumpCfg = false;
    bool structure = true;
    bool withCallees = false;
    std::string outputPath;
    bool listCallees = false;
    bool listCallers = false;
    bool dotOut = false;
    bool pathQuery = false;
    bool transitive = false;
    bool stats = false;
    bool progress = false;
    std::string jobsArg;
    std::string depthArg;
    bool jobsSet = false, depthSet = false, funcSet = false;
    std::string pathFrom;
    std::string pathTo;
    std::string emulateWanted;
    std::vector<uint32_t> emuArgs;
    bool collectEmuArgs = false;
    std::vector<std::pair<std::string, std::string>> renames;
    // --save. Externals have no address, so symbolNames cannot capture
    // them. Order is significant (chained renames).
    std::vector<std::pair<std::string, std::string>> externalRenames;
    std::vector<std::pair<std::string, std::string>> typeSpecs;
    std::optional<uint32_t> rawBase;
    bool xrefsOut = false;
    std::optional<std::string> refsTarget;
    std::string savePath;
    std::string loadPath;
    bool mcpMode = false;

    bool dumpDisasmFlag = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            usage();
            exitCode = 0; return false;
        } else if (arg == "--list") {
            list = true;
        } else if (arg == "--list-objects") {
            listObjects = true;
        } else if (arg == "--list-strings") {
            listStrings = true;
        } else if (arg == "--search") {
            if (i + 1 >= argc) {
                std::cerr << "error: --search requires a pattern\n";
                exitCode = 2; return false;
            }
            searchPattern = argv[++i];
            if (searchPattern->empty()) {
                std::cerr << "error: --search pattern must not be empty\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--search=", 0) == 0) {
            searchPattern = arg.substr(9);
            if (searchPattern->empty()) {
                std::cerr << "error: --search pattern must not be empty\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--search-in") {
            if (i + 1 >= argc) {
                std::cerr << "error: --search-in requires a section name\n";
                exitCode = 2; return false;
            }
            searchSection = argv[++i];
        } else if (arg.rfind("--search-in=", 0) == 0) {
            searchSection = arg.substr(12);
        } else if (arg == "--json") {
            jsonOut = true;
        } else if (arg == "--fid") {
            fidOut = true;
        } else if (arg == "--raw") {
            if (i + 1 >= argc) {
                std::cerr << "error: --raw requires a base address\n";
                exitCode = 2; return false;
            }
            uint32_t base = 0;
            if (!parseAddress(argv[++i], base)) {
                std::cerr << "error: --raw requires a numeric base address\n";
                exitCode = 2; return false;
            }
            rawBase = base;
        } else if (arg.rfind("--raw=", 0) == 0) {
            uint32_t base = 0;
            if (!parseAddress(arg.substr(6), base)) {
                std::cerr << "error: --raw requires a numeric base address\n";
                exitCode = 2; return false;
            }
            rawBase = base;
        } else if (arg == "--xrefs") {
            xrefsOut = true;
        } else if (arg == "--refs") {
            if (i + 1 >= argc) {
                std::cerr << "error: --refs requires a target (name or address)\n";
                exitCode = 2; return false;
            }
            refsTarget = argv[++i];
        } else if (arg.rfind("--refs=", 0) == 0) {
            refsTarget = arg.substr(7);
        } else if (arg == "--all") {
            all = true;
        } else if (arg == "--dump-ir") {
            dumpIr = true;
        } else if (arg == "--dump-disasm") {
            dumpDisasmFlag = true;
        } else if (arg == "--dump-cfg") {
            dumpCfg = true;
        } else if (arg == "--no-structure") {
            structure = false;
        } else if (arg == "--with-callees") {
            withCallees = true;
        } else if (arg == "--stats") {
            stats = true;
        } else if (arg == "--progress") {
            progress = true;
        } else if (arg == "--jobs") {
            if (i + 1 >= argc) {
                std::cerr << "error: --jobs requires an argument\n";
                exitCode = 2; return false;
            }
            jobsArg = argv[++i];
            jobsSet = true;
        } else if (arg.rfind("--jobs=", 0) == 0) {
            jobsArg = arg.substr(7);
            jobsSet = true;
            if (jobsArg.empty()) {
                std::cerr << "error: --jobs requires a worker count\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--depth") {
            if (i + 1 >= argc) {
                std::cerr << "error: --depth requires an argument\n";
                exitCode = 2; return false;
            }
            depthArg = argv[++i];
            depthSet = true;
        } else if (arg.rfind("--depth=", 0) == 0) {
            depthArg = arg.substr(8);
            depthSet = true;
            if (depthArg.empty()) {
                std::cerr << "error: --depth requires a depth limit\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--list-callees") {
            listCallees = true;
        } else if (arg == "--list-callers") {
            listCallers = true;
        } else if (arg == "--dot") {
            dotOut = true;
        } else if (arg == "--path") {
            if (i + 2 >= argc) {
                std::cerr << "error: --path requires FROM and TO arguments\n";
                exitCode = 2; return false;
            }
            pathFrom = argv[++i];
            pathTo = argv[++i];
            pathQuery = true;
        } else if (arg == "--emulate") {
            if (i + 1 >= argc) {
                std::cerr << "error: --emulate requires a function argument\n";
                exitCode = 2; return false;
            }
            emulateWanted = argv[++i];
            collectEmuArgs = true;
        } else if (arg.rfind("--emulate=", 0) == 0) {
            emulateWanted = arg.substr(10);
            if (emulateWanted.empty()) {
                std::cerr << "error: --emulate requires a function argument\n";
                exitCode = 2; return false;
            }
            collectEmuArgs = true;
        } else if (arg == "--transitive") {
            transitive = true;
        } else if (arg == "--rename") {
            if (i + 1 >= argc) {
                std::cerr << "error: --rename requires OLD=NEW\n";
                exitCode = 2; return false;
            }
            const std::string spec = argv[++i];
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --rename requires OLD=NEW\n";
                exitCode = 2; return false;
            }
            renames.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg.rfind("--rename=", 0) == 0) {
            const std::string spec = arg.substr(9);
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --rename requires OLD=NEW\n";
                exitCode = 2; return false;
            }
            renames.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg == "--type") {
            if (i + 1 >= argc) {
                std::cerr << "error: --type requires FUNC=SIG\n";
                exitCode = 2; return false;
            }
            const std::string spec = argv[++i];
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --type requires FUNC=SIG\n";
                exitCode = 2; return false;
            }
            typeSpecs.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg.rfind("--type=", 0) == 0) {
            const std::string spec = arg.substr(7);
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --type requires FUNC=SIG\n";
                exitCode = 2; return false;
            }
            typeSpecs.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg == "--save") {
            if (i + 1 >= argc) {
                std::cerr << "error: --save requires a file path\n";
                exitCode = 2; return false;
            }
            savePath = argv[++i];
            if (savePath.empty()) {
                std::cerr << "error: --save requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--save=", 0) == 0) {
            savePath = arg.substr(7);
            if (savePath.empty()) {
                std::cerr << "error: --save requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--load") {
            if (i + 1 >= argc) {
                std::cerr << "error: --load requires a file path\n";
                exitCode = 2; return false;
            }
            loadPath = argv[++i];
            if (loadPath.empty()) {
                std::cerr << "error: --load requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--load=", 0) == 0) {
            loadPath = arg.substr(7);
            if (loadPath.empty()) {
                std::cerr << "error: --load requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--mcp") {
            mcpMode = true;
        } else if (arg == "--output") {
            if (i + 1 >= argc) {
                std::cerr << "error: --output requires an argument\n";
                exitCode = 2; return false;
            }
            outputPath = argv[++i];
            if (outputPath.empty()) {
                std::cerr << "error: --output requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--output=", 0) == 0) {
            outputPath = arg.substr(9);
            if (outputPath.empty()) {
                std::cerr << "error: --output requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--func") {
            if (i + 1 >= argc) {
                std::cerr << "error: --func requires an argument\n";
                exitCode = 2; return false;
            }
            wanted = argv[++i];
            funcSet = true;
        } else if (arg.rfind("--func=", 0) == 0) {
            wanted = arg.substr(7);
            funcSet = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "error: unknown option '" << arg << "'\n";
            exitCode = 2; return false;
        } else if (collectEmuArgs) {
            uint32_t value = 0;
            if (emuArgs.size() < 8 && parseAddress(arg, value)) {
                emuArgs.push_back(value);
            } else if (path.empty() && !parseAddress(arg, value)) {
                // Non-numeric token (or 8 args already collected): the
                // input path, not another argument.
                path = arg;
                collectEmuArgs = false;
            } else if (emuArgs.size() >= 8 && parseAddress(arg, value)) {
                std::cerr << "error: --emulate accepts at most 8 arguments\n";
                exitCode = 2; return false;
            } else {
                std::cerr << "error: more than one input file\n";
                exitCode = 2; return false;
            }
        } else if (path.empty()) {
            path = arg;
        } else {
            std::cerr << "error: more than one input file\n";
            exitCode = 2; return false;
        }
    }
    opt.path = path;
    opt.wanted = wanted;
    opt.list = list;
    opt.listObjects = listObjects;
    opt.listStrings = listStrings;
    opt.jsonOut = jsonOut;
    opt.fidOut = fidOut;
    opt.searchPattern = searchPattern;
    opt.searchSection = searchSection;
    opt.all = all;
    opt.dumpIr = dumpIr;
    opt.dumpCfg = dumpCfg;
    opt.dumpDisasmFlag = dumpDisasmFlag;
    opt.structure = structure;
    opt.withCallees = withCallees;
    opt.outputPath = outputPath;
    opt.listCallees = listCallees;
    opt.listCallers = listCallers;
    opt.dotOut = dotOut;
    opt.pathQuery = pathQuery;
    opt.transitive = transitive;
    opt.stats = stats;
    opt.progress = progress;
    opt.jobsArg = jobsArg;
    opt.depthArg = depthArg;
    opt.jobsSet = jobsSet;
    opt.depthSet = depthSet;
    opt.funcSet = funcSet;
    opt.pathFrom = pathFrom;
    opt.pathTo = pathTo;
    opt.emulateWanted = emulateWanted;
    opt.emuArgs = emuArgs;
    opt.renames = renames;
    opt.typeSpecs = typeSpecs;
    opt.rawBase = rawBase;
    opt.xrefsOut = xrefsOut;
    opt.refsTarget = refsTarget;
    opt.savePath = savePath;
    opt.loadPath = loadPath;
    opt.mcpMode = mcpMode;
    return true;
}

static int buildContext(const CliOptions& opt, PipelineContext& ctx) {
    std::string error;
    // Persistent context members (see PipelineContext). `functions`
    // pointers reference elf/discovered/fallback - never reseat them.
    auto& elf = ctx.elf;
    auto& functions = ctx.functions;
    auto& discovered = ctx.discovered;
    auto& fallback = ctx.fallback;
    auto& project = ctx.project;
    auto& externalRenames = ctx.externalRenames;
    auto& typeOverrides = ctx.typeOverrides;
    // Context-affecting options.
    const std::string& path = opt.path;
    const std::optional<uint32_t>& rawBase = opt.rawBase;
    const std::string& loadPath = opt.loadPath;
    const auto& renames = opt.renames;
    const auto& typeSpecs = opt.typeSpecs;
    // elf: ctx member (aliased above)
    if (rawBase) {
        elf = dc::ElfFile::loadRaw(path, *rawBase, error);
    } else {
        elf = dc::ElfFile::load(path, error);
    }
    if (!elf) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }

    ctx.functions = elf->functions();
    // discovered: ctx member (aliased above)
    // fallback: ctx member (aliased above)
    if (functions.empty()) {
        // No function symbols (e.g. strip --strip-all): discover functions
        // by traversal from the entry point plus a linear sweep of the
        // unclaimed executable bytes. Fall back to the bare entry point only
        // when discovery finds nothing at all.
        std::string discoverError;
        discovered = dc::discoverFunctions(*elf, discoverError);
        if (!discovered.empty()) {
            for (const auto& sym : discovered) {
                functions.push_back(&sym);
                // Let functionAt resolve discovered callees too, so call
                // arity and interprocedural types work on stripped binaries.
                elf->addDiscoveredSymbol(sym);
            }
        } else {
            fallback.name = "entry";
            fallback.value = elf->entry();
            fallback.size = 0;
            functions.push_back(&fallback);
        }
    }

    // --load FILE: read the saved project up front so its symbol names are
    // the baseline --rename then overrides. The DWARF-derived maps are
    // applied at emission time below (skipping parseDwarf entirely).
    // project: ctx member (aliased above)
    if (!loadPath.empty()) {
        std::string projectError;
        auto loaded = dc::loadProject(loadPath, projectError);
        if (!loaded) {
            std::cerr << "error: " << projectError << "\n";
            return 1;
        }
        project = std::move(*loaded);
        // Sanity check: the project records the fingerprint of the ELF it
        // was saved from. A mismatch means a different (e.g. renamed or
        // rebuilt) binary is loaded — warn but still apply, since the
        // user may be doing that intentionally. Older project files carry
        // no fingerprint and skip the check.
        if (project->elfFingerprint &&
            *project->elfFingerprint != elf->fingerprint()) {
            std::cerr << "warning: --load: project file was saved from a "
                         "different ELF (fingerprint mismatch); applying "
                         "saved names/metadata anyway\n";
        }
        // External renames apply before function/object symbol names so a
        // saved rename chain replays in the same order it was created.
        for (const auto& [oldName, newName] : project->externalRenames) {
            elf->renameExternal(oldName, newName);
        }
        externalRenames = project->externalRenames;
        for (const auto& [addr, name] : project->symbolNames) {
            elf->renameSymbolAt(addr, name);
        }
        // renameSymbolAt covers elf->discovered_; the local `discovered`
        // vector backs the `functions` pointers for stripped binaries.
        for (auto& sym : discovered) {
            for (const auto& [addr, name] : project->symbolNames) {
                if (sym.value == addr) {
                    sym.name = name;
                    break;
                }
            }
        }
    }

    // --rename OLD=NEW: OLD is a symbol name or numeric address. The ELF
    // tables cover symbolized functions/objects and the discovered_ copies
    // used by functionAt; the local `discovered` vector backs the `functions`
    // pointers for stripped binaries, so it is patched directly too.
    //
    // Every rename is validated before it is applied: the target name must
    // not already belong to a *different* symbol (raw or sanitized — the
    // emitter prints sanitized names), must not be a generated
    // tmp_/local_/register-style name, and must not fan out to multiple
    // distinct symbols (e.g. a function and an external sharing OLD).
    struct RenameHit {
        bool external = false;  // externals have no address; identity is name
        uint32_t value = 0;     // symbol-table identity (shared copies dedup)
        std::string name;
    };
    const auto collectRenameHits = [&](const std::string& oldName,
                                       bool byAddr, uint32_t addr) {
        std::vector<RenameHit> hits;
        const auto scan = [&](const std::vector<dc::ElfSymbol>& syms) {
            for (const auto& s : syms) {
                const bool match = byAddr ? s.value == addr : s.name == oldName;
                if (match) hits.push_back({false, s.value, s.name});
            }
        };
        scan(elf->symbols());
        scan(elf->objects());
        scan(elf->discoveredSymbols());
        scan(discovered);
        if (!byAddr) {
            for (const auto& e : elf->externals()) {
                if (e.name == oldName) hits.push_back({true, 0, e.name});
            }
        }
        // The same function can appear in symbols_ and discovered_ (and
        // the local `discovered` copy for stripped binaries); dedup by
        // (address, name) so one symbol counts once while distinct
        // same-address aliases still count as multiple targets.
        std::unordered_set<std::string> seen;
        hits.erase(std::remove_if(hits.begin(), hits.end(),
                                  [&](const RenameHit& h) {
                                      const std::string key =
                                          h.external
                                              ? "x:" + h.name
                                              : "s:" + std::to_string(h.value) +
                                                    ":" + h.name;
                                      return !seen.insert(key).second;
                                  }),
                   hits.end());
        return hits;
    };
    for (const auto& [oldName, newName] : renames) {
        uint32_t renameAddr = 0;
        const bool oldIsAddr = parseAddress(oldName, renameAddr);
        // Name matches take precedence over address matches, mirroring
        // the renameSymbol-then-renameSymbolAt order below.
        auto hits = collectRenameHits(oldName, false, 0);
        const bool byAddr = hits.empty() && oldIsAddr;
        if (byAddr) hits = collectRenameHits(oldName, true, renameAddr);
        if (hits.empty()) {
            std::cerr << "error: --rename: no symbol matches '" << oldName << "'\n";
            return 2;
        }
        if (hits.size() > 1) {
            std::cerr << "error: --rename: '" << oldName << "' matches multiple "
                         "symbols; rename them by address instead\n";
            return 2;
        }
        const RenameHit& hit = hits.front();
        const std::string sanitized = dc::sanitizeName(newName);
        if (isGeneratedSymbolName(newName) ||
            isGeneratedSymbolName(sanitized)) {
            std::cerr << "error: --rename: target name '" << newName
                      << "' collides with generated names\n";
            return 2;
        }
        // Names that survive this rename: everything the rename will not
        // touch. Name-path renames hit every entry named OLD; address-path
        // renames hit every entry at the address (renameSymbolAt semantics).
        std::unordered_set<std::string> taken;
        const auto addSyms = [&](const std::vector<dc::ElfSymbol>& syms) {
            for (const auto& s : syms) {
                const bool renamedAway =
                    hit.external ? false
                                 : byAddr ? s.value == hit.value
                                          : s.name == oldName;
                if (renamedAway) continue;
                taken.insert(s.name);
                taken.insert(dc::sanitizeName(s.name));
            }
        };
        addSyms(elf->symbols());
        addSyms(elf->objects());
        addSyms(elf->discoveredSymbols());
        addSyms(discovered);
        for (const auto& e : elf->externals()) {
            if (hit.external && e.name == hit.name) continue;
            taken.insert(e.name);
            taken.insert(dc::sanitizeName(e.name));
        }
        if (taken.count(newName) || taken.count(sanitized)) {
            std::cerr << "error: --rename: target name '" << newName
                      << "' is already used by another symbol\n";
            return 2;
        }
        bool renamed = elf->renameSymbol(oldName, newName);
        if (!renamed && oldIsAddr) {
            renamed = elf->renameSymbolAt(renameAddr, newName);
        }
        for (auto& sym : discovered) {
            if (sym.name == oldName || (oldIsAddr && sym.value == renameAddr)) {
                sym.name = newName;
                renamed = true;
            }
        }
        if (!renamed) {
            std::cerr << "error: --rename: no symbol matches '" << oldName << "'\n";
            return 2;
        }
        // Externals persist via ProjectData::externalRenames (they have no
        // address for symbolNames). Record the pre-rename name so chained
        // renames replay correctly on --load.
        if (hit.external) externalRenames.emplace_back(oldName, newName);
    }

    // Heuristic `main` naming for stripped _start images: detects the single
    // function whose address _start materializes into a0 before calling
    // __libc_start_main. Runs before the sys_* pass so this more specific
    // naming wins; both run last so symbols, --load project names, and
    // --rename always take precedence.
    applyMainDetection(functions, discovered, *elf);

    // Heuristic naming: upgrade synthesized sub_<hex>/sub_<dec> fallbacks
    // that are exact Linux syscall wrappers to sys_<name>. Runs last so
    // symbols, --load project names, and --rename always take precedence.
    applyHeuristicNames(functions, discovered, *elf);

    // --type FUNC=SIG: FUNC resolves like --func (name or address); the
    // override is keyed by function address so it also reaches callees the
    // emitter analyzes through CalleeTypes.
    // typeOverrides: ctx member (aliased above)
    for (const auto& [funcName, sigSpec] : typeSpecs) {
        uint32_t addr = 0;
        if (!parseAddress(funcName, addr)) {
            int code = 0;
            const dc::ElfSymbol* sym =
                resolveFunction(functions, *elf, funcName, code);
            if (!sym) return code;
            addr = sym->value;
        } else if (const dc::ElfSymbol* containing = elf->functionAt(addr)) {
            // Numeric specs may name an interior address; key the override
            // by the containing function's start like name resolution does.
            addr = containing->value;
        }
        dc::SigOverride override;
        std::string sigError;
        if (!parseSigOverride(sigSpec, override, sigError)) {
            std::cerr << "error: --type " << funcName << ": " << sigError << "\n";
            return 2;
        }
        typeOverrides[addr] = override;
    }
    return 0;
}

static int runPipeline(const CliOptions& opt, PipelineContext& ctx,
                       const std::chrono::steady_clock::time_point started) {
    // Cached context (built once per context key by buildContext).
    auto& elf = ctx.elf;
    auto& functions = ctx.functions;
    auto& fallback = ctx.fallback;
    auto& project = ctx.project;
    auto& externalRenames = ctx.externalRenames;
    auto& typeOverrides = ctx.typeOverrides;
    auto& structOverrides = ctx.structOverrides;
    auto& regNames = ctx.regNames;
    auto& frameSlots = ctx.frameSlots;
    auto& sourceLocs = ctx.sourceLocs;
    auto& lineMarks = ctx.lineMarks;
    // Per-call options.
    const bool list = opt.list;
    const bool listObjects = opt.listObjects;
    const bool listStrings = opt.listStrings;
    const bool jsonOut = opt.jsonOut;
    const bool fidOut = opt.fidOut;
    const std::optional<std::string>& searchPattern = opt.searchPattern;
    const std::optional<std::string>& searchSection = opt.searchSection;
    const std::string& emulateWanted = opt.emulateWanted;
    const std::vector<uint32_t>& emuArgs = opt.emuArgs;
    const bool listCallees = opt.listCallees;
    const bool listCallers = opt.listCallers;
    const bool dotOut = opt.dotOut;
    const bool pathQuery = opt.pathQuery;
    const bool transitive = opt.transitive;
    const std::string& pathFrom = opt.pathFrom;
    const std::string& pathTo = opt.pathTo;
    const bool all = opt.all;
    const std::string& wanted = opt.wanted;
    const bool xrefsOut = opt.xrefsOut;
    const std::optional<std::string>& refsTarget = opt.refsTarget;
    const bool withCallees = opt.withCallees;
    const bool dumpIr = opt.dumpIr;
    const bool dumpCfg = opt.dumpCfg;
    const bool dumpDisasmFlag = opt.dumpDisasmFlag;
    const bool structure = opt.structure;
    const bool stats = opt.stats;
    const bool progress = opt.progress;
    const std::string& outputPath = opt.outputPath;
    const std::string& savePath = opt.savePath;
    const unsigned jobs = opt.jobs;
    const int maxDepth = opt.maxDepth;
    if (list) {
        printList(functions);
        return 0;
    }

    if (jsonOut) {
        std::cout << "{\n  \"entry\": \"0x" << std::hex << std::setw(8)
                  << std::setfill('0') << elf->entry() << std::dec
                  << std::setfill(' ') << "\",\n  \"functions\": [\n";
        for (size_t i = 0; i < functions.size(); ++i) {
            const dc::ElfSymbol* sym = functions[i];
            std::cout << "    {\"name\": \"" << jsonEscape(sym->name)
                      << "\", \"addr\": \"0x" << std::hex << std::setw(8)
                      << std::setfill('0') << sym->value << std::dec
                      << std::setfill(' ') << "\", \"size\": " << sym->size
                      << "}" << (i + 1 < functions.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }

    if (fidOut) {
        // FNV-1a over the function's raw bytes — a coarse identifier for
        // spotting known library code across builds (Ghidra FID analog).
        for (const dc::ElfSymbol* sym : functions) {
            uint64_t h = 14695981039346656037ull;
            if (auto bytes = elf->view(sym->value, sym->size); bytes) {
                for (const uint8_t b : *bytes) {
                    h ^= b;
                    h *= 1099511628211ull;
                }
            }
            std::cout << sym->name << " @ 0x" << std::hex << sym->value
                      << std::dec << " (" << sym->size << " bytes) fid=0x"
                      << std::hex << std::setw(16) << std::setfill('0') << h
                      << std::dec << std::setfill(' ') << "\n";
        }
        return 0;
    }

    if (listObjects) {
        std::vector<const dc::ElfSymbol*> objects;
        for (const auto& sym : elf->objects()) objects.push_back(&sym);
        printList(objects);
        return 0;
    }

    if (listStrings) {
        for (const auto& str : elf->strings()) {
            std::cout << "0x" << std::hex << str.addr << std::dec << "  \"";
            for (const char ch : str.text) {
                switch (ch) {
                    case '\n': std::cout << "\\n"; break;
                    case '\t': std::cout << "\\t"; break;
                    case '\r': std::cout << "\\r"; break;
                    case '"': std::cout << "\\\""; break;
                    case '\\': std::cout << "\\\\"; break;
                    default: std::cout << ch; break;
                }
            }
            std::cout << "\"\n";
        }
        return 0;
    }

    if (searchPattern) {
        SearchPattern pat;
        std::string patError;
        if (!parseSearchPattern(*searchPattern, pat, patError)) {
            std::cerr << "error: --search: " << patError << "\n";
            return 2;
        }
        if (searchSection) {
            bool found = false;
            for (const auto& sec : elf->sections()) {
                if (sec.name == *searchSection) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                std::cerr << "error: --search-in: no such section '"
                          << *searchSection << "'\n";
                return 2;
            }
        }
        runByteSearch(*elf, pat, searchSection);
        return 0;
    }

    if (!emulateWanted.empty()) {
        uint32_t entry = 0;
        if (uint32_t numeric = 0; parseAddress(emulateWanted, numeric)) {
            // Numeric target: any address is runnable, symbol or not.
            entry = numeric;
        } else {
            int code = 0;
            const dc::ElfSymbol* sym =
                resolveFunction(functions, *elf, emulateWanted, code);
            if (!sym) return code;
            entry = sym->value;
        }
        auto emu = dc::Emulator::create(*elf);
        if (!emu) {
            std::cerr << "error: ELF has no allocatable memory regions\n";
            return 1;
        }
        const auto res = emu->run(entry, emuArgs);
        if (res.ok) {
            std::cout << "a0 = 0x" << std::hex << std::setw(8) << std::setfill('0')
                      << res.a0 << std::dec << "\n";
            return 0;
        }
        if (res.syscall) {
            std::cerr << "error: emulation stopped at ecall/ebreak "
                      << "at pc=0x" << std::hex << res.pc << std::dec
                      << " after " << res.steps << " steps\n";
            return 1;
        }
        std::cerr << "error: emulation "
                  << (res.faulted ? "faulted" : "exceeded step budget")
                  << " at pc=0x" << std::hex << res.pc << std::dec
                  << " after " << res.steps << " steps\n";
        return 1;
    }

    // Call-graph queries build the edge set once over every discovered
    // function, then answer caller/callee/path/dot questions without
    // emitting C.
    if (listCallees || listCallers || pathQuery || dotOut) {
        // The graph is a pure function of elf + functions (both fixed per
        // context), so build it once per session instead of per query —
        // each build lifts every function.
        if (!ctx.callGraph) ctx.callGraph = buildCallGraph(*elf, functions);
        CallGraph& graph = *ctx.callGraph;
        if (dotOut) {
            std::cout << "digraph calls {\n  rankdir=LR;\n";
            for (const auto& [addr, edges] : graph.callees) {
                const std::string from = "n" + hexPlain(addr);
                std::cout << "  \"" << from << "\" [label=\""
                          << dotEscape(nodeName(graph, addr)) << "\\n0x" << hexPlain(addr)
                          << "\"];\n";
                for (uint32_t callee : edges) {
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
        if (listCallees) {
            std::vector<const dc::ElfSymbol*> query;
            if (all) {
                query = functions;
            } else if (!wanted.empty()) {
                int code = 0;
                if (const dc::ElfSymbol* sym = resolveFunction(functions, *elf, wanted, code)) {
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
            if (transitive && !all) {
                std::unordered_set<uint32_t> seen;
                std::vector<std::pair<uint32_t, int>> queue;
                for (const dc::ElfSymbol* sym : query) {
                    seen.insert(sym->value);
                    queue.push_back({sym->value, 0});
                }
                for (size_t qi = 0; qi < queue.size(); ++qi) {
                    const uint32_t cur = queue[qi].first;
                    const int depth = queue[qi].second;
                    if (maxDepth >= 0 && depth >= maxDepth) continue;
                    const auto it = graph.callees.find(cur);
                    if (it == graph.callees.end()) continue;
                    for (uint32_t next : it->second) {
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
                for (uint32_t callee : it->second) printEdge(graph, sym->value, callee);
            }
            return 0;
        }
        if (listCallers) {
            if (wanted.empty()) {
                std::cerr << "error: --list-callers requires --func NAME|ADDR\n";
                return 2;
            }
            int code = 0;
            const dc::ElfSymbol* target = resolveFunction(functions, *elf, wanted, code);
            if (!target) return code;
            graph.byAddr[target->value] = target;
            if (transitive) {
                std::unordered_set<uint32_t> seen{target->value};
                std::vector<std::pair<uint32_t, int>> queue{{target->value, 0}};
                for (size_t qi = 0; qi < queue.size(); ++qi) {
                    const uint32_t cur = queue[qi].first;
                    const int depth = queue[qi].second;
                    if (maxDepth >= 0 && depth >= maxDepth) continue;
                    const auto it = graph.callers.find(cur);
                    if (it == graph.callers.end()) continue;
                    for (uint32_t next : it->second) {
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
                for (uint32_t caller : it->second) printEdge(graph, caller, target->value);
            }
            return 0;
        }

        int code = 0;
        const dc::ElfSymbol* from = resolveFunction(functions, *elf, pathFrom, code);
        if (!from) return code;
        graph.byAddr[from->value] = from;
        const dc::ElfSymbol* to = resolveFunction(functions, *elf, pathTo, code);
        if (!to) return code;
        graph.byAddr[to->value] = to;

        std::unordered_map<uint32_t, uint32_t> parent;
        std::unordered_set<uint32_t> seen;
        std::vector<uint32_t> queue{from->value};
        seen.insert(from->value);
        parent[from->value] = from->value;
        bool found = false;
        for (size_t qi = 0; qi < queue.size() && !found; ++qi) {
            const uint32_t cur = queue[qi];
            if (cur == to->value) {
                found = true;
                break;
            }
            const auto it = graph.callees.find(cur);
            if (it == graph.callees.end()) continue;
            for (uint32_t next : it->second) {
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
        std::vector<uint32_t> path;
        for (uint32_t cur = to->value;; cur = parent[cur]) {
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

    std::vector<const dc::ElfSymbol*> selected;
    // --xrefs/--refs are whole-program queries: without an explicit --func
    // they scan every function rather than listing and exiting.
    if (all || ((xrefsOut || refsTarget) && wanted.empty())) {
        selected = functions;
    } else if (!wanted.empty()) {
        uint32_t address = 0;
        const bool numeric = parseAddress(wanted, address);
        for (const auto* sym : functions) {
            if (sym->name == wanted) {
                selected = {sym};
                break;
            }
        }
        if (selected.empty() && numeric) {
            for (const auto* sym : functions) {
                if (sym->value == address) {
                    selected = {sym};
                    break;
                }
            }
            if (selected.empty()) {
                if (const dc::ElfSymbol* sym = elf->functionAt(address)) selected = {sym};
            }
        }
        if (selected.empty()) {
            std::vector<const dc::ElfSymbol*> matches;
            for (const auto* sym : functions) {
                if (sym->name.find(wanted) != std::string::npos) matches.push_back(sym);
            }
            if (matches.size() == 1) selected = matches;
            if (matches.size() > 1) {
                std::cerr << "error: ambiguous function name '" << wanted << "':\n";
                printList(matches);
                return 2;
            }
        }
        if (selected.empty()) {
            std::cerr << "error: no function matches '" << wanted << "'\n";
            return 1;
        }
    } else if (functions.size() == 1) {
        selected = functions;
    } else {
        printList(functions);
        std::cerr << "\n" << functions.size()
                  << " functions found; use --func NAME or --all to decompile.\n";
        return 0;
    }

    // Recursive export expands the initial selection as callees are lifted:
    // build each function once, harvest its direct call targets, and queue any
    // newly discovered callees. Indirect calls cannot be resolved and stay
    // external in the emitted program.
    std::vector<QueueEntry> queue;
    queue.reserve(selected.size());
    for (const dc::ElfSymbol* sym : selected) queue.push_back({sym, 0});
    std::unordered_set<uint32_t> enqueued;
    for (const QueueEntry& entry : queue) enqueued.insert(entry.sym->value);

    std::vector<dc::Function> built;
    int failures = 0;
    // --xrefs collects data-address immediates at build time: later folds
    // (foldConstDataLoads etc.) erase the address constants they consume.
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> dataRefs;
    // Access widths folded loads had before they became constants; merged
    // into emitProgram's object typing.
    dc::ObjectAccessWidths preFoldAccesses;
    // Per-function build pipeline, served from ctx.builtCache on repeats.
    // The cache stores the post-recoverFrame IR plus the per-function imms
    // and pre-fold object-access side tables; every call gets its own copy
    // because foldConstCalls/emission mutate the Function afterwards. The
    // sequence depends only on elf + the symbol (both fixed per context),
    // so it is identical to what a fresh CLI invocation computes. Safe
    // under the parallel worker pool: the mutex covers only the map.
    const auto buildOne = [&](const dc::ElfSymbol* sym) -> BuiltFunction {
        BuiltFunction out;
        {
            std::lock_guard<std::mutex> lock(ctx.builtCacheMu);
            const auto it = ctx.builtCache.find(sym);
            if (it != ctx.builtCache.end()) {
                out.fn = it->second.fn;
                out.imms = it->second.imms;
                out.objAccesses = it->second.objAccesses;
                return out;
            }
        }
        std::string buildError;
        auto fn = dc::buildFunction(*elf, *sym, buildError);
        if (!fn) {
            out.error = buildError;
            return out;
        }
        dc::resolveIndirectCallTargets(*fn, *elf);
        dc::prepareCalls(*fn, *elf);
        dc::simplifyFunction(*fn);
        // After simplify (lui+addi pairs are folded to absolute
        // addresses) but before foldConstDataLoads erases the load
        // address immediates it consumes.
        dc::collectFunctionImms(*fn, out.imms);
        dc::ObjectAccessWidths ownAccesses;
        dc::foldConstDataLoads(*fn, *elf, &ownAccesses);
        dc::recoverFrame(*fn);
        if (ctx.retainBuiltCache) {
            std::lock_guard<std::mutex> lock(ctx.builtCacheMu);
            BuiltFunction& slot = ctx.builtCache[sym];
            slot.fn = *fn;
            slot.imms = out.imms;
            slot.objAccesses = ownAccesses;
        }
        out.objAccesses = std::move(ownAccesses);
        out.fn = std::move(*fn);
        return out;
    };
    // Recursive export keeps queue growth sequential; non-recursive selections
    // have a fixed queue and can build functions on a small worker pool. All
    // passes run on per-function IR only, and ElfFile accessors are const.
    const bool parallelBuild = jobs > 1 && !withCallees && queue.size() > 1;
    if (parallelBuild) {
        std::vector<BuiltFunction> results(queue.size());
        std::atomic<size_t> next{0};
        std::mutex progressMutex;
        const unsigned workers = std::min<unsigned>(jobs, queue.size());
        auto worker = [&]() {
            for (;;) {
                const size_t qi = next.fetch_add(1);
                if (qi >= queue.size()) break;
                const dc::ElfSymbol* sym = queue[qi].sym;
                if (progress) {
                    std::lock_guard<std::mutex> lock(progressMutex);
                    std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                              << " @ " << hexAddr(sym->value) << "\n";
                }
                BuiltFunction out = buildOne(sym);
                out.index = qi;
                results[qi] = std::move(out);
            }
        };
        std::vector<std::thread> threads;
        threads.reserve(workers);
        for (unsigned i = 0; i < workers; ++i) threads.emplace_back(worker);
        for (auto& thread : threads) thread.join();
        for (auto& result : results) {
            for (const auto& [addr, ai] : result.objAccesses) {
                auto& dst = preFoldAccesses[addr];
                dst.widths.insert(ai.widths.begin(), ai.widths.end());
                dst.loadSignExt.insert(ai.loadSignExt.begin(),
                                       ai.loadSignExt.end());
            }
            if (!result.fn) {
                std::cerr << "error: " << result.error << "\n";
                ++failures;
                continue;
            }
            dc::Function fn = std::move(*result.fn);
            auto& refImms = dataRefs[fn.address];
            refImms.insert(result.imms.begin(), result.imms.end());
            if (dumpIr) dumpIR(fn);
            if (dumpDisasmFlag) dumpDisasm(fn);
            if (dumpCfg) dumpCFG(fn);
            built.push_back(std::move(fn));
        }
    } else {
        for (size_t qi = 0; qi < queue.size(); ++qi) {
            const dc::ElfSymbol* sym = queue[qi].sym;
            const int depth = queue[qi].depth;
            if (progress) {
                std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                          << " @ " << hexAddr(sym->value) << "\n";
            }
            BuiltFunction bf = buildOne(sym);
            if (!bf.fn) {
                std::cerr << "error: " << bf.error << "\n";
                ++failures;
                continue;
            }
            dc::Function fn = std::move(*bf.fn);
            // Same side-table merges the parallel path applies post-join.
            {
                auto& refImms = dataRefs[fn.address];
                refImms.insert(bf.imms.begin(), bf.imms.end());
                for (const auto& [addr, ai] : bf.objAccesses) {
                    auto& dst = preFoldAccesses[addr];
                    dst.widths.insert(ai.widths.begin(), ai.widths.end());
                    dst.loadSignExt.insert(ai.loadSignExt.begin(),
                                           ai.loadSignExt.end());
                }
            }
            if (withCallees) {
                const int nextDepth = depth + 1;
                const bool expand = maxDepth < 0 || nextDepth <= maxDepth;
                if (expand) {
                    std::vector<uint32_t> targets;
                    collectCallTargets(fn, targets);
                    for (uint32_t target : targets) {
                        if (enqueued.count(target)) continue;
                        const dc::ElfSymbol* callee = elf->functionAt(target);
                        if (!callee || callee->value != target) continue;
                        enqueued.insert(target);
                        queue.push_back({callee, nextDepth});
                    }
                }
            }
            if (dumpIr) dumpIR(fn);
            if (dumpDisasmFlag) dumpDisasm(fn);
            if (dumpCfg) dumpCFG(fn);
            built.push_back(std::move(fn));
        }
    }

    if (built.empty()) return 1;
    // --with-callees is an export mode: keep the recovered call graph visible
    // instead of folding calls to the included callees away. --all keeps the
    // usual whole-program folding.
    if (!withCallees || all) dc::foldConstCalls(built);
    for (auto& fn : built) {
        dc::foldPow2DivRem(fn);
        dc::foldGuardedElseReturn(fn);
    }

    if (xrefsOut) {
        const std::unordered_set<uint32_t> emptyImms;
        for (const auto& fn : built) {
            const auto it = dataRefs.find(fn.address);
            const std::unordered_set<uint32_t>& imms =
                it != dataRefs.end() ? it->second : emptyImms;
            std::vector<std::string> refs;
            for (const uint32_t addr : imms) {
                DataRef ref = describeDataRef(*elf, addr);
                if (!ref.text.empty()) refs.push_back(ref.text);
            }
            std::sort(refs.begin(), refs.end());
            refs.erase(std::unique(refs.begin(), refs.end()), refs.end());
            std::cout << fn.name << " @ " << hexAddr(fn.address) << ":";
            if (refs.empty()) {
                std::cout << " (no data refs)\n";
            } else {
                std::cout << "\n";
                for (const auto& r : refs) std::cout << "  " << r << "\n";
            }
        }
        return failures ? 1 : 0;
    }

    if (refsTarget) {
        // Resolve the target: object name, string name (str_<hex>), or an
        // address inside either.
        DataRef target;
        bool haveTarget = false;
        uint32_t parsed = 0;
        if (parseAddress(*refsTarget, parsed)) {
            target = describeDataRef(*elf, parsed);
            haveTarget = !target.text.empty();
        } else {
            for (const auto& obj : elf->objects()) {
                if (obj.name == *refsTarget) {
                    target = describeDataRef(*elf, obj.value);
                    haveTarget = true;
                    break;
                }
            }
            if (!haveTarget && refsTarget->rfind("str_", 0) == 0) {
                uint32_t saddr = 0;
                if (parseAddress("0x" + refsTarget->substr(4), saddr) &&
                    elf->stringAt(saddr)) {
                    target = describeDataRef(*elf, saddr);
                    haveTarget = true;
                }
            }
        }
        if (!haveTarget) {
            std::cerr << "error: --refs: no data object or string matches '"
                      << *refsTarget << "'\n";
            return 2;
        }
        const std::unordered_set<uint32_t> emptyImms;
        std::vector<std::string> hits;
        for (const auto& fn : built) {
            const auto it = dataRefs.find(fn.address);
            const std::unordered_set<uint32_t>& imms =
                it != dataRefs.end() ? it->second : emptyImms;
            std::vector<std::string> mine;
            for (const uint32_t addr : imms) {
                DataRef ref = describeDataRef(*elf, addr);
                const bool match =
                    (target.obj && ref.obj == target.obj) ||
                    (target.str && ref.str && ref.str->addr == target.str->addr);
                if (match) mine.push_back(ref.text);
            }
            if (!mine.empty()) {
                std::sort(mine.begin(), mine.end());
                mine.erase(std::unique(mine.begin(), mine.end()), mine.end());
                for (const auto& m : mine)
                    hits.push_back(fn.name + " @ " + hexAddr(fn.address) +
                                   " -> " + m);
            }
        }
        std::cout << "refs to " << target.text << ":";
        if (hits.empty()) {
            std::cout << " (none)\n";
        } else {
            std::cout << "\n";
            for (const auto& h : hits) std::cout << "  " << h << "\n";
        }
        return failures ? 1 : 0;
    }

    // DWARF debug info (-g binaries) supplies authoritative signatures and
    // aggregate layouts. Signatures apply field-wise only where --type did
    // not already set the same field, so explicit overrides always win.
    if (!ctx.metaDone) {
    if (project) {
        // --load: the saved maps are already post-processed (sanitized,
        // deduplicated), so they apply verbatim and parseDwarf is skipped
        // entirely — this is what makes --load work on stripped/-g-less
        // ELFs. Signature overrides merge field-wise so an explicit
        // --type on this run still wins, mirroring the DWARF merge below.
        for (const auto& [addr, ov] : project->typeOverrides) {
            dc::SigOverride& dst = typeOverrides[addr];
            if (!dst.hasRetType && dst.returnsValue) {
                if (ov.hasRetType) {
                    dst.hasRetType = true;
                    dst.retType = ov.retType;
                } else if (!ov.returnsValue) {
                    dst.returnsValue = false;
                }
            }
            if (!dst.hasParams && ov.hasParams) {
                dst.hasParams = true;
                dst.params = ov.params;
            }
            // --type cannot express variadic; only DWARF/project metadata
            // sets it, so apply unconditionally like the DWARF merge does.
            if (ov.variadic) dst.variadic = true;
        }
        structOverrides = project->structOverrides;
        regNames = project->regNames;
        frameSlots = project->frameSlots;
        sourceLocs = project->sourceLocs;
        lineMarks = project->lineMarks;
    } else {
        const dc::DwarfInfo dwarf = dc::parseDwarf(*elf);
        // Generated variable-namespace names a DWARF identifier must not
        // collide with: isGeneratedSymbolName (shared with --rename
        // target validation) covers CSE temps, frame-slot pseudo-regs,
        // csr_*, and SSA-split names; abiRegSpellings covers the ABI/FP
        // register spellings. `S_`/`L_` prefixes are struct-tag/label
        // namespaces — no collision.
        for (const auto& [addr, df] : dwarf.funcs) {
            for (size_t i = 0; i < df.params.size() && i < 8; ++i) {
                const dc::DwarfParam& p = df.params[i];
                if (p.structName.empty()) continue;
                dc::StructOverride& so =
                    structOverrides[addr][dc::rv::A0 + static_cast<uint32_t>(i)];
                so.name = p.structName;
                // Dedup member names: `p.x` resolves to the first `x` in the
                // emitted struct, so repeats at other offsets would misname.
                std::unordered_set<std::string> memberNames;
                for (const auto& m : p.structMembers) {
                    dc::StructMemberOverride mo;
                    std::string mn = dc::sanitizeName(m.name);
                    const std::string base = mn;
                    for (int n = 2; !memberNames.insert(mn).second; ++n)
                        mn = base + "_" + std::to_string(n);
                    mo.name = mn;
                    mo.offset = m.offset;
                    mo.width = m.width;
                    mo.type = m.type;
                    mo.bitOffset = m.bitOffset;
                    mo.bitSize = m.bitSize;
                    so.members.push_back(std::move(mo));
                }
            }
            // Parameter names: rename a0..a7 throughout the body. Skip
            // names colliding with ABI register spellings or earlier
            // params (the register name remains the fallback).
            std::unordered_set<std::string> used;
            for (size_t i = 0; i < df.params.size() && i < 8; ++i) {
                const dc::DwarfParam& p = df.params[i];
                if (p.name.empty()) continue;
                const std::string nm = dc::sanitizeName(p.name);
                if (nm.empty() || abiRegSpellings().count(nm) || used.count(nm) ||
                    isGeneratedSymbolName(nm))
                    continue;
                used.insert(nm);
                regNames[addr][dc::rv::A0 + static_cast<uint32_t>(i)] = nm;
            }
        }
        // DWARF local/param home slots: `s0 - N` accesses print the source
        // variable name. Param slots reuse the parameter's effective
        // printed name; other slots must not collide with ABI spellings,
        // renamed params, or earlier slots.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.locals.empty()) continue;
            std::unordered_set<std::string> slotUsed;
            std::unordered_set<std::string> emittedSlots;
            if (const auto nit = regNames.find(addr); nit != regNames.end())
                for (const auto& [r, nm] : nit->second) slotUsed.insert(nm);
            for (const dc::DwarfLocal& lv : df.locals) {
                // Register-resident locals (DW_OP_reg*, whole-function
                // coverage only): rename the register throughout the body.
                // ABI arg registers already carry parameter names, and a
                // register claimed by an earlier local/param is skipped.
                if (lv.reg >= 0 && !lv.isParam) {
                    const std::string nm = dc::sanitizeName(lv.name);
                    if (nm.empty() || abiRegSpellings().count(nm) ||
                        slotUsed.count(nm) || isGeneratedSymbolName(nm))
                        continue;
                    const auto ait = regNames[addr].find(
                        static_cast<uint32_t>(lv.reg));
                    if (ait != regNames[addr].end()) continue;
                    regNames[addr][static_cast<uint32_t>(lv.reg)] = nm;
                    slotUsed.insert(nm);
                    continue;
                }
                dc::FrameSlot fs;
                fs.fbreg = lv.fbreg;
                fs.type = lv.type;
                fs.width = lv.width;
                fs.isParam = lv.isParam;
                if (lv.isParam) {
                    if (lv.paramIndex < 0 || lv.paramIndex >= 8) continue;
                    const uint32_t areg = dc::rv::A0 + lv.paramIndex;
                    const auto nit = regNames[addr].find(areg);
                    fs.name = nit != regNames[addr].end()
                                  ? nit->second
                                  : dc::regName(areg);
                    // Two locals sharing a paramIndex (malformed DWARF)
                    // would emit `type name;` twice. slotUsed cannot be
                    // used here — it is seeded with the param names this
                    // branch legitimately reuses — so dedup against the
                    // names already emitted as frame slots.
                    if (emittedSlots.count(fs.name)) continue;
                } else {
                    const std::string nm = dc::sanitizeName(lv.name);
                    if (nm.empty() || abiRegSpellings().count(nm) ||
                        slotUsed.count(nm) || isGeneratedSymbolName(nm))
                        continue;
                    fs.name = nm;
                }
                if (!lv.structName.empty()) {
                    fs.structName = dc::sanitizeName(lv.structName);
                    fs.structSize = lv.structSize;
                    // Member names must be unique within the emitted struct
                    // declaration; crafted DWARF could repeat one.
                    std::unordered_set<std::string> memberNames;
                    for (const auto& m : lv.structMembers) {
                        dc::StructMemberOverride mo;
                        std::string mn = dc::sanitizeName(m.name);
                        const std::string base = mn;
                        for (int n = 2; !memberNames.insert(mn).second;
                             ++n)
                            mn = base + "_" + std::to_string(n);
                        mo.name = mn;
                        mo.offset = m.offset;
                        mo.width = m.width;
                        mo.type = m.type;
                        mo.bitOffset = m.bitOffset;
                        mo.bitSize = m.bitSize;
                        fs.structMembers.push_back(std::move(mo));
                    }
                }
                slotUsed.insert(fs.name);
                emittedSlots.insert(fs.name);
                frameSlots[addr].push_back(std::move(fs));
            }
        }
        // DW_AT_decl_file/line -> `/* fn @ 0xADDR (file.c:12) */`.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.srcFile.empty()) continue;
            dc::SourceLoc loc;
            loc.file = df.srcFile;
            loc.line = df.srcLine;
            sourceLocs[addr] = std::move(loc);
        }
        // .debug_line program rows -> per-label `/* file.c:line */` comments.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.lines.empty()) continue;
            auto& marks = lineMarks[addr];
            marks.reserve(df.lines.size());
            for (const auto& row : df.lines) {
                dc::LineMark m;
                m.addr = row.addr;
                m.file = row.file;
                m.line = row.line;
                marks.push_back(std::move(m));
            }
        }
        for (const auto& [addr, df] : dwarf.funcs) {
            dc::SigOverride& ov = typeOverrides[addr];
            if (!ov.hasRetType && ov.returnsValue) {
                if (df.hasRetType) {
                    ov.hasRetType = true;
                    ov.retType = df.retType;
                } else if (df.returnsVoid) {
                    ov.returnsValue = false;
                }
            }
            if (df.paramsComplete && !ov.hasParams) {
                ov.hasParams = true;
                ov.params.clear();
                for (const auto& p : df.params) ov.params.push_back(p.type);
            }
            if (df.variadic) ov.variadic = true;
        }
    }
    ctx.metaDone = true;
    }

    // --save FILE: serialize the final recovered metadata — post-merge
    // signature/struct/reg-name/frame-slot/source/line maps plus every
    // function and object symbol's current name (which captures --rename
    // and any names a loaded project applied). Derived data (scalar-object
    // typing, pre-fold access widths, discovered strings) is recomputed
    // deterministically on load and intentionally not stored.
    if (!savePath.empty()) {
        dc::ProjectData out;
        out.typeOverrides = typeOverrides;
        out.structOverrides = structOverrides;
        out.regNames = regNames;
        out.frameSlots = frameSlots;
        out.sourceLocs = sourceLocs;
        out.lineMarks = lineMarks;
        // Skip the synthesized "entry" fallback — persisting it would make a
        // later --load rename whatever real symbol sits at that address.
        for (const dc::ElfSymbol* sym : functions) {
            if (sym == &fallback) continue;
            out.symbolNames.emplace_back(sym->value, sym->name);
        }
        for (const auto& obj : elf->objects()) {
            out.symbolNames.emplace_back(obj.value, obj.name);
        }
        // Externals have no address: persist the recorded rename chain so
        // --load can replay it (see ProjectData::externalRenames).
        out.externalRenames = externalRenames;
        out.elfFingerprint = elf->fingerprint();
        std::string saveError;
        if (!dc::saveProject(savePath, out, saveError)) {
            std::cerr << "error: " << saveError << "\n";
            return 1;
        }
    }

    const std::string output = dc::emitProgram(
        built, *elf, structure, typeOverrides.empty() ? nullptr : &typeOverrides,
        structOverrides.empty() ? nullptr : &structOverrides,
        regNames.empty() ? nullptr : &regNames,
        frameSlots.empty() ? nullptr : &frameSlots,
        sourceLocs.empty() ? nullptr : &sourceLocs,
        lineMarks.empty() ? nullptr : &lineMarks,
        preFoldAccesses.empty() ? nullptr : &preFoldAccesses);
    if (stats) {
        const double elapsedMs = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - started).count();
        printStats(built, failures, elapsedMs);
    }
    if (outputPath.empty()) {
        std::cout << output;
    } else {
        std::ofstream out(outputPath, std::ios::binary);
        if (!out) {
            std::cerr << "error: cannot write '" << outputPath << "'\n";
            return 1;
        }
        out << output;
        if (!out) {
            std::cerr << "error: failed to write '" << outputPath << "'\n";
            return 1;
        }
    }
    return failures == 0 ? 0 : 1;
}

// Context identity: everything buildContext reads. File stamps make an
// edited ELF or project file invalidate the cache like a fresh CLI run
// would (the child path re-reads both every call).
static void contextKeyAdd(std::string& key, const std::string& s) {
    key += std::to_string(s.size());
    key += ':';
    key += s;
    key += ';';
}
static void contextKeyStamp(std::string& key, const std::string& path) {
    if (path.empty()) return;
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    const auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) {
        contextKeyAdd(key, "missing:" + path);
        return;
    }
    key += std::to_string(size);
    key += '/';
    key += std::to_string(mtime.time_since_epoch().count());
    key += ';';
}
static std::string contextKey(const CliOptions& opt) {
    std::string key;
    contextKeyAdd(key, opt.path);
    if (opt.rawBase) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "0x%08x", *opt.rawBase);
        contextKeyAdd(key, buf);
    }
    contextKeyStamp(key, opt.path);
    contextKeyAdd(key, opt.loadPath);
    contextKeyStamp(key, opt.loadPath);
    for (const auto& [o, n] : opt.renames) {
        contextKeyAdd(key, o);
        contextKeyAdd(key, n);
    }
    for (const auto& [f, s] : opt.typeSpecs) {
        contextKeyAdd(key, f);
        contextKeyAdd(key, s);
    }
    return key;
}

struct CliSessionCache {
    std::string key;
    std::unique_ptr<PipelineContext> ctx;
};

// streambuf that merges stdout+stderr writes into one string, in order,
// safe for the parallel build's worker-thread progress output.
class CaptureBuf : public std::streambuf {
  public:
    int_type overflow(int_type ch) override {
        if (ch != traits_type::eof()) {
            std::lock_guard<std::mutex> lock(mu_);
            text_ += static_cast<char>(ch);
        }
        return ch;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::lock_guard<std::mutex> lock(mu_);
        text_.append(s, static_cast<size_t>(n));
        return n;
    }
    int sync() override { return 0; }
    std::string text() const {
        std::lock_guard<std::mutex> lock(mu_);
        return text_;
    }

  private:
    mutable std::mutex mu_;
    std::string text_;
};

static int runCliParsed(CliOptions& opt, CliSessionCache* cache);

// Runs the full CLI in-process: identical argv handling to a spawned child,
// but reuses the cached PipelineContext when the context key matches.
// Returns nullopt when the caller should fall back to spawning (recursive
// --mcp, or any exception — the partial capture is discarded and the child
// path produces the authoritative output).
static std::optional<dc::CliCaptureResult> runCliInProcess(
        CliSessionCache& cache, const std::vector<std::string>& args) {
    for (const std::string& a : args) {
        if (a == "--mcp") return std::nullopt;
    }
    std::vector<std::string> storage;
    storage.reserve(args.size() + 1);
    storage.emplace_back("riscv-decomp");
    for (const std::string& a : args) storage.push_back(a);
    std::vector<char*> argv;
    argv.reserve(storage.size());
    for (std::string& s : storage) argv.push_back(s.data());

    CaptureBuf buf;
    std::cout.flush();
    std::cerr.flush();
    std::streambuf* const oldOut = std::cout.rdbuf(&buf);
    std::streambuf* const oldErr = std::cerr.rdbuf(&buf);
    dc::CliCaptureResult result;
    bool ok = false;
    try {
        CliOptions opt;
        int parseCode = 0;
        if (!parseCliArgs(static_cast<int>(argv.size()), argv.data(), opt,
                          parseCode)) {
            result.exitCode = parseCode;
        } else if (opt.mcpMode) {
            result.exitCode = 0;  // unreachable: --mcp filtered above
        } else {
            result.exitCode = runCliParsed(opt, &cache);
        }
        ok = true;
    } catch (...) {
        ok = false;
    }
    std::cout.rdbuf(oldOut);
    std::cerr.rdbuf(oldErr);
    if (!ok) return std::nullopt;
    result.output = buf.text();
    return result;
}

// Validation + jobs/depth resolution + context caching + pipeline. This is
// the post-parse body of the old main(); `cache == nullptr` forces a fresh
// context (plain CLI invocations).
static int runCliParsed(CliOptions& opt, CliSessionCache* cache) {
    if (opt.path.empty()) {
        usage();
        return 2;
    }

    const auto& renames = opt.renames;
    const std::string& jobsArg = opt.jobsArg;
    const bool jobsSet = opt.jobsSet;
    const bool depthSet = opt.depthSet;
    const std::string& depthArg = opt.depthArg;
    const bool funcSet = opt.funcSet;
    const std::string& wanted = opt.wanted;

    // Two --rename operations producing the same emitted name would
    // collide in the output; reject up front. Compare sanitized forms —
    // that is what the emitter actually prints ("a-b" and "a_b" collide).
    {
        std::unordered_set<std::string> targets;
        for (const auto& [oldName, newName] : renames) {
            (void)oldName;
            if (!targets.insert(dc::sanitizeName(newName)).second) {
                std::cerr << "error: --rename: duplicate target name '"
                          << newName << "'\n";
                return 2;
            }
        }
    }

    // A flag present with an empty separate argument is an error, not the
    // same as the flag being absent ("--jobs ''" must not silently mean
    // auto-detect; "--func ''" must not silently mean "all functions").
    if ((jobsSet && jobsArg.empty()) || (depthSet && depthArg.empty()) ||
        (funcSet && wanted.empty())) {
        std::cerr << "error: flag argument must not be empty\n";
        return 2;
    }

    // Default to hardware concurrency: the parallel build path produces
    // identical output (check_parallel.py) and only engages for multi-function
    // non-recursive queues, so small/single-function runs stay effectively
    // serial. Explicit --jobs N (including 0 = auto, 1 = serial) overrides.
    unsigned jobs = 0;
    if (jobsArg.empty()) {
        const unsigned hw = std::thread::hardware_concurrency();
        jobs = std::min(64u, std::max(1u, hw));
    } else {
        uint32_t parsedJobs = 0;
        if (!parseAddress(jobsArg, parsedJobs) || parsedJobs > 64) {
            std::cerr << "error: --jobs must be between 0 and 64\n";
            return 2;
        }
        if (parsedJobs == 0) {
            const unsigned hw = std::thread::hardware_concurrency();
            jobs = std::min(64u, std::max(1u, hw));
        } else {
            jobs = parsedJobs;
        }
    }

    int maxDepth = -1;
    if (!depthArg.empty()) {
        uint32_t parsedDepth = 0;
        if (!parseAddress(depthArg, parsedDepth) || parsedDepth > 1024) {
            std::cerr << "error: --depth must be between 0 and 1024\n";
            return 2;
        }
        maxDepth = static_cast<int>(parsedDepth);
    }

    opt.jobs = jobs;
    opt.maxDepth = maxDepth;
    const auto started = std::chrono::steady_clock::now();

    const std::string key = contextKey(opt);
    PipelineContext* ctx = nullptr;
    std::unique_ptr<PipelineContext> owned;
    if (cache && cache->key == key && cache->ctx) {
        ctx = cache->ctx.get();
    } else {
        owned = std::make_unique<PipelineContext>();
        const int rc = buildContext(opt, *owned);
        if (rc != 0) return rc;
        if (cache) {
            cache->ctx = std::move(owned);
            cache->key = key;
            ctx = cache->ctx.get();
            ctx->retainBuiltCache = true;
        } else {
            ctx = owned.get();
        }
    }
    return runPipeline(opt, *ctx, started);
}

}  // namespace

int main(int argc, char** argv) {
    CliOptions opt;
    int parseCode = 0;
    if (!parseCliArgs(argc, argv, opt, parseCode)) return parseCode;

    // --mcp: JSON-RPC 2.0 server on stdin/stdout. Takes over before any
    // pipeline work; the positional path (optional) and --raw base become
    // the default tool-call target. Other decompile flags are ignored.
    // Tool calls run in-process through runCliInProcess, which reuses a
    // cached PipelineContext across calls; it falls back to spawning a
    // child CLI whenever in-process execution is unavailable.
    if (opt.mcpMode) {
        auto cache = std::make_shared<CliSessionCache>();
        return dc::runMcpServer(
            dc::currentExePath(), argv[0], opt.path, opt.rawBase,
            [cache](const std::vector<std::string>& a) {
                return runCliInProcess(*cache, a);
            });
    }

    return runCliParsed(opt, nullptr);
}
