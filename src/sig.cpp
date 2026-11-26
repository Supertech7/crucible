// Function signature recognition (BUILD_PLAN Phase 6 WS1 first slice).
// See include/dc/sig.hpp for the design contract. Normalization works on
// the backend's formatted disassembly text so one code path covers
// RV32/RV64/x86-64/AArch64; matching anchors on 3-token windows and
// verifies candidates with LCS — never a sigs x funcs x insns product.

#include "dc/sig.hpp"

#include "dc/arch_backend.hpp"
#include "dc/arch.hpp"
#include "dc/ir.hpp"  // TermKind for the Return stop check

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

std::string lowerOf(std::string_view s) {
    std::string out(s);
    for (char& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

uint64_t fnv1a64(const void* data, size_t len, uint64_t h = 1469598103934665603ull) {
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}
uint64_t fnv1a64(std::string_view s) {
    return fnv1a64(s.data(), s.size());
}
uint64_t hashToken(std::string_view tok) { return fnv1a64(tok); }

// Hash of one anchor window: window length byte + each token hash, so
// keys for different window lengths can never collide.
uint64_t hashWindow(const uint64_t* toks, size_t n) {
    uint64_t h = 1469598103934665603ull;
    const uint8_t lenByte = static_cast<uint8_t>(n);
    h ^= lenByte;
    h *= 1099511628211ull;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&toks[i]);
        for (size_t b = 0; b < sizeof(uint64_t); ++b) {
            h ^= p[b];
            h *= 1099511628211ull;
        }
    }
    return h;
}

// Split on top-level commas; brackets/parens nest so "[x1, x2]" and
// "4(a1)" stay whole operands.
std::vector<std::string_view> splitOperands(std::string_view s) {
    std::vector<std::string_view> out;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '[' || c == '(') ++depth;
        else if (c == ']' || c == ')') {
            if (depth > 0) --depth;
        } else if (c == ',' && depth == 0) {
            out.push_back(trim(s.substr(start, i - start)));
            start = i + 1;
        }
    }
    out.push_back(trim(s.substr(start)));
    return out;
}

// ---------------------------------------------------------------------------
// Register classification -> compact width-class codes
// ---------------------------------------------------------------------------

// x86-64 register spellings by width class. Zydis INTEL syntax emits the
// sized forms (al/ax/eax/rax, sil/dil/bpl/spl, r8b..r15, xmm/ymm/zmm,
// mm/k/st/cr/dr, ip/eip/rip); the ArchInfo register file only knows the
// canonical 64-bit names, so the sized variants live here.
const std::unordered_set<std::string>& x64RegSet(const char* width) {
    static const std::unordered_set<std::string> kR8 = [] {
        std::unordered_set<std::string> s = {
            "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
            "sil", "dil", "bpl", "spl"};
        for (int i = 8; i <= 15; ++i) s.insert("r" + std::to_string(i) + "b");
        return s;
    }();
    static const std::unordered_set<std::string> kR16 = [] {
        std::unordered_set<std::string> s = {
            "ax", "cx", "dx", "bx", "si", "di", "bp", "sp"};
        for (int i = 8; i <= 15; ++i) s.insert("r" + std::to_string(i) + "w");
        return s;
    }();
    static const std::unordered_set<std::string> kR32 = [] {
        std::unordered_set<std::string> s = {
            "eax", "ecx", "edx", "ebx", "esi", "edi", "ebp", "esp"};
        for (int i = 8; i <= 15; ++i) s.insert("r" + std::to_string(i) + "d");
        return s;
    }();
    static const std::unordered_set<std::string> kR64 = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
    if (std::strcmp(width, "r8") == 0) return kR8;
    if (std::strcmp(width, "r16") == 0) return kR16;
    if (std::strcmp(width, "r32") == 0) return kR32;
    return kR64;
}

bool x64VectorReg(std::string_view name, const char*& code) {
    // xmmN/ymmN/zmmN -> x/y/z; mmN -> g; kN -> k; stN -> t; crN/drN -> c/d.
    static const std::pair<std::string_view, const char*> kPref[] = {
        {"xmm", "x"}, {"ymm", "y"}, {"zmm", "z"}, {"mm", "g"},
        {"k", "k"},   {"st", "t"}, {"cr", "c"},  {"dr", "d"}};
    for (const auto& [p, c] : kPref) {
        if (name.size() > p.size() && name.substr(0, p.size()) == p &&
            std::all_of(name.begin() + static_cast<long>(p.size()), name.end(),
                        [](char ch) { return ch >= '0' && ch <= '9'; })) {
            code = c;
            return true;
        }
    }
    return false;
}

bool allDigits(std::string_view s) {
    return !s.empty() &&
           std::all_of(s.begin(), s.end(),
                       [](char c) { return c >= '0' && c <= '9'; });
}

// RISC-V register names come straight from the ArchInfo register file
// (ABI spellings incl. FP ft/fs/fa names). Cached per ArchId.
const std::unordered_map<std::string, std::string>& rvRegMap(ArchId arch) {
    static std::unordered_map<ArchId, std::unordered_map<std::string, std::string>>
        cache;
    auto it = cache.find(arch);
    if (it != cache.end()) return it->second;
    std::unordered_map<std::string, std::string> m;
    if (const ArchInfo* info = archById(arch)) {
        const std::string rw = "r" + std::to_string(info->addrBits);
        for (const RegisterInfo& r : info->regs.entries)
            m.emplace(r.name, r.isFp ? "f" : rw);
    }
    return cache.emplace(arch, std::move(m)).first->second;
}

// Returns the operand width-class code for a register spelling, or ""
// when `name` is not a register on `arch`.
std::string regCode(ArchId arch, std::string_view name) {
    if (name.empty()) return {};
    switch (arch) {
        case ArchId::X64: {
            if (name == "ip" || name == "eip" || name == "rip") return "p";
            const char* vc = nullptr;
            if (x64VectorReg(name, vc)) return vc;
            for (const char* w : {"r8", "r16", "r32", "r64"}) {
                if (x64RegSet(w).count(std::string(name)))
                    return w;
            }
            return {};
        }
        case ArchId::AARCH64: {
            // x0..x30/xzr/sp -> r64, w0..w30/wzr -> r32, vN(.arr) -> v.
            const char p = name.front();
            if (p == 'x' && allDigits(name.substr(1))) return "r64";
            if (p == 'w' && allDigits(name.substr(1))) return "r32";
            if (p == 'v' && allDigits(name.substr(1))) return "v";
            if (name == "sp" || name == "xzr") return "r64";
            if (name == "wzr") return "r32";
            return {};
        }
        default: {
            const auto& m = rvRegMap(arch);
            auto it = m.find(std::string(name));
            return it == m.end() ? std::string{} : it->second;
        }
    }
}

// ---------------------------------------------------------------------------
// Operand classification
// ---------------------------------------------------------------------------

// Immediate magnitude buckets: exact zero, byte, halfword, word, quad —
// sign preserved as a '-' prefix. Robust to compiler/linker variation
// while keeping small offsets (struct fields, stack slots) meaningful.
std::string immCode(std::string_view s, bool isControl) {
    if (isControl) return "t";
    std::string_view v = s;
    // AArch64 writes immediates "#-8"/"#0x10"; strip markers before the
    // sign so "#-8" buckets as a negative small value, not "i?".
    if (!v.empty() && v.front() == '#') v.remove_prefix(1);
    bool neg = false;
    if (!v.empty() && (v.front() == '-' || v.front() == '+')) {
        neg = v.front() == '-';
        v.remove_prefix(1);
    }
    if (!v.empty() && v.front() == '#') v.remove_prefix(1);
    // Zydis/ARM immediates may carry a trailing 'h' (hex) suffix.
    bool hex = false;
    if (v.size() > 2 && (v.substr(0, 2) == "0x" || v.substr(0, 2) == "0X")) {
        hex = true;
        v.remove_prefix(2);
    } else if (v.size() > 1 && (v.back() == 'h' || v.back() == 'H')) {
        hex = true;
        v.remove_suffix(1);
    }
    uint64_t val = 0;
    bool ok = !v.empty();
    for (char c : v) {
        unsigned d;
        if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
        else if (hex && c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
        else if (hex && c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
        else { ok = false; break; }
        if (d >= (hex ? 16u : 10u)) { ok = false; break; }
        val = val * (hex ? 16 : 10) + d;
        if (val > (uint64_t{1} << 62)) { ok = false; break; }
    }
    std::string code;
    if (!ok) {
        code = "i?";
    } else if (val == 0) {
        code = "i0";
    } else if (val <= 0xff) {
        code = "is";
    } else if (val <= 0xffff) {
        code = "im";
    } else if (val <= 0xffffffffull) {
        code = "il";
    } else {
        code = "iX";
    }
    if (neg && val != 0) code.insert(code.begin(), '-');
    return code;
}

bool isNumericStart(std::string_view s) {
    if (s.empty()) return false;
    const char c = s.front();
    return (c >= '0' && c <= '9') || c == '-' || c == '+' || c == '#';
}

// Shift/extend suffix words (AArch64 "lsl #3", "uxtw #2").
bool isShiftWord(std::string_view w) {
    return w == "lsl" || w == "lsr" || w == "asr" || w == "ror";
}
bool isExtendWord(std::string_view w) {
    return w == "uxtb" || w == "uxth" || w == "uxtw" || w == "uxtx" ||
           w == "sxtb" || w == "sxth" || w == "sxtw" || w == "sxtx";
}

// Classify one token inside a memory operand ([x1, x2, uxtx #3] or
// 4(a1) pieces): register -> width code, immediate -> bucket (or "t"
// under control flow), shift/extend -> s/e letter, else "?".
std::string memPiece(ArchId arch, std::string_view tok, bool isControl) {
    tok = trim(tok);
    if (tok.empty() || tok == "!" || tok == "]" || tok == "[") return {};
    if (isShiftWord(tok)) return "s";
    if (isExtendWord(tok)) return "e";
    if (isNumericStart(tok)) return immCode(tok, isControl);
    const std::string rc = regCode(arch, tok);
    if (!rc.empty()) return rc;
    return "?";
}

// Normalize the inside of a memory operand: split on , + * and spaces
// (after folding '-' into '+'), classify each piece, join with ','.
std::string memInner(ArchId arch, std::string_view inner, bool isControl) {
    std::string work(inner);
    for (char& c : work)
        if (c == '-') c = '+';
    std::vector<std::string> codes;
    size_t start = 0;
    auto flush = [&](size_t end) {
        std::string_view piece = trim(std::string_view(work).substr(start, end - start));
        // A piece like "uxtx #3" still carries a space — split further so
        // the extend letter and its immediate bucket both survive.
        size_t sp = piece.find(' ');
        if (sp != std::string_view::npos) {
            std::istringstream iss{std::string(piece)};
            std::string w;
            while (iss >> w) {
                const std::string c = memPiece(arch, w, isControl);
                if (!c.empty()) codes.push_back(c);
            }
            return;
        }
        const std::string c = memPiece(arch, piece, isControl);
        if (!c.empty()) codes.push_back(c);
    };
    for (size_t i = 0; i <= work.size(); ++i) {
        const bool split = i == work.size() || work[i] == ',' || work[i] == '+' ||
                           work[i] == '*' || work[i] == ' ';
        if (split) {
            flush(i);
            start = i + 1;
        }
    }
    std::string out;
    for (size_t i = 0; i < codes.size(); ++i) {
        if (i) out += ',';
        out += codes[i];
    }
    return out;
}

// Memory width suffix from an explicit size keyword (x86 "qword ptr")
// or, for RISC-V, the load/store mnemonic (lw/lh/lb/ld...). "" = unknown.
std::string memWidth(std::string_view prefix, std::string_view mnemonic) {
    // Longest keywords first: "qword ptr"/"dword ptr"/"*mmword ptr" all
    // contain "word ptr" as a substring.
    static const std::pair<std::string_view, const char*> kPtr[] = {
        {"xmmword ptr", "m128"}, {"ymmword ptr", "m256"},
        {"zmmword ptr", "m512"}, {"oword ptr", "m128"},
        {"qword ptr", "m64"},   {"dword ptr", "m32"},
        {"tbyte ptr", "m80"},   {"word ptr", "m16"},
        {"byte ptr", "m8"}};
    for (const auto& [k, w] : kPtr)
        if (prefix.find(k) != std::string_view::npos) return w;
    if (prefix.find("ptr") != std::string_view::npos) return "m";
    // RISC-V: mnemonic-driven width (flw/fld/fsw/fsd fold into the same
    // table — fp-ness is already carried by the mnemonic token itself).
    // Only consulted for paren-style operands or ptr-less brackets, so
    // AArch64/x86 mnemonics that happen to start with l/s/f degrade to a
    // consistent (if coarse) width — harmless since export and match
    // share the normalizer.
    if (mnemonic.size() >= 2) {
        const char c0 = mnemonic[0];
        const char c1 = mnemonic[1];
        if (c0 == 'l' || c0 == 's') {
            if (c1 == 'w') return "m32";  // lw/lwu/sw
            if (c1 == 'd') return "m64";  // ld/sd
            if (c1 == 'h') return "m16";  // lh/lhu/sh
            if (c1 == 'b') return "m8";   // lb/lbu/sb
        }
        if (c0 == 'f' && mnemonic.size() >= 3) {
            if (mnemonic[1] == 'l' && mnemonic[2] == 'w') return "m32";  // flw
            if (mnemonic[1] == 'l' && mnemonic[2] == 'd') return "m64";  // fld
            if (mnemonic[1] == 's' && mnemonic[2] == 'w') return "m32";  // fsw
            if (mnemonic[1] == 's' && mnemonic[2] == 'd') return "m64";  // fsd
        }
    }
    return {};
}

// One operand -> compact code. `mnemonic` supplies the memory-width hint
// for RISC-V paren-style operands.
std::string classifyOperand(ArchId arch,
                            std::string_view op, bool isControl,
                            std::string_view mnemonic) {
    op = trim(op);
    if (op.empty()) return {};

    // ---- memory operands ----
    // Bracket style: [x1, x2, #8] / qword ptr [rsp+8] / [rip+0x123].
    const size_t lb = op.find('[');
    if (lb != std::string_view::npos) {
        const size_t rb = op.find(']', lb);
        const std::string_view inner =
            rb == std::string_view::npos ? op.substr(lb + 1)
                                         : op.substr(lb + 1, rb - lb - 1);
        const std::string w = memWidth(op.substr(0, lb), mnemonic);
        std::string code = "m";
        code += w.empty() ? "" : w.substr(1);  // "m64(...)" shape
        code += '(';
        code += memInner(arch, inner, isControl);
        code += ')';
        return code;
    }
    // Paren style (RISC-V): 4(a1), -8(sp), 0(ra).
    const size_t lp = op.find('(');
    if (lp != std::string_view::npos && !op.empty() && op.back() == ')') {
        const std::string_view inner = op.substr(lp + 1, op.size() - lp - 2);
        const std::string_view immPart = trim(op.substr(0, lp));
        std::vector<std::string> parts;
        if (!immPart.empty()) parts.push_back(immCode(immPart, isControl));
        {
            std::string ic = memInner(arch, inner, isControl);
            if (!ic.empty()) parts.push_back(ic);
        }
        std::string code = "m";
        const std::string w = memWidth("", mnemonic);
        code += w.empty() ? "" : w.substr(1);
        code += '(';
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i) code += ',';
            code += parts[i];
        }
        code += ')';
        return code;
    }

    // ---- multi-word operands ("uxtw #3", "lsl #5", ...) ----
    if (op.find(' ') != std::string_view::npos) {
        std::string out;
        std::istringstream iss{std::string(op)};
        std::string w;
        bool first = true;
        while (iss >> w) {
            std::string c;
            if (isShiftWord(w)) c = "s";
            else if (isExtendWord(w)) c = "e";
            else c = classifyOperand(arch, w, isControl, mnemonic);
            if (c.empty()) continue;
            if (!first) out += '+';
            out += c;
            first = false;
        }
        return out.empty() ? std::string("?") : out;
    }

    // ---- immediates / labels / registers ----
    if (isNumericStart(op)) return immCode(op, isControl);
    const std::string rc = regCode(arch, op);
    if (!rc.empty()) return rc;
    return isControl ? "t" : "l";
}

// Is `mnemonic` a control-transfer instruction whose address operands
// must be masked? Per-arch mnemonic tables; consistent for export and
// match since both run the same normalizer.
bool isControlMnemonic(ArchId arch, std::string_view m) {
    switch (arch) {
        case ArchId::RV32:
        case ArchId::RV64:
            return m == "jal" || m == "jalr" || m == "beq" || m == "bne" ||
                   m == "blt" || m == "bge" || m == "bltu" || m == "bgeu";
        case ArchId::X64: {
            if (m.empty()) return false;
            if (m[0] == 'j') return true;  // jmp/jcc/jrcxz family
            return m == "call" || m == "ret" || m == "loop" ||
                   m == "loope" || m == "loopne" || m == "jecxz" ||
                   m == "iret" || m == "iretq";
        }
        case ArchId::AARCH64: {
            const size_t dot = m.find('.');
            const std::string_view base = dot == std::string_view::npos
                                              ? m
                                              : m.substr(0, dot);
            return base == "b" || base == "bl" || base == "br" ||
                   base == "blr" || base == "ret" || base == "cbz" ||
                   base == "cbnz" || base == "tbz" || base == "tbnz" ||
                   base == "svc" || base == "hvc" || base == "smc" ||
                   base == "brk" || base == "hlt" || base == "eret" ||
                   base == "drps";
        }
        default:
            return false;
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// Public: text normalization
// ---------------------------------------------------------------------------

std::string normalizeInsnText(ArchId arch, std::string_view text) {
    std::string lower = lowerOf(trim(text));
    if (lower.empty()) return {};

    // Mnemonic = up to first whitespace; operands = the rest.
    const std::string_view lv(lower);
    size_t sp = lv.find_first_of(" \t");
    std::string_view mnemonic = lv;
    std::string_view ops;
    if (sp != std::string_view::npos) {
        mnemonic = lv.substr(0, sp);
        ops = trim(lv.substr(sp + 1));
    }
    const bool isControl = isControlMnemonic(arch, mnemonic);

    std::string token(mnemonic);
    if (!ops.empty()) {
        token += '|';
        bool first = true;
        for (std::string_view op : splitOperands(ops)) {
            const std::string code =
                classifyOperand(arch, op, isControl, mnemonic);
            if (code.empty()) continue;
            if (!first) token += ',';
            token += code;
            first = false;
        }
    }
    return token;
}

// ---------------------------------------------------------------------------
// Public: decode -> tokens (shared by export and match)
// ---------------------------------------------------------------------------

// Decode [addr, end) ... When `rawOut` is non-null it also receives the
// formatted disassembly text per instruction (feature extraction).
Result<std::vector<std::string>> extractSigTokensImpl(
    const ProgramView& view, const IArchBackend& backend,
    Addr addr, Addr end, size_t maxInsns, bool stopAtReturn,
    std::vector<std::string>* rawOut) {
    std::vector<std::string> tokens;
    if (addr == 0 || end <= addr || maxInsns == 0)
        return Result<std::vector<std::string>>::success(std::move(tokens));

    const size_t fetchHint = backend.maxInsnBytes();
    const size_t minFetch = backend.minInsnBytes();
    const uint8_t addrBits = archById(view.arch())
                                 ? archById(view.arch())->addrBits
                                 : 64;

    for (Addr pc = addr; pc < end && tokens.size() < maxInsns;) {
        if (pc + minFetch > end) break;
        std::optional<std::span<const uint8_t>> bytes;
        size_t want = std::min<size_t>(fetchHint,
                                       static_cast<size_t>(end - pc));
        for (; want >= minFetch; --want) {
            bytes = view.view(pc, want);
            if (bytes) break;
        }
        if (!bytes || bytes->empty()) break;
        auto dec = backend.decode(*bytes, pc);
        if (!dec.ok) break;
        if (dec->insn.length == 0) break;

        const std::string text = backend.formatDecoded(*dec);
        if (rawOut) rawOut->push_back(text);
        tokens.push_back(normalizeInsnText(view.arch(), text));

        const LiftedInsn lifted = backend.liftDecoded(*dec);
        pc = maskAddr(pc + dec->insn.length, addrBits);
        if (stopAtReturn && lifted.term.kind == TermKind::Return) break;
    }
    return Result<std::vector<std::string>>::success(std::move(tokens));
}

Result<std::vector<std::string>> extractSigTokens(
    const ProgramView& view, const IArchBackend& backend,
    Addr addr, Addr end, size_t maxInsns, bool stopAtReturn) {
    return extractSigTokensImpl(view, backend, addr, end, maxInsns,
                                stopAtReturn, nullptr);
}

// ---------------------------------------------------------------------------
// Public: export
// ---------------------------------------------------------------------------

Result<FuncSignature> exportSignatureRange(
    const ProgramView& view, Addr addr, Addr end, std::string name,
    const SigExtractOptions& opt) {
    const IArchBackend* backend = backendFor(view.arch());
    if (!backend)
        return Result<FuncSignature>::failure(
            "no arch backend for signature export");

    if (end <= addr) {
        // Derived-extent policy: symbol size when declared, else the
        // containing section's end.
        end = view.sectionEnd(addr);
        if (const ElfSymbol* sym = view.functionAt(addr)) {
            if (sym->size != 0 && addr + sym->size > addr) {
                const Addr symEnd = addr + sym->size;
                if (end == 0 || symEnd < end) end = symEnd;
            }
        }
        if (end <= addr) end = addr;  // extractSigTokens rejects end<=addr
    }

    std::vector<std::string> raw;
    auto tokens = extractSigTokensImpl(view, *backend, addr, end,
                                       opt.maxInsns, opt.stopAtReturn, &raw);
    if (!tokens.ok) return Result<FuncSignature>::failure(tokens.error);

    FuncSignature sig;
    sig.arch = view.arch();
    sig.tokens = std::move(tokens.value);

    if (name.empty()) {
        if (const ElfSymbol* sym = view.functionAt(addr))
            name = sym->name;
        if (name.empty()) {
            std::ostringstream oss;
            oss << "sub_" << std::hex << addr;
            name = oss.str();
        }
    }
    sig.name = name;

    // Advisory features from the RAW disassembly (token codes erase
    // register identity, so sp/fp detection needs the text).
    auto containsWord = [](const std::string& text,
                           std::initializer_list<const char*> words) {
        for (const char* w : words) {
            const size_t wl = std::strlen(w);
            for (size_t i = 0; i + wl <= text.size(); ++i) {
                if (text.compare(i, wl, w) != 0) continue;
                const bool lb = i == 0 ||
                    !std::isalnum(static_cast<unsigned char>(text[i - 1]));
                const bool rb = i + wl == text.size() ||
                    !std::isalnum(static_cast<unsigned char>(text[i + wl]));
                if (lb && rb) return true;
            }
        }
        return false;
    };
    if (!raw.empty()) {
        // Prologue: first insn mentions the stack pointer or is a
        // push/store-family op.
        const std::string& first = raw.front();
        std::string fl = first.substr(0, first.find(' '));
        for (char& c : fl)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (fl == "push" || fl == "sub" || fl == "stp" || fl == "str" ||
            fl == "stmdb" || fl == "mov" || fl == "addi" ||
            containsWord(first, {"sp", "rsp", "x29", "rbp"}))
            sig.features |= kSigFeatPrologue;
        // Frame pointer referenced within the first few insns.
        const size_t probe = std::min<size_t>(raw.size(), 8);
        for (size_t i = 0; i < probe; ++i) {
            if (containsWord(raw[i], {"s0", "fp", "rbp", "x29"})) {
                sig.features |= kSigFeatFramePtr;
                break;
            }
        }
    }
    for (const std::string& t : sig.tokens) {
        const size_t bar = t.find('|');
        // NB: substr returns a temporary std::string — keep it as a
        // string, NOT a string_view (dangling; observed as flaky
        // kSigFeatCalls detection).
        const std::string m = t.substr(0, bar);
        if (m == "jal" || m == "jalr" || m == "call" || m == "bl") {
            sig.features |= kSigFeatCalls;
            break;
        }
    }
    return Result<FuncSignature>::success(std::move(sig));
}

Result<FuncSignature> exportSignature(
    const ProgramView& view, Addr addr, std::string name,
    const SigExtractOptions& opt) {
    return exportSignatureRange(view, addr, 0, std::move(name), opt);
}

// ---------------------------------------------------------------------------
// Public: arch tags
// ---------------------------------------------------------------------------

std::string archTag(ArchId arch) {
    switch (arch) {
        case ArchId::RV32: return "rv32";
        case ArchId::RV64: return "rv64";
        case ArchId::X64: return "x64";
        case ArchId::AARCH64: return "arm64";
        case ArchId::X86: return "x86";
        case ArchId::ARM: return "arm";
        case ArchId::SLEIGH: return "sleigh";
    }
    return "?";
}

bool archFromTag(std::string_view tag, ArchId& arch) {
    std::string t(tag);
    for (char& c : t) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (t == "rv32") arch = ArchId::RV32;
    else if (t == "rv64") arch = ArchId::RV64;
    else if (t == "x64" || t == "x86_64" || t == "amd64") arch = ArchId::X64;
    else if (t == "arm64" || t == "aarch64") arch = ArchId::AARCH64;
    else if (t == "x86" || t == "i386" || t == "i686") arch = ArchId::X86;
    else if (t == "arm") arch = ArchId::ARM;
    else if (t == "sleigh") arch = ArchId::SLEIGH;
    else return false;
    return true;
}

// ---------------------------------------------------------------------------
// Corpus serialization
// ---------------------------------------------------------------------------

namespace {

constexpr char kSigMagic[4] = {'D', 'C', 'S', 'G'};
constexpr uint32_t kSigVersion = 1;
constexpr size_t kMaxSigs = 1u << 20;
constexpr size_t kMaxTokensPerSig = 4096;
constexpr size_t kMaxTokenLen = 512;
constexpr size_t kMaxNameLen = 256;

void putU16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
void putU32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

struct Reader {
    const uint8_t* p = nullptr;
    size_t left = 0;
    bool need(size_t n) {
        if (left < n) return false;
        p += n;
        left -= n;
        return true;
    }
    bool u8(uint8_t& v) {
        if (!need(1)) return false;
        v = p[-1];
        return true;
    }
    bool u16(uint16_t& v) {
        if (!need(2)) return false;
        v = static_cast<uint16_t>(p[-2]) |
            (static_cast<uint16_t>(p[-1]) << 8);
        return true;
    }
    bool u32(uint32_t& v) {
        if (!need(4)) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[-4 + i]) << (8 * i);
        return true;
    }
    bool bytes(std::string& out, size_t n) {
        if (!need(n)) return false;
        out.assign(reinterpret_cast<const char*>(p - n), n);
        return true;
    }
};

Result<SigCorpus> corpusFromRecords(std::vector<FuncSignature>&& sigs) {
    if (sigs.size() > kMaxSigs)
        return Result<SigCorpus>::failure("signature corpus: too many signatures");
    SigCorpus c;
    c.sigs = std::move(sigs);
    return Result<SigCorpus>::success(std::move(c));
}

}  // namespace

Result<SigCorpus> parseSigText(std::string_view text) {
    std::vector<FuncSignature> sigs;
    std::istringstream in{std::string(text)};
    std::string line;
    bool headerSeen = false;
    size_t lineNo = 0;
    while (std::getline(in, line)) {
        ++lineNo;
        const std::string_view lv = trim(line);
        if (lv.empty() || lv.front() == '#') continue;
        if (!headerSeen) {
            // Accept "DCSG 1" (canonical) or a bare "DCSG".
            if (lv.substr(0, 4) != "DCSG")
                return Result<SigCorpus>::failure(
                    "sig text: line " + std::to_string(lineNo) +
                    ": missing 'DCSG' header");
            headerSeen = true;
            continue;
        }
        std::istringstream ls{std::string(lv)};
        std::string kw, archTagStr, name;
        uint64_t feat = 0;
        if (!(ls >> kw) || kw != "sig" || !(ls >> archTagStr) ||
            !(ls >> feat) || !(ls >> name)) {
            return Result<SigCorpus>::failure(
                "sig text: line " + std::to_string(lineNo) + ": bad sig line");
        }
        ArchId arch;
        if (!archFromTag(archTagStr, arch))
            return Result<SigCorpus>::failure(
                "sig text: line " + std::to_string(lineNo) +
                ": unknown arch '" + archTagStr + "'");
        FuncSignature s;
        s.arch = arch;
        s.features = static_cast<uint32_t>(feat);
        s.name = name;
        std::string tok;
        while (ls >> tok) {
            if (tok.size() > kMaxTokenLen ||
                tok.find_first_of(" \t") != std::string::npos)
                return Result<SigCorpus>::failure(
                    "sig text: line " + std::to_string(lineNo) +
                    ": bad token");
            s.tokens.push_back(std::move(tok));
        }
        if (s.tokens.empty() || s.tokens.size() > kMaxTokensPerSig ||
            s.name.size() > kMaxNameLen)
            return Result<SigCorpus>::failure(
                "sig text: line " + std::to_string(lineNo) +
                ": sig with no tokens or over caps");
        sigs.push_back(std::move(s));
    }
    if (!headerSeen)
        return Result<SigCorpus>::failure("sig text: empty or missing header");
    return corpusFromRecords(std::move(sigs));
}

Result<SigCorpus> loadSigFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return Result<SigCorpus>::failure("cannot open " + path);
    std::string data((std::istreambuf_iterator<char>(f)),
                     std::istreambuf_iterator<char>());
    if (data.size() < 8)
        return Result<SigCorpus>::failure(path + ": not a signature file");

    // Binary: "DCSG" + u32 LE version. Text: "DCSG" + space/digit.
    const bool isBinary =
        data.compare(0, 4, kSigMagic, 4) == 0 &&
        static_cast<uint8_t>(data[4]) == kSigVersion &&
        data[5] == 0 && data[6] == 0 && data[7] == 0;
    if (!isBinary) {
        if (data.compare(0, 4, "DCSG") != 0)
            return Result<SigCorpus>::failure(path + ": bad magic");
        return parseSigText(data);
    }

    Reader r{reinterpret_cast<const uint8_t*>(data.data()) + 8,
             data.size() - 8};
    uint32_t count = 0;
    if (!r.u32(count) || count > kMaxSigs)
        return Result<SigCorpus>::failure(path + ": bad sig count");
    std::vector<FuncSignature> sigs;
    sigs.reserve(std::min<size_t>(count, 4096));
    for (uint32_t i = 0; i < count; ++i) {
        FuncSignature s;
        uint8_t archByte = 0;
        uint16_t nameLen = 0;
        uint32_t ntok = 0;
        // Wire order: arch u8, features u32, nameLen u16, name bytes,
        // ntok u32, then ntok x (u16 len + bytes).
        if (!r.u8(archByte) || !r.u32(s.features) || !r.u16(nameLen) ||
            nameLen > kMaxNameLen || !r.bytes(s.name, nameLen) ||
            !r.u32(ntok) || ntok > kMaxTokensPerSig) {
            return Result<SigCorpus>::failure(
                path + ": truncated record " + std::to_string(i));
        }
        s.arch = static_cast<ArchId>(archByte);
        s.tokens.reserve(ntok);
        for (uint32_t t = 0; t < ntok; ++t) {
            uint16_t tlen = 0;
            if (!r.u16(tlen) || tlen > kMaxTokenLen ||
                tlen == 0) {
                return Result<SigCorpus>::failure(
                    path + ": truncated token " + std::to_string(i));
            }
            std::string tok;
            if (!r.bytes(tok, tlen))
                return Result<SigCorpus>::failure(
                    path + ": truncated token bytes " + std::to_string(i));
            s.tokens.push_back(std::move(tok));
        }
        sigs.push_back(std::move(s));
    }
    if (r.left != 0)
        return Result<SigCorpus>::failure(path + ": trailing bytes");
    return corpusFromRecords(std::move(sigs));
}

Result<void> saveSigFile(const std::string& path, const SigCorpus& corpus) {
    std::vector<uint8_t> b;
    b.insert(b.end(), kSigMagic, kSigMagic + 4);
    putU32(b, kSigVersion);
    if (corpus.sigs.size() > kMaxSigs)
        return Result<void>::failure("signature corpus: too many signatures");
    putU32(b, static_cast<uint32_t>(corpus.sigs.size()));
    for (const FuncSignature& s : corpus.sigs) {
        if (s.name.size() > kMaxNameLen || s.tokens.size() > kMaxTokensPerSig)
            return Result<void>::failure("signature: over serialization caps");
        b.push_back(static_cast<uint8_t>(s.arch));
        putU32(b, s.features);
        putU16(b, static_cast<uint16_t>(s.name.size()));
        b.insert(b.end(), s.name.begin(), s.name.end());
        putU32(b, static_cast<uint32_t>(s.tokens.size()));
        for (const std::string& t : s.tokens) {
            if (t.empty() || t.size() > kMaxTokenLen)
                return Result<void>::failure("signature: bad token");
            putU16(b, static_cast<uint16_t>(t.size()));
            b.insert(b.end(), t.begin(), t.end());
        }
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return Result<void>::failure("cannot write " + path);
    f.write(reinterpret_cast<const char*>(b.data()),
            static_cast<std::streamsize>(b.size()));
    if (!f) return Result<void>::failure("write failed: " + path);
    return Result<void>::success();
}

std::string sigCorpusToText(const SigCorpus& corpus) {
    std::ostringstream out;
    out << "DCSG 1\n";
    for (const FuncSignature& s : corpus.sigs) {
        out << "sig " << archTag(s.arch) << ' ' << s.features << ' '
            << s.name;
        for (const std::string& t : s.tokens) out << ' ' << t;
        out << '\n';
    }
    return out.str();
}

// ---------------------------------------------------------------------------
// Public: matching
// ---------------------------------------------------------------------------

namespace {

// LCS length over u64 token hashes. Two rolling rows; O(n*m) time,
// O(m) space. Inputs are capped by the caller (sig <= 512 effective
// tokens, func <= maxInsns).
size_t lcsLen(const std::vector<uint64_t>& a, const std::vector<uint64_t>& b) {
    if (a.empty() || b.empty()) return 0;
    // Ensure a is the shorter side for the row buffer.
    const std::vector<uint64_t>& x = a.size() <= b.size() ? a : b;
    const std::vector<uint64_t>& y = a.size() <= b.size() ? b : a;
    std::vector<uint32_t> prev(y.size() + 1, 0), cur(y.size() + 1, 0);
    for (size_t i = 1; i <= x.size(); ++i) {
        for (size_t j = 1; j <= y.size(); ++j) {
            if (x[i - 1] == y[j - 1])
                cur[j] = prev[j - 1] + 1;
            else
                cur[j] = std::max(prev[j], cur[j - 1]);
        }
        std::swap(prev, cur);
    }
    return prev[y.size()];
}

struct CandidateFunc {
    Addr addr = 0;
    Addr end = 0;
    std::string name;
};

}  // namespace

Result<std::vector<SigMatch>> matchSignatures(
    const ProgramView& view, const SigCorpus& corpus,
    const SigMatchOptions& opt) {
    const IArchBackend* backend = backendFor(view.arch());
    if (!backend)
        return Result<std::vector<SigMatch>>::failure(
            "no arch backend for signature matching");

    // ---- signatures: filter + hash + anchor index ----
    struct SigInfo {
        size_t corpusIndex = 0;
        std::vector<uint64_t> toks;   // effective (capped) token hashes
        size_t effLen = 0;
    };
    std::vector<SigInfo> infos;
    infos.reserve(corpus.sigs.size());
    // key -> sig indices sharing that anchor window
    std::unordered_map<uint64_t, std::vector<uint32_t>> index;
    index.reserve(corpus.sigs.size() * 8);

    constexpr size_t kSigCap = 512;  // effective tokens per sig in LCS
    for (size_t i = 0; i < corpus.sigs.size(); ++i) {
        const FuncSignature& s = corpus.sigs[i];
        if (s.arch != view.arch()) continue;
        if (s.tokens.size() < opt.minSigLen) continue;
        SigInfo info;
        info.corpusIndex = i;
        const size_t n = std::min(s.tokens.size(), kSigCap);
        info.effLen = n;
        info.toks.reserve(n);
        for (size_t t = 0; t < n; ++t) info.toks.push_back(hashToken(s.tokens[t]));
        const uint32_t idx = static_cast<uint32_t>(infos.size());
        infos.push_back(std::move(info));
        const SigInfo& stored = infos.back();
        if (stored.effLen >= 3) {
            for (size_t w = 0; w + 3 <= stored.effLen; ++w)
                index[hashWindow(stored.toks.data() + w, 3)].push_back(idx);
        } else {
            // Short sig (opt-in via minSigLen < 3): index the whole
            // sequence AND each token alone, so both contiguous and
            // scattered LCS alignments can surface as candidates.
            index[hashWindow(stored.toks.data(), stored.effLen)].push_back(idx);
            for (size_t t = 0; t < stored.effLen; ++t)
                index[hashWindow(stored.toks.data() + t, 1)].push_back(idx);
        }
    }
    if (infos.empty())
        return Result<std::vector<SigMatch>>::success({});

    // ---- candidate functions ----
    std::vector<CandidateFunc> funcs;
    std::unordered_set<Addr> seen;
    auto addFunc = [&](Addr addr, Addr size, const std::string& name) {
        if (addr == 0 || !seen.insert(addr).second) return;
        if (opt.maxFunctions != 0 && funcs.size() >= opt.maxFunctions) return;
        funcs.push_back({addr, size ? addr + size : 0, name});
    };
    for (const ElfSymbol* s : view.functions())
        addFunc(s->value, s->size, s->name);
    for (const ElfSymbol& s : view.discoveredSymbols())
        addFunc(s.value, s.size, s.name);

    std::vector<SigMatch> matches;
    std::vector<uint32_t> seenSig(infos.size(), 0);
    uint32_t stamp = 0;
    unsigned verifications = 0;

    for (const CandidateFunc& cf : funcs) {
        Addr end = cf.end;
        if (end == 0 || end <= cf.addr) {
            const Addr se = view.sectionEnd(cf.addr);
            end = se > cf.addr ? se : cf.addr;
        }
        auto tokens = extractSigTokens(view, *backend, cf.addr, end,
                                       opt.maxInsns, opt.stopAtReturn);
        if (!tokens.ok || tokens.value.empty()) continue;

        // Hash func tokens once.
        std::vector<uint64_t> ftoks;
        ftoks.reserve(tokens.value.size());
        for (const std::string& t : tokens.value)
            ftoks.push_back(hashToken(t));

        // Anchor lookups: 3-windows always; 1/2-windows only exist in the
        // index for sub-3-token sigs, so these queries are nearly free.
        ++stamp;
        std::vector<uint32_t> cand;
        const size_t fn = ftoks.size();
        for (size_t i = 0; i < fn; ++i) {
            auto probe = [&](size_t w) {
                if (i + w > fn) return;
                auto it = index.find(hashWindow(ftoks.data() + i, w));
                if (it == index.end()) return;
                for (uint32_t si : it->second)
                    if (seenSig[si] != stamp) {
                        seenSig[si] = stamp;
                        cand.push_back(si);
                    }
            };
            probe(3);
            if (opt.minSigLen < 3) { probe(2); probe(1); }
        }
        if (cand.empty()) continue;

        for (uint32_t si : cand) {
            if (verifications >= opt.maxVerifications) break;
            ++verifications;
            const SigInfo& sinfo = infos[si];
            const size_t lcs = lcsLen(sinfo.toks, ftoks);
            if (lcs == 0) continue;
            const double score =
                static_cast<double>(lcs) / static_cast<double>(sinfo.effLen);
            const double coverage =
                static_cast<double>(lcs) / static_cast<double>(fn);
            if (score < opt.minScore || coverage < opt.minCoverage) continue;
            SigMatch m;
            m.sigIndex = infos[si].corpusIndex;
            m.addr = cf.addr;
            m.funcName = cf.name;
            m.score = score;
            m.coverage = coverage;
            m.matchedTokens = lcs;
            m.sigTokens = sinfo.effLen;
            m.funcTokens = fn;
            matches.push_back(std::move(m));
        }
        if (verifications >= opt.maxVerifications) break;
    }

    std::stable_sort(matches.begin(), matches.end(),
                     [](const SigMatch& a, const SigMatch& b) {
                         if (a.score != b.score) return a.score > b.score;
                         if (a.coverage != b.coverage)
                             return a.coverage > b.coverage;
                         return a.addr < b.addr;
                     });
    if (matches.size() > opt.maxResults) matches.resize(opt.maxResults);
    return Result<std::vector<SigMatch>>::success(std::move(matches));
}

}  // namespace dc
