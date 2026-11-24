#include "dc/emit.hpp"

#include "dc/cfg.hpp"
#include "dc/passes.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <functional>
#include <iomanip>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

std::string hexDigits(uint32_t value) {
    std::ostringstream out;
    out << std::hex << value;
    return out.str();
}


// Printed name for a register: a DWARF parameter name when one was
// recovered for this function, else the ABI name.
std::string nameOfReg(uint32_t reg, const RegNames* names) {
    if (names) {
        const auto it = names->find(reg);
        if (it != names->end()) return it->second;
    }
    return regName(reg);
}

// CSR number carried in the Imm operand of a CsrRead/CsrAddr Un node.
uint32_t csrIndex(const ExprPtr& e) {
    return e && e->lhs && e->lhs->kind == Expr::Kind::Imm
               ? static_cast<uint32_t>(e->lhs->imm) & 0xfffu
               : 0;
}

// Lvalue spelling for a CSR: `csr_<name>` — a valid C identifier declared
// `static volatile uint32_t` at program scope by emitProgram. Unknown
// numbers keep the `csr_0xNNN` fallback.
std::string csrLvalue(uint32_t csr) {
    const std::string n = csrName(csr);
    if (n.rfind("csr_", 0) == 0) return n;
    return "csr_" + sanitizeName(n);
}

// Collects every CSR index referenced by CsrRead/CsrAddr nodes in an
// expression tree (lhs/rhs/selElse cover Bin/Un/Load/Select/Fma shapes).
void collectExprCsr(const ExprPtr& e, std::set<uint32_t>& out) {
    if (!e) return;
    if (e->kind == Expr::Kind::Un &&
        (e->unOp == UnOp::CsrRead || e->unOp == UnOp::CsrAddr))
        out.insert(csrIndex(e));
    collectExprCsr(e->lhs, out);
    collectExprCsr(e->rhs, out);
    collectExprCsr(e->selElse, out);
}

void collectStmtCsr(const Stmt& s, std::set<uint32_t>& out) {
    collectExprCsr(s.value, out);
    collectExprCsr(s.addr, out);
    collectExprCsr(s.callee, out);
    for (const auto& a : s.args) collectExprCsr(a, out);
}

void collectFnCsr(const Function& fn, std::set<uint32_t>& out) {
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) collectStmtCsr(s, out);
        const Terminator& t = b.term;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            collectExprCsr(e, out);
        for (const auto& a : t.tailArgs) collectExprCsr(a, out);
    }
}

// Small immediates stay decimal; larger ones (addresses, masks) print as hex.
std::string immText(int64_t value) {
    if (value >= -4095 && value <= 4095) return std::to_string(value);
    const bool neg = value < 0;
    const uint64_t magnitude = neg ? static_cast<uint64_t>(-(value + 1)) + 1 : static_cast<uint64_t>(value);
    // Hex literals with the top bit set are unsigned in C (`0x80000000` is
    // `unsigned int`), so `-0x80000000` negates an unsigned value — wrong
    // in signed compares/div/rem. Large negative magnitudes print decimal,
    // whose literals are always signed.
    if (neg && magnitude >
            static_cast<uint64_t>(std::numeric_limits<int32_t>::max()))
        return std::to_string(value);
    std::ostringstream out;
    out << (neg ? "-0x" : "0x") << std::hex << magnitude;
    return out.str();
}

// Scalar-object typing: an STT_OBJECT accessed only through absolute
// load/store addresses is emitted as a scalar when every such access hits
// the object's base with a single width equal to the object size.

void scanAccessExpr(const ExprPtr& e, const ElfFile& elf,
                    ObjectAccessWidths& widths) {
    if (!e) return;
    if (e->kind == Expr::Kind::Load && e->lhs && !e->fpSize &&
        e->lhs->kind == Expr::Kind::Imm) {
        const uint32_t a = static_cast<uint32_t>(e->lhs->imm);
        if (elf.objectAt(a)) {
            auto& ai = widths[a];
            ai.widths.insert(e->width);
            ai.loadSignExt.insert(e->signExt);
        }
    }
    scanAccessExpr(e->lhs, elf, widths);
    scanAccessExpr(e->rhs, elf, widths);
    scanAccessExpr(e->selElse, elf, widths);
}

void scanAccessStmt(const Stmt& s, const ElfFile& elf,
                    ObjectAccessWidths& widths) {
    switch (s.kind) {
        case StmtKind::Assign:
            scanAccessExpr(s.value, elf, widths);
            break;
        case StmtKind::Store:
            if (!s.fpSize && s.addr && s.addr->kind == Expr::Kind::Imm) {
                const uint32_t a = static_cast<uint32_t>(s.addr->imm);
                if (elf.objectAt(a)) widths[a].widths.insert(s.width);
            }
            scanAccessExpr(s.addr, elf, widths);
            scanAccessExpr(s.value, elf, widths);
            break;
        case StmtKind::Call:
            scanAccessExpr(s.callee, elf, widths);
            for (const auto& arg : s.args) scanAccessExpr(arg, elf, widths);
            break;
        case StmtKind::Syscall:
            break;
    }
}

void scanAccessTerm(const Terminator& t, const ElfFile& elf,
                    ObjectAccessWidths& widths) {
    scanAccessExpr(t.cond, elf, widths);
    scanAccessExpr(t.targetExpr, elf, widths);
    scanAccessExpr(t.retVal, elf, widths);
    scanAccessExpr(t.switchIndex, elf, widths);
    for (const auto& arg : t.tailArgs) scanAccessExpr(arg, elf, widths);
}

// True when every recorded load of the object's addresses is
// zero-extending (lbu/lhu) — stores carry no sign information, and an
// object with no surviving loads stays signed (conservative).
bool unsignedOnly(const ObjectAccessWidths& widths,
                  const std::vector<uint32_t>& addrs) {
    bool sawLoad = false;
    for (const uint32_t a : addrs) {
        const auto it = widths.find(a);
        if (it == widths.end()) continue;
        for (const bool s : it->second.loadSignExt) {
            sawLoad = true;
            if (s) return false;
        }
    }
    return sawLoad;
}

ScalarObjectMap scalarObjectTypes(const std::vector<Function>& functions,
                                  const ElfFile& elf,
                                  const ObjectAccessWidths* preFold) {
    ObjectAccessWidths widths;
    // Loads folded to file bytes by foldConstDataLoads leave no trace in the
    // IR; merge the records captured at fold time so read-only-data objects
    // still recover their element type.
    if (preFold) {
        for (const auto& [addr, ai] : *preFold) {
            auto& dst = widths[addr];
            dst.widths.insert(ai.widths.begin(), ai.widths.end());
            dst.loadSignExt.insert(ai.loadSignExt.begin(), ai.loadSignExt.end());
        }
    }
    for (const auto& fn : functions) {
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) scanAccessStmt(s, elf, widths);
            scanAccessTerm(b.term, elf, widths);
        }
    }
    // Group each absolute access address by its containing object.
    std::unordered_map<uint32_t, std::vector<uint32_t>> byObj;
    for (const auto& [addr, ws] : widths) {
        if (const ElfSymbol* o = elf.objectAt(addr)) byObj[o->value].push_back(addr);
    }
    ScalarObjectMap out;
    for (const auto& [base, addrs] : byObj) {
        const ElfSymbol* o = elf.objectAt(base);
        if (!o || o->value != base || addrs.empty()) continue;
        const std::string name = sanitizeName(o->name);
        // Scalar form: size 1/2/4, every access at the base with that width.
        if (o->size == 1 || o->size == 2 || o->size == 4) {
            bool ok = true;
            for (const uint32_t a : addrs) {
                if (a != base) { ok = false; break; }
                const auto& ws = widths[a].widths;
                if (ws.size() != 1 || *ws.begin() != o->size) { ok = false; break; }
            }
            if (ok) {
                const bool uns = unsignedOnly(widths, addrs);
                const char* type = o->size == 4 ? (uns ? "uint32_t" : "int32_t")
                                  : o->size == 2 ? (uns ? "uint16_t" : "int16_t")
                                  : (uns ? "uint8_t" : "int8_t");
                out[base] = {type, name, o->size};
                continue;
            }
        }
        // Typed-array form: every absolute access uses one element width
        // (2 or 4) at offsets that are multiples of it and inside the
        // object, and the size divides evenly — `int32_t arr[3]` instead of
        // `uint8_t arr[12]`.
        uint32_t w = 0;
        bool ok = true;
        for (const uint32_t a : addrs) {
            const auto& ws = widths[a].widths;
            if (ws.size() != 1) { ok = false; break; }
            const uint32_t aw = *ws.begin();
            if (aw != 2 && aw != 4) { ok = false; break; }
            if (w == 0) w = aw;
            else if (aw != w) { ok = false; break; }
            const uint32_t off = a - base;
            if (off % w ||
                static_cast<uint64_t>(a) + w >
                    static_cast<uint64_t>(base) + o->size) {
                ok = false;
                break;
            }
        }
        if (!ok || w == 0 || o->size % w != 0) continue;
        const uint32_t count = o->size / w;
        if (count < 2) continue;
        const bool uns = unsignedOnly(widths, addrs);
        out[base] = {w == 4 ? (uns ? "uint32_t" : "int32_t")
                           : (uns ? "uint16_t" : "int16_t"),
                     name, 0, true, w, count};
    }
    return out;
}

// Emits `text` as an escaped C string literal body (no surrounding quotes).
void appendCStringBody(std::string& out, std::string_view text) {
    for (const char ch : text) {
        const uint8_t c = static_cast<uint8_t>(ch);
        switch (c) {
            case 0: out += "\\000"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            case '\r': out += "\\r"; break;
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            default: out += static_cast<char>(c); break;
        }
    }
}

// ` /* "..." */` annotation for a use-site reference to a discovered
// string global: escaped like the declaration body, capped at 48 chars
// with an ellipsis, and omitted entirely when the body could contain a
// `*/` sequence that would terminate the comment early.
std::string stringComment(const ElfString& str) {
    constexpr size_t kMaxCommentLen = 48;
    std::string_view body = str.text;
    const bool truncated = body.size() > kMaxCommentLen;
    if (truncated) body = body.substr(0, kMaxCommentLen);
    std::string lit = "\"";
    appendCStringBody(lit, body);
    if (truncated) lit += "...";
    lit += "\"";
    if (lit.find("*/") != std::string::npos) return {};
    return " /* " + lit + " */";
}

std::string loadType(uint32_t width, bool signExt) {
    if (width == 1) return signExt ? "int8_t" : "uint8_t";
    if (width == 2) return signExt ? "int16_t" : "uint16_t";
    return signExt ? "int32_t" : "uint32_t";
}

// Per-register type names produced by inferRegTypes (M7).
using TypeMap = std::unordered_map<uint32_t, std::string>;

const char* kPtrType = "int32_t *";
const char* kBytePtrType = "uint8_t *";
const char* kShortPtrType = "uint16_t *";

std::string typeName(const TypeMap* types, uint32_t reg) {
    // FP registers always emit as double: single-precision values are held
    // exactly (float -> double is lossless) and .s ops cast back to float.
    if (rv::isFpReg(reg)) return "double";
    if (types) {
        const auto it = types->find(reg);
        if (it != types->end()) return it->second;
    }
    return "int32_t";
}

bool isPtrType(const std::string& t) {
    return t == kPtrType || t == kBytePtrType || t == kShortPtrType;
}

// Element size in bytes for a pointer type name (0 for non-pointers).
int ptrElemSize(const std::string& t) {
    if (t == kPtrType) return 4;
    if (t == kBytePtrType) return 1;
    if (t == kShortPtrType) return 2;
    return 0;
}

// Unsigned pointee scalar name for a pointer type (drives `*p` rendering).
const char* ptrPointee(const std::string& t) {
    const int es = ptrElemSize(t);
    if (es == 1) return "uint8_t";
    if (es == 2) return "uint16_t";
    if (es == 4) return "int32_t";
    return "int32_t";
}

// Pointer type an Add/Sub/Select expression prints as, mirroring
// ExprPrinter's emission rules: Add is pointer-typed iff exactly one
// operand is (ptr + ptr prints integer), Sub iff `ptr - int`, Select iff
// both arms share one pointer type. "" means the expression prints a
// non-pointer (or ambiguous) type. Used for return typing and for the
// intptr_t casts on composite pointer arithmetic.
std::string exprPtrType(const ExprPtr& e, const TypeMap* types, int depth = 0) {
    if (!e || depth > 8) return "";
    if (e->kind == Expr::Kind::Reg) {
        const std::string t = typeName(types, e->reg);
        return isPtrType(t) ? t : "";
    }
    if (e->kind == Expr::Kind::Select) {
        const std::string a = exprPtrType(e->rhs, types, depth + 1);
        const std::string b = exprPtrType(e->selElse, types, depth + 1);
        // `cond ? p : 0` (or an int arm routed through void*) keeps the
        // pointer arm's type — C gives the select that pointer type, so
        // pointer arithmetic on it must use that element size. Two
        // different pointer types are ambiguous ("").
        if (!a.empty() && !b.empty()) return a == b ? a : "";
        return a.empty() ? b : a;
    }
    if (e->kind != Expr::Kind::Bin) return "";
    const std::string lt = exprPtrType(e->lhs, types, depth + 1);
    const std::string rt = exprPtrType(e->rhs, types, depth + 1);
    const bool lp = !lt.empty(), rp = !rt.empty();
    if (e->binOp == BinOp::Add) return lp != rp ? (lp ? lt : rt) : "";
    if (e->binOp == BinOp::Sub) return lp && !rp ? lt : "";
    return "";
}

// Value-position address of a short NUL-terminated printable run in
// read-only data that string discovery skipped (its floor is 4 chars):
// referenced strings like "hi"/"yo" still deserve a literal. Requires
// the address to begin a run (previous byte non-printable or section
// start) so interior pointers keep the hex form.
std::string stringLiteralTextImpl(const ElfFile& elf, int64_t addr) {
    if (addr < 0 || addr > 0xFFFFFFFFll) return {};
    const uint32_t a = static_cast<uint32_t>(addr);
    constexpr uint32_t kShfWrite = 0x1, kShfAlloc = 0x2,
                       kShfExec = 0x4;
    constexpr uint32_t kShtNobits = 8;
    const auto isStrChar = [](uint8_t c) {
        return c == '\n' || c == '\t' || c == '\r' ||
               (c >= 0x20 && c <= 0x7e);
    };
    for (const auto& s : elf.sections()) {
        if (!(s.flags & kShfAlloc) || (s.flags & (kShfWrite | kShfExec)) ||
            s.type == kShtNobits || s.size == 0 ||
            a < s.addr || a >= s.addr + s.size)
            continue;
        const auto bytes = elf.view(s.addr, s.size);
        if (!bytes) continue;
        const size_t i = a - s.addr;
        if (i != 0 && isStrChar((*bytes)[i - 1])) continue;  // mid-run
        size_t j = i;
        while (j < bytes->size() && isStrChar((*bytes)[j]) &&
               j - i < 512)
            ++j;
        const size_t len = j - i;
        // Floor of 2: single printable bytes followed by NULs are
        // everywhere in binary data (a lone '*' in a word global), while
        // genuine 1-char literals are rare enough to keep hex form.
        if (len < 2 || len >= 512 || j >= bytes->size() ||
            (*bytes)[j] != 0)
            continue;
        std::string lit = "\"";
        appendCStringBody(lit, std::string_view(
            reinterpret_cast<const char*>(bytes->data() + i), len));
        lit += "\"";
        return lit;
    }
    return {};
}

// Function results keep pointer types: a register recovered as a pointer
// that reaches `return` genuinely returns a pointer (e.g. an advanced
// induction pointer), so `uint8_t * f(...)` is the honest signature.
std::string scalarType(const std::string& t) { return t; }

struct CalleeTypes;
// Forward declaration: defined after CalleeTypes below. Returns the FP
// type ("double"/"float") when every function exit forwards an FP call
// result (`return f(...)` to a float/double callee), else "".
std::string fpForwardRetType(const Function& fn, const ElfFile& elf,
                             CalleeTypes& ct);

// The return type follows the value actually returned. `return <reg>`
// yields that register's type — a scalar temp keeps the return scalar
// even when a0 is pointer-typed. A bare `return` yields a0. A complex
// retVal expr flows into a0's inferred type through the return
// pseudo-def, so a0's scalar type is the honest result — but a
// pointer-typed a0 cannot be the expr's value (the expr's reads would
// have vetoed candidacy only for a0 itself), so pointers collapse to
// int32_t there. Mixed return registers collapse conservatively.
std::string returnTypeName(const Function& fn, const TypeMap* types,
                           bool returnsValue, const ElfFile* elf = nullptr,
                           bool fpReturn = false, CalleeTypes* ct = nullptr) {
    if (!returnsValue) return "void";
    // FP returns carry the result in fa0 — always a double in this model
    // (single-precision values are held exactly in double; `.s` ops cast
    // back to float at use sites).
    if (fpReturn) return "double";
    // `return f(...)` forwarding an FP result: the callee's recovered
    // return type is the honest answer even though no fa0 def is visible.
    if (ct && elf) {
        const std::string fwd = fpForwardRetType(fn, *elf, *ct);
        if (!fwd.empty()) return fwd;
    }
    std::string ret;
    for (const auto& b : fn.blocks) {
        if (b.term.kind != TermKind::Return) continue;
        std::string t;
        if (b.term.retVal && b.term.retVal->kind == Expr::Kind::Reg) {
            t = typeName(types, b.term.retVal->reg);
        } else {
            t = typeName(types, rv::A0);
            if (b.term.retVal && isPtrType(t)) t = "int32_t";
            // `return "lit"` yields a pointer even though the folded retVal
            // bypassed a0's register typing entirely. Only when the Imm
            // prints as a literal: named objects/strings take the
            // `(intptr_t)(name)` value-object path instead, which stays an
            // integer expression — except discovered strings (`str_XXXX`),
            // which are char data and yield a byte pointer like a literal.
            if (elf && b.term.retVal &&
                b.term.retVal->kind == Expr::Kind::Imm) {
                const int64_t a = b.term.retVal->imm;
                const bool named =
                    a >= 0 && a <= 0xFFFFFFFFll &&
                    (elf->objectAt(static_cast<uint32_t>(a)) ||
                     elf->stringAt(static_cast<uint32_t>(a)));
                if (!named &&
                    !stringLiteralTextImpl(*elf, a).empty())
                    t = "uint8_t *";
                else if (named &&
                         elf->stringAt(static_cast<uint32_t>(a)))
                    t = "uint8_t *";
            }
            // Derived-pointer return: `return p + i` / `return p - i`
            // yields a pointer when exactly one operand is pointer-typed
            // (the IR add is byte arithmetic, spelled through intptr_t for
            // wide element types, so any pointer type round-trips). ptr+ptr
            // and ptr-ptr print integer results. exprPtrType mirrors the
            // printer's rules including composite operands.
            if (b.term.retVal && b.term.retVal->kind == Expr::Kind::Bin &&
                (b.term.retVal->binOp == BinOp::Add ||
                 b.term.retVal->binOp == BinOp::Sub)) {
                const std::string pt = exprPtrType(b.term.retVal, types);
                t = pt.empty() ? "int32_t" : pt;
            }
            // `return cond ? p : 0` prints pointer-typed — the function
            // must return the pointer type or the bare `return <expr>`
            // is a constraint violation.
            if (b.term.retVal && b.term.retVal->kind == Expr::Kind::Select) {
                const std::string pt = exprPtrType(b.term.retVal, types);
                if (!pt.empty()) t = pt;
            }
        }
        if (ret.empty()) ret = t;
        else if (ret != t) return "int32_t";
    }
    return ret.empty() ? "int32_t" : ret;
}

// Callee signature data recovered by running the full pipeline on the callee
// once and caching the result per target address. The same info feeds
// interprocedural type feedback and external prototype emission.
struct CalleeTypes {
    struct Info {
        bool ok = false;
        bool returnsValue = true;
        std::string retType = "int32_t";
        std::vector<std::string> params;
        std::unordered_map<uint32_t, std::string> regTypes;
        // Register-save-area + va_list walk detected: prototypes append
        // `...`. params keeps every live-in arg register so call arity is
        // unchanged.
        bool variadic = false;
    };

    std::unordered_map<uint32_t, Info> infos;
    // User --type overrides, applied on top of the inferred signature so
    // callers, prototypes, and interprocedural feedback all agree.
    const TypeOverrides* overrides = nullptr;
    // Recursion guard: info() feeds each callee its own interprocedural
    // feedback, which recursively queries this cache. A cyclic call graph
    // reports the in-progress callee as unknown — types lose precision but
    // never become wrong.
    std::unordered_set<uint32_t> active;

    const Info* info(const ElfFile& elf, uint32_t addr);

    const std::vector<std::string>* get(const ElfFile& elf, uint32_t addr) {
        return &info(elf, addr)->params;
    }

    // nullptr when the callee is unknown or returns void.
    const std::string* retType(const ElfFile& elf, uint32_t addr) {
        const Info* callee = info(elf, addr);
        if (!callee->ok || !callee->returnsValue) return nullptr;
        return &callee->retType;
    }
};

// `return f(...)` forwarding: returns "double" when every Return exit is a
// retResult call to a direct callee proven to return float/double — the FP
// result arrives in fa0 and is forwarded untouched. Any other exit shape
// (explicit retVal, non-call tail, void/unknown/int callee) yields "".
std::string fpForwardRetType(const Function& fn, const ElfFile& elf,
                             CalleeTypes& ct) {
    bool saw = false;
    for (const auto& b : fn.blocks) {
        if (b.term.kind != TermKind::Return) continue;
        if (b.term.retVal || b.term.retIsFp) return "";
        if (b.stmts.empty() || !b.stmts.back().retResult ||
            !b.stmts.back().callee ||
            b.stmts.back().callee->kind != Expr::Kind::Imm)
            return "";
        const CalleeTypes::Info* ci =
            ct.info(elf, static_cast<uint32_t>(b.stmts.back().callee->imm));
        if (!ci->ok || !ci->returnsValue ||
            (ci->retType != "double" && ci->retType != "float"))
            return "";
        saw = true;
    }
    // Canonical FP type: single-precision values are held in double.
    return saw ? std::string("double") : std::string();
}

// Direct-call targets of fn mapped to their recovered return type names.
std::unordered_map<uint32_t, std::string> callReturnsFor(
    const Function& fn, const ElfFile& elf, CalleeTypes& calleeTypes) {
    std::unordered_map<uint32_t, std::string> out;
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call && stmt.callee &&
                stmt.callee->kind == Expr::Kind::Imm) {
                const uint32_t addr = static_cast<uint32_t>(stmt.callee->imm);
                if (const std::string* rt = calleeTypes.retType(elf, addr)) {
                    out[addr] = *rt;
                }
            }
        }
    }
    return out;
}

// Direct-call targets of fn mapped to the callee's recovered parameter types
// keyed by ABI register — feeds inferRegTypes' argument-type feedback.
std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>>
callArgTypesFor(const Function& fn, const ElfFile& elf, CalleeTypes& calleeTypes) {
    std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>> out;
    std::unordered_set<uint32_t> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const auto noteCallee = [&](uint32_t addr) {
        if (!addr) return;
        const CalleeTypes::Info* callee = calleeTypes.info(elf, addr);
        if (callee->ok) out[addr] = callee->regTypes;
    };
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call && stmt.callee &&
                stmt.callee->kind == Expr::Kind::Imm) {
                noteCallee(static_cast<uint32_t>(stmt.callee->imm));
            }
        }
        // Tail calls and conditional tail calls carry the same argument
        // contract as Call statements (inferRegTypes mirrors this check).
        const Terminator& t = block.term;
        if (t.kind == TermKind::TailCall) {
            noteCallee(t.target);
        } else if (t.kind == TermKind::CondJump &&
                   (t.argCount >= 0 || !blockStarts.count(t.target))) {
            noteCallee(t.target);
        }
    }
    return out;
}

// Speculative SSA-version splitting for dual-use registers: keep the split
// only when it recovers more pointer types — or, at equal pointer count,
// reveals a scalar returned version (`str_len`'s counter separating from
// the pointer param). Shared by emitProgram's prototype pass,
// emitFunction's body pass, and CalleeTypes::info so callers, prototypes,
// and bodies all derive signatures from the same IR shape.
void speculativeSplitRegVersions(
    Function& fn, const ElfFile& elf,
    const std::unordered_map<uint32_t, std::string>* callReturns,
    const std::unordered_map<uint32_t,
        std::unordered_map<uint32_t, std::string>>* callParams) {
    const auto ptrCount = [](const std::unordered_map<uint32_t, std::string>& types) {
        size_t n = 0;
        for (const auto& kv : types)
            if (kv.second.find('*') != std::string::npos) ++n;
        return n;
    };
    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, callReturns, callParams, &blocked);
    if (blocked.empty()) return;
    const auto typesBefore = inferRegTypes(fn, callReturns, callParams);
    const size_t before = ptrCount(typesBefore);
    Function split = fn;
    splitRegVersions(split, blocked, analyzeSignature(split).fpReturn);
    const auto typesAfter = inferRegTypes(split, callReturns, callParams);
    const size_t after = ptrCount(typesAfter);
    bool keep = after > before;
    if (!keep && after == before) {
        const Signature sig = analyzeSignature(fn);
        const bool retPtrBefore = sig.returnsValue &&
            returnTypeName(fn, &typesBefore, true, &elf).find('*') !=
                std::string::npos;
        const bool retPtrAfter = sig.returnsValue &&
            returnTypeName(split, &typesAfter, true, &elf).find('*') !=
                std::string::npos;
        keep = retPtrBefore && !retPtrAfter;
    }
    if (keep) {
        fn = std::move(split);
        coalescePseudoRegs(fn, callReturns, callParams);
    }
}

const CalleeTypes::Info* CalleeTypes::info(const ElfFile& elf, uint32_t addr) {
    const auto it = infos.find(addr);
    if (it != infos.end()) return &it->second;
    if (!active.insert(addr).second) {
        static const Info unknown;
        return &unknown;
    }
    Info result;
    if (const ElfSymbol* sym = elf.functionAt(addr)) {
        if (sym->value == addr) {
            std::string error;
            if (auto fn = buildFunction(elf, *sym, error)) {
                resolveIndirectCallTargets(*fn, elf);
                prepareCalls(*fn, elf);
                simplifyFunction(*fn);
                foldConstDataLoads(*fn, elf);
                recoverFrame(*fn);
                // Match emitProgram's signature-relevant transforms so the
                // cached signature agrees with the emitted prototype/body:
                // CSE and tail-call folding run there before type analysis.
                eliminateCommonSubexprs(*fn);
                eliminateCrossBlockCse(*fn);
                foldTailCallArgs(*fn);
                // Feed the callee its own interprocedural feedback so types
                // propagate through multi-hop call chains: this callee's
                // param types can depend on the param types of ITS callees,
                // which this same cache resolves recursively.
                auto callReturns = callReturnsFor(*fn, elf, *this);
                auto callParams = callArgTypesFor(*fn, elf, *this);
                speculativeSplitRegVersions(*fn, elf, &callReturns, &callParams);
                const Signature sig = analyzeSignature(*fn);
                const auto types =
                    inferRegTypes(*fn, &callReturns, &callParams);
                result.ok = true;
                result.returnsValue = sig.returnsValue;
                result.variadic = sig.variadic;
                // sret: the hidden pointer arrives in a0 and comes back in
                // a0 — report void so call sites drop the `a0 =` assignment.
                // A --type/DWARF override applied below still wins.
                if (!overrides || overrides->find(addr) == overrides->end()) {
                    if (detectSretReturn(*fn, sig, &types))
                        result.returnsValue = false;
                }
                result.retType = result.returnsValue
                                     ? returnTypeName(*fn, &types, true, &elf,
                                                      sig.fpReturn, this)
                                     : std::string("void");
                for (uint32_t r : sig.params) {
                    const auto t = types.find(r);
                    // FP registers always emit as double regardless of the
                    // scalar lattice (which only models integer types).
                    const std::string pt = rv::isFpReg(r)
                        ? std::string("double")
                        : (t != types.end() ? t->second
                                            : std::string("int32_t"));
                    result.regTypes[r] = pt;
                    result.params.push_back(pt);
                }
            }
        }
    }
    if (overrides) {
        if (const auto it = overrides->find(addr); it != overrides->end()) {
            const SigOverride& o = it->second;
            result.ok = true;
            result.returnsValue = o.returnsValue;
            if (o.hasRetType) result.retType = scalarType(o.retType);
            if (o.hasParams) {
                result.params.clear();
                result.regTypes.clear();
                for (size_t i = 0; i < o.params.size() && i < 8; ++i) {
                    result.params.push_back(o.params[i]);
                    result.regTypes[rv::A0 + static_cast<uint32_t>(i)] = o.params[i];
                }
                // An authoritative parameter list replaces inference —
                // including the variadic marker.
                result.variadic = false;
            }
        }
    }
    active.erase(addr);
    return &infos.emplace(addr, std::move(result)).first->second;
}

int precedenceOf(BinOp op) {
    switch (op) {
        case BinOp::Mul:
        case BinOp::MulH:
        case BinOp::MulHSU:
        case BinOp::MulHU:
        case BinOp::Div:
        case BinOp::DivU:
        case BinOp::Rem:
        case BinOp::RemU:
            return 80;
        case BinOp::Add:
        case BinOp::Sub:
            return 70;
        case BinOp::Shl:
        case BinOp::Shr:
        case BinOp::Sar:
            return 60;
        case BinOp::Lt:
        case BinOp::Le:
        case BinOp::Gt:
        case BinOp::Ge:
        case BinOp::LtU:
        case BinOp::LeU:
        case BinOp::GtU:
        case BinOp::GeU:
            return 50;
        case BinOp::Eq:
        case BinOp::Ne:
            return 40;
        case BinOp::And:
            return 35;
        case BinOp::Xor:
            return 34;
        case BinOp::Or:
            return 33;
        // FP ops are printed before this table is consulted (isFpBinOp
        // branch above) and always use fully-parenthesized/helper forms;
        // 100 keeps them atomic if a future path does query them.
        case BinOp::FAddS: case BinOp::FSubS:
        case BinOp::FMulS: case BinOp::FDivS:
        case BinOp::FMinS: case BinOp::FMaxS:
        case BinOp::FSGnjS: case BinOp::FSGnjnS: case BinOp::FSGnjxS:
        case BinOp::FEqS: case BinOp::FLtS: case BinOp::FLeS:
        case BinOp::FAddD: case BinOp::FSubD:
        case BinOp::FMulD: case BinOp::FDivD:
        case BinOp::FMinD: case BinOp::FMaxD:
        case BinOp::FSGnjD: case BinOp::FSGnjnD: case BinOp::FSGnjxD:
        case BinOp::FEqD: case BinOp::FLtD: case BinOp::FLeD:
            return 100;
        // dc_clmul* helper calls print before precedenceOf is consulted;
        // 100 keeps them atomic if a future path does query them.
        case BinOp::Clmul: case BinOp::ClmulH: case BinOp::ClmulR:
            return 100;
    }
    return 100;
}

// ---- Aggregate (struct) recovery -----------------------------------------
// Loads/stores through one base register at constant byte offsets are
// printed as `((struct S_<reg> *)base)->f_<off>` instead of raw
// `*(type *)(base + off)` arithmetic. The synthesized struct declares
// explicit byte padding so offsetof() reproduces the machine layout
// exactly; it is emitted block-scope inside the function body, so names
// cannot collide across functions.

struct StructField {
    int64_t offset = 0;
    std::string ctype;
    int width = 4;
    std::string name;  // DWARF member name; empty prints f_<offset>
};

// Bitfield member inside a synthesized aggregate: a contiguous bit range
// [lo, hi] (inclusive) of the container word at `offset`.
struct BitfieldMember {
    int lo = 0;
    int hi = 0;
    std::string name;
    std::string ctype;  // declarator type; empty uses the group container type
};

struct BitfieldGroup {
    int64_t offset = 0;    // container byte offset within the struct
    int widthBytes = 4;    // container width (the replaced field's width)
    std::vector<BitfieldMember> members;  // sorted by lo, non-overlapping
    // True when any member was proven sign-extending (arithmetic-shift
    // extract idiom): fillers then use the signed container type so the
    // whole bitfield run shares one declarator signedness class.
    bool hasSigned = false;
};

// A register whose single definition is `r = *addr` and whose every use is
// provably positioned after that definition with no intervening memory
// write: the container word may be re-read through a bitfield member at
// each use site while the register keeps the raw load for plain uses.
// Maps temp register -> the defining Load expression.
using LoadTempMap = std::unordered_map<uint32_t, ExprPtr>;

struct StructDef {
    std::string name;
    std::vector<StructField> fields;  // sorted by offset, non-overlapping
    // Bitfield groups recovered from mask/shift idioms: each replaces the
    // byte field that used to sit at `offset` (that field is removed from
    // `fields`). Members are sorted by lo and never overlap.
    std::vector<BitfieldGroup> bitfields;
    // DWARF-declared bitfield members (StructMemberOverride entries with
    // bitSize > 0) inside this aggregate. recoverBitfields prefers these
    // real names/types over synthesized `f_bLo_Hi` names when a container
    // field's accesses are all bitfield idioms.
    std::vector<StructMemberOverride> dwarfBits;
    // Qualified load temps whose container load targets THIS base
    // register's fields (see LoadTempMap). Stored per-struct so the
    // ExprPrinter — which only receives the StructMap — can resolve
    // `Reg -> Load` for extract/insert idiom matching without signature
    // changes. Maps are disjoint across structs (a temp has one load).
    LoadTempMap loadTemps;
    // Frame-slot (stack object) aggregate synthesized by the frame
    // bitfield pass: accesses through `reg + frameAnchor + group.offset`
    // (e.g. `s0 - 20` -> reg=s0, frameAnchor=-20) print as bitfield member
    // accesses on `struct S_frame_<reg>_<anchor>`. `frameAnchor` is the
    // byte delta of the struct base relative to `reg`; bitfield group
    // offsets are rebased to it (always >= 0). Register-recovered structs
    // leave both at their defaults (isFrame=false, frameAnchor=0).
    bool isFrame = false;
    int64_t frameAnchor = 0;
};

using StructMap = std::unordered_map<uint32_t, StructDef>;

// Read-only resolver for load temps, usable both by the recovery scan
// (flat per-function map) and the emitter (per-StructDef maps).
struct BitTempLookup {
    const LoadTempMap* flat = nullptr;
    const StructMap* byStruct = nullptr;
    const ExprPtr* operator()(uint32_t reg) const {
        if (flat) {
            const auto it = flat->find(reg);
            return it == flat->end() ? nullptr : &it->second;
        }
        if (byStruct) {
            for (const auto& [base, sd] : *byStruct) {
                const auto it = sd.loadTemps.find(reg);
                if (it != sd.loadTemps.end()) return &it->second;
            }
        }
        return nullptr;
    }
};

// Bit width in bits of a canonical integer type name (0 when not a plain
// integer type — pointers, floats, aggregates).
int ctypeBitWidth(const std::string& t) {
    if (t == "int8_t" || t == "uint8_t") return 8;
    if (t == "int16_t" || t == "uint16_t") return 16;
    if (t == "int32_t" || t == "uint32_t") return 32;
    return 0;
}

// Declarator type for a DWARF bitfield member: keeps the DWARF signedness
// when the canonical type is wide enough for `bits`, else widens to the
// smallest unsigned type that fits. Returns "" when `bits` exceeds 32 —
// the canonical vocabulary has no wider integer type.
std::string bitfieldCtype(const std::string& t, int bits) {
    if (bits <= 0 || bits > 32) return {};
    if (!t.empty() && ctypeBitWidth(t) >= bits) return t;
    if (bits <= 8) return "uint8_t";
    if (bits <= 16) return "uint16_t";
    return "uint32_t";
}

// Heuristic stack-aggregate recovery for stripped binaries: recoverFrame
// promotes each word-sized stack slot to a pseudo-register (0x100 + byte
// depth, printed `local_N`). A run of at least two slots at consecutive
// 4-byte depths is very likely one aggregate local, so the member registers
// are renamed to `s.f_<off>` and declared as fields of a packed struct
// instead of unrelated `local_N` scalars. Offsets are relative to the
// cluster's highest slot (smallest depth).
struct FrameStructMember {
    uint32_t reg = 0;
    int64_t off = 0;
    std::string ctype;
    std::string name;  // f_<off>
};
struct FrameStructDef {
    std::string tag;
    std::string var;
    std::vector<FrameStructMember> members;  // sorted by off
};

// recoverFrame's promoted stack-slot pseudo-register range
// (passes.cpp SLOT_REG_BASE=0x100 + FRAME_BUDGET=1024): 0x101..0x500.
// Mirrors the range recoverConstInitRegions' SlotAssigns detection uses.
bool isFrameSlotPseudoReg(uint32_t r) {
    return r > 0x100 && r <= 0x100 + 1024;
}

// Defined below with the other aggregate helpers; forward-declared so the
// bitfield matchers can resolve field accesses.
bool constOffsetAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     int64_t& off, int depth = 0);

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

struct BitExtract {
    ExprPtr load;        // container Load node
    int lo = 0, hi = 0;  // inclusive bit range within the container word
    // True when the idiom sign-extends (arithmetic-shift pair): the
    // extracted value is the signed interpretation of bits [lo, hi].
    // Only the [0, 31-s] `Sar(Shl(x, s), s)` form is recognized; it
    // always has lo == 0.
    bool signExt = false;
};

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
                                           const BitTempLookup* temps =
                                               nullptr) {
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

struct BitInsert {
    ExprPtr load;      // preserve-side Load (same address as the store)
    ExprPtr value;     // source value before masking/shifting
    int lo = 0, hi = 0;  // inclusive bit range within the container word
};

// Shape of the "inserted bits" side of a bitfield store, before the
// preserve mask is taken into account.
struct InsertShape {
    int n = 0;             // destination bit position
    ExprPtr value;         // value before the position shift
    bool hasAndMask = false;
    uint32_t andMask = 0;  // mask applied after the shift (or at n == 0)
};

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
                  const BitTempLookup* temps, int depth = 0) {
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
                                        const BitTempLookup* temps =
                                            nullptr) {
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
                   uint32_t width, uint32_t& baseOut, int64_t& offOut) {
    if (!addr) return false;
    uint32_t base = 0;
    bool baseSet = false;
    int64_t off = 0;
    if (!constOffsetAddr(addr, base, baseSet, off) || !baseSet || off < 0)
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
                       uint32_t& regOut, int64_t& deltaOut) {
    if (!addr || (width != 1 && width != 2 && width != 4)) return false;
    uint32_t base = 0;
    bool baseSet = false;
    int64_t off = 0;
    if (!constOffsetAddr(addr, base, baseSet, off) || !baseSet ||
        off < -4096 || off > 4096)
        return false;
    const auto it = structs.find(base);
    if (it != structs.end() && !it->second.isFrame) return false;
    if (slots && base == rv::S0) {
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

// Accumulated evidence for one observed bit range [lo, hi]: whether an
// insert idiom writes it, and which extension behavior extracts proved
// (0 = none yet, 1 = zero-extending, 2 = sign-extending). A range seen
// with BOTH extension behaviors cannot be modeled by one member.
struct BitRangeAcc {
    bool insert = false;
    int sign = 0;
};

// Per-offset access classification for bitfield recovery: `plain` marks
// any load/store that is not part of a recognized idiom (disqualifies the
// offset); `tempDef` marks the defining load of a qualified load temp —
// its plain uses ride on the register, so the single raw load it prints
// is the split-temp case rather than an unrelated whole-word access.
// `bad` marks an idiom access whose bit range cannot be modeled.
struct BitfieldScan {
    struct OffInfo {
        bool plain = false;
        bool tempDef = false;
        bool bad = false;
        // Container access width in bytes (frame candidates only — record
        // sites call noteFrameWidth). A second width at the same
        // (reg, delta) marks the entry bad: the container is ambiguous.
        int width = 0;
        std::map<std::pair<int, int>, BitRangeAcc> ranges;
    };
    std::unordered_map<uint32_t, std::map<int64_t, OffInfo>> byBase;
};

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
                      const FrameSlots* slots, int depth = 0) {
    if (!e || depth > 24) return;
    if (e->kind == Expr::Kind::Bin) {
        if (auto ex = matchBitExtract(e, temps)) {
            uint32_t base = 0;
            int64_t off = 0;
            bool hit = false, frame = false;
            if (structFieldAt(structs, ex->load->lhs, ex->load->width,
                              base, off)) {
                hit = true;
            } else if (!ex->load->fpSize &&
                       frameContainerKey(structs, slots, ex->load->lhs,
                                         ex->load->width, base, off)) {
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
                                 slots, depth + 1);
                return;
            }
        }
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1);
        scanBitfieldExpr(e->rhs, structs, scan, temps, slots, depth + 1);
        return;
    }
    if (e->kind == Expr::Kind::Un) {
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1);
        return;
    }
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma) {
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1);
        scanBitfieldExpr(e->rhs, structs, scan, temps, slots, depth + 1);
        scanBitfieldExpr(e->selElse, structs, scan, temps, slots, depth + 1);
        return;
    }
    if (e->kind == Expr::Kind::Load) {
        uint32_t base = 0;
        int64_t off = 0;
        if (structFieldAt(structs, e->lhs, e->width, base, off)) {
            scan.byBase[base][off].plain = true;
        } else if (!e->fpSize &&
                   frameContainerKey(structs, slots, e->lhs, e->width,
                                     base, off)) {
            auto& oi = scan.byBase[base][off];
            noteFrameWidth(oi, e->width);
            oi.plain = true;
        }
        scanBitfieldExpr(e->lhs, structs, scan, temps, slots, depth + 1);
        return;
    }
}

void scanBitfieldStmt(const Stmt& stmt, StructMap& structs,
                      BitfieldScan& scan, const BitTempLookup* temps,
                      const FrameSlots* slots) {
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
                                      stmt.value->width, base, off)) {
                        hit = true;
                    } else if (!stmt.value->fpSize &&
                               frameContainerKey(structs, slots,
                                                 stmt.value->lhs,
                                                 stmt.value->width,
                                                 base, off)) {
                        hit = true;
                        frame = true;
                    }
                    if (hit) {
                        auto& oi = scan.byBase[base][off];
                        if (frame)
                            noteFrameWidth(oi, stmt.value->width);
                        oi.tempDef = true;
                        scanBitfieldExpr(stmt.value->lhs, structs, scan,
                                         temps, slots);
                        break;
                    }
                }
            }
            scanBitfieldExpr(stmt.value, structs, scan, temps, slots);
            break;
        }
        case StmtKind::Store: {
            bool consumed = false;
            if (!stmt.atomic && !stmt.fpSize && stmt.width >= 1 &&
                stmt.width <= 4 &&
                !(stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                  stmt.addr->unOp == UnOp::CsrAddr)) {
                if (auto ins = matchBitInsert(stmt.value, stmt.addr,
                                              stmt.width, temps)) {
                    uint32_t base = 0;
                    int64_t off = 0;
                    bool hit = false, frame = false;
                    if (structFieldAt(structs, ins->load->lhs,
                                      ins->load->width, base, off)) {
                        hit = true;
                    } else if (!ins->load->fpSize &&
                               frameContainerKey(structs, slots,
                                                 ins->load->lhs,
                                                 ins->load->width,
                                                 base, off)) {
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
                                         slots);
                        scanBitfieldExpr(ins->load->lhs, structs, scan,
                                         temps, slots);
                        consumed = true;
                    }
                }
            }
            if (!consumed) {
                uint32_t base = 0;
                int64_t off = 0;
                if (structFieldAt(structs, stmt.addr, stmt.width, base,
                                  off)) {
                    scan.byBase[base][off].plain = true;
                } else if (!stmt.fpSize &&
                           frameContainerKey(structs, slots, stmt.addr,
                                             stmt.width, base, off)) {
                    auto& oi = scan.byBase[base][off];
                    noteFrameWidth(oi, stmt.width);
                    oi.plain = true;
                }
                scanBitfieldExpr(stmt.addr, structs, scan, temps, slots);
                scanBitfieldExpr(stmt.value, structs, scan, temps, slots);
            }
            break;
        }
        case StmtKind::Call:
            scanBitfieldExpr(stmt.callee, structs, scan, temps, slots);
            for (const auto& a : stmt.args)
                scanBitfieldExpr(a, structs, scan, temps, slots);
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
                      std::vector<std::pair<int, int>>& out, int depth = 0) {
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
bool exprMentionsReg(const ExprPtr& e, uint32_t reg, int depth = 0) {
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
                     const BitTempLookup& lookup, int depth = 0) {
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
            if (!stmt.atomic && !stmt.fpSize && stmt.width >= 1 &&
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
                             const FrameSlots* slots) {
    LoadTempMap temps;
    // Pass 1: definition counts (collectStmtDefs models Assign dst plus
    // call/syscall register clobbers) and the single Assign-of-Load shape.
    std::unordered_map<uint32_t, int> defCount;
    std::unordered_map<uint32_t, std::pair<int, int>> loadDef;  // reg -> (block, stmt)
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        const auto& blk = fn.blocks[b];
        for (size_t i = 0; i < blk.stmts.size(); ++i) {
            const Stmt& s = blk.stmts[i];
            if (s.kind == StmtKind::Assign && s.dst != rv::X0 &&
                s.dst != rv::SP && !rv::isFpReg(s.dst) && s.value &&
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
        if (structFieldAt(structs, load->lhs, load->width, base, off)) {
            target = &structs[base];
        } else {
            uint32_t fb = 0;
            int64_t fd = 0;
            if (!frameContainerKey(structs, slots, load->lhs, load->width,
                                   fb, fd))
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

// Container declarator types for bitfield groups.
std::string unsignedContainerCtype(int widthBytes) {
    return widthBytes == 1 ? "uint8_t" : widthBytes == 2 ? "uint16_t"
                                                        : "uint32_t";
}
std::string signedContainerCtype(int widthBytes) {
    return widthBytes == 1 ? "int8_t" : widthBytes == 2 ? "int16_t"
                                                      : "int32_t";
}
bool isSignedIntCtype(const std::string& t) {
    return t == "int8_t" || t == "int16_t" || t == "int32_t";
}

// Rewrites recovered aggregates whose every access at a field offset is a
// mask/shift bitfield idiom: the byte field is replaced by bitfield
// members. Runs on the final IR inside emitFunction, after recoverStructs.
void buildFrameBitfieldGroups(BitfieldScan& scan, StructMap& structs);
void recoverBitfields(const Function& fn, StructMap& structs,
                      const FrameSlots* slots) {
    const LoadTempMap temps = collectLoadTemps(fn, structs, slots);
    const BitTempLookup tlookup{&temps, nullptr};
    BitfieldScan scan;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts)
            scanBitfieldStmt(s, structs, scan, &tlookup, slots);
        const Terminator& t = b.term;
        for (const ExprPtr& e :
             {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            scanBitfieldExpr(e, structs, scan, &tlookup, slots);
        for (const auto& a : t.tailArgs)
            scanBitfieldExpr(a, structs, scan, &tlookup, slots);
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

// Byte size a member's declared type occupies inside the packed struct —
// used only for padding so offsetof() stays honest for narrow field types.
int frameFieldSize(const std::string& t) {
    if (!t.empty() && t.back() == '*') return 4;
    if (t.find("16") != std::string::npos) return 2;
    if (t.find('8') != std::string::npos) return 1;
    return 4;
}

// Decompose `base + const` where base is a single register: Add/Sub with
// immediates only and exactly one register leaf. Returns false for indexed
// or multi-register shapes.
bool constOffsetAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     int64_t& off, int depth) {
    if (!e || depth > 16) return false;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == rv::X0 || baseSet) return false;
            base = e->reg;
            baseSet = true;
            return true;
        case Expr::Kind::Imm:
            off += e->imm;
            return true;
        case Expr::Kind::Bin: {
            if (e->binOp == BinOp::Add)
                return constOffsetAddr(e->lhs, base, baseSet, off, depth + 1) &&
                       constOffsetAddr(e->rhs, base, baseSet, off, depth + 1);
            if (e->binOp == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm) {
                if (!constOffsetAddr(e->lhs, base, baseSet, off, depth + 1))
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

// Per-offset access record: a field is only emitted when every access at
// that offset agrees on width (and sign for loads).
struct OffsetAccess {
    std::set<std::pair<int, bool>> loadKinds;  // (width, signExt)
    std::set<int> storeWidths;
};

using OffsetMap = std::map<int64_t, OffsetAccess>;
using AccessTable = std::unordered_map<uint32_t, OffsetMap>;

void noteConstAccess(const ExprPtr& addr, AccessTable& acc, bool isStore,
                     uint32_t storeWidth = 0) {
    uint32_t base = 0;
    bool baseSet = false;
    int64_t off = 0;
    if (!constOffsetAddr(addr, base, baseSet, off) || !baseSet || off < 0 ||
        off > 4096)
        return;
    auto& slot = acc[base][off];
    if (isStore)
        slot.storeWidths.insert(static_cast<int>(storeWidth));
}

void collectExprAccesses(const ExprPtr& e, AccessTable& acc, int depth = 0) {
    if (!e || depth > 24) return;
    if (e->kind == Expr::Kind::Load) {
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (constOffsetAddr(e->lhs, base, baseSet, off) && baseSet && off >= 0 &&
            off <= 4096) {
            acc[base][off].loadKinds.emplace(static_cast<int>(e->width), e->signExt);
        }
        collectExprAccesses(e->lhs, acc, depth + 1);
        return;
    }
    if (e->kind == Expr::Kind::Bin || e->kind == Expr::Kind::Select ||
        e->kind == Expr::Kind::Fma) {
        collectExprAccesses(e->lhs, acc, depth + 1);
        collectExprAccesses(e->rhs, acc, depth + 1);
        if (e->kind != Expr::Kind::Bin)
            collectExprAccesses(e->selElse, acc, depth + 1);
    } else if (e->kind == Expr::Kind::Un) {
        collectExprAccesses(e->lhs, acc, depth + 1);
    }
}

void collectStmtAccesses(const Stmt& stmt, AccessTable& acc) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            collectExprAccesses(stmt.value, acc);
            break;
        case StmtKind::Store:
            // lr.w only reads; sc.w/AMOs do write (conditionally for sc.w,
            // which still counts as a potential store access).
            if (!stmt.atomic || stmt.atomicOp != AtomicOp::Lr)
                noteConstAccess(stmt.addr, acc, true, stmt.width);
            collectExprAccesses(stmt.value, acc);
            break;
        case StmtKind::Call:
            collectExprAccesses(stmt.callee, acc);
            for (const auto& a : stmt.args) collectExprAccesses(a, acc);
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
                        const std::unordered_map<uint32_t, StructOverride>* ov =
                            nullptr) {
    AccessTable acc;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) collectStmtAccesses(s, acc);
        collectExprAccesses(b.term.cond, acc);
        collectExprAccesses(b.term.targetExpr, acc);
        collectExprAccesses(b.term.switchIndex, acc);
        collectExprAccesses(b.term.retVal, acc);
        for (const auto& a : b.term.tailArgs) collectExprAccesses(a, acc);
    }

    StructMap out;
    for (auto& [reg, offs] : acc) {
        const StructOverride* sov = nullptr;
        if (ov) {
            const auto oit = ov->find(reg);
            if (oit != ov->end()) sov = &oit->second;
        }
        struct Cand {
            int64_t off;
            int width;
            std::string ctype;
        };
        std::vector<Cand> cands;
        for (auto& [off, info] : offs) {
            int width = 0;
            std::string ctype;
            bool ok = true;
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
            if (!ok || (width != 1 && width != 2 && width != 4)) continue;
            for (int sw : info.storeWidths) {
                if (sw != width) { ok = false; break; }
            }
            if (ok) cands.push_back({off, width, ctype});
        }
        if (cands.size() < 2) continue;
        std::sort(cands.begin(), cands.end(),
                  [](const Cand& a, const Cand& b) { return a.off < b.off; });
        // Reject overlapping field intervals (e.g. lw@4 beside lh@6).
        int64_t cursor = -1;
        bool overlap = false;
        for (const auto& c : cands) {
            if (c.off < cursor) { overlap = true; break; }
            cursor = c.off + c.width;
        }
        if (overlap) continue;
        // Uniform element-indexing pattern: `a1[i]`/`a1[0]` already expresses
        // it when every field matches the pointer's element size and stays
        // element-aligned. Scalar (non-pointer) bases never qualify. A DWARF
        // aggregate override overrides this: `p->x`/`p->y` beats `p[0]`/`p[1]`.
        const int elem = ptrElemSize(typeName(types, reg));
        bool uniform = elem > 0;
        for (const auto& c : cands) {
            if (c.width != elem || c.off % elem != 0) uniform = false;
        }
        if (uniform && !sov) continue;

        StructDef sd;
        sd.name = sov && !sov->name.empty() ? sanitizeName(sov->name)
                                          : "S_" + regName(reg);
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
        out.emplace(reg, std::move(sd));
    }
    // Two parameter registers may share one DWARF struct type; identical
    // block-scope redefinitions would not compile, so suffix collisions.
    {
        std::unordered_map<std::string, int> nameCount;
        for (const auto& [reg, sd] : out) ++nameCount[sd.name];
        for (auto& [reg, sd] : out) {
            if (nameCount[sd.name] > 1) sd.name += "_" + regName(reg);
        }
    }
    return out;
}

// Render an FImm constant as a C floating literal. Uses %.*g with
// round-trip precision (FLT_DIG/DBL_DIG); inf/NaN map to builtins.
std::string fpImmText(int64_t bits, uint32_t width) {
    const double d = dc::fp::bitsToDouble(bits, width);
    char buf[64];
    if (std::isnan(d)) {
        // Bit-exact NaN: __builtin_nan*() collapses every payload to the
        // canonical quiet NaN and loses the sign — fmv.x observations and
        // NaN-payload comparisons would change. dc_u32f/dc_u64d preserve
        // the raw bits (helpers are emitted whenever FP code exists).
        if (width == 4) {
            std::snprintf(buf, sizeof(buf), "dc_u32f(0x%08xu)",
                          static_cast<uint32_t>(bits));
        } else {
            std::snprintf(buf, sizeof(buf), "dc_u64d(0x%016llxu)",
                          static_cast<unsigned long long>(
                              static_cast<uint64_t>(bits)));
        }
        return buf;
    }
    if (std::isinf(d)) {
        const char* base = width == 4 ? "__builtin_inff()" : "__builtin_inf()";
        if (d < 0) return "-(" + std::string(base) + ")";
        return base;
    }
    std::snprintf(buf, sizeof(buf), "%.*g", width == 4 ? 9 : 17, d);
    std::string s = buf;
    // %g emits "5"/"-0" for integral values — not a valid floating literal
    // once suffixed. Ensure a decimal point or exponent before the f
    // suffix (or append ".0" for doubles).
    const bool fpForm = s.find_first_of(".eEnN") != std::string::npos;
    if (width == 4) s += fpForm ? "f" : ".0f";
    else if (!fpForm) s += ".0";
    return s;
}

// RISC-V fcvt.w.s/d / fcvt.wu.s/d with round-to-nearest and saturation:
// NaN -> max, +overflow -> max, -overflow -> min (signed) or 0 (unsigned).
std::string fpCvtToIntText(const std::string& arg, bool isUnsigned) {
    if (isUnsigned) {
        return "(isnan(" + arg + ") ? 0xFFFFFFFFu : ((" + arg + ") <= 0.0 ? 0u : ((" +
               arg + ") >= 4294967295.0 ? 0xFFFFFFFFu : (uint32_t)nearbyint(" +
               arg + "))))";
    }
    return "(isnan(" + arg + ") || (" + arg + ") >= 2147483647.0 ? 2147483647 : ((" +
           arg + ") <= -2147483648.0 ? (int32_t)-2147483648 : (int32_t)nearbyint(" +
           arg + ")))";
}

class ExprPrinter {
public:
    explicit ExprPrinter(const TypeMap* types = nullptr, const ElfFile* elf = nullptr,
                         const StructMap* structs = nullptr,
                         const ScalarObjectMap* scalarObjs = nullptr,
                         const RegNames* names = nullptr,
                         const FrameSlots* slots = nullptr)
        : types_(types), elf_(elf), structs_(structs), scalarObjs_(scalarObjs),
          names_(names), slots_(slots) {}

    std::string regText(uint32_t reg) const { return nameOfReg(reg, names_); }

    // The scalar-object entry for an absolute access address, when the
    // access width matches the object's uniform access width.
    const ScalarObject* scalarObject(uint32_t addr, uint32_t width) const {
        if (!scalarObjs_) return nullptr;
        const auto it = scalarObjs_->find(addr);
        if (it == scalarObjs_->end() || it->second.isArray ||
            it->second.width != width) return nullptr;
        return &it->second;
    }

    // A load/store through `s0 - k` names the DWARF fbreg slot at -k.
    // The width must match the slot's declared type exactly — a byte
    // access into a word slot keeps the raw dereference form.
    const FrameSlot* frameSlotMatch(const ExprPtr& addr, uint32_t width) const {
        if (!slots_ || !addr || addr->kind != Expr::Kind::Bin) return nullptr;
        int64_t fb = 0;
        bool match = false;
        if (addr->binOp == BinOp::Sub && addr->lhs && addr->rhs &&
            addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == rv::S0 &&
            addr->rhs->kind == Expr::Kind::Imm) {
            fb = -addr->rhs->imm;
            match = true;
        } else if (addr->binOp == BinOp::Add && addr->lhs && addr->rhs &&
                   addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == rv::S0 &&
                   addr->rhs->kind == Expr::Kind::Imm) {
            fb = addr->rhs->imm;
            match = true;
        }
        if (!match) return nullptr;
        for (const FrameSlot& s : *slots_) {
            if (s.fbreg == fb && s.width == static_cast<int>(width))
                return &s;
        }
        return nullptr;
    }

    std::string frameSlotName(const ExprPtr& addr, uint32_t width) const {
        if (const FrameSlot* s = frameSlotMatch(addr, width)) return s->name;
        return {};
    }

    // `name.member` for an access into a by-value aggregate local's home
    // slot: the absolute fbreg equals slot.fbreg + member.offset and the
    // access width must equal the member's declared width.
    std::string frameSlotMemberName(const ExprPtr& addr, uint32_t width) const {
        if (!slots_ || !addr || addr->kind != Expr::Kind::Bin) return {};
        int64_t fb = 0;
        bool match = false;
        if (addr->binOp == BinOp::Sub && addr->lhs && addr->rhs &&
            addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == rv::S0 &&
            addr->rhs->kind == Expr::Kind::Imm) {
            fb = -addr->rhs->imm;
            match = true;
        } else if (addr->binOp == BinOp::Add && addr->lhs && addr->rhs &&
                   addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == rv::S0 &&
                   addr->rhs->kind == Expr::Kind::Imm) {
            fb = addr->rhs->imm;
            match = true;
        }
        if (!match) return {};
        for (const FrameSlot& s : *slots_) {
            if (s.structName.empty()) continue;
            for (const auto& m : s.structMembers) {
                // Bitfield members have no byte-granular address; a word
                // access at their floor byte offset must not print `s.b`.
                if (m.bitSize > 0) continue;
                if (m.offset < 0 || m.offset > (int64_t{1} << 20)) continue;
                if (fb == s.fbreg + m.offset &&
                    m.width == static_cast<int>(width))
                    return s.name + "." + m.name;
            }
        }
        return {};
    }

    // `name.member` for a DWARF bitfield inside a by-value aggregate
    // local: the machine access is a container-word load at `addr` whose
    // mask/shift extract covers exactly the member's absolute bit range
    // [lo, hi] within that load. `&s.bitfield` is illegal C, so this is
    // only used for value reads/writes through the extract/insert idioms.
    std::string frameSlotBitfieldName(const ExprPtr& addr, int lo,
                                      int hi, uint32_t width) const {
        if (!slots_ || !addr || addr->kind != Expr::Kind::Bin) return {};
        int64_t fb = 0;
        bool match = false;
        if (addr->binOp == BinOp::Sub && addr->lhs && addr->rhs &&
            addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == rv::S0 &&
            addr->rhs->kind == Expr::Kind::Imm) {
            fb = -addr->rhs->imm;
            match = true;
        } else if (addr->binOp == BinOp::Add && addr->lhs && addr->rhs &&
                   addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == rv::S0 &&
                   addr->rhs->kind == Expr::Kind::Imm) {
            fb = addr->rhs->imm;
            match = true;
        }
        if (!match) return {};
        for (const FrameSlot& s : *slots_) {
            if (s.structName.empty()) continue;
            const int64_t aoff = fb - s.fbreg;  // byte offset into struct
            if (aoff < 0) continue;
            const int64_t winLo = aoff * 8;
            const int64_t winHi = winLo + static_cast<int64_t>(width) * 8;
            for (const auto& m : s.structMembers) {
                if (m.bitSize <= 0 || m.bitOffset < 0) continue;
                // The member's whole bit range must lie inside the
                // container load: `L >> 8` on a byte load cannot name a
                // member living in the next byte.
                if (m.bitOffset + m.bitSize > winHi) continue;
                if (m.bitOffset == winLo + lo &&
                    m.bitOffset + m.bitSize - 1 == winLo + hi)
                    return s.name + "." + m.name;
            }
        }
        return {};
    }

    // `e` is a Load of a DWARF-named pointer home slot (`*(s0-k)` holding
    // a `T *` param/local) — the loaded value is the pointer itself.
    const FrameSlot* slotPtrLoad(const ExprPtr& e) const {
        if (!e || e->kind != Expr::Kind::Load || !e->lhs) return nullptr;
        const FrameSlot* s = frameSlotMatch(e->lhs, e->width);
        if (!s) return nullptr;
        return ptrElemSize(s->type) > 0 ? s : nullptr;
    }

    // Value-position `s0 - k`: the address of a DWARF slot (`&s`) or of a
    // struct member (`&p.x`). Only used at top-level precedence so nested
    // arithmetic keeps byte-offset form (`(s0 - 28) + 4`, not `&p + 4`).
    std::string frameSlotAddrName(const ExprPtr& e) const {
        if (!slots_ || !e || e->kind != Expr::Kind::Bin) return {};
        int64_t fb = 0;
        bool match = false;
        if (e->binOp == BinOp::Sub && e->lhs && e->rhs &&
            e->lhs->kind == Expr::Kind::Reg && e->lhs->reg == rv::S0 &&
            e->rhs->kind == Expr::Kind::Imm) {
            fb = -e->rhs->imm;
            match = true;
        } else if (e->binOp == BinOp::Add && e->lhs && e->rhs &&
                   e->lhs->kind == Expr::Kind::Reg && e->lhs->reg == rv::S0 &&
                   e->rhs->kind == Expr::Kind::Imm) {
            fb = e->rhs->imm;
            match = true;
        }
        if (!match) return {};
        for (const FrameSlot& s : *slots_) {
            if (s.fbreg == fb) return "&" + s.name;
            for (const auto& m : s.structMembers) {
                // `&s.bitfield` is illegal C — bitfield members never
                // produce an address-of name.
                if (m.bitSize > 0) continue;
                if (m.offset < 0 || m.offset > (int64_t{1} << 20)) continue;
                if (fb == s.fbreg + m.offset)
                    return "&" + s.name + "." + m.name;
            }
        }
        return {};
    }

    // True when `e` prints as `&name`/`&s.member` in value position — the
    // frameSlotAddrName substitution. The IR shape (`s0 ± k`) is not
    // pointer-candidacy typed, so exprPrintsPtr misses it; callers that
    // reconcile scalar vs pointer destinations must check this separately.
    bool printsFrameSlotAddr(const ExprPtr& e) const {
        return !frameSlotAddrName(e).empty();
    }

    // valuePos=false suppresses the `s0 - k` -> `&slot` substitution for
    // sub-expression positions (array indices, scale terms) where an
    // address-of would be scaled or subscripted into invalid C.
    std::string print(const ExprPtr& expr, int parentPrecedence = 0,
                      bool valuePos = true) const {
        if (!expr) return "0";
        // `s0 - k` in value position is a slot/member address (`&s`,
        // `&p.x`) — only at top level, where no enclosing arithmetic
        // could misinterpret the pointer as a byte offset.
        if (parentPrecedence == 0 && valuePos) {
            if (const std::string an = frameSlotAddrName(expr); !an.empty())
                return an;
        }

        int precedence = 100;
        std::string text;
        switch (expr->kind) {
            case Expr::Kind::Imm:
                text = valueObjectText(expr->imm);
                if (text.empty()) text = stringLiteralText(expr->imm);
                if (text.empty()) text = immText(expr->imm);
                break;
            case Expr::Kind::Reg:
                text = expr->reg == rv::X0 ? "0" : regText(expr->reg);
                break;
            case Expr::Kind::Ssa:
                text = "v" + std::to_string(expr->ssa);
                break;
            case Expr::Kind::Opaque:
                text = "0 /* unknown */";
                break;
            case Expr::Kind::FImm:
                text = fpImmText(expr->imm, expr->width);
                break;
            case Expr::Kind::Fma: {
                const char* fn = expr->width == 4 ? "fmaf" : "fma";
                const std::string a = print(expr->lhs, 0);
                const std::string b = print(expr->rhs, 0);
                const std::string c = print(expr->selElse, 0);
                switch (expr->fmaOp) {
                    case 0: text = fn + std::string("(") + a + ", " + b + ", " + c + ")"; break;
                    case 1: text = fn + std::string("(") + a + ", " + b + ", -(" + c + ")"; break;
                    case 2: text = fn + std::string("(-") + a + ", " + b + ", " + c + ")"; break;
                    default: text = std::string("-(") + fn + "(" + a + ", " + b + ", " + c + "))"; break;
                }
                precedence = 100;
                break;
            }
            case Expr::Kind::Load: {
                if (expr->fpSize) {
                    // FP-typed load: flw/fld read a float/double value.
                    const std::string ft = expr->fpSize == 4 ? "float" : "double";
                    const std::string addr =
                        expr->lhs && expr->lhs->kind == Expr::Kind::Imm
                            ? immText(expr->lhs->imm)
                            : print(expr->lhs, 0);
                    text = "*(" + ft + " *)(intptr_t)(" + addr + ")";
                    break;
                }
                const std::string lt = loadType(expr->width, expr->signExt);
                if (expr->lhs && expr->lhs->kind == Expr::Kind::Imm) {
                    const uint32_t a = static_cast<uint32_t>(expr->lhs->imm);
                    if (const ScalarObject* so = scalarObject(a, expr->width)) {
                        text = so->name;
                        break;
                    }
                    // A word load from a slot an applied relocation tied to
                    // an undefined symbol yields that symbol's address:
                    // print `&name`/`name` plus the reloc addend instead of
                    // dereferencing the (zero) relocated contents.
                    if (elf_ && expr->width == 4) {
                        int32_t xadd = 0;
                        if (const ElfExternal* ext = elf_->externAt(a, &xadd)) {
                            std::string t = ext->function
                                ? "(intptr_t)(" + sanitizeName(ext->name) + ")"
                                : "(intptr_t)(&" + sanitizeName(ext->name) + ")";
                            if (xadd > 0) {
                                t += " + " + std::to_string(xadd);
                            } else if (xadd < 0) {
                                t += " - " +
                                     std::to_string(-static_cast<int64_t>(xadd));
                            }
                            text = t;
                            break;
                        }
                    }
                    if (const std::string oa = objectAddrText(expr->lhs->imm); !oa.empty()) {
                        text = "*(" + lt + " *)(" + oa + ")";
                        break;
                    }
                }
                if (const std::string sn = frameSlotName(expr->lhs, expr->width);
                    !sn.empty()) {
                    text = sn;
                    break;
                }
                if (const std::string mn = frameSlotMemberName(expr->lhs, expr->width);
                    !mn.empty()) {
                    text = mn;
                    break;
                }
                if (const std::string sf =
                        structFieldAccess(expr->lhs, expr->width, expr->signExt, false);
                    !sf.empty()) {
                    text = sf;
                    break;
                }
                // A whole-address load through a pointer-typed register drops
                // the intptr_t cast and reads as a normal dereference.
                if (expr->lhs && expr->lhs->kind == Expr::Kind::Reg &&
                    isPtrType(typeName(types_, expr->lhs->reg))) {
                    const std::string addr = regText(expr->lhs->reg);
                    const std::string bt = typeName(types_, expr->lhs->reg);
                    text = lt == ptrPointee(bt) ? "*" + addr
                                                : "*(" + lt + " *)(" + addr + ")";
                } else if (const std::string id =
                               (lt == "int32_t" || lt == "uint8_t" || lt == "uint16_t")
                                   ? indexedDeref(expr->lhs, expr->width)
                                   : "";
                           !id.empty()) {
                    text = id;
                } else if (const std::string ba = printByteAddr(expr->lhs); !ba.empty()) {
                    text = "*(" + lt + " *)(" + ba + ")";
                } else {
                    // An Imm address operand keeps numeric form — a string
                    // literal would claim lvalue/string semantics it lacks.
                    const std::string addr =
                        expr->lhs && expr->lhs->kind == Expr::Kind::Imm
                            ? immText(expr->lhs->imm)
                            : print(expr->lhs, 0);
                    text = "*(" + lt + " *)(intptr_t)(" + addr + ")";
                }
                break;
            }
            case Expr::Kind::Un: {
                // Zicsr CSR access: reads and store-target markers print as
                // `csr_<name>` lvalues (unknown numbers keep csr_0xNNN).
                if (expr->unOp == UnOp::CsrRead || expr->unOp == UnOp::CsrAddr) {
                    text = csrLvalue(csrIndex(expr));
                    precedence = 100;
                    break;
                }
                // RV32F/D unary ops: sqrt, conversions, raw moves, fclass.
                if (expr->unOp >= UnOp::FSqrtS) {
                    const std::string arg = print(expr->lhs, 0);
                    switch (expr->unOp) {
                        case UnOp::FSqrtS: text = "sqrtf((float)(" + arg + "))"; break;
                        case UnOp::FSqrtD: text = "sqrt(" + arg + ")"; break;
                        case UnOp::FMvXW: text = "dc_f2u32((float)(" + arg + "))"; break;
                        case UnOp::FMvWX: text = "dc_u32f((uint32_t)(" + arg + "))"; break;
                        case UnOp::FClassS: text = "dc_fclass_s((float)(" + arg + "))"; break;
                        case UnOp::FClassD: text = "dc_fclass_d(" + arg + ")"; break;
                        case UnOp::FCvtWS: case UnOp::FCvtWD:
                            text = fpCvtToIntText(arg, false); break;
                        case UnOp::FCvtWUS: case UnOp::FCvtWUD:
                            text = fpCvtToIntText(arg, true); break;
                        case UnOp::FCvtSW: case UnOp::FCvtDW:
                            text = "((" + std::string(expr->unOp == UnOp::FCvtSW
                                     ? "float" : "double") + ")(int32_t)(" +
                                   arg + "))";
                            break;
                        case UnOp::FCvtSWU: case UnOp::FCvtDWU:
                            text = "((" + std::string(expr->unOp == UnOp::FCvtSWU
                                     ? "float" : "double") + ")(uint32_t)(" +
                                   arg + "))";
                            break;
                        case UnOp::FCvtSD: text = "((float)(" + arg + "))"; break;
                        case UnOp::FCvtDS: text = "(" + arg + ")"; break;
                        default: text = arg; break;
                    }
                    precedence = 100;
                    break;
                }
                // Zbb bitmanip unary ops print as GCC builtins. clz/ctz are
                // undefined at 0 in C, so they get an explicit guard
                // (clz(0) == ctz(0) == 32 per the spec).
                if (expr->unOp == UnOp::Clz || expr->unOp == UnOp::Ctz ||
                    expr->unOp == UnOp::CPop || expr->unOp == UnOp::Rev8) {
                    const std::string arg = print(expr->lhs, 0);
                    switch (expr->unOp) {
                        case UnOp::Clz:
                            text = "((" + arg + ") ? __builtin_clz((unsigned int)(" +
                                   arg + ")) : 32)";
                            break;
                        case UnOp::Ctz:
                            text = "((" + arg + ") ? __builtin_ctz((unsigned int)(" +
                                   arg + ")) : 32)";
                            break;
                        case UnOp::CPop:
                            text = "__builtin_popcount((unsigned int)(" + arg + "))";
                            break;
                        case UnOp::Rev8:
                            text = "__builtin_bswap32((unsigned int)(" + arg + "))";
                            break;
                        default:
                            break;
                    }
                    precedence = 100;
                    break;
                }
                const char* op = "?";
                switch (expr->unOp) {
                    case UnOp::Neg: op = "-"; break;
                    case UnOp::LogNot: op = "!"; break;
                    case UnOp::BitNot: op = "~"; break;
                    default: break;
                }
                text = std::string(op) + print(expr->lhs, 90);
                precedence = 90;
                break;
            }
            case Expr::Kind::Bin: {
                const BinOp op = expr->binOp;
                // Bitfield extract on a recovered aggregate word: prints as
                // the synthesized bitfield member (atomic, never parens).
                if (const std::string bf = bitfieldExtractText(expr);
                    !bf.empty()) {
                    text = bf;
                    precedence = 100;
                    break;
                }
                // RV32F/D binary ops: arithmetic, min/max, sign injection,
                // and comparisons (which yield an integer 0/1).
                if (isFpBinOp(op)) {
                    const bool single = isFpSingle(op);
                    // Operands print at atomic precedence: a bare Select
                    // (precedence ~20) would otherwise be swallowed by the
                    // surrounding operator — `(a + c ? x : y)` parses as
                    // `(a + c) ? x : y`. The (float)(...) cast already
                    // parenthesizes single-precision operands, but doubles
                    // go in bare, so 100 is required for both.
                    const std::string a = print(expr->lhs, 100);
                    const std::string b = print(expr->rhs, 100);
                    if (isFpCompare(op)) {
                        const char* sym = op == BinOp::FEqS || op == BinOp::FEqD ? "=="
                            : op == BinOp::FLtS || op == BinOp::FLtD ? "<" : "<=";
                        const std::string ae = single ? "(float)(" + a + ")" : a;
                        const std::string be = single ? "(float)(" + b + ")" : b;
                        text = "(" + ae + " " + sym + " " + be + ")";
                    } else if (op == BinOp::FMinS || op == BinOp::FMinD ||
                               op == BinOp::FMaxS || op == BinOp::FMaxD) {
                        const std::string fn =
                            (op == BinOp::FMinS ? "fminf" : op == BinOp::FMinD ? "fmin"
                             : op == BinOp::FMaxS ? "fmaxf" : "fmax");
                        text = fn + "(" + (single ? "(float)(" + a + "),(float)(" + b + ")"
                                                  : a + "," + b) + ")";
                    } else if (op == BinOp::FSGnjS || op == BinOp::FSGnjD ||
                               op == BinOp::FSGnjnS || op == BinOp::FSGnjnD ||
                               op == BinOp::FSGnjxS || op == BinOp::FSGnjxD) {
                        const std::string fn = single ? "copysignf" : "copysign";
                        std::string signSrc;
                        if (op == BinOp::FSGnjS || op == BinOp::FSGnjD)
                            signSrc = b;
                        else if (op == BinOp::FSGnjnS || op == BinOp::FSGnjnD)
                            signSrc = "-(" + b + ")";
                        else {
                            // fsgnjx: result sign = sign(a) XOR sign(b).
                            // copysign(±1, x) extracts exactly the sign bit —
                            // correct for NaN/inf operands where a*b would
                            // produce a NaN whose sign is not the XOR — and
                            // the product is always ±1, never NaN.
                            const std::string one = single ? "1.0f" : "1.0";
                            const std::string aw =
                                single ? "(float)(" + a + ")" : a;
                            const std::string bw =
                                single ? "(float)(" + b + ")" : b;
                            signSrc = fn + "(" + one + ",(" + aw + "))*" +
                                      fn + "(" + one + ",(" + bw + "))";
                        }
                        text = fn + "((" + (single ? "(float)(" + a + ")" : a) + "),(" +
                               signSrc + "))";
                    } else {
                        // FAdd/FSub/FMul/FDiv/FNeg per precision.
                        const char* sym = op == BinOp::FAddS || op == BinOp::FAddD ? "+"
                            : op == BinOp::FSubS || op == BinOp::FSubD ? "-"
                            : op == BinOp::FMulS || op == BinOp::FMulD ? "*" : "/";
                        const std::string ae = single ? "(float)(" + a + ")" : a;
                        const std::string be = single ? "(float)(" + b + ")" : b;
                        text = "(" + ae + " " + sym + " " + be + ")";
                    }
                    precedence = 100;
                    break;
                }
                const char* symbol = binOpSymbol(op);

                if (isUnsignedComparison(op)) {
                    text = "(" + castU32(expr->lhs, 50) + " " + symbol + " " +
                           castU32(expr->rhs, 50) + ")";
                    precedence = 100;
                    break;
                }
                // Signed/equality comparison with exactly one pointer-typed
                // operand: `p < 5` / `p == q` mixes pointer and integer,
                // which C forbids. The machine compares 32-bit patterns,
                // so reinterpret the pointer side as int32_t (signed
                // semantics match slt/sle/seq on the raw bits). `p == 0`
                // stays a plain null-pointer comparison.
                if (op == BinOp::Lt || op == BinOp::Le || op == BinOp::Gt ||
                    op == BinOp::Ge || op == BinOp::Eq || op == BinOp::Ne) {
                    const bool lp = exprPrintsPtr(expr->lhs);
                    const bool rp = exprPrintsPtr(expr->rhs);
                    if (lp != rp) {
                        const ExprPtr& pexpr = lp ? expr->lhs : expr->rhs;
                        const ExprPtr& iexpr = lp ? expr->rhs : expr->lhs;
                        const bool nullCmp =
                            (op == BinOp::Eq || op == BinOp::Ne) &&
                            iexpr->kind == Expr::Kind::Imm && iexpr->imm == 0;
                        if (!nullCmp) {
                            const std::string ptxt =
                                "(int32_t)(" + print(pexpr, 0) + ")";
                            const std::string itxt = castI32(iexpr, 50);
                            text = lp ? "(" + ptxt + " " + symbol + " " + itxt + ")"
                                      : "(" + itxt + " " + symbol + " " + ptxt + ")";
                            precedence = 100;
                            break;
                        }
                    }
                }
                if (op == BinOp::DivU || op == BinOp::RemU) {
                    text = "(" + castU32(expr->lhs, 80) + " " + symbol + " " +
                           castU32(expr->rhs, 81) + ")";
                    precedence = 100;
                    break;
                }
                if (op == BinOp::MulH || op == BinOp::MulHU || op == BinOp::MulHSU) {
                    // High word of a 64-bit product, spelled out with explicit
                    // operand signedness so the C semantics match RV32M.
                    const bool lSign = op != BinOp::MulHU;
                    const bool rSign = op == BinOp::MulH;
                    text = std::string("(int32_t)((") + mulOperand(expr->lhs, lSign) + " * " +
                           mulOperand(expr->rhs, rSign) + ") >> 32)";
                    precedence = 100;
                    break;
                }
                if (op == BinOp::Clmul || op == BinOp::ClmulH ||
                    op == BinOp::ClmulR) {
                    // Zbc carry-less multiply has no C operator; the
                    // dc_clmul* helpers (emitted when used) compute the
                    // selected window of the 64-bit GF(2) product.
                    const char* fn = op == BinOp::Clmul ? "dc_clmul"
                                    : op == BinOp::ClmulH ? "dc_clmulh"
                                                          : "dc_clmulr";
                    text = std::string(fn) + "(" + print(expr->lhs, 0) + "," +
                           print(expr->rhs, 0) + ")";
                    precedence = 100;
                    break;
                }
                if (op == BinOp::Shr) {
                    text = "(" + castU32(expr->lhs, 71) + " >> " + print(expr->rhs, 90) + ")";
                    precedence = 100;
                    break;
                }
                if (op == BinOp::Sar) {
                    text = "(" + castI32(expr->lhs, 71) + " >> " + print(expr->rhs, 90) + ")";
                    precedence = 100;
                    break;
                }
                if (op == BinOp::Shl) {
                    // C binds shifts looser than +/-/*, so `a + b << c` reads
                    // ambiguously even though it parses as `(a + b) << c`;
                    // parenthesize any composite operand for clarity.
                    text = print(expr->lhs, 71) + " << " + print(expr->rhs, 71);
                    precedence = 60;
                    break;
                }

                const int p = precedenceOf(op);
                const int childPrecedence = p + 1;
                // Pointer +/- integer is byte arithmetic on the machine; C
                // scales the integer operand by the pointee element size, so
                // spell it through intptr_t and keep the pointer type on the
                // result. Self-arithmetic (`p += k`) on a wide pointer never
                // reaches here — inference demotes those registers to scalar —
                // but derived defs (`q = p + k`) keep the operand's pointer
                // type, so the cast is required for correctness.
                if (op == BinOp::Add || op == BinOp::Sub) {
                    const bool lp = exprPrintsPtr(expr->lhs);
                    const bool rp = exprPrintsPtr(expr->rhs);
                    // `int - ptr` has no pointer-result form and `i - p` is
                    // not valid C — spell it as integer subtraction through
                    // intptr_t (same shape as the ptr-ptr case below).
                    if (op == BinOp::Sub && rp && !lp) {
                        text = "((intptr_t)" + print(expr->lhs, 100) +
                               " - (intptr_t)" + print(expr->rhs, 100) + ")";
                        precedence = 100;
                        break;
                    }
                    if (lp != rp && (op == BinOp::Add || lp)) {
                        const ExprPtr& pexpr = lp ? expr->lhs : expr->rhs;
                        const ExprPtr& iexpr = lp ? expr->rhs : expr->lhs;
                        // Byte pointers scale by 1 — plain `p + k` is already
                        // faithful; only wider element types need intptr_t.
                        // The pointer operand may be composite (`(p + i) + k`
                        // on an int32_t* base) — exprPtrType finds its type
                        // through the Add/Sub/Select chain, and the printed
                        // operand is already pointer-typed so (intptr_t)
                        // recovers the raw address.
                        const std::string pt = exprPtrType(pexpr, types_);
                        if (ptrElemSize(pt) > 1) {
                            std::string sym = op == BinOp::Sub ? "-" : "+";
                            std::string itext;
                            if (iexpr->kind == Expr::Kind::Imm) {
                                if (op == BinOp::Add && iexpr->imm < 0) {
                                    sym = "-";
                                    itext = immText(-iexpr->imm);
                                } else {
                                    itext = immText(iexpr->imm);
                                }
                            } else {
                                itext = "(intptr_t)" + print(iexpr, 100);
                            }
                            text = "(" + pt + ")((intptr_t)" +
                                   print(pexpr, 100) + " " + sym + " " +
                                   itext + ")";
                            precedence = 100;
                            break;
                        }
                    }
                }
                if (op == BinOp::Add && expr->rhs->kind == Expr::Kind::Imm && expr->rhs->imm < 0) {
                    text = print(expr->lhs, p) + " - " + immText(-expr->rhs->imm);
                    precedence = p;
                    break;
                }
                // Pointer + pointer is not valid C — the machine add is
                // integer arithmetic (e.g. `end = p + q` on two pointer-
                // typed registers). Spell it through intptr_t as an integer
                // result; pointer difference likewise yields an integer,
                // not a pointer. Operands may be composite pointer
                // expressions, so test exprPrintsPtr rather than Reg kind.
                if ((op == BinOp::Add || op == BinOp::Sub) &&
                    exprPrintsPtr(expr->lhs) && exprPrintsPtr(expr->rhs)) {
                    if (op == BinOp::Add) {
                        text = "((intptr_t)" + print(expr->lhs, 100) +
                               " + (intptr_t)" + print(expr->rhs, 100) + ")";
                        precedence = 100;
                    } else {
                        // Byte-pointer difference: `a - b` on two uint8_t*
                        // yields ptrdiff_t in elements == the machine's byte
                        // count, so the intptr_t casts are redundant. Wider
                        // element types would scale by element size — wrong.
                        const std::string lt = exprPtrType(expr->lhs, types_);
                        const std::string rt = exprPtrType(expr->rhs, types_);
                        if (lt == kBytePtrType && rt == kBytePtrType) {
                            text = print(expr->lhs, p) + " - " +
                                   print(expr->rhs, childPrecedence);
                            precedence = p;
                        } else {
                            text = "((intptr_t)" + print(expr->lhs, 100) + " - (intptr_t)" +
                                   print(expr->rhs, 100) + ")";
                            precedence = 100;
                        }
                    }
                    break;
                }
                // Signed comparisons and division: an unsigned-typed
                // subexpression (e.g. an inlined DivU/Shr result) would flip
                // C semantics — `0xFFFFFFFFu < 5` is false where the machine's
                // slt says -1 < 5. Pin both operands to int32_t; the cast
                // elides itself when the operand is provably signed.
                if (op == BinOp::Lt || op == BinOp::Le || op == BinOp::Gt ||
                    op == BinOp::Ge || op == BinOp::Div || op == BinOp::Rem) {
                    text = castI32(expr->lhs, p) + " " + symbol + " " +
                           castI32(expr->rhs, childPrecedence);
                    precedence = p;
                    break;
                }
                text = print(expr->lhs, p) + " " + symbol + " " + print(expr->rhs, childPrecedence);
                precedence = p;
                break;
            }
            case Expr::Kind::Select: {
                // C's `?:` sits below `||`; arms print one notch tighter so a
                // nested select parenthesizes for readability (it would
                // associate correctly either way).
                bool tp = exprPrintsPtr(expr->rhs);
                bool ep = exprPrintsPtr(expr->selElse);
                std::string tt = print(expr->rhs, 21);
                std::string te = print(expr->selElse, 21);
                // `cond ? ptr : int` is a C constraint violation (only a
                // null-pointer-constant integer arm is allowed). Route a
                // non-zero integer arm through void* so the select is
                // pointer-typed; a literal 0 arm is already valid.
                if (tp != ep) {
                    auto fixArm = [](const ExprPtr& e, std::string& s) {
                        if (e->kind == Expr::Kind::Imm && e->imm == 0) return;
                        s = "(void *)(intptr_t)(" + s + ")";
                    };
                    if (tp) fixArm(expr->selElse, te);
                    else fixArm(expr->rhs, tt);
                }
                text = print(expr->lhs, 21) + " ? " + tt + " : " + te;
                precedence = 20;
                break;
            }
        }

        if (precedence < parentPrecedence) return "(" + text + ")";
        return text;
    }

    // Renders `e` as arithmetic on a pointer-typed base when it is a
    // pointer register plus constant or scaled-index offsets; returns ""
    // for any other shape. For an int32_t* base whose offsets are all
    // multiples of the element size, terms are emitted in elements
    // (`a1 + (i)` == byte offset i*4); anything else falls back to byte
    // arithmetic on a char* base. Mirrors scanAddrExpr in passes.cpp:
    // pointer registers may only appear where the machine adds raw
    // addresses, so offsets must be spelled in the right units.
    std::string printByteAddr(const ExprPtr& e) const {
        uint32_t base = 0;
        bool baseSet = false;
        std::vector<std::string> terms;
        if (!collectByteAddr(e, base, baseSet, terms, 0, 0) || !baseSet) {
            return "";
        }
        const std::string bt = typeName(types_, base);
        if (!isPtrType(bt)) return "";
        if (bt == kBytePtrType) {
            // Byte pointer: byte offsets are already element offsets, so
            // plain pointer arithmetic needs no char* detour.
            std::string out = regText(base);
            for (const std::string& t : terms) out += " " + t;
            return out;
        }
        {
            const int es = ptrElemSize(bt);
            uint32_t ebase = 0;
            bool eset = false;
            std::vector<std::string> eterms;
            if (collectByteAddr(e, ebase, eset, eterms, 0, es) && eset &&
                ebase == base) {
                std::string out = regText(base);
                for (const std::string& t : eterms) out += " " + t;
                return out;
            }
        }
        std::string out = "(char *)" + regText(base);
        for (const std::string& t : terms) out += " " + t;
        return out;
    }

    // Decomposes an address into `base + index` where index counts pointer
    // elements (elemSize bytes each): every offset term must be
    // element-aligned. index accumulates through makeBin so constant terms
    // fold. Returns false for any non-element-aligned or non-decomposable
    // shape.
    bool elemIndexOf(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     ExprPtr& index, int elemSize, int elemShift, int depth) const {
        if (!e || depth > 16) return false;
        const auto addTerm = [&](ExprPtr term) {
            index = index ? Expr::makeBin(BinOp::Add, index, std::move(term))
                          : std::move(term);
        };
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (e->reg == rv::X0) return false;
                if (!baseSet) {
                    base = e->reg;
                    baseSet = true;
                    return true;
                }
                // Byte-element pointers: a second bare register is the
                // `p[i]` index (`char *p; p[i]` compiles to `p + i` with a
                // byte offset). Wider elements cannot take a bare register
                // index — it would be a byte offset, not an element count.
                // A pointer-typed index would print `p[q]` — invalid C.
                if (elemSize == 1 &&
                    !isPtrType(typeName(types_, e->reg))) {
                    addTerm(Expr::makeReg(e->reg));
                    return true;
                }
                return false;
            case Expr::Kind::Imm:
                if (e->imm % elemSize != 0) return false;
                addTerm(Expr::makeImm(e->imm / elemSize));
                return true;
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (op == BinOp::Add)
                    return elemIndexOf(e->lhs, base, baseSet, index, elemSize,
                                       elemShift, depth + 1) &&
                           elemIndexOf(e->rhs, base, baseSet, index, elemSize,
                                       elemShift, depth + 1);
                if (op == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm) {
                    const int64_t v = e->rhs->imm;
                    if (v % elemSize != 0) return false;
                    if (!elemIndexOf(e->lhs, base, baseSet, index, elemSize,
                                     elemShift, depth + 1))
                        return false;
                    addTerm(Expr::makeImm(-v / elemSize));
                    return true;
                }
                if (op == BinOp::Mul &&
                    (e->lhs->kind == Expr::Kind::Imm || e->rhs->kind == Expr::Kind::Imm)) {
                    const ExprPtr& x = e->lhs->kind == Expr::Kind::Imm ? e->rhs : e->lhs;
                    const int64_t scale = e->lhs->kind == Expr::Kind::Imm ? e->lhs->imm : e->rhs->imm;
                    if (scale % elemSize != 0 || exprPrintsPtr(x)) return false;
                    const int64_t shown = scale / elemSize;
                    addTerm(shown == 1 ? x
                                       : Expr::makeBin(BinOp::Mul, x, Expr::makeImm(shown)));
                    return true;
                }
                if (op == BinOp::Shl && e->rhs->kind == Expr::Kind::Imm &&
                    e->rhs->imm >= elemShift && e->rhs->imm <= 16 &&
                    !exprPrintsPtr(e->lhs)) {
                    // `i << elemShift` is exactly the element scale — the
                    // index is `i` itself, not `i << 0`.
                    if (e->rhs->imm == elemShift) {
                        addTerm(e->lhs);
                    } else {
                        addTerm(Expr::makeBin(BinOp::Shl, e->lhs,
                                              Expr::makeImm(e->rhs->imm - elemShift)));
                    }
                    return true;
                }
                return false;
            }
            default:
                return false;
        }
    }

    // `((struct S_<reg> *)base)->f_<off>` when addr is `base + constoff`
    // and the recovered aggregate has a field at that offset with a
    // matching access width/type. Returns "" otherwise.
    std::string structFieldAccess(const ExprPtr& addr, uint32_t width,
                                  bool signExt, bool isStore) const {
        if (!structs_ || !addr) return "";
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (!constOffsetAddr(addr, base, baseSet, off) || !baseSet || off < 0)
            return "";
        const auto it = structs_->find(base);
        if (it == structs_->end()) return "";
        const StructDef& sd = it->second;
        for (const auto& f : sd.fields) {
            if (f.offset != off || f.width != static_cast<int>(width)) continue;
            if (!isStore && f.ctype != loadType(width, signExt)) return "";
            const std::string bt = typeName(types_, base);
            const std::string casted =
                isPtrType(bt)
                    ? "(struct " + sd.name + " *)(" + regText(base) + ")"
                    : "(struct " + sd.name + " *)(intptr_t)(" + regText(base) + ")";
            // Parenthesize the cast: `->` binds tighter than a C cast, so
            // `(struct S *)(p)->f` would parse as `(struct S *)((p)->f)`.
            const std::string fname =
                f.name.empty() ? "f_" + std::to_string(off) : f.name;
            return "(" + casted + ")->" + fname;
        }
        return "";
    }

    // `((struct S_<reg> *)base)-><bitfield>` when addr is `base + constoff`
    // and the recovered aggregate has a bitfield group at that offset
    // containing exactly [lo, hi]. Frame aggregates (isFrame) anchor the
    // struct at `base + frameAnchor`, so group offsets compare against
    // `off - frameAnchor` and the cast recomputes the byte address
    // through intptr_t — faithful for pointer-typed bases like s0/sp.
    // Returns "" otherwise.
    std::string bitfieldAccess(const ExprPtr& addr, int lo, int hi,
                               uint32_t width) const {
        if (!structs_ || !addr) return "";
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (!constOffsetAddr(addr, base, baseSet, off) || !baseSet)
            return "";
        const auto it = structs_->find(base);
        if (it == structs_->end()) return "";
        const StructDef& sd = it->second;
        int64_t rel = off;
        if (sd.isFrame) {
            rel = off - sd.frameAnchor;
            if (rel < 0) return "";
        } else if (off < 0) {
            return "";
        }
        for (const auto& g : sd.bitfields) {
            if (g.offset != rel || g.widthBytes != static_cast<int>(width))
                continue;
            for (const auto& m : g.members) {
                if (m.lo != lo || m.hi != hi) continue;
                std::string casted;
                if (sd.isFrame) {
                    // No register base to cast: spell the struct address
                    // as `reg +/- frameAnchor` bytes via intptr_t.
                    std::string baseExpr =
                        "(intptr_t)(" + regText(base) + ")";
                    if (sd.frameAnchor != 0)
                        baseExpr += sd.frameAnchor > 0
                                        ? " + " +
                                              std::to_string(sd.frameAnchor)
                                        : " - " +
                                              std::to_string(-sd.frameAnchor);
                    casted = "(struct " + sd.name + " *)(" + baseExpr + ")";
                } else {
                    const std::string bt = typeName(types_, base);
                    casted =
                        isPtrType(bt)
                            ? "(struct " + sd.name + " *)(" +
                                  regText(base) + ")"
                            : "(struct " + sd.name +
                              " *)(intptr_t)(" + regText(base) + ")";
                }
                return "(" + casted + ")->" + m.name;
            }
        }
        return "";
    }

    // Load-temp resolver for idiom matching: qualified temps live inside
    // the per-base StructDefs (see StructDef::loadTemps).
    BitTempLookup tempLookup() const { return BitTempLookup{nullptr, structs_}; }

    // Bitfield extract: `(w >> n) & mask` (and its canonical variants) on a
    // recovered aggregate word prints as the synthesized bitfield member.
    // Returns "" for any other expression.
    std::string bitfieldExtractText(const ExprPtr& e) const {
        if (!structs_ && !slots_) return "";
        const BitTempLookup temps = tempLookup();
        const auto ex = matchBitExtract(e, &temps);
        if (!ex) return "";
        std::string r = bitfieldAccess(ex->load->lhs, ex->lo, ex->hi,
                                       ex->load->width);
        if (r.empty())
            r = frameSlotBitfieldName(ex->load->lhs, ex->lo, ex->hi,
                                      ex->load->width);
        return r;
    }

    // Bitfield store: `addr = (addr & ~mask) | (v << n)` prints as
    // `s->f_bLo_Hi = v & mask;`. Returns the full statement text or "".
    std::string bitfieldStoreText(const Stmt& stmt) const {
        if ((!structs_ && !slots_) || stmt.atomic || stmt.fpSize ||
            stmt.width < 1 || stmt.width > 4)
            return "";
        if (stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
            stmt.addr->unOp == UnOp::CsrAddr)
            return "";
        const BitTempLookup temps = tempLookup();
        const auto ins = matchBitInsert(stmt.value, stmt.addr, stmt.width,
                                        &temps);
        if (!ins || ins->load->width != stmt.width) return "";
        std::string lhs = bitfieldAccess(ins->load->lhs, ins->lo, ins->hi,
                                         ins->load->width);
        if (lhs.empty())
            lhs = frameSlotBitfieldName(ins->load->lhs, ins->lo, ins->hi,
                                        ins->load->width);
        if (lhs.empty()) return "";
        const int w = ins->hi - ins->lo + 1;
        const uint32_t fmask =
            w >= 32 ? 0xFFFFFFFFu : ((uint32_t(1) << w) - 1);
        return lhs + " = " + print(ins->value, 36) + " & " +
               immText(fmask) + ";";
    }

    // `a1[i]` sugar for an access through a pointer base whose element size
    // matches the access: `accessWidth` is the machine access width in
    // bytes. Returns "" for any other shape (caller falls back to the
    // dereference form).
    std::string indexedDeref(const ExprPtr& addr, uint32_t accessWidth) const {
        if (!addr || addr->kind != Expr::Kind::Bin) return "";
        // `slot[i]` where `slot` is a DWARF-named pointer home: the
        // address is `Load(slot) + index * elemsize`. The loaded pointer
        // has no register, so the register-based decomposition below
        // cannot see it.
        if (addr->binOp == BinOp::Add && slots_) {
            const FrameSlot* ps = nullptr;
            const ExprPtr* idxExpr = nullptr;
            if ((ps = slotPtrLoad(addr->lhs)) != nullptr) {
                idxExpr = &addr->rhs;
            } else if ((ps = slotPtrLoad(addr->rhs)) != nullptr) {
                idxExpr = &addr->lhs;
            }
            if (ps && idxExpr && *idxExpr) {
                const int elemSize = ptrElemSize(ps->type);
                if (elemSize > 0 &&
                    static_cast<int>(accessWidth) == elemSize) {
                    uint32_t base = 0;
                    bool baseSet = false;
                    ExprPtr index;
                    const int elemShift = elemSize == 4 ? 2 : elemSize == 2 ? 1 : 0;
                    if (elemIndexOf(*idxExpr, base, baseSet, index, elemSize,
                                    elemShift, 0) &&
                        !baseSet) {
                        return ps->name + "[" +
                               print(index ? index : Expr::makeImm(0), 0, false) + "]";
                    }
                }
            }
        }
        // First pass at byte granularity discovers the base register; the
        // real decomposition then runs at that pointer's element size.
        uint32_t base = 0;
        bool baseSet = false;
        ExprPtr index;
        if (!elemIndexOf(addr, base, baseSet, index, 1, 0, 0) || !baseSet) {
            return "";
        }
        const int elemSize = ptrElemSize(typeName(types_, base));
        if (elemSize <= 0 || static_cast<int>(accessWidth) != elemSize) return "";
        const int elemShift = elemSize == 4 ? 2 : elemSize == 2 ? 1 : 0;
        base = 0;
        baseSet = false;
        index.reset();
        if (!elemIndexOf(addr, base, baseSet, index, elemSize, elemShift, 0) ||
            !baseSet || !isPtrType(typeName(types_, base))) {
            return "";
        }
        return regText(base) + "[" + print(index ? index : Expr::makeImm(0), 0, false) + "]";
    }

    // Absolute load/store addresses that land inside a named STT_OBJECT
    // print as `&name` (plus a byte offset into the object) instead of hex.
    std::string objectAddrText(int64_t addr) const {
        if (!elf_) return {};
        const auto* sym = elf_->objectAt(static_cast<uint32_t>(addr));
        if (!sym) {
            // A discovered string's start address names its emitted global;
            // the bare array name decays to char* in pointer contexts.
            // The global is declared at the string's base address, so name
            // it by `s->addr` (an interior reference resolves to the owning
            // string) and annotate only an exact base-address use with the
            // string's content.
            if (const ElfString* s =
                    elf_->stringAt(static_cast<uint32_t>(addr))) {
                const std::string name =
                    "str_" + hexDigits(s->addr);
                if (s->addr == static_cast<uint32_t>(addr))
                    return name + stringComment(*s);
                // Interior reference: the char array decays to char*, so
                // `str_X + k` is the honest byte-offset spelling.
                return name + " + " +
                       std::to_string(static_cast<uint32_t>(addr) - s->addr);
            }
            return {};
        }
        const int64_t off = addr - static_cast<int64_t>(sym->value);
        // Objects are always emitted as arrays, so the bare name decays to
        // a pointer to the first element — `name + off`, not `&name + off`.
        const std::string base = sanitizeName(sym->name);
        if (off == 0) return base;
        // Typed-array objects scale offsets by the element width: an
        // aligned byte offset k*w prints `name + k` (element arithmetic).
        if (scalarObjs_) {
            const auto it = scalarObjs_->find(sym->value);
            if (it != scalarObjs_->end() && it->second.isArray &&
                off % static_cast<int64_t>(it->second.elemWidth) == 0) {
                return base + " + " +
                       std::to_string(off / it->second.elemWidth);
            }
        }
        return "(char *)" + base + " + " + immText(off);
    }

    // Cast type for an absolute access naming a typed-array object: the
    // declared element type when the access width matches elemWidth, so a
    // `uint16_t uarr[8]` store prints `*(uint16_t *)(uarr + 1)` rather than
    // the signed width-derived `int16_t`. Empty for scalars, byte arrays,
    // and width-mismatched accesses.
    std::string objectAccessType(int64_t addr, uint32_t width) const {
        if (!elf_ || !scalarObjs_ || addr < 0 || addr > 0xFFFFFFFFll)
            return {};
        const auto* sym = elf_->objectAt(static_cast<uint32_t>(addr));
        if (!sym) return {};
        const auto it = scalarObjs_->find(sym->value);
        if (it == scalarObjs_->end() || !it->second.isArray ||
            it->second.elemWidth != width)
            return {};
        return it->second.type;
    }

    // Value-position absolute addresses that name a data object or a
    // discovered string print as `(intptr_t)name` — bit-identical to the
    // hex literal but readable. Scalar-collapsed objects are lvalues, not
    // arrays, so they need `&name`; interior offsets keep the `(char *)`
    // byte-arithmetic form inside the cast.
    std::string valueObjectText(int64_t addr) const {
        if (!elf_ || addr < 0 || addr > 0xFFFFFFFFll) return {};
        const uint32_t a = static_cast<uint32_t>(addr);
        if (scalarObjs_) {
            const auto it = scalarObjs_->find(a);
            if (it != scalarObjs_->end() && !it->second.isArray)
                return "(intptr_t)&" + it->second.name;
        }
        const std::string oa = objectAddrText(addr);
        if (oa.empty()) return {};
        return "(intptr_t)(" + oa + ")";
    }

    // Value-position address of a short NUL-terminated printable run in
    // read-only data that string discovery skipped (its floor is 4 chars):
    // referenced strings like "hi"/"yo" still deserve a literal. Requires
    // the address to begin a run (previous byte non-printable or section
    // start) so interior pointers keep the hex form.
    std::string stringLiteralText(int64_t addr) const {
        return elf_ ? stringLiteralTextImpl(*elf_, addr) : std::string();
    }

    // True when the printed form is provably a C integer type — used to
    // decide whether a pointer compound-assign step needs an intptr_t cast.
    bool exprPrintsInt(const ExprPtr& e) const {
        return exprIsI32(e) || exprIsU32(e);
    }

    // True when the printed form is pointer-typed: a pointer-typed register,
    // or Add/Sub arithmetic this printer spells as a pointer (exactly one
    // pointer operand — ptr - ptr prints an integer difference instead).
    bool exprPrintsPtr(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 8) return false;
        if (e->kind == Expr::Kind::Reg)
            return isPtrType(typeName(types_, e->reg));
        if (e->kind != Expr::Kind::Bin) {
            // `cond ? p : q` on two pointer-typed arms prints pointer-typed;
            // mixed ptr/int arms are routed through void* and also print
            // pointer-typed, so any pointer arm makes the result a pointer.
            if (e->kind == Expr::Kind::Select)
                return exprPrintsPtr(e->rhs, depth + 1) ||
                       exprPrintsPtr(e->selElse, depth + 1);
            return false;
        }
        if (e->binOp == BinOp::Add) {
            // ptr + ptr is integer arithmetic (intptr_t spelling), not a
            // pointer — only exactly-one-pointer-operand adds stay pointer.
            const bool lp = exprPrintsPtr(e->lhs, depth + 1);
            const bool rp = exprPrintsPtr(e->rhs, depth + 1);
            return lp != rp;
        }
        if (e->binOp == BinOp::Sub) {
            const bool lp = exprPrintsPtr(e->lhs, depth + 1);
            const bool rp = exprPrintsPtr(e->rhs, depth + 1);
            // Only `ptr - int` prints pointer-typed: `int - ptr` and
            // `ptr - ptr` both spell integer subtraction through intptr_t.
            return lp && !rp;
        }
        return false;
    }

private:
    const TypeMap* types_ = nullptr;
    const ElfFile* elf_ = nullptr;
    const StructMap* structs_ = nullptr;
    const ScalarObjectMap* scalarObjs_ = nullptr;
    const RegNames* names_ = nullptr;
    const FrameSlots* slots_ = nullptr;

    // elem=true collects offsets in int32_t elements: every byte offset must
    // be a multiple of 4 and every scale a multiple of 4, otherwise the
    // collection fails and the caller falls back to the byte form.
    // elemSize 0 collects byte offsets; otherwise offsets must be multiples
    // of elemSize and terms are emitted in elements.
    bool collectByteAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                         std::vector<std::string>& terms, int depth,
                         int elemSize) const {
        if (!e || depth > 16) return false;
        const int elemShift = elemSize == 4 ? 2 : elemSize == 2 ? 1 : 0;
        const auto scaleText = [&](const ExprPtr& x, int64_t scale) {
            const int64_t shown = elemSize ? scale / elemSize : scale;
            if (shown == 1) return "+ (" + print(x, 0, false) + ")";
            return "+ (" + print(x, 0, false) + ") * " + std::to_string(shown);
        };
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (e->reg == rv::X0) return true;
                if (baseSet) return false;
                base = e->reg;
                baseSet = true;
                return true;
            case Expr::Kind::Imm:
                if (e->imm == INT64_MIN) return false;
                if (elemSize) {
                    if (e->imm % elemSize != 0) return false;
                    const int64_t v = e->imm / elemSize;
                    terms.push_back(v >= 0 ? "+ " + std::to_string(v)
                                           : "- " + std::to_string(-v));
                    return true;
                }
                terms.push_back(e->imm >= 0 ? "+ " + immText(e->imm)
                                            : "- " + immText(-e->imm));
                return true;
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (op == BinOp::Add)
                    return collectByteAddr(e->lhs, base, baseSet, terms, depth + 1, elemSize) &&
                           collectByteAddr(e->rhs, base, baseSet, terms, depth + 1, elemSize);
                if (op == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm) {
                    if (!collectByteAddr(e->lhs, base, baseSet, terms, depth + 1, elemSize))
                        return false;
                    int64_t v = e->rhs->imm;
                    if (v == INT64_MIN) return false;
                    if (elemSize) {
                        if (v % elemSize != 0) return false;
                        v /= elemSize;
                    }
                    terms.push_back(v >= 0 ? "- " + (elemSize ? std::to_string(v) : immText(v))
                                           : "+ " + (elemSize ? std::to_string(-v) : immText(-v)));
                    return true;
                }
                if (op == BinOp::Mul &&
                    (e->lhs->kind == Expr::Kind::Imm || e->rhs->kind == Expr::Kind::Imm)) {
                    const ExprPtr& x = e->lhs->kind == Expr::Kind::Imm ? e->rhs : e->lhs;
                    const int64_t scale = e->lhs->kind == Expr::Kind::Imm ? e->lhs->imm : e->rhs->imm;
                    // A pointer-typed scale operand would print `p * k` —
                    // invalid C; bail to the plain dereference form.
                    if (exprPrintsPtr(x)) return false;
                    if (elemSize && (scale % elemSize != 0 || scale / elemSize == 0))
                        return false;
                    terms.push_back(scaleText(x, scale));
                    return true;
                }
                if (op == BinOp::Shl && e->rhs->kind == Expr::Kind::Imm &&
                    e->rhs->imm >= elemShift && e->rhs->imm <= 16 &&
                    !exprPrintsPtr(e->lhs)) {
                    terms.push_back(scaleText(e->lhs, int64_t{1} << e->rhs->imm));
                    return true;
                }
                return false;
            }
            default:
                return false;
        }
    }

    // True when expr is a bare register whose recovered type is exactly t.
    bool regIsType(const ExprPtr& expr, const char* t) const {
        return expr && expr->kind == Expr::Kind::Reg &&
               typeName(types_, expr->reg) == t;
    }

    // Conservative C-type predicates over the *printed* expression, used to
    // elide casts that would be identity. Only returns true when the printed
    // form is provably `int` (exprIsI32) or `unsigned int` (exprIsU32) under
    // the usual arithmetic conversions — anything uncertain stays false so
    // the cast is kept.

    // True when the printed expression is float/double-typed. Mirrors the
    // passes.cpp exprFpResult classification (that copy is TU-private);
    // int-producing FP ops (fcvt-to-int, fmv.x, fclass, compares) return
    // false because they print integer values.
    bool exprFpValued(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 16) return false;
        switch (e->kind) {
            case Expr::Kind::Reg:
                return rv::isFpReg(e->reg);
            case Expr::Kind::FImm:
            case Expr::Kind::Fma:
                return true;
            case Expr::Kind::Load:
                return e->fpSize != 0;
            case Expr::Kind::Bin:
                return isFpBinOp(e->binOp) && !isFpCompare(e->binOp);
            case Expr::Kind::Un:
                if (!isFpUnOp(e->unOp)) return false;
                switch (e->unOp) {
                    case UnOp::FClassS:
                    case UnOp::FClassD:
                    case UnOp::FMvXW:
                    case UnOp::FCvtWS:
                    case UnOp::FCvtWUS:
                    case UnOp::FCvtWD:
                    case UnOp::FCvtWUD:
                        return false;
                    default:
                        return true;
                }
            case Expr::Kind::Select:
                return exprFpValued(e->rhs, depth + 1) &&
                       exprFpValued(e->selElse, depth + 1);
            default:
                return false;
        }
    }

    bool exprIsI32(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 16) return false;
        if (exprFpValued(e)) return false;  // prints float/double, not int
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (e->reg == rv::X0) return true;  // prints "0"
                // int8/16 and uint8/16 all promote to int; uint32 and
                // pointers do not.
                return typeName(types_, e->reg) != "uint32_t" &&
                       !isPtrType(typeName(types_, e->reg));
            case Expr::Kind::Imm:
                // Decimal |v| <= 4095 and hex magnitudes <= INT32_MAX print as
                // int; INT32_MIN's magnitude is 0x80000000 (unsigned) and
                // larger values print unsigned.
                return e->imm > std::numeric_limits<int32_t>::min() &&
                       e->imm <= std::numeric_limits<int32_t>::max();
            case Expr::Kind::Load:
                // Narrow loads promote to int; only a word zero-extend load
                // stays unsigned.
                return !(e->width == 4 && !e->signExt);
            case Expr::Kind::Un:
                if (e->unOp == UnOp::LogNot) return true;  // prints int 0/1
                return exprIsI32(e->lhs, depth + 1);
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (isComparison(op) || op == BinOp::MulH ||
                    op == BinOp::MulHU || op == BinOp::MulHSU) {
                    return true;  // comparisons print int; MulH* prints (int32_t)
                }
                if (op == BinOp::DivU || op == BinOp::RemU || op == BinOp::Shr ||
                    op == BinOp::Clmul || op == BinOp::ClmulH ||
                    op == BinOp::ClmulR)
                    return false;  // dc_clmul* helpers return uint32_t
                return exprIsI32(e->lhs, depth + 1) &&
                       exprIsI32(e->rhs, depth + 1);
            }
            case Expr::Kind::Select:
                // `c ? a : b` takes the composite type of the arms; both
                // arms being int makes the result int.
                return exprIsI32(e->rhs, depth + 1) && exprIsI32(e->selElse, depth + 1);
            default:
                return false;
        }
    }

    bool exprIsU32(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 16) return false;
        if (exprFpValued(e)) return false;  // prints float/double, not uint
        switch (e->kind) {
            case Expr::Kind::Reg:
                return typeName(types_, e->reg) == "uint32_t";
            case Expr::Kind::Imm:
                // Only magnitudes above INT32_MAX print as unsigned literals.
                return e->imm > std::numeric_limits<int32_t>::max() &&
                       e->imm <= std::numeric_limits<uint32_t>::max();
            case Expr::Kind::Load:
                return e->width == 4 && !e->signExt;
            case Expr::Kind::Un:
                if (e->unOp == UnOp::LogNot) return false;
                return exprIsU32(e->lhs, depth + 1);
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (op == BinOp::DivU || op == BinOp::RemU || op == BinOp::Shr)
                    return true;
                // dc_clmul* helpers return uint32_t.
                if (op == BinOp::Clmul || op == BinOp::ClmulH ||
                    op == BinOp::ClmulR)
                    return true;
                if (isComparison(op) || op == BinOp::MulH ||
                    op == BinOp::MulHU || op == BinOp::MulHSU)
                    return false;
                // Div/Rem/Sar print with forced signed casts — the result
                // is C `int`, not uint32_t, so they must NOT claim unsigned
                // here or castU32 elides a load-bearing (uint32_t) cast and
                // an enclosing srl/ltu/divu silently turns signed.
                if (op == BinOp::Div || op == BinOp::Rem || op == BinOp::Sar)
                    return false;
                return exprIsU32(e->lhs, depth + 1) &&
                       exprIsU32(e->rhs, depth + 1);
            }
            case Expr::Kind::Select:
                // Both arms unsigned makes the composite unsigned; mixed
                // arms stay uncertain (cast kept).
                return exprIsU32(e->rhs, depth + 1) && exprIsU32(e->selElse, depth + 1);
            default:
                return false;
        }
    }

    // Sign/width casts are only spelled when the operand's recovered type
    // does not already guarantee them — `(uint32_t)(a0)` on a `uint32_t`
    // param is noise, while the same cast on an `int32_t` is load-bearing.
    // parentPrec is the precedence of the surrounding operator context: an
    // elided cast must still parenthesize composite operands that would
    // misparse (the kept-cast form self-parenthesizes via `(type)(...)`).
    std::string castU32(const ExprPtr& expr, int parentPrec = 100) const {
        if (regIsType(expr, "uint32_t") || exprIsU32(expr))
            return print(expr, parentPrec);
        return "(uint32_t)(" + print(expr, 0) + ")";
    }
    std::string castI32(const ExprPtr& expr, int parentPrec = 100) const {
        if (regIsType(expr, "int32_t") || exprIsI32(expr))
            return print(expr, parentPrec);
        return "(int32_t)(" + print(expr, 0) + ")";
    }

    // MulH-family operand: widen to 64 bits with the required signedness.
    // The inner 32-bit cast is only spelled when the operand's recovered
    // type does not already guarantee it — `(int64_t)a0` suffices for an
    // `int32_t` param, while a `uint32_t` operand still needs `(int32_t)`
    // to reinterpret its bits before sign extension.
    std::string mulOperand(const ExprPtr& expr, bool signExtend) const {
        const char* innerT = signExtend ? "int32_t" : "uint32_t";
        const char* outerT = signExtend ? "int64_t" : "uint64_t";
        const std::string inner = print(expr, 0);
        if (regIsType(expr, innerT)) return "(" + std::string(outerT) + ")" + inner;
        return "(" + std::string(outerT) + ")(" + innerT + ")(" + inner + ")";
    }
};

std::string ptrObjRhs(const std::string& rhs, const std::string& ptrTy);

// `return` statement text honoring a folded Terminator::retVal.
std::string returnStmt(const Terminator& term, bool returnsValue,
                       const TypeMap* types, const ElfFile* elf,
                       const StructMap* structs = nullptr,
                       const ScalarObjectMap* scalarObjs = nullptr,
                       const RegNames* names = nullptr,
                       const FrameSlots* slots = nullptr,
                       bool fpReturn = false) {
    if (!returnsValue) return "return;";
    if (term.retVal) {
        std::string text =
            ExprPrinter(types, elf, structs, scalarObjs, names, slots)
                .print(term.retVal, 0);
        // A discovered string object prints `(intptr_t)(str_X)`; its return
        // type is `uint8_t *`, so spell the cast pointer-typed (no-op for
        // literal/`"..."` text and non-string objects).
        if (elf && term.retVal->kind == Expr::Kind::Imm) {
            const int64_t a = term.retVal->imm;
            if (a >= 0 && a <= 0xFFFFFFFFll &&
                elf->stringAt(static_cast<uint32_t>(a)))
                text = ptrObjRhs(text, "uint8_t *");
        }
        return "return " + text + ";";
    }
    // FP returns read fa0; integer returns read a0.
    return "return " +
           nameOfReg(fpReturn ? rv::FA0 : rv::A0, names) + ";";
}

// True when the block's last statement returns a call result directly
// (`return f(...)`), so the Return terminator must emit nothing.
// A call to a callee proven void cannot appear in value position:
// `return f()` / `a0 = f()` is a constraint violation when f returns void.
// Unknown or indirect callees keep the optimistic value-returning form.
bool callReturnsValue(const ElfFile& elf, CalleeTypes* calleeTypes,
                      const ExprPtr& callee) {
    if (!callee || callee->kind != Expr::Kind::Imm || !calleeTypes) return true;
    const CalleeTypes::Info* info =
        calleeTypes->info(elf, static_cast<uint32_t>(callee->imm));
    return !info->ok || info->returnsValue;
}

bool returnsViaCall(const BasicBlock& block, const ElfFile& elf,
                    CalleeTypes* calleeTypes) {
    return !block.stmts.empty() && block.stmts.back().retResult &&
           callReturnsValue(elf, calleeTypes, block.stmts.back().callee);
}

// True when the expression contains a Load anywhere — i.e. it observes
// memory whose contents intervening stores/calls could change.
bool exprHasLoad(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Load: return true;
        case Expr::Kind::Bin:
            return exprHasLoad(e->lhs) || exprHasLoad(e->rhs);
        case Expr::Kind::Un:
            // CsrRead observes volatile machine state like a Load — a CSR
            // write in the loop header could change the value it reads.
            if (e->unOp == UnOp::CsrRead) return true;
            return exprHasLoad(e->lhs);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return exprHasLoad(e->lhs) || exprHasLoad(e->rhs) ||
                   exprHasLoad(e->selElse);
        default: return false;
    }
}

std::string paramList(const Signature& sig, const TypeMap* types = nullptr,
                      const RegNames* names = nullptr) {
    if (sig.params.empty()) return "void";
    std::string out;
    for (size_t i = 0; i < sig.params.size(); ++i) {
        if (i != 0) out += ", ";
        out += typeName(types, sig.params[i]) + " " + nameOfReg(sig.params[i], names);
    }
    return out;
}

const SigOverride* findOverride(const TypeOverrides* overrides, uint32_t addr) {
    if (!overrides) return nullptr;
    const auto it = overrides->find(addr);
    return it == overrides->end() ? nullptr : &it->second;
}

// `rettype name(params)` honoring a --type override; falls back to the
// inferred signature. Override params print as a0, a1, ... matching the
// register names the body references.
std::string signatureText(const Signature& sig, const TypeMap* types,
                          const SigOverride* o, const std::string& name,
                          const Function* fn = nullptr,
                          const RegNames* names = nullptr,
                          const ElfFile* elf = nullptr,
                          CalleeTypes* calleeTypes = nullptr) {
    const bool rv = o ? o->returnsValue : sig.returnsValue;
    std::string ret;
    if (o && o->hasRetType) {
        ret = scalarType(o->retType);
    } else if (rv) {
        ret = fn ? returnTypeName(*fn, types, true, elf, sig.fpReturn,
                                  calleeTypes)
                 : scalarType(typeName(types, rv::A0));
    }
    std::string params;
    if (o && o->hasParams) {
        if (o->params.empty()) {
            params = o->variadic ? "..." : "void";
        } else {
            for (size_t i = 0; i < o->params.size(); ++i) {
                if (i != 0) params += ", ";
                params += o->params[i] + " " +
                          nameOfReg(rv::A0 + static_cast<uint32_t>(i), names);
            }
            if (o->variadic) params += ", ...";
        }
    } else {
        params = paramList(sig, types, names);
        // Variadic recovery appends `...`; an authoritative --type/DWARF
        // parameter list (handled above) suppresses it unless the override
        // itself carries the marker.
        if (sig.variadic || (o && o->variadic))
            params = params == "void" ? "..." : params + ", ...";
    }
    return (rv ? ret + " " : "void ") + name + "(" + params + ")";
}

std::string functionNameAt(const ElfFile& elf, uint32_t addr) {
    if (const ElfSymbol* sym = elf.functionAt(addr)) return sanitizeName(sym->name);
    return "sub_" + hexDigits(addr);
}

// An Imm naming a data object prints `(intptr_t)(name)` in value position.
// When the destination is pointer-typed the array name is already
// pointer-valued, so spell the cast as `(T *)(name)` — `uint8_t * p =
// (intptr_t)(msg)` would otherwise assign an integer to a pointer.
std::string ptrObjRhs(const std::string& rhs, const std::string& ptrTy) {
    if (ptrTy.empty() || !isPtrType(ptrTy) || rhs.size() < 12 ||
        rhs.rfind("(intptr_t)(", 0) != 0 || rhs.back() != ')')
        return rhs;
    return "(" + ptrTy + ")" + rhs.substr(10);
}

// Compile-time address of a pure Imm / Add / Sub expression tree. The IR
// folds these to a single Imm long before emission; this is a safety net
// for shapes that survive un-folded.
bool constAddrOf(const ExprPtr& e, uint32_t& out, int depth = 0) {
    if (!e || depth > 16) return false;
    if (e->kind == Expr::Kind::Imm) {
        if (e->imm < 0 || e->imm > 0xffffffffLL) return false;
        out = static_cast<uint32_t>(e->imm);
        return true;
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Add || e->binOp == BinOp::Sub)) {
        uint32_t a = 0, b = 0;
        if (!constAddrOf(e->lhs, a, depth + 1) ||
            !constAddrOf(e->rhs, b, depth + 1)) return false;
        out = e->binOp == BinOp::Add ? a + b : a - b;
        return true;
    }
    return false;
}

// An indirect-call callee that loads a function pointer from a slot an
// applied relocation tied to an undefined symbol — `*(T *)(slot)` where
// slot is a GOT entry or relocated pointer word. Only function externs
// qualify: calling a data object's address would not recompile.
const ElfExternal* externCalleeSym(const ElfFile& elf, const ExprPtr& callee) {
    if (!callee || callee->kind != Expr::Kind::Load || callee->width != 4)
        return nullptr;
    uint32_t slot = 0;
    if (!constAddrOf(callee->lhs, slot)) return nullptr;
    int32_t addend = 0;
    const ElfExternal* ext = elf.externAt(slot, &addend);
    // A symbol+offset slot (`name + A`) is not a direct call to `name` —
    // printing `name(args)` would drop the offset. Only exact slots qualify.
    if (addend != 0) return nullptr;
    return ext && ext->function ? ext : nullptr;
}

std::string callText(const ElfFile& elf, const ExprPtr& callee, int argCount,
                     int fpArgCount,
                     const TypeMap* types = nullptr, CalleeTypes* calleeTypes = nullptr,
                     const std::vector<ExprPtr>* args = nullptr,
                     const StructMap* structs = nullptr,
                     const ScalarObjectMap* scalarObjs = nullptr,
                     const RegNames* names = nullptr,
                     const FrameSlots* slots = nullptr) {
    std::string name;
    const std::vector<std::string>* paramTypes = nullptr;
    ExprPrinter printer(types, &elf, structs, scalarObjs, names, slots);
    if (callee && callee->kind == Expr::Kind::Imm) {
        const uint32_t addr = static_cast<uint32_t>(callee->imm);
        // A direct call/jump to a recognized PLT stub prints the undefined
        // symbol's name; the file-scope extern decl covers the prototype.
        if (const ElfExternal* pe = elf.pltExternAt(addr)) {
            name = sanitizeName(pe->name);
        } else {
            name = functionNameAt(elf, addr);
            if (calleeTypes) paramTypes = calleeTypes->get(elf, addr);
        }
    } else if (const ElfExternal* ext = externCalleeSym(elf, callee)) {
        // GOT/PLT-indirect call through a relocated undefined symbol.
        name = sanitizeName(ext->name);
    } else {
        // Indirect call: spell the function-pointer type with argCount
        // parameters — a bare `()` reads as `(void)` to a C compiler, so
        // `fn(a1)` would not recompile. Param types come from the argument
        // expressions' recovered types (bare pointer registers keep their
        // pointer type); anything uncertain stays int32_t. FP arguments
        // follow the integer sequence as `double` params (fa0..fa7).
        std::string params;
        const int pc = std::clamp(argCount, 0, 8);
        for (int i = 0; i < pc; ++i) {
            if (i != 0) params += ", ";
            std::string pt = "int32_t";
            if (args && i < static_cast<int>(args->size()) && (*args)[i]) {
                const ExprPtr& a = (*args)[i];
                if (a->kind == Expr::Kind::Reg && types) {
                    const std::string t = typeName(types, a->reg);
                    if (isPtrType(t)) pt = t;
                } else if (printer.exprPrintsPtr(a)) {
                    // Composite pointer argument (p + k, ptr - int): the
                    // printed form is pointer-typed, so the synthesized
                    // parameter must accept a pointer — `void *` is the
                    // honest unknown-pointee choice.
                    pt = "void *";
                }
            }
            params += pt;
        }
        const int fpc = std::clamp(fpArgCount, 0, 8);
        for (int i = 0; i < fpc; ++i) {
            params += ", double";
        }
        name = "((int32_t (*)(" + params + "))(intptr_t)(" +
               printer.print(callee, 0) + "))";
    }
    const int count = std::clamp(argCount, 0, 8);
    std::string out;
    for (int i = 0; i < count; ++i) {
        if (i != 0) out += ", ";
        // Propagated argument expressions (SSA reaching defs) print directly;
        // tail calls carry no exprs and fall back to the ABI register names.
        std::string arg = (args && i < static_cast<int>(args->size()) && (*args)[i])
                              ? printer.print((*args)[i], 0)
                              : nameOfReg(rv::A0 + static_cast<uint32_t>(i), names);
        // Cast arguments whose callee parameter is pointer-typed: the caller
        // side only ever sees a plain 32-bit value here. An Imm naming a
        // data object already prints `(intptr_t)(name)` — recast it as the
        // parameter's pointer type instead of double-wrapping.
        if (paramTypes && i < static_cast<int>(paramTypes->size()) &&
            isPtrType((*paramTypes)[i])) {
            const std::string casted = ptrObjRhs(arg, (*paramTypes)[i]);
            arg = casted != arg ? casted
                                : "(" + (*paramTypes)[i] + ")(" + arg + ")";
        } else if (paramTypes && i < static_cast<int>(paramTypes->size()) &&
                   !(*paramTypes)[i].empty()) {
            // Pointer value into a scalar parameter: `f(p)` where the
            // prototype says `int32_t` is not valid C — reinterpret the
            // 32-bit pattern through intptr_t. The argument prints as a
            // pointer either via its expr or, for ABI-register fallbacks,
            // via the caller-side register type.
            bool argIsPtr = false;
            if (args && i < static_cast<int>(args->size()) && (*args)[i])
                argIsPtr = printer.exprPrintsPtr((*args)[i]);
            else if (types)
                argIsPtr = isPtrType(
                    typeName(types, rv::A0 + static_cast<uint32_t>(i)));
            if (argIsPtr)
                arg = "(" + (*paramTypes)[i] + ")(intptr_t)(" + arg + ")";
        }
        out += arg;
    }
    // FP arguments: implicit fa0..fa{fpArgCount-1} register reads appended
    // after the integer sequence (the ABI allocates the two classes
    // independently). They print as the declared register names — there are
    // no expression slots for them.
    const int fcount = std::clamp(fpArgCount, 0, 8);
    for (int i = 0; i < fcount; ++i) {
        if (!out.empty()) out += ", ";
        out += nameOfReg(rv::fpArgRegAt(static_cast<uint32_t>(i)), names);
    }
    return name + "(" + out + ")";
}

// Tail-position call to `target`: `return f(args)` normally, but a callee
// proven void cannot be returned — emit `f(args); return a0;` instead (the
// post-call a0 is unknowable, matching the clobber model).
std::string retCallText(const ElfFile& elf, CalleeTypes* calleeTypes,
                        uint32_t target, int argCount, int fpArgCount,
                        const TypeMap* types,
                        const std::vector<ExprPtr>* args,
                        const StructMap* structs,
                        const ScalarObjectMap* scalarObjs,
                        const RegNames* names, const FrameSlots* slots,
                        bool fpReturn = false) {
    const ExprPtr callee = Expr::makeImm(target);
    const std::string call =
        callText(elf, callee, argCount, fpArgCount, types, calleeTypes, args,
                 structs, scalarObjs, names, slots);
    if (callReturnsValue(elf, calleeTypes, callee)) return "return " + call + ";";
    return call + "; return " +
           nameOfReg(fpReturn ? rv::FA0 : rv::A0, names) + ";";
}

// Same for a conditional edge: yields the statement following `if (c) ` —
// `return f(...);` or a braced `{ f(...); return a0; }` for void callees.
std::string condCallText(const ElfFile& elf, CalleeTypes* calleeTypes,
                         uint32_t target, int argCount, int fpArgCount,
                         const TypeMap* types,
                         const StructMap* structs,
                         const ScalarObjectMap* scalarObjs,
                         const RegNames* names, const FrameSlots* slots,
                         bool fpReturn = false) {
    const ExprPtr callee = Expr::makeImm(target);
    const std::string call =
        callText(elf, callee, argCount, fpArgCount, types, calleeTypes,
                 nullptr, structs, scalarObjs, names, slots);
    if (callReturnsValue(elf, calleeTypes, callee)) return "return " + call + ";";
    return "{ " + call + "; return " +
           nameOfReg(fpReturn ? rv::FA0 : rv::A0, names) + "; }";
}

// True when any tail-position call edge targets a proven-void callee —
// those emit `f(); return a0;`, so a0 needs a declaration even when no
// other statement touches it.
bool voidTailCallNeedsA0(const Function& fn, const ElfFile& elf,
                         CalleeTypes* calleeTypes) {
    std::unordered_set<uint32_t> starts;
    for (const auto& b : fn.blocks) starts.insert(b.start);
    for (const auto& b : fn.blocks) {
        if (!b.stmts.empty() && b.stmts.back().retResult &&
            !callReturnsValue(elf, calleeTypes, b.stmts.back().callee))
            return true;
        const Terminator& t = b.term;
        if (t.kind == TermKind::TailCall &&
            !callReturnsValue(elf, calleeTypes, Expr::makeImm(t.target)))
            return true;
        if (t.kind == TermKind::CondJump) {
            for (const uint32_t edge : {t.target, t.fallthrough}) {
                if (!starts.count(edge) &&
                    !callReturnsValue(elf, calleeTypes, Expr::makeImm(edge)))
                    return true;
            }
        }
    }
    return false;
}

std::string ptrObjAssignRhs(const ExprPtr& value, const std::string& rhs,
                            const TypeMap* types, uint32_t dst) {
    if (!value || value->kind != Expr::Kind::Imm) return rhs;
    const std::string dty = typeName(types, dst);
    const std::string out = ptrObjRhs(rhs, dty);
    // A bare integer literal cannot initialize a pointer in C (`T * p =
    // 0x2000` is a constraint violation) — reinterpret it through
    // intptr_t. String literals (`"..."`) and `0` (null pointer constant)
    // are already valid pointer initializers.
    if (out == rhs && isPtrType(dty) && rhs != "0" &&
        rhs.front() != '"')
        return "(" + dty + ")(intptr_t)(" + rhs + ")";
    return out;
}

// `x = p + k` with a scalar destination: the Bin prints a pointer-typed
// byte-arith expression, so cast back through intptr_t to keep the
// assignment valid C. Sub only needs it for `ptr - int` (ptr result);
// `int - ptr` already prints as an intptr_t integer expression.
std::string ptrArithIntDstRhs(const ExprPtr& value, const std::string& rhs,
                              ExprPrinter& printer, const TypeMap* types,
                              uint32_t dst) {
    if (!value || value->kind != Expr::Kind::Bin ||
        (value->binOp != BinOp::Add && value->binOp != BinOp::Sub) ||
        isPtrType(typeName(types, dst)) ||
        printer.exprPrintsPtr(value->lhs) == printer.exprPrintsPtr(value->rhs) ||
        (value->binOp == BinOp::Sub && !printer.exprPrintsPtr(value->lhs))) {
        return rhs;
    }
    return "(" + typeName(types, dst) + ")(intptr_t)(" + rhs + ")";
}

// RV32A atomic operation names: architectural mnemonic for comments and
// the emitted dc_* helper name. Pseudocode only — the helpers implement
// the single-hart reservation model documented in emitProgram.
const char* atomicOpName(AtomicOp op) {
    switch (op) {
        case AtomicOp::Lr: return "lr.w";
        case AtomicOp::Sc: return "sc.w";
        case AtomicOp::Swap: return "amoswap.w";
        case AtomicOp::Add: return "amoadd.w";
        case AtomicOp::Xor: return "amoxor.w";
        case AtomicOp::And: return "amoand.w";
        case AtomicOp::Or: return "amoor.w";
        case AtomicOp::Min: return "amomin.w";
        case AtomicOp::Max: return "amomax.w";
        case AtomicOp::MinU: return "amominu.w";
        case AtomicOp::MaxU: return "amomaxu.w";
    }
    return "amo";
}

const char* atomicHelperName(AtomicOp op) {
    switch (op) {
        case AtomicOp::Lr: return "dc_lr_w";
        case AtomicOp::Sc: return "dc_sc_w";
        case AtomicOp::Swap: return "dc_amo_swapw";
        case AtomicOp::Add: return "dc_amo_addw";
        case AtomicOp::Xor: return "dc_amo_xorw";
        case AtomicOp::And: return "dc_amo_andw";
        case AtomicOp::Or: return "dc_amo_orw";
        case AtomicOp::Min: return "dc_amo_minw";
        case AtomicOp::Max: return "dc_amo_maxw";
        case AtomicOp::MinU: return "dc_amo_minuw";
        case AtomicOp::MaxU: return "dc_amo_maxuw";
    }
    return "dc_amo";
}

std::string stmtText(const Stmt& stmt, const ElfFile& elf, const TypeMap* types = nullptr,
                     CalleeTypes* calleeTypes = nullptr, const StructMap* structs = nullptr,
                     const ScalarObjectMap* scalarObjs = nullptr,
                     const RegNames* names = nullptr,
                     const FrameSlots* slots = nullptr) {
    ExprPrinter printer(types, &elf, structs, scalarObjs, names, slots);
    switch (stmt.kind) {
        case StmtKind::Assign: {
            // `x = x + y` / `x = x - y` read better as compound assignment.
            // The rhs prints at top level: assignment RHS is an
            // assignment-expression, so `x += a + b` still parses as
            // `x += (a + b)`.
            if (stmt.value && stmt.value->kind == Expr::Kind::Bin &&
                (stmt.value->binOp == BinOp::Add || stmt.value->binOp == BinOp::Sub) &&
                stmt.value->lhs && stmt.value->lhs->kind == Expr::Kind::Reg &&
                stmt.value->lhs->reg == stmt.dst && stmt.dst != rv::X0) {
                std::string rhsText = printer.print(stmt.value->rhs, 0);
                // `p += q` with a pointer-typed step is invalid C; the
                // machine add is integer arithmetic, so spell any step that
                // is not provably an integer as an intptr_t (ptr += int is
                // valid and faithful). Covers composite pointer expressions
                // like `p += (q + 4)`, not just bare pointer registers.
                // Composite steps need parens: `(intptr_t)a + b` would cast
                // only the first operand and leave `int * ptr`-style mixes.
                if (isPtrType(typeName(types, stmt.dst)) &&
                    !printer.exprPrintsInt(stmt.value->rhs)) {
                    rhsText = stmt.value->rhs->kind == Expr::Kind::Reg
                                  ? "(intptr_t)" + rhsText
                                  : "(intptr_t)(" + rhsText + ")";
                } else if (!isPtrType(typeName(types, stmt.dst)) &&
                           !printer.exprPrintsInt(stmt.value->rhs)) {
                    // Scalar dst += pointer-typed step is invalid C; the
                    // machine add is raw 32-bit arithmetic, so spell the
                    // step through intptr_t (mirrors ptrArithIntDstRhs).
                    rhsText = stmt.value->rhs->kind == Expr::Kind::Reg
                                  ? "(intptr_t)" + rhsText
                                  : "(intptr_t)(" + rhsText + ")";
                }
                return nameOfReg(stmt.dst, names) +
                       (stmt.value->binOp == BinOp::Add ? " += " : " -= ") +
                       rhsText + ";";
            }
            std::string rhs = printer.print(stmt.value, 0);
            rhs = ptrObjAssignRhs(stmt.value, rhs, types, stmt.dst);
            // `x = p + k` with an integer destination needs an intptr_t
            // round trip — see ptrArithIntDstRhs.
            rhs = ptrArithIntDstRhs(stmt.value, rhs, printer, types, stmt.dst);
            // `x = s0 - k` prints as `x = &slot` — pointer-typed even though
            // the IR shape isn't pointer-candidacy typed; a scalar dst needs
            // the same intptr_t round trip as other pointer->int copies.
            if (!isPtrType(typeName(types, stmt.dst)) && stmt.value &&
                printer.printsFrameSlotAddr(stmt.value)) {
                rhs = "(int32_t)(intptr_t)(" + rhs + ")";
            }
            // Pointer<->scalar copies need an explicit cast to keep the C
            // types consistent. Covers any expression whose printed form is
            // pointer-typed (Select of pointers, composite ptr arith), not
            // just bare register copies. Bin values with a scalar dst are
            // already handled by ptrArithIntDstRhs above; the reverse case
            // — a Bin printing integer (ptr+ptr) into a pointer dst — still
            // needs the cast. Imm values are handled by ptrObjAssignRhs.
            if (stmt.value && stmt.value->kind != Expr::Kind::Imm) {
                const bool srcPtr = printer.exprPrintsPtr(stmt.value);
                const bool dstPtr = isPtrType(typeName(types, stmt.dst));
                const bool isBin = stmt.value->kind == Expr::Kind::Bin;
                if (srcPtr != dstPtr && (!isBin || dstPtr)) {
                    rhs = (srcPtr ? "(int32_t)(intptr_t)("
                                  : "(" + typeName(types, stmt.dst) + ")(intptr_t)(") +
                          rhs + ")";
                }
            }
            return nameOfReg(stmt.dst, names) + " = " + rhs + ";";
        }
        case StmtKind::Store: {
            // RV32A atomic RMW: a helper call performing the atomic
            // read-modify-write (or reservation op). The result register is
            // assigned by the sibling Assign the lifter emits next to this
            // statement, so the call's return value is intentionally unused.
            if (stmt.atomic) {
                const std::string saddr =
                    stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                        ? immText(stmt.addr->imm)
                        : printer.print(stmt.addr, 0);
                std::string call = std::string(atomicHelperName(stmt.atomicOp)) +
                    "((uint32_t *)(intptr_t)(" + saddr + ")";
                if (stmt.atomicOp != AtomicOp::Lr)
                    call += ", " + printer.print(stmt.value, 0);
                return call + "); /* " + atomicOpName(stmt.atomicOp) + " */";
            }
            // Zicsr CSR write: `csr_<name> = value;`
            if (stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                stmt.addr->unOp == UnOp::CsrAddr) {
                return csrLvalue(csrIndex(stmt.addr)) + " = " +
                       printer.print(stmt.value, 0) + ";";
            }
            // FP store (fsw/fsd): always a raw float/double dereference —
            // FP stack slots are not promoted to named locals.
            if (stmt.fpSize) {
                const std::string ft = stmt.fpSize == 4 ? "float" : "double";
                return "*(" + ft + " *)(intptr_t)(" + printer.print(stmt.addr, 0) +
                       ") = " + printer.print(stmt.value, 0) + ";";
            }
            // Bitfield read-modify-write store: prints as a bitfield member
            // assignment (`s->f_b3_5 = v & 7;`).
            if (const std::string bf = printer.bitfieldStoreText(stmt);
                !bf.empty())
                return bf;
            if (const std::string sf =
                    printer.structFieldAccess(stmt.addr, stmt.width, true, true);
                !sf.empty()) {
                return sf + " = " + printer.print(stmt.value, 0) + ";";
            }
            if (const std::string sn = printer.frameSlotName(stmt.addr, stmt.width);
                !sn.empty()) {
                const std::string rhs = printer.print(stmt.value, 0);
                // `p = p` is the parameter's spill into its DWARF home
                // slot — the store is implicit in the naming, drop it.
                if (rhs == sn) return "";
                return sn + " = " + rhs + ";";
            }
            if (const std::string mn = printer.frameSlotMemberName(stmt.addr, stmt.width);
                !mn.empty()) {
                return mn + " = " + printer.print(stmt.value, 0) + ";";
            }
            const bool ptrAddr = stmt.addr && stmt.addr->kind == Expr::Kind::Reg &&
                                 isPtrType(typeName(types, stmt.addr->reg));
            if (ptrAddr &&
                stmt.width == static_cast<uint32_t>(
                                 ptrElemSize(typeName(types, stmt.addr->reg)))) {
                return "*" + printer.print(stmt.addr, 0) + " = " + printer.print(stmt.value, 0) + ";";
            }
            if (!ptrAddr) {
                if (stmt.addr && stmt.addr->kind == Expr::Kind::Imm) {
                    const uint32_t a = static_cast<uint32_t>(stmt.addr->imm);
                    if (const ScalarObject* so = printer.scalarObject(a, stmt.width)) {
                        return so->name + " = " + printer.print(stmt.value, 0) + ";";
                    }
                    if (const std::string oa = printer.objectAddrText(stmt.addr->imm); !oa.empty()) {
                        std::string ct = printer.objectAccessType(stmt.addr->imm, stmt.width);
                        if (ct.empty()) ct = loadType(stmt.width, true);
                        return "*(" + ct + " *)(" + oa + ") = " +
                               printer.print(stmt.value, 0) + ";";
                    }
                }
                if (const std::string id = printer.indexedDeref(stmt.addr, stmt.width);
                    !id.empty()) {
                    return id + " = " + printer.print(stmt.value, 0) + ";";
                }
                if (const std::string ba = printer.printByteAddr(stmt.addr); !ba.empty()) {
                    return "*(" + loadType(stmt.width, true) + " *)(" + ba + ") = " +
                           printer.print(stmt.value, 0) + ";";
                }
            }
            const std::string saddr =
                stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                    ? immText(stmt.addr->imm)
                    : printer.print(stmt.addr, 0);
            return "*(" + loadType(stmt.width, true) + " *)" +
                   (ptrAddr ? "(" : "(intptr_t)(") + saddr + ") = " +
                   printer.print(stmt.value, 0) + ";";
        }
        case StmtKind::Call: {
            const std::string text =
                callText(elf, stmt.callee, stmt.argCount, stmt.fpArgCount,
                         types, calleeTypes, &stmt.args, structs, scalarObjs,
                         names, slots);
            if (!callReturnsValue(elf, calleeTypes, stmt.callee))
                return text + ";";
            if (stmt.retResult) return "return " + text + ";";
            // A callee proven to return float/double leaves its result in
            // fa0, not a0 — emit the assignment to the FP register (or a
            // bare call when the result is dead).
            if (stmt.callee && stmt.callee->kind == Expr::Kind::Imm &&
                calleeTypes) {
                const CalleeTypes::Info* ci = calleeTypes->info(
                    elf, static_cast<uint32_t>(stmt.callee->imm));
                if (ci->ok && ci->returnsValue &&
                    (ci->retType == "double" || ci->retType == "float")) {
                    return stmt.fpResultUsed
                               ? nameOfReg(rv::FA0, names) + " = " + text + ";"
                               : text + ";";
                }
            }
            return stmt.resultUsed
                       ? nameOfReg(rv::A0, names) + " = " + text + ";"
                       : text + ";";
        }
        case StmtKind::Syscall: {
            const char* text = nullptr;
            switch (stmt.syscallNum) {
                case 0: text = "ecall"; break;
                case 1: text = "ebreak"; break;
                case kScMret: text = "mret"; break;
                case kScSret: text = "sret"; break;
                case kScUret: text = "uret"; break;
                case kScWfi: text = "wfi"; break;
                case kScSfenceVma: text = "sfence.vma"; break;
                case kScFenceI: text = "fence.i"; break;
                default: text = "ebreak"; break;
            }
            if (stmt.syscallNum <= 1) {
                // The IR models the full integer ABI: a0-a7 are read as
                // arguments and a0 is defined as the result. Emit an
                // explicit helper call so the result assignment is not
                // silently dropped (a bare `/* ecall */;` left a0 stale).
                // ABI registers may be pointer-typed — route every argument
                // and the a0 result through intptr_t so the int32_t helper
                // boundary stays valid C.
                std::string args;
                for (uint32_t i = 0; i < 8; ++i) {
                    if (i) args += ", ";
                    args += "(int32_t)(intptr_t)(" +
                            nameOfReg(rv::A0 + i, names) + ")";
                }
                std::string rhs = std::string(stmt.syscallNum == 0
                                                  ? "dc_ecall("
                                                  : "dc_ebreak(") +
                                     args + ")";
                if (types) {
                    const std::string dt = typeName(types, rv::A0);
                    if (isPtrType(dt))
                        rhs = "(" + dt + ")(intptr_t)(" + rhs + ")";
                }
                return nameOfReg(rv::A0, names) + " = " + rhs +
                       "; /* " + text + " */";
            }
            return std::string("/* ") + text + " */ ;";
        }
    }
    return ";";
}

// Arity of a direct callee, recovered from its own lifted IR. Only the
// heuristic argument pass runs on the callee (no known-arity override), so
// recursive and mutually recursive calls terminate. Returns {int arity,
// FP arity}: integer and FP argument registers form independent ABI
// sequences, so a callee's params split into a-count and fa-count.
void refineCallArgCounts(Function& fn, const ElfFile& elf,
                         std::unordered_map<uint32_t, std::pair<int, int>>& cache);

std::pair<int, int> knownArities(
    const ElfFile& elf, const ExprPtr& callee, int fbInt, int fbFp,
    std::unordered_map<uint32_t, std::pair<int, int>>& cache) {
    if (!callee || callee->kind != Expr::Kind::Imm) return {fbInt, fbFp};
    const uint32_t addr = static_cast<uint32_t>(callee->imm);
    auto cached = cache.find(addr);
    if (cached != cache.end()) {
        // INT32_MIN marks an in-progress recursive query (cyclic call
        // graph): report the caller's fallback rather than recursing.
        return cached->second.first == INT32_MIN ? std::pair<int, int>{fbInt, fbFp}
                                                 : cached->second;
    }

    std::pair<int, int> arity{fbInt, fbFp};
    cache[addr] = {INT32_MIN, INT32_MIN};
    if (const ElfSymbol* sym = elf.functionAt(addr)) {
        if (sym->value == addr) {
            std::string error;
            if (auto fn = buildFunction(elf, *sym, error)) {
                annotateCallArgs(*fn);
                // Refine the callee's own call arities before reading its
                // signature: a pass-through callee never writes its argument
                // registers, so annotateCallArgs alone reports arity 0 and
                // analyzeSignature misses params that are only read as call
                // arguments (midustash -> ustash).
                refineCallArgCounts(*fn, elf, cache);
                int ia = 0, fa = 0;
                for (uint32_t r : analyzeSignature(*fn).params) {
                    if (rv::isFpArgReg(r)) ++fa; else ++ia;
                }
                arity = {ia, fa};
            }
        }
    }
    cache[addr] = arity;
    return arity;
}

void refineCallArgCounts(Function& fn, const ElfFile& elf,
                         std::unordered_map<uint32_t, std::pair<int, int>>& cache) {
    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    for (auto& block : fn.blocks) {
        for (auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call) {
                const auto ar = knownArities(elf, stmt.callee, stmt.argCount,
                                             stmt.fpArgCount, cache);
                stmt.argCount = ar.first;
                stmt.fpArgCount = ar.second;
                const size_t count = static_cast<size_t>(std::clamp(stmt.argCount, 0, 8));
                if (stmt.args.size() > count) stmt.args.resize(count);
            }
        }
        if ((block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump) &&
            !blockAt.count(block.term.target)) {
            const ExprPtr callee = Expr::makeImm(block.term.target);
            const auto ar = knownArities(elf, callee, block.term.argCount,
                                         block.term.fpArgCount, cache);
            block.term.argCount = ar.first;
            block.term.fpArgCount = ar.second;
        }
    }
}

// ---------------------------------------------------------------------------
// Control-flow structuring (M6): if/else and while loops with break/continue.
// Recursive region emission over dominators/postdominators and natural loops;
// any construct that does not form a clean single-entry region falls back to
// the label/goto form, so output is always emitted and semantics preserved.
// ---------------------------------------------------------------------------

ExprPtr negateCond(const ExprPtr& e);

// `(a < b) != 0` is just `a < b`; `(a < b) == 0` is its negation. The lifter
// and propagation produce these forms around branch conditions constantly.
ExprPtr tidyCond(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Bin && (e->binOp == BinOp::Eq || e->binOp == BinOp::Ne) &&
        e->rhs && e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 &&
        e->lhs && e->lhs->kind == Expr::Kind::Bin && isComparison(e->lhs->binOp)) {
        return e->binOp == BinOp::Eq ? negateCond(e->lhs) : e->lhs;
    }
    // In condition position `x != 0` is just `x` and `x == 0` is `!x` —
    // every emitted operand is a 32-bit scalar, so truthiness matches.
    // Opaque is excluded: its `0 /* unknown */` text is clearer under `!= 0`.
    if (e && e->kind == Expr::Kind::Bin && (e->binOp == BinOp::Eq || e->binOp == BinOp::Ne) &&
        e->rhs && e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 &&
        e->lhs && e->lhs->kind != Expr::Kind::Imm && e->lhs->kind != Expr::Kind::Opaque) {
        return e->binOp == BinOp::Ne ? e->lhs : Expr::makeUn(UnOp::LogNot, e->lhs);
    }
    return e;
}

ExprPtr negateCond(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Bin && isComparison(e->binOp)) {
        BinOp inv = e->binOp;
        switch (e->binOp) {
            case BinOp::Eq: inv = BinOp::Ne; break;
            case BinOp::Ne: inv = BinOp::Eq; break;
            case BinOp::Lt: inv = BinOp::Ge; break;
            case BinOp::Ge: inv = BinOp::Lt; break;
            case BinOp::Gt: inv = BinOp::Le; break;
            case BinOp::Le: inv = BinOp::Gt; break;
            case BinOp::LtU: inv = BinOp::GeU; break;
            case BinOp::GeU: inv = BinOp::LtU; break;
            case BinOp::GtU: inv = BinOp::LeU; break;
            case BinOp::LeU: inv = BinOp::GtU; break;
            default: break;
        }
        return Expr::makeBin(inv, e->lhs, e->rhs);
    }
    return Expr::makeUn(UnOp::LogNot, e);
}

struct LoopRegion {
    std::set<int> body;
    int exit = -1;  // single exit block; -1 = infinite loop
    bool structurable = false;
    int preHeader = -1;  // block immediately before header (for-loop init), -1 = none
    int latch = -1;      // block that jumps back to header (for-loop step), -1 = none
};

// Source comment for a goto-target label at machine address `addr`: the
// file:line of the last line-program row at or before it ("" when absent).
std::string lineCommentText(const std::vector<LineMark>* marks, uint32_t addr) {
    if (!marks) return "";
    const LineMark* best = nullptr;
    for (const LineMark& m : *marks) {
        if (m.addr > addr) break;
        best = &m;
    }
    if (!best || best->file.empty()) return "";
    return " /* " + best->file + ":" + std::to_string(best->line) + " */";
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

class Structurer {
public:
    Structurer(Function& fn, const ElfFile& elf, bool returnsValue,
               const TypeMap* types = nullptr, CalleeTypes* calleeTypes = nullptr,
               const StructMap* structs = nullptr,
               const ScalarObjectMap* scalarObjs = nullptr,
               const RegNames* names = nullptr,
               const FrameSlots* slots = nullptr,
               const std::vector<LineMark>* lineMarks = nullptr,
               bool fpReturn = false,
               const ConstInitPlan* constInit = nullptr)
        : fn_(fn), elf_(elf), returnsValue_(returnsValue), types_(types),
          calleeTypes_(calleeTypes), structs_(structs), scalarObjs_(scalarObjs),
          names_(names), slots_(slots), lineMarks_(lineMarks),
          fpReturn_(fpReturn), cip_(constInit) {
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
        idom_ = domOf(rpreds_, fn_.entry, rpo_);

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
    }

    std::string emit() {
        for (int b : rpo_) {
            if (!consumed_[b]) emitSeq(b, {});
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
                                         lineCommentText(lineMarks_, fn_.blocks[b].start) + "\n");
        }
        for (const auto& [h, pos] : contLabelPos_) {
            if (needLoopLabel_.count(h))
                inserts.emplace_back(pos, "L_cont_" + hexDigits(fn_.blocks[h].start) + ": ;\n");
        }
        std::sort(inserts.begin(), inserts.end(),
                  [](const auto& a, const auto& b) { return a.first > b.first; });
        for (const auto& [pos, text] : inserts) out_.insert(pos, text);
        return out_;
    }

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
        std::unordered_set<uint32_t> blkStarts;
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
                const std::string tn = typeName(types_, regs.front());
                for (uint32_t r : regs) {
                    if (typeName(types_, r) != tn) { typed = false; break; }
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
                    if (s.kind != StmtKind::Assign || s.dst == rv::X0 ||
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

                const std::string tn = typeName(types_, decls.front().first);
                for (uint32_t r : declRegs) {
                    if (typeName(types_, r) != tn) { ok = false; break; }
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
    };
    struct Region {
        std::set<int> set;
        bool valid = true;
    };

    Function& fn_;
    const ElfFile& elf_;
    bool returnsValue_;
    const TypeMap* types_ = nullptr;
    CalleeTypes* calleeTypes_ = nullptr;
    const StructMap* structs_ = nullptr;
    const ScalarObjectMap* scalarObjs_ = nullptr;
    const RegNames* names_ = nullptr;
    const FrameSlots* slots_ = nullptr;
    const std::vector<LineMark>* lineMarks_ = nullptr;
    bool fpReturn_ = false;
    int virtualExit_ = 0;
    std::unordered_map<uint32_t, int> blockAt_;
    std::vector<std::vector<int>> rsucc_, rpreds_, fsucc_;
    std::vector<int> rpo_, idom_, ipdom_;
    std::unordered_map<int, LoopRegion> loops_;
    std::vector<bool> consumed_;
    std::set<int> guardMerged_;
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
    // Recovered constant-initializer regions (see ConstInitPlan): covered
    // statements are skipped and store-region payloads (memcpy lines) are
    // emitted at the run's first statement. Null when none were recovered.
    const ConstInitPlan* cip_ = nullptr;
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

    void findLoops() {
        const int n = static_cast<int>(fn_.blocks.size());
        for (int u = 0; u < n; ++u) {
            for (int h : rsucc_[u]) {
                if (!dominates(h, u)) continue;  // backedge h <- u
                std::set<int> body;
                body.insert(h);
                std::vector<int> stack{u};
                while (!stack.empty()) {
                    const int x = stack.back();
                    stack.pop_back();
                    if (body.count(x)) continue;
                    body.insert(x);
                    for (int p : rpreds_[x]) stack.push_back(p);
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
            // block exits constrain structuring. Multiple exits -> goto form.
            if (exits.size() == 1) {
                L.exit = *exits.begin();
                L.structurable = true;
            } else if (exits.empty()) {
                L.exit = -1;
                L.structurable = true;
            }

            // For-loop induction recovery: a pre-header block whose only
            // successor is the loop header (the init) plus a latch block that
            // jumps back to the header (the step) identify a `for` shape.
            L.preHeader = -1;
            L.latch = -1;
            for (int p : rpreds_[h]) {
                if (L.body.count(p)) continue;  // inside the loop: not a pre-header
                if (rsucc_[p].size() != 1 || rsucc_[p][0] != h) continue;
                L.preHeader = p;
                break;
            }
            // Latch: body block with a back-edge to the header.
            for (int x : L.body) {
                for (int s : rsucc_[x]) {
                    if (s == h) {
                        L.latch = x;
                        break;
                    }
                }
                if (L.latch != -1) break;
            }
        }
    }

    void line(const std::string& s) {
        if (s.empty()) return;  // suppressed statements (e.g. spill self-assigns)
        out_.append(static_cast<size_t>(depth_) * 2, ' ');
        out_ += s;
        out_ += '\n';
    }

    // Emits a block's statements, skipping statements covered by a recovered
    // constant-initializer region and emitting the region's payload (a
    // memcpy line for store runs) where the run started. Every site that
    // prints a block's stmt list must go through here so covered statements
    // cannot leak into the output twice (once as payload, once as stmts).
    void emitStmts(int blockId) {
        const BasicBlock& block = fn_.blocks[blockId];
        for (size_t i = 0; i < block.stmts.size(); ++i) {
            if (cip_) {
                if (const auto* pl = cip_->payload(blockId, i))
                    for (const std::string& t : *pl) line(t);
                if (cip_->skips(blockId, i)) continue;
            }
            line(stmtText(block.stmts[i], elf_, types_, calleeTypes_, structs_,
                          scalarObjs_, names_, slots_));
        }
    }

    void gotoLabel(int b) {
        line(gotoTargetText(b));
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
        // Skip pre-headers of unconsumed structurable loops that have a clean
        // for-loop shape: emitLoop will consume the init and emit a `for`.
        for (auto& [h, L] : loops_) {
            if (L.preHeader == cur && !consumed_[h] && L.structurable &&
                !stop.count(h) && regionClean(L.body, stop)) {
                if (forEmittable(h, L)) {
                    consumed_[cur] = true;
                    if (fn_.blocks[cur].succ.size() == 1) {
                        return advance(fn_.blocks[cur].succ[0], stop);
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
        emitStmts(cur);
        const Terminator& term = block.term;
        switch (term.kind) {
            case TermKind::Return:
                if (!returnsViaCall(block, elf_, calleeTypes_))
                    line(returnStmt(term, returnsValue_, types_, &elf_, structs_, scalarObjs_, names_, slots_, fpReturn_));
                return -1;
            case TermKind::TailCall:
                line(retCallText(elf_, calleeTypes_, term.target, term.argCount,
                                 term.fpArgCount, types_,
                                 term.tailArgs.empty() ? nullptr : &term.tailArgs,
                                 structs_, scalarObjs_, names_, slots_, fpReturn_));
                return -1;
            case TermKind::IndirectJump: {
                ExprPrinter printer(types_, &elf_, structs_, scalarObjs_, names_, slots_);
                if (term.isSwitch) {
                    line("switch (" + printer.print(term.switchIndex, 0) + ") {");
                    depth_++;
                    // Inline-case switch structuring (M7): emit each case body
                    // inline when it is a single block that nothing else needs
                    // a label for; otherwise emit a `case N: goto L_x;` arm.
                    // Per-body classification keeps common shapes working —
                    // e.g. a default block shared with a bounds-check guard
                    // stays a goto arm while the other cases inline.
                    struct SwitchBody {
                        int64_t value;
                        uint32_t addr;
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
                    const int nBlocks = static_cast<int>(fn_.blocks.size());
                    // Case values may share one target block. Every occurrence
                    // of a duplicated id must take the armed `goto` path:
                    // inlining the first occurrence would consume the block
                    // without recording blockPos_, leaving the later `goto
                    // L_<addr>` with no label to land on.
                    std::unordered_map<int, int> bodyIdCount;
                    for (const auto& b : bodies)
                        if (b.id >= 0) ++bodyIdCount[b.id];
                    std::unordered_set<int> dupBodyIds;
                    for (const auto& [id, cnt] : bodyIdCount)
                        if (cnt > 1) dupBodyIds.insert(id);
                    std::vector<char> arm(nb, 0);
                    std::vector<int> fallTarget(nb, -1);
                    std::unordered_map<int, int> idToIdx;
                    std::set<int> bodyIds;
                    for (int i = 0; i < nb; ++i) {
                        const int id = bodies[i].id;
                        if (id < 0 || id == cur || consumed_[id] || stop.count(id) ||
                            dupBodyIds.count(id) || idToIdx.count(id)) {
                            arm[i] = 1;
                        } else {
                            idToIdx[id] = i;
                            bodyIds.insert(id);
                        }
                    }

                    // Monotone classification: hard term/pred failures arm a
                    // body; join conflicts and bad fallthroughs arm more.
                    // Arms only grow, so this reaches a fixpoint.
                    for (bool changed = true; changed;) {
                        changed = false;
                        for (int i = 0; i < nb && !arm[i]; ++i) {
                            const auto& bb = fn_.blocks[bodies[i].id];
                            bool bad = false;
                            switch (bb.term.kind) {
                                case TermKind::Return:
                                case TermKind::TailCall:
                                    break;
                                case TermKind::Jump:
                                    for (int s : bb.succ) {
                                        if (s < 0 || s >= nBlocks || bodyIds.count(s)) bad = true;
                                    }
                                    break;
                                case TermKind::Fall: {
                                    auto it = blockAt_.find(bb.end);
                                    if (it == blockAt_.end()) {
                                        bad = true;
                                    } else {
                                        fallTarget[i] = it->second;
                                    }
                                    break;
                                }
                                default:
                                    bad = true;
                                    break;
                            }
                            if (!bad) {
                                for (int p : rpreds_[bodies[i].id]) {
                                    if (p == cur) continue;
                                    const auto pit = idToIdx.find(p);
                                    if (pit == idToIdx.end() || arm[pit->second]) {
                                        bad = true;
                                        break;
                                    }
                                }
                            }
                            if (bad) {
                                arm[i] = 1;
                                changed = true;
                            }
                        }
                        // Join targets among surviving Jump bodies.
                        std::set<int> joins;
                        for (int i = 0; i < nb; ++i) {
                            if (arm[i]) continue;
                            const auto& bb = fn_.blocks[bodies[i].id];
                            if (bb.term.kind != TermKind::Jump) continue;
                            for (int s : bb.succ) joins.insert(s);
                        }
                        const bool joinConflict = joins.size() > 1;
                        const int joinBlock = joins.size() == 1 ? *joins.begin() : -1;
                        for (int i = 0; i < nb && !arm[i]; ++i) {
                            const auto& bb = fn_.blocks[bodies[i].id];
                            if (bb.term.kind == TermKind::Jump && joinConflict) {
                                arm[i] = 1;
                                changed = true;
                                continue;
                            }
                            if (bb.term.kind == TermKind::Fall && fallTarget[i] != -1) {
                                const int expected = i + 1 < nb ? bodies[i + 1].id : joinBlock;
                                if (expected == -1 || fallTarget[i] != expected) {
                                    arm[i] = 1;
                                    changed = true;
                                }
                            }
                        }
                    }

                    // Recompute the join among the final inline Jump bodies.
                    int joinBlock = -1;
                    {
                        std::set<int> joins;
                        for (int i = 0; i < nb; ++i) {
                            if (arm[i]) continue;
                            const auto& b = fn_.blocks[bodies[i].id];
                            if (b.term.kind == TermKind::Jump) {
                                for (int s : b.succ) joins.insert(s);
                            }
                        }
                        if (joins.size() == 1) joinBlock = *joins.begin();
                    }

                    // Multi-block body expansion: an armed body may still
                    // inline when its private region — blocks reachable only
                    // through the body entry — exits solely to the join (or
                    // nowhere, i.e. every path returns). A successor joins
                    // the region only when ALL its preds are already inside,
                    // which rejects shared tails, the join itself, and every
                    // other case entry. Exits to anything else (the next
                    // case, loop actions, outer stops, labels) disqualify
                    // the body: emitSeq's internal branches may only stop at
                    // ONE join, so fallthrough is left to single-block bodies.
                    std::vector<char> multi(nb, 0);
                    {
                        const int nB = static_cast<int>(fn_.blocks.size());
                        std::set<int> bodyIdSet;
                        for (const auto& b : bodies) {
                            if (b.id >= 0) bodyIdSet.insert(b.id);
                        }
                        std::vector<std::set<int>> exitsOf(nb);
                        for (int i = 0; i < nb; ++i) {
                            if (!arm[i] || bodies[i].id < 0) continue;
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
                        int expJoin = joinBlock;
                        if (expJoin == -1) {
                            // Candidate joins: every raw exit first (stopping
                            // earlier inlines less), then each exit's ultimate
                            // sink (covers exits that are themselves forward
                            // stubs to a shared join). A candidate is viable
                            // only when EVERY exit of EVERY armed body is the
                            // candidate or forwards to it.
                            std::vector<int> candRaw, candSink;
                            {
                                std::set<int> raw, sinks;
                                for (int i = 0; i < nb; ++i) {
                                    if (!arm[i] || bodies[i].id < 0 ||
                                        dupBodyIds.count(bodies[i].id))
                                        continue;
                                    for (int e : exitsOf[i]) {
                                        raw.insert(e);
                                        const int s = sinkOf(e);
                                        if (s != -1) sinks.insert(s);
                                    }
                                }
                                for (int c : raw) {
                                    if (c >= 0 && c < nB && !bodyIdSet.count(c) &&
                                        c != cur)
                                        candRaw.push_back(c);
                                }
                                for (int c : sinks) {
                                    if (c >= 0 && c < nB && !bodyIdSet.count(c) &&
                                        c != cur &&
                                        std::find(candRaw.begin(), candRaw.end(),
                                                  c) == candRaw.end())
                                        candSink.push_back(c);
                                }
                            }
                            auto viable = [&](int c) {
                                for (int i = 0; i < nb; ++i) {
                                    if (!arm[i] || bodies[i].id < 0 ||
                                        dupBodyIds.count(bodies[i].id))
                                        continue;
                                    for (int e : exitsOf[i]) {
                                        if (e != c && !fwdToJoin(e, c))
                                            return false;
                                    }
                                }
                                return true;
                            };
                            for (int c : candRaw) {
                                if (viable(c)) { expJoin = c; break; }
                            }
                            if (expJoin == -1) {
                                for (int c : candSink) {
                                    if (viable(c)) { expJoin = c; break; }
                                }
                            }
                            if (expJoin == -1 && !candRaw.empty() &&
                                !candSink.empty()) {
                                expJoin = -2;  // conflicting joins: no expansion
                            }
                        }
                        for (int i = 0; i < nb && expJoin != -2; ++i) {
                            // Duplicated ids stay pure gotos: expanding the
                            // same block under two case labels via emitSeq
                            // would emit it twice and corrupt blockPos_.
                            if (!arm[i] || bodies[i].id < 0 ||
                                dupBodyIds.count(bodies[i].id)) continue;
                            const auto& ex = exitsOf[i];
                            bool ok = ex.empty();
                            if (!ok && expJoin != -1 && !bodyIdSet.count(expJoin)) {
                                ok = true;
                                for (int e : ex) {
                                    if (e != expJoin && !fwdToJoin(e, expJoin)) {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if (ok) {
                                multi[i] = 1;
                                if (joinBlock == -1 && expJoin != -1) joinBlock = expJoin;
                            }
                        }
                    }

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
                        const SwitchBody& body = bodies[i];
                        if (multi[i]) {
                            line(body.isDefault ? "default:"
                                                : "case " + caseValueText(cur, body.value) + ":");
                            std::set<int> bstop;
                            if (joinBlock != -1) bstop.insert(joinBlock);
                            depth_++;
                            const int r = emitSeq(body.id, bstop);
                            depth_--;
                            if (r >= 0 && r == joinBlock) line("break;");
                            // r == -1 means every path returned or looped away.
                            continue;
                        }
                        if (arm[i]) {
                            armGoto(body.isDefault ? "default: "
                                                   : "case " + caseValueText(cur, body.value) + ": ",
                                    body);
                            continue;
                        }
                        const int targetId = body.id;
                        consumed_[targetId] = true;
                        // Record the emission position so a `goto` into this
                        // body (case->case edge, shared forwarder) retrofits a
                        // label here instead of dangling.
                        blockPos_[targetId] = out_.size();
                        const BasicBlock& cb = fn_.blocks[targetId];
                        line(body.isDefault ? "default:"
                                            : "case " + caseValueText(cur, body.value) + ":");
                        depth_++;
                        emitStmts(targetId);
                        switch (cb.term.kind) {
                            case TermKind::Return:
                                if (!returnsViaCall(cb, elf_, calleeTypes_))
                                    line(returnStmt(cb.term, returnsValue_, types_, &elf_, structs_, scalarObjs_, names_, slots_, fpReturn_));
                                break;
                            case TermKind::TailCall:
                                line(retCallText(elf_, calleeTypes_, cb.term.target,
                                                 cb.term.argCount, cb.term.fpArgCount, types_,
                                                 cb.term.tailArgs.empty()
                                                     ? nullptr
                                                     : &cb.term.tailArgs,
                                                 structs_, scalarObjs_, names_,
                                                 slots_, fpReturn_));
                                break;
                            case TermKind::Jump:
                                line("break;");
                                break;
                            case TermKind::Fall:
                                break;  // verified fallthrough to next body/join
                            default:
                                line("goto L_" + hexDigits(cb.start) + ";");
                                break;
                        }
                        depth_--;
                    }
                    depth_--;
                    line("}");
                    // `break` exits to whatever is emitted next, so the join
                    // block must be emitted immediately after the switch.
                    if (joinBlock != -1) return advance(joinBlock, stop);
                    return -1;
                }
                line("goto *((void *)(intptr_t)(" + printer.print(term.targetExpr, 0) +
                     "));  /* indirect */");
                return -1;
            }
            case TermKind::Fall: {
                auto it = blockAt_.find(block.end);
                if (it == blockAt_.end()) {
                    line(returnStmt(block.term, returnsValue_, types_, &elf_, structs_, scalarObjs_, names_, slots_, fpReturn_));
                    return -1;
                }
                return advance(it->second, stop);
            }
            case TermKind::Jump:
                return advance(blockAt_.at(term.target), stop);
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
    int advance(int S, const std::set<int>& stop) {
        if (!ctx_.empty()) {
            const LoopCtx& L = ctx_.back();
            if (S == L.header || (L.latch != -1 && S == L.latch)) {
                line("continue;");
                return -1;
            }
            if (S == L.exit) {
                line("break;");
                return -1;
            }
            if (outerLoopTarget(S)) {
                for (size_t i = ctx_.size() - 1; i-- > 0;) {
                    const LoopCtx& O = ctx_[i];
                    if (S == O.header || (O.latch != -1 && S == O.latch)) {
                        line(outerLoopGoto(static_cast<int>(i)));
                        return -1;
                    }
                }
            }
            if (!L.body->count(S)) {
                gotoLabel(S);
                return -1;
            }
        }
        if (stop.count(S)) return S;
        if (consumed_[S]) {
            gotoLabel(S);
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
            if (S == L.exit) return "break;";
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

    Region reach(int start, int J, const std::set<int>& stop, int cur) {
        Region r;
        if (start == J) return r;
        const int n = static_cast<int>(fn_.blocks.size());
        std::vector<int> stack{start};
        while (!stack.empty()) {
            const int x = stack.back();
            stack.pop_back();
            if (x == J || r.set.count(x)) continue;
            if (x < 0 || x >= n || consumed_[x] || x == cur || stop.count(x)) {
                r.valid = false;
                continue;
            }
            r.set.insert(x);
            for (int s : rsucc_[x]) stack.push_back(s);
        }
        return r;
    }

    bool exitsOk(const Region& r, int J, const std::set<int>& stop) const {
        for (int x : r.set) {
            for (int s : rsucc_[x]) {
                if (r.set.count(s) || s == J || stop.count(s)) continue;
                if (!ctx_.empty()) {
                    const LoopCtx& L = ctx_.back();
                    if (s == L.header || s == L.exit) continue;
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
                for (uint32_t r = 0; r < 32; ++r)
                    if (isCallerSaved(r) && condReads.count(r)) return true;
                for (uint32_t r = rv::F0; r <= rv::F31; ++r)
                    if (isCallerSaved(r) && condReads.count(r)) return true;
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
        ctx_.push_back({h, L.exit, &L.body});
        ExprPrinter printer(types_, &elf_, structs_, scalarObjs_, names_, slots_);
        line("while (" + printer.print(enterCond, 0) + ") {");
        depth_++;
        emitStmts(h);
        emitSeq(bodyNext, innerStop);
        const std::string tail =
            std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
        if (out_.size() >= tail.size() &&
            out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
            out_.erase(out_.size() - tail.size());
        }
        emitContLabel(h);
        depth_--;
        line("}");
        ctx_.pop_back();
        return advance(L.exit, stop);
    }

    int emitCond(int cur, const std::set<int>& stop) {
        const Terminator& term = fn_.blocks[cur].term;
        ExprPrinter printer(types_, &elf_, structs_, scalarObjs_, names_, slots_);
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
                              names_, slots_, fpReturn_));
            line(retCallText(elf_, calleeTypes_, term.fallthrough,
                             term.argCount, term.fpArgCount, types_, nullptr,
                             structs_, scalarObjs_, names_, slots_, fpReturn_));
            return -1;
        }
        if (T == -1) {
            line("if (" + cond + ") " +
                 condCallText(elf_, calleeTypes_, term.target, term.argCount,
                              term.fpArgCount, types_, structs_, scalarObjs_,
                              names_, slots_, fpReturn_));
            return advance(F, stop);
        }
        if (F == -1) {
            line("if (" + ncond + ") " +
                 condCallText(elf_, calleeTypes_, term.fallthrough,
                              term.argCount, term.fpArgCount, types_, structs_,
                              scalarObjs_, names_, slots_, fpReturn_));
            return advance(T, stop);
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
        bool merged = false;
        for (;;) {
            const auto guardBlock = [&](int arm) -> const BasicBlock* {
                if (arm < 0 || arm == cur || consumed_[arm] || stop.count(arm)) return nullptr;
                const BasicBlock& b = fn_.blocks[arm];
                if (b.term.kind != TermKind::CondJump || !b.stmts.empty()) return nullptr;
                for (int p : rpreds_[arm]) {
                    if (p != cur) return nullptr;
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
            merged = true;
        }
        if (merged) ncond = "!(" + cond + ")";

        // One-sided branches: break / continue / goto.
        if (isAction(T, stop)) {
            line("if (" + cond + ") " + actionText(T));
            return advance(F, stop);
        }
        if (isAction(F, stop)) {
            line("if (" + ncond + ") " + actionText(F));
            return advance(T, stop);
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
                line("if (" + cond + ") {");
                depth_++;
                emitSeq(T, stop);
                depth_--;
                line("}");
                return advance(F, stop);
            }
            if (contArm(F, T)) {
                line("if (" + ncond + ") {");
                depth_++;
                emitSeq(F, stop);
                depth_--;
                line("}");
                return advance(T, stop);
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
                if (!bb.stmts.empty() || bb.term.kind != TermKind::Return) {
                    return nullptr;
                }
                for (int p : rpreds_[b]) {
                    // A merged &&/|| guard block is folded into this
                    // branch's condition, so its edge to `b` is subsumed.
                    if (p != cur && !guardMerged_.count(p)) return nullptr;
                }
                // No retVal means the conventional `return a0`.
                return bb.term.retVal ? bb.term.retVal : Expr::makeReg(rv::A0);
            };
            // An arm can also be a whole region that emits exactly one
            // `return <expr>;` line (e.g. a nested return-diamond). Probe it
            // transactionally: emit into out_, keep the consumed-block marks
            // on success, roll everything back on failure.
            const auto probeRet = [&](int b, std::string& exprOut) -> bool {
                if (!returnsValue_ || b < 0 || b == cur || consumed_[b] ||
                    stop.count(b)) {
                    return false;
                }
                const std::string savedOut = out_;
                const auto savedPos = blockPos_;
                const auto savedNeed = needLabel_;
                const auto savedConsumed = consumed_;
                const auto savedMerged = guardMerged_;
                emitSeq(b, stop);
                const std::string tail = out_.substr(savedOut.size());
                const size_t nl = tail.find('\n');
                bool ok = nl != std::string::npos &&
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
                    // Keep consumed_/guardMerged_ — the ternary covers every
                    // block the probe emitted.
                    return true;
                }
                out_ = savedOut;
                blockPos_ = savedPos;
                needLabel_ = savedNeed;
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
            // Probe both arms under one outer transaction: a successful probe
            // keeps its consumed-block marks, so if either arm fails the whole
            // attempt must roll back or the fallback path would skip blocks.
            const std::string savedOut = out_;
            const auto savedPos = blockPos_;
            const auto savedNeed = needLabel_;
            const auto savedConsumed = consumed_;
            const auto savedMerged = guardMerged_;
            const auto tt = armText(T);
            const auto ft = armText(F);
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
                    line("return " + cond + " ? " + arm(*tt) + " : " + arm(*ft) + ";");
                    return -1;
                }
            }
            out_ = savedOut;
            blockPos_ = savedPos;
            needLabel_ = savedNeed;
            consumed_ = savedConsumed;
            guardMerged_ = savedMerged;
            const Region thenR = reach(T, -1, stop, cur);
            const Region elseR = reach(F, -1, stop, cur);
            if (thenR.valid && elseR.valid && disjoint(thenR.set, elseR.set) &&
                sealed(thenR) && sealed(elseR)) {
                // Both arms are sealed regions ending at the virtual exit —
                // every path terminates explicitly, so the else is always
                // redundant: `if (c) { ... return x; } <else body>`.
                line("if (" + cond + ") {");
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
                    line("if (" + ncond + ") {");
                    depth_++;
                    emitSeq(F, inner);
                    depth_--;
                    line("}");
                } else if (F == J) {
                    line("if (" + cond + ") {");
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
                        line("if (" + cond + ") {");
                        depth_++;
                        emitSeq(T, inner);
                        depth_--;
                        line("}");
                        emitSeq(F, inner);
                        return advance(J, stop);
                    }
                    if (!fJ) {
                        line("if (" + ncond + ") {");
                        depth_++;
                        emitSeq(F, inner);
                        depth_--;
                        line("}");
                        emitSeq(T, inner);
                        return advance(J, stop);
                    }
                    line("if (" + cond + ") {");
                    depth_++;
                    emitSeq(T, inner);
                    depth_--;
                    line("} else {");
                    depth_++;
                    emitSeq(F, inner);
                    depth_--;
                    line("}");
                }
                return advance(J, stop);
            }
        }

        // Fallback: conditional goto; the fallthrough path continues here and
        // the target is emitted (with a label) by the outer walk.
        line("if (" + cond + ") " + gotoTargetText(T));
        return advance(F, stop);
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
        condOut = ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_}.print(cond, 0);
        return true;
    }

    int emitLoop(int h, const LoopRegion& L, const std::set<int>& stop) {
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
                condText = ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_}.print(negateCond(tidyCond(header.term.cond)), 0);
            } else if (F == L.exit && T != -1 && L.body.count(T)) {
                clean = true;
                inside = T;
                condText = ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_}.print(tidyCond(header.term.cond), 0);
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
                std::string t = stmtText(stmt, elf_, types_, calleeTypes_, structs_, scalarObjs_, names_, slots_);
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
                    ExprPrinter p{types_, &elf_, structs_, scalarObjs_, names_, slots_};
                    std::string rhs = p.print(dexpr, 0);
                    rhs = ptrObjAssignRhs(dexpr, rhs, types_, dreg);
                    rhs = ptrArithIntDstRhs(dexpr, rhs, p, types_, dreg);
                    // Only the first declarator carries the decl-specifier;
                    // every promoted assign shares the clause's type.
                    if (i == 0)
                        initText += typeName(types_, dreg) + " ";
                    initText += nameOfReg(dreg, names_) + " = " + rhs;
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
                        initText += typeName(types_, reg) + " ";
                        firstDecl = false;
                    }
                    ExprPrinter p{types_, &elf_, structs_, scalarObjs_, names_, slots_};
                    std::string rhs = p.print(expr, 0);
                    rhs = ptrObjAssignRhs(expr, rhs, types_, reg);
                    rhs = ptrArithIntDstRhs(expr, rhs, p, types_, reg);
                    initText += nameOfReg(reg, names_) + " = " + rhs;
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
                ctx_.push_back({h, L.exit, &L.body, L.latch});
                line("for (" + initText + "; " + forCond + "; " + stepText + ") {");
                depth_++;
                emitSeq(forBody, innerStop);
                // A trailing `continue;` is implied by falling off the body.
                const std::string tail = std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
                if (out_.size() >= tail.size() && out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
                    out_.erase(out_.size() - tail.size());
                }
                emitContLabel(h);
                depth_--;
                line("}");
                ctx_.pop_back();
                return advance(L.exit, stop);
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
                    ctx_.push_back({h, L.exit, &L.body});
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
                    }
                    emitContLabel(h);
                    depth_--;
                    line("} while (" +
                         ExprPrinter{types_, &elf_, structs_, scalarObjs_, names_, slots_}.print(cont, 0) + ");");
                    ctx_.pop_back();
                    return advance(L.exit, stop);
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
                ctx_.push_back({h, L.exit, &L.body});
                ExprPrinter printer{types_, &elf_, structs_, scalarObjs_, names_, slots_};
                line("while (" + printer.print(proceed, 0) + ") {");
                depth_++;
                emitSeq(B, innerStopX);
                const std::string tail =
                    std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
                if (out_.size() >= tail.size() &&
                    out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
                    out_.erase(out_.size() - tail.size());
                }
                emitContLabel(h);
                depth_--;
                line("}");
                ctx_.pop_back();
                return advance(L.exit, stop);
            }
        }

        consumed_[h] = true;
        blockPos_[h] = out_.size();
        ctx_.push_back({h, L.exit, &L.body});
        line(clean ? "while (" + condText + ") {" : "while (1) {");
        depth_++;
        emitSeq(clean ? inside : h, innerStop);
        // A trailing top-level `continue;` is implied by falling off the body.
        const std::string tail = std::string(static_cast<size_t>(depth_) * 2, ' ') + "continue;\n";
        if (out_.size() >= tail.size() && out_.compare(out_.size() - tail.size(), tail.size(), tail) == 0) {
            out_.erase(out_.size() - tail.size());
        }
        emitContLabel(h);
        depth_--;
        line("}");
        ctx_.pop_back();

        if (L.exit == -1) return -1;
        return advance(L.exit, stop);
    }
};

class Emitter {
public:
    Emitter(Function& fn, const ElfFile& elf, bool structure,
            const std::unordered_map<uint32_t, std::string>* callReturns = nullptr,
            const std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>>* callParams = nullptr,
            const TypeOverrides* typeOverrides = nullptr,
            const ScalarObjectMap* scalarObjs = nullptr,
            const StructOverrides* structOverrides = nullptr,
            const FnRegNames* regNames = nullptr,
            const FnFrameSlots* frameSlots = nullptr,
            const FnSourceLocs* sourceLocs = nullptr,
            const FnLineMarks* lineMarks = nullptr)
        : fn_(fn), elf_(elf), structure_(structure), scalarObjs_(scalarObjs) {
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
        prepareCalls(fn_, elf_);
        for (const auto& block : fn_.blocks) blockAt_[block.start] = block.id;
        // Call-site argument casts must honor the same --type/DWARF
        // overrides the program-wide prototype pass applies, or callers
        // can cast to a different signature than the callee declares.
        calleeTypes_.overrides = typeOverrides;
        sig_ = analyzeSignature(fn_);
        override_ = findOverride(typeOverrides, fn_.address);
        // A `void` override flips the whole emission path to the void
        // convention (bare `return;`, void prototype) just like an
        // inferred void signature.
        if (override_ && !override_->returnsValue) sig_.returnsValue = false;
        // Void-callee tail calls emit `f(); return a0;` — declare a0 when
        // nothing else does (analyzeSignature can't see callee voidness).
        // FP returns use `return fa0` instead.
        const uint32_t retReg = sig_.fpReturn ? rv::FA0 : rv::A0;
        if (sig_.returnsValue &&
            std::find(sig_.params.begin(), sig_.params.end(), retReg) ==
                sig_.params.end() &&
            std::find(sig_.locals.begin(), sig_.locals.end(), retReg) ==
                sig_.locals.end() &&
            voidTailCallNeedsA0(fn_, elf_, &calleeTypes_)) {
            sig_.locals.push_back(retReg);
        }
        // ecall/ebreak emit `a0 = dc_ecall(a0..a7)` — every integer ABI
        // register the helper names must be declared. analyzeSignature
        // defs them but never reads them, so they only appear in locals
        // when otherwise touched; params already count as declared.
        {
            bool hasEcall = false;
            for (const auto& b : fn_.blocks)
                for (const auto& s : b.stmts)
                    if (s.kind == StmtKind::Syscall && s.syscallNum <= 1) {
                        hasEcall = true;
                        break;
                    }
            if (hasEcall) {
                for (uint32_t i = 0; i < 8; ++i) {
                    const uint32_t r = rv::A0 + i;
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
        types_ = inferRegTypes(fn_, callReturns, callParams);
        // Authoritative param types (--type / DWARF) also type the ABI
        // registers in the body: the signature already declares them, so
        // dereference forms and p[i] indexing must agree with it.
        if (override_ && override_->hasParams) {
            for (size_t i = 0; i < override_->params.size() && i < 8; ++i)
                if (!override_->params[i].empty())
                    types_[rv::A0 + static_cast<uint32_t>(i)] =
                        override_->params[i];
        }
        // sret: a0 is the hidden struct-return pointer — the function
        // returns void and a0 prints as `sret` unless a DWARF name exists.
        // Skipped under --type/DWARF overrides, which stay authoritative.
        if (!override_ && sig_.returnsValue &&
            detectSretReturn(fn_, sig_, &types_)) {
            sig_.returnsValue = false;
            ownNames_ = names_ ? *names_ : RegNames{};
            if (!ownNames_.count(rv::A0)) ownNames_[rv::A0] = "sret";
            names_ = &ownNames_;
        }
        const std::unordered_map<uint32_t, StructOverride>* fnStructs = nullptr;
        if (structOverrides) {
            const auto sit = structOverrides->find(fn_.address);
            if (sit != structOverrides->end()) fnStructs = &sit->second;
        }
        structs_ = recoverStructs(fn_, &types_, fnStructs);
        recoverBitfields(fn_, structs_, slots_);
        recoverFrameStructs();
        computeOrder();
        // Dense-switch enum recovery runs last: prepareCalls above has
        // finalized the switch case lists this scans.
        switchEnums_ = recoverSwitchEnums(fn_);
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
                    m.ctype = typeName(&types_, reg);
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
                            slots_};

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
                } else if (s.kind != StmtKind::Store || s.atomic ||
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
                        !isPtrType(typeName(&types_, e.dst))) {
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
                    if (bread.count(rv::SP) || bread.count(rv::S0)) continue;
                    base = printer.print(r.baseExpr, 0);
                    if (base.empty()) continue;
                    base = "(intptr_t)(" + base + ")" +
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
                    .push_back("memcpy((void *)(" + base + "), " + lit + ", " +
                               std::to_string(r.bytes.size()) + ");");
            }
            constPlan_.covered[r.block].push_back(
                {r.firstStmt, r.firstStmt + r.stmtCount});
        }
    }

    std::string emit() {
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
        out += " */";
        if (fn_.decodeHaltPc)
            out += "\n/* WARNING: decode halted at 0x" + hexDigits(fn_.decodeHaltPc) +
                   " — bytes past it are not represented in this output */";
        out += "\n";
        out += signatureText(sig_, &types_, override_, sanitizeName(fn_.name),
                             &fn_, names_, &elf_, &calleeTypes_) + " {\n";

        // Recovered aggregates: block-scope packed structs whose explicit
        // byte padding reproduces the machine field offsets exactly.
        if (!structs_.empty()) {
            std::vector<const StructDef*> defs;
            for (const auto& [reg, sd] : structs_) defs.push_back(&sd);
            std::sort(defs.begin(), defs.end(),
                      [](const StructDef* a, const StructDef* b) {
                          return a->name < b->name;
                      });
            for (const StructDef* sd : defs) {
                out += "  struct __attribute__((packed)) " + sd->name + " {\n";
                // Byte fields and bitfield groups interleave by offset;
                // bitfield groups emit `: gap` padding so the observed bit
                // ranges land at their container positions (LSB-first on
                // little-endian targets, matching the RV32 word order).
                size_t fi = 0, bi = 0;
                int64_t cursor = 0;
                const auto padTo = [&](int64_t target) {
                    if (target > cursor) {
                        out += "    uint8_t _pad_" + std::to_string(cursor) +
                               "[" + std::to_string(target - cursor) + "];\n";
                        cursor = target;
                    }
                };
                while (fi < sd->fields.size() || bi < sd->bitfields.size()) {
                    const bool useField =
                        bi >= sd->bitfields.size() ||
                        (fi < sd->fields.size() &&
                         sd->fields[fi].offset < sd->bitfields[bi].offset);
                    if (useField) {
                        const StructField& f = sd->fields[fi++];
                        padTo(f.offset);
                        const std::string fname =
                            f.name.empty() ? "f_" + std::to_string(f.offset)
                                           : f.name;
                        out += "    " + f.ctype + " " + fname + ";\n";
                        cursor = f.offset + f.width;
                    } else {
                        const BitfieldGroup& g = sd->bitfields[bi++];
                        padTo(g.offset);
                        // Groups with a sign-proven member spell fillers
                        // with the signed container type so the whole run
                        // shares one declarator signedness class.
                        const char* bt = g.hasSigned
                                              ? (g.widthBytes == 1   ? "int8_t"
                                                 : g.widthBytes == 2 ? "int16_t"
                                                                     : "int32_t")
                                              : (g.widthBytes == 1   ? "uint8_t"
                                                 : g.widthBytes == 2 ? "uint16_t"
                                                                     : "uint32_t");
                        int bitCur = 0;
                        for (const auto& m : g.members) {
                            if (m.lo > bitCur)
                                out += "    " + std::string(bt) + " : " +
                                       std::to_string(m.lo - bitCur) + ";\n";
                            // DWARF members carry their real declarator
                            // type (signedness matters on read); synthesized
                            // members fall back to the container type.
                            const std::string mt =
                                m.ctype.empty() ? bt : m.ctype;
                            out += "    " + mt + " " + m.name + " : " +
                                   std::to_string(m.hi - m.lo + 1) + ";\n";
                            bitCur = m.hi + 1;
                        }
                        if (bitCur < g.widthBytes * 8)
                            out += "    " + std::string(bt) + " : " +
                                   std::to_string(g.widthBytes * 8 - bitCur) +
                                   ";\n";
                        cursor = g.offset + g.widthBytes;
                    }
                }
                out += "  };\n";
            }
            out += "\n";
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
                out += "    " + m.ctype + " " + m.name + ";\n";
                cursor = m.off + frameFieldSize(m.ctype);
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
            structurer = std::make_unique<Structurer>(fn_, elf_, sig_.returnsValue,
                                                      &types_, &calleeTypes_,
                                                      &structs_, scalarObjs_, names_, slots_,
                                                      lineMarks_, sig_.fpReturn,
                                                      &constPlan_);
            forInitRegs = structurer->planForInits(declInitExprs_, sig_.locals,
                                                   &zeroDropRegs);
        }

        if (!sig_.locals.empty()) {
            static const std::unordered_set<uint32_t> emptyDeclRegs;
            ExprPrinter printer{&types_, &elf_, &structs_, scalarObjs_, names_, slots_};
            const auto& forDecls = structure_ ? structurer->forDeclRegs()
                                              : emptyDeclRegs;
            for (uint32_t reg : sig_.locals) {
                if (forDecls.count(reg)) continue;  // declared in the for clause
                if (forInitRegs.count(reg) || zeroDropRegs.count(reg)) {
                    out += "  " + typeName(&types_, reg) + " " + nameOfReg(reg, names_) + ";";
                    // Keep the ABI markers on the no-init path too —
                    // patch_reg_inits and reviewers rely on them.
                    if (reg == rv::SP) out += "  /* stack pointer */";
                    else if (reg == rv::RA) out += "  /* return address */";
                    else if (reg == rv::S0) out += "  /* frame pointer */";
                    out += "\n";
                    continue;
                }
                // No foldable entry-init means the register keeps its incoming
                // (interpreter-zeroed) value — `= 0` is load-bearing for the
                // differential contract, not a claim about real callers.
                std::string init = "0";
                if (const auto it = declInitExprs_.find(reg); it != declInitExprs_.end()) {
                    init = printer.print(it->second, 0);
                    init = ptrObjAssignRhs(it->second, init, &types_, reg);
                    init = ptrArithIntDstRhs(it->second, init, printer, &types_, reg);
                }
                out += "  " + typeName(&types_, reg) + " " + nameOfReg(reg, names_) + " = " + init + ";";
                if (reg == rv::SP) out += "  /* stack pointer */";
                else if (reg == rv::RA) out += "  /* return address */";
                else if (reg == rv::S0) out += "  /* frame pointer */";
                out += "\n";
            }
            out += "\n";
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
                        std::string ft = bitfieldCtype(m.type, m.bitSize);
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
                    std::string ft = m.type;
                    if (ft.empty())
                        ft = m.width == 1 ? "int8_t"
                             : m.width == 2 ? "int16_t" : "int32_t";
                    out += "    " + ft + " " + m.name + ";\n";
                    cursor = m.offset +
                             std::max<int64_t>(
                                 std::max<int64_t>(m.width, 0),
                                 frameFieldSize(ft));
                    bitCur = cursor * 8;
                }
                out += "  };\n";
            }
            if (!structDecls.empty()) out += "\n";
            bool any = false;
            for (const FrameSlot& s : *slots_) {
                if (s.isParam) continue;
                out += "  " + s.type + " " + s.name + ";\n";
                any = true;
            }
            if (any) out += "\n";
        }

        // Dense-switch enums: block-scope declarations so the enumerator
        // names used by `case` labels below are declared before use.
        out += switchEnumDeclText(switchEnums_);

        if (structure_) {
            out += structurer->emit();
        } else {
            for (size_t pos = 0; pos < order_.size(); ++pos) {
                const int id = order_[pos];
                BasicBlock& block = fn_.blocks[id];
                if (labels_.count(id)) {
                    out += "L_" + hexDigits(block.start) + ": ;" +
                           lineCommentFor(block.start) + "\n";
                }

                bool emitted = false;
                for (size_t si = 0; si < block.stmts.size(); ++si) {
                    if (const auto* pl = constPlan_.payload(id, si))
                        for (const std::string& t : *pl) out += "  " + t + "\n";
                    if (constPlan_.skips(id, si)) continue;
                    if (const std::string st = stmtText(block.stmts[si], elf_, &types_, &calleeTypes_, &structs_, scalarObjs_, names_, slots_);
                        !st.empty())
                        out += "  " + st + "\n";
                    emitted = true;
                }
                const std::string term = termText(block, pos);
                if (!term.empty()) {
                    out += term;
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

private:
    Function& fn_;
    const ElfFile& elf_;
    bool structure_;
    Signature sig_;
    const SigOverride* override_ = nullptr;
    TypeMap types_;
    StructMap structs_;
    CalleeTypes calleeTypes_;
    const ScalarObjectMap* scalarObjs_ = nullptr;
    const RegNames* names_ = nullptr;
    const FrameSlots* slots_ = nullptr;
    const SourceLoc* srcLoc_ = nullptr;
    const std::vector<LineMark>* lineMarks_ = nullptr;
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
    std::string lineCommentFor(uint32_t addr) const {
        return lineCommentText(lineMarks_, addr);
    }
    // Constant initializers recovered from the entry block's first-def
    // assigns, keyed by register; printed in place of the default `= 0`.
    std::unordered_map<uint32_t, ExprPtr> declInitExprs_;
    std::unordered_map<uint32_t, int> blockAt_;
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
        const auto mark = [&](size_t pos, uint32_t target) {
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
                    if (block.term.isSwitch) {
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
        ExprPrinter printer(&types_, &elf_, &structs_, scalarObjs_, names_, slots_);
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
                                             sig_.fpReturn) + "\n";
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
                                   sig_.fpReturn) +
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
                                   sig_.fpReturn) +
                       "\n";
            case TermKind::Return:
                if (returnsViaCall(block, elf_, &calleeTypes_)) return {};
                return "  " + returnStmt(block.term, sig_.returnsValue, &types_, &elf_, &structs_, scalarObjs_, names_, slots_, sig_.fpReturn) + "\n";
            case TermKind::IndirectJump: {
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
                return "  goto *((void *)(intptr_t)(" + printer.print(block.term.targetExpr, 0) + "));  /* indirect */\n";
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
                                       sig_.fpReturn) +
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
                                       sig_.fpReturn) +
                           "\n";
                    return out;
                }
                out += "  if (" + cond + ") " +
                       condCallText(elf_, &calleeTypes_, block.term.target,
                                    block.term.argCount, block.term.fpArgCount,
                                    &types_, &structs_,
                                    scalarObjs_, names_, slots_, sig_.fpReturn) + "\n";
                out += "  " +
                       retCallText(elf_, &calleeTypes_, block.term.fallthrough,
                                   block.term.argCount, block.term.fpArgCount,
                                   &types_, nullptr,
                                   &structs_, scalarObjs_, names_, slots_,
                                   sig_.fpReturn) +
                       "\n";
                return out;
            }
        }
        return {};
    }
};

}  // namespace

void prepareCalls(Function& fn, const ElfFile& elf) {
    annotateCallArgs(fn);
    std::unordered_map<uint32_t, std::pair<int, int>> cache;
    refineCallArgCounts(fn, elf, cache);
    markCallResults(fn);
    recoverSwitches(fn, elf);
    foldTwoArmSwitches(fn);
}

namespace {

// Compare-chain switch recovery.
//
// Sparse switches (and -O0/-Os code generally) lower to a linear chain of
// compares instead of a jump table: a block ending in `key == v_i` /
// `key != v_i` whose two edges lead to a case body and the next compare,
// terminating in a default block. This pass rewrites such a chain into the
// same `IndirectJump`+`isSwitch` terminator the jump-table recovery
// produces, so the structurer's switch emission (inline bodies, join
// reasoning, goto arms), the flat emitter, and dense-switch enum recovery
// all apply unchanged.
//
// A chain link is admitted only when every check holds — anything irregular
// leaves the if-chain untouched (a missed switch is fine; a wrong one is
// not):
//   * cond is `key <Eq|Ne> Imm` (either operand order, `!(...)` and
//     `(cmp) == 0` / `(cmp) != 0` wrappers, or x0 as the immediate 0) on a
//     PURE key expression that is structurally identical (`sameExpr`) in
//     every link — the key prints once as the switch index, so Loads and
//     other impure shapes stay rejected;
//   * distinct case values only (duplicate `case` labels are illegal C);
//   * >= 4 cases — below that an if-chain reads better;
//   * every non-head link is statement-free and its ONLY predecessor is the
//     previous link, so the whole tail can be removed without orphaning an
//     outside edge;
//   * both edges of every link resolve to real internal blocks, and no case
//     target or the default lands inside the removable tail.

struct CaseCond {
    ExprPtr keyExpr;   // the compared expression (emitted once as index)
    int64_t value = 0; // case constant
    bool caseOnTaken = false;  // term.target reaches the case body
};

bool parseCaseCond(const ExprPtr& cond, CaseCond& out) {
    const ExprPtr* e = &cond;
    // Peel `!` and `(cmp) == 0` / `(cmp) != 0` wrappers, tracking parity:
    // every `!` or `== 0` inverts the inner comparison's truth value while
    // `!= 0` preserves it (mirroring collectBounds' unwrapping in
    // passes.cpp). Only Eq/Ne inners unwrap — `(a + b) == 0` is itself a
    // key-vs-0 compare and falls through to the leaf parse below.
    bool flip = false;
    for (;;) {
        if (!*e) return false;
        if ((*e)->kind == Expr::Kind::Un && (*e)->unOp == UnOp::LogNot) {
            flip = !flip;
            e = &(*e)->lhs;
            continue;
        }
        if ((*e)->kind == Expr::Kind::Bin &&
            ((*e)->binOp == BinOp::Eq || (*e)->binOp == BinOp::Ne)) {
            const auto isZeroImm = [](const ExprPtr& x) {
                return x && ((x->kind == Expr::Kind::Imm && x->imm == 0) ||
                             (x->kind == Expr::Kind::Reg && x->reg == rv::X0));
            };
            const ExprPtr* inner = nullptr;
            if (isZeroImm((*e)->rhs)) {
                inner = &(*e)->lhs;
            } else if (isZeroImm((*e)->lhs)) {
                inner = &(*e)->rhs;
            }
            if (inner && *inner && (*inner)->kind == Expr::Kind::Bin &&
                ((*inner)->binOp == BinOp::Eq || (*inner)->binOp == BinOp::Ne)) {
                if ((*e)->binOp == BinOp::Eq) flip = !flip;
                e = inner;
                continue;
            }
        }
        break;
    }
    if (!*e || (*e)->kind != Expr::Kind::Bin || !(*e)->lhs || !(*e)->rhs) {
        return false;
    }
    const BinOp op = (*e)->binOp;
    if (op != BinOp::Eq && op != BinOp::Ne) return false;
    // The key may be any pure expression: it is emitted verbatim once as
    // the switch index, and every link is statement-free so it evaluates
    // to the same value throughout the chain. Constants (foldable) and
    // x0 (always zero) are not useful dispatch keys; Loads/Opaque/CSR
    // reads are impure and stay rejected.
    const auto isKey = [](const ExprPtr& x) {
        if (!x || x->kind == Expr::Kind::Imm || x->kind == Expr::Kind::FImm) {
            return false;
        }
        if (x->kind == Expr::Kind::Reg && x->reg == rv::X0) return false;
        return isPure(x);
    };
    const auto isZero = [](const ExprPtr& x) {
        return x->kind == Expr::Kind::Reg && x->reg == rv::X0;
    };
    const ExprPtr* keySide = nullptr;
    const ExprPtr* immSide = nullptr;
    if (isKey((*e)->lhs) &&
        ((*e)->rhs->kind == Expr::Kind::Imm || isZero((*e)->rhs))) {
        keySide = &(*e)->lhs;
        immSide = &(*e)->rhs;
    } else if (isKey((*e)->rhs) &&
               ((*e)->lhs->kind == Expr::Kind::Imm || isZero((*e)->lhs))) {
        keySide = &(*e)->rhs;
        immSide = &(*e)->lhs;
    } else {
        return false;
    }
    const int64_t value = (*immSide)->kind == Expr::Kind::Imm
                              ? (*immSide)->imm
                              : 0;  // x0 reads as 0
    // A case label must fit the promoted switch type (int); wider
    // constants cannot come from a 32-bit compare anyway.
    if (value < std::numeric_limits<int32_t>::min() ||
        value > std::numeric_limits<int32_t>::max()) {
        return false;
    }
    out.keyExpr = *keySide;
    out.value = value;
    // cond-true means "key == value" iff the leaf is Eq under an even
    // number of inverting wrappers.
    out.caseOnTaken = ((op == BinOp::Eq) != flip);
    return true;
}

struct CompareChain {
    int head = -1;
    ExprPtr keyExpr;
    std::vector<std::pair<int64_t, int>> arms;  // case value -> block id
    std::vector<int> links;                     // compare blocks, head first
    int def = -1;                               // default block id
};

}  // namespace

void recoverCompareSwitches(Function& fn) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n < 6) return;  // head + >=4 compares + bodies + default cannot fit

    std::unordered_map<uint32_t, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
    std::vector<std::vector<int>> preds(n);
    for (const auto& b : fn.blocks) {
        for (int s : b.succ) {
            if (s >= 0 && s < n) preds[s].push_back(b.id);
        }
    }
    const auto edgeId = [&](const Terminator& t, bool taken) -> int {
        const auto it = blockAt.find(taken ? t.target : t.fallthrough);
        return it != blockAt.end() ? it->second : -1;
    };

    std::vector<CompareChain> chains;
    for (int h = 0; h < n; ++h) {
        const BasicBlock& hb = fn.blocks[h];
        if (hb.term.kind != TermKind::CondJump || !hb.term.cond) continue;
        CaseCond c0;
        if (!parseCaseCond(hb.term.cond, c0)) continue;

        CompareChain ch;
        ch.head = h;
        ch.keyExpr = c0.keyExpr;
        std::unordered_set<int> inChain{h};
        std::set<int64_t> values;
        bool ok = true;
        int cur = h;
        // Bound the walk: real dispatch chains are short, and the cap keeps
        // a pathological self-similar region from costing O(n^2).
        for (int steps = 0; steps < 64 && ok; ++steps) {
            const BasicBlock& b = fn.blocks[cur];
            CaseCond c;
            if (!parseCaseCond(b.term.cond, c) ||
                !sameExpr(c.keyExpr, ch.keyExpr)) {
                ok = false;
                break;
            }
            const int caseT = edgeId(b.term, c.caseOnTaken);
            const int nextT = edgeId(b.term, !c.caseOnTaken);
            if (caseT < 0 || nextT < 0 || inChain.count(caseT) ||
                !values.insert(c.value).second) {
                ok = false;
                break;
            }
            ch.arms.push_back({c.value, caseT});
            ch.links.push_back(cur);
            // The chain continues only through a statement-free compare on
            // the same key whose sole predecessor is this block; anything
            // else is the default arm.
            const BasicBlock& nb = fn.blocks[nextT];
            CaseCond nc;
            if (!inChain.count(nextT) && nb.stmts.empty() &&
                nb.term.kind == TermKind::CondJump &&
                preds[nextT].size() == 1 && preds[nextT][0] == cur &&
                parseCaseCond(nb.term.cond, nc) &&
                sameExpr(nc.keyExpr, ch.keyExpr)) {
                inChain.insert(nextT);
                cur = nextT;
                continue;
            }
            ch.def = nextT;
            break;
        }
        if (!ok || ch.def < 0 || ch.arms.size() < 4) continue;

        // No arm or the default may land inside the removable tail, and no
        // removed block may be the function entry.
        bool clean = ch.def != fn.entry;
        for (size_t i = 1; clean && i < ch.links.size(); ++i) {
            if (ch.links[i] == fn.entry || ch.def == ch.links[i]) clean = false;
        }
        for (const auto& [v, tgt] : ch.arms) {
            if (!clean) break;
            for (size_t i = 1; i < ch.links.size(); ++i) {
                if (tgt == ch.links[i]) { clean = false; break; }
            }
        }
        if (clean) chains.push_back(std::move(ch));
    }
    if (chains.empty()) return;

    // Chains are vertex-disjoint by construction (a continuation requires a
    // single predecessor), but a dropped chain can still claim blocks a live
    // chain points at — recompute the removal set from live chains only.
    std::unordered_set<int> removed;
    for (const auto& ch : chains) {
        for (size_t i = 1; i < ch.links.size(); ++i) removed.insert(ch.links[i]);
    }
    std::vector<CompareChain> live;
    for (auto& ch : chains) {
        if (removed.count(ch.head) || removed.count(ch.def)) continue;
        bool hit = false;
        for (const auto& [v, tgt] : ch.arms) {
            if (removed.count(tgt)) { hit = true; break; }
        }
        if (!hit) live.push_back(std::move(ch));
    }
    if (live.empty()) return;

    removed.clear();
    for (const auto& ch : live) {
        for (size_t i = 1; i < ch.links.size(); ++i) removed.insert(ch.links[i]);
    }

    for (const auto& ch : live) {
        BasicBlock& hb = fn.blocks[ch.head];
        Terminator& t = hb.term;
        t.kind = TermKind::IndirectJump;
        t.isSwitch = true;
        t.switchIndex = ch.keyExpr;
        t.switchCases.clear();
        for (const auto& [v, tgt] : ch.arms) {
            t.switchCases.push_back({v, fn.blocks[tgt].start});
        }
        t.switchDefault = fn.blocks[ch.def].start;
        t.cond.reset();
        t.targetExpr.reset();
        t.target = 0;
        t.fallthrough = 0;
        t.argCount = -1;
        t.fpArgCount = -1;
        t.tailArgs.clear();
        hb.succ.clear();  // case bodies have no static predecessor, like
                          // jump-table arms (see hasIndirectJump below)
    }
    // Case bodies and the default lose their only static predecessors, so
    // they need the same keep-everything reachability model jump-table
    // switches use: the emitters walk unconsumed blocks explicitly.
    fn.hasIndirectJump = true;

    std::vector<int> remap(n, -1);
    std::vector<BasicBlock> kept;
    kept.reserve(n - removed.size());
    for (int i = 0; i < n; ++i) {
        if (removed.count(i)) continue;
        remap[i] = static_cast<int>(kept.size());
        kept.push_back(std::move(fn.blocks[i]));
    }
    for (size_t i = 0; i < kept.size(); ++i) {
        BasicBlock& b = kept[i];
        b.id = static_cast<int>(i);
        std::vector<int> s;
        s.reserve(b.succ.size());
        for (int x : b.succ) {
            if (x >= 0 && x < n && remap[x] >= 0 &&
                std::find(s.begin(), s.end(), remap[x]) == s.end()) {
                s.push_back(remap[x]);
            }
        }
        b.succ = std::move(s);
    }
    if (fn.entry >= 0 && fn.entry < n) {
        fn.entry = remap[fn.entry] >= 0 ? remap[fn.entry] : 0;
    }
    fn.blocks = std::move(kept);
}

std::string emitFunction(Function& fn, const ElfFile& elf, bool structure,
                         const std::unordered_map<uint32_t, std::string>* callReturns,
                         const std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>>* callParams,
                         const TypeOverrides* typeOverrides,
                         const ScalarObjectMap* scalarObjects,
                         const StructOverrides* structOverrides,
                         const FnRegNames* regNames,
                         const FnFrameSlots* frameSlots,
                         const FnSourceLocs* sourceLocs,
                         const FnLineMarks* lineMarks) {
    foldTailCallArgs(fn);
    splitLoopSteps(fn);
    // Finalize call arities before the SSA probe: implicit a0..aN argument
    // reads depend on argCount (the Emitter re-runs this idempotently).
    prepareCalls(fn, elf);
    // SSA-version splitting for dual-use registers — speculative: keep the
    // split only when it recovers more pointer types (idempotent — a fn
    // already split by emitProgram compares equal and is kept as-is).
    speculativeSplitRegVersions(fn, elf, callReturns, callParams);
    // Last IR transform: idiom recovery emits raw Div nodes that any
    // later makeBin rebuild would canonicalize back into shifts.
    recoverArithIdioms(fn);
    // Compare-chain switches run truly last: they rewrite CondJump chains
    // into the same isSwitch terminators jump-table recovery produces, and
    // nothing downstream may rebuild the removed compare blocks' edges.
    recoverCompareSwitches(fn);
    Emitter emitter(fn, elf, structure, callReturns, callParams, typeOverrides,
                    scalarObjects, structOverrides, regNames, frameSlots,
                    sourceLocs, lineMarks);
    return emitter.emit();
}

std::string formatExpr(const ExprPtr& expr) {
    ExprPrinter printer;
    return printer.print(expr, 0);
}

std::string formatStmt(const Stmt& stmt) {
    ExprPrinter printer;
    switch (stmt.kind) {
        case StmtKind::Assign:
            return regName(stmt.dst) + " = " + printer.print(stmt.value, 0);
        case StmtKind::Store:
            if (stmt.atomic) {
                return std::string(atomicOpName(stmt.atomicOp)) + " " +
                       printer.print(stmt.addr, 0) +
                       (stmt.atomicOp == AtomicOp::Lr
                            ? ""
                            : ", " + printer.print(stmt.value, 0));
            }
            if (stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                stmt.addr->unOp == UnOp::CsrAddr) {
                return csrLvalue(csrIndex(stmt.addr)) + " = " +
                       printer.print(stmt.value, 0) + ";";
            }
            return "*(" + std::string(stmt.fpSize == 8 ? "double" : stmt.fpSize == 4 ? "float" : "int32_t") +
                   " *)(intptr_t)(" + printer.print(stmt.addr, 0) +
                   ") = " + printer.print(stmt.value, 0);
        case StmtKind::Call: {
            std::string out = "call " + printer.print(stmt.callee, 0) + "(";
            for (size_t i = 0; i < stmt.args.size(); ++i) {
                if (i != 0) out += ", ";
                out += printer.print(stmt.args[i], 0);
            }
            const int fcount = stmt.fpArgCount >= 0
                ? std::min(stmt.fpArgCount, 8) : 0;
            for (int i = 0; i < fcount; ++i) {
                if (!stmt.args.empty() || i != 0) out += ", ";
                out += regName(rv::fpArgRegAt(static_cast<uint32_t>(i)));
            }
            return out + ")";
        }
        case StmtKind::Syscall: {
            switch (stmt.syscallNum) {
                case 0: return "ecall";
                case 1: return "ebreak";
                case kScMret: return "mret";
                case kScSret: return "sret";
                case kScUret: return "uret";
                case kScWfi: return "wfi";
                case kScSfenceVma: return "sfence.vma";
                case kScFenceI: return "fence.i";
                default: return "ebreak";
            }
        }
    }
    return "?";
}

std::string emitProgram(std::vector<Function>& functions, const ElfFile& elf, bool structure,
                        const TypeOverrides* typeOverrides,
                        const StructOverrides* structOverrides,
                        const FnRegNames* regNames,
                        const FnFrameSlots* frameSlots,
                        const FnSourceLocs* sourceLocs,
                        const FnLineMarks* lineMarks,
                        const ObjectAccessWidths* preFoldAccesses) {
    std::string out;
    out += "/* Generated by riscv-decomp (RV32I). Pseudocode, not guaranteed to recompile. */\n";
    out += "#include <stdint.h>\n#include <math.h>\n#include <string.h>\n\n";

    // FP helpers are emitted only when some function actually uses the FP
    // register file or FP-typed memory ops — keeps integer-only output clean.
    const auto exprUsesFp = [](const ExprPtr& e, auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::FImm || e->kind == Expr::Kind::Fma) return true;
        if (e->kind == Expr::Kind::Load && e->fpSize) return true;
        if (e->kind == Expr::Kind::Bin && isFpBinOp(e->binOp)) return true;
        if (e->kind == Expr::Kind::Un && isFpUnOp(e->unOp)) return true;
        return self(e->lhs, self) || self(e->rhs, self) || self(e->selElse, self);
    };
    bool anyFp = false;
    bool anyAtomic = false;
    bool anySyscall = false;
    bool anyClmul = false;
    // Zbc clmul ops print as dc_clmul* helper calls; the helpers are emitted
    // only when some expression actually uses them.
    const auto exprUsesClmul = [](const ExprPtr& e, auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Bin &&
            (e->binOp == BinOp::Clmul || e->binOp == BinOp::ClmulH ||
             e->binOp == BinOp::ClmulR))
            return true;
        return self(e->lhs, self) || self(e->rhs, self) || self(e->selElse, self);
    };
    for (const auto& fn : functions) {
        if (anyFp && anyAtomic && anySyscall && anyClmul) break;
        for (const auto& b : fn.blocks) {
            if (anyFp && anyAtomic && anySyscall && anyClmul) break;
            for (const auto& st : b.stmts) {
                if (st.kind == StmtKind::Store && st.atomic) anyAtomic = true;
                if (st.kind == StmtKind::Syscall && st.syscallNum <= 1)
                    anySyscall = true;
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
                if (st.fpSize || rv::isFpReg(st.dst) || exprUsesFp(st.value, exprUsesFp)) {
                    anyFp = true;
                    break;
                }
                if (st.kind == StmtKind::Call &&
                    (exprUsesFp(st.callee, exprUsesFp) ||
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
        // FP helpers used by RV32F/D codegen: raw bit moves and fclass.
        out += "static inline uint32_t dc_f2u32(float f){uint32_t u;memcpy(&u,&f,4);return u;}\n";
        out += "static inline float dc_u32f(uint32_t u){float f;memcpy(&f,&u,4);return f;}\n";
        out += "static inline double dc_u64d(uint64_t u){double d;memcpy(&d,&u,8);return d;}\n";
        out += "static inline int dc_fclass_s(float f){uint32_t u=dc_f2u32(f);"
               "uint32_t e=(u>>23)&0xff,fr=u&0x7fffff;int s=u>>31;"
               "if(e==0xff){if(fr)return (fr&0x400000)?512:256;return s?1:128;}"
               "if(e==0){if(!fr)return s?8:16;return s?4:32;}"
               "return s?2:64;}\n";
        out += "static inline int dc_fclass_d(double d){uint64_t u;memcpy(&u,&d,8);"
               "uint64_t e=(u>>52)&0x7ff,fr=u&0xfffffffffffffull;int s=(int)(u>>63);"
               "if(e==0x7ff){if(fr)return (fr&0x8000000000000ull)?512:256;return s?1:128;}"
               "if(e==0){if(!fr)return s?8:16;return s?4:32;}"
               "return s?2:64;}\n\n";
    }

    // RV32A helpers, emitted only when some function uses atomics.
    // Single-hart reservation model (mirrors the interpreter): lr.w records
    // the reserved address, sc.w succeeds iff it still matches and clears
    // the reservation unconditionally (spec: the reservation is consumed
    // by any sc.w regardless of outcome). Limitation: plain emitted stores
    // (`*p = v`) and the AMO helpers write through raw pointers and do not
    // invalidate dc_resv — only lr.w/sc.w manage the reservation word.
    // aq/rl ordering bits have no single-hart effect and are not modeled.
    if (anyAtomic) {
        out += "static volatile uint32_t* dc_resv;\n";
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
        out += "static inline uint32_t dc_amo_maxuw(uint32_t* p,uint32_t v){uint32_t o=*p;*p=o>v?o:v;return o;}\n\n";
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

    // ecall/ebreak helpers, emitted only when some function contains a real
    // syscall. Syscall semantics are kernel-defined; the helpers model only
    // the register contract — arguments in, result in a0 — by passing a0
    // through unchanged. Privileged pseudo-syscalls stay comments.
    if (anySyscall) {
        out += "static inline int32_t dc_ecall(int32_t a0,int32_t a1,int32_t a2,int32_t a3,"
               "int32_t a4,int32_t a5,int32_t a6,int32_t a7){return a0;}\n";
        out += "static inline int32_t dc_ebreak(int32_t a0,int32_t a1,int32_t a2,int32_t a3,"
               "int32_t a4,int32_t a5,int32_t a6,int32_t a7){return a0;}\n\n";
    }

    // CSR state is global machine state: declare every referenced CSR once
    // at program scope so `csr_<name>` lvalues compile and stay shared
    // across functions.
    {
        std::set<uint32_t> csrs;
        for (const auto& fn : functions) collectFnCsr(fn, csrs);
        for (uint32_t c : csrs)
            out += "static volatile uint32_t " + csrLvalue(c) + ";\n";
        if (!csrs.empty()) out += "\n";
    }

    // Finalize call arities everywhere first, so prototypes and the bodies
    // emitted below are derived from identical argument counts. CSE runs
    // after it so extracted temps can never disturb argument setup.
    for (auto& fn : functions) {
        prepareCalls(fn, elf);
        eliminateCommonSubexprs(fn);
        eliminateCrossBlockCse(fn);
        // Fold tail-call arg setup before signature/type analysis so every
        // consumer sees the same IR (tailArgs are scanned like other
        // terminator expressions).
        foldTailCallArgs(fn);
    }

    // Objects accessed only as a single scalar width emit as scalars; the
    // map is shared by the global declarations and every function body.
    const ScalarObjectMap scalarObjs =
        scalarObjectTypes(functions, elf, preFoldAccesses);

    // Interprocedural return types: resolve every direct-call target once
    // (shared callee cache) so prototypes and bodies agree on a0's type.
    CalleeTypes callTypes;
    callTypes.overrides = typeOverrides;
    std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>> fnCallReturns;
    std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::unordered_map<uint32_t, std::string>>> fnCallParams;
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
    for (auto& fn : functions) {
        speculativeSplitRegVersions(fn, elf, &fnCallReturns[fn.address],
                                    &fnCallParams[fn.address]);
    }

    for (auto& fn : functions) {
        // PLT stubs that resolve to undefined symbols emit as the extern
        // name at call sites; the stub body itself is not real code.
        if (elf.pltExternAt(fn.address)) continue;
        const Signature sig0 = analyzeSignature(fn);
        const auto types = inferRegTypes(fn, &fnCallReturns[fn.address], &fnCallParams[fn.address]);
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
        if (!ov && sig.returnsValue && detectSretReturn(fn, sig, &types)) {
            sig.returnsValue = false;
            sretNames = fnNames ? *fnNames : RegNames{};
            if (!sretNames.count(rv::A0)) sretNames[rv::A0] = "sret";
            fnNames = &sretNames;
        }
        out += signatureText(sig, &types, ov,
                             sanitizeName(fn.name), &fn, fnNames, &elf,
                             &callTypes) + ";\n";
    }

    std::unordered_set<uint32_t> selected;
    for (const auto& fn : functions) selected.insert(fn.address);

    std::set<uint32_t> externals;
    for (const auto& fn : functions) {
        for (const auto& block : fn.blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Call && stmt.callee && stmt.callee->kind == Expr::Kind::Imm) {
                    const uint32_t target = static_cast<uint32_t>(stmt.callee->imm);
                    if (!selected.count(target)) externals.insert(target);
                }
            }
            if (block.term.kind == TermKind::TailCall) {
                if (!selected.count(block.term.target)) externals.insert(block.term.target);
            } else if (block.term.kind == TermKind::CondJump) {
                // Either edge can leave the function (conditional tail-call
                // idiom) — a branch at the extent end has fallthrough ==
                // fn.address + fn.size, outside the range check.
                const uint64_t lo = fn.address;
                const uint64_t hi = static_cast<uint64_t>(fn.address) + fn.size;
                for (const uint32_t edge : {block.term.target, block.term.fallthrough}) {
                    if ((edge < lo || edge >= hi) && !selected.count(edge))
                        externals.insert(edge);
                }
            }
        }
    }

    std::set<std::string> declarations;
    for (uint32_t addr : externals) {
        // PLT-stub targets print the undefined symbol's name instead; the
        // extern decl emitted below is their prototype.
        if (elf.pltExternAt(addr)) continue;
        std::string name = "sub_" + hexDigits(addr);
        int arity = -1;
        bool returnsValue = true;
        bool variadic = false;
        std::string retType = "int32_t";
        std::vector<std::string> paramTypes;
        // Parameter registers in signature order: integer a0..a7 first,
        // then FP fa0..fa7 (ascending ids match sig.params' sort order).
        std::vector<uint32_t> paramRegs;
        if (const ElfSymbol* sym = elf.functionAt(addr)) {
            if (sym->value == addr) {
                name = sanitizeName(sym->name);
                const CalleeTypes::Info* callee = callTypes.info(elf, addr);
                if (callee->ok) {
                    arity = static_cast<int>(callee->params.size());
                    returnsValue = callee->returnsValue;
                    retType = callee->retType;
                    paramTypes = callee->params;
                    variadic = callee->variadic;
                    for (const auto& kv : callee->regTypes)
                        paramRegs.push_back(kv.first);
                    std::sort(paramRegs.begin(), paramRegs.end());
                }
            }
        }

        std::string declaration = (returnsValue ? retType + " " : "void ") + name + "(";
        if (arity < 0) {
            declaration += ");";
        } else if (arity == 0) {
            declaration += variadic ? "...);" : "void);";
        } else {
            for (int i = 0; i < arity && i < 16; ++i) {
                if (i != 0) declaration += ", ";
                const std::string pt = i < static_cast<int>(paramTypes.size())
                                           ? paramTypes[i]
                                           : std::string("int32_t");
                const uint32_t reg = i < static_cast<int>(paramRegs.size())
                                         ? paramRegs[i]
                                         : rv::A0 + static_cast<uint32_t>(i);
                declaration += pt + " " + regName(reg);
            }
            if (variadic) declaration += ", ...";
            declaration += ");";
        }
        declarations.insert(declaration);
    }
    for (const auto& declaration : declarations) out += declaration + "\n";
    // Undefined dynamic symbols referenced by applied relocations: file-
    // scope extern decls so call sites (`name(...)`) and data refs
    // (`&name` / `(intptr_t)name`) have a declaration to bind to. Unprototyped
    // `()` mirrors the existing external-prototype style.
    for (const auto& ext : elf.externals()) {
        const std::string name = sanitizeName(ext.name);
        out += ext.function ? "extern int32_t " + name + "();\n"
                            : "extern int32_t " + name + ";\n";
    }
    // Named data objects referenced by absolute accesses get a byte-array
    // definition so the output links when recompiled. File-backed contents
    // are emitted as an initializer (NOBITS/bss and oversized objects stay
    // zero-initialized, matching their semantics). Objects that look like
    // strings become `char name[] = "..."` instead of a byte list.
    constexpr uint32_t kMaxObjectInit = 4096;
    const auto looksLikeString = [](std::span<const uint8_t> b) {
        if (b.size() < 4) return false;
        size_t printable = 0;
        for (const uint8_t c : b) {
            if (c == 0) continue;
            if (c == '\n' || c == '\t' || c == '\r' ||
                (c >= 0x20 && c <= 0x7e)) {
                ++printable;
                continue;
            }
            return false;
        }
        return printable * 2 >= b.size();
    };
    for (const auto& obj : elf.objects()) {
        const std::string name = sanitizeName(obj.name);
        const uint32_t size = obj.size != 0 ? obj.size : 1;
        std::optional<std::span<const uint8_t>> bytes;
        if (obj.size != 0 && obj.size <= kMaxObjectInit) {
            bytes = elf.view(obj.value, obj.size);
        }
        if (bytes && looksLikeString(*bytes)) {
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
        if (const auto sit = scalarObjs.find(obj.value); sit != scalarObjs.end()) {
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
    if (!functions.empty() || !externals.empty() || !elf.objects().empty() ||
        !elf.strings().empty() || !elf.externals().empty()) out += "\n";

    for (size_t i = 0; i < functions.size(); ++i) {
        // Skip PLT stubs bound to undefined symbols (see the prototype
        // loop): their calls print the extern name.
        if (elf.pltExternAt(functions[i].address)) continue;
        out += emitFunction(functions[i], elf, structure, &fnCallReturns[functions[i].address],
                            &fnCallParams[functions[i].address], typeOverrides, &scalarObjs,
                            structOverrides, regNames, frameSlots, sourceLocs, lineMarks);
        if (i + 1 < functions.size()) out += "\n";
    }
    return out;
}

std::string sanitizeName(std::string name) {
    if (name.empty()) return "sub_0";
    for (char& c : name) {
        const auto uc = static_cast<unsigned char>(c);
        if (!std::isalnum(uc) && c != '_') c = '_';
    }
    if (std::isdigit(static_cast<unsigned char>(name.front()))) name.insert(name.begin(), '_');

    static const std::unordered_set<std::string> keywords = {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "asm", "bool", "true", "false",
        // C++ keywords: the output may be compiled as C++.
        "alignas", "alignof", "and", "and_eq", "bitand", "bitor", "catch",
        "char8_t", "char16_t", "char32_t", "class", "compl", "concept",
        "const_cast", "consteval", "constexpr", "constinit", "co_await",
        "co_return", "co_yield", "decltype", "delete", "dynamic_cast",
        "explicit", "export", "final", "friend", "mutable", "namespace",
        "new", "noexcept", "not", "not_eq", "nullptr", "operator", "or",
        "or_eq", "override", "private", "protected", "public", "reinterpret_cast",
        "requires", "static_assert", "static_cast", "template", "this",
        "thread_local", "throw", "try", "typename", "using", "virtual",
        "wchar_t", "xor", "xor_eq",
    };
    if (keywords.count(name)) name += "_";
    return name;
}

}  // namespace dc
