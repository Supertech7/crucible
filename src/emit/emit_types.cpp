#include "emit_internal.hpp"
#include "dc/pdb.hpp"
#include "dc/perf.hpp"

namespace dc {
namespace detail {


std::string hexDigits(Addr value) {
    std::ostringstream out;
    // Addresses print at the architecture's address width: RV32 masks to
    // 32 bits upstream so this stays byte-identical there; RV64 prints
    // the full 64-bit address.
    out << std::hex << value;
    return out.str();
}



// Printed name for a register: a DWARF parameter name when one was
// recovered for this function, else the ABI name.
std::string nameOfReg(uint32_t reg, const RegNames* names,
                      const ArchInfo& arch) {
    if (names) {
        const auto it = names->find(reg);
        if (it != names->end()) return it->second;
    }
    return regName(reg, arch);
}


// CSR/system-state index carried in the Imm operand of a CsrRead/CsrAddr
// Un node. Architectural RV CSR indices are masked to 12 bits by the
// lifter; values above that range are virtual per-architecture state ids.
uint32_t csrIndex(const ExprPtr& e) {
    return e && e->lhs && e->lhs->kind == Expr::Kind::Imm
               ? static_cast<uint32_t>(e->lhs->imm)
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

void scanAccessExpr(const ExprPtr& e, const ProgramView& elf,
                    ObjectAccessWidths& widths, const ArchInfo& arch) {
    if (!e) return;
    if (e->kind == Expr::Kind::Load && e->lhs && !e->fpSize &&
        e->lhs->kind == Expr::Kind::Imm && e->lhs->imm >= 0) {
        const Addr a = static_cast<Addr>(e->lhs->imm);
        if (elf.objectAt(a)) {
            auto& ai = widths[a];
            ai.widths.insert(e->width);
            ai.loadSignExt.insert(e->signExt);
        }
    }
    scanAccessExpr(e->lhs, elf, widths, arch);
    scanAccessExpr(e->rhs, elf, widths, arch);
    scanAccessExpr(e->selElse, elf, widths, arch);
}


void scanAccessStmt(const Stmt& s, const ProgramView& elf,
                    ObjectAccessWidths& widths, const ArchInfo& arch) {
    switch (s.kind) {
        case StmtKind::Assign:
            scanAccessExpr(s.value, elf, widths, arch);
            break;
        case StmtKind::Store:
            if (!s.fpSize && s.addr && s.addr->kind == Expr::Kind::Imm &&
                s.addr->imm >= 0) {
                const Addr a = static_cast<Addr>(s.addr->imm);
                if (elf.objectAt(a)) widths[a].widths.insert(s.width);
            }
            scanAccessExpr(s.addr, elf, widths, arch);
            scanAccessExpr(s.value, elf, widths, arch);
            scanAccessExpr(s.mask, elf, widths, arch);
            break;
        case StmtKind::Call:
            scanAccessExpr(s.cond, elf, widths, arch);
            scanAccessExpr(s.callee, elf, widths, arch);
            for (const auto& arg : s.args)
                scanAccessExpr(arg, elf, widths, arch);
            break;
        case StmtKind::Syscall:
            break;
    }
}


void scanAccessTerm(const Terminator& t, const ProgramView& elf,
                    ObjectAccessWidths& widths, const ArchInfo& arch) {
    scanAccessExpr(t.cond, elf, widths, arch);
    scanAccessExpr(t.targetExpr, elf, widths, arch);
    scanAccessExpr(t.retVal, elf, widths, arch);
    scanAccessExpr(t.switchIndex, elf, widths, arch);
    for (const auto& arg : t.tailArgs)
        scanAccessExpr(arg, elf, widths, arch);
}


// True when every recorded load of the object's addresses is
// zero-extending (lbu/lhu) — stores carry no sign information, and an
// object with no surviving loads stays signed (conservative).
bool unsignedOnly(const ObjectAccessWidths& widths,
                  const std::vector<Addr>& addrs) {
    bool sawLoad = false;
    for (const Addr a : addrs) {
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
                                  const ProgramView& elf,
                                  const ObjectAccessWidths* preFold,
                                  const ArchInfo& arch) {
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
            for (const auto& s : b.stmts) scanAccessStmt(s, elf, widths, arch);
            scanAccessTerm(b.term, elf, widths, arch);
        }
    }
    // Group each absolute access address by its containing object.
    std::unordered_map<Addr, std::vector<Addr>> byObj;
    for (const auto& [addr, ws] : widths) {
        if (const ElfSymbol* o = elf.objectAt(addr)) byObj[o->value].push_back(addr);
    }
    ScalarObjectMap out;
    for (const auto& [base, addrs] : byObj) {
        const ElfSymbol* o = elf.objectAt(base);
        if (!o || o->value != base || addrs.empty()) continue;
        const std::string name = canonicalObjectName(elf, *o);
        // Scalar form: size 1/2/4 (every arch) or a full-register object
        // (size == wordBytes, RV64 only), every access at the base with
        // that width. String-looking objects are emitted as char arrays by
        // declaration emission even when every access has one width; treating
        // them as scalar lvalues would print a word load as a bare array name
        // (both a type error and a semantic address/content confusion).
        const unsigned wordBytes = arch.addrBits / 8;
        const bool stringObject = objectLooksLikeString(elf, *o);
        if (!stringObject &&
            (o->size == 1 || o->size == 2 || o->size == 4 ||
             (wordBytes > 4 && o->size == wordBytes))) {
            bool ok = true;
            for (const Addr a : addrs) {
                if (a != base) { ok = false; break; }
                const auto& ws = widths[a].widths;
                if (ws.size() != 1 || *ws.begin() != o->size) { ok = false; break; }
            }
            if (ok) {
                const bool uns = unsignedOnly(widths, addrs);
                // Element type follows the access width in bits: size 4 is
                // always 32-bit data; a size-8 object is 64-bit data on
                // 64-bit targets.
                const unsigned bits =
                    static_cast<unsigned>(o->size) * 8;
                const std::string type =
                    std::string(uns ? uintTypeForWidth(bits)
                                    : intTypeForWidth(bits));
                out[base] = {type, name, static_cast<uint32_t>(o->size)};
                continue;
            }
        }
        // Typed-array form: every absolute access uses one element width
        // (2, 4, or the register word width) at offsets that are multiples
        // of it and inside the object, and the size divides evenly —
        // `int32_t arr[3]` instead of `uint8_t arr[12]`.
        uint32_t w = 0;
        bool ok = true;
        for (const Addr a : addrs) {
            const auto& ws = widths[a].widths;
            if (ws.size() != 1) { ok = false; break; }
            const uint32_t aw = *ws.begin();
            if (aw != 2 && aw != 4 && aw != wordBytes) { ok = false; break; }
            if (w == 0) w = aw;
            else if (aw != w) { ok = false; break; }
            const uint32_t off = static_cast<uint32_t>(a - base);
            if (off % w ||
                static_cast<uint64_t>(a) + w >
                    static_cast<uint64_t>(base) + o->size) {
                ok = false;
                break;
            }
        }
        const uint32_t byteCount =
            static_cast<uint32_t>(o->size != 0 ? o->size : 1);
        if (!ok || w == 0 || o->size % w != 0) {
            // Mixed/unrecovered objects stay byte arrays, but the map still
            // carries their canonical name so references need no repeated
            // symbol-table duplicate scan. The empty type tells declaration
            // emission to use its normal byte-array fallback.
            out[base] = {"", name, 0, true, 1, byteCount};
            continue;
        }
        const uint32_t count = static_cast<uint32_t>(o->size / w);
        if (count < 2) {
            out[base] = {"", name, 0, true, 1, byteCount};
            continue;
        }
        const bool uns = unsignedOnly(widths, addrs);
        out[base] = {std::string(uns ? uintTypeForWidth(w * 8)
                                     : intTypeForWidth(w * 8)),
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
    // The C type names the access width in bits — a width-4 load is
    // int32_t/uint32_t on every arch; only a full-register (width ==
    // wordBytes) load reaches the 64-bit names on 64-bit targets.
    const unsigned bits = width * 8;
    return signExt ? intTypeForWidth(bits) : uintTypeForWidth(bits);
}


std::string typeName(const TypeMap* types, uint32_t reg,
                     const ArchInfo& arch) {
    // FP registers always emit as double: single-precision values are held
    // exactly (float -> double is lossless) and .s ops cast back to float.
    if (arch.regs.isFp(reg)) return "double";
    // x64 wide-vector lane pseudo-registers are 128-bit containers by
    // construction (ymm/zmm high lanes) — definitional, ahead of inference:
    // the word type would silently truncate lane slicing.
    if (arch.id == ArchId::X64 && ((reg >= 0x620 && reg < 0x680) ||
                                   (reg >= 0x688 && reg < 0x698)))
        return "unsigned __int128";
    if (types) {
        const auto it = types->find(reg);
        if (it != types->end()) return it->second;
    }
    // Untyped registers hold register-width values: int32_t on RV32,
    // int64_t on 64-bit targets.
    return wordIntType(arch);
}


// See emit_internal.hpp: canonicalizes a type spelling against the
// DWARF aggregate lattice (DwarfTypes::byName). Returns the input
// unchanged whenever the spelling does not name a known aggregate tag.
std::string dwarfTypeSpelling(const DwarfTypes* dt,
                              const std::string& spelling) {
    if (!dt || spelling.empty()) return spelling;
    std::string s = spelling;
    const auto rtrim = [](std::string& x) {
        while (!x.empty() &&
               (x.back() == ' ' || x.back() == '\t' || x.back() == '\n' ||
                x.back() == '\r'))
            x.pop_back();
    };
    rtrim(s);
    // Pointer suffix: `Point *`, `Point*`, `struct U **` all count.
    int stars = 0;
    while (!s.empty() && s.back() == '*') {
        s.pop_back();
        ++stars;
        rtrim(s);
    }
    // Leading `struct `/`union `/`enum ` keyword or a bare tag name.
    std::string name = s;
    bool hadKeyword = false;
    for (const char* kw : {"struct ", "union ", "enum "}) {
        const size_t k = std::char_traits<char>::length(kw);
        if (name.size() > k && name.compare(0, k, kw) == 0) {
            name = name.substr(k);
            hadKeyword = true;
            break;
        }
    }
    const auto ltrim = [](std::string& x) {
        size_t i = 0;
        while (i < x.size() &&
               (x[i] == ' ' || x[i] == '\t' || x[i] == '\n' || x[i] == '\r'))
            ++i;
        x.erase(0, i);
    };
    ltrim(name);
    rtrim(name);
    if (name.empty()) return spelling;
    const auto it = dt->byName.find(name);
    if (it != dt->byName.end() && dt->tf.valid(it->second)) {
        // typeName yields the canonical `struct NAME`/`union NAME`
        // spelling; re-append the pointer suffix in emitter style
        // (` *`, ` **`).
        std::string out = dt->tf.typeName(it->second);
        if (stars > 0) {
            out += ' ';
            out.append(static_cast<size_t>(stars), '*');
        }
        return out;
    }
    // Typedef aliases are bare spellings (resolveType never prefixes
    // them): a bare `NAME` matching DwarfTypes::typedefs is the alias —
    // it wins over a same-named enum tag because `enum` spellings always
    // carry the keyword. Checked after byName so an explicit bare tag
    // name keeps its historical `struct NAME` canonicalization.
    if (!hadKeyword && dt->typedefs.count(name)) return spelling;
    // DWARF enums: `enum NAME`/`NAME` spellings canonicalize to the
    // sanitized tag so declarations and uses agree even when the DWARF
    // name needed cleanup (keywords, non-identifier characters).
    const auto eit = dt->enums.find(name);
    if (eit != dt->enums.end()) {
        std::string out = "enum " + sanitizeName(eit->second.name);
        if (stars > 0) {
            out += ' ';
            out.append(static_cast<size_t>(stars), '*');
        }
        return out;
    }
    return spelling;
}

// See emit_internal.hpp. Collects the sanitized tags of every
// DwarfTypes::enums entry some spelling resolves to, then prints one
// `enum Tag { ... };` per referenced enum in tag order.
std::string dwarfEnumDeclText(const DwarfTypes* dt,
                              const std::vector<std::string>& spellings) {
    if (!dt || dt->enums.empty() || spellings.empty()) return "";
    std::set<std::string> wanted;
    for (const std::string& s : spellings) {
        const std::string c = dwarfTypeSpelling(dt, s);
        if (c.rfind("enum ", 0) != 0) continue;
        // `enum Tag`, `enum Tag *`, `enum Tag[4]` all reduce to the tag:
        // keep the leading identifier run of the post-keyword text.
        std::string tag = c.substr(5);
        size_t cut = 0;
        while (cut < tag.size() &&
               (std::isalnum(static_cast<unsigned char>(tag[cut])) ||
                tag[cut] == '_'))
            ++cut;
        tag.resize(cut);
        if (!tag.empty()) wanted.insert(tag);
    }
    if (wanted.empty()) return "";
    std::vector<const DwarfEnum*> picked;
    for (const auto& [raw, e] : dt->enums) {
        (void)raw;
        if (wanted.count(sanitizeName(e.name))) picked.push_back(&e);
    }
    if (picked.empty()) return "";
    std::sort(picked.begin(), picked.end(),
              [](const DwarfEnum* a, const DwarfEnum* b) {
                  return sanitizeName(a->name) < sanitizeName(b->name);
              });
    std::string out;
    for (const DwarfEnum* e : picked) {
        out += "enum " + sanitizeName(e->name) + " {\n";
        // Member names must be unique within the emitted enum;
        // crafted DWARF could repeat one (or collide after sanitize).
        std::unordered_set<std::string> used;
        for (const DwarfEnumMember& m : e->members) {
            std::string en = sanitizeName(m.name);
            const std::string base = en;
            for (int n = 2; !used.insert(en).second; ++n)
                en = base + "_" + std::to_string(n);
            // Explicit initializers always: DWARF values are absolute,
            // and sparse/negative enumerators stay faithful.
            out += "  " + en + " = " + std::to_string(m.value) + ",\n";
        }
        out += "};\n";
    }
    out += "\n";
    return out;
}


namespace {

// Bare-alias candidate of a type spelling: strips a trailing pointer
// suffix (`name *`, `name **`) and requires the remainder to be a plain
// identifier — `enum E`, `struct S`, and builtin spellings all fail the
// identifier test or contain a keyword, so only typedef aliases (the
// sole bare-identifier spellings resolveType produces) match.
std::string aliasBase(const std::string& spelling) {
    std::string s = spelling;
    const auto rtrim = [](std::string& x) {
        while (!x.empty() &&
               (x.back() == ' ' || x.back() == '\t' || x.back() == '\n' ||
                x.back() == '\r'))
            x.pop_back();
    };
    rtrim(s);
    while (!s.empty() && s.back() == '*') {
        s.pop_back();
        rtrim(s);
    }
    if (s.empty()) return {};
    const auto id = [](char c) {
        const auto uc = static_cast<unsigned char>(c);
        return std::isalnum(uc) || c == '_';
    };
    if (!id(s.front()) || std::isdigit(static_cast<unsigned char>(s.front())))
        return {};
    for (char c : s)
        if (!id(c)) return {};
    return s;
}

}  // namespace


// See emit_internal.hpp. Matches spellings against DwarfTypes::typedefs,
// then closes over alias->alias underlying chains (`typedef A B` pulls
// in A) and orders dependencies first via DFS post-order.
std::vector<std::string> dwarfTypedefsUsed(
    const DwarfTypes* dt, const std::vector<std::string>& spellings) {
    if (!dt || dt->typedefs.empty() || spellings.empty()) return {};
    std::unordered_set<std::string> wanted;
    for (const std::string& s : spellings) {
        const std::string base = aliasBase(s);
        if (!base.empty() && dt->typedefs.count(base)) wanted.insert(base);
    }
    if (wanted.empty()) return {};
    std::vector<std::string> seeds(wanted.begin(), wanted.end());
    std::sort(seeds.begin(), seeds.end());
    std::unordered_set<std::string> perm, temp;
    std::vector<std::string> order;
    const auto visit = [&](const std::string& n, auto&& self) -> void {
        if (perm.count(n) || temp.count(n)) return;
        temp.insert(n);
        const auto it = dt->typedefs.find(n);
        if (it != dt->typedefs.end()) {
            const std::string base = aliasBase(it->second.underlying);
            if (!base.empty() && dt->typedefs.count(base)) self(base, self);
        }
        temp.erase(n);
        perm.insert(n);
        order.push_back(n);
    };
    for (const std::string& n : seeds) visit(n, visit);
    return order;
}


// See emit_internal.hpp.
std::string dwarfTypedefDeclText(const DwarfTypes* dt,
                                 const std::vector<std::string>& names) {
    if (!dt || names.empty()) return "";
    std::string out;
    for (const std::string& n : names) {
        const auto it = dt->typedefs.find(n);
        if (it == dt->typedefs.end()) continue;
        // Canonicalize the underlying spelling: `enum Raw_Name` targets
        // print their sanitized tag, aggregates their tf spelling, and
        // alias targets pass through unchanged.
        out += "typedef " + dwarfTypeSpelling(dt, it->second.underlying) +
               " " + n + ";\n";
    }
    if (out.empty()) return "";
    out += "\n";
    return out;
}


namespace {

constexpr int kMaxPdbTypeDepth = 8;
constexpr size_t kMaxPdbMembers = 256;

}  // namespace

const PdbType* resolvePdbAggregate(const PdbFile& pdb, uint32_t typeIndex,
                                   int maxDepth,
                                   std::unordered_set<uint32_t>& visiting) {
    uint32_t cur = typeIndex;
    for (int depth = 0; depth < maxDepth; ++depth) {
        if (!visiting.insert(cur).second) return nullptr;
        const PdbType* t = pdb.findType(cur);
        if (!t) return nullptr;
        if (t->kind == PdbTypeKind::Modifier ||
            t->kind == PdbTypeKind::Pointer) {
            cur = t->referent;
            continue;
        }
        if (t->kind == PdbTypeKind::Struct ||
            t->kind == PdbTypeKind::Union ||
            t->kind == PdbTypeKind::Enum) {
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

namespace {

TypeId pdbSimpleToTypeId(TypeFactory& tf, uint32_t typeIndex) {
    std::string s = PdbFile::simpleTypeName(typeIndex);
    if (s.empty()) return kInvalidTypeId;
    int stars = 0;
    while (s.size() >= 2 && s.compare(s.size() - 2, 2, " *") == 0) {
        s.resize(s.size() - 2);
        ++stars;
    }
    TypeId base = kInvalidTypeId;
    if (s == "void") base = tf.getVoid();
    else if (s == "bool") base = tf.getBool();
    else if (s == "char" || s == "signed char" || s == "int8_t") base = tf.getInt(8, true);
    else if (s == "unsigned char" || s == "uint8_t") base = tf.getInt(8, false);
    else if (s == "short" || s == "int16_t") base = tf.getInt(16, true);
    else if (s == "unsigned short" || s == "uint16_t" || s == "char16_t" || s == "wchar_t")
        base = tf.getInt(16, false);
    else if (s == "int" || s == "int32_t" || s == "long" || s == "HRESULT")
        base = tf.getInt(32, true);
    else if (s == "unsigned int" || s == "uint32_t" || s == "unsigned long" || s == "char32_t")
        base = tf.getInt(32, false);
    else if (s == "int64_t" || s == "long long") base = tf.getInt(64, true);
    else if (s == "uint64_t" || s == "unsigned long long") base = tf.getInt(64, false);
    else if (s == "float") base = tf.getFloat();
    else if (s == "double" || s == "long double") base = tf.getDouble();
    else if (s == "__int128") base = tf.getInt(128, true);
    else if (s == "unsigned __int128") base = tf.getInt(128, false);
    else base = tf.getOpaque(s);

    for (int i = 0; i < stars; ++i) base = tf.getPointer(base);
    return base;
}

std::string pdbTypeSpellingImpl(const PdbFile& pdb, uint32_t typeIndex,
                                int depth,
                                std::unordered_set<uint32_t>& visiting) {
    if (depth > kMaxPdbTypeDepth) return "void";
    const PdbType* t = pdb.findType(typeIndex);
    if (!t) {
        std::string s = PdbFile::simpleTypeName(typeIndex);
        if (s == "signed char" || s == "char") return "int8_t";
        if (s == "unsigned char") return "uint8_t";
        if (s == "short") return "int16_t";
        if (s == "unsigned short") return "uint16_t";
        if (s == "int" || s == "long") return "int32_t";
        if (s == "unsigned int" || s == "unsigned long") return "uint32_t";
        if (s == "long long") return "int64_t";
        if (s == "unsigned long long") return "uint64_t";
        if (s == "<untranslated>") return "";
        return s;
    }
    if (!visiting.insert(typeIndex).second) return "void";
    struct Guard {
        std::unordered_set<uint32_t>& set;
        uint32_t id;
        ~Guard() { set.erase(id); }
    } guard{visiting, typeIndex};

    switch (t->kind) {
    case PdbTypeKind::Void:
        return "void";
    case PdbTypeKind::Simple:
        return PdbFile::simpleTypeName(typeIndex);
    case PdbTypeKind::Modifier:
        return pdbTypeSpellingImpl(pdb, t->referent, depth + 1, visiting);
    case PdbTypeKind::Pointer: {
        std::string inner =
            pdbTypeSpellingImpl(pdb, t->referent, depth + 1, visiting);
        if (inner.empty()) inner = "void";
        if (inner.back() == '*') return inner + "*";
        return inner + " *";
    }
    case PdbTypeKind::BitField: {
        std::string inner =
            pdbTypeSpellingImpl(pdb, t->referent, depth + 1, visiting);
        return inner.empty() ? "uint32_t" : inner;
    }
    case PdbTypeKind::Array:
        return pdbTypeSpellingImpl(pdb, t->referent, depth + 1, visiting);
    case PdbTypeKind::Struct:
        if (!t->name.empty()) return "struct " + sanitizeName(t->name);
        return "";
    case PdbTypeKind::Union:
        if (!t->name.empty()) return "union " + sanitizeName(t->name);
        return "";
    case PdbTypeKind::Enum:
        if (!t->name.empty()) return "enum " + sanitizeName(t->name);
        return "";
    case PdbTypeKind::Function:
    case PdbTypeKind::MemberFunction:
        return "void (*)(void)";
    default:
        return "";
    }
}

TypeId pdbTypeToTypeId(const PdbFile& pdb, uint32_t typeIndex,
                       DwarfTypes& out,
                       const std::unordered_map<uint32_t, TypeId>& imported,
                       int depth,
                       std::unordered_set<uint32_t>& visiting) {
    if (depth > kMaxPdbTypeDepth) return out.tf.getVoid();
    const PdbType* t = pdb.findType(typeIndex);
    if (!t) return pdbSimpleToTypeId(out.tf, typeIndex);

    if (const auto it = imported.find(typeIndex); it != imported.end())
        return it->second;

    if (!visiting.insert(typeIndex).second) return out.tf.getVoid();
    struct Guard {
        std::unordered_set<uint32_t>& set;
        uint32_t id;
        ~Guard() { set.erase(id); }
    } guard{visiting, typeIndex};

    switch (t->kind) {
    case PdbTypeKind::Void:
        return out.tf.getVoid();
    case PdbTypeKind::Simple:
        return pdbSimpleToTypeId(out.tf, typeIndex);
    case PdbTypeKind::Modifier:
        return pdbTypeToTypeId(pdb, t->referent, out, imported, depth + 1,
                               visiting);
    case PdbTypeKind::Pointer: {
        TypeId inner = pdbTypeToTypeId(pdb, t->referent, out, imported,
                                       depth + 1, visiting);
        if (!out.tf.valid(inner)) inner = out.tf.getVoid();
        return out.tf.getPointer(inner);
    }
    case PdbTypeKind::BitField: {
        TypeId inner = pdbTypeToTypeId(pdb, t->referent, out, imported,
                                       depth + 1, visiting);
        return out.tf.valid(inner) ? inner : out.tf.getInt(32, false);
    }
    case PdbTypeKind::Array: {
        TypeId elem = pdbTypeToTypeId(pdb, t->referent, out, imported,
                                      depth + 1, visiting);
        if (!out.tf.valid(elem)) elem = out.tf.getInt(8, false);
        const size_t elemSz = out.tf.sizeOf(elem, 64);
        const uint64_t count =
            (elemSz > 0 && t->size > 0 && t->size % elemSz == 0)
                ? (t->size / elemSz)
                : kUnknownArrayCount;
        return out.tf.getArray(elem, count);
    }
    case PdbTypeKind::Struct:
    case PdbTypeKind::Union:
        if (!t->name.empty()) {
            const std::string tag = sanitizeName(t->name);
            if (const auto it = out.byName.find(tag); it != out.byName.end())
                return it->second;
            return t->kind == PdbTypeKind::Struct
                       ? out.tf.getIncompleteStruct(tag)
                       : out.tf.getIncompleteUnion(tag);
        }
        return out.tf.getOpaque("pdb_anon");
    case PdbTypeKind::Enum: {
        TypeId under = pdbTypeToTypeId(pdb, t->underlyingType, out, imported,
                                       depth + 1, visiting);
        if (!out.tf.valid(under) || !out.tf.isInteger(under))
            under = out.tf.getInt(32, true);
        const std::string tag =
            t->name.empty() ? "pdb_enum" : sanitizeName(t->name);
        return out.tf.getEnum(tag, under);
    }
    default:
        return out.tf.getOpaque("pdb_type");
    }
}

}  // namespace


// Converts a PDB type index (simple scalar or TPI record) into the
// emitter's canonical C spelling. Cycle-safe and depth-bounded.
std::string pdbTypeSpelling(const PdbFile& pdb, uint32_t typeIndex,
                            int depth) {
    if (depth < 0 || depth > kMaxPdbTypeDepth) return "void";
    std::unordered_set<uint32_t> visiting;
    return pdbTypeSpellingImpl(pdb, typeIndex, depth, visiting);
}


// Resolves the sanitized field name of the aggregate member at `offset`
// for a PDB aggregate (or pointer/modifier to one). Returns "" when
// unresolved or cyclic.
std::string pdbFieldNameAtOffset(const PdbFile& pdb, uint32_t typeIndex,
                                 uint64_t offset) {
    std::unordered_set<uint32_t> visiting;
    const PdbType* agg =
        resolvePdbAggregate(pdb, typeIndex, kMaxPdbTypeDepth, visiting);
    if (!agg || (agg->kind != PdbTypeKind::Struct &&
                 agg->kind != PdbTypeKind::Union)) {
        return {};
    }
    const PdbTypeMember* m = PdbFile::memberAtOffset(*agg, offset);
    if (!m || m->name.empty()) return {};
    return sanitizeName(m->name);
}


// Imports PDB TPI Struct/Union/Enum definitions into an existing
// DwarfTypes lattice without overwriting entries already populated from
// DWARF. Two-pass aggregate import handles forward references and
// self-referential pointer cycles safely under strict count/depth caps.
void importPdbTypes(const PdbFile& pdb, DwarfTypes& out, size_t maxTypes) {
    if (pdb.types().empty() || maxTypes == 0) return;

    struct Pending {
        const PdbType* pdbType = nullptr;
        TypeId id = kInvalidTypeId;
    };
    std::vector<Pending> pending;
    std::unordered_map<uint32_t, TypeId> imported;
    size_t count = 0;

    // Pass 1: register incomplete aggregates and enums.
    for (const PdbType& t : pdb.types()) {
        if (count >= maxTypes) break;
        if (t.name.empty() || t.isForwardRef) continue;
        if (t.kind == PdbTypeKind::Struct || t.kind == PdbTypeKind::Union) {
            const std::string tag = sanitizeName(t.name);
            if (tag.empty() || out.byName.count(tag)) continue;
            // Ensure we use the canonical full definition if duplicated.
            const PdbType* best = pdb.findTypeByName(t.name);
            if (best && best != &t && !best->isForwardRef) continue;
            const TypeId id = t.kind == PdbTypeKind::Struct
                                  ? out.tf.getIncompleteStruct(tag)
                                  : out.tf.getIncompleteUnion(tag);
            if (!out.tf.valid(id)) continue;
            out.byName.emplace(tag, id);
            imported.emplace(t.index, id);
            pending.push_back({&t, id});
            ++count;
        } else if (t.kind == PdbTypeKind::Enum) {
            const std::string tag = sanitizeName(t.name);
            if (tag.empty() || out.enums.count(tag) || t.members.empty())
                continue;
            DwarfEnum de;
            de.name = tag;
            de.byteSize = t.size > 0 ? static_cast<int64_t>(t.size) : -1;
            de.underlying = pdbTypeSpelling(pdb, t.underlyingType);
            size_t mcount = 0;
            for (const PdbTypeMember& m : t.members) {
                if (mcount >= kMaxPdbMembers) break;
                if (m.name.empty()) continue;
                de.members.push_back(
                    {sanitizeName(m.name), static_cast<int64_t>(m.value)});
                ++mcount;
            }
            if (!de.members.empty()) {
                out.enums.emplace(tag, std::move(de));
                ++count;
            }
        }
    }

    // Pass 2: complete registered aggregates with bounded member lists.
    for (const Pending& p : pending) {
        if (!p.pdbType || p.pdbType->members.empty()) continue;
        std::vector<StructMember> members;
        members.reserve(
            std::min(p.pdbType->members.size(), kMaxPdbMembers));
        size_t mcount = 0;
        for (const PdbTypeMember& m : p.pdbType->members) {
            if (mcount >= kMaxPdbMembers) break;
            if (m.isStatic || m.isMethod || m.name.empty()) continue;
            if (m.offset > (uint64_t{1} << 20)) continue;
            std::unordered_set<uint32_t> visiting;
            visiting.insert(p.pdbType->index);
            TypeId mt = pdbTypeToTypeId(pdb, m.typeIndex, out, imported, 0,
                                        visiting);
            if (!out.tf.valid(mt)) continue;
            StructMember sm;
            sm.name = sanitizeName(m.name);
            sm.type = mt;
            const PdbType* raw = pdb.findType(m.typeIndex);
            if (raw && raw->kind == PdbTypeKind::BitField &&
                raw->bitSize > 0 && raw->bitSize <= 64) {
                sm.offsetBits = m.offset * 8 + raw->bitOffset;
                sm.bitWidth = raw->bitSize;
            } else {
                sm.offsetBits = m.offset * 8;
            }
            members.push_back(std::move(sm));
            ++mcount;
        }
        if (members.empty()) continue;
        const TypeId completed =
            p.pdbType->kind == PdbTypeKind::Struct
                ? out.tf.completeStruct(p.id, std::move(members))
                : out.tf.completeUnion(p.id, std::move(members));
        if (out.tf.valid(completed)) {
            const std::string tag = sanitizeName(p.pdbType->name);
            out.byName[tag] = completed;
        }
    }
}


bool isPtrType(const std::string& t) {
    return t == kPtrType || t == kBytePtrType || t == kShortPtrType ||
           t == kLongPtrType || t == "uint64_t *";
}


// Element size in bytes for a pointer type name (0 for non-pointers).
int ptrElemSize(const std::string& t) {
    if (t == kPtrType) return 4;
    if (t == kBytePtrType) return 1;
    if (t == kShortPtrType) return 2;
    if (t == kLongPtrType || t == "uint64_t *") return 8;
    return 0;
}


// Unsigned pointee scalar name for a pointer type (drives `*p` rendering).
const char* ptrPointee(const std::string& t) {
    const int es = ptrElemSize(t);
    if (es == 1) return "uint8_t";
    if (es == 2) return "uint16_t";
    if (es == 4) return "int32_t";
    if (es == 8) return t == "uint64_t *" ? "uint64_t" : "int64_t";
    return "int32_t";
}


// Pointer type an Add/Sub/Select expression prints as, mirroring
// ExprPrinter's emission rules: Add is pointer-typed iff exactly one
// operand is (ptr + ptr prints integer), Sub iff `ptr - int`, Select iff
// both arms share one pointer type. "" means the expression prints a
// non-pointer (or ambiguous) type. Used for return typing and for the
// intptr_t casts on composite pointer arithmetic.
std::string exprPtrType(const ExprPtr& e, const TypeMap* types, int depth,
                        const ArchInfo& arch) {
    if (!e || depth > 8) return "";
    if (e->kind == Expr::Kind::Reg) {
        const std::string t = typeName(types, e->reg, arch);
        return isPtrType(t) ? t : "";
    }
    if (e->kind == Expr::Kind::Select) {
        const std::string a = exprPtrType(e->rhs, types, depth + 1, arch);
        const std::string b = exprPtrType(e->selElse, types, depth + 1, arch);
        // `cond ? p : 0` (or an int arm routed through void*) keeps the
        // pointer arm's type — C gives the select that pointer type, so
        // pointer arithmetic on it must use that element size. Two
        // different pointer types are ambiguous ("").
        if (!a.empty() && !b.empty()) return a == b ? a : "";
        return a.empty() ? b : a;
    }
    if (e->kind != Expr::Kind::Bin) return "";
    const std::string lt = exprPtrType(e->lhs, types, depth + 1, arch);
    const std::string rt = exprPtrType(e->rhs, types, depth + 1, arch);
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
std::string stringLiteralTextImpl(const ProgramView& elf, int64_t addr,
                                  const ArchInfo& arch) {
    if (addr < 0 ||
        static_cast<uint64_t>(addr) >
            maskAddr(std::numeric_limits<Addr>::max(), arch.addrBits))
        return {};
    const Addr a = static_cast<Addr>(addr);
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
            a < s.addr ||
            a >= maskAddr(s.addr + s.size, arch.addrBits))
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


// The return type follows the value actually returned. `return <reg>`
// yields that register's type — a scalar temp keeps the return scalar
// even when a0 is pointer-typed. A bare `return` yields a0. A complex
// retVal expr flows into a0's inferred type through the return
// pseudo-def, so a0's scalar type is the honest result — but a
// pointer-typed a0 cannot be the expr's value (the expr's reads would
// have vetoed candidacy only for a0 itself), so pointers collapse to
// int32_t there. Mixed return registers collapse conservatively.
std::string returnTypeName(const Function& fn, const TypeMap* types,
                           bool returnsValue, const ProgramView* elf,
                           bool fpReturn, CalleeTypes* ct,
                           const ArchInfo& arch) {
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
        if (b.term.kind != TermKind::Return || b.term.trap) continue;
        std::string t;
        if (b.term.retVal && b.term.retVal->kind == Expr::Kind::Reg) {
            t = typeName(types, b.term.retVal->reg, arch);
        } else {
            t = typeName(types, arch.conv.retReg, arch);
            if (b.term.retVal && isPtrType(t)) t = wordIntType(arch);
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
                    a >= 0 &&
                    static_cast<uint64_t>(a) <=
                        maskAddr(std::numeric_limits<Addr>::max(),
                                 arch.addrBits) &&
                    (elf->objectAt(static_cast<Addr>(a)) ||
                     elf->stringAt(static_cast<Addr>(a)));
                if (!named &&
                    !stringLiteralTextImpl(*elf, a, arch).empty())
                    t = "uint8_t *";
                else if (named && elf->stringAt(static_cast<Addr>(a)))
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
                const std::string pt = exprPtrType(b.term.retVal, types, 0, arch);
                t = pt.empty() ? wordIntType(arch) : pt;
            }
            // `return cond ? p : 0` prints pointer-typed — the function
            // must return the pointer type or the bare `return <expr>`
            // is a constraint violation.
            if (b.term.retVal && b.term.retVal->kind == Expr::Kind::Select) {
                const std::string pt = exprPtrType(b.term.retVal, types, 0, arch);
                if (!pt.empty()) t = pt;
            }
        }
        if (ret.empty()) ret = t;
        else if (ret != t) return wordIntType(arch);
    }
    return ret.empty() ? wordIntType(arch) : ret;
}


// `return f(...)` forwarding: returns "double" when every Return exit is a
// retResult call to a direct callee proven to return float/double — the FP
// result arrives in fa0 and is forwarded untouched. Any other exit shape
// (explicit retVal, non-call tail, void/unknown/int callee) yields "".
std::string fpForwardRetType(const Function& fn, const ProgramView& elf,
                             CalleeTypes& ct) {
    bool saw = false;
    for (const auto& b : fn.blocks) {
        if (b.term.kind != TermKind::Return || b.term.trap) continue;
        if (b.term.retVal || b.term.retIsFp) return "";
        if (b.stmts.empty() || !b.stmts.back().retResult ||
            !b.stmts.back().callee ||
            b.stmts.back().callee->kind != Expr::Kind::Imm)
            return "";
        const CalleeTypes::Info* ci =
            ct.info(elf, static_cast<Addr>(b.stmts.back().callee->imm));
        if (!ci->ok || !ci->returnsValue ||
            (ci->retType != "double" && ci->retType != "float"))
            return "";
        saw = true;
    }
    // Canonical FP type: single-precision values are held in double.
    return saw ? std::string("double") : std::string();
}


// Direct-call targets of fn mapped to their recovered return type names.
std::unordered_map<Addr, std::string> callReturnsFor(
    const Function& fn, const ProgramView& elf, CalleeTypes& calleeTypes) {
    PERF_SCOPE(dc::perf::returnsFor);
    std::unordered_map<Addr, std::string> out;
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call && stmt.callee &&
                stmt.callee->kind == Expr::Kind::Imm) {
                const Addr addr =
                    static_cast<Addr>(stmt.callee->imm);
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
std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>
callArgTypesFor(const Function& fn, const ProgramView& elf, CalleeTypes& calleeTypes) {
    PERF_SCOPE(dc::perf::argTypesFor);
    std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> out;
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const auto noteCallee = [&](Addr addr) {
        if (!addr) return;
        const CalleeTypes::Info* callee = calleeTypes.info(elf, addr);
        if (callee->ok) out[addr] = callee->regTypes;
    };
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call && stmt.callee &&
                stmt.callee->kind == Expr::Kind::Imm) {
                noteCallee(static_cast<Addr>(stmt.callee->imm));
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

}  // namespace detail
}  // namespace dc
