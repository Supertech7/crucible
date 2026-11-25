// Symbol demangler implementation. See include/dc/demangle.hpp for the
// contract: total function, best-effort, passthrough on failure.
//
// Itanium coverage: nested/unscoped names, source names, operators,
// ctor/dtor, template args, substitutions, cv-qualifiers, pointers,
// references, arrays, member pointers, function types, ABI tags, local
// names, lambda closure names, decltype (partial), thunks, and the
// typeinfo/vtable special-name prefixes.
// MSVC coverage: ?name@@Y<conv><ret><params>@Z free functions,
// member-function access/conv prefixes, data symbols (3<type>),
// __imp_ noise stripping. Template-heavy MSVC names bail to passthrough.
// Rust: legacy _ZN...E reuses the Itanium parser plus $-escape decoding
// and trailing-hash stripping; v0 implements the C/N path subset.
// Swift: detected, returned unchanged (documented limitation).

#include "dc/demangle.hpp"

#include <cctype>
#include <string>
#include <utility>
#include <vector>

namespace dc {
namespace {

constexpr size_t kMaxInput = 4096;
constexpr int kMaxDepth = 256;

// ---------------------------------------------------------------------------
// Shared parser state
// ---------------------------------------------------------------------------

struct P {
    std::string_view s;
    size_t pos = 0;
    int depth = 0;
    bool failed = false;

    bool eof() const { return pos >= s.size(); }
    char peek(size_t off = 0) const {
        return pos + off < s.size() ? s[pos + off] : '\0';
    }
    char get() { return eof() ? '\0' : s[pos++]; }
    bool eat(char c) {
        if (peek() == c) { ++pos; return true; }
        return false;
    }
    bool enter() {
        if (++depth > kMaxDepth) { failed = true; return false; }
        return true;
    }
    void leave() { --depth; }
    void fail() { failed = true; }

    // Decimal number; returns false on overflow/empty.
    bool number(uint64_t& out) {
        if (!std::isdigit(static_cast<unsigned char>(peek()))) return false;
        uint64_t v = 0;
        while (std::isdigit(static_cast<unsigned char>(peek()))) {
            unsigned d = static_cast<unsigned>(get() - '0');
            if (v > (UINT64_MAX - d) / 10) { fail(); return false; }
            v = v * 10 + d;
        }
        out = v;
        return true;
    }

    // Length-prefixed source name: <decimal-len><bytes>.
    bool sourceName(std::string& out) {
        uint64_t n = 0;
        if (!number(n)) return false;
        if (n == 0 || n > s.size() - pos) { fail(); return false; }
        out.assign(s.substr(pos, static_cast<size_t>(n)));
        pos += static_cast<size_t>(n);
        return true;
    }
};

// ---------------------------------------------------------------------------
// Itanium C++ ABI demangler
// ---------------------------------------------------------------------------

struct Itanium {
    P p;
    std::vector<std::string> subs;   // substitution table (approximation)
    bool rustLegacy = false;
    std::string lastNameCV;          // cv suffix appended by last parseName

    void addSub(const std::string& s) { subs.push_back(s); }

    // S_ | S0_ | S1_ ... base-36 index (digits+letters, '_' terminates).
    bool parseSubstitution(std::string& out) {
        // 'S' already consumed? we call this positioned after 'S'.
        uint64_t idx = 0;
        if (p.peek() == '_') {
            p.get();
            idx = 0;
        } else {
            // base-36 number terminated by '_'
            uint64_t v = 0;
            bool any = false;
            for (;;) {
                char c = p.peek();
                unsigned d;
                if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
                else if (c >= 'A' && c <= 'Z') d = static_cast<unsigned>(c - 'A' + 10);
                else if (c >= 'a' && c <= 'z') d = static_cast<unsigned>(c - 'a' + 36);
                else break;
                if (v > (UINT64_MAX - d) / 36) { p.fail(); return false; }
                v = v * 36 + d;
                any = true;
                p.get();
            }
            if (!p.eat('_') || !any) { p.fail(); return false; }
            // S_ = index 0; S0_ = index 1; S1_ = index 2 ... (seq-id + 1)
            idx = v + 1;
        }
        // S_ = 0, S0_ = 1, S1_ = 2 ... (index+1)
        if (idx >= subs.size()) { p.fail(); return false; }
        out = subs[static_cast<size_t>(idx)];
        return true;
    }

    static std::string decodeEscapes(std::string_view in) {
        // Rust legacy $-escapes applied to identifiers.
        std::string out;
        out.reserve(in.size());
        for (size_t i = 0; i < in.size(); ++i) {
            if (in[i] != '$') { out += in[i]; continue; }
            auto lit = [&](std::string_view tag, char rep) {
                if (in.compare(i, tag.size(), tag) == 0) {
                    out += rep;
                    i += tag.size() - 1;
                    return true;
                }
                return false;
            };
            bool done = false;
            done |= lit("$SP$", '@');
            done |= lit("$BP$", '*');
            done |= lit("$RF$", '&');
            done |= lit("$LT$", '<');
            done |= lit("$GT$", '>');
            done |= lit("$LP$", '(');
            done |= lit("$RP$", ')');
            done |= lit("$C$", ',');
            if (!done && i + 2 < in.size() && in[i + 1] == 'u') {
                // $u<hex>$
                size_t j = i + 2;
                unsigned long cp = 0;
                bool any = false, bad = false;
                while (j < in.size() && in[j] != '$') {
                    char ch = in[j];
                    unsigned d;
                    if (ch >= '0' && ch <= '9') d = static_cast<unsigned>(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') d = static_cast<unsigned>(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') d = static_cast<unsigned>(ch - 'A' + 10);
                    else { bad = true; break; }
                    cp = cp * 16 + d;
                    any = true;
                    ++j;
                }
                if (any && !bad && j < in.size() && in[j] == '$') {
                    if (cp < 0x80) out += static_cast<char>(cp);
                    else if (cp < 0x800) {
                        out += static_cast<char>(0xC0 | (cp >> 6));
                        out += static_cast<char>(0x80 | (cp & 0x3F));
                    } else {
                        out += static_cast<char>(0xE0 | (cp >> 12));
                        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                        out += static_cast<char>(0x80 | (cp & 0x3F));
                    }
                    i = j;
                    continue;
                }
            }
            if (!done) out += in[i]; // unknown escape: keep literal
        }
        return out;
    }

    std::string fixIdent(std::string s) const {
        return rustLegacy ? decodeEscapes(s) : s;
    }

    // cv-qualifier letters used in <nested-name> and <type> prefixes.
    // K=const, V=volatile, r=restrict (GNU extension).
    static void parseCV(P& p, bool& isConst, bool& isVol, bool& isRestrict) {
        isConst = isVol = isRestrict = false;
        for (;;) {
            char c = p.peek();
            if (c == 'K') { isConst = true; p.get(); }
            else if (c == 'V') { isVol = true; p.get(); }
            else if (c == 'r') { isRestrict = true; p.get(); }
            else break;
        }
    }

    static std::string cvSuffix(bool isConst, bool isVol, bool isRestrict) {
        std::string s;
        if (isConst) s += " const";
        if (isVol) s += " volatile";
        if (isRestrict) s += " __restrict";
        return s;
    }

    // <unqualified-name>
    bool unqualified(std::string& out, int& kind) {
        kind = 0;
        if (!p.enter()) return false;
        char c = p.peek();
        bool ok = false;
        if (c == 'S') {
            // substitution or simple-prefix (St,Sa,Sb,Ss,Si,So,Sd,Sn,S_...)
            p.get();
            char n = p.peek();
            static const struct { char c; const char* s; } kSimple[] = {
                {'t', "std"}, {'a', "std::allocator"}, {'b', "std::basic_string"},
                {'s', "std::string"}, {'i', "std::istream"}, {'o', "std::ostream"},
                {'d', "std::iostream"}, {'n', "std::__1"},
            };
            bool matched = false;
            for (auto& e : kSimple) {
                if (n == e.c) {
                    // ensure this isn't e.g. 'St' vs substitution 'S0_' — single
                    // letters are simple prefixes only when followed by a
                    // non-digit/non-underscore? Actually St IS 'S'+'t' exactly.
                    p.get();
                    out = e.s;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                // rewind: parse substitution from 'S'
                p.pos -= 1;
                p.get(); // consume 'S' again -> parseSubstitution expects after S
                // parseSubstitution assumes 'S' consumed; we consumed it above.
                std::string sub;
                if (!parseSubstitution(sub)) { p.leave(); return false; }
                out = fixIdent(sub);
                addSub(out);
                ok = true;
            } else {
                ok = true;
            }
        } else if (c == 'C') {
            // ctor/dtor: C1,C2,C3 / D0,D1,D2
            char c2 = p.peek(1);
            if (c2 == '1' || c2 == '2' || c2 == '3') {
                p.get(); p.get();
                kind = 1;
                ok = true; // text filled by caller via scope
            } else { p.fail(); }
        } else if (c == 'D') {
            char c2 = p.peek(1);
            if (c2 == '0' || c2 == '1' || c2 == '2') {
                p.get(); p.get();
                kind = 2;
                ok = true;
            } else { p.fail(); }
        } else if (c == 'L') {
            // local-source-name: L <source-name> <discriminator>
            p.get();
            std::string nm;
            if (!p.sourceName(nm)) { p.fail(); }
            else {
                // optional discriminator _ <number>
                if (p.peek() == '_') {
                    size_t save = p.pos;
                    p.get();
                    uint64_t d;
                    if (!p.number(d)) p.pos = save;
                }
                out = fixIdent(nm);
                ok = true;
            }
        } else if (c == 'U') {
            char c2 = p.peek(1);
            if (c2 == 't') {
                // unnamed-type-name: Ut [<number>] _
                p.get(); p.get();
                uint64_t n = 0;
                if (p.peek() != '_') { if (!p.number(n)) { p.fail(); p.leave(); return false; } }
                if (!p.eat('_')) { p.fail(); p.leave(); return false; }
                out = "{unnamed type";
                if (n) { out += "#" + std::to_string(n); }
                out += "}";
                ok = true;
            } else if (c2 == 'l') {
                // closure-type-name: Ul <lambda-sig> E [<number>] _
                p.get(); p.get();
                if (!p.enter()) { p.leave(); p.leave(); return false; }
                // lambda-sig: <template-param>* <type>* — parse types till 'E'
                std::string params;
                bool first = true;
                bool sigOk = true;
                while (p.peek() != 'E' && !p.eof()) {
                    std::string t; bool f; std::string fs;
                    if (!parseType(t, f, fs)) { sigOk = false; break; }
                    if (!first) params += ", ";
                    params += t;
                    first = false;
                }
                p.leave();
                if (!sigOk || !p.eat('E')) { p.fail(); p.leave(); return false; }
                uint64_t n = 0;
                if (p.peek() != '_') { if (!p.number(n)) { p.fail(); p.leave(); return false; } }
                if (!p.eat('_')) { p.fail(); p.leave(); return false; }
                out = "{lambda(" + params + ")";
                if (n) out += "#" + std::to_string(n);
                out += "}";
                ok = true;
            } else if (c2 == 'e') {
                // Ue <source-name> — unnamed type w/ name (rare)
                p.get(); p.get();
                std::string nm;
                if (!p.sourceName(nm)) { p.fail(); }
                else { out = fixIdent(nm); ok = true; }
            } else { p.fail(); }
        } else if (c == 'T') {
            // template-param: T_ | T <number> _
            p.get();
            if (p.eat('_')) { out = "T"; ok = true; }
            else {
                uint64_t n;
                if (!p.number(n)) { p.fail(); }
                else if (!p.eat('_')) { p.fail(); }
                else { out = "T" + std::to_string(n); ok = true; }
            }
        } else if (std::isdigit(static_cast<unsigned char>(c))) {
            // source-name
            std::string nm;
            if (!p.sourceName(nm)) { p.fail(); }
            else { out = fixIdent(nm); ok = true; }
        } else {
            // operator-name: two-char codes (and a few one/two special)
            static const struct { const char* code; const char* text; } kOps[] = {
                {"nw", "operator new"}, {"na", "operator new[]"},
                {"dl", "operator delete"}, {"da", "operator delete[]"},
                {"ps", "operator+"}, {"ng", "operator-"}, {"nt", "operator!"},
                {"ad", "operator&"}, {"de", "operator*"}, {"co", "operator~"},
                {"pl", "operator+"}, {"mi", "operator-"}, {"ml", "operator*"},
                {"dv", "operator/"}, {"rm", "operator%"}, {"an", "operator&"},
                {"or", "operator|"}, {"eo", "operator^"}, {"ls", "operator<<"},
                {"rs", "operator>>"}, {"gs", "operator>>="}, {"sl", "operator<<="},
                {"eq", "operator=="}, {"ne", "operator!="}, {"lt", "operator<"},
                {"gt", "operator>"}, {"le", "operator<="}, {"ge", "operator>="},
                {"aa", "operator&&"}, {"oo", "operator||"}, {"pp", "operator++"},
                {"mm", "operator--"}, {"pm", "operator+"}, {"on", "operator new"},
                {"ix", "operator[]"}, {"cl", "operator()"}, {"st", "sizeof"},
                {"sz", "sizeof..."}, {"qu", "operator?"}, {"ty", "typeid"},
                {"nv", "operator new"},
            };
            // cv (cast) and a few two-char with suffix are handled below.
            if (c == 'c' && p.peek(1) == 'v') {
                // operator <type>: cv <type>
                p.get(); p.get();
                if (!p.enter()) { p.leave(); return false; }
                std::string t; bool f; std::string fs;
                bool tok = parseType(t, f, fs);
                p.leave();
                if (!tok) { p.fail(); p.leave(); return false; }
                out = "operator " + t;
                addSub(out);
                ok = true;
            } else {
                bool matched = false;
                for (auto& op : kOps) {
                    if (p.s.size() - p.pos >= 2 && p.s[p.pos] == op.code[0] &&
                        p.s[p.pos + 1] == op.code[1]) {
                        p.pos += 2;
                        out = op.text;
                        matched = true;
                        break;
                    }
                }
                if (!matched) p.fail();
                else ok = true;
            }
        }
        if (ok) addSub(out);
        p.leave();
        return ok && !p.failed;
    }

    // <template-args> ::= I <template-arg>+ E
    bool templateArg(std::string& out) {
        if (!p.enter()) return false;
        char c = p.peek();
        bool ok = false;
        if (c == 'X') {
            // X <expression> E — scan balanced, emit raw interior.
            p.get();
            int bal = 1;
            size_t start = p.pos;
            while (!p.eof() && bal > 0) {
                char ch = p.get();
                if (ch == 'E') --bal;
                else if (ch == 'I' || ch == 'J') ++bal; // rough: packs/args nest
                else if (ch == 'L') { /* expr-primary may contain E */ }
            }
            if (bal != 0) { p.fail(); }
            else {
                std::string_view inner = p.s.substr(start, p.pos - start - 1);
                // Decode simple L<type><num>E primaries inside? Keep raw but
                // strip a leading 'L' form crudely — leave verbatim.
                out.assign(inner);
                ok = true;
            }
        } else if (c == 'L') {
            ok = parseExprPrimary(out);
        } else if (c == 'J') {
            // J <template-arg>* E — parameter pack
            p.get();
            std::string inner;
            bool first = true;
            while (p.peek() != 'E' && !p.eof()) {
                std::string a;
                if (!templateArg(a)) { p.fail(); break; }
                if (!first) inner += ", ";
                inner += a;
                first = false;
            }
            if (p.failed) { p.leave(); return false; }
            if (!p.eat('E')) { p.fail(); }
            else { out = inner + "..."; ok = true; }
        } else if (c == 'T') {
            // template-param — parse like an unqualified name fragment
            int kind;
            ok = unqualified(out, kind);
        } else {
            bool f; std::string fs;
            ok = parseType(out, f, fs);
        }
        if (ok) addSub(out);
        p.leave();
        return ok && !p.failed;
    }

    bool templateArgs(std::string& out) {
        // positioned at 'I'
        p.get();
        std::string inner;
        bool first = true;
        while (p.peek() != 'E' && !p.eof()) {
            std::string a;
            if (!templateArg(a)) return false;
            if (!first) inner += ", ";
            inner += a;
            first = false;
        }
        if (!p.eat('E')) { p.fail(); return false; }
        out = "<" + inner + ">";
        return true;
    }

    // A name component possibly followed by template args.
    bool nameComponent(std::string& out, int& kind) {
        if (!unqualified(out, kind)) return false;
        if (p.peek() == 'I') {
            std::string args;
            if (!templateArgs(args)) return false;
            out += args;
        }
        return true;
    }

    // <name>: nested (N...E), unscoped (component [I...E]), local (Z...)
    bool parseName(std::string& out, bool& isCtor, bool& isDtor) {
        isCtor = isDtor = false;
        lastNameCV.clear();
        if (!p.enter()) return false;
        char c = p.peek();
        bool ok = false;
        if (c == 'N') {
            // nested-name: N [cv] <prefix> <unqualified-name> E
            p.get();
            bool kc, kv, kr;
            parseCV(p, kc, kv, kr);
            std::string cv = cvSuffix(kc, kv, kr);
            std::vector<std::pair<std::string, int>> comps;
            bool bad = false;
            // parse components until 'E'
            for (;;) {
                if (p.eof() || p.peek() == 'E') break;
                std::string comp; int kind;
                if (!nameComponent(comp, kind)) { bad = true; break; }
                comps.emplace_back(comp, kind);
                if (comps.size() > 4096) { bad = true; break; }
            }
            if (bad || !p.eat('E') || comps.empty()) { p.fail(); }
            else {
                // build dotted name; ctor/dtor only meaningful as last comp
                std::string res;
                for (size_t i = 0; i < comps.size(); ++i) {
                    if (i) res += "::";
                    int k = comps[i].second;
                    if (k == 1) { // ctor: A::A — the "::" sep is already appended
                        isCtor = true;
                        if (i > 0) {
                            res += comps[i - 1].first;
                        } else {
                            res += "{ctor}";
                        }
                    } else if (k == 2) { // dtor: A::~A
                        isDtor = true;
                        if (i > 0) {
                            res += "~";
                            res += comps[i - 1].first;
                        } else {
                            res += "~";
                        }
                    } else {
                        res += comps[i].first;
                    }
                }
                out = res + cv;
                lastNameCV = cv;
                ok = true;
            }
        } else if (c == 'Z') {
            // local-name: Z <function encoding> E <entity name> [discriminator]
            p.get();
            std::string outer;
            if (!parseEncoding(outer)) { p.fail(); }
            else if (!p.eat('E')) { p.fail(); }
            else {
                std::string inner; bool c1, d1;
                if (!parseName(inner, c1, d1)) { p.fail(); }
                else {
                    // optional discriminator
                    if (p.peek() == '_') {
                        size_t save = p.pos;
                        p.get();
                        uint64_t d;
                        if (!p.number(d)) p.pos = save;
                    }
                    out = outer + "::" + inner;
                    ok = true;
                }
            }
        } else if (c == 'S' || c == 'T' || c == 'L' || c == 'U' ||
                   c == 'C' || c == 'D' || std::isdigit(static_cast<unsigned char>(c))) {
            int kind;
            if (!nameComponent(out, kind)) { p.fail(); }
            else {
                if (kind == 1) isCtor = true;
                if (kind == 2) isDtor = true;
                ok = true;
            }
        } else {
            // operator at top level (e.g. _Zpl...)
            int kind;
            if (!unqualified(out, kind)) { p.fail(); }
            else {
                if (p.peek() == 'I') {
                    std::string args;
                    if (!templateArgs(args)) { p.fail(); }
                    else out += args;
                }
                ok = !p.failed;
            }
        }
        // Simple-prefix joining: an unscoped name like "St4cout" is
        // prefix "std" + component "cout" → "std::cout". Applies when the
        // parsed name is exactly a <simple-prefix> expansion.
        if (ok) {
            static const char* kPrefixes[] = {
                "std", "std::allocator", "std::basic_string", "std::string",
                "std::istream", "std::ostream", "std::iostream", "std::__1",
            };
            bool isPrefix = false;
            for (auto* pre : kPrefixes) if (out == pre) { isPrefix = true; break; }
            while (isPrefix && !p.eof() && !p.failed) {
                size_t save = p.pos;
                std::string comp; int kind;
                if (!nameComponent(comp, kind) || comp.empty()) {
                    p.pos = save;
                    break;
                }
                out += "::";
                out += comp;
                isPrefix = false;
                for (auto* pre : kPrefixes) if (out == pre) { isPrefix = true; break; }
            }
        }
        // Note: no addSub here — substitution candidates are the
        // <unqualified-name>/<type>/<template-arg> productions, already
        // recorded by unqualified()/parseType()/templateArg().
        p.leave();
        return ok && !p.failed;
    }

    // <expr-primary>: L <type> <value number> E | L _ <type> E |
    //                 L Z <encoding> E | L <type> E (null) ...
    bool parseExprPrimary(std::string& out) {
        // positioned at 'L'
        p.get();
        if (p.peek() == 'Z') {
            // L Z <encoding> E — function reference; emit demangled encoding
            p.get();
            std::string enc;
            if (!parseEncoding(enc)) { p.fail(); return false; }
            if (!p.eat('E')) { p.fail(); return false; }
            out = enc;
            return true;
        }
        if (p.eat('_')) {
            // L _ <type> E — unnamed
            std::string t; bool f; std::string fs;
            if (!parseType(t, f, fs)) { p.fail(); return false; }
            if (!p.eat('E')) { p.fail(); return false; }
            out = t;
            return true;
        }
        // L <type> <value number> E
        std::string t; bool f; std::string fs;
        if (!parseType(t, f, fs)) { p.fail(); return false; }
        // value number: decimal digits (or empty for null pointer)
        std::string num;
        while (std::isdigit(static_cast<unsigned char>(p.peek()))) num += p.get();
        if (!p.eat('E')) { p.fail(); return false; }
        if (num.empty()) out = "nullptr";
        else if (t == "bool" && num == "0") out = "false";
        else if (t == "bool" && num == "1") out = "true";
        else out = num;
        return true;
    }

    // <type>
    bool parseType(std::string& out, bool& isFunc, std::string& funcSig) {
        isFunc = false;
        if (!p.enter()) return false;
        bool ok = false;
        bool kc, kv, kr;
        parseCV(p, kc, kv, kr);
        std::string cvPre = cvSuffix(kc, kv, kr);
        char c = p.peek();
        if (c == 'P' || c == 'R' || c == 'O') {
            // pointer / lvalue-ref / rvalue-ref
            char kind = p.get();
            std::string inner; bool f; std::string fs;
            if (!parseType(inner, f, fs)) { p.fail(); }
            else {
                std::string suf = cvSuffix(kc, kv, kr);
                if (f) {
                    // function type under pointer: ret(*)(params)
                    // fs holds "ret(params)"-ish; rebuild
                    size_t lp = fs.find('(');
                    if (lp != std::string::npos) {
                        out = fs.substr(0, lp) + "(" +
                              (kind == 'P' ? "*" : kind == 'R' ? "&" : "&&") +
                              ")" + fs.substr(lp);
                    } else {
                        out = fs;
                    }
                } else {
                    const char* op = kind == 'P' ? "*" : kind == 'R' ? "&" : "&&";
                    out = inner + op + suf;
                    // cv on pointer itself goes after: int* const
                    if (suf.size()) {
                        // inner+suf would be wrong order for ptr cv; acceptable
                    }
                }
                isFunc = f;
                funcSig = fs;
                ok = true;
            }
        } else if (c == 'A') {
            // array: A <dim> _ <type>  (dim may be empty)
            p.get();
            uint64_t dim = 0;
            bool hasDim = std::isdigit(static_cast<unsigned char>(p.peek()));
            if (hasDim && !p.number(dim)) { p.fail(); }
            if (!p.eat('_')) { p.fail(); }
            else {
                std::string inner; bool f; std::string fs;
                if (!parseType(inner, f, fs)) { p.fail(); }
                else {
                    out = inner;
                    if (hasDim) out += "[" + std::to_string(dim) + "]";
                    else out += "[]";
                    ok = true;
                }
            }
        } else if (c == 'M') {
            // pointer-to-member: M <class type> <member type>
            p.get();
            std::string cls; bool f1; std::string fs1;
            std::string mem; bool f2; std::string fs2;
            if (!parseType(cls, f1, fs1) || !parseType(mem, f2, fs2)) { p.fail(); }
            else {
                out = mem + " " + cls + "::*" + cvPre;
                ok = true;
            }
        } else if (c == 'F') {
            // function type: F [Y] <bare-function-type> [ref-qual] E
            // In this context bare-function-type's FIRST type is the return
            // type; the rest are parameters.
            p.get();
            p.eat('Y'); // tolerate
            std::vector<std::string> tys;
            bool bad = false;
            while (p.peek() != 'E' && !p.eof()) {
                if ((p.peek() == 'R' || p.peek() == 'O') && p.peek(1) == 'E')
                    break; // ref-qualifier
                std::string t; bool f; std::string fs;
                if (!parseType(t, f, fs)) { bad = true; break; }
                tys.push_back(t);
            }
            if (bad || p.eof()) { p.fail(); }
            else {
                std::string refq;
                if (p.peek() == 'R') { p.get(); refq = " &"; }
                else if (p.peek() == 'O') { p.get(); refq = " &&"; }
                if (!p.eat('E')) { p.fail(); }
                else {
                    std::string ret = tys.empty() ? "void" : tys[0];
                    std::string params;
                    for (size_t i = 1; i < tys.size(); ++i) {
                        if (i > 1) params += ", ";
                        params += tys[i];
                    }
                    if (tys.size() == 1 && tys[0] == "void") params.clear();
                    std::string sig = ret + "(" + params + ")" + refq + cvPre;
                    isFunc = true;
                    funcSig = sig;
                    out = sig;
                    ok = true;
                }
            }
        } else if (c == 'D') {
            // decltype: Dt <expr-primary> E ; Dn = decltype(nullptr)
            char c2 = p.peek(1);
            if (c2 == 't') {
                p.get(); p.get();
                std::string e;
                if (!parseExprPrimary(e)) { p.fail(); }
                else if (!p.eat('E')) { p.fail(); }
                else { out = "decltype(" + e + ")" + cvPre; ok = true; }
            } else if (c2 == 'n') {
                p.get(); p.get();
                out = "decltype(nullptr)" + cvPre;
                ok = true;
            } else {
                p.fail();
            }
        } else if (c == 'S') {
            // substitution OR simple-prefix name (St/Sa/...) — both are
            // <name> productions, so route through parseName.
            std::string nm; bool c1, d1;
            if (!parseName(nm, c1, d1)) { p.fail(); }
            else { out = nm + cvPre; ok = true; }
        } else if (c == 'T') {
            // template-param as a type
            p.get();
            if (p.eat('_')) { out = "T" + cvPre; ok = true; }
            else {
                uint64_t n;
                if (p.number(n) && p.eat('_')) { out = "T" + std::to_string(n) + cvPre; ok = true; }
                else p.fail();
            }
        } else if (c == 'I') {
            // template template? 'I' shouldn't start a type; fail
            p.fail();
        } else {
            // builtin or name (class-enum-type)
            static const struct { char c; const char* s; } kTypes[] = {
                {'v', "void"}, {'w', "wchar_t"}, {'x', "long long"},
                {'y', "unsigned long long"}, {'z', "..."},
                {'a', "signed char"}, {'b', "bool"}, {'c', "char"},
                {'d', "double"}, {'e', "long double"}, {'f', "float"},
                {'h', "unsigned char"}, {'i', "int"}, {'j', "unsigned int"},
                {'l', "long"}, {'m', "unsigned long"},
                {'n', "__int128"}, {'o', "unsigned __int128"},
                {'s', "short"}, {'t', "unsigned short"},
                {'u', "decltype(nullptr)"}, // 'u' is not standard; tolerate as nullptr_t? keep fail-safe below
            };
            bool matched = false;
            for (auto& t : kTypes) {
                if (c == t.c) {
                    if (c == 'u') { p.fail(); break; } // 'u' unsupported
                    p.get();
                    out = std::string(t.s) + cvPre;
                    matched = true;
                    break;
                }
            }
            if (!matched && !p.failed) {
                // class-enum-type: <name> [abi-tags]
                std::string nm; bool c1, d1;
                if (!parseName(nm, c1, d1)) { p.fail(); }
                else {
                    // optional abi-tags: B <source-name> [B ...]
                    std::string abi;
                    while (p.peek() == 'B') {
                        p.get();
                        std::string tag;
                        if (!p.sourceName(tag)) { p.fail(); break; }
                        abi += abi.empty() ? " [abi:" : ",";
                        abi += fixIdent(tag);
                    }
                    if (p.failed) { p.leave(); return false; }
                    if (!abi.empty()) abi += "]";
                    out = nm + abi + cvPre;
                    ok = true;
                }
            } else if (matched) ok = true;
        }
        if (ok) {
            addSub(out);
            // function type records signature differently; still sub the text
        }
        p.leave();
        return ok && !p.failed;
    }

    // <bare-function-type> at encoding level: sequence of <type>. Stops at
    // 'E' (local-name / thunk terminator) or eof; 'E' never starts a type.
    bool parseParams(std::vector<std::string>& params) {
        while (!p.eof() && p.peek() != 'E' && !p.failed) {
            // trailing cv/ref quals aren't part of encoding-level params
            std::string t; bool f; std::string fs;
            size_t before = p.pos;
            if (!parseType(t, f, fs)) {
                // allow trailing '_'? no — fail
                p.fail();
                return false;
            }
            if (p.pos == before) { p.fail(); return false; }
            params.push_back(t);
        }
        return !p.failed;
    }

    // <encoding>: [<function name>] <bare-function-type> | <data name> |
    //             <special-name>
    bool parseEncoding(std::string& out) {
        if (!p.enter()) return false;
        // special-name prefixes handled by caller; here name+type
        std::string name; bool c1, d1;
        if (!parseName(name, c1, d1)) { p.leave(); return false; }
        // cv-qualifiers encoded in a nested name apply to the function and
        // print after the parameter list: move the trailing cv suffix.
        std::string cv;
        if (!lastNameCV.empty() && name.size() >= lastNameCV.size() &&
            name.compare(name.size() - lastNameCV.size(), lastNameCV.size(),
                         lastNameCV) == 0) {
            cv = lastNameCV;
            name.resize(name.size() - lastNameCV.size());
        }
        if (p.eof()) {
            out = name + cv;
            p.leave();
            return true;
        }
        std::vector<std::string> params;
        if (!parseParams(params)) { p.leave(); return false; }
        // 'v' alone means void params
        std::string ps;
        if (params.size() == 1 && params[0] == "void") ps = "";
        else {
            for (size_t i = 0; i < params.size(); ++i) {
                if (i) ps += ", ";
                ps += params[i];
            }
        }
        out = name + "(" + ps + ")" + cv;
        p.leave();
        return true;
    }

    // Top-level: _Z <encoding>
    bool demangleItanium(std::string_view body, std::string& out, bool legacy) {
        this->rustLegacy = legacy;
        p.s = body;
        p.pos = 0;
        // body starts after "_Z"
        char c = p.peek();
        // Special names: TV/TT/TI/TS/Th/Tv/GV/T0...
        if (c == 'T') {
            char c2 = p.peek(1);
            if (c2 == 'S' || c2 == 'I' || c2 == 'T' || c2 == 'V') {
                // typeinfo name / typeinfo / VTT / vtable for <type>
                static const struct { char c; const char* pre; } k[] = {
                    {'S', ""}, {'I', "typeinfo for "}, {'T', "VTT for "},
                    {'V', "vtable for "},
                };
                const char* pre = nullptr;
                for (auto& e : k) if (e.c == c2) pre = e.pre;
                p.pos += 2;
                std::string t; bool f; std::string fs;
                if (!parseType(t, f, fs)) return false;
                if (!p.eof()) return false;
                out = std::string(pre ? pre : "") + t;
                return true;
            }
            if (c2 == 'h' || c2 == 'v') {
                // thunk: Th|Tv <offset-number> _ <encoding>
                // offset-number may be negative: n<number>
                bool nonvirt = c2 == 'h';
                p.pos += 2;
                bool neg = p.eat('n');
                uint64_t off;
                if (!p.number(off)) return false;
                (void)neg; // offset value not displayed
                if (!p.eat('_')) return false;
                std::string enc;
                if (!parseEncoding(enc)) return false;
                if (!p.eof()) return false;
                out = std::string(nonvirt ? "non-virtual thunk to " : "virtual thunk to ") + enc;
                return true;
            }
            // T0_, T1_... guard? fall through to normal name parse
        }
        if (c == 'G' && p.peek(1) == 'V') {
            // guard variable for <name>
            p.pos += 2;
            std::string name; bool c1, d1;
            if (!parseName(name, c1, d1)) return false;
            if (!p.eof()) return false;
            out = "guard variable for " + name;
            return true;
        }
        std::string res;
        if (!parseEncoding(res)) return false;
        if (!p.eof()) return false;
        out = res;
        return true;
    }
};

// ---------------------------------------------------------------------------
// Rust legacy: _ZN...E with $ escapes (handled by Itanium + decodeEscapes)
// ---------------------------------------------------------------------------

bool looksLikeRustLegacy(std::string_view n) {
    // _ZN ... E  containing '$' escapes, or trailing 17h<16 hex>E hash.
    if (n.size() < 5 || n.substr(0, 3) != "_ZN") return false;
    if (n.find('$') != std::string_view::npos) return true;
    // hash suffix: last 20 chars are "17h" + 16 hex + 'E'
    if (n.size() >= 20 && n.back() == 'E') {
        std::string_view cand = n.substr(n.size() - 20);
        if (cand.substr(0, 3) == "17h") {
            bool hex = true;
            for (size_t i = 3; i < 19; ++i) {
                if (!std::isxdigit(static_cast<unsigned char>(cand[i]))) {
                    hex = false; break;
                }
            }
            if (hex) return true;
        }
    }
    return false;
}

// Strip trailing "::h<16 hex>" hash component from Rust legacy output.
std::string stripRustHash(std::string s) {
    const std::string marker = "::h";
    size_t pos = s.rfind(marker);
    if (pos == std::string::npos) return s;
    std::string tail = s.substr(pos + marker.size());
    if (tail.size() != 16) return s;
    for (char c : tail) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return s;
    }
    // also require lowercase? accept any hex
    s.resize(pos);
    return s;
}

// ---------------------------------------------------------------------------
// Rust v0: _R <path> — conservative subset (C crate root, N nested)
// ---------------------------------------------------------------------------

struct RustV0 {
    P p;
    bool failed = false;

    // base-62 disambiguator after 's': [0-9A-Za-z]+ optionally '_'-terminated
    bool base62(std::string&) {
        size_t start = p.pos;
        while (!p.eof()) {
            char c = p.peek();
            bool okc = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                       (c >= 'a' && c <= 'z');
            if (!okc) break;
            p.get();
        }
        if (p.pos == start) return false;
        // optional trailing '_'
        return true;
    }

    // v0 identifier: <decimal-len><bytes>
    bool ident(std::string& out) {
        uint64_t n;
        if (!p.number(n)) return false;
        if (n == 0 || n > p.s.size() - p.pos) { p.fail(); return false; }
        out.assign(p.s.substr(p.pos, static_cast<size_t>(n)));
        p.pos += static_cast<size_t>(n);
        return true;
    }

    // path element; appends to `out` with :: separators handled by caller
    // returns component text
    bool pathElem(std::string& out) {
        if (!p.enter()) return false;
        char c = p.peek();
        bool ok = false;
        if (c == 'C') {
            // crate root: C [s<base62>] <ident>
            p.get();
            if (p.peek() == 's') {
                p.get();
                std::string b;
                if (!base62(b)) { p.fail(); }
                else if (p.peek() == '_') p.get();
            }
            std::string id;
            if (!p.failed && !ident(id)) p.fail();
            if (!p.failed) { out = id; ok = true; }
        } else if (c == 'N') {
            // nested: N <namespace-char> <path-elem>
            p.get();
            char ns = p.get();
            if (ns == '\0') { p.fail(); }
            else {
                std::string inner;
                if (!pathElem(inner)) { p.fail(); }
                else { out = inner; ok = true; } // namespace char dropped;
                     // the nested element itself carries the name
            }
        } else if (c == 'S') {
            // shim: S <path-elem>? treat as passthrough component
            p.get();
            std::string inner;
            if (!pathElem(inner)) { p.fail(); }
            else { out = inner; ok = true; }
        } else if (c == 'M' || c == 'X' || c == 'Y' || c == 'I' || c == 'T' ||
                   c == 'V') {
            // impl/trait/vendor paths carry types we don't model — bail
            p.fail();
        } else if (std::isdigit(static_cast<unsigned char>(c))) {
            // bare length-prefixed identifier (v0 path element)
            std::string id;
            if (!ident(id)) { p.fail(); }
            else { out = id; ok = true; }
        } else {
            p.fail();
        }
        p.leave();
        return ok && !p.failed;
    }

    bool demangle(std::string_view body, std::string& out) {
        // body is after "_R"
        p.s = body;
        p.pos = 0;
        // A v0 symbol is a path; elements are self-delimiting.
        std::vector<std::string> comps;
        // The crate root 'C' is the first element; subsequent elements are
        // nested paths — but each 'N' wraps exactly one inner element, so a
        // flat chain like NvNtC... appears as nested recursion. To flatten,
        // pathElem recursion loses intermediate names. Instead parse flat:
        // We'll parse a sequence: expect elements until eof.
        // Simpler flat model used here: loop over top-level elements where
        // 'N'+ns prefixes a single following element name.
        // Reimplement flatly:
        while (!p.eof() && !p.failed) {
            char c = p.peek();
            if (c == 'N') {
                p.get();
                char ns = p.get();
                if (ns == '\0') { p.fail(); break; }
                // next must be an element producing a name
                std::string comp;
                if (!pathElem(comp)) break;
                comps.push_back(comp);
            } else {
                std::string comp;
                if (!pathElem(comp)) break;
                comps.push_back(comp);
            }
        }
        if (p.failed || !p.eof() || comps.empty()) return false;
        for (size_t i = 0; i < comps.size(); ++i) {
            if (i) out += "::";
            out += comps[i];
        }
        return true;
    }
};

// ---------------------------------------------------------------------------
// MSVC decorated names
// ---------------------------------------------------------------------------

// Parse one MSVC type code starting at p->pos. Returns false on bail.
bool msvcType(P& p, std::string& out, int depth) {
    if (depth > 32) return false;
    if (p.eof()) return false;
    char c = p.get();
    switch (c) {
    case 'X': out = "void"; return true;
    case 'D': out = "char"; return true;
    case 'E': out = "unsigned char"; return true;
    case 'F': out = "short"; return true;
    case 'G': out = "unsigned short"; return true;
    case 'H': out = "int"; return true;
    case 'I': out = "unsigned int"; return true;
    case 'J': out = "long"; return true;
    case 'K': out = "unsigned long"; return true;
    case 'M': out = "float"; return true;
    case 'N': out = "double"; return true;
    case 'O': out = "long double"; return true;
    case '_': {
        if (p.eof()) return false;
        char c2 = p.get();
        switch (c2) {
        case 'N': out = "bool"; return true;
        case 'J': out = "__int64"; return true;
        case 'K': out = "unsigned __int64"; return true;
        case 'W': out = "unsigned __int64"; return true;
        case 'O': out = "__int128"; return true;
        case 'Q': out = "unsigned __int128"; return true;
        case 'M': out = "__m64"; return true;
        case 'S': out = "__int8"; return true;
        default: return false;
        }
    }
    case 'P': case 'Q': case 'R': case 'S': {
        // pointer with cv: P=*, Q=*const, R=*volatile, S=*const volatile.
        // Special-case the "void" spellings PAX / PEAX (AX = void w/ modifiers).
        std::string inner;
        if (p.peek() == 'E' && p.peek(1) == 'A' && p.peek(2) == 'X') {
            p.pos += 3; inner = "void";
        } else if (p.peek() == 'A' && p.peek(1) == 'X') {
            p.pos += 2; inner = "void";
        } else if (!msvcType(p, inner, depth + 1)) return false;
        const char* suf = c == 'P' ? "" : c == 'Q' ? " const" :
                           c == 'R' ? " volatile" : " const volatile";
        out = inner + "*" + suf;
        return true;
    }
    case 'U': {
        // U <name> — struct/union tag; consume qualified-ish name crudely
        // Format: U <decorated-name-part> — just consume until we can't.
        // Bail: too hairy — return a placeholder and let caller continue?
        // We already consumed 'U'; try to read a name segment.
        // MSVC: U A__H? Actually 'U' introduces a named type: U <name>
        // where name continues until a type-code boundary — ambiguous.
        // Bail out entirely (caller treats as failure → passthrough).
        return false;
    }
    case 'V': case 'T': case 'W': {
        // V=class, T=union, W=enum followed by name — bail (templates/names)
        return false;
    }
    case '$': {
        // template: ?$name@... — bail
        return false;
    }
    case '?': return false;
    case 'Z': return false; // varargs marker — handled by caller
    default:
        if (c >= '0' && c <= '9') {
            // back-reference to previously seen type — emit placeholder
            out = "type#" + std::string(1, c);
            return true;
        }
        return false;
    }
}

bool demangleMsvc(std::string_view name, std::string& out) {
    std::string n(name);
    // strip __imp_ / __imp__ prefixes
    if (n.rfind("__imp__", 0) == 0) n.erase(0, 7);
    else if (n.rfind("__imp_", 0) == 0) n.erase(0, 6);
    if (n.size() < 2 || n[0] != '?') return false;
    size_t atat = n.find("@@");
    if (atat == std::string::npos) {
        // data symbol without @@? e.g. "?x@@3HA" has @@. No @@ → bail.
        return false;
    }
    std::string left = n.substr(1, atat - 1);   // name+scope, '?' stripped
    std::string right = n.substr(atat + 2);     // encoding
    if (left.find('$') != std::string::npos || left.find('?') != std::string::npos)
        return false; // template names — bail

    // split left on '@': first = identifier, rest = scopes (innermost first)
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        size_t at = left.find('@', start);
        if (at == std::string::npos) { parts.push_back(left.substr(start)); break; }
        parts.push_back(left.substr(start, at - start));
        start = at + 1;
    }
    if (parts.empty() || parts[0].empty()) return false;
    std::string fname = parts[0];
    // scopes: parts[1..] are innermost→outermost; display reversed
    std::string scope;
    for (size_t i = parts.size() - 1; i >= 1; --i) {
        if (parts[i].empty()) continue;
        if (!scope.empty()) scope += "::";
        scope += parts[i];
    }
    if (!scope.empty()) scope += "::";

    P p{std::string_view(right), 0, 0, false};

    std::string conv;
    bool isMember = false;
    std::string access;
    bool isConst = false;

    if (!p.eof() && p.peek() == 'Y') {
        // free function: Y <conv> <ret> <params> [Z|@Z]
        p.get();
        char cc = p.get();
        switch (cc) {
        case 'A': conv = "__cdecl"; break;
        case 'G': conv = "__stdcall"; break;
        case 'I': conv = "__fastcall"; break;
        case 'J': conv = "__thiscall"; break;
        case 'E': conv = "__thiscall"; break;
        default: conv.clear(); break;
        }
    } else {
        // member function or other: access + cv + conv prefix
        isMember = true;
        char a = p.get();
        if (a == 'Q') access = "public: ";
        else if (a == 'R') access = "protected: ";
        else if (a == 'S') access = "private: ";
        else { p.pos = 0; isMember = false; }
        if (isMember) {
            // consume cv/conv decorator letters {A,B,D,E,G,I,J} up to 3
            std::string deco;
            while (p.pos < right.size() && deco.size() < 3) {
                char d = p.peek();
                if (d == 'A' || d == 'B' || d == 'D' || d == 'E' || d == 'G' ||
                    d == 'I' || d == 'J') {
                    deco += p.get();
                } else break;
            }
            // interpret: 'A' or 'E'/'I'/'G'/'J' as conv; 'B' as const, 'D' volatile?
            for (char d : deco) {
                if (d == 'B') isConst = true;
                else if (d == 'A') conv = "__thiscall";
                else if (d == 'E') { if (conv.empty()) conv = "__thiscall"; }
                else if (d == 'I') conv = "__fastcall";
                else if (d == 'G') conv = "__stdcall";
                else if (d == 'J') conv = "__clrcall";
                else if (d == 'D') isConst = isConst; // unknown, ignore
            }
            if (conv.empty()) conv = "__thiscall";
        }
    }

    // strip trailing terminator: optional '@' then 'Z' at end
    std::string body = right.substr(p.pos);
    // body = <ret> <params> ... Z or ... @Z
    // Remove trailing 'Z', then trailing '@' if present.
    if (!body.empty() && body.back() == 'Z') body.pop_back();
    if (!body.empty() && body.back() == '@') body.pop_back();
    // varargs: a 'Z' remaining inside body before end means '...'
    // Re-parse body as types.
    P q{std::string_view(body), 0, 0, false};
    std::vector<std::string> types;
    bool varargs = false;
    while (!q.eof()) {
        if (q.peek() == 'Z') { q.get(); varargs = true; continue; }
        std::string t;
        if (!msvcType(q, t, 0)) return false;
        types.push_back(t);
    }
    if (types.empty()) {
        // e.g. "YAXXZ" -> body "XX": ret void, params void
    }
    // split: first type = return, rest = params (for function encodings)
    std::string ret;
    std::vector<std::string> params;
    if (!types.empty()) {
        ret = types[0];
        params.assign(types.begin() + 1, types.end());
        // a lone void param prints as "void" (undname convention)
    }

    std::string res;
    if (isMember) res += access;
    if (!ret.empty()) res += ret + " ";
    if (!conv.empty()) res += conv + " ";
    res += scope + fname;
    res += "(";
    for (size_t i = 0; i < params.size(); ++i) {
        if (i) res += ", ";
        res += params[i];
    }
    if (varargs) { if (!params.empty()) res += ", "; res += "..."; }
    res += ")";
    if (isConst) res += " const";
    out = res;
    return true;
}

// Data symbol: ?name@@3<type><access?> — e.g. ?x@@3HA = int x
bool demangleMsvcData(std::string_view name, std::string& out) {
    std::string n(name);
    if (n.rfind("__imp__", 0) == 0) n.erase(0, 7);
    else if (n.rfind("__imp_", 0) == 0) n.erase(0, 6);
    size_t atat = n.find("@@3");
    if (atat == std::string::npos || n[0] != '?') return false;
    std::string left = n.substr(1, atat - 1);
    std::string right = n.substr(atat + 3);
    // right = <type> possibly with trailing access letter
    P p{std::string_view(right), 0, 0, false};
    std::string t;
    if (!msvcType(p, t, 0)) return false;
    // trailing single letter = access (ignore)
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        size_t at = left.find('@', start);
        if (at == std::string::npos) { parts.push_back(left.substr(start)); break; }
        parts.push_back(left.substr(start, at - start));
        start = at + 1;
    }
    std::string fname = parts.empty() ? "" : parts[0];
    std::string scope;
    for (size_t i = parts.size() - 1; i >= 1; --i) {
        if (parts[i].empty()) continue;
        if (!scope.empty()) scope += "::";
        scope += parts[i];
    }
    if (!scope.empty()) scope += "::";
    out = t + " " + scope + fname;
    return true;
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

Mangler detectImpl(std::string_view name) {
    if (name.empty()) return Mangler::None;
    // __imp_ prefix (PE imports)
    std::string_view n = name;
    if (n.rfind("__imp__", 0) == 0) n.remove_prefix(7);
    else if (n.rfind("__imp_", 0) == 0) n.remove_prefix(6);
    if (n.empty()) return Mangler::None;
    if (n[0] == '?') return Mangler::MSVC;
    if (n.rfind("_Z", 0) == 0) {
        if (looksLikeRustLegacy(n)) return Mangler::RustLegacy;
        return Mangler::Itanium;
    }
    if (n[0] == 'R' || (n.size() > 1 && n[0] == '_' && n[1] == 'R'))
        return Mangler::RustV0; // _R... v0 symbols keep the leading _
    if (n.rfind("_$s", 0) == 0 || n.rfind("_$S", 0) == 0 ||
        n.rfind("__swift_", 0) == 0 || n.rfind("_T", 0) == 0)
        return Mangler::Swift;
    return Mangler::None;
}

std::string demangleImpl(std::string_view mangled) {
    if (mangled.size() > kMaxInput) return std::string(mangled);
    Mangler m = detectMangler(mangled);
    std::string out;
    switch (m) {
    case Mangler::None:
    case Mangler::Swift:
        return std::string(mangled);
    case Mangler::MSVC: {
        // try function first, then data form (?name@@3...)
        if (demangleMsvc(mangled, out)) return out;
        if (demangleMsvcData(mangled, out)) return out;
        return std::string(mangled);
    }
    case Mangler::RustLegacy: {
        Itanium it;
        std::string_view body = mangled.substr(2); // after _Z? No: _ZN → body after _Z is "N..."
        // mangled starts "_ZN...": strip "_Z" → body "N...E"
        body = mangled.substr(2);
        if (it.demangleItanium(body, out, true)) {
            out = stripRustHash(out);
            return out;
        }
        return std::string(mangled);
    }
    case Mangler::RustV0: {
        RustV0 v;
        // body after "_R"
        std::string_view body = mangled.substr(2);
        if (v.demangle(body, out)) return out;
        return std::string(mangled);
    }
    case Mangler::Itanium: {
        Itanium it;
        std::string_view body = mangled.substr(2); // after "_Z"
        if (it.demangleItanium(body, out, false)) return out;
        return std::string(mangled);
    }
    }
    return std::string(mangled);
}

} // namespace

Mangler detectMangler(std::string_view name) { return detectImpl(name); }
std::string demangle(std::string_view mangled) { return demangleImpl(mangled); }

} // namespace dc
