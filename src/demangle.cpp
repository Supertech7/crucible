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
// Swift: best-effort subset of the stable mangling ($s/_$s, $S/_$S) —
// see the Swift section below for exact coverage.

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

// MSVC RTTI TypeDescriptor name: ".?AVFoo@@" / ".?AUBar@@" /
// ".?ATBaz@@" (V=class, U=struct, T=union). These strings are embedded in
// .rdata by the linker and survive stripping — they are NOT symbol names,
// so they carry no function signature. Best-effort: qualified names are
// decoded scope-wise ("Foo@ns@@" -> "ns::Foo"); names containing '$'/'?'
// (template instantiations) keep their decorated body verbatim after the
// kind keyword rather than risking a wrong parse.
bool demangleMsvcRtti(std::string_view name, std::string& out) {
    if (name.size() < 8 || name[0] != '.' || name[1] != '?' ||
        name[2] != 'A')
        return false;
    const char* kw = nullptr;
    switch (name[3]) {
    case 'V': kw = "class "; break;
    case 'U': kw = "struct "; break;
    case 'T': kw = "union "; break;
    default: return false;
    }
    if (name.substr(name.size() - 2) != "@@") return false;
    std::string body(name.substr(4, name.size() - 6));
    if (body.empty()) return false;
    if (body.find_first_of("$?") != std::string::npos) {
        // Template/qualified decoration we don't fully parse — keep the
        // decorated spelling rather than guess.
        out = kw + body;
        return true;
    }
    // Qualified name: innermost identifier first, then scopes —
    // "Foo@ns" -> "ns::Foo".
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        size_t at = body.find('@', start);
        if (at == std::string::npos) {
            parts.push_back(body.substr(start));
            break;
        }
        parts.push_back(body.substr(start, at - start));
        start = at + 1;
    }
    out = kw;
    for (size_t i = parts.size(); i-- > 0;) {
        if (parts[i].empty()) continue;
        if (out.size() > std::string(kw).size()) out += "::";
        out += parts[i];
    }
    return out.size() > std::string(kw).size();
}

// ---------------------------------------------------------------------------
// Swift mangling — best-effort subset of the stable scheme
// ($s/_$s = Swift 5+, $S/_$S = Swift 4.2). Grammar reference:
// swift/docs/ABI/Mangling.rst. Anything outside this set makes the whole
// symbol pass through unchanged — never a guessed demangling.
//
//   entities : module context (identifier or known-module s/SC/So),
//              nominal parts (decl-name + C/O/V/P/a/XY), function parts
//              (decl-name, label-list, result/params/attrs, 'F'), variable
//              parts (decl-name, type, 'v', accessor), subscript parts,
//              ctor/dtor/ivar/init parts (label-list, type, fC/fc/fD/fd/fZ/
//              fE/fe/fi/fP/fF/fW), closure parts (type, fU/fu/fA + INDEX),
//              outlined vars ('Tv' N ['r']), assoc-type 'Qa', generic-param
//              'fp', enum-element 'fo', macro 'fm', extension contexts
//              (entity module 'E'), static 'Z', curry 'Tc'.
//   types    : nominal types via entity-prefix/module contexts, standard
//              substitutions ('S'+KNOWN-TYPE-KIND, 'Sc'+second-level,
//              'Sg' postfix Optional<T>), builtins 'B' (name table,
//              'Bi'/'Bf'+INDEX), tuples (type ('_' type)* 't' with optional
//              element labels), bound generics (type 'y' args 'G'),
//              metatypes ('m', 'XM'/'Xm'+repr, 'Xp'), existentials
//              (protocol-list 'p'/'Xl', protocol-list type 'Xc'),
//              function types (function-signature 'c' or 'X'+FUNCTION-KIND),
//              ownership/dynamic ('Xo','Xu','Xw','XD'), 'Y' type
//              annotations (Yi/Yk/Yt/Yg/Yu/Yc postfix), generic params
//              ('x', 'q'+GENERIC-PARAM-INDEX), 'y' empty tuple, 'A'
//              substitutions (single/multi/index forms, live substitution
//              table mirroring lib/Demangling: every identifier, every
//              any-generic type, every bound-generic type and 'Sg'
//              Optional consumes a slot, in mangled order).
//   suffixes : common globals — 'N', 'M'+kind (metadata family),
//              'H'+{c,n,o,r,F}, 'W'+{L,l,V,C,Z,z,vd,WO+kind}, 'w'+VW kind,
//              'MJ'/'MN'/'Mz', 'Tb', 'TA'/'Ta'/'Tc', 'Z', 'Tc'.
//
//   NOT covered (→ passthrough): generic signatures (requirements 'l'/'r'),
//   'Q' archetypes/associated/opaque types, impl-function types 'I',
//   'T' thunks/specializations/witnesses/keypaths, 'D' debugger mangling,
//   'H'/'W' operand-heavy records, funclet suffixes, '00'/'0' word-
//   substitution and Punycode identifiers, symbolic references (control
//   bytes), '_T' (Swift 4.0) and '__swift_*' runtime names.

namespace {

// Substitution-table entry classes.
constexpr uint8_t kSDecl = 1;  // usable as a decl-name (identifier nodes)
constexpr uint8_t kSType = 2;  // usable as a type
constexpr uint8_t kSCtx  = 4;  // usable as a context (module or entity)
constexpr uint8_t kSGen  = 8;  // may take bound-generic arguments

struct SwiftSubst {
    std::string text;
    uint8_t cls = 0;
};

struct SwiftP {
    std::string_view s;
    size_t pos = 0;
    int depth = 0;
    bool failed = false;
    std::vector<SwiftSubst> subs;
    uint64_t steps = 0;

    bool eof() const { return pos >= s.size(); }
    char peek(size_t off = 0) const {
        return pos + off < s.size() ? s[pos + off] : '\0';
    }
    char get() { return eof() ? '\0' : s[pos++]; }
    bool eat(char c) {
        if (peek() == c) { ++pos; return true; }
        return false;
    }
    void fail() { failed = true; }
    bool enter() {
        if (++depth > 200 || ++steps > 400000) { failed = true; return false; }
        return true;
    }
    void leave() { --depth; }

    bool natural(uint64_t& out) {  // [0-9]+
        if (!std::isdigit(static_cast<unsigned char>(peek()))) return false;
        uint64_t v = 0;
        while (std::isdigit(static_cast<unsigned char>(peek()))) {
            v = v * 10 + static_cast<unsigned>(get() - '0');
            if (v > 0xFFFFFF) return false;
        }
        out = v;
        return true;
    }
    // INDEX ::= '_' (0) | NATURAL '_' (N+1)
    bool index(int& out) {
        if (eat('_')) { out = 0; return true; }
        size_t save = pos;
        uint64_t v;
        if (!natural(v)) return false;
        if (!eat('_')) { pos = save; return false; }
        out = static_cast<int>(v) + 1;
        return true;
    }
    void pushSubst(const std::string& t, uint8_t c) {
        subs.push_back({t, c});
    }
    void truncSubs(size_t n) { subs.resize(n); }
    const SwiftSubst* substAt(int i) const {
        return i >= 0 && static_cast<size_t>(i) < subs.size() ? &subs[i]
                                                            : nullptr;
    }
};

inline bool identStart(char c) {
    return std::isdigit(static_cast<unsigned char>(c));
}

// identifier ::= NATURAL IDENTIFIER-STRING ['o' OPERATOR-FIXITY]
// '0'-led identifiers (word substitutions / Punycode) are unsupported.
bool swiftIdent(SwiftP& p, std::string& out) {
    if (!identStart(p.peek()) || p.peek() == '0') return false;
    uint64_t n;
    size_t save = p.pos;
    if (!p.natural(n) || n == 0 || n > 1024) { p.pos = save; return false; }
    if (p.pos + n > p.s.size()) { p.pos = save; return false; }
    std::string raw(p.s.substr(p.pos, static_cast<size_t>(n)));
    auto isStart = [](char c) {
        return c == '_' || std::isalpha(static_cast<unsigned char>(c));
    };
    auto isChar = [](char c) {
        return c == '_' || c == '$' ||
               std::isalnum(static_cast<unsigned char>(c));
    };
    if (raw.empty() || !isStart(raw[0])) { p.pos = save; return false; }
    for (char c : raw)
        if (!isChar(c)) { p.pos = save; return false; }
    p.pos += static_cast<size_t>(n);
    // Operator identifiers: identifier 'o' [pPiI]; identifier text holds
    // OPERATOR-CHAR letter codes.
    if (p.peek() == 'o' &&
        (p.peek(1) == 'p' || p.peek(1) == 'P' || p.peek(1) == 'i')) {
        static const char kOpTab[] = "& @/= >    <*!|+?%-~   ^ .";
        std::string op;
        bool ok = true;
        for (char c : raw) {
            if (c < 'a' || c > 'z') { ok = false; break; }
            char o = kOpTab[c - 'a'];
            if (o == ' ') { ok = false; break; }
            op += o;
        }
        if (!ok) { p.pos = save; return false; }
        p.pos += 2;  // 'o' + fixity
        out = op;
    } else {
        out = raw;
    }
    // The demangler registers the Identifier node (raw text) as a
    // substitution before any operator rewrite.
    p.pushSubst(raw, kSDecl | kSCtx);
    return true;
}

// substitution ::= 'A' multi-substitution decoder — mirrors
// demangleMultiSubstitutions: lowercase letters push copies and continue,
// an uppercase letter or '_' terminates with the final node.
bool swiftSubst(SwiftP& p, std::vector<SwiftSubst>& outs) {
    if (!p.eat('A')) return false;
    int repeat = -1;
    for (;;) {
        if (p.eof()) return false;
        char c = p.peek();
        if (c >= 'a' && c <= 'z') {
            p.get();
            int base = c - 'a';
            int cnt = repeat < 0 ? 1 : repeat + 1;
            for (int k = 0; k < cnt; ++k) {
                const SwiftSubst* e = p.substAt(base + k);
                if (!e) return false;
                outs.push_back(*e);
            }
            repeat = -1;
            continue;
        }
        if (c >= 'A' && c <= 'Z') {
            p.get();
            int base = c - 'A';
            int cnt = repeat < 0 ? 1 : repeat + 1;
            for (int k = 0; k < cnt; ++k) {
                const SwiftSubst* e = p.substAt(base + k);
                if (!e) return false;
                outs.push_back(*e);
            }
            return true;
        }
        if (c == '_') {
            p.get();
            const SwiftSubst* e = p.substAt(repeat + 27);
            if (!e) return false;
            outs.push_back(*e);
            return true;
        }
        // Otherwise a natural number: repeat count for the next letter.
        p.get();
        --p.pos;
        uint64_t v;
        if (!p.natural(v) || v > 1000) return false;
        repeat = static_cast<int>(v);
    }
}

// decl-name ::= identifier ['L' INDEX | 'L' [a-jA-J] | identifier 'LL' | 'Ll']
//             | substitution
bool swiftDeclName(SwiftP& p, std::string& out) {
    size_t save = p.pos, ss = p.subs.size();
    if (p.peek() == 'A') {
        std::vector<SwiftSubst> r;
        if (swiftSubst(p, r) && r.size() == 1 && (r[0].cls & kSDecl)) {
            out = r[0].text;
            return true;
        }
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    std::string name;
    if (!swiftIdent(p, name)) return false;
    out = name;
    // File-discriminated: identifier identifier 'LL' — speculative second
    // identifier followed by 'LL'.
    if (identStart(p.peek())) {
        size_t s2 = p.pos, ss2 = p.subs.size();
        std::string disc;
        if (swiftIdent(p, disc) && p.peek() == 'L' && p.peek(1) == 'L') {
            p.pos += 2;
            return true;  // private/file-discriminated; name unchanged
        }
        p.pos = s2;
        p.truncSubs(ss2);
    }
    if (p.peek() == 'L') {
        p.get();
        char c = p.peek();
        if ((c >= 'a' && c <= 'j') || (c >= 'A' && c <= 'J')) {
            p.get();  // related-entity discriminator
            return true;
        }
        if (c == 'l') { p.get(); return true; }  // 'Ll' private decl
        int idx;
        if (p.index(idx)) return true;           // 'L' INDEX local decl
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    return true;
}

// module ::= identifier | known-module ('s' | 'SC' | 'So') — identifier
// includes the 'A' substitution form.
bool swiftModule(SwiftP& p, std::string& out) {
    if (p.s.substr(p.pos, 2) == "SC") {
        p.pos += 2;
        out = "ClangImporter";
        return true;
    }
    if (p.s.substr(p.pos, 2) == "So") {
        p.pos += 2;
        out = "Objective-C";
        return true;
    }
    if (p.peek() == 's') {
        p.get();
        out = "Swift";
        return true;
    }
    if (p.peek() == 'A') {
        std::vector<SwiftSubst> r;
        if (swiftSubst(p, r) && r.size() == 1 && (r[0].cls & kSCtx)) {
            out = r[0].text;
            return true;
        }
        return false;
    }
    return swiftIdent(p, out);
}

struct STy {
    std::string text;          // display text
    uint8_t cls = kSType;      // substitution class
    bool isTuple = false;
    bool isFunc = false;
    std::vector<std::string> elems;  // tuple element display texts
    std::vector<std::string> tlab;   // tuple element labels ("" = none)
    std::string fParams;       // func type: params display "(a, b)"
    std::string fResult;       // func type: result text
    std::string fAttrs;        // func type: attribute suffix
};

struct Cand {
    size_t end;
    std::string str;
};

bool swiftType(SwiftP& p, STy& out);
bool swiftTypeNoSig(SwiftP& p, STy& out);
bool swiftChainPart(SwiftP& p, const std::string& prefix, std::string& out);
bool swiftEntityChainFull(SwiftP& p, std::vector<Cand>& cands,
                          size_t& moduleEnd, std::string& moduleStr);

// Parse an accessor letter after 'v'/'i'. "" = pseudo accessor 'p'.
bool swiftAccessor(SwiftP& p, std::string& out) {
    char c = p.get();
    switch (c) {
    case 'm': out = "materializeForSet"; return true;
    case 's': out = "setter"; return true;
    case 'g': out = "getter"; return true;
    case 'G': out = "globalGetter"; return true;
    case 'w': out = "willSet"; return true;
    case 'W': out = "didSet"; return true;
    case 'r': case 'y': out = "_read"; return true;
    case 'M': case 'x': case 'z': out = "_modify"; return true;
    case 'i': out = "init"; return true;
    case 'b': out = "_borrow"; return true;
    case 'p': out = ""; return true;
    case 'a': case 'l': {
        char k = p.get();
        if (k == 'O' || k == 'o' || k == 'P' || k == 'u') {
            out = "addressor";
            return true;
        }
        return false;
    }
    default: return false;
    }
}

// label-list ::= (identifier | '_')* — collect token end positions.
void swiftLabelTokens(SwiftP& p, std::vector<size_t>& ends,
                      std::vector<std::string>& labels) {
    for (;;) {
        size_t save = p.pos, ss = p.subs.size();
        if (p.peek() == '_') {
            p.get();
            ends.push_back(p.pos);
            labels.push_back("_");
            continue;
        }
        std::string id;
        if (swiftIdent(p, id)) {
            ends.push_back(p.pos);
            labels.push_back(id);
            continue;
        }
        p.pos = save;
        p.truncSubs(ss);
        return;
    }
}

// Attribute tail of function-signature (after params-type).
bool swiftFuncAttrs(SwiftP& p, std::string& attrs) {
    attrs.clear();
    for (;;) {
        if (!p.enter()) return false;
        char c = p.peek();
        if (c == 'K') { p.get(); attrs += " throws"; p.leave(); continue; }
        if (c == 'Y') {
            char d = p.peek(1);
            switch (d) {
            case 'a': p.pos += 2; attrs += " async"; break;
            case 'b': p.pos += 2; attrs += " @Sendable"; break;
            case 'A': p.pos += 2; attrs += " @isolated(any)"; break;
            case 'C': p.pos += 2; attrs += " nonisolated"; break;
            case 'T': p.pos += 2; attrs += " sending"; break;
            case 'j': {
                p.pos += 2;
                char k = p.get();
                if (k != 'f' && k != 'r' && k != 'd' && k != 'l') {
                    p.fail();
                    return false;
                }
                attrs += " @differentiable";
                break;
            }
            case 'c': case 'i': case 'k': case 't': case 'g': case 'u':
            case 'K':
                // Operand-taking annotations appear as type 'Yx' — a bare
                // 'Y' here has no operand → not a valid attribute tail.
                p.fail();
                return false;
            default:
                p.leave();
                return true;  // unknown 'Y' — stop, let caller decide
            }
            p.leave();
            continue;
        }
        // A bare type here must be followed by a 'Y' type-annotation.
        if (identStart(c) || c == 'y' || c == 'S' || c == 'B' || c == 'x' ||
            c == 'q' || c == 'A' || c == 'C' || c == 'O' || c == 'V' ||
            c == 'P' || c == 'a' || c == 's') {
            STy ann;
            if (!swiftType(p, ann)) { p.leave(); return true; }
            if (p.peek() == 'Y' &&
                (p.peek(1) == 'c' || p.peek(1) == 'i' || p.peek(1) == 'k' ||
                 p.peek(1) == 't' || p.peek(1) == 'g' || p.peek(1) == 'u' ||
                 p.peek(1) == 'K')) {
                char d = p.peek(1);
                p.pos += 2;
                switch (d) {
                case 'c': attrs += " @globalActor(" + ann.text + ")"; break;
                case 'i': attrs += " @isolated(" + ann.text + ")"; break;
                case 'k': attrs += " @noDerivative(" + ann.text + ")"; break;
                case 't': attrs += " @compileTimeLiteral"; break;
                case 'g': attrs += " @const"; break;
                case 'u': attrs += " @sending"; break;
                case 'K': attrs += " throws(" + ann.text + ")"; break;
                }
                p.leave();
                continue;
            }
            p.fail();
            return false;
        }
        p.leave();
        return true;
    }
}

// params display: "(a, b)" / "(x: Int)" / "()".
std::string swiftParamsDisplay(const STy& params,
                               const std::vector<std::string>& labels) {
    if (params.text == "()") return "()";
    if (params.isTuple) {
        // Tuple element texts already carry inner labels; merge external
        // labels when their count matches.
        if (!labels.empty() && labels.size() == params.elems.size()) {
            std::string r = "(";
            for (size_t i = 0; i < params.elems.size(); ++i) {
                if (i) r += ", ";
                if (labels[i] != "_") r += labels[i] + ": ";
                r += params.elems[i];
            }
            return r + ")";
        }
        return params.text;
    }
    std::string r = "(";
    if (!labels.empty() && labels.size() == 1 && labels[0] != "_")
        r += labels[0] + ": ";
    r += params.text + ")";
    return r;
}

// function-signature = result-type params-type attrs (no terminator).
// resultFull: entity 'F' allows function-type results; function types keep
// the one-level limitation (result parsed without function types).
bool swiftFuncSig(SwiftP& p, STy& res, STy& params, std::string& attrs,
                  bool resultFull) {
    if (p.eat('y')) {
        res.text = "()";
        res.cls = kSType;
    } else if (resultFull ? !swiftType(p, res) : !swiftTypeNoSig(p, res)) {
        return false;
    }
    if (p.eat('y')) {
        params.text = "()";
        params.cls = kSType;
    } else {
        if (!swiftType(p, params)) return false;
        if (p.eat('z')) {}
        if (p.eat('h')) {}
    }
    return swiftFuncAttrs(p, attrs);
}

std::string swiftFuncDisplay(const std::string& name, const STy& res,
                             const STy& params,
                             const std::vector<std::string>& labels,
                             const std::string& attrs) {
    std::string r = name + swiftParamsDisplay(params, labels);
    r += attrs;
    if (res.text != "()") r += " -> " + res.text;
    return r;
}

// Fill a function-type STy from signature pieces.
void swiftMakeFuncType(STy& out, const STy& res, const STy& params,
                       const std::string& attrs) {
    out.isFunc = true;
    out.isTuple = false;
    out.fParams = params.text == "()" ? "()"
                : params.isTuple ? params.text
                : "(" + params.text + ")";
    out.fResult = res.text;
    out.fAttrs = attrs;
    out.text = out.fParams + attrs;
    if (res.text != "()") out.text += " -> " + res.text;
    out.cls = kSType;
}

// Try bound-generic arguments ('y' type* ('_' type*)* 'G') after a
// generic-capable type. Failure means "no generic args" — never an error.
void swiftTryBoundGeneric(SwiftP& p, STy& t) {
    if (!(t.cls & kSGen) || p.peek() != 'y') return;
    size_t save = p.pos, ss = p.subs.size();
    p.get();  // 'y'
    // bound-generic-args ::= 'y' (type* '_')* type* 'G' — arguments are
    // adjacent self-delimiting types; '_' separates nested type-lists.
    std::vector<std::string> args;
    for (;;) {
        if (p.eat('_')) continue;
        STy a;
        size_t s2 = p.pos, ss2 = p.subs.size();
        if (!swiftType(p, a)) {
            p.pos = s2;
            p.truncSubs(ss2);
            break;
        }
        args.push_back(a.text);
    }
    if (args.empty() || !p.eat('G')) {
        p.pos = save;
        p.truncSubs(ss);
        return;
    }
    std::string nt = t.text + "<";
    for (size_t i = 0; i < args.size(); ++i) {
        if (i) nt += ", ";
        nt += args[i];
    }
    nt += ">";
    t.text = nt;
    t.cls = kSType;  // bound-generic result is not itself generic-capable
    p.pushSubst(nt, kSType);
}

// 'S' standard substitutions.
bool swiftStdSub(SwiftP& p, STy& out) {
    static const struct { char c; const char* n; } kFirst[] = {
        {'A', "AutoreleasingUnsafeMutablePointer"}, {'a', "Array"},
        {'b', "Bool"}, {'D', "Dictionary"}, {'d', "Double"},
        {'f', "Float"}, {'h', "Set"}, {'I', "DefaultIndices"},
        {'i', "Int"}, {'J', "Character"}, {'N', "ClosedRange"},
        {'n', "Range"}, {'O', "ObjectIdentifier"}, {'P', "UnsafePointer"},
        {'p', "UnsafeMutablePointer"}, {'R', "UnsafeBufferPointer"},
        {'r', "UnsafeMutableBufferPointer"}, {'S', "String"},
        {'s', "Substring"}, {'u', "UInt"}, {'V', "UnsafeRawPointer"},
        {'v', "UnsafeMutableRawPointer"},
        {'W', "UnsafeRawBufferPointer"},
        {'w', "UnsafeMutableRawBufferPointer"}, {'q', "Optional"},
        {'B', "BinaryFloatingPoint"}, {'E', "Encodable"},
        {'e', "Decodable"}, {'F', "FloatingPoint"},
        {'G', "RandomNumberGenerator"}, {'H', "Hashable"},
        {'j', "Numeric"}, {'K', "BidirectionalCollection"},
        {'k', "RandomAccessCollection"}, {'L', "Comparable"},
        {'l', "Collection"}, {'M', "MutableCollection"},
        {'m', "RangeReplaceableCollection"}, {'Q', "Equatable"},
        {'T', "Sequence"}, {'t', "IteratorProtocol"},
        {'U', "UnsignedInteger"}, {'X', "RangeExpression"},
        {'x', "Strideable"}, {'Y', "RawRepresentable"},
        {'y', "StringProtocol"}, {'Z', "SignedInteger"},
        {'z', "BinaryInteger"},
    };
    static const struct { char c; const char* n; } kSecond[] = {
        {'A', "Actor"}, {'C', "CheckedContinuation"},
        {'c', "UnsafeContinuation"}, {'E', "CancellationError"},
        {'e', "UnownedSerialExecutor"}, {'F', "Executor"},
        {'f', "SerialExecutor"}, {'G', "TaskGroup"},
        {'g', "ThrowingTaskGroup"}, {'h', "TaskExecutor"},
        {'I', "AsyncIteratorProtocol"}, {'i', "AsyncSequence"},
        {'J', "UnownedJob"}, {'M', "MainActor"}, {'P', "TaskPriority"},
        {'S', "AsyncStream"}, {'s', "AsyncThrowingStream"},
        {'T', "Task"}, {'t', "UnsafeCurrentTask"},
    };
    if (!p.eat('S')) return false;
    char c = p.get();
    if (c == 'c') {  // second-level (Concurrency) substitutions
        char k = p.get();
        for (auto& e : kSecond)
            if (e.c == k) {
                out.text = std::string("Swift.") + e.n;
                out.cls = kSType | kSGen;
                return true;
            }
        return false;
    }
    for (auto& e : kFirst)
        if (e.c == c) {
            out.text = std::string("Swift.") + e.n;
            out.cls = kSType | kSGen;
            return true;
        }
    return false;
}

// 'B' builtin types.
bool swiftBuiltin(SwiftP& p, STy& out) {
    static const struct { char c; const char* n; } kB[] = {
        {'A', "Builtin.ImplicitActor"}, {'b', "Builtin.BridgeObject"},
        {'B', "Builtin.UnsafeValueBuffer"}, {'e', "Builtin.Executor"},
        {'I', "Builtin.IntLiteral"}, {'O', "AnyObject"},
        {'o', "Builtin.NativeObject"}, {'p', "Builtin.RawPointer"},
        {'j', "Builtin.Job"}, {'D', "Builtin.DefaultActorStorage"},
        {'d', "Builtin.NonDefaultDistributedActorStorage"},
        {'c', "Builtin.RawUnsafeContinuation"}, {'t', "Builtin.SILToken"},
        {'w', "Builtin.Word"}, {'P', "Builtin.PackIndex"},
        {'T', "()"},
    };
    if (!p.eat('B')) return false;
    char c = p.get();
    if (c == 'i' || c == 'f') {
        int idx;
        if (!p.index(idx)) return false;
        int sz = idx - 1;
        if (sz <= 0 || sz > 4096) return false;
        out.text = std::string(c == 'i' ? "Builtin.Int" : "Builtin.Float") +
                   std::to_string(sz);
        out.cls = kSType;
        return true;
    }
    for (auto& e : kB)
        if (e.c == c) {
            out.text = e.n;
            out.cls = kSType;
            return true;
        }
    return false;
}

// 'x' / 'q' generic parameters.
bool swiftGenericParam(SwiftP& p, STy& out) {
    if (p.eat('x')) {
        out.text = "T_0_0";
        out.cls = kSType;
        return true;
    }
    if (!p.eat('q')) return false;
    int depth = 0, idx = 0;
    if (p.eat('z')) {
        depth = 0;
        idx = 0;
    } else if (p.peek() == 'd') {
        p.get();
        int i1, i2;
        if (!p.index(i1) || !p.index(i2)) return false;
        depth = i1 + 1;
        idx = i2;
    } else {
        if (!p.index(idx)) return false;
        depth = 0;
    }
    out.text = "T_" + std::to_string(depth) + "_" + std::to_string(idx);
    out.cls = kSType;
    return true;
}

// protocol ::= context decl-name | standard-substitutions
bool swiftProtocol(SwiftP& p, std::string& out) {
    size_t save = p.pos, ss = p.subs.size();
    if (p.peek() == 'S' && p.peek(1) != 'C' && p.peek(1) != 'o' &&
        p.peek(1) != 'g' && !identStart(p.peek(1)) && p.peek(1) != 'c') {
        STy t;
        if (swiftStdSub(p, t)) {
            out = t.text;
            return true;
        }
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    std::vector<Cand> cands;
    size_t moduleEnd = 0;
    std::string moduleStr;
    // A protocol's context may be a bare module (no entity parts) — e.g.
    // 'main.Foo' mangles as module + decl-name with no kind char, which is
    // not a chain part. Try the chain first; on failure parse just the
    // module so the module-only fallback below still works.
    if (!swiftEntityChainFull(p, cands, moduleEnd, moduleStr)) {
        if (!swiftModule(p, moduleStr)) {
            p.pos = save;
            p.truncSubs(ss);
            return false;
        }
        moduleEnd = p.pos;
        cands.clear();
    }
    // Entity-prefix candidates, shortest first, then bare module.
    for (size_t i = 0; i <= cands.size(); ++i) {
        size_t s2 = p.pos, ss2 = p.subs.size();
        if (i < cands.size()) p.pos = cands[i].end;
        else p.pos = moduleEnd;
        const std::string& ctx = i < cands.size() ? cands[i].str : moduleStr;
        std::string dn;
        if (swiftDeclName(p, dn)) {
            out = ctx + "." + dn;
            return true;
        }
        p.pos = s2;
        p.truncSubs(ss2);
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// protocol-list + existential terminator.
bool swiftExistential(SwiftP& p, STy& out) {
    size_t save = p.pos, ss = p.subs.size();
    std::vector<std::string> protos;
    if (!p.eat('y')) {
        for (;;) {
            std::string pr;
            if (!swiftProtocol(p, pr)) {
                p.pos = save;
                p.truncSubs(ss);
                return false;
            }
            protos.push_back(pr);
            if (p.eat('_')) continue;
            break;
        }
    }
    auto join = [&]() {
        std::string r;
        for (size_t i = 0; i < protos.size(); ++i) {
            if (i) r += " & ";
            r += protos[i];
        }
        return r;
    };
    if (p.eat('p')) {
        out.text = protos.empty() ? "Any" : "any " + join();
        out.cls = kSType;
        return true;
    }
    if (p.peek() == 'X' && p.peek(1) == 'l') {
        p.pos += 2;
        out.text = protos.empty() ? "Any" : "any " + join() + " & AnyObject";
        out.cls = kSType;
        return true;
    }
    if (p.peek() == 'X' && p.peek(1) == 'P') {
        p.pos = save;
        p.truncSubs(ss);
        return false;  // constrained existential — unsupported
    }
    // protocol-list type 'Xc' — superclass last.
    STy sup;
    if (!swiftType(p, sup)) {
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    if (!(p.peek() == 'X' && p.peek(1) == 'c')) {
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    p.pos += 2;
    out.text = protos.empty() ? "any " + sup.text
                              : "any " + join() + " & " + sup.text;
    out.cls = kSType;
    return true;
}

// Nominal type via entity-prefix candidates then bare-module context.
bool swiftNominalType(SwiftP& p, const std::vector<Cand>& cands,
                       size_t moduleEnd, const std::string& moduleStr,
                       STy& out) {
    auto tryAt = [&](size_t pos, const std::string& ctx) -> bool {
        size_t s2 = p.pos, ss2 = p.subs.size();
        p.pos = pos;
        std::string dn;
        if (swiftDeclName(p, dn)) {
            char k = p.peek();
            if (k == 'C' || k == 'O' || k == 'V' || k == 'P' || k == 'a') {
                p.get();
                out.text = ctx + "." + dn;
                out.cls = kSType | kSCtx | kSGen;
                p.pushSubst(out.text, kSType | kSCtx | kSGen);
                return true;
            }
            if (k == 'X' && p.peek(1) == 'Y') {
                p.pos += 2;
                out.text = ctx + "." + dn;
                out.cls = kSType | kSCtx | kSGen;
                p.pushSubst(out.text, kSType | kSCtx | kSGen);
                return true;
            }
        }
        p.pos = s2;
        p.truncSubs(ss2);
        return false;
    };
    for (size_t i = 0; i < cands.size(); ++i)
        if (tryAt(cands[i].end, cands[i].str)) return true;
    return tryAt(moduleEnd, moduleStr);
}

// Collect entity-prefix candidates: module + part boundaries.
// Requires ≥1 part; fills cands (endPos, accumulatedString) after each.
// Extension markers (module 'E') are folded into the accumulated string.
bool swiftEntityChainFull(SwiftP& p, std::vector<Cand>& cands,
                          size_t& moduleEnd, std::string& moduleStr) {
    size_t save = p.pos, ss = p.subs.size();
    if (!swiftModule(p, moduleStr)) {
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    moduleEnd = p.pos;
    std::string cur = moduleStr;
    for (;;) {
        // Extension marker: entity module 'E' between parts.
        {
            size_t es = p.pos, ess = p.subs.size();
            std::string em;
            if (swiftModule(p, em) && p.eat('E')) {
                cur += "." + em;
            } else {
                p.pos = es;
                p.truncSubs(ess);
            }
        }
        size_t ps = p.pos, psSub = p.subs.size();
        std::string part;
        if (!swiftChainPart(p, cur, part)) {
            p.pos = ps;
            p.truncSubs(psSub);
            break;
        }
        cur += "." + part;
        cands.push_back({p.pos, cur});
    }
    if (cands.empty()) {
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    return true;
}

// ---- entity chain parts ----

// nominal-part: decl-name kind-char (C/O/V/P/a/XY). Registers the
// any-generic substitution slot (prefix + "." + name).
bool swiftNominalPart(SwiftP& p, const std::string& prefix,
                      std::string& out) {
    size_t save = p.pos, ss = p.subs.size();
    std::string dn;
    if (!swiftDeclName(p, dn)) { p.pos = save; p.truncSubs(ss); return false; }
    char k = p.peek();
    if (k == 'C' || k == 'O' || k == 'V' || k == 'P' || k == 'a') {
        p.get();
        out = dn;
        p.pushSubst(prefix + "." + dn, kSType | kSCtx | kSGen);
        return true;
    }
    if (k == 'X' && p.peek(1) == 'Y') {
        p.pos += 2;
        out = dn;
        p.pushSubst(prefix + "." + dn, kSType | kSCtx | kSGen);
        return true;
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// function part: decl-name label-list function-signature 'F'
bool swiftFuncPart(SwiftP& p, const std::string& prefix, std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    std::string dn;
    if (!swiftDeclName(p, dn)) { p.pos = save; p.truncSubs(ss); return false; }
    size_t afterName = p.pos;
    std::vector<size_t> ends;
    std::vector<std::string> labels;
    swiftLabelTokens(p, ends, labels);
    // Split points: afterName (0 labels), ends[0..n-1] (k labels). Try fewest
    // labels first — a bare identifier can't be a type so this resolves the
    // common cases deterministically.
    std::vector<size_t> splits;
    splits.push_back(afterName);
    for (size_t e : ends) splits.push_back(e);
    for (size_t k = 0; k < splits.size(); ++k) {
        size_t s3 = p.pos, ss3 = p.subs.size();
        p.pos = splits[k];
        std::vector<std::string> labs(labels.begin(),
                                      labels.begin() + k);
        STy res, params;
        std::string attrs;
        if (swiftFuncSig(p, res, params, attrs, true) && p.eat('F')) {
            out = swiftFuncDisplay(dn, res, params, labs, attrs);
            return true;
        }
        p.pos = s3;
        p.truncSubs(ss3);
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// variable part: decl-name label-list? type 'v' ACCESSOR
bool swiftVarPart(SwiftP& p, const std::string& prefix, std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    std::string dn;
    if (!swiftDeclName(p, dn)) { p.pos = save; p.truncSubs(ss); return false; }
    size_t afterName = p.pos;
    std::vector<size_t> ends;
    std::vector<std::string> labels;
    swiftLabelTokens(p, ends, labels);
    std::vector<size_t> splits;
    splits.push_back(afterName);
    for (size_t e : ends) splits.push_back(e);
    for (size_t k = 0; k < splits.size(); ++k) {
        size_t s3 = p.pos, ss3 = p.subs.size();
        p.pos = splits[k];
        STy t;
        if (swiftType(p, t) && p.eat('v')) {
            std::string acc;
            if (!swiftAccessor(p, acc)) {
                p.pos = s3;
                p.truncSubs(ss3);
                continue;
            }
            out = dn;
            if (!acc.empty()) out += "." + acc;
            out += ": " + t.text;
            return true;
        }
        p.pos = s3;
        p.truncSubs(ss3);
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// decl-name-led spec parts: 'Qa' assoc-type, 'fp' generic-param,
// 'fo' enum-element, 'fm' macro.
bool swiftDeclSpecPart(SwiftP& p, const std::string& prefix,
                       std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    std::string dn;
    if (!swiftDeclName(p, dn)) { p.pos = save; p.truncSubs(ss); return false; }
    if (p.peek() == 'Q' && p.peek(1) == 'a') {
        p.pos += 2;
        out = dn;
        return true;
    }
    if (p.peek() == 'f' &&
        (p.peek(1) == 'p' || p.peek(1) == 'o' || p.peek(1) == 'm')) {
        char kind = p.peek(1);
        size_t s2 = p.pos, ss2 = p.subs.size();
        STy t;
        if (swiftType(p, t) && p.peek() == 'f' && p.peek(1) == kind) {
            p.pos += 2;
            out = dn;
            if (kind == 'm') out += " (macro)";
            return true;
        }
        p.pos = s2;
        p.truncSubs(ss2);
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// Optional file-discriminator: identifier 'Ll' — consumed, ignored.
void swiftFileDisc(SwiftP& p) {
    size_t save = p.pos, ss = p.subs.size();
    std::string id;
    if (swiftIdent(p, id) && p.peek() == 'L' && p.peek(1) == 'l') {
        p.pos += 2;
        return;
    }
    p.pos = save;
    p.truncSubs(ss);
}

// subscript part: label-list type file-discriminator? 'i' ACCESSOR
bool swiftSubscriptPart(SwiftP& p, const std::string& prefix,
                        std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    std::vector<size_t> ends;
    std::vector<std::string> labels;
    swiftLabelTokens(p, ends, labels);
    std::vector<size_t> splits;
    splits.push_back(save);
    for (size_t e : ends) splits.push_back(e);
    for (size_t k = 0; k < splits.size(); ++k) {
        size_t s3 = p.pos, ss3 = p.subs.size();
        p.pos = splits[k];
        std::vector<std::string> labs(labels.begin(),
                                      labels.begin() + k);
        STy t;
        if (swiftType(p, t)) {
            swiftFileDisc(p);
            if (p.eat('i')) {
                std::string acc;
                if (!swiftAccessor(p, acc)) {
                    p.pos = s3;
                    p.truncSubs(ss3);
                    continue;
                }
                if (t.isFunc) {
                    out = "subscript" + t.fParams + t.fAttrs;
                    if (t.fResult != "()") out += " -> " + t.fResult;
                } else {
                    out = "subscript(" + t.text + ") -> " + t.text;
                }
                return true;
            }
        }
        p.pos = s3;
        p.truncSubs(ss3);
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// ctor part: label-list type file-discriminator? ('fC' | 'fc')
bool swiftCtorPart(SwiftP& p, const std::string& prefix,
                   std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    std::vector<size_t> ends;
    std::vector<std::string> labels;
    swiftLabelTokens(p, ends, labels);
    std::vector<size_t> splits;
    splits.push_back(save);
    for (size_t e : ends) splits.push_back(e);
    for (size_t k = 0; k < splits.size(); ++k) {
        size_t s3 = p.pos, ss3 = p.subs.size();
        p.pos = splits[k];
        STy t;
        if (swiftType(p, t)) {
            swiftFileDisc(p);
            if (p.peek() == 'f' && (p.peek(1) == 'C' || p.peek(1) == 'c')) {
                p.pos += 2;
                if (t.isFunc) {
                    out = "init" + t.fParams + t.fAttrs;
                    if (t.fResult != "()" && t.fResult != "")
                        out += " -> " + t.fResult;
                } else {
                    out = "init(" + t.text + ")";
                }
                return true;
            }
        }
        p.pos = s3;
        p.truncSubs(ss3);
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// closure part: type ('fU' | 'fu') INDEX
bool swiftClosurePart(SwiftP& p, const std::string& prefix,
                      std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    STy t;
    if (!swiftType(p, t)) { p.pos = save; p.truncSubs(ss); return false; }
    if (p.peek() == 'f' && (p.peek(1) == 'U' || p.peek(1) == 'u')) {
        p.pos += 2;
        int idx;
        if (p.index(idx)) {
            out = "(closure #" + std::to_string(idx) + ")";
            return true;
        }
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// 'f'-led context-only specs and 'Tv'.
bool swiftFCodedPart(SwiftP& p, const std::string& prefix,
                     std::string& out) {
    (void)prefix;
    size_t save = p.pos, ss = p.subs.size();
    if (p.peek() == 'f') {
        char c1 = p.peek(1);
        const char* desc = nullptr;
        switch (c1) {
        case 'D': desc = "deinit"; break;
        case 'Z': desc = "deinit"; break;
        case 'd': desc = "deinit"; break;
        case 'E': desc = "(ivar destroyer)"; break;
        case 'e': desc = "(ivar initializer)"; break;
        case 'i': desc = "(init)"; break;
        case 'P': desc = "(backing init)"; break;
        case 'F': desc = "(wrapped field init)"; break;
        case 'W': desc = "(wrapper init)"; break;
        default: break;
        }
        if (desc) {
            p.pos += 2;
            out = desc;
            return true;
        }
        if (c1 == 'A') {
            p.pos += 2;
            int idx;
            if (p.index(idx)) {
                out = "(default argument #" + std::to_string(idx) + ")";
                return true;
            }
            p.pos = save;
            p.truncSubs(ss);
            return false;
        }
    }
    if (p.peek() == 'T' && p.peek(1) == 'v') {
        p.pos += 2;
        uint64_t n;
        if (p.natural(n)) {
            bool ro = p.eat('r');
            out = "(outlined variable #" + std::to_string(n) +
                  (ro ? ", read-only" : "") + ")";
            return true;
        }
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// One chain part.
bool swiftChainPart(SwiftP& p, const std::string& prefix,
                    std::string& out) {
    size_t save = p.pos, ss = p.subs.size();
    if (identStart(p.peek()) || p.peek() == 'A') {
        if (swiftNominalPart(p, prefix, out)) return true;
        if (swiftDeclSpecPart(p, prefix, out)) return true;
        if (swiftFuncPart(p, prefix, out)) return true;
        if (swiftVarPart(p, prefix, out)) return true;
    }
    p.pos = save;
    p.truncSubs(ss);
    if (swiftFCodedPart(p, prefix, out)) return true;
    p.pos = save;
    p.truncSubs(ss);
    if (swiftSubscriptPart(p, prefix, out)) return true;
    p.pos = save;
    p.truncSubs(ss);
    if (swiftCtorPart(p, prefix, out)) return true;
    p.pos = save;
    p.truncSubs(ss);
    if (swiftClosurePart(p, prefix, out)) return true;
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// ---- types ----

// function-signature ('c' | 'X'+FUNCTION-KIND) terminator → function type.
bool swiftFuncTypeTail(SwiftP& p, STy& res, STy& params,
                       const std::string& attrs, STy& out) {
    size_t save = p.pos, ss = p.subs.size();
    if (p.eat('c')) {
        swiftMakeFuncType(out, res, params, attrs);
        return true;
    }
    if (p.peek() == 'X') {
        char k = p.peek(1);
        bool ok = (k == 'f' || k == 'U' || k == 'K' || k == 'B' || k == 'L' ||
                   k == 'A' || k == 'E' || k == 'O');
        if (ok) {
            p.pos += 2;
            if (k == 'O' && p.peek() == 'o') p.get();  // @callable(once)
            swiftMakeFuncType(out, res, params, attrs);
            return true;
        }
        if (k == 'z' && (p.peek(2) == 'B' || p.peek(2) == 'C')) {
            // C function pointer: consume C-TYPE (NATURAL IDENTIFIER-STRING).
            p.pos += 3;
            uint64_t n;
            if (!p.natural(n) || p.pos + n > p.s.size()) {
                p.pos = save;
                p.truncSubs(ss);
                return false;
            }
            p.pos += static_cast<size_t>(n);
            swiftMakeFuncType(out, res, params, attrs);
            return true;
        }
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// Primary (non-postfix) type productions.
bool swiftTypePrimary(SwiftP& p, STy& out) {
    size_t save = p.pos, ss = p.subs.size();
    char c = p.peek();
    // Nominal type / existential via entity-prefix candidates.
    if (identStart(c) || c == 'A' || c == 's' || c == 'S') {
        std::vector<Cand> cands;
        size_t moduleEnd = 0;
        std::string moduleStr;
        if (swiftEntityChainFull(p, cands, moduleEnd, moduleStr)) {
            if (swiftNominalType(p, cands, moduleEnd, moduleStr, out)) {
                swiftTryBoundGeneric(p, out);
                return true;
            }
        }
        p.pos = save;
        p.truncSubs(ss);
        if (swiftExistential(p, out)) {
            swiftTryBoundGeneric(p, out);
            return true;
        }
        p.pos = save;
        p.truncSubs(ss);
    }
    if (p.peek() == 'S') {
        if (swiftStdSub(p, out)) {
            swiftTryBoundGeneric(p, out);
            return true;
        }
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    if (p.peek() == 'B') {
        if (swiftBuiltin(p, out)) return true;
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    if (p.eat('y')) {
        out.text = "()";
        out.cls = kSType;
        return true;
    }
    if (p.peek() == 'x' || p.peek() == 'q') {
        if (swiftGenericParam(p, out)) return true;
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    if (p.peek() == 'A') {
        std::vector<SwiftSubst> r;
        if (swiftSubst(p, r) && r.size() == 1 && (r[0].cls & kSType)) {
            out.text = r[0].text;
            out.cls = r[0].cls;
            swiftTryBoundGeneric(p, out);
            return true;
        }
        p.pos = save;
        p.truncSubs(ss);
        return false;
    }
    p.pos = save;
    p.truncSubs(ss);
    return false;
}

// list-type tail: optional element label (identifier) + convention
// modifiers ('Yk','Yi','Yt','z','h','n','d').
void swiftElemTail(SwiftP& p, STy& e) {
    std::string label;
    if (identStart(p.peek())) {
        size_t s = p.pos, ss = p.subs.size();
        if (swiftIdent(p, label)) {
            // registered substitution; label kept
        } else {
            p.pos = s;
            p.truncSubs(ss);
        }
    }
    for (;;) {
        if (p.peek() == 'Y' &&
            (p.peek(1) == 'k' || p.peek(1) == 'i' || p.peek(1) == 't')) {
            p.pos += 2;
            continue;
        }
        char c = p.peek();
        if (c == 'z' || c == 'h' || c == 'n') { p.get(); continue; }
        if (c == 'd') { p.get(); e.text = "... " + e.text; continue; }
        break;
    }
    if (!label.empty()) e.text = label + ": " + e.text;
    e.tlab.push_back(label);
}

// postfix: 'Sg' Optional, metatypes, ownership/dynamic, 'Y' annotations,
// tuple continuation.
bool swiftTypePostfix(SwiftP& p, STy& t) {
    for (;;) {
        if (!p.enter()) return false;
        size_t save = p.pos, ss = p.subs.size();
        bool consumed = false;
        if (p.peek() == 'S' && p.peek(1) == 'g') {
            p.pos += 2;
            std::string inner = t.text;
            t.text = "Swift.Optional<" + inner + ">";
            t.cls = kSType;
            t.isTuple = false;
            t.isFunc = false;
            p.pushSubst(t.text, kSType);
            consumed = true;
        } else if (p.peek() == 'm') {
            p.get();
            t.text += ".Type";
            consumed = true;
        } else if (p.peek() == 'X') {
            char d = p.peek(1);
            if ((d == 'M' || d == 'm') &&
                (p.peek(2) == 't' || p.peek(2) == 'T' || p.peek(2) == 'o')) {
                char r = p.peek(2);
                p.pos += 3;
                t.text += (d == 'M' || r != 'o') ? ".Type" : ".Protocol";
                consumed = true;
            } else if (d == 'p') {
                p.pos += 2;
                t.text += ".Protocol";
                consumed = true;
            } else if (d == 'o') {
                p.pos += 2;
                t.text = "unowned " + t.text;
                consumed = true;
            } else if (d == 'u') {
                p.pos += 2;
                t.text = "unmanaged " + t.text;
                consumed = true;
            } else if (d == 'w') {
                p.pos += 2;
                t.text = "weak " + t.text;
                consumed = true;
            } else if (d == 'D') {
                p.pos += 2;
                t.text = "dynamic " + t.text;
                consumed = true;
            }
        } else if (p.peek() == 'Y') {
            char d = p.peek(1);
            if (d == 'i' || d == 'k' || d == 't' || d == 'g' || d == 'u' ||
                d == 'c') {
                p.pos += 2;
                const char* pre = d == 'i' ? "@isolated "
                                : d == 'k' ? "@noDerivative "
                                : d == 't' ? "@compileTimeLiteral "
                                : d == 'g' ? "@const "
                                : d == 'u' ? "@sending "
                                : "@globalActor ";
                t.text = pre + t.text;
                consumed = true;
            }
        } else if (p.peek() == '_' || identStart(p.peek())) {
            // Tuple continuation: current type is element 0; optional
            // label+modifiers, then '_' elem ('_' elem)* 't'.
            STy e0 = t;
            swiftElemTail(p, e0);
            if (p.peek() == '_') {
                std::vector<STy> elems;
                elems.push_back(e0);
                bool ok = true;
                for (;;) {
                    p.get();  // '_'
                    STy e;
                    if (!swiftType(p, e)) { ok = false; break; }
                    swiftElemTail(p, e);
                    elems.push_back(e);
                    if (p.eat('t')) break;
                    if (p.peek() != '_') { ok = false; break; }
                }
                if (ok) {
                    std::string txt = "(";
                    std::vector<std::string> edisp, elab;
                    for (size_t i = 0; i < elems.size(); ++i) {
                        if (i) txt += ", ";
                        txt += elems[i].text;
                        edisp.push_back(elems[i].text);
                        elab.push_back(elems[i].tlab.empty()
                                           ? ""
                                           : elems[i].tlab.back());
                    }
                    txt += ")";
                    t.text = txt;
                    t.isTuple = true;
                    t.isFunc = false;
                    t.cls = kSType;
                    t.elems = edisp;
                    t.tlab = elab;
                    consumed = true;
                }
            }
            if (!consumed) { p.pos = save; p.truncSubs(ss); }
        }
        if (!consumed) {
            p.pos = save;
            p.truncSubs(ss);
            p.leave();
            return true;
        }
        p.leave();
    }
}

bool swiftTypeNoSig(SwiftP& p, STy& out) {
    if (!swiftTypePrimary(p, out)) return false;
    return swiftTypePostfix(p, out);
}

// Full type: function-signature + terminator first, else plain type.
bool swiftType(SwiftP& p, STy& out) {
    if (!p.enter()) return false;
    size_t save = p.pos, ss = p.subs.size();
    {
        STy res;
        if (swiftTypeNoSig(p, res)) {
            STy params;
            std::string attrs;
            bool paramsOk = false;
            if (p.eat('y')) {
                params.text = "()";
                params.cls = kSType;
                paramsOk = true;
            } else if (swiftType(p, params)) {
                if (p.eat('z')) {}
                if (p.eat('h')) {}
                paramsOk = true;
            }
            if (paramsOk && swiftFuncAttrs(p, attrs) &&
                swiftFuncTypeTail(p, res, params, attrs, out)) {
                p.leave();
                return true;
            }
        }
    }
    p.pos = save;
    p.truncSubs(ss);
    if (!swiftTypeNoSig(p, out)) { p.failed = true; p.leave(); return false; }
    p.leave();
    return true;
}

// ---- global suffixes ----

// 'M'+kind metatype/metadata globals.
const char* swiftMetaKind(char c) {
    switch (c) {
    case 'a': return "type metadata access function";
    case 'A': return "associated type descriptor";
    case 'b': return "canonical specialized generic type metadata access function";
    case 'B': return "builtin type descriptor";
    case 'c': return "protocol conformance descriptor";
    case 'C': return "superclass descriptor";
    case 'D': case 'd': return "type metadata demangling cache";
    case 'R': return "type metadata mangled name reference";
    case 'f': return "full type metadata";
    case 'F': return "field descriptor";
    case 'g': case 'h': return "opaque type descriptor accessor";
    case 'i': return "type metadata instantiation function";
    case 'I': return "type metadata instantiation cache";
    case 'j': return "opaque type descriptor accessor key";
    case 'J': return "noncanonical specialized generic type metadata cache";
    case 'k': return "opaque type descriptor accessor variable";
    case 'K': return "metadata instantiation cache";
    case 'l': return "type metadata singleton initialization cache";
    case 'L': return "type metadata lazy cache";
    case 'm': return "metaclass";
    case 'M': return "canonical specialized generic metaclass";
    case 'n': return "nominal type descriptor";
    case 'N': return "noncanonical specialized generic type metadata";
    case 'o': return "class metadata base offset";
    case 'p': return "protocol descriptor";
    case 'P': return "generic type metadata pattern";
    case 'q': return "uniquable";
    case 'Q': return "opaque type descriptor";
    case 'r': return "type metadata completion function";
    case 's': return "Objective-C resilient class stub";
    case 'S': return "protocol self-conformance descriptor";
    case 't': return "full Objective-C resilient class stub";
    case 'u': return "method lookup function";
    case 'U': return "Objective-C metadata update function";
    case 'V': return "property descriptor";
    case 'z': return "canonical prespecialized generic type caching token";
    default: return nullptr;
    }
}

const char* swiftOutlinedKind(char c) {
    switch (c) {
    case 'y': return "outlined copy";
    case 'e': return "outlined consume";
    case 'r': return "outlined retain";
    case 's': return "outlined release";
    case 'B': return "outlined initializeWithTake (no value witnesses)";
    case 'b': return "outlined initializeWithTake";
    case 'c': return "outlined initializeWithCopy";
    case 'C': return "outlined initializeWithCopy (no value witnesses)";
    case 'd': return "outlined assignWithTake";
    case 'D': return "outlined assignWithTake (no value witnesses)";
    case 'f': return "outlined assignWithCopy";
    case 'F': return "outlined assignWithCopy (no value witnesses)";
    case 'h': return "outlined destroy";
    case 'H': return "outlined destroy (no value witnesses)";
    case 'i': return "outlined store enum tag";
    case 'j': return "outlined enum project";
    case 'g': return "outlined enum get tag";
    default: return nullptr;
    }
}

// Global suffixes after entity/type. Appends " (description)" fragments.
bool swiftSuffixes(SwiftP& p, std::string& out) {
    for (;;) {
        size_t save = p.pos;
        char c = p.peek();
        const char* desc = nullptr;
        if (c == 'N') {
            p.get();
            desc = "type metadata";
        } else if (c == 'M' && p.peek(1) != '\0') {
            const char* d = swiftMetaKind(p.peek(1));
            if (!d) break;
            p.pos += 2;
            desc = d;
        } else if (c == 'H' && p.peek(1) != '\0') {
            char k = p.peek(1);
            if (k == 'c') desc = "protocol conformance runtime record";
            else if (k == 'n') desc = "nominal type descriptor runtime record";
            else if (k == 'o') desc = "opaque type descriptor runtime record";
            else if (k == 'r') desc = "protocol descriptor runtime record";
            else if (k == 'F') desc = "accessible function record";
            if (!desc) break;
            p.pos += 2;
        } else if (c == 'W' && p.peek(1) != '\0') {
            char k = p.peek(1);
            if (k == 'L') { p.pos += 2; desc = "lazy protocol witness table cache"; }
            else if (k == 'l') { p.pos += 2; desc = "lazy protocol witness table accessor"; }
            else if (k == 'V') { p.pos += 2; desc = "value witness table"; }
            else if (k == 'C') { p.pos += 2; desc = "resilient enum tag index"; }
            else if (k == 'Z') { p.pos += 2; desc = "global variable one-time init token"; }
            else if (k == 'z') { p.pos += 2; desc = "global variable one-time init function"; }
            else if (k == 'O' && p.peek(2) != '\0') {
                const char* d = swiftOutlinedKind(p.peek(2));
                if (!d) break;
                p.pos += 3;
                desc = d;
            } else if (k == 'v' && p.peek(2) == 'd') {
                p.pos += 3;
                desc = "field offset";
            } else break;
        } else if (c == 'w' && p.peek(1) != '\0' && p.peek(2) != '\0') {
            p.pos += 3;
            desc = "value witness";
            out += " (value witness: ";
            out += p.s.substr(save + 1, 2);
            out += ")";
            continue;
        } else if (c == 'M' && p.peek(1) == 'J') {
            p.pos += 2;
            desc = "noncanonical specialized generic type metadata instantiation cache";
        } else if (c == 'M' && p.peek(1) == 'N') {
            p.pos += 2;
            desc = "noncanonical specialized generic type metadata";
        } else if (c == 'M' && p.peek(1) == 'z') {
            p.pos += 2;
            desc = "canonical specialized generic type metadata caching token";
        } else if (p.s.substr(p.pos, 2) == "MJ") {
            p.pos += 2;
            desc = "noncanonical specialized generic type metadata instantiation cache";
        } else if (p.s.substr(p.pos, 2) == "MN") {
            p.pos += 2;
            desc = "noncanonical specialized generic type metadata";
        } else if (p.s.substr(p.pos, 2) == "Mz") {
            p.pos += 2;
            desc = "canonical specialized generic type metadata caching token";
        } else if (p.s.substr(p.pos, 2) == "Tb") {
            p.pos += 2;
            desc = "base conformance descriptor";
        } else if (p.s.substr(p.pos, 2) == "TA") {
            p.pos += 2;
            desc = "partial application forwarder";
        } else if (p.s.substr(p.pos, 2) == "Ta") {
            p.pos += 2;
            desc = "Objective-C partial application forwarder";
        } else if (p.s.substr(p.pos, 2) == "Tc") {
            p.pos += 2;
            desc = "curry thunk";
        } else if (c == 'Z') {
            p.get();
            desc = "static";
        } else {
            break;
        }
        if (desc) out += " (" + std::string(desc) + ")";
    }
    return true;
}

// Top-level Swift demangle. Returns false → caller passes through.
bool demangleSwift(std::string_view mangled, std::string& out) {
    std::string_view body;
    if (mangled.rfind("_$s", 0) == 0 || mangled.rfind("_$S", 0) == 0) {
        body = mangled.substr(3);
    } else if (mangled.rfind("$s", 0) == 0 ||
               mangled.rfind("$S", 0) == 0) {
        body = mangled.substr(2);
    } else {
        return false;
    }
    if (body.empty() || body.size() > 4000) return false;
    SwiftP p{body};
    // Entity path.
    {
        size_t save = p.pos, ss = p.subs.size();
        std::vector<Cand> cands;
        size_t moduleEnd = 0;
        std::string moduleStr;
        if (swiftEntityChainFull(p, cands, moduleEnd, moduleStr) &&
            !cands.empty()) {
            std::string s = cands.back().str;
            if (swiftSuffixes(p, s) && p.eof()) {
                out = s;
                return true;
            }
        }
        p.pos = save;
        p.truncSubs(ss);
    }
    // Bare-type path (globals on types, e.g. '$sSiMa').
    {
        STy t;
        if (swiftType(p, t) && swiftSuffixes(p, t.text) && p.eof()) {
            out = t.text;
            return true;
        }
    }
    return false;
}

} // namespace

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
    if (n.rfind(".?A", 0) == 0) return Mangler::MSVC; // RTTI TypeDescriptor name
    if (n[0] == '?') return Mangler::MSVC;
    if (n.rfind("_Z", 0) == 0) {
        if (looksLikeRustLegacy(n)) return Mangler::RustLegacy;
        return Mangler::Itanium;
    }
    if (n[0] == 'R' || (n.size() > 1 && n[0] == '_' && n[1] == 'R'))
        return Mangler::RustV0; // _R... v0 symbols keep the leading _
    if (n.rfind("_$s", 0) == 0 || n.rfind("_$S", 0) == 0 ||
        n.rfind("$s", 0) == 0 || n.rfind("$S", 0) == 0 ||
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
        return std::string(mangled);
    case Mangler::Swift:
        if (demangleSwift(mangled, out)) return out;
        return std::string(mangled);
    case Mangler::MSVC: {
        // try function first, then data form (?name@@3...)
        if (demangleMsvc(mangled, out)) return out;
        if (demangleMsvcData(mangled, out)) return out;
        if (demangleMsvcRtti(mangled, out)) return out;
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
