// C11 header parser — see include/dc/cheader.hpp for the grammar
// coverage table, type-mapping notes, and deferred-feature list.
//
// Structure: preprocess() strips comments and blanks preprocessor
// lines (input must already be preprocessed); Lexer produces a token
// stream with 1-based line:col; Parser is a recursive-descent parser
// that builds TypeIds directly into the caller's TypeFactory.
//
// Internal control flow uses a private ParseError exception that is
// always caught inside parseCHeader — the public API is total and
// returns Result<>; nothing escapes.

#include "dc/cheader.hpp"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// Preprocessing: blank comments (preserving newlines/columns) and
// preprocessor lines. String/char literals are copied verbatim so the
// lexer can still tokenize (and reject unterminated) them.
// ---------------------------------------------------------------------------

std::string preprocess(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    const size_t n = in.size();
    size_t i = 0;
    bool lineStart = true;  // only whitespace seen since last '\n'
    while (i < n) {
        const char c = in[i];
        if (c == '\n') {
            out.push_back('\n');
            ++i;
            lineStart = true;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v') {
            out.push_back(c == '\r' ? ' ' : c);
            ++i;
            continue;
        }
        if (lineStart && c == '#') {
            // Blank the whole logical directive line, following
            // backslash-newline continuations.
            for (;;) {
                size_t j = i;
                while (j < n && in[j] != '\n') ++j;
                const bool cont = (j > i && in[j - 1] == '\\');
                for (size_t t = i; t < j; ++t) out.push_back(' ');
                if (j < n) {
                    out.push_back('\n');
                    ++j;
                }
                i = j;
                if (!cont || i >= n) break;
            }
            lineStart = (i >= n) || out.back() == '\n';
            continue;
        }
        lineStart = false;
        if (c == '/' && i + 1 < n && in[i + 1] == '/') {
            while (i < n && in[i] != '\n') {
                out.push_back(' ');
                ++i;
            }
            continue;
        }
        if (c == '/' && i + 1 < n && in[i + 1] == '*') {
            out.push_back(' ');
            out.push_back(' ');
            i += 2;
            while (i < n) {
                if (in[i] == '*' && i + 1 < n && in[i + 1] == '/') {
                    out.push_back(' ');
                    out.push_back(' ');
                    i += 2;
                    break;
                }
                out.push_back(in[i] == '\n' ? '\n' : ' ');
                ++i;
            }
            continue;  // unterminated comment: runs to EOF (lenient)
        }
        if (c == '"' || c == '\'') {
            const char quote = c;
            out.push_back(c);
            ++i;
            while (i < n) {
                const char d = in[i];
                out.push_back(d);
                ++i;
                if (d == '\\' && i < n) {
                    out.push_back(in[i]);
                    ++i;
                    continue;
                }
                if (d == '\n') break;  // unterminated; lexer will error
                if (d == quote) break;
            }
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

enum class TokKind : uint8_t { Ident, Number, Str, Chr, Punct, End };

struct Token {
    TokKind kind = TokKind::End;
    std::string text;
    uint32_t line = 1;
    uint32_t col = 1;
};

struct ParseError {
    uint32_t line;
    uint32_t col;
    std::string msg;
};

bool isIdentStart(char c) {
    return std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_';
}
bool isIdentChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

// Defined near the bottom of this TU; used by Parser::seedTypedefs.
void seedTypedefsInto(TypeFactory& tf,
                      std::unordered_map<std::string, TypeId>* names);

const char* const kPunct3[] = {"..."};
const char* const kPunct2[] = {
    "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=",
    "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##",
};

class Lexer {
public:
    explicit Lexer(const std::string& s) : s_(s) {}

    std::vector<Token> run() {
        std::vector<Token> toks;
        for (;;) {
            Token t = next();
            const bool end = t.kind == TokKind::End;
            toks.push_back(std::move(t));
            if (end) break;
        }
        return toks;
    }

private:
    const std::string& s_;
    size_t i_ = 0;
    uint32_t line_ = 1;
    uint32_t col_ = 1;

    char peekCh(size_t off = 0) const {
        return (i_ + off < s_.size()) ? s_[i_ + off] : '\0';
    }
    char takeCh() {
        const char c = peekCh();
        if (c == '\0') return c;
        ++i_;
        if (c == '\n') {
            ++line_;
            col_ = 1;
        } else {
            ++col_;
        }
        return c;
    }
    void skipWs() {
        while (i_ < s_.size()) {
            const char c = peekCh();
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
                c == '\v')
                takeCh();
            else
                break;
        }
    }
    [[noreturn]] void fail(uint32_t line, uint32_t col,
                           const std::string& msg) {
        throw ParseError{line, col, msg};
    }

    Token next() {
        skipWs();
        Token t;
        t.line = line_;
        t.col = col_;
        if (i_ >= s_.size()) {
            t.kind = TokKind::End;
            t.text = "<eof>";
            return t;
        }
        const char c = peekCh();
        if (isIdentStart(c)) {
            t.kind = TokKind::Ident;
            while (i_ < s_.size() && isIdentChar(peekCh()))
                t.text.push_back(takeCh());
            // Prefixed char literals: u'x', U'x', l'x', L'x', u8'x'.
            if (peekCh() == '\'' &&
                (t.text == "u" || t.text == "U" || t.text == "l" ||
                 t.text == "L" || t.text == "u8")) {
                t.kind = TokKind::Chr;
                t.text.push_back(takeCh());  // opening '\''
                scanQuoted('\'', t.text);
            }
            return t;
        }
        if (std::isdigit(static_cast<unsigned char>(c))) {
            t.kind = TokKind::Number;
            while (i_ < s_.size()) {
                const char d = peekCh();
                if (std::isalnum(static_cast<unsigned char>(d)) != 0 ||
                    d == '_' || d == '\'')
                    t.text.push_back(takeCh());
                else
                    break;
            }
            return t;
        }
        if (c == '\'') {
            t.kind = TokKind::Chr;
            scanQuoted('\'', t.text);
            return t;
        }
        if (c == '"') {
            t.kind = TokKind::Str;
            scanQuoted('"', t.text);
            return t;
        }
        for (const char* p : kPunct3) {
            if (s_.compare(i_, 3, p) == 0) {
                t.kind = TokKind::Punct;
                t.text = p;
                takeCh();
                takeCh();
                takeCh();
                return t;
            }
        }
        for (const char* p : kPunct2) {
            if (s_.compare(i_, 2, p) == 0) {
                t.kind = TokKind::Punct;
                t.text = p;
                takeCh();
                takeCh();
                return t;
            }
        }
        if (std::ispunct(static_cast<unsigned char>(c)) != 0) {
            t.kind = TokKind::Punct;
            t.text.push_back(takeCh());
            return t;
        }
        fail(t.line, t.col, std::string("unexpected character '") + c + "'");
    }

    // Scan a quoted literal into `out` (which already holds the opening
    // quote or the u/l prefix plus quote). Errors on newline/EOF.
    void scanQuoted(char quote, std::string& out) {
        for (;;) {
            if (i_ >= s_.size()) fail(line_, col_, "unterminated literal");
            const char d = takeCh();
            out.push_back(d);
            if (d == '\n') fail(line_, col_, "unterminated literal");
            if (d == '\\') {
                if (i_ < s_.size()) out.push_back(takeCh());
                continue;
            }
            if (d == quote) return;
        }
    }
};

// ---------------------------------------------------------------------------
// Constant-expression helpers
// ---------------------------------------------------------------------------

uint64_t parseUintLiteral(const std::string& text) {
    size_t i = 0;
    int base = 10;
    if (i + 1 < text.size() && text[i] == '0' &&
        (text[i + 1] == 'x' || text[i + 1] == 'X')) {
        base = 16;
        i += 2;
    } else if (i < text.size() && text[i] == '0') {
        base = 8;
        i += 1;
    }
    uint64_t v = 0;
    for (; i < text.size(); ++i) {
        const char c = text[i];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;  // suffix letters / separators end the literal
        if (d >= base) break;
        v = v * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
    }
    return v;
}

// Value of a character-constant token: 'a', '\n', u'a', 'ab'... Multi-char
// constants take the first decoded char (implementation-defined in C).
uint64_t charLiteralValue(const std::string& text) {
    const size_t q = text.find('\'');
    if (q == std::string::npos) return 0;
    size_t i = q + 1;
    if (i >= text.size()) return 0;
    if (text[i] == '\\' && i + 1 < text.size()) {
        const char e = text[i + 1];
        switch (e) {
            case 'n': return '\n';
            case 't': return '\t';
            case 'r': return '\r';
            case '0': return '\0';
            case '\\': return '\\';
            case '\'': return '\'';
            case '"': return '"';
            case 'a': return '\a';
            case 'b': return '\b';
            case 'f': return '\f';
            case 'v': return '\v';
            default:  return static_cast<unsigned char>(e);
        }
    }
    return static_cast<unsigned char>(text[i]);
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

constexpr unsigned kMaxDepth = 512;

enum class TagKind : uint8_t { Struct, Union, Enum };

struct DParam {
    TypeId type = kInvalidTypeId;
    std::string name;
};

struct DNode {
    enum K : uint8_t { Ident, Ptr, Arr, Func } k = Ident;
    std::string name;              // Ident only
    uint64_t count = 0;            // Arr only
    std::vector<DParam> params;    // Func only
    bool variadic = false;         // Func only
    std::unique_ptr<DNode> child;
};

struct ParsedDecl {
    std::unique_ptr<DNode> node;
    std::string name;
};

struct ParamList {
    std::vector<DParam> params;
    bool variadic = false;
};

struct Spec {
    TypeId type = kInvalidTypeId;
    bool isTagLike = false;       // struct/union/enum/typedef-name/opaque
    bool tagDeclEmitted = false;  // named tag Type decl already emitted
    std::string tagName;
    bool noreturn = false;
};

class Parser {
public:
    Parser(const std::vector<Token>& toks, TypeFactory& tf,
           const ParseOptions& opts, CheaderResult& out)
        : toks_(toks), tf_(tf), opts_(opts), out_(out) {}

    void seedTypedefs(bool predefined) {
        if (predefined) seedTypedefsInto(tf_, &typedefs_);
    }

    void run() {
        while (!atEnd()) parseExternal();
    }

private:
    const std::vector<Token>& toks_;
    TypeFactory& tf_;
    const ParseOptions& opts_;
    CheaderResult& out_;
    size_t pos_ = 0;
    unsigned depth_ = 0;

    // C namespaces: struct/union/enum tags and typedef names.
    std::unordered_map<std::string, TypeId> structs_;
    std::unordered_map<std::string, TypeId> unions_;
    std::unordered_map<std::string, TypeId> enums_;
    std::unordered_map<std::string, TypeId> typedefs_;
    std::unordered_map<std::string, uint64_t> enumConsts_;

    const Token& peek(size_t off = 0) const {
        const size_t i = pos_ + off;
        return toks_[i < toks_.size() ? i : toks_.size() - 1];
    }
    const Token& take() {
        // Consume the current token and return IT (peek()'s token).
        // Never advance past the End token.
        const Token& t = toks_[pos_];
        if (pos_ + 1 < toks_.size()) ++pos_;
        return t;
    }
    bool atEnd() const { return peek().kind == TokKind::End; }
    bool checkPunct(const char* s) const {
        return peek().kind == TokKind::Punct && peek().text == s;
    }
    bool checkIdent(const char* s) const {
        return peek().kind == TokKind::Ident && peek().text == s;
    }
    bool acceptPunct(const char* s) {
        if (checkPunct(s)) {
            take();
            return true;
        }
        return false;
    }
    bool acceptIdent(const char* s) {
        if (checkIdent(s)) {
            take();
            return true;
        }
        return false;
    }
    void expectPunct(const char* s) {
        if (!acceptPunct(s)) fail(peek(), std::string("expected '") + s + "'");
    }
    [[noreturn]] void fail(const Token& t, const std::string& msg) {
        throw ParseError{t.line, t.col, msg};
    }
    void enter() {
        if (++depth_ > kMaxDepth)
            fail(peek(), "maximum nesting depth exceeded");
    }
    void leave() { --depth_; }

    void emitDecl(CheaderDeclKind kind, const std::string& name, TypeId t) {
        if (out_.decls.size() >= opts_.maxDecls)
            fail(peek(), "too many declarations (maxDecls exceeded)");
        CheaderDecl d;
        d.kind = kind;
        d.name = name;
        d.type = t;
        out_.decls.push_back(std::move(d));
    }

    // -- constant expressions ---------------------------------------------

    uint64_t constPrimary() {
        const Token& t = peek();
        if (t.kind == TokKind::Number) {
            take();
            return parseUintLiteral(t.text);
        }
        if (t.kind == TokKind::Chr) {
            take();
            return charLiteralValue(t.text);
        }
        if (t.kind == TokKind::Ident) {
            take();
            const auto it = enumConsts_.find(t.text);
            if (it == enumConsts_.end())
                fail(t, "unknown constant '" + t.text + "'");
            return it->second;
        }
        if (acceptPunct("(")) {
            enter();
            const uint64_t v = constOr();
            leave();
            expectPunct(")");
            return v;
        }
        fail(t, "expected constant expression");
    }
    uint64_t constUnary() {
        if (acceptPunct("-")) return 0 - constUnary();
        if (acceptPunct("+")) return constUnary();
        if (acceptPunct("~")) return ~constUnary();
        if (acceptPunct("!")) return constUnary() == 0 ? 1 : 0;
        return constPrimary();
    }
    uint64_t constMul() {
        uint64_t v = constUnary();
        for (;;) {
            if (acceptPunct("*")) {
                v *= constUnary();
            } else if (acceptPunct("/")) {
                const uint64_t r = constUnary();
                if (r == 0) fail(peek(), "division by zero in constant");
                v /= r;
            } else if (acceptPunct("%")) {
                const uint64_t r = constUnary();
                if (r == 0) fail(peek(), "division by zero in constant");
                v %= r;
            } else {
                return v;
            }
        }
    }
    uint64_t constAdd() {
        uint64_t v = constMul();
        for (;;) {
            if (acceptPunct("+")) v += constMul();
            else if (acceptPunct("-")) v -= constMul();
            else return v;
        }
    }
    uint64_t constShift() {
        uint64_t v = constAdd();
        for (;;) {
            if (acceptPunct("<<")) v <<= (constAdd() & 63);
            else if (acceptPunct(">>")) v >>= (constAdd() & 63);
            else return v;
        }
    }
    uint64_t constAnd() {
        uint64_t v = constShift();
        while (acceptPunct("&")) v &= constShift();
        return v;
    }
    uint64_t constXor() {
        uint64_t v = constAnd();
        while (acceptPunct("^")) v ^= constAnd();
        return v;
    }
    uint64_t constOr() {
        uint64_t v = constXor();
        while (acceptPunct("|")) v |= constXor();
        return v;
    }
    uint64_t constExpr() { return constOr(); }

    // Non-throwing attempt: restores the token position on failure.
    bool tryConstExpr(uint64_t& out) {
        const size_t save = pos_;
        try {
            out = constExpr();
            return true;
        } catch (const ParseError&) {
            pos_ = save;
            return false;
        }
    }

    // Skip tokens until ',', ';' or '}' at bracket depth 0 (initializers,
    // enum initializers, and lenient-mode fallbacks). Does not consume
    // the terminator. '}' at depth 0 covers the enum-body case.
    void skipToCommaOrSemi() {
        int par = 0, brk = 0, brace = 0;
        while (!atEnd()) {
            const Token& t = peek();
            if (t.kind == TokKind::Punct) {
                if (par == 0 && brk == 0 && brace == 0 &&
                    (t.text == "," || t.text == ";" || t.text == "}"))
                    return;
                if (t.text == "(") ++par;
                else if (t.text == ")") --par;
                else if (t.text == "[") ++brk;
                else if (t.text == "]") --brk;
                else if (t.text == "{") ++brace;
                else if (t.text == "}") --brace;
                if (par < 0 || brk < 0 || brace < 0) return;
            }
            take();
        }
    }

    void skipInitializer() { skipToCommaOrSemi(); }  // '=' consumed

    // Skip until the ']' that closes the current array bound.
    void skipToCloseBracket() {
        int par = 0, brk = 0, brace = 0;
        while (!atEnd()) {
            const Token& t = peek();
            if (t.kind == TokKind::Punct) {
                if (t.text == "]" && par == 0 && brk == 0 && brace == 0)
                    return;
                if (t.text == "(") ++par;
                else if (t.text == ")") --par;
                else if (t.text == "[") ++brk;
                else if (t.text == "]") --brk;
                else if (t.text == "{") ++brace;
                else if (t.text == "}") --brace;
                if (par < 0 || brk < 0 || brace < 0) return;
            }
            take();
        }
    }

    void skipBraces() {  // current token is '{'
        int depth = 0;
        do {
            const Token& t = take();
            if (t.kind == TokKind::Punct) {
                if (t.text == "{") ++depth;
                else if (t.text == "}") --depth;
            }
        } while (depth > 0 && !atEnd());
        if (depth != 0) fail(peek(), "unterminated function body");
    }

    void skipParens() {  // current token is '('
        int depth = 0;
        do {
            const Token& t = take();
            if (t.kind == TokKind::Punct) {
                if (t.text == "(") ++depth;
                else if (t.text == ")") --depth;
            }
        } while (depth > 0 && !atEnd());
        if (depth != 0) fail(peek(), "unterminated parenthesized group");
    }

    // -- declaration specifiers ---------------------------------------------

    static bool isStorageClass(const std::string& s) {
        return s == "extern" || s == "static" || s == "inline" ||
               s == "register" || s == "auto" || s == "_Thread_local" ||
               s == "typedef";
    }
    static bool isTypeQualifier(const std::string& s) {
        return s == "const" || s == "volatile" || s == "restrict" ||
               s == "_Atomic" || s == "_Noreturn" || s == "_Complex";
    }
    static bool isScalarKeyword(const std::string& s) {
        return s == "void" || s == "char" || s == "short" || s == "int" ||
               s == "long" || s == "float" || s == "double" ||
               s == "signed" || s == "unsigned" || s == "_Bool" ||
               s == "bool" || s == "__int128";
    }

    // Consumes `struct|union|enum ...` starting at the keyword token.
    void parseTagSpec(Spec& spec, bool emitTagDecl) {
        const Token& kw = take();
        const TagKind kind = kw.text == "struct"
                                 ? TagKind::Struct
                                 : kw.text == "union"
                                       ? TagKind::Union
                                       : TagKind::Enum;
        std::string name;
        bool hasName = false;
        if (peek().kind == TokKind::Ident) {
            name = take().text;
            hasName = true;
        }
        if (acceptPunct("{")) {
            // Definition.
            enter();
            TypeId id;
            if (kind == TagKind::Enum) {
                id = parseEnumBody(name);
            } else {
                std::vector<StructMember> members = parseMemberList();
                id = kind == TagKind::Struct
                         ? tf_.getStruct(name, std::move(members))
                         : tf_.getUnion(name, std::move(members));
            }
            leave();
            if (id == kInvalidTypeId)
                fail(kw, "invalid " + kw.text + " definition");
            auto& tab = kind == TagKind::Struct   ? structs_
                        : kind == TagKind::Union ? unions_
                                                 : enums_;
            if (hasName) tab[name] = id;
            spec.type = id;
            spec.isTagLike = true;
            spec.tagName = name;
            if (emitTagDecl && hasName) {
                spec.tagDeclEmitted = true;
                emitDecl(CheaderDeclKind::Type, name, id);
            }
            return;
        }
        if (!hasName) {
            fail(peek(), std::string("expected ") + kw.text +
                              " tag name or '{'");
        }
        auto& tab = kind == TagKind::Struct   ? structs_
                    : kind == TagKind::Union ? unions_
                                             : enums_;
        const auto it = tab.find(name);
        if (it != tab.end()) {
            spec.type = it->second;
        } else {
            TypeId id;
            if (kind == TagKind::Struct)
                id = tf_.getIncompleteStruct(name);
            else if (kind == TagKind::Union)
                id = tf_.getIncompleteUnion(name);
            else
                id = tf_.getEnum(name, tf_.getInt(32, true));
            tab[name] = id;
            spec.type = id;
        }
        spec.isTagLike = true;
        spec.tagName = name;
    }

    Spec parseDeclSpecs(bool emitTagDecl) {
        Spec spec;
        // Scalar accumulator.
        unsigned longCount = 0;
        bool isShort = false, isInt = false, isChar = false, isVoid = false;
        bool isBool = false, isFloat = false, isDouble = false;
        bool is128 = false;
        int sign = 0;         // -1 unsigned, +1 signed, 0 unspecified
        bool sawScalar = false;

        for (;;) {
            const Token& t = peek();
            if (t.kind != TokKind::Ident) break;
            const std::string& s = t.text;
            if (isStorageClass(s) || isTypeQualifier(s)) {
                take();
                if (s == "_Noreturn") spec.noreturn = true;
                if (s == "_Atomic" && checkPunct("(")) {
                    take();
                    skipParens();
                }
                continue;
            }
            if (s == "struct" || s == "union" || s == "enum") {
                if (spec.type != kInvalidTypeId || sawScalar || sign != 0)
                    fail(t, "conflicting type specifiers");
                parseTagSpec(spec, emitTagDecl);
                continue;
            }
            if (s == "signed" || s == "unsigned") {
                if (spec.type != kInvalidTypeId || sawScalar)
                    fail(t, "conflicting type specifiers");
                const int sg = s == "signed" ? 1 : -1;
                if (sign != 0 && sign != sg)
                    fail(t, "conflicting signedness");
                sign = sg;
                sawScalar = true;
                take();
                continue;
            }
            if (!isScalarKeyword(s)) {
                // Typedef name?
                const auto it = typedefs_.find(s);
                if (it != typedefs_.end()) {
                    // A typedef-name may only continue the spec when the
                    // spec is still empty; once a scalar/tag spec exists
                    // the identifier is the declarator (e.g. `typedef
                    // unsigned int uint32_t;` where uint32_t is already a
                    // known typedef).
                    if (spec.type != kInvalidTypeId || sawScalar ||
                        sign != 0)
                        break;
                    take();
                    spec.type = it->second;
                    spec.isTagLike = true;
                    spec.tagName = s;
                    continue;
                }
                break;  // start of the declarator (or stray token)
            }
            // Scalar keyword: accumulate.
            if (spec.type != kInvalidTypeId)
                fail(t, "conflicting type specifiers");
            take();
            sawScalar = true;
            if (s == "void") isVoid = true;
            else if (s == "_Bool" || s == "bool") isBool = true;
            else if (s == "char") isChar = true;
            else if (s == "short") {
                if (longCount != 0) fail(t, "'long short' is not a type");
                isShort = true;
            } else if (s == "int") isInt = true;
            else if (s == "long") {
                if (isShort) fail(t, "'short long' is not a type");
                if (longCount >= 2) fail(t, "too many 'long' specifiers");
                ++longCount;
            } else if (s == "float") isFloat = true;
            else if (s == "double") isDouble = true;
            else if (s == "__int128") is128 = true;
        }

        if (spec.type != kInvalidTypeId) {
            // Tag/typedef spec: scalars must not combine.
            if (sawScalar || sign != 0)
                fail(peek(), "conflicting type specifiers");
            return spec;
        }
        if (!sawScalar && sign == 0) {
            // Lenient mode: an otherwise-unexplained identifier in
            // decl-specifier position must be a typedef-name we don't
            // know -> degrade to Opaque(tag).
            if (!opts_.strict && spec.type == kInvalidTypeId &&
                peek().kind == TokKind::Ident) {
                spec.type = tf_.getOpaque(peek().text);
                spec.isTagLike = true;
                spec.tagName = peek().text;
                take();
                return spec;
            }
            fail(peek(), "expected declaration specifiers");
        }

        // Classify the scalar combination.
        // `long` only implies the integer family when no float specifier
        // is present (`long double` is a single category).
        const bool intFamily =
            isChar || isShort || isInt ||
            (longCount != 0 && !isFloat && !isDouble) ||
            (sign != 0 && !isVoid && !isBool && !isFloat && !isDouble &&
             !is128);
        const int cats =
            static_cast<int>(isVoid) + static_cast<int>(isBool) +
            static_cast<int>(isFloat) + static_cast<int>(isDouble) +
            static_cast<int>(is128) + static_cast<int>(intFamily);
        if (cats > 1)
            fail(peek(), "invalid type specifier combination");

        if (isVoid) {
            spec.type = tf_.getVoid();
        } else if (isBool) {
            spec.type = tf_.getBool();
        } else if (isFloat || isDouble) {
            if (sign != 0)
                fail(peek(), "signedness on floating type");
            if (isFloat) {
                if (isDouble || longCount != 0 || isChar || isShort ||
                    isInt)
                    fail(peek(), "invalid floating specifier combination");
                spec.type = tf_.getFloat();
            } else {
                if (isChar || isShort || isInt || isFloat)
                    fail(peek(), "invalid floating specifier combination");
                if (longCount >= 1) {
                    if (longCount > 1)
                        fail(peek(), "'long long double' is not a type");
                    const uint32_t w = opts_.longDoubleBits;
                    if (w <= 64) spec.type = tf_.getDouble();
                    else spec.type = tf_.getLongDouble(w > 80 ? 128 : w);
                } else {
                    spec.type = tf_.getDouble();
                }
            }
        } else if (is128) {
            if (isChar || isShort || isInt || longCount != 0)
                fail(peek(), "invalid '__int128' combination");
            spec.type = tf_.getInt(128, sign != -1);
        } else {
            // Integer family.
            if (isChar && (isShort || isInt || longCount != 0))
                fail(peek(), "invalid 'char' combination");
            if (isShort && longCount != 0)
                fail(peek(), "'short long' is not a type");
            unsigned width;
            if (isShort) {
                width = 16;
            } else if (longCount == 0) {
                width = isChar ? 8 : 32;
            } else if (longCount == 1) {
                width = opts_.longBits;
            } else {
                width = 64;
            }
            spec.type = tf_.getInt(width, sign != -1);
        }
        return spec;
    }

    // -- enum bodies ---------------------------------------------------------

    // '{' consumed. Parses `ident ['=' const-expr] (',' ...)* '}'`.
    TypeId parseEnumBody(const std::string& name) {
        uint64_t cur = 0;
        bool haveCur = false;
        while (!checkPunct("}")) {
            if (atEnd()) fail(peek(), "unterminated enum body");
            const Token& idt = peek();
            if (idt.kind != TokKind::Ident)
                fail(idt, "expected enumerator name");
            take();
            const std::string ename = idt.text;
            uint64_t val = 0;
            bool haveVal = false;
            if (acceptPunct("=")) {
                if (tryConstExpr(val)) {
                    haveVal = true;
                } else if (opts_.strict) {
                    fail(peek(), "invalid enum constant expression");
                } else {
                    skipToCommaOrSemi();  // leave ',' / ';' / '}' for below
                }
            }
            cur = haveVal ? val : (haveCur ? cur + 1 : 0);
            haveCur = true;
            enumConsts_[ename] = cur;
            if (acceptPunct(",")) {
                if (checkPunct("}")) break;  // trailing comma
                continue;
            }
            expectPunct("}");
            return tf_.getEnum(name, tf_.getInt(32, true));
        }
        expectPunct("}");
        return tf_.getEnum(name, tf_.getInt(32, true));
    }

    // -- struct/union member lists -------------------------------------------

    std::vector<StructMember> parseMemberList() {
        // '{' consumed.
        std::vector<StructMember> members;
        // Simplified bitfield packing: consecutive bitfields share a
        // container sized/aligned to the declared type; a normal member
        // or `: 0` forces the next bitfield into a fresh container.
        uint64_t bitCursor = 0;  // absolute bit offset
        bool lastWasBitfield = false;
        bool forceNewContainer = false;
        uint64_t containerStart = 0;
        uint64_t containerBits = 0;
        uint64_t containerEnd = 0;

        auto alignUpBits = [](uint64_t v, uint64_t a) {
            if (a <= 1) return v;
            return (v + a - 1) / a * a;
        };

        while (!checkPunct("}")) {
            if (atEnd()) fail(peek(), "unterminated member list");
            if (acceptPunct(";")) continue;

            Spec spec = parseDeclSpecs(false);

            if (checkPunct(";")) {
                // Anonymous member: `struct { ... };` / `union { ... };`.
                take();
                const TypeId rt = tf_.resolve(spec.type);
                const TypeKind rk = tf_.kind(rt);
                if (rk == TypeKind::Struct || rk == TypeKind::Union) {
                    if (tf_.type(rt).forwardDeclared)
                        fail(peek(), "member has incomplete type");
                    StructMember m;
                    m.name = "";
                    m.type = spec.type;
                    const uint64_t align =
                        static_cast<uint64_t>(tf_.alignOf(spec.type, 64)) * 8;
                    const uint64_t off = alignUpBits(bitCursor, align);
                    bitCursor =
                        off + static_cast<uint64_t>(tf_.sizeOf(spec.type, 64)) * 8;
                    m.offsetBits = off;
                    lastWasBitfield = false;
                    members.push_back(std::move(m));
                } else if (opts_.strict) {
                    fail(peek(), "expected member declarator");
                }
                continue;
            }

            // Declarator list sharing this spec.
            for (;;) {
                ParsedDecl pd = parseDeclarator();
                // Members require a name unless an unnamed bitfield
                // (`unsigned : 3;`) follows — the declarator is then the
                // empty abstract form and ':' is next.
                if (pd.name.empty() && !checkPunct(":"))
                    fail(peek(), "expected member name");
                TypeId mtype = typeOf(pd.node, spec.type, spec.noreturn);
                const TypeId rm = tf_.resolve(mtype);
                const TypeKind mk = tf_.kind(rm);
                if (mk == TypeKind::Void || mk == TypeKind::FuncProto)
                    fail(peek(), "member has invalid type");
                if ((mk == TypeKind::Struct || mk == TypeKind::Union) &&
                    tf_.type(rm).forwardDeclared)
                    fail(peek(), "member has incomplete type");
                if (mk == TypeKind::Array &&
                    tf_.type(rm).arrayCount == kUnknownArrayCount)
                    fail(peek(), "member has incomplete array type");

                uint64_t bitWidth = 0;
                bool hasColon = false;
                if (acceptPunct(":")) {
                    hasColon = true;
                    if (!tryConstExpr(bitWidth)) {
                        if (opts_.strict)
                            fail(peek(), "invalid bitfield width");
                        // Lenient: skip the unresolvable width
                        // expression and drop this member.
                        skipToCommaOrSemi();
                        if (acceptPunct(",")) continue;
                        expectPunct(";");
                        break;
                    }
                }

                if (acceptPunct("=")) skipInitializer();

                if (hasColon && bitWidth == 0) {
                    // `: 0` — alignment directive, no member emitted.
                    forceNewContainer = true;
                } else {
                    StructMember m;
                    m.name = pd.name;
                    m.type = mtype;
                    if (hasColon) {
                        const TypeKind bk = mk;
                        // C11 allows _Bool, signed/unsigned int and
                        // implementation-defined integer types; we accept
                        // Int/Enum/Bool (Enum's underlying is integral).
                        if (bk != TypeKind::Int && bk != TypeKind::Enum &&
                            bk != TypeKind::Bool)
                            fail(peek(), "bitfield base must be integral");
                        const uint64_t unitBits =
                            static_cast<uint64_t>(tf_.sizeOf(mtype, 64)) * 8;
                        if (unitBits == 0)
                            fail(peek(), "bitfield base has unknown size");
                        const uint64_t abits =
                            static_cast<uint64_t>(tf_.alignOf(mtype, 64)) * 8;
                        if (forceNewContainer || !lastWasBitfield ||
                            bitCursor - containerStart + bitWidth >
                                containerBits) {
                            containerStart = alignUpBits(bitCursor, abits);
                            containerBits = unitBits;
                            bitCursor = containerStart;
                        }
                        if (bitWidth > containerBits)
                            fail(peek(), "bitfield width exceeds its type");
                        m.offsetBits = bitCursor;
                        m.bitWidth = static_cast<uint32_t>(bitWidth);
                        bitCursor += bitWidth;
                        containerEnd = containerStart + containerBits;
                        lastWasBitfield = true;
                        forceNewContainer = false;
                    } else {
                        if (lastWasBitfield) {
                            if (containerEnd > bitCursor)
                                bitCursor = containerEnd;
                            lastWasBitfield = false;
                        }
                        const uint64_t abits =
                            static_cast<uint64_t>(tf_.alignOf(mtype, 64)) * 8;
                        const uint64_t off = alignUpBits(bitCursor, abits);
                        const uint64_t span =
                            static_cast<uint64_t>(tf_.sizeOf(mtype, 64)) * 8;
                        m.offsetBits = off;
                        bitCursor = off + span;
                    }
                    members.push_back(std::move(m));
                }

                if (acceptPunct(",")) continue;
                expectPunct(";");
                break;
            }
        }
        expectPunct("}");
        return members;
    }

    // -- declarators ------------------------------------------------------------

    ParsedDecl parseDeclarator() {
        enter();
        ParsedDecl out;
        unsigned ptrs = 0;
        while (checkPunct("*")) {
            take();
            while (peek().kind == TokKind::Ident &&
                   isTypeQualifier(peek().text))
                take();
            ++ptrs;
        }

        std::unique_ptr<DNode> node;
        if (acceptPunct("(")) {
            ParsedDecl inner = parseDeclarator();
            out.name = inner.name;
            node = std::move(inner.node);
            expectPunct(")");
        } else if (peek().kind == TokKind::Ident) {
            const Token& idt = take();
            auto n = std::make_unique<DNode>();
            n->k = DNode::Ident;
            n->name = idt.text;
            out.name = idt.text;
            node = std::move(n);
        } else {
            // Abstract declarator: empty identifier; suffixes decide.
            auto n = std::make_unique<DNode>();
            n->k = DNode::Ident;
            node = std::move(n);
        }

        // Suffixes left to right; each new node wraps the current tree
        // (so the LAST suffix is innermost in typeOf's inward walk —
        // matching C's "first suffix is outermost" rule).
        for (;;) {
            if (checkPunct("[")) {
                take();
                uint64_t count = kUnknownArrayCount;
                if (checkPunct("]")) {
                    take();
                } else {
                    if (tryConstExpr(count)) {
                        // sized array
                    } else if (opts_.strict) {
                        fail(peek(), "invalid array bound");
                    } else {
                        count = kUnknownArrayCount;
                        skipToCloseBracket();
                    }
                    expectPunct("]");
                }
                auto n = std::make_unique<DNode>();
                n->k = DNode::Arr;
                n->count = count;
                n->child = std::move(node);
                node = std::move(n);
            } else if (checkPunct("(")) {
                take();
                ParamList pl = parseParamList();
                auto n = std::make_unique<DNode>();
                n->k = DNode::Func;
                n->params = std::move(pl.params);
                n->variadic = pl.variadic;
                n->child = std::move(node);
                node = std::move(n);
            } else {
                break;
            }
        }

        for (unsigned i = 0; i < ptrs; ++i) {
            auto n = std::make_unique<DNode>();
            n->k = DNode::Ptr;
            n->child = std::move(node);
            node = std::move(n);
        }
        out.node = std::move(node);
        leave();
        return out;
    }

    // Parameter list; '(' already consumed. Consumes ')'.
    ParamList parseParamList() {
        ParamList pl;
        if (acceptPunct(")")) return pl;  // `()` -> prototype with no params
        // `void` alone means no parameters.
        if (checkIdent("void") && peek(1).kind == TokKind::Punct &&
            peek(1).text == ")") {
            take();
            take();
            return pl;
        }
        for (;;) {
            if (acceptPunct("...")) {
                pl.variadic = true;
                expectPunct(")");
                break;
            }
            Spec pspec = parseDeclSpecs(false);
            ParsedDecl pd = parseDeclarator();
            TypeId pt = typeOf(pd.node, pspec.type, pspec.noreturn);
            pt = decayParam(pt);
            DParam p;
            p.name = pd.name;
            p.type = pt;
            pl.params.push_back(std::move(p));
            if (acceptPunct(",")) continue;
            expectPunct(")");
            break;
        }
        return pl;
    }

    // C parameter decay: `T a[]` -> `T*`, `T a[10]` -> `T*`, function
    // type -> pointer to function. Applied to resolved param types.
    TypeId decayParam(TypeId t) {
        const TypeId r = tf_.resolve(t);
        const TypeKind k = tf_.kind(r);
        if (k == TypeKind::Array) return tf_.getPointer(tf_.type(r).child);
        if (k == TypeKind::FuncProto) return tf_.getPointer(r);
        return t;
    }

    // -- type construction ------------------------------------------------------

    TypeId typeOf(const std::unique_ptr<DNode>& node, TypeId base,
                  bool noreturn) {
        switch (node->k) {
            case DNode::Ident:
                return base;
            case DNode::Ptr:
                return typeOf(node->child, tf_.getPointer(base), false);
            case DNode::Arr:
                return typeOf(node->child, tf_.getArray(base, node->count),
                              false);
            case DNode::Func: {
                std::vector<TypeId> pts;
                pts.reserve(node->params.size());
                for (const DParam& p : node->params) pts.push_back(p.type);
                // _Noreturn applies only when this declarator names the
                // function itself (its child is the identifier leaf).
                const bool nr = noreturn && node->child->k == DNode::Ident;
                const TypeId fp = tf_.getFuncProto(
                    base, std::move(pts), CallConv::Cdecl, node->variadic,
                    nr);
                return typeOf(node->child, fp, false);
            }
        }
        return kInvalidTypeId;
    }

    // -- external declarations ---------------------------------------------------

    void parseExternal() {
        while (acceptPunct(";")) {
        }
        if (atEnd()) return;

        const bool isTypedef = acceptIdent("typedef");
        Spec spec = parseDeclSpecs(true);

        if (checkPunct(";")) {
            take();
            // Tag-only declaration: `struct S;` / `enum E {...};` (the
            // definition already emitted its Type decl during spec parse).
            if (!spec.tagDeclEmitted && spec.isTagLike && !spec.tagName.empty())
                emitDecl(CheaderDeclKind::Type, spec.tagName, spec.type);
            return;
        }

        for (;;) {
            ParsedDecl pd = parseDeclarator();
            if (pd.name.empty()) fail(peek(), "expected declarator name");
            TypeId t = typeOf(pd.node, spec.type, spec.noreturn);

            if (acceptPunct("=")) skipInitializer();

            if (checkPunct("{")) {
                // Function body: keep the signature, skip the body.
                if (tf_.kind(t) != TypeKind::FuncProto &&
                    tf_.kind(tf_.resolve(t)) != TypeKind::FuncProto)
                    fail(peek(), "function body on non-function declarator");
                skipBraces();
                emitOne(isTypedef, pd.name, t);
                return;  // definitions have no trailing ';'
            }
            emitOne(isTypedef, pd.name, t);

            if (acceptPunct(",")) continue;
            expectPunct(";");
            return;
        }
    }

    void emitOne(bool isTypedef, const std::string& name, TypeId t) {
        if (isTypedef) {
            const TypeId td = tf_.getTypedef(name, t);
            typedefs_[name] = td;  // typedef names enter the C identifier namespace
            emitDecl(CheaderDeclKind::Type, name, td);
        } else if (tf_.kind(t) == TypeKind::FuncProto) {
            emitDecl(CheaderDeclKind::Func, name, t);
        } else {
            emitDecl(CheaderDeclKind::Var, name, t);
        }
    }
};

// Builtin typedef set shared by seedStandardCTypedefs() and the parser's
// predefinedTypes option. When `names` is non-null it also records
// name -> Typedef TypeId for specifier lookup.
void seedTypedefsInto(TypeFactory& tf,
                      std::unordered_map<std::string, TypeId>* names) {
    auto td = [&](const char* name, TypeId target) {
        const TypeId id = tf.getTypedef(name, target);
        if (names) (*names)[name] = id;
    };
    const TypeId i8 = tf.getInt(8, true);
    const TypeId i16 = tf.getInt(16, true);
    const TypeId i32 = tf.getInt(32, true);
    const TypeId i64 = tf.getInt(64, true);
    const TypeId u8 = tf.getInt(8, false);
    const TypeId u16 = tf.getInt(16, false);
    const TypeId u32 = tf.getInt(32, false);
    const TypeId u64 = tf.getInt(64, false);
    // stdint.h exact-width types.
    td("int8_t", i8);
    td("int16_t", i16);
    td("int32_t", i32);
    td("int64_t", i64);
    td("uint8_t", u8);
    td("uint16_t", u16);
    td("uint32_t", u32);
    td("uint64_t", u64);
    // stdint.h extreme-width (LP64 approximation: intmax is 64-bit).
    td("intmax_t", i64);
    td("uintmax_t", u64);
    // stddef.h / common POSIX.
    td("size_t", u64);
    td("ptrdiff_t", i64);
    td("intptr_t", i64);
    td("uintptr_t", u64);
    td("ssize_t", i64);
}

}  // namespace

void seedStandardCTypedefs(TypeFactory& tf) {
    seedTypedefsInto(tf, nullptr);
}

Result<CheaderResult> parseCHeader(std::string_view text, TypeFactory& tf,
                                   const ParseOptions& options) {
    try {
        if (text.size() > options.maxInputBytes)
            return Result<CheaderResult>::failure(
                "input too large (maxInputBytes exceeded)");
        const std::string cleaned = preprocess(text);
        std::vector<Token> toks = Lexer(cleaned).run();

        CheaderResult result;
        Parser parser(toks, tf, options, result);
        parser.seedTypedefs(options.predefinedTypes);
        parser.run();
        return Result<CheaderResult>::success(std::move(result));
    } catch (const ParseError& e) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "line %u, col %u: ", e.line, e.col);
        return Result<CheaderResult>::failure(std::string(buf) + e.msg);
    } catch (...) {
        return Result<CheaderResult>::failure("internal parser error");
    }
}

}  // namespace dc
