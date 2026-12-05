// dc_sleigh parser + pattern matcher — see include/dc/sleigh.hpp for the
// grammar, matching model, and honest v1 scope notes.
//
// The parser is a small hand-rolled recursive-descent line parser. The
// grammar is line-oriented: every construct fits on one line except
// `define token { ... }` and `define pattern { ... }` bodies, whose
// items are also one-per-line. Anything outside the documented subset
// produces a line-numbered Result::failure — never an exception, never
// a crash on malformed input.

#include "dc/sleigh.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc::sleigh {
namespace {
namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Lexer helpers
// ---------------------------------------------------------------------------

struct Line {
    size_t number = 0;   // 1-based source line
    std::string text;    // comment-stripped, trimmed
    std::string file;    // source label ("" for anonymous in-memory text)
};

// Split text into lines, strip '#' and '//' comments, trim whitespace.
// Blank lines are kept (line numbers matter for diagnostics) but marked
// by empty text.
std::vector<Line> lexLines(std::string_view src) {
    std::vector<Line> out;
    size_t pos = 0;
    size_t lineNo = 1;
    while (pos <= src.size()) {
        size_t end = src.find('\n', pos);
        if (end == std::string_view::npos) end = src.size();
        std::string_view raw = src.substr(pos, end - pos);
        // Strip comments: '#' anywhere, '//' anywhere. Neither can appear
        // inside a name or number in this grammar.
        size_t hash = raw.find('#');
        size_t slash = raw.find("//");
        size_t cut = std::string_view::npos;
        if (hash != std::string_view::npos) cut = hash;
        if (slash != std::string_view::npos && slash < cut) cut = slash;
        if (cut != std::string_view::npos) raw = raw.substr(0, cut);
        // Trim.
        size_t b = raw.find_first_not_of(" \t\r");
        size_t e = raw.find_last_not_of(" \t\r");
        std::string text;
        if (b != std::string_view::npos)
            text = std::string(raw.substr(b, e - b + 1));
        out.push_back({lineNo, std::move(text)});
        if (end == src.size()) break;
        pos = end + 1;
        ++lineNo;
    }
    return out;
}

// Split one line into whitespace-separated tokens, treating '{', '}',
// '=', ':' as standalone tokens even when glued to neighbours
// (e.g. "size=4{" -> "size", "=", "4", "{").
std::vector<std::string> splitTokens(const std::string& line) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < line.size()) {
        char c = line[i];
        if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
        if (c == '{' || c == '}' || c == '=' || c == ':') {
            out.emplace_back(1, c);
            ++i;
            continue;
        }
        size_t j = i;
        while (j < line.size()) {
            char d = line[j];
            if (std::isspace(static_cast<unsigned char>(d)) || d == '{' ||
                d == '}' || d == '=' || d == ':')
                break;
            ++j;
        }
        out.push_back(line.substr(i, j - i));
        i = j;
    }
    return out;
}

bool isNameStart(char c) {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}
bool isNameChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' ||
           c == '.';
}

bool validName(const std::string& s) {
    if (s.empty() || !isNameStart(s[0])) return false;
    for (char c : s)
        if (!isNameChar(c)) return false;
    return true;
}

// Strip one pair of surrounding double quotes ("name" -> name). SLEIGH
// STRING tokens may be quoted; register/space names in practice are not,
// but the grammar allows it.
std::string unquote(const std::string& s) {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
        return s.substr(1, s.size() - 2);
    return s;
}

// Tokenize a ';'-terminated define statement (space/register/context/
// attach): like splitTokens but also splits '[', ']', '(', ')', ',' and
// is quote-aware so "a b" stays one token.
std::vector<std::string> splitStmtTokens(const std::string& s) {
    std::vector<std::string> out;
    size_t i = 0;
    auto isPunct = [](char c) {
        return c == '[' || c == ']' || c == '(' || c == ')' || c == ',' ||
               c == '{' || c == '}' || c == '=' || c == ':' || c == ';';
    };
    while (i < s.size()) {
        char c = s[i];
        if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
        if (isPunct(c)) {
            out.emplace_back(1, c);
            ++i;
            continue;
        }
        if (c == '"') {
            size_t j = i + 1;
            while (j < s.size() && s[j] != '"') ++j;
            if (j >= s.size()) {
                out.push_back(s.substr(i));  // unterminated quote: keep raw
                i = s.size();
            } else {
                out.push_back(s.substr(i, j - i + 1));
                i = j + 1;
            }
            continue;
        }
        size_t j = i;
        while (j < s.size()) {
            char d = s[j];
            if (std::isspace(static_cast<unsigned char>(d)) || isPunct(d) ||
                d == '"')
                break;
            ++j;
        }
        out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

// Parse decimal / 0x-hex / 0b-binary unsigned integer. Rejects signs,
// empty strings, and trailing junk.
bool parseUint(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    int base = 10;
    size_t i = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        i = 2;
    } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
        base = 2;
        i = 2;
    }
    if (i == s.size()) return false;
    uint64_t v = 0;
    for (; i < s.size(); ++i) {
        char c = s[i];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        if (d >= base) return false;
        // Overflow guard: v*base+d must not wrap.
        if (v > (UINT64_MAX - static_cast<uint64_t>(d)) / base)
            return false;
        v = v * base + static_cast<uint64_t>(d);
    }
    out = v;
    return true;
}

std::string errAt(size_t line, const std::string& msg) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "line %zu: ", line);
    return std::string(buf) + msg;
}

// Location string honouring the per-line file label (set when the line
// came from an .include'd file or a parseSleighSpecFile input).
std::string locOf(const Line& ln) {
    if (ln.file.empty()) return errAt(ln.number, "");
    return ln.file + ":" + std::to_string(ln.number) + ": ";
}
std::string errAtLine(const Line& ln, const std::string& msg) {
    return locOf(ln) + msg;
}
std::string errAtLoc(const std::string& file, size_t line,
                     const std::string& msg) {
    if (file.empty()) return errAt(line, msg);
    return file + ":" + std::to_string(line) + ": " + msg;
}

// ---------------------------------------------------------------------------
// .include / .sinc loader
// ---------------------------------------------------------------------------
//
// `.include "name.sinc"` lines are expanded BEFORE parsing: the included
// file's lines are lexed (comments stripped) and spliced into the line
// stream with their own file label, so diagnostics inside includes read
// "path/file.sinc:N: msg". Resolution: a relative name resolves against
// the directory of the file that contains the directive; an absolute
// path is used as-is. Bounds: depth <= 16, per-file size <= 8 MiB,
// include-stack cycle detection, and a 4k-entry include stack guard.

// Returns a diagnostic when `text` is not a text SLEIGH spec: a
// compiled .sla binary (Ghidra sla output starts with the bytes "sla"
// followed by a small format-version byte — SlaFormat.writeSlaHeader),
// an ELF object (e.g. someone pointing --sleigh at a binary/image), or
// any blob containing NUL bytes (text specs never do). Empty string =
// plausibly a text spec; real grammar errors are left to the parser.
std::string binarySpecReason(std::string_view text) {
    if (text.size() >= 4 && text[0] == 's' && text[1] == 'l' &&
        text[2] == 'a' && text[3] >= 1 && text[3] <= 8) {
        return "file is a compiled .sla spec (Ghidra 'sla' compiler "
               "output) — only .slaspec/.sinc SOURCE specs are "
               "supported; recompile or locate the .slaspec/.pspec "
               "source instead";
    }
    if (text.size() >= 4 && text[0] == '\x7f' && text[1] == 'E' &&
        text[2] == 'L' && text[3] == 'F') {
        return "file is an ELF binary, not a SLEIGH spec — --sleigh "
               "takes a .slaspec/.sinc text spec (the INPUT image is "
               "the --image operand)";
    }
    const size_t probe = text.size() < 4096 ? text.size() : 4096;
    for (size_t i = 0; i < probe; ++i) {
        if (text[i] == '\0') {
            return "file contains NUL bytes — binary content, not a "
                   "text .slaspec/.sinc spec";
        }
    }
    return {};
}

constexpr size_t kMaxIncludeDepth = 16;
constexpr uint64_t kMaxIncludeFileBytes = 8ull << 20;
constexpr size_t kMaxIncludeStack = 4096;

struct IncludeLoader {
    // baseDir resolves `.include` names found in `text`; fileLabel is the
    // diagnostic label stamped on every emitted line.
    bool load(std::string_view text, const std::string& baseDir,
              const std::string& fileLabel, int depth,
              std::vector<Line>& out, std::string& err) {
        // Binary guard: compiled .sla output, ELF objects, and other
        // non-text blobs get a named diagnostic instead of being lexed
        // into garbage "line N" parse errors. Runs for the root spec
        // AND every .include'd file (recursion re-enters here).
        if (const std::string why = binarySpecReason(text); !why.empty()) {
            err = errAtLoc(fileLabel, 0, why);
            return false;
        }
        if (depth > static_cast<int>(kMaxIncludeDepth)) {
            err = errAtLoc(fileLabel, 0,
                           "include depth exceeds " +
                               std::to_string(kMaxIncludeDepth));
            return false;
        }
        std::vector<Line> lines = lexLines(text);
        for (const Line& ln : lines) {
            // '.include "f"' and '@include "f"' are equivalent (real
            // specs use both spellings). Both keywords are 8 chars, so
            // substr(8) works for either.
            if (ln.text == ".include" || ln.text == "@include" ||
                ((ln.text.size() > 8) &&
                 (ln.text.compare(0, 8, ".include") == 0 ||
                  ln.text.compare(0, 8, "@include") == 0) &&
                 std::isspace(static_cast<unsigned char>(ln.text[8])))) {
                std::string name = ln.text.substr(8);
                // Trim + strip surrounding quotes.
                size_t b = name.find_first_not_of(" \t");
                size_t e = name.find_last_not_of(" \t");
                if (b == std::string::npos) {
                    err = errAtLine(ln, "'.include' needs a file name");
                    return false;
                }
                name = name.substr(b, e - b + 1);
                name.erase(std::remove(name.begin(), name.end(), '"'),
                           name.end());
                name.erase(std::remove(name.begin(), name.end(), '\''),
                           name.end());
                if (name.empty()) {
                    err = errAtLine(ln, "'.include' needs a file name");
                    return false;
                }
                fs::path inc(name);
                fs::path resolved;
                if (inc.is_absolute()) {
                    resolved = inc;
                } else {
                    if (baseDir.empty()) {
                        err = errAtLine(
                            ln, "cannot resolve '.include \"" + name +
                                    "\": no base directory (use "
                                    "parseSleighSpecWithDir/File)");
                        return false;
                    }
                    resolved = fs::path(baseDir) / inc;
                }
                std::string key;
                std::error_code ec;
                key = fs::absolute(resolved, ec).lexically_normal()
                          .generic_string();
                if (ec) key = resolved.generic_string();
                if (stack_.count(key)) {
                    err = errAtLine(ln, "include cycle at '" + name + "'");
                    return false;
                }
                if (stack_.size() >= kMaxIncludeStack) {
                    err = errAtLine(ln, "too many nested includes");
                    return false;
                }
                // Read the file (bounded).
                std::ifstream f(resolved, std::ios::binary | std::ios::ate);
                if (!f) {
                    err = errAtLine(ln, "cannot open include '" + name +
                                           "' (resolved '" +
                                           resolved.generic_string() + "')");
                    return false;
                }
                std::streamoff sz = f.tellg();
                if (sz < 0 || static_cast<uint64_t>(sz) > kMaxIncludeFileBytes) {
                    err = errAtLine(ln, "include '" + name +
                                           "' exceeds size limit");
                    return false;
                }
                std::string content(static_cast<size_t>(sz), '\0');
                f.seekg(0);
                f.read(content.data(), sz);
                if (!f) {
                    err = errAtLine(ln, "failed reading include '" + name +
                                           "'");
                    return false;
                }
                // Recurse: the included file's own directory becomes the
                // base for ITS includes; its lines are labelled with the
                // resolved path.
                stack_.insert(key);
                fs::path subBase = resolved.parent_path();
                std::string subLabel = resolved.generic_string();
                bool ok = load(content, subBase.generic_string(), subLabel,
                               depth + 1, out, err);
                stack_.erase(key);
                if (!ok) {
                    // Annotate which include chain failed.
                    err = errAtLine(ln, "while including '" + name + "': ") +
                          err;
                    return false;
                }
                continue;
            }
            Line copy = ln;
            copy.file = fileLabel;
            out.push_back(std::move(copy));
        }
        return true;
    }

private:
    std::unordered_set<std::string> stack_;
};

// ---------------------------------------------------------------------------
// Macro constant expressions ('define NAME = <constexpr>')
// ---------------------------------------------------------------------------
//
// constexpr grammar (recursive descent, all uint64 wrap-free checked):
//   expr    := term (('+'|'-') term)*
//   term    := factor (('*'|'/'|'%'|'<<'|'>>') factor)*
//   factor  := number | NAME | '(' expr ')' | '-' factor | '~' factor
// Division/modulo by zero and shift counts >= 64 are errors. Names must
// already be defined macros (single-pass order for 'define'; '@define'
// behaves identically). Results are stored as uint64.

struct MacroParser {
    explicit MacroParser(std::string_view s,
                         const std::unordered_map<std::string, uint64_t>& m,
                         const Line& ln)
        : s_(s), macros_(m), ln_(ln) {}

    bool run(uint64_t& out, std::string& err) {
        uint64_t v;
        if (!expr(v, err)) return false;
        skipWs();
        if (pos_ != s_.size()) {
            err = errAtLine(ln_, "trailing tokens in constant expression");
            return false;
        }
        out = v;
        return true;
    }

private:
    std::string_view s_;
    const std::unordered_map<std::string, uint64_t>& macros_;
    const Line& ln_;
    size_t pos_ = 0;

    void skipWs() {
        while (pos_ < s_.size() &&
               std::isspace(static_cast<unsigned char>(s_[pos_])))
            ++pos_;
    }
    bool eat(char c) {
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == c) { ++pos_; return true; }
        return false;
    }
    bool eatOp(std::string_view op) {
        skipWs();
        if (s_.substr(pos_, op.size()) == op) {
            pos_ += op.size();
            return true;
        }
        return false;
    }
    bool number(uint64_t& v) {
        skipWs();
        size_t start = pos_;
        while (pos_ < s_.size() &&
               !std::isspace(static_cast<unsigned char>(s_[pos_])) &&
               s_[pos_] != '+' && s_[pos_] != '-' && s_[pos_] != '*' &&
               s_[pos_] != '/' && s_[pos_] != '%' && s_[pos_] != '(' &&
               s_[pos_] != ')' && s_[pos_] != '<' && s_[pos_] != '>' &&
               s_[pos_] != '&' && s_[pos_] != '|' && s_[pos_] != '^' &&
               s_[pos_] != '~')
            ++pos_;
        std::string tok(s_.substr(start, pos_ - start));
        if (tok.empty()) return false;
        if (!parseUint(tok, v)) {
            pos_ = start;  // let the caller try a different production
            return false;
        }
        return true;
    }
    bool name(std::string& out) {
        skipWs();
        size_t start = pos_;
        if (pos_ >= s_.size() || !isNameStart(s_[pos_])) return false;
        while (pos_ < s_.size() && isNameChar(s_[pos_])) ++pos_;
        out = std::string(s_.substr(start, pos_ - start));
        return true;
    }
    bool expr(uint64_t& v, std::string& err);
    bool term(uint64_t& v, std::string& err);
    bool factor(uint64_t& v, std::string& err);
};

inline bool MacroParser::expr(uint64_t& v, std::string& err) {
    if (!term(v, err)) return false;
    for (;;) {
        if (eatOp("+")) {
            uint64_t r;
            if (!term(r, err)) return false;
            if (v > UINT64_MAX - r) {
                err = errAtLine(ln_, "constant expression overflows");
                return false;
            }
            v += r;
        } else if (eatOp("-")) {
            uint64_t r;
            if (!term(r, err)) return false;
            if (v < r) {
                err = errAtLine(ln_, "constant expression underflows");
                return false;
            }
            v -= r;
        } else {
            return true;
        }
    }
}

inline bool MacroParser::term(uint64_t& v, std::string& err) {
    if (!factor(v, err)) return false;
    for (;;) {
        if (eatOp("<<") || eatOp(">>")) {
            // Rewind is not possible; determine which matched by peeking.
            // eatOp consumed it; detect direction from the char before pos.
            // Simpler: handled below via lastOp — see note.
            // (Handled by checking s_[pos_-2].)
            bool isShl = s_[pos_ - 2] == '<';
            uint64_t r;
            if (!factor(r, err)) return false;
            if (r >= 64) {
                err = errAtLine(ln_, "shift count must be < 64");
                return false;
            }
            v = isShl ? (v << r) : (v >> r);
        } else if (eatOp("*")) {
            uint64_t r;
            if (!factor(r, err)) return false;
            if (r != 0 && v > UINT64_MAX / r) {
                err = errAtLine(ln_, "constant expression overflows");
                return false;
            }
            v *= r;
        } else if (eatOp("/")) {
            uint64_t r;
            if (!factor(r, err)) return false;
            if (r == 0) {
                err = errAtLine(ln_, "division by zero in constant "
                                      "expression");
                return false;
            }
            v /= r;
        } else if (eatOp("%")) {
            uint64_t r;
            if (!factor(r, err)) return false;
            if (r == 0) {
                err = errAtLine(ln_, "modulo by zero in constant "
                                      "expression");
                return false;
            }
            v %= r;
        } else if (eatOp("&")) {
            uint64_t r;
            if (!factor(r, err)) return false;
            v &= r;
        } else if (eatOp("|")) {
            uint64_t r;
            if (!factor(r, err)) return false;
            v |= r;
        } else if (eatOp("^")) {
            uint64_t r;
            if (!factor(r, err)) return false;
            v ^= r;
        } else {
            return true;
        }
    }
}

inline bool MacroParser::factor(uint64_t& v, std::string& err) {
    skipWs();
    if (eat('(')) {
        if (!expr(v, err)) return false;
        if (!eat(')')) {
            err = errAtLine(ln_, "missing ')' in constant expression");
            return false;
        }
        return true;
    }
    if (eat('-')) {
        uint64_t r;
        if (!factor(r, err)) return false;
        // Two's-complement negate: only defined for values that fit —
        // we allow wrap to UINT64_MAX+1-v? Reject instead: constants
        // are unsigned; unary minus is only useful via '~'. Keep it
        // simple and reject.
        err = errAtLine(ln_, "unary '-' not supported in constant "
                              "expressions (use '~' or parentheses)");
        (void)r;
        return false;
    }
    if (eat('~')) {
        uint64_t r;
        if (!factor(r, err)) return false;
        v = ~r;
        return true;
    }
    uint64_t num;
    if (number(num)) { v = num; return true; }
    std::string n;
    if (name(n)) {
        auto it = macros_.find(n);
        if (it == macros_.end()) {
            err = errAtLine(ln_, "unknown name '" + n +
                                   "' in constant expression");
            return false;
        }
        v = it->second;
        return true;
    }
    err = errAtLine(ln_, "expected number, name, or '(' in constant "
                              "expression");
    return false;
}

// ---------------------------------------------------------------------------
// p-code op-name table + define-keyword guard
// ---------------------------------------------------------------------------

std::string toUpperAscii(std::string s) {
    for (auto& ch : s)
        ch = static_cast<char>(
            std::toupper(static_cast<unsigned char>(ch)));
    return s;
}

// `define` keys that are grammar keywords or real .slaspec constructs we
// deliberately reject — they must NOT be silently accepted as macro
// names ('define space = ...' should error, not create a macro).
bool isDefineKeyword(const std::string& key) {
    static const std::set<std::string> kKeywords = {
        "endian",   "alignment", "addrsize", "token",   "pattern",
        "constructor", "space",  "register", "variables", "context",
        "asm",      "sinc",     "include",  "define",  "bitrange",
        "pcodeop",  "delay_slot",
    };
    return kKeywords.count(key) != 0;
}

// p-code op name -> POp. Case-insensitive on input; unknown names yield
// POp::Unknown (kept in PExpr::opName for lift-time diagnostics).
POp pOpFromName(const std::string& name) {
    const std::string u = toUpperAscii(name);
    static const std::unordered_map<std::string, POp> kOps = {
        {"COPY", POp::Copy},           {"LOAD", POp::Load},
        {"STORE", POp::Store},         {"INT_ADD", POp::IntAdd},
        {"INT_SUB", POp::IntSub},      {"INT_MULT", POp::IntMult},
        {"INT_DIV", POp::IntDiv},      {"INT_SDIV", POp::IntSDiv},
        {"INT_REM", POp::IntRem},      {"INT_SREM", POp::IntSRem},
        {"INT_NEGATE", POp::IntNegate},{"INT_NOT", POp::IntNot},
        {"INT_AND", POp::IntAnd},      {"INT_OR", POp::IntOr},
        {"INT_XOR", POp::IntXor},
        {"INT_EQUAL", POp::IntEqual},  {"INT_NOTEQUAL", POp::IntNotEqual},
        {"INT_LESS", POp::IntLess},    {"INT_SLESS", POp::IntSLess},
        {"INT_LESSEQUAL", POp::IntLessEqual},
        {"INT_SLESSEQUAL", POp::IntSLessEqual},
        {"INT_ZEXT", POp::IntZExt},    {"INT_SEXT", POp::IntSExt},
        {"INT_LEFT", POp::IntLeft},    {"INT_RIGHT", POp::IntRight},
        {"INT_SRIGHT", POp::IntSRight},
        {"INT_CARRY", POp::IntCarry},  {"INT_SCARRY", POp::IntSCarry},
        {"INT_SBORROW", POp::IntSBorrow},
        {"INT_2COMP", POp::Int2Comp},
        {"POPCOUNT", POp::PopCount},   {"LZCOUNT", POp::LZCount},
        {"PIECE", POp::Piece},         {"SUBPIECE", POp::SubPiece},
        {"INT2FLOAT", POp::Int2Float}, {"FLOAT2FLOAT", POp::Float2Float},
        {"TRUNC", POp::Trunc},
        {"FLOAT_ADD", POp::FloatAdd},  {"FLOAT_SUB", POp::FloatSub},
        {"FLOAT_MULT", POp::FloatMult},{"FLOAT_DIV", POp::FloatDiv},
        {"FLOAT_NEG", POp::FloatNeg},  {"FLOAT_ABS", POp::FloatAbs},
        {"FLOAT_SQRT", POp::FloatSqrt},
        // dc-sleigh subset extensions (NOT real p-code ops): min/max
        // and fp-classify — see the POp note in sleigh.hpp.
        {"FLOAT_MIN", POp::FloatMin},  {"FLOAT_MAX", POp::FloatMax},
        {"FLOAT_CLASS", POp::FloatClass},
        {"FLOAT_EQUAL", POp::FloatEqual},
        {"FLOAT_NOTEQUAL", POp::FloatNotEqual},
        {"FLOAT_LESS", POp::FloatLess},
        {"FLOAT_LESSEQUAL", POp::FloatLessEqual},
        {"FLOAT_NAN", POp::FloatNan},
        // dc-sleigh subset extensions (NOT real p-code ops): raw
        // IEEE-754 bit-reinterpret moves — see the POp note in sleigh.hpp.
        {"FMV_XW", POp::FmvXW},      {"FMV_WX", POp::FmvWX},
        // dc-sleigh subset extension (NOT a real p-code op): 64-bit
        // int->double bit move — see the POp note in sleigh.hpp.
        {"FMV_DX", POp::FmvDX},
        // dc-sleigh subset extension (NOT a real p-code op): double->
        // int64 bit move — see the POp note in sleigh.hpp.
        {"FMV_XD", POp::FmvXD},
        // dc-sleigh subset extensions (NOT real p-code ops):
        // FP-domain round-to-integral on double operands — see the
        // POp note in sleigh.hpp.
        {"FLOAT_RINT", POp::FloatRint},   {"FLOAT_RINTZ", POp::FloatRintZ},
        {"FLOAT_RINTP", POp::FloatRintP}, {"FLOAT_RINTM", POp::FloatRintM},
        // dc-sleigh subset extensions (NOT real p-code ops): IEEE-754
        // copysign family on float-valued operands — see the POp note.
        {"FLOAT_SGNJ", POp::FloatSgnj},
        {"FLOAT_SGNJN", POp::FloatSgnjn},
        {"FLOAT_SGNJX", POp::FloatSgnjx},
        // dc-sleigh subset extension (NOT a real p-code op): fused
        // multiply-add -> IR Fma node — see the POp note in sleigh.hpp.
        {"FLOAT_FMA", POp::FloatFma},
        // dc-sleigh subset extension (NOT a real p-code op): ternary
        // select -> IR Select node — see the POp note in sleigh.hpp.
        {"SELECT", POp::Select},
        {"BOOL_AND", POp::BoolAnd},    {"BOOL_OR", POp::BoolOr},
        {"BOOL_XOR", POp::BoolXor},    {"BOOL_NEGATE", POp::BoolNegate},
        {"BRANCH", POp::Branch},       {"CALL", POp::Call},
        {"CALLIND", POp::CallInd},     {"RETURN", POp::Return},
        // Statement-only forms: mapped so an expr-position use reports
        // "cannot appear in expression position" instead of Unknown.
        {"CCALL", POp::Call},          {"CCALLIND", POp::CallInd},
        // dc-sleigh subset extensions (NOT real p-code ops): 32-bit
        // integer product-high and byte-reverse — see the POp note in
        // sleigh.hpp.
        {"INT_MULH", POp::IntMulH},    {"INT_MULHU", POp::IntMulHU},
        {"INT_REV8", POp::IntRev8},
    };
    auto it = kOps.find(u);
    return it == kOps.end() ? POp::Unknown : it->second;
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

class Parser {
public:
    explicit Parser(std::vector<Line> lines) : lines_(std::move(lines)) {}

    Result<SleighSpec> run() {
        SleighSpec spec;
        spec_ = &spec;  // register/space/context parsers mutate directly
        macros_ = &spec.macros;  // single-pass: macros usable after define
        // v5: Makefile-style preprocessing (@define/@ifdef family/
        // $(...) expansion) runs over the flattened post-include line
        // stream before any construct is parsed.
        {
            auto pr = preprocess();
            if (!pr.ok) return Result<SleighSpec>::failure(pr.error);
        }
        std::set<std::string> tokenNames;
        std::set<std::string> patternNames;
        std::set<std::string> ctorNames;

        size_t i = 0;
        while (i < lines_.size()) {
            const Line& ln = lines_[i];
            if (ln.text.empty()) { ++i; continue; }
            auto toks = splitTokens(ln.text);
            if (toks.empty()) { ++i; continue; }
            // Real .slaspec statements end with ';' — tolerate a trailing
            // ';' glued to the last token ("define endian=little;").
            // Statement-form parsers (space/register/context/attach)
            // re-read the raw line via collectStatement, so this only
            // affects scalar defines and dispatch.
            if (toks.size() >= 2) {
                std::string& last = toks.back();
                while (!last.empty() && last.back() == ';') last.pop_back();
                if (last.empty()) toks.pop_back();
            }

            const std::string& kw = toks[0];
            if (kw == "@define") {
                // @define <NAME> = <constexpr>  (single-line form only)
                auto r = parseMacroDef(ln, toks, 1, spec);
                if (!r.ok) return Result<SleighSpec>::failure(r.error);
            } else if (kw == "define") {
                if (toks.size() < 2) return fail(ln, "'define' needs a key");
                const std::string& key = toks[1];
                if (key == "endian") {
                    // define endian = little|big   (also allow 'define endian little')
                    std::string val;
                    if (toks.size() == 4 && toks[2] == "=") {
                        val = toks[3];
                    } else if (toks.size() == 3 && toks[2] != "=") {
                        val = toks[2];
                    } else {
                        return fail(ln,
                                    "expected 'define endian = little|big'");
                    }
                    if (val == "little") spec.bigEndian = false;
                    else if (val == "big") spec.bigEndian = true;
                    else return fail(ln,
                                     "endian must be 'little' or 'big'");
                } else if (key == "alignment" || key == "addrsize") {
                    std::string numTok;
                    if (toks.size() == 4 && toks[2] == "=") numTok = toks[3];
                    else if (toks.size() == 3 && toks[2] != "=") numTok = toks[2];
                    else
                        return fail(ln,
                                    "expected 'define " + key + " = <int>'");
                    uint64_t v;
                    if (!parseUint(numTok, v) || v == 0 || v > 4096)
                        return fail(ln, key + " must be a positive integer");
                    if (key == "alignment") {
                        if (v & (v - 1))
                            return fail(ln, "alignment must be a power of two");
                        spec.alignment = static_cast<uint32_t>(v);
                    } else {
                        if (v != 32 && v != 64)
                            return fail(ln, "addrsize must be 32 or 64");
                        spec.addrBits = static_cast<uint32_t>(v);
                    }
                } else if (key == "delay_slot") {
                    // define delay_slot = <bytes>  — v11: the ISA executes
                    // the insn after a control-flow insn before the
                    // transfer (MIPS32 delay slots). Value = delay region
                    // size in bytes; validated >= largest token post-parse.
                    std::string numTok;
                    if (toks.size() == 4 && toks[2] == "=") numTok = toks[3];
                    else if (toks.size() == 3 && toks[2] != "=") numTok = toks[2];
                    else
                        return fail(ln,
                                    "expected 'define delay_slot = <bytes>'");
                    uint64_t v;
                    if (!parseUint(numTok, v) || v == 0 || v > 4096)
                        return fail(ln,
                                    "delay_slot must be a positive integer");
                    spec.delaySlotBytes = static_cast<uint32_t>(v);
                } else if (key == "token") {
                    auto r = parseToken(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    TokenDef t = std::move(r.value);
                    if (!tokenNames.insert(t.name).second)
                        return fail(ln, "duplicate token '" + t.name + "'");
                    spec.tokens.push_back(std::move(t));
                    i = next_;
                    continue;
                } else if (key == "pattern") {
                    auto r = parsePattern(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    InsnPattern p = std::move(r.value);
                    p.file = ln.file;
                    if (!patternNames.insert(p.name).second)
                        return fail(ln,
                                    "duplicate pattern '" + p.name + "'");
                    spec.patterns.push_back(std::move(p));
                    i = next_;
                    continue;
                } else if (key == "constructor") {
                    auto r = parseConstructor(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    ConstructorDef c = std::move(r.value);
                    c.file = ln.file;
                    if (!ctorNames.insert(c.name).second)
                        return fail(ln, "duplicate constructor '" + c.name +
                                           "'");
                    spec.constructors.push_back(std::move(c));
                    i = next_;
                    continue;
                } else if (key == "space") {
                    // define space <name> [attrs] ;  (';' required, may
                    // span lines — real SLEIGH statement form)
                    auto r = parseSpaceDef(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    i = next_;
                    continue;
                } else if (key == "context") {
                    auto r = parseContextDef(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    i = next_;
                    continue;
                } else if (key == "bitrange") {
                    // define bitrange name=reg[lo,size] ... ;
                    auto r = parseBitrangeDef(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    i = next_;
                    continue;
                } else if (key == "pcodeop") {
                    // define pcodeop name [name ...] ;
                    auto r = parsePcodeopDef(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    i = next_;
                    continue;
                } else if (toks.size() >= 4 && toks[2] == "offset" &&
                           toks[3] == "=") {
                    // define <spaceName> offset=<n> size=<n> <names> ;
                    // — varnode ("register") declarations. `register` here
                    // is the SPACE named "register", not a keyword.
                    auto r = parseRegisterDef(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    i = next_;
                    continue;
                } else if (toks.size() >= 4 && toks[2] == "=" &&
                           validName(key) && !isDefineKeyword(key)) {
                    // define <NAME> = <constexpr>  — macro constant.
                    // NAME is toks[1]; '=' is toks[2]; expr is toks[3..].
                    auto r = parseMacroDef(ln, toks, 1, spec);
                    if (!r.ok) return Result<SleighSpec>::failure(r.error);
                } else if (validName(key) && !isDefineKeyword(key)) {
                    return fail(ln, "expected 'define " + key +
                                       " = <constexpr>'");
                } else {
                    return fail(ln,
                                "unsupported define key '" + key +
                                    "' (v2 supports: endian, alignment, "
                                    "addrsize, delay_slot, token, pattern, "
                                    "constructor, <NAME> = <constexpr>)");
                }
            } else if (kw == "attach") {
                // attach variables|names|values <lists> ;
                // (';' required; may span lines)
                auto r = parseAttach(i);
                if (!r.ok)
                    return Result<SleighSpec>::failure(r.error);
                i = next_;
                continue;
            } else {
                return fail(ln,
                            "expected 'define ...', got '" + kw + "'");
            }
            ++i;
        }

        // Post-parse cross-validation: every pattern's token must exist
        // and every fix/operand/reg field name must be a field of that
        // token with a fitting value. (Deferred to here because a pattern
        // may legally precede its token in the file.)
        for (auto& pat : spec.patterns) {
            const TokenDef* tok = spec.tokenByName(pat.tokenName);
            if (!tok) {
                return Result<SleighSpec>::failure(errAtLoc(
                    pat.file, pat.line,
                    "pattern '" + pat.name + "' references unknown token '" +
                        pat.tokenName + "'"));
            }
            for (const auto& fx : pat.fixes) {
                const FieldDef* f = tok->field(fx.first);
                if (!f) {
                    return Result<SleighSpec>::failure(errAtLoc(
                        pat.file, pat.line,
                        "pattern '" + pat.name + "' fixes unknown field '" +
                            fx.first + "' of token '" + tok->name + "'"));
                }
                uint64_t mask = f->width == 64
                                    ? UINT64_MAX
                                    : ((uint64_t{1} << f->width) - 1);
                if ((fx.second & ~mask) != 0) {
                    return Result<SleighSpec>::failure(errAtLoc(
                        pat.file, pat.line,
                        "pattern '" + pat.name +
                            "' fix value for '" + fx.first +
                            "' exceeds field width"));
                }
            }
            for (const auto& fname : pat.operandFields) {
                if (!tok->field(fname)) {
                    return Result<SleighSpec>::failure(errAtLoc(
                        pat.file, pat.line,
                        "pattern '" + pat.name +
                            "' extracts unknown field '" + fname +
                            "' of token '" + tok->name + "'"));
                }
            }
            // 'reg <field>' markers must reference extracted operands.
            for (const auto& rname : pat.regFields) {
                if (std::find(pat.operandFields.begin(),
                              pat.operandFields.end(),
                              rname) == pat.operandFields.end()) {
                    return Result<SleighSpec>::failure(errAtLoc(
                        pat.file, pat.line,
                        "pattern '" + pat.name + "' marks '" + rname +
                            "' as reg but does not extract it as an "
                            "operand field"));
                }
            }
        }

        // 'define delay_slot' sanity: the delay region must be able to
        // hold one full instruction or the lift-time merge could never
        // fire (maxInsnBytes() sizes the fetch window from it).
        if (spec.delaySlotBytes != 0) {
            uint32_t maxTok = 0;
            for (const auto& t : spec.tokens)
                if (t.sizeBytes > maxTok) maxTok = t.sizeBytes;
            if (spec.delaySlotBytes < maxTok) {
                return Result<SleighSpec>::failure(
                    "delay_slot (" +
                    std::to_string(spec.delaySlotBytes) +
                    " bytes) is smaller than the largest token (" +
                    std::to_string(maxTok) + " bytes)");
            }
        }

        // 'define context <var>' flags the named varnode's register as
        // the context register (post-parse so forward references to a
        // register declared later still resolve).
        for (const auto& c : spec.contexts) {
            for (auto& r : spec.registers)
                if (r.name == c.registerName) r.isContext = true;
        }

        // v5: byte-aligned 'define bitrange' entries ARE normal
        // overlapping varnodes (Ghidra doc 4.5) — synthesize
        // SleighRegister entries so they resolve everywhere a register
        // does (ctor identifiers, 'attach variables', archInfo).
        // Non-aligned entries stay recorded-only (PVarKind::BitRange).
        for (const auto& br : spec.bitranges) {
            if (br.sizeBits == 0 || br.loBit % 8 != 0 ||
                br.sizeBits % 8 != 0)
                continue;
            if (spec.registerIndexByName(br.name) >= 0)
                continue;  // an explicitly defined register wins
            const SleighRegister* base =
                spec.registerByName(br.registerName);
            if (!base) continue;  // parseBitrangeDef enforced this
            SleighRegister r;
            r.name = br.name;
            r.space = base->space;
            r.offset = base->offset + br.loBit / 8;
            r.sizeBytes = br.sizeBits / 8;
            r.irId = kSleighRegIdBase +
                     static_cast<uint32_t>(spec.registers.size());
            r.line = br.line;
            r.file = br.file;
            spec.registers.push_back(std::move(r));
        }

        // Constructor finalization: bind each constructor to the pattern
        // of the same name, build the merged var table (operand vars
        // first, then locals, then implicit temps in first-use order),
        // and resolve every identifier in its statements.
        for (auto& ctor : spec.constructors) {
            auto r = finalizeConstructor(spec, ctor);
            if (!r.ok) return Result<SleighSpec>::failure(r.error);
        }
        return Result<SleighSpec>::success(std::move(spec));
    }

private:
    std::vector<Line> lines_;
    size_t next_ = 0;  // set by parseToken/parsePattern/parseConstructor/
                       // parseSpaceDef/parseRegisterDef/parseContextDef/
                       // parseAttachVars: index after '}' or ';'
    const std::unordered_map<std::string, uint64_t>* macros_ = nullptr;
    SleighSpec* spec_ = nullptr;  // set in run(); space/register/context
                                  // parsers read/write it directly

    Result<SleighSpec> fail(const Line& ln, const std::string& msg) {
        return Result<SleighSpec>::failure(errAtLine(ln, msg));
    }

    // Consume lines i.. until the matching '}' (bodies have no nesting).
    // Returns false with `msg` set on unterminated body. On success fills
    // `body` with the inner lines (excluding braces) and sets next_.
    bool collectBody(size_t i, const Line& open, std::vector<Line>& body,
                     std::string& msg) {
        // Handle "define token name ... {" where '{' may be on the same
        // line as other tokens — handled by callers via toks.
        size_t j = i + 1;
        // The opening line itself may contain a '{' mid-line; callers
        // strip everything up to and including the first '{'.
        for (; j < lines_.size(); ++j) {
            const Line& ln = lines_[j];
            if (ln.text.find('}') != std::string::npos) {
                // Everything before '}' on this line is body content.
                size_t rb = ln.text.find('}');
                std::string before = ln.text.substr(0, rb);
                // Trim trailing whitespace of `before`.
                size_t e = before.find_last_not_of(" \t");
                if (e != std::string::npos)
                    body.push_back({ln.number, before.substr(0, e + 1),
                                    ln.file});
                next_ = j + 1;
                return true;
            }
            body.push_back(ln);
        }
        msg = errAtLine(open, "unterminated '{' block");
        return false;
    }

    // Parse "define token <name> offset=<n> size=<n> { fields }".
    // i points at the 'define' line. On success returns the TokenDef and
    // sets next_ to the line after '}'.
    Result<TokenDef> parseToken(size_t i) {
        const Line& open = lines_[i];
        auto toks = splitTokens(open.text);
        // toks: define token <name> offset = <n> size = <n> [ { ]
        if (toks.size() < 9)
            return failTok(open, "token needs name, offset=, size=, '{'");
        // Find '{' position: it may be glued or separate.
        size_t braceIdx = std::string::npos;
        for (size_t k = 0; k < toks.size(); ++k)
            if (toks[k] == "{") { braceIdx = k; break; }
        if (braceIdx == std::string::npos)
            return failTok(open, "token block missing '{'");
        // Header tokens between 'token' and '{': name offset = n size = n
        if (braceIdx < 8)
            return failTok(open, "malformed token header");
        std::string name = toks[2];
        if (!validName(name))
            return failTok(open, "invalid token name '" + name + "'");
        // Expect: offset = N size = N  (positions 3..8 relative to '{')
        // toks[3]=offset toks[4]='=' toks[5]=N toks[6]=size toks[7]='=' toks[8]=N
        if (toks[3] != "offset" || toks[4] != "=" || toks[6] != "size" ||
            toks[7] != "=")
            return failTok(open,
                         "expected 'offset = <n> size = <n>' in token header");
        uint64_t off, sz;
        if (!parseUint(toks[5], off) || !parseUint(toks[8], sz))
            return failTok(open, "offset/size must be integers");
        if (off != 0)
            return failTok(open,
                         "token offset must be 0 in v1 (multi-token "
                         "prefix ISAs are not supported yet)");
        if (sz == 0 || sz > 8)
            return failTok(open, "token size must be 1..8 bytes");

        // Collect body: tokens after '{' on this line plus following lines.
        std::vector<Line> body;
        // Trailing tokens on the opening line after '{' are body content.
        // A '}' on the same line closes the block inline.
        std::string rest;
        bool closedInline = false;
        for (size_t k = braceIdx + 1; k < toks.size(); ++k) {
            if (toks[k] == "}") { closedInline = true; break; }
            if (!rest.empty()) rest += ' ';
            rest += toks[k];
        }
        if (!rest.empty())
            body.push_back({open.number, rest, open.file});
        if (!closedInline) {
            std::string msg;
            if (!collectBody(i, open, body, msg))
                return failTok(open, msg);
        } else {
            next_ = i + 1;
        }

        // Parse field lines: name : width [= value]
        TokenDef tok;
        tok.name = name;
        tok.offset = static_cast<uint32_t>(off);
        tok.sizeBytes = static_cast<uint32_t>(sz);
        const uint64_t totalBits = sz * 8;
        uint64_t used = 0;
        std::set<std::string> seen;
        for (const Line& bl : body) {
            if (bl.text.empty()) continue;
            auto ft = splitTokens(bl.text);
            // forms: name : width [= value]  |  name : width = value
            // splitTokens makes '=' its own token; value follows.
            if (ft.size() < 3 || ft[1] != ":")
                return failTok(bl,
                             "token field must be 'name : width [= value]'");
            std::string fname = ft[0];
            if (!validName(fname))
                return failTok(bl, "invalid field name '" + fname + "'");
            if (!seen.insert(fname).second)
                return failTok(bl, "duplicate field '" + fname + "'");
            uint64_t w;
            if (!parseUint(ft[2], w) || w == 0 || w > 64)
                return failTok(bl, "field width must be 1..64");
            if (used + w > totalBits)
                return failTok(bl,
                             "fields overflow token size (sum of widths "
                             "exceeds size*8)");
            FieldDef f;
            f.name = fname;
            f.width = static_cast<uint32_t>(w);
            // MSB-first layout: first field sits at the top.
            f.lsb = static_cast<uint32_t>(totalBits - used - w);
            used += w;
            if (ft.size() > 3) {
                // optional '= value' — '=' may be ft[3]
                if (ft[3] != "=" || ft.size() != 5)
                    return failTok(bl,
                                 "field fixed value must be '= <value>'");
                uint64_t v;
                if (!parseUint(ft[4], v))
                    return failTok(bl, "bad fixed value '" + ft[4] + "'");
                if (w < 64 && (v >> w) != 0)
                    return failTok(bl,
                                 "fixed value does not fit field width");
                f.hasFixed = true;
                f.fixedValue = v & ((w == 64) ? UINT64_MAX
                                             : ((uint64_t{1} << w) - 1));
            } else if (ft.size() != 3) {
                return failTok(bl, "trailing tokens in field line");
            }
            tok.fields.push_back(std::move(f));
        }
        if (used != totalBits)
            return failTok(open,
                         "token fields cover " + std::to_string(used) +
                             " of " + std::to_string(totalBits) +
                             " bits — widths must sum to size*8");
        if (tok.fields.empty())
            return failTok(open, "token has no fields");
        return Result<TokenDef>::success(std::move(tok));
    }

    Result<InsnPattern> failT(const Line& ln, const std::string& msg) {
        return Result<InsnPattern>::failure(errAtLine(ln, msg));
    }
    Result<TokenDef> failTok(const Line& ln, const std::string& msg) {
        return Result<TokenDef>::failure(errAtLine(ln, msg));
    }
    Result<ConstructorDef> failC(const Line& ln,
                                  const std::string& msg) {
        return Result<ConstructorDef>::failure(errAtLine(ln, msg));
    }
    // Typed failure for the p-code AST parsers (PArg/PExpr/PStmt).
    template <typename T>
    Result<T> failP(const Line& ln, const std::string& msg) {
        return Result<T>::failure(errAtLine(ln, msg));
    }

    // Parse "define pattern <name> { token = T; fix f = v; field f; }".
    Result<InsnPattern> parsePattern(size_t i) {
        const Line& open = lines_[i];
        auto toks = splitTokens(open.text);
        if (toks.size() < 4)
            return failT(open, "pattern needs a name and '{'");
        std::string name = toks[2];
        if (!validName(name))
            return failT(open, "invalid pattern name '" + name + "'");
        // '{' must appear on this line (possibly glued to the name).
        bool braceOnLine = false;
        for (const auto& t : toks)
            if (t == "{") braceOnLine = true;
        if (!braceOnLine)
            return failT(open, "pattern block missing '{'");

        std::vector<Line> body;
        std::string rest;
        bool seenBrace = false;
        bool closedInline = false;
        for (size_t k = 3; k < toks.size(); ++k) {
            if (toks[k] == "{") { seenBrace = true; continue; }
            if (!seenBrace) continue;
            if (toks[k] == "}") { closedInline = true; break; }
            if (!rest.empty()) rest += ' ';
            rest += toks[k];
        }
        if (!rest.empty())
            body.push_back({open.number, rest, open.file});
        if (!closedInline) {
            std::string msg;
            if (!collectBody(i, open, body, msg))
                return Result<InsnPattern>::failure(msg);
        } else {
            next_ = i + 1;
        }

        InsnPattern pat;
        pat.name = name;
        pat.line = open.number;
        bool haveToken = false;
        std::set<std::string> fixFields;
        for (const Line& bl : body) {
            if (bl.text.empty()) continue;
            auto ft = splitTokens(bl.text);
            if (ft.empty()) continue;
            if (ft[0] == "token") {
                if (haveToken)
                    return failT(bl, "pattern has two token= items");
                if (ft.size() != 3 || ft[1] != "=")
                    return failT(bl, "expected 'token = <name>'");
                if (!validName(ft[2]))
                    return failT(bl, "invalid token name '" + ft[2] + "'");
                pat.tokenName = ft[2];
                haveToken = true;
            } else if (ft[0] == "fix") {
                // fix <field> = <value>
                if (ft.size() != 4 || ft[2] != "=")
                    return failT(bl, "expected 'fix <field> = <value>'");
                if (!validName(ft[1]))
                    return failT(bl, "invalid field name '" + ft[1] + "'");
                uint64_t v;
                if (!parseUint(ft[3], v)) {
                    // Macro constant defined earlier in the file?
                    // (Single-pass: the define must precede the use.)
                    auto mit = macros_->find(ft[3]);
                    if (mit == macros_->end())
                        return failT(bl, "bad fix value '" + ft[3] +
                                           "' (not an integer or defined "
                                           "macro)");
                    v = mit->second;
                }
                if (!fixFields.insert(ft[1]).second)
                    return failT(bl,
                                 "duplicate fix on field '" + ft[1] + "'");
                pat.fixes.emplace_back(ft[1], v);
            } else if (ft[0] == "field") {
                if (ft.size() != 2)
                    return failT(bl, "expected 'field <name>'");
                if (!validName(ft[1]))
                    return failT(bl, "invalid field name '" + ft[1] + "'");
                pat.operandFields.push_back(ft[1]);
            } else if (ft[0] == "reg") {
                if (ft.size() != 2)
                    return failT(bl, "expected 'reg <name>'");
                if (!validName(ft[1]))
                    return failT(bl, "invalid field name '" + ft[1] + "'");
                pat.regFields.push_back(ft[1]);
            } else if (ft[0] == "regpair") {
                // regpair <name> <field> <bias> — subset extension: a
                // second register view of an indexed operand field
                // (decoded index + bias). For MIPS32 dmfc1/dmtc1's
                // GPR[rt+1] pair half.
                if (ft.size() != 4)
                    return failT(bl,
                                 "expected 'regpair <name> <field> <bias>'");
                if (!validName(ft[1]) || !validName(ft[2]))
                    return failT(bl,
                                 "invalid name in 'regpair " + bl.text + "'");
                uint64_t b;
                if (!parseUint(ft[3], b) || b > 1024)
                    return failT(bl,
                                 "bad regpair bias '" + ft[3] +
                                     "' (expected a small non-negative "
                                     "integer)");
                pat.regPairs.push_back({ft[1], ft[2], static_cast<int64_t>(b)});
            } else if (ft[0] == "delay") {
                // delay always|likely|none — delay-slot mode marker (v11
                // subset extension; only meaningful when the spec sets
                // 'define delay_slot'). 'likely' = branch-likely annulment.
                if (ft.size() != 2)
                    return failT(bl,
                                 "expected 'delay always|likely|none'");
                if (pat.delaySlot != SleighDelayMode::Unspecified)
                    return failT(bl, "duplicate delay item");
                if (ft[1] == "always")
                    pat.delaySlot = SleighDelayMode::Always;
                else if (ft[1] == "likely")
                    pat.delaySlot = SleighDelayMode::Likely;
                else if (ft[1] == "none")
                    pat.delaySlot = SleighDelayMode::None;
                else
                    return failT(bl,
                                 "delay mode must be always|likely|none");
            } else {
                return failT(bl,
                             "unsupported pattern item '" + ft[0] +
                                 "' (v2: token=, fix, field, reg, "
                                 "regpair, delay)");
            }
        }
        if (!haveToken)
            return failT(open, "pattern missing 'token = <name>'");
        if (pat.operandFields.empty())
            return failT(open, "pattern has no operand fields");
        // Operand fields must be distinct (document order = operand list).
        {
            std::set<std::string> seen;
            for (const auto& f : pat.operandFields)
                if (!seen.insert(f).second)
                    return failT(open,
                                 "duplicate operand field '" + f + "'");
        }
        // regpair <name> <field> <bias>: field must be an operand field;
        // names must not collide with operand fields or each other (the
        // name becomes a constructor variable).
        {
            std::set<std::string> pairNames;
            for (const auto& rp : pat.regPairs) {
                if (std::find(pat.operandFields.begin(),
                              pat.operandFields.end(),
                              rp.field) == pat.operandFields.end())
                    return failT(open, "regpair field '" + rp.field +
                                         "' is not an operand field");
                if (std::find(pat.operandFields.begin(),
                              pat.operandFields.end(),
                              rp.name) != pat.operandFields.end())
                    return failT(open, "regpair name '" + rp.name +
                                         "' collides with an operand field");
                if (!pairNames.insert(rp.name).second)
                    return failT(open, "duplicate regpair name '" +
                                         rp.name + "'");
            }
        }
        return Result<InsnPattern>::success(std::move(pat));
    }

    // -----------------------------------------------------------------
    // Macro constants: 'define <NAME> = <constexpr>' / '@define <NAME> = ...'
    // -----------------------------------------------------------------
    // nameIndex is the toks index of NAME ('define' -> 1, '@define' -> 1
    // too; '=' is expected at nameIndex+1). Single-pass: only macros
    // defined EARLIER in the file are visible.

    Result<void> parseMacroDef(const Line& ln,
                               const std::vector<std::string>& toks,
                               size_t nameIndex, SleighSpec& spec) {
        if (nameIndex + 2 > toks.size() || toks[nameIndex + 1] != "=") {
            return Result<void>::failure(
                errAtLine(ln, "expected 'define " +
                                  (nameIndex < toks.size() ? toks[nameIndex]
                                                           : std::string("?")) +
                                  " = <constexpr>'"));
        }
        const std::string& name = toks[nameIndex];
        if (!validName(name) || isDefineKeyword(name)) {
            return Result<void>::failure(
                errAtLine(ln, "invalid macro name '" + name + "'"));
        }
        // Reconstruct the expression text: splitTokens does not split
        // parens/operators, so re-joining with spaces is lossless for
        // MacroParser (which scans chars itself).
        std::string exprText;
        for (size_t k = nameIndex + 2; k < toks.size(); ++k) {
            if (!exprText.empty()) exprText += ' ';
            exprText += toks[k];
        }
        if (exprText.empty()) {
            return Result<void>::failure(
                errAtLine(ln, "macro '" + name + "' needs a value"));
        }
        MacroParser mp(exprText, spec.macros, ln);
        uint64_t v;
        std::string err;
        if (!mp.run(v, err)) return Result<void>::failure(err);
        if (!spec.macros.emplace(name, v).second) {
            return Result<void>::failure(
                errAtLine(ln, "duplicate macro '" + name + "'"));
        }
        return Result<void>::success();
    }

    // -----------------------------------------------------------------
    // p-code tokenizer / constructor statement parser
    // -----------------------------------------------------------------

    // Split a constructor statement into tokens; '(', ')', ',', '=', ':'
    // are single-char tokens, whitespace separates, everything else
    // accumulates (covers idents, numbers, '.').
    static std::vector<std::string> tokenizePcode(const std::string& s) {
        std::vector<std::string> out;
        size_t i = 0;
        while (i < s.size()) {
            char c = s[i];
            if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
            if (c == '(' || c == ')' || c == ',' || c == '=' || c == ':') {
                out.emplace_back(1, c);
                ++i;
                continue;
            }
            size_t j = i;
            while (j < s.size()) {
                char d = s[j];
                if (std::isspace(static_cast<unsigned char>(d)) ||
                    d == '(' || d == ')' || d == ',' || d == '=' ||
                    d == ':')
                    break;
                ++j;
            }
            out.push_back(s.substr(i, j - i));
            i = j;
        }
        return out;
    }

    // Signed integer for p-code immediates (leading '-'/'+' allowed).
    static bool parsePcodeInt(const std::string& s, int64_t& out) {
        if (s.empty()) return false;
        size_t i = 0;
        bool neg = false;
        if (s[i] == '-' || s[i] == '+') {
            neg = s[i] == '-';
            ++i;
        }
        uint64_t v;
        if (!parseUint(s.substr(i), v)) return false;
        if (neg) {
            if (v > static_cast<uint64_t>(INT64_MAX) + 1) return false;
            out = (v == static_cast<uint64_t>(INT64_MAX) + 1)
                      ? INT64_MIN
                      : -static_cast<int64_t>(v);
        } else {
            if (v > static_cast<uint64_t>(INT64_MAX)) return false;
            out = static_cast<int64_t>(v);
        }
        return true;
    }

    // Parse `NAME(arg, ...)` over toks[b..e); toks[b] must be an
    // identifier, toks[b+1] '(', matching ')' at e-1.
    Result<PExpr> parsePExprCall(const std::vector<std::string>& toks,
                                 size_t b, size_t e, const Line& ln) {
        if (e - b < 3 || !validName(toks[b]) || toks[b + 1] != "(" ||
            toks[e - 1] != ")") {
            return failP<PExpr>(ln, "expected OP(arg, ...) expression");
        }
        // Split inner tokens on top-level commas.
        std::vector<std::vector<std::string>> argToks;
        std::vector<std::string> cur;
        int depth = 0;
        for (size_t k = b + 2; k + 1 < e; ++k) {
            const std::string& t = toks[k];
            if (t == "(") ++depth;
            if (t == ")") --depth;
            if (t == "," && depth == 0) {
                argToks.push_back(std::move(cur));
                cur.clear();
                continue;
            }
            cur.push_back(t);
        }
        argToks.push_back(std::move(cur));
        PExpr ex;
        ex.opName = toks[b];
        ex.op = pOpFromName(ex.opName);
        ex.args.reserve(argToks.size());
        for (const auto& at : argToks) {
            auto a = parsePArgRange(at, ln);
            if (!a.ok) return Result<PExpr>::failure(a.error);
            ex.args.push_back(std::move(a.value));
        }
        return Result<PExpr>::success(std::move(ex));
    }

    Result<PArg> parsePArgRange(const std::vector<std::string>& toks,
                                const Line& ln) {
        if (toks.empty())
            return failP<PArg>(ln, "empty operand in constructor");
        if (toks.size() == 1) {
            int64_t iv;
            if (parsePcodeInt(toks[0], iv)) {
                PArg a;
                a.kind = PArg::Kind::Imm;
                a.imm = iv;
                return Result<PArg>::success(std::move(a));
            }
            if (validName(toks[0])) {
                PArg a;
                a.kind = PArg::Kind::Bad;
                a.name = toks[0];
                return Result<PArg>::success(std::move(a));
            }
            return failP<PArg>(ln, "bad operand '" + toks[0] + "'");
        }
        auto r = parsePExprCall(toks, 0, toks.size(), ln);
        if (!r.ok) return Result<PArg>::failure(r.error);
        PArg a;
        a.kind = PArg::Kind::Expr;
        a.expr = std::make_shared<const PExpr>(std::move(r.value));
        return Result<PArg>::success(std::move(a));
    }

    // atom-or-call -> PExpr. Single atom becomes Copy(atom).
    Result<PExpr> parsePExprRange(const std::vector<std::string>& toks,
                                  const Line& ln) {
        if (toks.empty())
            return failP<PExpr>(ln, "empty expression in constructor");
        if (toks.size() == 1 || toks[1] != "(") {
            auto a = parsePArgRange(toks, ln);
            if (!a.ok) return Result<PExpr>::failure(a.error);
            PExpr ex;
            ex.op = POp::Copy;
            ex.opName = "COPY";
            ex.args.push_back(std::move(a.value));
            return Result<PExpr>::success(std::move(ex));
        }
        return parsePExprCall(toks, 0, toks.size(), ln);
    }

    static PExpr atomExpr(PArg a) {
        PExpr ex;
        ex.op = POp::Copy;
        ex.opName = "COPY";
        ex.args.push_back(std::move(a));
        return ex;
    }

    // Parse one constructor statement (already ';'-split and trimmed).
    Result<PStmt> parsePStmt(const std::string& text, const Line& ln) {
        auto toks = tokenizePcode(text);
        if (toks.empty())
            return failP<PStmt>(ln, "empty statement in constructor");
        PStmt st;
        st.line = ln.number;
        st.file = ln.file;

        if (toks[0] == "local") {
            // local <name> : <size> [= <init>]
            if (toks.size() < 4 || toks[2] != ":")
                return failP<PStmt>(ln, "expected 'local <name> : <nbytes> "
                                  "[= <expr>]' in constructor");
            if (!validName(toks[1]))
                return failP<PStmt>(ln, "invalid local name '" + toks[1] + "'");
            // size tokens: between ':' and optional '='
            size_t eq = toks.size();
            for (size_t k = 3; k < toks.size(); ++k)
                if (toks[k] == "=") { eq = k; break; }
            std::string sizeText;
            for (size_t k = 3; k < eq; ++k) {
                if (!sizeText.empty()) sizeText += ' ';
                sizeText += toks[k];
            }
            if (sizeText.empty())
                return failP<PStmt>(ln, "local '" + toks[1] + "' needs a size");
            MacroParser mp(sizeText, *macros_, ln);
            uint64_t sz;
            std::string err;
            if (!mp.run(sz, err)) return Result<PStmt>::failure(err);
            if (sz == 0 || sz > 16)
                return failP<PStmt>(ln, "local '" + toks[1] +
                                   "' size must be 1..16 bytes");
            st.kind = PStmtKind::LocalDecl;
            st.dstName = toks[1];
            st.localSize = static_cast<uint32_t>(sz);
            if (eq < toks.size()) {
                // init expression after '='
                std::vector<std::string> rest(toks.begin() + eq + 1,
                                              toks.end());
                auto init = parsePExprRange(rest, ln);
                if (!init.ok)
                    return Result<PStmt>::failure(init.error);
                st.expr = std::move(init.value);
            }
            // No init: st.expr stays default (opName empty = no init).
            return Result<PStmt>::success(std::move(st));
        }

        if (toks[0] == "with") {
            // with <var> <expr>  — p-code value-propagation hint.
            // Parsed + resolved like an assignment but the lifter
            // emits no IR for it (see PStmtKind::With doc).
            if (toks.size() < 3)
                return failP<PStmt>(ln, "expected 'with <var> <expr>'");
            if (!validName(toks[1]))
                return failP<PStmt>(ln, "invalid 'with' varnode '" +
                                   toks[1] + "'");
            std::vector<std::string> rhs(toks.begin() + 2, toks.end());
            auto ex = parsePExprRange(rhs, ln);
            if (!ex.ok) return Result<PStmt>::failure(ex.error);
            st.kind = PStmtKind::With;
            st.dstName = toks[1];
            st.expr = std::move(ex.value);
            return Result<PStmt>::success(std::move(st));
        }

        if (toks.size() >= 2 && toks[1] == "=") {
            // <var> = <expr>
            if (!validName(toks[0]))
                return failP<PStmt>(ln, "invalid assignment target '" + toks[0] +
                                   "'");
            if (toks.size() < 3)
                return failP<PStmt>(ln, "assignment needs a right-hand side");
            std::vector<std::string> rhs(toks.begin() + 2, toks.end());
            auto ex = parsePExprRange(rhs, ln);
            if (!ex.ok) return Result<PStmt>::failure(ex.error);
            st.kind = PStmtKind::Assign;
            st.dstName = toks[0];
            st.expr = std::move(ex.value);
            return Result<PStmt>::success(std::move(st));
        }

        if (validName(toks[0]) && toks.size() >= 2 && toks[1] == "(") {
            // OP(arg, ...) statement form.
            // Find matching ')' — must be the last token.
            if (toks.back() != ")")
                return failP<PStmt>(ln, "constructor call missing ')'");
            auto ex = parsePExprCall(toks, 0, toks.size(), ln);
            if (!ex.ok) return Result<PStmt>::failure(ex.error);
            const std::string& op = ex.value.opName;
            std::string upper = op;
            for (auto& ch : upper)
                ch = static_cast<char>(std::toupper(
                    static_cast<unsigned char>(ch)));
            if (upper == "STORE") {
                if (ex.value.args.size() != 2)
                    return failP<PStmt>(ln, "STORE needs (addr, value)");
                st.kind = PStmtKind::Store;
                st.expr = atomExpr(ex.value.args[0]);
                st.storeVal = ex.value.args[1];
                return Result<PStmt>::success(std::move(st));
            }
            if (upper == "BRANCH" || upper == "BRANCHIND") {
                // BRANCHIND shares the Branch stmt kind: at lift time an
                // Imm target is a direct Jump and anything else an
                // IndirectJump — identical to BRANCH in this IR (the
                // p-code distinction is only a "computed goto" hint).
                if (ex.value.args.size() != 1)
                    return failP<PStmt>(ln, upper + " needs one target");
                st.kind = PStmtKind::Branch;
                st.expr = atomExpr(ex.value.args[0]);
                return Result<PStmt>::success(std::move(st));
            }
            if (upper == "CBRANCH") {
                // CBRANCH(cond, target): cond -> expr (Copy-wrapped PArg),
                // target -> storeVal (reused PArg slot; must be Imm at
                // lift — see PStmtKind::CBranch).
                if (ex.value.args.size() != 2)
                    return failP<PStmt>(ln,
                                        "CBRANCH needs (cond, target)");
                st.kind = PStmtKind::CBranch;
                st.expr = atomExpr(ex.value.args[0]);
                st.storeVal = ex.value.args[1];
                return Result<PStmt>::success(std::move(st));
            }
            if (upper == "CALL" || upper == "CALLIND") {
                if (ex.value.args.empty())
                    return failP<PStmt>(ln, upper + " needs a target");
                st.kind = PStmtKind::Call;
                st.expr = atomExpr(ex.value.args[0]);
                st.callArgs.assign(ex.value.args.begin() + 1,
                                   ex.value.args.end());
                return Result<PStmt>::success(std::move(st));
            }
            if (upper == "CCALL" || upper == "CCALLIND") {
                // CCALL(cond, target[, args...]): conditional call —
                // `if (cond) call target(args)`, control always falls
                // through. cond -> expr (Copy-wrapped), target ->
                // storeVal PArg (Imm = direct call, else indirect),
                // trailing args -> callArgs. See PStmtKind::CCode.
                if (ex.value.args.size() < 2)
                    return failP<PStmt>(
                        ln, upper + " needs (cond, target[, args...])");
                st.kind = PStmtKind::CCode;
                st.expr = atomExpr(ex.value.args[0]);
                st.storeVal = ex.value.args[1];
                st.callArgs.assign(ex.value.args.begin() + 2,
                                   ex.value.args.end());
                return Result<PStmt>::success(std::move(st));
            }
            if (upper == "RETURN") {
                if (ex.value.args.size() != 1)
                    return failP<PStmt>(ln, "RETURN needs one value");
                st.kind = PStmtKind::Return;
                st.expr = atomExpr(ex.value.args[0]);
                return Result<PStmt>::success(std::move(st));
            }
            // Value-producing op: OP(dst, args...).
            if (ex.value.args.empty())
                return failP<PStmt>(ln, upper + " needs a destination");
            if (ex.value.args[0].kind != PArg::Kind::Bad)
                return failP<PStmt>(ln, upper +
                                   " destination must be a variable name");
            st.kind = PStmtKind::Assign;
            st.dstName = ex.value.args[0].name;
            ex.value.args.erase(ex.value.args.begin());
            st.expr = std::move(ex.value);
            return Result<PStmt>::success(std::move(st));
        }

        return failP<PStmt>(ln, "unsupported constructor statement '" + text +
                           "' (forms: local x : n [= e]; x = e; "
                           "OP(d, a...); STORE(a, v); BRANCH(t); "
                           "BRANCHIND(t); CBRANCH(c, t); "
                           "CALL(t[, a...]); RETURN(v))");
    }

    // -----------------------------------------------------------------
    // define constructor <name> { ... }
    // -----------------------------------------------------------------

    Result<ConstructorDef> parseConstructor(size_t i) {
        const Line& open = lines_[i];
        auto toks = splitTokens(open.text);
        if (toks.size() < 4)
            return failC(open, "constructor needs a name and '{'");
        std::string name = toks[2];
        if (!validName(name))
            return failC(open, "invalid constructor name '" + name + "'");
        bool braceOnLine = false;
        for (const auto& t : toks)
            if (t == "{") braceOnLine = true;
        if (!braceOnLine)
            return failC(open, "constructor block missing '{'");

        std::vector<Line> body;
        std::string rest;
        bool seenBrace = false;
        bool closedInline = false;
        for (size_t k = 3; k < toks.size(); ++k) {
            if (toks[k] == "{") { seenBrace = true; continue; }
            if (!seenBrace) continue;
            if (toks[k] == "}") { closedInline = true; break; }
            if (!rest.empty()) rest += ' ';
            rest += toks[k];
        }
        if (!rest.empty())
            body.push_back({open.number, rest, open.file});
        if (!closedInline) {
            std::string msg;
            if (!collectBody(i, open, body, msg))
                return Result<ConstructorDef>::failure(msg);
        } else {
            next_ = i + 1;
        }

        ConstructorDef ctor;
        ctor.name = name;
        ctor.line = open.number;
        ctor.file = open.file;

        for (const Line& bl : body) {
            // ';'-separated statements; a missing ';' at end-of-line is OK.
            size_t pos = 0;
            const std::string& txt = bl.text;
            while (pos <= txt.size()) {
                size_t semi = txt.find(';', pos);
                std::string seg = txt.substr(
                    pos, semi == std::string::npos ? std::string::npos
                                                 : semi - pos);
                // Trim.
                size_t b = seg.find_first_not_of(" \t");
                if (b != std::string::npos) {
                    size_t e = seg.find_last_not_of(" \t");
                    seg = seg.substr(b, e - b + 1);
                    if (!seg.empty()) {
                        auto st = parsePStmt(seg, bl);
                        if (!st.ok)
                            return Result<ConstructorDef>::failure(st.error);
                        ctor.stmts.push_back(std::move(st.value));
                    }
                }
                if (semi == std::string::npos) break;
                pos = semi + 1;
            }
        }
        // Vars are NOT built here: finalizeConstructor merges operand
        // vars (from the bound pattern), 'local' decls (from LocalDecl
        // stmts, in declaration order), and implicit temps (first-use
        // order during resolution).
        return Result<ConstructorDef>::success(std::move(ctor));
    }

    // -----------------------------------------------------------------
    // ';'-terminated define statements: space / register / context /
    // attach variables (real SLEIGH statement forms — see slghparse.y)
    // -----------------------------------------------------------------

    // Accumulate the logical statement starting at line i into `out`
    // (comment-stripped line texts joined with spaces, ';' removed).
    // Sets next_ to the line after the one containing ';'. Fails when
    // EOF arrives first or a new top-level construct starts before the
    // ';' (i.e. the statement was unterminated).
    bool collectStatement(size_t i, std::string& out, std::string& err) {
        out.clear();
        for (size_t j = i; j < lines_.size(); ++j) {
            const Line& ln = lines_[j];
            if (j > i) {
                auto tt = splitTokens(ln.text);
                if (!tt.empty()) {
                    const std::string& t0 = tt[0];
                    if (t0 == "define" || t0 == "@define" ||
                        t0 == ".include" || t0 == "attach" ||
                        t0 == "with") {
                        err = errAtLine(
                            ln, "unterminated statement: missing ';' "
                                "before this line");
                        return false;
                    }
                }
            }
            if (!out.empty()) out += ' ';
            out += ln.text;
            size_t semi = out.find(';');
            if (semi != std::string::npos) {
                // Only whitespace may follow the ';' on that line.
                std::string tail = out.substr(semi + 1);
                size_t b = tail.find_first_not_of(" \t\r");
                if (b != std::string::npos) {
                    err = errAtLine(ln,
                                    "trailing tokens after ';' in "
                                    "statement");
                    return false;
                }
                out = out.substr(0, semi);
                next_ = j + 1;
                return true;
            }
        }
        err = errAtLine(lines_[i],
                        "unterminated statement (missing ';')");
        return false;
    }

    // -----------------------------------------------------------------
    // v5 preprocessor: @define/@undef/@ifdef/@ifndef/@if/@elif/@else/
    // @endif + $(NAME) expansion (see header doc for the exact subset).
    // Runs once over lines_ before parsing; replaces lines_ with the
    // filtered, expanded stream (original line numbers preserved).
    // -----------------------------------------------------------------

    // Expand every $(NAME) in `text` using `defs`. Values are inserted
    // with one layer of surrounding double quotes stripped; inserted
    // text is rescanned so nested $(...) works (bounded iterations).
    bool expandText(std::string& text, const std::unordered_map<
                                          std::string, std::string>& defs,
                    const Line& ln, std::string& err) {
        for (int iter = 0; iter < 64; ++iter) {
            size_t p = text.find("$(");
            if (p == std::string::npos) return true;
            size_t q = text.find(')', p + 2);
            if (q == std::string::npos) {
                err = errAtLine(ln, "unterminated '$(...)' macro "
                                     "reference");
                return false;
            }
            std::string name = text.substr(p + 2, q - p - 2);
            size_t b = name.find_first_not_of(" \t");
            size_t e = name.find_last_not_of(" \t");
            name = (b == std::string::npos)
                       ? std::string()
                       : name.substr(b, e - b + 1);
            if (!validName(name)) {
                err = errAtLine(ln, "bad macro name in '$(" + name + ")'");
                return false;
            }
            auto it = defs.find(name);
            if (it == defs.end()) {
                err = errAtLine(ln, "undefined preprocessor macro '$(" +
                                         name + ")'");
                return false;
            }
            std::string val = it->second;
            if (val.size() >= 2 && val.front() == '"' && val.back() == '"')
                val = val.substr(1, val.size() - 2);
            text.replace(p, q - p + 1, val);
        }
        err = errAtLine(ln, "macro expansion too deep (possible cycle)");
        return false;
    }

    // Value lookup for @if comparisons: raw stored text with one layer
    // of surrounding quotes stripped ("" when undefined).
    static std::string ppValue(
        const std::unordered_map<std::string, std::string>& defs,
        const std::string& name) {
        auto it = defs.find(name);
        if (it == defs.end()) return std::string();
        std::string v = it->second;
        if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
            v = v.substr(1, v.size() - 2);
        return v;
    }

    // Evaluate an @if/@elif expression. Supported forms (documented):
    //   NAME == VALUE | NAME != VALUE | NAME | !NAME
    // VALUE may be quoted; comparison is quote-insensitive.
    bool evalIfExpr(const std::string& rest,
                    const std::unordered_map<std::string, std::string>&
                        defs,
                    const Line& ln, bool& out, std::string& err) {
        std::string r = rest;
        size_t b = r.find_first_not_of(" \t");
        if (b == std::string::npos) {
            err = errAtLine(ln, "'@if' needs an expression");
            return false;
        }
        r = r.substr(b);
        // Find '==' or '!=' (not inside quotes — values here are simple).
        size_t eq = r.find("==");
        size_t ne = r.find("!=");
        enum class Op { Bare, Not, Eq, Ne } op = Op::Bare;
        size_t opPos = std::string::npos;
        size_t opLen = 0;
        if (eq != std::string::npos &&
            (ne == std::string::npos || eq < ne)) {
            op = Op::Eq; opPos = eq; opLen = 2;
        } else if (ne != std::string::npos) {
            op = Op::Ne; opPos = ne; opLen = 2;
        } else if (!r.empty() && r[0] == '!') {
            op = Op::Not; opPos = 0; opLen = 1;
        }
        std::string lhs = r.substr(0, opPos);
        size_t lb = lhs.find_first_not_of(" \t");
        size_t le = lhs.find_last_not_of(" \t");
        lhs = (lb == std::string::npos) ? std::string()
                                      : lhs.substr(lb, le - lb + 1);
        if (!validName(lhs)) {
            err = errAtLine(ln, "bad '@if' operand '" + lhs + "'");
            return false;
        }
        std::string lhsVal = ppValue(defs, lhs);
        bool defined = defs.count(lhs) != 0;
        switch (op) {
            case Op::Bare:
                // Bare name: true iff defined to a non-empty, non-"0"
                // value.
                out = defined && !lhsVal.empty() && lhsVal != "0";
                return true;
            case Op::Not:
                out = !(defined && !lhsVal.empty() && lhsVal != "0");
                return true;
            case Op::Eq:
            case Op::Ne: {
                std::string rhs = r.substr(opPos + opLen);
                size_t rb = rhs.find_first_not_of(" \t");
                size_t re = rhs.find_last_not_of(" \t");
                rhs = (rb == std::string::npos)
                          ? std::string()
                          : rhs.substr(rb, re - rb + 1);
                // Strip one trailing ';' if the directive carried one.
                if (!rhs.empty() && rhs.back() == ';')
                    rhs.pop_back();
                std::string rhsVal = ppValue(defs, rhs);  // rhs may be
                // a $(...) — expand it first if present.
                if (rhs.find("$(") != std::string::npos) {
                    std::string tmp = rhs;
                    if (!expandText(tmp, defs, ln, err)) return false;
                    rhs = tmp;
                    rhsVal = ppValue(defs, rhs);
                }
                // A quoted rhs compares literally (quotes already
                // stripped by ppValue only for DEFINED names; strip
                // quotes from a literal rhs too).
                if (rhsVal.empty() && rhs.size() >= 2 && rhs.front() == '"' &&
                    rhs.back() == '"')
                    rhsVal = rhs.substr(1, rhs.size() - 2);
                else if (rhsVal.empty())
                    rhsVal = rhs;
                bool eqv = (lhsVal == rhsVal);
                out = (op == Op::Eq) ? eqv : !eqv;
                return true;
            }
        }
        return false;
    }

    Result<void> preprocess() {
        std::unordered_map<std::string, std::string> defs;
        struct Cond { bool active; bool taken; };
        std::vector<Cond> conds;
        auto activeNow = [&]() {
            return conds.empty() || conds.back().active;
        };
        auto parentActive = [&]() {
            return conds.size() < 2 || conds[conds.size() - 2].active;
        };
        std::vector<Line> out;
        out.reserve(lines_.size());

        for (const Line& ln : lines_) {
            const std::string& t = ln.text;
            if (!t.empty() && t[0] == '@') {
                // Directive line: determine the directive word.
                size_t sp = t.find_first_of(" \t");
                std::string dir = t.substr(0, sp);
                std::string rest = sp == std::string::npos
                                       ? std::string()
                                       : t.substr(sp + 1);
                size_t rb = rest.find_first_not_of(" \t");
                size_t re = rest.find_last_not_of(" \t");
                rest = rb == std::string::npos
                           ? std::string()
                           : rest.substr(rb, re - rb + 1);
                // Strip one trailing ';' (some specs write
                // '@define X = 1;').
                if (!rest.empty() && rest.back() == ';') {
                    rest.pop_back();
                    size_t e2 = rest.find_last_not_of(" \t");
                    rest = e2 == std::string::npos
                               ? std::string()
                               : rest.substr(0, e2 + 1);
                }

                if (dir == "@define") {
                    if (!activeNow()) continue;  // dead branch: skip
                    // @define NAME [=] VALUE
                    std::string name, val;
                    size_t p = 0;
                    while (p < rest.size() &&
                           !std::isspace(static_cast<unsigned char>(
                               rest[p])) &&
                           rest[p] != '=')
                        ++p;
                    name = rest.substr(0, p);
                    while (p < rest.size() &&
                           (std::isspace(static_cast<unsigned char>(
                                rest[p])) ||
                            rest[p] == '='))
                        ++p;
                    val = rest.substr(p);
                    size_t vb = val.find_first_not_of(" \t");
                    size_t ve = val.find_last_not_of(" \t");
                    val = vb == std::string::npos
                              ? std::string()
                              : val.substr(vb, ve - vb + 1);
                    if (!validName(name) || isDefineKeyword(name)) {
                        return Result<void>::failure(errAtLine(
                            ln, "invalid @define name '" + name + "'"));
                    }
                    if (val.empty()) {
                        return Result<void>::failure(errAtLine(
                            ln, "@define '" + name + "' needs a value"));
                    }
                    if (val.front() == '{') {
                        return Result<void>::failure(errAtLine(
                            ln, "multi-line @define operand-type blocks "
                                "are not supported"));
                    }
                    // Numeric constexpr values also enter spec.macros
                    // (unquoted only; quoted values are string macros).
                    defs[name] = val;
                    if (val.front() != '"') {
                        MacroParser mp(val, spec_->macros, ln);
                        uint64_t v;
                        std::string err;
                        if (mp.run(v, err)) spec_->macros[name] = v;
                    }
                    continue;
                }
                if (dir == "@undef") {
                    if (!activeNow()) continue;
                    std::string name = rest;
                    size_t b = name.find_first_not_of(" \t");
                    size_t e = name.find_last_not_of(" \t");
                    name = b == std::string::npos
                               ? std::string()
                               : name.substr(b, e - b + 1);
                    if (!validName(name)) {
                        return Result<void>::failure(errAtLine(
                            ln, "bad @undef name '" + name + "'"));
                    }
                    defs.erase(name);
                    spec_->macros.erase(name);
                    continue;
                }
                if (dir == "@ifdef" || dir == "@ifndef") {
                    std::string name = rest;
                    size_t b = name.find_first_not_of(" \t");
                    size_t e = name.find_last_not_of(" \t");
                    name = b == std::string::npos
                               ? std::string()
                               : name.substr(b, e - b + 1);
                    if (name.size() >= 2 && name.front() == '"' &&
                        name.back() == '"')
                        name = name.substr(1, name.size() - 2);
                    if (!validName(name)) {
                        return Result<void>::failure(errAtLine(
                            ln, "bad " + dir + " name '" + name + "'"));
                    }
                    bool c = defs.count(name) != 0;
                    if (dir == "@ifndef") c = !c;
                    bool parent = activeNow();
                    conds.push_back({parent && c, c});
                    continue;
                }
                if (dir == "@if" || dir == "@elif") {
                    bool c = false;
                    std::string err;
                    if (!evalIfExpr(rest, defs, ln, c, err))
                        return Result<void>::failure(err);
                    bool parent = parentActive();
                    if (dir == "@if") {
                        conds.push_back({parent && c, c});
                    } else {
                        if (conds.empty()) {
                            return Result<void>::failure(errAtLine(
                                ln, "'@elif' without matching '@if'"));
                        }
                        Cond& top = conds.back();
                        top.active = parent && !top.taken && c;
                        top.taken = top.taken || c;
                    }
                    continue;
                }
                if (dir == "@else") {
                    if (conds.empty()) {
                        return Result<void>::failure(errAtLine(
                            ln, "'@else' without matching '@if'"));
                    }
                    Cond& top = conds.back();
                    bool parent = parentActive();
                    top.active = parent && !top.taken;
                    top.taken = true;
                    continue;
                }
                if (dir == "@endif") {
                    if (conds.empty()) {
                        return Result<void>::failure(errAtLine(
                            ln, "'@endif' without matching '@if'"));
                    }
                    conds.pop_back();
                    continue;
                }
                // @include is consumed by IncludeLoader during load;
                // anything else starting with '@' is rejected loudly.
                return Result<void>::failure(errAtLine(
                    ln, "unsupported preprocessor directive '" + dir +
                            "' (supported: @define @undef @ifdef "
                            "@ifndef @if @elif @else @endif)"));
            }

            // Ordinary line: dropped entirely inside a dead branch.
            if (!activeNow()) continue;

            // $(NAME) expansion.
            std::string text = t;
            std::string err;
            if (!expandText(text, defs, ln, err))
                return Result<void>::failure(err);

            // Track `define <NAME> = <rhs>` lines into the pp symbol
            // table so @ifdef/$(NAME) see them (the Parser performs the
            // real macro-constant parse afterwards; this is only the
            // preprocessing symbol table).
            {
                auto dt = splitTokens(text);
                if (dt.size() >= 4 && dt[0] == "define" && dt[2] == "=" &&
                    validName(dt[1]) && !isDefineKeyword(dt[1])) {
                    std::string rhs;
                    for (size_t k = 3; k < dt.size(); ++k) {
                        if (!rhs.empty()) rhs += ' ';
                        rhs += dt[k];
                    }
                    defs[dt[1]] = rhs;
                }
            }
            out.push_back({ln.number, std::move(text), ln.file});
        }
        if (!conds.empty()) {
            return Result<void>::failure(errAtLoc(
                lines_.back().file, lines_.back().number,
                "unterminated '@if'/'@ifdef' (missing '@endif')"));
        }
        lines_ = std::move(out);
        return Result<void>::success();
    }

    // Integer literal or earlier macro name (specs use $(...) macros we
    // do not preprocess; our own 'define NAME = n' macros are accepted).
    bool parseUintOrMacro(const std::string& tok, const Line& ln,
                          uint64_t& out, std::string& err) {
        if (parseUint(tok, out)) return true;
        auto it = macros_->find(tok);
        if (it != macros_->end()) {
            out = it->second;
            return true;
        }
        // $(...)-expanded text may leave a constexpr like "1+2" or
        // "FOO*4" in a single token — evaluate it with MacroParser.
        if (tok.find_first_of("+-*/%<>&|^~()") != std::string::npos) {
            MacroParser mp(tok, *macros_, ln);
            std::string merr;
            if (mp.run(out, merr)) return true;
        }
        err = errAtLine(ln, "expected integer or macro name, got '" +
                                 tok + "'");
        return false;
    }

    Result<void> failV(const Line& ln, const std::string& msg) {
        return Result<void>::failure(errAtLine(ln, msg));
    }

    // define space <name> [type=T] [size=N] [wordsize=N] [default] ;
    Result<void> parseSpaceDef(size_t i) {
        const Line& open = lines_[i];
        std::string text, err;
        if (!collectStatement(i, text, err)) return failV(open, err);
        auto toks = splitStmtTokens(text);
        if (toks.size() < 3 || toks[0] != "define" || toks[1] != "space")
            return failV(open, "malformed 'define space' statement");
        std::string name = unquote(toks[2]);
        if (!validName(name))
            return failV(open, "invalid space name '" + name + "'");
        if (spec_->spaceByName(name))
            return failV(open, "duplicate space '" + name + "'");

        SleighSpace sp;
        sp.name = name;
        sp.type = SpaceType::Ram;  // Ghidra default: ramtype
        sp.line = open.number;
        sp.file = open.file;
        bool seenType = false, seenSize = false, seenWord = false,
             seenDefault = false;
        size_t k = 3;
        while (k < toks.size()) {
            const std::string& a = toks[k];
            if (a == "default") {
                if (seenDefault)
                    return failV(open, "duplicate 'default' in space '" +
                                          name + "'");
                seenDefault = true;
                sp.isDefault = true;
                ++k;
                continue;
            }
            if (a == "type" || a == "size" || a == "wordsize") {
                if (k + 2 >= toks.size() || toks[k + 1] != "=")
                    return failV(open, "space attribute '" + a +
                                          "' needs '= <value>'");
                std::string val = unquote(toks[k + 2]);
                if (a == "type") {
                    if (seenType)
                        return failV(open, "duplicate 'type' in space '" +
                                              name + "'");
                    seenType = true;
                    sp.typeName = val;
                    // Accept the real *_space spellings plus short forms.
                    static const std::unordered_map<std::string, SpaceType>
                        kTypes = {
                            {"ram_space", SpaceType::Ram},
                            {"register_space", SpaceType::Register},
                            {"const_space", SpaceType::Const},
                            {"unique_space", SpaceType::Unique},
                            {"rom_space", SpaceType::Other},
                            {"stack_space", SpaceType::Other},
                            {"other_space", SpaceType::Other},
                            {"ram", SpaceType::Ram},
                            {"register", SpaceType::Register},
                            {"const", SpaceType::Const},
                            {"unique", SpaceType::Unique},
                        };
                    auto it = kTypes.find(val);
                    if (it == kTypes.end())
                        return failV(
                            open, "unknown space type '" + val +
                                      "' (expected ram_space|"
                                      "register_space|const_space|"
                                      "unique_space|...)");
                    sp.type = it->second;
                } else {
                    uint64_t v;
                    if (!parseUintOrMacro(val, open, v, err))
                        return failV(open, err);
                    if (v == 0 || v > 64)
                        return failV(open, "space '" + name + "' " + a +
                                              " must be 1..64 bytes");
                    if (a == "size") {
                        if (seenSize)
                            return failV(open, "duplicate 'size' in space '" +
                                                  name + "'");
                        seenSize = true;
                        sp.addrSizeBytes = static_cast<uint32_t>(v);
                    } else {
                        if (seenWord)
                            return failV(open,
                                         "duplicate 'wordsize' in space '" +
                                             name + "'");
                        seenWord = true;
                        sp.wordSizeBytes = static_cast<uint32_t>(v);
                    }
                }
                k += 3;
                continue;
            }
            return failV(open, "unknown space attribute '" + a + "'");
        }
        spec_->spaces.push_back(std::move(sp));
        return Result<void>::success();
    }

    // define <spaceName> offset=<n> size=<n> <namelist> ;
    // namelist = single name | '[' name ... ']' ('_' = gap).
    Result<void> parseRegisterDef(size_t i) {
        const Line& open = lines_[i];
        std::string text, err;
        if (!collectStatement(i, text, err)) return failV(open, err);
        auto toks = splitStmtTokens(text);
        // define <space> offset = N size = N namelist...
        if (toks.size() < 8 || toks[0] != "define" ||
            toks[2] != "offset" || toks[3] != "=" || toks[5] != "size" ||
            toks[6] != "=")
            return failV(open,
                         "expected 'define <space> offset = <n> size = "
                         "<n> <names> ;'");
        std::string spaceName = unquote(toks[1]);
        const SleighSpace* space = spec_->spaceByName(spaceName);
        if (!space)
            return failV(open, "unknown space '" + spaceName +
                                  "' (declare it with 'define space' "
                                  "first)");
        uint64_t off, sz;
        if (!parseUintOrMacro(unquote(toks[4]), open, off, err))
            return failV(open, err);
        if (!parseUintOrMacro(unquote(toks[7]), open, sz, err))
            return failV(open, err);
        if (sz == 0 || sz > 64)
            return failV(open, "register size must be 1..64 bytes");

        // namelist: toks[8..]
        size_t k = 8;
        bool bracketed = false;
        if (k < toks.size() && toks[k] == "[") {
            bracketed = true;
            ++k;
        }
        std::vector<std::string> names;
        bool closed = false;
        for (; k < toks.size(); ++k) {
            if (toks[k] == "]") {
                closed = true;
                ++k;
                break;
            }
            names.push_back(unquote(toks[k]));
        }
        if (bracketed && !closed)
            return failV(open, "unterminated '[' register list");
        if (k != toks.size())
            return failV(open, "trailing tokens after register list");
        if (!bracketed && names.size() != 1)
            return failV(open,
                         "register name list must be '[ name ... ]' or a "
                         "single name");
        if (names.empty())
            return failV(open, "register definition has no names");

        uint64_t cur = off;
        for (const auto& raw : names) {
            if (raw == "_") {  // gap: consumes a slot, defines nothing
                if (cur > UINT64_MAX - sz)
                    return failV(open, "register offset overflow");
                cur += sz;
                continue;
            }
            if (!validName(raw))
                return failV(open, "invalid register name '" + raw + "'");
            if (spec_->registers.size() >= 65536)
                return failV(open, "too many registers (>65536)");
            SleighRegister r;
            r.name = raw;
            r.space = space->name;
            r.offset = cur;
            r.sizeBytes = static_cast<uint32_t>(sz);
            r.irId = kSleighRegIdBase +
                     static_cast<uint32_t>(spec_->registers.size());
            r.line = open.number;
            r.file = open.file;
            spec_->registers.push_back(std::move(r));
            if (cur > UINT64_MAX - sz)
                return failV(open, "register offset overflow");
            cur += sz;
        }
        return Result<void>::success();
    }

    // define context <varnode> <field>=(<lo>,<hi>) [signed|noflow|hex|
    // dec] ... ;   — context bit-fields packed in one varnode.
    Result<void> parseContextDef(size_t i) {
        const Line& open = lines_[i];
        std::string text, err;
        if (!collectStatement(i, text, err)) return failV(open, err);
        auto toks = splitStmtTokens(text);
        if (toks.size() < 3 || toks[0] != "define" || toks[1] != "context")
            return failV(open, "malformed 'define context' statement");
        SleighContextDef cd;
        cd.registerName = unquote(toks[2]);
        if (cd.registerName.empty())
            return failV(open, "'define context' needs a varnode name");
        cd.line = open.number;
        cd.file = open.file;
        size_t k = 3;
        while (k < toks.size()) {
            // <name> = ( <lo> , <hi> ) [qualifiers]
            std::string fname = unquote(toks[k]);
            if (!validName(fname))
                return failV(open, "invalid context field name '" + fname +
                                      "'");
            if (k + 6 >= toks.size() || toks[k + 1] != "=" ||
                toks[k + 2] != "(" || toks[k + 4] != "," ||
                toks[k + 6] != ")")
                return failV(open, "context field '" + fname +
                                      "' must be 'name = (lo, hi)'");
            uint64_t lo, hi;
            if (!parseUintOrMacro(unquote(toks[k + 3]), open, lo, err))
                return failV(open, err);
            if (!parseUintOrMacro(unquote(toks[k + 5]), open, hi, err))
                return failV(open, err);
            if (lo > hi || hi > 0x100000)
                return failV(open, "bad bit range (" +
                                      std::to_string(lo) + "," +
                                      std::to_string(hi) + ") for context "
                                      "field '" + fname + "'");
            SleighContextField f;
            f.name = fname;
            f.lowBit = static_cast<uint32_t>(lo);
            f.highBit = static_cast<uint32_t>(hi);
            f.flow = true;
            f.hex = true;
            k += 7;
            // Optional qualifiers: signed / noflow / hex / dec
            for (;;) {
                if (k >= toks.size()) break;
                const std::string& q = toks[k];
                if (q == "signed") f.signExt = true;
                else if (q == "noflow") f.flow = false;
                else if (q == "hex") f.hex = true;
                else if (q == "dec") f.hex = false;
                else break;
                ++k;
            }
            cd.fields.push_back(std::move(f));
        }
        if (cd.fields.empty())
            return failV(open, "'define context' has no context fields");
        spec_->contexts.push_back(std::move(cd));
        return Result<void>::success();
    }

    // define bitrange <name> = <reg>[<loBit>,<sizeBits>] ... ;
    // (';' required; may span lines). One or more name=reg[lo,size]
    // items. The base register must already be defined (Ghidra doc:
    // "a bit range register must be defined on top of another normal
    // register"). loBit is the LSB index within the base register;
    // sizeBits the range width in bits.
    Result<void> parseBitrangeDef(size_t i) {
        const Line& open = lines_[i];
        std::string text, err;
        if (!collectStatement(i, text, err)) return failV(open, err);
        auto toks = splitStmtTokens(text);
        if (toks.size() < 3 || toks[0] != "define" ||
            toks[1] != "bitrange")
            return failV(open, "malformed 'define bitrange' statement");
        const size_t before = spec_->bitranges.size();
        size_t k = 2;
        while (k < toks.size()) {
            // name = reg [ lo , size ]  (8 tokens per item)
            if (k + 7 >= toks.size() || toks[k + 1] != "=" ||
                toks[k + 3] != "[" || toks[k + 5] != "," ||
                toks[k + 7] != "]")
                return failV(open, "bitrange entry must be "
                                      "'name = reg[loBit, sizeBits]'");
            std::string name = unquote(toks[k]);
            std::string reg = unquote(toks[k + 2]);
            if (!validName(name) || isDefineKeyword(name))
                return failV(open, "invalid bitrange name '" + name + "'");
            if (!validName(reg))
                return failV(open, "invalid base register '" + reg + "'");
            uint64_t lo, sz;
            if (!parseUintOrMacro(unquote(toks[k + 4]), open, lo, err))
                return failV(open, err);
            if (!parseUintOrMacro(unquote(toks[k + 6]), open, sz, err))
                return failV(open, err);
            const SleighRegister* base = spec_->registerByName(reg);
            if (!base) {
                return failV(open, "bitrange '" + name +
                                      "' base register '" + reg +
                                      "' is not defined (declare it "
                                      "with 'define <space> offset=...' "
                                      "first)");
            }
            if (sz == 0 || sz > 0x100000 || lo > 0x100000 ||
                lo + sz > static_cast<uint64_t>(base->sizeBytes) * 8) {
                return failV(open, "bitrange '" + name + "' range [" +
                                      std::to_string(lo) + "," +
                                      std::to_string(sz) +
                                      "] exceeds base register '" + reg +
                                      "' (" +
                                      std::to_string(base->sizeBytes * 8) +
                                      " bits)");
            }
            for (const auto& br : spec_->bitranges)
                if (br.name == name)
                    return failV(open, "duplicate bitrange '" + name +
                                          "'");
            SleighBitRange br;
            br.name = name;
            br.registerName = reg;
            br.loBit = static_cast<uint32_t>(lo);
            br.sizeBits = static_cast<uint32_t>(sz);
            br.line = open.number;
            br.file = open.file;
            spec_->bitranges.push_back(std::move(br));
            k += 8;
        }
        if (k != toks.size() || spec_->bitranges.size() == before)
            return failV(open, "'define bitrange' has no entries");
        return Result<void>::success();
    }

    // define pcodeop <name> [<name> ...] ;  — declares user-defined
    // p-code operations. Constructors calling them parse with
    // POp::UserOp (lift diagnostic names the op).
    Result<void> parsePcodeopDef(size_t i) {
        const Line& open = lines_[i];
        std::string text, err;
        if (!collectStatement(i, text, err)) return failV(open, err);
        auto toks = splitStmtTokens(text);
        if (toks.size() < 3 || toks[0] != "define" ||
            toks[1] != "pcodeop")
            return failV(open, "malformed 'define pcodeop' statement");
        for (size_t k = 2; k < toks.size(); ++k) {
            std::string name = unquote(toks[k]);
            if (!validName(name) || isDefineKeyword(name))
                return failV(open, "invalid pcodeop name '" + name + "'");
            for (const auto& n : spec_->pcodeops)
                if (n == name)
                    return failV(open, "duplicate pcodeop '" + name + "'");
            spec_->pcodeops.push_back(name);
        }
        return Result<void>::success();
    }

    // attach <kind> <lists> ; dispatcher — 'variables' (operand ->
    // register binding), 'names' (field -> display-string table),
    // 'values' (field -> constant-value table). All are ';'-terminated
    // statements that may span lines.
    Result<void> parseAttach(size_t i) {
        const Line& open = lines_[i];
        std::string text, err;
        if (!collectStatement(i, text, err)) return failV(open, err);
        auto toks = splitStmtTokens(text);
        if (toks.size() < 2 || toks[0] != "attach")
            return failV(open, "malformed 'attach' statement");
        if (toks[1] == "variables") return parseAttachVars(open, toks);
        if (toks[1] == "names") return parseAttachNames(open, toks);
        if (toks[1] == "values") return parseAttachValues(open, toks);
        return failV(open, "unsupported 'attach " +
                              (toks.size() > 1 ? toks[1] : std::string("?")) +
                              "' (supported: variables, names, values)");
    }

    // Shared namelist parser for the attach statements: a single name
    // or '[ name ... ]' (may contain quoted strings / '_').
    Result<void> attachNameList(const Line& open,
                                const std::vector<std::string>& toks,
                                size_t& k, std::vector<std::string>& out,
                                const char* what) {
        out.clear();
        if (k >= toks.size())
            return failV(open, std::string("missing ") + what);
        if (toks[k] == "[") {
            ++k;
            while (k < toks.size() && toks[k] != "]") {
                out.push_back(unquote(toks[k]));
                ++k;
            }
            if (k >= toks.size())
                return failV(open, "unterminated '[' " +
                                      std::string(what) + " list");
            ++k;  // consume ']'
        } else {
            out.push_back(unquote(toks[k]));
            ++k;
        }
        return Result<void>::success();
    }

    // attach variables <fieldlist> <registerlist> ;
    // REAL SLEIGH semantics (v7): the register list is a VALUE TABLE
    // shared by EVERY field in the field list — the field's decoded
    // integer value selects the register at that position ('_' entries
    // are gaps that still occupy a slot). The two lists are therefore
    // independent lengths (e.g. x86: `attach variables [ r32 reg32
    // base index ] [ EAX ECX EDX EBX ESP EBP ESI EDI ]`). One
    // SleighAttachVariables record is stored per field, each carrying
    // the whole shared table.
    Result<void> parseAttachVars(const Line& open,
                                 const std::vector<std::string>& toks) {
        auto parseNameList = [&](size_t& k,
                                 std::vector<std::string>& out,
                                 const char* what) -> Result<void> {
            return attachNameList(open, toks, k, out, what);
        };
        std::vector<std::string> fields, regs;
        size_t k = 2;
        auto r1 = parseNameList(k, fields, "field");
        if (!r1.ok) return r1;
        auto r2 = parseNameList(k, regs, "register");
        if (!r2.ok) return r2;
        if (k != toks.size())
            return failV(open, "trailing tokens in 'attach variables'");
        if (fields.empty() || regs.empty())
            return failV(open, "'attach variables' lists must be nonempty");
        for (const auto& f : fields) {
            if (f == "_")
                return failV(open, "'_' is not valid in the field list");
            if (!validName(f))
                return failV(open, "invalid field name '" + f + "'");
        }
        for (const auto& g : regs) {
            if (g != "_" && !validName(g))
                return failV(open, "invalid register name '" + g + "'");
        }
        for (const auto& f : fields) {
            SleighAttachVariables av;
            av.field = f;
            av.regs = regs;  // the whole table binds to this field
            av.line = open.number;
            av.file = open.file;
            spec_->varAttach.push_back(std::move(av));
        }
        return Result<void>::success();
    }

    // attach names <fieldlist> [ "display" ... ] ;
    // Field -> positional display-string table (recorded only).
    Result<void> parseAttachNames(const Line& open,
                                  const std::vector<std::string>& toks) {
        std::vector<std::string> fields, names;
        size_t k = 2;
        auto r1 = attachNameList(open, toks, k, fields, "field");
        if (!r1.ok) return r1;
        auto r2 = attachNameList(open, toks, k, names, "name");
        if (!r2.ok) return r2;
        if (k != toks.size())
            return failV(open, "trailing tokens in 'attach names'");
        // Real SLEIGH: the name list is a VALUE TABLE shared by every
        // field in the field list (indexed by the field's integer
        // value) — the two lists are independent lengths.
        if (fields.empty() || names.empty())
            return failV(open, "'attach names' lists must be nonempty");
        for (const auto& f : fields) {
            if (!validName(f))
                return failV(open, "invalid field name '" + f + "'");
        }
        for (size_t n = 0; n < fields.size(); ++n) {
            SleighAttachNames an;
            an.field = fields[n];
            an.names = names;  // the whole list binds to this field
            an.line = open.number;
            an.file = open.file;
            spec_->attachNames.push_back(std::move(an));
        }
        return Result<void>::success();
    }

    // attach values <fieldlist> [ <int> ... ] ;
    // Field -> positional constant-value table (recorded only). Values
    // may be integers, macro names, or signed literals.
    Result<void> parseAttachValues(const Line& open,
                                   const std::vector<std::string>& toks) {
        std::vector<std::string> fields;
        size_t k = 2;
        auto r1 = attachNameList(open, toks, k, fields, "field");
        if (!r1.ok) return r1;
        // Value list: must be bracketed (ints are not names, so the
        // generic namelist parser is unsuitable — parse tokens directly).
        std::vector<int64_t> values;
        if (k >= toks.size() || toks[k] != "[") {
            return failV(open, "'attach values' needs a '[ value ... ]' "
                                  "list");
        }
        ++k;
        while (k < toks.size() && toks[k] != "]") {
            const std::string& vt = toks[k];
            if (vt == "_") { values.push_back(0); ++k; continue; }
            int64_t v;
            if (parsePcodeInt(vt, v)) {
                values.push_back(v);
            } else {
                // Macro name?
                auto mit = macros_->find(vt);
                if (mit == macros_->end()) {
                    MacroParser mp(vt, *macros_, open);
                    uint64_t uv;
                    std::string merr;
                    if (!mp.run(uv, merr))
                        return failV(open, "bad 'attach values' entry '" +
                                              vt + "'");
                    v = static_cast<int64_t>(uv);
                } else {
                    v = static_cast<int64_t>(mit->second);
                }
                values.push_back(v);
            }
            ++k;
        }
        if (k >= toks.size())
            return failV(open, "unterminated '[' value list");
        ++k;  // consume ']'
        if (k != toks.size())
            return failV(open, "trailing tokens in 'attach values'");
        // Real SLEIGH: the value list is a VALUE TABLE shared by every
        // field in the field list — independent lengths.
        if (fields.empty() || values.empty())
            return failV(open, "'attach values' lists must be nonempty");
        for (const auto& f : fields) {
            if (!validName(f))
                return failV(open, "invalid field name '" + f + "'");
        }
        // Real SLEIGH binds the whole value TABLE to each listed field;
        // record one entry per field carrying the shared table.
        for (size_t n = 0; n < fields.size(); ++n) {
            SleighAttachValues av;
            av.field = fields[n];
            av.values = values;  // whole table per field
            av.line = open.number;
            av.file = open.file;
            spec_->attachValues.push_back(std::move(av));
        }
        return Result<void>::success();
    }

    // Merge operand vars + declared vars, resolve all identifiers.
    // Called once per constructor after the whole spec is parsed.
    //
    // Var table order (documented): operand vars (pattern field order),
    // 'local' decls (statement order), implicit temps (first-use order
    // while resolving assignment targets). Identifier resolution order:
    // ctor vars -> macro constants -> other constructors (UserOp) ->
    // line-numbered error.
    Result<void> finalizeConstructor(SleighSpec& spec,
                                     ConstructorDef& ctor) {
        const InsnPattern* pat = spec.patternByName(ctor.name);
        if (!pat) {
            return Result<void>::failure(errAtLoc(
                ctor.file, ctor.line,
                "constructor '" + ctor.name +
                    "' has no pattern with the same name"));
        }
        ctor.pattern = pat;
        const TokenDef* tok = spec.tokenByName(pat->tokenName);
        const uint32_t addrBytes = spec.addrBits / 8;

        std::unordered_map<std::string, int32_t> varIndex;
        ctor.vars.clear();
        auto addVar = [&](PCtorVar v) -> Result<void> {
            if (ctor.vars.size() >= 500) {
                return Result<void>::failure(errAtLoc(
                    ctor.file, ctor.line,
                    "constructor '" + ctor.name +
                        "' has too many variables (>500)"));
            }
            varIndex.emplace(v.name,
                             static_cast<int32_t>(ctor.vars.size()));
            ctor.vars.push_back(std::move(v));
            return Result<void>::success();
        };

        // v3/v7 register binding helpers. A 'reg <field>' operand (or
        // any field with an 'attach variables' binding — attach alone
        // makes the field a varnode in real SLEIGH) resolves to a real
        // SleighRegister. v7 INDEXED SEMANTICS: an 'attach variables'
        // register list is a VALUE TABLE shared by every attached
        // field; the field's decoded value selects the register at
        // that position at LIFT time (PCtorVar::regIndexTable). The
        // LAST 'attach variables' statement for a field wins (real
        // specs re-attach a field to refine its table, e.g. x86 creg).
        // Without an attach table the operand binds by name (field
        // name == register name) or falls back to a synthetic id.
        // Bound vars take the register's declared size (clamped to the
        // 16-byte LOAD/STORE width ceiling); indexed vars take the max
        // size across the resolved table; unbound operands keep the v2
        // synthetic-id + addrBits/8 behavior.
        auto attachTableFor = [&](const std::string& fname)
            -> const std::vector<std::string>* {
            const std::vector<std::string>* out = nullptr;
            for (const auto& av : spec.varAttach)
                if (av.field == fname) out = &av.regs;
            return out;
        };
        auto regIndexForField = [&](const std::string& fname) -> int32_t {
            return spec.registerIndexByName(fname);
        };
        auto boundRegSize = [&](int32_t ri) -> uint32_t {
            uint32_t sz = spec.registers[static_cast<size_t>(ri)].sizeBytes;
            if (sz == 0) return addrBytes;
            return std::min<uint32_t>(sz, 16);
        };
        // Append (or reuse — callers check varIndex first) a var bound to
        // a defined register. Returns the vars index.
        auto addRegisterVar = [&](const std::string& name, int32_t ri,
                                  int32_t& outIdx) -> Result<void> {
            if (ctor.vars.size() >= 500) {
                return Result<void>::failure(errAtLoc(
                    ctor.file, ctor.line,
                    "constructor '" + ctor.name +
                        "' has too many variables (>500)"));
            }
            PCtorVar v;
            v.name = name;
            v.kind = PVarKind::Register;
            v.regIndex = ri;
            v.sizeBytes = boundRegSize(ri);
            outIdx = static_cast<int32_t>(ctor.vars.size());
            varIndex.emplace(name, outIdx);
            ctor.vars.push_back(std::move(v));
            return Result<void>::success();
        };
        // v5: append a PVarKind::BitRange var for a NON-byte-aligned
        // 'define bitrange' name (recorded; lift diagnostic). The var
        // keeps the base register index + bit offsets for diagnostics.
        auto addBitRangeVar = [&](const std::string& name,
                                  const SleighBitRange& br,
                                  int32_t& outIdx) -> Result<void> {
            if (ctor.vars.size() >= 500) {
                return Result<void>::failure(errAtLoc(
                    ctor.file, ctor.line,
                    "constructor '" + ctor.name +
                        "' has too many variables (>500)"));
            }
            PCtorVar v;
            v.name = name;
            v.kind = PVarKind::BitRange;
            v.regIndex = spec.registerIndexByName(br.registerName);
            v.bitLoBit = br.loBit;
            v.bitSizeBits = br.sizeBits;
            v.sizeBytes = std::max<uint32_t>(1, (br.sizeBits + 7) / 8);
            outIdx = static_cast<int32_t>(ctor.vars.size());
            varIndex.emplace(name, outIdx);
            ctor.vars.push_back(std::move(v));
            return Result<void>::success();
        };
        // True when a bitrange name denotes a byte-aligned range — those
        // were synthesized into `registers` and resolve as registers.
        auto isByteAlignedBitRange = [](const SleighBitRange& br) {
            return br.loBit % 8 == 0 && br.sizeBits % 8 == 0 &&
                   br.sizeBits != 0;
        };

        // 1. Operand vars (pattern field order).
        for (size_t k = 0; k < pat->operandFields.size(); ++k) {
            const std::string& fname = pat->operandFields[k];
            PCtorVar v;
            v.name = fname;
            v.operandIndex = static_cast<int32_t>(k);
            v.fieldName = fname;
            bool markedReg = std::find(pat->regFields.begin(),
                                       pat->regFields.end(),
                                       fname) != pat->regFields.end();
            const std::vector<std::string>* table = attachTableFor(fname);
            // 'reg <field>' marker or an 'attach variables' binding:
            // the operand is a register reference. With an attach table
            // the field VALUE indexes it at lift time (v7); otherwise
            // the operand binds by name or stays synthetic.
            if (markedReg || table != nullptr) {
                v.kind = PVarKind::OperandReg;
                v.sizeBytes = addrBytes;
                if (table != nullptr) {
                    // Indexed operand: resolve each table entry to a
                    // spec.registers index now ('_' gaps and unknown
                    // names stay -1 -> lift-time diagnostic if hit).
                    v.regIndexTable.reserve(table->size());
                    uint32_t maxSz = 0;
                    for (const auto& rn : *table) {
                        int32_t ri = -1;
                        if (rn != "_") ri = regIndexForField(rn);
                        v.regIndexTable.push_back(ri);
                        if (ri >= 0)
                            maxSz = std::max<uint32_t>(
                                maxSz, boundRegSize(ri));
                    }
                    if (maxSz != 0) v.sizeBytes = maxSz;
                } else {
                    int32_t ri = regIndexForField(fname);
                    if (ri >= 0) {
                        v.regIndex = ri;
                        v.sizeBytes = boundRegSize(ri);
                    }
                }
            } else {
                v.kind = PVarKind::OperandImm;
                v.sizeBytes = addrBytes;
                if (tok) {
                    if (const FieldDef* f = tok->field(fname)) {
                        uint64_t bytes = (f->width + 7) / 8;
                        v.sizeBytes = static_cast<uint32_t>(std::max<
                            uint64_t>(1, std::min<uint64_t>(8, bytes)));
                    }
                }
            }
            auto r = addVar(std::move(v));
            if (!r.ok) return r;
        }

        // 1b. 'regpair <name> <field> <bias>' vars (subset extension):
        // an extra register view of an indexed operand field — same
        // attach table, index = decoded value + bias (MIPS32 dmfc1/
        // dmtc1's rt+1 GPR-pair half). Requires the base operand var
        // to be an indexed OperandReg; pattern validation already
        // checked the field name and name uniqueness.
        for (const auto& rp : pat->regPairs) {
            const auto bit = varIndex.find(rp.field);
            if (bit == varIndex.end()) {
                return Result<void>::failure(errAtLoc(
                    ctor.file, ctor.line,
                    "constructor '" + ctor.name + "' regpair field '" +
                        rp.field + "' is not a constructor variable"));
            }
            const PCtorVar& base = ctor.vars[static_cast<size_t>(bit->second)];
            if (base.kind != PVarKind::OperandReg ||
                base.regIndexTable.empty()) {
                return Result<void>::failure(errAtLoc(
                    ctor.file, ctor.line,
                    "constructor '" + ctor.name + "' regpair field '" +
                        rp.field + "' is not an indexed register operand"));
            }
            if (varIndex.count(rp.name)) {
                return Result<void>::failure(errAtLoc(
                    ctor.file, ctor.line,
                    "constructor '" + ctor.name +
                        "' has duplicate variable '" + rp.name + "'"));
            }
            PCtorVar v;
            v.name = rp.name;
            v.kind = PVarKind::OperandReg;
            v.fieldName = rp.field;
            v.operandIndex = base.operandIndex;
            v.regIndexTable = base.regIndexTable;
            v.regIndexBias = rp.bias;
            v.sizeBytes = base.sizeBytes;
            auto r = addVar(std::move(v));
            if (!r.ok) return r;
        }

        // 2. 'local' decls, in statement order. Duplicate names against
        //    operands or other locals are errors.
        for (const auto& st : ctor.stmts) {
            if (st.kind != PStmtKind::LocalDecl) continue;
            if (varIndex.count(st.dstName)) {
                Line at{st.line, "", st.file};
                return Result<void>::failure(errAtLine(
                    at, "duplicate variable '" + st.dstName +
                            "' in constructor '" + ctor.name + "'"));
            }
            PCtorVar v;
            v.name = st.dstName;
            v.kind = PVarKind::Local;
            v.sizeBytes = st.localSize ? st.localSize : addrBytes;
            auto r = addVar(std::move(v));
            if (!r.ok) return r;
        }

        // 3. Resolve statements in order. Assignment targets matching no
        //    existing var become implicit temps (first-use order).
        std::unordered_set<std::string> ctorNames;
        for (const auto& c : spec.constructors) ctorNames.insert(c.name);

        auto resolveName = [&](const std::string& name, const Line& at,
                               PArg& out) -> Result<void> {
            auto vit = varIndex.find(name);
            if (vit != varIndex.end()) {
                out.kind = PArg::Kind::Var;
                out.var = vit->second;
                out.name.clear();
                return Result<void>::success();
            }
            auto mit = macros_->find(name);
            if (mit != macros_->end()) {
                out.kind = PArg::Kind::Imm;
                out.imm = static_cast<int64_t>(mit->second);
                out.name.clear();
                return Result<void>::success();
            }
            // v3: a name matching a defined register becomes a var bound
            // to that register's real IR id (PVarKind::Register).
            int32_t ri = spec.registerIndexByName(name);
            if (ri >= 0) {
                int32_t idx = -1;
                auto r = addRegisterVar(name, ri, idx);
                if (!r.ok) return r;
                out.kind = PArg::Kind::Var;
                out.var = idx;
                out.name.clear();
                return Result<void>::success();
            }
            // v5: a NON-byte-aligned 'define bitrange' name resolves to
            // a recorded BitRange var (lift diagnostic). Byte-aligned
            // ones already resolved as registers above.
            if (const SleighBitRange* br = spec.bitrangeByName(name)) {
                if (!isByteAlignedBitRange(*br)) {
                    int32_t idx = -1;
                    auto r = addBitRangeVar(name, *br, idx);
                    if (!r.ok) return r;
                    out.kind = PArg::Kind::Var;
                    out.var = idx;
                    out.name.clear();
                    return Result<void>::success();
                }
            }
            // v10: built-in 'pc' pseudo-varnode — the address of the
            // instruction being lifted. Lowered to Imm(insnAddr) at
            // lift time so pc-relative branch targets fold to a
            // constant CondJump/Jump target. A spec-declared register,
            // macro, ctor var, or constructor of the same name wins
            // (checked above/below), matching real SLEIGH where `pc`
            // is just a varnode name.
            if (name == "pc") {
                int32_t idx = -1;
                auto vit2 = varIndex.find(name);
                if (vit2 != varIndex.end()) {
                    idx = vit2->second;
                } else {
                    if (ctor.vars.size() >= 500) {
                        return Result<void>::failure(errAtLine(
                            at, "constructor '" + ctor.name +
                                    "' has too many variables (>500)"));
                    }
                    PCtorVar v;
                    v.name = name;
                    v.kind = PVarKind::Pc;
                    v.sizeBytes = addrBytes;
                    idx = static_cast<int32_t>(ctor.vars.size());
                    varIndex.emplace(name, idx);
                    ctor.vars.push_back(std::move(v));
                }
                out.kind = PArg::Kind::Var;
                out.var = idx;
                out.name.clear();
                return Result<void>::success();
            }
            if (ctorNames.count(name)) {
                out.kind = PArg::Kind::UserOp;
                out.name = name;
                return Result<void>::success();
            }
            return Result<void>::failure(errAtLine(
                at, "unresolved identifier '" + name +
                        "' in constructor '" + ctor.name + "'"));
        };

        std::function<Result<void>(PExpr&, const Line&)> resolveExpr =
            [&](PExpr& ex, const Line& at) -> Result<void> {
            // v5: an op name declared by 'define pcodeop' becomes
            // POp::UserOp (distinct from POp::Unknown at lift time).
            if (ex.op == POp::Unknown && spec.pcodeopByName(ex.opName))
                ex.op = POp::UserOp;
            for (auto& a : ex.args) {
                if (a.kind == PArg::Kind::Bad) {
                    auto r = resolveName(a.name, at, a);
                    if (!r.ok) return r;
                } else if (a.kind == PArg::Kind::Expr && a.expr) {
                    // Nested exprs are shared_ptr<const>: resolve a copy
                    // and re-seat the pointer.
                    PExpr copy = *a.expr;
                    auto r = resolveExpr(copy, at);
                    if (!r.ok) return r;
                    a.expr = std::make_shared<const PExpr>(std::move(copy));
                }
            }
            return Result<void>::success();
        };

        auto resolveArg = [&](PArg& a, const Line& at) -> Result<void> {
            if (a.kind == PArg::Kind::Bad) return resolveName(a.name, at, a);
            if (a.kind == PArg::Kind::Expr && a.expr) {
                PExpr copy = *a.expr;
                auto r = resolveExpr(copy, at);
                if (!r.ok) return r;
                a.expr = std::make_shared<const PExpr>(std::move(copy));
            }
            return Result<void>::success();
        };

        auto resolveDst = [&](const std::string& name, const Line& at,
                              int32_t& out) -> Result<void> {
            auto vit = varIndex.find(name);
            if (vit != varIndex.end()) {
                out = vit->second;
                return Result<void>::success();
            }
            // v3: assignment to a defined register name binds to the
            // real register (e.g. `r0 = INT_ADD(r1, r2)`).
            int32_t ri = spec.registerIndexByName(name);
            if (ri >= 0) {
                int32_t idx = -1;
                auto r = addRegisterVar(name, ri, idx);
                if (!r.ok) return r;
                out = idx;
                return Result<void>::success();
            }
            // v5: assignment/'with' target naming a NON-byte-aligned
            // bitrange -> recorded BitRange var (lift diagnostic).
            if (const SleighBitRange* br = spec.bitrangeByName(name)) {
                if (!isByteAlignedBitRange(*br)) {
                    int32_t idx = -1;
                    auto r = addBitRangeVar(name, *br, idx);
                    if (!r.ok) return r;
                    out = idx;
                    return Result<void>::success();
                }
            }
            // v10: 'pc' is the read-only instruction-address
            // pseudo-varnode — never an assignment target (unless the
            // spec declared a real register of that name, handled
            // above).
            if (name == "pc") {
                return Result<void>::failure(errAtLine(
                    at, "cannot assign to 'pc' in constructor '" +
                            ctor.name + "' (read-only pseudo-varnode)"));
            }
            // Implicit temp, addrBits-sized.
            if (ctor.vars.size() >= 500) {
                return Result<void>::failure(errAtLoc(
                    at.file, at.number,
                    "constructor '" + ctor.name +
                        "' has too many variables (>500)"));
            }
            PCtorVar v;
            v.name = name;
            v.kind = PVarKind::Temp;
            v.sizeBytes = addrBytes;
            out = static_cast<int32_t>(ctor.vars.size());
            varIndex.emplace(name, out);
            ctor.vars.push_back(std::move(v));
            return Result<void>::success();
        };

        for (auto& st : ctor.stmts) {
            Line at{st.line, "", st.file};
            if (st.kind == PStmtKind::Assign ||
                st.kind == PStmtKind::LocalDecl ||
                st.kind == PStmtKind::With) {
                auto r = resolveDst(st.dstName, at, st.dst);
                if (!r.ok) return r;
            }
            // A default-constructed PExpr (no init on LocalDecl) has
            // empty opName AND no args — skip resolution for it.
            if (!st.expr.opName.empty() || !st.expr.args.empty()) {
                auto r = resolveExpr(st.expr, at);
                if (!r.ok) return r;
            }
            if (st.kind == PStmtKind::Store ||
                st.kind == PStmtKind::CBranch ||
                st.kind == PStmtKind::CCode) {
                // Store: value operand; CBranch: branch target; CCode:
                // call target (the cond lives in expr, args in callArgs —
                // see PStmtKind::CCode).
                auto r = resolveArg(st.storeVal, at);
                if (!r.ok) return r;
            }
            for (auto& ca : st.callArgs) {
                auto r = resolveArg(ca, at);
                if (!r.ok) return r;
            }
        }
        return Result<void>::success();
    }
};

}  // namespace

// ---------------------------------------------------------------------------
// .cspec XML parser (v6) — see the CSPEC section of sleigh.hpp for the
// covered subset. Real .cspec files are XML (<compiler_spec> root);
// this is a small hand-rolled tokenizer + recursive-descent parser,
// NOT a general XML library. It handles the constructs .cspec files
// actually use: elements, attributes (single/double quoted),
// self-closing tags, comments, CDATA, DOCTYPE, and processing
// instructions. Text content is captured but never interpreted.
// ---------------------------------------------------------------------------
namespace cspec_detail {

enum class XKind : uint8_t { Open, Close, Empty, Text };

struct XTok {
    XKind kind = XKind::Text;
    std::string name;                                  // element name
    std::vector<std::pair<std::string, std::string>> attrs;
    std::string text;                                  // Text payload
    size_t line = 0;                                   // 1-based
};

struct XmlScanner {
    std::string_view s;
    size_t pos = 0;
    size_t line = 1;

    explicit XmlScanner(std::string_view t) : s(t) {}

    char peek(size_t off = 0) const {
        return pos + off < s.size() ? s[pos + off] : '\0';
    }
    char get() {
        char c = peek();
        if (c == '\n') ++line;
        if (pos < s.size()) ++pos;
        return c;
    }
    bool startsWith(std::string_view p) const {
        return pos + p.size() <= s.size() &&
               s.substr(pos, p.size()) == p;
    }
    void skip(std::string_view p) {
        for (size_t i = 0; i < p.size(); ++i) get();
    }
    // Skip until `end` marker (inclusive); false on EOF.
    bool skipUntil(std::string_view end) {
        while (pos < s.size()) {
            if (startsWith(end)) { skip(end); return true; }
            get();
        }
        return false;
    }

    // Tokenize the whole document. Returns false + err on malformed XML.
    bool run(std::vector<XTok>& out, std::string& err) {
        while (pos < s.size()) {
            if (peek() != '<') {
                // Character data.
                size_t start = pos;
                size_t startLine = line;
                std::string text;
                while (pos < s.size() && peek() != '<') text += get();
                (void)start;
                out.push_back({XKind::Text, {}, {}, std::move(text),
                               startLine});
                continue;
            }
            size_t tokLine = line;
            if (startsWith("<!--")) {
                skip("<!--");
                if (!skipUntil("-->")) {
                    err = errAt(tokLine, "unterminated XML comment");
                    return false;
                }
                continue;
            }
            if (startsWith("<![CDATA[")) {
                skip("<![CDATA[");
                std::string text;
                while (pos < s.size() && !startsWith("]]>"))
                    text += get();
                if (!startsWith("]]>")) {
                    err = errAt(tokLine, "unterminated CDATA section");
                    return false;
                }
                skip("]]>");
                out.push_back({XKind::Text, {}, {}, std::move(text),
                               tokLine});
                continue;
            }
            if (startsWith("<?")) {
                skip("<?");
                if (!skipUntil("?>")) {
                    err = errAt(tokLine, "unterminated processing "
                                          "instruction");
                    return false;
                }
                continue;
            }
            if (startsWith("<!")) {
                // DOCTYPE / other markup declaration: skip to '>' while
                // honoring quotes and an internal '[...]' subset.
                skip("<!");
                int bracket = 0;
                char quote = 0;
                bool closed = false;
                while (pos < s.size()) {
                    char c = peek();
                    if (quote) {
                        if (c == quote) quote = 0;
                        get();
                        continue;
                    }
                    if (c == '"' || c == '\'') { quote = c; get(); continue; }
                    if (c == '[') ++bracket;
                    else if (c == ']') { if (bracket > 0) --bracket; }
                    else if (c == '>' && bracket == 0) { get(); closed = true; break; }
                    get();
                }
                if (!closed) {
                    err = errAt(tokLine, "unterminated '<!' declaration");
                    return false;
                }
                continue;
            }
            if (startsWith("</")) {
                skip("</");
                std::string name = readName();
                if (name.empty()) {
                    err = errAt(tokLine, "malformed closing tag");
                    return false;
                }
                skipWs();
                if (peek() != '>') {
                    err = errAt(tokLine, "malformed closing tag '" + name +
                                          "'");
                    return false;
                }
                get();
                out.push_back({XKind::Close, std::move(name), {}, {},
                               tokLine});
                continue;
            }
            // Open or empty element.
            skip("<");
            std::string name = readName();
            if (name.empty()) {
                err = errAt(tokLine, "malformed tag (expected element "
                                      "name)");
                return false;
            }
            XTok t;
            t.name = name;
            t.line = tokLine;
            // Attributes until '>' or '/>'.
            for (;;) {
                skipWs();
                if (pos >= s.size()) {
                    err = errAt(tokLine, "unterminated tag '" + name + "'");
                    return false;
                }
                if (peek() == '>') { get(); t.kind = XKind::Open; break; }
                if (peek() == '/' && peek(1) == '>') {
                    get(); get(); t.kind = XKind::Empty; break;
                }
                std::string an = readName();
                if (an.empty()) {
                    err = errAt(line, "malformed attribute in tag '" + name +
                                       "'");
                    return false;
                }
                skipWs();
                std::string val;
                if (peek() == '=') {
                    get();
                    skipWs();
                    char q = peek();
                    if (q == '"' || q == '\'') {
                        get();
                        size_t vline = line;
                        while (pos < s.size() && peek() != q) val += get();
                        if (pos >= s.size()) {
                            err = errAt(vline, "unterminated attribute "
                                                  "value in tag '" + name +
                                              "'");
                            return false;
                        }
                        get();  // closing quote
                    } else {
                        // Unquoted value: up to whitespace or '>'.
                        while (pos < s.size() &&
                               !std::isspace(static_cast<unsigned char>(peek())) &&
                               peek() != '>' && !(peek() == '/' && peek(1) == '>'))
                            val += get();
                    }
                }
                t.attrs.emplace_back(std::move(an), std::move(val));
            }
            out.push_back(std::move(t));
        }
        return true;
    }

private:
    void skipWs() {
        while (pos < s.size() &&
               std::isspace(static_cast<unsigned char>(peek())))
            get();
    }
    std::string readName() {
        std::string n;
        while (pos < s.size()) {
            char c = peek();
            if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' ||
                c == '-' || c == ':' || c == '.')
                n += get();
            else
                break;
        }
        return n;
    }
};

class CspecParser {
public:
    explicit CspecParser(std::vector<XTok> toks) : toks_(std::move(toks)) {}

    Result<SleighCspec> run() {
        // Text before the root element must be whitespace only.
        size_t i = 0;
        for (; i < toks_.size(); ++i) {
            const XTok& t = toks_[i];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "text before <compiler_spec> "
                                              "root element");
            } else {
                break;
            }
        }
        if (i == npos || i >= toks_.size() ||
            toks_[i].name != "compiler_spec") {
            return failAt(i < toks_.size() ? toks_[i].line : 0,
                          "expected <compiler_spec> root element "
                          "(.cspec files are XML)");
        }
        if (toks_[i].kind == XKind::Empty) {
            // <compiler_spec/> — valid but empty.
            return Result<SleighCspec>::success(std::move(spec_));
        }
        if (toks_[i].kind != XKind::Open) {
            return failAt(toks_[i].line, "expected <compiler_spec> "
                                          "root element");
        }
        pos_ = i + 1;
        bool closed = false;
        while (pos_ < toks_.size()) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "unexpected text inside "
                                              "<compiler_spec>");
                ++pos_;
                continue;
            }
            if (t.kind == XKind::Close) {
                if (t.name != "compiler_spec")
                    return failAt(t.line, "unexpected closing tag </" +
                                              t.name + ">");
                ++pos_;
                closed = true;
                break;
            }
            if (!parseTop(t)) return Result<SleighCspec>::failure(err_);
        }
        if (!closed)
            return failAt(toks_[i].line, "unterminated <compiler_spec> "
                                          "element");
        // Trailing content after the root must be whitespace text only.
        for (; pos_ < toks_.size(); ++pos_) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "trailing content after "
                                              "</compiler_spec>");
            } else {
                return failAt(t.line, "trailing element after "
                                          "</compiler_spec>");
            }
        }
        return Result<SleighCspec>::success(std::move(spec_));
    }

private:
    static constexpr size_t npos = static_cast<size_t>(-1);
    std::vector<XTok> toks_;
    size_t pos_ = 0;
    SleighCspec spec_;
    std::string err_;

    static bool onlyWs(const std::string& s) {
        for (char c : s)
            if (!std::isspace(static_cast<unsigned char>(c))) return false;
        return true;
    }
    Result<SleighCspec> failAt(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "cspec: " + msg;
        return Result<SleighCspec>::failure(err_);
    }
    bool fail(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "cspec: " + msg;
        return false;
    }
    static const std::string* attr(const XTok& t, const char* name) {
        for (const auto& a : t.attrs)
            if (a.first == name) return &a.second;
        return nullptr;
    }
    // Parse a non-negative integer attribute value.
    static bool parseU64(const std::string& s, uint64_t& out) {
        return parseUint(s, out);
    }

    // Consume tokens until the Close matching the element whose Open
    // was just consumed (name-stack depth tracking). False on EOF or a
    // mismatched close (err_ set either way).
    bool skipElementBody(const std::string& openName) {
        std::vector<std::string> stack(1, openName);
        while (pos_ < toks_.size()) {
            const XTok& t = toks_[pos_++];
            if (t.kind == XKind::Open) {
                stack.push_back(t.name);
            } else if (t.kind == XKind::Close) {
                if (t.name != stack.back()) {
                    fail(t.line, "mismatched closing tag </" + t.name +
                                     "> (expected </" + stack.back() + ">)");
                    return false;
                }
                stack.pop_back();
                if (stack.empty()) return true;
            }
        }
        fail(0, "unterminated <" + openName + "> element");
        return false;
    }

    // Skip one element: toks_[pos_] must be an element token (Open,
    // Empty, or — defensively — anything else, which is just consumed).
    bool skipOne() {
        const XTok& t = toks_[pos_];
        if (t.kind == XKind::Open) {
            std::string name = t.name;
            ++pos_;
            return skipElementBody(name);
        }
        ++pos_;
        return true;
    }

    // Iterate child elements of the current container until its Close.
    // `fn` is called for each child Open/Empty token; fn consumes the
    // element itself (parse*) or calls skipOne(). Whitespace Text is
    // skipped; non-ws Text is an error.
    template <typename F>
    bool forEachChild(const std::string& closeName, F&& fn) {
        while (pos_ < toks_.size()) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text)) {
                    fail(t.line, "unexpected text inside <" + closeName +
                                     ">");
                    return false;
                }
                ++pos_;
                continue;
            }
            if (t.kind == XKind::Close) {
                if (t.name != closeName) {
                    fail(t.line, "unexpected closing tag </" + t.name +
                                     "> inside <" + closeName + ">");
                    return false;
                }
                ++pos_;
                return true;
            }
            if (!fn(t)) return false;
        }
        fail(0, "unterminated <" + closeName + "> element");
        return false;
    }

    bool parseTop(const XTok& t) {
        const std::string& n = t.name;
        if (t.kind == XKind::Empty) {
            // Self-closing top-level element: read attrs, consume.
            if (n == "stackpointer") parseStackpointer(t);
            else if (n == "funcptr") parseFuncptr(t);
            ++pos_;  // other empty top-level elements: ignore
            return true;
        }
        // Open element: dispatch by name; parseKnown consumes the Open
        // token itself, then iterates children to the matching Close.
        if (n == "stackpointer" || n == "returnaddress" ||
            n == "data_organization" || n == "default_proto" ||
            n == "funcptr") {
            return parseKnown(n, t);
        }
        // Unknown top-level element: skip whole subtree.
        return skipOne();
    }

    // Each parse* takes the element's Open token (== toks_[pos_]) and
    // consumes it first, then iterates children to the matching Close.
    bool parseKnown(const std::string& n, const XTok& openTok) {
        if (n == "stackpointer") {
            parseStackpointer(openTok);
            ++pos_;
            return forEachChild("stackpointer",
                                [&](const XTok&) { return skipOne(); });
        }
        if (n == "funcptr") {
            parseFuncptr(openTok);
            ++pos_;
            return forEachChild("funcptr",
                                [&](const XTok&) { return skipOne(); });
        }
        if (n == "returnaddress") return parseReturnaddress(openTok);
        if (n == "data_organization") return parseDataOrg(openTok);
        if (n == "default_proto") return parseDefaultProto(openTok);
        return skipOne();
    }

    bool parseDefaultProto(const XTok& openTok) {
        ++pos_;  // consume '<default_proto ...>'
        return forEachChild("default_proto", [&](const XTok& c) {
            if (c.kind == XKind::Open && c.name == "prototype")
                return parsePrototype(c);
            return skipOne();
        });
    }

    void parseStackpointer(const XTok& t) {
        if (const std::string* v = attr(t, "register"))
            spec_.stackPointerReg = *v;
        if (const std::string* v = attr(t, "space"))
            spec_.stackPointerSpace = *v;
        if (const std::string* v = attr(t, "growth"))
            spec_.stackGrowsPositive = (*v == "positive");
        if (const std::string* v = attr(t, "reversejustify"))
            spec_.stackReverseJustify = (*v == "true" || *v == "1");
    }

    void parseFuncptr(const XTok& t) {
        if (const std::string* v = attr(t, "align")) {
            uint64_t a;
            if (parseU64(*v, a) && a <= 4096)
                spec_.funcptrAlign = static_cast<uint32_t>(a);
        }
    }

    // <returnaddress> has exactly one varnode child: <register name> or
    // <varnode space offset size>. Additional children are skipped.
    bool parseReturnaddress(const XTok& openTok) {
        (void)openTok;
        ++pos_;  // consume '<returnaddress ...>'
        spec_.hasReturnAddress = true;
        return forEachChild("returnaddress", [&](const XTok& c) {
            if (c.kind == XKind::Empty || c.kind == XKind::Open) {
                if (c.name == "register") {
                    if (const std::string* v = attr(c, "name")) {
                        spec_.returnAddressIsRegister = true;
                        spec_.returnAddressReg = *v;
                    }
                    return skipOne();
                }
                if (c.name == "varnode") {
                    if (!spec_.returnAddressIsRegister) {
                        if (const std::string* v = attr(c, "space"))
                            spec_.returnAddressSpace = *v;
                        if (const std::string* v = attr(c, "offset")) {
                            uint64_t o;
                            if (parseU64(*v, o))
                                spec_.returnAddressOffset = o;
                        }
                        if (const std::string* v = attr(c, "size")) {
                            uint64_t z;
                            if (parseU64(*v, z) && z <= 64)
                                spec_.returnAddressSize =
                                    static_cast<uint32_t>(z);
                        }
                    }
                }
                return skipOne();
            }
            return skipOne();
        });
    }

    bool parseDataOrg(const XTok& openTok) {
        (void)openTok;
        ++pos_;  // consume '<data_organization ...>'
        return forEachChild("data_organization", [&](const XTok& c) {
            if (c.kind != XKind::Empty) return skipOne();
            ++pos_;  // consume the empty element
            const std::string* v = attr(c, "value");
            if (!v) return true;
            uint64_t n;
            if (!parseU64(*v, n) || n > 1u << 20) return true;
            uint32_t val = static_cast<uint32_t>(n);
            if (c.name == "pointer_size") spec_.pointerSizeBytes = val;
            else if (c.name == "machine_alignment")
                spec_.machineAlignment = val;
            else if (c.name == "default_alignment")
                spec_.defaultAlignment = val;
            else if (c.name == "default_pointer_alignment")
                spec_.defaultPointerAlignment = val;
            return true;
        });
    }

    bool parsePrototype(const XTok& openTok) {
        SleighCspecProto p;
        p.line = openTok.line;
        if (const std::string* v = attr(openTok, "name")) p.name = *v;
        if (const std::string* v = attr(openTok, "extrapop"))
            p.extrapop = *v;
        if (const std::string* v = attr(openTok, "stackshift")) {
            // stackshift may be negative; allow a leading '-'.
            if (!v->empty() && (*v)[0] == '-') {
                uint64_t m;
                if (parseU64(v->substr(1), m) && m <=
                        static_cast<uint64_t>(INT64_MAX) + 1)
                    p.stackshift = m ==
                            static_cast<uint64_t>(INT64_MAX) + 1
                        ? INT64_MIN
                        : -static_cast<int64_t>(m);
            } else {
                uint64_t u;
                if (parseU64(*v, u) && u <=
                        static_cast<uint64_t>(INT64_MAX))
                    p.stackshift = static_cast<int64_t>(u);
            }
        }
        ++pos_;  // consume '<prototype ...>'
        bool ok = forEachChild("prototype", [&](const XTok& c) {
            if (c.kind != XKind::Open) return skipOne();
            if (c.name == "input") {
                return parsePentryList(c, p.intInputs, p.fpInputs,
                                       &p.stackArgs);
            }
            if (c.name == "output") {
                return parsePentryList(c, p.intOutputs, p.fpOutputs,
                                       nullptr);
            }
            if (c.name == "unaffected") {
                return parseRegList(c, p.unaffected);
            }
            if (c.name == "killedbycall") {
                return parseRegList(c, p.killedByCall);
            }
            return skipOne();
        });
        if (!ok) return false;
        spec_.protos.push_back(std::move(p));
        return true;
    }

    // <input>/<output>: ordered <pentry> elements. For each pentry the
    // FIRST <register name="R"/> child supplies the register name;
    // storage="hiddenret" pentries are skipped; float classification
    // comes from storage/metatype/extension == "float". `stackOut`,
    // when non-null (<input> only), collects the offset of each
    // register-less pentry's first <addr offset="N"> child — the
    // stack-passed parameter slots (v7, recorded only).
    bool parsePentryList(const XTok& openTok,
                         std::vector<std::string>& ints,
                         std::vector<std::string>& fps,
                         std::vector<int64_t>* stackOut) {
        ++pos_;  // consume '<input ...>' / '<output ...>'
        return forEachChild(openTok.name, [&](const XTok& c) {
            if (c.kind != XKind::Open || c.name != "pentry")
                return skipOne();
            return parsePentry(c, ints, fps, stackOut);
        });
    }

    // One <pentry>: classify from its attributes, find the first
    // <register name> child, skip everything else.
    bool parsePentry(const XTok& c,
                     std::vector<std::string>& ints,
                     std::vector<std::string>& fps,
                     std::vector<int64_t>* stackOut) {
        const std::string* storage = attr(c, "storage");
        const std::string* metatype = attr(c, "metatype");
        const std::string* extension = attr(c, "extension");
        bool isHidden = storage && *storage == "hiddenret";
        bool isFloat = (storage && *storage == "float") ||
                       (metatype && *metatype == "float") ||
                       (extension && *extension == "float");
        std::string regName;
        int64_t addrOffset = -1;
        ++pos_;  // consume '<pentry ...>'
        bool ok = forEachChild("pentry", [&](const XTok& g) {
            if (g.name == "register" && regName.empty()) {
                if (const std::string* v = attr(g, "name"))
                    regName = *v;
                // Consume: Empty -> ++pos_, Open -> skip body.
                return skipOne();
            }
            if (g.name == "addr" && addrOffset < 0) {
                if (const std::string* v = attr(g, "offset")) {
                    uint64_t u;
                    // <addr offset> may be signed; plain u64 first,
                    // then a leading-'-' form.
                    if (parseU64(*v, u) && u <=
                            static_cast<uint64_t>(INT64_MAX)) {
                        addrOffset = static_cast<int64_t>(u);
                    } else if (!v->empty() && (*v)[0] == '-' &&
                               parseU64(v->substr(1), u) &&
                               u <= static_cast<uint64_t>(INT64_MAX)) {
                        addrOffset = -static_cast<int64_t>(u);
                    }
                }
                return skipOne();
            }
            return skipOne();
        });
        if (!ok) return false;
        if (!isHidden && !regName.empty())
            (isFloat ? fps : ints).push_back(std::move(regName));
        // Stack-passed parameter slot: a non-hidden pentry with no
        // register child but an <addr> child. Recorded for <input>
        // only (stackOut != nullptr); never reaches conv (no model).
        if (stackOut && !isHidden && regName.empty() && addrOffset >= 0)
            stackOut->push_back(addrOffset);
        return true;
    }

    // <unaffected>/<killedbycall>: <register name> children only;
    // <varnode>/<addr> children carry no name and are skipped.
    bool parseRegList(const XTok& openTok,
                      std::vector<std::string>& out) {
        ++pos_;  // consume '<unaffected>/<killedbycall ...>'
        return forEachChild(openTok.name, [&](const XTok& c) {
            if ((c.kind == XKind::Empty || c.kind == XKind::Open) &&
                c.name == "register") {
                if (const std::string* v = attr(c, "name"))
                    out.push_back(*v);
                return skipOne();  // Empty: ++pos_; Open: skip body
            }
            return skipOne();
        });
    }
};

}  // namespace cspec_detail

Result<SleighCspec> parseSleighCspec(std::string_view text) {
    cspec_detail::XmlScanner scan(text);
    std::vector<cspec_detail::XTok> toks;
    std::string err;
    if (!scan.run(toks, err)) return Result<SleighCspec>::failure(err);
    cspec_detail::CspecParser p(std::move(toks));
    return p.run();
}

Result<SleighCspec> parseSleighCspecFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        return Result<SleighCspec>::failure(
            "cannot open cspec file '" + path + "'");
    }
    std::streamoff sz = f.tellg();
    if (sz < 0) {
        return Result<SleighCspec>::failure(
            "cannot size cspec file '" + path + "'");
    }
    std::string content(static_cast<size_t>(sz), '\0');
    f.seekg(0);
    f.read(content.data(), sz);
    if (!f) {
        return Result<SleighCspec>::failure(
            "failed reading cspec file '" + path + "'");
    }
    return parseSleighCspec(content);
}

// ---------------------------------------------------------------------------
// .pspec / .ldefs XML parsers (v8) — see the PSPEC/LDEFS section of
// sleigh.hpp for the covered subset and the skip/reject contract.
// Reuses the cspec_detail XML tokenizer; each parser is a small
// recursive-descent walk over the token stream that records only the
// elements named in the header and skips everything else (subtrees
// included). NOT a general XML library.
// ---------------------------------------------------------------------------
namespace pspec_detail {

using cspec_detail::XKind;
using cspec_detail::XTok;

// Shared token-stream helpers.
static bool onlyWs(const std::string& s) {
    for (char c : s)
        if (!std::isspace(static_cast<unsigned char>(c))) return false;
    return true;
}
static const std::string* xattr(const XTok& t, const char* name) {
    for (const auto& a : t.attrs)
        if (a.first == name) return &a.second;
    return nullptr;
}
static bool xbool(const XTok& t, const char* name, bool& out) {
    const std::string* v = xattr(t, name);
    if (!v) return true;   // absent: leave default
    out = (*v == "true" || *v == "1" || *v == "yes");
    return true;
}
static bool parseU64(const std::string& s, uint64_t& out) {
    return parseUint(s, out);
}

// Consume the element at toks[pos] (pos points AT the token, not
// past it): Empty/Close/anything-non-Open consumes one token; Open
// consumes the open tag then skips to the matching Close, tracking a
// name stack so nested elements are handled. False + err on EOF or a
// mismatched close.
template <typename Err>
static bool skipXmlElement(const std::vector<XTok>& toks, size_t& pos,
                           const XTok& open, Err&& err) {
    if (open.kind != XKind::Open) { ++pos; return true; }
    ++pos;  // consume the open tag
    std::vector<std::string> stack(1, open.name);
    while (pos < toks.size()) {
        const XTok& t = toks[pos++];
        if (t.kind == XKind::Open) {
            stack.push_back(t.name);
        } else if (t.kind == XKind::Close) {
            if (t.name != stack.back()) {
                err("mismatched closing tag </" + t.name + "> (expected </" +
                     stack.back() + ">)");
                return false;
            }
            stack.pop_back();
            if (stack.empty()) return true;
        }
    }
    err("unterminated <" + open.name + "> element");
    return false;
}

// Iterate the children of an already-opened element until its Close.
// pos must point at the first child token (the parent's Open already
// consumed). Text tokens are handled here: whitespace skipped,
// non-whitespace is an error. `body` is invoked for each element
// token with pos still pointing AT it — the body must consume it
// (via skipXmlElement or its own scan). Returns false on error.
template <typename Body, typename Err>
static bool forEachXmlChild(const std::vector<XTok>& toks, size_t& pos,
                            const std::string& parentName,
                            Body&& body, Err&& err) {
    while (pos < toks.size()) {
        const XTok& t = toks[pos];
        if (t.kind == XKind::Text) {
            if (!onlyWs(t.text)) {
                err("unexpected text inside <" + parentName + ">");
                return false;
            }
            ++pos;
            continue;
        }
        if (t.kind == XKind::Close) {
            if (t.name != parentName) {
                err("unexpected closing tag </" + t.name +
                    "> inside <" + parentName + ">");
                return false;
            }
            ++pos;
            return true;
        }
        if (!body(t)) return false;
    }
    err("unterminated <" + parentName + "> element");
    return false;
}

// ---------------------------------------------------------------------------
// .pspec parser
// ---------------------------------------------------------------------------
class PspecParser {
public:
    explicit PspecParser(std::vector<XTok> toks)
        : toks_(std::move(toks)) {}

    Result<SleighPspec> run() {
        size_t i = 0;
        for (; i < toks_.size(); ++i) {
            const XTok& t = toks_[i];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "text before <processor_spec> "
                                              "root element");
            } else {
                break;
            }
        }
        if (i >= toks_.size() || toks_[i].name != "processor_spec") {
            return failAt(i < toks_.size() ? toks_[i].line : 0,
                          "expected <processor_spec> root element "
                          "(.pspec files are XML)");
        }
        if (toks_[i].kind == XKind::Empty) {
            return Result<SleighPspec>::success(std::move(spec_));
        }
        if (toks_[i].kind != XKind::Open) {
            return failAt(toks_[i].line,
                          "expected <processor_spec> root element");
        }
        pos_ = i + 1;
        bool closed = false;
        while (pos_ < toks_.size()) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "unexpected text inside "
                                              "<processor_spec>");
                ++pos_;
                continue;
            }
            if (t.kind == XKind::Close) {
                if (t.name != "processor_spec")
                    return failAt(t.line, "unexpected closing tag </" +
                                              t.name + ">");
                ++pos_;
                closed = true;
                break;
            }
            if (!parseTop(t)) return Result<SleighPspec>::failure(err_);
        }
        if (!closed)
            return failAt(toks_[i].line, "unterminated <processor_spec> "
                                          "element");
        for (; pos_ < toks_.size(); ++pos_) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "trailing content after "
                                              "</processor_spec>");
            } else {
                return failAt(t.line, "trailing element after "
                                          "</processor_spec>");
            }
        }
        return Result<SleighPspec>::success(std::move(spec_));
    }

private:
    std::vector<XTok> toks_;
    size_t pos_ = 0;
    SleighPspec spec_;
    std::string err_;

    Result<SleighPspec> failAt(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "pspec: " + msg;
        return Result<SleighPspec>::failure(err_);
    }
    bool fail(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "pspec: " + msg;
        return false;
    }

    // Dispatch one top-level child element of <processor_spec>.
    // pos_ points AT `t`; each branch consumes it.
    bool parseTop(const XTok& t) {
        const std::string& n = t.name;
        auto skipErr = [&](const std::string& m) {
            return fail(t.line, m);
        };
        if (n == "programcounter") {
            if (const std::string* v = xattr(t, "register")) {
                spec_.hasProgramCounter = true;
                spec_.programCounter = *v;
            }
            return skipXmlElement(toks_, pos_, t, skipErr);
        }
        if (n == "data_space") {
            if (const std::string* v = xattr(t, "space")) {
                spec_.hasDataSpace = true;
                spec_.dataSpace = *v;
            }
            if (const std::string* v = xattr(t, "ptr_wordsize")) {
                uint64_t u = 0;
                if (parseU64(*v, u)) spec_.dataSpacePtrWordsize = u;
            }
            return skipXmlElement(toks_, pos_, t, skipErr);
        }
        if (n == "register_data") {
            ++pos_;  // consume '<register_data ...>'
            return parseRegisterData();
        }
        if (n == "default_symbols") {
            ++pos_;  // consume '<default_symbols ...>'
            return parseDefaultSymbols();
        }
        if (n == "default_memory_blocks") {
            ++pos_;  // consume '<default_memory_blocks ...>'
            return parseDefaultMemoryBlocks();
        }
        // Everything else in the schema (properties_type,
        // inferptrbounds, segmented_address, segmentop_type,
        // context_data, volatile, incidentalcopy, jumpassist): skip
        // the whole subtree.
        return skipXmlElement(toks_, pos_, t, skipErr);
    }

    // Children of <register_data> are <register .../> elements.
    // pos_ points at the first child (open tag already consumed).
    bool parseRegisterData() {
        return forEachXmlChild(
            toks_, pos_, "register_data",
            [&](const XTok& c) -> bool {
                if ((c.kind == XKind::Empty || c.kind == XKind::Open) &&
                    c.name == "register") {
                    SleighPspecRegister r;
                    if (const std::string* v = xattr(c, "name"))
                        r.name = *v;
                    if (const std::string* v = xattr(c, "rename"))
                        r.rename = *v;
                    if (const std::string* v = xattr(c, "alias"))
                        r.alias = *v;
                    if (const std::string* v = xattr(c, "group"))
                        r.group = *v;
                    xbool(c, "hidden", r.hidden);
                    xbool(c, "volatile", r.isVolatile);
                    if (const std::string* v = xattr(c, "vector_lane_sizes"))
                        r.vectorLaneSizes = *v;
                    if (!r.name.empty())
                        spec_.registers.push_back(r);
                }
                // Known or unknown child alike: consume the element.
                return skipXmlElement(toks_, pos_, c,
                                      [&](const std::string& m) {
                                          return fail(c.line, m);
                                      });
            },
            [&](const std::string& m) { return fail(0, m); });
    }

    bool parseDefaultSymbols() {
        return forEachXmlChild(
            toks_, pos_, "default_symbols",
            [&](const XTok& c) -> bool {
                if ((c.kind == XKind::Empty || c.kind == XKind::Open) &&
                    c.name == "symbol") {
                    SleighPspecSymbol s;
                    if (const std::string* v = xattr(c, "name"))
                        s.name = *v;
                    if (const std::string* v = xattr(c, "address"))
                        s.address = *v;
                    if (const std::string* v = xattr(c, "size"))
                        s.size = *v;
                    xbool(c, "entry", s.entry);
                    if (const std::string* v = xattr(c, "type"))
                        s.type = *v;
                    if (const std::string* v = xattr(c, "description"))
                        s.description = *v;
                    spec_.defaultSymbols.push_back(std::move(s));
                }
                return skipXmlElement(toks_, pos_, c,
                                      [&](const std::string& m) {
                                          return fail(c.line, m);
                                      });
            },
            [&](const std::string& m) { return fail(0, m); });
    }

    bool parseDefaultMemoryBlocks() {
        return forEachXmlChild(
            toks_, pos_, "default_memory_blocks",
            [&](const XTok& c) -> bool {
                if ((c.kind == XKind::Empty || c.kind == XKind::Open) &&
                    c.name == "memory_block") {
                    SleighPspecMemoryBlock b;
                    if (const std::string* v = xattr(c, "name"))
                        b.name = *v;
                    if (const std::string* v = xattr(c, "start_address"))
                        b.startAddress = *v;
                    if (const std::string* v = xattr(c, "length"))
                        b.length = *v;
                    if (const std::string* v = xattr(c, "initialized")) {
                        b.hasInitialized = true;
                        b.initialized =
                            (*v == "true" || *v == "1" || *v == "yes");
                    }
                    if (const std::string* v = xattr(c, "mode"))
                        b.mode = *v;
                    xbool(c, "overlay", b.overlay);
                    if (const std::string* v = xattr(c, "byte_mapped_address"))
                        b.byteMappedAddress = *v;
                    spec_.memoryBlocks.push_back(std::move(b));
                }
                return skipXmlElement(toks_, pos_, c,
                                      [&](const std::string& m) {
                                          return fail(c.line, m);
                                      });
            },
            [&](const std::string& m) { return fail(0, m); });
    }
};

// ---------------------------------------------------------------------------
// .ldefs parser
// ---------------------------------------------------------------------------
class LdefsParser {
public:
    LdefsParser(std::vector<XTok> toks, std::string dir)
        : toks_(std::move(toks)), dir_(std::move(dir)) {}

    Result<SleighLdef> run() {
        ldef_.dir = dir_;
        size_t i = 0;
        for (; i < toks_.size(); ++i) {
            const XTok& t = toks_[i];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "text before <language_definitions> "
                                              "root element");
            } else {
                break;
            }
        }
        if (i >= toks_.size() || toks_[i].name != "language_definitions") {
            return failAt(i < toks_.size() ? toks_[i].line : 0,
                          "expected <language_definitions> root element "
                          "(.ldefs files are XML)");
        }
        if (toks_[i].kind == XKind::Empty) {
            return Result<SleighLdef>::success(std::move(ldef_));
        }
        if (toks_[i].kind != XKind::Open) {
            return failAt(toks_[i].line,
                          "expected <language_definitions> root element");
        }
        pos_ = i + 1;
        bool closed = false;
        while (pos_ < toks_.size()) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "unexpected text inside "
                                              "<language_definitions>");
                ++pos_;
                continue;
            }
            if (t.kind == XKind::Close) {
                if (t.name != "language_definitions")
                    return failAt(t.line, "unexpected closing tag </" +
                                              t.name + ">");
                ++pos_;
                closed = true;
                break;
            }
            if (!parseTop(t)) return Result<SleighLdef>::failure(err_);
        }
        if (!closed)
            return failAt(toks_[i].line,
                          "unterminated <language_definitions> element");
        for (; pos_ < toks_.size(); ++pos_) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "trailing content after "
                                              "</language_definitions>");
            } else {
                return failAt(t.line, "trailing element after "
                                          "</language_definitions>");
            }
        }
        return Result<SleighLdef>::success(std::move(ldef_));
    }

private:
    std::vector<XTok> toks_;
    size_t pos_ = 0;
    std::string dir_;
    SleighLdef ldef_;
    std::string err_;

    Result<SleighLdef> failAt(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "ldefs: " + msg;
        return Result<SleighLdef>::failure(err_);
    }
    bool fail(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "ldefs: " + msg;
        return false;
    }

    // Resolve a file reference against the .ldefs directory; a ref
    // with no extension gets `defExt` appended (Ghidra's findFile
    // convention — the attributes always carry an extension in real
    // files, this is belt-and-suspenders).
    std::string resolveRef(const std::string& ref,
                           const char* defExt) const {
        if (ref.empty()) return "";
        std::string r = ref;
        if (fs::path(r).extension().empty()) r += defExt;
        if (dir_.empty()) return r;
        return (fs::path(dir_) / r).generic_string();
    }

    // pos_ points AT `t` (an element token — run() already filtered
    // Text and Close). Each branch consumes it.
    bool parseTop(const XTok& t) {
        if (t.name != "language") {
            // Unknown top-level element: skip subtree.
            return skipXmlElement(toks_, pos_, t,
                                  [&](const std::string& m) {
                                      return fail(t.line, m);
                                  });
        }
        return parseLanguage(t);
    }

    bool parseLanguage(const XTok& open) {
        SleighLdefLanguage lang;
        if (const std::string* v = xattr(open, "processor"))
            lang.processor = *v;
        if (const std::string* v = xattr(open, "endian"))
            lang.endian = *v;
        if (const std::string* v = xattr(open, "size")) {
            uint64_t u = 0;
            if (parseU64(*v, u) && u <= 0xffffffffu)
                lang.addrBits = static_cast<uint32_t>(u);
        }
        if (const std::string* v = xattr(open, "variant"))
            lang.variant = *v;
        if (const std::string* v = xattr(open, "version"))
            lang.version = *v;
        if (const std::string* v = xattr(open, "id")) lang.id = *v;
        const std::string rawSlafile =
            xattr(open, "slafile") ? *xattr(open, "slafile") : "";
        const std::string rawPspec =
            xattr(open, "processorspec") ? *xattr(open, "processorspec")
                                       : "";
        lang.slafile = resolveRef(rawSlafile, ".sla");
        lang.processorspec = resolveRef(rawPspec, ".pspec");
        // manualindexfile (v10): recorded resolved; it is Ghidra's
        // processor-manual index, not program-model data.
        if (const std::string* v = xattr(open, "manualindexfile"))
            lang.manualIndexFile = resolveRef(*v, ".idx");

        // Ghidra's rule (SleighLanguageProvider): the instruction spec
        // source is "<stem>.slaspec" next to the slafile when it exists;
        // otherwise the slafile itself (compiled .sla binary).
        if (!lang.slafile.empty() && !dir_.empty()) {
            fs::path sp(lang.slafile);
            fs::path cand = sp.parent_path() /
                            (sp.stem().string() + ".slaspec");
            std::error_code ec;
            if (fs::exists(cand, ec))
                lang.slaspecPath = cand.generic_string();
        } else if (!lang.slafile.empty()) {
            // No dir context: stem guess without existence check is
            // unsafe — leave slaspecPath empty (specFile() -> slafile).
        }

        // Children: <description> text, <compiler>, others skipped.
        // pos_ points AT `open`; consume it first.
        ++pos_;
        if (open.kind == XKind::Empty) {
            ldef_.languages.push_back(std::move(lang));
            return true;
        }
        bool closed = false;
        while (pos_ < toks_.size()) {
            const XTok& c = toks_[pos_];
            if (c.kind == XKind::Text) {
                if (!onlyWs(c.text))
                    return fail(c.line, "unexpected text inside "
                                           "<language>");
                ++pos_;
                continue;
            }
            if (c.kind == XKind::Close) {
                if (c.name != "language")
                    return fail(c.line, "unexpected closing tag </" +
                                           c.name + ">");
                ++pos_;
                closed = true;
                break;
            }
            if (c.name == "description") {
                if (c.kind == XKind::Empty) { ++pos_; continue; }
                ++pos_;  // consume '<description ...>'
                // Text content up to </description>.
                std::string text;
                bool dClosed = false;
                while (pos_ < toks_.size()) {
                    const XTok& d = toks_[pos_++];
                    if (d.kind == XKind::Text) {
                        text += d.text;
                    } else if (d.kind == XKind::Close &&
                               d.name == "description") {
                        dClosed = true;
                        break;
                    } else if (d.kind == XKind::Open ||
                               d.kind == XKind::Empty) {
                        return fail(d.line, "nested element inside "
                                               "<description>");
                    } else {
                        return fail(d.line, "malformed <description> "
                                               "content");
                    }
                }
                if (!dClosed)
                    return fail(c.line, "unterminated <description>");
                // Trim surrounding whitespace.
                size_t b = text.find_first_not_of(" \t\r\n");
                size_t e = text.find_last_not_of(" \t\r\n");
                lang.description =
                    b == std::string::npos ? "" : text.substr(b, e - b + 1);
            } else if (c.name == "compiler") {
                SleighLdefCompiler cp;
                if (const std::string* v = xattr(c, "name")) cp.name = *v;
                if (const std::string* v = xattr(c, "spec"))
                    cp.spec = resolveRef(*v, ".cspec");
                if (const std::string* v = xattr(c, "id")) cp.id = *v;
                lang.compilers.push_back(std::move(cp));
                if (!skipXmlElement(toks_, pos_, c,
                                    [&](const std::string& m) {
                                        return fail(c.line, m);
                                    }))
                    return false;
            } else {
                // external_name and anything else: skip subtree.
                if (!skipXmlElement(toks_, pos_, c,
                                    [&](const std::string& m) {
                                        return fail(c.line, m);
                                    }))
                    return false;
            }
        }
        if (!closed)
            return fail(open.line, "unterminated <language> element");
        ldef_.languages.push_back(std::move(lang));
        return true;
    }
};

// ---------------------------------------------------------------------------
// .opinion parser (<opinions> root — see the OPINION section of
// sleigh.hpp). <constraint> nests up to 3 deep: loader group
// (loader=), optional compilerSpecID group(s), leaf rules (primary=).
// Leaves are flattened into SleighOpinion::rules carrying the
// EFFECTIVE compilerSpecID.
// ---------------------------------------------------------------------------
class OpinionParser {
public:
    explicit OpinionParser(std::vector<XTok> toks)
        : toks_(std::move(toks)) {}

    Result<SleighOpinion> run() {
        size_t i = 0;
        for (; i < toks_.size(); ++i) {
            const XTok& t = toks_[i];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "text before <opinions> "
                                              "root element");
            } else {
                break;
            }
        }
        if (i >= toks_.size() || toks_[i].name != "opinions") {
            return failAt(i < toks_.size() ? toks_[i].line : 0,
                          "expected <opinions> root element "
                          "(.opinion files are XML)");
        }
        if (toks_[i].kind == XKind::Empty) {
            return Result<SleighOpinion>::success(std::move(op_));
        }
        if (toks_[i].kind != XKind::Open) {
            return failAt(toks_[i].line,
                          "expected <opinions> root element");
        }
        pos_ = i + 1;
        bool closed = false;
        while (pos_ < toks_.size()) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "unexpected text inside "
                                              "<opinions>");
                ++pos_;
                continue;
            }
            if (t.kind == XKind::Close) {
                if (t.name != "opinions")
                    return failAt(t.line, "unexpected closing tag </" +
                                              t.name + ">");
                ++pos_;
                closed = true;
                break;
            }
            if (!parseTop(t)) return Result<SleighOpinion>::failure(err_);
        }
        if (!closed)
            return failAt(toks_[i].line, "unterminated <opinions> "
                                          "element");
        for (; pos_ < toks_.size(); ++pos_) {
            const XTok& t = toks_[pos_];
            if (t.kind == XKind::Text) {
                if (!onlyWs(t.text))
                    return failAt(t.line, "trailing content after "
                                              "</opinions>");
            } else {
                return failAt(t.line, "trailing element after "
                                          "</opinions>");
            }
        }
        return Result<SleighOpinion>::success(std::move(op_));
    }

private:
    std::vector<XTok> toks_;
    size_t pos_ = 0;
    SleighOpinion op_;
    std::string err_;

    Result<SleighOpinion> failAt(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "opinion: " + msg;
        return Result<SleighOpinion>::failure(err_);
    }
    bool fail(size_t line, const std::string& msg) {
        err_ = line ? errAt(line, msg) : "opinion: " + msg;
        return false;
    }

    // pos_ points AT `t`. Top-level children are loader <constraint>
    // groups; anything else is skipped.
    bool parseTop(const XTok& t) {
        if (t.name == "constraint" &&
            (t.kind == XKind::Open || t.kind == XKind::Empty)) {
            return parseConstraint(t, "", "");
        }
        return skipXmlElement(toks_, pos_, t,
                              [&](const std::string& m) {
                                  return fail(t.line, m);
                              });
    }

    // pos_ points AT the <constraint> token `open`. `loader`/`cspec`
    // are the inherited context (loader group name / compilerSpecID).
    // An element carrying `primary` is a LEAF rule; otherwise it is a
    // group whose children are parsed with the (possibly updated)
    // context. Consumes the whole element.
    bool parseConstraint(const XTok& open, std::string loader,
                         std::string cspec) {
        if (const std::string* v = xattr(open, "loader")) loader = *v;
        if (const std::string* v = xattr(open, "compilerSpecID"))
            cspec = *v;
        const bool isLeaf = xattr(open, "primary") != nullptr;
        if (isLeaf) {
            SleighOpinionRule r;
            r.loader = std::move(loader);
            r.compilerSpecID = std::move(cspec);
            r.primary = *xattr(open, "primary");
            if (const std::string* v = xattr(open, "secondary")) {
                r.hasSecondary = true;
                r.secondary = *v;
            }
            if (const std::string* v = xattr(open, "processor"))
                r.processor = *v;
            if (const std::string* v = xattr(open, "endian"))
                r.endian = *v;
            if (const std::string* v = xattr(open, "size")) {
                uint64_t u = 0;
                if (parseU64(*v, u) && u <= 0xffffffffu)
                    r.size = static_cast<uint32_t>(u);
            }
            if (const std::string* v = xattr(open, "variant"))
                r.variant = *v;
            op_.rules.push_back(std::move(r));
            return skipXmlElement(toks_, pos_, open,
                                  [&](const std::string& m) {
                                      return fail(open.line, m);
                                  });
        }
        // Group element: consume the open tag, then iterate children.
        ++pos_;
        if (open.kind == XKind::Empty) return true;
        return forEachXmlChild(
            toks_, pos_, "constraint",
            [&](const XTok& c) -> bool {
                if (c.name == "constraint" &&
                    (c.kind == XKind::Open || c.kind == XKind::Empty)) {
                    return parseConstraint(c, loader, cspec);
                }
                return skipXmlElement(toks_, pos_, c,
                                      [&](const std::string& m) {
                                          return fail(c.line, m);
                                      });
            },
            [&](const std::string& m) { return fail(0, m); });
    }
};

}  // namespace pspec_detail

Result<SleighPspec> parseSleighPspec(std::string_view text) {
    cspec_detail::XmlScanner scan(text);
    std::vector<cspec_detail::XTok> toks;
    std::string err;
    if (!scan.run(toks, err)) return Result<SleighPspec>::failure(err);
    pspec_detail::PspecParser p(std::move(toks));
    return p.run();
}

Result<SleighPspec> parseSleighPspecFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        return Result<SleighPspec>::failure(
            "cannot open pspec file '" + path + "'");
    }
    std::streamoff sz = f.tellg();
    if (sz < 0) {
        return Result<SleighPspec>::failure(
            "cannot size pspec file '" + path + "'");
    }
    std::string content(static_cast<size_t>(sz), '\0');
    f.seekg(0);
    f.read(content.data(), sz);
    if (!f) {
        return Result<SleighPspec>::failure(
            "failed reading pspec file '" + path + "'");
    }
    return parseSleighPspec(content);
}

// ---------------------------------------------------------------------------
// .pspec address/number attributes (v10)
// ---------------------------------------------------------------------------

namespace {

std::string_view trimSv(std::string_view s) {
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

bool parseSleighPspecNumber(std::string_view text, uint64_t& out) {
    text = trimSv(text);
    if (text.size() >= 2 && text[0] == '0' &&
        (text[1] == 'x' || text[1] == 'X'))
        text.remove_prefix(2);
    if (text.empty()) return false;
    uint64_t v = 0;
    for (char c : text) {
        int d = hexVal(c);
        if (d < 0) return false;
        if (v > (UINT64_MAX - (uint64_t)d) / 16) return false;  // overflow
        v = v * 16 + (uint64_t)d;
    }
    out = v;
    return true;
}

SleighPspecAddress parseSleighPspecAddress(std::string_view text) {
    SleighPspecAddress r;
    text = trimSv(text);
    if (text.empty()) return r;
    // "[<space>:]<hex>" — split on the FIRST ':' only when what follows
    // still parses as a number; a ':' inside the numeric part (or a
    // non-numeric tail like "ram:0100/1:2") leaves ok=false.
    std::string_view num = text;
    const size_t colon = text.find(':');
    if (colon != std::string_view::npos) {
        std::string_view sp = trimSv(text.substr(0, colon));
        std::string_view rest = trimSv(text.substr(colon + 1));
        uint64_t probe = 0;
        if (!sp.empty() && parseSleighPspecNumber(rest, probe)) {
            r.space = std::string(sp);
            num = rest;
        }
        // No usable split: fall through and try the whole string as a
        // number (it will fail on the ':' -> ok stays false).
    }
    if (!parseSleighPspecNumber(num, r.offset)) return r;
    r.ok = true;
    return r;
}

Result<SleighLdef> parseSleighLdefs(std::string_view text,
                                    const std::string& dir) {
    cspec_detail::XmlScanner scan(text);
    std::vector<cspec_detail::XTok> toks;
    std::string err;
    if (!scan.run(toks, err)) return Result<SleighLdef>::failure(err);
    pspec_detail::LdefsParser p(std::move(toks), dir);
    return p.run();
}

Result<SleighLdef> parseSleighLdefsFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        return Result<SleighLdef>::failure(
            "cannot open ldefs file '" + path + "'");
    }
    std::streamoff sz = f.tellg();
    if (sz < 0) {
        return Result<SleighLdef>::failure(
            "cannot size ldefs file '" + path + "'");
    }
    std::string content(static_cast<size_t>(sz), '\0');
    f.seekg(0);
    f.read(content.data(), sz);
    if (!f) {
        return Result<SleighLdef>::failure(
            "failed reading ldefs file '" + path + "'");
    }
    std::string dir = fs::path(path).parent_path().generic_string();
    return parseSleighLdefs(content, dir);
}

const SleighLdefLanguage* selectSleighLanguage(
    const SleighLdef& ldefs, std::string_view variant) {
    if (ldefs.languages.empty()) return nullptr;
    if (!variant.empty()) {
        for (const auto& l : ldefs.languages)
            if (l.variant == variant) return &l;
        return nullptr;
    }
    for (const auto& l : ldefs.languages)
        if (l.variant == "default") return &l;
    return &ldefs.languages.front();
}

const SleighLdefLanguage* selectSleighLanguageFull(
    const SleighLdef& ldefs, std::string_view processor,
    std::string_view endian, uint32_t addrBits,
    std::string_view variant) {
    const SleighLdefLanguage* first = nullptr;
    const SleighLdefLanguage* deflt = nullptr;
    for (const auto& l : ldefs.languages) {
        if (!processor.empty() && l.processor != processor) continue;
        if (!endian.empty() && l.endian != endian) continue;
        if (addrBits != 0 && l.addrBits != addrBits) continue;
        if (!variant.empty()) {
            if (l.variant == variant) return &l;
            continue;
        }
        if (!first) first = &l;
        if (l.variant == "default" && !deflt) deflt = &l;
    }
    if (!variant.empty()) return nullptr;
    return deflt ? deflt : first;
}

const SleighLdefCompiler* findSleighLdefCompiler(
    const SleighLdefLanguage& lang, std::string_view id) {
    for (const auto& c : lang.compilers)
        if (c.id == id) return &c;
    return nullptr;
}

// ---------------------------------------------------------------------------
// .opinion (v11)
// ---------------------------------------------------------------------------

Result<SleighOpinion> parseSleighOpinion(std::string_view text) {
    cspec_detail::XmlScanner scan(text);
    std::vector<cspec_detail::XTok> toks;
    std::string err;
    if (!scan.run(toks, err)) return Result<SleighOpinion>::failure(err);
    pspec_detail::OpinionParser p(std::move(toks));
    return p.run();
}

Result<SleighOpinion> parseSleighOpinionFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        return Result<SleighOpinion>::failure(
            "cannot open opinion file '" + path + "'");
    }
    std::streamoff sz = f.tellg();
    if (sz < 0) {
        return Result<SleighOpinion>::failure(
            "cannot size opinion file '" + path + "'");
    }
    std::string content(static_cast<size_t>(sz), '\0');
    f.seekg(0);
    f.read(content.data(), sz);
    if (!f) {
        return Result<SleighOpinion>::failure(
            "failed reading opinion file '" + path + "'");
    }
    return parseSleighOpinion(content);
}

namespace {

std::string_view trimKey(std::string_view s) {
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() &&
           std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

// Signed integer key: optional '-'/'+' then decimal, or 0x/0b magnitude
// (parseUint handles the prefixes). Rejects junk like "12.0" and bit
// patterns containing '.'.
bool parseOpinionKeyNum(std::string_view s, int64_t& out) {
    s = trimKey(s);
    if (s.empty()) return false;
    bool neg = false;
    if (s.front() == '-' || s.front() == '+') {
        neg = s.front() == '-';
        s.remove_prefix(1);
    }
    uint64_t mag = 0;
    if (!parseUint(std::string(s), mag) || mag > INT64_MAX) return false;
    out = neg ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
    return true;
}

// "0b"-prefixed bit-pattern match: pattern chars '0'/'1' match exactly,
// '.' (and '_' / whitespace, which are formatting) are wildcards.
// Returns false when the pattern is not bit-pattern shaped.
bool opinionBitPatternMatch(std::string_view pat, std::string_view key) {
    pat = trimKey(pat);
    if (pat.size() < 2 || pat[0] != '0' ||
        (pat[1] != 'b' && pat[1] != 'B'))
        return false;
    // Pattern must contain only bit chars/dots/formatting after 0b.
    std::string p, k;
    for (size_t i = 2; i < pat.size(); ++i) {
        char c = pat[i];
        if (c == '0' || c == '1' || c == '.') p += c;
        else if (c == '_' || std::isspace(static_cast<unsigned char>(c)))
            continue;
        else return false;   // not a bit pattern after all
    }
    key = trimKey(key);
    if (key.size() >= 2 && key[0] == '0' &&
        (key[1] == 'b' || key[1] == 'B'))
        key.remove_prefix(2);
    for (char c : key) {
        if (c == '0' || c == '1') k += c;
        else if (c == '_' || std::isspace(static_cast<unsigned char>(c)))
            continue;
        else return false;   // concrete key isn't a bit string
    }
    if (p.size() != k.size()) return false;
    for (size_t i = 0; i < p.size(); ++i)
        if (p[i] != '.' && p[i] != k[i]) return false;
    return true;
}

// One pattern item (comma-split piece) vs one concrete key.
bool opinionItemMatch(std::string_view pat, std::string_view key) {
    pat = trimKey(pat);
    key = trimKey(key);
    if (pat.empty() || key.empty()) return false;
    if (opinionBitPatternMatch(pat, key)) return true;
    int64_t pn = 0, kn = 0;
    if (parseOpinionKeyNum(pat, pn) && parseOpinionKeyNum(key, kn))
        return pn == kn;
    return pat == key;   // exact string fallback ("clang", "K", "pwpc")
}

// Pattern may be a comma-separated list ("8,10"); key is one value.
bool opinionKeyMatch(std::string_view pattern, std::string_view key) {
    size_t start = 0;
    while (true) {
        size_t comma = pattern.find(',', start);
        std::string_view item =
            pattern.substr(start, comma == std::string_view::npos
                                      ? std::string_view::npos
                                      : comma - start);
        if (opinionItemMatch(item, key)) return true;
        if (comma == std::string_view::npos) return false;
        start = comma + 1;
    }
}

}  // namespace

const SleighOpinionRule* matchSleighOpinion(
    const SleighOpinion& opinion, std::string_view loader,
    std::string_view primary, std::string_view secondary) {
    // Two passes: rules that CONSTRAIN secondary are more specific and
    // win over unconstrained rules regardless of document order (the
    // Dalvik APK case: a generic primary="1" rule precedes the
    // secondary="K"/"S"/... version rules, and the loader always
    // supplies the version letter). Within each class, first match in
    // document order wins.
    const SleighOpinionRule* generic = nullptr;
    for (const auto& r : opinion.rules) {
        if (r.loader != loader) continue;
        if (!opinionKeyMatch(r.primary, primary)) continue;
        const bool constrained = r.hasSecondary && !r.secondary.empty();
        if (constrained) {
            if (opinionKeyMatch(r.secondary, secondary)) return &r;
        } else if (!generic) {
            generic = &r;
        }
    }
    return generic;
}

// ---------------------------------------------------------------------------
// .opinion auto-discovery (v12): loader-key sniffing + directory scan.
// ---------------------------------------------------------------------------

namespace {

bool keysHave(std::span<const uint8_t> b, size_t off, size_t n) {
    return off <= b.size() && n <= b.size() - off;
}

uint16_t keysRu16(std::span<const uint8_t> b, size_t off, bool be) {
    if (be) return uint16_t(uint16_t(b[off]) << 8 | b[off + 1]);
    return uint16_t(b[off]) | uint16_t(uint16_t(b[off + 1]) << 8);
}

uint32_t keysRu32(std::span<const uint8_t> b, size_t off, bool be) {
    if (be)
        return uint32_t(b[off]) << 24 | uint32_t(b[off + 1]) << 16 |
               uint32_t(b[off + 2]) << 8 | uint32_t(b[off + 3]);
    return uint32_t(b[off]) | uint32_t(b[off + 1]) << 8 |
           uint32_t(b[off + 2]) << 16 | uint32_t(b[off + 3]) << 24;
}

uint64_t keysRu64(std::span<const uint8_t> b, size_t off, bool be) {
    return uint64_t(keysRu32(b, off, be)) << 32 |
           uint64_t(keysRu32(b, off + 4, be));
}

// e_flags as the "0b"-prefixed 32-bit string .opinion bit-pattern
// secondaries expect (MSB first — the ARM/MIPS e_flags patterns place
// e.g. EF_ARM_BE8=bit23 at index 8).
std::string keysFlagsBits(uint32_t flags) {
    std::string s = "0b";
    s.reserve(34);
    for (int i = 31; i >= 0; --i) s += (flags >> i) & 1 ? '1' : '0';
    return s;
}

// Mach-O magics seen through either endianness: MH_MAGIC/_64 and their
// CIGAM swaps all reduce to these four values.
bool isMachOMagic(uint32_t v) {
    return v == 0xfeedface || v == 0xfeedfacf;
}

// cputype preference for fat slices, mirroring BinaryImage::loadMachO's
// ranking (arm64 > x86_64 > arm64e/arm64_32 > i386 > first). arm64e
// shares CPU_TYPE_ARM64's cputype (its subtype differs), so it cannot
// be ranked separately here.
int machoSliceRank(uint32_t cputype) {
    switch (cputype) {
        case 16777228:  // CPU_TYPE_ARM64
            return 0;
        case 16777223:  // CPU_TYPE_X86_64
            return 1;
        case 33554444:  // CPU_TYPE_ARM64_32
            return 2;
        case 7:         // CPU_TYPE_I386
            return 3;
        default:
            return 4;
    }
}

// Ghidra MachoLoader's primary key: CpuTypes.getMagicString — for
// CPU_TYPE_ARM (12) it is "<cputype>.<cpusubtype>" (the ARM.opinion
// "12.x" keys: 12.0 ARM all, 12.9 v7, 12.12 v7k, ...); every other
// cputype is the plain decimal cputype.
std::string machoPrimaryKey(uint32_t cputype, uint32_t cpusubtype) {
    if (cputype == 12)  // CPU_TYPE_ARM
        return std::to_string(cputype) + "." +
               std::to_string(cpusubtype);
    return std::to_string(cputype);
}

// ---- Mach-O load-command scan for Go runtime sections ----
//
// Ghidra's MachoLoader secondary key is detectCompilerName(): "golang"
// iff any Mach-O section name contains "gopclntab", "go_buildinfo"
// (GoBuildInfo.MACHO_SECTION_NAME) or ".go.buildinfo"
// (GoBuildInfo.SECTION_NAME), else none. Section names live in the
// LC_SEGMENT/LC_SEGMENT_64 load commands right after the mach header,
// so they are derivable from `head` alone.

constexpr uint32_t kMachOLcSegment = 0x1;
constexpr uint32_t kMachOLcSegment64 = 0x19;

// sectname of one section entry: 16 bytes, NUL-padded (may lack a NUL).
std::string_view machoSectName(std::span<const uint8_t> b, size_t off) {
    size_t n = 0;
    while (n < 16 && off + n < b.size() && b[off + n] != 0) ++n;
    return std::string_view(reinterpret_cast<const char*>(b.data() + off), n);
}

bool machoHasGoSection(std::span<const uint8_t> head, size_t off, bool be,
                       bool is64) {
    const size_t hdrSize = is64 ? 32 : 28;
    if (!keysHave(head, off, hdrSize)) return false;
    const uint32_t ncmds = keysRu32(head, off + 16, be);
    const uint32_t sizeofcmds = keysRu32(head, off + 20, be);
    // Bound the walk by BOTH sizeofcmds and the bytes we actually have;
    // a truncated tail just means later commands can't be inspected.
    size_t pos = off + hdrSize;
    size_t end = off + hdrSize + sizeofcmds;
    if (end > head.size()) end = head.size();
    for (uint32_t i = 0; i < ncmds && pos + 8 <= end; ++i) {
        const uint32_t cmd = keysRu32(head, pos, be);
        const uint32_t cmdsize = keysRu32(head, pos + 4, be);
        if (cmdsize < 8 || pos + cmdsize > end) break;
        if (cmd == kMachOLcSegment || cmd == kMachOLcSegment64) {
            const bool seg64 = cmd == kMachOLcSegment64;
            const size_t nsectsOff = seg64 ? 64 : 48;
            const size_t sectsOff = seg64 ? 72 : 56;
            const size_t sectSz = seg64 ? 80 : 68;
            if (pos + sectsOff <= pos + cmdsize &&
                keysHave(head, pos, sectsOff)) {
                const uint32_t nsects = keysRu32(head, pos + nsectsOff, be);
                size_t s = pos + sectsOff;
                const size_t sEnd = pos + cmdsize;
                for (uint32_t j = 0; j < nsects; ++j) {
                    if (s + sectSz > sEnd || s + 16 > head.size()) break;
                    const std::string_view nm = machoSectName(head, s);
                    if (nm.find("gopclntab") != std::string_view::npos ||
                        nm.find("go_buildinfo") !=
                            std::string_view::npos ||
                        nm.find(".go.buildinfo") != std::string_view::npos)
                        return true;
                    s += sectSz;
                }
            }
        }
        pos += cmdsize;
    }
    return false;
}

// ---- PE compiler-opinion port (bounded to `head` + fetch) ----
//
// Mirrors PeLoader.CompilerOpinion.getOpinion() — the heuristic that
// produces the secondary key Ghidra queries .opinion files with. Only
// the `family` string is reproduced; all reads are bounds-checked.
// Bytes inside `head` are used directly; bytes outside it are reached
// ONLY through the optional SleighImageFetch callback (a targeted
// follow-up read of the exact file range a probe needs — e.g. .text
// raw data past the caller's 1 MiB head window). With no callback, or
// when the fetch fails / hits EOF, the probe sees the bytes as absent
// and the family stays "" — never a guess. ELF/Mach-O key sniffing
// never uses the callback.

// Largest single range the PE probes will ask the fetch callback for.
// Every internal request is far smaller (<= ~10 KiB); the cap only
// guards against a pathological section table.
constexpr uint64_t kImgMaxFetch = uint64_t{1} << 20;

// Sparse read view over an image: `head` covers file [0, head.size());
// `fetch` (optional) supplies windows at arbitrary absolute file
// offsets. Fetched windows are cached for the view's lifetime.
struct ImgView {
    std::span<const uint8_t> head;
    const SleighImageFetch* fetch = nullptr;
    mutable std::vector<std::pair<uint64_t, std::vector<uint8_t>>> xtra;

    // Up to `n` bytes at absolute file offset `off`; *got receives the
    // count actually available (short at EOF / failed fetch). Returns
    // an empty span when nothing is available. Full in-head coverage
    // never touches `fetch`; a partially-covered range is fetched
    // whole so fixed-size fields straddling the head boundary still
    // resolve.
    std::span<const uint8_t> span(uint64_t off, uint64_t n,
                                  uint64_t* got = nullptr) const {
        if (got) *got = 0;
        if (n == 0 || off > UINT64_MAX - n) return {};
        if (off <= head.size() && n <= head.size() - off) {
            if (got) *got = n;
            return {head.data() + off, size_t(n)};
        }
        for (const auto& w : xtra) {
            if (off >= w.first) {
                const uint64_t rel = off - w.first;
                if (rel <= w.second.size() &&
                    n <= w.second.size() - rel) {
                    if (got) *got = n;
                    return {w.second.data() + rel, size_t(n)};
                }
            }
        }
        if (fetch && *fetch && n <= kImgMaxFetch) {
            std::vector<uint8_t> buf;
            if ((*fetch)(off, n, buf) && !buf.empty()) {
                const uint64_t have = buf.size();
                xtra.emplace_back(off, std::move(buf));
                const uint64_t take = n < have ? n : have;
                if (got) *got = take;
                return {xtra.back().second.data(), size_t(take)};
            }
        }
        // No fetch (or it failed): whatever `head` still covers.
        if (off < head.size()) {
            const uint64_t avail = head.size() - off;
            const uint64_t take = n < avail ? n : avail;
            if (got) *got = take;
            return {head.data() + off, size_t(take)};
        }
        return {};
    }

    bool have(uint64_t off, uint64_t n) const {
        uint64_t g = 0;
        span(off, n, &g);
        return g >= n;
    }

    // Little-endian reads; callers gate on have() first (same contract
    // as keysRu16/keysRu32 on a plain span — 0 when short).
    uint16_t ru16(uint64_t off) const {
        const auto s = span(off, 2);
        return s.size() >= 2 ? uint16_t(s[0]) | uint16_t(s[1]) << 8 : 0;
    }
    uint32_t ru32(uint64_t off) const {
        const auto s = span(off, 4);
        return s.size() >= 4
                   ? uint32_t(s[0]) | uint32_t(s[1]) << 8 |
                         uint32_t(s[2]) << 16 | uint32_t(s[3]) << 24
                   : 0;
    }
};

struct PeSection {
    uint32_t va = 0, vsz = 0, rawOff = 0, rawSz = 0;
    std::string name;   // up to 8 bytes, NUL-trimmed
};

// PE section table: pe+24 is the optional header; the table follows it
// at pe+24+SizeOfOptionalHeader, 40 bytes per IMAGE_SECTION_HEADER.
std::vector<PeSection> peSections(const ImgView& v, uint32_t pe) {
    std::vector<PeSection> out;
    if (!v.have(pe, 24)) return out;
    const uint16_t nsects = v.ru16(pe + 6);
    const uint16_t sizeOpt = v.ru16(pe + 20);
    const uint64_t table = uint64_t(pe) + 24 + sizeOpt;
    const size_t cap = std::min<size_t>(nsects, 256);  // sanity bound
    for (size_t i = 0; i < cap; ++i) {
        const auto s = v.span(table + i * 40, 40);
        if (s.size() < 40) break;
        PeSection sec;
        size_t nl = 0;
        while (nl < 8 && s[nl] != 0) ++nl;
        sec.name.assign(reinterpret_cast<const char*>(s.data()), nl);
        sec.vsz = keysRu32(s, 8, false);
        sec.va = keysRu32(s, 12, false);
        sec.rawSz = keysRu32(s, 16, false);
        sec.rawOff = keysRu32(s, 20, false);
        out.push_back(std::move(sec));
    }
    return out;
}

const PeSection* peFindSection(const std::vector<PeSection>& secs,
                               std::string_view name) {
    for (const auto& s : secs)
        if (s.name == name) return &s;
    return nullptr;
}

// RVA -> file offset via the section table (Ghidra's
// Section.getOffset equivalent); SIZE_MAX when unmappable.
size_t peRvaToOff(const std::vector<PeSection>& secs, uint32_t rva) {
    for (const auto& s : secs) {
        const uint32_t span = s.vsz ? s.vsz : s.rawSz;
        if (rva >= s.va && rva - s.va < span && rva - s.va < s.rawSz)
            return size_t(s.rawOff) + (rva - s.va);
    }
    return SIZE_MAX;
}

// Optional-header magic at pe+24: 0x20b -> PE32+, anything else is
// treated as 32-bit (Ghidra's "assuming 32-bit" fallback).
bool peIs64(const ImgView& v, uint32_t pe) {
    if (!v.have(pe, 26)) return false;
    return v.ru16(pe + 24) == 0x20b;
}

// IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14; the directory table sits
// 96 bytes into a PE32 optional header, 112 into PE32+.
size_t peComDescriptorDir(uint32_t pe, bool is64) {
    return size_t(pe) + 24 + (is64 ? 112 : 96) + 14 * 8;
}

// PeLoader.CompilerOpinion.isCLI: COM descriptor's COR20 header must
// have IMAGE_COR_FLAGS_ILONLY set and a null ManagedNativeHeader.
// COR20 field offsets: Flags @16, ManagedNativeHeader dir VA @64.
bool peIsCli(const ImgView& v, uint32_t pe,
             const std::vector<PeSection>& secs) {
    const bool is64 = peIs64(v, pe);
    const uint64_t dd = peComDescriptorDir(pe, is64);
    if (!v.have(dd, 8)) return false;
    const uint32_t rva = v.ru32(dd);
    const uint32_t sz = v.ru32(dd + 4);
    if (rva == 0 || sz == 0) return false;
    const size_t foff = peRvaToOff(secs, rva);
    if (foff == SIZE_MAX || !v.have(foff, 72)) return false;
    const uint32_t flags = v.ru32(foff + 16);
    const uint32_t mnhVa = v.ru32(foff + 64);
    return (flags & 1) != 0 && mnhVa == 0;  // ILONLY && no native hdr
}

// Go build-id note at the start of .text: 16-byte magic, 83-byte id,
// 4-byte trailing magic (GoBuildId.read).
constexpr uint8_t kGoBuildIdMagic[16] = {
    0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', ' ', 'I', 'D',
    ':', ' ', '"'};
constexpr uint8_t kGoBuildIdTrail[4] = {'"', '\n', ' ', 0xff};
// GoBuildInfo magic scanned in the first 512 bytes of .data.
constexpr uint8_t kGoBuildInfMagic[14] = {
    0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', 'i', 'n', 'f',
    ':'};

bool peBytesEq(const ImgView& v, uint64_t off,
               const uint8_t* pat, size_t n) {
    const auto s = v.span(off, n);
    return s.size() >= n &&
           std::equal(pat, pat + n, s.begin());
}

bool peIsGolang(const ImgView& v,
                const std::vector<PeSection>& secs) {
    if (const PeSection* text = peFindSection(secs, ".text")) {
        // Go build-id note: 16-byte magic + 83-byte id + 4-byte
        // trailing magic, all inside one bounded window at the
        // section's raw file offset (which may sit past `head`).
        uint64_t got = 0;
        const size_t want = sizeof(kGoBuildIdMagic) + 83 +
                            sizeof(kGoBuildIdTrail);
        const auto s = v.span(text->rawOff, want, &got);
        if (got >= want &&
            std::equal(kGoBuildIdMagic,
                       kGoBuildIdMagic + sizeof(kGoBuildIdMagic),
                       s.begin()) &&
            std::equal(kGoBuildIdTrail,
                       kGoBuildIdTrail + sizeof(kGoBuildIdTrail),
                       s.begin() + sizeof(kGoBuildIdMagic) + 83))
            return true;
    }
    if (const PeSection* data = peFindSection(secs, ".data")) {
        const uint64_t begin = data->rawOff;
        const uint64_t want =
            std::min<uint64_t>(data->rawSz, 512);
        uint64_t got = 0;
        const auto s = v.span(begin, want, &got);
        const size_t limit = static_cast<size_t>(got);
        for (size_t pos = 0;
             pos + sizeof(kGoBuildInfMagic) <= limit; ++pos) {
            if (s[pos] == kGoBuildInfMagic[0] &&
                std::equal(kGoBuildInfMagic,
                           kGoBuildInfMagic + sizeof(kGoBuildInfMagic),
                           s.begin() + pos))
                return true;
        }
    }
    return false;
}

// The secondary family string PeLoader.CompilerOpinion.getOpinion
// would produce; "" when the bytes needed for a determination are not
// inside `v`'s view (truncated input — never guessed). Bytes outside
// `head` are reached only via `v.fetch`.
std::string peCompilerFamily(const ImgView& v, uint32_t pe) {
    if (!v.have(pe, 24)) return "";
    const std::vector<PeSection> secs = peSections(v, pe);

    enum class Off {
        kUnknown, kGccVs, kClang,
        kBorlandPascal, kBorlandCpp, kBorlandUnk
    };
    Off offsetChoice = Off::kUnknown;
    Off asmChoice = Off::kUnknown;
    Off errChoice = Off::kUnknown;

    if (peIsCli(v, pe, secs)) return "cli";

    // e_lfanew heuristics.
    if (pe == 0x80) {
        offsetChoice = Off::kGccVs;
    } else if (pe == 0x78) {
        offsetChoice = Off::kClang;
    } else if (pe >= 0x80) {
        if (!v.have(0x88, 8)) return "";
        const uint32_t v1 = v.ru32(0x80);
        const uint32_t v2 = v.ru32(0x84);
        if (v1 != 0 && v2 != 0 && (v1 ^ v2) == 0x536e6144u)
            return "visualstudio";   // Rich header "DanS" XOR pair
        if (pe == 0x100) offsetChoice = Off::kBorlandPascal;
        else if (pe == 0x200) offsetChoice = Off::kBorlandCpp;
        else if (pe > 0x300) return "unknown";
    }

    // DOS stub asm at 0x40..0x140.
    if (!v.have(0x40, 256)) return "";
    static const uint8_t kAsmBorland[16] = {
        0xba, 0x10, 0x00, 0x0e, 0x1f, 0xb4, 0x09, 0xcd,
        0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, 0x90, 0x90};
    static const uint8_t kAsmGccVsClang[14] = {
        0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd,
        0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21};
    if (peBytesEq(v, 0x40, kAsmBorland, sizeof(kAsmBorland))) {
        asmChoice = Off::kBorlandUnk;
    } else if (peBytesEq(v, 0x40, kAsmGccVsClang,
                        sizeof(kAsmGccVsClang))) {
        asmChoice = Off::kGccVs;   // ambiguous GCC|VS|Clang marker
    }

    // Error string inside the stub window.
    const auto stub = v.span(0x40, 256);
    const uint8_t* asmB = stub.data();
    const size_t stubLen = stub.size() < 256 ? stub.size() : 256;
    int errOff = -1;
    for (size_t i = 0; i + 4 <= stubLen; ++i) {
        if (asmB[i] == 'T' && asmB[i + 1] == 'h' && asmB[i + 2] == 'i' &&
            asmB[i + 3] == 's') {
            errOff = i;
            break;
        }
    }
    if (errOff >= 0) {
        const size_t eo = 0x40 + size_t(errOff);
        static const char kErrBorland[] =
            "This program must be run under Win32\r\n$";
        static const char kErrGccVs[] =
            "This program cannot be run in DOS mode.\r\r\n$";
        static const char kErrClang[] =
            "This program cannot be run in DOS mode.$";
        auto eqStr = [&](const char* pat) {
            const size_t n = std::strlen(pat);
            return peBytesEq(v, eo,
                             reinterpret_cast<const uint8_t*>(pat), n);
        };
        // Borland err string + a Borland e_lfanew -> early return of
        // the offset choice (Ghidra returns offsetChoice here).
        if (eqStr(kErrBorland)) {
            if (offsetChoice == Off::kBorlandCpp) return "borlandcpp";
            if (offsetChoice == Off::kBorlandPascal)
                return "borlanddelphi";
            errChoice = Off::kBorlandUnk;
        }
        else if (eqStr(kErrGccVs)) errChoice = Off::kGccVs;
        else if (eqStr(kErrClang)) errChoice = Off::kClang;
    } else {
        asmChoice = Off::kUnknown;   // no "This" -> Ghidra resets asmChoice
    }

    // Decision chain (same shape as Ghidra's if/else-if cascade; the
    // first branch may fall through to the section checks).
    if (errChoice == Off::kGccVs && asmChoice == Off::kGccVs &&
        pe == 0x80) {
        if (peIsGolang(v, secs)) return "golang";
        if (!v.have(pe + 12, 4)) return "";
        if (v.ru32(pe + 12) != 0) return "gcc";
        // PointerToSymbolTable == 0 -> fall through to section checks.
    } else if ((offsetChoice == Off::kClang || errChoice == Off::kClang) &&
               asmChoice == Off::kGccVs) {
        return "clang";
    } else if (errChoice == Off::kUnknown || asmChoice == Off::kUnknown) {
        return "unknown";
    }

    if (errChoice == Off::kBorlandUnk || asmChoice == Off::kBorlandUnk)
        return "borlandcpp";
    if (peFindSection(secs, "CODE")) return "borlanddelphi";
    if (peFindSection(secs, ".bss")) return "gcc";
    if (!peFindSection(secs, ".idata")) return "visualstudio";
    if (peFindSection(secs, ".tls")) return "borlandcpp";
    return "unknown";
}

}  // namespace

SleighLoaderKeys sleighLoaderKeysFromImageFetch(
    std::span<const uint8_t> head, const SleighImageFetch& fetch) {
    SleighLoaderKeys k;
    if (head.size() < 4) return k;

    // ---- ELF: 0x7f 'E' 'L' 'F', class @4, data @5, e_machine @18,
    // e_flags @36 (ELF32) / @48 (ELF64).
    if (head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' &&
        head[3] == 'F') {
        const unsigned cls = head[4];
        const unsigned enc = head[5];
        const size_t need = cls == 1 ? 40 : (cls == 2 ? 52 : 0);
        if ((cls == 1 || cls == 2) && (enc == 1 || enc == 2) &&
            keysHave(head, 0, need)) {
            const bool be = enc == 2;
            const uint16_t mach = keysRu16(head, 18, be);
            const size_t foff = cls == 1 ? 36 : 48;
            const uint32_t flags = keysRu32(head, foff, be);
            k.ok = true;
            k.loader = "Executable and Linking Format (ELF)";
            k.primary = std::to_string(mach);
            k.secondary = keysFlagsBits(flags);
        }
        return k;   // ELF magic claimed the file; malformed -> no keys
    }

    // ---- PE/PE+: 'MZ', e_lfanew @0x3c, "PE\0\0" + COFF machine.
    if (head[0] == 'M' && head[1] == 'Z' && keysHave(head, 0, 0x40)) {
        const uint32_t pe = keysRu32(head, 0x3c, false);
        if (keysHave(head, pe, 24) && head[pe] == 'P' &&
            head[pe + 1] == 'E' && head[pe + 2] == 0 && head[pe + 3] == 0) {
            k.ok = true;
            k.loader = "Portable Executable (PE)";
            k.primary = std::to_string(keysRu16(head, pe + 4, false));
            // Secondary = the compiler-family heuristic Ghidra's
            // PeLoader.CompilerOpinion produces ("clang", "golang",
            // "visualstudio", "borlandcpp", "borlanddelphi", "gcc",
            // "cli", "unknown"); "" when the needed bytes are outside
            // `head` and the fetch callback cannot supply them. The
            // callback fires lazily, only for out-of-head PE probe
            // ranges — ELF/Mach-O keys never reach it.
            ImgView v{head, &fetch};
            k.secondary = peCompilerFamily(v, pe);
        }
        return k;
    }

    // ---- Mach-O thin: magic @0, cputype @4 (header endianness).
    {
        const uint32_t wle = keysRu32(head, 0, false);
        const uint32_t wbe = keysRu32(head, 0, true);
        const bool thinLE = isMachOMagic(wle);
        const bool thinBE = !thinLE && isMachOMagic(wbe);
        if (thinLE || thinBE) {
            if (keysHave(head, 0, 12)) {
                const bool be = thinBE;
                const uint32_t cpu = keysRu32(head, 4, be);
                const uint32_t sub = keysRu32(head, 8, be);
                k.ok = true;
                k.loader = "Mac OS X Mach-O";
                k.primary = machoPrimaryKey(cpu, sub);
                k.secondary = machoHasGoSection(head, 0, be,
                                                wle == 0xfeedfacf ||
                                                    wbe == 0xfeedfacf)
                                  ? "golang"
                                  : "";
            }
            return k;
        }

        // ---- Mach-O fat/universal: FAT_MAGIC(_64) big-endian on disk,
        // FAT_CIGAM(_64) little-endian. nfat_arch @4; fat_arch entries
        // @8, 20 bytes (32 for _64 with u64 offset + reserved).
        bool fat = false, fatBE = false, fat64 = false;
        if (wbe == 0xcafebabe || wbe == 0xcafebabf) {
            fat = true; fatBE = true; fat64 = wbe == 0xcafebabf;
        } else if (wle == 0xcafebabe || wle == 0xcafebabf) {
            fat = true; fatBE = false; fat64 = wle == 0xcafebabf;
        }
        if (fat && keysHave(head, 0, 8)) {
            const uint32_t nfat = keysRu32(head, 4, fatBE);
            const size_t esz = fat64 ? 32 : 20;
            // Bound the scan: nfat is attacker-controlled; entries must
            // fit inside `head` anyway.
            const uint32_t count =
                nfat < (head.size() - 8) / esz
                    ? nfat
                    : static_cast<uint32_t>((head.size() - 8) / esz);
            int bestRank = 5;
            uint64_t bestOff = 0;
            bool found = false;
            for (uint32_t i = 0; i < count; ++i) {
                const size_t e = 8 + size_t(i) * esz;
                if (!keysHave(head, e, esz)) break;
                const uint32_t cpu = keysRu32(head, e, fatBE);
                const uint64_t off =
                    fat64 ? keysRu64(head, e + 8, fatBE)
                          : keysRu32(head, e + 8, fatBE);
                const int rank = machoSliceRank(cpu);
                if (!found || rank < bestRank) {
                    found = true;
                    bestRank = rank;
                    bestOff = off;
                }
            }
            // The slice's own Mach-O header supplies the cputype Ghidra
            // reports; re-derive its endianness from its magic.
            if (found && keysHave(head, bestOff, 12)) {
                const uint32_t mle = keysRu32(head, bestOff, false);
                const uint32_t mbe = keysRu32(head, bestOff, true);
                const bool sle = isMachOMagic(mle);
                const bool sbe = !sle && isMachOMagic(mbe);
                if (sle || sbe) {
                    const uint32_t scpu =
                        keysRu32(head, bestOff + 4, sbe);
                    const uint32_t ssub =
                        keysRu32(head, bestOff + 8, sbe);
                    k.ok = true;
                    k.loader = "Mac OS X Mach-O";
                    k.primary = machoPrimaryKey(scpu, ssub);
                    const bool s64 = sle ? mle == 0xfeedfacf
                                         : mbe == 0xfeedfacf;
                    k.secondary =
                        machoHasGoSection(head, size_t(bestOff), sbe, s64)
                            ? "golang"
                            : "";
                }
            }
        }
        return k;
    }
}

SleighLoaderKeys sleighLoaderKeysFromImage(std::span<const uint8_t> head) {
    return sleighLoaderKeysFromImageFetch(head, {});
}

SleighOpinionChoice matchSleighOpinionForLdefs(
    const SleighLdef& ldefs, const std::string& dir,
    std::string_view loader, std::string_view primary,
    std::string_view secondary) {
    SleighOpinionChoice out;
    if (dir.empty() || loader.empty()) return out;
    std::vector<fs::path> files;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; it != end && !ec;
         it.increment(ec)) {
        std::error_code ec2;
        if (it->is_regular_file(ec2) &&
            it->path().extension() == ".opinion")
            files.push_back(it->path());
    }
    std::sort(files.begin(), files.end());
    for (const auto& p : files) {
        auto pr = parseSleighOpinionFile(p.generic_string());
        if (!pr) continue;   // unparseable opinions never block others
        const SleighOpinionRule* r =
            matchSleighOpinion(pr.value, loader, primary, secondary);
        if (!r || r->processor.empty()) continue;
        const SleighLdefLanguage* lang = selectSleighLanguageFull(
            ldefs, r->processor, r->endian, r->size, r->variant);
        if (!lang) continue;   // opinion for a different spec set
        out.matched = true;
        out.rule = *r;
        out.language = lang;
        out.opinionPath = p.generic_string();
        if (!r->compilerSpecID.empty())
            out.compiler =
                findSleighLdefCompiler(*lang, r->compilerSpecID);
        return out;
    }
    return out;
}

// ---------------------------------------------------------------------------
// SleighSpec methods
// ---------------------------------------------------------------------------

const FieldDef* TokenDef::field(std::string_view name) const {
    for (const auto& f : fields)
        if (f.name == name) return &f;
    return nullptr;
}

uint64_t TokenDef::extract(uint64_t raw, const FieldDef& f) const {
    if (f.width == 64) return raw;
    uint64_t mask = (uint64_t{1} << f.width) - 1;
    return (raw >> f.lsb) & mask;
}

const TokenDef* SleighSpec::tokenByName(std::string_view name) const {
    for (const auto& t : tokens)
        if (t.name == name) return &t;
    return nullptr;
}

const InsnPattern* SleighSpec::patternByName(std::string_view name) const {
    for (const auto& p : patterns)
        if (p.name == name) return &p;
    return nullptr;
}

const ConstructorDef* SleighSpec::constructorByName(
    std::string_view name) const {
    for (const auto& c : constructors)
        if (c.name == name) return &c;
    return nullptr;
}

const SleighSpace* SleighSpec::spaceByName(std::string_view name) const {
    for (const auto& s : spaces)
        if (s.name == name) return &s;
    return nullptr;
}

int32_t SleighSpec::registerIndexByName(std::string_view name) const {
    // Prefer registers living in a register-type space; otherwise the
    // first declaration wins (overlapping same-name varnodes are legal
    // in SLEIGH — e.g. x86 eflags/rflags — so this is a documented,
    // deterministic choice, not an error).
    int32_t fallback = -1;
    for (size_t i = 0; i < registers.size(); ++i) {
        const SleighRegister& r = registers[i];
        if (r.name != name) continue;
        if (fallback < 0) fallback = static_cast<int32_t>(i);
        const SleighSpace* sp = spaceByName(r.space);
        if (sp && sp->type == SpaceType::Register)
            return static_cast<int32_t>(i);
    }
    return fallback;
}

const SleighRegister* SleighSpec::registerByName(
    std::string_view name) const {
    int32_t i = registerIndexByName(name);
    return i < 0 ? nullptr : &registers[static_cast<size_t>(i)];
}

bool SleighSpec::registerIsFp(size_t regIndex) const {
    if (regIndex >= registers.size()) return false;
    const SleighRegister& r = registers[regIndex];
    // FP-file convention: a register-type space literally named "fp".
    // The space lookup keeps a same-named non-register space (or a
    // missing declaration) from being misread as FP.
    if (r.space != "fp") return false;
    const SleighSpace* sp = spaceByName(r.space);
    return sp && sp->type == SpaceType::Register;
}

const SleighBitRange* SleighSpec::bitrangeByName(
    std::string_view name) const {
    for (const auto& b : bitranges)
        if (b.name == name) return &b;
    return nullptr;
}

bool SleighSpec::pcodeopByName(std::string_view name) const {
    for (const auto& n : pcodeops)
        if (n == name) return true;
    return false;
}

bool SleighSpec::decode(std::span<const uint8_t> bytes,
                        SleighDecode& out) const {
    for (const auto& pat : patterns) {
        const TokenDef* tok = tokenByName(pat.tokenName);
        if (!tok) continue;  // parser guarantees this; defensive only
        if (bytes.size() < tok->sizeBytes) continue;
        // Endian-normalize the token bytes into a uint64.
        uint64_t raw = 0;
        if (bigEndian) {
            for (uint32_t i = 0; i < tok->sizeBytes; ++i)
                raw = (raw << 8) | bytes[i];
        } else {
            for (uint32_t i = tok->sizeBytes; i-- > 0;)
                raw = (raw << 8) | bytes[i];
        }
        // Check fixes.
        bool ok = true;
        for (const auto& fx : pat.fixes) {
            const FieldDef* f = tok->field(fx.first);
            if (!f) { ok = false; break; }  // parser rejects; defensive
            uint64_t v = tok->extract(raw, *f);
            uint64_t mask = f->width == 64
                                ? UINT64_MAX
                                : ((uint64_t{1} << f->width) - 1);
            if ((v & mask) != (fx.second & mask)) { ok = false; break; }
        }
        if (!ok) continue;
        // Extract operands in declaration order.
        SleighDecode d;
        d.pattern = &pat;
        d.token = tok;
        d.raw = raw;
        d.insnBytes = tok->sizeBytes;
        d.operands.reserve(pat.operandFields.size());
        for (const auto& fname : pat.operandFields) {
            const FieldDef* f = tok->field(fname);
            if (!f) { ok = false; break; }  // parser rejects; defensive
            d.operands.emplace_back(fname, tok->extract(raw, *f));
        }
        if (!ok) continue;
        out = std::move(d);
        return true;
    }
    return false;
}

std::string SleighSpec::format(const SleighDecode& d) const {
    if (!d.pattern) return "?";
    std::string s = d.pattern->name;
    for (const auto& op : d.operands) {
        s += ' ';
        s += op.first;
        s += '=';
        s += std::to_string(op.second);
    }
    return s;
}

ArchInfo SleighSpec::archInfo() const {
    ArchInfo a;
    a.id = ArchId::SLEIGH;
    a.addrBits = static_cast<uint8_t>(addrBits);
    a.name = "sleigh";
    // v9: .pspec <register rename> (Ghidra RegisterBuilder.
    // renameRegister) changes the program-model display name of a
    // register; the .slaspec name keeps its IR id. Applied to the
    // RegisterFile names below and to cspec register-name resolution
    // (compiler specs name program-model registers). A rename that is
    // not a plain identifier is ignored — regName() feeds emitted C.
    const SleighPspec* ps = pspec.get();
    auto pspecDisplay = [&](const std::string& n) -> std::string {
        if (!ps) return n;
        for (const auto& r : ps->registers) {
            if (r.name != n || r.rename.empty()) continue;
            // Only accept identifier-shaped renames (validName allows
            // '.', which regName output does not want in a C name —
            // use the stricter alnum+'_' check).
            const std::string& rn = r.rename;
            bool ok = std::isalpha(static_cast<unsigned char>(rn[0])) ||
                      rn[0] == '_';
            for (char c : rn)
                if (!std::isalnum(static_cast<unsigned char>(c)) &&
                    c != '_')
                    ok = false;
            if (ok) return rn;
        }
        return n;
    };
    // v3: 'define register' varnodes become real RegisterFile entries
    // (id = kSleighRegIdBase + declaration index). Registers in an
    // "fp"-type register space are marked isFp (v14 FP-file convention,
    // SleighSpec::registerIsFp) so they emit as `double` and feed
    // FP-aware analyses; every other varnode stays integer-file.
    // Empty for specs without register declarations, preserving v2
    // behavior. Entries are already sorted by id (irId assigned
    // sequentially).
    a.regs.entries.reserve(registers.size());
    for (size_t i = 0; i < registers.size(); ++i)
        a.regs.entries.push_back(
            {registers[i].irId, pspecDisplay(registers[i].name),
             registerIsFp(i)});
    // v6: fill CallingConv from the parsed .cspec (hasCspec). The
    // FIRST <prototype> supplies the ABI: int/fp argument registers in
    // <input> order, retReg/fpRetReg from the first <output> register
    // of each class, callerSaved/calleeSaved from
    // <killedbycall>/<unaffected>. Register names are resolved through
    // registerByName — names the .slaspec did not declare are dropped
    // (real specs declare every register their cspec names).
    if (hasCspec) {
        auto regId = [&](const std::string& name) -> uint32_t {
            int32_t i = registerIndexByName(name);
            // .cspec names program-model registers, so a pspec-renamed
            // spelling resolves too (Ghidra applies renames before
            // compiler specs are read).
            if (i < 0 && ps)
                for (size_t k = 0; k < registers.size(); ++k)
                    if (pspecDisplay(registers[k].name) == name) {
                        i = static_cast<int32_t>(k);
                        break;
                    }
            return i < 0 ? 0u : registers[static_cast<size_t>(i)].irId;
        };
        auto pushRegs = [&](const std::vector<std::string>& names,
                            std::vector<uint32_t>& dst) {
            for (const auto& n : names) {
                uint32_t id = regId(n);
                if (id != 0) dst.push_back(id);
            }
        };
        if (!cspec.protos.empty()) {
            const SleighCspecProto& p = cspec.protos.front();
            pushRegs(p.intInputs, a.conv.intArgRegs);
            pushRegs(p.fpInputs, a.conv.fpArgRegs);
            if (!p.intOutputs.empty()) {
                uint32_t id = regId(p.intOutputs.front());
                if (id != 0) a.conv.retReg = id;
            }
            if (!p.fpOutputs.empty()) {
                uint32_t id = regId(p.fpOutputs.front());
                if (id != 0) a.conv.fpRetReg = id;
            }
            for (const auto& n : p.killedByCall) {
                uint32_t id = regId(n);
                if (id != 0) a.conv.callerSaved.insert(id);
            }
            for (const auto& n : p.unaffected) {
                uint32_t id = regId(n);
                if (id != 0) a.conv.calleeSaved.insert(id);
            }
        }
        if (!cspec.stackPointerReg.empty()) {
            uint32_t id = regId(cspec.stackPointerReg);
            if (id != 0) {
                a.conv.stackPointer = id;
                // SP is architecturally callee-saved even when the cspec
                // forgot to list it in <unaffected>.
                a.conv.calleeSaved.insert(id);
            }
        }
        if (cspec.hasReturnAddress && cspec.returnAddressIsRegister &&
            !cspec.returnAddressReg.empty()) {
            uint32_t id = regId(cspec.returnAddressReg);
            if (id != 0) a.conv.linkRegister = id;
        }
        // intRegCount/fpRegCount stay 0: sleigh IR register ids are
        // sparse (kSleighRegIdBase + declaration index), not a
        // contiguous 1..N file, so consumers that iterate
        // 1..intRegCount would be meaningless anyway.
    }
    return a;
}

// .cspec <pointer_size> is the byte width of a pointer; it must agree
// with the spec's addrsize. A mismatch almost always means the wrong
// .cspec was paired (e.g. a 32-bit cspec on a 64-bit spec) and conv
// would silently describe the wrong ABI — a hard error, not a warning.
// Returns "" when consistent (or when the cspec omits pointer_size).
static std::string cspecAddrsizeMismatch(const SleighSpec& spec,
                                         const char* cspecLabel) {
    if (!spec.hasCspec) return {};
    const uint32_t ps = spec.cspec.pointerSizeBytes;
    if (ps == 0) return {};
    const uint32_t addrBytes = spec.addrBits / 8;
    if (ps == addrBytes) return {};
    return std::string("cspec '") + cspecLabel +
           "' pointer_size=" + std::to_string(ps) +
           " does not match spec addrsize=" + std::to_string(spec.addrBits) +
           " (expected pointer_size=" + std::to_string(addrBytes) +
           ") — likely a mismatched .cspec pairing";
}

Result<SleighSpec> parseSleighSpecWithDir(std::string_view text,
                                          const std::string& includeDir) {
    IncludeLoader loader;
    std::vector<Line> lines;
    std::string err;
    // Root lines carry no file label -> diagnostics stay "line N: ...".
    if (!loader.load(text, includeDir, "", 0, lines, err))
        return Result<SleighSpec>::failure(err);
    Parser p(std::move(lines));
    return p.run();
}

Result<SleighSpec> parseSleighSpecWithCspec(std::string_view text,
                                            const std::string& includeDir,
                                            std::string_view cspecText) {
    auto r = parseSleighSpecWithDir(text, includeDir);
    if (!r.ok) return r;
    if (cspecText.empty()) return r;  // no cspec requested
    auto c = parseSleighCspec(cspecText);
    if (!c.ok) return Result<SleighSpec>::failure(c.error);
    r.value.hasCspec = true;
    r.value.cspec = std::move(c.value);
    if (const std::string bad = cspecAddrsizeMismatch(r.value, "<memory>");
        !bad.empty())
        return Result<SleighSpec>::failure(bad);
    return r;
}

Result<SleighSpec> parseSleighSpecFile(const std::string& path) {
    return parseSleighSpecFileWithCspec(path, "");
}

Result<SleighSpec> parseSleighSpecFileWithCspec(const std::string& path,
                                                const std::string& cspecPath) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        return Result<SleighSpec>::failure(
            "cannot open spec file '" + path + "'");
    }
    std::streamoff sz = f.tellg();
    if (sz < 0) {
        return Result<SleighSpec>::failure(
            "cannot size spec file '" + path + "'");
    }
    std::string content(static_cast<size_t>(sz), '\0');
    f.seekg(0);
    f.read(content.data(), sz);
    if (!f) {
        return Result<SleighSpec>::failure(
            "failed reading spec file '" + path + "'");
    }
    fs::path p(path);
    std::string dir = p.parent_path().generic_string();
    if (dir.empty()) dir = ".";  // spec file in CWD: includes resolve here
    // Root lines are labelled with the file path for diagnostics.
    IncludeLoader loader;
    std::vector<Line> lines;
    std::string err;
    if (!loader.load(content, dir, path, 0, lines, err))
        return Result<SleighSpec>::failure(err);
    Parser parser(std::move(lines));
    auto specRes = parser.run();
    if (!specRes.ok) return specRes;

    // ---- .cspec association (v6) -------------------------------------
    // Explicit cspecPath wins; empty = auto-discover a same-basename
    // sibling "<stem>.cspec" (spec.sl / spec.slaspec / spec.sla all map
    // to spec.cspec; an extensionless path maps to "<path>.cspec").
    // Ghidra's real pairing is via .ldefs compiler entries, which this
    // loader does not read — same-basename is the documented heuristic
    // plus the explicit-path escape hatch.
    std::string cs = cspecPath;
    if (cs.empty()) {
        fs::path cand = p;
        cand.replace_extension(".cspec");
        std::error_code ec;
        // Guard: a spec path that already ends in .cspec (or has no
        // stem change) must not try to parse itself as a cspec.
        if (cand != p && fs::exists(cand, ec) && !ec)
            cs = cand.generic_string();
    }
    if (!cs.empty()) {
        auto c = parseSleighCspecFile(cs);
        if (!c.ok)
            return Result<SleighSpec>::failure(
                "cspec '" + cs + "': " + c.error);
        specRes.value.hasCspec = true;
        specRes.value.cspec = std::move(c.value);
        if (const std::string bad = cspecAddrsizeMismatch(specRes.value, cs.c_str());
            !bad.empty())
            return Result<SleighSpec>::failure(bad);
    }
    return specRes;
}

Result<SleighSpec> parseSleighSpec(std::string_view text) {
    // No base directory: any '.include' directive fails with a clear
    // diagnostic inside IncludeLoader.
    return parseSleighSpecWithDir(text, "");
}

}  // namespace dc::sleigh
