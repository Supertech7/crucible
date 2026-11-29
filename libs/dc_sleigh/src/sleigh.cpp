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
#include <set>

namespace dc::sleigh {
namespace {

// ---------------------------------------------------------------------------
// Lexer helpers
// ---------------------------------------------------------------------------

struct Line {
    size_t number = 0;   // 1-based source line
    std::string text;    // comment-stripped, trimmed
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

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

class Parser {
public:
    explicit Parser(std::vector<Line> lines) : lines_(std::move(lines)) {}

    Result<SleighSpec> run() {
        SleighSpec spec;
        std::set<std::string> tokenNames;
        std::set<std::string> patternNames;

        size_t i = 0;
        while (i < lines_.size()) {
            const Line& ln = lines_[i];
            if (ln.text.empty()) { ++i; continue; }
            auto toks = splitTokens(ln.text);
            if (toks.empty()) { ++i; continue; }

            const std::string& kw = toks[0];
            if (kw == "define") {
                if (toks.size() < 2) return fail(ln.number, "'define' needs a key");
                const std::string& key = toks[1];
                if (key == "endian") {
                    // define endian = little|big   (also allow 'define endian little')
                    std::string val;
                    if (toks.size() == 4 && toks[2] == "=") {
                        val = toks[3];
                    } else if (toks.size() == 3 && toks[2] != "=") {
                        val = toks[2];
                    } else {
                        return fail(ln.number,
                                    "expected 'define endian = little|big'");
                    }
                    if (val == "little") spec.bigEndian = false;
                    else if (val == "big") spec.bigEndian = true;
                    else return fail(ln.number,
                                     "endian must be 'little' or 'big'");
                } else if (key == "alignment" || key == "addrsize") {
                    std::string numTok;
                    if (toks.size() == 4 && toks[2] == "=") numTok = toks[3];
                    else if (toks.size() == 3 && toks[2] != "=") numTok = toks[2];
                    else
                        return fail(ln.number,
                                    "expected 'define " + key + " = <int>'");
                    uint64_t v;
                    if (!parseUint(numTok, v) || v == 0 || v > 4096)
                        return fail(ln.number, key + " must be a positive integer");
                    if (key == "alignment") {
                        if (v & (v - 1))
                            return fail(ln.number, "alignment must be a power of two");
                        spec.alignment = static_cast<uint32_t>(v);
                    } else {
                        if (v != 32 && v != 64)
                            return fail(ln.number, "addrsize must be 32 or 64");
                        spec.addrBits = static_cast<uint32_t>(v);
                    }
                } else if (key == "token") {
                    auto r = parseToken(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    TokenDef t = std::move(r.value);
                    if (!tokenNames.insert(t.name).second)
                        return fail(ln.number, "duplicate token '" + t.name + "'");
                    spec.tokens.push_back(std::move(t));
                    i = next_;
                    continue;
                } else if (key == "pattern") {
                    auto r = parsePattern(i);
                    if (!r.ok)
                        return Result<SleighSpec>::failure(r.error);
                    InsnPattern p = std::move(r.value);
                    if (!patternNames.insert(p.name).second)
                        return fail(ln.number,
                                    "duplicate pattern '" + p.name + "'");
                    spec.patterns.push_back(std::move(p));
                    i = next_;
                    continue;
                } else {
                    return fail(ln.number,
                                "unsupported define key '" + key +
                                    "' (v1 supports: endian, alignment, "
                                    "addrsize, token, pattern)");
                }
            } else {
                return fail(ln.number,
                            "expected 'define ...', got '" + kw + "'");
            }
            ++i;
        }

        // Post-parse cross-validation: every pattern's token must exist
        // and every fix/operand field name must be a field of that token
        // with a fitting value. (Deferred to here because a pattern may
        // legally precede its token in the file.)
        for (const auto& pat : spec.patterns) {
            const TokenDef* tok = spec.tokenByName(pat.tokenName);
            if (!tok) {
                char buf[96];
                std::snprintf(buf, sizeof(buf), "pattern '%s'",
                              pat.name.c_str());
                return Result<SleighSpec>::failure(errAt(
                    pat.line, std::string(buf) + " references unknown token '" +
                                  pat.tokenName + "'"));
            }
            for (const auto& fx : pat.fixes) {
                const FieldDef* f = tok->field(fx.first);
                if (!f) {
                    return Result<SleighSpec>::failure(errAt(
                        pat.line, "pattern '" + pat.name + "' fixes unknown "
                                      "field '" + fx.first + "' of token '" +
                                      tok->name + "'"));
                }
                uint64_t mask = f->width == 64
                                    ? UINT64_MAX
                                    : ((uint64_t{1} << f->width) - 1);
                if ((fx.second & ~mask) != 0) {
                    return Result<SleighSpec>::failure(errAt(
                        pat.line, "pattern '" + pat.name + "' fix value for '" +
                                      fx.first + "' exceeds field width"));
                }
            }
            for (const auto& fname : pat.operandFields) {
                if (!tok->field(fname)) {
                    return Result<SleighSpec>::failure(errAt(
                        pat.line, "pattern '" + pat.name + "' extracts unknown "
                                      "field '" + fname + "' of token '" +
                                      tok->name + "'"));
                }
            }
        }
        return Result<SleighSpec>::success(std::move(spec));
    }

private:
    std::vector<Line> lines_;
    size_t next_ = 0;  // set by parseToken/parsePattern: index after '}'

    Result<SleighSpec> fail(size_t line, const std::string& msg) {
        return Result<SleighSpec>::failure(errAt(line, msg));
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
                    body.push_back({ln.number, before.substr(0, e + 1)});
                next_ = j + 1;
                return true;
            }
            body.push_back(ln);
        }
        msg = errAt(open.number, "unterminated '{' block");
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
            return failTok(open.number, "token needs name, offset=, size=, '{'");
        // Find '{' position: it may be glued or separate.
        size_t braceIdx = std::string::npos;
        for (size_t k = 0; k < toks.size(); ++k)
            if (toks[k] == "{") { braceIdx = k; break; }
        if (braceIdx == std::string::npos)
            return failTok(open.number, "token block missing '{'");
        // Header tokens between 'token' and '{': name offset = n size = n
        if (braceIdx < 8)
            return failTok(open.number, "malformed token header");
        std::string name = toks[2];
        if (!validName(name))
            return failTok(open.number, "invalid token name '" + name + "'");
        // Expect: offset = N size = N  (positions 3..8 relative to '{')
        // toks[3]=offset toks[4]='=' toks[5]=N toks[6]=size toks[7]='=' toks[8]=N
        if (toks[3] != "offset" || toks[4] != "=" || toks[6] != "size" ||
            toks[7] != "=")
            return failTok(open.number,
                         "expected 'offset = <n> size = <n>' in token header");
        uint64_t off, sz;
        if (!parseUint(toks[5], off) || !parseUint(toks[8], sz))
            return failTok(open.number, "offset/size must be integers");
        if (off != 0)
            return failTok(open.number,
                         "token offset must be 0 in v1 (multi-token "
                         "prefix ISAs are not supported yet)");
        if (sz == 0 || sz > 8)
            return failTok(open.number, "token size must be 1..8 bytes");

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
            body.push_back({open.number, rest});
        if (!closedInline) {
            std::string msg;
            if (!collectBody(i, open, body, msg))
                return failTok(open.number, msg);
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
                return failTok(bl.number,
                             "token field must be 'name : width [= value]'");
            std::string fname = ft[0];
            if (!validName(fname))
                return failTok(bl.number, "invalid field name '" + fname + "'");
            if (!seen.insert(fname).second)
                return failTok(bl.number, "duplicate field '" + fname + "'");
            uint64_t w;
            if (!parseUint(ft[2], w) || w == 0 || w > 64)
                return failTok(bl.number, "field width must be 1..64");
            if (used + w > totalBits)
                return failTok(bl.number,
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
                    return failTok(bl.number,
                                 "field fixed value must be '= <value>'");
                uint64_t v;
                if (!parseUint(ft[4], v))
                    return failTok(bl.number, "bad fixed value '" + ft[4] + "'");
                if (w < 64 && (v >> w) != 0)
                    return failTok(bl.number,
                                 "fixed value does not fit field width");
                f.hasFixed = true;
                f.fixedValue = v & ((w == 64) ? UINT64_MAX
                                             : ((uint64_t{1} << w) - 1));
            } else if (ft.size() != 3) {
                return failTok(bl.number, "trailing tokens in field line");
            }
            tok.fields.push_back(std::move(f));
        }
        if (used != totalBits)
            return failTok(open.number,
                         "token fields cover " + std::to_string(used) +
                             " of " + std::to_string(totalBits) +
                             " bits — widths must sum to size*8");
        if (tok.fields.empty())
            return failTok(open.number, "token has no fields");
        return Result<TokenDef>::success(std::move(tok));
    }

    Result<InsnPattern> failT(size_t line, const std::string& msg) {
        return Result<InsnPattern>::failure(errAt(line, msg));
    }
    Result<TokenDef> failTok(size_t line, const std::string& msg) {
        return Result<TokenDef>::failure(errAt(line, msg));
    }

    // Parse "define pattern <name> { token = T; fix f = v; field f; }".
    Result<InsnPattern> parsePattern(size_t i) {
        const Line& open = lines_[i];
        auto toks = splitTokens(open.text);
        if (toks.size() < 4)
            return failT(open.number, "pattern needs a name and '{'");
        std::string name = toks[2];
        if (!validName(name))
            return failT(open.number, "invalid pattern name '" + name + "'");
        // '{' must appear on this line (possibly glued to the name).
        bool braceOnLine = false;
        for (const auto& t : toks)
            if (t == "{") braceOnLine = true;
        if (!braceOnLine)
            return failT(open.number, "pattern block missing '{'");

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
            body.push_back({open.number, rest});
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
                    return failT(bl.number, "pattern has two token= items");
                if (ft.size() != 3 || ft[1] != "=")
                    return failT(bl.number, "expected 'token = <name>'");
                if (!validName(ft[2]))
                    return failT(bl.number, "invalid token name '" + ft[2] + "'");
                pat.tokenName = ft[2];
                haveToken = true;
            } else if (ft[0] == "fix") {
                // fix <field> = <value>
                if (ft.size() != 4 || ft[2] != "=")
                    return failT(bl.number, "expected 'fix <field> = <value>'");
                if (!validName(ft[1]))
                    return failT(bl.number, "invalid field name '" + ft[1] + "'");
                uint64_t v;
                if (!parseUint(ft[3], v))
                    return failT(bl.number, "bad fix value '" + ft[3] + "'");
                if (!fixFields.insert(ft[1]).second)
                    return failT(bl.number,
                                 "duplicate fix on field '" + ft[1] + "'");
                pat.fixes.emplace_back(ft[1], v);
            } else if (ft[0] == "field") {
                if (ft.size() != 2)
                    return failT(bl.number, "expected 'field <name>'");
                if (!validName(ft[1]))
                    return failT(bl.number, "invalid field name '" + ft[1] + "'");
                pat.operandFields.push_back(ft[1]);
            } else {
                return failT(bl.number,
                             "unsupported pattern item '" + ft[0] +
                                 "' (v1: token=, fix, field)");
            }
        }
        if (!haveToken)
            return failT(open.number, "pattern missing 'token = <name>'");
        if (pat.operandFields.empty())
            return failT(open.number, "pattern has no operand fields");
        // Operand fields must be distinct (document order = operand list).
        {
            std::set<std::string> seen;
            for (const auto& f : pat.operandFields)
                if (!seen.insert(f).second)
                    return failT(open.number,
                                 "duplicate operand field '" + f + "'");
        }
        return Result<InsnPattern>::success(std::move(pat));
    }
};

}  // namespace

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
    // Empty RegisterFile / CallingConv: v1 specs declare neither (see
    // header ROADMAP item 1). Generic `reg != 0` tests stay safe because
    // the file is empty rather than containing id 0.
    return a;
}

Result<SleighSpec> parseSleighSpec(std::string_view text) {
    Parser p(lexLines(text));
    return p.run();
}

}  // namespace dc::sleigh
