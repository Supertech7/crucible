#include "emit_internal.hpp"

namespace dc {
namespace detail {
namespace {

using Kind = TokenSpan::Kind;

bool isIdentStart(char c) {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}
bool isIdentChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

// C keywords and type qualifiers printed by the emitter. `struct`/`enum`/
// `union` stay Keyword; the tag identifier after them classifies as
// Identifier (its Type-ness is not recoverable from text alone).
const std::unordered_set<std::string>& keywords() {
    static const std::unordered_set<std::string> k = {
        "auto", "break", "case", "char", "const", "continue", "default",
        "do", "else", "enum", "extern", "for", "goto", "if", "inline",
        "register", "restrict", "return", "short", "signed", "sizeof",
        "static", "struct", "switch", "typedef", "union", "unsigned",
        "void", "volatile", "while", "_Alignof", "_Atomic", "_Bool",
        "_Generic", "__attribute__", "__attribute",
    };
    return k;
}

// Builtin and stdint type names the emitter's typeName() can print.
const std::unordered_set<std::string>& typeNames() {
    static const std::unordered_set<std::string> k = {
        "bool", "char", "double", "float", "int", "int8_t", "int16_t",
        "int32_t", "int64_t", "intptr_t", "long", "ptrdiff_t", "short",
        "signed", "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t",
        "uint64_t", "uintptr_t", "unsigned", "void", "wchar_t",
    };
    return k;
}

// Multi-character punctuators, longest first so "<<=" wins over "<<".
const char* const kPunct3[] = {"<<=", ">>=", "..."};
const char* const kPunct2[] = {
    "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##",
};

// Parses a hex address tail (the part after a known prefix). Returns true
// and sets `addr` only when the whole tail is lowercase hex digits forming
// a uint32 — the same spelling hexDigits() produces.
bool parseHexAddr(std::string_view tail, Addr& addr) {
    if (tail.empty() || tail.size() > 8) return false;
    uint64_t v = 0;
    for (char c : tail) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else return false;  // uppercase/other: not hexDigits() output
        v = v * 16 + static_cast<uint64_t>(d);
    }
    addr = static_cast<Addr>(v);
    return true;
}

// Extracts a machine address honestly encoded in token text, or 0.
// Recognized forms (all emitter-generated from real addresses):
//   L_<hex> / L_cont_<hex>   goto labels and label definitions (block start)
//   sub_<hex>                unnamed external call target
//   str_<hex>                discovered string literal address
//   /* ... @ 0x<hex> ... */  function header comment (fn.address)
// The candidate must appear in `knownAddrs` so a coincidental identifier
// (e.g. a DWARF-named variable literally called `sub_beef`) never tags.
Addr tokenInsnAddr(std::string_view text,
                       const std::unordered_set<Addr>& knownAddrs) {
    auto resolve = [&](std::string_view hex) -> Addr {
        Addr addr = 0;
        if (!parseHexAddr(hex, addr)) return 0;
        return knownAddrs.count(addr) ? addr : 0;
    };
    for (const char* prefix : {"L_cont_", "L_", "sub_", "str_"}) {
        const std::string_view p(prefix);
        if (text.size() > p.size() && text.substr(0, p.size()) == p)
            return resolve(text.substr(p.size()));
    }
    if (text.size() >= 4 && text.substr(0, 2) == "/*") {
        // Header comments print `/* name @ 0x<addr>`; the decode-halt
        // warning prints `decode halted at 0x<addr>`.
        for (const std::string_view marker :
             {" @ 0x", " halted at 0x", "-> 0x"}) {
            const size_t pos = text.find(marker);
            if (pos == std::string_view::npos) continue;
            size_t h = pos + marker.size();
            size_t e = h;
            while (e < text.size() &&
                   ((text[e] >= '0' && text[e] <= '9') ||
                    (text[e] >= 'a' && text[e] <= 'f')))
                ++e;
            if (e > h) {
                // The comment's hex may be followed by more text
                // (`*/`, ` file:line`, ` — bytes ...`); parse just the
                // hex run.
                Addr addr = 0;
                if (parseHexAddr(text.substr(h, e - h), addr) &&
                    knownAddrs.count(addr))
                    return addr;
            }
        }
    }
    return 0;
}

// One lexed token before span conversion: byte offsets let the provenance
// pass read the token text; line/col are filled per emitted fragment.
struct LexTok {
    size_t off = 0;
    size_t len = 0;
    Kind kind = Kind::Text;
};

}  // namespace

}  // namespace detail

// Last SourceSpan on `line` starting at or before `col`. Sources are kept
// sorted by (line, colStart) — one statement per emitted line means the
// greatest colStart <= col on that line is the covering statement.
const SourceSpan* EmitDocument::sourceAt(int line, int col) const {
    // Binary search for the last source with line <= `line`; then require
    // an exact line match with colStart <= col.
    size_t lo = 0, hi = sources.size();
    while (lo < hi) {
        const size_t mid = (lo + hi) / 2;
        if (sources[mid].line < line ||
            (sources[mid].line == line && sources[mid].colStart <= col)) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return nullptr;
    const SourceSpan& s = sources[lo - 1];
    if (s.line != line || col < s.colStart) return nullptr;
    return &s;
}

namespace detail {

EmitDocument finalizeEmitDocument(std::string text,
                                  const std::unordered_set<Addr>& knownAddrs,
                                  std::vector<SourceSpan> sources) {
    EmitDocument doc;
    doc.text = std::move(text);
    const std::string& s = doc.text;
    const size_t n = s.size();

    std::vector<LexTok> toks;
    toks.reserve(n / 4 + 16);

    size_t i = 0;
    while (i < n) {
        const char c = s[i];
        const size_t start = i;

        // Whitespace: spaces/tabs/CR form Text spans; '\n' advances the
        // line and carries no span (see TokenSpan docs).
        if (c == ' ' || c == '\t' || c == '\r') {
            while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) ++i;
            toks.push_back({start, i - start, Kind::Text});
            continue;
        }
        if (c == '\n') { ++i; continue; }

        // Comments.
        if (c == '/' && i + 1 < n && s[i + 1] == '/') {
            i += 2;
            while (i < n && s[i] != '\n') ++i;
            toks.push_back({start, i - start, Kind::Comment});
            continue;
        }
        if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            i += 2;
            while (i < n && !(s[i] == '*' && i + 1 < n && s[i + 1] == '/')) ++i;
            if (i < n) i += 2;  // consume */ (or run to EOF on unterminated)
            toks.push_back({start, i - start, Kind::Comment});
            continue;
        }

        // String and char literals (with escapes). A quote may follow a
        // u8/u/U/L prefix — the prefix lexes as an identifier first, which
        // is close enough for annotation purposes.
        if (c == '"' || c == '\'') {
            const char quote = c;
            ++i;
            while (i < n) {
                if (s[i] == '\\') { i += 2; continue; }
                if (s[i] == quote) { ++i; break; }
                if (s[i] == '\n') break;  // unterminated; don't cross lines
                ++i;
            }
            toks.push_back({start, i - start, Kind::Constant});
            continue;
        }

        // Numbers: decimal/hex/octal/binary, floats, suffixes. Consume
        // ident chars plus '.', and an exponent sign after e/E/p/P.
        if (std::isdigit(static_cast<unsigned char>(c)) ||
            (c == '.' && i + 1 < n &&
             std::isdigit(static_cast<unsigned char>(s[i + 1])))) {
            ++i;
            while (i < n) {
                const char d = s[i];
                if (isIdentChar(d) || d == '.') { ++i; continue; }
                if ((d == '+' || d == '-') && i > start &&
                    (s[i - 1] == 'e' || s[i - 1] == 'E' ||
                     s[i - 1] == 'p' || s[i - 1] == 'P')) {
                    ++i;
                    continue;
                }
                break;
            }
            toks.push_back({start, i - start, Kind::Constant});
            continue;
        }

        // Identifiers / keywords / type names.
        if (isIdentStart(c)) {
            ++i;
            while (i < n && isIdentChar(s[i])) ++i;
            const std::string_view word(s.data() + start, i - start);
            Kind kind = Kind::Identifier;
            if (keywords().count(std::string(word))) kind = Kind::Keyword;
            else if (typeNames().count(std::string(word))) kind = Kind::Type;
            else {
                // Function heuristic: identifier immediately followed by
                // '(' (skipping whitespace) prints as a call/declaration
                // name. Keywords are already classified above, so `if (`
                // and friends stay Keyword.
                size_t j = i;
                while (j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' ||
                                 s[j] == '\n'))
                    ++j;
                if (j < n && s[j] == '(') kind = Kind::Function;
            }
            toks.push_back({start, i - start, kind});
            continue;
        }

        // Punctuators: longest match first.
        bool matched = false;
        for (const char* p : kPunct3) {
            if (i + 3 <= n && std::string_view(s.data() + i, 3) == p) {
                i += 3;
                matched = true;
                break;
            }
        }
        if (!matched) {
            for (const char* p : kPunct2) {
                if (i + 2 <= n && std::string_view(s.data() + i, 2) == p) {
                    i += 2;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) ++i;
        toks.push_back({start, i - start, Kind::Punct});
    }

    // Convert byte offsets to (line, col) spans. Tokens may contain '\n'
    // (block comments); each line fragment becomes its own span so the
    // single-line invariant holds. (line, col) is the cursor at `pos`,
    // always <= the next unconsumed byte.
    doc.spans.reserve(toks.size());
    size_t pos = 0;   // byte offset corresponding to (line, col)
    int line = 1, col = 0;
    for (const LexTok& t : toks) {
        // Advance the cursor to the token start (whitespace/newlines
        // between tokens).
        while (pos < t.off) {
            if (s[pos] == '\n') { ++line; col = 0; }
            else ++col;
            ++pos;
        }
        // Emit one span per line fragment of the token.
        int fragLine = line;
        int fragCol = col;   // column of fragStart on fragLine
        size_t fragStart = t.off;
        for (size_t k = 0; k <= t.len; ++k) {
            if (k < t.len && s[t.off + k] != '\n') continue;
            // Fragment [fragStart, t.off + k) ends here (at '\n' or EOS).
            if (t.off + k > fragStart) {
                TokenSpan sp;
                sp.line = fragLine;
                sp.colStart = fragCol;
                sp.colEnd = fragCol +
                            static_cast<int>(t.off + k - fragStart);
                sp.kind = t.kind;
                sp.insnAddr = tokenInsnAddr(
                    std::string_view(s.data() + fragStart,
                                     t.off + k - fragStart),
                    knownAddrs);
                doc.spans.push_back(sp);
            }
            if (k == t.len) break;
            // Skip the '\n' itself (no span) and start the next fragment
            // at column 0 of the next line.
            ++fragLine;
            fragCol = 0;
            fragStart = t.off + k + 1;
        }
        // Advance the cursor past the whole token.
        while (pos < t.off + t.len) {
            if (s[pos] == '\n') { ++line; col = 0; }
            else ++col;
            ++pos;
        }
    }

    // Resolve statement-source marks: each SourceSpan arrives with `offset`
    // (byte position of the statement's first character) plus insnAddr and
    // any already-resolved DWARF file/srcLine; derive line/colStart/colEnd
    // here so callers never track emitted coordinates themselves.
    // Offsets beyond the final text (e.g. statements trimmed by the void
    // `return;` elision) are dropped.
    if (!sources.empty()) {
        std::stable_sort(sources.begin(), sources.end(),
                         [](const SourceSpan& a, const SourceSpan& b) {
                             return a.offset < b.offset;
                         });
        doc.sources.reserve(sources.size());
        size_t spos = 0;
        int sline = 1, scol = 0;
        for (SourceSpan& sp : sources) {
            if (sp.offset >= n) continue;
            while (spos < sp.offset) {
                if (s[spos] == '\n') { ++sline; scol = 0; }
                else ++scol;
                ++spos;
            }
            sp.line = sline;
            sp.colStart = scol;
            // The statement's first emitted line ends at the next '\n'
            // (or EOF); colEnd is exclusive.
            size_t e = sp.offset;
            while (e < n && s[e] != '\n') ++e;
            sp.colEnd = scol + static_cast<int>(e - sp.offset);
            doc.sources.push_back(std::move(sp));
        }
    }

    return doc;
}

}  // namespace detail
}  // namespace dc
