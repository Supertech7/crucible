#pragma once

// Shared JSON string escaping helpers. JSON text is Unicode, while many
// decompiler strings (symbol names, comments, type names) are byte strings
// recovered from untrusted binaries. Escaping therefore has to do more than
// quote ASCII control characters: valid UTF-8 is preserved verbatim, and
// malformed byte sequences are replaced with U+FFFD so every serializer in
// the tree emits syntactically valid JSON text.

#include <cstddef>
#include <string>
#include <string_view>

namespace dc::jsonutil {

// Validates one UTF-8 sequence starting at pos. On success len receives the
// sequence length in bytes (1-4). Rejects overlong forms, surrogate range
// encodings, truncated sequences, and code points above U+10FFFF.
inline bool utf8SequenceAt(std::string_view s, size_t pos, size_t& len) {
    if (pos >= s.size()) return false;
    const unsigned char c0 = static_cast<unsigned char>(s[pos]);
    if (c0 < 0x80) {
        len = 1;
        return true;
    }
    auto cont = [&](size_t off) {
        const unsigned char c = static_cast<unsigned char>(s[pos + off]);
        return c >= 0x80 && c <= 0xBF;
    };
    if (c0 >= 0xC2 && c0 <= 0xDF) {
        if (pos + 1 < s.size() && cont(1)) {
            len = 2;
            return true;
        }
        return false;
    }
    if (c0 >= 0xE0 && c0 <= 0xEF) {
        if (pos + 2 >= s.size() || !cont(2)) return false;
        const unsigned char c1 = static_cast<unsigned char>(s[pos + 1]);
        const bool firstOk =
            (c0 == 0xE0) ? (c1 >= 0xA0 && c1 <= 0xBF)
            : (c0 == 0xED) ? (c1 >= 0x80 && c1 <= 0x9F)
                           : (c1 >= 0x80 && c1 <= 0xBF);
        if (firstOk) {
            len = 3;
            return true;
        }
        return false;
    }
    if (c0 >= 0xF0 && c0 <= 0xF4) {
        if (pos + 3 >= s.size() || !cont(2) || !cont(3)) return false;
        const unsigned char c1 = static_cast<unsigned char>(s[pos + 1]);
        const bool firstOk =
            (c0 == 0xF0) ? (c1 >= 0x90 && c1 <= 0xBF)
            : (c0 == 0xF4) ? (c1 >= 0x80 && c1 <= 0x8F)
                           : (c1 >= 0x80 && c1 <= 0xBF);
        if (firstOk) {
            len = 4;
            return true;
        }
        return false;
    }
    return false;
}

inline bool isValidUtf8(std::string_view s) {
    size_t pos = 0;
    while (pos < s.size()) {
        size_t len = 0;
        if (!utf8SequenceAt(s, pos, len)) return false;
        pos += len;
    }
    return true;
}

inline void appendHexEscape(std::string& out, unsigned char c) {
    static constexpr char kHex[] = "0123456789abcdef";
    out += "\\u00";
    out += kHex[(c >> 4) & 0xF];
    out += kHex[c & 0xF];
}

inline void escapeInto(std::string& out, std::string_view s) {
    size_t pos = 0;
    while (pos < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[pos]);
        switch (c) {
            case '"': out += "\\\""; ++pos; continue;
            case '\\': out += "\\\\"; ++pos; continue;
            case '\n': out += "\\n"; ++pos; continue;
            case '\r': out += "\\r"; ++pos; continue;
            case '\t': out += "\\t"; ++pos; continue;
            case '\b': out += "\\b"; ++pos; continue;
            case '\f': out += "\\f"; ++pos; continue;
            default: break;
        }
        if (c < 0x20) {
            appendHexEscape(out, c);
            ++pos;
            continue;
        }
        if (c < 0x80) {
            out += static_cast<char>(c);
            ++pos;
            continue;
        }
        size_t len = 0;
        if (utf8SequenceAt(s, pos, len)) {
            out.append(s.substr(pos, len));
            pos += len;
        } else {
            // Advance one byte rather than guessing at the intended sequence
            // length; malformed input commonly contains isolated continuation
            // bytes or truncated prefixes, and resynchronizing byte-by-byte is
            // deterministic without discarding following valid text.
            out += "\\ufffd";
            ++pos;
        }
    }
}

inline std::string escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    escapeInto(out, s);
    return out;
}

}  // namespace dc::jsonutil
