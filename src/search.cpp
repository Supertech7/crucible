#include "dc/search.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>

namespace dc {
namespace {

int hexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool isImmBoundaryBlocker(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '.' || c == '-' ||
           c == '+';
}

bool textHasToken(const std::string& text, const std::string& token) {
    if (token.empty()) return false;
    for (size_t pos = text.find(token); pos != std::string::npos;
         pos = text.find(token, pos + 1)) {
        const size_t end = pos + token.size();
        const bool leftOk =
            pos == 0 || !isImmBoundaryBlocker(text[pos - 1]);
        const bool rightOk =
            end >= text.size() || !isImmBoundaryBlocker(text[end]);
        if (leftOk && rightOk) return true;
    }
    return false;
}

bool isX86Prefix(const std::string& token) {
    return token == "lock" || token == "rep" || token == "repe" ||
           token == "repz" || token == "repne" || token == "repnz" ||
           token == "bnd" || token == "notrack" || token == "xacquire" ||
           token == "xrelease";
}

}  // namespace

bool searchTextHasImmediate(const std::string& text, int32_t want) {
    std::string folded = text;
    std::transform(folded.begin(), folded.end(), folded.begin(), [](char c) {
        return static_cast<char>(
            std::tolower(static_cast<unsigned char>(c)));
    });
    if (textHasToken(folded, std::to_string(want))) return true;
    char hex[16];
    std::snprintf(hex, sizeof(hex), "0x%x", static_cast<uint32_t>(want));
    return textHasToken(folded, hex);
}

std::string searchFormattedMnemonic(const std::string& text) {
    size_t pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() &&
               std::isspace(static_cast<unsigned char>(text[pos])))
            ++pos;
        if (pos >= text.size()) break;
        size_t end = pos;
        while (end < text.size() &&
               !std::isspace(static_cast<unsigned char>(text[end])))
            ++end;
        const std::string token = text.substr(pos, end - pos);
        if (!isX86Prefix(token)) return token;
        pos = end;
    }
    return {};
}

void scanSearchInstructions(const IArchBackend& backend, Addr base,
                            std::span<const uint8_t> bytes,
                            const SearchInstructionCallback& emit) {
    const size_t minBytes = backend.minInsnBytes();
    if (minBytes == 0 || !emit) return;
    const size_t maxBytes = std::max(minBytes, backend.maxInsnBytes());
    size_t pos = 0;
    while (pos <= bytes.size() && bytes.size() - pos >= minBytes) {
        const size_t available = bytes.size() - pos;
        const size_t fetch = std::min(maxBytes, available);
        auto decoded = backend.decode(bytes.subspan(pos, fetch), base + pos);
        if (!decoded.ok) {
            pos += minBytes;
            continue;
        }

        SearchInstruction hit;
        hit.decoded = std::move(decoded.value);
        hit.length = hit.decoded.bytes.empty()
                         ? static_cast<size_t>(hit.decoded.insn.length)
                         : hit.decoded.bytes.size();
        if (hit.length == 0 || hit.length > available) {
            pos += minBytes;
            continue;
        }
        hit.text = backend.formatDecoded(hit.decoded);
        emit(hit);
        pos += hit.length;
    }
}

}  // namespace dc
