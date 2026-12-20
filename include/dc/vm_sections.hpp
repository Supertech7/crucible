#pragma once

// Header-only container code-section extractors for standalone VM targets
// (WebAssembly `.wasm` Code section and ELF64 LE `EM_BPF` executable section).
// All functions are `inline` and strictly bounds-checked so malformed inputs
// safely return `{}` (`extracted = false`) and callers fall back to raw bytes.

#include "dc/ir.hpp"
#include "dc/wasm.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace dc {
namespace vm {

struct ExtractedCode {
    std::vector<uint8_t> bytes;
    Addr baseOffset = 0;
    std::string label;
    bool extracted = false;
};

namespace detail {

inline uint16_t readU16Le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t readU32Le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t readU64Le(const uint8_t* p) {
    return static_cast<uint64_t>(readU32Le(p)) |
           (static_cast<uint64_t>(readU32Le(p + 4)) << 32);
}

inline ExtractedCode extractWasmCodeSection(const uint8_t* bytes, size_t len) {
    ExtractedCode out;
    if (!bytes || len < 8) return out;
    if (bytes[0] != 0x00 || bytes[1] != 'a' ||
        bytes[2] != 's' || bytes[3] != 'm') {
        return out;
    }

    size_t pos = 8;  // skip magic + version
    while (pos < len) {
        const uint8_t secId = bytes[pos++];
        uint32_t secSize = 0;
        size_t consumed = 0;
        if (!wasm::readLeb128U32(bytes + pos, len - pos, secSize, consumed))
            return out;
        pos += consumed;
        if (secSize > len - pos) return out;
        const size_t secEnd = pos + secSize;

        if (secId == 10) {  // Code section
            uint32_t funcCount = 0;
            if (!wasm::readLeb128U32(bytes + pos, secEnd - pos, funcCount, consumed))
                return out;
            pos += consumed;
            if (funcCount == 0) return out;

            uint32_t bodySize = 0;
            if (!wasm::readLeb128U32(bytes + pos, secEnd - pos, bodySize, consumed))
                return out;
            pos += consumed;
            if (bodySize > secEnd - pos) return out;
            const size_t bodyEnd = pos + bodySize;

            uint32_t localGroups = 0;
            if (!wasm::readLeb128U32(bytes + pos, bodyEnd - pos, localGroups, consumed))
                return out;
            pos += consumed;
            for (uint32_t g = 0; g < localGroups; ++g) {
                uint32_t count = 0;
                if (!wasm::readLeb128U32(bytes + pos, bodyEnd - pos, count, consumed))
                    return out;
                pos += consumed;
                if (pos >= bodyEnd) return out;
                ++pos;  // skip valtype byte
            }
            if (pos >= bodyEnd) return out;
            out.bytes.assign(bytes + pos, bytes + bodyEnd);
            out.baseOffset = static_cast<Addr>(pos);
            out.label = "wasm.code[0]";
            out.extracted = true;
            return out;
        }
        pos = secEnd;
    }
    return out;
}

inline ExtractedCode extractEbpfElfSection(const uint8_t* bytes, size_t len) {
    ExtractedCode out;
    if (!bytes || len < 64) return out;
    // ELF64 little-endian with e_machine == EM_BPF (247)
    if (bytes[0] != 0x7F || bytes[1] != 'E' ||
        bytes[2] != 'L' || bytes[3] != 'F') {
        return out;
    }
    if (bytes[4] != 2 || bytes[5] != 1) return out;  // ELFCLASS64, ELFDATA2LSB
    const uint16_t eMachine = readU16Le(bytes + 18);
    if (eMachine != 247) return out;

    const uint64_t eShoff = readU64Le(bytes + 40);
    const uint16_t eShentsize = readU16Le(bytes + 58);
    const uint16_t eShnum = readU16Le(bytes + 60);
    const uint16_t eShstrndx = readU16Le(bytes + 62);
    if (eShentsize < 64 || eShnum == 0 || eShoff > len) return out;
    if (static_cast<uint64_t>(eShnum) > (len - eShoff) / eShentsize) return out;

    // Optional section-name string table.
    const uint8_t* shstr = nullptr;
    size_t shstrSize = 0;
    if (eShstrndx < eShnum) {
        const uint8_t* shstrHdr = bytes + eShoff + static_cast<size_t>(eShstrndx) * eShentsize;
        const uint64_t off = readU64Le(shstrHdr + 24);
        const uint64_t sz = readU64Le(shstrHdr + 32);
        if (off <= len && sz <= len - off) {
            shstr = bytes + off;
            shstrSize = static_cast<size_t>(sz);
        }
    }

    auto readSecName = [&](uint32_t nameOff) -> std::string {
        if (!shstr || nameOff >= shstrSize) return {};
        size_t end = nameOff;
        while (end < shstrSize && shstr[end] != '\0') ++end;
        return std::string(reinterpret_cast<const char*>(shstr + nameOff),
                           end - nameOff);
    };

    bool haveFallback = false;
    uint64_t bestOff = 0;
    uint64_t bestSize = 0;
    std::string bestName;

    for (uint16_t i = 0; i < eShnum; ++i) {
        const uint8_t* sh = bytes + eShoff + static_cast<size_t>(i) * eShentsize;
        const uint32_t shName = readU32Le(sh + 0);
        const uint32_t shType = readU32Le(sh + 4);
        const uint64_t shFlags = readU64Le(sh + 8);
        const uint64_t shOff = readU64Le(sh + 24);
        const uint64_t shSize = readU64Le(sh + 32);
        // SHT_PROGBITS (1) && SHF_EXECINSTR (0x4)
        if (shType != 1 || (shFlags & 0x4ull) == 0 || shSize == 0) continue;
        if (shOff > len || shSize > len - shOff) continue;

        const std::string name = readSecName(shName);
        if (name == ".text") {
            out.bytes.assign(bytes + shOff, bytes + shOff + shSize);
            out.baseOffset = static_cast<Addr>(shOff);
            out.label = name;
            out.extracted = true;
            return out;
        }
        if (!haveFallback) {
            haveFallback = true;
            bestOff = shOff;
            bestSize = shSize;
            bestName = name.empty() ? ("sec_" + std::to_string(i)) : name;
        }
    }

    if (haveFallback) {
        out.bytes.assign(bytes + bestOff, bytes + bestOff + bestSize);
        out.baseOffset = static_cast<Addr>(bestOff);
        out.label = std::move(bestName);
        out.extracted = true;
    }
    return out;
}

}  // namespace detail

// Extracts raw executable bytecode from recognized VM container formats.
// Returns `{}` (`extracted == false`) for raw buffers or unsupported formats.
inline ExtractedCode extractVmCode(std::string_view arch,
                                   const uint8_t* bytes, size_t len) {
    if (!bytes || len == 0) return {};
    if (arch == "wasm") return detail::extractWasmCodeSection(bytes, len);
    if (arch == "ebpf") return detail::extractEbpfElfSection(bytes, len);
    return {};
}

}  // namespace vm
}  // namespace dc
