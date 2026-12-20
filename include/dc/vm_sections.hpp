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

inline uint16_t readU16Be(const uint8_t* p) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t readU32Be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline bool readUleb128(const uint8_t* bytes, size_t len, size_t& pos,
                        uint32_t& out) {
    uint32_t result = 0;
    unsigned shift = 0;
    for (int i = 0; i < 5; ++i) {
        if (pos >= len) return false;
        const uint8_t b = bytes[pos++];
        result |= static_cast<uint32_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

inline ExtractedCode extractJvmCodeAttr(const uint8_t* bytes, size_t len) {
    ExtractedCode out;
    if (!bytes || len < 10) return out;
    if (bytes[0] != 0xCA || bytes[1] != 0xFE ||
        bytes[2] != 0xBA || bytes[3] != 0xBE) {
        return out;
    }
    const uint16_t major = readU16Be(bytes + 6);
    if (major < 45 || major > 70) return out;

    const uint16_t cpCount = readU16Be(bytes + 8);
    if (cpCount == 0) return out;

    std::vector<std::string_view> utf8(cpCount);
    size_t pos = 10;
    for (uint16_t i = 1; i < cpCount; ++i) {
        if (pos >= len) return out;
        const uint8_t tag = bytes[pos++];
        switch (tag) {
            case 1: {  // CONSTANT_Utf8
                if (len - pos < 2) return out;
                const uint16_t ulen = readU16Be(bytes + pos);
                pos += 2;
                if (ulen > len - pos) return out;
                utf8[i] = std::string_view(
                    reinterpret_cast<const char*>(bytes + pos), ulen);
                pos += ulen;
                break;
            }
            case 3:   // Integer
            case 4:   // Float
            case 9:   // Fieldref
            case 10:  // Methodref
            case 11:  // InterfaceMethodref
            case 12:  // NameAndType
            case 17:  // Dynamic
            case 18:  // InvokeDynamic
                if (len - pos < 4) return out;
                pos += 4;
                break;
            case 5:   // Long (occupies 2 CP entries)
            case 6:   // Double (occupies 2 CP entries)
                if (len - pos < 8) return out;
                pos += 8;
                if (++i >= cpCount) return out;
                break;
            case 7:   // Class
            case 8:   // String
            case 16:  // MethodType
            case 19:  // Module
            case 20:  // Package
                if (len - pos < 2) return out;
                pos += 2;
                break;
            case 15:  // MethodHandle
                if (len - pos < 3) return out;
                pos += 3;
                break;
            default:
                return out;
        }
    }

    // Skip access_flags, this_class, super_class.
    if (len - pos < 6) return out;
    pos += 6;

    // Skip interfaces.
    if (len - pos < 2) return out;
    const uint16_t ifCount = readU16Be(bytes + pos);
    pos += 2;
    if (static_cast<size_t>(ifCount) * 2u > len - pos) return out;
    pos += static_cast<size_t>(ifCount) * 2u;

    auto skipAttrs = [&](uint16_t attrCount) -> bool {
        for (uint16_t a = 0; a < attrCount; ++a) {
            if (len - pos < 6) return false;
            const uint32_t attrLen = readU32Be(bytes + pos + 2);
            pos += 6;
            if (attrLen > len - pos) return false;
            pos += attrLen;
        }
        return true;
    };

    // Skip fields.
    if (len - pos < 2) return out;
    const uint16_t fieldsCount = readU16Be(bytes + pos);
    pos += 2;
    for (uint16_t f = 0; f < fieldsCount; ++f) {
        if (len - pos < 8) return out;
        const uint16_t attrCount = readU16Be(bytes + pos + 6);
        pos += 8;
        if (!skipAttrs(attrCount)) return out;
    }

    // Scan methods for first "Code" attribute.
    if (len - pos < 2) return out;
    const uint16_t methodsCount = readU16Be(bytes + pos);
    pos += 2;
    for (uint16_t m = 0; m < methodsCount; ++m) {
        if (len - pos < 8) return out;
        const uint16_t attrCount = readU16Be(bytes + pos + 6);
        pos += 8;
        for (uint16_t a = 0; a < attrCount; ++a) {
            if (len - pos < 6) return out;
            const uint16_t nameIdx = readU16Be(bytes + pos);
            const uint32_t attrLen = readU32Be(bytes + pos + 2);
            pos += 6;
            if (attrLen > len - pos) return out;
            const size_t attrEnd = pos + attrLen;
            if (nameIdx > 0 && nameIdx < cpCount && utf8[nameIdx] == "Code" &&
                attrLen >= 8) {
                const uint32_t codeLen = readU32Be(bytes + pos + 4);
                const size_t codeOff = pos + 8;
                if (codeLen > 0 && codeLen <= attrEnd - codeOff) {
                    out.bytes.assign(bytes + codeOff, bytes + codeOff + codeLen);
                    out.baseOffset = static_cast<Addr>(codeOff);
                    out.label = "jvm.method[" + std::to_string(m) + "].Code";
                    out.extracted = true;
                    return out;
                }
            }
            pos = attrEnd;
        }
    }
    return out;
}

inline ExtractedCode extractDexCodeItem(const uint8_t* bytes, size_t len) {
    ExtractedCode out;
    if (!bytes || len < 112) return out;
    if (bytes[0] != 'd' || bytes[1] != 'e' ||
        bytes[2] != 'x' || bytes[3] != '\n') {
        return out;
    }

    const uint32_t classDefsSize = readU32Le(bytes + 96);
    const uint32_t classDefsOff = readU32Le(bytes + 100);
    if (classDefsSize == 0 || classDefsOff > len) return out;
    if (static_cast<uint64_t>(classDefsSize) * 32ull > len - classDefsOff)
        return out;

    for (uint32_t c = 0; c < classDefsSize; ++c) {
        const size_t defPos = static_cast<size_t>(classDefsOff) +
                              static_cast<size_t>(c) * 32u;
        const uint32_t classDataOff = readU32Le(bytes + defPos + 24);
        if (classDataOff == 0 || classDataOff >= len) continue;

        size_t pos = classDataOff;
        uint32_t staticFields = 0, instanceFields = 0;
        uint32_t directMethods = 0, virtualMethods = 0;
        if (!readUleb128(bytes, len, pos, staticFields) ||
            !readUleb128(bytes, len, pos, instanceFields) ||
            !readUleb128(bytes, len, pos, directMethods) ||
            !readUleb128(bytes, len, pos, virtualMethods)) {
            continue;
        }

        auto skipFields = [&](uint32_t count) -> bool {
            for (uint32_t i = 0; i < count; ++i) {
                uint32_t tmp = 0;
                if (!readUleb128(bytes, len, pos, tmp) ||
                    !readUleb128(bytes, len, pos, tmp)) {
                    return false;
                }
            }
            return true;
        };
        if (!skipFields(staticFields) || !skipFields(instanceFields)) continue;

        const uint64_t totalMethods =
            static_cast<uint64_t>(directMethods) + virtualMethods;
        for (uint64_t m = 0; m < totalMethods; ++m) {
            uint32_t diff = 0, flags = 0, codeOff = 0;
            if (!readUleb128(bytes, len, pos, diff) ||
                !readUleb128(bytes, len, pos, flags) ||
                !readUleb128(bytes, len, pos, codeOff)) {
                break;
            }
            if (codeOff == 0) continue;
            if (codeOff > len || len - codeOff < 16) continue;
            const uint32_t insnsUnits = readU32Le(bytes + codeOff + 12);
            const size_t insnStart = static_cast<size_t>(codeOff) + 16u;
            const uint64_t insnBytes = static_cast<uint64_t>(insnsUnits) * 2ull;
            if (insnBytes > 0 && insnBytes <= len - insnStart) {
                out.bytes.assign(bytes + insnStart,
                                 bytes + insnStart + static_cast<size_t>(insnBytes));
                out.baseOffset = static_cast<Addr>(insnStart);
                out.label = "dex.code[0]";
                out.extracted = true;
                return out;
            }
        }
    }
    return out;
}

inline ExtractedCode extractPycCode(const uint8_t* bytes, size_t len) {
    ExtractedCode out;
    if (!bytes || len < 16) return out;
    if (bytes[2] != 0x0D || bytes[3] != 0x0A) return out;
    const bool py311to313 =
        bytes[1] == 0x0D &&
        (bytes[0] == 0xA7 || bytes[0] == 0xCB || bytes[0] == 0xF3);
    const bool py314 = bytes[1] == 0x0E && bytes[0] == 0x2B;
    if (!py311to313 && !py314) return out;

    size_t pos = 16;  // skip 16-byte CPython 3.7+ .pyc header
    if (pos >= len) return out;
    const uint8_t typeTag = static_cast<uint8_t>(bytes[pos++] & 0x7Fu);
    if (typeTag != 'c') return out;  // TYPE_CODE

    // CPython 3.11-3.13 marshal layout: 5 x u32 fields (argcount,
    // posonlyargcount, kwonlyargcount, stacksize, flags) then co_code bytes.
    if (len - pos < 20) return out;
    pos += 20;

    if (pos >= len) return out;
    const uint8_t codeTag = static_cast<uint8_t>(bytes[pos++] & 0x7Fu);
    if (codeTag != 's') return out;  // TYPE_STRING (bytes)
    if (len - pos < 4) return out;
    const uint32_t codeLen = readU32Le(bytes + pos);
    pos += 4;
    if (codeLen == 0 || codeLen > len - pos) return out;

    out.bytes.assign(bytes + pos, bytes + pos + codeLen);
    out.baseOffset = static_cast<Addr>(pos);
    out.label = "pyc.co_code[0]";
    out.extracted = true;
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
    if (arch == "jvm") return detail::extractJvmCodeAttr(bytes, len);
    if (arch == "dalvik") return detail::extractDexCodeItem(bytes, len);
    if (arch == "pyc") return detail::extractPycCode(bytes, len);
    return {};
}

}  // namespace vm
}  // namespace dc
