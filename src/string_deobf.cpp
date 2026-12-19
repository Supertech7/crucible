#include "dc/string_deobf.hpp"

#include "dc/elf.hpp"
#include "dc/interp.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

const char* stringDeobfMethodName(StringDeobfMethod m) {
    switch (m) {
        case StringDeobfMethod::Auto:       return "auto";
        case StringDeobfMethod::XorSingle:  return "xor-single";
        case StringDeobfMethod::XorRolling: return "xor-rolling";
        case StringDeobfMethod::AddKey:     return "add";
        case StringDeobfMethod::SubKey:     return "sub";
        case StringDeobfMethod::Emulate:    return "emulate";
    }
    return "unknown";
}

namespace {

// Extracts the effective single-byte key from a call site.
uint8_t singleKeyByte(const DecryptorCallSite& site) {
    if (!site.keyBytes.empty()) return site.keyBytes[0];
    return static_cast<uint8_t>(site.key & 0xFFu);
}

// Extracts the effective multi-byte rolling key (little-endian unpacking when
// `keyBytes` is empty and `key` is provided).
std::vector<uint8_t> rollingKeyBytes(const DecryptorCallSite& site) {
    if (!site.keyBytes.empty()) return site.keyBytes;
    std::vector<uint8_t> out;
    uint64_t k = site.key;
    while (k != 0) {
        out.push_back(static_cast<uint8_t>(k & 0xFFu));
        k >>= 8u;
    }
    return out;
}

// Reads up to `maxLen` bytes from `view` starting at `addr`.
std::vector<uint8_t> readViewBytes(const ProgramView& view,
                                   Addr addr,
                                   size_t maxLen) {
    std::vector<uint8_t> out;
    if (addr == 0 || maxLen == 0) return out;

    size_t want = maxLen;
    const Addr secEnd = view.sectionEnd(addr);
    if (secEnd > addr) {
        const size_t avail = static_cast<size_t>(secEnd - addr);
        want = std::min(want, avail);
    }
    if (want == 0) return out;

    if (auto sp = view.view(addr, want); sp && !sp->empty()) {
        out.assign(sp->begin(), sp->end());
        return out;
    }

    // Fallback: read byte-by-byte until an unmapped byte is hit.
    out.reserve(want);
    for (size_t i = 0; i < want; ++i) {
        auto b = view.view(addr + static_cast<Addr>(i), 1);
        if (!b || b->empty()) break;
        out.push_back((*b)[0]);
    }
    return out;
}

// Reads a bounded NUL-terminated buffer from an RV32 Emulator.
std::string readEmuString(Emulator& emu, Addr addr, size_t maxLen) {
    std::string out;
    if (addr == 0 || maxLen == 0) return out;
    out.reserve(std::min<size_t>(maxLen, 64));
    for (size_t i = 0; i < maxLen; ++i) {
        uint64_t byteVal = 0;
        if (!emu.readMem(addr + static_cast<Addr>(i), 1, byteVal)) break;
        const uint8_t b = static_cast<uint8_t>(byteVal & 0xFFu);
        if (b == 0) break;
        out.push_back(static_cast<char>(b));
    }
    return out;
}

// Truncates raw bytes at the first NUL byte and clamps to `maxLen`.
std::string clampToCString(const std::string& raw, size_t maxLen) {
    const size_t limit = std::min(raw.size(), maxLen);
    const size_t nul = raw.find('\0');
    const size_t end = (nul != std::string::npos && nul < limit) ? nul : limit;
    return raw.substr(0, end);
}

// Applies a single pattern transform to `src`, bounded by `stepBudget`.
// Stops at the first decoded NUL byte.
std::string decodePattern(const std::vector<uint8_t>& src,
                          StringDeobfMethod method,
                          uint8_t keyByte,
                          const std::vector<uint8_t>& keyVec,
                          uint64_t stepBudget,
                          uint64_t& outSteps) {
    outSteps = 0;
    const size_t limit = static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(src.size()), stepBudget));
    std::string out;
    out.reserve(limit);

    for (size_t i = 0; i < limit; ++i) {
        const uint8_t inByte = src[i];
        uint8_t dec = inByte;
        switch (method) {
            case StringDeobfMethod::XorSingle:
                dec = static_cast<uint8_t>(inByte ^ keyByte);
                break;
            case StringDeobfMethod::XorRolling:
                if (keyVec.empty()) return {};
                dec = static_cast<uint8_t>(inByte ^ keyVec[i % keyVec.size()]);
                break;
            case StringDeobfMethod::AddKey:
                dec = static_cast<uint8_t>((inByte + keyByte) & 0xFFu);
                break;
            case StringDeobfMethod::SubKey:
                dec = static_cast<uint8_t>((inByte - keyByte) & 0xFFu);
                break;
            case StringDeobfMethod::Auto:
            case StringDeobfMethod::Emulate:
                return {};
        }
        ++outSteps;
        if (dec == 0) break;
        out.push_back(static_cast<char>(dec));
    }
    return out;
}

bool isCommonPunct(unsigned char c) {
    switch (c) {
        case '.': case ',': case ':': case ';': case '!': case '?':
        case '\'': case '"': case '(': case ')': case '[': case ']':
        case '{': case '}': case '_': case '-': case '/': case '\\':
        case '+': case '=': case '%': case '&': case '*': case '<':
        case '>': case '@': case '#': case '\t': case '\n': case '\r':
            return true;
        default:
            return false;
    }
}

bool isAsciiAlnum(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

bool isAsciiAlpha(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

// Attempts bounded RV32 emulation directly via dc::Emulator (built into libdc).
bool tryEmulateRv32(const ProgramView& view,
                    const DecryptorCallSite& site,
                    uint64_t stepBudget,
                    size_t maxStringLen,
                    Addr& outTarget,
                    std::string& outText,
                    uint64_t& outSteps) {
    outSteps = 0;
    if (view.arch() != ArchId::RV32 || site.funcAddr == 0 || stepBudget == 0) {
        return false;
    }
    const auto* elf = dynamic_cast<const ElfFile*>(&view);
    if (!elf) return false;

    auto emuRes = Emulator::create(*elf);
    if (!emuRes) return false;
    Emulator emu = std::move(*emuRes);

    std::vector<uint32_t> rvArgs;
    if (!site.args.empty()) {
        const size_t n = std::min<size_t>(site.args.size(), 8);
        rvArgs.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            rvArgs.push_back(static_cast<uint32_t>(site.args[i] & 0xFFFFFFFFu));
        }
    } else if (site.bufAddr != 0) {
        rvArgs.push_back(static_cast<uint32_t>(site.bufAddr & 0xFFFFFFFFu));
        if (site.length > 0) {
            rvArgs.push_back(static_cast<uint32_t>(site.length & 0xFFFFFFFFu));
        }
        if (site.key != 0) {
            rvArgs.push_back(static_cast<uint32_t>(site.key & 0xFFFFFFFFu));
        }
    }

    const Emulator::Result runRes = emu.run(site.funcAddr, rvArgs, stepBudget);
    outSteps = runRes.steps;

    Addr target = site.outAddr != 0 ? site.outAddr : site.bufAddr;
    if (site.outAddr == 0 && runRes.ok && runRes.a0 != 0) {
        uint64_t probe = 0;
        if (emu.readMem(static_cast<Addr>(runRes.a0), 1, probe)) {
            target = static_cast<Addr>(runRes.a0);
        }
    }
    if (target == 0) return false;

    outTarget = target;
    outText = readEmuString(emu, target, maxStringLen);
    return !outText.empty();
}

}  // namespace

float scorePrintableUtf8(const std::string& bytes, size_t minLen) {
    if (bytes.size() < minLen || bytes.empty()) return 0.0f;

    size_t i = 0;
    size_t totalCp = 0;
    size_t printableAscii = 0;
    size_t cleanChars = 0;
    size_t alphaChars = 0;
    size_t alnumChars = 0;
    size_t utf8Multi = 0;

    while (i < bytes.size()) {
        const unsigned char b0 = static_cast<unsigned char>(bytes[i]);
        if (b0 < 0x80u) {
            if (b0 < 0x20u && b0 != '\t' && b0 != '\n' && b0 != '\r') {
                return 0.0f;
            }
            if (b0 == 0x7Fu) return 0.0f;

            ++printableAscii;
            if (isAsciiAlnum(b0)) ++alnumChars;
            if (isAsciiAlnum(b0) || b0 == ' ' || isCommonPunct(b0)) {
                ++cleanChars;
            }
            if (isAsciiAlpha(b0)) ++alphaChars;
            ++totalCp;
            ++i;
            continue;
        }

        // Strict UTF-8 multibyte decoding (reject overlongs & surrogates).
        uint32_t cp = 0;
        size_t need = 0;
        uint32_t minCp = 0;
        if (b0 >= 0xC2u && b0 <= 0xDFu) {
            cp = b0 & 0x1Fu;
            need = 2;
            minCp = 0x80u;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            cp = b0 & 0x0Fu;
            need = 3;
            minCp = 0x800u;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            cp = b0 & 0x07u;
            need = 4;
            minCp = 0x10000u;
        } else {
            return 0.0f;
        }

        if (i + need > bytes.size()) return 0.0f;
        for (size_t k = 1; k < need; ++k) {
            const unsigned char bk = static_cast<unsigned char>(bytes[i + k]);
            if ((bk & 0xC0u) != 0x80u) return 0.0f;
            cp = (cp << 6u) | (bk & 0x3Fu);
        }
        if (cp < minCp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return 0.0f;
        }
        // Reject C1 control characters (U+0080..U+009F).
        if (cp >= 0x80u && cp <= 0x9Fu) return 0.0f;

        ++utf8Multi;
        ++cleanChars;
        ++totalCp;
        i += need;
    }

    if (totalCp == 0) return 0.0f;

    const float denom = static_cast<float>(totalCp);
    const float cleanRatio = static_cast<float>(cleanChars) / denom;
    const float printRatio =
        static_cast<float>(printableAscii + utf8Multi) / denom;
    const float alphaBonus = (alphaChars > 0) ? 0.15f : 0.0f;
    float score = 0.55f * cleanRatio + 0.30f * printRatio + alphaBonus;
    // Pure punctuation/whitespace with no alphanumeric or UTF-8 word chars is
    // commonly random noise from an incorrect key; keep it below default cutoff.
    if (alnumChars == 0 && utf8Multi == 0) {
        score = std::min(score, 0.50f);
    }
    return std::min(1.0f, std::max(0.0f, score));
}

std::vector<DecryptedString> deobfuscateStrings(
    const ProgramView& view,
    const std::vector<DecryptorCallSite>& sites,
    const StringDeobfOptions& opt) {
    std::vector<DecryptedString> results;
    if (opt.maxSteps == 0 || opt.maxStrings == 0 || opt.maxStringLen == 0) {
        return results;
    }

    uint64_t stepsUsed = 0;

    for (const DecryptorCallSite& site : sites) {
        if (results.size() >= opt.maxStrings || stepsUsed >= opt.maxSteps) {
            break;
        }

        const Addr defaultTarget =
            site.outAddr != 0 ? site.outAddr : site.bufAddr;

        DecryptedString best;
        bool found = false;

        // 1. Constant-arg pattern decoding.
        if (site.method != StringDeobfMethod::Emulate && site.bufAddr != 0) {
            const size_t wantLen = site.length > 0
                                       ? std::min(site.length, opt.maxStringLen)
                                       : opt.maxStringLen;
            const std::vector<uint8_t> src =
                readViewBytes(view, site.bufAddr, wantLen);

            if (!src.empty()) {
                const uint8_t keyByte = singleKeyByte(site);
                const std::vector<uint8_t> keyVec = rollingKeyBytes(site);

                std::vector<StringDeobfMethod> plan;
                if (site.method == StringDeobfMethod::Auto) {
                    if (keyVec.size() > 1) {
                        plan.push_back(StringDeobfMethod::XorRolling);
                    }
                    if (keyByte != 0) {
                        plan.push_back(StringDeobfMethod::XorSingle);
                        plan.push_back(StringDeobfMethod::AddKey);
                        plan.push_back(StringDeobfMethod::SubKey);
                    }
                } else {
                    plan.push_back(site.method);
                }

                for (StringDeobfMethod m : plan) {
                    if (stepsUsed >= opt.maxSteps) break;
                    const uint64_t budget = opt.maxSteps - stepsUsed;
                    uint64_t stepCount = 0;
                    std::string decoded =
                        decodePattern(src, m, keyByte, keyVec, budget, stepCount);
                    stepsUsed += stepCount;

                    const float conf =
                        scorePrintableUtf8(decoded, opt.minStringLen);
                    if (conf >= opt.minConfidence &&
                        (!found || conf > best.confidence)) {
                        best.callSite = site.callSite;
                        best.targetAddr = defaultTarget;
                        best.text = std::move(decoded);
                        best.method = stringDeobfMethodName(m);
                        best.steps = stepCount;
                        best.confidence = conf;
                        found = true;
                    }
                }
            }
        }

        // 2. Bounded emulation hook (RV64/x64/AArch64 via callback, or RV32 built-in).
        const bool wantEmu = opt.tryEmulate && site.funcAddr != 0 &&
                             stepsUsed < opt.maxSteps &&
                             (site.method == StringDeobfMethod::Emulate || !found);
        if (wantEmu) {
            const uint64_t budget = opt.maxSteps - stepsUsed;
            std::string emuBytes;
            uint64_t emuSteps = 0;
            Addr emuTarget = defaultTarget;
            bool emuOk = false;

            if (opt.emulateHook) {
                emuOk = opt.emulateHook(view, site, budget, opt.maxStringLen,
                                        emuBytes, emuSteps);
            } else {
                emuOk = tryEmulateRv32(view, site, budget, opt.maxStringLen,
                                       emuTarget, emuBytes, emuSteps);
            }

            // Clamp reported steps defensively so a hook cannot exceed remaining.
            const uint64_t accounted = std::min(emuSteps, budget);
            stepsUsed += accounted;

            if (emuOk) {
                std::string text = clampToCString(emuBytes, opt.maxStringLen);
                const float conf = scorePrintableUtf8(text, opt.minStringLen);
                if (conf >= opt.minConfidence) {
                    best.callSite = site.callSite;
                    best.targetAddr = emuTarget;
                    best.text = std::move(text);
                    best.method = stringDeobfMethodName(StringDeobfMethod::Emulate);
                    best.steps = accounted;
                    best.confidence = conf;
                    found = true;
                }
            }
        }

        if (found) {
            results.push_back(std::move(best));
        }
    }

    return results;
}

}  // namespace dc
