#pragma once

// Emulation-backed and constant-arg string deobfuscation.
//
// Recovers printable ASCII/UTF-8 strings from decryptor call sites using:
//   1. Lightweight bounded decoders for common constant-arg patterns
//      (single-byte XOR, rolling-byte XOR, add/sub byte key).
//   2. A bounded instruction-level emulation hook: RV32 ElfFile views run
//      directly on dc::Emulator; architectures whose engines live outside
//      libdc (RV64, x64, AArch64) plug in via StringDeobfOptions::emulateHook.
//
// All operations are strictly bounded by maxSteps, maxStrings, and
// maxStringLen and never throw.

#include "dc/arch.hpp"
#include "dc/program_view.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace dc {

// Decoding strategy for a decryptor call site.
enum class StringDeobfMethod : uint8_t {
    Auto = 0,     // Try rolling XOR (if multi-byte key), single XOR, add, sub; then emu
    XorSingle,    // out[i] = in[i] ^ keyByte
    XorRolling,   // out[i] = in[i] ^ keyBytes[i % keyBytes.size()]
    AddKey,       // out[i] = (in[i] + keyByte) & 0xFF
    SubKey,       // out[i] = (in[i] - keyByte) & 0xFF
    Emulate,      // Bounded instruction-level emulation only
};

// Short canonical label for a decoding method.
const char* stringDeobfMethodName(StringDeobfMethod m);

// One candidate decryptor call site passed to deobfuscateStrings().
struct DecryptorCallSite {
    Addr callSite = 0;               // Address of the call instruction
    Addr funcAddr = 0;               // Decryptor helper entry address
    Addr bufAddr = 0;                // Encrypted input (or in-place) buffer address
    Addr outAddr = 0;                // Optional output buffer address (0 -> auto)
    size_t length = 0;               // Optional byte length (0 -> scan to NUL / cap)
    uint64_t key = 0;                // Constant scalar key (single-byte or packed LE)
    std::vector<uint8_t> keyBytes;   // Explicit multi-byte key (overrides `key`)
    std::vector<uint64_t> args;      // Constant register args in ABI order
    StringDeobfMethod method = StringDeobfMethod::Auto;
};

// Bounds and optional external emulator hook for deobfuscateStrings().
struct StringDeobfOptions {
    uint64_t maxSteps = 50000;       // Total step budget across all call sites
    size_t maxStrings = 256;         // Maximum recovered strings to return
    size_t maxStringLen = 256;       // Maximum bytes read/decoded per string
    size_t minStringLen = 3;         // Minimum length to accept
    float minConfidence = 0.70f;     // Minimum [0, 1] printable/UTF-8 confidence
    bool tryEmulate = true;          // Run bounded emulation when funcAddr != 0

    // Optional emulator callback for RV64 / x64 / AArch64 engines (which live
    // outside libdc). Implementations must respect `maxSteps` and
    // `maxStringLen`, write raw decrypted bytes to `outBytes`, and report
    // executed steps in `outSteps`. Return true when a buffer was produced.
    using EmulateFn = std::function<bool(const ProgramView& view,
                                         const DecryptorCallSite& site,
                                         uint64_t maxSteps,
                                         size_t maxStringLen,
                                         std::string& outBytes,
                                         uint64_t& outSteps)>;
    EmulateFn emulateHook;
};

// One recovered decrypted string.
struct DecryptedString {
    Addr callSite = 0;
    Addr targetAddr = 0;
    std::string text;
    std::string method;
    uint64_t steps = 0;
    float confidence = 0.0f;
};

// Validates that `bytes` contains only printable ASCII (or \t, \n, \r) and
// well-formed UTF-8, returning a confidence score in [0.0f, 1.0f].
// Returns 0.0f when shorter than `minLen`, containing disallowed control bytes,
// or containing invalid UTF-8 sequences.
float scorePrintableUtf8(const std::string& bytes, size_t minLen = 1);

// Runs bounded constant-arg string decoding and optional emulation over `sites`.
// Strictly honors maxSteps, maxStrings, and maxStringLen; never throws.
std::vector<DecryptedString> deobfuscateStrings(
    const ProgramView& view,
    const std::vector<DecryptorCallSite>& sites,
    const StringDeobfOptions& opt = {});

}  // namespace dc
