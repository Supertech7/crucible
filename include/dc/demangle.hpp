#pragma once

// Best-effort C++ symbol demangler (BUILD_PLAN dc_lang: "Demanglers
// (Itanium/MSVC/Rust/Swift)"). Covers the Itanium C++ ABI (_Z...), the
// MSVC decorated-name scheme (?name@@...), Rust legacy (_ZN...E with $
// escapes) and Rust v0 (_R...) on a best-effort basis. Swift symbols
// (_$s..., __swift_...) are detected but returned unchanged.
//
// demangle() is total: it never throws, never crashes on hostile input
// (truncated strings, deep nesting), and returns the input unchanged when
// no mangler claims the name or parsing fails.

#include <cstdint>
#include <string>
#include <string_view>

namespace dc {

enum class Mangler : uint8_t {
    None,       // not a recognized mangled name (plain symbol)
    Itanium,    // Itanium C++ ABI: _Z...
    MSVC,       // MSVC decorated name: ?name@@...
    RustV0,     // Rust v0: _R...
    RustLegacy, // Rust legacy: _ZN...E with $-escapes / hash suffix
    Swift,      // Swift: _$s..., __swift_... (detected only; passthrough)
};

// Heuristic classification by prefix/shape. Does not validate the body.
Mangler detectMangler(std::string_view name);

// Best-effort demangling. Returns `mangled` unchanged on any failure,
// unknown mangler, or input exceeding internal limits (length cap 4096,
// recursion depth cap 256).
std::string demangle(std::string_view mangled);

} // namespace dc
