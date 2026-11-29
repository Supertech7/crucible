#pragma once

// Best-effort C++ symbol demangler (BUILD_PLAN dc_lang: "Demanglers
// (Itanium/MSVC/Rust/Swift)"). Covers the Itanium C++ ABI (_Z...), the
// MSVC decorated-name scheme (?name@@...), Rust legacy (_ZN...E with $
// escapes), Rust v0 (_R...) and Swift stable mangling (_$s/_$S/$s/$S)
// on a best-effort basis. Swift covers the common entity/type/suffix
// productions; anything outside that subset — generic signatures, 'Q'
// archetypes, impl functions, '_T' (Swift 4.0), '__swift_*' runtime names,
// Punycode/'0'-form identifiers — passes through unchanged.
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
    Swift,      // Swift: _$s/_$S/$s/$S, _T, __swift_ (subset; else passthrough)
};

// Heuristic classification by prefix/shape. Does not validate the body.
Mangler detectMangler(std::string_view name);

// Best-effort demangling. Returns `mangled` unchanged on any failure,
// unknown mangler, or input exceeding internal limits (length cap 4096,
// recursion depth cap 256).
std::string demangle(std::string_view mangled);

} // namespace dc
