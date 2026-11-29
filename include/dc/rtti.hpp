#pragma once

// RTTI type-name recovery (BUILD_PLAN Phase-3 leftover: "C++ RTTI ... type
// recovery"). Two ABIs are covered:
//
//   * Itanium C++ ABI (GCC/Clang on ELF/PE/Mach-O): every polymorphic class
//     emits a typeinfo-name object — a NUL-terminated string holding the
//     type's bare Itanium *type* encoding ("1A" for class A, "N1a1b1BE" for
//     a::b::B, "i" for int). The assembler-visible symbol is _ZTS<enc>;
//     the stored bytes do NOT carry the _ZTS prefix. These strings survive
//     stripping (they live in .rodata/.data.rel.ro, not .symtab).
//   * MSVC: RTTI TypeDescriptors embed the decorated name string
//     ".?AVFoo@@" / ".?AUBar@@" / ".?ATBaz@@" in .rdata.
//
// WHAT IS RECOVERED (honest coverage):
//   * The SET of RTTI type names present in the image's loaded segments,
//     demangled best-effort through dc::demangle (Itanium) or a light
//     TypeDescriptor undecoration (MSVC). A name in rodata is evidence a
//     type exists in the binary — it is NOT evidence any particular
//     function uses it.
//   * Pointer-graph correlation (image-level scan only): typeinfo objects
//     are located by finding image words that point at a recovered name
//     string (the name-pointer slot of __class_type_info), and vtables are
//     located by finding words that point at a typeinfo object (the
//     vtable[-1] slot). Heuristic sanity checks (offset-to-top magnitude,
//     first virtual-function pointer landing in an executable segment)
//     filter false hits. MSVC x64 additionally attempts
//     TypeDescriptor -> CompleteObjectLocator discovery via RVAs; the
//     COL->vftable hop is reported only when the post-RVA word looks like
//     a code pointer.
//   * Vtable -> function decoding (RttiVtableRef::methods): the pointer
//     slots at a located vtable's address point are walked while they
//     hold executable addresses, giving the ordered list of virtual
//     function targets. Each target is attributed to a Function-kind
//     image symbol when one starts exactly at that address (asserted);
//     a target with no matching symbol is still reported but flagged
//     heuristic ("code pointer", not proven function entry). Because the
//     slot order IS the vtable layout, a decoded slot is PROOF that the
//     target implements the class's virtual at that index — subject only
//     to the vtable's own provenance (symbol-anchored vs pointer-scan
//     heuristic). This is the function->class direction of `this`-type
//     attribution; the reverse direction (which functions receive a
//     `this` of a given class) needs IR-level this-pointer analysis and
//     is NOT done here.
//
// WHAT IS NOT DONE (deferred):
//   * No per-function `this`-type attribution beyond the vtable-slot
//     correlation above: nothing links a vtable to a specific decompiled
//     function's `this` parameter (that requires function-level IR —
//     e.g. proving a `this` load feeds a known vtable address — which
//     lives outside this image-level module).
//   * No class-hierarchy (base-class) reconstruction; __si_class_type_info
//     base arrays are not walked, so secondary vtables cannot be folded
//     into their primary base's method list.
//   * Big-endian pointer correlation is unsupported (all current targets
//     are little-endian); MSVC correlation is x64-only.
//   * Single-character Itanium builtin encodings ("i", "v", "f", ...) are
//     NOT recovered from string scans — a one-byte string in rodata is
//     indistinguishable from noise. They are still recovered when a
//     _ZTS<i> SYMBOL is present.
//
// The low-level scanRttiNames() is pure byte scanning (works on any blob,
// e.g. a test fixture or a section dump). scanRtti() adds symbol-derived
// names and pointer correlation over a BinaryImage.

#include "dc/image.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace dc {

enum class RttiEncoding : uint8_t {
    Itanium,   // bare Itanium type encoding stored in a typeinfo-name object
    Msvc,      // ".?AV/.?AU/.?AT..." TypeDescriptor decorated name
};

enum class RttiOrigin : uint8_t {
    StringScan,  // found by scanning NUL-terminated strings in image bytes
    Symbol,      // derived from a _ZTS/_ZTI/_ZTV symbol name
    PointerScan, // reference found by scanning image words for pointers
    Derived,     // layout arithmetic (e.g. MSVC TypeDescriptor sits
                 // ptrSize*2 bytes before its embedded name string)
};

// One recovered RTTI type name.
struct RttiName {
    Addr addr = 0;             // address of the stored string (image VA)
    std::string encoded;       // stored text: bare Itanium encoding or ".?AV..."
    std::string demangled;     // best-effort type spelling (may equal encoded
                               // when undecoration bails — see rtti.cpp)
    RttiEncoding encoding = RttiEncoding::Itanium;
    RttiOrigin origin = RttiOrigin::StringScan;
};

// A located typeinfo object: an image location whose name-pointer slot
// references a recovered RttiName. For Itanium this is the
// __class_type_info object; the pointer slot sits ptrSize bytes after the
// object's own vtable pointer.
struct RttiTypeInfoRef {
    Addr objectAddr = 0;        // typeinfo object base address
    Addr nameSlotAddr = 0;      // address where the name pointer was found
    size_t nameIndex = ~size_t{0};  // index into RttiInventory::names
    RttiOrigin origin = RttiOrigin::PointerScan;
};

// One decoded vtable slot: the pointer stored at `slotAddr`, interpreted
// as the virtual function at `index` (0 = first slot at the vtable's
// address point).
struct RttiMethodSlot {
    Addr slotAddr = 0;        // address of the vtable slot
    size_t index = 0;         // 0-based index from the address point
    Addr target = 0;          // function address stored in the slot
    std::string function;     // name of the Function-kind image symbol
                              // starting exactly at `target`; empty when
                              // no symbol matches
    bool heuristic = false;   // true when `target` is not a known function
                              // start — the slot->target edge is observed
                              // bytes, but "target is a function entry"
                              // is then unproven
};

// A located vtable (address point = first virtual-function slot).
struct RttiVtableRef {
    Addr addressPoint = 0;
    Addr typeInfoSlotAddr = 0;  // address holding the typeinfo pointer
                                // (addressPoint - ptrSize for Itanium)
    Addr typeInfoAddr = 0;      // typeinfo object the slot references
    size_t typeInfoIndex = ~size_t{0};
    RttiOrigin origin = RttiOrigin::PointerScan;
    bool heuristic = false;     // true when found by pointer scan rather
                                // than a _ZTV symbol
    // Decoded function slots (populated by scanRtti when
    // RttiScanOptions::decodeMethods is set): consecutive executable
    // pointers starting at addressPoint. The walk stops at the first
    // zero/unmapped/non-executable word or the per-vtable cap, so the
    // LAST slot boundary is heuristic even though each recorded edge is
    // observed data.
    std::vector<RttiMethodSlot> methods;
};

struct RttiScanOptions {
    bool scanItanium = true;    // recover Itanium typeinfo-name strings
    bool scanMsvc = true;       // recover MSVC TypeDescriptor name strings
    bool correlate = true;      // pointer-graph correlation (image API only)
    bool decodeMethods = true;  // walk vtable slots -> function targets
    size_t maxNames = 1u << 20; // safety caps against pathological inputs
    size_t maxRefs = 1u << 20;
};

struct RttiInventory {
    std::vector<RttiName> names;
    std::vector<RttiTypeInfoRef> typeInfos;
    std::vector<RttiVtableRef> vtables;

    // First name whose stored string lives at `addr`, or nullptr.
    const RttiName* findNameByAddr(Addr addr) const;
    // First name whose demangled spelling equals `text`, or nullptr.
    const RttiName* findNameByText(std::string_view text) const;
};

// Low-level string scan over a byte blob. `base` is the address the blob
// is mapped at (pass 0 when only offsets matter). No symbol or pointer
// correlation is performed. Deterministic order = file order.
std::vector<RttiName> scanRttiNames(std::span<const uint8_t> bytes,
                                    Addr base = 0,
                                    const RttiScanOptions& opts = {});

// Full inventory over a BinaryImage: scans every materialized segment's
// bytes, folds in _ZTS/_ZTI/_ZTV symbol records, and (when
// opts.correlate) walks the pointer graph to locate typeinfo objects and
// vtables. Only little-endian targets are supported for correlation.
RttiInventory scanRtti(const BinaryImage& img,
                       const RttiScanOptions& opts = {});

// Formats the vtable->function decoding carried in
// RttiVtableRef::methods as a report section: a header line plus one
// block per vtable with decoded slots (class name, vtable heuristic
// marker, then one row per slot with target address, slot address and
// the matched function symbol when proven). Returns an empty string
// when no vtable decoded any slots, so callers can print unconditionally.
// Pure formatting over an existing inventory — performs no scanning.
std::string formatRttiMethodReport(const RttiInventory& inv);

} // namespace dc
