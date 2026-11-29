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
//   * Base-class edges (class hierarchy): Itanium __si_class_type_info /
//     __vmi_class_type_info objects carry a base-type pointer / base array
//     after the name slot; MSVC Complete Object Locators carry a
//     pClassDescriptor RVA to an RTTIClassHierarchyDescriptor whose base
//     class array references each base's TypeDescriptor. An edge is
//     PROVEN when the observed base pointer resolves to a typeinfo object
//     already discovered by the scanner; it is flagged heuristic when the
//     pointer is mapped but resolves to no discovered typeinfo (or, for
//     MSVC, the TypeDescriptor RVA is unmapped-to-inventory). Edges are
//     NEVER asserted from name similarity alone: the derived side is a
//     located typeinfo object and the base side is an observed pointer.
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
//     attribution.
//   * Per-function `this`-type attribution (attributeThisType below):
//     the REVERSE direction — which functions receive a `this` of a
//     located class — proven at IR level by a vtable-address store
//     through the entry this-pointer register. Deliberately narrow;
//     see the proof boundary on attributeThisType.
//
// WHAT IS NOT DONE (deferred):
//   * `this`-type attribution covers ONLY the proven vptr-store
//     pattern: no this-pointer copies through other registers, no
//     nonzero-offset (secondary vtable) stores, no functions containing
//     calls/syscalls, and no `this`-as-receiver-of-resolved-virtual-call
//     reasoning. Everything else stays unattributed.
//   * The hierarchy walk covers DIRECT base edges only; vmi
//     offset/flags bookkeeping is stored raw and secondary-vtable folding
//     is not attempted. An edge whose kind could not be proven from the
//     typeinfo object's own vtable chain is simply not emitted (unknown
//     layout is never guessed).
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
#include "dc/ir.hpp"  // Function (this-type attribution input)

#include <cstddef>
#include <cstdint>
#include <optional>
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

// Which ABI layout produced a base-class edge.
enum class RttiBaseKind : uint8_t {
    ItaniumSingle,  // __si_class_type_info::__base_type pointer
    ItaniumMulti,   // one __vmi_class_type_info base-array entry
    Msvc,           // one RTTIBaseClassDescriptor reached via COL ->
                    // RTTIClassHierarchyDescriptor -> base array
};

// One recovered direct base-class edge: `derived` inherits from `base`.
// Both sides are indices into RttiInventory::typeInfos; the NAMES are
// recovered through each typeinfo's nameIndex.
struct RttiBaseEdge {
    size_t derivedTypeInfo = ~size_t{0};  // typeInfos index of the derived
                                          // class's typeinfo object
    size_t baseTypeInfo = ~size_t{0};     // typeInfos index of the base's
                                          // typeinfo object; ~0 when the
                                          // observed pointer did not
                                          // resolve to a discovered
                                          // typeinfo (heuristic edge)
    Addr baseTarget = 0;        // raw observed value: the base-type pointer
                                // (Itanium VA) or the base TypeDescriptor
                                // address (MSVC imageBase + RVA)
    uint64_t offsetFlags = 0;   // Itanium vmi __offset_flags word, raw;
                                // 0 for si/msvc edges
    RttiBaseKind kind = RttiBaseKind::ItaniumSingle;
    bool proven = false;        // true iff baseTarget resolved to a
                                // discovered typeinfo object; false edges
                                // are heuristic (mapped but unresolved)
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
    std::vector<RttiBaseEdge> baseEdges;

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
// RttiVtableRef::methods plus the RttiInventory::baseEdges hierarchy as a
// report section: a header line per section, then one block/row per
// vtable with decoded slots (class name, vtable heuristic marker, then
// one row per slot with target address, slot address and the matched
// function symbol when proven) and one row per base edge (derived ->
// base, "[heuristic]" when the base pointer did not resolve to a
// discovered typeinfo). Returns an empty string when neither section has
// content, so callers can print unconditionally. Pure formatting over an
// existing inventory — performs no scanning.
std::string formatRttiMethodReport(const RttiInventory& inv);

// ---- per-function `this`-type attribution ----
//
// The reverse direction of the vtable->slot correlation above: which
// functions RECEIVE a `this` of a located class (constructors storing
// the vptr, and — future work — non-virtual methods reached through a
// resolved virtual call). This runs on per-function IR (dc::Function),
// so it lives outside scanRtti: the caller builds the function, runs
// the usual simplify pass, and calls attributeThisType once per
// function against an already-computed RttiInventory.
//
// PROOF BOUNDARY (deliberately narrow — ambiguous cases return
// nullopt and stay unattributed):
//   * The candidate is a non-atomic, unmasked, non-FP Store of pointer
//     width whose address is exactly the entry this-pointer register
//     (conv.intArgRegAt(0)) plus offset 0 — the Itanium/MSVC vptr slot.
//     Stores through a copied/other register, or at a nonzero offset
//     (secondary vtables, members), are NOT attributed.
//   * The this register must have NO Assign definition and the
//     function must contain NO Call or Syscall statement anywhere:
//     calls return through a0 and syscalls clobber the argument
//     registers, so either could invalidate "a0 still holds the entry
//     argument" at the store point. Functions with any call/syscall
//     are therefore unattributed even when the store textually
//     precedes them (the pass does no path reasoning).
//   * The stored value must provably equal a located vtable's address
//     point: an Imm constant, or a register whose value resolves
//     through same-block, strictly-earlier Assign definitions (the
//     nearest preceding definition wins — sound because a block is
//     straight-line code entered only at its top). Definitions in
//     other blocks, multiple candidate definitions, loads, selects,
//     and anything else stay unattributed.
//   * Only vtables already located by scanRtti count; the class name
//     comes from the vtable's typeinfo-name link (RttiVtableRef::
//     typeInfoIndex indexes RttiInventory::names, matching
//     formatRttiMethodReport). `heuristic` marks vtables found by the
//     pointer scan rather than a _ZTV symbol.
struct RttiThisAttribution {
    Addr function = 0;        // attributed function's entry address
    Addr vtable = 0;          // vtable address point stored into [this]
    std::string className;    // demangled class spelling ("?" fallback
                              // applied by the formatter, not here)
    bool heuristic = false;   // vtable provenance: pointer-scan heuristic
    std::string functionName; // display name (caller-filled)
};

// Returns the attribution for `fn` under the proof boundary above, or
// nullopt. `fn` need not be simplified first — the resolver handles
// raw lifted IR — but running simplifyFunction first folds most
// address constants into Imms and widens coverage.
std::optional<RttiThisAttribution> attributeThisType(
    const Function& fn, const RttiInventory& inv,
    const ArchInfo& arch = rv32Arch());

// Report formatter for a batch of attributions (one per function,
// typically collected by the --rtti CLI paths). Prints a header plus
// one "0xFUNC  name -> CLASS  [vtable 0xADDR]" line per entry;
// returns an empty string when there is nothing to report so callers
// can print unconditionally.
std::string formatRttiThisTypeReport(
    std::span<const RttiThisAttribution> attrs);

} // namespace dc
