#pragma once

// Vtable-derived function naming — the consumer half of dc/rtti.hpp's
// discovery. scanRtti() locates vtables and decodes their function slots
// (RttiVtableRef::methods); this module turns that inventory into
// proposed function names so the emitter's fallback-rename tier can
// recover "Class::method"-style identities on stripped C++ binaries.
//
// WHAT IS PROVEN vs WHAT IS INVENTED (honest v1 scope):
//   * vtable -> class: the typeinfo-name link is observed pointer data.
//     Symbol-anchored _ZTV/_ZTI records are asserted; pointer-scan
//     records carry RttiVtableRef::heuristic (still structural checks,
//     but no symbol proof).
//   * vtable slot -> function target: observed pointer data, and the
//     slot ORDER is the class's virtual-method order — proof the target
//     implements that virtual at that index.
//   * The method NAME is NOT stored in a vtable. Only two honest
//     sources exist:
//       - a Function-kind symbol at the slot target whose name is a
//         mangled Itanium _Z name demangling cleanly — the linkage name
//         IS the method's real name ("_ZN1A3fooEv" -> "A::foo");
//       - otherwise a POSITIONAL spelling "<Class>::vfunc<slot>" —
//         proven class + proven slot index, invented identifier. This
//         is the stripped-binary case and the main v1 deliverable.
//   * Nothing else is guessed: no name similarity, no base-class name
//     borrowing, no cross-vtable propagation.
//
// Naming precedence is the CALLER's job: seeds are only meaningful for
// functions still carrying synthesized fallback names ("entry",
// "sub_<hex>", "sub_<dec>") — clidetail::applyVtableFunctionNames applies
// the shared fallback-only rename, so symbols, DWARF/--load/--rename
// names, and earlier fallback seeds always win.

#include "dc/rtti.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

// Query view over an RttiInventory: one record per located vtable with
// the demangled class name resolved and the decoded method slots
// flattened. Consumers that need vtable->class->slot data (emitter
// annotation of indirect calls, this-type reasoning, reports) read this
// instead of re-walking RttiInventory internals.
struct VtableInfo {
    Addr addressPoint = 0;    // first virtual-function slot address
    Addr typeInfoAddr = 0;    // typeinfo object the vtable[-1] slot names
    std::string className;    // demangled typeinfo spelling; "" when the
                              // typeinfo link did not resolve to a name
    bool heuristic = false;   // pointer-scan provenance (vs _ZTV symbol)

    struct Method {
        Addr slotAddr = 0;        // address of the vtable slot word
        size_t slot = 0;          // 0-based index from the address point
        Addr target = 0;          // function address stored in the slot
        std::string symbol;       // Function-symbol name at `target`
                                  // ("" when none — stripped binaries)
        bool heuristic = false;   // true when no symbol starts at target
    };
    std::vector<Method> methods;
};

// Flatten an RttiInventory into per-vtable records. Vtables whose
// typeinfo link resolved to no name still appear (className == "") —
// their slots are real data even when the class spelling is unknown.
// Order matches RttiInventory::vtables (symbol-anchored _ZTV records
// precede pointer-scan discoveries).
std::vector<VtableInfo> collectVtables(const RttiInventory& inv);

// One proposed function name: `addr` is the vtable slot target (a
// function entry address), `name` the UNSANITIZED spelling — "A::vfunc0",
// "a::b::B::foo". Emit-layer sanitizeName maps it to a C identifier like
// every other naming channel; callers must NOT pre-sanitize.
struct VtableNameSeed {
    Addr addr = 0;
    std::string name;
};

// addr -> proposed name for every decoded vtable method target that has
// a usable class name. First attribution wins (inventory order gives
// symbol-anchored vtables priority, and an earlier slot/class claims a
// shared target before a later one — inherited slots pointing at the
// same function keep the first class's spelling).
//
// Name choice per slot, in order:
//   1. the slot symbol's demangled Itanium name when it is a mangled
//      _Z name that demangles cleanly (real method identity);
//   2. "<Class>::vfunc<slot>" otherwise (positional, proven).
// Plain or generated symbol spellings ("sub_1000", "methodA") are NOT
// promoted: a real symbol already names the function, so the
// fallback-only rename never needs them — and on stripped images the
// "symbols" are themselves sub_<hex> fallbacks.
//
// Returns empty when no vtable yields both a class name and methods.
std::vector<VtableNameSeed> vtableFunctionNames(const RttiInventory& inv);

// Display spelling for one decoded vtable slot, using the same name
// choice as vtableFunctionNames (demangled Itanium _Z method name when
// the slot symbol carries one, else "<Class>::vfunc<slot>"). Returns ""
// when neither source yields a name (no class spelling and no usable
// symbol). Used by the emit layer's indirect-call annotation, which
// knows the exact (vtable, slot) a proven call dispatches through.
std::string vtableSlotDisplayName(const VtableInfo& vt,
                                  const VtableInfo::Method& m);

} // namespace dc
