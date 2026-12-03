// Vtable-derived function naming — see include/dc/vtable.hpp for the
// proof boundary. Pure consumer of dc::scanRtti's RttiInventory: no
// image access, no scanning, no guessing.

#include "dc/vtable.hpp"

#include "dc/demangle.hpp"

#include <string>
#include <unordered_set>

namespace dc {
namespace {

// "<demangled class>::vfunc<slot>" — the class spelling is used
// verbatim (it may itself contain "::" for a::b::B or a space for MSVC
// "class Foo"); sanitizeName at emission maps it to a C identifier.
std::string positionalName(std::string_view cls, size_t slot) {
    std::string n(cls);
    n += "::vfunc";
    n += std::to_string(slot);
    return n;
}

// Symbol-derived method name: only a mangled Itanium _Z name that
// demangles cleanly counts. Plain spellings — including the sub_<hex>
// names discovered symbols carry on stripped images — are rejected:
// they carry no method identity, and a genuinely named symbol means the
// function is not a fallback the rename pass would touch anyway.
// The demangled spelling is cut at the first '(' so "A::foo(int)"
// reduces to the "A::foo" identifier head.
std::string symbolMethodName(const std::string& sym) {
    if (sym.size() < 3 || sym.rfind("_Z", 0) != 0) return {};
    std::string d = demangle(sym);
    if (d == sym || d.empty()) return {};
    const size_t paren = d.find('(');
    if (paren != std::string::npos) d.resize(paren);
    return d;
}

// Resolve a vtable's class spelling: typeInfoIndex indexes
// RttiInventory::names (the typeinfo's name link). Falls back to the
// encoded spelling when demangling bailed, matching
// formatRttiMethodReport/attributeThisType.
std::string classSpelling(const RttiInventory& inv,
                          const RttiVtableRef& v) {
    if (v.typeInfoIndex == ~size_t{0} ||
        v.typeInfoIndex >= inv.names.size())
        return {};
    const RttiName& n = inv.names[v.typeInfoIndex];
    return n.demangled.empty() ? n.encoded : n.demangled;
}

} // namespace

std::vector<VtableInfo> collectVtables(const RttiInventory& inv) {
    std::vector<VtableInfo> out;
    out.reserve(inv.vtables.size());
    for (const RttiVtableRef& v : inv.vtables) {
        VtableInfo info;
        info.addressPoint = v.addressPoint;
        info.typeInfoAddr = v.typeInfoAddr;
        info.className = classSpelling(inv, v);
        info.heuristic = v.heuristic;
        info.methods.reserve(v.methods.size());
        for (const RttiMethodSlot& m : v.methods) {
            VtableInfo::Method mm;
            mm.slotAddr = m.slotAddr;
            mm.slot = m.index;
            mm.target = m.target;
            mm.symbol = m.function;
            mm.heuristic = m.heuristic;
            info.methods.push_back(std::move(mm));
        }
        out.push_back(std::move(info));
    }
    return out;
}

std::vector<VtableNameSeed> vtableFunctionNames(const RttiInventory& inv) {
    std::vector<VtableNameSeed> seeds;
    std::unordered_set<Addr> claimed;
    for (const RttiVtableRef& v : inv.vtables) {
        const std::string cls = classSpelling(inv, v);
        if (cls.empty()) continue;
        for (const RttiMethodSlot& m : v.methods) {
            if (m.target == 0) continue;
            // First attribution wins: inventory order puts
            // symbol-anchored vtables first, and a function shared by
            // several vtables/slots keeps the earliest class's spelling.
            if (!claimed.insert(m.target).second) continue;
            std::string name = symbolMethodName(m.function);
            if (name.empty()) name = positionalName(cls, m.index);
            seeds.push_back({m.target, std::move(name)});
        }
    }
    return seeds;
}

std::string vtableSlotDisplayName(const VtableInfo& vt,
                                  const VtableInfo::Method& m) {
    // Same precedence as vtableFunctionNames: a cleanly demangling _Z
    // slot symbol is the method's real name; otherwise the positional
    // "<Class>::vfunc<slot>" spelling (which needs a class name).
    std::string name = symbolMethodName(m.symbol);
    if (name.empty() && !vt.className.empty())
        name = positionalName(vt.className, m.slot);
    return name;
}

} // namespace dc
