// TypeFactory implementation — see include/dc/typefactory.hpp for the
// design notes. Pure algebra: no parsing/inference/serialization here.

#include "dc/typefactory.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace dc {

namespace {

constexpr uint32_t kMaxIntBits = 128;
constexpr uint32_t kMinIntBits = 8;

// Bit-granular ceiling alignment; align==0 is treated as 1 (unsized
// member types) so callers never divide by zero.
uint64_t alignUpBits(uint64_t v, uint64_t align) {
    if (align <= 1) return v;
    return (v + align - 1) / align * align;
}

uint64_t nextPow2(uint64_t v) {
    uint64_t p = 1;
    while (p < v && p < 16) p <<= 1;
    return p < v && v > 16 ? 16 : p;
}

}  // namespace

const char* typeKindName(TypeKind kind) {
    switch (kind) {
        case TypeKind::Void:       return "void";
        case TypeKind::Bool:       return "bool";
        case TypeKind::Int:        return "int";
        case TypeKind::Float:      return "float";
        case TypeKind::Double:     return "double";
        case TypeKind::LongDouble: return "long double";
        case TypeKind::Ptr:        return "ptr";
        case TypeKind::Array:      return "array";
        case TypeKind::Struct:     return "struct";
        case TypeKind::Union:      return "union";
        case TypeKind::Enum:       return "enum";
        case TypeKind::Typedef:    return "typedef";
        case TypeKind::FuncProto:  return "funcproto";
        case TypeKind::Opaque:     return "opaque";
    }
    return "unknown";
}

const char* callConvName(CallConv conv) {
    switch (conv) {
        case CallConv::Unknown:     return "unknown";
        case CallConv::Cdecl:       return "cdecl";
        case CallConv::StdCall:     return "stdcall";
        case CallConv::FastCall:    return "fastcall";
        case CallConv::ThisCall:    return "thiscall";
        case CallConv::VectorCall:  return "vectorcall";
        case CallConv::Aapcs:       return "aapcs";
        case CallConv::SysV:        return "sysv";
    }
    return "unknown";
}

TypeFactory::TypeFactory() {
    // Slot 0: the invalid sentinel. Kept as a real record so type(0)
    // stays in-bounds; valid() rejects it by id, not by kind.
    auto sentinel = std::make_unique<TypeNode>();
    sentinel->kind = TypeKind::Opaque;
    nodes_.push_back(std::move(sentinel));
}

// ---------------------------------------------------------------------------
// Interning
// ---------------------------------------------------------------------------

void TypeFactory::appendKey(std::string& key, const void* data, size_t bytes) const {
    const auto* p = static_cast<const unsigned char*>(data);
    key.append(reinterpret_cast<const char*>(p), bytes);
}

void TypeFactory::appendKeyU64(std::string& key, uint64_t v) const {
    appendKey(key, &v, sizeof(v));
}

void TypeFactory::appendKeyStr(std::string& key, const std::string& s) const {
    appendKeyU64(key, s.size());
    key.append(s);
}

std::string TypeFactory::makeKey(const TypeNode& n) const {
    std::string key;
    key.reserve(64);
    appendKey(key, &n.kind, sizeof(n.kind));
    switch (n.kind) {
        case TypeKind::Void:
        case TypeKind::Bool:
        case TypeKind::Float:
        case TypeKind::Double:
            break;
        case TypeKind::Int:
            appendKey(key, &n.isSigned, sizeof(n.isSigned));
            appendKeyU64(key, n.widthBits);
            break;
        case TypeKind::LongDouble:
            appendKeyU64(key, n.widthBits);
            break;
        case TypeKind::Ptr:
            appendKeyU64(key, n.child);
            appendKey(key, &n.addrSpace, sizeof(n.addrSpace));
            break;
        case TypeKind::Array:
            appendKeyU64(key, n.child);
            appendKeyU64(key, n.arrayCount);
            break;
        case TypeKind::Struct:
        case TypeKind::Union:
            appendKeyStr(key, n.name);
            appendKey(key, &n.forwardDeclared, sizeof(n.forwardDeclared));
            appendKeyU64(key, n.members.size());
            for (const StructMember& m : n.members) {
                appendKeyStr(key, m.name);
                appendKeyU64(key, m.type);
                appendKeyU64(key, m.offsetBits);
                appendKeyU64(key, m.bitWidth);
            }
            break;
        case TypeKind::Enum:
            appendKeyStr(key, n.name);
            appendKeyU64(key, n.child);
            break;
        case TypeKind::Typedef:
            appendKeyStr(key, n.name);
            appendKeyU64(key, n.child);
            break;
        case TypeKind::FuncProto:
            appendKeyU64(key, n.ret);
            appendKeyU64(key, n.params.size());
            for (TypeId p : n.params) appendKeyU64(key, p);
            appendKey(key, &n.callConv, sizeof(n.callConv));
            appendKey(key, &n.variadic, sizeof(n.variadic));
            appendKey(key, &n.noreturn, sizeof(n.noreturn));
            break;
        case TypeKind::Opaque:
            appendKeyStr(key, n.name);  // provenance tag is part of identity
            break;
    }
    return key;
}

TypeId TypeFactory::intern(TypeNode&& node, const std::string& key) {
    auto it = intern_.find(key);
    if (it != intern_.end()) return it->second;
    const TypeId id = static_cast<TypeId>(nodes_.size());
    if (id == kInvalidTypeId) return kInvalidTypeId;  // table exhausted
    nodes_.push_back(std::make_unique<TypeNode>(std::move(node)));
    intern_.emplace(key, id);
    return id;
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

TypeId TypeFactory::getVoid() {
    TypeNode n; n.kind = TypeKind::Void;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getBool() {
    TypeNode n; n.kind = TypeKind::Bool;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getInt(unsigned bits, bool isSigned) {
    if (bits < kMinIntBits) bits = kMinIntBits;
    if (bits > kMaxIntBits) bits = kMaxIntBits;
    TypeNode n; n.kind = TypeKind::Int;
    n.isSigned = isSigned;
    n.widthBits = static_cast<uint16_t>(bits);
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getFloat() {
    TypeNode n; n.kind = TypeKind::Float;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getDouble() {
    TypeNode n; n.kind = TypeKind::Double;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getLongDouble(unsigned widthBits) {
    TypeNode n; n.kind = TypeKind::LongDouble;
    n.widthBits = static_cast<uint16_t>(widthBits);
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getPointer(TypeId pointee, uint8_t addrSpace) {
    if (!valid(pointee)) return kInvalidTypeId;
    TypeNode n; n.kind = TypeKind::Ptr;
    n.child = pointee;
    n.addrSpace = addrSpace;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getArray(TypeId elem, uint64_t count) {
    if (!valid(elem)) return kInvalidTypeId;
    TypeNode n; n.kind = TypeKind::Array;
    n.child = elem;
    n.arrayCount = count;
    return intern(std::move(n), makeKey(n));
}

TypeId TypeFactory::getStruct(const std::string& name,
                              std::vector<StructMember> members) {
    // If a forward declaration for this tag already exists, complete it
    // rather than forking a second record for the same tag.
    TypeNode probe; probe.kind = TypeKind::Struct; probe.name = name;
    probe.forwardDeclared = true;
    const std::string fkey = makeKey(probe);
    auto it = intern_.find(fkey);
    if (it != intern_.end())
        return completeStruct(it->second, std::move(members));
    TypeNode n; n.kind = TypeKind::Struct; n.name = name;
    n.members = std::move(members);
    return intern(std::move(n), makeKey(n));
}

TypeId TypeFactory::getUnion(const std::string& name,
                             std::vector<StructMember> members) {
    TypeNode probe; probe.kind = TypeKind::Union; probe.name = name;
    probe.forwardDeclared = true;
    const std::string fkey = makeKey(probe);
    auto it = intern_.find(fkey);
    if (it != intern_.end())
        return completeUnion(it->second, std::move(members));
    TypeNode n; n.kind = TypeKind::Union; n.name = name;
    n.members = std::move(members);
    return intern(std::move(n), makeKey(n));
}

TypeId TypeFactory::getEnum(const std::string& name, TypeId underlying) {
    if (!valid(underlying)) return kInvalidTypeId;
    TypeNode n; n.kind = TypeKind::Enum; n.name = name; n.child = underlying;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getTypedef(const std::string& name, TypeId target) {
    if (!valid(target)) return kInvalidTypeId;
    TypeNode n; n.kind = TypeKind::Typedef; n.name = name; n.child = target;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getFuncProto(TypeId ret, std::vector<TypeId> params,
                                 CallConv conv, bool variadic,
                                 bool noreturn) {
    if (!valid(ret)) return kInvalidTypeId;
    for (TypeId p : params)
        if (!valid(p)) return kInvalidTypeId;
    TypeNode n; n.kind = TypeKind::FuncProto;
    n.ret = ret;
    n.params = std::move(params);
    n.callConv = conv;
    n.variadic = variadic;
    n.noreturn = noreturn;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getOpaque(const std::string& tag) {
    TypeNode n; n.kind = TypeKind::Opaque; n.name = tag;
    return intern(std::move(n), makeKey(n));
}

TypeId TypeFactory::getIncompleteStruct(const std::string& name) {
    TypeNode n; n.kind = TypeKind::Struct; n.name = name;
    n.forwardDeclared = true;
    return intern(std::move(n), makeKey(n));
}
TypeId TypeFactory::getIncompleteUnion(const std::string& name) {
    TypeNode n; n.kind = TypeKind::Union; n.name = name;
    n.forwardDeclared = true;
    return intern(std::move(n), makeKey(n));
}

// Would giving `container` these members create a by-value containment
// cycle (struct S { S x; })? Pointers and arrays-of-pointers break the
// chain; arrays and nested aggregates propagate it. Typedefs are
// resolved through. A visited-set bounds pathological DAGs.
bool TypeFactory::completesWithCycle(
    TypeId id, const std::vector<StructMember>& members) const {
    // Iterative DFS over "contains by value" edges.
    std::vector<TypeId> stack;
    std::vector<char> visited(nodes_.size(), 0);
    auto push = [&](TypeId t) {
        TypeId r = resolve(t);
        if (r == kInvalidTypeId) return;
        if (visited[r]) return;
        visited[r] = 1;
        stack.push_back(r);
    };
    for (const StructMember& m : members) push(m.type);
    while (!stack.empty()) {
        TypeId t = stack.back();
        stack.pop_back();
        if (t == id) return true;   // reached the container by value
        const TypeNode& n = type(t);
        switch (n.kind) {
            case TypeKind::Array:
                push(n.child);
                break;
            case TypeKind::Struct:
            case TypeKind::Union:
                if (!n.forwardDeclared) {
                    for (const StructMember& m : n.members) push(m.type);
                }
                break;
            default:
                break;  // Ptr/FuncProto/scalars break the chain
        }
    }
    return false;
}

TypeId TypeFactory::completeAggregate(TypeId id,
                                      std::vector<StructMember> members,
                                      TypeKind kind) {
    if (!valid(id)) return kInvalidTypeId;
    TypeNode& n = *nodes_[id];
    if (n.kind != kind || !n.forwardDeclared) {
        if (n.kind == kind && !n.forwardDeclared) return id;  // already done
        return kInvalidTypeId;
    }
    for (const StructMember& m : members)
        if (!valid(m.type)) return kInvalidTypeId;
    if (completesWithCycle(id, members)) return kInvalidTypeId;

    // Tentatively complete, then intern-check: if an identical complete
    // type already exists, keep the canonical one and leave this shell
    // forward-declared.
    n.members = std::move(members);
    n.forwardDeclared = false;
    const std::string ckey = makeKey(n);
    auto it = intern_.find(ckey);
    if (it != intern_.end() && it->second != id) {
        n.members.clear();
        n.forwardDeclared = true;
        return it->second;
    }
    intern_[ckey] = id;
    return id;
}

TypeId TypeFactory::completeStruct(TypeId id,
                                   std::vector<StructMember> members) {
    return completeAggregate(id, std::move(members), TypeKind::Struct);
}
TypeId TypeFactory::completeUnion(TypeId id,
                                  std::vector<StructMember> members) {
    return completeAggregate(id, std::move(members), TypeKind::Union);
}

// ---------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------

bool TypeFactory::valid(TypeId id) const {
    return id != kInvalidTypeId && id < nodes_.size();
}
const TypeNode& TypeFactory::type(TypeId id) const {
    // Caller contract: valid(id). Return the sentinel record for bad ids
    // anyway so accidental misuse degrades to "opaque" not UB.
    if (!valid(id)) return *nodes_[0];
    return *nodes_[id];
}
TypeKind TypeFactory::kind(TypeId id) const { return type(id).kind; }

TypeId TypeFactory::resolve(TypeId id) const {
    // Follow typedef chains; the step bound makes even adversarial
    // typedef cycles terminate (each hop is a distinct record at most
    // nodes_.size() times before repeating).
    for (size_t steps = 0; steps <= nodes_.size(); ++steps) {
        if (!valid(id)) return kInvalidTypeId;
        if (type(id).kind != TypeKind::Typedef) return id;
        id = type(id).child;
    }
    return kInvalidTypeId;  // pure typedef cycle
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

uint64_t TypeFactory::memberSpanBits(const StructMember& m,
                                     uint32_t ptrBits) const {
    if (m.bitWidth > 0) return m.bitWidth;
    if (!valid(m.type)) return 0;
    const size_t bytes = sizeOf(m.type, ptrBits);
    if (bytes == 0) return 0;
    return static_cast<uint64_t>(bytes) * 8;
}

bool TypeFactory::layoutMembers(TypeId id, uint32_t ptrBits,
                                std::vector<MemberLayout>& out) const {
    out.clear();
    if (!valid(id)) return false;
    const TypeNode& n = type(id);
    if ((n.kind != TypeKind::Struct && n.kind != TypeKind::Union) ||
        n.forwardDeclared)
        return false;
    out.reserve(n.members.size());

    if (n.kind == TypeKind::Union) {
        for (const StructMember& m : n.members) {
            MemberLayout ml;
            ml.offsetBits = 0;
            ml.spanBits = memberSpanBits(m, ptrBits);
            ml.alignBits = static_cast<uint64_t>(alignOf(m.type, ptrBits)) * 8;
            if (ml.alignBits == 0) ml.alignBits = 8;
            out.push_back(ml);
        }
        return true;
    }

    uint64_t cursor = 0;  // bits; running end of placed members
    for (const StructMember& m : n.members) {
        MemberLayout ml;
        ml.spanBits = memberSpanBits(m, ptrBits);
        ml.alignBits = static_cast<uint64_t>(alignOf(m.type, ptrBits)) * 8;
        if (ml.alignBits == 0) ml.alignBits = 8;
        if (m.offsetBits != kNoMemberOffset) {
            ml.offsetBits = m.offsetBits;
        } else {
            ml.offsetBits = alignUpBits(cursor, ml.alignBits);
        }
        const uint64_t end = ml.offsetBits + ml.spanBits;
        if (end > cursor) cursor = end;
        out.push_back(ml);
    }
    return true;
}

size_t TypeFactory::sizeOf(TypeId id, uint32_t ptrBits) const {
    if (!valid(id)) return 0;
    const TypeNode& n = type(id);
    switch (n.kind) {
        case TypeKind::Void:
        case TypeKind::FuncProto:
        case TypeKind::Opaque:
            return 0;
        case TypeKind::Bool:
            return 1;
        case TypeKind::Int:
            return (static_cast<size_t>(n.widthBits) + 7) / 8;
        case TypeKind::Float:
            return 4;
        case TypeKind::Double:
            return 8;
        case TypeKind::LongDouble:
            // 80-bit x87 values occupy 16 bytes in the common ABIs;
            // wider/narrower requests fall back to their bit width.
            return n.widthBits > 64 ? 16
                                    : (static_cast<size_t>(n.widthBits) + 7) / 8;
        case TypeKind::Ptr:
            return ptrBits ? (ptrBits + 7) / 8 : 0;
        case TypeKind::Array: {
            if (n.arrayCount == kUnknownArrayCount || n.arrayCount == 0)
                return 0;
            const size_t elem = sizeOf(n.child, ptrBits);
            if (elem == 0) return 0;
            // Saturate rather than overflow on absurd counts.
            const uint64_t total =
                static_cast<uint64_t>(elem) * n.arrayCount;
            if (total > std::numeric_limits<size_t>::max())
                return std::numeric_limits<size_t>::max();
            return static_cast<size_t>(total);
        }
        case TypeKind::Struct:
        case TypeKind::Union: {
            std::vector<MemberLayout> lay;
            if (!layoutMembers(id, ptrBits, lay) || lay.empty()) return 0;
            uint64_t maxEnd = 0;
            for (const MemberLayout& ml : lay) {
                const uint64_t end = ml.offsetBits + ml.spanBits;
                if (end > maxEnd) maxEnd = end;
            }
            const size_t rawBytes = static_cast<size_t>((maxEnd + 7) / 8);
            return static_cast<size_t>(alignUpBits(rawBytes, alignOf(id, ptrBits)));
        }
        case TypeKind::Enum:
            return sizeOf(n.child, ptrBits);
        case TypeKind::Typedef:
            return sizeOf(resolve(id), ptrBits);
    }
    return 0;
}

size_t TypeFactory::alignOf(TypeId id, uint32_t ptrBits) const {
    if (!valid(id)) return 0;
    const TypeNode& n = type(id);
    switch (n.kind) {
        case TypeKind::Void:
        case TypeKind::FuncProto:
        case TypeKind::Opaque:
            return 1;
        case TypeKind::Bool:
            return 1;
        case TypeKind::Int: {
            const size_t bytes = (static_cast<size_t>(n.widthBits) + 7) / 8;
            // Natural alignment: the size rounded up to a power of two,
            // capped at 16 bytes (the widest scalar alignment we model).
            uint64_t a = nextPow2(static_cast<uint64_t>(bytes));
            if (a > 16) a = 16;
            return static_cast<size_t>(a);
        }
        case TypeKind::Float:
            return 4;
        case TypeKind::Double:
            return 8;
        case TypeKind::LongDouble:
            return 16;
        case TypeKind::Ptr: {
            const size_t bytes = ptrBits ? (ptrBits + 7) / 8 : 0;
            uint64_t a = nextPow2(static_cast<uint64_t>(bytes));
            if (a > 16) a = 16;
            return static_cast<size_t>(a);
        }
        case TypeKind::Array:
            return alignOf(n.child, ptrBits);
        case TypeKind::Struct:
        case TypeKind::Union: {
            std::vector<MemberLayout> lay;
            if (!layoutMembers(id, ptrBits, lay)) return 1;
            size_t a = 1;
            for (const MemberLayout& ml : lay) {
                const size_t ma = static_cast<size_t>(ml.alignBits / 8);
                if (ma > a) a = ma;
            }
            return a;
        }
        case TypeKind::Enum:
            return alignOf(n.child, ptrBits);
        case TypeKind::Typedef:
            return alignOf(resolve(id), ptrBits);
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Member lookup
// ---------------------------------------------------------------------------

int TypeFactory::memberIndexAt(TypeId id, uint64_t bitOffset,
                               uint32_t ptrBits) const {
    std::vector<MemberLayout> lay;
    if (!layoutMembers(id, ptrBits, lay)) return -1;
    const TypeNode& n = type(id);
    for (size_t i = 0; i < lay.size() && i < n.members.size(); ++i) {
        const MemberLayout& ml = lay[i];
        if (ml.spanBits == 0) continue;
        if (bitOffset >= ml.offsetBits &&
            bitOffset < ml.offsetBits + ml.spanBits)
            return static_cast<int>(i);
    }
    return -1;
}

int TypeFactory::memberByName(TypeId id, const std::string& name) const {
    if (!valid(id)) return -1;
    const TypeNode& n = type(id);
    if (n.kind != TypeKind::Struct && n.kind != TypeKind::Union) return -1;
    for (size_t i = 0; i < n.members.size(); ++i)
        if (n.members[i].name == name) return static_cast<int>(i);
    return -1;
}

// ---------------------------------------------------------------------------
// Predicates
// ---------------------------------------------------------------------------

bool TypeFactory::isVoid(TypeId id) const {
    return valid(id) && resolve(id) != kInvalidTypeId &&
           kind(resolve(id)) == TypeKind::Void;
}
bool TypeFactory::isBool(TypeId id) const {
    return valid(id) && kind(resolve(id)) == TypeKind::Bool;
}
bool TypeFactory::isInteger(TypeId id) const {
    return valid(id) && kind(resolve(id)) == TypeKind::Int;
}
bool TypeFactory::isFloat(TypeId id) const {
    if (!valid(id)) return false;
    switch (kind(resolve(id))) {
        case TypeKind::Float:
        case TypeKind::Double:
        case TypeKind::LongDouble:
            return true;
        default:
            return false;
    }
}
bool TypeFactory::isPointer(TypeId id) const {
    return valid(id) && kind(resolve(id)) == TypeKind::Ptr;
}
bool TypeFactory::isArray(TypeId id) const {
    return valid(id) && kind(resolve(id)) == TypeKind::Array;
}
bool TypeFactory::isAggregate(TypeId id) const {
    if (!valid(id)) return false;
    switch (kind(resolve(id))) {
        case TypeKind::Struct:
        case TypeKind::Union:
            return true;
        default:
            return false;
    }
}
bool TypeFactory::isFunction(TypeId id) const {
    return valid(id) && kind(resolve(id)) == TypeKind::FuncProto;
}
bool TypeFactory::isEnum(TypeId id) const {
    return valid(id) && kind(resolve(id)) == TypeKind::Enum;
}
bool TypeFactory::isOpaque(TypeId id) const {
    return !valid(id) || kind(id) == TypeKind::Opaque;
}

// ---------------------------------------------------------------------------
// Naming
// ---------------------------------------------------------------------------

namespace {

// Exact-width integer spelling. Standard widths reuse the <stdint.h>
// names from arch.hpp; unusual widths (e.g. a recovered 24-bit field
// promoted to a standalone int) get a synthesized intN_t/uintN_t so the
// name still states the true width rather than silently rounding.
std::string intName(unsigned bits, bool isSigned) {
    if (bits == 8 || bits == 16 || bits == 32 || bits == 64) {
        return isSigned ? intTypeForWidth(bits) : uintTypeForWidth(bits);
    }
    if (bits == 128) return isSigned ? "__int128" : "unsigned __int128";
    return isSigned ? "int" + std::to_string(bits) + "_t"
                    : "uint" + std::to_string(bits) + "_t";
}

}  // namespace

std::string TypeFactory::typeName(TypeId id) const {
    return typeNameImpl(id, 0);
}

std::string TypeFactory::typeNameImpl(TypeId id, unsigned depth) const {
    if (depth > 32) return "<cycle>";
    // type() maps invalid ids to the slot-0 sentinel (Opaque, empty tag)
    // so bad input degrades to "opaque", never UB.
    const TypeNode& n = type(id);
    switch (n.kind) {
        case TypeKind::Void:       return "void";
        case TypeKind::Bool:       return "bool";
        case TypeKind::Int:
            return intName(n.widthBits, n.isSigned);
        case TypeKind::Float:      return "float";
        case TypeKind::Double:     return "double";
        case TypeKind::LongDouble: return "long double";
        case TypeKind::Ptr: {
            const TypeId p = resolve(n.child);
            const TypeNode& pn = type(p);
            if (pn.kind == TypeKind::FuncProto) {
                // Render "ret (*)(params)" — the only pointer spelling
                // that stays parseable without a declarator name.
                std::string inner = typeNameImpl(pn.ret, depth + 1) + "(*)(";
                for (size_t i = 0; i < pn.params.size(); ++i) {
                    if (i) inner += ", ";
                    inner += typeNameImpl(pn.params[i], depth + 1);
                }
                if (pn.variadic) inner += pn.params.empty() ? "..." : ", ...";
                inner += ")";
                return inner;
            }
            std::string base = typeNameImpl(n.child, depth + 1);
            // Parenthesize array/function pointees so "T*" binds sanely.
            if (pn.kind == TypeKind::Array || pn.kind == TypeKind::FuncProto)
                return "(" + base + ")*";
            return base + "*";
        }
        case TypeKind::Array: {
            std::string base = typeNameImpl(n.child, depth + 1);
            if (type(n.child).kind == TypeKind::Array)
                base = "(" + base + ")";  // keep multidim readable
            base += "[";
            if (n.arrayCount == kUnknownArrayCount) {
                base += "]";
            } else {
                base += std::to_string(n.arrayCount) + "]";
            }
            return base;
        }
        case TypeKind::Struct:
            return "struct " + (n.name.empty() ? std::string("<anonymous>")
                                                : n.name);
        case TypeKind::Union:
            return "union " + (n.name.empty() ? std::string("<anonymous>")
                                               : n.name);
        case TypeKind::Enum:
            return "enum " + (n.name.empty() ? std::string("<anonymous>")
                                              : n.name);
        case TypeKind::Typedef:
            return n.name;
        case TypeKind::FuncProto: {
            std::string s = typeNameImpl(n.ret, depth + 1) + "(";
            for (size_t i = 0; i < n.params.size(); ++i) {
                if (i) s += ", ";
                s += typeNameImpl(n.params[i], depth + 1);
            }
            if (n.variadic) s += n.params.empty() ? "..." : ", ...";
            s += ")";
            return s;
        }
        case TypeKind::Opaque:
            return n.name.empty() ? std::string("opaque") : n.name;
    }
    return "<unknown>";
}

}  // namespace dc
