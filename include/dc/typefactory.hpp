#pragma once

// Unified algebraic type system — TypeFactory (BUILD_PLAN Phase 3 WS1).
//
// This header is the foundation the header parser (.h import), the
// constraint-based type-inference lattice (replacing scalar-only
// ScalarTy in src/passes/passes_internal.hpp), and struct/bitfield
// recovery all build on. It is DATA-ONLY algebra: no parsing, no
// inference, no serialization yet.
//
// Design notes:
//   * Types are interned (hash-consed): structurally identical types
//     built through the same get*() calls share ONE TypeId, so type
//     equality is id equality. TypeId is a uint32_t index into the
//     factory's record table; 0 (kInvalidTypeId) is the sentinel for
//     "no type". Records are held via unique_ptr so TypeId stays valid
//     for the factory's lifetime even as the table grows.
//   * Types form a DAG, not a tree: Struct/Union members, Array elems,
//     Ptr pointees, FuncProto params/ret all reference child TypeIds.
//     Recursive types are expressible through getIncompleteStruct() +
//     completeStruct(): declare the tag first, then fill members — a
//     member may point back at the incomplete id via a pointer/array.
//   * Layout queries (sizeOf/alignOf/memberAt) take the pointer width
//     explicitly (uint32_t ptrBits) or an ArchInfo (addrBits) so the
//     factory stays arch-agnostic; integer element widths are carried
//     by the Int node itself, never inferred from the target.
//   * Serialization to/from a compact ".retypes" archive is deferred to
//     a later slice; the node layout here is the in-memory canonical
//     form that serializer will walk.

#include "dc/arch.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// Canonical interned type handle. uint32_t index into the factory's
// record table; kInvalidTypeId (0) means "no type". Ids are stable for
// the lifetime of their TypeFactory and are NOT comparable across
// factories — merge/serialize by structure, not by raw id.
using TypeId = uint32_t;
constexpr TypeId kInvalidTypeId = 0;

// Sentinel for "array of unknown bound" (e.g. `int x[]` extern decls).
constexpr uint64_t kUnknownArrayCount = ~uint64_t{0};

// Sentinel member offset meaning "not explicitly placed" — the layout
// engine packs the member sequentially instead.
enum : uint64_t { kNoMemberOffset = ~uint64_t{0} };

enum class TypeKind : uint8_t {
    Void,
    Bool,
    Int,        // signedness + widthBits (8..128)
    Float,      // IEEE-754 binary32
    Double,     // IEEE-754 binary64
    LongDouble, // extended precision; widthBits carries 80/128
    Ptr,        // pointee + optional address space
    Array,      // elem + count (kUnknownArrayCount allowed)
    Struct,     // name + members (+ forward-declared flag)
    Union,
    Enum,       // name + underlying integer type
    Typedef,    // name + aliased target
    FuncProto,  // ret + params + calling convention + varargs
    Opaque,     // unknown/debug-only blob; optional tag for provenance
};

// Function calling-convention tags for FuncProto. Deliberately a small
// closed set: this is metadata for the emitter/debug-info importers,
// not a decode concern. Unknown = not yet classified.
enum class CallConv : uint8_t {
    Unknown,
    Cdecl,     // C / System V AMD64 / AAPCS64 default
    StdCall,   // x86 stdcall (callee-clean)
    FastCall,  // x86 fastcall / thiscall-ish register args
    ThisCall,  // MSVC C++ method (ecx = this)
    VectorCall,// MSVC vectorcall
    Aapcs,     // ARM AAPCS (32-bit)
    SysV,      // explicit SysV tag (distinct from generic Cdecl)
};

const char* typeKindName(TypeKind kind);
const char* callConvName(CallConv conv);

// One struct/union member. offsetBits is a BIT offset within the
// aggregate (kNoMemberOffset = pack sequentially). bitWidth is 0 for a
// normal member; >0 marks a bitfield occupying bitWidth bits starting
// at offsetBits (the member's TypeId still describes the declared
// container type, e.g. `unsigned x : 3` -> uint32_t + bitWidth 3).
struct StructMember {
    std::string name;
    TypeId type = kInvalidTypeId;
    uint64_t offsetBits = kNoMemberOffset;
    uint32_t bitWidth = 0;   // 0 = not a bitfield
};

// The canonical record for one interned type. Kind-specific payload
// fields are only meaningful for the matching TypeKind; child TypeIds
// always refer to records in the same factory.
struct TypeNode {
    TypeKind kind = TypeKind::Opaque;
    std::string name;        // Struct/Union/Enum/Typedef tag; Opaque tag

    // Int / LongDouble payload.
    bool isSigned = true;    // Int only
    uint16_t widthBits = 0;  // Int: 8..128; LongDouble: 80/128

    // Ptr / Array / Typedef / Enum payload.
    TypeId child = kInvalidTypeId;   // Ptr->pointee, Array->elem,
                                     // Typedef->target, Enum->underlying
    uint8_t addrSpace = 0;           // Ptr only: nonzero = non-generic AS
    uint64_t arrayCount = 0;         // Array only

    // Struct / Union payload.
    std::vector<StructMember> members;
    bool forwardDeclared = false;    // Struct/Union: no members yet

    // FuncProto payload.
    TypeId ret = kInvalidTypeId;
    std::vector<TypeId> params;
    CallConv callConv = CallConv::Unknown;
    bool variadic = false;
    bool noreturn = false;
};

class TypeFactory {
public:
    // Seeds record slot 0 as the invalid/opaque sentinel so TypeId 0 is
    // a valid table entry that every accessor rejects via valid().
    TypeFactory();

    // -- Construction (all interned; identical requests -> identical id) --

    TypeId getVoid();
    TypeId getBool();
    // Integer of `bits` width (8..128 inclusive; clamped/validated —
    // out-of-range widths are rounded up to the next supported width,
    // see cpp). isSigned selects signedness.
    TypeId getInt(unsigned bits, bool isSigned);
    TypeId getFloat();
    TypeId getDouble();
    TypeId getLongDouble(unsigned widthBits = 128);  // 80 or 128
    // Pointer to `pointee` in generic address space 0; addrSpace tags
    // non-generic spaces (e.g. GPU shared, IO) for later backends.
    TypeId getPointer(TypeId pointee, uint8_t addrSpace = 0);
    // count == kUnknownArrayCount yields an unsized array type.
    TypeId getArray(TypeId elem, uint64_t count);
    // Completed aggregates. `members` order is the declaration order;
    // per-member offsets are honored when present.
    TypeId getStruct(const std::string& name, std::vector<StructMember> members);
    TypeId getUnion(const std::string& name, std::vector<StructMember> members);
    TypeId getEnum(const std::string& name, TypeId underlying);
    TypeId getTypedef(const std::string& name, TypeId target);
    TypeId getFuncProto(TypeId ret, std::vector<TypeId> params,
                        CallConv conv = CallConv::Unknown,
                        bool variadic = false, bool noreturn = false);
    TypeId getOpaque(const std::string& tag = {});

    // Recursive types: declare an incomplete struct/union tag, then
    // completeStruct()/completeUnion() once member types exist. Members
    // may reference the incomplete id through Ptr/Array (a direct
    // by-value cycle is rejected — completeStruct returns
    // kInvalidTypeId). Completing an id that is already complete is a
    // no-op returning the id; completing with members identical to an
    // existing complete type returns that type's id instead (the
    // forward shell stays as a harmless alias record).
    TypeId getIncompleteStruct(const std::string& name);
    TypeId getIncompleteUnion(const std::string& name);
    TypeId completeStruct(TypeId id, std::vector<StructMember> members);
    TypeId completeUnion(TypeId id, std::vector<StructMember> members);

    // -- Inspection ------------------------------------------------------

    bool valid(TypeId id) const;
    const TypeNode& type(TypeId id) const;   // valid() must hold
    TypeKind kind(TypeId id) const;
    // Follows Typedef chains (cycle-guarded) to the first non-typedef
    // type. Returns kInvalidTypeId only for invalid input.
    TypeId resolve(TypeId id) const;

    // Layout queries. `ptrBits` is the pointer width in bits (32 for
    // RV32, 64 for RV64/X64/AArch64). Unknown/unsized types report 0.
    // Structs with explicit member offsets honor them; others are
    // packed sequentially with natural alignment. Bitfield members
    // occupy bitWidth bits at their (explicit or packed) offset.
    size_t sizeOf(TypeId id, uint32_t ptrBits) const;
    size_t sizeOf(TypeId id, const ArchInfo& arch) const {
        return sizeOf(id, arch.addrBits);
    }
    size_t alignOf(TypeId id, uint32_t ptrBits) const;
    size_t alignOf(TypeId id, const ArchInfo& arch) const {
        return alignOf(id, arch.addrBits);
    }

    // Predicates operate on the RESOLVED type (typedefs are looked
    // through), so getTypedef("size_t", getInt(64,false)) reports
    // isInteger == true.
    bool isVoid(TypeId id) const;
    bool isBool(TypeId id) const;
    bool isInteger(TypeId id) const;    // Int kind (excludes Bool/Void)
    bool isFloat(TypeId id) const;      // Float/Double/LongDouble
    bool isPointer(TypeId id) const;    // Ptr kind
    bool isArray(TypeId id) const;
    bool isAggregate(TypeId id) const;  // Struct/Union (incl. incomplete)
    bool isFunction(TypeId id) const;   // FuncProto
    bool isEnum(TypeId id) const;
    bool isOpaque(TypeId id) const;     // Opaque or invalid input

    // Struct/union member lookup. memberIndexAt returns the index into
    // type(id).members of the member whose bit range contains
    // `bitOffset`, or -1. Ranges honor explicit offsets and the same
    // sequential packing as sizeOf. memberByName is a linear tag lookup.
    int memberIndexAt(TypeId id, uint64_t bitOffset,
                      uint32_t ptrBits) const;
    int memberIndexAt(TypeId id, uint64_t bitOffset,
                      const ArchInfo& arch) const {
        return memberIndexAt(id, bitOffset, arch.addrBits);
    }
    int memberByName(TypeId id, const std::string& name) const;

    // C spelling for emitted headers / debug views:
    //   void, bool, int8_t..int64_t/__int128, uint*_t, float, double,
    //   long double, "struct S", "union U", "enum E", typedef alias,
    //   "ret (*)(params)" for FuncProto, "T[N]" / "T[]" for arrays,
    //   "T*" for pointers (parenthesized when the pointee is a
    //   FuncProto/Array so the spelling stays parseable).
    // Width-correct integer names reuse intTypeForWidth/uintTypeForWidth
    // from arch.hpp (<stdint.h> spellings, never `long`).
    std::string typeName(TypeId id) const;

    // Record count (diagnostics/tests only).
    size_t count() const { return nodes_.size(); }

private:
    std::string typeNameImpl(TypeId id, unsigned depth) const;
    struct MemberLayout {
        uint64_t offsetBits = 0;
        uint64_t spanBits = 0;    // occupied width in bits
        uint64_t alignBits = 8;
    };

    // Interning: canonical key -> id. Keys are built by appendKey() as a
    // length-prefixed binary blob so distinct field tuples cannot collide.
    std::unordered_map<std::string, TypeId> intern_;
    std::vector<std::unique_ptr<TypeNode>> nodes_;  // index = TypeId

    TypeId intern(TypeNode&& node, const std::string& key);
    void appendKey(std::string& key, const void* data, size_t bytes) const;
    void appendKeyU64(std::string& key, uint64_t v) const;
    void appendKeyStr(std::string& key, const std::string& s) const;
    std::string makeKey(const TypeNode& n) const;

    // Effective member layout (explicit offsets honored; others packed
    // sequentially). Returns false for non-aggregate/incomplete types.
    bool layoutMembers(TypeId id, uint32_t ptrBits,
                       std::vector<MemberLayout>& out) const;
    // Bits occupied by a member's declared type (bitWidth override for
    // bitfields; sizeOf(type)*8 otherwise; 0 when unsized).
    uint64_t memberSpanBits(const StructMember& m, uint32_t ptrBits) const;
    // Would completing `id` with `members` create a by-value self-cycle?
    bool completesWithCycle(TypeId id, const std::vector<StructMember>& members) const;
    TypeId completeAggregate(TypeId id, std::vector<StructMember> members,
                             TypeKind kind);
};

}  // namespace dc
