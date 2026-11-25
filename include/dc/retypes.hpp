#pragma once

// ".retypes" type archive — Phase 3 type-system follow-through
// (BUILD_PLAN: "import .h files and ship prebuilt standard type
// archives (.retypes)").
//
// A .retypes file is a portable, endian-stable binary snapshot of a
// TypeFactory's interned type DAG plus the names attached to its
// named nodes (struct/union/enum tags and typedef aliases). It can be
// shipped alongside a .reproj project or generated from a C header via
// retypesFromCHeader() and later applied to seed a TypeFactory —
// e.g. so decompiler output uses the same struct/typedef vocabulary
// the analyst declared.
//
// FORMAT (all integers little-endian; "pos" = 1-based record index):
//
//   Header, 16 bytes:
//     u8[4]  magic = 'R','T','Y','P'  (0x52 0x54 0x59 0x50)
//     u32    version = 1
//     u32    recordCount N (records are numbered 1..N)
//     u32    reserved = 0
//
//   Records, in canonical allocation order (see below), each a
//   self-delimiting blob keyed by TypeKind:
//
//     common:  u8 kind            // TypeKind ordinal, must be <= Opaque
//
//     Void / Bool / Float / Double:
//       (nothing else — the kind byte is the whole record)
//
//     Int:      u8 isSigned, u16 widthBits        (8..128)
//     LongDouble: u16 widthBits                   (80 or 128)
//     Opaque:   u32 nameLen, name bytes
//     Ptr:      u32 childPos, u8 addrSpace
//     Array:    u32 elemPos, u64 count            (kUnknownArrayCount ok)
//     Enum:     u32 underlyingPos, u32 nameLen, name bytes
//     Typedef:  u32 targetPos,   u32 nameLen, name bytes
//     Struct/Union:
//       u8 flags        // bit0 = forwardDeclared
//       u32 nameLen, name bytes
//       u32 memberCount
//       memberCount * {
//         u32 nameLen, name bytes
//         u32 typePos          // member type record position
//         u64 offsetBits       // kNoMemberOffset allowed
//         u32 bitWidth         // 0 = not a bitfield
//       }
//     FuncProto:
//       u8 flags        // bit0 = variadic, bit1 = noreturn
//       u8 callConv     // CallConv ordinal
//       u32 retPos
//       u32 paramCount, paramCount * u32 paramPos
//
//   Strings are u32 length + raw bytes (no NUL terminator, no UTF-8
//   requirement — bytes are preserved verbatim; empty names allowed
//   for anonymous tags/opaque nodes).
//
// CANONICAL ORDER: record positions are NOT the source factory's
// TypeId order. The serializer simulates the parser's allocation
// order — a depth-first walk that assigns a struct/union shell
// position before its member subtrees (mirroring
// getIncompleteStruct-then-complete) and every other node's position
// after its children (mirroring get* argument evaluation). Child
// references are stored as positions, so parse materializes records
// in exactly the emitted order and the rebuilt factory's TypeIds
// equal record positions. Consequence: serialize -> parse ->
// serialize is BYTE-IDENTICAL (fixpoint), and types are structurally
// equal (same DAG, same interning).
//
// RECURSION: recursive types (struct Node { struct Node *next; })
// round-trip because the aggregate shell position is reserved before
// member materialization; a member reference back to the enclosing
// aggregate resolves to the in-progress shell. By-value cycles are
// impossible in a real TypeFactory (completeStruct rejects them) and
// are rejected again at parse time by the factory itself.
//
// ROBUSTNESS: parse is a total function — magic/version checks, a
// hard input-size cap, per-count caps, bounds-checked reads, child
// reference validation, and a materialization depth cap. Malformed
// input yields Result::failure, never a crash, exception, or OOB.
// Trailing bytes after the last record are an error (canonical form
// has none).
//
// LIMITS / FOLLOW-UPS:
//   * applyToDb is deliberately NOT provided: ReprojDb stores type
//     signatures as opaque blobs (db.hpp "types" table, retype()),
//     so wiring .retypes into a project is a CLI/db-layer task.
//     parseRetypes() exposes the name->TypeId maps for that wiring.
//   * Anonymous/compound names not representable in TypeNode (e.g.
//     `unsigned` vs `unsigned int` spelling) canonicalize to the
//     factory's normalized form — .retypes is a type-DAG archive,
//     not a source-faithful header.

#include "dc/cheader.hpp"   // ParseOptions for retypesFromCHeader
#include "dc/result.hpp"
#include "dc/typefactory.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dc {

// Hard caps for serialize/parse. Defaults suit real headers (the
// freestanding stdint/stddef set is ~60 records, a few KB); raise
// maxRecords/maxInputBytes for DWARF-scale imports.
struct RetypesOptions {
    size_t maxRecords = 1u << 20;                    // emitted/read records
    size_t maxInputBytes = 256u * 1024u * 1024u;     // parse input size
    size_t maxNameBytes = 1u << 20;                  // per-string length cap
    size_t maxMembersPerRecord = 1u << 20;           // struct/union members
    size_t maxParamsPerRecord = 1u << 20;            // FuncProto params
    size_t maxDepth = 4096;                          // materialize recursion
};

// A parsed .retypes archive: the rebuilt factory plus name lookup.
// typedefs/tags are kept in SEPARATE maps because C has separate
// namespaces for typedef names and struct/union/enum tags — "S" the
// typedef alias and "S" the struct tag legitimately coexist.
// find() checks typedefs first (alias spelling wins for emission).
struct RetypesArchive {
    TypeFactory tf;
    std::unordered_map<std::string, TypeId> typedefs;
    std::unordered_map<std::string, TypeId> tags;    // struct/union/enum

    // Name lookup across both namespaces (typedef preferred). Returns
    // nullptr when absent. For namespace-precise lookup use the maps.
    const TypeId* find(const std::string& name) const {
        auto t = typedefs.find(name);
        if (t != typedefs.end()) return &t->second;
        auto g = tags.find(name);
        if (g != tags.end()) return &g->second;
        return nullptr;
    }
};

// Serialize every record of `tf` (ids 1..count()-1) into canonical
// .retypes bytes. Fails only on cap violations or an invalid internal
// child reference (impossible via the public TypeFactory API).
Result<std::vector<uint8_t>> serializeRetypes(const TypeFactory& tf,
                                              const RetypesOptions& options = {});

// Parse .retypes bytes into a fresh TypeFactory + name maps.
// `bytes` may be a vector or any contiguous view; the view overload
// avoids a copy for in-memory use. All failure modes are Result
// errors with a short diagnostic (no offset info — keep it cheap).
Result<RetypesArchive> parseRetypes(std::string_view bytes,
                                    const RetypesOptions& options = {});
Result<RetypesArchive> parseRetypes(const std::vector<uint8_t>& bytes,
                                    const RetypesOptions& options = {});

// Convenience: parse a (preprocessed) C11 header/declaration fragment
// with parseCHeader() and serialize the resulting factory to canonical
// .retypes bytes. Equivalent to:
//   TypeFactory tf; parseCHeader(text, tf, popts); serializeRetypes(tf)
// Parse errors from parseCHeader propagate unchanged. Feed the bytes
// to parseRetypes() to obtain a usable RetypesArchive.
Result<std::vector<uint8_t>> retypesFromCHeader(
    std::string_view text, const ParseOptions& popts = {});

}  // namespace dc
