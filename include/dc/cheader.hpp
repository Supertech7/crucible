#pragma once

// C11 header parser — Phase 3 WS1 (BUILD_PLAN: "C11 Header Parser ...
// import .h files and ship prebuilt standard type archives (.retypes)").
//
// parseCHeader() is a self-contained, total-function recursive-descent
// parser for the C11 *declaration* subset found in real headers. It
// builds algebraic types directly into a caller-owned TypeFactory, so
// types dedup (hash-cons) across headers and with types recovered
// elsewhere in the pipeline. It NEVER throws and NEVER aborts on bad
// input: every failure is a Result::failure with "line L, col C:".
//
// Grammar coverage (everything else is rejected with a located error):
//
//   translation-unit := external-declaration* EOF
//   external-declaration :=
//       decl-specifiers init-declarator-list ';' [function body '{'..'}']
//     | decl-specifiers ';'                        (tag/enum fwd decls)
//     | stray ';'
//   decl-specifiers := (storage-class | type-qualifier | type-specifier)*
//       storage absorbed: typedef extern static inline register auto
//           _Thread_local _Noreturn _Atomic(const/volatile/restrict)
//   type-specifier :=
//       void bool char short int long(1|2) float double signed unsigned
//       _Bool __int128 struct|union|enum [name] ['{' member-list '}']
//       typedef-name
//   init-declarator := declarator ['=' initializer]
//   declarator := '*'* direct-declarator        (qualifiers after '*' ok)
//   direct-declarator :=
//       [ident | '(' declarator ')'] ('[' const-expr? ']' | '(' params ')')*
//   params := [decl-specifiers [declarator] | '...'] (',' ...)* | 'void' | empty
//
//   struct/union member-list := member (';' member)* ';'
//   member := decl-specifiers [declarator [':' width]] (',' ...)* ';'
//       — anonymous struct/union members (`struct {..};`) and unnamed
//         bitfields (`unsigned : 3;`) are supported.
//
//   enum-specifier := 'enum' [ident] ['{' ident ['=' const-expr] (',' ...)* '}']
//
// NOT covered (deliberately deferred — see report):
//   * The preprocessor: input must already be preprocessed. Lines whose
//     first non-ws char is '#' are blanked (with \-continuations), so
//     #include/#define/#if lines are ignored — NOT evaluated. #defined
//     constants used in array sizes/bitfield widths/enum values will
//     fail const-expr evaluation (array size degrades to unsized;
//     bitfield/enum-init produce located errors in strict mode).
//   * Function BODIES are skipped token-wise (balanced braces), not
//     parsed — `int f(void) { ... }` yields the Func decl for its
//     prototype only.
//   * K&R-style definitions (`int f(a,b) int a; ... {}`), old-style
//     empty-parens prototypes are treated as `(void)`.
//   * _Complex, _Atomic(type) wrappers, _Generic, alignas/_Alignas,
//     _Static_assert, statement expressions, typeof, attributes
//     (__attribute__/[[...]]), digraphs/trigraphs, universal chars.
//   * Initializers are skipped, never evaluated into types.
//   * C23 enum underlying-type syntax (`enum E : T {}`), auto type.
//
// Type mapping notes:
//   * `long` width comes from ParseOptions::longBits (64 = LP64 default,
//     32 = LLP64/Windows); `long long` is always 64. `long double`
//     width from longDoubleBits (128 default; 80 -> LongDouble(80),
//     <=64 -> plain double).
//   * char is assumed SIGNED (impl-defined in C; document when emitting).
//   * struct/union/enum tags live in their own namespaces, matching C:
//     `struct S` -> TypeFactory Struct/Union node named "S" (anonymous
//     tags get an empty name -> typeName "struct <anonymous>"); typedef
//     names -> Typedef nodes. Forward tag uses create incomplete types
//     via getIncompleteStruct/getIncompleteUnion and complete them at
//     the definition, so `struct Node { struct Node *next; }` works.
//   * enum underlying type is int32_t (C leaves it impl-defined); enum
//     constants are evaluated with a small constant-expression parser
//     (literals, char constants, prior enum constants, + - * / % << >>
//     & | ^ ~ ! and parens) so later initializers/array sizes can use
//     them. Values that fail to evaluate are skipped (lenient) or error
//     (strict).
//   * Bitfields get explicit bit offsets with a simplified allocation-
//     unit model: consecutive bitfields share a container sized to the
//     FIRST bitfield's declared type; a non-bitfield or `: 0` forces a
//     new container. This matches GCC/Clang on Itanium/MSVC for the
//     common cases; exotic mixed-width packing may differ.
//   * const/volatile/restrict/_Atomic qualifiers are absorbed (the type
//     algebra has no qualifier nodes yet). Function types get
//     CallConv::Cdecl; _Noreturn on the outermost declarator sets
//     TypeNode::noreturn.
//
// seedStandardCTypedefs() pre-populates the canonical stdint.h /
// stddef.h / stdbool-ish typedef set (the interim stand-in for the
// ".retypes" standard archives until the serializer lands) so headers
// using uint32_t/size_t/etc. resolve without parsing real system
// headers. parseCHeader does this automatically unless
// ParseOptions::predefinedTypes is false.

#include "dc/result.hpp"
#include "dc/typefactory.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

// What one parsed declaration produced.
enum class CheaderDeclKind : uint8_t {
    Type,   // typedef name, or a struct/union/enum tag definition/decl
    Func,   // function prototype or definition signature
    Var,    // object (global) declaration
};

struct CheaderDecl {
    CheaderDeclKind kind = CheaderDeclKind::Var;
    std::string name;          // typedef alias / tag name / declarator name
    TypeId type = kInvalidTypeId;  // Typedef | Struct/Union/Enum | FuncProto | object type
    std::string comment;       // reserved (trailing /* */ comments are not kept)
};

struct CheaderResult {
    std::vector<CheaderDecl> decls;
};

struct ParseOptions {
    // Hard caps (total-function guarantees). maxDecls bounds emitted
    // top-level declarations; oversized input fails before parsing.
    size_t maxDecls = 4096;
    size_t maxInputBytes = 4u * 1024u * 1024u;
    // `long` width in bits: 64 for LP64 (Linux/macOS), 32 for LLP64
    // (Windows). `long long` is always 64.
    uint32_t longBits = 64;
    // `long double`: 128 -> LongDouble(128) (x86-64 SysV), 80 ->
    // LongDouble(80) (x87), <=64 -> plain Double (MSVC semantics).
    uint32_t longDoubleBits = 128;
    // Seed the built-in stdint/stddef typedef set before parsing.
    bool predefinedTypes = true;
    // strict=true: unknown type names, unresolvable bitfield widths and
    // enum initializers are located errors. strict=false: unknown type
    // names degrade to Opaque(tag), unresolvable array sizes degrade to
    // unsized arrays, bad enum inits are skipped.
    bool strict = true;
};

// Parse a (preprocessed) C11 header/declaration fragment into types.
// Types are interned into `tf`; identical requests across calls share
// TypeIds. On failure `error` is "line L, col C: message" (1-based).
Result<CheaderResult> parseCHeader(std::string_view text, TypeFactory& tf,
                                   const ParseOptions& options = {});

// Register the canonical freestanding typedefs (stdint.h widths,
// stddef.h size_t/ptrdiff_t, intptr_t/uintptr_t, intmax_t/uintmax_t,
// wchar_t-sized types are NOT included — wchar_t is a keyword in C++)
// into `tf`. Idempotent (TypeFactory interning dedups). This is the
// interim replacement for prebuilt ".retypes" archives.
void seedStandardCTypedefs(TypeFactory& tf);

}  // namespace dc
