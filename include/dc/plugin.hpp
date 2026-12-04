#pragma once

// Versioned C-ABI plugin interface (BUILD_PLAN Phase 7, plugin SDK v1+v5).
//
// Design rules:
//   * Everything crossing the DLL boundary is plain C: fixed-width
//     integers, fixed-size char buffers, opaque pointers, and function
//     pointers. NO C++ types (no std::string, no dc::Result, no dc::
//     ArchInfo) appear in the ABI section, so a plugin built with a
//     different CRT/compiler version still loads.
//   * The ABI and API versions are independent: `abi_version` versions
//     the STRUCT LAYOUTS in this header (bump on any field change);
//     `api_version` versions the host callback table's semantics. A host
//     accepts abi_version == DC_PLUGIN_ABI_VERSION and
//     1 <= api_version <= DC_PLUGIN_API_VERSION.
//   * Plugins export three functions (see the DC_PLUGIN_*_SYM names
//     below): dc_plugin_get_desc / dc_plugin_init / dc_plugin_deinit.
//     init() receives a dc_host_api callback table; every host service
//     is reached through it.
//
// Version negotiation (v2): dc_plugin_desc::api_version declares the
// HIGHEST host API the plugin understands. The host validates it and
// serves dc_host_api.version = min(desc.api_version, host max), so:
//     * a v1 plugin (api_version == 1, compiled against the v1 header)
//       receives version == 1 and sees only the original 12 callbacks —
//       the v2 fields appended at the END of dc_host_api are simply
//       never touched (its struct type is smaller; the host's table is
//       heap-side and larger, which is safe because the plugin never
//       allocates or writes the table);
//     * a v3 plugin (api_version == 3) receives version == 3 and may
//       additionally register an arch backend through the appended
//       register_arch_backend_v2 callback — see "Arch backend bridge"
//       below;
//     * a v4 plugin (api_version == 4) receives version == 4 and may
//       additionally query recorded function signatures
//       (get_function_signature) and apply mutations in batches
//       (apply_mutations) — see "v4 additions" below;
//     * a v5 plugin (api_version == 5) receives version == 5 and may
//       additionally register per-function TRANSFORM hooks
//       (register_transform) and query recorded comments
//       (get_comment_count/get_comment) — see "v5 additions" below.
//
// Live capabilities:
//   * DC_PLUGIN_CAP_HOST_QUERY  — image info + function list queries.
//   * DC_PLUGIN_CAP_PASSES      — IR observer passes run at the end of
//     ScriptContext::decompile()'s pass chain (read-only dc_ir_view).
//     In API v2 passes additionally get STRUCTURED MUTATIONS through
//     host->add_comment / rename_function / set_type — see below.
//   * DC_PLUGIN_CAP_HOOKS       — event subscribers on the same
//     ScriptEvent channel as ScriptContext::registerHook.
//   * set_stat — per-plugin named counters the host exposes for tests
//     and UIs.
//
// v2 mutation model — structured edits, NOT raw IR rewriting:
//   dc_ir_view remains a counts-only snapshot; there is still no C
//   representation of dc::Function/BasicBlock/Stmt, so a pass cannot
//   rewrite IR. What it CAN do is annotate: the v2 callbacks forward to
//   the same ScriptContext/ReprojDb operations the CLI uses
//   (comment / rename / signature override), so pass-driven edits are
//   undoable, auditable, and event-emitting exactly like analyst edits.
//   Arbitrary IR mutation remains future work pending C IR reprs.
//
// Reentrancy rules:
//   * ScriptContext is single-threaded; ALL plugin callbacks (init,
//     pass, hook) run synchronously on the thread that called
//     loadPlugin()/decompile()/etc. A pass or hook may call any host
//     callback, including the v2 mutators — they are plain ScriptContext
//     calls.
//   * Mutators may fire ScriptEvents synchronously (rename ->
//     FunctionRenamed, set_type -> TypeChanged), which re-enters OTHER
//     plugins' hook subscribers — including this plugin's own. Hook
//     reentrancy is bounded only by plugin logic; keep callbacks cheap
//     and non-recursive.
//   * There is deliberately NO host callback that starts decompile() or
//     analyze(): a pass cannot recurse into the pass chain. Do not
//     assume pass order across plugins is stable beyond registration
//     order.
//   * set_type called from a pass takes effect for the CURRENT
//     decompile: type overrides are applied at emission, after the pass
//     chain runs.
//   * A plugin must NOT call host callbacks from dc_plugin_deinit (the
//     ScriptContext may already be tearing down) — unchanged from v1.
//
//   * DC_PLUGIN_CAP_ARCH_BACKEND — custom arch backends, live in API v3
//     through dc_host_api::register_arch_backend_v2 (the v1
//     register_arch_backend callback still always returns
//     DC_PLUGIN_ERR_UNSUPPORTED; its dc_arch_backend_v1 struct remains
//     ABI-frozen). See "Arch backend bridge (API v3)" below.
//
// Arch backend bridge (API v3) — decode/format/lift, bounded lift:
//   A plugin arch backend plugs into dc::IArchBackend through three
//   plugin-side callbacks and flat C descriptors:
//     * decode(pc, bytes, len) -> dc_plugin_insn (flat operand fields +
//       raw encoding bytes);
//     * format(insn) -> text into a caller buffer;
//     * lift(insn) -> dc_plugin_lift, a BOUNDED IR description the host
//       maps onto dc::Stmt/dc::Terminator (nop / assign-imm / assign-reg
//       / binop / jump / return / opaque-assign). There is still no C
//       representation of the dc::Expr tree, so arbitrary expression
//       lifting remains future work — a plugin that needs richer IR
//       cannot express it yet.
//   The host packs dc_plugin_insn losslessly into the dc::Insn carrier
//   (opcode -> funct3, aux -> funct7, imm's high 32 bits -> word,
//   rd/rs1/rs2/imm-lo/length direct) so the Insn-based IArchBackend
//   hooks round-trip every field. formatDecoded/liftDecoded additionally
//   see the consumed raw bytes.
//   archInfo() is served from an optional dc_plugin_arch descriptor
//   (register file + calling convention as flat arrays); without one
//   the backend gets a minimal ArchInfo (name + addrBits only).
//   LIFETIME: the backend registry (dc::registerArchBackend) has NO
//   unregister. The host keeps the adapter alive after unload as a
//   tombstone — every method then fails cleanly instead of calling
//   into freed plugin code — until another backend claims the same
//   arch_id slot. Plugins should treat arch_id 7..15 as theirs
//   (0/1 are hardcoded RV32/RV64; 3/5 are claimed by dc_x86/dc_arm).
//   unregister_arch_backend does not exist yet; see plugin.cpp.
//
// v4 additions (API v4) — signature query + batch mutations:
//   * get_function_signature (DC_PLUGIN_CAP_SIGNATURE_QUERY): read-only
//     query for the RECORDED signature override the emitter will honor
//     for a function — the raw set_type typestr for session overrides,
//     or the db-persisted retype/functions.proto signature rendered in
//     the same grammar. DC_PLUGIN_ERR_NOT_FOUND means no override is
//     recorded and the emitter will infer the signature during
//     emission. This is NOT the inferred signature (that requires the
//     full emit pipeline; there is still no cheap C repr of it).
//   * apply_mutations (DC_PLUGIN_CAP_BATCH_MUTATIONS): applies an array
//     of dc_plugin_mutation records (comment / rename / set_type) in
//     one call. Per-entry failures are reported in the results array
//     and do not abort the batch; every applied entry fires the same
//     ScriptEvents and persists through the same channels as the v2
//     single-shot callbacks — batch is a transport optimization, not a
//     semantic change.
//
// v5 additions (API v5) — transform annotations + comment queries:
//   * register_transform (DC_PLUGIN_CAP_TRANSFORMS): a per-function
//     TRANSFORM hook run by PluginManager::runPasses AFTER every
//     registered pass for the same function — the same serial,
//     single-threaded point passes already occupy (post built-in pass
//     chain, pre-emission). The hook cannot rewrite IR (there is still
//     no C representation of dc::Function) — it ANNOTATES: it returns
//     text the host attaches to that function's emitted output
//     (ScriptContext::decompile prepends one `/* plugin: ... */` line
//     per annotation, keeping EmitDocument span offsets valid). This
//     is deliberately NOT a callback inside emitProgram: emitProgram's
//     --jobs pool parallelizes per-function Emitter construction, and
//     plugin code must never run on those workers — transforms stay on
//     the serialized runPasses path, so they are thread-safe by
//     construction. Hosts that drive emission themselves (the CLI
//     PluginBridge) execute transform callbacks for their side effects
//     but do not yet render the returned annotations.
//   * get_comment_count/get_comment (DC_PLUGIN_CAP_COMMENT_QUERY):
//     read-only queries over the attached project's recorded comments
//     (ReprojDb::commentsAt) — count plus indexed fetch with the same
//     buf/out_len string protocol as get_function_signature. Without
//     a database both return DC_PLUGIN_ERR_UNSUPPORTED.
//
// Thread-safety: like ScriptContext, PluginManager is NOT internally
// synchronized. All load/unload/pass/hook traffic must be serialized by
// the caller. Plugin deinit runs during unload BEFORE FreeLibrary; a
// plugin must not call back into the host from dc_plugin_deinit (the
// ScriptContext may already be tearing down).
//
// Memory: strings cross the boundary as const char* valid only for the
// duration of the call UNLESS allocated via host->alloc (free with
// host->free — never the plugin CRT's free, which may differ).

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- versioning ---------------------------------------------------------

#define DC_PLUGIN_ABI_VERSION 1u   // struct-layout version (unchanged:
                                   // dc_host_api grew only by appending)
#define DC_PLUGIN_API_VERSION 5u   // host-callback semantics version
#define DC_HOST_API_VERSION  5u    // dc_host_api.version value (host max)
#define DC_IR_VIEW_VERSION   1u    // dc_ir_view.version value
#define DC_IMAGE_INFO_VERSION 1u   // dc_image_info.version value

// Export macro for plugin entry points (decorates declarations).
#if defined(_WIN32)
#define DC_PLUGIN_EXPORT __declspec(dllexport)
#else
#define DC_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

// ---- status codes --------------------------------------------------------

// Return code for dc_plugin_init and every dc_host_api callback.
typedef enum dc_plugin_status : int32_t {
    DC_PLUGIN_OK = 0,
    DC_PLUGIN_ERR_GENERIC = -1,        // unspecified failure
    DC_PLUGIN_ERR_LOAD_FAILED = -2,    // file missing / LoadLibrary failed
    DC_PLUGIN_ERR_NO_DESCRIPTOR = -3,  // dc_plugin_get_desc missing/bad
    DC_PLUGIN_ERR_ABI_MISMATCH = -4,   // abi_version != DC_PLUGIN_ABI_VERSION
    DC_PLUGIN_ERR_API_MISMATCH = -5,   // api_version out of range
    DC_PLUGIN_ERR_INIT_FAILED = -6,    // dc_plugin_init returned nonzero
    DC_PLUGIN_ERR_UNSUPPORTED = -7,    // capability declared, host can't serve
    DC_PLUGIN_ERR_BAD_ARGUMENT = -8,   // null/invalid argument
    DC_PLUGIN_ERR_NOT_FOUND = -9,      // unknown plugin/registration id
} dc_plugin_status;

// ---- descriptor ----------------------------------------------------------

// Capability bits for dc_plugin_desc::capabilities. Informational in v1 —
// the host serves whatever the plugin actually registers; a plugin SHOULD
// set the bits it uses so hosts can feature-detect.
#define DC_PLUGIN_CAP_HOST_QUERY    0x01u
#define DC_PLUGIN_CAP_PASSES        0x02u
#define DC_PLUGIN_CAP_HOOKS         0x04u
#define DC_PLUGIN_CAP_ARCH_BACKEND  0x08u
#define DC_PLUGIN_CAP_SIGNATURE_QUERY 0x10u   // v4: get_function_signature
#define DC_PLUGIN_CAP_BATCH_MUTATIONS 0x20u   // v4: apply_mutations
#define DC_PLUGIN_CAP_TRANSFORMS     0x40u    // v5: register_transform
#define DC_PLUGIN_CAP_COMMENT_QUERY  0x80u    // v5: get_comment_*

// Returned (as a pointer to static storage) by dc_plugin_get_desc.
// `name`/`version` must point at string literals or otherwise static
// storage — the host reads them after init and may keep the pointer.
typedef struct dc_plugin_desc {
    uint32_t abi_version;    // must equal DC_PLUGIN_ABI_VERSION
    uint32_t api_version;    // highest host API the plugin understands
    const char* name;        // e.g. "dc-test-plugin"
    const char* version;     // plugin's own version string
    uint32_t capabilities;   // DC_PLUGIN_CAP_* bitmask
} dc_plugin_desc;

// ---- events (mirror dc::ScriptEvent) --------------------------------------

typedef enum dc_plugin_event : uint32_t {
    DC_EVENT_FUNCTION_DECOMPILED = 0,  // decompile() finished
    DC_EVENT_FUNCTION_RENAMED = 1,     // rename() committed
    DC_EVENT_ANALYSIS_FINISHED = 2,    // analyze() completed
    DC_EVENT_TYPE_CHANGED = 3,         // setType() committed
} dc_plugin_event;

// ---- query records ---------------------------------------------------------

// Image-level info for dc_host_api::get_image_info.
typedef struct dc_image_info {
    uint32_t version;        // DC_IMAGE_INFO_VERSION
    uint32_t arch_id;        // dc::ArchId numeric value
    uint64_t image_base;     // BinaryImage::imageBase()
    uint64_t entry;          // primary entry point (0 = none)
    uint64_t segment_count;  // loaded segments
    char arch_name[32];      // ArchInfo::name, NUL-terminated, truncated ok
} dc_image_info;

// One function row for dc_host_api::get_function. `name` is a fixed
// inline buffer (no pointer lifetime issues); longer names truncate.
typedef struct dc_function_info {
    uint64_t addr;
    uint64_t size;           // symbol extent; 0 = unknown
    char name[128];
} dc_function_info;

// Read-only IR summary handed to registered passes at the end of
// ScriptContext::decompile()'s pass chain (after all built-in transforms,
// before emission). OBSERVER-ONLY: the plugin cannot mutate the IR
// through this struct — there is no C representation of dc::Function.
// API-v2 hosts additionally expose structured mutations (add_comment /
// rename_function / set_type) so passes can annotate what they observed;
// arbitrary IR mutation remains deferred to a later ABI version.
typedef struct dc_ir_view {
    uint32_t version;        // DC_IR_VIEW_VERSION
    uint32_t arch_id;        // dc::ArchId numeric value
    uint64_t func_addr;
    uint64_t func_size;
    const char* func_name;   // dc::Function::name — valid for the call only
    uint64_t block_count;
    uint64_t stmt_count;     // total Stmt count across all blocks
    uint64_t term_count;     // == block_count (one terminator per block)
    uint64_t reserved[8];    // must be zero; ABI growth room
} dc_ir_view;

// Reserved ABI shape for custom arch backends (v2). v1 hosts always
// reject registration with DC_PLUGIN_ERR_UNSUPPORTED — see header notes.
#define DC_ARCH_BACKEND_V1_VERSION 1u
typedef struct dc_arch_backend_v1 {
    uint32_t version;        // DC_ARCH_BACKEND_V1_VERSION
    const char* name;        // arch tag, e.g. "mips"
    uint32_t arch_id;        // dc::ArchId numeric value
    uint32_t max_insn_bytes;
    uint64_t reserved[8];
} dc_arch_backend_v1;

// ---- arch backend bridge (API v3) ------------------------------------------
//
struct dc_host_api;  // defined below; callbacks receive it like pass fns

// Flat C descriptors the host adapts into dc::IArchBackend. All strings
// are NUL-terminated fixed buffers or call-scoped const char*; all
// integers are fixed-width. Ownership: every struct is READ by the host
// during the registering call (dc_arch_backend_v2 / dc_plugin_arch) or
// during the plugin's own callback — the host never retains pointers
// into plugin memory beyond the callback.

#define DC_PLUGIN_INSN_VERSION  1u
#define DC_PLUGIN_LIFT_VERSION  1u
#define DC_PLUGIN_ARCH_VERSION  1u
#define DC_ARCH_BACKEND_V2_VERSION 1u

#define DC_PLUGIN_MAX_REGS        64u   // register-file entries
#define DC_PLUGIN_MAX_ARG_REGS    16u   // int/fp argument sequences
#define DC_PLUGIN_MAX_SAVED_REGS  64u   // caller/callee-saved + scratch
#define DC_PLUGIN_INSN_RAW        16u   // raw encoding bytes carried
#define DC_PLUGIN_NAME_LEN        32u   // arch/backend display name

// One decoded instruction, plugin -> host. Field semantics are
// plugin-defined EXCEPT the carrier contract: the host packs this into
// dc::Insn losslessly (opcode->funct3, aux->funct7, imm hi/lo ->
// word/imm, rd/rs1/rs2/length/pc direct) and unpacks it again for the
// format/lift callbacks, so every field must round-trip.
typedef struct dc_plugin_insn {
    uint32_t version;        // DC_PLUGIN_INSN_VERSION
    uint32_t opcode;         // plugin opcode id
    uint64_t pc;             // instruction address
    int64_t  imm;            // primary immediate / payload (full 64 bits)
    uint32_t rd;             // destination register id (plugin numbering)
    uint32_t rs1;
    uint32_t rs2;
    uint32_t aux;            // generic second operand field (funct7/flags)
    uint32_t length;         // bytes consumed; 1..max_insn_bytes
    uint8_t  raw[DC_PLUGIN_INSN_RAW];  // encoding bytes, zero-padded
    uint64_t reserved[4];    // must be zero; ABI growth room
} dc_plugin_insn;

// Bounded lift description, plugin -> host. The host maps `kind` onto a
// dc::LiftedInsn (stmts + terminator); anything not expressible here is
// future work (no C dc::Expr tree exists).
typedef enum dc_plugin_lift_kind : uint32_t {
    DC_PLIFT_NOP = 0,         // no statements; Fall terminator
    DC_PLIFT_ASSIGN_IMM,      // dst = imm
    DC_PLIFT_ASSIGN_REG,      // dst = src1 (register id)
    DC_PLIFT_BINOP,           // dst = src1 <binop> (imm | src2 when
                              //   flags & DC_PLIFT_BINOP_REG_SRC2)
    DC_PLIFT_JUMP,            // terminator Jump -> target
    DC_PLIFT_RETURN,          // terminator Return (ret_sel picks value)
    DC_PLIFT_OPAQUE,          // dst = <opaque expr> — honest "unknown"
                              //   marker for undecodable semantics
} dc_plugin_lift_kind;

// dc_plugin_lift::flags bit: BINOP's right operand is Reg(src2) instead
// of Imm(imm).
#define DC_PLIFT_BINOP_REG_SRC2 0x01u

// Return-value selector for DC_PLIFT_RETURN.
#define DC_PLIFT_RET_NONE 0u   // bare `return`
#define DC_PLIFT_RET_IMM  1u   // return imm
#define DC_PLIFT_RET_REG  2u   // return src1 (register id)

// Binary operators the host can express as dc::BinOp. Ordered to match
// nothing host-side — the host maps each explicitly; unknown values
// degrade to DC_PLIFT_OPAQUE.
typedef enum dc_plugin_binop : uint32_t {
    DC_BINOP_ADD = 0, DC_BINOP_SUB, DC_BINOP_MUL,
    DC_BINOP_AND, DC_BINOP_OR, DC_BINOP_XOR,
    DC_BINOP_SHL, DC_BINOP_SHR, DC_BINOP_SAR,
    DC_BINOP_EQ, DC_BINOP_NE, DC_BINOP_LT, DC_BINOP_LE,
    DC_BINOP_GT, DC_BINOP_GE,
    DC_BINOP_LTU, DC_BINOP_LEU, DC_BINOP_GTU, DC_BINOP_GEU,
} dc_plugin_binop;

typedef struct dc_plugin_lift {
    uint32_t version;        // DC_PLUGIN_LIFT_VERSION
    uint32_t kind;           // dc_plugin_lift_kind
    uint32_t binop;          // dc_plugin_binop (kind == DC_PLIFT_BINOP)
    uint32_t dst;            // destination register id
    uint32_t src1;           // source reg / value selector
    uint32_t src2;           // second source reg (BINOP reg form)
    uint32_t ret_sel;        // DC_PLIFT_RET_* (kind == DC_PLIFT_RETURN)
    uint32_t flags;          // DC_PLIFT_* bits
    int64_t  imm;
    uint64_t target;         // absolute branch target (DC_PLIFT_JUMP)
    uint64_t reserved[4];    // must be zero
} dc_plugin_lift;

// One architectural register for dc_plugin_arch::regs.
typedef struct dc_plugin_reg {
    uint32_t id;             // register id in the plugin's numbering
    uint32_t is_fp;          // nonzero = FP/SIMD file
    char     name[16];       // ABI spelling, NUL-terminated
    uint32_t reserved;       // must be zero
} dc_plugin_reg;

// Optional ArchInfo descriptor: register file + calling convention as
// flat arrays. Read ONCE at registration; the host converts it into a
// dc::ArchInfo. All counts are clamped to the array bounds — excess
// entries are ignored (not an error).
typedef struct dc_plugin_arch {
    uint32_t version;        // DC_PLUGIN_ARCH_VERSION
    uint32_t arch_id;        // dc::ArchId value (must match backend's)
    uint32_t addr_bits;      // address width: 32 or 64 (0 -> 64)
    char     name[DC_PLUGIN_NAME_LEN];  // arch tag, e.g. "toy-isa"
    uint32_t reg_count;      // <= DC_PLUGIN_MAX_REGS
    dc_plugin_reg regs[DC_PLUGIN_MAX_REGS];
    // Calling convention (all counts may be 0).
    uint32_t int_arg_count;  // <= DC_PLUGIN_MAX_ARG_REGS
    uint32_t fp_arg_count;
    uint32_t int_arg_regs[DC_PLUGIN_MAX_ARG_REGS];
    uint32_t fp_arg_regs[DC_PLUGIN_MAX_ARG_REGS];
    uint32_t ret_reg;
    uint32_t fp_ret_reg;
    uint32_t stack_pointer;
    uint32_t frame_pointer;
    uint32_t link_register;
    uint32_t zero_reg;
    uint32_t int_reg_count;  // architectural int regs (0 = unspecified)
    uint32_t fp_reg_count;
    uint32_t caller_saved_count;   // <= DC_PLUGIN_MAX_SAVED_REGS
    uint32_t callee_saved_count;
    uint32_t scratch_count;
    uint32_t caller_saved[DC_PLUGIN_MAX_SAVED_REGS];
    uint32_t callee_saved[DC_PLUGIN_MAX_SAVED_REGS];
    uint32_t scratch_regs[DC_PLUGIN_MAX_SAVED_REGS];
    uint32_t variadic;       // nonzero = callee may use a varargs area
    uint32_t reserved[8];    // must be zero
} dc_plugin_arch;

// Backend registration record for dc_host_api::register_arch_backend_v2.
// `decode` is REQUIRED; `format`/`lift` may be NULL (the host then
// synthesizes a placeholder disassembly / NOP-fallthrough lift).
// Callbacks receive the plugin's dc_host_api (same table as init) plus
// `user` (this struct's user field). Strings/structs are valid for the
// duration of the call only.
typedef struct dc_arch_backend_v2 {
    uint32_t version;        // DC_ARCH_BACKEND_V2_VERSION
    const char* name;        // backend display name (call-scoped)
    uint32_t arch_id;        // dc::ArchId value to claim: 7..15 only
                             // (0/1 hardcoded RV32/RV64; 3/5 taken by
                             // dc_x86/dc_arm; 2/4/6 reserved)
    uint32_t max_insn_bytes; // decode() window cap, 1..64
    uint32_t min_insn_bytes; // smallest insn, >=1 (0 -> host uses 1)
    const dc_plugin_arch* arch;  // optional ArchInfo descriptor
    void* user;              // opaque plugin data -> callbacks
    int32_t (*decode)(struct dc_host_api* host, void* user,
                      uint64_t pc, const uint8_t* bytes,
                      uint32_t len, dc_plugin_insn* out);
    int32_t (*format)(struct dc_host_api* host, void* user,
                      const dc_plugin_insn* insn,
                      char* buf, uint32_t buflen);
    int32_t (*lift)(struct dc_host_api* host, void* user,
                    const dc_plugin_insn* insn, dc_plugin_lift* out);
    uint64_t reserved[8];    // must be zero; ABI growth room
} dc_arch_backend_v2;

// ---- v4: signature query + batch mutations -------------------------------
//
// dc_plugin_mutation is one entry of the apply_mutations batch. `kind`
// selects which v2 mutation channel the entry routes to; `addr` is the
// target (comment/rename hit the function or address directly, set_type
// resolves name-or-address like ScriptContext::setType — a numeric
// spelling hits the address path). `aux` carries the comment-kind
// selector (DC_COMMENT_*) for DC_PL_MUT_COMMENT and must be 0 for the
// other kinds. `text` is the NUL-terminated payload: comment text /
// new function name / signature typestr (the set_type grammar:
// "void" | "TYPE" | "TYPE(p0,...)", "..." = variadic). Strings are
// valid for the duration of the apply_mutations call only.
typedef enum dc_plugin_mutation_kind : uint32_t {
    DC_PL_MUT_COMMENT = 0,   // add_comment(addr, aux, text)
    DC_PL_MUT_RENAME = 1,    // rename_function(addr, text)
    DC_PL_MUT_SET_TYPE = 2,  // set_type(addr, text)
} dc_plugin_mutation_kind;

#define DC_PLUGIN_MUTATION_VERSION 1u

typedef struct dc_plugin_mutation {
    uint32_t version;        // DC_PLUGIN_MUTATION_VERSION
    uint32_t kind;           // dc_plugin_mutation_kind
    uint64_t addr;           // target address
    uint32_t aux;            // DC_COMMENT_* kind (DC_PL_MUT_COMMENT only)
    const char* text;        // payload, NUL-terminated, call-scoped
    uint64_t reserved[4];    // must be zero; ABI growth room
} dc_plugin_mutation;

// ---- callback signatures ---------------------------------------------------

struct dc_host_api;

// IR observer pass. `user` is the pass_user given at register_pass;
// `host` is the plugin's dc_host_api (its ->user field identifies the
// plugin for host services like set_stat).
typedef void (*dc_pass_fn)(struct dc_host_api* host, void* user,
                           const dc_ir_view* view);

// Event subscriber. `detail` is a NUL-terminated human-readable payload
// (function name, signature, analysis summary) valid for the call only.
typedef void (*dc_hook_fn)(struct dc_host_api* host, void* user,
                           uint32_t event, uint64_t addr,
                           const char* detail);

// Per-function transform hook (API v5, see "v5 additions" above).
// Registered via dc_host_api::register_transform; invoked by
// PluginManager::runPasses once per function AFTER all registered
// passes, on the same serialized thread. `user` is the transform_user
// given at registration; `view` is the same dc_ir_view the passes saw.
//
// The hook ANNOTATES rather than rewrites: it returns NUL-terminated
// text the host attaches to the function's emitted output
// (ScriptContext::decompile prepends `/* plugin: ... */` lines). There
// is still no C representation of dc::Function, so IR mutation remains
// impossible.
//
// String protocol (same convention as get_function_signature):
//   * First call probe: buf == NULL, buflen == 0, *out_len preset 0.
//     On DC_PLUGIN_OK the hook sets *out_len to the annotation length
//     in bytes EXCLUDING the NUL (0 = no annotation for this function).
//   * Second call: host supplies a buffer of *out_len + 1 bytes; the
//     hook writes at most buflen - 1 chars plus NUL and reports the
//     FULL length in *out_len again (values > buflen - 1 mean the text
//     was truncated — hosts may re-query larger or accept truncation;
//     PluginManager accepts the truncated text).
// Return DC_PLUGIN_OK (annotation optional), or any dc_plugin_status
// error to skip annotation (the error is logged host-side, not fatal).
// Annotations longer than the host cap (64 KiB) are dropped.
typedef int32_t (*dc_transform_fn)(struct dc_host_api* host, void* user,
                                   const dc_ir_view* view,
                                   char* buf, uint32_t buflen,
                                   uint32_t* out_len);

// Comment kinds for dc_host_api::add_comment. Mirrors the dc::kComment*
// constants in dc/db.hpp; duplicated here so this header stays
// dependency-free (pure C, no dc headers).
#define DC_COMMENT_PRE 0u
#define DC_COMMENT_POST 1u
#define DC_COMMENT_EOL 2u
#define DC_COMMENT_REPEATABLE 3u
#define DC_COMMENT_FUNCTION_HEADER 4u
#define DC_COMMENT_KIND_MAX DC_COMMENT_FUNCTION_HEADER

// ---- host callback table ---------------------------------------------------

// Filled by the host and handed to dc_plugin_init. `version` is the
// NEGOTIATED API version: min(dc_plugin_desc::api_version,
// DC_HOST_API_VERSION) — 1 for v1 plugins, 2 when the plugin declared
// api_version >= 2. `user` is an opaque host-side token the plugin
// must pass back as the first argument of every callback. All callbacks
// up to the negotiated version are required (non-NULL).
typedef struct dc_host_api {
    uint32_t version;        // DC_HOST_API_VERSION
    void* user;              // opaque host token — pass to every callback

    // Logging. level: 0=debug 1=info 2=warning 3=error. Host prefixes
    // with the plugin name; never blocks.
    void (*log)(void* user, int32_t level, const char* message);

    // ---- queries (DC_PLUGIN_CAP_HOST_QUERY) ------------------------------
    // get_image_info fills *out (version field set by host).
    int32_t (*get_image_info)(void* user, dc_image_info* out);
    // Function count + indexed lookup over ScriptContext::functions().
    // Returns DC_PLUGIN_ERR_BAD_ARGUMENT when index >= count.
    int32_t (*get_function_count)(void* user, uint64_t* count);
    int32_t (*get_function)(void* user, uint64_t index,
                            dc_function_info* out);

    // ---- IR passes (DC_PLUGIN_CAP_PASSES) ---------------------------------
    // Registers an observer pass run at the end of every decompile().
    // Returns a registration id (>0) or 0 on failure.
    uint64_t (*register_pass)(void* user, const char* name,
                              dc_pass_fn fn, void* pass_user);
    int32_t (*unregister_pass)(void* user, uint64_t id);

    // ---- event hooks (DC_PLUGIN_CAP_HOOKS) --------------------------------
    // Subscribes to a dc_plugin_event; returns a subscription id (>0).
    uint64_t (*subscribe_hook)(void* user, uint32_t event,
                               dc_hook_fn fn, void* hook_user);
    int32_t (*unsubscribe_hook)(void* user, uint64_t id);

    // ---- arch backends (DC_PLUGIN_CAP_ARCH_BACKEND) -----------------------
    // v1: always returns DC_PLUGIN_ERR_UNSUPPORTED (see header notes).
    int32_t (*register_arch_backend)(void* user,
                                     const dc_arch_backend_v1* backend);

    // ---- misc --------------------------------------------------------------
    // Records a named 64-bit stat for this plugin (overwrites). Tests and
    // UIs read stats back through PluginManager::stat / pluginStat().
    void (*set_stat)(void* user, const char* name, uint64_t value);
    // Host-CRT allocation for memory that crosses the boundary (e.g.
    // strings the host must outlive the call). ALWAYS pair with host->free.
    void* (*alloc)(void* user, size_t size);
    void (*free)(void* user, void* ptr);

    // ---- v2: structured analyst mutations (api.version >= 2 only) --------
    //
    // These are the v2 mutation channel: NOT raw IR rewriting (impossible
    // — dc_ir_view is counts-only) but the same ScriptContext/ReprojDb
    // edits the CLI performs, so they are undoable/auditable and fire
    // the matching ScriptEvents. Safe to call from pass AND hook
    // callbacks; see the reentrancy rules in the header comment.
    //
    // add_comment: upserts a comment at `addr`. `kind` is a DC_COMMENT_*
    // value; `text` is NUL-terminated (may be empty, not NULL).
    // Requires an attached project database — returns
    // DC_PLUGIN_ERR_UNSUPPORTED when the context has none.
    // rename_function: renames the function at `addr` (session override
    // plus db symbol row when a database is attached). Fires
    // DC_EVENT_FUNCTION_RENAMED. `name` must be a valid C identifier
    // the emitter accepts; empty/NULL -> DC_PLUGIN_ERR_BAD_ARGUMENT.
    // set_type: applies an emitter signature override to the function
    // containing `addr`. `typestr` grammar mirrors ScriptContext::setType
    // ("void" | "TYPE" | "TYPE(p0,...)", "..." = variadic). Fires
    // DC_EVENT_TYPE_CHANGED; when called during a pass it affects the
    // CURRENT decompile's emission (overrides are read after the pass
    // chain). Works without a database (session override only).
    //
    // All three return DC_PLUGIN_OK or a dc_plugin_status error code.
    int32_t (*add_comment)(void* user, uint64_t addr, uint32_t kind,
                           const char* text);
    int32_t (*rename_function)(void* user, uint64_t addr,
                               const char* name);
    int32_t (*set_type)(void* user, uint64_t addr,
                        const char* typestr);

    // ---- v3: arch backends (api.version >= 3 only) ----------------------
    //
    // Registers a plugin-provided dc::IArchBackend bridge (see the
    // dc_arch_backend_v2/dc_plugin_insn/dc_plugin_lift/dc_plugin_arch
    // types above). The backend serves decode/format/lift through the
    // plugin's callbacks; archInfo() comes from the optional
    // dc_plugin_arch descriptor. arch_id must be in [7,15]: 0/1 are
    // hardwired RV32/RV64 in backendFor(), 3/5 are claimed by dc_x86/
    // dc_arm self-registration, 2/4/6 are reserved for planned backends.
    // Registration is LAST-WINS per arch_id slot and there is NO
    // unregister: on plugin unload the host tombstones the adapter (its
    // methods then fail cleanly) until another backend claims the slot.
    // Returns DC_PLUGIN_OK or a dc_plugin_status error.
    int32_t (*register_arch_backend_v2)(void* user,
                                        const dc_arch_backend_v2* backend);

    // ---- v4: signature query + batch mutations (api.version >= 4 only) --
    //
    // get_function_signature: read-only query for the RECORDED signature
    // override the emitter will honor for the function at `addr`
    // (session set_type typestr, or the db-persisted retype /
    // functions.proto signature rendered in the set_type grammar). On
    // success the NUL-terminated string is written into `buf` (truncated
    // to buflen-1 chars when too small) and `out_len` receives the FULL
    // length in bytes excluding the NUL — compare against buflen-1 to
    // detect truncation and re-query with a bigger buffer. `buf` may be
    // NULL when only the length is wanted (out_len still set). Returns
    // DC_PLUGIN_ERR_NOT_FOUND when no override is recorded — the
    // emitter will infer the signature during emission — and
    // DC_PLUGIN_ERR_BAD_ARGUMENT for bad arguments. NOT_FOUND is not an
    // error: absence of an override is normal.
    //
    // apply_mutations: applies `count` dc_plugin_mutation records in
    // order. Each entry is validated and applied independently: a
    // failing entry does NOT abort the batch — its slot in `results`
    // (when non-NULL, caller-allocated, count entries) receives the
    // dc_plugin_status code while the rest still apply. Returns
    // DC_PLUGIN_OK when the call itself was well-formed (count may be
    // 0), DC_PLUGIN_ERR_BAD_ARGUMENT for a NULL muts array with
    // count > 0 or a missing context. Entries with a bad
    // version/kind or NULL text where
    // required report DC_PLUGIN_ERR_BAD_ARGUMENT in their results slot.
    // Applied mutations fire the same ScriptEvents and persist through
    // the same channels (session overrides, db retype/symbols when a
    // database is attached) as the v2 single-shot callbacks — see the
    // reentrancy rules above; safe from pass and hook callbacks.
    int32_t (*get_function_signature)(void* user, uint64_t addr,
                                      char* buf, uint32_t buflen,
                                      uint32_t* out_len);
    int32_t (*apply_mutations)(void* user,
                               const dc_plugin_mutation* muts,
                               uint64_t count, int32_t* results);

    // ---- v5: transform annotations + comment queries (api >= 5) ------
    //
    // register_transform: registers a per-function transform hook (see
    // dc_transform_fn above). Returns a registration id (>0) or 0.
    // Hooks run inside PluginManager::runPasses AFTER every pass for
    // the same function — serial, on the calling thread, never inside
    // emitProgram's --jobs worker pool. Returned annotation text is
    // collected per function and exposed to hosts through
    // PluginManager::emitAnnotations(); ScriptContext::decompile()
    // renders each as a `/* plugin: ... */` line above the function.
    // unregister_transform removes a registration (0 on success codes
    // mirror unregister_pass: DC_PLUGIN_OK / DC_PLUGIN_ERR_NOT_FOUND).
    uint64_t (*register_transform)(void* user, const char* name,
                                   dc_transform_fn fn, void* transform_user);
    int32_t (*unregister_transform)(void* user, uint64_t id);
    //
    // get_comment_count: number of recorded comments at `addr` in the
    // attached project database (ReprojDb::commentsAt ordering).
    // Returns DC_PLUGIN_ERR_UNSUPPORTED without a database,
    // DC_PLUGIN_ERR_BAD_ARGUMENT for bad arguments.
    // get_comment: fetches comment `index` (0-based, same order as
    // get_comment_count) at `addr`. On success `*kind` receives the
    // DC_COMMENT_* selector and the text follows the
    // get_function_signature string protocol (buf may be NULL to query
    // length via out_len; truncation detectable via out_len > buflen-1).
    // Returns DC_PLUGIN_ERR_NOT_FOUND when index >= count (or no
    // comments exist at addr), DC_PLUGIN_ERR_UNSUPPORTED without a db.
    int32_t (*get_comment_count)(void* user, uint64_t addr,
                                 uint64_t* count);
    int32_t (*get_comment)(void* user, uint64_t addr, uint64_t index,
                           uint32_t* kind, char* buf, uint32_t buflen,
                           uint32_t* out_len);
} dc_host_api;

// ---- plugin entry points ----------------------------------------------------
//
// A plugin DLL exports these three symbols (names are the contract):
//
//   const dc_plugin_desc* dc_plugin_get_desc(void);
//   int32_t dc_plugin_init(dc_host_api* host);   // return DC_PLUGIN_OK
//   void    dc_plugin_deinit(void);              // optional; may be absent
//
// The host calls get_desc BEFORE init to validate versions, then init
// exactly once. deinit (when present) is called on unload before the DLL
// is freed. A plugin should keep init cheap and defer real work to the
// callbacks it registers.

#define DC_PLUGIN_GET_DESC_SYM "dc_plugin_get_desc"
#define DC_PLUGIN_INIT_SYM     "dc_plugin_init"
#define DC_PLUGIN_DEINIT_SYM   "dc_plugin_deinit"

typedef const dc_plugin_desc* (*dc_plugin_get_desc_fn)(void);
typedef int32_t (*dc_plugin_init_fn)(dc_host_api* host);
typedef void (*dc_plugin_deinit_fn)(void);

#ifdef __cplusplus
}  // extern "C"

#include <memory>
#include <string>
#include <vector>

#include "dc/result.hpp"

namespace dc {

class ScriptContext;  // dc/script.hpp

// One annotation returned by a v5 transform hook during the most recent
// PluginManager::runPasses() call, keyed by the function address the
// dc_ir_view described. `plugin` is the registering plugin's name,
// `text` the plugin-supplied payload (single-line sanitized by the
// renderer). Collected for host-side rendering — ScriptContext::
// decompile() prepends `/* plugin: text */` lines; see plugin.hpp's
// "v5 additions" notes for the emitProgram/--jobs threading rationale.
struct PluginEmitAnnotation {
    std::string plugin;
    std::string text;
};

// PluginManager — the host side of the C ABI above. Owns loaded plugin
// DLLs, the per-plugin dc_host_api tables, and the registries that
// ScriptContext consults (IR passes run inside decompile(); hook
// subscribers ride the ScriptEvent channel).
//
// Lifetime/thread-safety: bind() must be called (ScriptContext does it
// automatically) before load() so host services have a context. NOT
// internally synchronized — serialize load/unload/decompile like the
// rest of ScriptContext. Non-copyable, non-movable: plugin callbacks hold
// pointers into the manager's records.
class PluginManager {
public:
    PluginManager();
    ~PluginManager();   // unloadAll()
    PluginManager(const PluginManager&) = delete;
    PluginManager& operator=(const PluginManager&) = delete;
    PluginManager(PluginManager&&) = delete;
    PluginManager& operator=(PluginManager&&) = delete;

    // Associates the manager with a ScriptContext for host services
    // (image/function queries, hook dispatch, decompile pass runs).
    // Plugins loaded while unbound still init, but host queries return
    // DC_PLUGIN_ERR_BAD_ARGUMENT and hooks/passes never fire.
    void bind(ScriptContext* ctx);
    ScriptContext* context() const;

    // Loads `path` (UTF-8), validates the descriptor (ABI/API versions),
    // calls dc_plugin_init with the host callback table, and tracks the
    // plugin. Returns the plugin id (>0) on success.
    Result<uint64_t> load(const std::string& path);
    // Calls dc_plugin_deinit (if exported), removes the plugin's hook
    // subscriptions and pass registrations, then FreeLibrary's the DLL.
    // Unknown id -> DC_PLUGIN_ERR_NOT_FOUND-flavored failure.
    Result<void> unload(uint64_t pluginId);
    Result<void> unloadAll();

    size_t size() const;  // number of loaded plugins

    // Reads a stat set by the plugin via dc_host_api::set_stat.
    bool stat(uint64_t pluginId, const char* name, uint64_t& value) const;

    // Runs every registered plugin pass against `view`, then every
    // registered v5 transform hook (API v5). Called by
    // ScriptContext::decompile() at the end of its pass chain and by
    // the CLI decompile pipelines (PluginBridge in src/cli) at the
    // equivalent pre-emission point — always serially on the calling
    // thread, never inside emitProgram's --jobs worker pool; public so
    // embedders/tests can drive passes directly. API-v2 passes may call
    // the host mutation callbacks (add_comment/rename_function/set_type)
    // reentrantly from inside this call. API-v5 transform hooks run
    // after ALL passes and may also call host callbacks; their returned
    // annotation text is collected per function — read it back with
    // emitAnnotations(func_addr) after this call returns (the map is
    // cleared at the start of each runPasses call, so it reflects only
    // the most recent function). Exceptions thrown by a misbehaving
    // plugin are swallowed (same rule as ScriptContext hooks).
    void runPasses(const dc_ir_view& view);

    // Annotations collected by the transform hooks during the most
    // recent runPasses() call for the function at `funcAddr` (empty
    // when none). Returned by value; order is plugin-registration
    // order, then transform-registration order within each plugin.
    std::vector<PluginEmitAnnotation> emitAnnotations(
        uint64_t funcAddr) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace dc

#endif  // __cplusplus
