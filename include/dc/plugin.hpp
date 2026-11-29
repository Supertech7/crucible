#pragma once

// Versioned C-ABI plugin interface (BUILD_PLAN Phase 7, plugin SDK v1+v2).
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
//     * a v2 plugin (api_version == 2) receives version == 2 and may
//       call the mutation callbacks appended at the end of the table.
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
// Declared but NOT live:
//   * DC_PLUGIN_CAP_ARCH_BACKEND — custom arch backends need C
//     representations of Insn/LiftedInsn to bridge into IArchBackend;
//     the adapter is deferred. register_arch_backend() always returns
//     DC_PLUGIN_ERR_UNSUPPORTED (the dc_arch_backend_v1 struct is
//     already ABI-frozen for a later version).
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

#define DC_PLUGIN_ABI_VERSION 1u   // struct-layout version (unchanged in v2:
                                   // dc_host_api grew only by appending)
#define DC_PLUGIN_API_VERSION 2u   // host-callback semantics version
#define DC_HOST_API_VERSION  2u    // dc_host_api.version value (host max)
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

#include "dc/result.hpp"

namespace dc {

class ScriptContext;  // dc/script.hpp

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

    // Runs every registered plugin pass against `view`. Called by
    // ScriptContext::decompile() at the end of its pass chain; public so
    // embedders/tests can drive passes directly. API-v2 passes may call
    // the host mutation callbacks (add_comment/rename_function/set_type)
    // reentrantly from inside this call. Exceptions thrown by a
    // misbehaving plugin are swallowed (same rule as ScriptContext hooks).
    void runPasses(const dc_ir_view& view);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace dc

#endif  // __cplusplus
