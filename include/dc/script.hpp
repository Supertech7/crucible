#pragma once

// Scripting/plugin facade (Phase 7 first slice): a stable, host-side C++
// surface that exposes the decompiler engine to external scripts and
// plugins WITHOUT adding a Lua/Python dependency to libdc.
//
// ScriptContext owns a loaded BinaryImage + its ImageProgramView, an
// optional ReprojDb project database (the "reproj handle" — all analyst
// state: functions, symbols, xrefs, comments, patches, undo), and an
// Analyzer. Every mutating operation is a thin delegate onto the same
// dc_* APIs the CLI uses (ReprojDb::renameFunction/retype/patchBytes/
// makeCode/..., Analyzer::analyze, buildFunction + the IR pass chain +
// emitFunction), so behavior matches the command line by construction.
//
// Binding story: this header is the ABI a language binding wraps.
// bindings/python/ (nanobind, gated behind DC_BUILD_PYTHON) is the first
// consumer; a Lua binding would wrap the same class. No script VM lives
// in core — registerHook() gives plugins a minimal in-process event
// channel (function decompiled / renamed / analysis finished) until a
// real plugin manager lands.
//
// Thread-safety: like ReprojDb, ScriptContext is NOT internally
// synchronized. Callers serialize access (a future binding layer owns
// the GIL marshaling).
//
// Lifetime: ImageProgramView holds a reference to the BinaryImage, so
// ScriptContext is heap-stable only — it is movable (unique_ptr pimpl)
// but the Impl is never relocated while views exist.

#include "dc/db.hpp"
#include "dc/emit.hpp"  // TypeOverrides (typeOverrides() accessor)
#include "dc/image.hpp"
#include "dc/result.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// Options for ScriptContext::open().
struct ScriptOpenOptions {
    // Load a flat binary at this base address instead of format-sniffing
    // (mirrors --raw ADDR). Has no effect for openReproj().
    std::optional<Addr> rawBase;
    // Byte order for raw loads (mirrors BinaryImage::loadRawImage).
    ImageEndian endian = ImageEndian::Little;
    // Arch hint for raw loads.
    ArchId arch = ArchId::RV32;
};

// One row of ScriptContext::functions().
struct ScriptFunctionInfo {
    Addr addr = 0;
    std::string name;
    uint64_t size = 0;   // symbol extent; 0 = unknown/unanalyzed
};

// One search hit from ScriptContext::search().
struct ScriptSearchHit {
    Addr addr = 0;
    // Hex dump of the matched bytes plus a little context, for display.
    std::string bytes;
};

// One xref edge touching an address (see ScriptContext::xrefs).
struct ScriptXref {
    Addr from = 0;    // instruction address that produced the reference
    Addr to = 0;      // referenced address (0 = unresolved indirect call)
    uint8_t kind = 0; // db.hpp kXref* constant
    bool outgoing = false;  // true: from inside/near `addr`'s function;
                            // false: another function references `addr`
};

// Events delivered to hooks registered via registerHook(). The detail
// string carries a human-readable payload (function name for renames,
// error text for failed decompiles, transaction stats for analysis).
enum class ScriptEvent : uint8_t {
    FunctionDecompiled = 0,  // decompile() finished (detail = fn name,
                             // or "error: ..." on failure)
    FunctionRenamed = 1,     // rename() committed (detail = new name)
    AnalysisFinished = 2,    // analyze() completed (detail = report summary)
    TypeChanged = 3,         // setType() committed (detail = signature)
};

// Hook payload: (event, subject address, detail string). Subject is the
// function/symbol address the event concerns (0 when not addressable).
using ScriptHook =
    std::function<void(ScriptEvent event, Addr addr, const std::string& detail)>;

class ScriptContext {
public:
    ScriptContext() = default;
    ~ScriptContext();
    ScriptContext(const ScriptContext&) = delete;
    ScriptContext& operator=(const ScriptContext&) = delete;
    ScriptContext(ScriptContext&&) noexcept;
    ScriptContext& operator=(ScriptContext&&) noexcept;

    // ---- construction -------------------------------------------------
    // Loads `path` through BinaryImage::load() (ELF32/ELF64/PE/Mach-O/
    // IHex/SRec sniffing) or, when opts.rawBase is set, as a flat raw
    // image. The arch descriptor is resolved eagerly so unsupported
    // architectures fail here rather than mid-analysis.
    static Result<ScriptContext> open(const std::string& path,
                                      const ScriptOpenOptions& opts = {});
    // Wraps an already-loaded image (e.g. produced by a custom loader or
    // ReprojDb::toImage()). `label` is informational (diagnostics only).
    static Result<ScriptContext> fromImage(BinaryImage img,
                                           std::string label = {});
    // Same as fromImage() but skips the eager ArchInfo gate — for images
    // whose architecture resolves through the IArchBackend registry
    // rather than archById() (plugin arch ids 7..15, SLEIGH). The CLI
    // plugin bridge uses this so plugin services (queries, mutations,
    // hooks) work on every --image input; decompile() still fails
    // cleanly when the arch has no ArchInfo descriptor.
    static Result<ScriptContext> fromImageAnyArch(BinaryImage img,
                                                  std::string label = {});
    // Opens an existing .reproj database WITHOUT an image. Only db-backed
    // operations work (functions/xrefs/comments come from the database;
    // decompile/search need image bytes and fail cleanly). This is the
    // shape a "attach to project" plugin entry point takes.
    static Result<ScriptContext> openReproj(const std::string& path);

    // ---- image info ---------------------------------------------------
    const BinaryImage& image() const;
    const ProgramView& view() const;   // ImageProgramView over image()
    ArchId arch() const;
    Addr entry() const;
    const std::string& label() const;

    // ---- project database (.reproj) ----------------------------------
    // True once attachDb()/openReproj() succeeded.
    bool hasDb() const;
    ReprojDb* db();            // nullptr without a database
    const ReprojDb* db() const;
    // Opens (creating if absent) a .reproj at `path`, importing the image
    // on first use. Re-attaching to a database whose stored image
    // fingerprint matches is a no-op import (analyst edits preserved);
    // durable function renames/type overrides in that database are
    // synchronized into the session-visible query/emitter view. A
    // fingerprint mismatch is an error — same rule as --reproj.
    // `allowImport == false` attaches an EXISTING populated database
    // without ever importing (used by the CLI plugin bridge alongside
    // --db-decompile, whose own open already fingerprint-checked the
    // file): a stored fingerprint that mismatches is still an error,
    // but an absent fingerprint attaches as-is instead of triggering a
    // re-import that would clear image-derived tables.
    Result<void> attachDb(const std::string& path, bool allowImport = true);
    // Runs Analyzer::analyze() over the whole image into the database
    // (requires hasDb()). `jobs` > 1 enables the analyzer's worker pool;
    // output is identical either way. Fires AnalysisFinished on success.
    Result<void> analyze(unsigned jobs = 0);
    // Closes the database (flushes WAL). The context remains usable for
    // image-only queries; a later attachDb() reopens.
    Result<void> closeDb();

    // ---- queries ------------------------------------------------------
    // Defined function symbols (symbol table + discovered sweep on
    // stripped images), sorted by address, with rename() overrides
    // applied. Cheap; safe to call repeatedly.
    std::vector<ScriptFunctionInfo> functions() const;
    // Exact-start then containment lookup; falls back to unique
    // substring name match. Fails when nothing matches.
    Result<ScriptFunctionInfo> functionAt(Addr addr) const;
    Result<ScriptFunctionInfo> findFunction(const std::string& nameOrAddr) const;

    // Masked-hex byte search ("DE AD ?? EF", '?' wildcards a byte) or
    // "str:<substring>" over the image's materialized segment bytes.
    // Returns at most 1024 hits, address-ordered.
    std::vector<ScriptSearchHit> search(const std::string& pattern) const;

    // Xref edges touching `addr`: outgoing edges recorded from inside the
    // function containing addr, plus incoming edges from anywhere.
    // Requires a database (analysis populates the xref graph).
    Result<std::vector<ScriptXref>> xrefs(Addr addr) const;

    // ---- decompilation -----------------------------------------------
    // Decompiles one function to C text. `nameOrAddr` resolves like
    // findFunction (name, 0x-hex/decimal address, unique substring).
    // Runs the same pass chain as the CLI (buildFunction ->
    // resolveIndirectCallTargets -> prepareCalls -> simplifyFunction ->
    // foldConstDataLoads -> recoverFrame -> emitFunction) with any
    // setType() overrides for that function applied. Fires
    // FunctionDecompiled on success.
    Result<std::string> decompile(const std::string& nameOrAddr);

    // ---- analyst edits (all require hasDb()) --------------------------
    // rename(addr, name): db.renameFunction (User-priority symbol +
    // functions.name) plus a session-level override so functions()/
    // decompile() reflect it even before re-analysis. Fires
    // FunctionRenamed.
    Result<void> rename(Addr addr, const std::string& name);
    // setType(func, sig): stores an emitter signature override for
    // immediate decompile() AND persists it via ReprojDb::retype for the
    // --db-decompile bridge. `sig` grammar mirrors --type:
    //   void | TYPE | TYPE(p0,p1,...) | void(...)   ('...' = variadic)
    // Fires TypeChanged.
    Result<void> setType(const std::string& func, const std::string& sig);
    // signatureOf(func): read-only query for the RECORDED signature
    // override the emitter will honor — the raw setType() typestr for
    // session overrides, else the db-persisted retype blob or the
    // functions.proto extras signature rendered back into the setType
    // grammar ("void" | "TYPE" | "TYPE(p0,...)", "..." = variadic).
    // Returns a disengaged optional when no override exists (the
    // emitter infers the signature during emission). This is the
    // override channel only — NOT the inferred signature, which
    // requires the full emit pipeline. Safe to call from plugin
    // callbacks (plugin.hpp API v4 get_function_signature).
    Result<std::optional<std::string>> signatureOf(
        const std::string& func);
    Result<void> comment(Addr addr, const std::string& text);
    // Kind-aware form: `kind` is a dc::kComment* slot selector
    // (kCommentEol default in the two-arg overload). Exposed to plugins
    // through dc_host_api::add_comment (API v2).
    Result<void> comment(Addr addr, uint8_t kind,
                         const std::string& text);
    Result<void> makeCode(Addr addr, uint32_t len);
    Result<void> makeData(Addr addr, uint32_t len, int32_t typeId = -1,
                          uint32_t count = 0);
    Result<void> undefine(Addr addr, uint32_t len);
    Result<void> createFunction(Addr addr);
    Result<void> setFunctionEnd(Addr addr, Addr end);
    Result<uint64_t> patchBytes(Addr addr,
                                std::span<const uint8_t> bytes);
    // Replay the durable ReprojDb undo/redo transaction, then resync the
    // session-visible rename/type override caches from the resulting db
    // state. (Other row kinds live only in the db and need no cache copy.)
    Result<bool> undo();
    Result<bool> redo();

    // ---- session override read-back (CLI plugin bridge) ---------------
    // Read-only views of the session-level overrides accumulated by
    // rename()/setType() — including writes made through the plugin v2
    // mutation callbacks, which call the same methods. CLI hosts that
    // run their own emission pipeline (src/cli) fold these back into
    // their own override maps so plugin mutations affect the current
    // run, not just later ScriptContext::decompile() calls.
    const std::unordered_map<Addr, std::string>& renameOverrides() const;
    const TypeOverrides& typeOverrides() const;

    // ---- plugin hooks -------------------------------------------------
    // Registers a callback fired (synchronously, on the calling thread)
    // after the named engine event. Returns a hook id for unregisterHook.
    // Callbacks must not throw — exceptions are swallowed. This is the
    // minimal in-process channel; a real plugin VM (Lua/Python hosts)
    // would marshal these across the binding boundary instead.
    uint64_t registerHook(ScriptEvent event, ScriptHook callback);
    bool unregisterHook(uint64_t id);

    // Fires `event` to registerHook() subscribers (and plugin hook
    // callbacks) WITHOUT performing the associated engine operation —
    // for CLI hosts that drive the decompile pipeline themselves and
    // report per-function completion through the same channel
    // ScriptContext::decompile() uses. `detail` follows the same
    // payload conventions (function name for FunctionDecompiled).
    void emitEvent(ScriptEvent event, Addr addr, const std::string& detail);

    // ---- plugins (dc/plugin.hpp — C-ABI PluginManager) -----------------
    // Loads a versioned C-ABI plugin DLL. The plugin receives host
    // callbacks (log, image/function queries, IR-pass and hook
    // registration, host-CRT alloc, and — for api_version >= 2 —
    // structured mutations: add_comment/rename_function/set_type, the
    // same db ops exposed below; api_version >= 4 adds the read-only
    // signatureOf() query behind get_function_signature and the
    // apply_mutations batch channel). Plugin IR passes run at the end of
    // decompile()'s pass chain and may call those mutators reentrantly;
    // hook subscribers fire on the same ScriptEvent channel as
    // registerHook. Returns the plugin id.
    Result<uint64_t> loadPlugin(const std::string& path);
    Result<void> unloadPlugin(uint64_t id);
    Result<void> unloadPlugins();
    size_t pluginCount() const;
    // Reads a stat the plugin set via dc_host_api::set_stat.
    bool pluginStat(uint64_t pluginId, const char* name,
                    uint64_t& value) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;

    explicit ScriptContext(std::unique_ptr<Impl> impl);
    void fire(ScriptEvent event, Addr addr, const std::string& detail);
};

}  // namespace dc
