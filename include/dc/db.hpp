#pragma once

// Persistent interactive program database (`.reproj`) — BUILD_PLAN Phase 1,
// Workstream 2, slice 1: storage engine + schema + transactional undo.
//
// ReprojDb is the "single source of truth" for the future GUI/disassembler:
// segments (with materialized bytes), analyst byte patches, the item map
// (Code/Data/String/Unexplored intervals), functions, symbols, the
// bidirectional xref graph, comments, findings (structured scan/SARIF
// results), bookmarks, opaque type blobs, and a
// persisted undo/redo log — all inside one SQLite database (WAL mode).
//
// Storage engine: vendored SQLite 3.51.1 amalgamation
// (third_party/sqlite), compiled into libdc. The .reproj file IS the
// database — no external runtime dependency.
//
// Thread-safety: ReprojDb is NOT internally synchronized. SQLite WAL allows
// multiple connections, but a single ReprojDb serializes all access through
// one sqlite3* handle — the caller must serialize calls (the planned
// dc_db controller will own a worker/GUI marshaling layer).
//
// Transactions & undo: every public mutating call runs inside a "user
// transaction". Callers may group several ops into ONE undo step via
// beginUserTransaction()/commit(); ops outside an explicit transaction are
// auto-wrapped in an implicit one-op transaction. Each row-level write
// appends an inverse delta (old_json/new_json) to undo_log keyed by
// tx_id; undo()/redo() replay those deltas command-style. The log is
// ordinary tables, so undo history survives close/reopen (cross-session
// undo). A new committed transaction invalidates the redo stack.
//
// Patches: `byte_patches` is the copy-on-write delta layer over PRISTINE
// segment bytes kept in `segment_bytes`. readBytes()/toImage() apply the
// deltas; BinaryImage::patchBytes history of an imported image is baked
// into the stored bytes (see importFromImage notes in db.cpp).

#include "dc/image.hpp"
#include "dc/project.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace dc {

// ---- enumerations stored as INTEGER columns ----

// items.kind
constexpr uint8_t kItemCode = 0;
constexpr uint8_t kItemData = 1;
constexpr uint8_t kItemString = 2;
constexpr uint8_t kItemUnexplored = 3;

// symbols.priority — lower value wins (User is strongest).
enum class SymbolPriority : uint8_t { User = 0, Debug = 1, Sig = 2, Auto = 3 };

// xrefs.kind
constexpr uint8_t kXrefCall = 0;
constexpr uint8_t kXrefJump = 1;
constexpr uint8_t kXrefCondJump = 2;
constexpr uint8_t kXrefDataRead = 3;
constexpr uint8_t kXrefDataWrite = 4;
constexpr uint8_t kXrefDataOffset = 5;
constexpr uint8_t kXrefTailCall = 6;

// comments.kind
constexpr uint8_t kCommentPre = 0;
constexpr uint8_t kCommentPost = 1;
constexpr uint8_t kCommentEol = 2;
constexpr uint8_t kCommentRepeatable = 3;
constexpr uint8_t kCommentFunctionHeader = 4;

// functions.flags bitmask (slice-1 definitions; extend as consumers land).
constexpr uint32_t kFnFlagNone = 0;
constexpr uint32_t kFnNoreturn = 1u << 0;
constexpr uint32_t kFnThunk = 1u << 1;
constexpr uint32_t kFnLibrary = 1u << 2;
constexpr uint32_t kFnIndirect = 1u << 3;

// symbols.src — which image list a row was imported from (import only;
// user-added symbols use "sym").
constexpr char kSymSrcSymbols[] = "sym";
constexpr char kSymSrcImports[] = "imp";
constexpr char kSymSrcExports[] = "exp";

// ---- row records ----

struct SegmentRow {
    uint64_t id = 0;
    Addr vaddr = 0;
    uint64_t memsz = 0;
    uint64_t filesz = 0;
    Perm perms = static_cast<Perm>(0);
    AddrSpace space = AddrSpace::Ram;
};

struct Item {
    Addr addr = 0;        // start address (items.addr is the PK)
    uint32_t length = 0;  // covered byte count
    uint8_t kind = kItemUnexplored;
    int32_t typeId = -1;  // types.id for Data items, -1 = none
    uint32_t count = 0;   // array/struct element count for Data items
};

struct FunctionRow {
    Addr addr = 0;             // entry address (functions.addr is the PK)
    std::string name;
    Addr end = 0;              // exclusive end address, 0 = unknown
    int64_t frameSize = 0;     // stack frame size in bytes
    uint32_t flags = kFnFlagNone;
    std::vector<uint8_t> proto;  // opaque serialized prototype blob
};

struct Symbol {
    uint64_t id = 0;
    Addr addr = 0;
    std::string name;
    SymbolKind kind = SymbolKind::Label;
    std::string demangled;
    uint64_t size = 0;
    SymbolPriority priority = SymbolPriority::Auto;
    std::string src = kSymSrcSymbols;  // sym|imp|exp
    uint32_t ord = 0;                  // import order within src list
};

struct Xref {
    uint64_t id = 0;
    Addr from = 0;
    Addr to = 0;
    uint8_t kind = kXrefDataOffset;
};

struct Comment {
    uint64_t id = 0;
    Addr addr = 0;
    uint8_t kind = kCommentEol;
    std::string text;
};

struct Bookmark {
    Addr addr = 0;
    std::string name;
};

// findings row — a structured analysis/scan result (SARIF import today;
// future native scanners). Unlike comments there is no display-kind:
// `level`/`ruleId`/`uri` are first-class fields and producer extras
// (section, peakEntropy, fingerprints, ...) ride in `propsJson` as a
// raw JSON object ("" = none). `src` is the producer tag — "sarif" for
// --sarif-in — so bulk clears (deleteFindingsBySrc) never touch other
// producers' rows. `addr` is the finding's own anchor (0 = unanchored);
// `ord` preserves producer ordering within an import batch.
struct Finding {
    uint64_t id = 0;
    Addr addr = 0;
    std::string ruleId;
    std::string level;        // SARIF level vocabulary, free-form
    std::string message;
    std::string uri;          // artifactLocation.uri, "" when absent
    std::string propsJson;    // JSON object text, "" = none
    std::string src;          // producer tag, e.g. "sarif"
    uint32_t ord = 0;
};

struct BytePatch {
    uint64_t id = 0;
    Addr addr = 0;
    std::vector<uint8_t> bytes;  // new bytes written at addr
    std::vector<uint8_t> orig;   // bytes that were there before (revert data)
};

struct SectionRow {
    std::string name;
    Addr addr = 0;
    uint64_t size = 0;
    Perm perms = static_cast<Perm>(0);
    bool fileBacked = false;
    uint64_t fileOffset = 0;
    uint32_t ord = 0;
};

struct RelocRow {
    Addr offset = 0;
    Addr target = 0;
    RelocKind kind = RelocKind::None;
    int64_t addend = 0;
    std::string symbol;
    uint32_t ord = 0;
};

// Deserialized functions.proto extras in the emitter's override form
// (the emit.hpp channel types). Written by importProject()/future edit
// ops via the private serializeExtras format in db.cpp; read back by
// functionExtras() for the --db-decompile bridge. All fields optional —
// an absent channel simply contributes nothing.
struct FunctionExtras {
    std::optional<SigOverride> sig;
    std::unordered_map<uint32_t, StructOverride> structs;
    RegNames regNames;
    FrameSlots frameSlots;
    std::optional<SourceLoc> loc;
    std::vector<LineMark> marks;
};

// functions.proto extras codec (implemented in db.cpp next to
// serializeExtras/deserializeExtras). The blob is the versioned LE
// format stored in functions.proto; it is also the payload of the
// dc-funcmeta "types" field (metadb.cpp) so .reproj extras and
// cross-binary type seeds share one serialization. serialize fails
// only on impossible input; deserialize fails on malformed/truncated
// blobs (unknown trailing bytes are tolerated for forward compat).
Result<std::vector<uint8_t>> serializeFunctionExtras(
    const FunctionExtras& e);
Result<FunctionExtras> deserializeFunctionExtras(
    std::span<const uint8_t> d);

// Row count for one database table (see ReprojDb::tableCounts).
struct DbTableCount {
    std::string table;
    uint64_t rows = 0;
};

// Current on-disk schema version. open() refuses databases stamped with a
// newer version (forward-compat error, never silent corruption).
// NOTE: additive tables (e.g. `findings`, added post-v1) do NOT bump this
// — kSchemaSql runs CREATE TABLE IF NOT EXISTS on every open, so existing
// v1 databases gain new tables transparently and remain readable by older
// builds (which simply ignore the extra table).
inline constexpr uint32_t kReprojSchemaVersion = 1;

class ReprojDb {
public:
    ReprojDb() = default;
    ~ReprojDb();
    ReprojDb(const ReprojDb&) = delete;
    ReprojDb& operator=(const ReprojDb&) = delete;
    ReprojDb(ReprojDb&& other) noexcept;
    ReprojDb& operator=(ReprojDb&& other) noexcept;

    // Opens (creating if absent) a .reproj SQLite database at `path`
    // (":memory:" supported). Enables WAL journal mode and a 5s busy
    // timeout, creates the schema on first open, and stamps meta.
    static Result<ReprojDb> open(const std::string& path);

    // Flushes and closes the database. Safe to call twice; the dtor calls
    // it. An open user transaction is rolled back.
    Result<void> close();
    bool isOpen() const { return db_ != nullptr; }
    const std::string& path() const { return path_; }

    // ---- meta (key/value) ----
    Result<std::optional<std::string>> getMeta(const std::string& key);
    Result<void> setMeta(const std::string& key, const std::string& value);

    // ---- segments ----
    // Stores segment metadata plus its materialized memsz bytes (pristine —
    // later byte_patches apply on top at read/export time).
    Result<uint64_t> addSegment(const ImageSegment& seg,
                                std::span<const uint8_t> bytes);
    Result<std::vector<SegmentRow>> segments();
    Result<std::optional<std::vector<uint8_t>>> segmentBytes(uint64_t id);
    Result<bool> removeSegment(uint64_t id);

    // ---- items (interval map over the address space) ----
    Result<void> putItem(const Item& item);
    Result<std::optional<Item>> getItem(Addr addr);
    Result<bool> deleteItem(Addr addr);
    // Items whose [addr, addr+length) overlaps [start, end).
    Result<std::vector<Item>> itemsInRange(Addr start, Addr end);
    Result<std::vector<Item>> items();

    // ---- functions ----
    Result<void> upsertFunction(const FunctionRow& fn);
    Result<std::optional<FunctionRow>> getFunction(Addr addr);
    // Every function row, ordered by entry address.
    Result<std::vector<FunctionRow>> functions();
    Result<bool> deleteFunction(Addr addr);
    // Deserializes the functions.proto extras blob of the function at
    // `addr` into emitter override types (FunctionExtras). Returns
    // nullopt when no function row exists or its proto blob is empty;
    // fails on a malformed blob (version mismatch / truncated fields).
    Result<std::optional<FunctionExtras>> functionExtras(Addr addr);
    // Replaces the functions.proto extras blob of the function at `addr`
    // (upsertFunction on the existing row; other FunctionRow fields are
    // preserved). Fails when no function row exists at `addr` — callers
    // seeding extras for unmatched addresses must check getFunction()
    // first. Used by --meta-import type seeding (metadb.cpp).
    Result<void> setFunctionExtras(Addr addr, const FunctionExtras& e);

    // ---- symbols ----
    // Priority-aware upsert keyed by (addr, name): an existing row is only
    // overwritten when the new priority is at least as strong
    // (User > Debug > Sig > Auto).
    Result<void> upsertSymbol(const Symbol& sym);
    // All symbol rows at an address, strongest priority first.
    Result<std::vector<Symbol>> symbolsAt(Addr addr);
    Result<std::vector<Symbol>> symbols();
    Result<bool> deleteSymbol(uint64_t id);

    // ---- xrefs (bidirectional) ----
    Result<void> addXref(Addr from, Addr to, uint8_t kind);
    Result<std::vector<Xref>> xrefsFrom(Addr addr);
    Result<std::vector<Xref>> xrefsTo(Addr addr);
    Result<bool> removeXref(Addr from, Addr to, uint8_t kind);
    // Deletes every xref whose `from` address lies in [start, end) — used
    // by the disassembler's function invalidation. Returns rows removed.
    Result<uint64_t> removeXrefsFromRange(Addr start, Addr end);

    // ---- comments ----
    Result<uint64_t> addComment(Addr addr, uint8_t kind,
                                const std::string& text);
    Result<std::vector<Comment>> commentsAt(Addr addr);
    // All comments whose addr lies in [start, end), ordered by addr then
    // row id — used by --db-decompile to gather a function's comments.
    Result<std::vector<Comment>> commentsInRange(Addr start, Addr end);
    Result<void> setCommentText(uint64_t id, const std::string& text);
    Result<bool> deleteComment(uint64_t id);

    // ---- bookmarks ----
    Result<void> addBookmark(Addr addr, const std::string& name = "");
    Result<std::vector<Bookmark>> bookmarks();
    Result<bool> removeBookmark(Addr addr);

    // ---- types (opaque serialized blobs owned by the future TypeFactory) ----
    Result<uint64_t> addType(const std::vector<uint8_t>& blob,
                             const std::string& label = "");
    Result<std::optional<std::vector<uint8_t>>> getType(uint64_t id);
    Result<bool> deleteType(uint64_t id);

    // ---- byte patches (copy-on-write over pristine segment bytes) ----
    // Records `bytes` as the new contents at `addr` and snapshots the
    // pre-patch bytes (read through the patch layer) into `orig`. Returns
    // the patch row id. Fails when [addr, addr+len) is not fully covered
    // by stored segment bytes.
    //
    // Invalidation: a successful patch also dirty-marks every function
    // whose extent intersects the patched range plus each such function's
    // callers (one hop — see invalidateCodeRange). This is the same
    // persisted "dirty_functions" mechanism markCodeDirty() exposes
    // explicitly; embedding it here means EVERY patch path (CLI, script,
    // collab replay) invalidates stale analysis rows, not just the ones
    // that remember to call markCodeDirty() afterwards.
    Result<uint64_t> patchBytes(Addr addr, std::span<const uint8_t> bytes);
    // Marks every function whose extent intersects [start, end) dirty for
    // the next Analyzer::analyze(): appends the function entry addresses
    // to the persisted "dirty_functions" meta set (the same mechanism
    // retype() uses for signature-change propagation), PLUS the callers
    // of each covering function (one hop — a patch can change inlined
    // bodies or call facts a caller's stored rows depend on). This is
    // the db-level counterpart of Analyzer::markFunctionDirty for callers
    // that patch bytes without an ElfFile/Analyzer — byte patches do
    // not change item/function rows, only the disassembly is stale.
    // Functions with end == 0 (unanalyzed placeholders) are marked when
    // their entry lies inside the range. Returns the number of covering
    // function rows marked (callers added by propagation are not
    // counted). patchBytes() performs the same invalidation itself.
    Result<uint64_t> markCodeDirty(Addr start, Addr end);
    Result<std::vector<BytePatch>> patches();
    // Reads [addr, addr+len) with all recorded patches applied.
    Result<std::optional<std::vector<uint8_t>>> readBytes(Addr addr,
                                                        size_t len);
    Result<bool> removePatch(uint64_t id);

    // ---- interactive edits (Phase 1, Workstream 3) ----
    // Analyst-facing edit operations. Each public op runs inside its own
    // named user transaction (e.g. "make code 0x1000") so it is a single
    // undo step; callers may wrap several ops in beginUserTransaction()
    // to group them. Item ops perform interval surgery over the items
    // table: every item overlapping the claimed range is split — its
    // parts outside the claim survive as remainder rows (same
    // kind/typeId/count) — the claim row is written, and any tail that
    // cannot be re-anchored (its natural start address is already taken
    // by a surviving item) degrades to Unexplored filler. The claim wins
    // over ALL existing items, including analyst ones (this is the
    // analyst's own edit). No disassembly happens here: a Code claim is
    // item metadata only — functions covering the claimed range (and
    // their callers) are dirty-marked so the next
    // Analyzer::analyze()/reanalyzeFunction() (which needs the ELF)
    // rebuilds their rows. undefine() likewise only rewrites items; the
    // function/xref cleanup is the analyzer's job via the dirty set.
    Result<void> makeCode(Addr addr, uint32_t len);
    // typeId references types.id (-1 = untyped); count is the array/
    // struct element count recorded on the item row.
    Result<void> makeData(Addr addr, uint32_t len, int32_t typeId = -1,
                          uint32_t count = 0);
    Result<void> undefine(Addr addr, uint32_t len);
    // Creates a functions row at addr (end=0 = unanalyzed placeholder,
    // name from the strongest existing symbol or "sub_<hex>") and ensures
    // a User-priority symbol exists there. Disassembly is deferred to
    // analyze()/reanalyzeFunction().
    Result<void> createFunction(Addr addr);
    // Sets functions.end (exclusive) for the function starting at addr
    // and resizes a Code item anchored at addr to match. Fails when no
    // function row exists at addr. Shrinking also drops xrefs that
    // originated in the removed tail [newEnd, oldEnd) and restores
    // Unexplored coverage there; either direction dirty-marks the
    // function so the next analyze() rebuilds rows that no longer match
    // the analyst-chosen extent.
    Result<void> setFunctionEnd(Addr addr, Addr end);

    // ---- symbols / functions naming ----
    // renameSymbol makes `name` the User-priority (strongest) name at
    // addr: the current effective symbol row is removed and `name` is
    // upserted with User priority, preserving kind/size/demangled/src.
    // Weaker same-address aliases are kept. With no existing symbol a
    // fresh Label row is inserted.
    Result<void> renameSymbol(Addr addr, const std::string& name);
    // renameSymbol + updates functions.name when a function row exists
    // at addr (no row is created — use createFunction for that).
    Result<void> renameFunction(Addr addr, const std::string& name);

    // ---- type signatures ----
    // retype stores an analyst type signature for the function at
    // `target` ("0x.."/decimal address or a symbol/function name
    // resolved through the symbols/functions tables). The signature is
    // stored as an opaque blob in the types table; meta key
    // "fn_type_<hexaddr>" records the types.id. functions.proto is NOT
    // touched (its FnExtras blob has no reader yet — merging would drop
    // existing extras; deferred).
    //
    // Dependency invalidation: the resolved function plus every caller
    // and callee reachable through the xref graph are appended to the
    // persisted meta set "dirty_functions". Callers are functions with
    // an xref whose `to` lies inside the function extent — the entry OR
    // an interior address (shared tails / split chunks still depend on
    // the callee's bytes); callees are functions containing the targets
    // of xrefs originating inside the extent. Only real function rows
    // are marked — raw xref endpoints that belong to no known function
    // are skipped so analyze() never seeds mid-function.
    // The next Analyzer::analyze() consumes that set: it clears each
    // listed
    // function's rows (same path as markFunctionDirty) and re-queues it
    // at top priority, then empties the set. This survives close/reopen
    // and works without an Analyzer instance — the honest db-level
    // counterpart of Analyzer::markFunctionDirty's in-memory queue.
    // Returns the resolved function/address on success.
    Result<Addr> retype(const std::string& target,
                        const std::string& sig);
    // clearType is the delete half of retype(): it resolves `target`
    // exactly like retype() ("0x.."/decimal address or symbol/function
    // name) and removes the "fn_type_<hexaddr>" meta row that points at
    // the recorded signature's types.id, so readers fall back to the
    // functions.proto SigOverride extras / inference again. The types
    // blob itself is left in place (types rows are shared, append-only
    // storage — nothing else references it once the meta key is gone).
    // The same caller/callee dependency set retype() computes is
    // dirty-marked so the next analyze() rebuilds rows that assumed the
    // override. Idempotent: clearing a function with no recorded
    // signature succeeds (the meta delete is a no-op). Fails only when
    // `target` cannot be resolved — same rule as retype(). Returns the
    // resolved function/address on success.
    Result<Addr> clearType(const std::string& target);

    // ---- comments (analyst CRUD; id-based primitives above) ----
    // setComment upserts by (addr, kind): the first existing comment at
    // addr with `kind` is edited in place, otherwise a new row is added.
    // Returns the comment row id.
    Result<uint64_t> setComment(Addr addr, uint8_t kind,
                                const std::string& text);
    // Deletes comments at addr; when `kind` is given only that kind is
    // removed. Returns true when at least one row was deleted.
    Result<bool> deleteCommentAt(Addr addr,
                                 std::optional<uint8_t> kind = std::nullopt);

    // ---- findings (structured results; undo-logged like comments) ----
    // Appends one findings row; returns the row id. `f.id` is ignored
    // (assigned). All mutations run through the same user-transaction /
    // loggedWrite path as every other table, so a batch wrapped in
    // beginUserTransaction() is a single undo step.
    Result<uint64_t> addFinding(const Finding& f);
    // All finding rows, ordered by addr then ord then id.
    Result<std::vector<Finding>> findings();
    // Findings whose addr lies in [start, end), same ordering.
    Result<std::vector<Finding>> findingsInRange(Addr start, Addr end);
    // Deletes every finding tagged `src` (e.g. "sarif") and returns the
    // row count — the idempotent-reimport primitive. Analyst/other-src
    // rows are untouched.
    Result<uint64_t> deleteFindingsBySrc(const std::string& src);

    // Manual xref insert (same row shape as addXref; kept as a named
    // op so edit callers get the "add manual xref" undo label).
    Result<void> addManualXref(Addr from, Addr to, uint8_t kind);

    // ---- user transactions & undo/redo ----
    // Groups subsequent mutations into ONE undo step. Errors when a user
    // transaction is already active. Mutations outside an explicit
    // transaction are auto-wrapped (one undo step per call).
    Result<void> beginUserTransaction(const std::string& name);
    Result<void> commit();
    Result<void> rollback();
    bool inTransaction() const { return inUserTx_; }

    // Undo/redo replay persisted undo_log deltas. undo() reverts the most
    // recent committed transaction; redo() re-applies the most recently
    // undone one. A fresh commit clears the redo stack.
    Result<void> undo();
    Result<void> redo();
    bool canUndo();
    bool canRedo();
    // Display name of the transaction undo()/redo() would replay next
    // (empty when the stack side is empty).
    std::string undoName();
    std::string redoName();

    // ---- image import/export ----
    // Seeds meta (arch/imageBase/sha256/entryPoints), sections, segments +
    // bytes, symbols/imports/exports (order-preserving), relocations, and
    // Unexplored items covering every mapped byte — all in ONE user
    // transaction (one undo step). Image patch history is baked into the
    // stored segment bytes; byte_patches starts empty.
    Result<void> importFromImage(const BinaryImage& img);
    // Rebuilds a BinaryImage: segments carry pristine bytes with all
    // byte_patches applied, plus sections/symbols/imports/exports/
    // relocations/entryPoints/arch/base restored. sha256() of the result
    // matches the imported image when no patches were recorded. The
    // retained source file bytes/format (source_image table) are
    // re-attached and the recorded patches are replayed into the image's
    // patch log, so the result can feed exportPatchedBinary() directly.
    Result<BinaryImage> toImage();
    // Patched-binary export: toImage() + BinaryImage::
    // exportPatchedBinary(). Requires the db to retain source-image
    // bytes for overlay formats (elf32/elf64/pe/macho); raw/ihex/srec
    // images export as a flat blob. Returns the BinaryExportInfo
    // summary (bytes written, patch records, skipped bytes).
    Result<BinaryExportInfo> exportPatchedBinary(const std::string& path);

    // Best-effort importer for legacy .dcproj ProjectData (project.cpp).
    // Maps symbolNames -> User-priority symbols (+ function renames),
    // per-function type/struct/regName/frameSlot/sourceLoc/lineMark data ->
    // functions.proto serialized blob, elfFingerprint -> meta. Gaps:
    // externalRenames have no address key in this schema and are dropped;
    // scalar object typing is re-derived, not stored.
    Result<void> importProject(const ProjectData& project);

    // Row counts for every table in the database (sorted by table name,
    // sqlite internal tables excluded). Read-only; backs --reproj-info
    // and the --reproj build summary.
    Result<std::vector<DbTableCount>> tableCounts();

private:
    sqlite3* db_ = nullptr;
    std::string path_;
    bool inUserTx_ = false;
    bool implicitTx_ = false;   // current tx was auto-started by a mutator
    bool replaying_ = false;    // inside undo/redo delta replay (no logging)
    uint64_t txId_ = 0;
    uint64_t undoSeq_ = 0;

    // -- sqlite helpers (db.cpp) --
    Result<void> exec(const std::string& sql);
    // prepare + step once; binds via the supplied functor is overkill —
    // mutators use explicit Stmt objects below.
    struct Stmt;
    Result<Stmt> prepare(const std::string& sql);
    std::string lastError() const;

    // -- transaction plumbing --
    Result<void> beginTxInternal(const std::string& name, bool implicit);
    // Runs `fn` inside an auto user-tx when none is active; commits on
    // success, rolls back on failure. fn must return a dc::Result<T>;
    // withTx returns that same Result<T>.
    template <typename F>
    std::invoke_result_t<F> withTx(const char* autoName, F&& fn);

    // -- undo logging --
    // Captures old/new row JSON around `write` and appends the inferred
    // delta (insert/update/delete). No-op logging while replaying_.
    // `rowid` is the sqlite rowid of the affected row.
    Result<void> loggedWrite(const char* table, int64_t rowid,
                             const std::function<Result<void>()>& write);
    void logDelta(int64_t txId, uint64_t seq, const char* table,
                  const char* op, int64_t rowid,
                  const std::optional<std::string>& oldJson,
                  const std::optional<std::string>& newJson);
    Result<std::optional<std::string>> rowJson(const char* table,
                                               int64_t rowid);
    // Generic delta application used by undo()/redo().
    Result<void> applyDelta(const std::string& table, int64_t rowid,
                            const std::string& op,
                            const std::optional<std::string>& oldJson,
                            const std::optional<std::string>& newJson,
                            bool forward);

    // -- row (de)serialization for undo deltas --
    static std::string rowToJson(sqlite3_stmt* stmt);
    Result<void> applyJsonRow(const char* table, int64_t rowid,
                              const std::string& json, bool insert);

    // -- primitive row access (db.cpp) --
    // Bookkeeping meta write WITHOUT undo logging (open/beginTx only).
    Result<void> setMetaRaw(const std::string& key,
                            const std::string& value);
    // Next replayable transaction for undo (+1: newest 'done') or
    // redo (-1: oldest 'undone'); nullopt when the side is empty.
    Result<std::optional<std::pair<int64_t, std::string>>>
    nextTxImpl(int dir);
    // Shared xref query: whereClause must bind ?1 to the address.
    Result<std::vector<Xref>> xrefsQuery(const char* whereClause, Addr addr);

    // ---- incremental-invalidation helpers (db.cpp) ----
    // Dependency tracking behind the persisted "dirty_functions" meta
    // set. Two edge classes exist today:
    //   * call graph — callersOf()/calleesOf() walk the xrefs table;
    //   * coverage — functionsCoveringRows() maps an edited byte/item
    //     range to the function extents it intersects.
    // Everything merges into dirty_functions via mergeDirtyFunctions();
    // Analyzer::analyze() consumes the set (disasm.cpp).
    //
    // Honest limits — edits that do NOT invalidate (and why):
    //   * Symbol renames (renameSymbol/renameFunction): function rows,
    //     xref rows, and item rows store addresses only; emitted names
    //     are resolved from the symbols table at emit time, so a rename
    //     cannot change what re-analysis would produce.
    //   * comments/bookmarks/findings: no effect on analysis rows.
    //   * Data-item typeId/count (makeData): the analyzer does not read
    //     items.typeId when rebuilding functions, and data xrefs are
    //     analyst-added only (the analyzer emits no data edges), so no
    //     provable dependent set exists. functions.proto extras
    //     (struct/regName/frameSlot overrides) have no per-function edit
    //     op yet — importProject() is bulk-only; a future edit op should
    //     reuse mergeDirtyFunctions()/callersOf().
    //   * Manual xref add/remove: changes the dep graph itself but
    //     neither endpoint's stored rows depend on the other's analysis.
    //
    // containingFunction: the function row whose [addr,endAddr) extent
    // contains `a` (end==0 placeholder rows never contain — same rule
    // retype() used). out=false when no function covers `a`.
    Result<bool> containingFunction(Addr a, Addr& out);
    // callersOf: functions owning xrefs whose `to` lies inside
    // [fnAddr,fnEnd) — entry or interior target. fnEnd<=fnAddr degrades
    // to the entry-only match. Results are function entry addresses.
    Result<void> callersOf(Addr fnAddr, Addr fnEnd, std::set<Addr>& out);
    // calleesOf: functions containing the targets of xrefs originating
    // inside [fnAddr,fnEnd). No-op when the extent is unknown.
    Result<void> calleesOf(Addr fnAddr, Addr fnEnd, std::set<Addr>& out);
    // Function rows whose extent intersects [start,end); end==0
    // placeholders count when their entry lies inside the range.
    Result<std::vector<FunctionRow>> functionsCoveringRows(Addr start,
                                                           Addr end);
    // Union `addrs` into the persisted "dirty_functions" meta set
    // (read-modify-write; consumed and emptied by analyze()).
    Result<void> mergeDirtyFunctions(const std::set<Addr>& addrs);
    // invalidateCodeRange: dirty-mark every function covering
    // [start,end); when withCallers is set also mark each covering
    // function's callers (one hop). Returns the covering-row count.
    Result<uint64_t> invalidateCodeRange(Addr start, Addr end,
                                         bool withCallers);
};

}  // namespace dc
