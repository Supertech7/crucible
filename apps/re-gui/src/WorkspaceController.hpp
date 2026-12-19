#pragma once

// WorkspaceController — the Phase-4 engine/session seam (BUILD_PLAN
// Phase 4, Workstream 1): the single object views talk to for image
// loading, function/string inventory, disassembly text, xref queries,
// and decompilation. It wraps libdc in-process (ProgramView + the same
// buildFunction/pass/emit pipeline the CLI uses) — never the CLI binary.
//
// Pull API today (views call functions()/strings()/decompileFunction()/
// xrefsFor() and read the results). The xref graph is powered by a
// background Analyzer::analyze() pass into an in-memory ReprojDb that
// runs on a worker thread after each successful openImage; views are
// notified via analysisFinished. Later slices add the pub/sub
// notifications (CursorChanged, SymbolRenamed, TypeChanged,
// FunctionInvalidated, BytesPatched, DebugStateChanged) and a fuller
// worker pool with cancellation tokens; views should subscribe to
// controller signals rather than reaching into dc:: types directly so
// that migration is localized here.

#include "dc/arch.hpp"
#include "dc/bsim.hpp"
#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/image.hpp"
#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QPair>
#include <QReadWriteLock>
#include <QString>
#include <QThread>
#include <QThreadPool>
#include <QVector>

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <unordered_map>

class WorkspaceController : public QObject {
    Q_OBJECT

public:
    // One row of the function inventory (symbol or discovered function).
    struct FunctionInfo {
        dc::Addr addr = 0;
        QString name;
        quint64 size = 0;
    };

    // One decoded instruction for the linear disassembly view.
    struct DisasmLine {
        dc::Addr addr = 0;
        QString bytes;   // raw instruction bytes, hex
        QString text;    // formatted mnemonic + operands
    };

    // One row of the xrefs panel. `direction` is "caller" for xrefs whose
    // target is the queried function entry (someone references us) and
    // "callee" for call edges originating inside the function extent.
    // `jumpTo` is the address a double-click should navigate to (the
    // caller's `from` site for callers, the callee target for callees).
    struct XrefRow {
        QString direction;
        QString kind;      // "call", "tail call", "jump", ...
        dc::Addr from = 0; // producing instruction address
        dc::Addr to = 0;   // referenced address (0 = unresolved indirect)
        QString fromText;  // resolved label for `from`
        QString toText;    // resolved label for `to`
        dc::Addr jumpTo = 0;
    };

    explicit WorkspaceController(QObject* parent = nullptr);
    ~WorkspaceController() override;

    WorkspaceController(const WorkspaceController&) = delete;
    WorkspaceController& operator=(const WorkspaceController&) = delete;

    // ---- image lifecycle ----
    bool hasImage() const { return view_ != nullptr; }
    const QString& imagePath() const { return imagePath_; }
    dc::Addr entryPoint() const;
    // Sibling `.pdb` discovered beside a loaded PE image (<dir>/<stem>.pdb).
    // Empty / 0 when the image is not PE or no valid sibling PDB was found.
    QString pdbPath() const { return pdbPath_; }
    int pdbTypeCount() const { return pdbTypeCount_; }

    // Loads `path` through the format-agnostic engine: ElfFile first
    // (the decompiler's native ELF32 path), then BinaryImage::load +
    // ImageProgramView (ELF64, PE/PE+, Mach-O, Intel HEX, S-record;
    // raw needs an explicit base and is not auto-detected). Emits
    // imageLoaded/imageLoadFailed; returns false with `error` filled on
    // failure. A successful load also kicks off background auto-analysis
    // (see analysisFinished) which powers the xrefs panel.
    bool openImage(const QString& path, QString* error = nullptr);

    // ---- inventory (pull API; const, cheap) ----
    QList<FunctionInfo> functions() const;
    // (address, text) pairs from ProgramView::strings().
    QList<QPair<dc::Addr, QString>> strings() const;
    // STT_OBJECT-equivalent data-symbol inventory (ProgramView::objects()),
    // same FunctionInfo row shape as functions(). Session rename overrides
    // do NOT apply (they are function-scoped).
    QList<FunctionInfo> objects() const;

    // ---- comments (session analysis db) ----
    // One comment row from the session ReprojDb comments table. The db is
    // ":memory:"-backed and populated by the background Analyzer, so
    // comments are session-scoped like renames — lost when the image
    // closes. `kind` is the display-kind name
    // (pre|post|eol|repeatable|function).
    struct CommentInfo {
        quint64 id = 0;
        dc::Addr addr = 0;
        QString kind;
        QString text;
    };

    // Comments anchored exactly at `addr` (db commentsAt). Empty when no
    // image is loaded or analysis has not populated db_ yet. The caller
    // must hold the queryLock_ read side (or be on the GUI thread, where
    // openImage is serialized anyway) — same contract as the other
    // synchronous query methods.
    QList<CommentInfo> commentsAt(dc::Addr addr) const;
    // Every comment in the session db, capped at `limit` rows
    // (commentsInRange over the full address space). Same locking
    // contract as commentsAt.
    QList<CommentInfo> allComments(quint64 limit = 1000) const;

    // Adds a comment at `addr` into the session db. `kind` is one of
    // pre|post|eol|repeatable|function (empty = eol). Returns false with
    // `error` filled on empty text, an unknown kind, no image, or when
    // the analysis db is not ready. Takes the queryLock_ WRITE side
    // internally (db_ mutation, same as renameFunction) — call WITHOUT
    // holding a queryLock_ read lock.
    bool addComment(dc::Addr addr, const QString& kind,
                    const QString& text, QString* error = nullptr);
    // Upsert variant of addComment for collab replay: routes to
    // ReprojDb::setComment (edit-in-place by (addr, kind), else
    // insert) — the same write SyncEngine's Comment op applies — so a
    // peer's comment op replaces the local row instead of appending a
    // duplicate. Same kind vocabulary and locking contract as
    // addComment (takes the queryLock_ write side internally).
    bool setCommentAt(dc::Addr addr, const QString& kind,
                      const QString& text, QString* error = nullptr);

    // ---- collab structural ops (remote peer replay, session-scoped) ----
    // The Collaboration dock replays peer ops through these entry
    // points. Everything here is session-scoped like renames — the
    // workspace views the image bytes directly (ProgramView is
    // read-only), so structural state lives in session overlays/db
    // rows, not in the file.
    //
    // applyBytePatch records a peer PatchBytes op into the session
    // byte-patch overlay consulted by every byte read — disassemble/
    // readBytes/decompile/CFG/xrefs all see patched bytes through the
    // dc::PatchedProgramView decorator (later patches win on overlap).
    // It also marks the session analysis db stale (analysisDirty_) and
    // schedules a background re-analysis into a FRESH ReprojDb (see
    // startReanalysis): the Analyzer's function/item/xref rows were
    // computed from pre-patch bytes and cannot be patched in place.
    // Fails when no image is loaded, the patch is empty/oversized, or
    // [addr, addr+len) is not fully backed by the image.
    bool applyBytePatch(dc::Addr addr, const QByteArray& bytes,
                        QString* error = nullptr);
    // applyXref records a peer AddXref/RemoveXref op into the session
    // analysis db via ReprojDb::addManualXref/removeXref — the same
    // write SyncEngine::applyToDb performs — so xrefsFor() reflects
    // the edge. The desired end-state is also kept in xrefOverrides_
    // and replayed into every fresh analysis db (analyze() clears and
    // rewrites xref rows, which would otherwise resurrect removed
    // edges and drop manual ones). `kind` is a dc::kXref* constant;
    // `add` selects add vs remove. Requires db_ && analysisReady_
    // (same gate as setCommentAt: the Analyzer owns db_ until the
    // pass finishes — a re-analysis keeps the OLD db_ serving reads
    // until the new one is ready, so this stays live mid-rebuild).
    bool applyXref(dc::Addr from, dc::Addr to, int kind, bool add,
                   QString* error = nullptr);
    // applyFunctionCreate records a peer CreateFunction op: `addr`
    // joins the session function set so functions() lists it (display
    // name falls back to sub_0x<hex>; a later rename still wins via
    // nameOverrides_). Requires an executable address.
    bool applyFunctionCreate(dc::Addr addr, QString* error = nullptr);
    // applyFunctionEnd records a peer SetFunctionEnd op: the
    // analyst-chosen exclusive end overrides the symbol/section bound
    // in disassembleFunction() and the `size` functions() reports.
    // The decompile pipeline keeps the symbol-derived extent
    // (documented gap — buildFunction reads the view's symbols).
    bool applyFunctionEnd(dc::Addr addr, dc::Addr end,
                          QString* error = nullptr);
    // applyItemClaim records a peer MakeCode/MakeData/Undefine op —
    // the item-claim OpKinds — into the session analysis db via
    // ReprojDb::makeCode/makeData/undefine (the same writes
    // SyncEngine::applyToDb performs on a real .reproj) and into the
    // itemClaims_ overlay replayed into every fresh re-analysis db,
    // where the claims steer analyze()'s seed-skip/claim rules and
    // dirty_functions invalidation exactly like persisted .reproj
    // analyst items. `opKind` is the dc::OpKind value; `len`,
    // `typeId` and `count` carry the op payload (len must fit u32).
    // Requires an image and db_ && analysisReady_ (same gate as
    // applyXref); also marks analysisDirty_ and schedules a
    // re-analysis because the item ops dirty-mark covering functions.
    // Honest limit: the workspace views stay byte/symbol-driven —
    // claims converge the session db and re-analysis results, they do
    // not restyle the linear disassembly listing (no item-driven view
    // exists to consult them).
    bool applyItemClaim(dc::Addr addr, quint64 len, int opKind,
                        qint64 typeId, quint64 count,
                        QString* error = nullptr);

    // Exposes the query read-write lock so off-GUI-thread callers (the
    // GuiBridge worker thread) can hold the read side across the
    // synchronous query API exactly like the internal queryPool_
    // workers do. Mutating entry points that take the write side
    // themselves (renameFunction, addComment, openImage,
    // stopAnalysis) must be called WITHOUT holding a read lock on this —
    // a same-thread read->write upgrade deadlocks.
    QReadWriteLock& queryLock() { return queryLock_; }

    // ---- entropy / signature / bsim panels (Phase 6 reports) ----
    // One packed/encrypted-region row from the --entropy engine
    // (dc::scanEntropy over the image's allocated file-backed
    // sections). GUI-shaped mirror of dc::EntropyRegion.
    struct EntropyRegionInfo {
        dc::Addr start = 0;
        dc::Addr end = 0;
        QString section;
        double meanEntropy = 0;
        double peakEntropy = 0;
        quint64 size = 0;
        bool executable = false;
    };

    // One signature-match row, normalized across the two corpus
    // engines: .resig masked byte patterns (engine == "resig") and
    // DCSG token signatures (engine == "dcsg"). `coverage` and
    // `matchedTokens` are DCSG-only (0 for resig).
    struct SigMatchRow {
        double score = 0;
        double coverage = 0;
        dc::Addr addr = 0;
        QString funcName;
        QString sigName;
        QString engine;
        size_t matchedTokens = 0;
        // resig tail-reference confirmation (0/0 for dcsg).
        size_t tailHits = 0;
        size_t tailTotal = 0;
        // dc-funcmeta metadata-DB matches only (engine == "meta"):
        // the session-aware display name currently at `addr` and
        // whether it is a synthesized fallback spelling — i.e. whether
        // applyMetaRenames() may upgrade it to sigName. Both stay
        // empty/false for .resig/.dcsg corpus rows.
        QString currentName;
        bool fallbackName = false;
    };

    // ---- SARIF findings (.reproj findings table + legacy comments) ----
    // One finding row. The canonical source is the .reproj `findings`
    // table — structured ruleId/level/message/uri/props/src rows that
    // --sarif-in writes (src/cli/sarif.cpp) alongside its display
    // comments. Rows parsed from the legacy "[sarif:<ruleId>] <level>:
    // <msg>" eol comments are the fallback for databases that predate
    // the table (or carry hand-written sarif comments); the two
    // channels are deduplicated so a dual-written finding appears once
    // (table row wins). Table-only fields (`uri`, `props`, `src`) stay
    // empty on comment rows; `kind` is "table" for structured rows,
    // "sarif" for well-formed comment rows, and "sarif (raw)" when the
    // comment carries the "[sarif:" tag but not the full grammar (the
    // raw comment text is preserved in `message` either way).
    struct FindingInfo {
        QString ruleId;
        QString level;     // error / warning / note / none / "(raw)"
        QString message;
        dc::Addr addr = 0; // finding anchor: the raw result address for
                           // table rows, the function-entry comment
                           // anchor for comment rows (0 = unanchored)
        QString function;  // resolved function name, "" when unknown
        QString kind;      // "table" | "sarif" | "sarif (raw)"
        QString uri;       // artifactLocation.uri (table rows only)
        QString props;     // findings.propsJson verbatim ("" = none)
        QString src;       // producer tag e.g. "sarif" ("" = comment row)
    };

    // Reads a .reproj database's findings: every row of the structured
    // `findings` table first (canonical channel), then "[sarif:"
    // comments that do not duplicate a table row (legacy fallback —
    // dedupe key is ruleId+level+whitespace-normalized message+the
    // comment's function-entry anchor, matching the anchor --sarif-in
    // snaps each result address to). Synchronous; safe to call on the
    // GUI thread for typical databases — requestFindings() is the async
    // variant the dock uses. Returns an empty list and fills `error`
    // when the file is missing, not a database, or unreadable.
    // NOTE: this opens the file through ReprojDb::open, which creates
    // the reproj schema in a valid-but-empty SQLite file — pass real
    // .reproj paths only. `function` resolves through the db's
    // functions table first, then the loaded image's inventory.
    QList<FindingInfo> sarifFindings(const QString& dbPath,
                                     QString* error = nullptr) const;

    // ---- triage report export ----
    // Writes a self-contained triage report (image summary incl. sibling
    // PDB info when found, functions capped cleanly, strings, comments,
    // and session SARIF findings) atomically via QSaveFile. Returns false
    // with `error` filled when no image is loaded, `path` is empty, or
    // the file cannot be written/committed.
    bool exportTriageReportJson(const QString& path,
                                QString* error = nullptr) const;
    bool exportTriageReportHtml(const QString& path,
                                QString* error = nullptr) const;

    // BSim feature set for cross-image diffing: one FuncFeature per
    // inventoried function plus the parallel entry-address vector
    // (FuncFeature carries no address). addrs[i] <-> features[i].
    struct BsimFeatureSet {
        QVector<dc::Addr> addrs;
        std::vector<dc::FuncFeature> features;
        QString error;
    };

    // Synchronous Shannon-entropy scan over the image's allocated
    // file-backed sections (dc::scanEntropy defaults: 256-byte window,
    // 7.0 bits/byte threshold). Pure byte scan — no arch backend
    // needed. Empty when no image is loaded or nothing qualifies.
    QList<EntropyRegionInfo> entropyRegions() const;

    // ---- per-function queries ----
    // Linear decode of the function containing `addr` (or the containing
    // section when no function symbol matches). Uses the view's
    // IArchBackend (RV32/RV64/X64/AArch64 once their backends are linked).
    // Empty when the arch has no backend or the extent is unreadable.
    QVector<DisasmLine> disassembleFunction(dc::Addr addr) const;

    // Linear decode of an arbitrary [start, end) extent, capped at
    // `maxLines` instructions — used for "jump to address" navigation
    // into data (e.g. double-clicked strings), where no function extent
    // exists. Same decode/resync rules as disassembleFunction.
    QVector<DisasmLine> disassembleRange(dc::Addr start, dc::Addr end,
                                         size_t maxLines = 512) const;

    // Runs the decompiler pipeline for the function at `addr` — the same
    // sequence cli/pipeline.cpp's buildOne() uses — and returns the
    // EmitDocument (text + token/source annotations). Runs on a worker
    // thread via requestDecompile(); the synchronous entry point is kept
    // for selftests and small queries. `error` receives the build/emit
    // failure text. Honors decompileOptions() — the session toggles the
    // GUI's Decompile menu exposes.
    std::optional<dc::EmitDocument> decompileFunction(dc::Addr addr,
                                                      QString* error = nullptr) const;

    // ---- decompile options ----
    // Session-scoped toggles for the per-function decompile pipeline.
    // Every flag maps onto a real step of the CLI pipeline
    // (src/cli/pipeline.cpp buildOne()/runPipeline()): `structure` is the
    // --no-structure flag's inverse (structured if/else+loops vs flat
    // label/goto emission), and the pass flags gate the corresponding
    // dc:: passes decompileFunction() runs. Defaults reproduce the CLI's
    // default output exactly. Read on worker threads (atomic bitmask);
    // setDecompileOptions() is called on the GUI thread when an option
    // changes — callers re-issue requestDecompile()/requestCompare() so
    // views refresh (the usual supersede-on-new-request drop applies).
    struct DecompileOptions {
        bool structure = true;        // emitFunction's structured mode
        bool resolveIndirect = true;  // resolveIndirectCallTargets pass
        bool foldConstData = true;    // foldConstDataLoads pass
        bool recoverFrame = true;     // recoverFrame pass
    };
    DecompileOptions decompileOptions() const;
    void setDecompileOptions(const DecompileOptions& options);

    // ---- xrefs ----
    // True once the background Analyzer pass has populated the xref db
    // for the current image (analysisFinished(true) has been delivered).
    // Callee rows are available earlier — they come from the lifted IR,
    // not the db.
    bool analysisReady() const { return analysisReady_; }
    bool analysisRunning() const { return analysisThread_ != nullptr; }

    // Xrefs for the function containing `addr`: incoming call/jump edges
    // recorded by the analyzer db ("caller" rows, needs analysisReady())
    // plus outgoing call edges recovered from the function's lifted IR
    // ("callee" rows, always available). Empty when no image is loaded.
    QList<XrefRow> xrefsFor(dc::Addr addr) const;

    // ---- raw bytes / CFG (hex + CFG views) ----
    // Bytes at `addr` through ProgramView::view, accumulated in chunks
    // so a window crossing an unmapped gap returns the backed prefix
    // (possibly empty). `length` is capped at 1 MiB.
    QByteArray readBytes(dc::Addr addr, quint64 length) const;

    // End of the allocated section containing `addr` (0 when unmapped).
    dc::Addr sectionEnd(dc::Addr addr) const;

    // One basic block of cfgForFunction. Internal blocks keep the
    // Function::blocks order; `insnCount` is the lifted disassembly
    // line count (0 for synthesized external nodes, flagged by
    // `external`). `term` is a short terminator label ("ret", "jump",
    // "cond", "indirect", "tail call", "fall").
    struct CfgBlock {
        dc::Addr start = 0;
        dc::Addr end = 0;
        int insnCount = 0;
        bool external = false;
        QString term;
    };

    // Directed edge between block indices; `kind` is "fall", "branch",
    // "jump", or "call". `label` is the short terminator disassembly
    // text for branch/jump edges when it fits, else a copy of `kind`.
    struct CfgEdge {
        int from = -1;
        int to = -1;
        QString kind;
        QString label;
    };

    struct CfgGraph {
        QString name;
        dc::Addr entry = 0;   // start address of the entry block
        bool ok = false;
        QString error;
        QVector<CfgBlock> blocks;
        QVector<CfgEdge> edges;
    };

    // CFG of the function containing `addr`, built with the same
    // buildFunction pipeline as decompileFunction (no IR passes — this
    // is the raw lifted structure). Direct call and tail-call targets
    // outside the function extent become extra blocks flagged
    // external=true. Runs synchronously on the calling thread.
    CfgGraph cfgForFunction(dc::Addr addr) const;

    // ---- async queries (worker pool; results on the GUI thread) ----
    // Each request*() queues the equivalent synchronous query above on
    // queryPool_ and returns a request id (>0; 0 = no image / rejected).
    // Results are delivered through the matching *Finished signal with
    // the request's `addr` so receivers can drop stale responses.
    //
    // Stale handling: requests of the same kind supersede each other —
    // only the most recently issued request's result is emitted (older
    // in-flight results are discarded inside the controller). byte-page
    // requests are the exception: every completion is delivered tagged
    // by id, because HexView consumes them as sequential page fills.
    //
    // Thread safety: workers hold queryLock_ for reading while running
    // the query; openImage()/stopAnalysis() take the write side, so an
    // image swap can never free view_/db_ out from under a running
    // query (it waits for in-flight queries to finish first).
    quint64 requestDecompile(dc::Addr addr);
    quint64 requestXrefs(dc::Addr addr);
    quint64 requestCfg(dc::Addr addr);
    quint64 requestDisasmFunction(dc::Addr addr);
    quint64 requestBytes(dc::Addr addr, quint64 length);

    // Paired decompile for the Compare view: runs decompileFunction()
    // for both `a` and `b` on ONE worker (sequentially — keeps the
    // queryLock_ read hold to a single job and bounds pool pressure).
    // Supersede-on-new-request semantics like the other tagged kinds.
    quint64 requestCompare(dc::Addr a, dc::Addr b);

    // Async signature-corpus match: loads `corpusPath` on a worker —
    // .resig binary ("DCRS" magic, dc/resig.hpp) or DCSG signature
    // corpus (binary "DCSG" or "DCSG 1" text, dc/sig.hpp) — and matches
    // it against the image via matchResig/matchSignatures. Corpus
    // format is sniffed by magic/header, not extension. Supersede-on-
    // new-request like the other tagged kinds; only the newest
    // request's result is emitted. Returns 0 with no image.
    quint64 requestSigMatch(const QString& corpusPath);

    // Async dc-funcmeta metadata-DB match (the GUI half of
    // --meta-import): loads `dbPath` — a JSON-lines
    // {"format":"dc-funcmeta","version":1} file (see
    // apps/re-gui/src/MetaDb.hpp) — into a ResigBundle and matches it
    // with the same dc::matchResig engine --meta-import uses. Hits are
    // normalized to SigMatchRow (engine == "meta", sigName = the DB
    // name), ambiguity-filtered exactly like
    // src/cli/metadb.cpp's filterAmbiguousMetaHits (several entries
    // tying at the top score with different names drop the address),
    // then enriched on the GUI thread with the session-aware current
    // name + fallbackName flag. Supersede-on-new-request like the
    // other tagged kinds. Returns 0 with no image.
    quint64 requestMetaMatch(const QString& dbPath);

    // Applies meta-DB match rows as renames under the --meta-import
    // fallback-only rule: a row's sigName lands ONLY when the current
    // function name is a synthesized fallback ("entry", "sub_<hex>",
    // "sub_0x<hex>", "sub_<dec>" matching the entry) — symbol/DWARF/
    // --rename/session-override names always win. DB names in the
    // generated namespace (isGeneratedSymbolName port) and names
    // already taken by another function are skipped, first-come per
    // address (rows arrive score-sorted). Each applied rename goes
    // through renameFunction() — same ElfFile/session-override paths
    // as Edit → Rename. Runs synchronously on the calling (GUI)
    // thread; call WITHOUT holding queryLock_. Returns the applied
    // count; `error` summarizes skips/failures, `renamed` (optional)
    // collects the resolved entry addresses.
    int applyMetaRenames(const QList<SigMatchRow>& rows, QString* error,
                         QVector<dc::Addr>* renamed = nullptr);

    // Async dc-funcmeta metadata-DB export (the GUI half of
    // --meta-export): snapshots the session-aware function inventory,
    // builds one resig pattern per function via dc::buildResigEntry
    // (skipping fallback/generated names like metaExportableName),
    // and writes the JSON-lines file. Session renames therefore flow
    // into the DB the same way --reproj export carries analyst names.
    // Supersede-on-new-request. Returns 0 with no image / empty path.
    quint64 requestMetaExport(const QString& outPath);

    // Async BSim feature extraction for cross-image diffing: lifts
    // every inventoried function with the raw buildFunction pipeline
    // (same recipe as cli/diffcli.cpp — no IR passes) and extracts a
    // FuncFeature per function plus parallel entry addresses. Heavy
    // on large images — always async. Supersede-on-new-request.
    // Returns 0 with no image.
    quint64 requestBsimFeatures();

    // Async wrapper over sarifFindings() for the Findings dock: the
    // .reproj path is snapshotted on the calling thread, the scan runs
    // on queryPool_ under the queryLock_ read side (it still touches
    // view_ for the function-name fallback), and the result arrives via
    // findingsFinished. Supersede-on-new-request like the other tagged
    // kinds — only the newest request's result is emitted. Unlike the
    // other request*() kinds this does NOT require a loaded image (a
    // findings .reproj is image-independent; names just resolve
    // emptier without one). Returns 0 only for an empty path.
    quint64 requestFindings(const QString& dbPath);

    // ---- project (.reproj) version diff ----
    // .reproj files store only latest state (no history), so the diff
    // is always BETWEEN two project files: functions matched by entry
    // address, compared on analyst-visible state — name (functions
    // table + symbol fallback), recorded signature (retype fn_type_
    // meta -> types blob, else functions.proto SigOverride extras),
    // extent size, and the comment multiset inside each function's
    // extent. Comments anchored outside every function extent diff as
    // "(comments)" pseudo-entries keyed by their own address.
    //
    // One output row per detected change — a function that was both
    // renamed and retyped produces two rows. `nameA`/`nameB`, `sigA`/
    // `sigB`, `commentsA`/`commentsB` carry the per-side values ("")
    // for the absent side; `sizeA`/`sizeB` are hex extent sizes (""
    // when unknown); `note` is a short human detail (e.g. "3 -> 5
    // comment(s)", "type metadata changed").
    struct ProjectDiffRow {
        enum class Kind { Added, Removed, Renamed, Retyped, Resized,
                          Comments };
        Kind kind = Kind::Added;
        dc::Addr addr = 0;
        QString nameA, nameB;
        QString sigA, sigB;
        QString sizeA, sizeB;
        QString commentsA, commentsB;  // joined "kind: text" lines
        QString note;
    };

    // Synchronous file-vs-file diff (safe on any thread — touches no
    // image state). `error` receives the first load failure (missing
    // file, not a database, unreadable). Returns rows sorted by
    // address; identical projects produce an empty list.
    QList<ProjectDiffRow> projectDiff(const QString& pathA,
                                      const QString& pathB,
                                      QString* error = nullptr) const;

    // Async wrapper over projectDiff() for the Project Diff dock: both
    // paths are snapshotted on the calling thread; the scan runs on
    // queryPool_ (no queryLock_ — pure file I/O, no view_/db_ access).
    // Supersede-on-new-request like the other tagged kinds. Returns 0
    // when either path is empty.
    quint64 requestProjectDiff(const QString& pathA,
                               const QString& pathB);

    // Batch export ("decompile everything"): walks the function
    // inventory and runs decompileFunction() — honoring decompileOptions()
    // — for every entry on ONE worker job. The inventory is snapshotted
    // on the calling (GUI) thread; each function's decompile holds the
    // queryLock_ read side only for its own duration, so an image swap
    // can interleave between functions (the generation tag then aborts
    // the export and drops its deliveries, same as other queries).
    // Per-function EmitDocument texts are concatenated verbatim — each
    // keeps its own `/* name @ 0xADDR */` header comment — under a
    // one-line banner naming the source image. Functions that fail are
    // replaced by a `/* name @ 0xADDR: decompile failed — ... */`
    // comment so the document stays compilable-shaped.
    //
    // Progress is reported per finished function through
    // exportAllProgress; the concatenated document arrives once via
    // exportAllFinished. Supersede-on-new-request: only the newest
    // request's completion is delivered (older jobs keep running but
    // their results are dropped). Returns 0 with no image / empty
    // inventory.
    quint64 requestDecompileAll();

    // ---- renames (session-scoped edits) ----
    // Renames the function containing `addr` (interior addresses are
    // resolved to the function entry). For ELF32 images backed by
    // ElfFile this mutates the symbol tables via ElfFile::renameSymbolAt
    // — the same path the CLI's --rename uses — so the new name flows
    // into functions()/labelFor()/CFG names AND the next decompile
    // (emit reads the view's symbol tables). A synthesized sub_<addr>
    // target with no symbol row gets a discovered symbol instead.
    //
    // For non-ElfFile views (ELF64/PE/Mach-O via ImageProgramView,
    // which is deliberately read-only) the rename is kept in a session
    // override map: functions()/labelFor()/CFG names reflect it, but
    // decompile/disassembly text keeps the original symbol spelling.
    //
    // The in-memory analysis ReprojDb (db_) also gets renameFunction
    // when populated — it is ":memory:"-backed, so there is no .reproj
    // file and therefore no .reops op-log sidecar to record into
    // (recordDbOpsToRepros lives in src/cli, unreachable from this
    // target). Renames are session-scoped: they die with the image.
    // Returns false with `error` filled on invalid input or when no
    // image is loaded.
    bool renameFunction(dc::Addr addr, const QString& name,
                        QString* error = nullptr);
    // Cheap name sanity check shared by the GUI prompt and selftests:
    // non-empty after trimming, no whitespace/control characters.
    static bool isValidSymbolName(const QString& name);
    // Resolves `addr` to its function entry: symbol/discovered-table
    // hits return the symbol value, other executable addresses return
    // `addr` itself (the synthesized sub_<addr> case), everything else
    // returns 0. Cheap — symbol-table lookups only, no lifting.
    dc::Addr functionEntryFor(dc::Addr addr) const;

    // Resolves a C identifier printed by the emitter to a function
    // entry — the goto-definition lookup behind the decompile view's
    // Ctrl+click. Exact match against the session-aware inventory
    // names (functions(), overrides applied) wins; a unique
    // case-insensitive substring match is the fallback, mirroring the
    // Compare dialog's reference resolution. The address-derived
    // fallback spellings — "sub_<hex>" (emitter), "sub_0x<hex>"
    // (inventory), "sub_<dec>" (unnamed-symbol fallback) — parse to an
    // address that must be executable. Returns 0 when nothing
    // resolves. Cheap — symbol tables only, no lifting.
    dc::Addr functionEntryForName(const QString& name) const;
    // True when the active view exposes mutable symbol tables
    // (ElfFile / ELF32): renameFunction edits flow into decompile
    // output. False for ImageProgramView-backed images (ELF64/PE/
    // Mach-O), where renames are session display overrides only.
    bool hasMutableSymbols() const;

    // ---- signature overrides (session-scoped --type edits) ----
    // Sets or clears the emitter signature override for the function
    // containing `addr` — the same dc::SigOverride the CLI's --type
    // flag and .reproj project files carry. Grammar mirrors
    // src/script.cpp parseSig: `void` | TYPE | TYPE(p0,p1,...) |
    // void(p0,...); a `...` token inside the list marks variadic. An
    // empty spec or `auto` clears the override. Interior addresses
    // resolve to the function entry; type tokens print verbatim (the
    // emitter's own spelling rules apply, e.g. `void *`, `struct S`).
    //
    // Overrides live in a session map keyed by entry address and feed
    // emitFunction()'s typeOverrides argument inside decompileFunction()
    // — so they apply to EVERY view backend (unlike renames, which need
    // mutable symbol tables to reach decompile output) and flow into
    // the central view, compare pairs, and batch export. Session-scoped:
    // lost when the image closes. Returns false with `error` filled on
    // invalid spec or when no image is loaded.
    bool setSignatureOverride(dc::Addr addr, const QString& spec,
                              QString* error = nullptr);
    // Canonical spelling of the active override for `addr` ("" when
    // none) — dialog prefill/status text. Interior addresses resolve
    // to the function entry.
    QString signatureOverrideFor(dc::Addr addr) const;
    // True when `addr`'s function carries an override.
    bool hasSignatureOverride(dc::Addr addr) const;

signals:
    void imageLoaded(const QString& path);
    void imageLoadFailed(const QString& path, const QString& error);
    // Emitted on the GUI thread when the background analysis pass
    // finishes (ok=false carries the failure text; a cancelled pass —
    // caused by opening another image — is not reported).
    void analysisFinished(bool ok, const QString& error);

    // Async query completions (see request*() above). All are emitted
    // on the GUI thread; only the newest request of each kind produces
    // a signal except bytesFinished, which carries its request id.
    void decompileFinished(dc::Addr addr,
                           const std::optional<dc::EmitDocument>& doc,
                           const QString& error);
    void xrefsFinished(dc::Addr addr, const QList<XrefRow>& rows);
    void cfgFinished(dc::Addr addr, const CfgGraph& graph);
    void disasmFinished(dc::Addr addr,
                        const QVector<DisasmLine>& lines);
    void bytesFinished(quint64 requestId, dc::Addr addr,
                       const QByteArray& bytes);
    // compareFinished carries both sides independently: either doc may
    // be empty (with its own error text) when that side failed to
    // decompile while the other succeeded.
    void compareFinished(dc::Addr a, dc::Addr b,
                         const std::optional<dc::EmitDocument>& docA,
                         const std::optional<dc::EmitDocument>& docB,
                         const QString& errorA, const QString& errorB);
    // Batch-export progress/completion (see requestDecompileAll()).
    // exportAllProgress fires once per finished function;
    // exportAllFinished carries the whole concatenated document (empty
    // when ok=false) plus the exported/failed tallies. `error` summarizes
    // the first per-function failure when `failed` > 0.
    void exportAllProgress(int done, int total);
    void exportAllFinished(bool ok, const QString& text,
                           const QString& error, int exported, int failed);
    // Signature-corpus match completion (see requestSigMatch). Emitted
    // only for the newest request; `error` carries load/match failures
    // (rows is empty then).
    void sigMatchFinished(const QString& corpusPath,
                          const QList<SigMatchRow>& rows,
                          const QString& error);
    // dc-funcmeta match completion (see requestMetaMatch). Emitted
    // only for the newest request; `ambiguous` counts addresses
    // dropped by the multi-name top-score tie rule (rows is empty on
    // load/match failure, which `error` describes).
    void metaMatchFinished(const QString& dbPath,
                           const QList<SigMatchRow>& rows, int ambiguous,
                           const QString& error);
    // dc-funcmeta export completion (see requestMetaExport). Emitted
    // only for the newest request; `entries` is the written row count.
    void metaExportFinished(const QString& outPath, bool ok,
                            const QString& error, int entries);
    // BSim feature-set completion (see requestBsimFeatures). Emitted
    // only for the newest request; `set.error` carries failures.
    void bsimFeaturesFinished(const BsimFeatureSet& set);
    // Findings scan completion (see requestFindings). Emitted on the
    // GUI thread for the newest request only; `error` carries
    // open/scan failures (rows is empty then).
    void findingsFinished(const QString& dbPath,
                          const QList<FindingInfo>& rows,
                          const QString& error);
    // Project-diff completion (see requestProjectDiff). Emitted on the
    // GUI thread for the newest request only; `error` carries the
    // first .reproj load failure (rows is empty then). Both paths are
    // echoed so receivers can drop stale deliveries.
    void projectDiffFinished(const QString& pathA,
                             const QString& pathB,
                             const QList<ProjectDiffRow>& rows,
                             const QString& error);
    // Emitted after a successful renameFunction(), on the GUI thread.
    // `addr` is the resolved function entry.
    void functionRenamed(dc::Addr addr, const QString& name);
    // Emitted on the GUI thread after a successful addComment() or
    // setCommentAt() — `addr` is the comment anchor. Covers every
    // writer (Edit-menu adds, GuiBridge ops, collab remote-op replay),
    // so views re-render their comment layer through one path: the
    // decompile view re-issues its document when the anchor resolves
    // into the displayed function.
    void commentChanged(dc::Addr addr);

private:
    QString imagePath_;
    QString pdbPath_;
    int pdbTypeCount_ = 0;

    // Ownership order matters: imageView_ borrows *image_, so image_ is
    // declared (and destroyed) after it — members are destroyed in
    // reverse declaration order.
    std::unique_ptr<dc::ElfFile> elf_;
    std::unique_ptr<dc::BinaryImage> image_;
    std::unique_ptr<dc::ImageProgramView> imageView_;
    // Patch-aware decorator over whichever backend view_ points at
    // (ElfFile or ImageProgramView). Byte-consuming pipeline paths —
    // decompile/CFG/xrefs/disasm/hex — read through it so collab
    // PatchBytes ops are visible outside the pristine image; symbol,
    // inventory and the background Analyzer keep the pristine view_.
    // Declared after imageView_ so it is destroyed first (it holds a
    // reference, not ownership, but teardown order stays obvious).
    std::unique_ptr<dc::PatchedProgramView> patchedView_;
    // Non-owning view of whichever backend is active.
    dc::ProgramView* view_ = nullptr;

    // Arch descriptor for the passes (archById(view_->arch()), RV32
    // fallback for ids without a descriptor).
    const dc::ArchInfo& archInfo() const;

    // Resolves the buildFunction seed for `addr` (functionAt, then the
    // function/symbol/discovered tables by entry, then a synthesized
    // sub_<addr> seed for executable addresses). Shared by
    // decompileFunction and xrefsFor. Returns false with `error` filled.
    bool functionSeed(dc::Addr addr, dc::ElfSymbol* sym,
                      QString* error) const;

    // Display name for an address: containing/entry function symbol,
    // else "0x<hex>". Session rename overrides win over symbol tables.
    QString labelFor(dc::Addr addr) const;

    // Shared linear-decode loop for disassembleFunction/
    // disassembleRange (member so it can consult the byte-patch
    // overlay). Decodes [start, end) with the view's IArchBackend;
    // undecodable bytes resync by minInsnBytes and print as .byte
    // lines.
    QVector<DisasmLine> decodeRange(dc::Addr start, dc::Addr end,
                                    size_t maxLines) const;

    // ---- session byte-patch overlay (collab PatchBytes replay) ----
    struct BytePatch {
        dc::Addr addr = 0;
        QByteArray bytes;
    };
    // Entries apply in arrival order — a later patch wins on overlap.
    // This QVector is the source of truth; syncBytePatchesToView()
    // republishes it to patchedView_ as an immutable dc patch set after
    // every mutation (and on image open, which clears it).
    mutable QReadWriteLock patchesLock_;
    QVector<BytePatch> bytePatches_;
    // Rebuilds the decorator's patch set from bytePatches_. Called after
    // applyBytePatch appends (outside patchesLock_) and implicitly fresh
    // on openImage (a new empty decorator is constructed there).
    void syncBytePatchesToView();

    // ---- session rename overrides ----
    // Only populated for views with no mutation API (non-ElfFile
    // images); ElfFile renames go straight into the symbol tables.
    // Keyed by function entry address. When both locks are held
    // (renameFunction), queryLock_ is taken first — never the reverse —
    // so worker threads holding the query read lock can still resolve
    // names while a rename waits for the write side.
    QString overrideName(dc::Addr addr) const;
    mutable QReadWriteLock namesLock_;
    std::unordered_map<dc::Addr, std::string> nameOverrides_;
    // Remote function ops (collab CreateFunction/SetFunctionEnd
    // replay): function entries the image has no symbol for, plus
    // analyst-chosen exclusive ends keyed by entry. Guarded by
    // namesLock_ — same per-image lifetime as nameOverrides_ (cleared
    // in openImage alongside it).
    std::set<dc::Addr> collabFunctions_;
    std::unordered_map<dc::Addr, dc::Addr> functionEndOverrides_;
    // Session signature overrides keyed by function entry (see
    // setSignatureOverride). Same namesLock_ guard; readers copy the
    // (tiny) map under the read side rather than holding the lock
    // across a whole emit, so GUI-thread inventory calls never stall
    // behind a decompile.
    dc::TypeOverrides sigOverrides_;

    // ---- background auto-analysis (xref db) ----
    void startAnalysis();
    void stopAnalysis();

    // Patch-triggered re-analysis (collab PatchBytes invalidation).
    // scheduleReanalysis() debounces applyBytePatch calls (~400 ms) so
    // a burst of peer patches produces ONE pass; startReanalysis()
    // launches it. The pass rebuilds into a PRIVATE fresh ReprojDb on
    // the analysis thread — the live db_ keeps serving queries and
    // GUI-thread mutations until the queued completion swaps it in —
    // then carries session state over (full comment multiset +
    // xrefOverrides_) and emits analysisFinished, which is also the
    // views' refresh trigger. analysisDirty_ stays set while a pass
    // is pending/running-needed: patches landing mid-run re-set it
    // and the completion schedules the follow-up pass, so the db
    // converges to the latest patch set. GUI-thread only.
    void scheduleReanalysis();
    void startReanalysis();

    // In-memory .reproj database the Analyzer fills on the worker
    // thread; read on the GUI thread only after analysisReady_ is set
    // (which happens in the queued analysisFinished delivery).
    std::unique_ptr<dc::ReprojDb> db_;
    dc::Analyzer analyzer_;
    QThread* analysisThread_ = nullptr;
    bool analysisReady_ = false;
    // Bumped per analysis run; the queued analysisFinished delivery
    // carries the generation it belongs to and drops itself when a newer
    // run (or teardown) superseded it.
    std::uint64_t analysisGen_ = 0;

    // ---- patch-triggered re-analysis state (GUI thread only) ----
    // Set by applyBytePatch: the session db_'s analysis rows
    // (functions/items/xrefs) reflect pre-patch bytes and a fresh-db
    // re-analysis is owed. Cleared when a re-analysis launches; any
    // patch landing while a pass runs re-sets it and the pass's
    // completion schedules the follow-up. Reset by openImage.
    bool analysisDirty_ = false;
    // Debounce flag for scheduleReanalysis()'s single-shot timer.
    bool reanalysisScheduled_ = false;
    // Desired end-state of peer AddXref/RemoveXref ops keyed by
    // (from, to, kind): true = the edge must exist, false = it must be
    // absent. Replayed into every fresh analysis db on swap —
    // analyze()'s clearFunctionRows deletes xrefs originating inside
    // rebuilt extents, which would otherwise silently drop manual
    // edges and resurrect peer-removed auto edges. GUI-thread only
    // (applyBytePatch/applyXref are invoked from the collab replay
    // path on the GUI thread; the swap replay runs there too).
    std::map<std::tuple<dc::Addr, dc::Addr, int>, bool> xrefOverrides_;
    // Peer item-claim ops (collab MakeCode/MakeData/Undefine replay)
    // in arrival order — only winning ops reach this point, so replay
    // order IS the converged op order and ReprojDb's interval surgery
    // reproduces the shared end state. Replayed into every fresh
    // re-analysis db BEFORE Analyzer::analyze() runs: the claims steer
    // seedSkipped()/claimRange()/claimGaps() and their
    // dirty_functions meta exactly like analyst items persisted in a
    // .reproj (analyze() never wipes the items table). GUI-thread
    // only (same discipline as xrefOverrides_); cleared in openImage.
    struct ItemClaim {
        dc::Addr addr = 0;
        uint32_t len = 0;
        uint8_t itemKind = dc::kItemUnexplored;
        int32_t typeId = -1;
        uint32_t count = 0;
    };
    QVector<ItemClaim> itemClaims_;
    // Shared ReprojDb write for one claim — used by applyItemClaim on
    // the live db_ and by the re-analysis worker on the fresh db.
    static dc::Result<void> claimToDb(dc::ReprojDb& db,
                                      const ItemClaim& claim);

    // ---- async query pool ----
    // Read side is taken by worker threads for the duration of each
    // query; the write side is taken by openImage()/stopAnalysis() (and
    // briefly when analysisReady_ flips) so image/db state is never
    // mutated under an in-flight read.
    QReadWriteLock queryLock_;
    QThreadPool queryPool_;
    // Bumped under the write lock on every image swap; results computed
    // against an older generation are dropped before delivery.
    quint64 queryGen_ = 0;
    // Monotonic request ids plus the latest-request tag per
    // supersede-on-new-request kind (bytes requests are not tagged —
    // receivers match them by id).
    quint64 nextQueryId_ = 0;
    quint64 lastDecompileReq_ = 0;
    quint64 lastXrefsReq_ = 0;
    quint64 lastCfgReq_ = 0;
    quint64 lastDisasmReq_ = 0;
    quint64 lastCompareReq_ = 0;
    quint64 lastExportReq_ = 0;
    quint64 lastSigMatchReq_ = 0;
    quint64 lastMetaMatchReq_ = 0;
    quint64 lastMetaExportReq_ = 0;
    quint64 lastBsimReq_ = 0;
    quint64 lastFindingsReq_ = 0;
    quint64 lastProjectDiffReq_ = 0;

    // Packed DecompileOptions bitmask (see the anonymous-namespace flag
    // constants in WorkspaceController.cpp). Atomic because query workers
    // read it while the GUI thread may rewrite it via
    // setDecompileOptions().
    std::atomic<std::uint32_t> decompileFlags_;
};
