#pragma once

// MainWindow — dockable workspace shell: central DecompileView, Functions
// dock (left), Strings dock (right), Linear Disassembly dock (bottom).
// Owns the WorkspaceController and wires view signals to it.

#include "dc/arch.hpp"
#include "dc/emit.hpp"

#include "CollabSession.hpp"  // PeerRow (collab follow-peer slot)
#include "WorkspaceController.hpp"

#include <QElapsedTimer>
#include <QMainWindow>
#include <QList>
#include <QVector>

#include <optional>
class DecompileView;
class CompareView;
class QAction;
class LinearDisasmView;
class HexView;
class CfgView;
class FunctionListDock;
class StringsDock;
class CommentsDock;
class XrefsDock;
class EntropyDock;
class SigDock;
class DiffDock;
class FindingsDock;
class ProjectDiffDock;
class DebugDock;
class AiAssistDock;
class CollabDock;
class ScriptDock;
class QDockWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    // Loads an image and populates all docks; returns false (with a
    // status-bar message) on failure.
    bool openImage(const QString& path);

    // The session controller (read-only access for tests/tools).
    WorkspaceController* controller() const { return controller_; }
    // The embedded scripting console dock (used by --script CLI flag).
    ScriptDock* scriptDock() const { return scriptDock_; }
    // Opens the keyboard-driven Command Palette (Ctrl+K / Ctrl+P).
    void showCommandPalette();

    // Prompt-less rename: applies WorkspaceController::renameFunction
    // for `addr` and refreshes the docks/views. This is the code path
    // behind Edit → Rename Function… and the Functions dock context
    // menu; --selftest-gui drives it directly (no QInputDialog).
    // Returns false with a status-bar message on failure.
    bool renameFunctionAt(dc::Addr addr, const QString& name);

    // Prompt-less compare: queues a paired decompile of `a` vs `b`
    // into the Compare dock (side-by-side / unified line diff). The
    // code path behind View → Compare Function…; --selftest-gui
    // drives it directly (no QInputDialog). Returns false when no
    // image is loaded or either address is 0.
    bool compareFunctions(dc::Addr a, dc::Addr b);

    // Font zoom — the exact code paths behind the View-menu zoom
    // actions and Ctrl+wheel. direction is +1/-1 in 10% steps clamped
    // to [50, 400] percent; the resets return to 100%. codezoom scales
    // every fixed-pitch widget (decompile/disasm/hex/compare/mono
    // docks), uizoom scales the default application font; both persist
    // in QSettings immediately. Public so --selftest-gui and tools can
    // drive them without synthesizing shortcuts.
    void adjustCodeZoom(int direction);
    void adjustUiZoom(int direction);
    void resetCodeZoom();
    void resetUiZoom();
    // Restore default dock placement and foreground tabs (View → Reset Layout).
    void resetDockLayout();
    int codeZoomPercent() const { return codeZoomPercent_; }
    int uiZoomPercent() const { return uiZoomPercent_; }

    // Prompt-less signature override — the same code path as Edit →
    // Set Function Signature… and the Functions dock context menu.
    // `spec` uses the --type grammar (`void` | TYPE | TYPE(params);
    // empty/`auto` clears). Applies
    // WorkspaceController::setSignatureOverride and re-decompiles the
    // affected views. --selftest-gui drives it directly (no
    // QInputDialog). Returns false with a status-bar message on
    // invalid spec or when no image is loaded.
    bool setSignatureAt(dc::Addr addr, const QString& spec);
    // Prompt-less comment add/edit — the same code path as Edit →
    // Add Comment… minus the dialogs. `kind` is one of
    // pre|post|eol|repeatable|function (empty = eol). Upserts the
    // session-db comment at `addr` (WorkspaceController::setCommentAt —
    // the same write collab Comment ops apply), refreshes the decompile
    // view via the commentChanged signal when the anchor is inside the
    // displayed function, and streams the op into the active collab
    // session. Returns false with a status-bar message on failure.
    // --selftest-gui drives it directly (no QInputDialog).
    bool addCommentAt(dc::Addr addr, const QString& kind,
                      const QString& text);
    // Streams a mutation that happened OUTSIDE the Edit-menu paths
    // (today: GuiBridge ops — MCP-driven rename/type_override/
    // add_comment) into the active collab session as an op, so bridge
    // edits propagate like menu edits. `kind` is a GuiBridge edit
    // kind (0=rename: a=name; 1=setType: a=spec; 2=comment: a=kind,
    // b=text). No-op without a collab session or collab dock.
    void streamCollabEdit(int kind, quint64 addr, const QString& a,
                          const QString& b);

    // Prompt-less decompile-options path — the same code the Decompile
    // menu's checkable actions run. Applies `opt` to the controller and
    // refreshes the views that embed decompiled text (central view is
    // re-decompiled; a populated compare dock re-issues its pair).
    // Returns false with a status-bar message when no image is loaded.
    bool setDecompileOptions(
        const WorkspaceController::DecompileOptions& opt);
    WorkspaceController::DecompileOptions decompileOptions() const {
        return controller_->decompileOptions();
    }
    // Selftest/tooling hook: the checkable Decompile-menu action for
    // `key` ("structure", "resolveIndirect", "foldConstData",
    // "recoverFrame"), or nullptr.
    QAction* decompileOptionAction(const QString& key) const;

    // Prompt-less signature-corpus match — the same code path as the
    // Signatures dock's "Match Corpus…" button minus the file dialog.
    // Kicks WorkspaceController::requestSigMatch(path) and fills the
    // dock when sigMatchFinished lands. Returns false when no image
    // is loaded or the path is empty. --selftest-gui drives it.
    bool matchSignatureCorpus(const QString& path);
    // Signature-match row count in the Signatures dock (0 before a
    // match completes). --selftest-gui hook.
    int signatureMatchRowCount() const;
    // Entropy-region row count in the Entropy dock (populated on
    // image load). --selftest-gui hook.
    int entropyRegionCount() const;

    // Prompt-less Diff-dock drives for --selftest-gui: open the
    // compare image, kick feature extraction on both sides, run the
    // match. Each returns false when preconditions aren't met (no
    // primary image, no compare image, features not ready). Row
    // counts come from the dock's own introspection.
    bool diffOpenCompareImage(const QString& path);
    bool diffExtractFeatures();
    bool diffRunMatch();
    bool hasDiffCompareImage() const;
    int diffFeatureCountA() const;
    int diffFeatureCountB() const;
    int diffMatchRowCount() const;

    // Prompt-less Findings-dock drives for --selftest-gui. Findings
    // come from a .reproj database — the structured `findings` table
    // plus legacy "[sarif:...]" comments (written by the CLI's
    // --sarif-in import); the dock does not watch files.
    // loadFindingsDatabase() is the same path View → Load Findings
    // Database… runs minus the file dialog; it queues
    // WorkspaceController::requestFindings() and the dock fills when
    // findingsFinished lands (async — poll findingCount()). Returns
    // false when the path is empty or no image is loaded.
    // findingCount() is the dock's row count (0 before a database
    // loads).
    bool loadFindingsDatabase(const QString& path);
    int findingCount() const;

    // Prompt-less Project Diff drives for --selftest-gui: file-vs-file
    // diff of two .reproj databases (no history exists inside a
    // .reproj, so the honest compare is always between two project
    // files). projectDiffCompare() is the same path the dock's Compare
    // button runs minus the file dialogs; it queues
    // WorkspaceController::requestProjectDiff() and the dock fills
    // when projectDiffFinished lands (async — poll
    // projectDiffRowCount()). Returns false when either path is empty.
    bool projectDiffCompare(const QString& pathA, const QString& pathB);
    int projectDiffRowCount() const;

    // Prompt-less batch export — the same code path as Decompile →
    // Export All Decompilation… minus the QFileDialog. Queues
    // WorkspaceController::requestDecompileAll() and writes the
    // concatenated document to `path` when it completes (status-bar
    // progress while it runs). Returns false with a status-bar message
    // when no image is loaded, the path is empty, or an export is
    // already in flight.
    bool exportAllDecompilation(const QString& path);

protected:
    void closeEvent(QCloseEvent* event) override;
    // Application-wide filter for Ctrl+wheel font zoom: scales the
    // code/monospace views when the wheel gesture lands on a widget
    // using a fixed-pitch font. Installed on qApp in the constructor.
    bool eventFilter(QObject* obj, QEvent* event) override;

private slots:
    void onOpenImage();
    void onFunctionActivated(dc::Addr addr);
    void onStringActivated(dc::Addr addr);
    void onXrefActivated(dc::Addr addr);
    // Disassembly cursor moved (addressChanged): refresh the collab
    // presence "cursor" field so peers see where this analyst is
    // looking inside the active function.
    void onDisasmCursorChanged(dc::Addr addr);
    // Hex-dock cursor moved (HexView::addressChanged): refresh the
    // collab presence "hex" field.
    void onHexCursorChanged(dc::Addr addr);
    // DecompileView Ctrl+click: `addr` is the resolved function entry
    // candidate (normalized + validated here); `name` is the token
    // text that failed to resolve.
    void onGotoDefinition(dc::Addr addr);
    void onGotoDefinitionMissed(const QString& name);
    // DecompileView context-menu "Find References": show `addr`'s
    // function xrefs in the Xrefs dock.
    void onFindReferences(dc::Addr addr);
    void onCfgBlockActivated(dc::Addr start, dc::Addr end);
    void onAnalysisFinished(bool ok, const QString& error);
    void onImageLoaded(const QString& path);
    void onImageLoadFailed(const QString& path, const QString& error);
    // Async query completions from WorkspaceController (see
    // request*()). Each drops results whose addr is no longer the
    // active selection.
    void onDecompileFinished(
        dc::Addr addr, const std::optional<dc::EmitDocument>& doc,
        const QString& error);
    void onDisasmFinished(
        dc::Addr addr,
        const QVector<WorkspaceController::DisasmLine>& lines);
    void onXrefsFinished(dc::Addr addr,
                         const QList<WorkspaceController::XrefRow>& rows);
    void onExportCfg();
    void onCompareFunction();
    void onInspectVmBytecode();
    void onShowFunctionSummary();
    void onDecompileOptionToggled();
    void syncDecompileOptionActions();
    void onRenameFunction();
    void onRenameFunctionAt(dc::Addr addr);
    // Edit → Set Function Signature… (active function) and the
    // Functions-dock context-menu variant (explicit row address).
    void onSetSignature();
    void onSetSignatureAt(dc::Addr addr);
    // Edit → Add Comment… (dialog wrapper over addCommentAt) and the
    // controller's commentChanged signal (every comment writer:
    // local adds, GuiBridge ops, collab remote replay).
    void onAddComment();
    void onCommentChanged(dc::Addr addr);
    // Comments-dock row activation (double-click/Enter): navigate to
    // the comment's anchor — full decompile path inside a function
    // (disasm cursor parked on the row), bounded decode window for
    // out-of-function anchors.
    void onCommentActivated(dc::Addr addr);
    // Decompile → Export All Decompilation… (File dialog, then the
    // prompt-less exportAllDecompilation() path) and the async
    // completions it drives.
    void onExportAllDecompile();
    void onExportAllProgress(int done, int total);
    void onExportAllFinished(bool ok, const QString& text,
                             const QString& error, int exported,
                             int failed);
    // Phase 6 panels: entropy-region jump (hex/disasm window, like
    // strings — packed regions are data, not functions), signature
    // corpus match completion + row jump, and the Diff dock's
    // cross-image pair compare + status forwarding.
    void onEntropyRegionActivated(dc::Addr addr);
    void onSigCorpusMatchRequested(const QString& path);
    void onSigMatchFinished(const QString& corpusPath,
                            const QList<WorkspaceController::SigMatchRow>&
                                rows,
                            const QString& error);
    void onSigMatchActivated(dc::Addr addr);
    // dc-funcmeta metadata DB (Signatures dock "Match Meta DB…" +
    // File → Export Function Metadata…): async match completion,
    // fallback-only rename apply (batch + per-row context menu), and
    // the export completion.
    void onMetaMatchRequested(const QString& path);
    void onMetaMatchFinished(
        const QString& dbPath,
        const QList<WorkspaceController::SigMatchRow>& rows,
        int ambiguous, const QString& error);
    void onApplyMetaNames();
    void onMatchApplyRequested(dc::Addr addr, const QString& dbName);
    void onExportMetaDb();
    void onExportTriageReportJson();
    void onExportTriageReportHtml();
    void onOpenArchitecturesPdf();
    void onMetaExportFinished(const QString& outPath, bool ok,
                              const QString& error, int entries);
    void onDiffComparePair(dc::Addr a, dc::Addr b);
    void onDiffStatus(const QString& text);
    // Findings dock row jump (finding's anchor address).
    void onFindingActivated(dc::Addr addr);
    // Async findings-scan completion (WorkspaceController::
    // requestFindings) — fills the Findings dock for findingsDbPath_.
    void onFindingsFinished(
        const QString& dbPath,
        const QList<WorkspaceController::FindingInfo>& rows,
        const QString& error);
    // View → Load Findings Database… (file dialog, then the
    // prompt-less loadFindingsDatabase() path).
    void onLoadFindingsDatabase();
    // CollabDock presence roster refreshed: when the dock's "Follow:"
    // picker names a peer, navigate/scroll the disassembly view to the
    // peer's reported function + cursor (follow-peer view sync —
    // reuses the ephemeral presence "addr"/"cursor"/"hex" keys, no
    // protocol change).
    void onPeersUpdated(const QList<CollabSession::PeerRow>& peers);
    // Peer-authored collab ops (CollabSession::remoteEdits forwarded
    // by CollabDock): apply each live rename/setType/comment op to the
    // local view. These paths deliberately do NOT call the
    // submit* streaming methods — the ops are already in the shared
    // log, so re-submitting would echo them back as new ops.
    void onCollabRemoteEdits(const QList<CollabSession::RemoteEdit>& edits);

private:
    void buildUi();
    void populateFunctionList();
    // Rebuilds the Comments dock from WorkspaceController::allComments
    // (every session-db comment, including out-of-function anchors).
    // Empty until analysisReady_; called on image load, analysis
    // completion, and every commentChanged.
    void refreshComments();
    void refreshXrefs(dc::Addr addr);
    // Collab presence (proto >= 1, opaque JSON state): the JSON object
    // advertised to peers — view/func/addr for the active function plus
    // "cursor" for the disassembly row under the cursor when known.
    QString presenceJson() const;
    // Fire-and-forget presence broadcast through CollabDock. Dedupes
    // identical payloads; non-immediate calls are coalesced to at most
    // one frame per 500 ms (cursor moves fire per-row). `immediate`
    // (function activation) bypasses the rate limit but not dedupe.
    void broadcastPresence(bool immediate);
    // Follow-peer helpers: locate the followed peer in a roster
    // snapshot and apply its presence state (function activation +
    // disasm cursor select, or hex follow when only "hex" is reported).
    void onFollowPeerState(const QString& stateJson);
    // Shared post-rename refresh: repopulates the function inventory
    // and re-issues the disasm/decompile/CFG/xref queries when the
    // renamed function is the active one. Does NOT stream a collab
    // op — callers decide (local edits stream, remote replay must not).
    void refreshRenameViews(dc::Addr addr);
    // Shared post-signature refresh: clears + re-issues the central
    // decompile (and a populated compare pair) for `entry`. Same
    // no-streaming contract as refreshRenameViews.
    void refreshSignatureViews(dc::Addr entry);
    // Shared tail of the metadata-apply paths (batch button + per-row
    // context menu): runs WorkspaceController::applyMetaRenames and
    // refreshes the docks/views a rename invalidates.
    void applyMetaRows(const QList<WorkspaceController::SigMatchRow>& rows);
    // Resolves user input for Compare Function…: hex address (0x… or
    // plain hex) wins, then exact function-name match, then a unique
    // substring match. Returns 0 when nothing resolves.
    dc::Addr resolveFunctionRef(const QString& text) const;

    WorkspaceController* controller_;
    DecompileView* decompileView_;
    CompareView* compareView_;
    QDockWidget* disasmDock_ = nullptr;
    QDockWidget* hexDock_ = nullptr;
    QDockWidget* cfgDock_ = nullptr;
    QDockWidget* compareDock_ = nullptr;
    LinearDisasmView* disasmView_;
    HexView* hexView_;
    CfgView* cfgView_;
    FunctionListDock* functionsDock_;
    StringsDock* stringsDock_;
    CommentsDock* commentsDock_ = nullptr;
    XrefsDock* xrefsDock_;
    EntropyDock* entropyDock_;
    SigDock* sigDock_;
    DiffDock* diffDock_;
    FindingsDock* findingsDock_ = nullptr;
    ProjectDiffDock* projectDiffDock_ = nullptr;
    DebugDock* debugDock_ = nullptr;
    AiAssistDock* aiDock_ = nullptr;
    CollabDock* collabDock_ = nullptr;
    ScriptDock* scriptDock_ = nullptr;
    QString findingsDbPath_;  // .reproj the Findings dock shows
    dc::Addr lastXrefAddr_ = 0;  // function the xrefs panel shows
    dc::Addr activeAddr_ = 0;    // function the async query slots reflect
    dc::Addr cursorAddr_ = 0;    // disasm row under the cursor (presence)
    dc::Addr hexCursorAddr_ = 0; // hex-dock row under the cursor (presence)
    // Follow-peer: disasm cursor to select once the async listing for
    // the followed function lands (0 = none pending).
    dc::Addr followPendingCursor_ = 0;
    // Presence broadcast throttle state (see broadcastPresence).
    QString lastPresenceJson_;
    QElapsedTimer presenceClock_;
    bool presenceTrailing_ = false;

    // Decompile-menu checkable actions (see buildUi). Object names:
    // decompOpt<Structure|ResolveIndirect|FoldConstData|RecoverFrame>.
    QAction* decompileStructuredAct_ = nullptr;
    QAction* decompileResolveIndirectAct_ = nullptr;
    QAction* decompileFoldConstDataAct_ = nullptr;
    QAction* decompileRecoverFrameAct_ = nullptr;
    // Decompile → Export All Decompilation… (objectName
    // "exportAllDecompile"); disabled while a batch export runs.
    QAction* exportAllAct_ = nullptr;
    // Save path the in-flight exportAllDecompilation() will write to,
    // plus the reentrancy guard.
    QString pendingExportPath_;
    bool exportAllRunning_ = false;

    // Font zoom state backing the public adjust/reset paths (see
    // above). Both levels persist in QSettings.
    // applyCodeZoom rescales fixed-pitch widget fonts absolutely: the
    // unscaled size is snapshotted per-widget in the "reZoomBase"
    // dynamic property on first application, so repeated zooms neither
    // compound nor distort construction-time size ratios (e.g. the CFG
    // view's 0.8x labels). applyUiZoom scales QApplication's font from
    // baseUiFontSize_, captured before the first application.
    void applyCodeZoom();
    void applyUiZoom();
    void saveZoomState();
    int codeZoomPercent_ = 100;
    int uiZoomPercent_ = 100;
    double baseUiFontSize_ = 0.0;
};
