#pragma once

// CollabSession — worker-thread QObject that owns one collaboration
// session for the Collab dock (include/dc/collab.hpp +
// include/dc/collab_server.hpp semantics).
//
// Two session modes, both built on the existing engine — NO protocol
// or engine changes:
//
//   Server mode (openServer): a dc::CollabClient connected to a
//   re-server / `re-collab serve` endpoint. The client is record-only
//   (db == nullptr): the .reproj lives on the server side, ops the GUI
//   submits are merged server-side and broadcast back, and the local
//   engine keeps the converged op log the conflict list is built from.
//   --tls rides the same loopback Schannel relay re-collab sync uses
//   (apps/re-server/tls.{h,cpp} compiled into this target on Windows).
//
//   File mode (openFile): an offline .reproj + .reops sidecar opened
//   directly through ReprojDb + SyncEngine — the same objects
//   `re-collab edit/import/info` drive. Resolution ops submitted here
//   apply to the local db AND are recorded into the sidecar, so they
//   propagate on the next `re-collab sync`/`export`.
//
// Conflict model (from include/dc/collab.hpp — last-writer-wins per
// conflict key): every op maps to a key (group|addr-or-name|aux); at
// most one op per key is live. Ops that lose stay in the log with
// conflicted=true — they are history, not pending merges. There is NO
// "accept/reject" protocol verb: the deterministic resolution already
// happened when the ops were merged. What the UI CAN do is submit a
// fresh op (new lamport -> outranks the current winner) to flip the
// resolution, or do nothing to keep the winner.
//
// Resolution actions exposed to the dock:
//   KeepWinner — no op is sent (the winner is already live everywhere).
//     The row is dismissed locally; the losing op stays conflicted in
//     the log as history. This is the honest "accept theirs/current".
//   UseMine   — resubmits the losing op's payload as a fresh local op
//     (opId/seq/lamport/conflicted cleared so submit() re-issues
//     identity). Only enabled when the losing op was authored by this
//     session's authorId; the new op's lamport outranks the winner, so
//     the winner becomes conflicted and our payload is applied. When
//     OUR op is already the winner the action degenerates to a dismiss.
//   KeepBoth  — comments only: resubmits the losing comment under a
//     different commentKind (pre/post/eol/repeatable). commentKind is
//     part of the conflict key's aux field, so the two comments occupy
//     different keys and genuinely coexist. Disabled for every other
//     OpKind — LWW keeps exactly one live op per key and there is no
//     field-level merge (see collab.hpp header docs).
//
// Threading: the session lives on its own QThread; every slot runs
// there, so blocking CollabClient::connect()/submit() never stalls the
// GUI. The CollabClient reader thread merges incoming ops under
// client->mutex(), which refresh() also takes while scanning the log.
// A 1.5 s poll re-scans the log so broadcast ops surface without any
// protocol change.

#include "dc/arch.hpp"    // Addr
#include "dc/collab.hpp"  // Operation (RowData holds it by value)
#include "dc/result.hpp"  // Result

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QSet>
#include <QString>
#include <QVector>

#include <memory>

namespace dc {
class CollabClient;
class ReprojDb;
class SyncEngine;
}  // namespace dc

#ifdef Q_OS_WIN
namespace re_tls {
class TlsClientRelay;
}
#endif

class CollabSession : public QObject {
    Q_OBJECT

public:
    // What the dock's per-row buttons ask for. Kept as plain ints in
    // the queued signal path.
    enum class Resolution : int {
        KeepWinner = 0,  // accept the live winner; dismiss the row
        UseMine = 1,     // resubmit our losing op so it outranks
        KeepBoth = 2,    // comments only: resubmit under another kind
    };

    // One connected peer's ephemeral presence (proto >= 1 wire
    // protocol — see include/dc/collab_server.hpp). `stateJson` is the
    // peer's last reported state object verbatim ("" when the peer
    // joined but never reported state). Presence is per-connection
    // and NEVER part of the op log / .reops sidecar.
    struct PeerRow {
        QString author;
        QString stateJson;
    };

    // One op surfaced for local view application. The 1.5 s log scan
    // emits remoteEdits() for every live peer-authored op of a
    // view-applicable kind NOT authored by this session that has not
    // been surfaced before — including ops already live in the log
    // when the session opened (the view then converges to the shared
    // state once). Conflict resolutions that flip the winner to OUR
    // resubmitted op (UseMine/KeepBoth) emit it explicitly, since
    // own-authored ops never pass the author filter. `kind` is the
    // dc::OpKind value; `commentKind` carries the dc::kComment*
    // constant for Comment ops (0 otherwise). `target` is the SetType/
    // ClearType name target ("" = the op is address-keyed); `text` is
    // the new name / signature / comment body ("" for ClearType).
    //
    // The structural kinds carry their payload in the trailing fields:
    // PatchBytes -> `bytes` (+`len`); AddXref/RemoveXref ->
    // `from`/`to`/`xrefKind`; CreateFunction -> `addr`;
    // SetFunctionEnd -> `addr`/`end`; MakeCode/Undefine ->
    // `addr`/`len`; MakeData -> `addr`/`len`/`typeId`/`count`.
    // ALL twelve OpKinds are surfaced. The item-claim kinds replay
    // into the session analysis db (WorkspaceController::
    // applyItemClaim): they converge the db's items table and steer
    // re-analysis like analyst items in a persisted .reproj, but the
    // workspace views stay byte/symbol-driven — a MakeData claim does
    // not restyle the linear disassembly listing (no item-driven view
    // exists). They also still apply to real .reproj databases through
    // re-collab edit/import/sync, re-server, and CollabSession file
    // mode.
    struct RemoteEdit {
        int kind = 0;
        quint64 addr = 0;
        QString target;
        QString text;
        int commentKind = 0;
        quint64 len = 0;
        qint64 typeId = -1;
        quint64 count = 0;
        quint64 end = 0;
        quint64 from = 0;
        quint64 to = 0;
        int xrefKind = 0;
        QByteArray bytes;  // PatchBytes payload
    };

    // One conflicted op (the loser) plus its live winner, flattened
    // for the table. `loserSeq` is the stable row identity — op seqs
    // are unique for the life of the log.
    struct ConflictRow {
        quint64 loserSeq = 0;
        QString conflictKey;
        QString kind;          // opKindName, e.g. "renameFunction"
        QString loserAuthor;
        QString winnerAuthor;
        dc::Addr addr = 0;     // primary address (0 for name-keyed ops)
        QString target;        // SetType/ClearType name target, "" else
        QString loserSummary;  // human description of the losing op
        QString winnerSummary; // human description of the winning op
        bool crossAuthor = false;    // loser/winner authored by peers
        bool mineIsLoser = false;    // losing op is OURS -> UseMine
        bool mineIsWinner = false;   // winning op is OURS
        bool keepBothEligible = false;  // Comment kind only
        QString commentKind;      // losing op's comment kind name
    };

    explicit CollabSession(QObject* parent = nullptr);
    ~CollabSession() override;

public slots:
    // Server mode: connect to host:port (a re-server / `re-collab
    // serve` endpoint). authorId identifies this session in the op
    // log. useTls/insecure are Windows-only (Schannel relay); on other
    // platforms useTls fails loudly. Blocks on this thread until the
    // handshake completes or fails.
    void openServer(const QString& author, const QString& host,
                    quint16 port, bool useTls, bool tlsInsecure);
    // File mode: open `path` (.reproj) + its .reops sidecar through
    // ReprojDb/SyncEngine. Fails when the file does not exist or the
    // sidecar is corrupt.
    void openFile(const QString& path, const QString& author);
    // Idempotent: drops the client/db/engine and clears the table.
    void closeSession();
    // Blocking teardown for the owning thread's destruction path.
    void shutdown();
    // Re-scan the op log now (the 1.5 s poll calls this too).
    void refresh();
    // Apply a resolution to the row whose LOSING op has `loserSeq`.
    // Results arrive via resolutionFinished; the table refreshes
    // afterwards either way.
    void resolveConflict(quint64 loserSeq, int action);
    // Broadcast an ephemeral presence update to the other connected
    // clients (server mode only — CollabClient::sendPresenceJson).
    // `stateJson` must be a JSON object, e.g.
    // {"view":"decompile","func":"main","addr":"0x401000",
    //  "cursor":"0x401020"}. Presence is automatic and frequent
    // (activations + cursor moves), so a missing/disconnected session
    // drops the frame silently; real send failures still emit
    // sessionNote. Fire-and-forget otherwise.
    void sendPresence(const QString& stateJson);
    // Broadcast a local function rename as a collab op
    // (OpKind::RenameFunction) through the active session: server
    // mode submits it via CollabClient (merged + broadcast by the
    // server); file mode applies it to the local .reproj and records
    // it into the .reops sidecar. Silent no-op when no session is
    // open; submit failures surface via sessionNote. The host calls
    // this after a successful WorkspaceController::renameFunction so
    // the rename propagates through the normal op-log merge instead
    // of staying a session-local view override.
    void submitRenameFunction(quint64 addr, const QString& name);
    // Broadcast a local function signature override as a collab op
    // (OpKind::SetType, address-keyed via Operation::setTypeAt)
    // through the active session — same channels as
    // submitRenameFunction. The spec is the --type grammar string the
    // GUI's Set Signature dialog produces. An empty spec or `auto`
    // (the GUI's clear-override spelling) streams as OpKind::ClearType
    // — the delete-type verb, which shares SetType's conflict key so
    // the two LWW against each other. Silent no-op when no session is
    // open.
    void submitSetType(quint64 addr, const QString& spec);
    // Broadcast a local comment as a collab op (OpKind::Comment)
    // through the active session. `kind` is one of
    // pre|post|eol|repeatable|function (empty = eol); `text` is the
    // comment body. Silent no-op when no session is open; invalid
    // kinds and submit failures surface via sessionNote.
    void submitComment(quint64 addr, const QString& kind,
                       const QString& text);

signals:
    // Emitted once per open attempt (ok=false carries the reason).
    void sessionOpened(bool ok, const QString& detail);
    void sessionClosed();
    // Full snapshot of visible conflict rows + a one-line summary for
    // the dock's note label. Emitted only when the snapshot changes.
    void conflictsChanged(const QList<ConflictRow>& rows,
                          const QString& summary);
    // Emitted after every resolveConflict attempt.
    void resolutionFinished(bool ok, const QString& message);
    // Full snapshot of connected peers' ephemeral presence (server
    // mode only; empty in file mode / when disconnected). Emitted by
    // the 1.5 s poll only when the roster changed.
    void peersChanged(const QList<PeerRow>& peers);
    // Informational one-liner for the dock's status label (presence
    // send failures, etc.).
    void sessionNote(const QString& text);
    // View-applicable ops that should be reflected in the local view
    // (peer ops from the watermark scan, plus own ops that won a
    // conflict resolution). Emitted on the session thread;
    // receivers apply them WITHOUT re-submitting (applying an op
    // locally must not broadcast it back — it is already in the
    // shared log). Each scanned op is emitted at most once per
    // session (seq watermark).
    void remoteEdits(const QList<RemoteEdit>& edits);

private:
    struct RowData {
        ConflictRow row;
        dc::Operation loser;
        dc::Operation winner;
    };

    // Currently active engine, or nullptr when closed. Caller must
    // hold the client mutex in server mode (refresh() does).
    dc::SyncEngine* engine();
    const dc::SyncEngine* engine() const;

    void teardown();
    void startPolling();
    void stopPolling();
    // Rebuilds rows_ from the engine log and emits conflictsChanged
    // when the visible set changed.
    void rescan();
    // Submit `op` through the active session (client push in server
    // mode, engine+sidecar in file mode). Returns the assigned seq.
    dc::Result<uint64_t> submitOp(dc::Operation op);
    // One-line description of an op's payload for the table.
    static QString summarize(const dc::Operation& op);
    static QString commentKindName(uint8_t kind);
    // Inverse of commentKindName for submitComment: ""/"eol" ->
    // kCommentEol, etc. Returns -1 for unknown kinds.
    static int commentKindValue(const QString& kind);
    // True for every OpKind — all twelve are view-syncable now:
    // RenameFunction/SetType/ClearType/Comment plus the structural ops
    // PatchBytes (byte overlay), AddXref/RemoveXref (session xref db),
    // CreateFunction/SetFunctionEnd (session function inventory) and
    // MakeCode/MakeData/Undefine (session item claims — see RemoteEdit
    // docs for what they do and do not change in the GUI).
    static bool viewSyncKind(dc::OpKind kind);
    // Flattens an op into a RemoteEdit (payload fields only).
    static RemoteEdit remoteEditOf(const dc::Operation& op);
    // Returns a copy of `op` sanitized for re-submission as a NEW op:
    // identity/clock fields cleared so submit() re-issues them (a
    // carried-over opId would dedup, a carried-over conflicted flag
    // would keep the op from ever going live).
    static dc::Operation forResubmit(dc::Operation op);

    QString authorId_;
    QString modeDesc_;  // "server host:port" / "file path" for status

    std::unique_ptr<dc::ReprojDb> fileDb_;
    std::unique_ptr<dc::SyncEngine> fileEngine_;
    std::unique_ptr<dc::CollabClient> client_;
#ifdef Q_OS_WIN
    std::unique_ptr<re_tls::TlsClientRelay> tlsRelay_;
#endif

    // Last emitted snapshot (indices line up with the emitted
    // QList<ConflictRow>; rows_ additionally carries the full ops).
    QVector<RowData> rows_;
    QSet<quint64> dismissedSeqs_;  // KeepWinner'd loser seqs
    QString lastFingerprint_;
    // Last emitted presence roster fingerprint (rescan() emits
    // peersChanged only on change).
    QString lastPeersFingerprint_;
    // View-sync watermark: highest op seq already surfaced via
    // remoteEdits(). 0 = nothing surfaced yet (first rescan emits
    // every live peer-authored view-applicable op — the log's
    // converged state). Reset by teardown().
    quint64 remoteSeq_ = 0;

    class QTimer* pollTimer_ = nullptr;
};

Q_DECLARE_METATYPE(CollabSession::RemoteEdit)
