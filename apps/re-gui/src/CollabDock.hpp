#pragma once

// CollabDock — collaboration conflict-resolution surface (Phase 7).
//
// Wraps a CollabSession (worker thread) that owns either a
// dc::CollabClient connection to a re-server / `re-collab serve`
// endpoint, or an offline .reproj + .reops sidecar opened through
// ReprojDb + SyncEngine. The table lists ops that LOST their conflict
// key (op.conflicted == true in the op log) next to the live winner —
// the deterministic last-writer-wins resolution documented in
// include/dc/collab.hpp.
//
// Per-row actions (emitted as resolveConflict(loserSeq, action)):
//   "Use mine"    — resubmit our losing op so its fresh lamport
//                   outranks the winner (only when the loser is ours).
//   "Keep winner" — accept the live winner; no op is sent (there is
//                   no reject verb in the protocol — the winner is
//                   already applied everywhere).
//   "Keep both"   — comments only: resubmit the losing comment under
//                   a different commentKind so both coexist.
//
// Double-clicking a row asks the host to navigate to the op's address.

#include "CollabSession.hpp"

#include <QDockWidget>
#include <QList>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QTableWidget;
class QThread;

class CollabDock : public QDockWidget {
    Q_OBJECT

public:
    explicit CollabDock(QWidget* parent = nullptr);
    ~CollabDock() override;

    CollabDock(const CollabDock&) = delete;
    CollabDock& operator=(const CollabDock&) = delete;

    // Row count of the conflict table (for --selftest-gui hooks).
    int conflictRowCount() const;
    // Row count of the peers list (for --selftest-gui hooks).
    int peerRowCount() const;

    // Broadcast an ephemeral presence update (current function/view/
    // cursor) to the other clients of the active server session.
    // `stateJson` must be a JSON object; silently ignored in file
    // mode or when disconnected. Safe to call from any thread —
    // queued onto the session thread.
    void setLocalPresence(const QString& stateJson);

    // Follow-peer view sync (opt-in): author id selected in the
    // "Follow:" picker, "" when off. The host polls this whenever
    // peersUpdated fires and scrolls/navigates to that peer's last
    // reported function/cursor — no protocol change, it reuses the
    // presence "addr"/"cursor"/"hex" keys.
    QString followPeer() const;

    // Broadcast a session rename as a collab op
    // (CollabSession::submitRenameFunction) — queued onto the session
    // thread, silently ignored when no session is open. The host calls
    // this after a successful WorkspaceController::renameFunction.
    void submitRenameFunction(dc::Addr addr, const QString& name);
    // Broadcast a session signature override as a collab op
    // (CollabSession::submitSetType, OpKind::SetType). `spec` is the
    // --type grammar string; empty/`auto` clears are NOT representable
    // (no delete-type verb) and stay session-local — the session
    // reports that via its status note. Call after a successful
    // WorkspaceController::setSignatureOverride.
    void submitSetType(dc::Addr addr, const QString& spec);
    // Broadcast a session comment as a collab op
    // (CollabSession::submitComment, OpKind::Comment). `kind` is one
    // of pre|post|eol|repeatable|function (empty = eol).
    void submitComment(dc::Addr addr, const QString& kind,
                       const QString& text);

signals:
    // Double-click/Enter on a conflict row: navigate to `addr`.
    void conflictActivated(dc::Addr addr);
    // Presence roster refreshed (emitted only when it changed — same
    // cadence as the session's peersChanged). Carries the full peer
    // snapshot so the host can resolve followPeer() without another
    // round-trip.
    void peersUpdated(const QList<CollabSession::PeerRow>& peers);
    // Free-form status text for the host's status bar.
    void statusMessage(const QString& text);
    // rename/setType/comment ops that should be reflected in the
    // local view (forwards CollabSession::remoteEdits). The host
    // applies them WITHOUT re-submitting — they are already in the
    // shared op log.
    void remoteEdits(const QList<CollabSession::RemoteEdit>& edits);

private slots:
    void onConnectClicked();
    void onDisconnectClicked();
    void onBrowseFile();
    void onSelectionChanged();
    void onSessionOpened(bool ok, const QString& detail);
    void onSessionClosed();
    void onConflictsChanged(const QList<CollabSession::ConflictRow>& rows,
                            const QString& summary);
    void onPeersChanged(const QList<CollabSession::PeerRow>& peers);
    void onSessionNote(const QString& text);
    void onResolutionFinished(bool ok, const QString& message);

private:
    void setConnectedUi(bool connected);
    void applySelectionState();
    // Snapshot of the row the action buttons act on (loserSeq).
    quint64 selectedLoserSeq() const;

    QThread* sessionThread_ = nullptr;
    CollabSession* session_ = nullptr;

    // Connection bar.
    QComboBox* modeCombo_ = nullptr;   // 0 = server, 1 = file
    QLineEdit* hostEdit_ = nullptr;
    QLineEdit* portEdit_ = nullptr;
    QLineEdit* fileEdit_ = nullptr;
    QLineEdit* authorEdit_ = nullptr;
    QCheckBox* tlsCheck_ = nullptr;
    QCheckBox* tlsInsecureCheck_ = nullptr;
    QPushButton* browseButton_ = nullptr;
    QPushButton* connectButton_ = nullptr;
    QPushButton* disconnectButton_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    // Presence roster (ephemeral, proto >= 1): connected peers with
    // their last reported state (function/view/cursor when offered).
    // followCombo_ is the opt-in "follow this peer's cursor" picker.
    QLabel* peersLabel_ = nullptr;
    QListWidget* peersList_ = nullptr;
    QComboBox* followCombo_ = nullptr;

    // Conflict table + actions.
    QTableWidget* table_ = nullptr;
    QLabel* noteLabel_ = nullptr;
    QPushButton* useMineButton_ = nullptr;
    QPushButton* keepWinnerButton_ = nullptr;
    QPushButton* keepBothButton_ = nullptr;
    QPushButton* refreshButton_ = nullptr;
};
