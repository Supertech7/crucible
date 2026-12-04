#include "CollabSession.hpp"

#include "dc/collab.hpp"
#include "dc/collab_server.hpp"
#include "dc/db.hpp"

#ifdef Q_OS_WIN
// Same loopback Schannel relay re-collab sync --tls uses: CollabClient
// speaks plaintext, the relay terminates TLS to the real server.
#include "../../re-server/tls.h"
#endif

#include <QFileInfo>
#include <QTimer>

#include <memory>
#include <mutex>

namespace {

QString hexAddr(dc::Addr a) {
    return QStringLiteral("0x%1").arg(a, 0, 16);
}

}  // namespace

CollabSession::CollabSession(QObject* parent) : QObject(parent) {}

CollabSession::~CollabSession() {
    // Runs on the session thread during QThread teardown: drop the
    // client/db here (CollabClient's destructor disconnects + joins
    // its reader thread).
    teardown();
}

dc::SyncEngine* CollabSession::engine() {
    if (client_) return &client_->engine();
    return fileEngine_.get();
}

const dc::SyncEngine* CollabSession::engine() const {
    if (client_) return &client_->engine();
    return fileEngine_.get();
}

void CollabSession::teardown() {
    stopPolling();
    // Order matters: the client owns a reader thread that merges into
    // its engine — disconnect before dropping the engine/db it may
    // still reference (db is nullptr for our record-only client anyway).
    client_.reset();
#ifdef Q_OS_WIN
    tlsRelay_.reset();
#endif
    fileEngine_.reset();
    fileDb_.reset();
    rows_.clear();
    dismissedSeqs_.clear();
    lastFingerprint_.clear();
    lastPeersFingerprint_.clear();
    remoteSeq_ = 0;
    modeDesc_.clear();
}

void CollabSession::startPolling() {
    if (pollTimer_) return;
    pollTimer_ = new QTimer(this);
    pollTimer_->setInterval(1500);
    connect(pollTimer_, &QTimer::timeout, this,
            &CollabSession::refresh);
    pollTimer_->start();
}

void CollabSession::stopPolling() {
    if (pollTimer_) {
        pollTimer_->stop();
        pollTimer_->deleteLater();
        pollTimer_ = nullptr;
    }
}

void CollabSession::openServer(const QString& author,
                               const QString& host, quint16 port,
                               bool useTls, bool tlsInsecure) {
    teardown();
    authorId_ = author;

    QString connectHost = host;
    quint16 connectPort = port;

#ifdef Q_OS_WIN
    if (useTls) {
        auto relay = re_tls::TlsClientRelay::start(
            host.toStdString(), port, tlsInsecure);
        if (!relay) {
            emit sessionOpened(false,
                               QStringLiteral("TLS relay: %1")
                                   .arg(QString::fromStdString(
                                       relay.error)));
            return;
        }
        tlsRelay_ = std::move(relay.value);
        connectHost = QStringLiteral("127.0.0.1");
        connectPort = tlsRelay_->port();
    }
#else
    if (useTls) {
        emit sessionOpened(
            false, QStringLiteral(
                       "TLS requires Windows Schannel (see "
                       "apps/re-server/tls.h); connect plaintext or "
                       "use a local .reproj"));
        return;
    }
#endif

    // Record-only client: the .reproj lives server-side; the local
    // engine mirrors the merged op log (db == nullptr -> ops are
    // recorded + conflict-resolved but not applied locally).
    auto client = dc::CollabClient::connect(
        authorId_.toStdString(), connectHost.toStdString(), connectPort,
        /*db=*/nullptr, /*since=*/0);
    if (!client) {
        emit sessionOpened(false,
                           QString::fromStdString(client.error));
        return;
    }
    client_ = std::move(client.value);
    // Baseline ephemeral presence: peers see this session immediately
    // (fire-and-forget; a proto-0 server simply never relays it).
    (void)client_->sendPresenceJson("{\"view\":\"decompile\"}");
    modeDesc_ = QStringLiteral("server %1:%2%3")
                    .arg(host)
                    .arg(port)
                    .arg(useTls ? QStringLiteral(" (tls)") : QString());
    startPolling();
    rescan();
    emit sessionOpened(
        true, QStringLiteral("connected to %1 as '%2' — %3 op(s) in "
                             "log")
                  .arg(modeDesc_)
                  .arg(author)
                  .arg(client_->engine().log().size()));
}

void CollabSession::openFile(const QString& path,
                             const QString& author) {
    teardown();
    authorId_ = author;

    if (!QFileInfo::exists(path)) {
        emit sessionOpened(false,
                           QStringLiteral("no such file: %1").arg(path));
        return;
    }
    auto db = dc::ReprojDb::open(path.toStdString());
    if (!db) {
        emit sessionOpened(false,
                           QString::fromStdString(db.error));
        return;
    }
    fileDb_ = std::make_unique<dc::ReprojDb>(std::move(db.value));
    fileEngine_ = std::make_unique<dc::SyncEngine>(
        authorId_.toStdString(), fileDb_.get());
    fileEngine_->setSidecar(
        dc::SyncEngine::sidecarPathFor(path.toStdString()));
    // Missing sidecar is fine (empty log); corrupt fails the open.
    if (QFileInfo::exists(QString::fromStdString(fileEngine_->sidecar()))) {
        auto r = fileEngine_->loadSidecar();
        if (!r) {
            emit sessionOpened(
                false, QStringLiteral("sidecar: %1")
                           .arg(QString::fromStdString(r.error)));
            teardown();
            return;
        }
    }
    modeDesc_ = QStringLiteral("file %1").arg(path);
    startPolling();
    rescan();
    emit sessionOpened(
        true, QStringLiteral("opened %1 as '%2' — %3 op(s) in log")
                  .arg(path)
                  .arg(author)
                  .arg(fileEngine_->log().size()));
}

void CollabSession::closeSession() {
    const bool wasOpen = client_ != nullptr || fileEngine_ != nullptr;
    teardown();
    if (wasOpen) {
        emit conflictsChanged({}, QString());
        emit peersChanged({});
        emit sessionClosed();
    }
}

void CollabSession::shutdown() { closeSession(); }

void CollabSession::refresh() { rescan(); }

void CollabSession::rescan() {
    // Ephemeral presence roster (server mode only). peers() takes the
    // client's dedicated presence mutex — independent of the engine
    // lock taken below, so this is safe outside clientLock.
    QList<PeerRow> peers;
    if (client_) {
        for (const auto& p : client_->peers()) {
            peers.push_back({QString::fromStdString(p.author),
                             QString::fromStdString(p.stateJson)});
        }
    }
    QString pfp;
    for (const auto& p : peers) {
        pfp += p.author;
        pfp += QLatin1Char('\x1f');
        pfp += p.stateJson;
        pfp += QLatin1Char('\n');
    }
    if (pfp != lastPeersFingerprint_) {
        lastPeersFingerprint_ = pfp;
        emit peersChanged(peers);
    }

    dc::SyncEngine* eng = engine();
    if (!eng) {
        if (!rows_.isEmpty()) {
            rows_.clear();
            lastFingerprint_.clear();
            emit conflictsChanged({}, QString());
        }
        return;
    }

    // In server mode the reader thread merges ops under client->mutex();
    // hold it for the whole scan so the log isn't mutated mid-iteration.
    std::unique_lock<std::mutex> clientLock;
    if (client_) clientLock = std::unique_lock<std::mutex>(client_->mutex());

    const auto& ops = eng->log().ops();
    QVector<RowData> found;
    int sameAuthorSuperseded = 0;
    for (const auto& [seq, op] : ops) {
        (void)seq;
        if (!op.conflicted) continue;
        const std::string key = dc::conflictKeyOf(op);
        const dc::Operation* winner = eng->log().liveForKey(key);
        if (winner == nullptr || winner->seq == op.seq) continue;

        RowData rd;
        rd.loser = op;
        rd.winner = *winner;
        rd.row.loserSeq = op.seq;
        rd.row.conflictKey = QString::fromStdString(key);
        rd.row.kind = QString::fromLatin1(
            dc::opKindName(op.kind) != nullptr
                ? dc::opKindName(op.kind)
                : "?");
        rd.row.loserAuthor = QString::fromStdString(op.authorId);
        rd.row.winnerAuthor = QString::fromStdString(winner->authorId);
        rd.row.addr = op.addr;
        rd.row.target = QString::fromStdString(op.target);
        rd.row.loserSummary = summarize(op);
        rd.row.winnerSummary = summarize(*winner);
        rd.row.crossAuthor = op.authorId != winner->authorId;
        rd.row.mineIsLoser = op.authorId == authorId_.toStdString();
        rd.row.mineIsWinner =
            winner->authorId == authorId_.toStdString();
        rd.row.keepBothEligible = op.kind == dc::OpKind::Comment;
        rd.row.commentKind = commentKindName(op.commentKind);
        if (!rd.row.crossAuthor) ++sameAuthorSuperseded;
        if (!dismissedSeqs_.contains(op.seq)) found.push_back(rd);
    }

    // View-sync ops: surface every live peer-authored op of a
    // view-applicable kind newer than the watermark. Conflicted
    // losers never revive (OpLog::markConflicted is permanent — a
    // !conflicted op IS its key's live winner) and ops we submitted
    // echo back with authorId == ours, so both are skipped: applying
    // what we emit locally never produces a new op, hence no feedback
    // loop. remoteSeq_ advances over EVERY op (any kind, conflicted
    // or not) so each op is surfaced at most once.
    QList<RemoteEdit> edits;
    const std::string ourAuthor = authorId_.toStdString();
    for (const dc::Operation& op : eng->log().opsSince(remoteSeq_)) {
        remoteSeq_ = op.seq;
        if (op.conflicted || op.authorId == ourAuthor) continue;
        if (!viewSyncKind(op.kind)) continue;
        edits.push_back(remoteEditOf(op));
    }
    if (!edits.isEmpty()) emit remoteEdits(edits);

    // Fingerprint: skip the signal when nothing visible changed (the
    // 1.5 s poll would otherwise spam the table every tick).
    QString fp;
    for (const auto& rd : found) {
        fp += rd.row.conflictKey;
        fp += QLatin1Char('|');
        fp += rd.row.loserSummary;
        fp += QLatin1Char('|');
        fp += rd.row.winnerSummary;
        fp += QLatin1Char('\n');
    }
    fp += QStringLiteral("#dismissed=%1").arg(dismissedSeqs_.size());
    if (fp == lastFingerprint_ && found.size() ==
                                   static_cast<qsizetype>(rows_.size())) {
        return;
    }
    lastFingerprint_ = fp;
    rows_ = std::move(found);

    QList<ConflictRow> out;
    out.reserve(rows_.size());
    int cross = 0;
    for (const auto& rd : rows_) {
        out.push_back(rd.row);
        if (rd.row.crossAuthor) ++cross;
    }
    QString summary = QStringLiteral("%1 conflicted op(s) — %2 "
                                     "cross-author, %3 same-author "
                                     "supersede%4")
                          .arg(rows_.size())
                          .arg(cross)
                          .arg(sameAuthorSuperseded)
                          .arg(dismissedSeqs_.isEmpty()
                                   ? QString()
                                   : QStringLiteral(", %1 dismissed")
                                         .arg(dismissedSeqs_.size()));
    emit conflictsChanged(out, summary);
}

dc::Result<uint64_t> CollabSession::submitOp(dc::Operation op) {
    if (client_) {
        // submit() applies to the local (record-only) engine AND pushes
        // every unacked local op; the server merges + broadcasts.
        return client_->submit(std::move(op));
    }
    if (fileEngine_) {
        auto seq = fileEngine_->submit(std::move(op));
        if (!seq) return seq;
        auto saved = fileEngine_->saveSidecar();
        if (!saved) {
            return dc::Result<uint64_t>::failure(
                QStringLiteral("op recorded (seq %1) but sidecar save "
                               "failed: %2")
                    .arg(*seq)
                    .arg(QString::fromStdString(saved.error))
                    .toStdString());
        }
        return seq;
    }
    return dc::Result<uint64_t>::failure("no open collab session");
}

void CollabSession::resolveConflict(quint64 loserSeq, int action) {
    const Resolution res = static_cast<Resolution>(action);

    const RowData* target = nullptr;
    for (const auto& rd : rows_) {
        if (rd.row.loserSeq == loserSeq) {
            target = &rd;
            break;
        }
    }
    if (target == nullptr) {
        emit resolutionFinished(false,
                                QStringLiteral(
                                    "stale row (log changed — "
                                    "refreshing)"));
        rescan();
        return;
    }
    const RowData rd = *target;  // copy: rows_ may rebuild below

    switch (res) {
        case Resolution::KeepWinner: {
            // The winner is already the live op everywhere — there is
            // nothing to send. Dismiss locally; the loser stays
            // conflicted in the log as history.
            dismissedSeqs_.insert(loserSeq);
            rescan();
            emit resolutionFinished(
                true, QStringLiteral(
                          "kept winner '%1' @ %2 — losing op stays in "
                          "history as conflicted")
                          .arg(rd.row.winnerAuthor,
                               rd.row.winnerSummary));
            return;
        }
        case Resolution::UseMine: {
            if (rd.row.mineIsWinner) {
                // Our op already wins this key — same as keeping it.
                dismissedSeqs_.insert(loserSeq);
                rescan();
                emit resolutionFinished(
                    true, QStringLiteral(
                              "your op already wins this key"));
                return;
            }
            if (!rd.row.mineIsLoser) {
                emit resolutionFinished(
                    false, QStringLiteral(
                               "no op authored by '%1' lost this key "
                               "(loser='%2', winner='%3')")
                               .arg(authorId_)
                               .arg(rd.row.loserAuthor)
                               .arg(rd.row.winnerAuthor));
                return;
            }
            dc::Operation resub = forResubmit(rd.loser);
            // Snapshot for view-sync BEFORE submit moves the op: a
            // successful UseMine makes OUR payload the live winner,
            // but ops we author are never surfaced by the watermark
            // scan — emit it explicitly so the local view returns to
            // our value (it may currently show the displaced winner's).
            const bool resubSync = viewSyncKind(resub.kind);
            const RemoteEdit resubEdit = remoteEditOf(resub);
            auto r = submitOp(std::move(resub));
            if (!r) {
                emit resolutionFinished(
                    false, QString::fromStdString(r.error));
                rescan();
                return;
            }
            if (resubSync) emit remoteEdits({resubEdit});
            // A real flip happened: un-dismiss everything so the new
            // state (old winner now conflicted) is visible.
            dismissedSeqs_.clear();
            rescan();
            emit resolutionFinished(
                true, QStringLiteral(
                          "re-submitted your op (seq %1) — it now "
                          "outranks '%2'; previous winner marked "
                          "conflicted")
                          .arg(*r)
                          .arg(rd.row.winnerAuthor));
            return;
        }
        case Resolution::KeepBoth: {
            if (rd.loser.kind != dc::OpKind::Comment) {
                emit resolutionFinished(
                    false, QStringLiteral(
                               "keep-both is only meaningful for "
                               "comments: LWW keeps ONE live op per "
                               "conflict key and '%1' has no "
                               "field-level merge")
                               .arg(rd.row.kind));
                return;
            }
            // commentKind is the conflict key's aux field: pick the
            // first standard kind that is neither the loser's nor
            // already occupied by a live op on this address.
            static const uint8_t kKinds[] = {
                dc::kCommentPre, dc::kCommentPost, dc::kCommentEol,
                dc::kCommentRepeatable,
            };
            int chosen = -1;
            {
                // Snapshot under the same lock discipline as rescan().
                std::unique_lock<std::mutex> clientLock;
                if (client_)
                    clientLock =
                        std::unique_lock<std::mutex>(client_->mutex());
                dc::SyncEngine* eng = engine();
                for (uint8_t k : kKinds) {
                    if (k == rd.loser.commentKind) continue;
                    dc::Operation probe;
                    probe.kind = dc::OpKind::Comment;
                    probe.addr = rd.loser.addr;
                    probe.commentKind = k;
                    if (eng->log().liveForKey(dc::conflictKeyOf(probe)) ==
                        nullptr) {
                        chosen = k;
                        break;
                    }
                }
            }
            if (chosen < 0) {
                emit resolutionFinished(
                    false, QStringLiteral(
                               "no free comment kind at 0x%1 — all "
                               "standard kinds already have live ops")
                               .arg(rd.row.addr, 0, 16));
                return;
            }
            dc::Operation both = forResubmit(rd.loser);
            both.commentKind = static_cast<uint8_t>(chosen);
            // Same explicit view-sync as UseMine: the resubmitted
            // comment is ours, so the watermark scan won't surface it.
            const RemoteEdit bothEdit = remoteEditOf(both);
            auto r = submitOp(std::move(both));
            if (!r) {
                emit resolutionFinished(
                    false, QString::fromStdString(r.error));
                rescan();
                return;
            }
            emit remoteEdits({bothEdit});
            dismissedSeqs_.clear();
            rescan();
            emit resolutionFinished(
                true, QStringLiteral(
                          "kept both: re-submitted comment as '%1' "
                          "(seq %2) — different conflict key, both "
                          "comments now live")
                          .arg(commentKindName(
                                   static_cast<uint8_t>(chosen)))
                          .arg(*r));
            return;
        }
    }
}

void CollabSession::sendPresence(const QString& stateJson) {
    // Presence is automatic, high-frequency telemetry (per function
    // activation + cursor moves) — silently drop when there is no
    // server session rather than spamming sessionNote per frame.
    // Genuine send failures still surface via sessionNote below.
    if (!client_) return;
    auto r = client_->sendPresenceJson(stateJson.toStdString());
    if (!r) {
        emit sessionNote(QStringLiteral("presence: %1")
                             .arg(QString::fromStdString(r.error)));
    }
}

void CollabSession::submitRenameFunction(quint64 addr,
                                         const QString& name) {
    const QString n = name.trimmed();
    if (n.isEmpty()) return;  // validation already happened upstream
    auto r = submitOp(dc::Operation::renameFunction(
        static_cast<dc::Addr>(addr), n.toStdString()));
    if (!r) {
        emit sessionNote(QStringLiteral("rename op: %1")
                             .arg(QString::fromStdString(r.error)));
    } else {
        // A rename can lose its conflict key to a peer's newer op —
        // rescan so the table reflects the merged state.
        rescan();
    }
}

void CollabSession::submitSetType(quint64 addr, const QString& spec) {
    const QString s = spec.trimmed();
    // Empty spec / `auto` is the GUI's clear-override spelling — it
    // streams as OpKind::ClearType (the delete-type verb), which shares
    // SetType's conflict key so the two LWW against each other.
    if (s.isEmpty() ||
        s.compare(QLatin1String("auto"), Qt::CaseInsensitive) == 0) {
        auto r = submitOp(dc::Operation::clearTypeAt(
            static_cast<dc::Addr>(addr)));
        if (!r) {
            emit sessionNote(QStringLiteral("clearType op: %1")
                                 .arg(QString::fromStdString(r.error)));
        } else {
            rescan();
        }
        return;
    }
    auto r = submitOp(dc::Operation::setTypeAt(
        static_cast<dc::Addr>(addr), s.toStdString()));
    if (!r) {
        emit sessionNote(QStringLiteral("setType op: %1")
                             .arg(QString::fromStdString(r.error)));
    } else {
        rescan();
    }
}

void CollabSession::submitComment(quint64 addr, const QString& kind,
                                  const QString& text) {
    const int k = commentKindValue(kind);
    if (k < 0) {
        emit sessionNote(QStringLiteral(
            "comment op: unknown kind '%1' (pre|post|eol|repeatable|"
            "function)")
                             .arg(kind));
        return;
    }
    auto r = submitOp(dc::Operation::comment(
        static_cast<dc::Addr>(addr), static_cast<uint8_t>(k),
        text.toUtf8().toStdString()));
    if (!r) {
        emit sessionNote(QStringLiteral("comment op: %1")
                             .arg(QString::fromStdString(r.error)));
    } else {
        rescan();
    }
}

QString CollabSession::summarize(const dc::Operation& op) {
    const QString kind = QString::fromLatin1(
        dc::opKindName(op.kind) != nullptr ? dc::opKindName(op.kind)
                                           : "?");
    switch (op.kind) {
        case dc::OpKind::RenameFunction:
            return QStringLiteral("%1 @%2 -> '%3'")
                .arg(kind, hexAddr(op.addr),
                     QString::fromStdString(op.str));
        case dc::OpKind::SetType: {
            const QString tgt = op.target.empty()
                                    ? hexAddr(op.addr)
                                    : QString::fromStdString(op.target);
            return QStringLiteral("%1 %2 : %3")
                .arg(kind, tgt, QString::fromStdString(op.str));
        }
        case dc::OpKind::ClearType: {
            const QString tgt = op.target.empty()
                                    ? hexAddr(op.addr)
                                    : QString::fromStdString(op.target);
            return QStringLiteral("%1 %2 (clear override)")
                .arg(kind, tgt);
        }
        case dc::OpKind::Comment:
            return QStringLiteral("%1 [%2] @%3 '%4'")
                .arg(kind, commentKindName(op.commentKind),
                     hexAddr(op.addr),
                     QString::fromStdString(op.str));
        case dc::OpKind::MakeCode:
        case dc::OpKind::Undefine:
            return QStringLiteral("%1 @%2 len 0x%3")
                .arg(kind, hexAddr(op.addr))
                .arg(op.len, 0, 16);
        case dc::OpKind::MakeData:
            return QStringLiteral("%1 @%2 len 0x%3 type=%4 count=%5")
                .arg(kind, hexAddr(op.addr))
                .arg(op.len, 0, 16)
                .arg(op.typeId)
                .arg(op.count);
        case dc::OpKind::PatchBytes:
            return QStringLiteral("%1 @%2 %3 byte(s)")
                .arg(kind, hexAddr(op.addr))
                .arg(op.bytes.size());
        case dc::OpKind::CreateFunction:
            return QStringLiteral("%1 @%2").arg(kind, hexAddr(op.addr));
        case dc::OpKind::SetFunctionEnd:
            return QStringLiteral("%1 @%2 -> end %3")
                .arg(kind, hexAddr(op.addr), hexAddr(op.end));
        case dc::OpKind::AddXref:
        case dc::OpKind::RemoveXref:
            return QStringLiteral("%1 %2 -> %3 (kind %4)")
                .arg(kind, hexAddr(op.from), hexAddr(op.to))
                .arg(op.xrefKind);
    }
    return kind;
}

bool CollabSession::viewSyncKind(dc::OpKind kind) {
    switch (kind) {
        case dc::OpKind::RenameFunction:
        case dc::OpKind::SetType:
        case dc::OpKind::ClearType:
        case dc::OpKind::Comment:
        case dc::OpKind::PatchBytes:
        case dc::OpKind::AddXref:
        case dc::OpKind::RemoveXref:
        case dc::OpKind::CreateFunction:
        case dc::OpKind::SetFunctionEnd:
        // Item-claim ops: surfaced so the workspace can replay them
        // into the session analysis db (WorkspaceController::
        // applyItemClaim) — they converge the db's items table and
        // steer re-analysis like persisted-.reproj analyst items.
        // They still do NOT restyle the byte-driven disassembly
        // listing (see RemoteEdit docs in CollabSession.hpp).
        case dc::OpKind::MakeCode:
        case dc::OpKind::MakeData:
        case dc::OpKind::Undefine:
            return true;
        default:
            return false;
    }
}

CollabSession::RemoteEdit
CollabSession::remoteEditOf(const dc::Operation& op) {
    RemoteEdit e;
    e.kind = static_cast<int>(op.kind);
    e.addr = static_cast<quint64>(op.addr);
    e.target = QString::fromStdString(op.target);
    e.text = QString::fromStdString(op.str);
    e.commentKind = op.commentKind;
    e.len = static_cast<quint64>(op.len);
    e.typeId = static_cast<qint64>(op.typeId);
    e.count = static_cast<quint64>(op.count);
    e.end = static_cast<quint64>(op.end);
    e.from = static_cast<quint64>(op.from);
    e.to = static_cast<quint64>(op.to);
    e.xrefKind = op.xrefKind;
    if (!op.bytes.empty()) {
        e.bytes = QByteArray(reinterpret_cast<const char*>(op.bytes.data()),
                             static_cast<int>(op.bytes.size()));
    }
    return e;
}

int CollabSession::commentKindValue(const QString& kind) {
    const QString k = kind.trimmed().toLower();
    if (k.isEmpty() || k == QLatin1String("eol"))
        return dc::kCommentEol;
    if (k == QLatin1String("pre")) return dc::kCommentPre;
    if (k == QLatin1String("post")) return dc::kCommentPost;
    if (k == QLatin1String("repeatable")) return dc::kCommentRepeatable;
    if (k == QLatin1String("function")) return dc::kCommentFunctionHeader;
    return -1;
}

QString CollabSession::commentKindName(uint8_t kind) {
    switch (kind) {
        case dc::kCommentPre: return QStringLiteral("pre");
        case dc::kCommentPost: return QStringLiteral("post");
        case dc::kCommentEol: return QStringLiteral("eol");
        case dc::kCommentRepeatable: return QStringLiteral("repeatable");
        case dc::kCommentFunctionHeader:
            return QStringLiteral("function");
        default: return QStringLiteral("kind%1").arg(kind);
    }
}

dc::Operation CollabSession::forResubmit(dc::Operation op) {
    // Fresh identity: submit()/ingest(isLocal) re-derives authorId,
    // opId (when empty), lamport, timestampMs and seq. Leaving any of
    // them set would dedup (opId), skip conflict resolution
    // (conflicted=true stays conflicted forever — record() honors the
    // flag), or replay a stale clock value.
    op.opId.clear();
    op.authorId.clear();
    op.lamport = 0;
    op.timestampMs = 0;
    op.seq = 0;
    op.conflicted = false;
    return op;
}
