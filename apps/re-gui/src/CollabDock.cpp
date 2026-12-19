#include "CollabDock.hpp"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMetaType>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QThread>
#include <QVBoxLayout>

CollabDock::CollabDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Collaboration"), parent) {
    setObjectName(QStringLiteral("CollabDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    // ---- connection bar ----
    auto* connBox = new QGroupBox(QStringLiteral("Session"), box);
    auto* connLayout = new QVBoxLayout(connBox);
    connLayout->setContentsMargins(6, 6, 6, 6);
    connLayout->setSpacing(4);

    modeCombo_ = new QComboBox(connBox);
    modeCombo_->addItem(QStringLiteral("Server (re-server / re-collab serve)"));
    modeCombo_->addItem(QStringLiteral("Project file (.reproj + .reops)"));
    connLayout->addWidget(modeCombo_);

    auto* serverRow = new QWidget(connBox);
    auto* serverLayout = new QHBoxLayout(serverRow);
    serverLayout->setContentsMargins(0, 0, 0, 0);
    serverLayout->setSpacing(4);
    serverLayout->addWidget(new QLabel(QStringLiteral("Host:")));
    hostEdit_ = new QLineEdit(QStringLiteral("127.0.0.1"), serverRow);
    serverLayout->addWidget(hostEdit_, 1);
    serverLayout->addWidget(new QLabel(QStringLiteral("Port:")));
    portEdit_ = new QLineEdit(QStringLiteral("4747"), serverRow);
    portEdit_->setMaximumWidth(portEdit_->fontMetrics().horizontalAdvance(
        QStringLiteral("655350000")));
    serverLayout->addWidget(portEdit_);
    tlsCheck_ = new QCheckBox(QStringLiteral("TLS"), serverRow);
    tlsCheck_->setToolTip(QStringLiteral(
        "Connect over TLS via the Windows Schannel loopback relay "
        "(same transport as `re-collab sync --tls`)."));
    serverLayout->addWidget(tlsCheck_);
    tlsInsecureCheck_ = new QCheckBox(QStringLiteral("insecure"), serverRow);
    tlsInsecureCheck_->setToolTip(QStringLiteral(
        "Skip server certificate validation (self-signed dev certs; "
        "channel stays encrypted)."));
    tlsInsecureCheck_->setEnabled(false);
    serverLayout->addWidget(tlsInsecureCheck_);
    connLayout->addWidget(serverRow);

    auto* fileRow = new QWidget(connBox);
    auto* fileLayout = new QHBoxLayout(fileRow);
    fileLayout->setContentsMargins(0, 0, 0, 0);
    fileLayout->setSpacing(4);
    fileLayout->addWidget(new QLabel(QStringLiteral(".reproj:")));
    fileEdit_ = new QLineEdit(fileRow);
    fileEdit_->setPlaceholderText(QStringLiteral("path to project"));
    fileLayout->addWidget(fileEdit_, 1);
    browseButton_ = new QPushButton(QStringLiteral("…"), fileRow);
    browseButton_->setMaximumWidth(
        browseButton_->fontMetrics().horizontalAdvance(QStringLiteral(" … ")) +
        12);
    fileLayout->addWidget(browseButton_);
    connLayout->addWidget(fileRow);

    auto* authorRow = new QHBoxLayout;
    authorRow->setContentsMargins(0, 0, 0, 0);
    authorRow->addWidget(new QLabel(QStringLiteral("Author:")));
    authorEdit_ = new QLineEdit(QStringLiteral("re-gui"), connBox);
    authorRow->addWidget(authorEdit_, 1);
    connLayout->addLayout(authorRow);

    auto* buttonRow = new QHBoxLayout;
    buttonRow->setContentsMargins(0, 0, 0, 0);
    connectButton_ = new QPushButton(QStringLiteral("Connect"), connBox);
    disconnectButton_ = new QPushButton(QStringLiteral("Disconnect"),
                                        connBox);
    disconnectButton_->setEnabled(false);
    buttonRow->addWidget(connectButton_);
    buttonRow->addWidget(disconnectButton_);
    buttonRow->addStretch(1);
    statusLabel_ = new QLabel(QStringLiteral("not connected"), connBox);
    statusLabel_->setWordWrap(true);
    buttonRow->addWidget(statusLabel_, 1);
    connLayout->addLayout(buttonRow);
    layout->addWidget(connBox);

    // ---- presence roster (ephemeral; server mode only) ----
    auto* peersRow = new QHBoxLayout;
    peersRow->setContentsMargins(0, 0, 0, 0);
    peersRow->setSpacing(4);
    peersLabel_ = new QLabel(QStringLiteral("Peers: 0"), box);
    peersRow->addWidget(peersLabel_);
    peersRow->addStretch(1);
    peersRow->addWidget(new QLabel(QStringLiteral("Follow:"), box));
    followCombo_ = new QComboBox(box);
    followCombo_->addItem(QStringLiteral("— off —"), QString());
    followCombo_->setToolTip(QStringLiteral(
        "Follow a peer's cursor: the disassembly view navigates to "
        "the peer's reported function and scrolls to their cursor "
        "row whenever their presence state changes. Ephemeral "
        "presence only — never part of the .reops op log."));
    peersRow->addWidget(followCombo_, 1);
    layout->addLayout(peersRow);
    peersList_ = new QListWidget(box);
    peersList_->setMaximumHeight(
        peersList_->fontMetrics().lineSpacing() * 6 + 12);
    peersList_->setToolTip(QStringLiteral(
        "Live peers from the collab protocol's ephemeral presence "
        "frames (never part of the .reops op log). State shows each "
        "peer's last reported function/view/cursor when offered."));
    layout->addWidget(peersList_);

    // ---- conflict table ----
    noteLabel_ = new QLabel(box);
    noteLabel_->setWordWrap(true);
    layout->addWidget(noteLabel_);

    table_ = new QTableWidget(box);
    table_->setColumnCount(7);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Seq"), QStringLiteral("Kind"),
         QStringLiteral("X-Author"), QStringLiteral("Losing op"),
         QStringLiteral("Winner"), QStringLiteral("Author (loser)"),
         QStringLiteral("Address")});
    table_->horizontalHeader()->setStretchLastSection(true);
    for (int c = 0; c < 6; ++c)
        table_->horizontalHeader()->setSectionResizeMode(
            c, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    table_->setToolTip(QStringLiteral(
        "Ops that lost their conflict key (last-writer-wins, "
        "include/dc/collab.hpp). Double-click jumps to the address."));
    layout->addWidget(table_, 1);

    // ---- per-row resolution actions ----
    auto* actionRow = new QHBoxLayout;
    actionRow->setContentsMargins(0, 0, 0, 0);
    actionRow->setSpacing(4);
    useMineButton_ = new QPushButton(QStringLiteral("Use mine"), box);
    keepWinnerButton_ =
        new QPushButton(QStringLiteral("Keep winner"), box);
    keepBothButton_ = new QPushButton(QStringLiteral("Keep both"), box);
    refreshButton_ = new QPushButton(QStringLiteral("Refresh"), box);
    useMineButton_->setToolTip(QStringLiteral(
        "Re-submit the losing op authored by this session so its new "
        "Lamport clock outranks the winner. Enabled only when the "
        "loser is ours."));
    keepWinnerButton_->setToolTip(QStringLiteral(
        "Accept the live winner — no op is sent (the protocol has no "
        "reject verb; the winner is already applied everywhere). "
        "Dismisses the row locally."));
    keepBothButton_->setToolTip(QStringLiteral(
        "Comments only: re-submit the losing comment under a "
        "different comment kind so both comments coexist. Other op "
        "kinds have no field-level merge — LWW keeps one live op."));
    actionRow->addWidget(useMineButton_);
    actionRow->addWidget(keepWinnerButton_);
    actionRow->addWidget(keepBothButton_);
    actionRow->addStretch(1);
    actionRow->addWidget(refreshButton_);
    layout->addLayout(actionRow);

    setWidget(box);

    // ---- worker session ----
    // RemoteEdit travels session thread -> dock -> host as a queued
    // signal argument; register the metatypes before any emit.
    qRegisterMetaType<CollabSession::RemoteEdit>();
    qRegisterMetaType<QList<CollabSession::RemoteEdit>>();
    sessionThread_ = new QThread(this);
    session_ = new CollabSession;
    session_->moveToThread(sessionThread_);
    sessionThread_->start();

    connect(modeCombo_, &QComboBox::currentIndexChanged, this,
            [this](int idx) {
                const bool server = idx == 0;
                hostEdit_->setEnabled(server);
                portEdit_->setEnabled(server);
                tlsCheck_->setEnabled(server);
                tlsInsecureCheck_->setEnabled(server && tlsCheck_->isChecked());
                fileEdit_->setEnabled(!server);
                browseButton_->setEnabled(!server);
            });
    connect(tlsCheck_, &QCheckBox::toggled, this,
            [this](bool on) { tlsInsecureCheck_->setEnabled(on); });
    connect(connectButton_, &QPushButton::clicked, this,
            &CollabDock::onConnectClicked);
    connect(disconnectButton_, &QPushButton::clicked, this,
            &CollabDock::onDisconnectClicked);
    connect(browseButton_, &QPushButton::clicked, this,
            &CollabDock::onBrowseFile);
    connect(refreshButton_, &QPushButton::clicked, this, [this] {
        if (session_) QMetaObject::invokeMethod(session_, "refresh",
                                              Qt::QueuedConnection);
    });
    connect(useMineButton_, &QPushButton::clicked, this, [this] {
        const quint64 seq = selectedLoserSeq();
        if (seq) QMetaObject::invokeMethod(
                     session_, "resolveConflict", Qt::QueuedConnection,
                     Q_ARG(quint64, seq),
                     Q_ARG(int, static_cast<int>(
                                    CollabSession::Resolution::UseMine)));
    });
    connect(keepWinnerButton_, &QPushButton::clicked, this, [this] {
        const quint64 seq = selectedLoserSeq();
        if (seq) QMetaObject::invokeMethod(
                     session_, "resolveConflict", Qt::QueuedConnection,
                     Q_ARG(quint64, seq),
                     Q_ARG(int, static_cast<int>(
                                    CollabSession::Resolution::
                                        KeepWinner)));
    });
    connect(keepBothButton_, &QPushButton::clicked, this, [this] {
        const quint64 seq = selectedLoserSeq();
        if (seq) QMetaObject::invokeMethod(
                     session_, "resolveConflict", Qt::QueuedConnection,
                     Q_ARG(quint64, seq),
                     Q_ARG(int, static_cast<int>(
                                    CollabSession::Resolution::
                                        KeepBoth)));
    });

    connect(session_, &CollabSession::sessionOpened, this,
            &CollabDock::onSessionOpened);
    connect(session_, &CollabSession::sessionClosed, this,
            &CollabDock::onSessionClosed);
    connect(session_, &CollabSession::conflictsChanged, this,
            &CollabDock::onConflictsChanged);
    connect(session_, &CollabSession::peersChanged, this,
            &CollabDock::onPeersChanged);
    connect(session_, &CollabSession::sessionNote, this,
            &CollabDock::onSessionNote);
    connect(session_, &CollabSession::resolutionFinished, this,
            &CollabDock::onResolutionFinished);
    // Forward peer edits to the host (signal-to-signal: the queued
    // connection lands on the GUI thread like every other session
    // signal).
    connect(session_, &CollabSession::remoteEdits, this,
            &CollabDock::remoteEdits);
    connect(table_, &QTableWidget::itemSelectionChanged, this,
            &CollabDock::onSelectionChanged);
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit conflictActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit conflictActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });

#ifndef Q_OS_WIN
    // TLS is Schannel-only; hide the checkbox entirely elsewhere rather
    // than offering a control that always fails.
    tlsCheck_->setVisible(false);
    tlsInsecureCheck_->setVisible(false);
#endif

    setConnectedUi(false);
    applySelectionState();
    table_->setRowCount(0);
    noteLabel_->setText(QStringLiteral(
        "connect to a re-server, or open a .reproj to inspect its "
        ".reops op log"));
}

CollabDock::~CollabDock() {
    // Block until the session thread finishes its current slot (a
    // blocking connect() can take the OS TCP timeout — bounded), then
    // quit + join. CollabSession::~CollabSession drops the client.
    if (session_) {
        QMetaObject::invokeMethod(session_, "shutdown",
                                  Qt::BlockingQueuedConnection);
    }
    if (sessionThread_) {
        sessionThread_->quit();
        sessionThread_->wait();
    }
    // session_ is parentless (it lives on sessionThread_); once the
    // thread has been joined it is safe to delete from this thread.
    delete session_;
    session_ = nullptr;
}

int CollabDock::conflictRowCount() const { return table_->rowCount(); }

int CollabDock::peerRowCount() const { return peersList_->count(); }

QString CollabDock::followPeer() const {
    return followCombo_ ? followCombo_->currentData().toString()
                        : QString();
}

void CollabDock::setLocalPresence(const QString& stateJson) {
    if (session_) {
        QMetaObject::invokeMethod(session_, "sendPresence",
                                  Qt::QueuedConnection,
                                  Q_ARG(QString, stateJson));
    }
}

void CollabDock::submitRenameFunction(dc::Addr addr,
                                      const QString& name) {
    if (session_) {
        QMetaObject::invokeMethod(
            session_, "submitRenameFunction", Qt::QueuedConnection,
            Q_ARG(quint64, static_cast<quint64>(addr)),
            Q_ARG(QString, name));
    }
}

void CollabDock::submitSetType(dc::Addr addr, const QString& spec) {
    if (session_) {
        QMetaObject::invokeMethod(
            session_, "submitSetType", Qt::QueuedConnection,
            Q_ARG(quint64, static_cast<quint64>(addr)),
            Q_ARG(QString, spec));
    }
}

void CollabDock::submitComment(dc::Addr addr, const QString& kind,
                               const QString& text) {
    if (session_) {
        QMetaObject::invokeMethod(
            session_, "submitComment", Qt::QueuedConnection,
            Q_ARG(quint64, static_cast<quint64>(addr)),
            Q_ARG(QString, kind), Q_ARG(QString, text));
    }
}

void CollabDock::onConnectClicked() {
    const QString author = authorEdit_->text().trimmed();
    if (author.isEmpty()) {
        statusLabel_->setText(QStringLiteral("author id required"));
        return;
    }
    if (modeCombo_->currentIndex() == 0) {
        bool ok = false;
        const int port = portEdit_->text().toInt(&ok);
        if (!ok || port < 1 || port > 65535) {
            statusLabel_->setText(QStringLiteral("bad port"));
            return;
        }
        QMetaObject::invokeMethod(
            session_, "openServer", Qt::QueuedConnection,
            Q_ARG(QString, author), Q_ARG(QString, hostEdit_->text()),
            Q_ARG(quint16, static_cast<quint16>(port)),
            Q_ARG(bool, tlsCheck_->isChecked()),
            Q_ARG(bool, tlsInsecureCheck_->isChecked()));
    } else {
        const QString path = fileEdit_->text().trimmed();
        if (path.isEmpty()) {
            statusLabel_->setText(QStringLiteral("pick a .reproj file"));
            return;
        }
        QMetaObject::invokeMethod(session_, "openFile",
                                  Qt::QueuedConnection, Q_ARG(QString, path),
                                  Q_ARG(QString, author));
    }
    statusLabel_->setText(QStringLiteral("connecting…"));
    connectButton_->setEnabled(false);
}

void CollabDock::onDisconnectClicked() {
    QMetaObject::invokeMethod(session_, "closeSession",
                              Qt::QueuedConnection);
}

void CollabDock::onBrowseFile() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Open .reproj project"), QString(),
        QStringLiteral("Reproj project (*.reproj);;All files (*)"));
    if (!path.isEmpty()) fileEdit_->setText(path);
}

void CollabDock::onSessionOpened(bool ok, const QString& detail) {
    if (ok) {
        setConnectedUi(true);
        statusLabel_->setText(detail);
        emit statusMessage(QStringLiteral("collab: %1").arg(detail));
    } else {
        setConnectedUi(false);
        statusLabel_->setText(detail);
        emit statusMessage(QStringLiteral("collab: %1").arg(detail));
    }
}

void CollabDock::onSessionClosed() {
    setConnectedUi(false);
    statusLabel_->setText(QStringLiteral("not connected"));
}

void CollabDock::onConflictsChanged(
    const QList<CollabSession::ConflictRow>& rows,
    const QString& summary) {
    table_->setUpdatesEnabled(false);
    table_->setRowCount(rows.size());
    int r = 0;
    for (const auto& row : rows) {
        auto* seqItem = new QTableWidgetItem(QString::number(row.loserSeq));
        table_->setItem(r, 0, seqItem);
        table_->setItem(r, 1, new QTableWidgetItem(row.kind));
        auto* xItem = new QTableWidgetItem(row.crossAuthor
                                               ? QStringLiteral("yes")
                                               : QStringLiteral("no"));
        if (row.crossAuthor)
            xItem->setToolTip(QStringLiteral(
                "Cross-author conflict (the MergeReport::conflicts "
                "case). 'no' = same-author supersede — causal "
                "ordering, not a collaboration conflict."));
        table_->setItem(r, 2, xItem);
        auto* loserItem = new QTableWidgetItem(row.loserSummary);
        loserItem->setToolTip(row.conflictKey);
        table_->setItem(r, 3, loserItem);
        auto* winItem = new QTableWidgetItem(row.winnerSummary);
        winItem->setToolTip(row.winnerAuthor);
        table_->setItem(r, 4, winItem);
        table_->setItem(r, 5,
                        new QTableWidgetItem(row.loserAuthor));
        QString addrText;
        if (!row.target.isEmpty())
            addrText = QStringLiteral("%1 (%2)")
                           .arg(row.target, row.conflictKey);
        else
            addrText = QStringLiteral("0x%1").arg(row.addr, 0, 16);
        auto* addrItem = new QTableWidgetItem(addrText);
        addrItem->setData(Qt::UserRole, QVariant::fromValue(row.addr));
        table_->setItem(r, 6, addrItem);
        ++r;
    }
    table_->setUpdatesEnabled(true);
    noteLabel_->setText(summary.isEmpty()
                            ? QStringLiteral("no conflicted ops")
                            : summary);
    applySelectionState();
}

void CollabDock::onPeersChanged(
    const QList<CollabSession::PeerRow>& peers) {
    // Rebuild the follow picker, preserving the current selection
    // (item 0 = off). A peer that left the roster drops the selection
    // back to off — the host sees followPeer()=="" on the next
    // peersUpdated and stops following.
    const QString keep = followPeer();
    followCombo_->blockSignals(true);
    followCombo_->clear();
    followCombo_->addItem(QStringLiteral("— off —"), QString());
    for (const auto& p : peers)
        followCombo_->addItem(p.author, p.author);
    const int idx = followCombo_->findData(keep);
    followCombo_->setCurrentIndex(idx >= 0 ? idx : 0);
    followCombo_->blockSignals(false);

    peersList_->clear();
    for (const auto& p : peers) {
        QString text = p.author;
        if (!p.stateJson.isEmpty() && p.stateJson != QStringLiteral("{}")) {
            // Presence state is an opaque JSON object; surface the
            // well-known keys (func/view/cursor/addr/selection/hex)
            // and fall back to truncated raw JSON for anything else.
            QJsonParseError perr;
            const QJsonDocument doc = QJsonDocument::fromJson(
                p.stateJson.toUtf8(), &perr);
            QStringList parts;
            if (!perr.error && doc.isObject()) {
                const QJsonObject obj = doc.object();
                for (const char* key :
                     {"func", "view", "cursor", "addr", "selection",
                      "hex", "name"}) {
                    const QJsonValue v =
                        obj.value(QLatin1String(key));
                    if (v.isString() && !v.toString().isEmpty()) {
                        parts << QStringLiteral("%1=%2")
                                     .arg(QLatin1String(key),
                                          v.toString());
                    }
                }
            }
            if (!parts.isEmpty()) {
                text += QStringLiteral(" — ") + parts.join(
                                                QStringLiteral(", "));
            } else {
                QString raw = p.stateJson;
                if (raw.size() > 120) {
                    raw.truncate(117);
                    raw += QStringLiteral("...");
                }
                text += QStringLiteral(" — ") + raw;
            }
        } else {
            text += QStringLiteral(" — (no state reported)");
        }
        peersList_->addItem(text);
    }
    peersLabel_->setText(QStringLiteral("Peers: %1").arg(peers.size()));
    // Forward the snapshot: the host's follow-peer handler reads
    // followPeer() + this list (emitted only on roster change).
    emit peersUpdated(peers);
}

void CollabDock::onSessionNote(const QString& text) {
    statusLabel_->setText(text);
    emit statusMessage(QStringLiteral("collab: %1").arg(text));
}

void CollabDock::onResolutionFinished(bool ok,
                                      const QString& message) {
    statusLabel_->setText(message);
    emit statusMessage(QStringLiteral("collab resolve: %1")
                           .arg(message));
    if (!ok) {
        // Surface failures; successes are visible via the refreshed
        // table + status text.
        statusLabel_->setStyleSheet(QStringLiteral("color:#c04040"));
    } else {
        statusLabel_->setStyleSheet(QString());
    }
}

void CollabDock::onSelectionChanged() { applySelectionState(); }

void CollabDock::applySelectionState() {
    // Buttons enable whenever a row is selected; the session
    // re-validates applicability (mine-is-loser, comment-kind) and
    // answers inapplicable actions with a clear message — cheaper and
    // more honest than duplicating the row flags in item data.
    const bool hasRow = table_->currentRow() >= 0;
    useMineButton_->setEnabled(hasRow);
    keepWinnerButton_->setEnabled(hasRow);
    keepBothButton_->setEnabled(hasRow);
}

quint64 CollabDock::selectedLoserSeq() const {
    const int row = table_->currentRow();
    if (row < 0) return 0;
    QTableWidgetItem* item = table_->item(row, 0);
    return item ? item->text().toULongLong() : 0;
}

void CollabDock::setConnectedUi(bool connected) {
    connectButton_->setEnabled(!connected);
    disconnectButton_->setEnabled(connected);
    modeCombo_->setEnabled(!connected);
    const bool server = modeCombo_->currentIndex() == 0;
    hostEdit_->setEnabled(!connected && server);
    portEdit_->setEnabled(!connected && server);
    tlsCheck_->setEnabled(!connected && server);
    tlsInsecureCheck_->setEnabled(!connected && server &&
                                  tlsCheck_->isChecked());
    fileEdit_->setEnabled(!connected && !server);
    browseButton_->setEnabled(!connected && !server);
    authorEdit_->setEnabled(!connected);
}
