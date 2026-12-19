#include "DebugDock.hpp"

#include "LinearDisasmView.hpp"
#include "WorkspaceController.hpp"

#include "dc/rpcproto.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QDir>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <cstdio>
#include <limits>

namespace {

constexpr quint64 kMaxDumpBytes = 64ULL * 1024ULL * 1024ULL;  // 64 MiB cap
constexpr quint64 kDumpChunkBytes = 4096ULL;  // matches memLenSpin_ max

QString decompExeName() {
#ifdef Q_OS_WIN
    return QStringLiteral("riscv-decomp.exe");
#else
    return QStringLiteral("riscv-decomp");
#endif
}

// First existing candidate wins; returns empty when nothing is found.
QString firstExisting(const QStringList& paths) {
    for (const QString& p : paths) {
        if (QFileInfo(p).isFile()) return p;
    }
    return QString();
}

// Discover the riscv-decomp binary (see header comment for order).
QString findDecompBinary() {
    const QString env = qEnvironmentVariable("DC_DECOMP_BIN");
    if (!env.isEmpty() && QFileInfo(env).isFile()) return env;

    const QString dir = QCoreApplication::applicationDirPath();
    const QString exe = decompExeName();
    QString found = firstExisting({dir + QLatin1Char('/') + exe});
    if (!found.isEmpty()) return found;

    // PATH lookup (QStandardPaths::findExecutable handles PATHEXT on
    // Windows).
    const QString onPath =
        QStandardPaths::findExecutable(QStringLiteral("riscv-decomp"));
    if (!onPath.isEmpty()) return onPath;

    // Dev-build layouts: re-gui.exe sits in <build>/apps/re-gui while
    // riscv-decomp.exe is at <build>/ or <repo>/build-rel/.
    found = firstExisting({QDir::cleanPath(dir + QStringLiteral("/../../") +
                                           exe),
                           QDir::cleanPath(
                               dir + QStringLiteral("/../../../build-rel/") +
                               exe),
                           QDir::cleanPath(
                               dir + QStringLiteral("/../../../build-gui/") +
                               exe)});
    return found;
}

// Typical instruction size in bytes per session arch tag — used to
// place roughly half of the emuDisasm window BEFORE pc (the verb
// decodes forward only, so the pane anchors the sweep start).
int typicalInsnBytes(const QString& arch) {
    if (arch == QLatin1String("x86-64")) return 5;
    if (arch == QLatin1String("x86-32")) return 4;
    return 4;  // rv32/rv64/aarch64 and unknown fallbacks
}

// "0x…" or all-digits -> numeric addr param; anything else -> func name.
bool looksNumeric(const QString& text) {
    const QString t = text.trimmed();
    if (t.isEmpty()) return false;
    if (t.startsWith(QStringLiteral("0x")) ||
        t.startsWith(QStringLiteral("0X")))
        return true;
    for (const QChar c : t) {
        if (!c.isDigit()) return false;
    }
    return true;
}

}  // namespace

DebugDock::DebugDock(QWidget* parent) : QDockWidget(QStringLiteral("Debug"), parent) {
    setObjectName(QStringLiteral("DebugDock"));
    buildUi();

    QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    const QString savedBin =
        settings.value(QStringLiteral("debugBin")).toString();
    binEdit_->setText(!savedBin.isEmpty() ? savedBin : findDecompBinary());
    const QString savedTarget =
        settings.value(QStringLiteral("debugTarget")).toString();
    if (!savedTarget.isEmpty()) targetEdit_->setText(savedTarget);

    connect(connectBtn_, &QPushButton::clicked, this,
            &DebugDock::onConnectClicked);
    connect(stepBtn_, &QPushButton::clicked, this, &DebugDock::onStep);
    connect(stepOverBtn_, &QPushButton::clicked, this,
            &DebugDock::onStepOver);
    connect(stepOutBtn_, &QPushButton::clicked, this,
            &DebugDock::onStepOut);
    connect(runBtn_, &QPushButton::clicked, this, &DebugDock::onRun);
    connect(stopBtn_, &QPushButton::clicked, this, &DebugDock::onStop);
    connect(regSetBtn_, &QPushButton::clicked, this,
            &DebugDock::onRegSet);
    connect(regValueEdit_, &QLineEdit::returnPressed, this,
            &DebugDock::onRegSet);
    connect(stackBtn_, &QPushButton::clicked, this,
            &DebugDock::onStackRefresh);
    connect(watchAddBtn_, &QPushButton::clicked, this,
            &DebugDock::onWatchAdd);
    connect(watchClearBtn_, &QPushButton::clicked, this,
            &DebugDock::onWatchClear);
    connect(rewindBtn_, &QPushButton::clicked, this,
            &DebugDock::onRewind);
    connect(rewindToBtn_, &QPushButton::clicked, this,
            &DebugDock::onRewindTo);
    connect(memReadBtn_, &QPushButton::clicked, this, &DebugDock::onMemRead);
    connect(memDumpBtn_, &QPushButton::clicked, this, &DebugDock::onMemDump);
    connect(disasmRefreshBtn_, &QPushButton::clicked, this,
            &DebugDock::onDisasmRefresh);
    connect(disasmCountSpin_, &QSpinBox::valueChanged, this,
            [this](int) { onDisasmRefresh(); });
    connect(bpAddBtn_, &QPushButton::clicked, this, &DebugDock::onBpAdd);
    connect(bpRemoveBtn_, &QPushButton::clicked, this, &DebugDock::onBpRemove);
    connect(bpClearBtn_, &QPushButton::clicked, this, &DebugDock::onBpClear);
    connect(targetEdit_, &QLineEdit::editingFinished, this, [this] {
        QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
        settings.setValue(QStringLiteral("debugTarget"),
                          targetEdit_->text().trimmed());
    });
    connect(binEdit_, &QLineEdit::editingFinished, this, [this] {
        QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
        settings.setValue(QStringLiteral("debugBin"),
                          binEdit_->text().trimmed());
    });

    updateButtons();
}

DebugDock::~DebugDock() { shutdown(); }

void DebugDock::shutdown() {
    cancelMemDump(QStringLiteral("dock shutdown"));
    if (proc_ && proc_->state() != QProcess::NotRunning) {
        proc_->kill();
        proc_->waitForFinished(2000);
    }
}

void DebugDock::buildUi() {
    auto* box = new QWidget(this);
    auto* root = new QVBoxLayout(box);
    root->setContentsMargins(4, 4, 4, 4);
    root->setSpacing(4);
    setWidget(box);

    const auto charW = [this](int chars) {
        return qMax(28, fontMetrics().horizontalAdvance(QChar('0')) * chars +
                            16);
    };
    const auto rowH = [this](int rows) {
        return qMax(48, fontMetrics().lineSpacing() * rows + 12);
    };

    // ---- Connection row: daemon binary + target -----------------------
    auto* connRow = new QHBoxLayout;
    connRow->addWidget(new QLabel(QStringLiteral("decomp:")));
    binEdit_ = new QLineEdit;
    binEdit_->setPlaceholderText(QStringLiteral(
        "riscv-decomp path (env DC_DECOMP_BIN, same dir, PATH, "
        "../../build-rel)"));
    binEdit_->setToolTip(
        QStringLiteral("Path to the riscv-decomp binary used for the "
                       "--rpc debug daemon. Discovery order: "
                       "$DC_DECOMP_BIN, beside re-gui.exe, PATH, "
                       "../../ and ../../../build-rel//../../../build-gui "
                       "relative to the exe."));
    connRow->addWidget(binEdit_, 1);
    auto* binBrowse = new QPushButton(QStringLiteral("…"));
    binBrowse->setMaximumWidth(charW(3));
    connect(binBrowse, &QPushButton::clicked, this, [this] {
        const QString p = QFileDialog::getOpenFileName(
            this, QStringLiteral("Locate riscv-decomp"), binEdit_->text());
        if (!p.isEmpty()) binEdit_->setText(p);
    });
    connRow->addWidget(binBrowse);
    root->addLayout(connRow);

    auto* targetRow = new QHBoxLayout;
    targetRow->addWidget(new QLabel(QStringLiteral("target:")));
    targetEdit_ = new QLineEdit;
    targetEdit_->setPlaceholderText(
        QStringLiteral("ELF path (emu) or pid/exe (native)"));
    targetRow->addWidget(targetEdit_, 1);
    auto* targetBrowse = new QPushButton(QStringLiteral("…"));
    targetBrowse->setMaximumWidth(charW(3));
    connect(targetBrowse, &QPushButton::clicked, this, [this] {
        const QString p = QFileDialog::getOpenFileName(
            this, QStringLiteral("Select debug target"), targetEdit_->text());
        if (!p.isEmpty()) targetEdit_->setText(p);
    });
    targetRow->addWidget(targetBrowse);
    nativeCheck_ = new QCheckBox(QStringLiteral("native"));
    nativeCheck_->setToolTip(
        QStringLiteral("emuOpenNative: debug a real process via the "
                       "win32/ptrace backend instead of emulating the "
                       "image. Target = pid (digits) or exe path."));
    targetRow->addWidget(nativeCheck_);
    entryEdit_ = new QLineEdit;
    entryEdit_->setPlaceholderText(QStringLiteral("entry/func (opt)"));
    entryEdit_->setMaximumWidth(charW(18));
    entryEdit_->setToolTip(
        QStringLiteral("emuOpen entry: 0x…/decimal address or function "
                       "name (unique substring match). Empty = image "
                       "entry."));
    targetRow->addWidget(entryEdit_);
    argsEdit_ = new QLineEdit;
    argsEdit_->setPlaceholderText(QStringLiteral("args (opt)"));
    argsEdit_->setToolTip(
        QStringLiteral("Space-separated emu args (0x…/decimal) or native "
                       "command-line args."));
    targetRow->addWidget(argsEdit_, 1);
    connectBtn_ = new QPushButton(QStringLiteral("Connect"));
    connectBtn_->setObjectName(QStringLiteral("debugConnect"));
    targetRow->addWidget(connectBtn_);
    root->addLayout(targetRow);

    // ---- Execution controls -------------------------------------------
    auto* ctlRow = new QHBoxLayout;
    stepBtn_ = new QPushButton(QStringLiteral("Step"));
    stepBtn_->setObjectName(QStringLiteral("debugStep"));
    stepOverBtn_ = new QPushButton(QStringLiteral("Step Over"));
    stepOverBtn_->setObjectName(QStringLiteral("debugStepOver"));
    stepOutBtn_ = new QPushButton(QStringLiteral("Step Out"));
    stepOutBtn_->setObjectName(QStringLiteral("debugStepOut"));
    stepOutBtn_->setToolTip(
        QStringLiteral("emuStepOut — run until the link-register "
                       "return address (rv32/rv64/aarch64 emus and "
                       "native backends; x86-64 emu returns rc -4 "
                       "unsupported)."));
    runBtn_ = new QPushButton(QStringLiteral("Run"));
    runBtn_->setObjectName(QStringLiteral("debugRun"));
    runMaxSpin_ = new QSpinBox;
    runMaxSpin_->setRange(1, 100000000);
    runMaxSpin_->setValue(1000000);
    runMaxSpin_->setToolTip(QStringLiteral("emuRun maxSteps budget"));
    runMaxSpin_->setMaximumWidth(charW(12));
    stopBtn_ = new QPushButton(QStringLiteral("Stop"));
    stopBtn_->setObjectName(QStringLiteral("debugStop"));
    stopBtn_->setToolTip(
        QStringLiteral("emuClose — ends the debug session. There is no "
                       "async interrupt verb; a blocked emuRun returns on "
                       "its own halt/budget."));
    ctlRow->addWidget(stepBtn_);
    ctlRow->addWidget(stepOverBtn_);
    ctlRow->addWidget(stepOutBtn_);
    ctlRow->addWidget(runBtn_);
    ctlRow->addWidget(runMaxSpin_);
    ctlRow->addWidget(stopBtn_);
    ctlRow->addStretch(1);
    statusLabel_ = new QLabel(QStringLiteral("no session"));
    statusLabel_->setObjectName(QStringLiteral("debugStatus"));
    ctlRow->addWidget(statusLabel_, 1);
    root->addLayout(ctlRow);

    // ---- Rewind (image emus only; disabled on native sessions) -------
    auto* rewindRow = new QHBoxLayout;
    rewindRow->addWidget(new QLabel(QStringLiteral("rewind")));
    rewindStepsSpin_ = new QSpinBox;
    rewindStepsSpin_->setRange(1, 1000000);
    rewindStepsSpin_->setValue(16);
    rewindStepsSpin_->setMaximumWidth(charW(12));
    rewindStepsSpin_->setToolTip(
        QStringLiteral("emuRewind steps — reverse-execute over the "
                       "per-step undo trace (bounded by the 4096-record "
                       "ring). Image emus only."));
    rewindBtn_ = new QPushButton(QStringLiteral("Rewind"));
    rewindBtn_->setObjectName(QStringLiteral("debugRewind"));
    rewindToEdit_ = new QLineEdit;
    rewindToEdit_->setPlaceholderText(QStringLiteral("pc (opt)"));
    rewindToEdit_->setMaximumWidth(charW(16));
    rewindToEdit_->setToolTip(
        QStringLiteral("emuRewindTo target pc (0x…/decimal); empty "
                       "uses the last reported pc. Image emus only."));
    rewindToBtn_ = new QPushButton(QStringLiteral("Rewind To"));
    rewindToBtn_->setObjectName(QStringLiteral("debugRewindTo"));
    rewindRow->addWidget(rewindStepsSpin_);
    rewindRow->addWidget(rewindBtn_);
    rewindRow->addWidget(rewindToEdit_);
    rewindRow->addWidget(rewindToBtn_);
    rewindRow->addStretch(1);
    root->addLayout(rewindRow);

    // ---- Registers ------------------------------------------------------
    regsInfoLabel_ = new QLabel;
    regsInfoLabel_->setObjectName(QStringLiteral("debugRegsInfo"));
    root->addWidget(regsInfoLabel_);
    regsTable_ = new QTableWidget(0, 2);
    regsTable_->setHorizontalHeaderLabels(
        {QStringLiteral("Register"), QStringLiteral("Value")});
    regsTable_->horizontalHeader()->setStretchLastSection(true);
    regsTable_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    regsTable_->verticalHeader()->setVisible(false);
    regsTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    regsTable_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    regsTable_->setAlternatingRowColors(true);
    regsTable_->setMaximumHeight(rowH(10));
    root->addWidget(regsTable_);

    // ---- Set register (emuRegWrite; "pc" routes to emuSetPc) -----------
    auto* regRow = new QHBoxLayout;
    regRow->addWidget(new QLabel(QStringLiteral("set reg")));
    regNameEdit_ = new QLineEdit;
    regNameEdit_->setPlaceholderText(
        QStringLiteral("name (emuRegs key; 'pc' sets pc)"));
    regNameEdit_->setMaximumWidth(charW(22));
    regRow->addWidget(regNameEdit_);
    regValueEdit_ = new QLineEdit;
    regValueEdit_->setPlaceholderText(QStringLiteral("value (0x…/dec)"));
    regRow->addWidget(regValueEdit_, 1);
    regSetBtn_ = new QPushButton(QStringLiteral("Set"));
    regSetBtn_->setObjectName(QStringLiteral("debugRegSet"));
    regRow->addWidget(regSetBtn_);
    root->addLayout(regRow);

    // ---- Threads + stack (emuThreads / emuStack) ------------------------
    threadsList_ = new QListWidget;
    threadsList_->setMaximumHeight(rowH(5));
    threadsList_->setToolTip(
        QStringLiteral("emuThreads — real OS threads on native "
                       "sessions; image emus report a single "
                       "threaded entry. Refreshed on every stop."));
    root->addWidget(threadsList_);
    auto* stackRow = new QHBoxLayout;
    stackRow->addWidget(new QLabel(QStringLiteral("stack")));
    stackBtn_ = new QPushButton(QStringLiteral("Refresh"));
    stackBtn_->setObjectName(QStringLiteral("debugStack"));
    stackBtn_->setToolTip(
        QStringLiteral("emuStack — unwind the selected thread "
                       "(tid 0 = thread that produced the pending "
                       "stop). Native sessions only."));
    stackRow->addWidget(stackBtn_);
    stackRow->addStretch(1);
    root->addLayout(stackRow);
    stackList_ = new QListWidget;
    stackList_->setMaximumHeight(rowH(6));
    stackList_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    stackList_->setToolTip(
        QStringLiteral("emuStack frames: pc sp fp module "
                       "function+offset"));
    root->addWidget(stackList_);

    // ---- Memory ---------------------------------------------------------
    auto* memRow = new QHBoxLayout;
    memRow->addWidget(new QLabel(QStringLiteral("mem @")));
    memAddrEdit_ = new QLineEdit;
    memAddrEdit_->setPlaceholderText(QStringLiteral("0x… (blank = last pc)"));
    memAddrEdit_->setMaximumWidth(charW(20));
    memRow->addWidget(memAddrEdit_);
    memRow->addWidget(new QLabel(QStringLiteral("len")));
    memLenSpin_ = new QSpinBox;
    memLenSpin_->setRange(1, 4096);
    memLenSpin_->setValue(256);
    memLenSpin_->setMaximumWidth(charW(10));
    memRow->addWidget(memLenSpin_);
    memReadBtn_ = new QPushButton(QStringLiteral("Read"));
    memReadBtn_->setObjectName(QStringLiteral("debugMemRead"));
    memRow->addWidget(memReadBtn_);
    memDumpBtn_ = new QPushButton(QStringLiteral("Dump Memory…"));
    memDumpBtn_->setObjectName(QStringLiteral("debugMemDump"));
    memDumpBtn_->setToolTip(
        QStringLiteral("Read a bounded memory range in 4 KiB RPC chunks "
                       "(up to 64 MiB) and write atomically via QSaveFile."));
    memRow->addWidget(memDumpBtn_);
    memRow->addStretch(1);
    root->addLayout(memRow);
    memView_ = new QPlainTextEdit;
    memView_->setReadOnly(true);
    memView_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    memView_->setMaximumHeight(rowH(9));
    memView_->setPlaceholderText(QStringLiteral("memory dump appears here"));
    root->addWidget(memView_);

    // ---- Disassembly (emuDisasm around pc) ----------------------------
    auto* disasmRow = new QHBoxLayout;
    disasmRow->addWidget(new QLabel(QStringLiteral("disasm @")));
    disasmAddrEdit_ = new QLineEdit;
    disasmAddrEdit_->setPlaceholderText(
        QStringLiteral("0x… (blank = last pc - window)"));
    disasmAddrEdit_->setMaximumWidth(charW(20));
    disasmAddrEdit_->setToolTip(
        QStringLiteral("emuDisasm start address. Blank anchors the "
                       "sweep so ~half the rows precede the current "
                       "pc; an explicit address decodes forward from "
                       "there."));
    disasmRow->addWidget(disasmAddrEdit_);
    disasmRow->addWidget(new QLabel(QStringLiteral("insns")));
    disasmCountSpin_ = new QSpinBox;
    disasmCountSpin_->setRange(8, 512);
    disasmCountSpin_->setValue(96);
    disasmCountSpin_->setMaximumWidth(charW(9));
    disasmCountSpin_->setToolTip(
        QStringLiteral("emuDisasm count — instructions decoded per "
                       "refresh (daemon caps at 4096)."));
    disasmRow->addWidget(disasmCountSpin_);
    disasmRefreshBtn_ = new QPushButton(QStringLiteral("Refresh"));
    disasmRefreshBtn_->setObjectName(QStringLiteral("debugDisasm"));
    disasmRefreshBtn_->setToolTip(
        QStringLiteral("emuDisasm — re-decode the listing (also runs "
                       "automatically after every stop)."));
    disasmRow->addWidget(disasmRefreshBtn_);
    disasmRow->addStretch(1);
    root->addLayout(disasmRow);
    disasmView_ = new LinearDisasmView;
    disasmView_->setMaximumHeight(rowH(12));
    disasmView_->setToolTip(
        QStringLiteral("emuDisasm linear listing; the row containing "
                       "the current pc is selected and scrolled into "
                       "view after every stop."));
    root->addWidget(disasmView_);

    // ---- Watchpoints (emuWatch / emuUnwatch) -----------------------------
    // rv32 image emus + x86 native DR watchpoints; other backends get
    // disabled controls (see updateCapabilities).
    auto* watchRow = new QHBoxLayout;
    watchRow->addWidget(new QLabel(QStringLiteral("watch @")));
    watchAddrEdit_ = new QLineEdit;
    watchAddrEdit_->setPlaceholderText(QStringLiteral("0x…"));
    watchAddrEdit_->setMaximumWidth(charW(18));
    watchRow->addWidget(watchAddrEdit_);
    watchRow->addWidget(new QLabel(QStringLiteral("size")));
    watchSizeSpin_ = new QSpinBox;
    watchSizeSpin_->setRange(1, 16);
    watchSizeSpin_->setValue(4);
    watchSizeSpin_->setMaximumWidth(charW(8));
    watchRow->addWidget(watchSizeSpin_);
    watchRow->addWidget(new QLabel(QStringLiteral("kind")));
    watchKindCombo_ = new QComboBox;
    watchKindCombo_->addItems({QStringLiteral("write"),
                               QStringLiteral("read"),
                               QStringLiteral("readwrite")});
    watchKindCombo_->setToolTip(
        QStringLiteral("emuWatch kind — write|read|readwrite. "
                       "Native ptrace/x86 DR watchpoints are "
                       "write-only; unsupported kinds error out."));
    watchRow->addWidget(watchKindCombo_);
    watchAddBtn_ = new QPushButton(QStringLiteral("Add"));
    watchAddBtn_->setObjectName(QStringLiteral("debugWatchAdd"));
    watchClearBtn_ = new QPushButton(QStringLiteral("Clear"));
    watchClearBtn_->setObjectName(QStringLiteral("debugWatchClear"));
    watchClearBtn_->setToolTip(
        QStringLiteral("emuUnwatch — clears ALL watchpoints and hit "
                       "history server-side."));
    watchRow->addWidget(watchAddBtn_);
    watchRow->addWidget(watchClearBtn_);
    watchRow->addStretch(1);
    root->addLayout(watchRow);
    watchList_ = new QListWidget;
    watchList_->setMaximumHeight(rowH(4));
    watchList_->setToolTip(
        QStringLiteral("Watchpoints added this session (local list — "
                       "the RPC has no enumerate verb; Clear issues "
                       "emuUnwatch for all)."));
    root->addWidget(watchList_);

    // ---- Breakpoints ----------------------------------------------------
    auto* bpRow = new QHBoxLayout;
    bpRow->addWidget(new QLabel(QStringLiteral("bp @")));
    bpAddrEdit_ = new QLineEdit;
    bpAddrEdit_->setPlaceholderText(QStringLiteral("0x…"));
    bpAddrEdit_->setMaximumWidth(charW(20));
    bpRow->addWidget(bpAddrEdit_);
    bpAddBtn_ = new QPushButton(QStringLiteral("Add"));
    bpAddBtn_->setObjectName(QStringLiteral("debugBpAdd"));
    bpRemoveBtn_ = new QPushButton(QStringLiteral("Remove"));
    bpRemoveBtn_->setObjectName(QStringLiteral("debugBpRemove"));
    bpClearBtn_ = new QPushButton(QStringLiteral("Clear"));
    bpClearBtn_->setObjectName(QStringLiteral("debugBpClear"));
    bpRow->addWidget(bpAddBtn_);
    bpRow->addWidget(bpRemoveBtn_);
    bpRow->addWidget(bpClearBtn_);
    bpRow->addStretch(1);
    root->addLayout(bpRow);
    bpList_ = new QListWidget;
    bpList_->setMaximumHeight(rowH(5));
    root->addWidget(bpList_);

    // ---- Log ------------------------------------------------------------
    logView_ = new QPlainTextEdit;
    logView_->setReadOnly(true);
    logView_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    logView_->setPlaceholderText(QStringLiteral("RPC log"));
    logView_->setMaximumHeight(rowH(7));
    root->addWidget(logView_);
}

// ---------------------------------------------------------------------------
// Daemon lifecycle
// ---------------------------------------------------------------------------

void DebugDock::connectDaemon() {
    QString bin = binEdit_->text().trimmed();
    if (bin.isEmpty()) bin = findDecompBinary();
    if (bin.isEmpty()) {
        logLine(QStringLiteral("error: riscv-decomp binary not found — set "
                               "the path above or $DC_DECOMP_BIN"));
        emit statusMessage(QStringLiteral("Debug: decomp binary not found"));
        return;
    }
    if (!QFileInfo(bin).isFile()) {
        // Allow bare command names resolved via PATH.
        const QString resolved =
            QStandardPaths::findExecutable(bin);
        if (resolved.isEmpty()) {
            logLine(QStringLiteral("error: no such file: %1").arg(bin));
            emit statusMessage(
                QStringLiteral("Debug: %1 not found").arg(bin));
            return;
        }
        bin = resolved;
    }
    binEdit_->setText(bin);
    QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    settings.setValue(QStringLiteral("debugBin"), bin);

    proc_ = new QProcess(this);
    proc_->setProcessChannelMode(QProcess::SeparateChannels);
    connect(proc_, &QProcess::readyReadStandardOutput, this,
            &DebugDock::onStdoutReady);
    connect(proc_, &QProcess::readyReadStandardError, this,
            &DebugDock::onStderrReady);
    connect(
        proc_,
        QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
        [this](int code, QProcess::ExitStatus st) {
            onProcFinished(code, static_cast<int>(st));
        });
    connect(proc_, &QProcess::errorOccurred, this,
            [this](QProcess::ProcessError e) {
                onProcError(static_cast<int>(e));
            });

    logLine(QStringLiteral("spawning: %1 --rpc").arg(bin));
    proc_->start(bin, {QStringLiteral("--rpc")});
    if (!proc_->waitForStarted(5000)) {
        logLine(QStringLiteral("error: failed to start %1 (%2)")
                    .arg(bin, proc_->errorString()));
        proc_->deleteLater();
        proc_ = nullptr;
        emit statusMessage(QStringLiteral("Debug: spawn failed"));
        return;
    }

    // Session key: emuOpen uses it as the image path; emuOpenNative uses
    // it only as a label.
    key_ = targetEdit_->text().trimmed();
    if (key_.isEmpty()) {
        logLine(QStringLiteral("error: target path/pid is empty"));
        disconnectDaemon();
        return;
    }
    settings.setValue(QStringLiteral("debugTarget"), key_);

    dc::Json params = baseParams();
    if (nativeCheck_->isChecked()) {
        // pid (all digits) -> attach; anything else -> exe path launch.
        bool isPid = true;
        for (const QChar c : key_) {
            if (!c.isDigit()) { isPid = false; break; }
        }
        if (isPid && !key_.isEmpty()) {
            params.set("pid", dc::Json::stringV(key_.toStdString()));
        } else {
            params.set("exe", dc::Json::stringV(key_.toStdString()));
        }
        params.set("backend", dc::Json::stringV("auto"));
        const QString args = argsEdit_->text().trimmed();
        if (!args.isEmpty()) {
            dc::Json arr = dc::Json::arrayV();
            for (const QString& t : args.split(QRegularExpression(
                     QStringLiteral("\\s+")), Qt::SkipEmptyParts))
                arr.arr.push_back(dc::Json::stringV(t.toStdString()));
            params.set("args", std::move(arr));
        }
        sendRequest(QStringLiteral("emuOpenNative"), params,
                    [this](bool ok, const dc::Json& r, const QString& e) {
            onSessionOpened(ok, r, e, QStringLiteral("native"));
        });
    } else {
        const QString entry = entryEdit_->text().trimmed();
        if (!entry.isEmpty()) {
            params.set(looksNumeric(entry) ? "addr" : "func",
                       dc::Json::stringV(entry.toStdString()));
        }
        const QString args = argsEdit_->text().trimmed();
        if (!args.isEmpty()) {
            dc::Json arr = dc::Json::arrayV();
            for (const QString& t : args.split(QRegularExpression(
                     QStringLiteral("\\s+")), Qt::SkipEmptyParts))
                arr.arr.push_back(dc::Json::stringV(t.toStdString()));
            params.set("args", std::move(arr));
        }
        sendRequest(QStringLiteral("emuOpen"), params,
                    [this](bool ok, const dc::Json& r, const QString& e) {
            onSessionOpened(ok, r, e, QStringLiteral("emu"));
        });
    }
}

void DebugDock::disconnectDaemon() {
    cancelMemDump(QStringLiteral("daemon disconnected"));
    if (proc_) {
        if (proc_->state() == QProcess::Running) {
            // Best-effort emuClose before killing the daemon.
            if (sessionOpen_) {
                dc::Json params = baseParams();
                sendRequest(QStringLiteral("emuClose"), params,
                            [](bool, const dc::Json&, const QString&) {});
                proc_->waitForBytesWritten(500);
            }
            proc_->terminate();
            if (!proc_->waitForFinished(1500)) proc_->kill();
            proc_->waitForFinished(500);
        }
        // onProcFinished may already have run (waitForFinished emits
        // finished) and nulled proc_. If the process still hasn't
        // reported finished, block its signals so a late emission can't
        // touch the nulled proc_.
        if (proc_) {
            proc_->blockSignals(true);
            proc_->deleteLater();
            proc_ = nullptr;
        }
    }
    pending_.clear();
    outBuf_.clear();
    sessionOpen_ = false;
    sessionKind_.clear();
    sessionArch_.clear();
    capsWatch_ = capsRewind_ = capsStack_ = false;
    lastPc_.clear();
    setSessionOpen(false);
    threadsList_->clear();
    stackList_->clear();
    watchList_->clear();
    disasmView_->clearLines();
    logLine(QStringLiteral("daemon stopped"));
}

void DebugDock::onConnectClicked() {
    if (proc_ && proc_->state() == QProcess::Running) {
        disconnectDaemon();
    } else {
        connectDaemon();
    }
    connectBtn_->setText(
        proc_ && proc_->state() == QProcess::Running
            ? QStringLiteral("Disconnect")
            : QStringLiteral("Connect"));
}

// Shared tail of the emuOpen / emuOpenNative responses.
void DebugDock::onSessionOpened(bool ok, const dc::Json& r,
                                const QString& error,
                                const QString& kind) {
    if (!ok) {
        logLine(QStringLiteral("emuOpen%1 failed: %2")
                    .arg(kind == QLatin1String("native")
                             ? QStringLiteral("Native")
                             : QString())
                    .arg(error));
        emit statusMessage(QStringLiteral("Debug: open failed — %1")
                               .arg(error));
        sessionKind_.clear();
        sessionArch_.clear();
        setSessionOpen(false);
        return;
    }
    auto* arch = r.find("arch");
    auto* pc = r.find("pc");
    auto* entry = r.find("entry");
    // Capability gating inputs: which open path was used + the arch
    // tag ("rv32"/"rv64"/"aarch64"/"x86-64" emu; "x86-64"/"x86-32"/
    // "aarch64" native).
    sessionKind_ = kind;
    sessionArch_.clear();
    if (arch && arch->type == dc::Json::Type::Str)
        sessionArch_ = QString::fromStdString(arch->str);
    statusLabel_->setText(
        QStringLiteral("%1 %2 entry=%3 pc=%4")
            .arg(kind)
            .arg(arch && arch->type == dc::Json::Type::Str
                     ? QString::fromStdString(arch->str)
                     : QStringLiteral("?"))
            .arg(entry && entry->type == dc::Json::Type::Str
                     ? QString::fromStdString(entry->str)
                     : QStringLiteral("?"))
            .arg(pc && pc->type == dc::Json::Type::Str
                     ? QString::fromStdString(pc->str)
                     : QStringLiteral("?")));
    if (pc && pc->type == dc::Json::Type::Str)
        lastPc_ = QString::fromStdString(pc->str);
    logLine(QStringLiteral("session open (%1): arch=%2 pc=%3")
                .arg(kind)
                .arg(arch ? QString::fromStdString(arch->str)
                          : QStringLiteral("?"))
                .arg(pc ? QString::fromStdString(pc->str)
                        : QStringLiteral("?")));
    setSessionOpen(true);
    emit statusMessage(QStringLiteral("Debug: %1 session open").arg(kind));
    refreshRegs();
    refreshBreaks();
    refreshThreads();
    refreshDisasm();
    if (capsStack_) refreshStack();
}

void DebugDock::setSessionOpen(bool open) {
    sessionOpen_ = open;
    updateButtons();
}

void DebugDock::updateButtons() {
    const bool sess = sessionOpen_ && proc_ &&
                      proc_->state() == QProcess::Running;
    updateCapabilities();
    stepBtn_->setEnabled(sess);
    stepOverBtn_->setEnabled(sess);
    stepOutBtn_->setEnabled(sess);
    runBtn_->setEnabled(sess);
    runMaxSpin_->setEnabled(sess);
    stopBtn_->setEnabled(sess);
    regSetBtn_->setEnabled(sess);
    regNameEdit_->setEnabled(sess);
    regValueEdit_->setEnabled(sess);
    stackBtn_->setEnabled(sess && capsStack_);
    memReadBtn_->setEnabled(sess);
    memDumpBtn_->setEnabled(sess || dumpActive_);
    memDumpBtn_->setText(dumpActive_
                             ? QStringLiteral("Cancel Dump")
                             : QStringLiteral("Dump Memory…"));
    disasmRefreshBtn_->setEnabled(sess);
    disasmCountSpin_->setEnabled(sess);
    disasmAddrEdit_->setEnabled(sess);
    watchAddBtn_->setEnabled(sess && capsWatch_);
    watchClearBtn_->setEnabled(sess && capsWatch_);
    watchAddrEdit_->setEnabled(sess && capsWatch_);
    watchSizeSpin_->setEnabled(sess && capsWatch_);
    watchKindCombo_->setEnabled(sess && capsWatch_);
    rewindBtn_->setEnabled(sess && capsRewind_);
    rewindToBtn_->setEnabled(sess && capsRewind_);
    rewindStepsSpin_->setEnabled(sess && capsRewind_);
    rewindToEdit_->setEnabled(sess && capsRewind_);
    bpAddBtn_->setEnabled(sess);
    bpRemoveBtn_->setEnabled(sess);
    bpClearBtn_->setEnabled(sess);
}

// Backend capability gates, derived from which open path ran
// (sessionKind_) and the reported arch tag. The RPC still returns real
// errors for edge cases (e.g. ptrace read-kind watchpoints); these
// flags only disable verbs the backend is KNOWN not to support.
void DebugDock::updateCapabilities() {
    const bool sess = sessionOpen_ && proc_ &&
                      proc_->state() == QProcess::Running;
    capsStack_ = sess && sessionKind_ == QLatin1String("native");
    // Reverse execution: image emus keep a per-step undo trace on all
    // four arches; both native backends report supportsReverse()=false.
    capsRewind_ = sess && sessionKind_ == QLatin1String("emu");
    // Watchpoints: rv32 image emus only (image emus expose no memory
    // access hooks on the other arches). Native: win32 DR0-3 on x86
    // guests (+ARM64 WVR/WCR when the SDK exposes them — arch tag
    // "aarch64" stays disabled, the honest common case) and ptrace
    // x86-64 DR watchpoints; aarch64 ptrace has none.
    capsWatch_ = false;
    if (sess) {
        if (sessionKind_ == QLatin1String("emu")) {
            capsWatch_ = sessionArch_ == QLatin1String("rv32");
        } else if (sessionKind_ == QLatin1String("native")) {
            capsWatch_ = sessionArch_.startsWith(
                QLatin1String("x86"));
        }
    }
}

// ---------------------------------------------------------------------------
// RPC transport
// ---------------------------------------------------------------------------

dc::Json DebugDock::baseParams() const {
    dc::Json p = dc::Json::objectV();
    p.set("elf", dc::Json::stringV(key_.toStdString()));
    return p;
}

void DebugDock::sendRequest(const QString& method, const dc::Json& params,
                            RpcCallback cb) {
    if (!proc_ || proc_->state() != QProcess::Running) {
        cb(false, dc::Json(), QStringLiteral("daemon not running"));
        return;
    }
    dc::Json req = dc::Json::objectV();
    req.set("id", dc::Json::numberV(static_cast<double>(nextId_)));
    req.set("method", dc::Json::stringV(method.toStdString()));
    req.set("params", params);
    pending_.insert(nextId_, std::move(cb));
    std::string line = dc::jsonDump(req);
    line.push_back('\n');
    proc_->write(QByteArray::fromStdString(line));
    ++nextId_;
}

void DebugDock::onStdoutReady() {
    outBuf_ += proc_->readAllStandardOutput();
    int nl;
    while ((nl = outBuf_.indexOf('\n')) >= 0) {
        const QByteArray raw = outBuf_.left(nl);
        outBuf_.remove(0, nl + 1);
        const QString line = QString::fromUtf8(raw).trimmed();
        if (line.isEmpty()) continue;
        dc::Json j;
        if (!dc::JsonParser::parse(line.toStdString(), j)) {
            logLine(QStringLiteral("rpc: non-JSON line: %1").arg(line));
            continue;
        }
        const dc::Json* idj = j.find("id");
        if (!idj || idj->type != dc::Json::Type::Num) {
            logLine(QStringLiteral("rpc: frame without numeric id: %1")
                        .arg(line.left(200)));
            continue;
        }
        const int id = static_cast<int>(idj->number);
        auto it = pending_.find(id);
        if (it == pending_.end()) continue;  // stale/duplicate
        RpcCallback cb = std::move(it.value());
        pending_.erase(it);
        if (const dc::Json* err = j.find("error")) {
            QString msg = QStringLiteral("rpc error");
            if (const dc::Json* m = err->find("message"))
                msg = QString::fromStdString(m->str);
            cb(false, dc::Json(), msg);
        } else {
            const dc::Json* res = j.find("result");
            cb(true, res ? *res : dc::Json(), QString());
        }
    }
}

void DebugDock::onStderrReady() {
    const QString text =
        QString::fromUtf8(proc_->readAllStandardError()).trimmed();
    if (!text.isEmpty()) {
        for (const QString& l : text.split(QLatin1Char('\n')))
            if (!l.trimmed().isEmpty())
                logLine(QStringLiteral("stderr: %1").arg(l));
    }
}

void DebugDock::onProcError(int error) {
    logLine(QStringLiteral("process error: %1 (%2)")
                .arg(proc_ ? proc_->errorString()
                           : QStringLiteral("?"))
                .arg(static_cast<int>(error)));
}

void DebugDock::onProcFinished(int exitCode, int status) {
    logLine(QStringLiteral("daemon exited (code %1, status %2)")
                .arg(exitCode)
                .arg(static_cast<int>(status)));
    // Fail every outstanding request.
    cancelMemDump(QStringLiteral("daemon exited"));
    const auto pending = pending_;
    pending_.clear();
    for (auto it = pending.begin(); it != pending.end(); ++it)
        it.value()(false, dc::Json(),
                   QStringLiteral("daemon exited"));
    proc_->deleteLater();
    proc_ = nullptr;
    sessionOpen_ = false;
    sessionKind_.clear();
    sessionArch_.clear();
    capsWatch_ = capsRewind_ = capsStack_ = false;
    setSessionOpen(false);
    connectBtn_->setText(QStringLiteral("Connect"));
    statusLabel_->setText(QStringLiteral("no session"));
    regsTable_->setRowCount(0);
    threadsList_->clear();
    stackList_->clear();
    watchList_->clear();
    disasmView_->clearLines();
    updateButtons();
    emit statusMessage(QStringLiteral("Debug: daemon exited"));
}

void DebugDock::logLine(const QString& text) {
    logView_->appendPlainText(text);
    // Bound the log: keep the last ~4000 lines.
    const int max = 4000;
    if (logView_->blockCount() > max) {
        QString all = logView_->toPlainText();
        const int cut = all.indexOf(QLatin1Char('\n'),
                                    all.size() - all.size() / 2);
        if (cut > 0) logView_->setPlainText(all.mid(cut + 1));
    }
}

// ---------------------------------------------------------------------------
// Emu verbs
// ---------------------------------------------------------------------------

void DebugDock::onStep() {
    dc::Json p = baseParams();
    p.set("n", dc::Json::numberV(1));
    sendRequest(QStringLiteral("emuStep"), p,
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) { logLine(QStringLiteral("emuStep: %1").arg(e)); return; }
        afterStop(QStringLiteral("step"), r);
    });
}

void DebugDock::onStepOver() {
    sendRequest(QStringLiteral("emuStepOver"), baseParams(),
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuStepOver: %1").arg(e));
            return;
        }
        afterStop(QStringLiteral("stepOver"), r);
    });
}

void DebugDock::onStepOut() {
    sendRequest(QStringLiteral("emuStepOut"), baseParams(),
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuStepOut: %1").arg(e));
            return;
        }
        afterStop(QStringLiteral("stepOut"), r);
    });
}

void DebugDock::onRegSet() {
    const QString reg = regNameEdit_->text().trimmed();
    const QString value = regValueEdit_->text().trimmed();
    if (reg.isEmpty() || value.isEmpty()) {
        logLine(QStringLiteral("reg write: name and value required"));
        return;
    }
    dc::Json p = baseParams();
    p.set("reg", dc::Json::stringV(reg.toStdString()));
    // Scalar string — the daemon's parseAddress accepts 0x…/decimal;
    // "pc" as reg routes through emuSetPc server-side.
    p.set("value", dc::Json::stringV(value.toStdString()));
    sendRequest(QStringLiteral("emuRegWrite"), p,
                [this, reg](bool ok, const dc::Json& r,
                            const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuRegWrite(%1): %2")
                        .arg(reg, e));
            return;
        }
        auto* v = r.find("value");
        logLine(QStringLiteral("emuRegWrite %1 = %2")
                    .arg(reg,
                         v && v->type == dc::Json::Type::Str
                             ? QString::fromStdString(v->str)
                             : QStringLiteral("?")));
        refreshRegs();
        refreshDisasm();  // a "pc" write moved the listing anchor
    });
}

void DebugDock::onStackRefresh() {
    if (!capsStack_) {
        logLine(QStringLiteral("emuStack: native sessions only"));
        return;
    }
    refreshStack();
}

void DebugDock::onWatchAdd() {
    const QString addr = watchAddrEdit_->text().trimmed();
    if (addr.isEmpty()) {
        logLine(QStringLiteral("watch add: empty address"));
        return;
    }
    dc::Json p = baseParams();
    p.set("addr", dc::Json::stringV(addr.toStdString()));
    p.set("size", dc::Json::numberV(
                      static_cast<double>(watchSizeSpin_->value())));
    p.set("kind", dc::Json::stringV(
                      watchKindCombo_->currentText().toStdString()));
    const QString desc = QStringLiteral("%1 %2B %3")
                             .arg(addr)
                             .arg(watchSizeSpin_->value())
                             .arg(watchKindCombo_->currentText());
    sendRequest(QStringLiteral("emuWatch"), p,
                [this, desc](bool ok, const dc::Json&,
                             const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuWatch: %1").arg(e));
            return;
        }
        watchList_->addItem(desc);
        logLine(QStringLiteral("emuWatch: %1").arg(desc));
    });
}

void DebugDock::onWatchClear() {
    sendRequest(QStringLiteral("emuUnwatch"), baseParams(),
                [this](bool ok, const dc::Json&, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuUnwatch: %1").arg(e));
            return;
        }
        watchList_->clear();
        logLine(QStringLiteral("emuUnwatch: all watchpoints cleared"));
    });
}

void DebugDock::onRewind() {
    dc::Json p = baseParams();
    p.set("steps", dc::Json::numberV(
                      static_cast<double>(rewindStepsSpin_->value())));
    sendRequest(QStringLiteral("emuRewind"), p,
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuRewind: %1").arg(e));
            return;
        }
        afterStop(QStringLiteral("rewind"), r);
    });
}

void DebugDock::onRewindTo() {
    QString pc = rewindToEdit_->text().trimmed();
    if (pc.isEmpty()) pc = lastPc_;
    if (pc.isEmpty()) {
        logLine(QStringLiteral("rewindTo: no pc — enter one or run a "
                               "step first"));
        return;
    }
    dc::Json p = baseParams();
    p.set("pc", dc::Json::stringV(pc.toStdString()));
    sendRequest(QStringLiteral("emuRewindTo"), p,
                [this, pc](bool ok, const dc::Json& r,
                           const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuRewindTo(%1): %2").arg(pc, e));
            return;
        }
        afterStop(QStringLiteral("rewindTo"), r);
    });
}

void DebugDock::onRun() {
    dc::Json p = baseParams();
    p.set("maxSteps",
          dc::Json::numberV(static_cast<double>(runMaxSpin_->value())));
    sendRequest(QStringLiteral("emuRun"), p,
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) { logLine(QStringLiteral("emuRun: %1").arg(e)); return; }
        afterStop(QStringLiteral("run"), r);
    });
}

void DebugDock::onStop() {
    sendRequest(QStringLiteral("emuClose"), baseParams(),
                [this](bool ok, const dc::Json&, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuClose: %1").arg(e));
            return;
        }
        logLine(QStringLiteral("session closed (emuClose)"));
        cancelMemDump(QStringLiteral("session stopped"));
        setSessionOpen(false);
        sessionKind_.clear();
        sessionArch_.clear();
        capsWatch_ = capsRewind_ = capsStack_ = false;
        statusLabel_->setText(QStringLiteral("no session"));
        regsTable_->setRowCount(0);
        regsInfoLabel_->clear();
        bpList_->clear();
        threadsList_->clear();
        stackList_->clear();
        watchList_->clear();
        lastPc_.clear();
        disasmView_->clearLines();
        emit statusMessage(QStringLiteral("Debug: session stopped"));
    });
}

// Shared post-stop handler: log the stop reason, then refresh regs+bps.
void DebugDock::afterStop(const QString& what, const dc::Json& r) {
    auto* stop = r.find("stop");
    auto* pc = r.find("pc");
    auto* steps = r.find("steps");
    const QString stopName =
        stop && stop->type == dc::Json::Type::Str
            ? QString::fromStdString(stop->str)
            : QStringLiteral("?");
    const QString pcStr =
        pc && pc->type == dc::Json::Type::Str
            ? QString::fromStdString(pc->str)
            : QStringLiteral("?");
    if (pc && pc->type == dc::Json::Type::Str) lastPc_ = pcStr;
    QString line = QStringLiteral("%1: stop=%2 pc=%3")
                       .arg(what, stopName, pcStr);
    if (steps && steps->type == dc::Json::Type::Num)
        line += QStringLiteral(" steps=%1").arg(steps->number, 0, 'f', 0);
    if (const dc::Json* bp = r.find("bp")) {
        if (const dc::Json* a = bp->find("addr"))
            line += QStringLiteral(" bp=%1")
                        .arg(QString::fromStdString(a->str));
    }
    if (const dc::Json* w = r.find("watch")) {
        if (const dc::Json* a = w->find("addr"))
            line += QStringLiteral(" watch@%1")
                        .arg(QString::fromStdString(a->str));
    }
    logLine(line);
    emit statusMessage(QStringLiteral("Debug: %1 — %2 @ %3")
                           .arg(what, stopName, pcStr));
    refreshRegs();
    refreshBreaks();
    refreshThreads();
    refreshDisasm();
    if (capsStack_) refreshStack();
}

void DebugDock::refreshRegs() {
    sendRequest(QStringLiteral("emuRegs"), baseParams(),
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuRegs: %1").arg(e));
            return;
        }
        fillRegs(r);
    });
}

void DebugDock::fillRegs(const dc::Json& r) {
    auto* arch = r.find("arch");
    auto* pc = r.find("pc");
    auto* steps = r.find("steps");
    QStringList info;
    if (arch) info << QStringLiteral("arch=%1")
                        .arg(QString::fromStdString(arch->str));
    if (pc) {
        info << QStringLiteral("pc=%1").arg(QString::fromStdString(pc->str));
        lastPc_ = QString::fromStdString(pc->str);
    }
    if (steps && steps->type == dc::Json::Type::Num)
        info << QStringLiteral("steps=%1").arg(steps->number, 0, 'f', 0);
    regsInfoLabel_->setText(info.join(QStringLiteral("   ")));

    const dc::Json* regs = r.find("regs");
    if (!regs || regs->type != dc::Json::Type::Obj) return;
    regsTable_->setUpdatesEnabled(false);
    regsTable_->setRowCount(static_cast<int>(regs->obj.size()));
    int row = 0;
    for (const auto& [name, val] : regs->obj) {
        QString text;
        if (val.type == dc::Json::Type::Str) {
            text = QString::fromStdString(val.str);
        } else if (val.type == dc::Json::Type::Arr) {
            QStringList words;
            for (const dc::Json& w : val.arr)
                if (w.type == dc::Json::Type::Str)
                    words << QString::fromStdString(w.str);
            text = words.join(QStringLiteral(" "));
        } else if (val.type == dc::Json::Type::Num) {
            text = QString::number(val.number, 'g', 16);
        }
        regsTable_->setItem(row, 0, new QTableWidgetItem(
                                     QString::fromStdString(name)));
        regsTable_->setItem(row, 1, new QTableWidgetItem(text));
        ++row;
    }
    regsTable_->setUpdatesEnabled(true);
}

void DebugDock::refreshThreads() {
    sendRequest(QStringLiteral("emuThreads"), baseParams(),
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuThreads: %1").arg(e));
            return;
        }
        fillThreads(r);
    });
}

void DebugDock::fillThreads(const dc::Json& r) {
    const dc::Json* list = r.find("threads");
    threadsList_->clear();
    if (!list || list->type != dc::Json::Type::Arr) return;
    for (const dc::Json& t : list->arr) {
        if (t.type != dc::Json::Type::Obj) continue;
        auto* tid = t.find("tid");
        auto* pc = t.find("pc");
        auto* sp = t.find("sp");
        auto* stopped = t.find("stopped");
        auto* current = t.find("current");
        const QString tidTxt =
            tid && tid->type == dc::Json::Type::Num
                ? QString::number(static_cast<qulonglong>(
                      tid->number))
                : QStringLiteral("?");
        QString text = QStringLiteral("tid=%1 pc=%2 sp=%3")
                           .arg(tidTxt,
                                pc && pc->type == dc::Json::Type::Str
                                    ? QString::fromStdString(pc->str)
                                    : QStringLiteral("?"),
                                sp && sp->type == dc::Json::Type::Str
                                    ? QString::fromStdString(sp->str)
                                    : QStringLiteral("?"));
        if (stopped && stopped->type == dc::Json::Type::Bool &&
            !stopped->boolean)
            text += QStringLiteral(" (running)");
        if (current && current->type == dc::Json::Type::Bool &&
            current->boolean)
            text += QStringLiteral(" *");
        auto* item = new QListWidgetItem(text, threadsList_);
        item->setData(Qt::UserRole, tidTxt);
    }
    if (const dc::Json* note = r.find("note"))
        logLine(QStringLiteral("emuThreads: %1")
                    .arg(QString::fromStdString(note->str)));
}

void DebugDock::refreshStack() {
    dc::Json p = baseParams();
    // Stack the thread selected in the threads list; no selection (or
    // a non-numeric tid) means tid 0 = the thread that produced the
    // pending stop.
    if (QListWidgetItem* item = threadsList_->currentItem()) {
        const QString tid = item->data(Qt::UserRole).toString();
        if (!tid.isEmpty() && tid != QLatin1String("?"))
            p.set("tid", dc::Json::stringV(tid.toStdString()));
    }
    p.set("maxFrames", dc::Json::numberV(64));
    sendRequest(QStringLiteral("emuStack"), p,
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuStack: %1").arg(e));
            stackList_->clear();
            return;
        }
        fillStack(r);
    });
}

void DebugDock::fillStack(const dc::Json& r) {
    const dc::Json* frames = r.find("frames");
    stackList_->clear();
    if (!frames || frames->type != dc::Json::Type::Arr) return;
    for (const dc::Json& f : frames->arr) {
        if (f.type != dc::Json::Type::Obj) continue;
        auto get = [&f](const char* k) -> QString {
            const dc::Json* v = f.find(k);
            if (!v) return QStringLiteral("?");
            if (v->type == dc::Json::Type::Str)
                return QString::fromStdString(v->str);
            if (v->type == dc::Json::Type::Num)
                return QString::number(v->number, 'g', 16);
            return QStringLiteral("?");
        };
        QString text = QStringLiteral("%1  sp=%2  %3!%4+0x%5")
                           .arg(get("pc"), get("sp"), get("module"),
                                get("function"), get("offset"));
        stackList_->addItem(text);
    }
    if (const dc::Json* note = r.find("note"))
        logLine(QStringLiteral("emuStack: %1")
                    .arg(QString::fromStdString(note->str)));
}

void DebugDock::onMemRead() {
    QString addr = memAddrEdit_->text().trimmed();
    if (addr.isEmpty()) {
        if (lastPc_.isEmpty()) {
            logLine(QStringLiteral("mem read: no address and no pc yet"));
            return;
        }
        addr = lastPc_;
    }
    dc::Json p = baseParams();
    p.set("addr", dc::Json::stringV(addr.toStdString()));
    p.set("len",
          dc::Json::numberV(static_cast<double>(memLenSpin_->value())));
    sendRequest(QStringLiteral("emuMemRead"), p,
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuMemRead: %1").arg(e));
            memView_->setPlainText(QString());
            return;
        }
        fillMemory(r);
    });
}

void DebugDock::fillMemory(const dc::Json& r) {
    auto* addrJ = r.find("addr");
    auto* dataJ = r.find("data");
    if (!addrJ || addrJ->type != dc::Json::Type::Str ||
        !dataJ || dataJ->type != dc::Json::Type::Str) {
        memView_->setPlainText(QStringLiteral("(bad emuMemRead result)"));
        return;
    }
    bool ok = false;
    const quint64 base =
        QString::fromStdString(addrJ->str).toULongLong(&ok, 16);
    const QByteArray hex =
        QByteArray::fromStdString(dataJ->str).toLower();

    QString out;
    out.reserve(hex.size() / 2 + hex.size() / 16 * 16);
    for (int i = 0; i < hex.size(); i += 32) {  // 16 bytes = 32 hex chars
        const int nbytes = qMin(16, (hex.size() - i) / 2);
        const quint64 a = base + static_cast<quint64>(i) / 2;
        QString line = QStringLiteral("%1  ")
                           .arg(a, 16, 16, QLatin1Char('0'));
        QString ascii;
        for (int b = 0; b < nbytes; ++b) {
            const int off = i + b * 2;
            const QString byte = hex.mid(off, 2);
            line += byte + QLatin1Char(' ');
            const int v = byte.toInt(&ok, 16);
            ascii += (ok && v >= 0x20 && v < 0x7f)
                         ? QChar(v)
                         : QLatin1Char('.');
        }
        // Pad short final row to keep ascii column aligned.
        for (int b = nbytes; b < 16; ++b) line += QStringLiteral("   ");
        line += QStringLiteral(" |") + ascii + QStringLiteral("|");
        out += line + QLatin1Char('\n');
    }
    memView_->setPlainText(out);
}

void DebugDock::onMemDump() {
    if (dumpActive_) {
        cancelMemDump(QStringLiteral("cancelled by user"));
        return;
    }
    if (!sessionOpen_ || !proc_ || proc_->state() != QProcess::Running) {
        logLine(QStringLiteral("mem dump: no active session"));
        emit statusMessage(QStringLiteral("Debug: dump failed — no session"));
        return;
    }
    QString addrStr = memAddrEdit_->text().trimmed();
    if (addrStr.isEmpty()) addrStr = lastPc_;
    if (addrStr.isEmpty()) {
        logLine(QStringLiteral("mem dump: no address and no pc yet"));
        emit statusMessage(QStringLiteral("Debug: dump failed — no address"));
        return;
    }
    bool addrOk = false;
    const quint64 startAddr = addrStr.toULongLong(&addrOk, 0);
    if (!addrOk) {
        logLine(QStringLiteral("mem dump: invalid start address '%1'")
                    .arg(addrStr));
        emit statusMessage(
            QStringLiteral("Debug: dump failed — invalid address"));
        return;
    }

    bool lenOk = false;
    const int requestedLen = QInputDialog::getInt(
        this, QStringLiteral("Dump Memory"),
        QStringLiteral("Bytes to dump from 0x%1 (max 64 MiB):")
            .arg(QString::number(startAddr, 16)),
        memLenSpin_->value(), 1, static_cast<int>(kMaxDumpBytes), 256, &lenOk);
    if (!lenOk) return;

    const quint64 totalLen = static_cast<quint64>(requestedLen);
    if (totalLen == 0 || totalLen > kMaxDumpBytes) {
        logLine(QStringLiteral("mem dump: length %1 out of range [1, %2]")
                    .arg(totalLen)
                    .arg(kMaxDumpBytes));
        emit statusMessage(
            QStringLiteral("Debug: dump failed — invalid length"));
        return;
    }
    if (totalLen > std::numeric_limits<quint64>::max() - startAddr) {
        logLine(QStringLiteral("mem dump: address range overflows 64-bit"));
        emit statusMessage(
            QStringLiteral("Debug: dump failed — address overflow"));
        return;
    }

    const QString defaultName =
        QStringLiteral("dump_0x%1.bin").arg(QString::number(startAddr, 16));
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Dump Memory to File"), defaultName,
        QStringLiteral("Binary Files (*.bin);;All Files (*)"));
    if (path.isEmpty()) return;

    auto file = std::make_unique<QSaveFile>(path);
    if (!file->open(QIODevice::WriteOnly)) {
        const QString err = file->errorString();
        logLine(QStringLiteral("mem dump: cannot open '%1': %2").arg(path, err));
        emit statusMessage(
            QStringLiteral("Debug: dump failed — %1").arg(err));
        return;
    }

    ++dumpGen_;
    dumpActive_ = true;
    dumpStartAddr_ = startAddr;
    dumpTotalLen_ = totalLen;
    dumpBytesWritten_ = 0;
    dumpPath_ = path;
    dumpFile_ = std::move(file);
    updateButtons();

    logLine(QStringLiteral("mem dump started: %1 bytes from 0x%2 -> %3")
                .arg(dumpTotalLen_)
                .arg(QString::number(dumpStartAddr_, 16))
                .arg(dumpPath_));
    emit statusMessage(
        QStringLiteral("Debug: dumping %1 bytes from 0x%2…")
            .arg(dumpTotalLen_)
            .arg(QString::number(dumpStartAddr_, 16)));
    dumpNextMemChunk();
}

void DebugDock::dumpNextMemChunk() {
    if (!dumpActive_) return;
    if (!sessionOpen_ || !proc_ || proc_->state() != QProcess::Running) {
        cancelMemDump(QStringLiteral("session disconnected"));
        return;
    }
    const quint64 remaining = dumpTotalLen_ - dumpBytesWritten_;
    if (remaining == 0) {
        finishMemDump();
        return;
    }
    const quint64 chunkLen = qMin(kDumpChunkBytes, remaining);
    const quint64 chunkAddr = dumpStartAddr_ + dumpBytesWritten_;
    const quint64 gen = dumpGen_;

    dc::Json p = baseParams();
    p.set("addr", dc::Json::stringV(
                      QStringLiteral("0x%1")
                          .arg(QString::number(chunkAddr, 16))
                          .toStdString()));
    p.set("len", dc::Json::numberV(static_cast<double>(chunkLen)));

    sendRequest(QStringLiteral("emuMemRead"), p,
                [this, gen, chunkAddr, chunkLen, remaining](
                    bool ok, const dc::Json& r, const QString& e) {
        if (gen != dumpGen_ || !dumpActive_) return;
        if (!ok) {
            cancelMemDump(QStringLiteral("emuMemRead failed at 0x%1: %2")
                              .arg(QString::number(chunkAddr, 16), e));
            return;
        }
        const dc::Json* dataJ = r.find("data");
        if (!dataJ || dataJ->type != dc::Json::Type::Str) {
            cancelMemDump(QStringLiteral("malformed emuMemRead result at 0x%1")
                              .arg(QString::number(chunkAddr, 16)));
            return;
        }
        const QByteArray hex = QByteArray::fromStdString(dataJ->str);
        if (hex.size() % 2 != 0) {
            cancelMemDump(QStringLiteral("odd hex length at 0x%1")
                              .arg(QString::number(chunkAddr, 16)));
            return;
        }
        const QByteArray raw = QByteArray::fromHex(hex);
        if (raw.size() * 2 != hex.size()) {
            cancelMemDump(QStringLiteral("invalid hex data at 0x%1")
                              .arg(QString::number(chunkAddr, 16)));
            return;
        }
        if (raw.isEmpty()) {
            cancelMemDump(QStringLiteral("empty read at 0x%1 (%2/%3 bytes)")
                              .arg(QString::number(chunkAddr, 16))
                              .arg(dumpBytesWritten_)
                              .arg(dumpTotalLen_));
            return;
        }
        if (static_cast<quint64>(raw.size()) > remaining) {
            cancelMemDump(QStringLiteral("unexpected extra bytes at 0x%1")
                              .arg(QString::number(chunkAddr, 16)));
            return;
        }
        const qint64 written = dumpFile_->write(raw);
        if (written != raw.size()) {
            cancelMemDump(QStringLiteral("write failed: %1")
                              .arg(dumpFile_->errorString()));
            return;
        }
        dumpBytesWritten_ += static_cast<quint64>(raw.size());
        if (dumpBytesWritten_ >= dumpTotalLen_) {
            finishMemDump();
            return;
        }
        if (static_cast<quint64>(raw.size()) < chunkLen) {
            cancelMemDump(QStringLiteral("short read at 0x%1 (%2/%3 bytes)")
                              .arg(QString::number(chunkAddr, 16))
                              .arg(dumpBytesWritten_)
                              .arg(dumpTotalLen_));
            return;
        }
        dumpNextMemChunk();
    });
}

void DebugDock::finishMemDump() {
    if (!dumpActive_) return;
    const quint64 total = dumpBytesWritten_;
    const quint64 startAddr = dumpStartAddr_;
    const QString path = dumpPath_;
    bool committed = false;
    QString err;
    if (dumpFile_) {
        committed = dumpFile_->commit();
        if (!committed) err = dumpFile_->errorString();
    } else {
        err = QStringLiteral("output file handle missing");
    }

    ++dumpGen_;
    dumpActive_ = false;
    dumpFile_.reset();
    dumpPath_.clear();
    dumpStartAddr_ = 0;
    dumpTotalLen_ = 0;
    dumpBytesWritten_ = 0;
    updateButtons();

    if (!committed) {
        logLine(QStringLiteral("mem dump commit failed (%1): %2")
                    .arg(path, err));
        emit statusMessage(
            QStringLiteral("Debug: dump failed — %1").arg(err));
        return;
    }
    logLine(QStringLiteral("mem dump complete: %1 bytes from 0x%2 -> %3")
                .arg(total)
                .arg(QString::number(startAddr, 16))
                .arg(path));
    emit statusMessage(
        QStringLiteral("Debug: dumped %1 bytes to %2").arg(total).arg(path));
}

void DebugDock::cancelMemDump(const QString& reason) {
    if (!dumpActive_) return;
    const quint64 written = dumpBytesWritten_;
    const QString path = dumpPath_;

    ++dumpGen_;
    dumpActive_ = false;
    if (dumpFile_) {
        dumpFile_->cancelWriting();
        dumpFile_.reset();
    }
    dumpPath_.clear();
    dumpStartAddr_ = 0;
    dumpTotalLen_ = 0;
    dumpBytesWritten_ = 0;
    updateButtons();

    logLine(QStringLiteral(
                "mem dump cancelled (%1; %2 bytes read, %3 discarded)")
                .arg(reason)
                .arg(written)
                .arg(path));
    emit statusMessage(
        QStringLiteral("Debug: dump cancelled — %1").arg(reason));
}

void DebugDock::onDisasmRefresh() { refreshDisasm(); }

void DebugDock::refreshDisasm() {
    if (!sessionOpen_ || !proc_ ||
        proc_->state() != QProcess::Running) {
        disasmView_->clearLines();
        return;
    }
    QString anchor = disasmAddrEdit_->text().trimmed();
    if (anchor.isEmpty()) anchor = lastPc_;
    if (anchor.isEmpty()) {
        logLine(QStringLiteral("emuDisasm: no address and no pc yet"));
        disasmView_->clearLines();
        return;
    }
    bool ok = false;
    quint64 anchorVal = anchor.toULongLong(&ok, 0);
    if (!ok) {
        logLine(QStringLiteral("emuDisasm: bad address '%1'").arg(anchor));
        return;
    }
    const int count = disasmCountSpin_->value();
    // Blank addr edit -> anchor so ~half the window precedes pc (the
    // verb decodes forward only). An explicit address is used verbatim.
    if (disasmAddrEdit_->text().trimmed().isEmpty()) {
        const quint64 back =
            static_cast<quint64>(count / 2) *
            static_cast<quint64>(typicalInsnBytes(sessionArch_));
        anchorVal = anchorVal > back ? anchorVal - back : 0;
    }
    dc::Json p = baseParams();
    p.set("addr", dc::Json::stringV(
                      QStringLiteral("0x%1")
                          .arg(anchorVal, 16, 16, QLatin1Char('0'))
                          .toStdString()));
    p.set("count", dc::Json::numberV(static_cast<double>(count)));
    sendRequest(QStringLiteral("emuDisasm"), p,
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuDisasm: %1").arg(e));
            disasmView_->clearLines();
            return;
        }
        fillDisasm(r);
    });
}

void DebugDock::fillDisasm(const dc::Json& r) {
    const dc::Json* insns = r.find("insns");
    QVector<WorkspaceController::DisasmLine> lines;
    if (insns && insns->type == dc::Json::Type::Arr) {
        lines.reserve(static_cast<int>(insns->arr.size()));
        for (const dc::Json& ins : insns->arr) {
            if (ins.type != dc::Json::Type::Obj) continue;
            WorkspaceController::DisasmLine line;
            auto* a = ins.find("addr");
            auto* b = ins.find("bytes");
            auto* t = ins.find("text");
            if (a && a->type == dc::Json::Type::Str) {
                bool aok = false;
                line.addr = QString::fromStdString(a->str)
                                .toULongLong(&aok, 16);
                if (!aok) line.addr = 0;
            }
            line.bytes =
                b && b->type == dc::Json::Type::Str
                    ? QString::fromStdString(b->str)
                    : QStringLiteral("(bad)");
            line.text =
                t && t->type == dc::Json::Type::Str
                    ? QString::fromStdString(t->str)
                    : QStringLiteral("?");
            lines.append(line);
        }
    }
    disasmView_->setLines(lines);

    // Highlight + scroll to the row containing the session pc — only
    // for pc-anchored listings (blank addr edit); an explicit address
    // may not contain pc at all.
    if (!disasmAddrEdit_->text().trimmed().isEmpty()) return;
    bool pcOk = false;
    const quint64 pcVal = lastPc_.toULongLong(&pcOk, 0);
    if (!pcOk || lines.isEmpty()) return;
    int row = -1;
    for (int i = 0; i < lines.size(); ++i) {
        if (lines[i].addr <= pcVal) row = i;
        else break;
    }
    if (row < 0) return;
    disasmView_->setCurrentCell(row, 0);
    disasmView_->scrollTo(disasmView_->model()->index(row, 0));
}

void DebugDock::refreshBreaks() {
    sendRequest(QStringLiteral("emuBreaks"), baseParams(),
                [this](bool ok, const dc::Json& r, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuBreaks: %1").arg(e));
            return;
        }
        fillBreaks(r);
    });
}

void DebugDock::fillBreaks(const dc::Json& r) {
    const dc::Json* list = r.find("breakpoints");
    bpList_->clear();
    if (!list || list->type != dc::Json::Type::Arr) return;
    for (const dc::Json& b : list->arr) {
        if (b.type == dc::Json::Type::Str)
            bpList_->addItem(QString::fromStdString(b.str));
    }
}

void DebugDock::onBpAdd() {
    const QString addr = bpAddrEdit_->text().trimmed();
    if (addr.isEmpty()) {
        logLine(QStringLiteral("bp add: empty address"));
        return;
    }
    dc::Json p = baseParams();
    p.set("addr", dc::Json::stringV(addr.toStdString()));
    sendRequest(QStringLiteral("emuBreak"), p,
                [this](bool ok, const dc::Json&, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuBreak: %1").arg(e));
            return;
        }
        refreshBreaks();
    });
}

void DebugDock::onBpRemove() {
    QListWidgetItem* item = bpList_->currentItem();
    if (!item) {
        logLine(QStringLiteral("bp remove: nothing selected"));
        return;
    }
    dc::Json p = baseParams();
    p.set("addr",
          dc::Json::stringV(item->text().toStdString()));
    sendRequest(QStringLiteral("emuUnbreak"), p,
                [this](bool ok, const dc::Json&, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuUnbreak: %1").arg(e));
            return;
        }
        refreshBreaks();
    });
}

void DebugDock::onBpClear() {
    sendRequest(QStringLiteral("emuUnbreak"), baseParams(),
                [this](bool ok, const dc::Json&, const QString& e) {
        if (!ok) {
            logLine(QStringLiteral("emuUnbreak(all): %1").arg(e));
            return;
        }
        refreshBreaks();
    });
}
