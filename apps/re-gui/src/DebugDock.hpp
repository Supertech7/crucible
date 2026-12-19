#pragma once

// DebugDock — live emulation/native debugging panel.
//
// Drives a headless `riscv-decomp --rpc` child process (the same
// newline-JSON daemon the MCP debug_* tools and the VS Code extension
// use) and exposes the emu* verb surface as dock widgets:
//
//   - target row: ELF/exe path + optional entry/func + args, Connect
//     (emuOpen for image emulation, emuOpenNative for a real process)
//   - Step / Step Over / Step Out / Run / Stop buttons (emuStep /
//     emuStepOver / emuStepOut / emuRun / emuClose)
//   - registers table (emuRegs, refreshed after every stop) + a
//     set-register row (emuRegWrite; "pc" routes to emuSetPc)
//   - threads list (emuThreads — real OS threads on emuOpenNative,
//     honest count=1 on image emus) + native stack unwind
//     (emuStack for the selected thread)
//   - memory hex dump (emuMemRead addr+len)
//   - disassembly pane (emuDisasm — linear decode around the last pc,
//     refreshed on every stop; works on image emus and native sessions
//     whose guest arch has an IArchBackend — x86-32 native is the one
//     honest gap)
//   - watchpoint row + local list (emuWatch / emuUnwatch — rv32 image
//     emus and x86 native DR watchpoints; disabled elsewhere)
//   - rewind controls (emuRewind / emuRewindTo — image emus only)
//   - breakpoint list + add/remove/clear (emuBreak / emuUnbreak /
//     emuBreaks)
//   - session status + RPC log
//
// Honest limits: requests are serialized by the daemon, so a blocking
// emuRun cannot be interrupted — "Stop" issues emuClose (the only
// teardown verb). The disassembly pane uses the address-scoped
// emuDisasm verb (bytes via readMem + the session arch's
// IArchBackend); x86-32 native guests have no decoder and report an
// RPC error. No live
// memory/register refresh while the target runs — everything refreshes
// on stop, matching the step-at-a-time emu model.
//
// Binary discovery for the daemon (first hit wins):
//   $DC_DECOMP_BIN, <appDir>/riscv-decomp(.exe), PATH,
//   <appDir>/../../riscv-decomp(.exe)   (dev: build-gui/ root),
//   <appDir>/../../../build-rel/riscv-decomp(.exe),
//   <appDir>/../../../build-gui/riscv-decomp(.exe)
// The path line edit overrides discovery; it is persisted in
// QSettings("dc","re-gui")/debugBin.

#include <QDockWidget>

#include <QMap>
#include <QString>

#include <functional>
#include <memory>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProcess;
class QPushButton;
class QSaveFile;
class QSpinBox;
class QTableWidget;
class LinearDisasmView;

namespace dc {
struct Json;
}

class DebugDock : public QDockWidget {
    Q_OBJECT

public:
    explicit DebugDock(QWidget* parent = nullptr);
    ~DebugDock() override;

    // Kill the --rpc child if still running (MainWindow closeEvent).
    void shutdown();

    // True while an emu session is open on the daemon.
    bool sessionOpen() const { return sessionOpen_; }

signals:
    void statusMessage(const QString& text);

private:
    using RpcCallback =
        std::function<void(bool ok, const dc::Json& result,
                           const QString& error)>;

    void buildUi();
    void connectDaemon();
    void disconnectDaemon();
    void sendRequest(const QString& method, const dc::Json& params,
                     RpcCallback cb);
    dc::Json baseParams() const;

    void onConnectClicked();
    // Shared tail of the emuOpen / emuOpenNative responses.
    void onSessionOpened(bool ok, const dc::Json& result,
                         const QString& error, const QString& kind);
    void onStep();
    void onStepOver();
    void onStepOut();
    void onRun();
    void onStop();
    void onRegSet();
    void onStackRefresh();
    void onWatchAdd();
    void onWatchClear();
    void onRewind();
    void onRewindTo();
    void onMemRead();
    void onMemDump();
    void dumpNextMemChunk();
    void finishMemDump();
    void cancelMemDump(const QString& reason);
    void onDisasmRefresh();
    void onBpAdd();
    void onBpRemove();
    void onBpClear();

    void refreshRegs();
    void refreshDisasm();
    void refreshThreads();
    void refreshStack();
    void refreshBreaks();
    void fillRegs(const dc::Json& result);
    void fillThreads(const dc::Json& result);
    void fillStack(const dc::Json& result);
    void fillMemory(const dc::Json& result);
    void fillDisasm(const dc::Json& result);
    void fillBreaks(const dc::Json& result);
    void afterStop(const QString& what, const dc::Json& result);

    void onStdoutReady();
    void onStderrReady();
    // QProcess enum args arrive as int via lambdas in connectDaemon
    // (keeps QProcess out of this header for moc).
    void onProcFinished(int exitCode, int exitStatus);
    void onProcError(int error);

    void logLine(const QString& text);
    void setSessionOpen(bool open);
    void updateButtons();
    // Recompute capsWatch_/capsRewind_/capsStack_ from the session
    // kind + arch, then apply widget enablement.
    void updateCapabilities();
    QString sessionKey() const { return key_; }

    // Widget tree.
    QLineEdit* binEdit_ = nullptr;
    QLineEdit* targetEdit_ = nullptr;
    QLineEdit* entryEdit_ = nullptr;
    QLineEdit* argsEdit_ = nullptr;
    QCheckBox* nativeCheck_ = nullptr;
    QPushButton* connectBtn_ = nullptr;
    QPushButton* stepBtn_ = nullptr;
    QPushButton* stepOverBtn_ = nullptr;
    QPushButton* stepOutBtn_ = nullptr;
    QPushButton* runBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QSpinBox* runMaxSpin_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QLineEdit* regNameEdit_ = nullptr;
    QLineEdit* regValueEdit_ = nullptr;
    QPushButton* regSetBtn_ = nullptr;
    QListWidget* threadsList_ = nullptr;
    QPushButton* stackBtn_ = nullptr;
    QListWidget* stackList_ = nullptr;
    QLineEdit* watchAddrEdit_ = nullptr;
    QSpinBox* watchSizeSpin_ = nullptr;
    QComboBox* watchKindCombo_ = nullptr;
    QPushButton* watchAddBtn_ = nullptr;
    QPushButton* watchClearBtn_ = nullptr;
    QListWidget* watchList_ = nullptr;
    QSpinBox* rewindStepsSpin_ = nullptr;
    QPushButton* rewindBtn_ = nullptr;
    QLineEdit* rewindToEdit_ = nullptr;
    QPushButton* rewindToBtn_ = nullptr;
    QTableWidget* regsTable_ = nullptr;
    QLabel* regsInfoLabel_ = nullptr;
    QLineEdit* memAddrEdit_ = nullptr;
    QSpinBox* memLenSpin_ = nullptr;
    QPushButton* memReadBtn_ = nullptr;
    QPushButton* memDumpBtn_ = nullptr;
    QPlainTextEdit* memView_ = nullptr;
    QLineEdit* disasmAddrEdit_ = nullptr;
    QSpinBox* disasmCountSpin_ = nullptr;
    QPushButton* disasmRefreshBtn_ = nullptr;
    LinearDisasmView* disasmView_ = nullptr;
    QLineEdit* bpAddrEdit_ = nullptr;
    QPushButton* bpAddBtn_ = nullptr;
    QPushButton* bpRemoveBtn_ = nullptr;
    QPushButton* bpClearBtn_ = nullptr;
    QListWidget* bpList_ = nullptr;
    QPlainTextEdit* logView_ = nullptr;

    // RPC child + protocol state.
    QProcess* proc_ = nullptr;
    QByteArray outBuf_;
    int nextId_ = 1;
    QMap<int, RpcCallback> pending_;
    QString key_;        // params.elf session key (= target text)
    QString lastPc_;     // last reported pc (hex string) for mem default
    QString sessionKind_;   // "emu" | "native" | "" (open path used)
    QString sessionArch_;   // arch tag from emuOpen*/emuRegs result
    bool sessionOpen_ = false;
    // Bounded asynchronous memory dump state (emuMemRead -> QSaveFile).
    bool dumpActive_ = false;
    quint64 dumpGen_ = 0;
    quint64 dumpStartAddr_ = 0;
    quint64 dumpTotalLen_ = 0;
    quint64 dumpBytesWritten_ = 0;
    QString dumpPath_;
    std::unique_ptr<QSaveFile> dumpFile_;

    // Backend capability gates computed from sessionKind_/sessionArch_
    // (see updateButtons); the RPC still reports real errors.
    bool capsWatch_ = false;    // emuWatch/emuUnwatch usable
    bool capsRewind_ = false;   // emuRewind/emuRewindTo usable
    bool capsStack_ = false;    // emuStack usable (native only)
};
