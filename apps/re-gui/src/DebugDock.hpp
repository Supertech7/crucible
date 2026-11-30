#pragma once

// DebugDock — live emulation/native debugging panel.
//
// Drives a headless `riscv-decomp --rpc` child process (the same
// newline-JSON daemon the MCP debug_* tools and the VS Code extension
// use) and exposes the emu* verb surface as dock widgets:
//
//   - target row: ELF/exe path + optional entry/func + args, Connect
//     (emuOpen for image emulation, emuOpenNative for a real process)
//   - Step / Step Over / Run / Stop buttons (emuStep / emuStepOver /
//     emuRun / emuClose)
//   - registers table (emuRegs, refreshed after every stop)
//   - memory hex dump (emuMemRead addr+len)
//   - breakpoint list + add/remove/clear (emuBreak / emuUnbreak /
//     emuBreaks)
//   - session status + RPC log
//
// Honest limits: requests are serialized by the daemon, so a blocking
// emuRun cannot be interrupted — "Stop" issues emuClose (the only
// teardown verb). There is no per-address disassembly verb on the RPC
// surface (`disasm` is function-scoped), so no disasm pane. No live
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

class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProcess;
class QPushButton;
class QSpinBox;
class QTableWidget;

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
    void onRun();
    void onStop();
    void onMemRead();
    void onBpAdd();
    void onBpRemove();
    void onBpClear();

    void refreshRegs();
    void refreshBreaks();
    void fillRegs(const dc::Json& result);
    void fillMemory(const dc::Json& result);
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
    QPushButton* runBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QSpinBox* runMaxSpin_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QTableWidget* regsTable_ = nullptr;
    QLabel* regsInfoLabel_ = nullptr;
    QLineEdit* memAddrEdit_ = nullptr;
    QSpinBox* memLenSpin_ = nullptr;
    QPushButton* memReadBtn_ = nullptr;
    QPlainTextEdit* memView_ = nullptr;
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
    bool sessionOpen_ = false;
};
