#pragma once

// MainWindow — dockable workspace shell: central DecompileView, Functions
// dock (left), Strings dock (right), Linear Disassembly dock (bottom).
// Owns the WorkspaceController and wires view signals to it.

#include "dc/arch.hpp"
#include "dc/emit.hpp"

#include "WorkspaceController.hpp"

#include <QMainWindow>
#include <QList>
#include <QVector>

#include <optional>
class DecompileView;
class LinearDisasmView;
class HexView;
class CfgView;
class FunctionListDock;
class StringsDock;
class XrefsDock;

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

    // Prompt-less rename: applies WorkspaceController::renameFunction
    // for `addr` and refreshes the docks/views. This is the code path
    // behind Edit → Rename Function… and the Functions dock context
    // menu; --selftest-gui drives it directly (no QInputDialog).
    // Returns false with a status-bar message on failure.
    bool renameFunctionAt(dc::Addr addr, const QString& name);

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onOpenImage();
    void onFunctionActivated(dc::Addr addr);
    void onStringActivated(dc::Addr addr);
    void onXrefActivated(dc::Addr addr);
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
    void onRenameFunction();
    void onRenameFunctionAt(dc::Addr addr);

private:
    void buildUi();
    void populateFunctionList();
    void refreshXrefs(dc::Addr addr);

    WorkspaceController* controller_;
    DecompileView* decompileView_;
    LinearDisasmView* disasmView_;
    HexView* hexView_;
    CfgView* cfgView_;
    FunctionListDock* functionsDock_;
    StringsDock* stringsDock_;
    XrefsDock* xrefsDock_;
    dc::Addr lastXrefAddr_ = 0;  // function the xrefs panel shows
    dc::Addr activeAddr_ = 0;    // function the async query slots reflect
};
