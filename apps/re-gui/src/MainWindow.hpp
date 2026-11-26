#pragma once

// MainWindow — dockable workspace shell: central DecompileView, Functions
// dock (left), Strings dock (right), Linear Disassembly dock (bottom).
// Owns the WorkspaceController and wires view signals to it.

#include "dc/arch.hpp"

#include <QMainWindow>

class WorkspaceController;
class DecompileView;
class LinearDisasmView;
class FunctionListDock;
class StringsDock;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    // Loads an image and populates all docks; returns false (with a
    // status-bar message) on failure.
    bool openImage(const QString& path);

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onOpenImage();
    void onFunctionActivated(dc::Addr addr);
    void onImageLoaded(const QString& path);
    void onImageLoadFailed(const QString& path, const QString& error);

private:
    void buildUi();
    void populateFunctionList();

    WorkspaceController* controller_;
    DecompileView* decompileView_;
    LinearDisasmView* disasmView_;
    FunctionListDock* functionsDock_;
    StringsDock* stringsDock_;
};
