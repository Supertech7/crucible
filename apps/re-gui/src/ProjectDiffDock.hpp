#pragma once

// ProjectDiffDock — version diff between two .reproj project files
// (the "Projects" tab). A .reproj stores only latest analyst state —
// no history — so the diff is always file-vs-file: the dock queues
// WorkspaceController::requestProjectDiff(pathA, pathB) and fills a
// read-only table when projectDiffFinished lands.
//
// Functions are matched by entry address and compared on
// analyst-visible state: name, recorded signature (retype fn_type_
// meta -> types blob, else functions.proto SigOverride extras),
// extent size, and the comment multiset inside each function's
// extent. Comments anchored outside every function extent diff as
// "(comments)" pseudo-entries. One row per change kind — a function
// that was renamed AND retyped produces two rows.
//
// Double-click / Enter on a row emits functionActivated(addr) — the
// host jumps to that address in the loaded image when it exists
// (same contract as the Findings dock).

#include "WorkspaceController.hpp"

#include <QDockWidget>

class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

class ProjectDiffDock : public QDockWidget {
    Q_OBJECT

public:
    explicit ProjectDiffDock(QWidget* parent = nullptr);

    // The session controller that runs requestProjectDiff — owned by
    // the host (MainWindow), set once in buildUi.
    void setController(WorkspaceController* controller);

    // Programmatic drives (MainWindow's --selftest-gui hooks; the
    // toolbar buttons call the same paths). compareProjects() uses the
    // stored A/B paths; an empty side pops its file dialog. Returns
    // false when either path is still empty or no controller is set.
    bool compareProjects(const QString& pathA = QString(),
                         const QString& pathB = QString());
    void browseA();
    void browseB();
    void clearResults();

    // ---- selftest/introspection ----
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);
    QString pathA() const { return pathA_; }
    QString pathB() const { return pathB_; }

signals:
    // Row activation: the diff row's address (function entry, or the
    // comment anchor for "(comments)" pseudo-entries).
    void functionActivated(dc::Addr addr);
    // Human-readable progress/errors for the host status bar.
    void statusMessage(const QString& text);

private slots:
    void onProjectDiffFinished(
        const QString& pathA, const QString& pathB,
        const QList<WorkspaceController::ProjectDiffRow>& rows,
        const QString& error);

private:
    void applyFilter();
    void refreshButtons();
    void setStatus(const QString& text);
    void pickPathA();
    void pickPathB();

    WorkspaceController* controller_ = nullptr;
    QString pathA_, pathB_;

    QLabel* pathLabelA_ = nullptr;
    QLabel* pathLabelB_ = nullptr;
    QPushButton* compareButton_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QTableWidget* table_ = nullptr;
};
