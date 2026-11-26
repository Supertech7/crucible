#pragma once

// XrefsDock — cross-reference panel for the currently selected function.
// Rows come from WorkspaceController::xrefsFor: "caller" rows are edges
// the background Analyzer recorded into the in-memory ReprojDb (needs
// analysisFinished), "callee" rows are call edges recovered from the
// function's lifted IR (available immediately). Double-clicking a row
// asks the host to navigate to that edge's other end.

#include "WorkspaceController.hpp"

#include <QDockWidget>
#include <QTableWidget>

class XrefsDock : public QDockWidget {
    Q_OBJECT

public:
    explicit XrefsDock(QWidget* parent = nullptr);

    void setRows(const QList<WorkspaceController::XrefRow>& rows);
    void clearRows();
    // Non-row status line ("analysis running…", "no image", ...).
    void setNote(const QString& note);

signals:
    // Double-click on a row: navigate to the edge's far end.
    void xrefActivated(dc::Addr addr);

private:
    void rebuild();

    QTableWidget* table_;
    QList<WorkspaceController::XrefRow> rows_;
    QString note_;
};
