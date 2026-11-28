#pragma once

// SigDock — signature-corpus matching panel. "Match Corpus…" picks a
// .resig bundle (DCRS) or DCSG signature corpus (binary or text); the
// host runs WorkspaceController::requestSigMatch() and fills the table
// from sigMatchFinished. Rows show score/function/signature/engine;
// double-click (or Enter) jumps to the matched function.

#include "WorkspaceController.hpp"

#include <QDockWidget>
#include <QTableWidget>

class QLabel;
class QLineEdit;
class QPushButton;

class SigDock : public QDockWidget {
    Q_OBJECT

public:
    explicit SigDock(QWidget* parent = nullptr);

    void setRows(const QList<WorkspaceController::SigMatchRow>& rows);
    void setNote(const QString& note);
    void clearRows();

    // Row counts for the --selftest-gui smoke path.
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);

signals:
    // User picked a corpus file; the host should run
    // WorkspaceController::requestSigMatch(path).
    void corpusMatchRequested(const QString& path);
    // Double-click/Enter on a match row.
    void matchActivated(dc::Addr addr);

private:
    void applyFilter();
    void pickCorpus();

    QTableWidget* table_;
    QLineEdit* filter_;
    QLabel* note_;
    QPushButton* matchBtn_;
};
