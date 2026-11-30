#pragma once

// SigDock — signature-corpus matching panel. "Match Corpus…" picks a
// .resig bundle (DCRS) or DCSG signature corpus (binary or text); "Match
// Meta DB…" picks a dc-funcmeta v1 function-metadata database (the
// --meta-export/--meta-import JSON-lines format). The host runs
// WorkspaceController::requestSigMatch()/requestMetaMatch() and fills
// the table from sigMatchFinished/metaMatchFinished. Rows show
// score/function/signature/engine; double-click (or Enter) jumps to
// the matched function. Meta rows additionally offer "Apply Names
// (fallback only)" — renames via WorkspaceController::
// applyMetaRenames(), which upgrades only synthesized sub_*/entry
// names and never overrides symbol/DWARF/analyst/session names.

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

    // The rows from the last setRows() call (empty after clearRows()).
    // Used by the host's Apply action — applyMetaRenames() re-checks
    // the fallback-only gate itself.
    const QList<WorkspaceController::SigMatchRow>& rows() const {
        return rows_;
    }

    // Row counts for the --selftest-gui smoke path.
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);

signals:
    // User picked a corpus file; the host should run
    // WorkspaceController::requestSigMatch(path).
    void corpusMatchRequested(const QString& path);
    // User picked a dc-funcmeta .db file; the host should run
    // WorkspaceController::requestMetaMatch(path).
    void metaMatchRequested(const QString& path);
    // User asked to apply the current meta-DB match rows as
    // fallback-only renames (the "Apply Names" button).
    void applyMetaRequested();
    // Context-menu "Rename to '<db name>'" on one meta row; the host
    // applies it through applyMetaRenames() (fallback gate re-checked).
    void matchApplyRequested(dc::Addr addr, const QString& dbName);
    // Double-click/Enter on a match row.
    void matchActivated(dc::Addr addr);

private:
    void applyFilter();
    void pickCorpus();
    void pickMetaDb();
    void showRowMenu(const QPoint& pos);
    void refreshApplyState();

    QTableWidget* table_;
    QLineEdit* filter_;
    QLabel* note_;
    QPushButton* matchBtn_;
    QPushButton* metaBtn_;
    QPushButton* applyBtn_;
    QList<WorkspaceController::SigMatchRow> rows_;
};
