#pragma once

// FindingsDock — findings table sourced from a .reproj database
// (WorkspaceController::sarifFindings via requestFindings). The
// canonical channel is the db's structured `findings` table
// (ruleId/level/message/uri/src — written by --sarif-in and future
// scanners); "[sarif:<ruleId>] <level>: <msg>" eol comments are the
// legacy fallback for pre-table databases, deduplicated against the
// table rows. Read-only; double-click (or Enter) asks the host to
// jump to the finding's address.

#include "WorkspaceController.hpp"

#include <QDockWidget>
#include <QTableWidget>

class QLabel;
class QLineEdit;

class FindingsDock : public QDockWidget {
    Q_OBJECT

public:
    explicit FindingsDock(QWidget* parent = nullptr);

    void setFindings(
        const QList<WorkspaceController::FindingInfo>& findings);
    void setNote(const QString& note);
    void clearFindings();

    // Row counts for the --selftest-gui smoke path.
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);

signals:
    void findingActivated(dc::Addr addr);

private:
    void applyFilter();

    QTableWidget* table_;
    QLineEdit* filter_;
    QLabel* note_;
};
