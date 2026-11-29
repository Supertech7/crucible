#pragma once

// FindingsDock — SARIF findings table sourced from a .reproj database's
// comments (WorkspaceController::sarifFindings). The --sarif-in CLI
// import stores each SARIF result as an eol comment whose text is
// "[sarif:<ruleId>] <level>: <message>" anchored at a function entry;
// this dock re-parses those comments into rows. Read-only; double-click
// (or Enter) asks the host to jump to the finding's address.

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
