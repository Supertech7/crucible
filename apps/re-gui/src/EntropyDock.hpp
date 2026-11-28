#pragma once

// EntropyDock — packed/encrypted-region report from
// WorkspaceController::entropyRegions() (dc::scanEntropy over the
// image's allocated file-backed sections). Read-only table; double-click
// (or Enter) asks the host to jump to the region start.

#include "WorkspaceController.hpp"

#include <QDockWidget>
#include <QTableWidget>

class QLabel;
class QLineEdit;

class EntropyDock : public QDockWidget {
    Q_OBJECT

public:
    explicit EntropyDock(QWidget* parent = nullptr);

    void setRegions(
        const QList<WorkspaceController::EntropyRegionInfo>& regions);
    void setNote(const QString& note);
    void clearRegions();

    // Row counts for the --selftest-gui smoke path.
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);

signals:
    void regionActivated(dc::Addr addr);

private:
    void applyFilter();

    QTableWidget* table_;
    QLineEdit* filter_;
    QLabel* note_;
};
