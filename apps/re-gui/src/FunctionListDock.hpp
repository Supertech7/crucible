#pragma once

// FunctionListDock — function inventory panel. Populated from
// WorkspaceController::functions() (cheap sync pull — symbol tables
// plus a sort, no worker needed); activating a row asks the host to
// decompile + disassemble that function. Includes a case-insensitive
// substring filter over the displayed "name  addr  size" text.

#include "dc/arch.hpp"

#include <QDockWidget>
#include <QListWidget>

class QLineEdit;

class FunctionListDock : public QDockWidget {
    Q_OBJECT

public:
    explicit FunctionListDock(QWidget* parent = nullptr);

    // Replaces the list. Entries are (display text, function address).
    void setEntries(const QList<QPair<QString, dc::Addr>>& entries);
    void clearEntries();

    // Total rows and rows currently visible under the filter (for the
    // --selftest-gui smoke path).
    int count() const;
    int visibleCount() const;
    // Programmatic filter — same path as typing in the filter box.
    void setFilterText(const QString& text);

signals:
    void functionActivated(dc::Addr addr);
    // Right-click → "Rename Function…" on a row; the host owns the
    // prompt and the actual rename (WorkspaceController::renameFunction).
    void renameRequested(dc::Addr addr);
    // Right-click → "Set Signature…"; the host owns the prompt and the
    // actual override (WorkspaceController::setSignatureOverride).
    void signatureRequested(dc::Addr addr);

private:
    void applyFilter();

    QListWidget* list_;
    QLineEdit* filter_;
    // Full inventory; the list widget shows the filtered subset.
    QList<QPair<QString, dc::Addr>> entries_;
};
