#pragma once

// FunctionListDock — function inventory panel. Populated from
// WorkspaceController::functions(); activating a row asks the host to
// decompile + disassemble that function. Scaffold: plain list, no
// filter/sort UI yet.

#include "dc/arch.hpp"

#include <QDockWidget>
#include <QListWidget>

class FunctionListDock : public QDockWidget {
    Q_OBJECT

public:
    explicit FunctionListDock(QWidget* parent = nullptr);

    // Replaces the list. Entries are (display text, function address).
    void setEntries(const QList<QPair<QString, dc::Addr>>& entries);
    void clearEntries();

signals:
    void functionActivated(dc::Addr addr);

private:
    QListWidget* list_;
};
