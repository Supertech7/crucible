#pragma once

// LinearDisasmView — scaffold linear disassembly listing. Real decode via
// WorkspaceController::disassembleFunction (IArchBackend); rendering is a
// plain QTableWidget. The Phase-4 plan calls for a virtualized 64-bit
// address viewport with comments/xrefs/collapsible data — later slices
// replace the table with a custom QAbstractScrollArea/QPainter view.

#include "WorkspaceController.hpp"

#include <QTableWidget>
#include <QVector>

class LinearDisasmView : public QTableWidget {
    Q_OBJECT

public:
    explicit LinearDisasmView(QWidget* parent = nullptr);

    void setLines(const QVector<WorkspaceController::DisasmLine>& lines);
    void clearLines();

    // Address of the row under the cursor, 0 when none.
    dc::Addr currentAddress() const;

signals:
    void addressActivated(dc::Addr addr);
    // Emitted when the selected row changes (0 when the selection is
    // empty) — lets the hex view follow the cursor.
    void addressChanged(dc::Addr addr);

protected:
    void mouseDoubleClickEvent(QMouseEvent* event) override;

private:
    void rebuild();
    QVector<WorkspaceController::DisasmLine> pending_;
};
