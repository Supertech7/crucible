#include "LinearDisasmView.hpp"

#include <QColor>
#include <QFontDatabase>
#include <QHeaderView>
#include <QMouseEvent>

LinearDisasmView::LinearDisasmView(QWidget* parent) : QTableWidget(parent) {
    setColumnCount(3);
    setHorizontalHeaderLabels({QStringLiteral("Address"),
                               QStringLiteral("Bytes"),
                               QStringLiteral("Instruction")});
    horizontalHeader()->setStretchLastSection(true);
    horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    verticalHeader()->setVisible(false);
    setEditTriggers(QAbstractItemView::NoEditTriggers);
    setSelectionBehavior(QAbstractItemView::SelectRows);
    setSelectionMode(QAbstractItemView::SingleSelection);
    setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    setAlternatingRowColors(true);

    connect(this, &QTableWidget::currentCellChanged, this,
            [this](int, int, int, int) {
                emit addressChanged(currentAddress());
            });
}

void LinearDisasmView::setLines(
    const QVector<WorkspaceController::DisasmLine>& lines) {
    pending_ = lines;
    rebuild();
}

void LinearDisasmView::clearLines() {
    pending_.clear();
    setRowCount(0);
}

dc::Addr LinearDisasmView::currentAddress() const {
    const int row = currentRow();
    if (row < 0 || row >= pending_.size()) return 0;
    return pending_[row].addr;
}

void LinearDisasmView::rebuild() {
    setUpdatesEnabled(false);
    setRowCount(pending_.size());
    for (int r = 0; r < pending_.size(); ++r) {
        const auto& line = pending_[r];
        auto* addrItem = new QTableWidgetItem(
            QStringLiteral("0x%1").arg(line.addr, 0, 16));
        addrItem->setData(Qt::UserRole, QVariant::fromValue(line.addr));
        addrItem->setForeground(QColor(0x9c, 0xd6, 0xff));
        auto* bytesItem = new QTableWidgetItem(line.bytes);
        bytesItem->setForeground(QColor(0x6a, 0x99, 0x6a));
        auto* textItem = new QTableWidgetItem(line.text);
        setItem(r, 0, addrItem);
        setItem(r, 1, bytesItem);
        setItem(r, 2, textItem);
    }
    setUpdatesEnabled(true);
}

void LinearDisasmView::mouseDoubleClickEvent(QMouseEvent* event) {
    QTableWidget::mouseDoubleClickEvent(event);
    const dc::Addr addr = currentAddress();
    if (addr != 0) emit addressActivated(addr);
}
