#include "StringsDock.hpp"

#include <QFontDatabase>
#include <QHeaderView>

StringsDock::StringsDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Strings"), parent),
      table_(new QTableWidget(this)) {
    setObjectName(QStringLiteral("StringsDock"));
    table_->setColumnCount(2);
    table_->setHorizontalHeaderLabels({QStringLiteral("Address"),
                                       QStringLiteral("String")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    setWidget(table_);
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit stringActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void StringsDock::setEntries(
    const QList<QPair<dc::Addr, QString>>& entries) {
    table_->setUpdatesEnabled(false);
    table_->setRowCount(entries.size());
    int r = 0;
    for (const auto& [addr, text] : entries) {
        auto* addrItem = new QTableWidgetItem(
            QStringLiteral("0x%1").arg(addr, 0, 16));
        addrItem->setData(Qt::UserRole, QVariant::fromValue(addr));
        table_->setItem(r, 0, addrItem);
        table_->setItem(r, 1, new QTableWidgetItem(text));
        ++r;
    }
    table_->setUpdatesEnabled(true);
}

void StringsDock::clearEntries() { table_->setRowCount(0); }
