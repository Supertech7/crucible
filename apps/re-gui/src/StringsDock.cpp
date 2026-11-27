#include "StringsDock.hpp"

#include <QFontDatabase>
#include <QHeaderView>
#include <QLineEdit>
#include <QVBoxLayout>
#include <QWidget>

StringsDock::StringsDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Strings"), parent),
      table_(new QTableWidget),
      filter_(new QLineEdit) {
    setObjectName(QStringLiteral("StringsDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);
    filter_->setPlaceholderText(QStringLiteral("Filter strings…"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);
    layout->addWidget(table_, 1);
    setWidget(box);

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

    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit stringActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
    // Enter on the current row activates too (keyboard navigation).
    connect(table_, &QTableWidget::itemActivated, this,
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
        // Mirror the address on the text cell too so itemActivated on
        // either column resolves the same target.
        auto* textItem = new QTableWidgetItem(text);
        textItem->setData(Qt::UserRole, QVariant::fromValue(addr));
        table_->setItem(r, 1, textItem);
        ++r;
    }
    table_->setUpdatesEnabled(true);
    applyFilter();
}

void StringsDock::clearEntries() {
    table_->setRowCount(0);
    filter_->clear();
}

int StringsDock::rowCount() const { return table_->rowCount(); }

int StringsDock::visibleRowCount() const {
    int n = 0;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (!table_->isRowHidden(r)) ++n;
    return n;
}

void StringsDock::setFilterText(const QString& text) {
    filter_->setText(text);
}

void StringsDock::applyFilter() {
    const QString needle = filter_->text();
    for (int r = 0; r < table_->rowCount(); ++r) {
        const QString addrText = table_->item(r, 0)->text();
        const QString text = table_->item(r, 1)->text();
        table_->setRowHidden(
            r, !needle.isEmpty() &&
                   !addrText.contains(needle, Qt::CaseInsensitive) &&
                   !text.contains(needle, Qt::CaseInsensitive));
    }
}
