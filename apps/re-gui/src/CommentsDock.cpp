#include "CommentsDock.hpp"

#include <QFontDatabase>
#include <QHeaderView>
#include <QLineEdit>
#include <QVBoxLayout>
#include <QWidget>

CommentsDock::CommentsDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Comments"), parent),
      table_(new QTableWidget),
      filter_(new QLineEdit) {
    setObjectName(QStringLiteral("CommentsDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);
    filter_->setPlaceholderText(QStringLiteral("Filter comments…"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);
    layout->addWidget(table_, 1);
    setWidget(box);

    table_->setColumnCount(3);
    table_->setHorizontalHeaderLabels({QStringLiteral("Address"),
                                       QStringLiteral("Kind"),
                                       QStringLiteral("Comment")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        1, QHeaderView::ResizeToContents);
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
            emit commentActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
    // Enter on the current row activates too (keyboard navigation).
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit commentActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void CommentsDock::setEntries(const QList<Entry>& entries) {
    table_->setUpdatesEnabled(false);
    table_->setRowCount(entries.size());
    int r = 0;
    for (const auto& e : entries) {
        auto* addrItem = new QTableWidgetItem(
            QStringLiteral("0x%1").arg(e.addr, 0, 16));
        addrItem->setData(Qt::UserRole, QVariant::fromValue(e.addr));
        table_->setItem(r, 0, addrItem);
        // Mirror the address on the kind/text cells too so
        // itemActivated on any column resolves the same target.
        auto* kindItem = new QTableWidgetItem(e.kind);
        kindItem->setData(Qt::UserRole, QVariant::fromValue(e.addr));
        table_->setItem(r, 1, kindItem);
        auto* textItem = new QTableWidgetItem(e.text);
        textItem->setData(Qt::UserRole, QVariant::fromValue(e.addr));
        table_->setItem(r, 2, textItem);
        ++r;
    }
    table_->setUpdatesEnabled(true);
    applyFilter();
}

void CommentsDock::clearEntries() {
    table_->setRowCount(0);
    filter_->clear();
}

int CommentsDock::rowCount() const { return table_->rowCount(); }

int CommentsDock::visibleRowCount() const {
    int n = 0;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (!table_->isRowHidden(r)) ++n;
    return n;
}

void CommentsDock::setFilterText(const QString& text) {
    filter_->setText(text);
}

void CommentsDock::applyFilter() {
    const QString needle = filter_->text();
    for (int r = 0; r < table_->rowCount(); ++r) {
        QString hay;
        for (int c = 0; c < table_->columnCount(); ++c) {
            const QTableWidgetItem* it = table_->item(r, c);
            if (it) hay += it->text() + QLatin1Char('\n');
        }
        table_->setRowHidden(
            r, !needle.isEmpty() &&
                   !hay.contains(needle, Qt::CaseInsensitive));
    }
}
