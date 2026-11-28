#include "EntropyDock.hpp"

#include <QFontDatabase>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QVBoxLayout>
#include <QWidget>

EntropyDock::EntropyDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Entropy"), parent),
      table_(new QTableWidget),
      filter_(new QLineEdit),
      note_(new QLabel) {
    setObjectName(QStringLiteral("EntropyDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);
    filter_->setPlaceholderText(QStringLiteral("Filter regions…"));
    filter_->setClearButtonEnabled(true);
    note_->setWordWrap(true);
    layout->addWidget(filter_);
    layout->addWidget(note_);
    layout->addWidget(table_, 1);
    setWidget(box);

    table_->setColumnCount(6);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Range"), QStringLiteral("Section"),
         QStringLiteral("Mean"), QStringLiteral("Peak"),
         QStringLiteral("Size"), QStringLiteral("X")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        2, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        3, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        4, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        5, QHeaderView::ResizeToContents);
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
            emit regionActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit regionActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void EntropyDock::setRegions(
    const QList<WorkspaceController::EntropyRegionInfo>& regions) {
    table_->setUpdatesEnabled(false);
    table_->setRowCount(regions.size());
    int r = 0;
    for (const auto& reg : regions) {
        const QString range = QStringLiteral("0x%1-0x%2")
                                  .arg(reg.start, 0, 16)
                                  .arg(reg.end, 0, 16);
        auto* rangeItem = new QTableWidgetItem(range);
        rangeItem->setData(Qt::UserRole, QVariant::fromValue(reg.start));
        table_->setItem(r, 0, rangeItem);
        table_->setItem(r, 1,
                        new QTableWidgetItem(reg.section));
        table_->setItem(r, 2,
                        new QTableWidgetItem(
                            QStringLiteral("%1").arg(reg.meanEntropy, 0, 'f', 2)));
        table_->setItem(r, 3,
                        new QTableWidgetItem(
                            QStringLiteral("%1").arg(reg.peakEntropy, 0, 'f', 2)));
        table_->setItem(r, 4,
                        new QTableWidgetItem(
                            QStringLiteral("%1 B").arg(reg.size)));
        table_->setItem(
            r, 5,
            new QTableWidgetItem(reg.executable ? QStringLiteral("yes")
                                                : QStringLiteral("—")));
        ++r;
    }
    table_->setUpdatesEnabled(true);
    setNote(regions.isEmpty()
                ? QStringLiteral("no packed regions (entropy < 7.0 bits/B)")
                : QStringLiteral("%1 region(s) at ≥7.0 bits/B")
                      .arg(regions.size()));
    applyFilter();
}

void EntropyDock::setNote(const QString& note) { note_->setText(note); }

void EntropyDock::clearRegions() {
    table_->setRowCount(0);
    filter_->clear();
    note_->clear();
}

int EntropyDock::rowCount() const { return table_->rowCount(); }

int EntropyDock::visibleRowCount() const {
    int n = 0;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (!table_->isRowHidden(r)) ++n;
    return n;
}

void EntropyDock::setFilterText(const QString& text) {
    filter_->setText(text);
}

void EntropyDock::applyFilter() {
    const QString needle = filter_->text();
    for (int r = 0; r < table_->rowCount(); ++r) {
        QString hay;
        for (int c = 0; c < table_->columnCount(); ++c)
            hay += table_->item(r, c)->text() + QLatin1Char(' ');
        table_->setRowHidden(r, !needle.isEmpty() &&
                                    !hay.contains(needle,
                                                  Qt::CaseInsensitive));
    }
}
