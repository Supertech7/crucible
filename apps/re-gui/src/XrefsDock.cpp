#include "XrefsDock.hpp"

#include <QFontDatabase>
#include <QHeaderView>

XrefsDock::XrefsDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Xrefs"), parent),
      table_(new QTableWidget(this)) {
    setObjectName(QStringLiteral("XrefsDock"));
    table_->setColumnCount(5);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Direction"), QStringLiteral("Kind"),
         QStringLiteral("From"), QStringLiteral("To"),
         QStringLiteral("Label")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        1, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    setWidget(table_);
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (!item) return;
        const int row = item->row();
        if (row < 0 || row >= rows_.size()) return;
        const dc::Addr target = rows_[row].jumpTo;
        if (target != 0) emit xrefActivated(target);
    });
}

void XrefsDock::setRows(
    const QList<WorkspaceController::XrefRow>& rows) {
    rows_ = rows;
    note_.clear();
    rebuild();
}

void XrefsDock::clearRows() {
    rows_.clear();
    rebuild();
}

void XrefsDock::setNote(const QString& note) {
    note_ = note;
    rebuild();
}

void XrefsDock::rebuild() {
    table_->setUpdatesEnabled(false);
    if (!note_.isEmpty()) {
        // Status line occupies the whole table width.
        table_->setColumnCount(1);
        table_->setRowCount(1);
        table_->setHorizontalHeaderLabels({QString()});
        table_->horizontalHeader()->hide();
        auto* item = new QTableWidgetItem(note_);
        item->setFlags(Qt::NoItemFlags);
        table_->setItem(0, 0, item);
        table_->setUpdatesEnabled(true);
        return;
    }
    table_->setColumnCount(5);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Direction"), QStringLiteral("Kind"),
         QStringLiteral("From"), QStringLiteral("To"),
         QStringLiteral("Label")});
    table_->horizontalHeader()->show();
    table_->setRowCount(rows_.size());
    for (int r = 0; r < rows_.size(); ++r) {
        const auto& x = rows_[r];
        // "Label" shows the resolved name of the far end (what the
        // double-click navigates to).
        const QString label = x.direction == QStringLiteral("caller")
                                  ? x.fromText
                                  : x.toText;
        table_->setItem(r, 0, new QTableWidgetItem(x.direction));
        table_->setItem(r, 1, new QTableWidgetItem(x.kind));
        table_->setItem(r, 2, new QTableWidgetItem(
            QStringLiteral("0x%1").arg(x.from, 0, 16)));
        table_->setItem(r, 3, new QTableWidgetItem(
            x.to == 0 ? QStringLiteral("?")
                      : QStringLiteral("0x%1").arg(x.to, 0, 16)));
        table_->setItem(r, 4, new QTableWidgetItem(label));
    }
    table_->setUpdatesEnabled(true);
}
