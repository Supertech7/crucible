#include "FindingsDock.hpp"

#include <QFontDatabase>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QVBoxLayout>
#include <QWidget>

FindingsDock::FindingsDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Findings"), parent),
      table_(new QTableWidget),
      filter_(new QLineEdit),
      note_(new QLabel) {
    setObjectName(QStringLiteral("FindingsDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);
    filter_->setPlaceholderText(
        QStringLiteral("Filter findings (rule, level, function)…"));
    filter_->setClearButtonEnabled(true);
    note_->setWordWrap(true);
    layout->addWidget(filter_);
    layout->addWidget(note_);
    layout->addWidget(table_, 1);
    setWidget(box);

    table_->setColumnCount(6);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Level"), QStringLiteral("Rule"),
         QStringLiteral("Kind"), QStringLiteral("Function"),
         QStringLiteral("Address"), QStringLiteral("Message")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        2, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        3, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        4, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    table_->setToolTip(QStringLiteral(
        "SARIF findings imported into a .reproj database "
        "(--sarif-in) and shown here. Double-click jumps to the "
        "finding's address."));

    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit findingActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit findingActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void FindingsDock::setFindings(
    const QList<WorkspaceController::FindingInfo>& findings) {
    table_->setUpdatesEnabled(false);
    table_->setRowCount(findings.size());
    int r = 0;
    for (const auto& f : findings) {
        auto* levelItem = new QTableWidgetItem(f.level);
        // Severity tint on the level cell only; the row stays neutral.
        if (f.level.compare(QLatin1String("error"),
                            Qt::CaseInsensitive) == 0) {
            levelItem->setForeground(QBrush(QColor(0xc0, 0x20, 0x20)));
        } else if (f.level.compare(QLatin1String("warning"),
                                   Qt::CaseInsensitive) == 0) {
            levelItem->setForeground(QBrush(QColor(0xa0, 0x60, 0x00)));
        } else if (f.level.compare(QLatin1String("note"),
                                   Qt::CaseInsensitive) == 0 ||
                   f.level.compare(QLatin1String("none"),
                                   Qt::CaseInsensitive) == 0) {
            levelItem->setForeground(QBrush(QColor(0x20, 0x60, 0xc0)));
        }
        table_->setItem(r, 0, levelItem);
        table_->setItem(r, 1, new QTableWidgetItem(f.ruleId));
        table_->setItem(r, 2, new QTableWidgetItem(f.kind));
        table_->setItem(r, 3, new QTableWidgetItem(f.function));
        auto* addrItem =
            new QTableWidgetItem(QStringLiteral("0x%1").arg(f.addr, 0, 16));
        addrItem->setData(Qt::UserRole, QVariant::fromValue(f.addr));
        table_->setItem(r, 4, addrItem);
        auto* msgItem = new QTableWidgetItem(f.message);
        msgItem->setToolTip(f.message);
        table_->setItem(r, 5, msgItem);
        ++r;
    }
    table_->setUpdatesEnabled(true);
    setNote(findings.isEmpty()
                ? QStringLiteral("no findings")
                : QStringLiteral("%1 finding(s)").arg(findings.size()));
    applyFilter();
}

void FindingsDock::setNote(const QString& note) { note_->setText(note); }

void FindingsDock::clearFindings() {
    table_->setRowCount(0);
    filter_->clear();
    note_->clear();
}

int FindingsDock::rowCount() const { return table_->rowCount(); }

int FindingsDock::visibleRowCount() const {
    int n = 0;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (!table_->isRowHidden(r)) ++n;
    return n;
}

void FindingsDock::setFilterText(const QString& text) {
    filter_->setText(text);
}

void FindingsDock::applyFilter() {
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
