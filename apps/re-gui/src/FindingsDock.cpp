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
        QStringLiteral(
            "Filter findings (rule, level, function, uri)…"));
    filter_->setClearButtonEnabled(true);
    note_->setWordWrap(true);
    layout->addWidget(filter_);
    layout->addWidget(note_);
    layout->addWidget(table_, 1);
    setWidget(box);

    table_->setColumnCount(8);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Level"), QStringLiteral("Rule"),
         QStringLiteral("Kind"), QStringLiteral("Src"),
         QStringLiteral("Function"), QStringLiteral("Address"),
         QStringLiteral("URI"), QStringLiteral("Message")});
    table_->horizontalHeader()->setStretchLastSection(true);
    for (int c = 0; c < 6; ++c)
        table_->horizontalHeader()->setSectionResizeMode(
            c, QHeaderView::ResizeToContents);
    // URI (col 6) keeps the default Interactive mode — artifact URIs
    // can be long; Message (col 7, last) stretches.
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    table_->setToolTip(QStringLiteral(
        "Findings from a .reproj database — the structured findings "
        "table (written by --sarif-in and scanners) plus legacy "
        "\"[sarif:...\" comment rows. Double-click jumps to the "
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
        // Src: the findings-table producer tag ("sarif", ...); comment
        // rows carry no src — mark them as the legacy channel.
        table_->setItem(r, 3, new QTableWidgetItem(
            f.src.isEmpty() ? QStringLiteral("(comment)") : f.src));
        table_->setItem(r, 4, new QTableWidgetItem(f.function));
        auto* addrItem =
            new QTableWidgetItem(QStringLiteral("0x%1").arg(f.addr, 0, 16));
        addrItem->setData(Qt::UserRole, QVariant::fromValue(f.addr));
        table_->setItem(r, 5, addrItem);
        auto* uriItem = new QTableWidgetItem(f.uri);
        if (!f.uri.isEmpty()) uriItem->setToolTip(f.uri);
        table_->setItem(r, 6, uriItem);
        auto* msgItem = new QTableWidgetItem(f.message);
        // Structured rows carry producer extras in propsJson — surface
        // them on the tooltip alongside the message.
        msgItem->setToolTip(f.props.isEmpty()
                                ? f.message
                                : f.message + QStringLiteral("\nprops: ") +
                                      f.props);
        table_->setItem(r, 7, msgItem);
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
