#include "SigDock.hpp"

#include <QFileDialog>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

SigDock::SigDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Signatures"), parent),
      table_(new QTableWidget),
      filter_(new QLineEdit),
      note_(new QLabel),
      matchBtn_(new QPushButton(QStringLiteral("Match Corpus…"))) {
    setObjectName(QStringLiteral("SigDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    auto* toolbar = new QHBoxLayout;
    toolbar->setContentsMargins(0, 0, 0, 0);
    toolbar->addWidget(matchBtn_);
    toolbar->addWidget(note_, 1);
    layout->addLayout(toolbar);

    filter_->setPlaceholderText(QStringLiteral("Filter matches…"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);
    layout->addWidget(table_, 1);
    setWidget(box);

    table_->setColumnCount(5);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Score"), QStringLiteral("Function"),
         QStringLiteral("Signature"), QStringLiteral("Engine"),
         QStringLiteral("Detail")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        3, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);

    connect(matchBtn_, &QPushButton::clicked, this,
            &SigDock::pickCorpus);
    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit matchActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit matchActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void SigDock::pickCorpus() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Match signature corpus"), QString(),
        QStringLiteral("Signatures (*.resig *.sig *.dcsg *.txt);;"
                       "All files (*)"));
    if (!path.isEmpty()) emit corpusMatchRequested(path);
}

void SigDock::setRows(
    const QList<WorkspaceController::SigMatchRow>& rows) {
    table_->setUpdatesEnabled(false);
    table_->setRowCount(rows.size());
    int r = 0;
    for (const auto& m : rows) {
        auto* scoreItem = new QTableWidgetItem(
            QStringLiteral("%1").arg(m.score, 0, 'f', 3));
        scoreItem->setData(Qt::UserRole, QVariant::fromValue(m.addr));
        table_->setItem(r, 0, scoreItem);
        table_->setItem(
            r, 1,
            new QTableWidgetItem(
                QStringLiteral("%1  0x%2")
                    .arg(m.funcName)
                    .arg(m.addr, 0, 16)));
        table_->setItem(r, 2, new QTableWidgetItem(m.sigName));
        table_->setItem(r, 3, new QTableWidgetItem(m.engine));
        QString detail;
        if (m.engine == QLatin1String("dcsg")) {
            detail = QStringLiteral("cov %1 · %2 tok")
                         .arg(m.coverage, 0, 'f', 2)
                         .arg(m.matchedTokens);
        } else if (m.tailTotal != 0) {
            detail = QStringLiteral("refs %1/%2")
                         .arg(m.tailHits)
                         .arg(m.tailTotal);
        }
        table_->setItem(r, 4, new QTableWidgetItem(detail));
        ++r;
    }
    table_->setUpdatesEnabled(true);
    setNote(rows.isEmpty()
                ? QStringLiteral("no signature matches")
                : QStringLiteral("%1 match(es)").arg(rows.size()));
    applyFilter();
}

void SigDock::setNote(const QString& note) {
    note_->setText(note);
    note_->setToolTip(note);
}

void SigDock::clearRows() {
    table_->setRowCount(0);
    filter_->clear();
    note_->clear();
}

int SigDock::rowCount() const { return table_->rowCount(); }

int SigDock::visibleRowCount() const {
    int n = 0;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (!table_->isRowHidden(r)) ++n;
    return n;
}

void SigDock::setFilterText(const QString& text) {
    filter_->setText(text);
}

void SigDock::applyFilter() {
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
