#include "SigDock.hpp"

#include <QFileDialog>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

SigDock::SigDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Signatures"), parent),
      table_(new QTableWidget),
      filter_(new QLineEdit),
      note_(new QLabel),
      matchBtn_(new QPushButton(QStringLiteral("Match Corpus…"))),
      metaBtn_(new QPushButton(QStringLiteral("Match Meta DB…"))),
      applyBtn_(new QPushButton(
          QStringLiteral("Apply Names (fallback only)"))) {
    setObjectName(QStringLiteral("SigDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    auto* toolbar = new QHBoxLayout;
    toolbar->setContentsMargins(0, 0, 0, 0);
    toolbar->addWidget(matchBtn_);
    toolbar->addWidget(metaBtn_);
    toolbar->addWidget(applyBtn_);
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
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    applyBtn_->setEnabled(false);
    applyBtn_->setToolTip(QStringLiteral(
        "Rename functions to the matched metadata-DB names. Only "
        "synthesized fallback names (sub_*/entry) are upgraded — "
        "symbol, DWARF and analyst names always win."));

    connect(matchBtn_, &QPushButton::clicked, this,
            &SigDock::pickCorpus);
    connect(metaBtn_, &QPushButton::clicked, this, &SigDock::pickMetaDb);
    connect(applyBtn_, &QPushButton::clicked, this,
            &SigDock::applyMetaRequested);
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
    connect(table_, &QTableWidget::customContextMenuRequested, this,
            &SigDock::showRowMenu);
}

void SigDock::pickCorpus() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Match signature corpus"), QString(),
        QStringLiteral("Signatures (*.resig *.sig *.dcsg *.txt);;"
                       "All files (*)"));
    if (!path.isEmpty()) emit corpusMatchRequested(path);
}

void SigDock::pickMetaDb() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Match function metadata DB"), QString(),
        QStringLiteral("dc-funcmeta DB (*.db *.jsonl *.json *.txt);;"
                       "All files (*)"));
    if (!path.isEmpty()) emit metaMatchRequested(path);
}

void SigDock::showRowMenu(const QPoint& pos) {
    QTableWidgetItem* item = table_->itemAt(pos);
    if (!item) return;
    const int row = item->row();
    const dc::Addr addr =
        table_->item(row, 0)->data(Qt::UserRole).value<dc::Addr>();
    const QString sigName =
        table_->item(row, 2) ? table_->item(row, 2)->text() : QString();
    const QString engine =
        table_->item(row, 3) ? table_->item(row, 3)->text() : QString();

    QMenu menu(this);
    QAction* jump = menu.addAction(QStringLiteral("Jump to function"));
    QAction* apply = nullptr;
    if (engine == QLatin1String("meta") && !sigName.isEmpty()) {
        // Per-row apply is offered for every meta row; the controller
        // re-checks the fallback-only gate, so explicit names are kept
        // even when the action is visible.
        apply = menu.addAction(
            QStringLiteral("Rename to '%1' (fallback only)").arg(sigName));
    }
    QAction* chosen = menu.exec(table_->viewport()->mapToGlobal(pos));
    if (chosen == jump) {
        emit matchActivated(addr);
    } else if (apply && chosen == apply) {
        emit matchApplyRequested(addr, sigName);
    }
}

void SigDock::setRows(
    const QList<WorkspaceController::SigMatchRow>& rows) {
    rows_ = rows;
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
        if (m.engine == QLatin1String("meta")) {
            // Metadata rows carry the session-aware current name;
            // non-fallback names are kept by applyMetaRenames().
            detail = m.fallbackName
                         ? QStringLiteral("was: %1 → apply ok")
                               .arg(m.currentName)
                         : QStringLiteral("was: %1 (kept)")
                               .arg(m.currentName);
        } else if (m.engine == QLatin1String("dcsg")) {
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
    refreshApplyState();
    applyFilter();
}

void SigDock::refreshApplyState() {
    bool any = false;
    for (const auto& m : rows_)
        if (m.engine == QLatin1String("meta") && !m.sigName.isEmpty()) {
            any = true;
            break;
        }
    applyBtn_->setEnabled(any);
}

void SigDock::setNote(const QString& note) {
    note_->setText(note);
    note_->setToolTip(note);
}

void SigDock::clearRows() {
    rows_.clear();
    table_->setRowCount(0);
    filter_->clear();
    note_->clear();
    applyBtn_->setEnabled(false);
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
