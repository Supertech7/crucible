#include "DecompileSearchBar.hpp"

#include <QEvent>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QToolButton>
#include <QVBoxLayout>

DecompileSearchBar::DecompileSearchBar(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("decompileSearchBar"));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(4, 2, 4, 2);
    root->setSpacing(2);

    auto* row = new QHBoxLayout;
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(4);

    auto* findLabel = new QLabel(QStringLiteral("Find:"), this);
    row->addWidget(findLabel);

    edit_ = new QLineEdit(this);
    edit_->setPlaceholderText(
        QStringLiteral("Search decompiled output"));
    edit_->setClearButtonEnabled(true);
    edit_->installEventFilter(this);
    row->addWidget(edit_, 1);

    count_ = new QLabel(QStringLiteral("0/0"), this);
    count_->setMinimumWidth(48);
    count_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    row->addWidget(count_);

    const auto addBtn = [&](const QString& text, const QString& tip,
                            auto&& slot) {
        auto* b = new QToolButton(this);
        b->setText(text);
        b->setToolTip(tip);
        b->setAutoRaise(true);
        connect(b, &QToolButton::clicked, this, slot);
        row->addWidget(b);
        return b;
    };

    prevBtn_ = addBtn(QStringLiteral("↑"),
                      QStringLiteral("Previous match (Shift+F3)"),
                      [this] { emit stepRequested(-1); });
    nextBtn_ = addBtn(QStringLiteral("↓"),
                      QStringLiteral("Next match (Enter / F3)"),
                      [this] { emit stepRequested(1); });
    caseBtn_ = addBtn(QStringLiteral("Aa"),
                      QStringLiteral("Match case"), [this] {
                          caseSensitive_ = caseBtn_->isChecked();
                          emit searchEdited();
                      });
    caseBtn_->setCheckable(true);
    wordBtn_ = addBtn(QStringLiteral("ab"),
                      QStringLiteral("Whole word only"), [this] {
                          wholeWord_ = wordBtn_->isChecked();
                          emit searchEdited();
                      });
    wordBtn_->setCheckable(true);
    allBtn_ = addBtn(QStringLiteral("All"),
                     QStringLiteral("Show all matches"), [this] {
                         setResultsVisible(allBtn_->isChecked());
                     });
    allBtn_->setCheckable(true);
    closeBtn_ = addBtn(QStringLiteral("×"),
                       QStringLiteral("Close find bar (Esc)"),
                       [this] { emit closed(); });

    row->addStretch(0);
    root->addLayout(row);

    results_ = new QListWidget(this);
    results_->setObjectName(QStringLiteral("decompileSearchResults"));
    results_->setFont(
        QFontDatabase::systemFont(QFontDatabase::FixedFont));
    results_->setMaximumHeight(
        results_->fontMetrics().lineSpacing() * 9 + 8);  // ~8 rows of text
    results_->installEventFilter(this);
    results_->hide();
    root->addWidget(results_);

    connect(edit_, &QLineEdit::textChanged, this,
            [this](const QString&) { emit searchEdited(); });
    connect(results_, &QListWidget::itemClicked, this,
            [this](QListWidgetItem* item) {
                if (item)
                    emit resultActivated(
                        results_->row(item));
            });
    connect(results_, &QListWidget::itemActivated, this,
            [this](QListWidgetItem* item) {
                if (item)
                    emit resultActivated(
                        results_->row(item));
            });
}

QString DecompileSearchBar::query() const { return edit_->text(); }

void DecompileSearchBar::setQuery(const QString& text) {
    const QSignalBlocker block(edit_);
    edit_->setText(text);
}

void DecompileSearchBar::setMatchState(int total, int current) {
    total_ = total;
    current_ = current;
    syncCount();
}

void DecompileSearchBar::syncCount() {
    count_->setText(QStringLiteral("%1/%2")
                        .arg(current_ >= 0 ? current_ + 1 : 0)
                        .arg(total_));
}

void DecompileSearchBar::setResultRows(const QStringList& rows) {
    results_->clear();
    for (const QString& r : rows) results_->addItem(r);
    // No rows -> nothing to show; drop the toggle with it.
    if (rows.isEmpty()) setResultsVisible(false);
}

int DecompileSearchBar::resultRowCount() const { return results_->count(); }

bool DecompileSearchBar::resultsVisible() const {
    return !results_->isHidden() && results_->count() > 0;
}

void DecompileSearchBar::setResultsVisible(bool visible) {
    const bool eff = visible && results_->count() > 0;
    results_->setVisible(eff);
    const QSignalBlocker block(allBtn_);
    allBtn_->setChecked(eff);
}

void DecompileSearchBar::focusQuery() {
    edit_->setFocus(Qt::OtherFocusReason);
    edit_->selectAll();
}

bool DecompileSearchBar::eventFilter(QObject* obj, QEvent* ev) {
    if (ev->type() == QEvent::KeyPress) {
        auto* ke = static_cast<QKeyEvent*>(ev);
        if (ke->key() == Qt::Key_Escape) {
            emit closed();
            return true;
        }
        if (obj == edit_ &&
            (ke->key() == Qt::Key_Return ||
             ke->key() == Qt::Key_Enter)) {
            emit stepRequested((ke->modifiers() & Qt::ShiftModifier)
                                   ? -1
                                   : 1);
            return true;
        }
    }
    return QWidget::eventFilter(obj, ev);
}
