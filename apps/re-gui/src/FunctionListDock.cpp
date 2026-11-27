#include "FunctionListDock.hpp"

#include <QLineEdit>
#include <QVBoxLayout>
#include <QWidget>

FunctionListDock::FunctionListDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Functions"), parent),
      list_(new QListWidget),
      filter_(new QLineEdit) {
    setObjectName(QStringLiteral("FunctionListDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);
    filter_->setPlaceholderText(QStringLiteral("Filter functions…"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);
    layout->addWidget(list_, 1);
    setWidget(box);

    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    connect(list_, &QListWidget::itemActivated, this,
            [this](QListWidgetItem* item) {
        emit functionActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
    // Single click also activates — matches IDA/Ghidra navigation UX.
    connect(list_, &QListWidget::itemClicked, this,
            [this](QListWidgetItem* item) {
        emit functionActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void FunctionListDock::setEntries(
    const QList<QPair<QString, dc::Addr>>& entries) {
    entries_ = entries;
    applyFilter();
}

void FunctionListDock::clearEntries() {
    entries_.clear();
    filter_->clear();
    list_->clear();
}

int FunctionListDock::count() const { return entries_.size(); }

int FunctionListDock::visibleCount() const { return list_->count(); }

void FunctionListDock::setFilterText(const QString& text) {
    filter_->setText(text);
}

void FunctionListDock::applyFilter() {
    // QListWidgetItem has no hidden flag, so filtering repopulates the
    // visible subset. The full entry list lives in entries_.
    const QString needle = filter_->text();
    list_->clear();
    for (const auto& [text, addr] : entries_) {
        if (!needle.isEmpty() &&
            !text.contains(needle, Qt::CaseInsensitive))
            continue;
        auto* item = new QListWidgetItem(text, list_);
        item->setData(Qt::UserRole, QVariant::fromValue(addr));
    }
}
