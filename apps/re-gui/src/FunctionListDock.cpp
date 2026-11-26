#include "FunctionListDock.hpp"

FunctionListDock::FunctionListDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Functions"), parent), list_(new QListWidget(this)) {
    setObjectName(QStringLiteral("FunctionListDock"));
    setWidget(list_);
    connect(list_, &QListWidget::itemActivated, this, [this](QListWidgetItem* item) {
        emit functionActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
    // Single click also activates — matches IDA/Ghidra navigation UX.
    connect(list_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
        emit functionActivated(item->data(Qt::UserRole).value<dc::Addr>());
    });
}

void FunctionListDock::setEntries(
    const QList<QPair<QString, dc::Addr>>& entries) {
    list_->clear();
    for (const auto& [text, addr] : entries) {
        auto* item = new QListWidgetItem(text, list_);
        item->setData(Qt::UserRole, QVariant::fromValue(addr));
    }
}

void FunctionListDock::clearEntries() { list_->clear(); }
