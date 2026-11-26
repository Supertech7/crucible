#pragma once

// StringsDock — printable-string inventory from
// ProgramView::strings(). Scaffold: two-column read-only table.

#include "dc/arch.hpp"

#include <QDockWidget>
#include <QTableWidget>

class StringsDock : public QDockWidget {
    Q_OBJECT

public:
    explicit StringsDock(QWidget* parent = nullptr);

    void setEntries(const QList<QPair<dc::Addr, QString>>& entries);
    void clearEntries();

signals:
    void stringActivated(dc::Addr addr);

private:
    QTableWidget* table_;
};
