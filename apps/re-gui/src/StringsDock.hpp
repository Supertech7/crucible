#pragma once

// StringsDock — printable-string inventory from
// ProgramView::strings(). Two-column read-only table (address, text)
// with a case-insensitive substring filter; double-click (or Enter)
// asks the host to jump to the string address.

#include "dc/arch.hpp"

#include <QDockWidget>
#include <QTableWidget>

class QLineEdit;

class StringsDock : public QDockWidget {
    Q_OBJECT

public:
    explicit StringsDock(QWidget* parent = nullptr);

    void setEntries(const QList<QPair<dc::Addr, QString>>& entries);
    void clearEntries();

    // Row counts for the --selftest-gui smoke path: total rows vs rows
    // currently visible under the filter.
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);

signals:
    void stringActivated(dc::Addr addr);

private:
    void applyFilter();

    QTableWidget* table_;
    QLineEdit* filter_;
};
