#pragma once

// CommentsDock — every comment row in the session analysis db
// (WorkspaceController::allComments), including anchors that fall
// OUTSIDE every function extent — the decompile view only renders
// comments inside the displayed function, so this dock is the only
// place orphan comments surface. Columns: address, kind, text;
// case-insensitive substring filter; double-click (or Enter) asks the
// host to navigate to the comment's anchor address.

#include "dc/arch.hpp"

#include <QDockWidget>
#include <QTableWidget>

class QLineEdit;

class CommentsDock : public QDockWidget {
    Q_OBJECT

public:
    // One comment row (mirrors WorkspaceController::CommentInfo minus
    // the row id, which the dock does not need).
    struct Entry {
        dc::Addr addr = 0;
        QString kind;
        QString text;
    };

    explicit CommentsDock(QWidget* parent = nullptr);

    void setEntries(const QList<Entry>& entries);
    void clearEntries();

    // Row counts for the --selftest-gui smoke path: total rows vs rows
    // currently visible under the filter.
    int rowCount() const;
    int visibleRowCount() const;
    void setFilterText(const QString& text);

signals:
    void commentActivated(dc::Addr addr);

private:
    void applyFilter();

    QTableWidget* table_;
    QLineEdit* filter_;
};
