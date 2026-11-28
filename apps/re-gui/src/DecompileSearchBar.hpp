#pragma once

// DecompileSearchBar — the Ctrl+F find bar embedded above the
// DecompileView document. The bar owns only the controls; DecompileView
// owns the match model. It recomputes on searchEdited, highlights via
// extra selections, steps on stepRequested, jumps on resultActivated,
// and tears the session down on closed.
//
// Layout:
//   [Find:] [query____________] [n/total] [↑] [↓] [Aa] [ab] [All] [×]
//   [ QListWidget: "Ln N: <line text>" — one row per match ]
//
// The results list is hidden until the All toggle is pressed (or rows
// arrive while it is already toggled on — see setResultRows). Row index
// IS the match ordinal the view assigned, so the view stays the single
// source of truth; rows are capped at kMaxResultRows.

#include <QStringList>
#include <QWidget>

class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QToolButton;

class DecompileSearchBar : public QWidget {
    Q_OBJECT

public:
    explicit DecompileSearchBar(QWidget* parent = nullptr);

    QString query() const;
    // Programmatic query set (context-menu "Find 'x'", selftests):
    // updates the line edit WITHOUT emitting searchEdited — the caller
    // goes through DecompileView::findAll which recomputes itself.
    void setQuery(const QString& text);
    bool caseSensitive() const { return caseSensitive_; }
    bool wholeWord() const { return wholeWord_; }

    // Match state pushed by the view after every recompute/step.
    // `current` is the 0-based match index, or -1 when there is no
    // current match.
    void setMatchState(int total, int current);
    // Replaces the results rows (labels only — see header comment).
    // An empty list force-hides the results widget.
    void setResultRows(const QStringList& rows);
    int resultRowCount() const;
    bool resultsVisible() const;
    void setResultsVisible(bool visible);

    // The view truncates result rows to this many; the last match
    // ordinals beyond the cap stay reachable via next/previous.
    static constexpr int kMaxResultRows = 1000;

    // Selects the query text and moves keyboard focus to it — called by
    // DecompileView::showSearchBar.
    void focusQuery();

signals:
    // Query text or Aa/ab toggles changed — recompute matches.
    void searchEdited();
    // +1 = next match, -1 = previous (wrap-around).
    void stepRequested(int delta);
    // Results row activated: index is the match ordinal.
    void resultActivated(int matchIndex);
    // × button or Escape — the view hides the bar and ends the session.
    void closed();

private:
    void syncCount();
    bool eventFilter(QObject* obj, QEvent* ev) override;

    QLineEdit* edit_ = nullptr;
    QLabel* count_ = nullptr;
    QToolButton *prevBtn_ = nullptr;
    QToolButton* nextBtn_ = nullptr;
    QToolButton* caseBtn_ = nullptr;
    QToolButton* wordBtn_ = nullptr;
    QToolButton* allBtn_ = nullptr;
    QToolButton* closeBtn_ = nullptr;
    QListWidget* results_ = nullptr;
    int total_ = 0;
    int current_ = -1;
    bool caseSensitive_ = false;
    bool wholeWord_ = false;
};
