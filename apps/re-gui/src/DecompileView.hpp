#pragma once

// DecompileView — renders dc::EmitDocument::text with token-accurate
// highlighting: the EmitDocument's TokenSpan annotations drive
// CHeaderHighlighter (CHeaderHighlighter::setTokenSpans), so keywords,
// types, calls, literals and comments are coloured from the emitter's
// own classification — not a re-lex. Documents without spans fall back
// to the highlighter's lexical C scanner.
//
// Goto-definition: Ctrl+click on a Function-kind token (a call or
// declaration name) resolves it to a function entry — via the span's
// insnAddr provenance when the emitter tagged one (sub_<hex> call
// targets), else via WorkspaceController::functionEntryForName — and
// emits gotoDefinition(addr). The host navigates to that function's
// decompile/disassembly/xrefs. Hovering a Function token shows the
// pointing-hand cursor. Token spans' line/colStart/colEnd are 1-based
// lines and 0-based BYTE columns into the UTF-8 text.
//
// Find bar (Ctrl+F): DecompileSearchBar embedded above the document —
// MainWindow adds searchBarWidget() to the central layout. The view
// owns the match model: it recomputes on searchEdited / document swap,
// highlights every match via extra selections (current match stronger),
// steps wrap-around on stepRequested / F3 / Shift+F3, and tears the
// session down on closed (query text is kept for the next Ctrl+F).
// Context menu adds "Find '<word>'", plus "Go to Definition" and
// "Find References" for resolvable Function tokens.

#include "dc/emit.hpp"

#include <QTextEdit>
#include <QVector>

#include <vector>

class WorkspaceController;
class DecompileSearchBar;

class DecompileView : public QTextEdit {
    Q_OBJECT

public:
    explicit DecompileView(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller);

    // Replaces the document with an emitted function/program. `title` is
    // shown in the widget's window/title context by the host window.
    void showDocument(const QString& title, const dc::EmitDocument& doc);
    void clearDocument();

    QString currentTitle() const { return title_; }
    // Bumped on every showDocument()/clearDocument() — lets selftests
    // wait for a *fresh* decompile after an option change instead of
    // matching the previous document's text.
    quint64 documentSerial() const { return docSerial_; }

    // Token spans of the currently shown document (empty after
    // clearDocument) — exposed for the selftest hit-test.
    const std::vector<dc::TokenSpan>& tokenSpans() const { return spans_; }

    // Span lookup shared by the mouse handlers and the selftests:
    // returns the first span of `kind` on `line` (1-based) covering
    // `byteCol` (0-based byte column into the UTF-8 line text), or
    // nullptr. Spans never overlap, so the first match is the only one.
    static const dc::TokenSpan* tokenSpanAt(
        const std::vector<dc::TokenSpan>& spans, int line, int byteCol,
        dc::TokenSpan::Kind kind = dc::TokenSpan::Kind::Function);

    // ---- find bar ----
    // The bar widget MainWindow places above this view (hidden until
    // Ctrl+F). All search state lives here; the bar is pure UI.
    QWidget* searchBarWidget() const;
    void showSearchBar();
    void hideSearchBar();
    bool searchBarVisible() const;

    // Programmatic search — the same recompute path the bar's
    // searchEdited signal drives (bar query is set without emitting).
    // Returns the match count. Does not show the bar.
    int findAll(const QString& query);
    int matchCount() const { return static_cast<int>(matches_.size()); }
    // 0-based index of the current match, -1 when none.
    int currentMatchIndex() const { return curMatch_; }
    // Wrap-around step; returns false when there are no matches.
    bool stepSearch(int direction);
    // Jump to match `index` (0-based); false when out of range.
    bool jumpToMatch(int index);

signals:
    // Ctrl+click resolved a Function token to a function entry.
    void gotoDefinition(dc::Addr addr);
    // Ctrl+click hit a Function token that resolved to nothing.
    void gotoDefinitionMissed(const QString& name);
    // Context-menu "Find References": `addr` is the resolved function
    // entry — the host shows that function's xrefs.
    void findReferences(dc::Addr addr);

protected:
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;

private:
    // Resolves the Function token under `pos` (widget coordinates) to a
    // function entry; `name` receives the token text when non-null.
    // Returns 0 when the position is not on a resolvable token.
    dc::Addr resolveTokenAt(const QPoint& pos, QString* name) const;

    // Resolves the currently displayed function's entry address from
    // title_ ("0x<hex>"), returning 0 when unavailable.
    dc::Addr activeFunctionAddr() const;
    void promptRetypeFunction(dc::Addr addr);
    void promptAddTypeDefinition(dc::Addr addr);

    // ---- search internals ----
    struct SearchMatch {
        int pos = 0;      // absolute QTextDocument position (UTF-16)
        int len = 0;      // match length in UTF-16 code units
        QString label;    // "Ln N: <line text>" for the results list
    };
    void recomputeMatches();
    void applyMatchHighlight();
    void showMatch(int index);
    void updateSearchBar();
    // Called at the end of showDocument/clearDocument: recomputes when
    // the bar session is live, otherwise drops stale matches.
    void refreshSearchForDocument();

    WorkspaceController* controller_ = nullptr;
    QString title_;
    quint64 docSerial_ = 0;
    std::vector<dc::TokenSpan> spans_;
    class CHeaderHighlighter* highlighter_ = nullptr;

    DecompileSearchBar* findBar_ = nullptr;
    QVector<SearchMatch> matches_;
    int curMatch_ = -1;
};
