#include "DecompileView.hpp"

#include "CHeaderHighlighter.hpp"
#include "DecompileSearchBar.hpp"
#include "WorkspaceController.hpp"

#include <QContextMenuEvent>
#include <QFont>
#include <QFontDatabase>
#include <QKeyEvent>
#include <QKeySequence>
#include <QMenu>
#include <QMouseEvent>
#include <QTextBlock>
#include <QTextCursor>

namespace {
// Match collection cap: enough for any realistic decompiled function
// while bounding the extra-selection rebuild cost.
constexpr int kMaxSearchMatches = 5000;
// Extra selections beyond this stay counted but unhighlighted — a
// pathological "e;" query must not stall the GUI.
constexpr int kMaxHighlightSelections = 3000;
}  // namespace

DecompileView::DecompileView(QWidget* parent) : QTextEdit(parent) {
    setReadOnly(true);
    setLineWrapMode(QTextEdit::NoWrap);
    setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    highlighter_ = new CHeaderHighlighter(document());
    setMouseTracking(true);  // hover cursor needs move events
    setContextMenuPolicy(Qt::DefaultContextMenu);

    // The find bar is a plain child here; MainWindow reparents it into
    // the central layout above this view (searchBarWidget()).
    findBar_ = new DecompileSearchBar(this);
    findBar_->hide();
    connect(findBar_, &DecompileSearchBar::searchEdited, this,
            [this] { recomputeMatches(); });
    connect(findBar_, &DecompileSearchBar::stepRequested, this,
            [this](int delta) { stepSearch(delta); });
    connect(findBar_, &DecompileSearchBar::resultActivated, this,
            [this](int index) { jumpToMatch(index); });
    connect(findBar_, &DecompileSearchBar::closed, this, [this] {
        hideSearchBar();
        setFocus(Qt::OtherFocusReason);
    });
}

void DecompileView::setController(WorkspaceController* controller) {
    controller_ = controller;
}

const dc::TokenSpan* DecompileView::tokenSpanAt(
    const std::vector<dc::TokenSpan>& spans, int line, int byteCol,
    dc::TokenSpan::Kind kind) {
    for (const dc::TokenSpan& sp : spans) {
        if (sp.line == line && sp.kind == kind &&
            sp.colStart <= byteCol && byteCol < sp.colEnd)
            return &sp;
    }
    return nullptr;
}

void DecompileView::showDocument(const QString& title,
                                 const dc::EmitDocument& doc) {
    title_ = title;
    ++docSerial_;
    spans_ = doc.spans;
    // Install the emitter's token spans BEFORE the text lands so the
    // highlighter's first pass is already span-driven; rehighlight()
    // afterwards covers the queued reformat either way.
    highlighter_->setTokenSpans(doc.spans);
    setPlainText(QString::fromUtf8(doc.text.c_str()));
    highlighter_->rehighlight();
    document()->markContentsDirty(0, document()->characterCount());
    refreshSearchForDocument();
}

void DecompileView::clearDocument() {
    title_.clear();
    ++docSerial_;
    spans_.clear();
    highlighter_->setTokenSpans({});
    clear();
    refreshSearchForDocument();
}

// ---- find bar ----

QWidget* DecompileView::searchBarWidget() const { return findBar_; }

void DecompileView::showSearchBar() {
    if (!findBar_) return;
    if (findBar_->isHidden()) {
        findBar_->show();
        // A live session (query survived a close) recomputes against
        // the current document; an empty query just clears the count.
        recomputeMatches();
    }
    findBar_->focusQuery();
}

void DecompileView::hideSearchBar() {
    if (!findBar_) return;
    findBar_->hide();
    // End the session: drop matches/highlights/results but keep the
    // query text so the next Ctrl+F restores the last search.
    matches_.clear();
    curMatch_ = -1;
    setExtraSelections({});
    findBar_->setMatchState(0, -1);
    findBar_->setResultRows({});
}

bool DecompileView::searchBarVisible() const {
    return findBar_ && !findBar_->isHidden();
}

int DecompileView::findAll(const QString& query) {
    if (findBar_) findBar_->setQuery(query);
    recomputeMatches();
    return static_cast<int>(matches_.size());
}

bool DecompileView::stepSearch(int direction) {
    if (matches_.isEmpty() || direction == 0) return false;
    const int n = static_cast<int>(matches_.size());
    int next;
    if (curMatch_ < 0) {
        next = direction > 0 ? 0 : n - 1;
    } else {
        next = (curMatch_ + direction) % n;
        if (next < 0) next += n;
    }
    showMatch(next);
    return true;
}

bool DecompileView::jumpToMatch(int index) {
    if (index < 0 || index >= matches_.size()) return false;
    showMatch(index);
    return true;
}

void DecompileView::recomputeMatches() {
    matches_.clear();
    curMatch_ = -1;
    const QString q = findBar_ ? findBar_->query() : QString();
    if (!q.isEmpty() && document()) {
        const Qt::CaseSensitivity cs =
            (findBar_ && findBar_->caseSensitive())
                ? Qt::CaseSensitive
                : Qt::CaseInsensitive;
        const bool wholeWord = findBar_ && findBar_->wholeWord();
        const auto isWordChar = [](QChar c) {
            return c.isLetterOrNumber() || c == QLatin1Char('_');
        };
        int blockNum = 0;
        for (QTextBlock blk = document()->begin(); blk.isValid();
             blk = blk.next(), ++blockNum) {
            const QString text = blk.text();
            if (text.isEmpty()) continue;
            int idx = 0;
            while ((idx = text.indexOf(q, idx, cs)) != -1) {
                bool ok = true;
                if (wholeWord) {
                    ok = (idx == 0 || !isWordChar(text[idx - 1])) &&
                         (idx + q.size() >= text.size() ||
                          !isWordChar(text[idx + q.size()]));
                }
                if (ok) {
                    const QString line = text.trimmed().left(100);
                    SearchMatch m;
                    m.pos = blk.position() + idx;
                    m.len = q.size();
                    m.label = QStringLiteral("Ln %1: %2")
                                  .arg(blockNum + 1)
                                  .arg(line);
                    matches_.append(m);
                    if (matches_.size() >= kMaxSearchMatches) break;
                }
                idx += q.size();
            }
            if (matches_.size() >= kMaxSearchMatches) break;
        }
    }
    // Land on the first match so typing immediately shows a hit —
    // same convention as every find bar.
    if (!matches_.isEmpty()) curMatch_ = 0;
    applyMatchHighlight();
    updateSearchBar();
}

void DecompileView::applyMatchHighlight() {
    QList<QTextEdit::ExtraSelection> sels;
    if (!matches_.isEmpty()) {
        sels.reserve(qMin(matches_.size(), kMaxHighlightSelections));
        QTextCharFormat base;
        base.setBackground(QColor(0xff, 0xe1, 0x70));  // soft yellow
        QTextCharFormat current;
        current.setBackground(QColor(0xff, 0xa5, 0x00));  // stronger
        const int n = qMin(matches_.size(), kMaxHighlightSelections);
        for (int i = 0; i < n; ++i) {
            const SearchMatch& m = matches_[i];
            QTextCursor cur(document());
            cur.setPosition(m.pos);
            cur.setPosition(m.pos + m.len, QTextCursor::KeepAnchor);
            QTextEdit::ExtraSelection sel;
            sel.cursor = cur;
            sel.format = (i == curMatch_) ? current : base;
            sels.append(sel);
        }
    }
    setExtraSelections(sels);
}

void DecompileView::showMatch(int index) {
    curMatch_ = index;
    applyMatchHighlight();
    updateSearchBar();
    const SearchMatch& m = matches_[index];
    // Select the match in the document — find UX convention, and it
    // makes ensureCursorVisible scroll exactly onto it.
    QTextCursor cur(document());
    cur.setPosition(m.pos);
    cur.setPosition(m.pos + m.len, QTextCursor::KeepAnchor);
    setTextCursor(cur);
    ensureCursorVisible();
}

void DecompileView::updateSearchBar() {
    if (!findBar_) return;
    findBar_->setMatchState(matches_.size(), curMatch_);
    QStringList rows;
    const int n = qMin(matches_.size(),
                       DecompileSearchBar::kMaxResultRows);
    rows.reserve(n);
    for (int i = 0; i < n; ++i) rows.append(matches_[i].label);
    findBar_->setResultRows(rows);
}

void DecompileView::refreshSearchForDocument() {
    // A live find session (bar shown) carries over to the new document;
    // otherwise stale matches/highlights must not leak into it.
    if (findBar_ && !findBar_->isHidden()) {
        recomputeMatches();
        return;
    }
    matches_.clear();
    curMatch_ = -1;
    setExtraSelections({});
}

void DecompileView::keyPressEvent(QKeyEvent* event) {
    if (event->matches(QKeySequence::Find)) {
        showSearchBar();
        return;
    }
    if (event->key() == Qt::Key_F3) {
        stepSearch((event->modifiers() & Qt::ShiftModifier) ? -1 : 1);
        return;
    }
    QTextEdit::keyPressEvent(event);
}

void DecompileView::contextMenuEvent(QContextMenuEvent* event) {
    // contextMenuEvent's pos is in widget coords; the cursor/span
    // helpers take viewport coords (same space mouse events arrive in).
    const QPoint vp = viewport()->mapFrom(this, event->pos());

    QString tokenName;
    const dc::Addr tokenAddr = resolveTokenAt(vp, &tokenName);

    // Find text: selection wins, then the word under the cursor, then
    // the Function token's text (goto-def resolution may have failed
    // but the name is still searchable).
    QString findText;
    if (textCursor().hasSelection()) {
        findText = textCursor().selectedText();
        const int nl = findText.indexOf(QChar(QChar::ParagraphSeparator));
        if (nl >= 0) findText = findText.left(nl);
        findText = findText.trimmed();
    }
    if (findText.isEmpty()) {
        QTextCursor wc = cursorForPosition(vp);
        wc.select(QTextCursor::WordUnderCursor);
        findText = wc.selectedText();
    }
    if (findText.isEmpty()) findText = tokenName;
    const QString findQuery = findText;  // untruncated
    if (findText.size() > 60)
        findText = findText.left(57) + QLatin1String("...");

    QMenu menu(this);
    QAction* findAct = nullptr;
    if (!findText.isEmpty()) {
        findAct = menu.addAction(
            QStringLiteral("Find '%1'").arg(findText));
    }
    const QString refName =
        !tokenName.isEmpty() ? tokenName : findText;
    if (tokenAddr != 0) {
        if (!menu.isEmpty()) menu.addSeparator();
        menu.addAction(QStringLiteral("Go to Definition"), this,
                       [this, tokenAddr] { emit gotoDefinition(tokenAddr); });
        if (!refName.isEmpty()) {
            menu.addAction(
                QStringLiteral("Find References to '%1'").arg(refName),
                this, [this, tokenAddr] { emit findReferences(tokenAddr); });
        }
    }
    if (menu.isEmpty()) return;

    QAction* picked = menu.exec(event->globalPos());
    if (picked == findAct && !findQuery.isEmpty()) {
        findAll(findQuery);
        showSearchBar();
    }
}

namespace {

// TokenSpan columns are 0-based BYTE columns into the line's UTF-8
// text; QTextBlock gives UTF-16 QString text, so convert the prefix.
int byteColumn(const QTextBlock& block, int posInBlock) {
    return static_cast<int>(
        block.text().left(posInBlock).toUtf8().size());
}

}  // namespace

dc::Addr DecompileView::resolveTokenAt(const QPoint& pos,
                                       QString* name) const {
    if (!controller_ || spans_.empty()) return 0;
    const QTextCursor cur = cursorForPosition(pos);
    const QTextBlock block = cur.block();
    if (!block.isValid()) return 0;

    const int line = block.blockNumber() + 1;
    const int col = byteColumn(block, cur.positionInBlock());
    const dc::TokenSpan* sp =
        tokenSpanAt(spans_, line, col, dc::TokenSpan::Kind::Function);
    if (!sp) return 0;

    // Token text: slice the line's UTF-8 bytes at the span's byte
    // columns (emitted C is ASCII in practice; the conversion is exact
    // either way since both sides derive from the same UTF-8 text).
    const QByteArray u8 = block.text().toUtf8();
    QString text;
    if (sp->colStart >= 0 && sp->colEnd <= u8.size() &&
        sp->colEnd > sp->colStart) {
        text = QString::fromUtf8(
            u8.constData() + sp->colStart, sp->colEnd - sp->colStart);
    }
    if (name) *name = text;

    // insnAddr provenance wins when present: the emitter tags
    // sub_<hex>/str_<hex> address-derived names with the machine
    // address they denote (call targets land in knownAddrs). Function
    // tokens only reach here for call/declaration names, so a tagged
    // address is the callee (or the function's own entry on its
    // signature line — navigating there is a harmless no-op upstream).
    if (sp->insnAddr != 0) {
        const dc::Addr entry = controller_->functionEntryFor(sp->insnAddr);
        if (entry != 0) return entry;
    }
    return controller_->functionEntryForName(text);
}

void DecompileView::mousePressEvent(QMouseEvent* event) {
    if (controller_ && event->button() == Qt::LeftButton &&
        (event->modifiers() & Qt::ControlModifier)) {
        QString name;
        const dc::Addr addr = resolveTokenAt(event->pos(), &name);
        if (addr != 0) {
            emit gotoDefinition(addr);
            return;  // consumed: no cursor move / text selection
        }
        if (!name.isEmpty()) emit gotoDefinitionMissed(name);
    }
    QTextEdit::mousePressEvent(event);
}

void DecompileView::mouseMoveEvent(QMouseEvent* event) {
    // Pointing hand over Function tokens (goto-def affordance); the
    // resolution itself stays on Ctrl+click so plain hover stays cheap
    // (no controller/inventory lookups per move event).
    if (!spans_.empty() && event->buttons() == Qt::NoButton) {
        const QTextCursor cur = cursorForPosition(event->pos());
        const QTextBlock block = cur.block();
        const dc::TokenSpan* sp =
            block.isValid()
                ? tokenSpanAt(spans_, block.blockNumber() + 1,
                              byteColumn(block, cur.positionInBlock()),
                              dc::TokenSpan::Kind::Function)
                : nullptr;
        setCursor(sp ? Qt::PointingHandCursor : Qt::IBeamCursor);
    }
    QTextEdit::mouseMoveEvent(event);
}
