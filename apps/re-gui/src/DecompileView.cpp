#include "DecompileView.hpp"

#include "CHeaderHighlighter.hpp"
#include "WorkspaceController.hpp"

#include <QFont>
#include <QFontDatabase>
#include <QMouseEvent>
#include <QTextBlock>

DecompileView::DecompileView(QWidget* parent) : QTextEdit(parent) {
    setReadOnly(true);
    setLineWrapMode(QTextEdit::NoWrap);
    setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    highlighter_ = new CHeaderHighlighter(document());
    setMouseTracking(true);  // hover cursor needs move events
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
}

void DecompileView::clearDocument() {
    title_.clear();
    ++docSerial_;
    spans_.clear();
    highlighter_->setTokenSpans({});
    clear();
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
