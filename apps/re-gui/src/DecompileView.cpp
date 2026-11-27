#include "DecompileView.hpp"

#include "CHeaderHighlighter.hpp"

#include <QFont>
#include <QFontDatabase>

DecompileView::DecompileView(QWidget* parent) : QTextEdit(parent) {
    setReadOnly(true);
    setLineWrapMode(QTextEdit::NoWrap);
    setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    highlighter_ = new CHeaderHighlighter(document());
}

void DecompileView::showDocument(const QString& title,
                                 const dc::EmitDocument& doc) {
    title_ = title;
    ++docSerial_;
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
    highlighter_->setTokenSpans({});
    clear();
}
