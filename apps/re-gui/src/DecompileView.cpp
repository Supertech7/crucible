#include "DecompileView.hpp"

#include "CHeaderHighlighter.hpp"

#include <QFont>
#include <QFontDatabase>

DecompileView::DecompileView(QWidget* parent) : QTextEdit(parent) {
    setReadOnly(true);
    setLineWrapMode(QTextEdit::NoWrap);
    setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    new CHeaderHighlighter(document());
}

void DecompileView::showDocument(const QString& title,
                                 const dc::EmitDocument& doc) {
    title_ = title;
    setPlainText(QString::fromUtf8(doc.text.c_str()));
    document()->markContentsDirty(0, document()->characterCount());
}

void DecompileView::clearDocument() {
    title_.clear();
    clear();
}
