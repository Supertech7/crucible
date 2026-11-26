#pragma once

// DecompileView — renders dc::EmitDocument::text with token-accurate
// highlighting: the EmitDocument's TokenSpan annotations drive
// CHeaderHighlighter (CHeaderHighlighter::setTokenSpans), so keywords,
// types, calls, literals and comments are coloured from the emitter's
// own classification — not a re-lex. Documents without spans fall back
// to the highlighter's lexical C scanner. Still no folding/links/rename
// hotkeys; spans' insnAddr provenance is available for a future
// statement→disassembly sync.

#include "dc/emit.hpp"

#include <QTextEdit>

class DecompileView : public QTextEdit {
    Q_OBJECT

public:
    explicit DecompileView(QWidget* parent = nullptr);

    // Replaces the document with an emitted function/program. `title` is
    // shown in the widget's window/title context by the host window.
    void showDocument(const QString& title, const dc::EmitDocument& doc);
    void clearDocument();

    QString currentTitle() const { return title_; }

private:
    QString title_;
    class CHeaderHighlighter* highlighter_ = nullptr;
};
