#pragma once

// CHeaderHighlighter — QSyntaxHighlighter for the C-like text the emitter
// produces (dc::EmitDocument::text). Re-lexes the text with a small
// hand-rolled scanner; the EmitDocument token spans/sources are richer
// and a later slice may switch to span-driven highlighting, but this
// keeps the view useful today and works on any C-ish text (headers too).

#include <QSyntaxHighlighter>

class CHeaderHighlighter : public QSyntaxHighlighter {
    Q_OBJECT

public:
    explicit CHeaderHighlighter(QTextDocument* parent = nullptr);

protected:
    void highlightBlock(const QString& text) override;

private:
    enum LexerState { Normal = 0, LineComment = 1, BlockComment = 2 };
};
