#pragma once

// CHeaderHighlighter — QSyntaxHighlighter for the C-like text the emitter
// produces (dc::EmitDocument::text). Two modes:
//   * span-driven (preferred): setTokenSpans() installs the EmitDocument's
//     TokenSpan annotations; each block is formatted straight from the
//     emitter's own token classes (Keyword/Type/Function/Constant/
//     Comment), so highlighting is token-accurate — including insnAddr
//     provenance the lexer cannot see.
//   * lexical fallback: with no spans installed the block is re-lexed
//     with a small hand-rolled scanner; this keeps the view useful for
//     plain C-ish text (headers, ad-hoc documents) that has no EmitDocument.

#include "dc/emit.hpp"

#include <QSyntaxHighlighter>

#include <vector>

class CHeaderHighlighter : public QSyntaxHighlighter {
    Q_OBJECT

public:
    explicit CHeaderHighlighter(QTextDocument* parent = nullptr);

    // Installs (or clears, when empty) the EmitDocument token spans used
    // for span-driven highlighting. Spans use 1-based lines and 0-based
    // BYTE columns into the UTF-8 text; highlightBlock maps them onto
    // QString (UTF-16) indices per line.
    void setTokenSpans(const std::vector<dc::TokenSpan>& spans);

protected:
    void highlightBlock(const QString& text) override;

private:
    enum LexerState { Normal = 0, LineComment = 1, BlockComment = 2 };

    // Span-driven path for one block; returns true when spans_ was
    // non-empty (caller must not run the lexical path).
    bool highlightSpanBlock(const QString& text);

    std::vector<dc::TokenSpan> spans_;
};
