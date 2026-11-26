#pragma once

// DecompileView — renders dc::EmitDocument::text with CHeaderHighlighter.
// Scaffold-level: plain-text document, no folding/links/rename hotkeys
// yet. Later slices consume EmitDocument::spans/sources for token-accurate
// highlighting and insnAddr ↔ disassembly sync.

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
};
