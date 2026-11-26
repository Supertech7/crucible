#include "CHeaderHighlighter.hpp"

#include <QColor>
#include <QFont>
#include <QSet>

namespace {

const QSet<QString>& keywords() {
    static const QSet<QString> k = {
        "auto", "break", "case", "char", "const", "continue", "default",
        "do", "double", "else", "enum", "extern", "float", "for", "goto",
        "if", "inline", "int", "long", "register", "restrict", "return",
        "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
        "union", "unsigned", "void", "volatile", "while",
        "_Bool", "_Complex", "_Imaginary", "_Alignas", "_Alignof",
        "_Atomic", "_Generic", "_Noreturn", "_Static_assert", "_Thread_local",
    };
    return k;
}

bool isIdentStart(QChar c) {
    return c.isLetter() || c == QLatin1Char('_');
}
bool isIdentChar(QChar c) {
    return c.isLetterOrNumber() || c == QLatin1Char('_');
}

}  // namespace

CHeaderHighlighter::CHeaderHighlighter(QTextDocument* parent)
    : QSyntaxHighlighter(parent) {}

void CHeaderHighlighter::highlightBlock(const QString& text) {
    QTextCharFormat fmtNormal;
    QTextCharFormat fmtKeyword;
    fmtKeyword.setForeground(QColor(0x56, 0x9c, 0xd6));   // steel blue
    fmtKeyword.setFontWeight(QFont::Bold);
    QTextCharFormat fmtType;
    fmtType.setForeground(QColor(0x4e, 0xc9, 0xb0));     // teal
    QTextCharFormat fmtFunction;
    fmtFunction.setForeground(QColor(0xd7, 0xba, 0x7d)); // warm tan
    QTextCharFormat fmtConstant;
    fmtConstant.setForeground(QColor(0xb5, 0xce, 0xa8)); // soft green
    QTextCharFormat fmtComment;
    fmtComment.setForeground(QColor(0x6a, 0x99, 0x55));   // olive
    fmtComment.setFontItalic(true);
    QTextCharFormat fmtString;
    fmtString.setForeground(QColor(0xce, 0x91, 0x78));   // rust
    QTextCharFormat fmtPreproc;
    fmtPreproc.setForeground(QColor(0xc5, 0x86, 0xc0));  // purple
    fmtPreproc.setFontWeight(QFont::Bold);

    const int n = text.size();
    int state = currentBlockState();

    // Whole-line preprocessor directives.
    if (state == Normal) {
        int i = 0;
        while (i < n && text[i].isSpace()) ++i;
        if (i < n && text[i] == QLatin1Char('#')) {
            setFormat(0, n, fmtPreproc);
            setCurrentBlockState(Normal);
            return;
        }
    }

    int i = 0;
    while (i < n) {
        const QChar c = text[i];
        const QChar next = i + 1 < n ? text[i + 1] : QChar();

        // Comments (multi-line aware via block state).
        if (state == BlockComment) {
            const int start = i;
            while (i < n && !(text[i] == QLatin1Char('*') &&
                              i + 1 < n && text[i + 1] == QLatin1Char('/'))) {
                ++i;
            }
            setFormat(start, i - start, fmtComment);
            if (i < n) {
                setFormat(i, 2, fmtComment);
                i += 2;
                state = Normal;
            }
            continue;
        }
        if (c == QLatin1Char('/') && next == QLatin1Char('/')) {
            setFormat(i, n - i, fmtComment);
            break;
        }
        if (c == QLatin1Char('/') && next == QLatin1Char('*')) {
            const int start = i;
            i += 2;
            while (i < n && !(text[i] == QLatin1Char('*') &&
                              i + 1 < n && text[i + 1] == QLatin1Char('/'))) {
                ++i;
            }
            if (i < n) {
                setFormat(start, i + 2 - start, fmtComment);
                i += 2;
                state = Normal;
            } else {
                setFormat(start, n - start, fmtComment);
                state = BlockComment;
            }
            continue;
        }

        // String / char literals.
        if (c == QLatin1Char('"') || c == QLatin1Char('\'')) {
            const QChar quote = c;
            const int start = i++;
            while (i < n) {
                if (text[i] == QLatin1Char('\\')) {
                    i += 2;
                    continue;
                }
                if (text[i] == quote) { ++i; break; }
                ++i;
            }
            setFormat(start, i - start, fmtString);
            continue;
        }

        // Numeric literals: 0x.., digits, floats, suffixes.
        if (c.isDigit() ||
            (c == QLatin1Char('.') && i + 1 < n && text[i + 1].isDigit())) {
            const int start = i;
            if (c == QLatin1Char('0') && i + 1 < n &&
                (text[i + 1] == QLatin1Char('x') || text[i + 1] == QLatin1Char('X'))) {
                i += 2;
                while (i < n && (text[i].isLetterOrNumber())) ++i;
            } else {
                while (i < n && (text[i].isLetterOrNumber() ||
                                 text[i] == QLatin1Char('.') ||
                                 text[i] == QLatin1Char('_'))) ++i;
            }
            // Trailing type suffixes (u/l/f combos) are already letters
            // consumed above; an exponent 'e+5' needs the sign handled.
            if (i < n && (text[i] == QLatin1Char('+') || text[i] == QLatin1Char('-')) &&
                i > start && (text[i - 1] == QLatin1Char('e') || text[i - 1] == QLatin1Char('E') ||
                              text[i - 1] == QLatin1Char('p') || text[i - 1] == QLatin1Char('P'))) {
                ++i;
                while (i < n && text[i].isDigit()) ++i;
            }
            setFormat(start, i - start, fmtConstant);
            continue;
        }

        // Identifiers / keywords / types / function calls.
        if (isIdentStart(c)) {
            const int start = i;
            while (i < n && isIdentChar(text[i])) ++i;
            const QString word = text.mid(start, i - start);

            // Function call/definition: identifier followed by '('.
            int j = i;
            while (j < n && text[j].isSpace()) ++j;
            const bool isCall = j < n && text[j] == QLatin1Char('(');

            if (isCall && !keywords().contains(word)) {
                setFormat(start, i - start, fmtFunction);
            } else if (keywords().contains(word)) {
                setFormat(start, i - start, fmtKeyword);
            } else if (word.endsWith(QLatin1String("_t")) ||
                       word == QLatin1String("size_t") ||
                       word == QLatin1String("ptrdiff_t") ||
                       word == QLatin1String("intptr_t") ||
                       word == QLatin1String("uintptr_t")) {
                setFormat(start, i - start, fmtType);
            } else {
                // Everything else stays default text colour.
            }
            continue;
        }

        ++i;
    }

    setCurrentBlockState(state == BlockComment ? BlockComment : Normal);
    // Preserve the line-comment state marker for clarity (unused today).
    Q_UNUSED(state);
}
