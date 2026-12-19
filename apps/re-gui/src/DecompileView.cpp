#include "DecompileView.hpp"

#include "CHeaderHighlighter.hpp"
#include "DecompileSearchBar.hpp"
#include "WorkspaceController.hpp"

#include <QClipboard>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFont>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGuiApplication>
#include <QInputDialog>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QTextBlock>
#include <QTextCursor>
#include <QToolTip>
#include <QVBoxLayout>

namespace {
// Match collection cap: enough for any realistic decompiled function
// while bounding the extra-selection rebuild cost.
constexpr int kMaxSearchMatches = 5000;
// Extra selections beyond this stay counted but unhighlighted — a
// pathological "e;" query must not stall the GUI.
constexpr int kMaxHighlightSelections = 3000;

bool parseIntLiteral(const QString& raw, quint64* uval, qint64* sval) {
    QString s = raw.trimmed();
    if (s.isEmpty()) return false;

    bool negative = false;
    if (s.startsWith(QLatin1Char('-'))) {
        negative = true;
        s = s.mid(1).trimmed();
    } else if (s.startsWith(QLatin1Char('+'))) {
        s = s.mid(1).trimmed();
    }
    if (s.isEmpty()) return false;

    static const QRegularExpression kSuffixRe(
        QStringLiteral("([uU][lL]{0,2}|[lL]{1,2}[uU]?)$"));
    s.remove(kSuffixRe);
    if (s.isEmpty()) return false;

    int base = 10;
    if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) {
        base = 16;
        s = s.mid(2);
    } else if (s.startsWith(QLatin1String("0b"), Qt::CaseInsensitive)) {
        base = 2;
        s = s.mid(2);
    } else if (s.size() > 1 && s.startsWith(QLatin1Char('0')) &&
               !s.contains(QLatin1Char('.'))) {
        base = 8;
        s = s.mid(1);
    }
    if (s.isEmpty()) return false;

    bool ok = false;
    const quint64 mag = s.toULongLong(&ok, base);
    if (!ok) return false;

    if (negative) {
        const quint64 neg = 0ULL - mag;
        if (uval) *uval = neg;
        if (sval) *sval = static_cast<qint64>(neg);
    } else {
        if (uval) *uval = mag;
        if (sval) *sval = static_cast<qint64>(mag);
    }
    return true;
}

QString formatCharLiteral(quint64 uval) {
    if (uval > 0x7FULL) return QString();
    const char c = static_cast<char>(uval);
    switch (c) {
        case '\0': return QStringLiteral("'\\0'");
        case '\n': return QStringLiteral("'\\n'");
        case '\r': return QStringLiteral("'\\r'");
        case '\t': return QStringLiteral("'\\t'");
        case '\\': return QStringLiteral("'\\\\'");
        case '\'': return QStringLiteral("'\\''");
        default:
            if (uval >= 0x20ULL && uval <= 0x7EULL) {
                return QStringLiteral("'%1'").arg(QChar::fromLatin1(c));
            }
            return QString();
    }
}

bool validateAndBuildTypeDecl(const QString& kind, const QString& rawName,
                              const QString& rawBody, QString* outDecl,
                              QString* outError) {
    static const QRegularExpression kIdentRe(
        QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$"));
    static const QRegularExpression kEnumLineRe(
        QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*(\\s*=\\s*[^,;]+)?$"));
    static const QRegularExpression kWsRe(QStringLiteral("\\s+"));

    const QString name = rawName.trimmed();
    if (!kIdentRe.match(name).hasMatch()) {
        if (outError) {
            *outError = QStringLiteral(
                "Type name must be a valid C identifier.");
        }
        return false;
    }

    const QStringList rawLines = rawBody.split(QLatin1Char('\n'));
    QStringList bodyLines;
    const bool isEnum = (kind == QLatin1String("enum"));

    for (const QString& rawLine : rawLines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1String("//"))) continue;

        if (isEnum) {
            QString item = line;
            if (item.endsWith(QLatin1Char(','))) item.chop(1);
            item = item.trimmed();
            if (!kEnumLineRe.match(item).hasMatch()) {
                if (outError) {
                    *outError = QStringLiteral(
                                    "Invalid enum entry: '%1'")
                                    .arg(line);
                }
                return false;
            }
            bodyLines.append(item);
        } else {
            if (!line.endsWith(QLatin1Char(';'))) {
                if (outError) {
                    *outError = QStringLiteral(
                                    "Struct field must end with ';': '%1'")
                                    .arg(line);
                }
                return false;
            }
            const QString withoutSemi = line.left(line.size() - 1).trimmed();
            if (withoutSemi.split(kWsRe, Qt::SkipEmptyParts).size() < 2) {
                if (outError) {
                    *outError = QStringLiteral(
                                    "Struct field needs type and name: '%1'")
                                    .arg(line);
                }
                return false;
            }
            bodyLines.append(line);
        }
    }

    if (bodyLines.isEmpty()) {
        if (outError) {
            *outError = isEnum
                            ? QStringLiteral("Enter at least one enum entry.")
                            : QStringLiteral(
                                  "Enter at least one struct field.");
        }
        return false;
    }

    QString decl = QStringLiteral("%1 %2 {\n").arg(kind, name);
    for (int i = 0; i < bodyLines.size(); ++i) {
        const QString suffix =
            (isEnum && i + 1 < bodyLines.size()) ? QStringLiteral(",")
                                                 : QString();
        decl += QStringLiteral("    %1%2\n").arg(bodyLines[i], suffix);
    }
    decl += QStringLiteral("};");

    if (outDecl) *outDecl = decl;
    return true;
}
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

    // Retype & struct/enum quick-editor actions (via existing
    // WorkspaceController APIs).
    const dc::Addr funcAddr = activeFunctionAddr();
    const dc::Addr retypeTarget = tokenAddr != 0 ? tokenAddr : funcAddr;
    if (controller_ && controller_->hasImage() && retypeTarget != 0) {
        if (!menu.isEmpty()) menu.addSeparator();
        menu.addAction(
            QStringLiteral("Retype / Set Signature\u2026"), this,
            [this, retypeTarget] { promptRetypeFunction(retypeTarget); });
        menu.addAction(
            QStringLiteral("Add Struct / Enum Definition\u2026"), this,
            [this, retypeTarget] { promptAddTypeDefinition(retypeTarget); });
    }

    // Constant formatter helper on a selected/under-cursor integer literal.
    quint64 constUVal = 0;
    qint64 constSVal = 0;
    const QString constCandidate = findQuery;
    if (!constCandidate.isEmpty() &&
        parseIntLiteral(constCandidate, &constUVal, &constSVal)) {
        if (!menu.isEmpty()) menu.addSeparator();
        const QString hexStr = QStringLiteral("0x%1").arg(constUVal, 0, 16);
        const QString decSignedStr = QString::number(constSVal);
        const QString decUnsignedStr = QString::number(constUVal);
        const QString charStr = formatCharLiteral(constUVal);

        QMenu* fmtMenu = menu.addMenu(
            QStringLiteral("Format Constant (%1)").arg(findText));
        const auto copyToClipboard = [](const QString& text) {
            if (QClipboard* cb = QGuiApplication::clipboard()) {
                cb->setText(text);
            }
        };
        fmtMenu->addAction(
            QStringLiteral("Hex: %1 (copy)").arg(hexStr), this,
            [copyToClipboard, hexStr] { copyToClipboard(hexStr); });
        fmtMenu->addAction(
            QStringLiteral("Dec (signed): %1 (copy)").arg(decSignedStr), this,
            [copyToClipboard, decSignedStr] {
                copyToClipboard(decSignedStr);
            });
        fmtMenu->addAction(
            QStringLiteral("Dec (unsigned): %1 (copy)").arg(decUnsignedStr),
            this, [copyToClipboard, decUnsignedStr] {
                copyToClipboard(decUnsignedStr);
            });
        if (!charStr.isEmpty()) {
            fmtMenu->addAction(
                QStringLiteral("Char: %1 (copy)").arg(charStr), this,
                [copyToClipboard, charStr] { copyToClipboard(charStr); });
        }
        fmtMenu->addSeparator();
        const QPoint tipPos = event->globalPos();
        QString summary = QStringLiteral("Hex: %1\nDec (signed): %2\n"
                                         "Dec (unsigned): %3")
                              .arg(hexStr, decSignedStr, decUnsignedStr);
        if (!charStr.isEmpty()) {
            summary += QStringLiteral("\nChar: %1").arg(charStr);
        }
        fmtMenu->addAction(
            QStringLiteral("Show All Interpretations"), this,
            [this, tipPos, summary] {
                QToolTip::showText(tipPos, summary, this);
            });
    }

    if (menu.isEmpty()) return;

    QAction* picked = menu.exec(event->globalPos());
    if (picked == findAct && !findQuery.isEmpty()) {
        findAll(findQuery);
        showSearchBar();
    }
}

dc::Addr DecompileView::activeFunctionAddr() const {
    if (!controller_ || !controller_->hasImage()) return 0;
    const QString t = title_.trimmed();
    if (t.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) {
        bool ok = false;
        const quint64 raw = t.toULongLong(&ok, 16);
        if (ok && raw != 0) {
            const dc::Addr entry = controller_->functionEntryFor(raw);
            return entry != 0 ? entry : static_cast<dc::Addr>(raw);
        }
    }
    return 0;
}

void DecompileView::promptRetypeFunction(dc::Addr addr) {
    if (!controller_ || !controller_->hasImage() || addr == 0) return;
    const dc::Addr entry = controller_->functionEntryFor(addr);
    const dc::Addr target = entry != 0 ? entry : addr;

    bool ok = false;
    const QString spec = QInputDialog::getText(
        this, QStringLiteral("Retype / Set Function Signature"),
        QStringLiteral("Signature for function at 0x%1\n"
                       "(void | TYPE | TYPE(param, ...) | void(...); "
                       "empty or 'auto' clears):")
            .arg(target, 0, 16),
        QLineEdit::Normal, controller_->signatureOverrideFor(target), &ok);
    if (!ok) return;

    QString error;
    if (!controller_->setSignatureOverride(target, spec, &error)) {
        QMessageBox::warning(
            this, QStringLiteral("Signature Rejected"),
            error.isEmpty() ? QStringLiteral("Invalid signature specification.")
                            : error);
        return;
    }
    controller_->requestDecompile(target);
}

void DecompileView::promptAddTypeDefinition(dc::Addr addr) {
    if (!controller_ || !controller_->hasImage() || addr == 0) return;
    const dc::Addr entry = controller_->functionEntryFor(addr);
    const dc::Addr target = entry != 0 ? entry : addr;

    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("Add Struct / Enum Definition"));
    dlg.resize(460, 320);

    auto* layout = new QVBoxLayout(&dlg);
    auto* form = new QFormLayout();

    auto* kindBox = new QComboBox(&dlg);
    kindBox->addItems({QStringLiteral("struct"), QStringLiteral("enum")});
    auto* nameEdit = new QLineEdit(&dlg);
    nameEdit->setPlaceholderText(QStringLiteral("e.g. PacketHeader"));

    form->addRow(QStringLiteral("Kind:"), kindBox);
    form->addRow(QStringLiteral("Name:"), nameEdit);
    layout->addLayout(form);

    auto* fieldsEdit = new QPlainTextEdit(&dlg);
    fieldsEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    fieldsEdit->setPlaceholderText(
        QStringLiteral("uint32_t offset;\nuint16_t flags;\nconst char* name;"));
    layout->addWidget(new QLabel(QStringLiteral("Fields / Entries:"), &dlg));
    layout->addWidget(fieldsEdit, 1);

    connect(kindBox, &QComboBox::currentTextChanged, &dlg,
            [fieldsEdit](const QString& kind) {
                if (kind == QLatin1String("enum")) {
                    fieldsEdit->setPlaceholderText(
                        QStringLiteral("STATE_IDLE = 0,\nSTATE_ACTIVE = 1"));
                } else {
                    fieldsEdit->setPlaceholderText(QStringLiteral(
                        "uint32_t offset;\nuint16_t flags;\nconst char* name;"));
                }
            });

    auto* note = new QLabel(
        QStringLiteral("Persisted as a session 'pre' comment at 0x%1.")
            .arg(target, 0, 16),
        &dlg);
    note->setWordWrap(true);
    layout->addWidget(note);

    auto* errorLabel = new QLabel(&dlg);
    errorLabel->setStyleSheet(QStringLiteral("color: #c0392b;"));
    errorLabel->setWordWrap(true);
    errorLabel->hide();
    layout->addWidget(errorLabel);

    auto* buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    QString formattedDecl;
    connect(buttons, &QDialogButtonBox::accepted, &dlg, [&] {
        QString validationError;
        if (!validateAndBuildTypeDecl(kindBox->currentText(), nameEdit->text(),
                                      fieldsEdit->toPlainText(), &formattedDecl,
                                      &validationError)) {
            errorLabel->setText(validationError);
            errorLabel->show();
            return;
        }
        dlg.accept();
    });

    if (dlg.exec() != QDialog::Accepted) return;

    QString err;
    if (!controller_->addComment(target, QStringLiteral("pre"), formattedDecl,
                                 &err)) {
        QMessageBox::warning(
            this, QStringLiteral("Could Not Save Definition"),
            err.isEmpty()
                ? QStringLiteral("Session comment database is not ready yet.")
                : err);
        return;
    }
    QMessageBox::information(
        this, QStringLiteral("Type Definition Saved"),
        QStringLiteral("Saved at 0x%1 as a session 'pre' comment:\n\n%2")
            .arg(target, 0, 16)
            .arg(formattedDecl));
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
