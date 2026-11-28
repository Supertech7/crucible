#include "CompareView.hpp"

#include <QColor>
#include <QComboBox>
#include <QFont>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QLabel>
#include <QSplitter>
#include <QStackedWidget>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextCharFormat>
#include <QTextDocument>
#include <QTextEdit>
#include <QVBoxLayout>

#include <algorithm>
#include <cstdint>
#include <vector>

namespace {

// Line-diff tints. Deliberately pale so they read on both light and
// dark palettes without a theme query.
const QColor kRemovedBg(255, 205, 205);   // A-only / old side of a change
const QColor kAddedBg(205, 255, 205);     // B-only / new side of a change
const QColor kChangedBgA(255, 224, 178);  // warm tint for Changed left
const QColor kChangedBgB(214, 240, 255);  // cool tint for Changed right

QString docText(const std::optional<dc::EmitDocument>& doc,
                const QString& error) {
    if (doc) return QString::fromUtf8(doc->text.c_str());
    return QStringLiteral("// decompile failed: %1").arg(error);
}

}  // namespace

CompareView::CompareView(QWidget* parent) : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(4, 4, 4, 4);

    // Header: per-side titles + diff stats + mode switch.
    auto* header = new QHBoxLayout;
    titleLabelA_ = new QLabel(this);
    titleLabelA_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    titleLabelB_ = new QLabel(this);
    titleLabelB_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    statsLabel_ = new QLabel(this);
    modeCombo_ = new QComboBox(this);
    modeCombo_->addItem(QStringLiteral("Side by side"));
    modeCombo_->addItem(QStringLiteral("Unified diff"));
    header->addWidget(titleLabelA_, 1);
    header->addWidget(titleLabelB_, 1);
    header->addWidget(statsLabel_);
    header->addWidget(modeCombo_);
    layout->addLayout(header);

    stack_ = new QStackedWidget(this);

    auto* splitter = new QSplitter(Qt::Horizontal, stack_);
    paneA_ = new QTextEdit(splitter);
    paneB_ = new QTextEdit(splitter);
    for (QTextEdit* p : {paneA_, paneB_}) {
        p->setReadOnly(true);
        p->setLineWrapMode(QTextEdit::NoWrap);
        p->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    }
    splitter->addWidget(paneA_);
    splitter->addWidget(paneB_);
    splitter->setStretchFactor(0, 1);
    splitter->setStretchFactor(1, 1);
    stack_->addWidget(splitter);

    unifiedPane_ = new QTextEdit(stack_);
    unifiedPane_->setReadOnly(true);
    unifiedPane_->setLineWrapMode(QTextEdit::NoWrap);
    unifiedPane_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    stack_->addWidget(unifiedPane_);

    layout->addWidget(stack_, 1);

    connect(modeCombo_, &QComboBox::currentIndexChanged,
            this, &CompareView::onModeChanged);

    clearComparison();
}

void CompareView::setController(WorkspaceController* controller) {
    controller_ = controller;
    if (!controller_) return;
    connect(controller_, &WorkspaceController::compareFinished, this,
            &CompareView::onCompareFinished);
}

void CompareView::compare(dc::Addr a, dc::Addr b) {
    reqA_ = a;
    reqB_ = b;
    if (controller_) controller_->requestCompare(a, b);
    statsLabel_->setText(QStringLiteral("comparing 0x%1 vs 0x%2…")
                             .arg(a, 0, 16)
                             .arg(b, 0, 16));
}

void CompareView::clearComparison() {
    reqA_ = reqB_ = 0;
    addrA_ = addrB_ = 0;
    titleA_.clear();
    titleB_.clear();
    rows_.clear();
    leftLines_.clear();
    rightLines_.clear();
    differing_ = 0;
    serial_ = 0;
    titleLabelA_->clear();
    titleLabelB_->clear();
    statsLabel_->clear();
    paneA_->clear();
    paneB_->clear();
    unifiedPane_->clear();
}

QString CompareView::sideTitle(dc::Addr addr) const {
    QString name;
    if (controller_) {
        for (const auto& f : controller_->functions()) {
            if (f.addr == addr) {
                name = f.name;
                break;
            }
        }
    }
    return name.isEmpty() ? QStringLiteral("0x%1").arg(addr, 0, 16)
                          : QStringLiteral("%1 @ 0x%2")
                                .arg(name)
                                .arg(addr, 0, 16);
}

void CompareView::onCompareFinished(
    dc::Addr a, dc::Addr b,
    const std::optional<dc::EmitDocument>& docA,
    const std::optional<dc::EmitDocument>& docB,
    const QString& errorA, const QString& errorB) {
    if (a != reqA_ || b != reqB_) return;  // stale pair
    addrA_ = a;
    addrB_ = b;
    present(sideTitle(a), sideTitle(b), docText(docA, errorA),
            docText(docB, errorB));
}

void CompareView::showDocuments(
    const QString& titleA, const std::optional<dc::EmitDocument>& docA,
    const QString& errorA, const QString& titleB,
    const std::optional<dc::EmitDocument>& docB, const QString& errorB) {
    addrA_ = addrB_ = 0;  // cross-image pair: no single-controller addrs
    present(titleA, titleB, docText(docA, errorA),
            docText(docB, errorB));
}

void CompareView::present(const QString& titleA, const QString& titleB,
                          const QString& textA, const QString& textB) {
    titleA_ = titleA;
    titleB_ = titleB;
    titleLabelA_->setText(QStringLiteral("A: %1").arg(titleA_));
    titleLabelB_->setText(QStringLiteral("B: %1").arg(titleB_));

    rows_ = diffRows(textA, textB);

    leftLines_.clear();
    rightLines_.clear();
    leftLines_.reserve(rows_.size());
    rightLines_.reserve(rows_.size());
    differing_ = 0;
    for (const auto& r : rows_) {
        leftLines_.append(r.left);
        rightLines_.append(r.right);
        if (r.kind != DiffRow::Same) ++differing_;
    }
    ++serial_;

    statsLabel_->setText(QStringLiteral("%1 rows, %2 differing")
                             .arg(rows_.size())
                             .arg(differing_));
    renderRows();
}

void CompareView::renderRows() {
    // Side-by-side panes: every row occupies one line in BOTH panes
    // (empty text for the missing side) so line numbers stay aligned.
    QVector<int> kindA(rows_.size(), 0), kindB(rows_.size(), 0);
    for (int i = 0; i < rows_.size(); ++i) {
        switch (rows_[i].kind) {
            case DiffRow::Changed:
                kindA[i] = 3;  // changed-old tint
                kindB[i] = 4;  // changed-new tint
                break;
            case DiffRow::OnlyA:
                kindA[i] = 1;
                break;
            case DiffRow::OnlyB:
                kindB[i] = 2;
                break;
            case DiffRow::Same:
                break;
        }
    }
    fillPane(paneA_, leftLines_, kindA);
    fillPane(paneB_, rightLines_, kindB);

    // Unified view: fold to `context` lines around each change.
    constexpr int kContext = 3;
    const int n = rows_.size();
    QVector<char> show(n, 0);
    for (int i = 0; i < n; ++i) {
        if (rows_[i].kind == DiffRow::Same) continue;
        const int lo = std::max(0, i - kContext);
        const int hi = std::min(n - 1, i + kContext);
        for (int j = lo; j <= hi; ++j) show[j] = 1;
    }
    QStringList lines;
    QVector<int> kinds;
    bool lastShown = false;
    for (int i = 0; i < n; ++i) {
        if (!show[i]) {
            lastShown = false;
            continue;
        }
        if (!lastShown && i > 0) {
            lines.append(QStringLiteral("…"));
            kinds.append(0);
        }
        lastShown = true;
        const auto& r = rows_[i];
        switch (r.kind) {
            case DiffRow::Same:
                lines.append(QLatin1String("  ") + r.left);
                kinds.append(0);
                break;
            case DiffRow::Changed:
                lines.append(QLatin1String("- ") + r.left);
                kinds.append(1);
                lines.append(QLatin1String("+ ") + r.right);
                kinds.append(2);
                break;
            case DiffRow::OnlyA:
                lines.append(QLatin1String("- ") + r.left);
                kinds.append(1);
                break;
            case DiffRow::OnlyB:
                lines.append(QLatin1String("+ ") + r.right);
                kinds.append(2);
                break;
        }
    }
    fillPane(unifiedPane_, lines, kinds);
}

void CompareView::onModeChanged(int index) {
    stack_->setCurrentIndex(index);
}

void CompareView::fillPane(QTextEdit* pane, const QStringList& lines,
                           const QVector<int>& kinds) {
    pane->setPlainText(lines.join(QLatin1Char('\n')));
    QTextDocument* doc = pane->document();
    const int blocks = qMin<int>(lines.size(), doc->blockCount());
    for (int i = 0; i < blocks; ++i) {
        const int kind = kinds.value(i, 0);
        if (kind == 0) continue;
        QTextBlock blk = doc->findBlockByNumber(i);
        if (!blk.isValid()) break;
        QTextCharFormat fmt;
        switch (kind) {
            case 1: fmt.setBackground(kRemovedBg); break;
            case 2: fmt.setBackground(kAddedBg); break;
            case 3: fmt.setBackground(kChangedBgA); break;
            case 4: fmt.setBackground(kChangedBgB); break;
        }
        QTextCursor cur(doc);
        cur.setPosition(blk.position());
        cur.setPosition(blk.position() + blk.length(),
                        QTextCursor::KeepAnchor);
        cur.mergeCharFormat(fmt);
    }
}

// ---- pure diff helpers ----------------------------------------------------

QVector<CompareView::DiffRow> CompareView::diffRows(const QString& a,
                                                    const QString& b) {
    const QStringList la = a.split(QLatin1Char('\n'));
    const QStringList lb = b.split(QLatin1Char('\n'));
    const int n = la.size();
    const int m = lb.size();

    // Op stream folded into aligned rows below.
    struct Op {
        char kind;
        int ai, bi;  // line indices (one is -1)
    };
    QVector<Op> seq;
    seq.reserve(n + m);

    const quint64 cells = static_cast<quint64>(n + 1) * (m + 1);
    if (cells <= 4000000) {
        std::vector<std::uint32_t> dp(cells, 0);
        const int w = m + 1;
        for (int i = n - 1; i >= 0; --i) {
            for (int j = m - 1; j >= 0; --j) {
                if (la[i] == lb[j]) {
                    dp[i * w + j] = dp[(i + 1) * w + (j + 1)] + 1;
                } else {
                    dp[i * w + j] = std::max(dp[(i + 1) * w + j],
                                             dp[i * w + (j + 1)]);
                }
            }
        }
        int i = 0, j = 0;
        while (i < n && j < m) {
            if (la[i] == lb[j]) {
                seq.append({0, i, j});
                ++i;
                ++j;
            } else if (dp[(i + 1) * w + j] >= dp[i * w + (j + 1)]) {
                seq.append({1, i, -1});
                ++i;
            } else {
                seq.append({2, -1, j});
                ++j;
            }
        }
        while (i < n) seq.append({1, i++, -1});
        while (j < m) seq.append({2, -1, j++});
    } else {
        // Coarse fallback: trim identical head/tail, mark the middle
        // as one delete+insert run.
        int pre = 0;
        while (pre < n && pre < m && la[pre] == lb[pre]) ++pre;
        int suf = 0;
        while (suf < n - pre && suf < m - pre &&
               la[n - 1 - suf] == lb[m - 1 - suf])
            ++suf;
        for (int i = 0; i < pre; ++i) seq.append({0, i, i});
        for (int i = pre; i < n - suf; ++i) seq.append({1, i, -1});
        for (int j = pre; j < m - suf; ++j) seq.append({2, -1, j});
        for (int k = 0; k < suf; ++k)
            seq.append({0, n - suf + k, m - suf + k});
    }

    // Fold the op stream into aligned rows: a maximal run of
    // non-keep ops becomes Changed pairs (zip del/ins) plus OnlyA /
    // OnlyB leftovers.
    QVector<DiffRow> rows;
    rows.reserve(seq.size());
    size_t p = 0;
    while (p < seq.size()) {
        if (seq[p].kind == 0) {
            rows.append({DiffRow::Same, la[seq[p].ai], lb[seq[p].bi]});
            ++p;
            continue;
        }
        // Collect the whole change run.
        QStringList dels, inss;
        while (p < seq.size() && seq[p].kind != 0) {
            if (seq[p].kind == 1) dels.append(la[seq[p].ai]);
            else inss.append(lb[seq[p].bi]);
            ++p;
        }
        const int pairs = std::min(dels.size(), inss.size());
        for (int k = 0; k < pairs; ++k)
            rows.append({DiffRow::Changed, dels[k], inss[k]});
        for (int k = pairs; k < dels.size(); ++k)
            rows.append({DiffRow::OnlyA, dels[k], QString()});
        for (int k = pairs; k < inss.size(); ++k)
            rows.append({DiffRow::OnlyB, QString(), inss[k]});
    }
    return rows;
}

QString CompareView::unifiedDiff(const QString& a, const QString& b,
                                 int context) {
    const auto rows = diffRows(a, b);
    const int n = rows.size();
    QVector<char> show(n, 0);
    for (int i = 0; i < n; ++i) {
        if (rows[i].kind == DiffRow::Same) continue;
        const int lo = std::max(0, i - context);
        const int hi = std::min(n - 1, i + context);
        for (int j = lo; j <= hi; ++j) show[j] = 1;
    }
    QStringList out;
    bool lastShown = false;
    for (int i = 0; i < n; ++i) {
        if (!show[i]) {
            lastShown = false;
            continue;
        }
        if (!lastShown && i > 0) out.append(QStringLiteral("…"));
        lastShown = true;
        const auto& r = rows[i];
        switch (r.kind) {
            case DiffRow::Same:
                out.append(QLatin1String("  ") + r.left);
                break;
            case DiffRow::Changed:
                out.append(QLatin1String("- ") + r.left);
                out.append(QLatin1String("+ ") + r.right);
                break;
            case DiffRow::OnlyA:
                out.append(QLatin1String("- ") + r.left);
                break;
            case DiffRow::OnlyB:
                out.append(QLatin1String("+ ") + r.right);
                break;
        }
    }
    return out.join(QLatin1Char('\n'));
}
