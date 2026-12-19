#include "CompareView.hpp"

#include <QColor>
#include <QComboBox>
#include <QFont>
#include <QFontDatabase>
#include <QFontMetricsF>
#include <QGraphicsPathItem>
#include <QGraphicsPolygonItem>
#include <QGraphicsRectItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QGraphicsView>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPointF>
#include <QPolygonF>
#include <QRectF>
#include <QSplitter>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextCharFormat>
#include <QTextDocument>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <queue>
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

QString normTerm(const QString& term) {
    return term.trimmed().toLower();
}

struct RelOffset {
    bool neg = false;
    quint64 mag = 0;
};

RelOffset relOffset(dc::Addr start, dc::Addr entry) {
    if (start >= entry) return {false, start - entry};
    return {true, entry - start};
}

bool sameRelOffset(const RelOffset& a, const RelOffset& b) {
    return a.neg == b.neg && a.mag == b.mag;
}

quint64 relOffsetDist(const RelOffset& a, const RelOffset& b) {
    if (a.neg == b.neg) {
        return (a.mag >= b.mag) ? (a.mag - b.mag) : (b.mag - a.mag);
    }
    const quint64 maxVal = std::numeric_limits<quint64>::max();
    return (a.mag > maxVal - b.mag) ? maxVal : (a.mag + b.mag);
}

int absIntDiff(int a, int b) {
    return (a >= b) ? (a - b) : (b - a);
}

QString fmtAddr(dc::Addr addr) {
    return QStringLiteral("0x%1").arg(addr, 0, 16);
}

QString fmtBlockRef(const WorkspaceController::CfgGraph& g, int idx) {
    if (idx < 0 || idx >= static_cast<int>(g.blocks.size())) {
        return QStringLiteral("?");
    }
    const auto& b = g.blocks[idx];
    if (b.external) {
        return b.term.isEmpty() ? fmtAddr(b.start) : b.term;
    }
    return fmtAddr(b.start);
}

QString fmtEdgeDesc(const QString& kind, const QString& label) {
    const QString k = kind.trimmed();
    const QString l = label.trimmed();
    if (l.isEmpty() || l.compare(k, Qt::CaseInsensitive) == 0) return k;
    if (k.isEmpty()) return l;
    return QStringLiteral("%1 (%2)").arg(k, l);
}

QString buildBlockNote(const WorkspaceController::CfgBlock& lb,
                       const WorkspaceController::CfgBlock& rb,
                       const QString& lt, const QString& rt,
                       bool sameOffset) {
    QStringList parts;
    if (lt != rt) {
        parts.append(QStringLiteral("term %1 -> %2")
                         .arg(lt.isEmpty() ? QStringLiteral("none") : lt,
                              rt.isEmpty() ? QStringLiteral("none") : rt));
    }
    if (lb.insnCount != rb.insnCount) {
        parts.append(QStringLiteral("insns %1 -> %2")
                         .arg(lb.insnCount)
                         .arg(rb.insnCount));
    }
    if (!lb.external && !rb.external && !sameOffset) {
        parts.append(QStringLiteral("shifted"));
    }
    return parts.join(QStringLiteral(", "));
}

QTableWidgetItem* makeCell(const QString& text, const QColor& bg,
                           const QFont* font = nullptr) {
    auto* item = new QTableWidgetItem(text);
    if (bg.isValid()) item->setBackground(bg);
    if (font) item->setFont(*font);
    return item;
}

// ---- side-by-side CFG diff graph rendering helpers ----

struct BlockPalette {
    QColor fill;
    QColor border;
    QColor text;
};

BlockPalette cfgBlockPalette(CompareView::CfgBlockDiff::Kind kind) {
    switch (kind) {
        case CompareView::CfgBlockDiff::Unchanged:
            return {QColor(0xe2, 0xe8, 0xf0), QColor(0x64, 0x74, 0x8b),
                    QColor(0x1e, 0x29, 0x3b)};  // slate
        case CompareView::CfgBlockDiff::Modified:
            return {QColor(0xfe, 0xf3, 0xc7), QColor(0xd9, 0x77, 0x06),
                    QColor(0x78, 0x35, 0x0f)};  // amber
        case CompareView::CfgBlockDiff::Added:
            return {QColor(0xdc, 0xfc, 0xe7), QColor(0x16, 0xa3, 0x4a),
                    QColor(0x14, 0x53, 0x2d)};  // green
        case CompareView::CfgBlockDiff::Removed:
            return {QColor(0xfe, 0xe2, 0xe2), QColor(0xdc, 0x26, 0x26),
                    QColor(0x7f, 0x1d, 0x1d)};  // red
    }
    return {QColor(0xe2, 0xe8, 0xf0), QColor(0x64, 0x74, 0x8b),
            QColor(0x1e, 0x29, 0x3b)};
}

QColor cfgEdgeColor(CompareView::CfgEdgeDiff::Kind kind) {
    switch (kind) {
        case CompareView::CfgEdgeDiff::Unchanged:
            return QColor(0x64, 0x74, 0x8b);  // slate
        case CompareView::CfgEdgeDiff::Changed:
            return QColor(0xd9, 0x77, 0x06);  // amber
        case CompareView::CfgEdgeDiff::Added:
            return QColor(0x16, 0xa3, 0x4a);  // green
        case CompareView::CfgEdgeDiff::Removed:
            return QColor(0xdc, 0x26, 0x26);  // red
    }
    return QColor(0x64, 0x74, 0x8b);
}

QString cfgBlockKindLabel(CompareView::CfgBlockDiff::Kind kind) {
    switch (kind) {
        case CompareView::CfgBlockDiff::Unchanged:
            return QStringLiteral("Unchanged");
        case CompareView::CfgBlockDiff::Modified:
            return QStringLiteral("Modified");
        case CompareView::CfgBlockDiff::Added:
            return QStringLiteral("Added");
        case CompareView::CfgBlockDiff::Removed:
            return QStringLiteral("Removed");
    }
    return QString();
}

// Zoomable/scrollable QGraphicsView for the CFG diff scene.
class CfgDiffGraphicsView : public QGraphicsView {
public:
    explicit CfgDiffGraphicsView(QGraphicsScene* scene,
                                 QWidget* parent = nullptr)
        : QGraphicsView(scene, parent) {
        setRenderHint(QPainter::Antialiasing);
        setDragMode(QGraphicsView::ScrollHandDrag);
        setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
        setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        setMinimumHeight(180);
        setToolTip(QStringLiteral(
            "CFG Diff Graph (drag to pan, Ctrl+wheel to zoom)\n"
            "Slate = matched  |  Amber = modified  |  "
            "Green = added  |  Red = removed"));
    }

protected:
    void wheelEvent(QWheelEvent* event) override {
        if (event->modifiers() & Qt::ControlModifier) {
            const int delta = event->angleDelta().y();
            if (delta != 0) {
                const qreal factor = (delta > 0) ? 1.15 : (1.0 / 1.15);
                const qreal cur = transform().m11();
                const qreal next = std::clamp(cur * factor, 0.25, 4.0);
                if (std::abs(next - cur) > 1e-4) {
                    const qreal apply = next / cur;
                    scale(apply, apply);
                }
            }
            event->accept();
            return;
        }
        QGraphicsView::wheelEvent(event);
    }
};

struct CfgSideLayout {
    QVector<QRectF> rects;
    qreal width = 0.0;
    qreal height = 0.0;
};

constexpr qreal kDiffNodeW = 190.0;
constexpr qreal kDiffNodeH = 54.0;
constexpr qreal kDiffColGap = 28.0;
constexpr qreal kDiffRowGap = 44.0;
constexpr qreal kDiffHeaderH = 30.0;
constexpr qreal kDiffSideGap = 72.0;

CfgSideLayout layoutCfgSide(const WorkspaceController::CfgGraph& g) {
    CfgSideLayout out;
    const qsizetype n = g.blocks.size();
    if (n == 0) return out;

    out.rects.resize(n);

    int entryIdx = 0;
    for (qsizetype i = 0; i < n; ++i) {
        if (g.blocks[i].start == g.entry) {
            entryIdx = static_cast<int>(i);
            break;
        }
    }

    QVector<QVector<int>> adj(n);
    for (const auto& e : g.edges) {
        if (e.from >= 0 && static_cast<qsizetype>(e.from) < n &&
            e.to >= 0 && static_cast<qsizetype>(e.to) < n) {
            adj[e.from].append(e.to);
        }
    }

    QVector<int> rank(n, -1);
    std::queue<int> q;
    rank[entryIdx] = 0;
    q.push(entryIdx);
    int maxRank = 0;
    while (!q.empty()) {
        const int u = q.front();
        q.pop();
        for (int v : adj[u]) {
            if (rank[v] >= 0) continue;
            rank[v] = rank[u] + 1;
            if (rank[v] > maxRank) maxRank = rank[v];
            q.push(v);
        }
    }

    // Place unreachable nodes after the deepest reachable layer.
    int extraRank = maxRank + 1;
    bool hasUnreachable = false;
    for (qsizetype i = 0; i < n; ++i) {
        if (rank[i] < 0) {
            rank[i] = extraRank;
            hasUnreachable = true;
        }
    }
    if (hasUnreachable) maxRank = extraRank;

    std::map<int, QVector<int>> layers;
    for (qsizetype i = 0; i < n; ++i) {
        layers[rank[i]].append(static_cast<int>(i));
    }

    int maxCols = 1;
    for (auto& kv : layers) {
        std::sort(kv.second.begin(), kv.second.end(),
                  [&](int a, int b) {
                      const auto& ba = g.blocks[a];
                      const auto& bb = g.blocks[b];
                      if (ba.external != bb.external) return !ba.external;
                      if (ba.start != bb.start) return ba.start < bb.start;
                      return a < b;
                  });
        maxCols = std::max(maxCols, static_cast<int>(kv.second.size()));
    }

    out.width = static_cast<qreal>(maxCols) * kDiffNodeW +
                static_cast<qreal>(maxCols - 1) * kDiffColGap;
    const int numLayers = maxRank + 1;
    out.height = static_cast<qreal>(numLayers) * kDiffNodeH +
                 static_cast<qreal>(numLayers - 1) * kDiffRowGap;

    for (const auto& kv : layers) {
        const int r = kv.first;
        const auto& nodes = kv.second;
        const int count = static_cast<int>(nodes.size());
        const qreal layerW = static_cast<qreal>(count) * kDiffNodeW +
                             static_cast<qreal>(count - 1) * kDiffColGap;
        const qreal startX = (out.width - layerW) * 0.5;
        const qreal y = static_cast<qreal>(r) * (kDiffNodeH + kDiffRowGap);
        for (int c = 0; c < count; ++c) {
            const qreal x =
                startX + static_cast<qreal>(c) * (kDiffNodeW + kDiffColGap);
            out.rects[nodes[c]] = QRectF(x, y, kDiffNodeW, kDiffNodeH);
        }
    }
    return out;
}

void drawDiffArrow(QGraphicsScene* scene, const QPointF& tip,
                   const QPointF& dir, const QColor& color) {
    const double len = std::hypot(dir.x(), dir.y());
    if (len < 1e-6) return;
    const QPointF d = dir / len;
    const QPointF n(-d.y(), d.x());
    QPolygonF tri;
    tri << tip
        << tip - d * 9.0 + n * 4.0
        << tip - d * 9.0 - n * 4.0;
    auto* arrow = scene->addPolygon(tri, QPen(Qt::NoPen), QBrush(color));
    arrow->setZValue(1.5);
}

void drawCfgSide(QGraphicsScene* scene, const QString& headerText,
                 qreal originX, const WorkspaceController::CfgGraph& g,
                 const CfgSideLayout& layout,
                 const QVector<CompareView::CfgBlockDiff::Kind>& blockKinds,
                 const QVector<CompareView::CfgEdgeDiff::Kind>& edgeKinds,
                 const QFont& monoFont) {
    QFont headerFont = monoFont;
    headerFont.setBold(true);
    auto* hdr = scene->addSimpleText(headerText, headerFont);
    hdr->setBrush(QColor(0x33, 0x41, 0x55));
    hdr->setPos(originX, 0.0);

    const qreal topY = kDiffHeaderH;
    const qsizetype n = g.blocks.size();
    if (n == 0) {
        auto* emptyText =
            scene->addSimpleText(QStringLiteral("(empty CFG)"), monoFont);
        emptyText->setBrush(QColor(0x64, 0x74, 0x8b));
        emptyText->setPos(originX, topY + 12.0);
        return;
    }

    QFont labelFont = monoFont;
    if (labelFont.pointSizeF() > 1.5) {
        labelFont.setPointSizeF(std::max(6.0, labelFont.pointSizeF() - 1.5));
    }
    const QFontMetricsF labelFm(labelFont);

    // Draw edges first so nodes sit cleanly on top.
    for (qsizetype i = 0; i < g.edges.size(); ++i) {
        const auto& e = g.edges[i];
        if (e.from < 0 || static_cast<qsizetype>(e.from) >= n ||
            e.to < 0 || static_cast<qsizetype>(e.to) >= n) {
            continue;
        }
        const QRectF rFrom = layout.rects[e.from].translated(originX, topY);
        const QRectF rTo = layout.rects[e.to].translated(originX, topY);
        const CompareView::CfgEdgeDiff::Kind ek =
            (i < edgeKinds.size()) ? edgeKinds[i]
                                   : CompareView::CfgEdgeDiff::Unchanged;
        const QColor color = cfgEdgeColor(ek);
        QPen pen(color, (ek == CompareView::CfgEdgeDiff::Unchanged) ? 1.5 : 2.1);
        if (ek == CompareView::CfgEdgeDiff::Removed) {
            pen.setStyle(Qt::DashLine);
        }

        QPainterPath path;
        QPointF tip;
        QPointF dir;
        QPointF mid;

        if (e.from == e.to) {
            const QPointF p1(rFrom.right(), rFrom.top() + rFrom.height() * 0.3);
            const QPointF p2(rFrom.right(), rFrom.bottom() - rFrom.height() * 0.3);
            const QPointF c1(p1.x() + 38.0, p1.y() - 12.0);
            const QPointF c2(p2.x() + 38.0, p2.y() + 12.0);
            path.moveTo(p1);
            path.cubicTo(c1, c2, p2);
            tip = p2;
            dir = p2 - c2;
            mid = QPointF(p1.x() + 30.0, rFrom.center().y());
        } else if (rTo.top() >= rFrom.bottom() - 1.0) {
            const QPointF p1(rFrom.center().x(), rFrom.bottom());
            const QPointF p2(rTo.center().x(), rTo.top());
            const qreal dy = std::max(24.0, (p2.y() - p1.y()) * 0.48);
            const QPointF c1(p1.x(), p1.y() + dy);
            const QPointF c2(p2.x(), p2.y() - dy);
            path.moveTo(p1);
            path.cubicTo(c1, c2, p2);
            tip = p2;
            dir = p2 - c2;
            mid = path.pointAtPercent(0.5);
        } else {
            // Back-edge or cross-edge: curve slightly to the right to avoid overlapping nodes.
            const QPointF p1(rFrom.right(), rFrom.center().y());
            const QPointF p2(rTo.right(), rTo.center().y());
            const qreal offsetX = 28.0 + static_cast<qreal>(i % 3) * 14.0;
            const QPointF c1(std::max(p1.x(), p2.x()) + offsetX, p1.y());
            const QPointF c2(std::max(p1.x(), p2.x()) + offsetX, p2.y());
            path.moveTo(p1);
            path.cubicTo(c1, c2, p2);
            tip = p2;
            dir = p2 - c2;
            mid = path.pointAtPercent(0.5);
        }

        auto* pathItem = scene->addPath(path, pen);
        pathItem->setZValue(1.0);
        drawDiffArrow(scene, tip, dir, color);

        const QString desc = fmtEdgeDesc(e.kind, e.label);
        if (!desc.isEmpty()) {
            const QString clipped = labelFm.elidedText(desc, Qt::ElideRight, 96.0);
            auto* textItem = scene->addSimpleText(clipped, labelFont);
            const QRectF br = textItem->boundingRect();
            const QRectF pillRect(mid.x() - br.width() * 0.5 - 3.0,
                                  mid.y() - br.height() * 0.5 - 1.0,
                                  br.width() + 6.0, br.height() + 2.0);
            auto* pill = scene->addRect(
                pillRect, QPen(Qt::NoPen), QBrush(QColor(255, 255, 255, 220)));
            pill->setZValue(2.0);
            textItem->setBrush(color.darker(115));
            textItem->setPos(pillRect.left() + 3.0, pillRect.top() + 1.0);
            textItem->setZValue(2.5);
        }
    }

    // Draw block nodes.
    const QFontMetricsF monoFm(monoFont);
    for (qsizetype i = 0; i < n; ++i) {
        const auto& b = g.blocks[i];
        const QRectF rect = layout.rects[i].translated(originX, topY);
        const CompareView::CfgBlockDiff::Kind bk =
            (i < blockKinds.size()) ? blockKinds[i]
                                    : CompareView::CfgBlockDiff::Unchanged;
        const BlockPalette pal = cfgBlockPalette(bk);

        QPainterPath boxPath;
        boxPath.addRoundedRect(rect, 6.0, 6.0);
        QPen borderPen(pal.border,
                       (bk == CompareView::CfgBlockDiff::Unchanged) ? 1.4 : 2.2);
        auto* box = scene->addPath(boxPath, borderPen, QBrush(pal.fill));
        box->setZValue(3.0);

        const QString title =
            b.external ? QStringLiteral("ext %1").arg(fmtAddr(b.start))
                       : fmtAddr(b.start);
        const QString detail = QStringLiteral("%1 insns | %2")
                                   .arg(b.insnCount)
                                   .arg(b.term.isEmpty()
                                            ? QStringLiteral("none")
                                            : b.term);
        const QString tip =
            QStringLiteral("%1 — %2\n%3")
                .arg(cfgBlockKindLabel(bk), title, detail);
        box->setToolTip(tip);

        const qreal maxTextW = rect.width() - 16.0;
        QFont titleFont = monoFont;
        titleFont.setBold(true);
        const QFontMetricsF titleFm(titleFont);
        auto* t1 = scene->addSimpleText(
            titleFm.elidedText(title, Qt::ElideRight, maxTextW), titleFont);
        t1->setBrush(pal.text);
        t1->setPos(rect.left() + 8.0, rect.top() + 8.0);
        t1->setZValue(4.0);
        t1->setToolTip(tip);

        auto* t2 = scene->addSimpleText(
            monoFm.elidedText(detail, Qt::ElideRight, maxTextW), monoFont);
        t2->setBrush(pal.text);
        t2->setPos(rect.left() + 8.0, rect.top() + 28.0);
        t2->setZValue(4.0);
        t2->setToolTip(tip);
    }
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
    modeCombo_->addItem(QStringLiteral("CFG diff"));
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

    cfgPanel_ = new QWidget(stack_);
    auto* cfgLayout = new QVBoxLayout(cfgPanel_);
    cfgLayout->setContentsMargins(0, 0, 0, 0);
    cfgSummaryLabel_ = new QLabel(cfgPanel_);
    cfgSummaryLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    cfgLayout->addWidget(cfgSummaryLabel_);

    auto* cfgSplitter = new QSplitter(Qt::Vertical, cfgPanel_);
    cfgGraphScene_ = new QGraphicsScene(cfgPanel_);
    cfgGraphView_ = new CfgDiffGraphicsView(cfgGraphScene_, cfgSplitter);

    cfgBlocksTable_ = new QTableWidget(0, 8, cfgSplitter);
    cfgBlocksTable_->setHorizontalHeaderLabels({
        QStringLiteral("Status"),
        QStringLiteral("Left Block"),
        QStringLiteral("Left Insns"),
        QStringLiteral("Left Term"),
        QStringLiteral("Right Block"),
        QStringLiteral("Right Insns"),
        QStringLiteral("Right Term"),
        QStringLiteral("Note"),
    });
    cfgBlocksTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    cfgBlocksTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    cfgBlocksTable_->setAlternatingRowColors(false);
    cfgBlocksTable_->horizontalHeader()->setStretchLastSection(true);

    cfgEdgesTable_ = new QTableWidget(0, 5, cfgSplitter);
    cfgEdgesTable_->setHorizontalHeaderLabels({
        QStringLiteral("Status"),
        QStringLiteral("Left Edge"),
        QStringLiteral("Left Kind / Label"),
        QStringLiteral("Right Edge"),
        QStringLiteral("Right Kind / Label"),
    });
    cfgEdgesTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    cfgEdgesTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    cfgEdgesTable_->setAlternatingRowColors(false);
    cfgEdgesTable_->horizontalHeader()->setStretchLastSection(true);

    cfgSplitter->addWidget(cfgGraphView_);
    cfgSplitter->addWidget(cfgBlocksTable_);
    cfgSplitter->addWidget(cfgEdgesTable_);
    cfgSplitter->setStretchFactor(0, 4);
    cfgSplitter->setStretchFactor(1, 2);
    cfgSplitter->setStretchFactor(2, 2);
    cfgLayout->addWidget(cfgSplitter, 1);
    stack_->addWidget(cfgPanel_);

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
    cfgDiff_ = {};
    differing_ = 0;
    serial_ = 0;
    titleLabelA_->clear();
    titleLabelB_->clear();
    statsLabel_->clear();
    paneA_->clear();
    paneB_->clear();
    unifiedPane_->clear();
    cfgSummaryLabel_->clear();
    if (cfgGraphScene_) cfgGraphScene_->clear();
    if (cfgGraphView_) cfgGraphView_->resetTransform();
    cfgBlocksTable_->setRowCount(0);
    cfgEdgesTable_->setRowCount(0);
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

void CompareView::showCfgDiff(const WorkspaceController::CfgGraph& left,
                              const WorkspaceController::CfgGraph& right) {
    cfgDiff_ = diffCfgGraphs(left, right);
    titleA_ = left.name.isEmpty() ? fmtAddr(left.entry) : left.name;
    titleB_ = right.name.isEmpty() ? fmtAddr(right.entry) : right.name;
    titleLabelA_->setText(QStringLiteral("A: %1").arg(titleA_));
    titleLabelB_->setText(QStringLiteral("B: %1").arg(titleB_));
    statsLabel_->setText(
        QStringLiteral("blocks +%1/-%2/~%3, edges +%4/-%5/~%6")
            .arg(cfgDiff_.addedBlocks)
            .arg(cfgDiff_.removedBlocks)
            .arg(cfgDiff_.modifiedBlocks)
            .arg(cfgDiff_.addedEdges)
            .arg(cfgDiff_.removedEdges)
            .arg(cfgDiff_.changedEdges));
    renderCfgDiff(left, right);
    modeCombo_->setCurrentIndex(2);
    stack_->setCurrentIndex(2);
}

void CompareView::renderCfgDiff(const WorkspaceController::CfgGraph& left,
                                const WorkspaceController::CfgGraph& right) {
    const QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    cfgSummaryLabel_->setText(
        QStringLiteral(
            "Blocks: %1 unchanged, %2 modified, %3 added, %4 removed  |  "
            "Edges: %5 unchanged, %6 changed, %7 added, %8 removed")
            .arg(cfgDiff_.unchangedBlocks)
            .arg(cfgDiff_.modifiedBlocks)
            .arg(cfgDiff_.addedBlocks)
            .arg(cfgDiff_.removedBlocks)
            .arg(cfgDiff_.unchangedEdges)
            .arg(cfgDiff_.changedEdges)
            .arg(cfgDiff_.addedEdges)
            .arg(cfgDiff_.removedEdges));

    cfgBlocksTable_->setRowCount(static_cast<int>(cfgDiff_.blocks.size()));
    for (qsizetype i = 0; i < cfgDiff_.blocks.size(); ++i) {
        const auto& bd = cfgDiff_.blocks[i];
        QString status;
        QColor bg;
        switch (bd.kind) {
            case CfgBlockDiff::Unchanged:
                status = QStringLiteral("Unchanged");
                break;
            case CfgBlockDiff::Modified:
                status = QStringLiteral("Modified");
                bg = kChangedBgA;
                break;
            case CfgBlockDiff::Added:
                status = QStringLiteral("Added");
                bg = kAddedBg;
                break;
            case CfgBlockDiff::Removed:
                status = QStringLiteral("Removed");
                bg = kRemovedBg;
                break;
        }
        const bool hasL = bd.leftIndex >= 0;
        const bool hasR = bd.rightIndex >= 0;
        const int row = static_cast<int>(i);
        cfgBlocksTable_->setItem(row, 0, makeCell(status, bg));
        cfgBlocksTable_->setItem(
            row, 1,
            makeCell(hasL ? (bd.external ? QStringLiteral("ext %1").arg(fmtAddr(bd.leftStart))
                                         : fmtAddr(bd.leftStart))
                          : QString(),
                     bg, &mono));
        cfgBlocksTable_->setItem(
            row, 2,
            makeCell(hasL ? QString::number(bd.leftInsnCount) : QString(), bg));
        cfgBlocksTable_->setItem(row, 3, makeCell(bd.leftTerm, bg, &mono));
        cfgBlocksTable_->setItem(
            row, 4,
            makeCell(hasR ? (bd.external ? QStringLiteral("ext %1").arg(fmtAddr(bd.rightStart))
                                         : fmtAddr(bd.rightStart))
                          : QString(),
                     bg, &mono));
        cfgBlocksTable_->setItem(
            row, 5,
            makeCell(hasR ? QString::number(bd.rightInsnCount) : QString(), bg));
        cfgBlocksTable_->setItem(row, 6, makeCell(bd.rightTerm, bg, &mono));
        cfgBlocksTable_->setItem(row, 7, makeCell(bd.note, bg));
    }
    cfgBlocksTable_->resizeColumnsToContents();

    cfgEdgesTable_->setRowCount(static_cast<int>(cfgDiff_.edges.size()));
    for (qsizetype i = 0; i < cfgDiff_.edges.size(); ++i) {
        const auto& ed = cfgDiff_.edges[i];
        QString status;
        QColor bg;
        switch (ed.kind) {
            case CfgEdgeDiff::Unchanged:
                status = QStringLiteral("Unchanged");
                break;
            case CfgEdgeDiff::Changed:
                status = QStringLiteral("Changed");
                bg = kChangedBgA;
                break;
            case CfgEdgeDiff::Added:
                status = QStringLiteral("Added");
                bg = kAddedBg;
                break;
            case CfgEdgeDiff::Removed:
                status = QStringLiteral("Removed");
                bg = kRemovedBg;
                break;
        }
        const bool hasL = ed.leftFrom >= 0 && ed.leftTo >= 0;
        const bool hasR = ed.rightFrom >= 0 && ed.rightTo >= 0;
        const QString lEdge =
            hasL ? QStringLiteral("%1 -> %2")
                       .arg(fmtBlockRef(left, ed.leftFrom),
                            fmtBlockRef(left, ed.leftTo))
                 : QString();
        const QString rEdge =
            hasR ? QStringLiteral("%1 -> %2")
                       .arg(fmtBlockRef(right, ed.rightFrom),
                            fmtBlockRef(right, ed.rightTo))
                 : QString();
        const int row = static_cast<int>(i);
        cfgEdgesTable_->setItem(row, 0, makeCell(status, bg));
        cfgEdgesTable_->setItem(row, 1, makeCell(lEdge, bg, &mono));
        cfgEdgesTable_->setItem(
            row, 2,
            makeCell(hasL ? fmtEdgeDesc(ed.leftKind, ed.leftLabel) : QString(),
                     bg, &mono));
        cfgEdgesTable_->setItem(row, 3, makeCell(rEdge, bg, &mono));
        cfgEdgesTable_->setItem(
            row, 4,
            makeCell(hasR ? fmtEdgeDesc(ed.rightKind, ed.rightLabel) : QString(),
                     bg, &mono));
    }
    cfgEdgesTable_->resizeColumnsToContents();

    // Render color-coded side-by-side CFG diff graph.
    if (cfgGraphScene_ && cfgGraphView_) {
        cfgGraphScene_->clear();
        cfgGraphView_->resetTransform();

        if (left.blocks.isEmpty() && right.blocks.isEmpty()) {
            auto* msg = cfgGraphScene_->addSimpleText(
                QStringLiteral("No CFG blocks to compare"), mono);
            msg->setBrush(QColor(0x64, 0x74, 0x8b));
            cfgGraphScene_->setSceneRect(
                cfgGraphScene_->itemsBoundingRect().adjusted(-24, -24, 24, 24));
            return;
        }

        QVector<CfgBlockDiff::Kind> leftBlockKinds(left.blocks.size(),
                                                   CfgBlockDiff::Unchanged);
        QVector<CfgBlockDiff::Kind> rightBlockKinds(right.blocks.size(),
                                                    CfgBlockDiff::Unchanged);
        for (const auto& bd : cfgDiff_.blocks) {
            if (bd.leftIndex >= 0 &&
                static_cast<qsizetype>(bd.leftIndex) < leftBlockKinds.size()) {
                leftBlockKinds[bd.leftIndex] = bd.kind;
            }
            if (bd.rightIndex >= 0 &&
                static_cast<qsizetype>(bd.rightIndex) < rightBlockKinds.size()) {
                rightBlockKinds[bd.rightIndex] = bd.kind;
            }
        }

        QVector<CfgEdgeDiff::Kind> leftEdgeKinds(left.edges.size(),
                                                 CfgEdgeDiff::Unchanged);
        QVector<CfgEdgeDiff::Kind> rightEdgeKinds(right.edges.size(),
                                                  CfgEdgeDiff::Unchanged);
        QVector<char> leftEdgeUsed(left.edges.size(), 0);
        QVector<char> rightEdgeUsed(right.edges.size(), 0);
        for (const auto& ed : cfgDiff_.edges) {
            if (ed.leftFrom >= 0 && ed.leftTo >= 0) {
                for (qsizetype i = 0; i < left.edges.size(); ++i) {
                    if (leftEdgeUsed[i]) continue;
                    const auto& le = left.edges[i];
                    if (le.from == ed.leftFrom && le.to == ed.leftTo &&
                        le.kind == ed.leftKind && le.label == ed.leftLabel) {
                        leftEdgeKinds[i] = ed.kind;
                        leftEdgeUsed[i] = 1;
                        break;
                    }
                }
            }
            if (ed.rightFrom >= 0 && ed.rightTo >= 0) {
                for (qsizetype i = 0; i < right.edges.size(); ++i) {
                    if (rightEdgeUsed[i]) continue;
                    const auto& re = right.edges[i];
                    if (re.from == ed.rightFrom && re.to == ed.rightTo &&
                        re.kind == ed.rightKind && re.label == ed.rightLabel) {
                        rightEdgeKinds[i] = ed.kind;
                        rightEdgeUsed[i] = 1;
                        break;
                    }
                }
            }
        }

        const CfgSideLayout leftLayout = layoutCfgSide(left);
        const CfgSideLayout rightLayout = layoutCfgSide(right);
        const qreal leftSpan = std::max<qreal>(leftLayout.width, 220.0);
        const qreal rightOriginX = leftSpan + kDiffSideGap;
        const qreal totalH =
            std::max<qreal>(leftLayout.height, rightLayout.height) +
            kDiffHeaderH;

        drawCfgSide(cfgGraphScene_, QStringLiteral("A: %1").arg(titleA_), 0.0,
                    left, leftLayout, leftBlockKinds, leftEdgeKinds, mono);

        // Subtle vertical divider between Left and Right graphs.
        const qreal dividerX = leftSpan + kDiffSideGap * 0.5;
        QPen dividerPen(QColor(0xcb, 0xd5, 0xe1), 1.5, Qt::DashLine);
        cfgGraphScene_->addLine(dividerX, 0.0, dividerX, totalH, dividerPen);

        drawCfgSide(cfgGraphScene_, QStringLiteral("B: %1").arg(titleB_),
                    rightOriginX, right, rightLayout, rightBlockKinds,
                    rightEdgeKinds, mono);

        cfgGraphScene_->setSceneRect(
            cfgGraphScene_->itemsBoundingRect().adjusted(-24, -24, 24, 24));
    }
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

CompareView::CfgDiffResult CompareView::diffCfgGraphs(
    const WorkspaceController::CfgGraph& left,
    const WorkspaceController::CfgGraph& right) {
    CfgDiffResult res;
    res.leftName = left.name;
    res.rightName = right.name;

    const qsizetype nL = left.blocks.size();
    const qsizetype nR = right.blocks.size();

    QVector<QString> lTerms(nL), rTerms(nR);
    QVector<RelOffset> lOffsets(nL), rOffsets(nR);
    for (qsizetype i = 0; i < nL; ++i) {
        lTerms[i] = normTerm(left.blocks[i].term);
        lOffsets[i] = relOffset(left.blocks[i].start, left.entry);
    }
    for (qsizetype j = 0; j < nR; ++j) {
        rTerms[j] = normTerm(right.blocks[j].term);
        rOffsets[j] = relOffset(right.blocks[j].start, right.entry);
    }

    QVector<int> lToR(nL, -1);
    QVector<int> rToL(nR, -1);
    QVector<CfgBlockDiff::Kind> lKind(nL, CfgBlockDiff::Removed);

    auto bind = [&](qsizetype li, qsizetype rj, CfgBlockDiff::Kind kind) {
        lToR[li] = static_cast<int>(rj);
        rToL[rj] = static_cast<int>(li);
        lKind[li] = kind;
    };

    // Pass 1: external pseudo-nodes matched by normalized term + start
    // (or start alone when non-zero and term differs).
    for (qsizetype i = 0; i < nL; ++i) {
        if (!left.blocks[i].external) continue;
        for (qsizetype j = 0; j < nR; ++j) {
            if (rToL[j] >= 0 || !right.blocks[j].external) continue;
            if (lTerms[i] == rTerms[j] &&
                left.blocks[i].start == right.blocks[j].start) {
                bind(i, j, CfgBlockDiff::Unchanged);
                break;
            }
        }
    }
    for (qsizetype i = 0; i < nL; ++i) {
        if (lToR[i] >= 0 || !left.blocks[i].external) continue;
        for (qsizetype j = 0; j < nR; ++j) {
            if (rToL[j] >= 0 || !right.blocks[j].external) continue;
            if (!lTerms[i].isEmpty() && lTerms[i] == rTerms[j]) {
                bind(i, j, CfgBlockDiff::Unchanged);
                break;
            }
        }
    }

    // Pass 2: exact internal match (same term, insnCount, entry offset).
    for (qsizetype i = 0; i < nL; ++i) {
        if (lToR[i] >= 0 || left.blocks[i].external) continue;
        for (qsizetype j = 0; j < nR; ++j) {
            if (rToL[j] >= 0 || right.blocks[j].external) continue;
            if (lTerms[i] == rTerms[j] &&
                left.blocks[i].insnCount == right.blocks[j].insnCount &&
                sameRelOffset(lOffsets[i], rOffsets[j])) {
                bind(i, j, CfgBlockDiff::Unchanged);
                break;
            }
        }
    }

    // Pass 3: shifted internal match (same term & insnCount, closest offset).
    for (qsizetype i = 0; i < nL; ++i) {
        if (lToR[i] >= 0 || left.blocks[i].external) continue;
        qsizetype bestJ = -1;
        quint64 bestDist = std::numeric_limits<quint64>::max();
        for (qsizetype j = 0; j < nR; ++j) {
            if (rToL[j] >= 0 || right.blocks[j].external) continue;
            if (lTerms[i] != rTerms[j] ||
                left.blocks[i].insnCount != right.blocks[j].insnCount) {
                continue;
            }
            const quint64 dist = relOffsetDist(lOffsets[i], rOffsets[j]);
            if (bestJ < 0 || dist < bestDist) {
                bestJ = j;
                bestDist = dist;
            }
        }
        if (bestJ >= 0) bind(i, bestJ, CfgBlockDiff::Unchanged);
    }

    // Pass 4: modified internal match by normalized term + closest insnCount/offset.
    for (qsizetype i = 0; i < nL; ++i) {
        if (lToR[i] >= 0 || left.blocks[i].external) continue;
        qsizetype bestJ = -1;
        int bestInsnDiff = std::numeric_limits<int>::max();
        quint64 bestDist = std::numeric_limits<quint64>::max();
        for (qsizetype j = 0; j < nR; ++j) {
            if (rToL[j] >= 0 || right.blocks[j].external) continue;
            if (lTerms[i] != rTerms[j]) continue;
            const int insnDiff =
                absIntDiff(left.blocks[i].insnCount, right.blocks[j].insnCount);
            const quint64 dist = relOffsetDist(lOffsets[i], rOffsets[j]);
            if (bestJ < 0 || insnDiff < bestInsnDiff ||
                (insnDiff == bestInsnDiff && dist < bestDist)) {
                bestJ = j;
                bestInsnDiff = insnDiff;
                bestDist = dist;
            }
        }
        if (bestJ >= 0) bind(i, bestJ, CfgBlockDiff::Modified);
    }

    // Pass 5: modified internal match by identical entry-relative offset
    // (captures blocks whose terminator changed in place).
    for (qsizetype i = 0; i < nL; ++i) {
        if (lToR[i] >= 0 || left.blocks[i].external) continue;
        for (qsizetype j = 0; j < nR; ++j) {
            if (rToL[j] >= 0 || right.blocks[j].external) continue;
            if (sameRelOffset(lOffsets[i], rOffsets[j])) {
                bind(i, j, CfgBlockDiff::Modified);
                break;
            }
        }
    }

    // Collect block diff rows.
    res.blocks.reserve(nL + nR);
    for (qsizetype i = 0; i < nL; ++i) {
        const auto& lb = left.blocks[i];
        CfgBlockDiff d;
        d.leftIndex = static_cast<int>(i);
        d.leftStart = lb.start;
        d.leftEnd = lb.end;
        d.leftInsnCount = lb.insnCount;
        d.leftTerm = lb.term;
        d.external = lb.external;

        if (lToR[i] >= 0) {
            const qsizetype rj = lToR[i];
            const auto& rb = right.blocks[rj];
            d.kind = lKind[i];
            d.rightIndex = static_cast<int>(rj);
            d.rightStart = rb.start;
            d.rightEnd = rb.end;
            d.rightInsnCount = rb.insnCount;
            d.rightTerm = rb.term;
            d.note = buildBlockNote(lb, rb, lTerms[i], rTerms[rj],
                                    sameRelOffset(lOffsets[i], rOffsets[rj]));
            if (d.kind == CfgBlockDiff::Unchanged) {
                ++res.unchangedBlocks;
            } else {
                ++res.modifiedBlocks;
            }
        } else {
            d.kind = CfgBlockDiff::Removed;
            ++res.removedBlocks;
        }
        res.blocks.append(d);
    }
    for (qsizetype j = 0; j < nR; ++j) {
        if (rToL[j] >= 0) continue;
        const auto& rb = right.blocks[j];
        CfgBlockDiff d;
        d.kind = CfgBlockDiff::Added;
        d.rightIndex = static_cast<int>(j);
        d.rightStart = rb.start;
        d.rightEnd = rb.end;
        d.rightInsnCount = rb.insnCount;
        d.rightTerm = rb.term;
        d.external = rb.external;
        res.blocks.append(d);
        ++res.addedBlocks;
    }

    std::sort(res.blocks.begin(), res.blocks.end(),
              [](const CfgBlockDiff& a, const CfgBlockDiff& b) {
                  if (a.external != b.external) return !a.external;
                  const dc::Addr addrA =
                      (a.leftIndex >= 0) ? a.leftStart : a.rightStart;
                  const dc::Addr addrB =
                      (b.leftIndex >= 0) ? b.leftStart : b.rightStart;
                  if (addrA != addrB) return addrA < addrB;
                  if (a.rightStart != b.rightStart) {
                      return a.rightStart < b.rightStart;
                  }
                  return static_cast<int>(a.kind) < static_cast<int>(b.kind);
              });

    // Edge diffing across matched block endpoints.
    const qsizetype eL = left.edges.size();
    const qsizetype eR = right.edges.size();
    QVector<char> rightEdgeUsed(eR, 0);
    res.edges.reserve(eL + eR);

    auto validIdx = [](int idx, qsizetype n) {
        return idx >= 0 && static_cast<qsizetype>(idx) < n;
    };

    for (qsizetype i = 0; i < eL; ++i) {
        const auto& le = left.edges[i];
        CfgEdgeDiff ed;
        ed.leftFrom = le.from;
        ed.leftTo = le.to;
        ed.leftKind = le.kind;
        ed.leftLabel = le.label;

        const int mappedFrom =
            validIdx(le.from, nL) ? lToR[le.from] : -1;
        const int mappedTo =
            validIdx(le.to, nL) ? lToR[le.to] : -1;

        qsizetype matchJ = -1;
        if (mappedFrom >= 0 && mappedTo >= 0) {
            // Prefer exact kind+label match when parallel edges exist.
            const QString lk = le.kind.trimmed().toLower();
            const QString ll = le.label.trimmed().toLower();
            for (qsizetype j = 0; j < eR; ++j) {
                if (rightEdgeUsed[j]) continue;
                const auto& re = right.edges[j];
                if (re.from != mappedFrom || re.to != mappedTo) continue;
                if (re.kind.trimmed().toLower() == lk &&
                    re.label.trimmed().toLower() == ll) {
                    matchJ = j;
                    break;
                }
                if (matchJ < 0) matchJ = j;
            }
        }

        if (matchJ >= 0) {
            rightEdgeUsed[matchJ] = 1;
            const auto& re = right.edges[matchJ];
            ed.rightFrom = re.from;
            ed.rightTo = re.to;
            ed.rightKind = re.kind;
            ed.rightLabel = re.label;
            const bool exact =
                (le.kind.trimmed().toLower() == re.kind.trimmed().toLower()) &&
                (le.label.trimmed().toLower() == re.label.trimmed().toLower());
            ed.kind = exact ? CfgEdgeDiff::Unchanged : CfgEdgeDiff::Changed;
            if (exact) {
                ++res.unchangedEdges;
            } else {
                ++res.changedEdges;
            }
        } else {
            ed.kind = CfgEdgeDiff::Removed;
            ++res.removedEdges;
        }
        res.edges.append(ed);
    }

    for (qsizetype j = 0; j < eR; ++j) {
        if (rightEdgeUsed[j]) continue;
        const auto& re = right.edges[j];
        CfgEdgeDiff ed;
        ed.kind = CfgEdgeDiff::Added;
        ed.rightFrom = re.from;
        ed.rightTo = re.to;
        ed.rightKind = re.kind;
        ed.rightLabel = re.label;
        res.edges.append(ed);
        ++res.addedEdges;
    }

    return res;
}
