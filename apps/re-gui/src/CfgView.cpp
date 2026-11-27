#include "CfgView.hpp"

#include <QFontDatabase>
#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QGraphicsPolygonItem>
#include <QGraphicsRectItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPolygonF>
#include <QtMath>

#include <algorithm>
#include <map>
#include <queue>
#include <set>
#include <tuple>
#include <vector>

namespace {

constexpr double kNodeW = 180.0;
constexpr double kNodeH = 56.0;
constexpr double kColGap = 90.0;
constexpr double kRowGap = 26.0;

QColor edgeColor(const QString& kind) {
    if (kind == QLatin1String("call")) return QColor(0x1f, 0x6f, 0xeb);
    if (kind == QLatin1String("branch")) return QColor(0x88, 0x88, 0x88);
    if (kind == QLatin1String("jump")) return QColor(0x55, 0x55, 0x55);
    return QColor(0xbb, 0xbb, 0xbb);  // fall
}

// Small filled arrowhead at `tip`, pointing along `dir`.
QGraphicsPolygonItem* makeArrow(const QPointF& tip, const QPointF& dir,
                                QGraphicsItem* parent) {
    const double len = std::hypot(dir.x(), dir.y());
    if (len < 1e-6) return nullptr;
    const QPointF d = dir / len;
    const QPointF n(-d.y(), d.x());
    QPolygonF tri;
    tri << tip
        << tip - d * 11.0 + n * 4.5
        << tip - d * 11.0 - n * 4.5;
    auto* arrow = new QGraphicsPolygonItem(tri, parent);
    arrow->setBrush(QColor(0x44, 0x44, 0x44));
    arrow->setPen(Qt::NoPen);
    return arrow;
}

}  // namespace

CfgView::CfgView(QWidget* parent) : QGraphicsView(parent) {
    scene_ = new QGraphicsScene(this);
    setScene(scene_);
    setRenderHint(QPainter::Antialiasing);
    setDragMode(ScrollHandDrag);
    setTransformationAnchor(AnchorViewCenter);
    showMessage(QStringLiteral("No function selected"));
}

void CfgView::setController(WorkspaceController* controller) {
    controller_ = controller;
    if (controller_) {
        connect(controller_, &WorkspaceController::cfgFinished, this,
                &CfgView::onCfgFinished);
    }
}

void CfgView::clearGraph() {
    funcAddr_ = 0;
    nodeRange_.clear();
    edgeCount_ = 0;
    richLabelCount_ = 0;
    scene_->clear();
    showMessage(QStringLiteral("No function selected"));
}

void CfgView::setFunction(dc::Addr addr) {
    funcAddr_ = addr;
    if (!controller_ || addr == 0) {
        clearGraph();
        return;
    }
    // Async buildFunction on the controller's worker pool; the result
    // is applied in onCfgFinished (stale responses are dropped there
    // and inside the controller's latest-request tag).
    scene_->clear();
    nodeRange_.clear();
    edgeCount_ = 0;
    richLabelCount_ = 0;
    showMessage(QStringLiteral("Building CFG…"));
    controller_->requestCfg(addr);
}

void CfgView::onCfgFinished(dc::Addr addr,
                            const WorkspaceController::CfgGraph& g) {
    // Stale: a newer setFunction (or clearGraph) superseded this query.
    if (addr != funcAddr_) return;
    if (!g.ok) {
        scene_->clear();
        nodeRange_.clear();
        edgeCount_ = 0;
        richLabelCount_ = 0;
        showMessage(QStringLiteral("CFG unavailable: %1").arg(g.error));
        return;
    }
    buildGraph(g);
}

void CfgView::showMessage(const QString& text) {
    auto* item = new QGraphicsSimpleTextItem(text);
    item->setBrush(QColor(0x88, 0x88, 0x88));
    const QRectF br = item->boundingRect();
    item->setPos(-br.width() / 2.0, -br.height() / 2.0);
    scene_->addItem(item);
}

void CfgView::buildGraph(const WorkspaceController::CfgGraph& g) {
    scene_->clear();
    nodeRange_.clear();
    edgeCount_ = 0;
    richLabelCount_ = 0;

    const int n = g.blocks.size();
    if (n == 0) {
        showMessage(QStringLiteral("Empty CFG"));
        return;
    }
    edgeCount_ = g.edges.size();
    for (const auto& e : g.edges)
        if (!e.label.isEmpty() && e.label != e.kind) ++richLabelCount_;
    nodeRange_.reserve(n);
    for (const auto& b : g.blocks)
        nodeRange_.append({b.start, b.end});

    // Adjacency.
    std::vector<std::vector<int>> succ(n);
    for (const auto& e : g.edges) {
        if (e.from >= 0 && e.from < n && e.to >= 0 && e.to < n)
            succ[e.from].push_back(e.to);
    }

    // ---- back edges via iterative DFS (three colors) ----
    std::set<std::pair<int, int>> backEdges;
    {
        std::vector<char> color(n, 0);  // 0 white, 1 gray, 2 black
        struct Frame {
            int v;
            size_t i;
        };
        for (int s = 0; s < n; ++s) {
            if (color[s] != 0) continue;
            color[s] = 1;
            std::vector<Frame> stack{{s, 0}};
            while (!stack.empty()) {
                Frame& f = stack.back();
                if (f.i == succ[f.v].size()) {
                    color[f.v] = 2;
                    stack.pop_back();
                    continue;
                }
                const int w = succ[f.v][f.i++];
                if (color[w] == 1) {
                    backEdges.insert({f.v, w});
                } else if (color[w] == 0) {
                    color[w] = 1;
                    stack.push_back({w, 0});
                }
            }
        }
    }

    // ---- longest-path layering over the DAG (back edges removed) ----
    // Kahn topo order, then rank[v] = max(rank[pred] + 1).
    std::vector<int> rank(n, -1);
    {
        std::vector<int> indeg(n, 0);
        for (int u = 0; u < n; ++u)
            for (int v : succ[u])
                if (!backEdges.count({u, v})) ++indeg[v];
        std::queue<int> q;
        for (int i = 0; i < n; ++i)
            if (indeg[i] == 0) q.push(i);
        std::vector<int> order;
        order.reserve(n);
        while (!q.empty()) {
            const int u = q.front();
            q.pop();
            order.push_back(u);
            for (int v : succ[u]) {
                if (backEdges.count({u, v})) continue;
                if (--indeg[v] == 0) q.push(v);
            }
        }
        // Any leftovers sit in edge-cycles the DFS missed; append them.
        for (int i = 0; i < n; ++i)
            if (indeg[i] > 0) order.push_back(i);

        int entryIdx = 0;
        for (int i = 0; i < n; ++i)
            if (g.blocks[i].start == g.entry) { entryIdx = i; break; }
        rank[entryIdx] = 0;
        for (int u : order) {
            if (rank[u] < 0) continue;
            for (int v : succ[u]) {
                if (backEdges.count({u, v})) continue;
                rank[v] = std::max(rank[v], rank[u] + 1);
            }
        }
    }

    // Columns: rank, with unreached nodes in an extra right column.
    int maxRank = 0;
    for (int r : rank) maxRank = std::max(maxRank, r);
    std::map<int, std::vector<int>> cols;
    for (int i = 0; i < n; ++i) {
        const int col = rank[i] >= 0 ? rank[i] : maxRank + 1;
        cols[col].push_back(i);
    }
    for (auto& kv : cols) {
        std::sort(kv.second.begin(), kv.second.end(),
                  [&](int a, int b) {
                      return g.blocks[a].start < g.blocks[b].start;
                  });
    }

    // Geometry: node rects centered per column.
    const int maxRows =
        std::max_element(cols.begin(), cols.end(),
                         [](const auto& a, const auto& b) {
                             return a.second.size() < b.second.size();
                         })
            ->second.size();
    std::vector<QRectF> rects(n);
    double sceneW = 0, sceneH = 0;
    for (const auto& kv : cols) {
        const double x = kv.first * (kNodeW + kColGap);
        const int rows = static_cast<int>(kv.second.size());
        const double yOff =
            (static_cast<double>(maxRows - rows) / 2.0) *
            (kNodeH + kRowGap);
        for (int r = 0; r < rows; ++r) {
            const int idx = kv.second[r];
            const double y = yOff + r * (kNodeH + kRowGap);
            rects[idx] = QRectF(x, y, kNodeW, kNodeH);
        }
        sceneW = std::max(sceneW, x + kNodeW);
        sceneH = std::max(sceneH, yOff + rows * kNodeH +
                                    (rows - 1) * kRowGap);
    }
    scene_->setSceneRect(-40, -40, sceneW + 80, sceneH + 80);

    // ---- edges (behind nodes) ----
    for (const auto& e : g.edges) {
        if (e.from < 0 || e.from >= n || e.to < 0 || e.to >= n) continue;
        const QRectF& a = rects[e.from];
        const QRectF& b = rects[e.to];
        const QColor col = edgeColor(e.kind);

        QPainterPath path;
        QPointF arrowDir;
        QPointF tip;
        const int colA = rank[e.from] >= 0 ? rank[e.from] : maxRank + 1;
        const int colB = rank[e.to] >= 0 ? rank[e.to] : maxRank + 1;
        if (colB > colA) {
            // Forward/lateral: right edge -> left edge.
            const QPointF p1(a.right(), a.center().y());
            const QPointF p2(b.left(), b.center().y());
            path.moveTo(p1);
            path.lineTo(p2);
            arrowDir = p2 - p1;
            tip = p2;
        } else {
            // Back edge or same column: bottom -> top, bulging down.
            const QPointF p1(a.center().x(), a.bottom());
            const QPointF p2(b.center().x(), b.top());
            const QPointF c1 = p1 + QPointF(0, 70);
            const QPointF c2 = p2 + QPointF(0, 70);
            path.moveTo(p1);
            path.cubicTo(c1, c2, p2);
            arrowDir = p2 - c2;
            tip = p2;
        }
        auto* edge = new QGraphicsPathItem(path);
        QPen pen(col);
        pen.setWidthF(1.4);
        if (backEdges.count({e.from, e.to})) pen.setStyle(Qt::DashLine);
        edge->setPen(pen);
        edge->setZValue(0);
        scene_->addItem(edge);
        makeArrow(tip, arrowDir, edge);  // child of the edge item

        // Edge caption at the path midpoint (child of the edge item,
        // so it inherits the edge's scene transform = identity).
        // "fall" edges stay unlabeled — the default successor needs no
        // caption and labeling them doubles the text clutter.
        if (!e.label.isEmpty() && e.label != QLatin1String("fall")) {
            auto* lbl = new QGraphicsSimpleTextItem(e.label, edge);
            QFont lf =
                QFontDatabase::systemFont(QFontDatabase::FixedFont);
            lf.setPointSizeF(lf.pointSizeF() * 0.8);
            lbl->setFont(lf);
            lbl->setBrush(col);
            const QPointF mid = path.pointAtPercent(0.5);
            const QRectF lb = lbl->boundingRect();
            lbl->setPos(mid.x() - lb.width() / 2.0 - lb.x(),
                        mid.y() - lb.height() / 2.0 - lb.y());
        }
    }

    // ---- nodes ----
    const QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    for (int i = 0; i < n; ++i) {
        const auto& blk = g.blocks[i];
        const QRectF r = rects[i];

        auto* group = new QGraphicsItemGroup;
        auto* box = new QGraphicsRectItem(0, 0, kNodeW, kNodeH);
        box->setBrush(QColor(0xf7, 0xf7, 0xf7));
        QPen pen(QColor(0x66, 0x66, 0x66));
        if (blk.external) {
            pen.setStyle(Qt::DashLine);
            pen.setColor(QColor(0x99, 0x99, 0x99));
        } else if (blk.start == g.entry) {
            pen.setColor(QColor(0x2e, 0x8b, 0x57));
            pen.setWidthF(2.0);
        }
        box->setPen(pen);
        box->setPos(r.topLeft());
        group->addToGroup(box);

        // The "+N more" aggregate (start==0, external) gets a text
        // header instead of a bogus 0x0 address.
        const bool aggregate = blk.external && blk.start == 0;
        auto* addrItem = new QGraphicsSimpleTextItem(
            aggregate ? QStringLiteral("external")
                      : QStringLiteral("0x%1").arg(blk.start, 0, 16));
        addrItem->setBrush(QColor(0x1a, 0x1a, 0x1a));
        addrItem->setFont(mono);
        addrItem->setPos(r.left() + 8, r.top() + 7);
        group->addToGroup(addrItem);

        QString sub;
        if (blk.external) {
            sub = aggregate ? blk.term : QStringLiteral("call target");
        } else {
            sub = QStringLiteral("%1 insn%2 · %3")
                      .arg(blk.insnCount)
                      .arg(blk.insnCount == 1 ? QString() : QStringLiteral("s"))
                      .arg(blk.term);
        }
        auto* subItem = new QGraphicsSimpleTextItem(sub);
        subItem->setBrush(QColor(0x55, 0x55, 0x55));
        subItem->setFont(mono);
        subItem->setPos(r.left() + 8, r.top() + 30);
        group->addToGroup(subItem);

        group->setToolTip(aggregate
                              ? QStringLiteral("%1 external call target(s) — %2")
                                    .arg(blk.term, g.name)
                              : QStringLiteral("0x%1 – 0x%2  (%3)")
                                    .arg(blk.start, 0, 16)
                                    .arg(blk.end, 0, 16)
                                    .arg(g.name));
        group->setZValue(1);
        // UserRole stores node index + 1 (0 = "no node" for edges and
        // placeholder text, whose data() is invalid anyway).
        for (QGraphicsItem* it : {static_cast<QGraphicsItem*>(box),
                                  static_cast<QGraphicsItem*>(addrItem),
                                  static_cast<QGraphicsItem*>(subItem),
                                  static_cast<QGraphicsItem*>(group)})
            it->setData(Qt::UserRole, i + 1);
        scene_->addItem(group);
    }

    fitInView(scene_->sceneRect().adjusted(-10, -10, 10, 10),
              Qt::KeepAspectRatio);
}

void CfgView::mousePressEvent(QMouseEvent* event) {
    QGraphicsView::mousePressEvent(event);
    const QPointF pos = mapToScene(event->pos());
    const auto hits = scene_->items(pos);
    QGraphicsItem* it = hits.isEmpty() ? nullptr : hits.first();
    // Climb to the node group (children carry the same UserRole).
    while (it && it->data(Qt::UserRole).toInt() <= 0)
        it = it->parentItem();
    if (!it) return;
    const int idx = it->data(Qt::UserRole).toInt() - 1;
    if (idx >= 0 && idx < nodeRange_.size())
        emit blockActivated(nodeRange_[idx].first, nodeRange_[idx].second);
}
