#include "CfgView.hpp"

#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <cmath>
#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QGraphicsPolygonItem>
#include <QGraphicsRectItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QImage>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPolygonF>
#include <QtMath>

#include <algorithm>
#include <map>
#include <numeric>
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

const char* edgeColorName(const QString& kind) {
    if (kind == QLatin1String("call")) return "#1f6feb";
    if (kind == QLatin1String("branch")) return "#888888";
    if (kind == QLatin1String("jump")) return "#555555";
    return "#bbbbbb";  // fall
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

// ---- layering + ordering (shared by buildGraph and the static export
// helpers so headless selftests see the identical layout) ----

struct CfgLayout {
    std::vector<int> rank;                   // node -> rank (-1 unreached)
    std::vector<int> colOf;                  // node -> effective column
    std::vector<int> row;                    // node -> row in its column
    std::map<int, std::vector<int>> cols;    // column -> ordered node ids
    std::set<std::pair<int, int>> backEdges; // (from,to) DFS back edges
};

// Reorder one column by the median row of its neighbors in `otherCol`
// (predecessors on down sweeps, successors on up sweeps). Nodes with
// no neighbor in that column keep their current row as the sort key.
// Ties break on block start address — fully deterministic.
void reorderColumn(const WorkspaceController::CfgGraph& g, CfgLayout& L,
                   int colKey, int otherKey,
                   const std::vector<std::vector<int>>& adj,
                   std::vector<int>& pos) {
    auto& nodes = L.cols[colKey];
    std::vector<std::pair<double, int>> keyed;
    keyed.reserve(nodes.size());
    for (int v : nodes) {
        std::vector<int> ps;
        for (int w : adj[v])
            if (L.colOf[w] == otherKey) ps.push_back(pos[w]);
        double key;
        if (ps.empty()) {
            key = static_cast<double>(pos[v]);  // unconstrained: stay put
        } else {
            std::sort(ps.begin(), ps.end());
            const size_t m = ps.size();
            // Median; even counts average the two middle rows.
            key = (m % 2) ? static_cast<double>(ps[m / 2])
                          : (ps[m / 2 - 1] + ps[m / 2]) * 0.5;
        }
        keyed.emplace_back(key, v);
    }
    std::stable_sort(keyed.begin(), keyed.end(),
                     [&](const auto& a, const auto& b) {
                         if (a.first != b.first) return a.first < b.first;
                         return g.blocks[a.second].start <
                                g.blocks[b.second].start;
                     });
    for (size_t r = 0; r < nodes.size(); ++r) {
        nodes[r] = keyed[r].second;
        pos[nodes[r]] = static_cast<int>(r);
    }
}

// Median-sweep crossing reduction: alternating downward (predecessor
// column) and upward (successor column) passes. Only edges between
// adjacent columns constrain the order; edges spanning multiple
// columns and back edges are ignored here (they still render, they
// just don't drive the heuristic). Four sweeps total — enough for
// the small graphs this view handles, and fully deterministic.
void minimizeCrossings(const WorkspaceController::CfgGraph& g, CfgLayout& L,
                       const std::vector<std::vector<int>>& succ,
                       const std::vector<std::vector<int>>& pred) {
    std::vector<int> keys;
    keys.reserve(L.cols.size());
    for (const auto& kv : L.cols) keys.push_back(kv.first);
    if (keys.size() < 2) return;

    std::vector<int> pos(g.blocks.size(), 0);
    for (const auto& kv : L.cols)
        for (size_t r = 0; r < kv.second.size(); ++r)
            pos[kv.second[r]] = static_cast<int>(r);

    for (int pass = 0; pass < 4; ++pass) {
        if (pass % 2 == 0) {
            // Downward: left to right, order by predecessors.
            for (size_t k = 1; k < keys.size(); ++k)
                reorderColumn(g, L, keys[k], keys[k - 1], pred, pos);
        } else {
            // Upward: right to left, order by successors.
            for (size_t k = keys.size() - 1; k-- > 0;)
                reorderColumn(g, L, keys[k], keys[k + 1], succ, pos);
        }
    }

    // Final row indices after all sweeps.
    for (const auto& kv : L.cols)
        for (size_t r = 0; r < kv.second.size(); ++r)
            L.row[kv.second[r]] = static_cast<int>(r);
}

// Longest-path layering + (optionally) crossing-minimized ordering.
// Returns ranks, effective columns, per-column node order, and the
// DFS back-edge set. Shared by buildGraph() and the static helpers.
CfgLayout computeLayout(const WorkspaceController::CfgGraph& g,
                        bool minimize) {
    const int n = g.blocks.size();
    CfgLayout L;
    L.rank.assign(n, -1);
    L.colOf.assign(n, 0);
    L.row.assign(n, 0);

    // Adjacency (successors for layering/back-edge DFS, predecessors
    // for the upward median sweep).
    std::vector<std::vector<int>> succ(n), pred(n);
    for (const auto& e : g.edges) {
        if (e.from >= 0 && e.from < n && e.to >= 0 && e.to < n) {
            succ[e.from].push_back(e.to);
            pred[e.to].push_back(e.from);
        }
    }

    // ---- back edges via iterative DFS (three colors) ----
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
                    L.backEdges.insert({f.v, w});
                } else if (color[w] == 0) {
                    color[w] = 1;
                    stack.push_back({w, 0});
                }
            }
        }
    }

    // ---- longest-path layering over the DAG (back edges removed) ----
    // Kahn topo order, then rank[v] = max(rank[pred] + 1).
    {
        std::vector<int> indeg(n, 0);
        for (int u = 0; u < n; ++u)
            for (int v : succ[u])
                if (!L.backEdges.count({u, v})) ++indeg[v];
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
                if (L.backEdges.count({u, v})) continue;
                if (--indeg[v] == 0) q.push(v);
            }
        }
        // Any leftovers sit in edge-cycles the DFS missed; append them.
        for (int i = 0; i < n; ++i)
            if (indeg[i] > 0) order.push_back(i);

        int entryIdx = 0;
        for (int i = 0; i < n; ++i)
            if (g.blocks[i].start == g.entry) { entryIdx = i; break; }
        L.rank[entryIdx] = 0;
        for (int u : order) {
            if (L.rank[u] < 0) continue;
            for (int v : succ[u]) {
                if (L.backEdges.count({u, v})) continue;
                L.rank[v] = std::max(L.rank[v], L.rank[u] + 1);
            }
        }
    }

    // Columns: rank, with unreached nodes in an extra right column.
    int maxRank = 0;
    for (int r : L.rank) maxRank = std::max(maxRank, r);
    for (int i = 0; i < n; ++i) {
        const int col = L.rank[i] >= 0 ? L.rank[i] : maxRank + 1;
        L.cols[col].push_back(i);
        L.colOf[i] = col;
    }
    for (auto& kv : L.cols) {
        std::sort(kv.second.begin(), kv.second.end(), [&](int a, int b) {
            return g.blocks[a].start < g.blocks[b].start;
        });
    }

    if (minimize) minimizeCrossings(g, L, succ, pred);
    else {
        for (const auto& kv : L.cols)
            for (size_t r = 0; r < kv.second.size(); ++r)
                L.row[kv.second[r]] = static_cast<int>(r);
    }
    return L;
}

// Crossings among forward edges (colB > colA) that share both endpoint
// columns: two such edges cross iff their row order disagrees. Edges
// spanning different column pairs or going backward aren't counted —
// this is a layout-quality stat, not an exact crossing number.
// Returns -1 for very large graphs (O(E^2) guard).
int countCrossings(const WorkspaceController::CfgGraph& g,
                   const CfgLayout& L) {
    struct Fwd {
        int ca, cb, ra, rb;
    };
    std::vector<Fwd> fwd;
    const int n = g.blocks.size();
    for (const auto& e : g.edges) {
        if (e.from < 0 || e.from >= n || e.to < 0 || e.to >= n) continue;
        const int ca = L.colOf[e.from];
        const int cb = L.colOf[e.to];
        if (cb <= ca) continue;
        fwd.push_back({ca, cb, L.row[e.from], L.row[e.to]});
    }
    if (fwd.size() > 5000) return -1;
    int crossings = 0;
    for (size_t i = 0; i < fwd.size(); ++i) {
        for (size_t j = i + 1; j < fwd.size(); ++j) {
            const Fwd& a = fwd[i];
            const Fwd& b = fwd[j];
            if (a.ca != b.ca || a.cb != b.cb) continue;
            if ((a.ra - b.ra) * (a.rb - b.rb) < 0) ++crossings;
        }
    }
    return crossings;
}

// DOT label escaping: quotes/backslashes escaped, real newlines become
// DOT "\n" line breaks, other control chars fold to spaces
// (terminator text is arbitrary disassembly).
QString dotEscape(const QString& s) {
    QString out;
    out.reserve(s.size() + 8);
    for (const QChar c : s) {
        const ushort u = c.unicode();
        if (u == '"') {
            out += QStringLiteral("\\\"");
        } else if (u == '\\') {
            out += QStringLiteral("\\\\");
        } else if (u == '\n') {
            out += QStringLiteral("\\n");
        } else if (u < 0x20 || u == 0x7f) {
            out += QLatin1Char(' ');
        } else {
            out += c;
        }
    }
    return out;
}

// Graphviz DOT serialization. `colOf` supplies the rank=same column
// grouping; within a group node order is irrelevant to dot.
QString dotSourceImpl(const WorkspaceController::CfgGraph& g,
                      const std::vector<int>& colOf) {
    QString d;
    d += QStringLiteral("digraph cfg_%1 {\n").arg(g.entry, 0, 16);
    d += QStringLiteral("  rankdir=LR;\n");
    d += QStringLiteral(
        "  node [shape=box, style=\"rounded,filled\", "
        "fillcolor=\"#f7f7f7\", fontname=\"Consolas\"];\n");
    d += QStringLiteral("  edge [fontname=\"Consolas\", fontsize=9];\n");

    const int n = g.blocks.size();
    for (int i = 0; i < n; ++i) {
        const auto& b = g.blocks[i];
        QString label;
        QString style = QStringLiteral(", style=\"rounded,filled\"");
        if (b.external) {
            style = QStringLiteral(", style=\"rounded,dashed,filled\"");
            label = b.start == 0
                        ? QStringLiteral("%1\n(+N more)").arg(b.term)
                        : QStringLiteral("external\ncall target");
        } else {
            label = QStringLiteral("0x%1\n%2 insn%3 - %4")
                        .arg(b.start, 0, 16)
                        .arg(b.insnCount)
                        .arg(b.insnCount == 1 ? QString() : QStringLiteral("s"))
                        .arg(b.term);
        }
        // Single .arg() call: chained arg() would rescan the inserted
        // label and could corrupt '%' sequences in terminator text.
        QString line = QStringLiteral("  n%1 [label=\"%2\"%3")
                           .arg(QString::number(i), dotEscape(label),
                                style);
        if (!b.external && b.start == g.entry)
            line += QStringLiteral(", color=\"#2e8b57\", penwidth=2");
        line += QStringLiteral("];\n");
        d += line;
    }

    // rank=same groups keep dot's columns aligned with our layering.
    std::map<int, std::vector<int>> byCol;
    for (int i = 0; i < n; ++i) byCol[colOf[i]].push_back(i);
    for (const auto& kv : byCol) {
        d += QStringLiteral("  { rank=same;");
        for (int idx : kv.second) d += QStringLiteral(" n%1;").arg(idx);
        d += QStringLiteral(" }\n");
    }

    for (const auto& e : g.edges) {
        if (e.from < 0 || e.from >= n || e.to < 0 || e.to >= n) continue;
        const QString lbl =
            e.label.isEmpty() ? e.kind : e.label;
        d += QStringLiteral("  n%1 -> n%2 [label=\"%3\", color=\"%4\"];\n")
                 .arg(QString::number(e.from), QString::number(e.to),
                      dotEscape(lbl),
                      QLatin1String(edgeColorName(e.kind)));
    }
    d += QStringLiteral("}\n");
    return d;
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

QFont scaledFont(QFont f, double factor) {
    if (factor <= 0.0) return f;
    if (f.pointSizeF() > 0.0) {
        f.setPointSizeF(std::max(1.0, f.pointSizeF() * factor));
    } else if (f.pixelSize() > 0) {
        f.setPixelSize(
            std::max(1, static_cast<int>(std::lround(f.pixelSize() * factor))));
    }
    return f;
}

void CfgView::setFontZoomPercent(int percent) {
    const int clamped = qBound(50, percent, 400);
    if (clamped == fontZoomPercent_) return;
    fontZoomPercent_ = clamped;
    if (!graph_.blocks.isEmpty()) buildGraph(graph_);
}

void CfgView::clearGraph() {
    funcAddr_ = 0;
    graph_ = WorkspaceController::CfgGraph();
    nodeRange_.clear();
    edgeCount_ = 0;
    richLabelCount_ = 0;
    crossingCount_ = 0;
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
    graph_ = WorkspaceController::CfgGraph();
    nodeRange_.clear();
    edgeCount_ = 0;
    richLabelCount_ = 0;
    crossingCount_ = 0;
    showMessage(QStringLiteral("Building CFG…"));
    controller_->requestCfg(addr);
}

void CfgView::onCfgFinished(dc::Addr addr,
                            const WorkspaceController::CfgGraph& g) {
    // Stale: a newer setFunction (or clearGraph) superseded this query.
    if (addr != funcAddr_) return;
    if (!g.ok) {
        scene_->clear();
        graph_ = WorkspaceController::CfgGraph();
        nodeRange_.clear();
        edgeCount_ = 0;
        richLabelCount_ = 0;
        crossingCount_ = 0;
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
    graph_ = g;  // kept for exportToFile/dotSource
    nodeRange_.clear();
    edgeCount_ = 0;
    richLabelCount_ = 0;
    crossingCount_ = 0;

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

    const CfgLayout L = computeLayout(g, /*minimize=*/true);
    crossingCount_ = countCrossings(g, L);

    // Geometry: node rects centered per column.
    const int maxRows =
        std::max_element(L.cols.begin(), L.cols.end(),
                         [](const auto& a, const auto& b) {
                             return a.second.size() < b.second.size();
                         })
            ->second.size();
    std::vector<QRectF> rects(n);
    double sceneW = 0, sceneH = 0;
    for (const auto& kv : L.cols) {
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
        const int colA = L.colOf[e.from];
        const int colB = L.colOf[e.to];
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
        if (L.backEdges.count({e.from, e.to})) pen.setStyle(Qt::DashLine);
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
            const double z = fontZoomPercent_ / 100.0;
            QFont lf = scaledFont(
                QFontDatabase::systemFont(QFontDatabase::FixedFont), 0.8 * z);
            lbl->setFont(lf);
            lbl->setBrush(col);
            const QPointF mid = path.pointAtPercent(0.5);
            const QRectF lb = lbl->boundingRect();
            lbl->setPos(mid.x() - lb.width() / 2.0 - lb.x(),
                        mid.y() - lb.height() / 2.0 - lb.y());
        }
    }

    // ---- nodes ----
    const QFont mono = scaledFont(
        QFontDatabase::systemFont(QFontDatabase::FixedFont),
        fontZoomPercent_ / 100.0);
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

// ---- export ----

QString CfgView::dotSource() const {
    if (!graph_.ok || graph_.blocks.isEmpty()) return QString();
    const CfgLayout L = computeLayout(graph_, /*minimize=*/true);
    return dotSourceImpl(graph_, L.colOf);
}

QString CfgView::dotSourceForGraph(
    const WorkspaceController::CfgGraph& g) {
    if (!g.ok || g.blocks.isEmpty()) return QString();
    const CfgLayout L = computeLayout(g, /*minimize=*/true);
    return dotSourceImpl(g, L.colOf);
}

QPair<int, int> CfgView::crossingStats(
    const WorkspaceController::CfgGraph& g) {
    if (!g.ok || g.blocks.isEmpty()) return {0, 0};
    const CfgLayout plain = computeLayout(g, /*minimize=*/false);
    const CfgLayout opt = computeLayout(g, /*minimize=*/true);
    return {countCrossings(g, plain), countCrossings(g, opt)};
}

bool CfgView::exportPng(const QString& path, QString* error) const {
    if (scene_->items().isEmpty()) {
        if (error) *error = QStringLiteral("no CFG loaded");
        return false;
    }
    const QRectF sr = scene_->sceneRect();
    if (sr.isEmpty()) {
        if (error) *error = QStringLiteral("empty scene");
        return false;
    }
    const qreal scale = 2.0;  // readable text in the exported image
    const QSize sz(qMax(1, qCeil(sr.width() * scale)),
                   qMax(1, qCeil(sr.height() * scale)));
    QImage img(sz, QImage::Format_ARGB32);
    img.fill(Qt::white);
    QPainter p(&img);
    p.setRenderHint(QPainter::Antialiasing);
    scene_->render(&p, QRectF(0, 0, sz.width(), sz.height()), sr);
    p.end();
    if (!img.save(path, "PNG")) {
        if (error)
            *error = QStringLiteral("failed to write %1").arg(path);
        return false;
    }
    return true;
}

bool CfgView::exportToFile(const QString& path,
                           QString* error) const {
    const QString suffix = QFileInfo(path).suffix().toLower();
    if (suffix == QLatin1String("png")) return exportPng(path, error);
    if (suffix == QLatin1String("dot") || suffix == QLatin1String("gv")) {
        const QString dot = dotSource();
        if (dot.isEmpty()) {
            if (error) *error = QStringLiteral("no CFG loaded");
            return false;
        }
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
            if (error)
                *error = QStringLiteral("cannot write %1").arg(path);
            return false;
        }
        f.write(dot.toUtf8());
        return true;
    }
    if (error)
        *error = QStringLiteral("unsupported extension (use .png or .dot)");
    return false;
}
