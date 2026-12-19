#pragma once

// CfgView — function control-flow graph as a QGraphicsView. Nodes are
// basic blocks (address + lifted instruction count) from
// WorkspaceController::cfgForFunction — the raw buildFunction CFG, so
// no IR passes run. External call/tail-call targets appear as leaf
// pseudo-nodes (dashed border) so call edges leaving the function are
// visible.
//
// Layout: longest-path layering (Sugiyama-lite). DFS finds back edges
// (cycles), which are excluded from the layering topo-sort; ranks then
// propagate entry→sink. Columns are then reordered by a deterministic
// median sweep (alternating down/up passes over adjacent columns,
// neighbors' median row as the sort key) to reduce edge crossings —
// edges spanning more than one column and self/back-edge constraints
// are approximated, not modeled with virtual nodes.
// Edges carry a caption (short terminator disassembly text for
// branch/jump edges, else the edge kind), drawn at the path midpoint.
// Functions with >8 distinct external callees get a single "+N more"
// aggregate pseudo-node (start==0) instead of one leaf per target —
// the cap is applied in WorkspaceController::cfgForFunction so the
// headless selftest sees the same graph.
//
// Click a node to ask the host to disassemble that block's extent.

#include "WorkspaceController.hpp"

#include <QGraphicsView>
#include <QPair>
#include <QVector>

class QGraphicsItem;
class QGraphicsScene;
class QMouseEvent;

class CfgView : public QGraphicsView {
    Q_OBJECT

public:
    explicit CfgView(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller);

    // Rebuild the graph for the function containing `addr` (0 clears).
    // The buildFunction query runs on the controller's worker pool;
    // the result arrives via cfgFinished and is dropped when `addr`
    // is no longer the requested function.
    void setFunction(dc::Addr addr);
    void clearGraph();
    // Scale node/edge label fonts for the independent Text Zoom control.
    void setFontZoomPercent(int percent);

    // Layout statistics of the last buildGraph() (0 when empty/cleared).
    // Exposed for the --selftest-gui smoke path.
    int nodeCount() const { return nodeRange_.size(); }
    int edgeCount() const { return edgeCount_; }
    // Edges whose caption is terminator text rather than the bare kind.
    int richLabelCount() const { return richLabelCount_; }
    // Forward-edge crossings of the last layout (0 when none/cleared).
    int crossingCount() const { return crossingCount_; }

    // ---- export ----
    // Writes the last built graph to `path`; the format is chosen by
    // the suffix: ".png" renders the scene to a raster image (white
    // background, 2x scale), ".dot"/".gv" writes Graphviz DOT text.
    // Returns false with `error` filled when there is no graph, the
    // suffix is unknown, or the file can't be written.
    bool exportToFile(const QString& path, QString* error = nullptr) const;
    // DOT serialization of the graph currently shown (empty when none).
    QString dotSource() const;
    // Static variants usable without a widget instance — the headless
    // --selftest calls these directly on the CfgGraph it already has.
    // dotSourceForGraph recomputes the same deterministic layout
    // buildGraph() uses; crossingStats returns {address-order
    // crossings, minimized crossings} for the median sweep.
    static QString dotSourceForGraph(const WorkspaceController::CfgGraph& g);
    static QPair<int, int> crossingStats(
        const WorkspaceController::CfgGraph& g);

signals:
    // Click on a node: the block's [start, end) extent (end==0 for
    // external pseudo-nodes).
    void blockActivated(dc::Addr start, dc::Addr end);

protected:
    void mousePressEvent(QMouseEvent* event) override;

private slots:
    void onCfgFinished(dc::Addr addr,
                       const WorkspaceController::CfgGraph& g);

private:
    void showMessage(const QString& text);
    void buildGraph(const WorkspaceController::CfgGraph& g);
    bool exportPng(const QString& path, QString* error) const;

    WorkspaceController* controller_ = nullptr;
    QGraphicsScene* scene_ = nullptr;
    dc::Addr funcAddr_ = 0;

    // Last successfully built graph (kept for DOT export; the scene
    // items are the rendered form used for PNG).
    WorkspaceController::CfgGraph graph_;

    // Node index -> [start, end); rebuilt with the graph.
    QVector<QPair<dc::Addr, dc::Addr>> nodeRange_;
    int edgeCount_ = 0;
    int richLabelCount_ = 0;
    int crossingCount_ = 0;
    int fontZoomPercent_ = 100;
};
