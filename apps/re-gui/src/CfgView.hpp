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
// propagate entry→sink. Columns are centered vertically. Crossing
// reduction is intentionally skipped — node order inside a column is
// by block address only (documented scaffold limitation; a barycenter/
// median sweep would slot in between the topo-sort and geometry pass).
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

    // Layout statistics of the last buildGraph() (0 when empty/cleared).
    // Exposed for the --selftest-gui smoke path.
    int nodeCount() const { return nodeRange_.size(); }
    int edgeCount() const { return edgeCount_; }
    // Edges whose caption is terminator text rather than the bare kind.
    int richLabelCount() const { return richLabelCount_; }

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

    WorkspaceController* controller_ = nullptr;
    QGraphicsScene* scene_ = nullptr;
    dc::Addr funcAddr_ = 0;

    // Node index -> [start, end); rebuilt with the graph.
    QVector<QPair<dc::Addr, dc::Addr>> nodeRange_;
    int edgeCount_ = 0;
    int richLabelCount_ = 0;
};
