#pragma once

// CompareView — side-by-side / unified line diff of two decompilations
// (the "split decompile" gap). compare(a, b) issues the controller's
// paired async requestCompare(); the result lands via compareFinished
// and is dropped when the pair is no longer the pending request (the
// controller already supersedes older compare requests, so this guard
// only matters across image swaps).
//
// Rendering: diffRows() computes an LCS-based line alignment once;
// "Side by side" shows both texts in synced QTextEdit panes with
// per-line background tint (red = only/changed-from-A, green =
// only/changed-to-B), "Unified diff" folds the same rows to 3 lines
// of context around each change with -/+ lines. Neither pane carries
// C syntax highlighting — the diff colours are the point, and mixing
// per-line backgrounds with a token highlighter is fragile.
//
// diffRows()/unifiedDiff() are static and widget-free so the
// headless --selftest can exercise them directly.

#include "WorkspaceController.hpp"

#include <QStringList>
#include <QWidget>
#include <QVector>

class QComboBox;
class QGraphicsScene;
class QGraphicsView;
class QLabel;
class QStackedWidget;
class QTableWidget;
class QTextEdit;

class CompareView : public QWidget {
    Q_OBJECT

public:
    // One aligned row of the diff: Same lines appear on both sides,
    // Changed pairs an A-only line with a B-only line at the same row,
    // OnlyA/OnlyB are unpaired single-side lines.
    struct DiffRow {
        enum Kind { Same, Changed, OnlyA, OnlyB } kind = Same;
        QString left;   // A-side text (empty for OnlyB rows)
        QString right;  // B-side text (empty for OnlyA rows)
    };

    // One matched/unmatched basic block entry from diffCfgGraphs().
    struct CfgBlockDiff {
        enum Kind { Unchanged, Modified, Added, Removed } kind = Unchanged;
        int leftIndex = -1;
        int rightIndex = -1;
        dc::Addr leftStart = 0;
        dc::Addr leftEnd = 0;
        dc::Addr rightStart = 0;
        dc::Addr rightEnd = 0;
        int leftInsnCount = 0;
        int rightInsnCount = 0;
        QString leftTerm;
        QString rightTerm;
        bool external = false;
        QString note;
    };

    // One matched/unmatched edge entry from diffCfgGraphs().
    struct CfgEdgeDiff {
        enum Kind { Unchanged, Changed, Added, Removed } kind = Unchanged;
        int leftFrom = -1;
        int leftTo = -1;
        int rightFrom = -1;
        int rightTo = -1;
        QString leftKind;
        QString rightKind;
        QString leftLabel;
        QString rightLabel;
    };

    // Complete deterministic diff of two WorkspaceController::CfgGraphs.
    struct CfgDiffResult {
        QString leftName;
        QString rightName;
        QVector<CfgBlockDiff> blocks;
        QVector<CfgEdgeDiff> edges;
        int unchangedBlocks = 0;
        int modifiedBlocks = 0;
        int addedBlocks = 0;
        int removedBlocks = 0;
        int unchangedEdges = 0;
        int changedEdges = 0;
        int addedEdges = 0;
        int removedEdges = 0;
    };

    explicit CompareView(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller);

    // Queue a paired decompile of `a` vs `b` (either may be an
    // interior address — decompileFunction resolves the function).
    // A newer compare() supersedes any in-flight one.
    void compare(dc::Addr a, dc::Addr b);
    void clearComparison();

    // Render an already-produced document pair — e.g. the Diff dock's
    // cross-image matches, where side A and side B come from DIFFERENT
    // WorkspaceControllers so requestCompare() cannot produce them.
    // Goes through the same rows_/renderRows()/renderUnified() path as
    // onCompareFinished; addrA_/addrB_ are left 0 (no single-controller
    // addresses exist for a cross-image pair) while titleA_/titleB_
    // carry the caller-supplied labels. Argument order groups each
    // side's title/doc/error together.
    void showDocuments(const QString& titleA,
                       const std::optional<dc::EmitDocument>& docA,
                       const QString& errorA,
                       const QString& titleB,
                       const std::optional<dc::EmitDocument>& docB,
                       const QString& errorB);

    // Compute and display a side-by-side CFG diff (patch diff) of two
    // lifted control-flow graphs in the "CFG diff" panel.
    void showCfgDiff(const WorkspaceController::CfgGraph& left,
                     const WorkspaceController::CfgGraph& right);

    // ---- selftest/introspection ----
    bool hasComparison() const { return serial_ != 0; }
    // Bumped on every delivered comparison — lets selftests wait for a
    // *new* result instead of matching a stale one.
    quint64 compareSerial() const { return serial_; }
    int rowCount() const { return rows_.size(); }
    int differingRowCount() const { return differing_; }
    QStringList leftLines() const { return leftLines_; }
    QStringList rightLines() const { return rightLines_; }
    dc::Addr addrA() const { return addrA_; }
    dc::Addr addrB() const { return addrB_; }
    QString titleA() const { return titleA_; }
    QString titleB() const { return titleB_; }
    const CfgDiffResult& cfgDiffResult() const { return cfgDiff_; }

    // Pure helpers (no widget state). diffRows aligns `a` and `b` by
    // line via LCS (common prefix/suffix fallback when the DP table
    // would exceed ~16M cells). unifiedDiff renders the classic
    // "@@ -a,b +c,d @@"-free context diff text ("  "/"-"/"+" lines).
    static QVector<DiffRow> diffRows(const QString& a,
                                     const QString& b);
    static QString unifiedDiff(const QString& a, const QString& b,
                               int context = 3);
    // Deterministic block/edge diff of two CfgGraphs. Matches external
    // nodes by normalized term/start, internal blocks by normalized
    // terminator + instruction count + entry-relative address delta,
    // then classifies edges across matched endpoints.
    static CfgDiffResult diffCfgGraphs(
        const WorkspaceController::CfgGraph& left,
        const WorkspaceController::CfgGraph& right);

private slots:
    void onCompareFinished(
        dc::Addr a, dc::Addr b,
        const std::optional<dc::EmitDocument>& docA,
        const std::optional<dc::EmitDocument>& docB,
        const QString& errorA, const QString& errorB);
    void onModeChanged(int index);

private:
    // Shared tail of onCompareFinished/showDocuments: given resolved
    // titles and document texts, fill rows_/lines and render.
    void present(const QString& titleA, const QString& titleB,
                 const QString& textA, const QString& textB);
    void renderRows();
    void renderUnified();
    void renderCfgDiff(const WorkspaceController::CfgGraph& left,
                       const WorkspaceController::CfgGraph& right);
    // Fills a read-only pane with `lines` and applies a background
    // tint per line from `kinds` (0 = none, 1 = removed/old,
    // 2 = added/new). Shared by both modes.
    static void fillPane(QTextEdit* pane, const QStringList& lines,
                         const QVector<int>& kinds);
    QString sideTitle(dc::Addr addr) const;

    WorkspaceController* controller_ = nullptr;
    QComboBox* modeCombo_ = nullptr;
    QLabel* titleLabelA_ = nullptr;
    QLabel* titleLabelB_ = nullptr;
    QLabel* statsLabel_ = nullptr;
    QStackedWidget* stack_ = nullptr;
    QTextEdit* paneA_ = nullptr;
    QTextEdit* paneB_ = nullptr;
    QTextEdit* unifiedPane_ = nullptr;
    QWidget* cfgPanel_ = nullptr;
    QLabel* cfgSummaryLabel_ = nullptr;
    QGraphicsScene* cfgGraphScene_ = nullptr;
    QGraphicsView* cfgGraphView_ = nullptr;
    QTableWidget* cfgBlocksTable_ = nullptr;
    QTableWidget* cfgEdgesTable_ = nullptr;

    dc::Addr reqA_ = 0, reqB_ = 0;   // pending request pair
    dc::Addr addrA_ = 0, addrB_ = 0; // delivered pair
    QString titleA_, titleB_;
    QVector<DiffRow> rows_;
    QStringList leftLines_, rightLines_;
    CfgDiffResult cfgDiff_;
    int differing_ = 0;
    quint64 serial_ = 0;
};
