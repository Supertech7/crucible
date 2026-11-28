#pragma once

// DiffDock — cross-image function matching ("Diff" dock). Pairs the
// primary WorkspaceController (set by the host via
// setPrimaryController) with a SECOND WorkspaceController this dock
// owns for the compare image, extracts dc::FuncFeature sets from both
// (WorkspaceController::requestBsimFeatures), runs dc::matchFunctions,
// and lists score-sorted matches in a read-only table. Double-click /
// Enter on a row emits comparePairRequested(addrA, addrB) — the host
// decompiles both sides (across the two controllers) into CompareView.
//
// Below-threshold "closest miss" pairs (matchFunctions' misses out
// param) are appended after the matches, dimmed, with "(miss)" in the
// Direction column — one flat table, misses never interleave with
// real matches.

#include "WorkspaceController.hpp"

#include "dc/arch.hpp"

#include <QDockWidget>
#include <QVector>

class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

class DiffDock : public QDockWidget {
    Q_OBJECT

public:
    explicit DiffDock(QWidget* parent = nullptr);

    // The primary (left/A) image controller — owned by the host, not
    // this dock. Re-pointing disconnects the previous controller.
    void setPrimaryController(WorkspaceController* controller);
    WorkspaceController* compareController() const {
        return compareController_;
    }

    // Programmatic drives (MainWindow's --selftest-gui hooks; the
    // toolbar buttons call the same paths). openCompareImage("") pops
    // the file dialog; a non-empty path opens directly. All return
    // false when preconditions aren't met.
    bool openCompareImage(const QString& path = QString());
    bool extractFeatures();
    bool runMatch();
    // Clears feature sets + the match table (host calls on primary
    // image load; the compare image itself is kept).
    void clearResults();

    // ---- selftest/introspection ----
    int matchRowCount() const;      // table rows (matches + misses)
    int featureCountA() const;
    int featureCountB() const;
    bool hasCompareImage() const;
    QString compareImagePath() const;
    void setMinScore(double v);
    double minScore() const;

signals:
    // Double-click/Enter on a match or miss row: function entry
    // addresses on the A (primary) and B (compare) sides.
    void comparePairRequested(dc::Addr a, dc::Addr b);
    // Human-readable progress/errors for the host status bar.
    void statusMessage(const QString& text);

private:
    void onExtractFeatures();
    void onFeaturesA(const WorkspaceController::BsimFeatureSet& set);
    void onFeaturesB(const WorkspaceController::BsimFeatureSet& set);
    void onImageLoaded(const QString& path);
    void onImageLoadFailed(const QString& path, const QString& error);
    void onPrimaryImageChanged();
    void applyFilter();
    void refreshButtons();
    void setStatus(const QString& text);
    void clearFeatureState();

    WorkspaceController* primary_ = nullptr;
    WorkspaceController* compareController_ = nullptr;  // owned (child)

    QPushButton* openButton_ = nullptr;
    QPushButton* extractButton_ = nullptr;
    QPushButton* matchButton_ = nullptr;
    QLabel* pathLabel_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QDoubleSpinBox* minScoreSpin_ = nullptr;
    QSpinBox* maxResultsSpin_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QTableWidget* table_ = nullptr;

    WorkspaceController::BsimFeatureSet setA_, setB_;
    bool readyA_ = false, readyB_ = false;
    int pending_ = 0;  // feature extractions in flight (0..2)
};
