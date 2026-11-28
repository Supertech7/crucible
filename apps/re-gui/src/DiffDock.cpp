#include "DiffDock.hpp"

#include <QDoubleSpinBox>
#include <QFileDialog>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QVariant>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>

namespace {

// "name @ 0xaddr" cell text for one side of a match. FuncFeature has
// no address — the parallel addrs vector supplies it; an empty feature
// name falls back to the sub_0x<hex> spelling.
QString funcLabel(const WorkspaceController::BsimFeatureSet& set,
                  size_t index) {
    const dc::Addr addr =
        index < set.addrs.size() ? set.addrs[index] : dc::Addr(0);
    QString name;
    if (index < set.features.size())
        name = QString::fromStdString(set.features[index].name);
    if (name.isEmpty())
        name = QStringLiteral("sub_0x%1").arg(addr, 0, 16);
    return QStringLiteral("%1 @ 0x%2").arg(name).arg(addr, 0, 16);
}

QString directionLabel(dc::MatchDirection dir, bool miss) {
    QString text;
    switch (dir) {
        case dc::MatchDirection::kBoth:    text = QStringLiteral("both"); break;
        case dc::MatchDirection::kForward: text = QStringLiteral("A⊂B"); break;
        case dc::MatchDirection::kReverse: text = QStringLiteral("B⊂A"); break;
    }
    if (miss) text += QStringLiteral(" (miss)");
    return text;
}

}  // namespace

DiffDock::DiffDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Diff"), parent),
      compareController_(new WorkspaceController(this)) {
    setObjectName(QStringLiteral("DiffDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    // Toolbar row.
    auto* toolbar = new QHBoxLayout;
    toolbar->setSpacing(4);
    openButton_ = new QPushButton(QStringLiteral("Open Compare Image…"), box);
    pathLabel_ = new QLabel(QStringLiteral("no compare image"), box);
    pathLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    extractButton_ = new QPushButton(QStringLiteral("Extract Features"), box);
    matchButton_ = new QPushButton(QStringLiteral("Run Match"), box);
    minScoreSpin_ = new QDoubleSpinBox(box);
    minScoreSpin_->setRange(0.1, 1.0);
    minScoreSpin_->setSingleStep(0.05);
    minScoreSpin_->setValue(0.5);
    minScoreSpin_->setToolTip(QStringLiteral("Minimum match score"));
    maxResultsSpin_ = new QSpinBox(box);
    maxResultsSpin_->setRange(1, 100000);
    maxResultsSpin_->setValue(256);
    maxResultsSpin_->setToolTip(QStringLiteral("Maximum matches"));
    toolbar->addWidget(openButton_);
    toolbar->addWidget(pathLabel_, 1);
    toolbar->addWidget(extractButton_);
    toolbar->addWidget(matchButton_);
    toolbar->addWidget(new QLabel(QStringLiteral("min score"), box));
    toolbar->addWidget(minScoreSpin_);
    toolbar->addWidget(new QLabel(QStringLiteral("max"), box));
    toolbar->addWidget(maxResultsSpin_);
    layout->addLayout(toolbar);

    statusLabel_ = new QLabel(box);
    statusLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(statusLabel_);

    filter_ = new QLineEdit(box);
    filter_->setPlaceholderText(QStringLiteral("Filter matches…"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);

    table_ = new QTableWidget(box);
    table_->setColumnCount(5);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Score"), QStringLiteral("A function"),
         QStringLiteral("B function"), QStringLiteral("Direction"),
         QStringLiteral("Exact")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    layout->addWidget(table_, 1);
    setWidget(box);

    connect(openButton_, &QPushButton::clicked, this,
            [this] { openCompareImage(); });
    connect(extractButton_, &QPushButton::clicked, this,
            [this] { extractFeatures(); });
    connect(matchButton_, &QPushButton::clicked, this,
            [this] { runMatch(); });
    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (!item) return;
        emit comparePairRequested(
            item->data(Qt::UserRole).value<dc::Addr>(),
            item->data(Qt::UserRole + 1).value<dc::Addr>());
    });
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (!item) return;
        emit comparePairRequested(
            item->data(Qt::UserRole).value<dc::Addr>(),
            item->data(Qt::UserRole + 1).value<dc::Addr>());
    });

    // Compare-side controller: owned here, signals wired internally.
    connect(compareController_, &WorkspaceController::imageLoaded, this,
            &DiffDock::onImageLoaded);
    connect(compareController_, &WorkspaceController::imageLoadFailed,
            this, &DiffDock::onImageLoadFailed);
    connect(compareController_, &WorkspaceController::bsimFeaturesFinished,
            this, &DiffDock::onFeaturesB);

    refreshButtons();
}

void DiffDock::setPrimaryController(WorkspaceController* controller) {
    if (primary_ == controller) return;
    if (primary_) {
        disconnect(primary_, &WorkspaceController::imageLoaded, this,
                   &DiffDock::onPrimaryImageChanged);
        disconnect(primary_, &WorkspaceController::imageLoadFailed, this,
                   &DiffDock::onPrimaryImageChanged);
        disconnect(primary_, &WorkspaceController::bsimFeaturesFinished,
                   this, &DiffDock::onFeaturesA);
    }
    primary_ = controller;
    clearFeatureState();
    if (primary_) {
        connect(primary_, &WorkspaceController::imageLoaded, this,
                &DiffDock::onPrimaryImageChanged);
        connect(primary_, &WorkspaceController::imageLoadFailed, this,
                &DiffDock::onPrimaryImageChanged);
        connect(primary_, &WorkspaceController::bsimFeaturesFinished, this,
                &DiffDock::onFeaturesA);
    }
    refreshButtons();
}

// ---- image lifecycle -------------------------------------------------------

bool DiffDock::openCompareImage(const QString& path) {
    QString target = path;
    if (target.isEmpty()) {
        target = QFileDialog::getOpenFileName(
            this, QStringLiteral("Open Compare Image"), QString(),
            QStringLiteral("All files (*)"));
        if (target.isEmpty()) return false;
    }
    QString error;
    if (!compareController_->openImage(target, &error)) {
        const QString msg =
            QStringLiteral("compare image failed: %1").arg(error);
        setStatus(msg);
        emit statusMessage(msg);
        return false;
    }
    return true;
}

void DiffDock::onImageLoaded(const QString& path) {
    // Compare-side image (primary's imageLoaded goes to
    // onPrimaryImageChanged): path label + any stale feature state.
    pathLabel_->setText(path);
    clearFeatureState();
    setStatus(QString());
    refreshButtons();
}

void DiffDock::onImageLoadFailed(const QString& path,
                                 const QString& error) {
    const QString msg =
        QStringLiteral("compare image %1: %2").arg(path, error);
    pathLabel_->setText(QStringLiteral("no compare image"));
    setStatus(msg);
    emit statusMessage(msg);
    refreshButtons();
}

void DiffDock::onPrimaryImageChanged() {
    // Primary image loaded or failed: feature sets keyed to the old
    // image are stale either way.
    clearFeatureState();
    refreshButtons();
}

// ---- feature extraction ----------------------------------------------------

bool DiffDock::extractFeatures() {
    if (!primary_ || !primary_->hasImage() ||
        !compareController_->hasImage()) {
        setStatus(QStringLiteral("both images must be loaded first"));
        emit statusMessage(QStringLiteral("diff: both images required"));
        return false;
    }
    clearFeatureState();
    table_->setRowCount(0);
    pending_ = 2;
    setStatus(QStringLiteral("extracting features… 0/2"));
    refreshButtons();
    const quint64 idA = primary_->requestBsimFeatures();
    const quint64 idB = compareController_->requestBsimFeatures();
    if (idA == 0)
        onFeaturesA(WorkspaceController::BsimFeatureSet{
            {}, {}, QStringLiteral("no image")});
    if (idB == 0)
        onFeaturesB(WorkspaceController::BsimFeatureSet{
            {}, {}, QStringLiteral("no image")});
    return true;
}

void DiffDock::onFeaturesA(const WorkspaceController::BsimFeatureSet& set) {
    setA_ = set;
    readyA_ = set.error.isEmpty() && !set.features.empty();
    if (pending_ > 0) --pending_;
    if (pending_ == 0) {
        if (readyA_ && readyB_)
            setStatus(QStringLiteral("features ready: A=%1 B=%2")
                          .arg(setA_.features.size())
                          .arg(setB_.features.size()));
        else {
            const QString err = !setA_.error.isEmpty()
                ? setA_.error
                : (!setB_.error.isEmpty()
                       ? setB_.error
                       : QStringLiteral("no functions extracted"));
            setStatus(QStringLiteral("feature extraction failed: %1").arg(err));
        }
    } else {
        setStatus(QStringLiteral("extracting features… %1/2")
                      .arg(2 - pending_));
    }
    refreshButtons();
}

void DiffDock::onFeaturesB(const WorkspaceController::BsimFeatureSet& set) {
    setB_ = set;
    readyB_ = set.error.isEmpty() && !set.features.empty();
    if (pending_ > 0) --pending_;
    if (pending_ == 0) {
        if (readyA_ && readyB_)
            setStatus(QStringLiteral("features ready: A=%1 B=%2")
                          .arg(setA_.features.size())
                          .arg(setB_.features.size()));
        else {
            const QString err = !setA_.error.isEmpty()
                ? setA_.error
                : (!setB_.error.isEmpty()
                       ? setB_.error
                       : QStringLiteral("no functions extracted"));
            setStatus(QStringLiteral("feature extraction failed: %1").arg(err));
        }
    } else {
        setStatus(QStringLiteral("extracting features… %1/2")
                      .arg(2 - pending_));
    }
    refreshButtons();
}

// ---- matching --------------------------------------------------------------

bool DiffDock::runMatch() {
    if (!readyA_ || !readyB_) return false;
    dc::BsimMatchOptions opt;
    opt.minScore = minScoreSpin_->value();
    opt.maxResults = static_cast<size_t>(maxResultsSpin_->value());
    std::vector<dc::Match> misses;
    const std::vector<dc::Match> matches =
        dc::matchFunctions(setA_.features, setB_.features, opt, &misses);

    // One flat table: score-sorted matches first (matchFunctions
    // already truncates to opt.maxResults), then the closest-miss rows
    // (also capped at maxResults) dimmed with a "(miss)" direction tag.
    const size_t missCap =
        std::min<size_t>(misses.size(),
                         static_cast<size_t>(maxResultsSpin_->value()));
    table_->setUpdatesEnabled(false);
    table_->setRowCount(static_cast<int>(matches.size() + missCap));
    const QBrush dim(table_->palette().color(QPalette::Disabled,
                                             QPalette::Text));
    int r = 0;
    auto fillRow = [&](const dc::Match& m, bool isMiss) {
        auto* scoreItem = new QTableWidgetItem(
            QStringLiteral("%1").arg(m.score, 0, 'f', 3));
        auto* aItem =
            new QTableWidgetItem(funcLabel(setA_, m.queryIndex));
        auto* bItem =
            new QTableWidgetItem(funcLabel(setB_, m.candidateIndex));
        auto* dirItem = new QTableWidgetItem(
            directionLabel(m.direction, isMiss));
        auto* exactItem = new QTableWidgetItem(
            m.exact ? QStringLiteral("yes") : QString());
        const dc::Addr addrA =
            m.queryIndex < setA_.addrs.size()
                ? setA_.addrs[m.queryIndex]
                : dc::Addr(0);
        const dc::Addr addrB =
            m.candidateIndex < setB_.addrs.size()
                ? setB_.addrs[m.candidateIndex]
                : dc::Addr(0);
        for (QTableWidgetItem* it :
             {scoreItem, aItem, bItem, dirItem, exactItem}) {
            it->setData(Qt::UserRole, QVariant::fromValue(addrA));
            it->setData(Qt::UserRole + 1, QVariant::fromValue(addrB));
            if (isMiss) it->setForeground(dim);
        }
        table_->setItem(r, 0, scoreItem);
        table_->setItem(r, 1, aItem);
        table_->setItem(r, 2, bItem);
        table_->setItem(r, 3, dirItem);
        table_->setItem(r, 4, exactItem);
        ++r;
    };
    for (const auto& m : matches) fillRow(m, false);
    for (size_t i = 0; i < missCap; ++i) fillRow(misses[i], true);
    table_->setUpdatesEnabled(true);
    applyFilter();

    const auto stats =
        dc::summarizeMatches(setA_.features, setB_.features, matches);
    setStatus(QStringLiteral(
                  "%1 matches (%2 exact, best %3), %4 misses shown")
                  .arg(stats.matchCount)
                  .arg(stats.exactCount)
                  .arg(stats.bestScore, 0, 'f', 3)
                  .arg(missCap));
    emit statusMessage(QStringLiteral("diff: %1 matches, %2 misses")
                           .arg(stats.matchCount)
                           .arg(missCap));
    return true;
}

// ---- misc -------------------------------------------------------------------

void DiffDock::clearResults() {
    clearFeatureState();
    table_->setRowCount(0);
    setStatus(QString());
    refreshButtons();
}

void DiffDock::clearFeatureState() {
    setA_ = WorkspaceController::BsimFeatureSet{};
    setB_ = WorkspaceController::BsimFeatureSet{};
    readyA_ = readyB_ = false;
    pending_ = 0;
}

void DiffDock::refreshButtons() {
    const bool bothImages = primary_ && primary_->hasImage() &&
                            compareController_->hasImage();
    extractButton_->setEnabled(bothImages);
    matchButton_->setEnabled(readyA_ && readyB_ && pending_ == 0);
}

void DiffDock::setStatus(const QString& text) {
    statusLabel_->setText(text);
}

void DiffDock::applyFilter() {
    const QString needle = filter_->text();
    for (int r = 0; r < table_->rowCount(); ++r) {
        bool hit = needle.isEmpty();
        for (int c = 0; c < table_->columnCount() && !hit; ++c) {
            const QTableWidgetItem* it = table_->item(r, c);
            if (it && it->text().contains(needle, Qt::CaseInsensitive))
                hit = true;
        }
        table_->setRowHidden(r, !hit);
    }
}

// ---- introspection ------------------------------------------------------------

int DiffDock::matchRowCount() const { return table_->rowCount(); }

int DiffDock::featureCountA() const {
    return static_cast<int>(setA_.features.size());
}

int DiffDock::featureCountB() const {
    return static_cast<int>(setB_.features.size());
}

bool DiffDock::hasCompareImage() const {
    return compareController_->hasImage();
}

QString DiffDock::compareImagePath() const {
    return compareController_->hasImage()
               ? compareController_->imagePath()
               : QString();
}

void DiffDock::setMinScore(double v) { minScoreSpin_->setValue(v); }

double DiffDock::minScore() const { return minScoreSpin_->value(); }
