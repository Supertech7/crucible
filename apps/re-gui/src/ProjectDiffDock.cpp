#include "ProjectDiffDock.hpp"

#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QWidget>

namespace {

QString kindText(WorkspaceController::ProjectDiffRow::Kind kind) {
    using Kind = WorkspaceController::ProjectDiffRow::Kind;
    switch (kind) {
        case Kind::Added:     return QStringLiteral("added");
        case Kind::Removed:   return QStringLiteral("removed");
        case Kind::Renamed:   return QStringLiteral("renamed");
        case Kind::Retyped:   return QStringLiteral("retyped");
        case Kind::Resized:   return QStringLiteral("resized");
        case Kind::Comments:  return QStringLiteral("comments");
    }
    return QString();
}

// Change-kind tint on the Change cell (same convention as the
// Findings dock's level tint — the row itself stays neutral).
QColor kindColor(WorkspaceController::ProjectDiffRow::Kind kind) {
    using Kind = WorkspaceController::ProjectDiffRow::Kind;
    switch (kind) {
        case Kind::Added:     return QColor(0x20, 0x80, 0x30);
        case Kind::Removed:   return QColor(0xc0, 0x20, 0x20);
        case Kind::Renamed:   return QColor(0xa0, 0x50, 0xc0);
        case Kind::Retyped:   return QColor(0xa0, 0x60, 0x00);
        case Kind::Resized:   return QColor(0x60, 0x60, 0x60);
        case Kind::Comments:  return QColor(0x20, 0x60, 0xc0);
    }
    return QColor();
}

QString addrText(dc::Addr addr) {
    return QStringLiteral("0x%1").arg(addr, 0, 16);
}

}  // namespace

ProjectDiffDock::ProjectDiffDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Project Diff"), parent) {
    setObjectName(QStringLiteral("ProjectDiffDock"));

    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    // Path row: A and B .reproj pickers + Compare.
    auto* paths = new QHBoxLayout;
    paths->setSpacing(4);
    auto* browseA = new QPushButton(QStringLiteral("A: Browse…"), box);
    pathLabelA_ = new QLabel(QStringLiteral("(none)"), box);
    pathLabelA_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pathLabelA_->setToolTip(QStringLiteral("Base .reproj (older)"));
    auto* browseB = new QPushButton(QStringLiteral("B: Browse…"), box);
    pathLabelB_ = new QLabel(QStringLiteral("(none)"), box);
    pathLabelB_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pathLabelB_->setToolTip(QStringLiteral("Target .reproj (newer)"));
    compareButton_ = new QPushButton(QStringLiteral("Compare"), box);
    paths->addWidget(browseA);
    paths->addWidget(pathLabelA_, 1);
    paths->addWidget(browseB);
    paths->addWidget(pathLabelB_, 1);
    paths->addWidget(compareButton_);
    layout->addLayout(paths);

    statusLabel_ = new QLabel(box);
    statusLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(statusLabel_);

    filter_ = new QLineEdit(box);
    filter_->setPlaceholderText(
        QStringLiteral("Filter diff rows (name, signature, change)…"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);

    table_ = new QTableWidget(box);
    table_->setColumnCount(7);
    table_->setHorizontalHeaderLabels(
        {QStringLiteral("Change"), QStringLiteral("Address"),
         QStringLiteral("A name"), QStringLiteral("B name"),
         QStringLiteral("A signature"), QStringLiteral("B signature"),
         QStringLiteral("Detail")});
    table_->horizontalHeader()->setStretchLastSection(true);
    for (int c = 0; c < 6; ++c)
        table_->horizontalHeader()->setSectionResizeMode(
            c, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    table_->setToolTip(QStringLiteral(
        "Diff between two .reproj project files — functions matched "
        "by entry address, compared on name, recorded signature, "
        "extent size, and comments. Double-click jumps to the "
        "address in the loaded image when it exists."));
    layout->addWidget(table_, 1);
    setWidget(box);

    connect(browseA, &QPushButton::clicked, this,
            [this] { pickPathA(); });
    connect(browseB, &QPushButton::clicked, this,
            [this] { pickPathB(); });
    connect(compareButton_, &QPushButton::clicked, this,
            [this] { compareProjects(); });
    connect(filter_, &QLineEdit::textChanged, this,
            [this](const QString&) { applyFilter(); });
    connect(table_, &QTableWidget::itemDoubleClicked, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit functionActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });
    connect(table_, &QTableWidget::itemActivated, this,
            [this](QTableWidgetItem* item) {
        if (item)
            emit functionActivated(
                item->data(Qt::UserRole).value<dc::Addr>());
    });

    refreshButtons();
}

void ProjectDiffDock::setController(WorkspaceController* controller) {
    if (controller_ == controller) return;
    if (controller_)
        disconnect(controller_, &WorkspaceController::projectDiffFinished,
                   this, &ProjectDiffDock::onProjectDiffFinished);
    controller_ = controller;
    if (controller_)
        connect(controller_, &WorkspaceController::projectDiffFinished,
                this, &ProjectDiffDock::onProjectDiffFinished);
}

void ProjectDiffDock::pickPathA() {
    const QString p = QFileDialog::getOpenFileName(
        this, QStringLiteral("Open base .reproj (A)"), pathA_,
        QStringLiteral("reproj database (*.reproj);;All files (*)"));
    if (p.isEmpty()) return;
    pathA_ = p;
    pathLabelA_->setText(QFileInfo(p).fileName());
    pathLabelA_->setToolTip(p);
    refreshButtons();
}

void ProjectDiffDock::pickPathB() {
    const QString p = QFileDialog::getOpenFileName(
        this, QStringLiteral("Open target .reproj (B)"), pathB_,
        QStringLiteral("reproj database (*.reproj);;All files (*)"));
    if (p.isEmpty()) return;
    pathB_ = p;
    pathLabelB_->setText(QFileInfo(p).fileName());
    pathLabelB_->setToolTip(p);
    refreshButtons();
}

void ProjectDiffDock::browseA() { pickPathA(); }
void ProjectDiffDock::browseB() { pickPathB(); }

bool ProjectDiffDock::compareProjects(const QString& pathA,
                                      const QString& pathB) {
    QString a = pathA, b = pathB;
    if (a.isEmpty()) {
        pickPathA();
        a = pathA_;
    }
    if (b.isEmpty()) {
        pickPathB();
        b = pathB_;
    }
    if (a.isEmpty() || b.isEmpty()) return false;
    pathA_ = a;
    pathB_ = b;
    pathLabelA_->setText(QFileInfo(a).fileName());
    pathLabelA_->setToolTip(a);
    pathLabelB_->setText(QFileInfo(b).fileName());
    pathLabelB_->setToolTip(b);
    if (!controller_) {
        setStatus(QStringLiteral("no controller"));
        return false;
    }
    table_->setRowCount(0);
    setStatus(QStringLiteral("diffing %1 -> %2…")
                  .arg(QFileInfo(a).fileName(),
                       QFileInfo(b).fileName()));
    const quint64 req = controller_->requestProjectDiff(a, b);
    refreshButtons();
    if (req == 0) {
        setStatus(QStringLiteral("diff request rejected"));
        return false;
    }
    return true;
}

void ProjectDiffDock::onProjectDiffFinished(
    const QString& pathA, const QString& pathB,
    const QList<WorkspaceController::ProjectDiffRow>& rows,
    const QString& error) {
    // Only the newest request's pair may fill the table — the
    // controller already supersedes older deliveries, this guards
    // against a stale pair arriving after the user re-picked paths.
    if (pathA != pathA_ || pathB != pathB_) return;
    if (!error.isEmpty()) {
        table_->setRowCount(0);
        setStatus(QStringLiteral("diff failed: %1").arg(error));
        emit statusMessage(QStringLiteral("project diff failed: %1")
                               .arg(error));
        return;
    }

    table_->setUpdatesEnabled(false);
    table_->setRowCount(rows.size());
    int r = 0;
    for (const auto& row : rows) {
        auto* kindItem = new QTableWidgetItem(kindText(row.kind));
        kindItem->setForeground(QBrush(kindColor(row.kind)));
        table_->setItem(r, 0, kindItem);

        auto* addrItem = new QTableWidgetItem(addrText(row.addr));
        addrItem->setData(Qt::UserRole, QVariant::fromValue(row.addr));
        table_->setItem(r, 1, addrItem);
        table_->setItem(r, 2, new QTableWidgetItem(row.nameA));
        table_->setItem(r, 3, new QTableWidgetItem(row.nameB));
        table_->setItem(r, 4, new QTableWidgetItem(row.sigA));
        table_->setItem(r, 5, new QTableWidgetItem(row.sigB));

        QString detail = row.note;
        if (detail.isEmpty() && row.kind ==
                WorkspaceController::ProjectDiffRow::Kind::Resized)
            detail = QStringLiteral("size %1 -> %2")
                         .arg(row.sizeA, row.sizeB);
        auto* detailItem = new QTableWidgetItem(detail);
        // Per-side comment dumps ride the tooltip — too verbose for
        // a column but exactly what an analyst wants on inspection.
        QString tip;
        if (!row.commentsA.isEmpty())
            tip += QStringLiteral("A comments:\n") + row.commentsA;
        if (!row.commentsB.isEmpty()) {
            if (!tip.isEmpty()) tip += QStringLiteral("\n\n");
            tip += QStringLiteral("B comments:\n") + row.commentsB;
        }
        if (!tip.isEmpty()) {
            if (detailItem->toolTip().isEmpty())
                detailItem->setToolTip(tip);
            for (int c = 0; c < 6; ++c)
                if (auto* it = table_->item(r, c)) it->setToolTip(tip);
        }
        table_->setItem(r, 6, detailItem);
        ++r;
    }
    table_->setUpdatesEnabled(true);
    applyFilter();

    setStatus(rows.isEmpty()
                  ? QStringLiteral("no differences")
                  : QStringLiteral("%1 change row(s)").arg(rows.size()));
    emit statusMessage(QStringLiteral("project diff: %1 change(s)")
                           .arg(rows.size()));
}

void ProjectDiffDock::clearResults() {
    table_->setRowCount(0);
    filter_->clear();
    setStatus(QString());
}

void ProjectDiffDock::applyFilter() {
    const QString needle = filter_->text();
    for (int r = 0; r < table_->rowCount(); ++r) {
        QString hay;
        for (int c = 0; c < table_->columnCount(); ++c)
            hay += table_->item(r, c)->text() + QLatin1Char(' ');
        table_->setRowHidden(r, !needle.isEmpty() &&
                                    !hay.contains(needle,
                                                  Qt::CaseInsensitive));
    }
}

void ProjectDiffDock::refreshButtons() {
    compareButton_->setEnabled(controller_ != nullptr &&
                               !pathA_.isEmpty() && !pathB_.isEmpty());
}

void ProjectDiffDock::setStatus(const QString& text) {
    statusLabel_->setText(text);
}

// ---- introspection --------------------------------------------------------

int ProjectDiffDock::rowCount() const { return table_->rowCount(); }

int ProjectDiffDock::visibleRowCount() const {
    int n = 0;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (!table_->isRowHidden(r)) ++n;
    return n;
}

void ProjectDiffDock::setFilterText(const QString& text) {
    filter_->setText(text);
}
