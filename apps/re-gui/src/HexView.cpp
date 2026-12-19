#include "HexView.hpp"

#include <QColor>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTableWidget>
#include <QVBoxLayout>

HexView::HexView(QWidget* parent) : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(4, 4, 4, 4);

    // Address bar.
    auto* bar = new QHBoxLayout;
    bar->setContentsMargins(0, 0, 0, 0);
    bar->addWidget(new QLabel(QStringLiteral("Address:"), this));
    addrEdit_ = new QLineEdit(this);
    addrEdit_->setPlaceholderText(QStringLiteral("0x…"));
    addrEdit_->setMinimumWidth(addrEdit_->fontMetrics().horizontalAdvance(
        QStringLiteral("0xffffffffffffffff  ")));
    addrEdit_->setToolTip(QStringLiteral("Hex address to dump (0x… optional)"));
    connect(addrEdit_, &QLineEdit::returnPressed, this, &HexView::navigate);
    bar->addWidget(addrEdit_);
    auto* go = new QPushButton(QStringLiteral("Go"), this);
    connect(go, &QPushButton::clicked, this, &HexView::navigate);
    bar->addWidget(go);
    bar->addStretch(1);
    layout->addLayout(bar);

    // Dump table.
    table_ = new QTableWidget(this);
    table_->setColumnCount(3);
    table_->setHorizontalHeaderLabels({QStringLiteral("Offset"),
                                       QStringLiteral("Hex"),
                                       QStringLiteral("ASCII")});
    table_->horizontalHeader()->setSectionResizeMode(
        0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(
        2, QHeaderView::Stretch);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table_->setAlternatingRowColors(true);
    connect(table_, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) {
                if (row >= 0)
                    emit addressActivated(
                        winStart_ + static_cast<dc::Addr>(row) * kRowBytes);
            });
    // Cursor tracking for collab presence: same pattern as
    // LinearDisasmView::addressChanged.
    connect(table_, &QTableWidget::currentCellChanged, this,
            [this](int, int, int, int) {
                emit addressChanged(currentAddress());
            });
    // Demand paging: whenever the visible window approaches either end
    // of the fetched buffer, pull the next aligned page.
    connect(table_->verticalScrollBar(), &QScrollBar::valueChanged, this,
            [this](int) { ensureVisible(); });
    layout->addWidget(table_, 1);

    // Status line: fetched range + mapped-section hint.
    status_ = new QLabel(this);
    status_->setStyleSheet(QStringLiteral("color: #888;"));
    layout->addWidget(status_);
}

void HexView::setController(WorkspaceController* controller) {
    controller_ = controller;
    if (controller_) {
        connect(controller_, &WorkspaceController::bytesFinished, this,
                &HexView::onBytesFinished);
    }
}

void HexView::navigate() {
    QString t = addrEdit_->text().trimmed();
    if (t.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
        t = t.mid(2);
    bool ok = false;
    const quint64 addr = t.toULongLong(&ok, 16);
    if (ok) followAddress(static_cast<dc::Addr>(addr));
}

void HexView::followAddress(dc::Addr addr) {
    if (!controller_ || !controller_->hasImage() || addr == 0) return;

    // Inside the fetched buffer: just scroll/select the row.
    const quint64 size = static_cast<quint64>(bytes_.size());
    if (size != 0 && addr >= winStart_ && addr < winStart_ + size) {
        const int row = static_cast<int>((addr - winStart_) / kRowBytes);
        if (row >= 0 && row < table_->rowCount()) {
            table_->scrollTo(table_->model()->index(row, 0),
                             QAbstractItemView::PositionAtCenter);
            table_->setCurrentCell(row, 0);
            table_->selectRow(row);
        }
        return;
    }
    loadWindow(addr);
}

void HexView::loadWindow(dc::Addr addr) {
    if (!controller_) return;
    // Invalidate any in-flight page request: its completion will not
    // match pendingBytesId_ (reset below) and is dropped.
    pendingBytesId_ = 0;
    pendingKind_ = PendingKind::None;
    pendingBytesAddr_ = 0;
    endDone_ = false;
    startDone_ = false;

    winStart_ = addr & ~static_cast<dc::Addr>(kRowBytes - 1);
    bytes_.clear();
    table_->setRowCount(0);
    addrEdit_->setText(QStringLiteral("0x%1").arg(winStart_, 0, 16));
    updateStatus();

    pendingKind_ = PendingKind::Initial;
    pendingBytesAddr_ = winStart_;
    pendingBytesId_ =
        controller_->requestBytes(winStart_, kPageBytes);
    if (pendingBytesId_ == 0) {
        // No image / rejected: leave the empty window and stop paging.
        pendingKind_ = PendingKind::None;
        endDone_ = startDone_ = true;
    }
}

void HexView::clearView() {
    pendingBytesId_ = 0;
    pendingKind_ = PendingKind::None;
    pendingBytesAddr_ = 0;
    endDone_ = false;
    startDone_ = false;
    bytes_.clear();
    winStart_ = 0;
    table_->setRowCount(0);
    updateStatus();
}

// ---- demand paging ---------------------------------------------------------

int HexView::rowHeight() const {
    if (table_->rowCount() > 0) return table_->rowHeight(0);
    return table_->verticalHeader()->defaultSectionSize();
}

void HexView::ensureVisible() {
    if (!controller_ || pendingBytesId_ != 0) return;
    const int rows = table_->rowCount();
    if (rows == 0 || bytes_.isEmpty()) return;

    const int rh = rowHeight();
    if (rh <= 0) return;
    const int top = table_->verticalScrollBar()->value();
    const int firstVis = top / rh;
    const int visCount = table_->viewport()->height() / rh + 2;
    const int lastVis = firstVis + visCount;

    if (lastVis >= rows - kEdgeMargin) {
        if (!endDone_) requestAppend();
    } else if (firstVis <= kEdgeMargin) {
        if (!startDone_) requestPrepend();
    }
}

void HexView::requestAppend() {
    const dc::Addr addr = winStart_ + static_cast<dc::Addr>(bytes_.size());
    pendingKind_ = PendingKind::Append;
    pendingBytesAddr_ = addr;
    pendingBytesId_ = controller_->requestBytes(addr, kPageBytes);
    if (pendingBytesId_ == 0) endDone_ = true;
}

void HexView::requestPrepend() {
    if (winStart_ < kPageBytes) {
        startDone_ = true;
        return;
    }
    const dc::Addr addr = winStart_ - kPageBytes;
    pendingKind_ = PendingKind::Prepend;
    pendingBytesAddr_ = addr;
    pendingBytesId_ = controller_->requestBytes(addr, kPageBytes);
    if (pendingBytesId_ == 0) startDone_ = true;
}

void HexView::appendChunk(const QByteArray& chunk) {
    const int oldRows = (bytes_.size() + kRowBytes - 1) / kRowBytes;
    bytes_.append(chunk);
    // A short/empty read means the mapped run ends here.
    if (static_cast<quint64>(chunk.size()) < kPageBytes) endDone_ = true;

    if (static_cast<quint64>(bytes_.size()) > kMaxBuffered) {
        evictFront();  // rebuilds internally
        return;
    }
    const int newRows = (bytes_.size() + kRowBytes - 1) / kRowBytes;
    if (newRows > oldRows) {
        table_->setRowCount(newRows);
        for (int r = oldRows; r < newRows; ++r) fillRow(r);
    }
    updateStatus();
}

void HexView::prependChunk(const QByteArray& chunk) {
    // Only a full page may be prepended: readBytes returns a contiguous
    // prefix from the requested address, so a short read would leave a
    // hole between the chunk and winStart_.
    if (static_cast<quint64>(chunk.size()) != kPageBytes) {
        startDone_ = true;
        return;
    }
    bytes_.prepend(chunk);
    winStart_ -= kPageBytes;
    addrEdit_->setText(QStringLiteral("0x%1").arg(winStart_, 0, 16));
    if (static_cast<quint64>(bytes_.size()) > kMaxBuffered) {
        evictTail();  // rebuilds internally
        return;
    }
    rebuildPreserve();
    updateStatus();
}

void HexView::evictFront() {
    // Drop oldest whole pages; clear startDone_ so scrolling back up
    // refetches them (a genuinely unmapped start just refails).
    while (static_cast<quint64>(bytes_.size()) > kMaxBuffered &&
           static_cast<quint64>(bytes_.size()) > kPageBytes) {
        bytes_.remove(0, static_cast<int>(kPageBytes));
        winStart_ += kPageBytes;
    }
    startDone_ = false;
    rebuildPreserve();
    updateStatus();
}

void HexView::evictTail() {
    // Drop newest whole pages; clear endDone_ likewise.
    while (static_cast<quint64>(bytes_.size()) > kMaxBuffered &&
           static_cast<quint64>(bytes_.size()) > kPageBytes) {
        bytes_.chop(static_cast<int>(kPageBytes));
    }
    endDone_ = false;
    rebuildPreserve();
    updateStatus();
}

void HexView::rebuildPreserve() {
    const int rh = rowHeight();
    const int topRow = rh > 0 ? table_->verticalScrollBar()->value() / rh : 0;
    rebuild();
    if (rh > 0) table_->verticalScrollBar()->setValue(topRow * rh);
}

void HexView::onBytesFinished(quint64 requestId, dc::Addr addr,
                              const QByteArray& bytes) {
    if (requestId != pendingBytesId_ || pendingKind_ == PendingKind::None)
        return;  // stale: superseded by a newer request or window reload
    if (addr != pendingBytesAddr_) return;
    const PendingKind kind = pendingKind_;
    pendingBytesId_ = 0;
    pendingKind_ = PendingKind::None;
    pendingBytesAddr_ = 0;

    switch (kind) {
        case PendingKind::Initial:
            bytes_ = bytes;
            if (static_cast<quint64>(bytes.size()) < kPageBytes)
                endDone_ = true;
            rebuild();
            updateStatus();
            ensureVisible();
            break;
        case PendingKind::Append:
            appendChunk(bytes);
            break;
        case PendingKind::Prepend:
            prependChunk(bytes);
            break;
        case PendingKind::None:
            break;
    }
}

void HexView::updateStatus() {
    if (!status_) return;
    if (bytes_.isEmpty()) {
        status_->setText(QStringLiteral("no data"));
        return;
    }
    const dc::Addr end = winStart_ + static_cast<dc::Addr>(bytes_.size());
    QString s = QStringLiteral("0x%1 – 0x%2  (%3 rows)")
                    .arg(winStart_, 0, 16)
                    .arg(end, 0, 16)
                    .arg((bytes_.size() + kRowBytes - 1) / kRowBytes);
    if (controller_) {
        const dc::Addr se = controller_->sectionEnd(winStart_);
        if (se != 0 && se <= end)
            s += QStringLiteral("   section ends 0x%1").arg(se, 0, 16);
    }
    if (startDone_) s += QStringLiteral("   [start of mapped data]");
    if (endDone_) s += QStringLiteral("   [end of mapped data]");
    status_->setText(s);
}

// ---- rendering -------------------------------------------------------------

dc::Addr HexView::currentAddress() const {
    const int row = table_->currentRow();
    if (bytes_.isEmpty() || row < 0 || row >= table_->rowCount())
        return 0;
    return winStart_ + static_cast<dc::Addr>(row) * kRowBytes;
}

dc::Addr HexView::reloadAddressFor(dc::Addr start, dc::Addr end) const {
    if (bytes_.isEmpty() || end <= start) return 0;
    const dc::Addr bufEnd =
        winStart_ + static_cast<dc::Addr>(bytes_.size());
    if (start >= bufEnd || end <= winStart_) return 0;
    return start > winStart_ ? start : winStart_;
}

void HexView::rebuild() {
    table_->setUpdatesEnabled(false);
    const int total = bytes_.size();
    const int rows = (total + kRowBytes - 1) / kRowBytes;
    table_->setRowCount(rows);
    for (int r = 0; r < rows; ++r) fillRow(r);
    table_->setUpdatesEnabled(true);
    // Rebuilds shift winStart_ (page prepend/eviction) — re-emit so
    // the address under an unchanged current cell stays accurate.
    emit addressChanged(currentAddress());
}

void HexView::fillRow(int r) {
    static const char* kHex = "0123456789abcdef";
    const int base = r * kRowBytes;
    const int total = bytes_.size();
    const dc::Addr rowAddr = winStart_ + static_cast<dc::Addr>(base);

    auto* offItem = new QTableWidgetItem(
        QStringLiteral("0x%1").arg(rowAddr, 0, 16));
    offItem->setData(Qt::UserRole, QVariant::fromValue(rowAddr));
    offItem->setForeground(QColor(0x9c, 0xd6, 0xff));

    QString hex;
    QString ascii;
    hex.reserve(kRowBytes * 3 + 1);
    ascii.reserve(kRowBytes);
    for (int i = 0; i < kRowBytes; ++i) {
        const int idx = base + i;
        if (idx < total) {
            const uint8_t b = static_cast<uint8_t>(bytes_.at(idx));
            hex.append(QChar(kHex[b >> 4]));
            hex.append(QChar(kHex[b & 0xf]));
            hex.append(QLatin1Char(' '));
            ascii.append((b >= 0x20 && b <= 0x7e) ? QChar(b)
                                                 : QLatin1Char('.'));
        } else {
            hex.append(QStringLiteral("   "));
            ascii.append(QLatin1Char(' '));
        }
        if (i == 7) hex.append(QLatin1Char(' '));  // 8-byte group
    }
    while (hex.endsWith(QLatin1Char(' '))) hex.chop(1);

    auto* hexItem = new QTableWidgetItem(hex);
    hexItem->setForeground(QColor(0x6a, 0x99, 0x6a));
    auto* asciiItem = new QTableWidgetItem(ascii);
    asciiItem->setForeground(QColor(0xd6, 0x9c, 0x6a));

    table_->setItem(r, 0, offItem);
    table_->setItem(r, 1, hexItem);
    table_->setItem(r, 2, asciiItem);
}
