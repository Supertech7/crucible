#include "HexView.hpp"

#include <QColor>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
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
    addrEdit_->setFixedWidth(170);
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
    layout->addWidget(table_, 1);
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

    // Inside the fetched window: just scroll/select the row.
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
    winStart_ = addr & ~static_cast<dc::Addr>(kRowBytes - 1);
    bytes_ = controller_->readBytes(winStart_, kMaxWindow);
    addrEdit_->setText(QStringLiteral("0x%1").arg(winStart_, 0, 16));
    rebuild();
}

void HexView::clearView() {
    bytes_.clear();
    winStart_ = 0;
    table_->setRowCount(0);
}

void HexView::rebuild() {
    table_->setUpdatesEnabled(false);
    const int total = bytes_.size();
    const int rows = (total + kRowBytes - 1) / kRowBytes;
    table_->setRowCount(rows);

    static const char* kHex = "0123456789abcdef";
    for (int r = 0; r < rows; ++r) {
        const int base = r * kRowBytes;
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
                const uint8_t b =
                    static_cast<uint8_t>(bytes_.at(idx));
                hex.append(QChar(kHex[b >> 4]));
                hex.append(QChar(kHex[b & 0xf]));
                hex.append(QLatin1Char(' '));
                ascii.append((b >= 0x20 && b <= 0x7e)
                                 ? QChar(b)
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
    table_->setUpdatesEnabled(true);
}
