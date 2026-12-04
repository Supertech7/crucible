#pragma once

// HexView — byte-level hex dump of the loaded image. Classic
// offset/hex/ascii columns, 16 bytes per row, backed by
// WorkspaceController::readBytes (ProgramView::view). The address box
// navigates to an absolute address; followAddress() scrolls when the
// target is inside the fetched window and reloads it otherwise.
// Double-clicking a row asks the host to jump the disassembly there.
//
// Demand paging: the dump is a contiguous byte buffer starting at
// winStart_. The initial window is one kPageBytes chunk; scrolling
// within kEdgeMargin rows of either end asynchronously fetches the
// next aligned page (requestBytes/bytesFinished) and appends or
// prepends it. The buffer is capped at kMaxBuffered bytes — the
// opposite end is evicted (and transparently refetched on scroll-back)
// when the cap is exceeded. sectionEnd() feeds the status line.

#include "WorkspaceController.hpp"

#include <QByteArray>
#include <QWidget>

class QLabel;
class QLineEdit;
class QTableWidget;

class HexView : public QWidget {
    Q_OBJECT

public:
    explicit HexView(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller);

    // Navigate the dump: scrolls to `addr` when it lies inside the
    // fetched buffer, otherwise reloads the window starting at the
    // 16-byte-aligned address. Ignores 0 / no-controller calls.
    void followAddress(dc::Addr addr);
    void clearView();

    // Address of the row under the cursor (row start = first byte of
    // the 16-byte row), 0 when the table has no current cell.
    dc::Addr currentAddress() const;

    // Patch-invalidation helper: returns the first address of
    // [start,end) that lies inside the fetched byte buffer, or 0 when
    // the buffer does not intersect the range (or is empty). The
    // caller reloads the window at the returned address — unlike a
    // cursor-position check this catches patches anywhere in the
    // visible dump, not just under the cursor.
    dc::Addr reloadAddressFor(dc::Addr start, dc::Addr end) const;

signals:
    // Double-click on a row: jump target is the row's first byte.
    void addressActivated(dc::Addr addr);
    // Emitted when the current cell changes or the address mapping
    // shifts (page prepend/eviction rebuilds) — lets presence report
    // where the analyst is looking in the hex dump.
    void addressChanged(dc::Addr addr);

private:
    // What the single outstanding bytes request is for. Initial loads
    // replace the buffer; Append/Prepend grow it at either end.
    enum class PendingKind { None, Initial, Append, Prepend };

    void navigate();        // parse addrEdit_ and followAddress()
    void loadWindow(dc::Addr addr);
    void rebuild();
    void fillRow(int row);  // (re)create the items for one row
    int rowHeight() const;

    // Demand paging.
    void ensureVisible();    // scrollbar-driven page fetch trigger
    void requestAppend();    // fetch page at buffer end
    void requestPrepend();   // fetch page before winStart_
    void appendChunk(const QByteArray& chunk);
    void prependChunk(const QByteArray& chunk);
    void evictFront();       // drop oldest pages to enforce kMaxBuffered
    void evictTail();        // drop newest pages to enforce kMaxBuffered
    void rebuildPreserve();  // rebuild keeping approx. scroll position
    void onBytesFinished(quint64 requestId, dc::Addr addr,
                         const QByteArray& bytes);
    void updateStatus();

    WorkspaceController* controller_ = nullptr;
    QLineEdit* addrEdit_ = nullptr;
    QTableWidget* table_ = nullptr;
    QLabel* status_ = nullptr;

    dc::Addr winStart_ = 0;  // address of bytes_[0]
    QByteArray bytes_;       // contiguous fetched buffer

    // Pending page request state (at most one outstanding).
    quint64 pendingBytesId_ = 0;
    dc::Addr pendingBytesAddr_ = 0;
    PendingKind pendingKind_ = PendingKind::None;
    bool endDone_ = false;    // fetch at buffer end returned short/empty
    bool startDone_ = false;  // fetch before winStart_ returned short/empty

    static constexpr int kRowBytes = 16;
    static constexpr quint64 kPageBytes = 0x1000;    // 256 rows / fetch
    static constexpr quint64 kMaxBuffered = 0x10000; // 64 KiB cap
    static constexpr int kEdgeMargin = 24;           // rows from edge
};
