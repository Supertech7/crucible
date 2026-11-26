#pragma once

// HexView — byte-level hex dump of the loaded image. Classic
// offset/hex/ascii columns, 16 bytes per row, backed by
// WorkspaceController::readBytes (ProgramView::view). The address box
// navigates to an absolute address; followAddress() scrolls when the
// target is inside the current window and reloads it otherwise.
// Double-clicking a row asks the host to jump the disassembly there.
//
// Scaffold notes: the window is a fixed-size fetch (kMaxWindow bytes)
// centered on the navigated address — there is no demand paging yet,
// so scrolling past the fetched range does not load more data.

#include "WorkspaceController.hpp"

#include <QByteArray>
#include <QWidget>

class QLineEdit;
class QTableWidget;

class HexView : public QWidget {
    Q_OBJECT

public:
    explicit HexView(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller) {
        controller_ = controller;
    }

    // Navigate the dump: scrolls to `addr` when it lies inside the
    // fetched window, otherwise reloads the window starting at the
    // 16-byte-aligned address. Ignores 0 / no-controller calls.
    void followAddress(dc::Addr addr);
    void clearView();

signals:
    // Double-click on a row: jump target is the row's first byte.
    void addressActivated(dc::Addr addr);

private:
    void navigate();        // parse addrEdit_ and followAddress()
    void loadWindow(dc::Addr addr);
    void rebuild();

    WorkspaceController* controller_ = nullptr;
    QLineEdit* addrEdit_ = nullptr;
    QTableWidget* table_ = nullptr;

    dc::Addr winStart_ = 0;  // address of bytes_[0]
    QByteArray bytes_;       // fetched window

    static constexpr int kRowBytes = 16;
    static constexpr quint64 kMaxWindow = 0x1000;  // 256 rows
};
