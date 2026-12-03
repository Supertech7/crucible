#pragma once

// GuiBridge — the Phase-7 MCP->GUI bridge server. Lets the riscv-decomp
// MCP server (src/mcp.cpp gui_* tools) drive a LIVE re-gui
// WorkspaceController session instead of only headless --rpc children.
//
// Transport: TCP on 127.0.0.1 ONLY (loopback; there is no option to
// bind a wider address — a remote MCP client must tunnel). One
// newline-delimited JSON object per line, UTF-8, capped at 1 MiB per
// line (same fuzz-hardening convention as the collab server,
// include/dc/collab_server.hpp). Up to 8 concurrent clients; ops are
// serialized on the bridge worker thread (one event loop), so a long
// decompile delays later requests — by design, matching how the GUI's
// own synchronous queries behave.
//
// Wire protocol:
//   request:  {"id":<num|string|null>,"op":"<name>","args":{...}}
//   response: {"id":<same>,"ok":true,"result":{...}}
//             {"id":<same>,"ok":false,"error":"<text>"}
//   malformed JSON / missing op -> {"id":null,"ok":false,"error":...}
//   oversize line -> error frame, then the connection is closed.
//
// Ops map onto real WorkspaceController methods (see GuiBridge.cpp for
// the table). Query ops run under the read side of
// WorkspaceController::queryLock() — the same hold the internal
// queryPool_ workers take — so they are safe against a concurrent
// openImage(). Mutating ops (rename, add_comment) call the
// self-locking controller entry points directly.
//
// Threading: GuiBridge itself lives on the GUI thread and owns a
// QThread running the QTcpServer + per-socket line readers + op
// dispatch. Ops execute on that worker thread, NOT the GUI thread, so
// a slow decompile never freezes the UI.

#include <QHostAddress>
#include <QObject>
#include <QString>

#include <cstdint>

class QThread;
class WorkspaceController;
class GuiBridgeWorker;

class GuiBridge : public QObject {
    Q_OBJECT

public:
    // `controller` must outlive the bridge (parent the bridge to the
    // window/controller owner). The bridge binds 127.0.0.1 only.
    explicit GuiBridge(WorkspaceController* controller,
                       QObject* parent = nullptr);
    ~GuiBridge() override;

    GuiBridge(const GuiBridge&) = delete;
    GuiBridge& operator=(const GuiBridge&) = delete;

    // Starts the listener on 127.0.0.1:port (port 0 = ephemeral; the
    // bound port is then available via port()). Fails cleanly with
    // `error` filled when the port is taken or the worker cannot start.
    // Calling start() twice is an error. stop() is implicit in the
    // destructor and idempotent.
    bool start(quint16 port, QString* error = nullptr);
    void stop();

    bool running() const { return running_; }
    quint16 port() const { return port_; }
    // Live client count (blocking round-trip to the worker thread).
    int clientCount() const;

    // Blocking loopback client used by --selftest-gui coverage (and
    // usable by any in-process test): connects to 127.0.0.1:port,
    // writes `request` + '\n', reads one response line. `ok` receives
    // the transport result (false on connect/timeout/oversize); the
    // returned string is the raw response line ("" on transport
    // failure). Not part of the shipped protocol surface.
    static QString roundTrip(quint16 port, const QString& request,
                             int timeoutMs = 30000, bool* ok = nullptr);

signals:
    // Emitted (queued, on the GUI thread) after a mutating op
    // succeeds, so the host can stream the edit into the active collab
    // session — bridge-driven edits propagate like menu edits.
    // `kind` is a GuiBridge edit kind: 0 = rename (a = new name),
    // 1 = setType (a = signature spec; only when an override is
    // active — clears are not representable as collab ops),
    // 2 = comment (a = kind name, b = text). `addr` is the resolved
    // function entry / comment anchor.
    void localEditApplied(int kind, quint64 addr, const QString& a,
                          const QString& b);

private:
    WorkspaceController* controller_;
    QThread* workerThread_ = nullptr;
    GuiBridgeWorker* worker_ = nullptr;
    quint16 port_ = 0;
    bool running_ = false;
};
