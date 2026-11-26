#pragma once

// re-server: TCP transport for the collaboration op-log sync engine
// (include/dc/collab.hpp, Phase 7). Two pieces:
//
//   CollabServer — binds a TCP port, accepts up to maxClients clients
//     (one thread per client + one accept thread, matching the
//     gdbtcp.cpp socket conventions), and speaks a minimal
//     line-delimited JSON protocol over the SyncEngine op log. The
//     server OWNS a ReprojDb + SyncEngine: every accepted op is merged
//     through engine.merge()/submit() so conflicts resolve identically
//     to .reops file sync.
//
//   CollabClient — connects to a CollabServer, performs the hello
//     handshake, auto-merges every incoming {"op":"ops"} frame into its
//     own SyncEngine (background reader thread), and offers
//     submit()/push()/pull()/ping() for local edits and catch-up.
//     Enough for two `re-server`-connected CLI instances or the future
//     GUI to stay in sync.
//
// Wire protocol (one JSON object per '\n'-terminated line; UTF-8):
//
//   client -> server                          server -> client
//   {"op":"hello","author":A,"since":N}   ->  {"op":"welcome","author":S,
//                                              "maxSeq":M,"ops":[...]}
//       `ops` is the opsSince(N) delta (may be empty).
//   {"op":"pull","since":N}              ->  {"op":"ops","ops":[...]}
//   {"op":"push","ops":[<op>,...]}       ->  {"op":"ack","applied":a,
//                                              "recorded":r,"conflicts":c,
//                                              "duplicates":d,
//                                              "rejected":[{opId,error}]}
//       followed by {"op":"ops",...} broadcasts to OTHER clients.
//   {"op":"ops","ops":[<op>,...]}        ->  (merged; broadcast to others)
//   {"op":"ping"}                         ->  {"op":"pong"}
//   anything malformed / unknown op       ->  {"op":"error","error":"..."}
//
//   <op> elements are exactly the .reops JSON-lines form produced by
//   dc::operationToJson() / consumed by dc::parseOperationJson().
//
// Fuzz hardening: lines are capped at kCollabMaxLineBytes (1 MiB); the
// envelope JSON parser has a depth cap (64); op payloads go through the
// already-hardened parseOperationJson. Oversize lines and malformed
// frames produce an {"op":"error"} reply (oversize also closes the
// connection) — never a crash.
//
// Threading: the server runs one accept thread (non-blocking listen
// socket + 100 ms select tick so stop() is prompt) plus one blocking
// reader thread per client; engine access is serialized by a single
// mutex. The client runs one reader thread that merges incoming ops
// frames into its SyncEngine; submit/push/pull serialize on the same
// mutex. Neither side is internally synchronized beyond that — do not
// share a CollabServer/CollabClient across threads without external
// locking of the non-socket methods.
//
// TLS: this slice is plaintext TCP on the loopback/LAN socket. TLS can
// be added later as a flag (e.g. CollabServerOptions::tlsCert) wrapping
// the per-client socket before the reader thread starts — the protocol
// layer is transport-agnostic line I/O.
//
// Platform: Winsock2 on Windows, BSD sockets elsewhere; ws2_32 is
// already linked into libdc. WSAStartup is lazy per-process.

#include "dc/collab.hpp"
#include "dc/db.hpp"
#include "dc/result.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace dc {

// Max bytes per protocol line (envelope included). Lines longer than
// this are rejected with an error frame and the connection is closed.
inline constexpr size_t kCollabMaxLineBytes = 1024 * 1024;

struct CollabServerOptions {
    // Bind address: "127.0.0.1" (default, loopback only) or "0.0.0.0"
    // (all IPv4 interfaces). IPv6 is not supported in this slice.
    std::string bindHost = "127.0.0.1";
    // Hard cap on simultaneous client sessions; extra connects are
    // accepted-then-closed with an {"op":"error","error":"server full"}.
    uint32_t maxClients = 32;
};

// Collaboration server: owns a ReprojDb + SyncEngine and serves the
// line-delimited op-log protocol to TCP clients.
class CollabServer {
public:
    // Takes ownership of an already-open ReprojDb (use open() below or
    // ReprojDb::open + move). authorId identifies this server's engine
    // in op logs and welcome frames.
    CollabServer(ReprojDb db, std::string authorId,
                 CollabServerOptions options = {});
    ~CollabServer();
    CollabServer(const CollabServer&) = delete;
    CollabServer& operator=(const CollabServer&) = delete;
    CollabServer(CollabServer&&) = delete;
    CollabServer& operator=(CollabServer&&) = delete;

    // Convenience: open (or create) the .reproj at `dbPath` and wrap it
    // in a server. Fails cleanly when the db cannot be opened.
    static Result<std::unique_ptr<CollabServer>> open(
        std::string authorId, const std::string& dbPath,
        CollabServerOptions options = {});

    // Binds and starts the accept thread. port == 0 picks an ephemeral
    // port; the bound port is returned (also via port()). Calling
    // start() twice is an error. stop() is implicit in the destructor.
    Result<uint16_t> start(uint16_t port = 0);
    // Idempotent: stops accepting, shuts down every client socket
    // (unblocking their reader threads), and joins all threads.
    void stop();

    bool running() const { return running_.load(std::memory_order_relaxed); }
    uint16_t port() const { return port_; }
    size_t clientCount() const;

    // Direct access to the server's engine/db (e.g. to seed ops, attach
    // a .reops sidecar, or inspect convergence). NOT thread-safe against
    // in-flight client traffic — external callers must serialize; lock
    // mutex() around engine()/db() access from other threads.
    SyncEngine& engine() { return engine_; }
    const SyncEngine& engine() const { return engine_; }
    ReprojDb& db() { return db_; }
    const std::string& authorId() const { return authorId_; }
    // Serializes engine_/db_ access (client session threads + callers
    // using engine()/db() concurrently).
    std::mutex& mutex() { return engineMutex_; }

private:
    struct Session;

    void acceptLoop();
    void sessionMain(Session* s);
    void handleLine(Session* s, const std::string& line);
    void sendFrame(Session* s, const std::string& jsonLine);

    ReprojDb db_;          // declared before engine_ (engine points here)
    SyncEngine engine_;
    std::string authorId_;
    CollabServerOptions options_;

    intptr_t listenSock_ = -1;  // SOCKET on Windows, fd elsewhere
    uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_{false};
    std::thread acceptThread_;

    mutable std::mutex clientsMutex_;
    std::vector<std::unique_ptr<Session>> clients_;

    // Serializes ALL SyncEngine/ReprojDb access (client threads + any
    // external engine() users must not race — documented above).
    std::mutex engineMutex_;
};

// Outcome of a {"op":"push"} ack.
struct CollabPushResult {
    uint64_t applied = 0;      // ops whose effect ran on the server db
    uint64_t recorded = 0;     // ops added to the server log
    uint64_t conflicts = 0;    // ops that lost their conflict key
    uint64_t duplicates = 0;   // opIds the server already knew
    // (opId, error) pairs for ops rejected by validation/db apply.
    std::vector<std::pair<std::string, std::string>> rejected;
};

// Client endpoint: owns a SyncEngine (bound to an optional local
// ReprojDb), connects to a CollabServer, and keeps itself synced.
// Incoming {"op":"ops"} frames are merged into engine() automatically
// by the reader thread.
class CollabClient {
public:
    // `db` may be nullptr (record-only client / pure relay). The client
    // does NOT own the db. Connect with connect() for the full
    // handshake; this constructor only prepares the object.
    explicit CollabClient(std::string authorId, ReprojDb* db = nullptr);
    ~CollabClient();
    CollabClient(const CollabClient&) = delete;
    CollabClient& operator=(const CollabClient&) = delete;

    // Connects to host:port, sends {"op":"hello","author":authorId,
    // "since":since}, and consumes the welcome frame (whose embedded
    // ops delta is merged into the engine). `since` is the client's
    // current log maxSeq — pass engine().log().maxSeq() on reconnect
    // for delta sync, 0 for a full catch-up. On success the reader
    // thread is running and the returned client is live.
    static Result<std::unique_ptr<CollabClient>> connect(
        const std::string& authorId, const std::string& host,
        uint16_t port, ReprojDb* db = nullptr, uint64_t since = 0);

    // Submits `op` to the LOCAL engine, then pushes every local op not
    // yet acknowledged by the server (seq > last pushed). Returns the
    // local seq on success; fails when the local submit fails OR the
    // push/ack fails.
    Result<uint64_t> submit(Operation op);
    // Pushes an explicit op batch (e.g. ops authored elsewhere) and
    // waits for the server ack. Does NOT add them to the local engine —
    // callers merging remote state should rely on pull/broadcasts.
    Result<CollabPushResult> push(std::span<const Operation> ops);
    // Requests opsSince(since) from the server. Incoming ops frames
    // (this response AND any concurrent broadcast) are auto-merged by
    // the reader thread; returns the number of ops frames received
    // while waiting (>=1 on success, including empty deltas).
    Result<size_t> pull(uint64_t since = 0);
    Result<void> ping();

    // Closes the socket and joins the reader thread. Idempotent; also
    // called by the destructor.
    void disconnect();
    bool connected() const {
        return connected_.load(std::memory_order_relaxed);
    }

    SyncEngine& engine() { return engine_; }
    const SyncEngine& engine() const { return engine_; }
    const std::string& authorId() const { return authorId_; }
    // Serializes engine_ access: the reader thread merges incoming ops
    // under this mutex, so callers inspecting engine() (or a bound db)
    // from another thread must lock it too.
    std::mutex& mutex() { return mu_; }
    // Last {"op":"error"} text seen from the server ("" when none).
    // Returns a copy (reader thread writes it concurrently).
    std::string lastError() const;

private:
    Result<void> sendJson(const std::string& line);  // sendMu_ + write
    // Sends `line`, then waits on cv_ for pred() under cvMu_. Fails on
    // disconnect or when an {"op":"error"} frame arrives first.
    template <typename Pred>
    Result<void> request(const std::string& line, Pred pred);
    void readerMain();
    void handleServerFrame(const std::string& line);

    std::string authorId_;
    SyncEngine engine_;

    intptr_t sock_ = -1;
    std::atomic<bool> connected_{false};
    std::atomic<bool> stop_{false};
    std::thread reader_;

    std::mutex mu_;        // engine_ + pushedSeq_ + lastError_
    uint64_t pushedSeq_ = 0;  // max local-op seq acknowledged by server

    std::mutex sendMu_;    // serializes socket writes

    mutable std::mutex cvMu_;  // lastError() is const
    std::condition_variable cv_;
    // Control-frame state consumed by request():
    bool ackPending_ = false;
    CollabPushResult lastAck_;
    bool pongPending_ = false;
    size_t opsFrames_ = 0;   // ops frames merged since connect
    bool errorPending_ = false;
    std::string lastError_;
};

}  // namespace dc
