// Tests for the re-server collaboration TCP transport
// (include/dc/collab_server.hpp + src/collab_server.cpp).
// Standalone executable (own main), linked against libdc.
//
// Covers, all in-process over 127.0.0.1 ephemeral ports:
//   * hello/welcome handshake + opsSince delta on connect
//   * local submit -> push -> server merge -> broadcast -> peer db sync
//   * pull() catch-up
//   * same-function rename conflict -> deterministic LWW winner on
//     server AND both clients
//   * disconnect/reconnect delta sync (since watermark)
//   * ephemeral presence: peer_join/presence/peer_leave relay,
//     roster snapshot for late joiners, op log untouched
//   * malformed JSON / oversize line / unknown op -> error frames,
//     never a crash
#include "dc/collab_server.hpp"
#include "dc/db.hpp"
#include "dc/gdbtcp.hpp"
#include "dc/image.hpp"

// Raw-socket helpers for the abrupt-disconnect test below (GdbTcpConn
// does not expose its socket for SO_LINGER).
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace dc;

namespace {
int failures = 0;
#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

struct TempDir {
    std::filesystem::path dir;
    explicit TempDir(const char* tag) {
        dir = std::filesystem::temp_directory_path() /
              (std::string("dc_collab_srv_test_") + tag + "_" +
               std::to_string(
                   static_cast<unsigned long long>(
                       std::chrono::steady_clock::now()
                           .time_since_epoch()
                           .count())));
        std::filesystem::create_directories(dir);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string file(const char* name) const {
        return (dir / name).string();
    }
};

// Same seeding recipe as tests/collab_tests.cpp: one RX segment
// [0x1000,0x1100), functions f1@0x1000 and f2@0x2000.
ReprojDb openSeededDb(const std::string& path) {
    auto opened = ReprojDb::open(path);
    if (!opened) {
        std::cerr << "openSeededDb: " << opened.error << "\n";
        return ReprojDb{};
    }
    ReprojDb db = std::move(opened.value);
    ImageSegment seg;
    seg.vaddr = 0x1000;
    seg.memsz = 0x100;
    seg.filesz = 0x100;
    seg.perms = Perm::Read | Perm::Exec;
    seg.space = AddrSpace::Ram;
    std::vector<uint8_t> bytes(0x100, 0x11);
    if (!db.addSegment(seg, bytes)) std::cerr << "addSegment failed\n";
    FunctionRow f1{0x1000, "f1", 0x1010, 0, kFnFlagNone, {}};
    FunctionRow f2{0x2000, "f2", 0x2010, 0, kFnFlagNone, {}};
    if (!db.upsertFunction(f1) || !db.upsertFunction(f2))
        std::cerr << "upsertFunction failed\n";
    return db;
}

std::string fnName(ReprojDb& db, Addr addr) {
    auto f = db.getFunction(addr);
    if (!f || !f->has_value()) return "<none>";
    return f->value().name;
}

// Polls `pred` until true or ~timeoutMs elapses (broadcasts are async).
bool waitFor(const std::function<bool()>& pred, int timeoutMs = 8000) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

// Connect helper: unwraps Result<unique_ptr<CollabClient>>.
std::unique_ptr<CollabClient> connectClient(const std::string& author,
                                            uint16_t port, ReprojDb* db,
                                            uint64_t since = 0) {
    auto r = CollabClient::connect(author, "127.0.0.1", port, db, since);
    if (!r) {
        std::cerr << "connectClient(" << author << "): " << r.error << "\n";
        return nullptr;
    }
    return std::move(r.value);
}

// Reads one '\n'-terminated line from a raw conn; "" on EOF/error.
std::string readRawLine(GdbTcpConn& conn) {
    std::string out;
    char b = 0;
    uint8_t byte = 0;
    while (conn.read(&byte, 1)) {
        b = static_cast<char>(byte);
        if (b == '\n') break;
        out += b;
        if (out.size() > (8u << 20)) break;  // safety
    }
    return out;
}

// ---- raw loopback TCP helpers (abrupt-disconnect test) ----
// CollabClient::disconnect() is an orderly FIN; to exercise the
// server's write-to-dead-peer path (EPIPE / WSAECONNRESET, and on
// POSIX the SIGPIPE that used to kill the process) the test needs a
// peer that vanishes with RST: SO_LINGER {onoff=1, linger=0} + close.

intptr_t rawTcpConnect(uint16_t port) {
#ifdef _WIN32
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);  // idempotent; libdc may have done it
    const SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(s, reinterpret_cast<sockaddr*>(&addr),
                  sizeof(addr)) != 0) {
        closesocket(s);
        return -1;
    }
    return static_cast<intptr_t>(s);
#else
    const int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(s, reinterpret_cast<sockaddr*>(&addr),
                  sizeof(addr)) != 0) {
        ::close(s);
        return -1;
    }
    return static_cast<intptr_t>(s);
#endif
}

void rawSendAll(intptr_t sock, const std::string& data) {
#ifdef _WIN32
    const SOCKET s = static_cast<SOCKET>(sock);
    size_t sent = 0;
    while (sent < data.size()) {
        const int w = send(s, data.data() + sent,
                           static_cast<int>(data.size() - sent), 0);
        if (w == SOCKET_ERROR || w == 0) return;
        sent += static_cast<size_t>(w);
    }
#else
    const int fd = static_cast<int>(sock);
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t w = send(fd, data.data() + sent, data.size() - sent,
                               MSG_NOSIGNAL);
        if (w <= 0) return;
        sent += static_cast<size_t>(w);
    }
#endif
}

// Abortive close: RST instead of FIN, so the peer's next read sees
// ECONNRESET and its next write sees EPIPE/SIGPIPE (POSIX).
void rawCloseRst(intptr_t sock) {
    linger l{};
    l.l_onoff = 1;
    l.l_linger = 0;
#ifdef _WIN32
    setsockopt(static_cast<SOCKET>(sock), SOL_SOCKET, SO_LINGER,
               reinterpret_cast<const char*>(&l), sizeof(l));
    closesocket(static_cast<SOCKET>(sock));
#else
    setsockopt(static_cast<int>(sock), SOL_SOCKET, SO_LINGER, &l,
               sizeof(l));
    ::close(static_cast<int>(sock));
#endif
}

// ---------------------------------------------------------------------------

void testHelloSubmitBroadcastPull() {
    TempDir td("sync");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    ReprojDb dbA = openSeededDb(td.file("a.reproj"));
    ReprojDb dbB = openSeededDb(td.file("b.reproj"));
    CollabServer server(std::move(dbS), "server");
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;

    auto cA = connectClient("alice", *started, &dbA);
    auto cB = connectClient("bob", *started, &dbB);
    CHECK(cA && cB);
    if (!cA || !cB) return;
    CHECK(cA->connected() && cB->connected());
    CHECK(cA->ping());

    // A submits a rename: applied locally, pushed, acked, broadcast.
    auto sub = cA->submit(Operation::renameFunction(0x1000, "alpha"));
    CHECK(sub);
    if (sub) CHECK(*sub >= 1);
    {
        std::lock_guard<std::mutex> lk(cA->mutex());
        CHECK(std::string(fnName(dbA, 0x1000)) == "alpha");
    }

    // B's reader thread auto-merges the broadcast -> B's db converges.
    CHECK(waitFor([&] {
        std::lock_guard<std::mutex> lk(cB->mutex());
        return std::string(fnName(dbB, 0x1000)) == "alpha";
    }));

    // Server engine saw it too.
    {
        std::lock_guard<std::mutex> lk(server.mutex());
        const std::string key =
            conflictKeyOf(Operation::renameFunction(0x1000, ""));
        const Operation* live = server.engine().log().liveForKey(key);
        CHECK(live && live->str == "alpha");
    }

    // B pulls explicitly: gets an ops frame (delta already merged, so
    // opsSince(0) on the server still returns everything -> dedup).
    auto pulled = cB->pull(0);
    CHECK(pulled && *pulled >= 1);
    {
        std::lock_guard<std::mutex> lk(cB->mutex());
        CHECK(cB->engine().opsSince(0).size() >= 1);
    }

    // B submits its own op -> A converges via broadcast.
    CHECK(cB->submit(Operation::renameFunction(0x2000, "beta")));
    CHECK(waitFor([&] {
        std::lock_guard<std::mutex> lk(cA->mutex());
        return std::string(fnName(dbA, 0x2000)) == "beta";
    }));

    CHECK(server.clientCount() >= 2);
    cA->disconnect();
    cB->disconnect();
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testConflictDeterministicWinner() {
    TempDir td("conflict");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    ReprojDb dbA = openSeededDb(td.file("a.reproj"));
    ReprojDb dbB = openSeededDb(td.file("b.reproj"));
    CollabServer server(std::move(dbS), "server");
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;
    auto cA = connectClient("alice", *started, &dbA);
    auto cB = connectClient("bob", *started, &dbB);
    CHECK(cA && cB);
    if (!cA || !cB) return;

    // Both rename the SAME function concurrently.
    CHECK(cA->submit(Operation::renameFunction(0x1000, "name_a")));
    CHECK(cB->submit(Operation::renameFunction(0x1000, "name_b")));

    // Fetch both ops for the deterministic LWW prediction.
    Operation opA, opB;
    {
        std::lock_guard<std::mutex> lk(cA->mutex());
        opA = cA->engine().localOps().front();
    }
    {
        std::lock_guard<std::mutex> lk(cB->mutex());
        opB = cB->engine().localOps().front();
    }
    CHECK(!opA.opId.empty() && !opB.opId.empty());
    const Operation& winner = opOutranks(opB, opA) ? opB : opA;
    const std::string& winnerName =
        winner.opId == opB.opId ? std::string("name_b")
                                 : std::string("name_a");
    const std::string key =
        conflictKeyOf(Operation::renameFunction(0x1000, ""));

    // Converge: both clients' logs hold both ops with the same live
    // winner, and all three dbs show the winning name.
    CHECK(waitFor([&] {
        std::lock_guard<std::mutex> lkA(cA->mutex());
        std::lock_guard<std::mutex> lkB(cB->mutex());
        std::lock_guard<std::mutex> lkS(server.mutex());
        const Operation* liveA = cA->engine().log().liveForKey(key);
        const Operation* liveB = cB->engine().log().liveForKey(key);
        const Operation* liveS = server.engine().log().liveForKey(key);
        return liveA && liveB && liveS &&
               liveA->opId == winner.opId &&
               liveB->opId == winner.opId &&
               liveS->opId == winner.opId &&
               cA->engine().log().size() == 2 &&
               cB->engine().log().size() == 2 &&
               server.engine().log().size() == 2;
    }));
    {
        std::lock_guard<std::mutex> lkA(cA->mutex());
        std::lock_guard<std::mutex> lkB(cB->mutex());
        CHECK(std::string(fnName(dbA, 0x1000)) == winnerName);
        CHECK(std::string(fnName(dbB, 0x1000)) == winnerName);
    }
    {
        std::lock_guard<std::mutex> lkS(server.mutex());
        CHECK(std::string(fnName(server.db(), 0x1000)) == winnerName);
    }
    cA->disconnect();
    cB->disconnect();
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testReconnectDeltaSync() {
    TempDir td("reconnect");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    ReprojDb dbA = openSeededDb(td.file("a.reproj"));
    ReprojDb dbC = openSeededDb(td.file("c.reproj"));
    CollabServer server(std::move(dbS), "server");
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;
    auto cA = connectClient("alice", *started, &dbA);
    auto cC = connectClient("carol", *started, &dbC);
    CHECK(cA && cC);
    if (!cA || !cC) return;

    // Baseline: one op synced to everyone.
    CHECK(cA->submit(Operation::comment(0x1000, kCommentEol, "first")));
    CHECK(waitFor([&] {
        std::lock_guard<std::mutex> lk(cC->mutex());
        return cC->engine().log().size() == 1;
    }));
    uint64_t since;
    {
        std::lock_guard<std::mutex> lk(server.mutex());
        since = server.engine().log().maxSeq();
    }
    CHECK(since >= 1);

    // Carol disconnects; alice submits two more ops while she's gone.
    cC->disconnect();
    CHECK(cA->submit(Operation::comment(0x1000, kCommentEol, "second")));
    CHECK(cA->submit(Operation::renameFunction(0x2000, "gamma")));

    // Reconnect with the old watermark: the welcome delta is exactly
    // the two ops the server recorded while Carol was gone. The new
    // client engine is fresh, so its log holds just those two ops.
    auto cC2 = connectClient("carol", *started, &dbC, since);
    CHECK(cC2);
    if (!cC2) return;
    {
        std::lock_guard<std::mutex> lk(cC2->mutex());
        CHECK(cC2->engine().log().size() == 2);
        CHECK(cC2->engine().opsSince(0).size() == 2);
    }
    // And the db effects landed.
    CHECK(waitFor([&] {
        std::lock_guard<std::mutex> lk(cC2->mutex());
        return std::string(fnName(dbC, 0x2000)) == "gamma";
    }));
    cA->disconnect();
    cC2->disconnect();
    CHECK(dbA.close());
    CHECK(dbC.close());
}

void testMalformedAndOversizeFrames() {
    TempDir td("fuzz");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    CollabServer server(std::move(dbS), "server");
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;

    std::string err;
    auto conn = GdbTcpConn::connect("127.0.0.1", *started, err);
    CHECK(conn != nullptr);
    if (!conn) return;

    auto send = [&](const std::string& s) {
        CHECK(conn->write(reinterpret_cast<const uint8_t*>(s.data()),
                          s.size()));
    };
    auto expectError = [&](const char* needle) {
        const std::string line = readRawLine(*conn);
        CHECK(line.find("\"op\":\"error\"") != std::string::npos);
        CHECK(line.find(needle) != std::string::npos);
    };

    // 1. Garbage line -> error frame, connection stays up.
    send("this is not json\n");
    expectError("malformed");

    // 2. Valid hello -> welcome.
    send("{\"op\":\"hello\",\"author\":\"raw\",\"since\":0}\n");
    {
        const std::string line = readRawLine(*conn);
        CHECK(line.find("\"op\":\"welcome\"") != std::string::npos);
    }

    // 3. Unknown op -> error frame.
    send("{\"op\":\"bogus\"}\n");
    expectError("unknown op");

    // 4. Deep nesting beyond the parser depth cap -> error, no crash.
    {
        std::string deep = "{\"op\":\"ping\",\"x\":";
        deep.append(200, '[');
        deep.append(200, ']');
        deep += "}";
        send(deep + "\n");
        expectError("malformed");
    }

    // 5. Oversize line -> error frame then connection close.
    {
        std::string big(kCollabMaxLineBytes + 64, 'x');
        big += "\n";
        CHECK(conn->write(reinterpret_cast<const uint8_t*>(big.data()),
                          big.size()));
        const std::string line = readRawLine(*conn);
        CHECK(line.find("too long") != std::string::npos);
        // Server closes after the oversize error.
        uint8_t byte = 0;
        CHECK(!conn->read(&byte, 1));  // EOF/error
    }

    // Server still alive and serving.
    auto cA = connectClient("alice", *started, nullptr);
    CHECK(cA);
    if (cA) {
        CHECK(cA->ping());
        cA->disconnect();
    }
    // Server dtor stops threads; db closes with it.
}

// Finds a peer by author in a peers() snapshot (nullopt when absent).
// Returns BY VALUE: peers() yields a temporary vector, so a pointer
// into it would dangle.
std::optional<CollabPresencePeer> findPeer(
    const std::vector<CollabPresencePeer>& peers,
    const std::string& author) {
    for (const auto& p : peers) {
        if (p.author == author) return p;
    }
    return std::nullopt;
}

void testPresenceRelay() {
    TempDir td("presence");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    ReprojDb dbA = openSeededDb(td.file("a.reproj"));
    ReprojDb dbB = openSeededDb(td.file("b.reproj"));
    CollabServer server(std::move(dbS), "server");
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;

    auto cA = connectClient("alice", *started, &dbA);
    auto cB = connectClient("bob", *started, &dbB);
    CHECK(cA && cB);
    if (!cA || !cB) return;

    // Late-joiner snapshot: bob's roster already contains alice's
    // peer_join (sent right after bob's welcome).
    CHECK(waitFor([&] {
        return findPeer(cB->peers(), "alice").has_value();
    }));
    // A client never sees its OWN join/presence echoed back.
    CHECK(!findPeer(cA->peers(), "alice").has_value());

    // Alice reports cursor/function state; bob receives it verbatim.
    CHECK(cA->sendPresenceJson(
        "{\"func\":\"f1\",\"view\":\"decompile\",\"cursor\":\"0x1000\"}"));
    CHECK(waitFor([&] {
        const auto p = findPeer(cB->peers(), "alice");
        return p.has_value() &&
               p->stateJson.find("\"f1\"") != std::string::npos &&
               p->stateJson.find("0x1000") != std::string::npos;
    }));

    // Presence is ephemeral: it must NOT enter the op log anywhere —
    // not on the relaying client, not on the server engine, and not
    // in the .reops sidecar format (ops only).
    {
        std::lock_guard<std::mutex> lkS(server.mutex());
        CHECK(server.engine().log().size() == 0);
    }
    {
        std::lock_guard<std::mutex> lkB(cB->mutex());
        CHECK(cB->engine().log().size() == 0);
    }

    // Malformed presence state is rejected client-side (not a JSON
    // object) — and the connection stays usable.
    CHECK(!cA->sendPresenceJson("not json"));
    CHECK(!cA->sendPresenceJson("[1,2]"));
    CHECK(cA->ping());

    // Presence before hello is rejected by the server.
    {
        std::string err;
        auto conn = GdbTcpConn::connect("127.0.0.1", *started, err);
        CHECK(conn != nullptr);
        if (conn) {
            const std::string frame =
                "{\"op\":\"presence\",\"state\":{\"x\":1}}\n";
            CHECK(conn->write(
                reinterpret_cast<const uint8_t*>(frame.data()),
                frame.size()));
            const std::string line = readRawLine(*conn);
            CHECK(line.find("expected hello first") !=
                  std::string::npos);
        }
    }

    // Alice disconnects -> peer_leave -> bob's roster drops her.
    cA->disconnect();
    CHECK(waitFor([&] {
        return !findPeer(cB->peers(), "alice").has_value();
    }));

    cB->disconnect();
    CHECK(dbA.close());
    CHECK(dbB.close());
}

// Regression test for the SIGPIPE/EPIPE robustness fix: peers that
// disconnect abruptly (RST) while the server still holds their
// session must not kill or wedge the server. Each round connects a
// batch of raw clients, sends hello, then RST-closes them all and
// immediately pushes an op — the broadcast walks every still-registered
// session, so any session whose reader thread has not yet reaped the
// dead socket gets a write that fails with EPIPE/WSAECONNRESET (and,
// pre-fix on POSIX, SIGPIPE). The server must keep serving.
void testAbruptDisconnectSurvives() {
    TempDir td("rst");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    ReprojDb dbA = openSeededDb(td.file("a.reproj"));
    CollabServer server(std::move(dbS), "server");
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;
    auto cA = connectClient("alice", *started, &dbA);
    CHECK(cA);
    if (!cA) return;

    for (int round = 0; round < 8; ++round) {
        std::vector<intptr_t> socks;
        for (int i = 0; i < 16; ++i) {
            const intptr_t s = rawTcpConnect(*started);
            if (s < 0) break;
            rawSendAll(s, "{\"op\":\"hello\",\"author\":\"rst" +
                            std::to_string(round) + "_" +
                            std::to_string(i) + "\",\"since\":0}\n");
            socks.push_back(s);
        }
        for (const intptr_t s : socks) rawCloseRst(s);
        CHECK(cA->submit(Operation::comment(0x1000, kCommentEol,
                                            "rst" +
                                                std::to_string(round))));
    }

    // The server survived: existing client still works, and a fresh
    // client can connect + ping. The RST'd sockets above are reaped
    // asynchronously — under load they can still count against
    // maxClients briefly, so poll for a slot instead of assuming
    // instant reaping.
    CHECK(cA->ping());
    std::unique_ptr<CollabClient> cB;
    waitFor([&] {
        cB = connectClient("bob", *started, nullptr);
        return cB != nullptr;
    });
    CHECK(cB);
    if (cB) {
        CHECK(cB->ping());
        cB->disconnect();
    }
    cA->disconnect();
    CHECK(dbA.close());
}

// Verifies maxClients cap returns "server full" and closes excess peers,
// and that disconnecting a client cleanly reaps its slot for reuse.
void testMaxClientsEnforcedAndReaped() {
    TempDir td("maxclients");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    CollabServerOptions opts;
    opts.maxClients = 3;
    CollabServer server(std::move(dbS), "server", opts);
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;

    auto c1 = connectClient("c1", *started, nullptr);
    auto c2 = connectClient("c2", *started, nullptr);
    auto c3 = connectClient("c3", *started, nullptr);
    CHECK(c1 && c2 && c3);
    if (!c1 || !c2 || !c3) return;
    CHECK(waitFor([&] { return server.clientCount() == 3; }));

    // 4th connection must receive "server full" and EOF.
    {
        std::string err;
        auto extra = GdbTcpConn::connect("127.0.0.1", *started, err);
        CHECK(extra != nullptr);
        if (extra) {
            const std::string line = readRawLine(*extra);
            CHECK(line.find("\"op\":\"error\"") != std::string::npos);
            CHECK(line.find("server full") != std::string::npos);
            uint8_t b = 0;
            CHECK(!extra->read(&b, 1));
        }
    }

    // Disconnect one client -> slot is reaped and reusable.
    c1->disconnect();
    CHECK(waitFor([&] { return server.clientCount() == 2; }));
    auto c4 = connectClient("c4", *started, nullptr);
    CHECK(c4 != nullptr);
    if (c4) {
        CHECK(c4->ping());
        c4->disconnect();
    }
    c2->disconnect();
    c3->disconnect();
    CHECK(waitFor([&] { return server.clientCount() == 0; }));
}

// Stress-tests concurrent multi-client submits + broadcasts + stop()
// while sessions are still connected (regression for the stop() UAF
// where stop() waited on `dead` after setting `dead` itself).
void testConcurrentMultiClientSyncAndStop() {
    TempDir td("concurrent");
    ReprojDb dbS = openSeededDb(td.file("s.reproj"));
    CollabServerOptions opts;
    opts.maxClients = 8;
    CollabServer server(std::move(dbS), "server", opts);
    auto started = server.start(0);
    CHECK(started);
    if (!started) return;

    constexpr int kClients = 6;
    constexpr int kOpsPerClient = 5;
    std::vector<std::unique_ptr<CollabClient>> clients;
    for (int i = 0; i < kClients; ++i) {
        auto c = connectClient("peer_" + std::to_string(i), *started, nullptr);
        CHECK(c != nullptr);
        if (!c) return;
        clients.push_back(std::move(c));
    }

    std::atomic<int> workerFailures{0};
    std::vector<std::thread> workers;
    workers.reserve(kClients);
    for (int i = 0; i < kClients; ++i) {
        workers.emplace_back([&, i] {
            for (int j = 0; j < kOpsPerClient; ++j) {
                const Addr addr = static_cast<Addr>(0x1000 + i * 0x10 + j);
                const std::string text =
                    "p" + std::to_string(i) + "_op" + std::to_string(j);
                if (!clients[i]->submit(
                        Operation::comment(addr, kCommentEol, text))) {
                    workerFailures.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (!clients[i]->ping()) {
                workerFailures.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto& t : workers) t.join();
    CHECK(workerFailures.load() == 0);

    const size_t expectedOps =
        static_cast<size_t>(kClients * kOpsPerClient);
    CHECK(waitFor([&] {
        std::lock_guard<std::mutex> lk(server.mutex());
        return server.engine().log().size() == expectedOps;
    }));
    for (int i = 0; i < kClients; ++i) {
        CHECK(waitFor([&] {
            std::lock_guard<std::mutex> lk(clients[i]->mutex());
            return clients[i]->engine().log().size() == expectedOps;
        }));
    }

    // Stop the server while all clients are still connected; must
    // cleanly wait for every detached session thread to exit.
    server.stop();
    CHECK(server.clientCount() == 0);
    for (auto& c : clients) c->disconnect();
}

}  // namespace

int main() {
    testHelloSubmitBroadcastPull();
    testConflictDeterministicWinner();
    testReconnectDeltaSync();
    testPresenceRelay();
    testMalformedAndOversizeFrames();
    testAbruptDisconnectSurvives();
    testMaxClientsEnforcedAndReaped();
    testConcurrentMultiClientSyncAndStop();

    if (failures == 0) {
        std::printf("collab_server tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "collab_server tests: %d check(s) failed\n",
                 failures);
    return 1;
}
