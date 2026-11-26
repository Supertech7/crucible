#pragma once

// TCP transport for the GDB Remote Serial Protocol server (see
// dc/gdbrsp.hpp). Two pieces:
//
//   GdbTcpListener — binds 127.0.0.1:PORT (port 0 = ephemeral), accepts
//     a single client, and hands back a connected GdbTransport. The
//     listener stays open so close()/destruction releases the port even
//     while a client session is live.
//   GdbTcpConn — a connected-socket GdbTransport (also produced by
//     GdbTcpConn::connect for the stub/gdb side; mainly useful for
//     tests and embedders).
//
// Both are blocking, full-duplex byte streams matching GdbTransport's
// contract: read() fills exactly n bytes or returns false on EOF/error;
// write() pushes all n bytes or returns false. Graceful shutdown is
// per-object: destroying the conn closes the client socket (the peer
// sees EOF), destroying the listener closes the listen socket. There is
// no mid-accept cancel — abort a pending accept() by exiting the
// process or by having the peer connect-then-close.
//
// Platform: Winsock2 on Windows (_WIN32), BSD sockets elsewhere. The
// library links ws2_32 on Windows; WSAStartup is handled internally.

#include "dc/gdbrsp.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace dc {

// Listening end of a loopback RSP TCP endpoint.
class GdbTcpListener {
public:
    GdbTcpListener() = default;
    ~GdbTcpListener();
    GdbTcpListener(const GdbTcpListener&) = delete;
    GdbTcpListener& operator=(const GdbTcpListener&) = delete;
    GdbTcpListener(GdbTcpListener&&) = delete;
    GdbTcpListener& operator=(GdbTcpListener&&) = delete;

    // Binds and listens on 127.0.0.1:port (SO_REUSEADDR semantics where
    // the platform offers them; backlog 1 — this is a single-client
    // debug stub). port == 0 picks an ephemeral port; port() then
    // reports the bound port. Returns false and fills `err` on failure
    // (bad port, address in use, socket errors).
    bool listen(uint16_t port, std::string& err);

    // Port actually bound (valid after a successful listen(); 0 before).
    uint16_t port() const { return port_; }
    bool isOpen() const { return listenSock_ >= 0; }

    // Blocks until a client connects, then returns its transport.
    // Returns nullptr and fills `err` on accept failure. Only one client
    // session is supported per listener: after accept() the listen
    // socket is closed (a second connect gets refused).
    std::unique_ptr<GdbTransport> accept(std::string& err);

    // Closes the listen socket if still open. Safe to call twice.
    void close();

private:
    intptr_t listenSock_ = -1;  // SOCKET on Windows, fd elsewhere
    uint16_t port_ = 0;
};

// Connected TCP socket as a GdbTransport.
class GdbTcpConn final : public GdbTransport {
public:
    ~GdbTcpConn() override;
    GdbTcpConn(const GdbTcpConn&) = delete;
    GdbTcpConn& operator=(const GdbTcpConn&) = delete;

    // Client side: connects to host:port (host may be a dotted IPv4
    // address or a name resolvable via getaddrinfo). Returns nullptr and
    // fills `err` on failure. TCP_NODELAY is set on the socket.
    static std::unique_ptr<GdbTcpConn> connect(const std::string& host,
                                               uint16_t port,
                                               std::string& err);

    // Server side: adopts an already-connected socket fd (used by
    // GdbTcpListener::accept). Takes ownership.
    static std::unique_ptr<GdbTcpConn> adopt(intptr_t sock);

    bool read(uint8_t* buf, size_t n) override;
    bool write(const uint8_t* buf, size_t n) override;

    // Half-closes the write side (peer sees EOF after pending data)
    // without closing the read side. Optional; the destructor closes
    // the socket entirely.
    void shutdownWrite();

private:
    explicit GdbTcpConn(intptr_t sock) : sock_(sock) {}
    intptr_t sock_ = -1;
};

}  // namespace dc
