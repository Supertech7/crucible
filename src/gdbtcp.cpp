// TCP transport for the GDB RSP server — see include/dc/gdbtcp.hpp.
// Winsock2 on Windows, BSD sockets elsewhere; sockets are blocking and
// full-duplex. WSAStartup is initialized lazily once per process
// (WSACleanup is intentionally skipped — the stub is process-lived and
// socket teardown at exit is handled by the OS).

#include "dc/gdbtcp.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

// MSG_NOSIGNAL keeps a peer's abrupt disconnect (RST/close without
// reading our last frame) from raising SIGPIPE: without it, send() on
// a reset socket delivers SIGPIPE BEFORE returning EPIPE, and the
// default disposition kills the whole process — one flapping GDB stub
// client would take down the decompiler mid-session. Same convention
// as src/collab_server.cpp and apps/re-server/tls.cpp. Defined as 0
// where the platform lacks it (send flags then behave as before).
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#include <cstdio>

namespace dc {
namespace {

#ifdef _WIN32
constexpr intptr_t kInvalidSock = -1;  // INVALID_SOCKET == (SOCKET)~0 == -1

void ensureWsa() {
    static const bool ok = [] {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    (void)ok;
}

std::string sockError(const char* what) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s: winsock error %d", what,
                  WSAGetLastError());
    return buf;
}

int recvAll(intptr_t s, char* buf, size_t n) {
    // Windows has no MSG_WAITALL; loop until n bytes or EOF/error.
    const SOCKET sock = static_cast<SOCKET>(s);
    size_t got = 0;
    while (got < n) {
        const int r = recv(sock, buf + got, static_cast<int>(n - got), 0);
        if (r == 0) return -1;              // orderly shutdown
        if (r == SOCKET_ERROR) return -2;   // error
        got += static_cast<size_t>(r);
    }
    return 0;
}

void closeSock(SOCKET s) {
    if (s != INVALID_SOCKET) closesocket(s);
}

#else  // POSIX
constexpr intptr_t kInvalidSock = -1;

void ensureWsa() {}

std::string sockError(const char* what) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s: %s", what, std::strerror(errno));
    return buf;
}

int recvAll(intptr_t fd, char* buf, size_t n) {
    const int s = static_cast<int>(fd);
    size_t got = 0;
    while (got < n) {
        const ssize_t r = recv(s, buf + got, n - got, 0);
        if (r == 0) return -1;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -2;
        }
        got += static_cast<size_t>(r);
    }
    return 0;
}

void closeSock(int fd) {
    if (fd >= 0) ::close(fd);
}

#endif

void setNoDelay(intptr_t sock) {
#ifdef _WIN32
    const int one = 1;
    setsockopt(static_cast<SOCKET>(sock), IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&one), sizeof(one));
#else
    const int one = 1;
    setsockopt(static_cast<int>(sock), IPPROTO_TCP, TCP_NODELAY, &one,
               sizeof(one));
#endif
}

}  // namespace

// ---------------------------------------------------------------------------
// GdbTcpListener
// ---------------------------------------------------------------------------

GdbTcpListener::~GdbTcpListener() { close(); }

bool GdbTcpListener::listen(uint16_t port, std::string& err) {
    close();
    err.clear();
    ensureWsa();

#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        err = sockError("socket");
        return false;
    }
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        err = sockError("socket");
        return false;
    }
#endif

    // Exclusive-ish bind semantics: POSIX gets SO_REUSEADDR (TIME_WAIT
    // rebind); Windows gets SO_EXCLUSIVEADDRUSE because its
    // SO_REUSEADDR would let a second socket steal an in-use port.
    const int one = 1;
#ifdef _WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&one), sizeof(one));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // 127.0.0.1 only

    if (::bind(static_cast<decltype(s)>(s),
               reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        err = sockError("bind 127.0.0.1");
        closeSock(s);
        return false;
    }
    // Backlog 1: single-client stub — extra connects wait in the backlog
    // until accept() or get refused after it closes the listen socket.
    if (::listen(s, 1) != 0) {
        err = sockError("listen");
        closeSock(s);
        return false;
    }

    // Resolve the actually-bound port (ephemeral when port == 0).
    sockaddr_in bound{};
#ifdef _WIN32
    int blen = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &blen) == 0)
        port_ = ntohs(bound.sin_port);
#else
    socklen_t blen = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &blen) == 0)
        port_ = ntohs(bound.sin_port);
#endif

    listenSock_ = static_cast<intptr_t>(s);
    return true;
}

std::unique_ptr<GdbTransport> GdbTcpListener::accept(std::string& err) {
    err.clear();
    if (listenSock_ < 0) {
        err = "accept: listener is closed";
        return nullptr;
    }
#ifdef _WIN32
    SOCKET cs = ::accept(static_cast<SOCKET>(listenSock_), nullptr, nullptr);
    if (cs == INVALID_SOCKET) {
        err = sockError("accept");
        close();
        return nullptr;
    }
#else
    int cs = ::accept(static_cast<int>(listenSock_), nullptr, nullptr);
    if (cs < 0) {
        err = sockError("accept");
        close();
        return nullptr;
    }
#endif
    // Single-client stub: release the listen socket so the port frees
    // immediately and later connects are refused rather than queued.
    close();
    return GdbTcpConn::adopt(static_cast<intptr_t>(cs));
}

void GdbTcpListener::close() {
    if (listenSock_ >= 0) {
#ifdef _WIN32
        closesocket(static_cast<SOCKET>(listenSock_));
#else
        ::close(static_cast<int>(listenSock_));
#endif
        listenSock_ = kInvalidSock;
    }
}

// ---------------------------------------------------------------------------
// GdbTcpConn
// ---------------------------------------------------------------------------

GdbTcpConn::~GdbTcpConn() {
    if (sock_ >= 0) {
#ifdef _WIN32
        closesocket(static_cast<SOCKET>(sock_));
#else
        ::close(static_cast<int>(sock_));
#endif
        sock_ = kInvalidSock;
    }
}

std::unique_ptr<GdbTcpConn> GdbTcpConn::connect(const std::string& host,
                                              uint16_t port,
                                              std::string& err) {
    err.clear();
    ensureWsa();

    addrinfo hints{};
    hints.ai_family = AF_INET;      // loopback IPv4 only — RSP stub scope
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
        err = "connect: cannot resolve '" + host + "'";
        return nullptr;
    }
    std::unique_ptr<GdbTcpConn> out;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
#ifdef _WIN32
        SOCKET s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
#else
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
#endif
        if (::connect(s, ai->ai_addr,
                      static_cast<int>(ai->ai_addrlen)) == 0) {
            setNoDelay(static_cast<intptr_t>(s));
            out = std::unique_ptr<GdbTcpConn>(new GdbTcpConn(
                static_cast<intptr_t>(s)));
            break;
        }
#ifdef _WIN32
        closesocket(s);
#else
        ::close(s);
#endif
    }
    ::freeaddrinfo(res);
    if (!out) err = sockError("connect");
    return out;
}

std::unique_ptr<GdbTcpConn> GdbTcpConn::adopt(intptr_t sock) {
    if (sock < 0) return nullptr;
    setNoDelay(sock);
    return std::unique_ptr<GdbTcpConn>(new GdbTcpConn(sock));
}

bool GdbTcpConn::read(uint8_t* buf, size_t n) {
    if (sock_ < 0 || n == 0) return n == 0;
    const int rc = recvAll(static_cast<intptr_t>(sock_),
                           reinterpret_cast<char*>(buf), n);
    return rc == 0;
}

bool GdbTcpConn::write(const uint8_t* buf, size_t n) {
    if (sock_ < 0) return false;
#ifdef _WIN32
    SOCKET s = static_cast<SOCKET>(sock_);
    size_t sent = 0;
    while (sent < n) {
        const int w = send(s, reinterpret_cast<const char*>(buf) + sent,
                           static_cast<int>(n - sent), 0);
        if (w == SOCKET_ERROR) return false;
        sent += static_cast<size_t>(w);
    }
#else
    int fd = static_cast<int>(sock_);
    size_t sent = 0;
    while (sent < n) {
        const ssize_t w = send(fd,
                               reinterpret_cast<const char*>(buf) + sent,
                               n - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        sent += static_cast<size_t>(w);
    }
#endif
    return true;
}

void GdbTcpConn::shutdownWrite() {
#ifdef _WIN32
    shutdown(static_cast<SOCKET>(sock_), SD_SEND);
#else
    shutdown(static_cast<int>(sock_), SHUT_WR);
#endif
}

}  // namespace dc
