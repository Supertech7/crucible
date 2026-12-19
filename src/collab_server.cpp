// re-server: TCP transport for the collaboration op-log sync engine —
// see include/dc/collab_server.hpp for the protocol + API docs.
//
// Socket conventions mirror src/gdbtcp.cpp (Winsock2 on Windows, BSD
// sockets elsewhere, lazy WSAStartup, blocking client I/O). The server
// accept loop uses a non-blocking listen socket + select() tick so
// stop() is prompt; each client gets a blocking reader thread.
//
// The line-framed JSON envelope parser below is a trimmed copy of the
// hardened subset parser in src/collab.cpp (file-local there, so a
// second self-contained copy lives here — same depth cap pattern,
// tightened to 64 for the smaller envelope). Op payloads inside
// "ops" arrays are re-serialized and fed through the public
// dc::parseOperationJson, which keeps its own validation.

#include "dc/collab_server.hpp"
#include "dc/jsonutil.hpp"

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
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// Socket helpers (same conventions as src/gdbtcp.cpp)
// ---------------------------------------------------------------------------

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

// >0 bytes read, 0 = orderly EOF, -1 = error (EINTR retried inside).
int recvSome(intptr_t s, char* buf, size_t n) {
    const SOCKET sock = static_cast<SOCKET>(s);
    const int r = recv(sock, buf, static_cast<int>(n), 0);
    if (r == 0) return 0;
    if (r == SOCKET_ERROR) return -1;
    return r;
}

void closeSock(intptr_t s) {
    if (s != kInvalidSock) closesocket(static_cast<SOCKET>(s));
}

void shutdownSock(intptr_t s) {
    if (s != kInvalidSock)
        shutdown(static_cast<SOCKET>(s), SD_BOTH);
}

void shutdownWriteSock(intptr_t s) {
    if (s != kInvalidSock)
        shutdown(static_cast<SOCKET>(s), SD_SEND);
}

int setNonBlocking(intptr_t s, bool on) {
    u_long mode = on ? 1ul : 0ul;
    return ioctlsocket(static_cast<SOCKET>(s), FIONBIO, &mode);
}

#else  // POSIX
constexpr intptr_t kInvalidSock = -1;

void ensureWsa() {}

std::string sockError(const char* what) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s: %s", what, std::strerror(errno));
    return buf;
}

int recvSome(intptr_t fd, char* buf, size_t n) {
    const int s = static_cast<int>(fd);
    const ssize_t r = recv(s, buf, n, 0);
    if (r == 0) return 0;
    if (r < 0) {
        if (errno == EINTR) return recvSome(fd, buf, n);
        return -1;
    }
    return static_cast<int>(r);
}

void closeSock(intptr_t fd) {
    if (fd != kInvalidSock) ::close(static_cast<int>(fd));
}

void shutdownSock(intptr_t fd) {
    if (fd != kInvalidSock) shutdown(static_cast<int>(fd), SHUT_RDWR);
}

void shutdownWriteSock(intptr_t fd) {
    if (fd != kInvalidSock) shutdown(static_cast<int>(fd), SHUT_WR);
}

int setNonBlocking(intptr_t fd, bool on) {
    const int s = static_cast<int>(fd);
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(s, F_SETFL,
                 on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
}

#endif

// MSG_NOSIGNAL keeps a peer's abrupt disconnect (RST/close without
// reading our last frame) from raising SIGPIPE: without it, send() on
// a reset socket delivers SIGPIPE BEFORE returning EPIPE, and the
// default disposition kills the whole process — one flapping client
// would take down the server (and every other session) with it. Same
// convention as the TLS pump in apps/re-server/tls.cpp. Defined as 0
// where the platform lacks it (send flags then behave as before).
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

bool sockSendAll(intptr_t sock, const char* data, size_t n) {
    size_t sent = 0;
    while (sent < n) {
#ifdef _WIN32
        const SOCKET s = static_cast<SOCKET>(sock);
        const int w = send(s, data + sent, static_cast<int>(n - sent), 0);
        if (w == SOCKET_ERROR) return false;
        sent += static_cast<size_t>(w);
#else
        const int fd = static_cast<int>(sock);
        const ssize_t w =
            send(fd, data + sent, n - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        sent += static_cast<size_t>(w);
#endif
    }
    return true;
}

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

void setSendTimeout(intptr_t sock, int timeoutMs) {
#ifdef _WIN32
    const DWORD tv = static_cast<DWORD>(timeoutMs);
    setsockopt(static_cast<SOCKET>(sock), SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(static_cast<int>(sock), SOL_SOCKET, SO_SNDTIMEO, &tv,
               sizeof(tv));
#endif
}

void setRecvTimeout(intptr_t sock, int timeoutMs) {
#ifdef _WIN32
    const DWORD tv = static_cast<DWORD>(timeoutMs);
    setsockopt(static_cast<SOCKET>(sock), SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(static_cast<int>(sock), SOL_SOCKET, SO_RCVTIMEO, &tv,
               sizeof(tv));
#endif
}

constexpr int kCollabSendTimeoutMs = 10000;
constexpr int kCollabDrainTimeoutMs = 2000;

// Client-side connect (same getaddrinfo loop as GdbTcpConn::connect).
Result<intptr_t> connectTcp(const std::string& host, uint16_t port,
                            std::string& err) {
    err.clear();
    ensureWsa();
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
        err = "connect: cannot resolve '" + host + "'";
        return Result<intptr_t>::failure(err);
    }
    intptr_t out = kInvalidSock;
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
            out = static_cast<intptr_t>(s);
            break;
        }
#ifdef _WIN32
        closesocket(s);
#else
        ::close(s);
#endif
    }
    ::freeaddrinfo(res);
    if (out == kInvalidSock) {
        err = sockError("connect");
        return Result<intptr_t>::failure(err);
    }
    return Result<intptr_t>::success(out);
}

// Parses a dotted-quad IPv4 bind address; "0.0.0.0" allowed.
bool parseBindHost(const std::string& host, in_addr& out) {
    return inet_pton(AF_INET, host.c_str(), &out) == 1;
}

// ---------------------------------------------------------------------------
// Line-framed protocol I/O. One JSON object per '\n'-terminated line.
// Bounded: a pending line longer than kCollabMaxLineBytes is rejected.
// ---------------------------------------------------------------------------

enum class LineStatus { kLine, kEof, kError, kTooLong };

// `pending` carries a partial line across calls. Strips a trailing '\r'.
LineStatus readProtocolLine(intptr_t sock, std::string& pending,
                            std::string& line, std::string& err) {
    err.clear();
    for (;;) {
        const size_t nl = pending.find('\n');
        if (nl != std::string::npos) {
            // A '\n' can arrive in the same recv chunk that pushes
            // pending past the cap — the size check below only sees
            // pending WITHOUT a newline, so an over-cap line would
            // otherwise be delivered whole and rejected later as
            // "malformed" instead of "too long". Reject on line length.
            if (nl >= kCollabMaxLineBytes) {
                err = "line exceeds " +
                      std::to_string(kCollabMaxLineBytes) + " bytes";
                return LineStatus::kTooLong;
            }
            line = pending.substr(0, nl);
            pending.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return LineStatus::kLine;
        }
        if (pending.size() >= kCollabMaxLineBytes) {
            err = "line exceeds " +
                  std::to_string(kCollabMaxLineBytes) + " bytes";
            return LineStatus::kTooLong;
        }
        char buf[8192];
        const int n = recvSome(sock, buf, sizeof(buf));
        if (n == 0) return LineStatus::kEof;
        if (n < 0) {
            err = sockError("recv");
            return LineStatus::kError;
        }
        pending.append(buf, static_cast<size_t>(n));
    }
}

bool writeLineRaw(intptr_t sock, const std::string& line) {
    return sockSendAll(sock, line.data(), line.size()) &&
           sockSendAll(sock, "\n", 1);
}

// ---------------------------------------------------------------------------
// Minimal JSON envelope parser — trimmed copy of the subset parser in
// src/collab.cpp (recursive descent, depth-capped at 64).
// ---------------------------------------------------------------------------

struct Json {
    enum class Type { Null, Bool, Num, Str, Arr, Obj };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string numRaw;  // literal text, preserved verbatim
    std::string str;
    std::vector<Json> arr;
    std::vector<std::pair<std::string, Json>> obj;

    const Json* find(const std::string& key) const {
        if (type != Type::Obj) return nullptr;
        for (const auto& [k, v] : obj) {
            if (k == key) return &v;
        }
        return nullptr;
    }
};

class JsonParser {
  public:
    static bool parse(const std::string& text, Json& out) {
        JsonParser p(text);
        p.skipWs();
        if (!p.value(out)) return false;
        p.skipWs();
        return p.pos_ == p.text_.size();
    }

  private:
    explicit JsonParser(const std::string& text)
        : text_(text), pos_(0), depth_(0) {}

    const std::string& text_;
    size_t pos_;
    size_t depth_;
    static constexpr size_t kMaxDepth = 64;

    void skipWs() {
        while (pos_ < text_.size() &&
               (text_[pos_] == ' ' || text_[pos_] == '\t' ||
                text_[pos_] == '\n' || text_[pos_] == '\r')) {
            ++pos_;
        }
    }
    bool consume(char c) {
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }
    bool literal(const char* word) {
        const size_t n = std::strlen(word);
        if (text_.compare(pos_, n, word) == 0) {
            pos_ += n;
            return true;
        }
        return false;
    }

    bool value(Json& out) {
        skipWs();
        if (pos_ >= text_.size()) return false;
        switch (text_[pos_]) {
            case 'n':
                if (!literal("null")) return false;
                out = Json{};
                return true;
            case 't':
                if (!literal("true")) return false;
                out.type = Json::Type::Bool;
                out.boolean = true;
                return true;
            case 'f':
                if (!literal("false")) return false;
                out.type = Json::Type::Bool;
                out.boolean = false;
                return true;
            case '"':
                return string(out);
            case '[':
            case '{': {
                if (depth_ >= kMaxDepth) return false;
                ++depth_;
                const bool ok = text_[pos_] == '[' ? array(out) : object(out);
                --depth_;
                return ok;
            }
            default:
                return number(out);
        }
    }

    bool number(Json& out) {
        const char* p = text_.data() + pos_;
        const char* const end = text_.data() + text_.size();
        auto digit = [&]() { return p < end && *p >= '0' && *p <= '9'; };
        if (p < end && *p == '-') ++p;
        if (p < end && *p == '0') {
            ++p;
        } else if (p < end && *p >= '1' && *p <= '9') {
            while (digit()) ++p;
        } else {
            return false;
        }
        if (p < end && *p == '.') {
            ++p;
            if (!digit()) return false;
            while (digit()) ++p;
        }
        if (p < end && (*p == 'e' || *p == 'E')) {
            ++p;
            if (p < end && (*p == '+' || *p == '-')) ++p;
            if (!digit()) return false;
            while (digit()) ++p;
        }
        char* strEnd = nullptr;
        const double d = std::strtod(text_.data() + pos_, &strEnd);
        if (strEnd != p || !std::isfinite(d)) return false;
        out.type = Json::Type::Num;
        out.number = d;
        out.numRaw.assign(text_.data() + pos_,
                          static_cast<size_t>(p - (text_.data() + pos_)));
        pos_ += static_cast<size_t>(p - (text_.data() + pos_));
        return true;
    }

    static void appendUtf8(std::string& out, uint32_t cp) {
        if (cp < 0x80) {
            out += static_cast<char>(cp);
        } else if (cp < 0x800) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    bool hex4(uint32_t& cp) {
        if (pos_ + 4 > text_.size()) return false;
        cp = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            cp <<= 4;
            if (c >= '0' && c <= '9') cp |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                cp |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                cp |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }

    bool string(Json& out) {
        if (!consume('"')) return false;
        std::string s;
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') {
                out.type = Json::Type::Str;
                out.str = std::move(s);
                return true;
            }
            if (c == '\\') {
                if (pos_ >= text_.size()) return false;
                const char e = text_[pos_++];
                switch (e) {
                    case '"': s += '"'; break;
                    case '\\': s += '\\'; break;
                    case '/': s += '/'; break;
                    case 'b': s += '\b'; break;
                    case 'f': s += '\f'; break;
                    case 'n': s += '\n'; break;
                    case 'r': s += '\r'; break;
                    case 't': s += '\t'; break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF &&
                            pos_ + 6 <= text_.size() &&
                            text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            uint32_t lo = 0;
                            if (hex4(lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                                cp = 0x10000 + ((cp - 0xD800) << 10) +
                                     (lo - 0xDC00);
                            } else {
                                cp = 0xFFFD;
                            }
                        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                            cp = 0xFFFD;
                        }
                        appendUtf8(s, cp);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                s += c;
            }
        }
        return false;
    }

    bool array(Json& out) {
        if (!consume('[')) return false;
        out.type = Json::Type::Arr;
        skipWs();
        if (consume(']')) return true;
        while (true) {
            Json elem;
            if (!value(elem)) return false;
            out.arr.push_back(std::move(elem));
            skipWs();
            if (consume(']')) return true;
            if (!consume(',')) return false;
        }
    }

    bool object(Json& out) {
        if (!consume('{')) return false;
        out.type = Json::Type::Obj;
        skipWs();
        if (consume('}')) return true;
        while (true) {
            skipWs();
            Json key;
            if (!string(key)) return false;
            skipWs();
            if (!consume(':')) return false;
            Json val;
            if (!value(val)) return false;
            out.obj.emplace_back(std::move(key.str), std::move(val));
            skipWs();
            if (consume('}')) return true;
            if (!consume(',')) return false;
        }
    }
};

void jsonEscapeInto(std::string& out, const std::string& s) {
    dc::jsonutil::escapeInto(out, s);
}

void jsonDumpInto(std::string& out, const Json& j) {
    switch (j.type) {
        case Json::Type::Null:
            out += "null";
            break;
        case Json::Type::Bool:
            out += j.boolean ? "true" : "false";
            break;
        case Json::Type::Num:
            if (!j.numRaw.empty()) {
                out += j.numRaw;
                break;
            }
            {
                char buf[64];
                if (j.number == std::floor(j.number) &&
                    std::abs(j.number) < 1e15) {
                    std::snprintf(buf, sizeof(buf), "%.0f", j.number);
                } else {
                    std::snprintf(buf, sizeof(buf), "%.17g", j.number);
                }
                out += buf;
            }
            break;
        case Json::Type::Str:
            out += '"';
            jsonEscapeInto(out, j.str);
            out += '"';
            break;
        case Json::Type::Arr:
            out += '[';
            for (size_t i = 0; i < j.arr.size(); ++i) {
                if (i) out += ',';
                jsonDumpInto(out, j.arr[i]);
            }
            out += ']';
            break;
        case Json::Type::Obj:
            out += '{';
            for (size_t i = 0; i < j.obj.size(); ++i) {
                if (i) out += ',';
                out += '"';
                jsonEscapeInto(out, j.obj[i].first);
                out += "\":";
                jsonDumpInto(out, j.obj[i].second);
            }
            out += '}';
            break;
    }
}

std::string jsonDump(const Json& j) {
    std::string out;
    jsonDumpInto(out, j);
    return out;
}

bool jsonToStr(const Json* j, std::string& out) {
    if (!j || j->type != Json::Type::Str) return false;
    out = j->str;
    return true;
}

// Strict uint64 read: JSON number (integral, in range) or numeric
// string. Mirrors jsonToU64 in src/collab.cpp.
bool jsonToU64(const Json* j, uint64_t& out) {
    if (!j) return false;
    if (j->type == Json::Type::Num) {
        const std::string& raw = j->numRaw;
        if (!raw.empty()) {
            const bool simple =
                raw.find_first_of("-+.eE") == std::string::npos;
            if (simple) {
                errno = 0;
                char* end = nullptr;
                const unsigned long long v =
                    std::strtoull(raw.c_str(), &end, 10);
                if (errno == 0 && end && *end == '\0') {
                    out = static_cast<uint64_t>(v);
                    return true;
                }
            }
        }
        if (j->number >= 0 && j->number <= 9007199254740991.0 &&
            std::floor(j->number) == j->number) {
            out = static_cast<uint64_t>(j->number);
            return true;
        }
        return false;
    }
    if (j->type == Json::Type::Str) {
        const std::string& s = j->str;
        if (s.empty()) return false;
        errno = 0;
        char* end = nullptr;
        const unsigned long long v = std::strtoull(s.c_str(), &end, 0);
        if (errno == 0 && end && *end == '\0') {
            out = static_cast<uint64_t>(v);
            return true;
        }
    }
    return false;
}

// ---- frame builders ----

void appendEscaped(std::string& out, const std::string& s) {
    jsonEscapeInto(out, s);
}

// {"op":"ops","ops":[<operationToJson>,...]}
std::string opsFrameJson(const char* opName,
                         const std::vector<Operation>& ops) {
    std::string out = "{\"op\":\"";
    out += opName;
    out += "\",\"ops\":[";
    for (size_t i = 0; i < ops.size(); ++i) {
        if (i) out += ',';
        out += operationToJson(ops[i]);
    }
    out += "]}";
    return out;
}

std::string errorFrameJson(const std::string& msg) {
    std::string out = "{\"op\":\"error\",\"error\":\"";
    appendEscaped(out, msg);
    out += "\"}";
    return out;
}

std::string ackFrameJson(const MergeReport& rep,
                         const std::vector<std::pair<std::string, std::string>>&
                             extraRejected) {
    std::string out = "{\"op\":\"ack\",\"applied\":";
    out += std::to_string(rep.applied);
    out += ",\"recorded\":";
    out += std::to_string(rep.recorded);
    out += ",\"conflicts\":";
    out += std::to_string(rep.conflicts.size());
    out += ",\"conflicted\":";
    out += std::to_string(rep.conflicted);
    out += ",\"duplicates\":";
    out += std::to_string(rep.duplicates);
    out += ",\"rejected\":[";
    bool first = true;
    auto emit = [&](const std::string& opId, const std::string& err) {
        if (!first) out += ',';
        first = false;
        out += "{\"opId\":\"";
        appendEscaped(out, opId);
        out += "\",\"error\":\"";
        appendEscaped(out, err);
        out += "\"}";
    };
    for (const RejectedOp& r : rep.rejected) emit(r.opId, r.error);
    for (const auto& [id, err] : extraRejected) emit(id, err);
    out += "]}";
    return out;
}

// ---- frame parsers ----

// Parses a JSON "ops" array element list into Operations. Elements that
// fail dc::parseOperationJson are collected into `bad` as (opId, error)
// pairs (opId best-effort from the raw element). Returns false only
// when `arr` itself is missing/not an array.
bool parseOpsArray(const Json* arr, std::vector<Operation>& ops,
                   std::vector<std::pair<std::string, std::string>>& bad) {
    if (!arr || arr->type != Json::Type::Arr) return false;
    for (const Json& elem : arr->arr) {
        std::string opId;
        jsonToStr(elem.find("opId"), opId);
        const std::string text = jsonDump(elem);
        auto op = parseOperationJson(text);
        if (op) {
            ops.push_back(std::move(op.value));
        } else {
            bad.emplace_back(std::move(opId), std::move(op.error));
        }
    }
    return true;
}

}  // namespace

// ===========================================================================
// CollabServer
// ===========================================================================

struct SessionState {
    intptr_t sock = kInvalidSock;
    // Peer identity + ephemeral presence. `author`/`presenceState`/
    // `hasPresence` are written under clientsMutex_ and READ by other
    // sessions' threads under clientsMutex_.
    std::string author;
    std::atomic<bool> helloSeen{false};
    Json presenceState;   // last {"op":"presence"} state object
    bool hasPresence = false;
    std::atomic<bool> dead{false};
    std::atomic<bool> exited{false};
    std::mutex exitedMu;
    std::condition_variable exitedCv;
    std::atomic<bool> sockDone{false};  // close-once guard
    std::mutex sendMu;
};

struct CollabServer::Session {
    std::shared_ptr<SessionState> state = std::make_shared<SessionState>();
};

namespace {

void closeSessionSock(SessionState& st) {
    std::lock_guard<std::mutex> lk(st.sendMu);
    if (!st.sockDone.exchange(true, std::memory_order_relaxed)) {
        shutdownSock(st.sock);
        closeSock(st.sock);
        st.sock = kInvalidSock;
    }
}

void sendFrameState(SessionState& st, const std::string& jsonLine) {
    if (st.dead.load(std::memory_order_relaxed)) return;
    std::lock_guard<std::mutex> lk(st.sendMu);
    if (st.dead.load(std::memory_order_relaxed) ||
        st.sockDone.load(std::memory_order_relaxed) ||
        st.sock == kInvalidSock) {
        return;
    }
    if (!writeLineRaw(st.sock, jsonLine)) {
        st.dead.store(true, std::memory_order_relaxed);
    }
}

}  // namespace

CollabServer::CollabServer(ReprojDb db, std::string authorId,
                           CollabServerOptions options)
    : db_(std::move(db)),
      engine_(authorId, &db_),
      authorId_(std::move(authorId)),
      options_(std::move(options)) {}

CollabServer::~CollabServer() { stop(); }

Result<std::unique_ptr<CollabServer>> CollabServer::open(
    std::string authorId, const std::string& dbPath,
    CollabServerOptions options) {
    auto db = ReprojDb::open(dbPath);
    if (!db) return Result<std::unique_ptr<CollabServer>>::failure(db.error);
    return Result<std::unique_ptr<CollabServer>>::success(
        std::unique_ptr<CollabServer>(new CollabServer(
            std::move(db.value), std::move(authorId), std::move(options))));
}

Result<uint16_t> CollabServer::start(uint16_t port) {
    if (running_.load(std::memory_order_relaxed)) {
        return Result<uint16_t>::failure("server already running");
    }
    ensureWsa();

#ifdef _WIN32
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET)
        return Result<uint16_t>::failure(sockError("socket"));
#else
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) return Result<uint16_t>::failure(sockError("socket"));
#endif

    const int one = 1;
#ifdef _WIN32
    setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&one), sizeof(one));
#else
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif

    in_addr bindAddr{};
    if (!parseBindHost(options_.bindHost, bindAddr)) {
        closeSock(static_cast<intptr_t>(ls));
        return Result<uint16_t>::failure("bad bindHost '" +
                                         options_.bindHost + "'");
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr = bindAddr;
    if (::bind(static_cast<decltype(ls)>(ls),
               reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        const std::string e =
            "bind " + options_.bindHost + ": " +
            sockError("bind");
        closeSock(static_cast<intptr_t>(ls));
        return Result<uint16_t>::failure(e);
    }
    const uint64_t backlog =
        std::min<uint64_t>(static_cast<uint64_t>(options_.maxClients) + 4ull,
                           1024ull);
    if (::listen(ls, static_cast<int>(backlog)) != 0) {
        const std::string e = sockError("listen");
        closeSock(static_cast<intptr_t>(ls));
        return Result<uint16_t>::failure(e);
    }

    // Resolve the bound port (ephemeral when port == 0).
    sockaddr_in bound{};
#ifdef _WIN32
    int blen = sizeof(bound);
    if (getsockname(ls, reinterpret_cast<sockaddr*>(&bound), &blen) == 0)
        port_ = ntohs(bound.sin_port);
#else
    socklen_t blen = sizeof(bound);
    if (getsockname(ls, reinterpret_cast<sockaddr*>(&bound), &blen) == 0)
        port_ = ntohs(bound.sin_port);
#endif

    listenSock_ = static_cast<intptr_t>(ls);
    // Non-blocking accept + select tick: stop() closes promptly.
    setNonBlocking(listenSock_, true);
    stop_.store(false, std::memory_order_relaxed);
    running_.store(true, std::memory_order_relaxed);
    acceptThread_ = std::thread([this] { acceptLoop(); });
    return Result<uint16_t>::success(port_);
}

void CollabServer::stop() {
    const bool wasRunning =
        running_.exchange(false, std::memory_order_relaxed);
    if (!wasRunning && listenSock_ == kInvalidSock) return;
    stop_.store(true, std::memory_order_relaxed);

    if (acceptThread_.joinable()) acceptThread_.join();
    if (listenSock_ != kInvalidSock) {
        closeSock(listenSock_);  // acceptLoop also closes; guard below
        listenSock_ = kInvalidSock;
    }

    std::vector<std::unique_ptr<Session>> toJoin;
    {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        toJoin = std::move(clients_);
    }
    // Signal every session and wake blocked recv()/send() calls. Because
    // stop() won removing these sessions from clients_, sessionMain() will
    // NOT close their sockets — they remain valid until after exited==true.
    for (auto& s : toJoin) {
        s->state->dead.store(true, std::memory_order_relaxed);
        if (s->state->sock != kInvalidSock) shutdownSock(s->state->sock);
    }
    // Wait for every detached session thread to finish exiting before
    // closing sockets and destroying Session objects (or returning to
    // ~CollabServer).
    for (auto& s : toJoin) {
        {
            std::unique_lock<std::mutex> lk(s->state->exitedMu);
            s->state->exitedCv.wait(lk, [&] {
                return s->state->exited.load(std::memory_order_relaxed);
            });
        }
        closeSessionSock(*s->state);
    }
}

size_t CollabServer::clientCount() const {
    std::lock_guard<std::mutex> lk(clientsMutex_);
    return clients_.size();
}

void CollabServer::acceptLoop() {
    while (!stop_.load(std::memory_order_relaxed)) {
#ifdef _WIN32
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(static_cast<SOCKET>(listenSock_), &rfds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000;  // 100 ms tick
        const int r = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(static_cast<int>(listenSock_), &rfds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
        const int r = ::select(static_cast<int>(listenSock_) + 1, &rfds,
                               nullptr, nullptr, &tv);
#endif
        if (r <= 0) continue;  // timeout or error: re-check stop_

        // Drain pending connects (non-blocking accept).
        for (;;) {
#ifdef _WIN32
            SOCKET cs = ::accept(static_cast<SOCKET>(listenSock_),
                                 nullptr, nullptr);
            if (cs == INVALID_SOCKET) break;
#else
            int cs = ::accept(static_cast<int>(listenSock_), nullptr,
                              nullptr);
            if (cs < 0) break;
#endif
            // Accepted sockets are blocking on both platforms (POSIX
            // clears nothing — explicitly ensure blocking anyway).
            setNonBlocking(static_cast<intptr_t>(cs), false);
            setNoDelay(static_cast<intptr_t>(cs));
            setSendTimeout(static_cast<intptr_t>(cs), kCollabSendTimeoutMs);
            const intptr_t csock = static_cast<intptr_t>(cs);

            Session* raw = nullptr;
            {
                std::lock_guard<std::mutex> lk(clientsMutex_);
                if (clients_.size() < options_.maxClients) {
                    auto s = std::make_unique<Session>();
                    s->state->sock = csock;
                    raw = s.get();
                    clients_.push_back(std::move(s));
                }
            }
            if (!raw) {
                writeLineRaw(csock, errorFrameJson("server full"));
                closeSock(csock);
                continue;
            }
            std::thread([this, raw] { sessionMain(raw); }).detach();
        }
    }
    if (listenSock_ != kInvalidSock) {
        closeSock(listenSock_);
        listenSock_ = kInvalidSock;
    }
}

void CollabServer::sendFrame(Session* s, const std::string& jsonLine) {
    sendFrameState(*s->state, jsonLine);
}

void CollabServer::sessionMain(Session* s) {
    std::shared_ptr<SessionState> selfState = s->state;
    std::string pending;
    for (;;) {
        if (stop_.load(std::memory_order_relaxed) ||
            selfState->dead.load(std::memory_order_relaxed)) {
            break;
        }
        std::string line, err;
        const LineStatus st =
            readProtocolLine(selfState->sock, pending, line, err);
        if (st == LineStatus::kLine) {
            handleLine(s, line);
            continue;
        }
        if (st == LineStatus::kTooLong) {
            sendFrameState(*selfState, errorFrameJson("line too long"));
            // Half-close our write side so the peer reliably receives
            // the error + FIN, then DRAIN until it closes (or a cap).
            // Closing with unread receive data would RST and could
            // truncate the error frame in flight — this avoids that.
            shutdownWriteSock(selfState->sock);
            selfState->dead.store(true, std::memory_order_relaxed);
            setRecvTimeout(selfState->sock, kCollabDrainTimeoutMs);
            size_t drained = 0;
            constexpr size_t kDrainCap = 16u << 20;
            char buf[8192];
            while (!stop_.load(std::memory_order_relaxed) &&
                   drained < kDrainCap) {
                const int n = recvSome(selfState->sock, buf, sizeof(buf));
                if (n <= 0) break;
                drained += static_cast<size_t>(n);
            }
        } else if (st == LineStatus::kError) {
            // recv failure — nothing to report to the peer.
        }
        break;  // EOF / error / oversize: close the session
    }
    // Ephemeral presence: a hello'd peer leaving the roster. Snapshot
    // recipients under clientsMutex_, then send outside the lock so a
    // slow peer cannot block accept/disconnect/broadcast for everyone.
    if (selfState->helloSeen.load(std::memory_order_relaxed)) {
        std::string leave = "{\"op\":\"peer_leave\",\"author\":\"";
        appendEscaped(leave, selfState->author);
        leave += "\"}";
        std::vector<std::shared_ptr<SessionState>> targets;
        {
            std::lock_guard<std::mutex> lk(clientsMutex_);
            targets.reserve(clients_.size());
            for (const auto& c : clients_) {
                if (c.get() != s &&
                    !c->state->dead.load(std::memory_order_relaxed)) {
                    targets.push_back(c->state);
                }
            }
        }
        for (const auto& t : targets) {
            sendFrameState(*t, leave);
        }
    }
    // Remove from clients_ and close the socket exactly once. Whichever
    // of sessionMain() or stop() wins removing `s` from clients_ owns
    // closing `s->sock` and destroying `s` — eliminating any fd-reuse or
    // use-after-free race.
    selfState->dead.store(true, std::memory_order_relaxed);
    std::unique_ptr<Session> self;
    {
        std::lock_guard<std::mutex> lk(clientsMutex_);
        for (auto it = clients_.begin(); it != clients_.end(); ++it) {
            if (it->get() == s) {
                self = std::move(*it);
                clients_.erase(it);
                break;
            }
        }
    }
    if (self) {
        closeSessionSock(*selfState);
    } else {
        // stop() moved `s` into toJoin and is waiting on `exited`.
        // Signal exited and do not touch `s` again.
        std::lock_guard<std::mutex> lk(selfState->exitedMu);
        selfState->exited.store(true, std::memory_order_relaxed);
        selfState->exitedCv.notify_all();
    }
}

namespace {

// Merge outcome captured under engineMutex_.
struct ServerMerge {
    MergeReport report;
    std::vector<Operation> newOps;  // seq > prevMax, broadcast payload
};

}  // namespace

void CollabServer::handleLine(Session* s, const std::string& line) {
    Json j;
    if (!JsonParser::parse(line, j) || j.type != Json::Type::Obj) {
        sendFrame(s, errorFrameJson("malformed JSON frame"));
        return;
    }
    std::string op;
    if (!jsonToStr(j.find("op"), op) || op.empty()) {
        sendFrame(s, errorFrameJson("missing/invalid \"op\" field"));
        return;
    }

    if (op == "hello") {
        std::string author;
        if (!jsonToStr(j.find("author"), author) || author.empty() ||
            author.size() > 256) {
            sendFrame(s, errorFrameJson("hello: bad author"));
            return;
        }
        uint64_t since = 0;
        if (const Json* f = j.find("since")) {
            if (!jsonToU64(f, since)) {
                sendFrame(s, errorFrameJson("hello: bad since"));
                return;
            }
        }
        // Optional client proto (informational only — presence is
        // always offered by this server; old clients ignore the new
        // frame types). Absent/invalid values are tolerated.
        if (const Json* f = j.find("proto")) {
            uint64_t clientProto = 0;
            (void)jsonToU64(f, clientProto);  // recorded nowhere: v1 is additive
        }
        std::string welcome;
        {
            std::lock_guard<std::mutex> lk(engineMutex_);
            welcome = "{\"op\":\"welcome\",\"author\":\"";
            appendEscaped(welcome, engine_.authorId());
            welcome += "\",\"proto\":";
            welcome += std::to_string(kCollabProtoVersion);
            welcome += ",\"maxSeq\":";
            welcome += std::to_string(engine_.log().maxSeq());
            welcome += ",\"ops\":[";
            const auto delta = engine_.opsSince(since);
            for (size_t i = 0; i < delta.size(); ++i) {
                if (i) welcome += ',';
                welcome += operationToJson(delta[i]);
            }
            welcome += "]}";
        }
        sendFrame(s, welcome);

        // Ephemeral presence roster (proto >= 1). Snapshot targets +
        // roster under clientsMutex_, then send outside the lock.
        std::string join = "{\"op\":\"peer_join\",\"author\":\"";
        appendEscaped(join, author);
        join += "\"}";
        std::vector<std::shared_ptr<SessionState>> targets;
        std::vector<std::pair<std::string, std::string>> roster;
        {
            std::lock_guard<std::mutex> clk(clientsMutex_);
            s->state->author = author;
            s->state->helloSeen.store(true, std::memory_order_relaxed);
            targets.reserve(clients_.size());
            for (const auto& c : clients_) {
                if (c.get() == s ||
                    c->state->dead.load(std::memory_order_relaxed) ||
                    !c->state->helloSeen.load(std::memory_order_relaxed)) {
                    continue;
                }
                targets.push_back(c->state);
                roster.emplace_back(
                    c->state->author,
                    c->state->hasPresence ? jsonDump(c->state->presenceState)
                                          : std::string());
            }
        }
        for (const auto& t : targets) {
            sendFrameState(*t, join);
        }
        for (const auto& [peerAuthor, state] : roster) {
            std::string f = "{\"op\":\"peer_join\",\"author\":\"";
            appendEscaped(f, peerAuthor);
            f += "\"}";
            sendFrame(s, f);
            if (!state.empty()) {
                std::string pf = "{\"op\":\"presence\",\"author\":\"";
                appendEscaped(pf, peerAuthor);
                pf += "\",\"state\":";
                pf += state;
                pf += "}";
                sendFrame(s, pf);
            }
        }
        return;
    }

    if (!s->state->helloSeen.load(std::memory_order_relaxed)) {
        sendFrame(s, errorFrameJson("expected hello first"));
        return;
    }

    if (op == "ping") {
        sendFrame(s, "{\"op\":\"pong\"}");
        return;
    }

    if (op == "pull") {
        uint64_t since = 0;
        if (const Json* f = j.find("since")) {
            if (!jsonToU64(f, since)) {
                sendFrame(s, errorFrameJson("pull: bad since"));
                return;
            }
        }
        std::string frame;
        {
            std::lock_guard<std::mutex> lk(engineMutex_);
            frame = opsFrameJson("ops", engine_.opsSince(since));
        }
        sendFrame(s, frame);
        return;
    }

    if (op == "presence") {
        // Ephemeral per-connection state: relayed verbatim to the
        // OTHER clients, stored on the session for late-joiner
        // snapshots. Never touches engine_/OpLog/.reops/LWW.
        Json state;
        state.type = Json::Type::Obj;
        if (const Json* st = j.find("state")) {
            if (st->type != Json::Type::Obj) {
                sendFrame(s, errorFrameJson(
                    "presence: \"state\" must be a JSON object"));
                return;
            }
            state = *st;
        }
        const std::string stateText = jsonDump(state);
        // Cap relayed state well under the line limit: presence is
        // high-frequency UI data, not a payload channel.
        if (stateText.size() > 65536) {
            sendFrame(s, errorFrameJson("presence: state too large"));
            return;
        }
        std::string frame = "{\"op\":\"presence\",\"author\":\"";
        appendEscaped(frame, s->state->author);
        frame += "\",\"state\":";
        frame += stateText;
        frame += "}";
        std::vector<std::shared_ptr<SessionState>> targets;
        {
            // clientsMutex_ guards presenceState/hasPresence against
            // the roster reads in the hello branch; send outside lock.
            std::lock_guard<std::mutex> clk(clientsMutex_);
            s->state->presenceState = state;
            s->state->hasPresence = true;
            targets.reserve(clients_.size());
            for (const auto& c : clients_) {
                if (c.get() != s &&
                    !c->state->dead.load(std::memory_order_relaxed)) {
                    targets.push_back(c->state);
                }
            }
        }
        for (const auto& t : targets) {
            sendFrameState(*t, frame);
        }
        return;
    }

    if (op == "ops" || op == "push") {
        std::vector<Operation> ops;
        std::vector<std::pair<std::string, std::string>> badJson;
        const Json* arr = j.find("ops");
        if (!parseOpsArray(arr, ops, badJson)) {
            sendFrame(s, errorFrameJson("missing/invalid \"ops\" array"));
            return;
        }

        ServerMerge m;
        {
            std::lock_guard<std::mutex> lk(engineMutex_);
            const uint64_t prevMax = engine_.log().maxSeq();
            auto rep = engine_.merge(ops);
            if (rep) m.report = std::move(rep.value);
            m.newOps = engine_.opsSince(prevMax);
        }

        if (op == "push") {
            sendFrame(s, ackFrameJson(m.report, badJson));
        } else if (!badJson.empty()) {
            // Fire-and-forget: report unparseable elements once.
            std::string msg = "ops: ";
            msg += std::to_string(badJson.size());
            msg += " malformed op(s) rejected";
            sendFrame(s, errorFrameJson(msg));
        }

        if (!m.newOps.empty()) {
            const std::string frame = opsFrameJson("ops", m.newOps);
            std::vector<std::shared_ptr<SessionState>> targets;
            {
                std::lock_guard<std::mutex> lk(clientsMutex_);
                targets.reserve(clients_.size());
                for (const auto& c : clients_) {
                    if (c.get() != s &&
                        !c->state->dead.load(std::memory_order_relaxed)) {
                        targets.push_back(c->state);
                    }
                }
            }
            for (const auto& t : targets) {
                sendFrameState(*t, frame);
            }
        }
        return;
    }

    sendFrame(s, errorFrameJson("unknown op '" + op + "'"));
}

// ===========================================================================
// CollabClient
// ===========================================================================

CollabClient::CollabClient(std::string authorId, ReprojDb* db)
    : authorId_(std::move(authorId)), engine_(authorId_, db) {}

CollabClient::~CollabClient() { disconnect(); }

Result<void> CollabClient::sendJson(const std::string& line) {
    if (!connected_.load(std::memory_order_relaxed)) {
        return Result<void>::failure("not connected");
    }
    std::lock_guard<std::mutex> lk(sendMu_);
    if (!writeLineRaw(sock_, line)) {
        connected_.store(false, std::memory_order_relaxed);
        cv_.notify_all();
        return Result<void>::failure("send failed");
    }
    return Result<void>::success();
}

// NOTE: `pred` is evaluated by cv_.wait() and by the post-wait check
// with cvMu_ ALREADY HELD — predicates must read the cvMu_-guarded
// flags directly and must NOT lock cvMu_ themselves.
template <typename Pred>
Result<void> CollabClient::request(const std::string& line, Pred pred) {
    {
        std::lock_guard<std::mutex> lk(cvMu_);
        ackPending_ = false;
        pongPending_ = false;
        errorPending_ = false;
    }
    auto sent = sendJson(line);
    if (!sent) return sent;
    std::unique_lock<std::mutex> lk(cvMu_);
    cv_.wait(lk, [&] {
        return pred() || errorPending_ || !connected_.load() ||
               stop_.load();
    });
    if (errorPending_) {
        return Result<void>::failure("server: " + lastError_);
    }
    if (!connected_.load(std::memory_order_relaxed)) {
        return Result<void>::failure("disconnected");
    }
    if (!pred()) {
        return Result<void>::failure("request aborted");
    }
    return Result<void>::success();
}

void CollabClient::handleServerFrame(const std::string& line) {
    Json j;
    const bool parsed =
        JsonParser::parse(line, j) && j.type == Json::Type::Obj;
    std::string op;
    if (parsed) jsonToStr(j.find("op"), op);

    if (op == "ops") {
        std::vector<Operation> ops;
        std::vector<std::pair<std::string, std::string>> bad;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (parseOpsArray(j.find("ops"), ops, bad)) {
                if (!ops.empty()) {
                    auto rep = engine_.merge(ops);
                    (void)rep;  // MergeReport is informational here
                }
            }
        }
        {
            std::lock_guard<std::mutex> lk(cvMu_);
            ++opsFrames_;
        }
        cv_.notify_all();
        return;
    }
    if (op == "ack") {
        CollabPushResult r;
        uint64_t v = 0;
        auto rd = [&](const char* k, uint64_t& dst) {
            if (const Json* f = j.find(k)) jsonToU64(f, dst);
        };
        rd("applied", r.applied);
        rd("recorded", r.recorded);
        rd("conflicts", r.conflicts);
        rd("duplicates", r.duplicates);
        if (const Json* rej = j.find("rejected");
            rej && rej->type == Json::Type::Arr) {
            for (const Json& e : rej->arr) {
                std::string id, err;
                jsonToStr(e.find("opId"), id);
                jsonToStr(e.find("error"), err);
                r.rejected.emplace_back(std::move(id), std::move(err));
            }
        }
        (void)v;
        {
            std::lock_guard<std::mutex> lk(cvMu_);
            lastAck_ = std::move(r);
            ackPending_ = true;
        }
        cv_.notify_all();
        return;
    }
    if (op == "error") {
        std::string msg = "server error";
        jsonToStr(j.find("error"), msg);
        {
            std::lock_guard<std::mutex> lk(cvMu_);
            lastError_ = msg;
        }
        {
            std::lock_guard<std::mutex> lk(cvMu_);
            errorPending_ = true;
        }
        cv_.notify_all();
        return;
    }
    if (op == "pong") {
        {
            std::lock_guard<std::mutex> lk(cvMu_);
            pongPending_ = true;
        }
        cv_.notify_all();
        return;
    }
    if (op == "peer_join" || op == "peer_leave" || op == "presence") {
        std::string author, stateText;
        jsonToStr(j.find("author"), author);
        if (op == "presence") {
            const Json* st = j.find("state");
            if (st && st->type == Json::Type::Obj)
                stateText = jsonDump(*st);
            else
                stateText = "{}";
        }
        notePresenceFrame(op, author, stateText);
        return;
    }
    // "welcome" post-handshake and unknown frames: ignore. A wholly
    // malformed frame is noted for lastError() but does not kill the
    // connection (the server is expected to be well-formed; tolerate
    // stray garbage rather than drop sync state).
    if (!parsed || op.empty()) {
        std::lock_guard<std::mutex> lk(cvMu_);
        lastError_ = "malformed server frame";
    }
}

void CollabClient::readerMain(std::string pending) {
    // `pending` is seeded by connect() with bytes already read past the
    // welcome line; a fresh empty string is fine for any other caller.
    while (!stop_.load(std::memory_order_relaxed) &&
           connected_.load(std::memory_order_relaxed)) {
        std::string line, err;
        const LineStatus st =
            readProtocolLine(sock_, pending, line, err);
        if (st == LineStatus::kLine) {
            handleServerFrame(line);
            continue;
        }
        break;  // EOF / error / oversize
    }
    connected_.store(false, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(cvMu_);
        errorPending_ = true;
        if (lastError_.empty()) lastError_ = "connection closed";
    }
    cv_.notify_all();
}

Result<std::unique_ptr<CollabClient>> CollabClient::connect(
    const std::string& authorId, const std::string& host, uint16_t port,
    ReprojDb* db, uint64_t since) {
    ensureWsa();
    std::string err;
    auto sock = connectTcp(host, port, err);
    if (!sock) {
        return Result<std::unique_ptr<CollabClient>>::failure(sock.error);
    }

    auto client = std::unique_ptr<CollabClient>(
        new CollabClient(authorId, db));
    client->sock_ = sock.value;

    // Hello handshake: one frame out, welcome (with ops delta) back.
    std::string hello = "{\"op\":\"hello\",\"author\":\"";
    appendEscaped(hello, authorId);
    hello += "\",\"since\":";
    hello += std::to_string(since);
    hello += ",\"proto\":";
    hello += std::to_string(kCollabProtoVersion);
    hello += "}";
    if (!writeLineRaw(client->sock_, hello)) {
        closeSock(client->sock_);
        client->sock_ = kInvalidSock;
        return Result<std::unique_ptr<CollabClient>>::failure(
            "hello send failed");
    }

    std::string pending;
    bool welcomed = false;
    for (int guard = 0; guard < 100000 && !welcomed; ++guard) {
        std::string line, lerr;
        const LineStatus st =
            readProtocolLine(client->sock_, pending, line, lerr);
        if (st != LineStatus::kLine) {
            closeSock(client->sock_);
            client->sock_ = kInvalidSock;
            return Result<std::unique_ptr<CollabClient>>::failure(
                welcomed ? "handshake: " + lerr
                         : "handshake failed: " +
                               (st == LineStatus::kTooLong
                                    ? "line too long"
                                    : (lerr.empty() ? "connection closed"
                                                    : lerr)));
        }
        Json j;
        if (!JsonParser::parse(line, j) ||
            j.type != Json::Type::Obj) {
            closeSock(client->sock_);
            client->sock_ = kInvalidSock;
            return Result<std::unique_ptr<CollabClient>>::failure(
                "handshake: malformed frame");
        }
        std::string op;
        jsonToStr(j.find("op"), op);
        if (op == "welcome") {
            // Merge the embedded opsSince delta into the local engine.
            std::vector<Operation> ops;
            std::vector<std::pair<std::string, std::string>> bad;
            parseOpsArray(j.find("ops"), ops, bad);
            if (!ops.empty()) {
                std::lock_guard<std::mutex> lk(client->mu_);
                auto rep = client->engine_.merge(ops);
                (void)rep;
            }
            // Advertised protocol version: presence frames are only
            // sent when the server reports proto >= 1. Absent "proto"
            // = legacy (0) server.
            uint64_t proto = 0;
            if (const Json* pf = j.find("proto"))
                (void)jsonToU64(pf, proto);
            client->serverProto_.store(proto,
                                       std::memory_order_relaxed);
            welcomed = true;
        } else if (op == "peer_join" || op == "peer_leave" ||
                   op == "presence") {
            // Presence frames can overtake the welcome on the wire
            // (the server sends the roster snapshot right after it);
            // apply them now instead of dropping them in the
            // handshake loop.
            std::string author, stateText;
            jsonToStr(j.find("author"), author);
            if (op == "presence") {
                const Json* stateJ = j.find("state");
                stateText = (stateJ && stateJ->type == Json::Type::Obj)
                                ? jsonDump(*stateJ)
                                : std::string("{}");
            }
            client->notePresenceFrame(op, author, stateText);
        } else if (op == "error") {
            std::string msg;
            jsonToStr(j.find("error"), msg);
            closeSock(client->sock_);
            client->sock_ = kInvalidSock;
            return Result<std::unique_ptr<CollabClient>>::failure(
                "server: " + msg);
        }
        // Other frames during handshake: ignore and keep waiting.
    }
    if (!welcomed) {
        closeSock(client->sock_);
        client->sock_ = kInvalidSock;
        return Result<std::unique_ptr<CollabClient>>::failure(
            "handshake: no welcome frame");
    }

    client->connected_.store(true, std::memory_order_relaxed);
    // Hand the reader thread any bytes already recv'd past the welcome
    // line — the server sends the presence roster right after welcome,
    // and a coalesced TCP segment would otherwise be silently dropped.
    client->reader_ = std::thread(
        [client = client.get(), pending = std::move(pending)] {
            client->readerMain(std::move(pending));
        });
    return Result<std::unique_ptr<CollabClient>>::success(
        std::move(client));
}

Result<uint64_t> CollabClient::submit(Operation op) {
    uint64_t seq = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto r = engine_.submit(std::move(op));
        if (!r) return Result<uint64_t>::failure(r.error);
        seq = r.value;
    }

    // Push every local op the server hasn't acked yet.
    std::vector<Operation> pending;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const Operation& o : engine_.localOps()) {
            if (o.seq > pushedSeq_) pending.push_back(o);
        }
    }
    if (pending.empty()) return Result<uint64_t>::success(seq);

    auto pr = push(pending);
    if (!pr) return Result<uint64_t>::failure(pr.error);
    uint64_t maxSeq = 0;
    for (const Operation& o : pending)
        if (o.seq > maxSeq) maxSeq = o.seq;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (maxSeq > pushedSeq_) pushedSeq_ = maxSeq;
    }
    return Result<uint64_t>::success(seq);
}

Result<CollabPushResult> CollabClient::push(
    std::span<const Operation> ops) {
    if (ops.empty()) {
        return Result<CollabPushResult>::success(CollabPushResult{});
    }
    const std::string line =
        "{\"op\":\"push\",\"ops\":[" + [&] {
            std::string body;
            for (size_t i = 0; i < ops.size(); ++i) {
                if (i) body += ',';
                body += operationToJson(ops[i]);
            }
            return body;
        }() + "]}";

    auto req = request(line, [&] { return ackPending_; });
    if (!req) return Result<CollabPushResult>::failure(req.error);

    CollabPushResult out;
    {
        std::lock_guard<std::mutex> lk(cvMu_);
        out = lastAck_;
    }
    return Result<CollabPushResult>::success(std::move(out));
}

Result<size_t> CollabClient::pull(uint64_t since) {
    const std::string line =
        "{\"op\":\"pull\",\"since\":" + std::to_string(since) + "}";
    size_t before = 0;
    {
        std::lock_guard<std::mutex> lk(cvMu_);
        before = opsFrames_;
    }
    auto req = request(line, [&] { return opsFrames_ != before; });
    if (!req) return Result<size_t>::failure(req.error);
    std::lock_guard<std::mutex> lk(cvMu_);
    return Result<size_t>::success(opsFrames_ - before);
}

Result<void> CollabClient::ping() {
    return request("{\"op\":\"ping\"}", [&] { return pongPending_; });
}

void CollabClient::notePresenceFrame(const std::string& op,
                                     const std::string& author,
                                     const std::string& stateJson) {
    if (author.empty()) return;  // malformed: ignore silently
    std::lock_guard<std::mutex> lk(presenceMu_);
    if (op == "peer_leave") {
        presencePeers_.erase(author);
    } else if (op == "peer_join") {
        // (Re)join resets any stale state — fresh presence frames
        // follow when the peer reports them.
        presencePeers_[author] = "";
    } else {  // "presence"
        presencePeers_[author] = stateJson;
    }
}

std::vector<CollabPresencePeer> CollabClient::peers() const {
    std::vector<CollabPresencePeer> out;
    std::lock_guard<std::mutex> lk(presenceMu_);
    out.reserve(presencePeers_.size());
    for (const auto& [author, state] : presencePeers_) {
        out.push_back({author, state});
    }
    return out;  // std::map order: sorted by author
}

Result<void> CollabClient::sendPresenceJson(const std::string& stateJson) {
    if (!connected_.load(std::memory_order_relaxed)) {
        return Result<void>::failure("not connected");
    }
    if (serverProto_.load(std::memory_order_relaxed) <
        kCollabProtoVersion) {
        return Result<void>::failure(
            "server does not support presence (proto < " +
            std::to_string(kCollabProtoVersion) + ")");
    }
    Json state;
    if (!JsonParser::parse(stateJson, state) ||
        state.type != Json::Type::Obj) {
        return Result<void>::failure(
            "presence state must be a JSON object");
    }
    const std::string norm = jsonDump(state);
    if (norm.size() > 65536) {
        return Result<void>::failure("presence state too large");
    }
    // Fire-and-forget: the protocol defines no presence ack.
    return sendJson("{\"op\":\"presence\",\"state\":" + norm + "}");
}

std::string CollabClient::lastError() const {
    std::lock_guard<std::mutex> lk(cvMu_);
    return lastError_;
}

void CollabClient::disconnect() {
    stop_.store(true, std::memory_order_relaxed);
    connected_.store(false, std::memory_order_relaxed);
    serverProto_.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(presenceMu_);
        presencePeers_.clear();
    }
    intptr_t s = kInvalidSock;
    {
        std::lock_guard<std::mutex> lk(sendMu_);
        s = sock_;
        sock_ = kInvalidSock;
    }
    if (s != kInvalidSock) {
        shutdownSock(s);
        closeSock(s);
    }
    {
        std::lock_guard<std::mutex> lk(cvMu_);
        errorPending_ = true;
        if (lastError_.empty()) lastError_ = "disconnected";
    }
    cv_.notify_all();
    if (reader_.joinable()) reader_.join();
}

}  // namespace dc
