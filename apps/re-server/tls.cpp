// TLS transport for re-server / re-collab — see tls.h for the design.
//
// Two backends, selected at compile time:
//   _WIN32            -> Schannel (SSPI, secur32): zero extra deps, cert
//                        private keys come from a PKCS#12 (.pfx) loaded
//                        via PFXImportCertStore into an in-memory store.
//   RE_TLS_OPENSSL    -> OpenSSL (defined by CMake when find_package(
//                        OpenSSL) succeeds on non-Windows): POSIX sockets,
//                        PKCS#12 or PEM cert+key bundle via --tls-cert.
//
// Any other configuration gets loud-failure stubs: every public entry
// point returns an error explaining no TLS backend is available. There
// is no silent plaintext fallback.

#include "tls.h"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <sspi.h>
#include <wincrypt.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace re_tls {
namespace {

// ---------------------------------------------------------------------------
// Minimal Winsock helpers (collab_server.cpp keeps its own file-local set;
// this module is self-contained in apps/).
// ---------------------------------------------------------------------------

void ensureWsa() {
    static const bool ok = [] {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    (void)ok;
}

std::string sockErr(const char* what) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s: winsock error %d", what,
                  WSAGetLastError());
    return buf;
}

// Blocking connect; returns INVALID_SOCKET on failure.
SOCKET tcpConnect(const std::string& host, uint16_t port) {
    ensureWsa();
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
        return INVALID_SOCKET;
    }
    SOCKET out = INVALID_SOCKET;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        SOCKET s = ::socket(ai->ai_family, ai->ai_socktype,
                            ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        if (::connect(s, ai->ai_addr,
                      static_cast<int>(ai->ai_addrlen)) == 0) {
            const int one = 1;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY,
                       reinterpret_cast<const char*>(&one), sizeof(one));
            out = s;
            break;
        }
        closesocket(s);
    }
    ::freeaddrinfo(res);
    return out;
}

bool sockSendAll(SOCKET s, const char* data, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        const int w = ::send(s, data + sent,
                             static_cast<int>(n - sent), 0);
        if (w == SOCKET_ERROR || w == 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}

// Blocking recv wrapper: >0 bytes, 0 = peer closed, -1 = error.
int sockRecv(SOCKET s, char* buf, size_t n) {
    const int r = ::recv(s, buf, static_cast<int>(n), 0);
    if (r == 0) return 0;
    if (r == SOCKET_ERROR) return -1;
    return r;
}

void sockClose(SOCKET& s) {
    if (s != INVALID_SOCKET) {
        closesocket(s);
        s = INVALID_SOCKET;
    }
}

void sockShutdown(SOCKET s, int how) {
    if (s != INVALID_SOCKET) ::shutdown(s, how);
}

void setSendTimeout(SOCKET s, int timeoutMs) {
    const DWORD tv = static_cast<DWORD>(timeoutMs);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&tv), sizeof(tv));
}

void setRecvTimeout(SOCKET s, int timeoutMs) {
    const DWORD tv = static_cast<DWORD>(timeoutMs);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&tv), sizeof(tv));
}

constexpr int kTlsSendTimeoutMs = 15000;
constexpr int kTlsHandshakeTimeoutMs = 10000;

// ---------------------------------------------------------------------------
// Schannel security context wrapper. One per TLS session; all SSPI calls
// are serialized by sspiMu (encrypt and decrypt run on different pipe
// threads; SSPI contexts are not documented thread-safe). The mutex is
// NEVER held across socket I/O.
// ---------------------------------------------------------------------------

constexpr size_t kMaxCiphertext = 1u << 18;  // 256 KiB pending cap

struct TlsConn {
    SOCKET sock = INVALID_SOCKET;  // TLS-facing socket
    CredHandle* cred = nullptr;    // server: shared; client: &impl->cred
    CtxtHandle ctx{};
    bool haveCtx = false;
    SecPkgContext_StreamSizes sizes{};
    bool isServer = false;

    std::vector<uint8_t> in;  // pending ciphertext bytes

    std::mutex sspiMu;

    ~TlsConn() { close(); }

    void close() {
        {
            std::lock_guard<std::mutex> lk(sspiMu);
            if (haveCtx) {
                DeleteSecurityContext(&ctx);
                haveCtx = false;
            }
        }
        sockClose(sock);
    }

    bool sendRaw(const void* data, size_t n) {
        return sockSendAll(sock, static_cast<const char*>(data), n);
    }

    // Sends every SECBUFFER_TOKEN payload in an SSPI output desc, then
    // frees SSPI-allocated token buffers.
    bool flushToken(SecBufferDesc& out) {
        bool ok = true;
        for (ULONG i = 0; i < out.cBuffers; ++i) {
            SecBuffer& b = out.pBuffers[i];
            if (b.BufferType == SECBUFFER_TOKEN && b.cbBuffer > 0 &&
                b.pvBuffer) {
                ok = sendRaw(b.pvBuffer, b.cbBuffer) && ok;
            }
        }
        for (ULONG i = 0; i < out.cBuffers; ++i) {
            SecBuffer& b = out.pBuffers[i];
            if (b.BufferType == SECBUFFER_TOKEN && b.pvBuffer) {
                FreeContextBuffer(b.pvBuffer);
                b.pvBuffer = nullptr;
                b.cbBuffer = 0;
            }
        }
        return ok;
    }

    // After an SSPI input call, buffers[1] may be SECBUFFER_EXTRA holding
    // unconsumed ciphertext at the tail of the submitted buffer.
    void compactInput(SecBuffer* inBufs) {
        if (inBufs[1].BufferType == SECBUFFER_EXTRA) {
            const ULONG extra = inBufs[1].cbBuffer;
            if (extra > 0 && extra <= in.size()) {
                std::memmove(in.data(), in.data() + in.size() - extra,
                             extra);
                in.resize(extra);
            } else {
                in.clear();
            }
        } else {
            in.clear();
        }
    }

    bool recvMore() {
        if (in.size() >= kMaxCiphertext) return false;
        std::vector<uint8_t> tmp(8192);
        const int r = sockRecv(sock, reinterpret_cast<char*>(tmp.data()),
                               tmp.size());
        if (r <= 0) return false;
        in.insert(in.end(), tmp.begin(), tmp.begin() + r);
        return true;
    }

    // Drives the handshake (initial or post-SEC_I_RENEGOTIATE). Returns
    // true when the security context is established.
    bool handshake(const std::string& targetName) {
        std::lock_guard<std::mutex> lk(sspiMu);
        const DWORD flags =
            ASC_REQ_CONFIDENTIALITY | ASC_REQ_REPLAY_DETECT |
            ASC_REQ_SEQUENCE_DETECT | ASC_REQ_STREAM |
            ASC_REQ_ALLOCATE_MEMORY;
        for (;;) {
            SecBuffer inBufs[2] = {};
            inBufs[0].BufferType = SECBUFFER_TOKEN;
            inBufs[0].pvBuffer = in.empty() ? nullptr : in.data();
            inBufs[0].cbBuffer = static_cast<ULONG>(in.size());
            inBufs[1].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc inDesc{SECBUFFER_VERSION, 2, inBufs};

            SecBuffer outBufs[4] = {};
            for (auto& b : outBufs) b.BufferType = SECBUFFER_EMPTY;
            outBufs[0].BufferType = SECBUFFER_TOKEN;
            SecBufferDesc outDesc{SECBUFFER_VERSION, 4, outBufs};

            DWORD attrs = 0;
            TimeStamp ts{};
            SECURITY_STATUS sec;
            if (isServer) {
                sec = AcceptSecurityContext(
                    cred, haveCtx ? &ctx : nullptr,
                    in.empty() ? nullptr : &inDesc, flags,
                    SECURITY_NATIVE_DREP, &ctx, &outDesc, &attrs, &ts);
            } else {
                sec = InitializeSecurityContextA(
                    cred, haveCtx ? &ctx : nullptr,
                    haveCtx || targetName.empty()
                        ? nullptr
                        : const_cast<char*>(targetName.c_str()),
                    ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT |
                        ISC_REQ_SEQUENCE_DETECT | ISC_REQ_STREAM |
                        ISC_REQ_ALLOCATE_MEMORY,
                    0, SECURITY_NATIVE_DREP,
                    in.empty() ? nullptr : &inDesc, 0,
                    haveCtx ? nullptr : &ctx, &outDesc, &attrs, nullptr);
            }
            haveCtx = true;

            const bool sent = flushToken(outDesc);
            compactInput(inBufs);
            if (!sent) return false;

            if (sec == SEC_E_OK) return true;
            if (sec == SEC_I_CONTINUE_NEEDED ||
                sec == SEC_E_INCOMPLETE_MESSAGE ||
                sec == SEC_I_INCOMPLETE_CREDENTIALS) {
                if (!recvMore()) {
                    std::fprintf(stderr, "tls: handshake recv failed "
                                         "(sec=0x%08lx)\n",
                                 static_cast<unsigned long>(sec));
                    return false;
                }
                continue;
            }
            // SEC_E_*: cert validation failure, protocol error, etc.
            std::fprintf(stderr, "tls: handshake failed sec=0x%08lx "
                                 "(%s)\n",
                         static_cast<unsigned long>(sec),
                         isServer ? "server" : "client");
            return false;
        }
    }

    bool querySizes() {
        std::lock_guard<std::mutex> lk(sspiMu);
        return QueryContextAttributes(&ctx, SECPKG_ATTR_STREAM_SIZES,
                                      &sizes) == SEC_E_OK;
    }

    // Decrypts pending ciphertext, appending plaintext to `out`. Returns
    // bytes appended this call, 0 on clean TLS/TCP EOF, -1 on error.
    int readPlain(std::vector<uint8_t>& out) {
        const size_t base = out.size();
        for (;;) {
            if (!in.empty()) {
                SecBuffer bufs[4] = {};
                bufs[0].BufferType = SECBUFFER_DATA;
                bufs[0].pvBuffer = in.data();
                bufs[0].cbBuffer = static_cast<ULONG>(in.size());
                bufs[1].BufferType = SECBUFFER_EMPTY;
                bufs[2].BufferType = SECBUFFER_EMPTY;
                bufs[3].BufferType = SECBUFFER_EMPTY;
                SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};
                SECURITY_STATUS sec;
                {
                    std::lock_guard<std::mutex> lk(sspiMu);
                    sec = DecryptMessage(&ctx, &desc, 0, nullptr);
                }
                if (sec == SEC_E_OK) {
                    // bufs[1] now holds plaintext (decrypted in place);
                    // bufs[3] may be SECBUFFER_EXTRA = unconsumed tail.
                    const size_t consumed =
                        in.size() -
                        (bufs[3].BufferType == SECBUFFER_EXTRA
                             ? bufs[3].cbBuffer
                             : 0);
                    const size_t produced = bufs[1].cbBuffer;
                    if (produced > 0 && bufs[1].pvBuffer) {
                        const uint8_t* p =
                            static_cast<const uint8_t*>(bufs[1].pvBuffer);
                        out.insert(out.end(), p, p + produced);
                    }
                    if (consumed > 0 && consumed <= in.size()) {
                        in.erase(in.begin(), in.begin() + consumed);
                    } else {
                        in.clear();
                    }
                    if (produced > 0) {
                        return static_cast<int>(out.size() - base);
                    }
                    continue;  // zero-length record: keep going
                }
                if (sec == SEC_I_CONTEXT_EXPIRED) {
                    in.clear();
                    return out.size() > base
                               ? static_cast<int>(out.size() - base)
                               : 0;  // close_notify
                }
                if (sec == SEC_I_RENEGOTIATE) {
                    // Post-handshake messages (TLS 1.3 KeyUpdate etc.)
                    // can surface here; drive the handshake again.
                    in.clear();
                    if (!handshake("")) return -1;
                    continue;
                }
                if (sec != SEC_E_INCOMPLETE_MESSAGE) {
                    return -1;
                }
                // SEC_E_INCOMPLETE_MESSAGE: need more ciphertext.
            }
            if (in.size() >= kMaxCiphertext) return -1;
            std::vector<uint8_t> tmp(8192);
            const int r = sockRecv(sock,
                                   reinterpret_cast<char*>(tmp.data()),
                                   tmp.size());
            if (r == 0) {
                in.clear();
                return out.size() > base
                           ? static_cast<int>(out.size() - base)
                           : 0;  // TCP EOF (close_notify optional)
            }
            if (r < 0) return -1;
            in.insert(in.end(), tmp.begin(), tmp.begin() + r);
        }
    }

    // Encrypts and sends all of data. Returns false on error.
    bool writeAll(const uint8_t* data, size_t n) {
        if (n == 0) return true;
        const size_t maxMsg =
            sizes.cbMaximumMessage ? sizes.cbMaximumMessage : (16u * 1024u);
        const size_t bufSize = sizes.cbHeader + maxMsg + sizes.cbTrailer +
                               64;
        std::vector<uint8_t> wbuf(bufSize);
        size_t off = 0;
        while (off < n) {
            const size_t use = std::min(maxMsg, n - off);
            SecBuffer bufs[3] = {};
            bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
            bufs[0].pvBuffer = wbuf.data();
            bufs[0].cbBuffer = sizes.cbHeader;
            bufs[1].BufferType = SECBUFFER_DATA;
            bufs[1].pvBuffer = wbuf.data() + sizes.cbHeader;
            bufs[1].cbBuffer = static_cast<ULONG>(use);
            bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
            bufs[2].pvBuffer = wbuf.data() + sizes.cbHeader + use;
            bufs[2].cbBuffer = sizes.cbTrailer;
            std::memcpy(bufs[1].pvBuffer, data + off, use);
            SecBufferDesc desc{SECBUFFER_VERSION, 3, bufs};
            SECURITY_STATUS sec;
            {
                std::lock_guard<std::mutex> lk(sspiMu);
                sec = EncryptMessage(&ctx, 0, &desc, 0);
            }
            if (sec != SEC_E_OK) return false;
            const size_t total =
                bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
            if (!sendRaw(wbuf.data(), total)) return false;
            off += use;
        }
        return true;
    }

    // Best-effort TLS close_notify; all errors ignored (socket closes
    // anyway — abrupt close is legal, just less polite). Follows the
    // documented Schannel shutdown: ApplyControlToken(SCHANNEL_SHUTDOWN)
    // then drive ISC/ASC like a handshake until SEC_E_OK /
    // SEC_I_CONTEXT_EXPIRED, sending any output tokens.
    void sendCloseNotify() {
        DWORD type = SCHANNEL_SHUTDOWN;
        std::lock_guard<std::mutex> lk(sspiMu);
        if (!haveCtx) return;
        SecBuffer ib{sizeof(type), SECBUFFER_TOKEN, &type};
        SecBufferDesc id{SECBUFFER_VERSION, 1, &ib};
        if (ApplyControlToken(&ctx, &id) != SEC_E_OK) return;
        for (int i = 0; i < 8; ++i) {
            SecBuffer ob[4] = {};
            for (auto& b : ob) b.BufferType = SECBUFFER_EMPTY;
            ob[0].BufferType = SECBUFFER_TOKEN;
            SecBufferDesc od{SECBUFFER_VERSION, 4, ob};
            DWORD attrs = 0;
            TimeStamp ts{};
            SECURITY_STATUS sec;
            if (isServer) {
                sec = AcceptSecurityContext(
                    cred, &ctx, nullptr,
                    ASC_REQ_STREAM | ASC_REQ_ALLOCATE_MEMORY,
                    SECURITY_NATIVE_DREP, &ctx, &od, &attrs, &ts);
            } else {
                sec = InitializeSecurityContextA(
                    cred, &ctx, nullptr,
                    ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM |
                        ISC_REQ_ALLOCATE_MEMORY,
                    0, SECURITY_NATIVE_DREP, nullptr, 0, &ctx, &od,
                    &attrs, &ts);
            }
            for (ULONG j = 0; j < od.cBuffers; ++j) {
                SecBuffer& b = od.pBuffers[j];
                if (b.BufferType == SECBUFFER_TOKEN && b.cbBuffer > 0 &&
                    b.pvBuffer) {
                    sendRaw(b.pvBuffer, b.cbBuffer);
                    FreeContextBuffer(b.pvBuffer);
                    b.pvBuffer = nullptr;
                    b.cbBuffer = 0;
                }
            }
            if (sec == SEC_E_OK || sec == SEC_I_CONTEXT_EXPIRED ||
                sec != SEC_I_CONTINUE_NEEDED) {
                break;
            }
        }
    }
};

// Bidirectional pipe between a TlsConn and a plain socket. Returns when
// both directions are done; closes the plain socket. ~TlsConn closes the
// TLS socket + security context.
void runPipe(TlsConn& c, SOCKET plain) {
    std::thread tlsToPlain([&] {
        std::vector<uint8_t> buf;
        for (;;) {
            buf.clear();
            const int n = c.readPlain(buf);
            if (n <= 0) break;
            if (!sockSendAll(plain,
                             reinterpret_cast<const char*>(buf.data()),
                             buf.size())) {
                break;
            }
        }
        // TLS side ended: wake the other direction's recv, then let the
        // join below close the socket exactly once.
        sockShutdown(plain, SD_BOTH);
    });

    std::thread plainToTls([&] {
        std::vector<uint8_t> buf(16384);
        for (;;) {
            const int n = sockRecv(plain,
                                   reinterpret_cast<char*>(buf.data()),
                                   buf.size());
            if (n <= 0) break;
            if (!c.writeAll(buf.data(), static_cast<size_t>(n))) break;
        }
        // Plain side ended: best-effort close_notify, then shut the TLS
        // socket so the read thread's pending recv wakes up.
        c.sendCloseNotify();
        sockShutdown(c.sock, SD_BOTH);
    });

    tlsToPlain.join();
    plainToTls.join();
    sockClose(plain);
}

// ---------------------------------------------------------------------------
// PFX loading (server credential)
// ---------------------------------------------------------------------------

std::wstring widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(),
                                      static_cast<int>(s.size()),
                                      nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(),
                        static_cast<int>(s.size()), w.data(), n);
    return w;
}

struct ServerCreds {
    HCERTSTORE store = nullptr;
    std::vector<PCCERT_CONTEXT> certs;
    CredHandle cred{};
    TimeStamp expiry{};
    ~ServerCreds() {
        FreeCredentialsHandle(&cred);
        if (store) CertCloseStore(store, 0);
    }
};

bool loadPfx(const std::string& path, const std::string& password,
             ServerCreds& out, std::string& err) {
    HANDLE hf = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        err = "cannot open PFX '" + path + "'";
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart <= 0 ||
        sz.QuadPart > (16ll << 20)) {
        CloseHandle(hf);
        err = "bad PFX size for '" + path + "'";
        return false;
    }
    std::vector<uint8_t> blob(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    const bool readOk =
        ReadFile(hf, blob.data(), static_cast<DWORD>(blob.size()), &got,
                 nullptr) &&
        got == blob.size();
    CloseHandle(hf);
    if (!readOk) {
        err = "cannot read PFX '" + path + "'";
        return false;
    }
    CRYPT_DATA_BLOB pfx{};
    pfx.cbData = static_cast<DWORD>(blob.size());
    pfx.pbData = blob.data();
    const std::wstring pw = widen(password);
    out.store = PFXImportCertStore(&pfx, pw.empty() ? nullptr : pw.c_str(),
                                   0);
    if (!out.store) {
        err = "PFXImportCertStore failed (win32 error " +
              std::to_string(GetLastError()) +
              ") — wrong password or not a PKCS#12 file?";
        return false;
    }
    PCCERT_CONTEXT prev = nullptr;
    for (;;) {
        PCCERT_CONTEXT cc = CertEnumCertificatesInStore(out.store, prev);
        prev = cc;
        if (!cc) break;
        out.certs.push_back(cc);
    }
    if (out.certs.empty()) {
        err = "PFX '" + path + "' contains no certificates";
        return false;
    }

    SCHANNEL_CRED cred{};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.cCreds = static_cast<DWORD>(out.certs.size());
    cred.paCred = out.certs.data();
    cred.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_SYSTEM_MAPPER |
                   SCH_CRED_NO_DEFAULT_CREDS;
    cred.grbitEnabledProtocols =
        SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;
    const SECURITY_STATUS sec = AcquireCredentialsHandleA(
        nullptr, (LPSTR)"Microsoft Unified Security Protocol Provider",
        SECPKG_CRED_INBOUND, nullptr, &cred, nullptr, nullptr,
        &out.cred, &out.expiry);
    if (sec != SEC_E_OK) {
        err = "AcquireCredentialsHandle (server) failed: 0x" +
              std::to_string(static_cast<unsigned long>(sec));
        return false;
    }
    return true;
}

bool acquireClientCred(bool insecure, CredHandle& cred,
                       std::string& err) {
    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_DEFAULT_CREDS |
                 (insecure ? SCH_CRED_MANUAL_CRED_VALIDATION
                           : SCH_CRED_AUTO_CRED_VALIDATION);
    sc.grbitEnabledProtocols =
        SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    const SECURITY_STATUS sec = AcquireCredentialsHandleA(
        nullptr, (LPSTR)"Microsoft Unified Security Protocol Provider",
        SECPKG_CRED_OUTBOUND, nullptr, &sc, nullptr, nullptr, &cred,
        nullptr);
    if (sec != SEC_E_OK) {
        err = "AcquireCredentialsHandle (client) failed: 0x" +
              std::to_string(static_cast<unsigned long>(sec));
        return false;
    }
    return true;
}

}  // namespace

// TlsServerImpl / TlsClientRelayImpl are named in tls.h, so they live at
// re_tls scope (not the anonymous namespace). They reference TlsConn,
// which remains internal.
struct TlsServerImpl {
    std::shared_ptr<ServerCreds> creds;
    std::atomic<SOCKET> listenSock{INVALID_SOCKET};
    std::string innerHost;
    uint16_t innerPort = 0;
    uint32_t maxConns = 32;
    std::atomic<bool> stop{false};
    std::atomic<size_t> conns{0};
    std::mutex connsMu;
    std::vector<TlsConn*> active;  // for stop() shutdown
};

struct TlsClientRelayImpl {
    CredHandle cred{};
    bool haveCred = false;
    ~TlsClientRelayImpl() {
        if (haveCred) FreeCredentialsHandle(&cred);
    }
    std::string remoteHost;
    uint16_t remotePort = 0;
    std::atomic<SOCKET> listenSock{INVALID_SOCKET};
    std::atomic<bool> stop{false};
    std::atomic<size_t> conns{0};
    std::mutex connsMu;
    std::vector<TlsConn*> active;
};

namespace {

void serverConnMain(std::shared_ptr<TlsServerImpl> impl, SOCKET outer) {
    if (impl->stop.load(std::memory_order_relaxed)) {
        sockClose(outer);
        return;
    }
    if (impl->conns.fetch_add(1) >= impl->maxConns) {
        impl->conns.fetch_sub(1);
        sockClose(outer);
        return;
    }
    struct Dec {
        TlsServerImpl* i;
        ~Dec() { i->conns.fetch_sub(1); }
    } dec{impl.get()};

    setSendTimeout(outer, kTlsSendTimeoutMs);
    setRecvTimeout(outer, kTlsHandshakeTimeoutMs);

    TlsConn c;
    c.sock = outer;
    c.cred = &impl->creds->cred;
    c.isServer = true;
    {
        std::lock_guard<std::mutex> lk(impl->connsMu);
        impl->active.push_back(&c);
    }
    struct Unreg {
        TlsServerImpl* i;
        TlsConn* c;
        ~Unreg() {
            std::lock_guard<std::mutex> lk(i->connsMu);
            auto it = std::find(i->active.begin(), i->active.end(), c);
            if (it != i->active.end()) i->active.erase(it);
        }
    } unreg{impl.get(), &c};

    // Connect to the inner plaintext CollabServer first: if it is down
    // the client sees a clean TCP failure instead of a TLS reset.
    SOCKET inner = tcpConnect(impl->innerHost, impl->innerPort);
    if (inner == INVALID_SOCKET) return;  // ~TlsConn closes outer
    setSendTimeout(inner, kTlsSendTimeoutMs);

    // The server-side handshake needs the ClientHello first.
    {
        std::vector<uint8_t> tmp(8192);
        const int r = sockRecv(outer,
                               reinterpret_cast<char*>(tmp.data()),
                               tmp.size());
        if (r <= 0) {
            sockClose(inner);
            return;
        }
        c.in.insert(c.in.end(), tmp.begin(), tmp.begin() + r);
    }
    if (!c.handshake("") || !c.querySizes()) {
        sockClose(inner);
        return;
    }
    // Clear handshake recv timeout so idle collab sessions stay open.
    setRecvTimeout(outer, 0);
    runPipe(c, inner);
}

void relayConnMain(std::shared_ptr<TlsClientRelayImpl> impl,
                   SOCKET local) {
    if (impl->conns.fetch_add(1) >= 64) {
        impl->conns.fetch_sub(1);
        sockClose(local);
        return;
    }
    struct Dec {
        TlsClientRelayImpl* i;
        ~Dec() { i->conns.fetch_sub(1); }
    } dec{impl.get()};

    SOCKET remote = tcpConnect(impl->remoteHost, impl->remotePort);
    if (remote == INVALID_SOCKET) {
        sockClose(local);
        return;
    }

    TlsConn c;
    c.sock = remote;
    c.cred = &impl->cred;
    c.isServer = false;
    {
        std::lock_guard<std::mutex> lk(impl->connsMu);
        impl->active.push_back(&c);
    }
    struct Unreg {
        TlsClientRelayImpl* i;
        TlsConn* c;
        ~Unreg() {
            std::lock_guard<std::mutex> lk(i->connsMu);
            auto it = std::find(i->active.begin(), i->active.end(), c);
            if (it != i->active.end()) i->active.erase(it);
        }
    } unreg{impl.get(), &c};

    if (!c.handshake(impl->remoteHost) || !c.querySizes()) {
        sockClose(remote);
        sockClose(local);
        return;
    }
    runPipe(c, local);
}

}  // namespace

// ---------------------------------------------------------------------------
// TlsServer public API
// ---------------------------------------------------------------------------

TlsServer::TlsServer(std::shared_ptr<TlsServerImpl> impl)
    : impl_(std::move(impl)) {}

TlsServer::~TlsServer() { stop(); }

dc::Result<std::unique_ptr<TlsServer>> TlsServer::load(
    const std::string& pfxPath, const std::string& password) {
    auto impl = std::make_shared<TlsServerImpl>();
    impl->creds = std::make_shared<ServerCreds>();
    std::string err;
    if (!loadPfx(pfxPath, password, *impl->creds, err)) {
        return dc::Result<std::unique_ptr<TlsServer>>::failure(
            "tls: " + err);
    }
    return dc::Result<std::unique_ptr<TlsServer>>::success(
        std::unique_ptr<TlsServer>(new TlsServer(std::move(impl))));
}

dc::Result<uint16_t> TlsServer::start(const std::string& host,
                                  uint16_t port,
                                  const std::string& innerHost,
                                  uint16_t innerPort, uint32_t maxConns) {
    if (running_) {
        return dc::Result<uint16_t>::failure("tls server already running");
    }
    ensureWsa();
    impl_->innerHost = innerHost;
    impl_->innerPort = innerPort;
    impl_->maxConns = maxConns ? maxConns : 1;

    SOCKET ls = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) {
        return dc::Result<uint16_t>::failure(sockErr("socket"));
    }
    const int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&one), sizeof(one));
    u_long nb = 1;
    ioctlsocket(ls, FIONBIO, &nb);

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints,
                      &res) != 0 ||
        !res) {
        closesocket(ls);
        return dc::Result<uint16_t>::failure(
            "tls: cannot resolve bind host '" + host + "'");
    }
    bool bound = false;
    for (addrinfo* ai = res; ai && !bound; ai = ai->ai_next) {
        if (::bind(ls, ai->ai_addr,
                   static_cast<int>(ai->ai_addrlen)) == 0) {
            bound = true;
        }
    }
    ::freeaddrinfo(res);
    if (!bound || ::listen(ls, static_cast<int>(impl_->maxConns) + 4) != 0) {
        closesocket(ls);
        return dc::Result<uint16_t>::failure(
            "tls: bind/listen " + host + ":" + std::to_string(port));
    }
    sockaddr_in boundAddr{};
    int blen = sizeof(boundAddr);
    if (::getsockname(ls, reinterpret_cast<sockaddr*>(&boundAddr),
                      &blen) == 0) {
        port_ = ntohs(boundAddr.sin_port);
    }
    impl_->listenSock.store(ls, std::memory_order_relaxed);
    running_ = true;

    std::shared_ptr<TlsServerImpl> implCopy = impl_;
    std::thread([implCopy, ls] {
        while (!implCopy->stop.load(std::memory_order_relaxed)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(static_cast<SOCKET>(ls), &rfds);
            timeval tv{};
            tv.tv_usec = 100000;
            const int r = ::select(0, &rfds, nullptr, nullptr, &tv);
            if (r <= 0) continue;
            for (;;) {
                SOCKET cs =
                    ::accept(static_cast<SOCKET>(ls), nullptr,
                             nullptr);
                if (cs == INVALID_SOCKET) break;
                u_long m = 0;
                ioctlsocket(cs, FIONBIO, &m);  // blocking
                const int one2 = 1;
                setsockopt(cs, IPPROTO_TCP, TCP_NODELAY,
                           reinterpret_cast<const char*>(&one2),
                           sizeof(one2));
                // Detached session thread; impl shared_ptr keeps state
                // alive until the last session exits.
                std::thread(serverConnMain, implCopy, cs).detach();
            }
        }
        const SOCKET old = implCopy->listenSock.exchange(
            INVALID_SOCKET, std::memory_order_relaxed);
        if (old != INVALID_SOCKET) {
            closesocket(old);
        }
    }).detach();

    return dc::Result<uint16_t>::success(port_);
}

void TlsServer::stop() {
    if (!running_) return;
    running_ = false;
    impl_->stop.store(true, std::memory_order_relaxed);
    // Closing the listen socket wakes the accept select() within ~100 ms.
    const SOCKET old = impl_->listenSock.exchange(
        INVALID_SOCKET, std::memory_order_relaxed);
    if (old != INVALID_SOCKET) {
        closesocket(old);
    }
    // Wake every blocked session recv so pipe threads can exit; sessions
    // then close their sockets and free their security contexts.
    {
        std::lock_guard<std::mutex> lk(impl_->connsMu);
        for (TlsConn* c : impl_->active) {
            sockShutdown(c->sock, SD_BOTH);
        }
    }
    // Session threads are detached and finish asynchronously; Impl (and
    // the Schannel creds it owns) stays alive via shared_ptr captures
    // until the last thread exits.
}

size_t TlsServer::sessionCount() const { return impl_->conns.load(); }

// ---------------------------------------------------------------------------
// TlsClientRelay public API
// ---------------------------------------------------------------------------

TlsClientRelay::TlsClientRelay(std::shared_ptr<TlsClientRelayImpl> impl)
    : impl_(std::move(impl)) {}

TlsClientRelay::~TlsClientRelay() { stop(); }

dc::Result<std::unique_ptr<TlsClientRelay>> TlsClientRelay::start(
    const std::string& remoteHost, uint16_t remotePort, bool insecure) {
    ensureWsa();
    auto impl = std::make_shared<TlsClientRelayImpl>();
    impl->remoteHost = remoteHost;
    impl->remotePort = remotePort;

    std::string err;
    if (!acquireClientCred(insecure, impl->cred, err)) {
        return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
            "tls: " + err);
    }
    impl->haveCred = true;

    SOCKET ls = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) {
        return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
            sockErr("socket"));
    }
    const int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&one), sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(ls, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) !=
            0 ||
        ::listen(ls, 8) != 0) {
        closesocket(ls);
        return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
            "tls: relay bind failed");
    }
    sockaddr_in bound{};
    int blen = sizeof(bound);
    uint16_t relayPort = 0;
    if (::getsockname(ls, reinterpret_cast<sockaddr*>(&bound),
                      &blen) == 0) {
        relayPort = ntohs(bound.sin_port);
    }
    impl->listenSock.store(ls, std::memory_order_relaxed);

    auto relay =
        std::unique_ptr<TlsClientRelay>(new TlsClientRelay(impl));
    relay->port_ = relayPort;
    std::shared_ptr<TlsClientRelayImpl> implCopy = impl;
    std::thread([implCopy, ls] {
        while (!implCopy->stop.load(std::memory_order_relaxed)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(static_cast<SOCKET>(ls), &rfds);
            timeval tv{};
            tv.tv_usec = 100000;
            const int r = ::select(0, &rfds, nullptr, nullptr, &tv);
            if (r <= 0) continue;
            for (;;) {
                SOCKET cs =
                    ::accept(static_cast<SOCKET>(ls), nullptr,
                             nullptr);
                if (cs == INVALID_SOCKET) break;
                u_long m = 0;
                ioctlsocket(cs, FIONBIO, &m);
                std::thread(relayConnMain, implCopy, cs).detach();
            }
        }
        const SOCKET old = implCopy->listenSock.exchange(
            INVALID_SOCKET, std::memory_order_relaxed);
        if (old != INVALID_SOCKET) {
            closesocket(old);
        }
    }).detach();

    return dc::Result<std::unique_ptr<TlsClientRelay>>::success(
        std::move(relay));
}

void TlsClientRelay::stop() {
    impl_->stop.store(true, std::memory_order_relaxed);
    const SOCKET old = impl_->listenSock.exchange(
        INVALID_SOCKET, std::memory_order_relaxed);
    if (old != INVALID_SOCKET) {
        closesocket(old);
    }
    {
        std::lock_guard<std::mutex> lk(impl_->connsMu);
        for (TlsConn* c : impl_->active) {
            sockShutdown(c->sock, SD_BOTH);
        }
    }
    // CredHandle freed by ~TlsClientRelayImpl once the last session
    // thread drops its shared_ptr.
}

}  // namespace re_tls

#elif defined(RE_TLS_OPENSSL)

// ---------------------------------------------------------------------------
// OpenSSL backend (Linux/macOS/etc.). Same byte-pipe architecture as the
// Schannel path: TLS wraps the TCP stream transparently in front of the
// plaintext collab protocol. POSIX sockets + SSL*; the public API in
// tls.h is unchanged.
//
// Certificates: --tls-cert FILE is tried as PKCS#12 first (same .pfx
// workflow as Windows), then as a PEM bundle containing the server
// certificate, any chain certificates, and the private key (PKCS#8
// "PRIVATE KEY" or traditional "RSA/EC PRIVATE KEY"; an encrypted PEM
// key uses --tls-cert-password via the PEM password callback).
//
// Clients verify the server chain against the OpenSSL default trust
// store (SSL_CERT_FILE / SSL_CERT_DIR honored); --tls-insecure sets
// SSL_VERIFY_NONE (still fully encrypted, no cert/hostname check).
// ---------------------------------------------------------------------------

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace re_tls {
namespace {

// OpenSSL 1.1.0+ has TLS_*_method and min-protocol setters; older 1.0.2
// falls back to the versioned methods + OP_NO_* options.
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
#define RE_TLS_MIN_PROTO(ctx) \
    SSL_CTX_set_min_proto_version((ctx), TLS1_2_VERSION)
#define RE_TLS_SERVER_METHOD() TLS_server_method()
#define RE_TLS_CLIENT_METHOD() TLS_client_method()
#else
#define RE_TLS_MIN_PROTO(ctx) \
    SSL_CTX_set_options((ctx), SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | \
                        SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1)
#define RE_TLS_SERVER_METHOD() TLSv1_2_server_method()
#define RE_TLS_CLIENT_METHOD() TLSv1_2_client_method()
#endif

// ---------------------------------------------------------------------------
// Minimal POSIX socket helpers (mirrors the Winsock set above).
// ---------------------------------------------------------------------------

std::string sockErr(const char* what) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s: %s (errno %d)", what,
                  std::strerror(errno), errno);
    return buf;
}

// Blocking connect; returns -1 on failure.
int tcpConnect(const std::string& host, uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
        return -1;
    }
    int out = -1;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        int s = ::socket(ai->ai_family, ai->ai_socktype,
                         ai->ai_protocol);
        if (s < 0) continue;
        if (::connect(s, ai->ai_addr,
                      static_cast<socklen_t>(ai->ai_addrlen)) == 0) {
            const int one = 1;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            out = s;
            break;
        }
        ::close(s);
    }
    ::freeaddrinfo(res);
    return out;
}

void sockClose(int& s) {
    if (s >= 0) {
        ::close(s);
        s = -1;
    }
}

void sockShutdown(int s, int how) {
    if (s >= 0) ::shutdown(s, how);
}

void setSendTimeout(int s, int timeoutMs) {
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

void setRecvTimeout(int s, int timeoutMs) {
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

constexpr int kTlsSendTimeoutMs = 15000;
constexpr int kTlsHandshakeTimeoutMs = 10000;

// ---------------------------------------------------------------------------
// TLS session wrapper. One per connection. runPipe() is the ONLY code that
// touches the SSL object after handshake — a single-threaded poll-driven
// loop — which sidesteps the TLS1.3 post-handshake-message race that
// concurrent SSL_read/SSL_write on OpenSSL 3.x can hit.
// ---------------------------------------------------------------------------

struct TlsConn {
    int sock = -1;    // TLS-facing socket
    SSL* ssl = nullptr;
    bool isServer = false;

    ~TlsConn() { close(); }

    void close() {
        // No SSL_shutdown here: runPipe() sends close_notify itself on
        // orderly shutdown (mirrors the Schannel backend).
        if (ssl) {
            SSL_free(ssl);
            ssl = nullptr;
        }
        sockClose(sock);
    }

    bool handshake() {
        if (!ssl) return false;
        const int rc = isServer ? SSL_accept(ssl) : SSL_connect(ssl);
        if (rc == 1) return true;
        std::fprintf(stderr, "tls: %s handshake failed (%s)\n",
                     isServer ? "server" : "client",
                     isServer ? "SSL_accept" : "SSL_connect");
        return false;
    }
};

void setNonBlock(int fd) {
    const int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

// Bidirectional pipe between a TlsConn and a plain socket. SINGLE-
// THREADED, poll-driven, non-blocking: exactly one thread ever touches
// the SSL object, which avoids the TLS1.3 post-handshake-message race
// seen when SSL_read and SSL_write run concurrently on OpenSSL 3.x
// (the write side can need to consume inbound post-handshake records;
// a concurrent SSL_read steals them and desyncs the record stream —
// observed as ~5% of sessions stalling forever with the app-data
// record never reaching the peer). Returns when both directions are
// done; closes the plain socket. ~TlsConn closes the TLS socket.
void runPipe(TlsConn& c, int plain) {
    setNonBlock(c.sock);
    setNonBlock(plain);

    // t2p: decrypted TLS bytes awaiting send to plain.
    // p2t: plaintext bytes read from plain awaiting SSL_write.
    std::vector<uint8_t> t2p, p2t;
    size_t t2pOff = 0, p2tOff = 0;
    bool tlsRxEof = false;    // peer ended TLS stream (close_notify/EOF)
    bool plainRxEof = false;  // plain peer closed
    bool tlsCloseSent = false;
    bool plainShutWr = false;
    bool hardError = false;
    // SSL_ERROR_WANT_WRITE seen on the last SSL call: OpenSSL has
    // outbound TLS records pending (TLS1.3 post-handshake traffic,
    // record fragmentation, …). The socket must be POLLOUT-watched or
    // the pending write is never flushed and the session stalls
    // forever — POLLIN alone does not fire for a purely writable
    // socket, and the 100 ms poll tick does not re-enter SSL_read
    // without an event.
    bool tlsWantWrite = false;
    int closeWaitTicks = 0;

    auto compact = [](std::vector<uint8_t>& v, size_t& off) {
        if (off >= v.size()) {
            v.clear();
            off = 0;
        } else if (off > (1u << 20)) {
            v.erase(v.begin(), v.begin() + off);
            off = 0;
        }
    };

    while (!hardError) {
        struct pollfd pf[2];
        pf[0].fd = c.sock;
        pf[0].events = POLLIN;
        pf[1].fd = plain;
        pf[1].events = POLLIN;
        if (p2tOff < p2t.size() || tlsWantWrite)
            pf[0].events |= POLLOUT;
        if (t2pOff < t2p.size()) pf[1].events |= POLLOUT;
        const int pr = ::poll(pf, 2, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            // stop() shutdown shows up as POLLERR/POLLHUP/POLLNVAL on
            // the next poll; a bare tick just re-checks the exit test.
        }

        // ---- TLS -> plain ----
        // Retry SSL_read on POLLIN (new inbound data) AND, when the last
        // SSL call reported WANT_WRITE, on POLLOUT: OpenSSL flushes its
        // pending outbound record inside the retried call. Without the
        // POLLOUT arm a WANT_WRITE with no pending plaintext (p2t empty)
        // would never wake the pump — a permanent stall.
        // SSL_pending covers data already decrypted into the SSL object's
        // buffer: the kernel socket may show no POLLIN while app data is
        // still owed to `plain`, so treat it as readable too (each retry
        // makes progress — no busy spin once the buffer drains).
        const bool tlsInEvent =
            (c.ssl && SSL_pending(c.ssl) > 0) ||
            (pf[0].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0;
        const bool tlsOutEvent =
            tlsWantWrite &&
            (pf[0].revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0;
        if (!tlsRxEof && c.ssl && (tlsInEvent || tlsOutEvent)) {
            std::vector<uint8_t> tmp(16384);
            const int r = SSL_read(c.ssl, tmp.data(),
                                   static_cast<int>(tmp.size()));
            if (r > 0) {
                t2p.insert(t2p.end(), tmp.begin(), tmp.begin() + r);
                tlsWantWrite = false;
            } else {
                const int e = SSL_get_error(c.ssl, r);
                if (e == SSL_ERROR_WANT_READ) {
                    // Waiting on inbound data: POLLIN is always armed.
                    tlsWantWrite = false;
                } else if (e == SSL_ERROR_WANT_WRITE) {
                    // TLS1.3 post-handshake processing / record
                    // fragmentation: arm POLLOUT and retry on writable.
                    tlsWantWrite = true;
                } else if (e == SSL_ERROR_ZERO_RETURN ||
                           (e == SSL_ERROR_SYSCALL && r == 0)) {
                    tlsRxEof = true;
                    tlsWantWrite = false;
                } else {
                    hardError = true;
                }
            }
        }

        // ---- plain -> TLS ----
        if (!plainRxEof && !(pf[1].revents & (POLLERR | POLLHUP | POLLNVAL)) &&
            (pf[1].revents & POLLIN)) {
            std::vector<uint8_t> tmp(16384);
            const ssize_t n = ::recv(plain, tmp.data(), tmp.size(), 0);
            if (n > 0) {
                p2t.insert(p2t.end(), tmp.begin(), tmp.begin() + n);
            } else if (n == 0) {
                plainRxEof = true;
                // Best-effort close_notify (non-blocking SSL_shutdown
                // sends it and returns immediately-ish; errors ignored).
                if (c.ssl && !tlsCloseSent) {
                    tlsCloseSent = true;
                    SSL_shutdown(c.ssl);
                }
            } else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR) {
                hardError = true;
            }
        }
        if (pf[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            // Probe once so a pending recv sees the real result.
            char b;
            const ssize_t n = ::recv(plain, &b, 1, MSG_PEEK);
            if (n == 0) {
                plainRxEof = true;
                if (c.ssl && !tlsCloseSent) {
                    tlsCloseSent = true;
                    SSL_shutdown(c.ssl);
                }
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                hardError = true;
            }
        }

        // ---- flush TLS->plain ----
        if (t2pOff < t2p.size() &&
            (pf[1].revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) {
            const ssize_t w = ::send(plain, t2p.data() + t2pOff,
                                     t2p.size() - t2pOff,
                                     MSG_NOSIGNAL);
            if (w > 0) {
                t2pOff += static_cast<size_t>(w);
                compact(t2p, t2pOff);
            } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR) {
                hardError = true;
            } else if (w == 0) {
                hardError = true;
            }
        }
        // Half-close plain write side once TLS stream ended and t2p
        // is fully flushed, so the peer sees EOF after the data.
        if (tlsRxEof && !plainShutWr && t2pOff >= t2p.size()) {
            plainShutWr = true;
            ::shutdown(plain, SHUT_WR);
        }

        // ---- flush plain->TLS ----
        if (p2tOff < p2t.size() && c.ssl &&
            (pf[0].revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) {
            const size_t chunk =
                std::min(p2t.size() - p2tOff, static_cast<size_t>(1u << 16));
            const int w = SSL_write(c.ssl, p2t.data() + p2tOff,
                                    static_cast<int>(chunk));
            if (w > 0) {
                p2tOff += static_cast<size_t>(w);
                compact(p2t, p2tOff);
                tlsWantWrite = false;
            } else {
                const int e = SSL_get_error(c.ssl, w);
                if (e == SSL_ERROR_WANT_READ) {
                    // Needs inbound data before it can write: POLLIN is
                    // always armed, so just re-poll.
                    tlsWantWrite = false;
                } else if (e == SSL_ERROR_WANT_WRITE) {
                    // Outbound record pending: keep POLLOUT armed (it is
                    // already requested while p2t is non-empty, but the
                    // flag also covers the p2t-drained case).
                    tlsWantWrite = true;
                } else {
                    hardError = true;
                }
            }
        }

        // ---- exit test ----
        if (hardError) break;
        const bool drained = t2pOff >= t2p.size() && p2tOff >= p2t.size();
        if (tlsRxEof && plainRxEof && drained) break;
        // One side is done and everything is flushed: wait for the
        // peer's close_notify/EOF, but cap the grace period (~5 s) so a
        // peer that never closes can't pin the session thread forever.
        if (drained && (tlsRxEof || plainRxEof)) {
            if (++closeWaitTicks > 50) break;
        } else {
            closeWaitTicks = 0;
        }
    }

    // Orderly tail: if plain side ended first we already sent
    // close_notify; if TLS ended first, send ours now (best-effort).
    if (c.ssl && !tlsCloseSent && (tlsRxEof || plainRxEof || hardError)) {
        SSL_shutdown(c.ssl);
    }
    sockClose(plain);
}

// ---------------------------------------------------------------------------
// Certificate loading (server credential): PKCS#12 first, then PEM bundle.
// ---------------------------------------------------------------------------

struct ServerCreds {
    SSL_CTX* ctx = nullptr;
    ~ServerCreds() {
        if (ctx) SSL_CTX_free(ctx);
    }
};

bool readFile(const std::string& path, std::vector<uint8_t>& out,
              std::string& err) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        err = "cannot open '" + path + "'";
        return false;
    }
    std::vector<uint8_t> data;
    uint8_t chunk[65536];
    for (;;) {
        const size_t n = std::fread(chunk, 1, sizeof(chunk), f);
        if (n > 0) {
            data.insert(data.end(), chunk, chunk + n);
            if (data.size() > (16u << 20)) {
                std::fclose(f);
                err = "file too large: '" + path + "'";
                return false;
            }
        }
        if (n < sizeof(chunk)) {
            if (std::ferror(f)) {
                std::fclose(f);
                err = "cannot read '" + path + "'";
                return false;
            }
            break;
        }
    }
    std::fclose(f);
    if (data.empty()) {
        err = "empty file: '" + path + "'";
        return false;
    }
    out = std::move(data);
    return true;
}

int pemPasswordCb(char* buf, int size, int /*verify*/, void* u) {
    const std::string* pw = static_cast<const std::string*>(u);
    if (pw->empty() || size <= 1) return 0;
    const size_t n = std::min(pw->size(), static_cast<size_t>(size - 1));
    std::memcpy(buf, pw->data(), n);
    buf[n] = '\0';
    return static_cast<int>(n);
}

// Applies cert + key (+ optional chain) to ctx. Takes ownership
// semantics per OpenSSL: SSL_CTX_use_certificate does NOT take ownership
// (caller frees), SSL_CTX_add_extra_chain_cert DOES.
bool ctxUseCertKey(SSL_CTX* ctx, X509* cert, EVP_PKEY* key,
                   STACK_OF(X509)* chain) {
    bool ok = cert && key &&
              SSL_CTX_use_certificate(ctx, cert) == 1 &&
              SSL_CTX_use_PrivateKey(ctx, key) == 1 &&
              SSL_CTX_check_private_key(ctx) == 1;
    if (ok && chain) {
        for (int i = 0; i < sk_X509_num(chain); ++i) {
            // add_extra_chain_cert consumes the X509; hand it a dup so
            // the PKCS12-owned originals stay valid for PKCS12_free.
            X509* dup = X509_dup(sk_X509_value(chain, i));
            if (dup && SSL_CTX_add_extra_chain_cert(ctx, dup) != 1) {
                X509_free(dup);
            }
        }
    }
    return ok;
}

bool loadServerCert(const std::string& path, const std::string& password,
                    ServerCreds& out, std::string& err) {
    std::vector<uint8_t> data;
    if (!readFile(path, data, err)) return false;

    out.ctx = SSL_CTX_new(RE_TLS_SERVER_METHOD());
    if (!out.ctx) {
        err = "SSL_CTX_new failed";
        return false;
    }
    RE_TLS_MIN_PROTO(out.ctx);

    // --- Attempt 1: PKCS#12 (.pfx) — same artifact as the Windows path.
    {
        const unsigned char* p = data.data();
        PKCS12* p12 = d2i_PKCS12(nullptr, &p,
                                 static_cast<long>(data.size()));
        if (p12) {
            EVP_PKEY* pkey = nullptr;
            X509* cert = nullptr;
            STACK_OF(X509)* chain = nullptr;
            const int parsed = PKCS12_parse(
                p12, password.c_str(), &pkey, &cert, &chain);
            if (parsed == 1 && ctxUseCertKey(out.ctx, cert, pkey, chain)) {
                PKCS12_free(p12);
                return true;
            }
            if (pkey) EVP_PKEY_free(pkey);
            if (cert) X509_free(cert);
            // chain certs are owned by p12; freed with it.
            PKCS12_free(p12);
        }
    }

    // --- Attempt 2: PEM bundle (cert [chain...] + private key, any
    //     order; encrypted keys use --tls-cert-password).
    {
        BIO* certBio = BIO_new_mem_buf(data.data(),
                                       static_cast<int>(data.size()));
        X509* cert = certBio
                         ? PEM_read_bio_X509_AUX(certBio, nullptr,
                                                 nullptr, nullptr)
                         : nullptr;
        if (!cert && certBio) {
            // AUX covers plain "CERTIFICATE" too, but be explicit.
            (void)BIO_reset(certBio);
            cert = PEM_read_bio_X509(certBio, nullptr, nullptr, nullptr);
        }
        // Extra certs in the bundle become chain certs (consumed by
        // SSL_CTX_add_extra_chain_cert via ctxUseCertKey's dup loop —
        // but here they are PEM-allocated, so collect then free).
        STACK_OF(X509)* chain = sk_X509_new_null();
        X509* extra = nullptr;
        if (certBio && chain) {
            while ((extra = PEM_read_bio_X509(certBio, nullptr, nullptr,
                                              nullptr)) != nullptr) {
                sk_X509_push(chain, extra);
            }
        }
        if (certBio) BIO_free(certBio);

        BIO* keyBio = BIO_new_mem_buf(data.data(),
                                      static_cast<int>(data.size()));
        EVP_PKEY* pkey = keyBio
                             ? PEM_read_bio_PrivateKey(
                                   keyBio, nullptr, pemPasswordCb,
                                   const_cast<std::string*>(&password))
                             : nullptr;
        if (keyBio) BIO_free(keyBio);

        if (ctxUseCertKey(out.ctx, cert, pkey, chain)) {
            // PEM-allocated originals: free everything not consumed.
            if (chain) {
                for (int i = 0; i < sk_X509_num(chain); ++i) {
                    X509_free(sk_X509_value(chain, i));
                }
                sk_X509_free(chain);
            }
            X509_free(cert);
            EVP_PKEY_free(pkey);
            return true;
        }
        if (cert) X509_free(cert);
        if (pkey) EVP_PKEY_free(pkey);
        if (chain) {
            for (int i = 0; i < sk_X509_num(chain); ++i) {
                X509_free(sk_X509_value(chain, i));
            }
            sk_X509_free(chain);
        }
    }

    err = "'" + path + "' is neither a readable PKCS#12 (.pfx) nor a "
          "PEM bundle (certificate + private key)";
    return false;
}

SSL_CTX* makeClientCtx(bool insecure, std::string& err) {
    SSL_CTX* ctx = SSL_CTX_new(RE_TLS_CLIENT_METHOD());
    if (!ctx) {
        err = "SSL_CTX_new (client) failed";
        return nullptr;
    }
    RE_TLS_MIN_PROTO(ctx);
    // Verify peer cert chain against the default trust store unless
    // --tls-insecure (SSL_VERIFY_NONE: encrypted but unverified).
    SSL_CTX_set_verify(ctx, insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER,
                        nullptr);
    // Default verify paths are loaded from the environment
    // (SSL_CERT_FILE/SSL_CERT_DIR) by OpenSSL automatically.
    return ctx;
}

// Sets SNI + expected hostname for post-handshake verification.
// SSL_set1_host handles DNS names; IP literals go through
// SSL_set1_ip_asc so IP SANs match.
void setupClientHostname(SSL* ssl, const std::string& host) {
    SSL_set_tlsext_host_name(ssl, host.c_str());
    X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
    if (!param) return;
    if (inet_pton(AF_INET, host.c_str(), nullptr) == 1 ||
        inet_pton(AF_INET6, host.c_str(), nullptr) == 1) {
        // IP literal: match iPAddress SANs.
        (void)X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str());
    } else {
        (void)X509_VERIFY_PARAM_set1_host(param, host.c_str(), 0);
    }
}

}  // namespace

// TlsServerImpl / TlsClientRelayImpl are named in tls.h, so they live at
// re_tls scope. They reference TlsConn and ServerCreds, which remain
// internal to the anonymous namespace above.
struct TlsServerImpl {
    std::shared_ptr<ServerCreds> creds;
    std::atomic<int> listenSock{-1};
    std::string innerHost;
    uint16_t innerPort = 0;
    uint32_t maxConns = 32;
    std::atomic<bool> stop{false};
    std::atomic<size_t> conns{0};
    std::mutex connsMu;
    std::vector<TlsConn*> active;  // for stop() shutdown
};

struct TlsClientRelayImpl {
    SSL_CTX* ctx = nullptr;
    ~TlsClientRelayImpl() {
        if (ctx) SSL_CTX_free(ctx);
    }
    std::string remoteHost;
    uint16_t remotePort = 0;
    bool insecure = false;
    std::atomic<int> listenSock{-1};
    std::atomic<bool> stop{false};
    std::atomic<size_t> conns{0};
    std::mutex connsMu;
    std::vector<TlsConn*> active;
};

namespace {

void serverConnMain(std::shared_ptr<TlsServerImpl> impl, int outer) {
    if (impl->stop.load(std::memory_order_relaxed)) {
        sockClose(outer);
        return;
    }
    if (impl->conns.fetch_add(1) >= impl->maxConns) {
        impl->conns.fetch_sub(1);
        sockClose(outer);
        return;
    }
    struct Dec {
        TlsServerImpl* i;
        ~Dec() { i->conns.fetch_sub(1); }
    } dec{impl.get()};

    setSendTimeout(outer, kTlsSendTimeoutMs);
    setRecvTimeout(outer, kTlsHandshakeTimeoutMs);

    TlsConn c;
    c.sock = outer;
    c.isServer = true;
    {
        std::lock_guard<std::mutex> lk(impl->connsMu);
        impl->active.push_back(&c);
    }
    struct Unreg {
        TlsServerImpl* i;
        TlsConn* c;
        ~Unreg() {
            std::lock_guard<std::mutex> lk(i->connsMu);
            auto it = std::find(i->active.begin(), i->active.end(), c);
            if (it != i->active.end()) i->active.erase(it);
        }
    } unreg{impl.get(), &c};

    // Connect to the inner plaintext CollabServer first: if it is down
    // the client sees a clean TCP failure instead of a TLS reset.
    int inner = tcpConnect(impl->innerHost, impl->innerPort);
    if (inner < 0) {
        return;  // ~TlsConn closes outer
    }
    setSendTimeout(inner, kTlsSendTimeoutMs);

    c.ssl = SSL_new(impl->creds->ctx);
    if (!c.ssl || SSL_set_fd(c.ssl, outer) != 1) {
        sockClose(inner);
        return;
    }
    if (!c.handshake()) {
        sockClose(inner);
        return;
    }
    setRecvTimeout(outer, 0);
    runPipe(c, inner);
}

void relayConnMain(std::shared_ptr<TlsClientRelayImpl> impl, int local) {
    if (impl->conns.fetch_add(1) >= 64) {
        impl->conns.fetch_sub(1);
        sockClose(local);
        return;
    }
    struct Dec {
        TlsClientRelayImpl* i;
        ~Dec() { i->conns.fetch_sub(1); }
    } dec{impl.get()};

    int remote = tcpConnect(impl->remoteHost, impl->remotePort);
    if (remote < 0) {
        sockClose(local);
        return;
    }

    TlsConn c;
    c.sock = remote;
    c.isServer = false;
    {
        std::lock_guard<std::mutex> lk(impl->connsMu);
        impl->active.push_back(&c);
    }
    struct Unreg {
        TlsClientRelayImpl* i;
        TlsConn* c;
        ~Unreg() {
            std::lock_guard<std::mutex> lk(i->connsMu);
            auto it = std::find(i->active.begin(), i->active.end(), c);
            if (it != i->active.end()) i->active.erase(it);
        }
    } unreg{impl.get(), &c};

    c.ssl = SSL_new(impl->ctx);
    if (!c.ssl || SSL_set_fd(c.ssl, remote) != 1) {
        sockClose(remote);
        sockClose(local);
        return;
    }
    if (!impl->insecure) setupClientHostname(c.ssl, impl->remoteHost);
    if (!c.handshake()) {
        sockClose(remote);
        sockClose(local);
        return;
    }
    runPipe(c, local);
}

}  // namespace

// ---------------------------------------------------------------------------
// TlsServer public API
// ---------------------------------------------------------------------------

TlsServer::TlsServer(std::shared_ptr<TlsServerImpl> impl)
    : impl_(std::move(impl)) {}

TlsServer::~TlsServer() { stop(); }

dc::Result<std::unique_ptr<TlsServer>> TlsServer::load(
    const std::string& pfxPath, const std::string& password) {
    auto impl = std::make_shared<TlsServerImpl>();
    impl->creds = std::make_shared<ServerCreds>();
    std::string err;
    if (!loadServerCert(pfxPath, password, *impl->creds, err)) {
        return dc::Result<std::unique_ptr<TlsServer>>::failure(
            "tls: " + err);
    }
    return dc::Result<std::unique_ptr<TlsServer>>::success(
        std::unique_ptr<TlsServer>(new TlsServer(std::move(impl))));
}

dc::Result<uint16_t> TlsServer::start(const std::string& host,
                                  uint16_t port,
                                  const std::string& innerHost,
                                  uint16_t innerPort, uint32_t maxConns) {
    if (running_) {
        return dc::Result<uint16_t>::failure("tls server already running");
    }
    impl_->innerHost = innerHost;
    impl_->innerPort = innerPort;
    impl_->maxConns = maxConns ? maxConns : 1;

    int ls = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls < 0) {
        return dc::Result<uint16_t>::failure(sockErr("socket"));
    }
    const int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    // Match the Schannel backend: non-blocking listen socket + select()
    // accept loop with a 100 ms stop poll.
    const int flags = fcntl(ls, F_GETFL, 0);
    if (flags >= 0) fcntl(ls, F_SETFL, flags | O_NONBLOCK);

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints,
                      &res) != 0 ||
        !res) {
        ::close(ls);
        return dc::Result<uint16_t>::failure(
            "tls: cannot resolve bind host '" + host + "'");
    }
    bool bound = false;
    for (addrinfo* ai = res; ai && !bound; ai = ai->ai_next) {
        if (::bind(ls, ai->ai_addr,
                   static_cast<socklen_t>(ai->ai_addrlen)) == 0) {
            bound = true;
        }
    }
    ::freeaddrinfo(res);
    if (!bound || ::listen(ls, static_cast<int>(impl_->maxConns) + 4) != 0) {
        ::close(ls);
        return dc::Result<uint16_t>::failure(
            "tls: bind/listen " + host + ":" + std::to_string(port));
    }
    sockaddr_in boundAddr{};
    socklen_t blen = sizeof(boundAddr);
    if (::getsockname(ls, reinterpret_cast<sockaddr*>(&boundAddr),
                      &blen) == 0) {
        port_ = ntohs(boundAddr.sin_port);
    }
    impl_->listenSock.store(ls, std::memory_order_relaxed);
    running_ = true;

    std::shared_ptr<TlsServerImpl> implCopy = impl_;
    std::thread([implCopy, ls] {
        while (!implCopy->stop.load(std::memory_order_relaxed)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(ls, &rfds);
            timeval tv{};
            tv.tv_usec = 100000;
            const int r = ::select(ls + 1, &rfds, nullptr, nullptr, &tv);
            if (r <= 0) continue;
            for (;;) {
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                int cs = ::accept(ls, reinterpret_cast<sockaddr*>(&peer),
                                  &plen);
                if (cs < 0) break;  // EAGAIN/EWOULDBLOCK or error
                const int one2 = 1;
                setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, &one2,
                           sizeof(one2));
                // Accepted sockets are blocking by default.
                std::thread(serverConnMain, implCopy, cs).detach();
            }
        }
        const int old = implCopy->listenSock.exchange(
            -1, std::memory_order_relaxed);
        if (old >= 0) {
            ::close(old);
        }
    }).detach();

    return dc::Result<uint16_t>::success(port_);
}

void TlsServer::stop() {
    if (!running_) return;
    running_ = false;
    impl_->stop.store(true, std::memory_order_relaxed);
    // Closing the listen socket wakes the accept select() within ~100 ms.
    const int old = impl_->listenSock.exchange(
        -1, std::memory_order_relaxed);
    if (old >= 0) {
        ::close(old);
    }
    // Wake every blocked session SSL_read/recv so pipe threads can exit.
    {
        std::lock_guard<std::mutex> lk(impl_->connsMu);
        for (TlsConn* c : impl_->active) {
            sockShutdown(c->sock, SHUT_RDWR);
        }
    }
    // Session threads are detached and finish asynchronously; Impl (and
    // the SSL_CTX it owns) stays alive via shared_ptr captures until the
    // last thread exits.
}

size_t TlsServer::sessionCount() const { return impl_->conns.load(); }

// ---------------------------------------------------------------------------
// TlsClientRelay public API
// ---------------------------------------------------------------------------

TlsClientRelay::TlsClientRelay(std::shared_ptr<TlsClientRelayImpl> impl)
    : impl_(std::move(impl)) {}

TlsClientRelay::~TlsClientRelay() { stop(); }

dc::Result<std::unique_ptr<TlsClientRelay>> TlsClientRelay::start(
    const std::string& remoteHost, uint16_t remotePort, bool insecure) {
    auto impl = std::make_shared<TlsClientRelayImpl>();
    impl->remoteHost = remoteHost;
    impl->remotePort = remotePort;
    impl->insecure = insecure;

    std::string err;
    impl->ctx = makeClientCtx(insecure, err);
    if (!impl->ctx) {
        return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
            "tls: " + err);
    }

    int ls = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls < 0) {
        return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
            sockErr("socket"));
    }
    const int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(ls, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) !=
            0 ||
        ::listen(ls, 8) != 0) {
        ::close(ls);
        return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
            "tls: relay bind failed");
    }
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    uint16_t relayPort = 0;
    if (::getsockname(ls, reinterpret_cast<sockaddr*>(&bound), &blen) ==
        0) {
        relayPort = ntohs(bound.sin_port);
    }
    impl->listenSock.store(ls, std::memory_order_relaxed);

    auto relay =
        std::unique_ptr<TlsClientRelay>(new TlsClientRelay(impl));
    relay->port_ = relayPort;
    std::shared_ptr<TlsClientRelayImpl> implCopy = impl;
    std::thread([implCopy, ls] {
        while (!implCopy->stop.load(std::memory_order_relaxed)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(ls, &rfds);
            timeval tv{};
            tv.tv_usec = 100000;
            const int r = ::select(ls + 1, &rfds, nullptr, nullptr, &tv);
            if (r <= 0) continue;
            for (;;) {
                int cs = ::accept(ls, nullptr, nullptr);
                if (cs < 0) break;
                std::thread(relayConnMain, implCopy, cs).detach();
            }
        }
        const int old = implCopy->listenSock.exchange(
            -1, std::memory_order_relaxed);
        if (old >= 0) {
            ::close(old);
        }
    }).detach();

    return dc::Result<std::unique_ptr<TlsClientRelay>>::success(
        std::move(relay));
}

void TlsClientRelay::stop() {
    impl_->stop.store(true, std::memory_order_relaxed);
    const int old = impl_->listenSock.exchange(
        -1, std::memory_order_relaxed);
    if (old >= 0) {
        ::close(old);
    }
    {
        std::lock_guard<std::mutex> lk(impl_->connsMu);
        for (TlsConn* c : impl_->active) {
            sockShutdown(c->sock, SHUT_RDWR);
        }
    }
    // SSL_CTX freed by ~TlsClientRelayImpl once the last session thread
    // drops its shared_ptr.
}

}  // namespace re_tls

#else  // no TLS backend — loud-failure stubs

namespace re_tls {

namespace {
std::string noTls(const char* what) {
    return std::string("tls: ") + what +
           " requires Windows Schannel or an OpenSSL-enabled build "
           "(this build has no TLS backend; plaintext-only)";
}
}  // namespace

struct TlsServerImpl {};
struct TlsClientRelayImpl {};

TlsServer::TlsServer(std::shared_ptr<TlsServerImpl>) {}
TlsServer::~TlsServer() = default;
dc::Result<std::unique_ptr<TlsServer>> TlsServer::load(
    const std::string&, const std::string&) {
    return dc::Result<std::unique_ptr<TlsServer>>::failure(
        noTls("re-server --tls"));
}
dc::Result<uint16_t> TlsServer::start(const std::string&, uint16_t,
                                  const std::string&, uint16_t,
                                  uint32_t) {
    return dc::Result<uint16_t>::failure(noTls("re-server --tls"));
}
void TlsServer::stop() {}
size_t TlsServer::sessionCount() const { return 0; }

TlsClientRelay::TlsClientRelay(std::shared_ptr<TlsClientRelayImpl>) {}
TlsClientRelay::~TlsClientRelay() = default;
dc::Result<std::unique_ptr<TlsClientRelay>> TlsClientRelay::start(
    const std::string&, uint16_t, bool) {
    return dc::Result<std::unique_ptr<TlsClientRelay>>::failure(
        noTls("re-collab --tls"));
}
void TlsClientRelay::stop() {}

}  // namespace re_tls

#endif  // _WIN32
