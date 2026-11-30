#pragma once

// TLS transport for the re-server / re-collab collab protocol. Two
// backends, selected at compile time:
//   Windows (_WIN32): Schannel SSPI (secur32) — zero extra dependencies.
//   Other platforms:  OpenSSL, when CMake's find_package(OpenSSL)
//                     succeeds and defines RE_TLS_OPENSSL for the target.
// libdc's socket layer (src/collab_server.cpp) is plaintext-only and
// intentionally untouched.
//
// Architecture — TLS is a byte-pipe in front of the existing protocol:
//
//   re-server --tls:  public TLS listener --(TLS backend)--> per-conn
//                     plaintext pipe --> inner dc::CollabServer bound
//                     to 127.0.0.1 on an ephemeral port. The wire protocol
//                     inside TLS is byte-identical to plaintext mode.
//
//   re-collab sync --tls: a loopback relay listener on 127.0.0.1:0.
//                     dc::CollabClient connects to the relay in plaintext;
//                     the relay opens a TLS session to the real
//                     server and pipes bytes both ways. CollabClient and
//                     CollabServer need no changes.
//
// Certificates:
//   Server: --tls-cert FILE. On Windows this is a PKCS#12 (.pfx)
//   bundle containing the server certificate AND its private key
//   (generate with openssl:
//     openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem \
//         -out cert.pem -days 365 -subj "//CN=localhost" \
//         -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
//         -addext "extendedKeyUsage=serverAuth"
//     openssl pkcs12 -export -out server.pfx -inkey key.pem -in cert.pem \
//         -passout pass:
//   --tls-cert-password supplies the PFX password (empty = none).
//   On the OpenSSL backend the same .pfx works; alternatively FILE may
//   be a PEM bundle with the certificate, any chain certificates, and
//   the private key (an encrypted PEM key uses --tls-cert-password).
//
//   Client (Windows/Schannel): by default Schannel validates the server
//   certificate chain against the Windows trusted-root store (proper
//   CA-issued or installed certs work). --tls-insecure sets
//   SCH_CRED_MANUAL_CRED_VALIDATION: the channel is still fully
//   encrypted and authenticated, but the peer certificate is NOT
//   verified — intended for self-signed development certs only.
//   Client (OpenSSL): same semantics — chain verified against the
//   default trust store (SSL_CERT_FILE/SSL_CERT_DIR honored) plus
//   hostname/SAN check; --tls-insecure sets SSL_VERIFY_NONE.
//
// Honest limitations:
//   - Windows: Schannel always available. Other platforms: TLS exists
//     only in builds where OpenSSL was found; otherwise every entry
//     point fails loudly — there is no silent plaintext downgrade
//     anywhere.
//   - TLS 1.2+ minimum on both backends; cert must carry a private key.
//   - No client-certificate authentication (servers never request one).
//   - TLS close_notify is sent best-effort on orderly shutdown; an
//     abrupt peer TCP close ends the session without it (legal in TLS,
//     the op-log protocol treats connection close as session end).

#include "dc/result.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace re_tls {

// Implementation details live in tls.cpp (named here so the header stays
// free of SSPI types; shared_ptr keeps session threads safe).
struct TlsServerImpl;
struct TlsClientRelayImpl;

// ---------------------------------------------------------------------------
// Server side: TLS acceptor that pipes each session to a plaintext
// loopback CollabServer.
// ---------------------------------------------------------------------------

class TlsServer {
public:
    // Loads the server certificate+key (PFX on Windows; PFX or PEM
    // bundle on the OpenSSL backend) and prepares TLS credentials.
    // Fails on missing/unreadable/invalid input.
    static dc::Result<std::unique_ptr<TlsServer>> load(
        const std::string& pfxPath, const std::string& password);
    ~TlsServer();
    TlsServer(const TlsServer&) = delete;
    TlsServer& operator=(const TlsServer&) = delete;

    // Binds host:port (port 0 = ephemeral), starts the accept loop, and
    // for every TLS client connection opens a plaintext TCP connection
    // to innerHost:innerPort and pipes bytes both ways through TLS.
    // innerHost/innerPort is the loopback CollabServer endpoint.
    // maxConns caps simultaneous TLS sessions (handshake-flood guard);
    // excess connections are accepted-then-closed.
    dc::Result<uint16_t> start(const std::string& host, uint16_t port,
                               const std::string& innerHost,
                               uint16_t innerPort, uint32_t maxConns);
    // Idempotent: stops accepting and shuts down active sessions.
    // Session threads are detached and finish asynchronously; Impl (and
    // the TLS credentials it owns) stays alive via shared_ptr until
    // the last session exits.
    void stop();

    bool running() const { return running_; }
    uint16_t port() const { return port_; }
    size_t sessionCount() const;

private:
    explicit TlsServer(std::shared_ptr<TlsServerImpl> impl);
    std::shared_ptr<TlsServerImpl> impl_;
    bool running_ = false;
    uint16_t port_ = 0;
};

// ---------------------------------------------------------------------------
// Client side: loopback relay. Listens on 127.0.0.1:0; each accepted
// plaintext connection is piped through a TLS session to
// remoteHost:remotePort. Point dc::CollabClient at port().
// ---------------------------------------------------------------------------

class TlsClientRelay {
public:
    // remoteHost/remotePort is the TLS server endpoint. insecure=false
    // validates the server certificate chain (Windows trusted roots /
    // OpenSSL default trust store) plus hostname; insecure=true skips
    // certificate validation (still encrypted).
    static dc::Result<std::unique_ptr<TlsClientRelay>> start(
        const std::string& remoteHost, uint16_t remotePort,
        bool insecure);
    ~TlsClientRelay();
    TlsClientRelay(const TlsClientRelay&) = delete;
    TlsClientRelay& operator=(const TlsClientRelay&) = delete;

    void stop();  // idempotent; also called by ~TlsClientRelay
    uint16_t port() const { return port_; }

private:
    explicit TlsClientRelay(std::shared_ptr<TlsClientRelayImpl> impl);
    std::shared_ptr<TlsClientRelayImpl> impl_;
    uint16_t port_ = 0;
};

}  // namespace re_tls
