// re-server: standalone collaboration sync daemon for .reproj project
// files (Phase 7). Wraps dc::CollabServer (include/dc/collab_server.hpp)
// — the line-delimited JSON op-log protocol over SyncEngine — as a
// dedicated long-running executable:
//
//   re-server PROJECT.reproj [--host H] [--port P] [--author ID]
//           [--max-clients N] [--save-ms N]
//           [--tls --tls-cert FILE [--tls-cert-password PW]]
//
// The server owns the project db plus its <project>.reops op-log
// sidecar: on startup it loads the existing sidecar into its engine
// (so reconnecting clients catch up on pre-server history), serves
// hello/pull/push/ops/ping to TCP clients, and mirrors the merged op
// log back to the sidecar on a poll interval and once on shutdown.
// Ops pushed by clients are applied to the hosted .reproj through
// SyncEngine::merge/submit, so conflict resolution is exactly the
// deterministic LWW used by .reops file sync.
//
// Wire compatibility: identical to `re-collab serve` and to any
// dc::CollabClient (the future re-gui sync dock speaks the same
// protocol). See include/dc/collab_server.hpp for the frame format.
//
// TLS status: opt-in via --tls (Windows Schannel or OpenSSL when the
// build found it — see tls.h/tls.cpp). The public listener terminates
// TLS and pipes plaintext to an inner CollabServer bound to loopback;
// the op-log protocol inside TLS is byte-identical. Server certs are
// PKCS#12 (.pfx) bundles with private key, or a PEM bundle
// (cert+key) on OpenSSL builds (--tls-cert/--tls-cert-password).
// Plaintext remains the default; a non-loopback plaintext bind still
// prints a loud warning. On builds without a TLS backend --tls fails
// loudly (no silent plaintext downgrade).

#include "dc/collab.hpp"
#include "dc/collab_server.hpp"
#include "dc/db.hpp"
#include "dc/result.hpp"

#include "tls.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace {

using dc::SyncEngine;

void usage() {
    std::cout
        << "usage: re-server PROJECT.reproj [options]\n"
        << "\n"
        << "options:\n"
        << "  --host H         bind address (default 127.0.0.1; loopback\n"
        << "                   only recommended without --tls)\n"
        << "  --port P         TCP port (default 0 = ephemeral; the bound\n"
        << "                   port is printed on the listening line)\n"
        << "  --tls            serve TLS (Schannel/OpenSSL backend) instead\n"
        << "                   of plaintext TCP; requires --tls-cert\n"
        << "  --tls-cert F     server cert+key: PKCS#12 (.pfx) bundle, or\n"
        << "                   PEM bundle (cert [+chain] + key) on OpenSSL\n"
        << "  --tls-cert-password PW   PFX/PEM-key password (default: none)\n"
        << "  --author ID      server identity in op logs (default\n"
        << "                   're-server')\n"
        << "  --max-clients N  simultaneous client cap (default 32)\n"
        << "  --save-ms N      op-log sidecar save poll interval in ms\n"
        << "                   (default 500; the log is also saved once\n"
        << "                   on shutdown)\n"
        << "\n"
        << "The op log persists to <PROJECT>.reops (JSON-lines sidecar)\n"
        << "next to the .reproj. Clients speak the re-collab/collab_server\n"
        << "line-delimited JSON protocol (hello/pull/push/ops/ping).\n";
}

struct Args {
    std::vector<std::string> pos;
    std::vector<std::pair<std::string, std::string>> flags;

    static Args parse(int argc, char** argv, int start) {
        Args a;
        for (int i = start; i < argc; ++i) {
            std::string s = argv[i];
            if (s.rfind("--", 0) == 0) {
                const size_t eq = s.find('=');
                if (eq != std::string::npos) {
                    a.flags.emplace_back(s.substr(2, eq - 2),
                                          s.substr(eq + 1));
                } else if (i + 1 < argc &&
                           std::string(argv[i + 1]).rfind("--", 0) != 0) {
                    a.flags.emplace_back(s.substr(2), argv[++i]);
                } else {
                    a.flags.emplace_back(s.substr(2), "");
                }
            } else {
                a.pos.push_back(std::move(s));
            }
        }
        return a;
    }

    std::string get(const std::string& name,
                    const std::string& fallback = "") const {
        for (auto it = flags.rbegin(); it != flags.rend(); ++it)
            if (it->first == name) return it->second;
        return fallback;
    }
    bool has(const std::string& name) const {
        for (const auto& f : flags)
            if (f.first == name) return true;
        return false;
    }
};

bool parseU64(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    const char* first = s.data();
    const bool hex = s.size() > 2 && s[0] == '0' &&
                     (s[1] == 'x' || s[1] == 'X');
    if (hex) first += 2;
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(first, &endp,
                                              hex ? 16 : 10);
    if (endp == first || (endp && *endp != '\0')) return false;
    out = static_cast<uint64_t>(v);
    return true;
}

// True for addresses that cannot leave the local machine. Anything else
// is a network-exposed plaintext endpoint -> loud warning.
bool isLoopbackHost(const std::string& host) {
    return host == "127.0.0.1" || host == "localhost" ||
           host == "::1" || host == "0.0.0.0" /* binds all ifaces; still
               plaintext, warned below via wildcard check */ ||
           host.rfind("127.", 0) == 0;
}

std::atomic<bool> g_stop{false};
void onSigint(int) { g_stop.store(true); }

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    Args a = Args::parse(argc, argv, 1);
    if (a.pos.empty()) {
        std::cerr << "error: missing PROJECT.reproj path\n";
        usage();
        return 2;
    }
    if (a.pos.size() > 1) {
        std::cerr << "error: unexpected extra argument '" << a.pos[1]
                  << "'\n";
        usage();
        return 2;
    }
    const std::string dbPath = a.pos[0];

    dc::CollabServerOptions opts;
    opts.bindHost = a.get("host", "127.0.0.1");
    if (a.has("max-clients")) {
        uint64_t mc = 0;
        if (!parseU64(a.get("max-clients"), mc) || mc == 0 ||
            mc > 4096ull) {
            std::cerr << "error: bad --max-clients (expected 1..4096)\n";
            return 2;
        }
        opts.maxClients = static_cast<uint32_t>(mc);
    }
    uint64_t port = 0;
    if (a.has("port") && !parseU64(a.get("port"), port)) {
        std::cerr << "error: bad --port\n";
        return 2;
    }
    if (port > 0xFFFF) {
        std::cerr << "error: bad --port\n";
        return 2;
    }
    uint64_t saveMs = 500;
    if (a.has("save-ms") &&
        (!parseU64(a.get("save-ms"), saveMs) || saveMs == 0 ||
         saveMs > 600000)) {
        std::cerr << "error: bad --save-ms\n";
        return 2;
    }
    const std::string author = a.get("author", "re-server");

    // TLS options: --tls is the switch; cert flags without it (or --tls
    // without a cert) are hard errors — never a silent downgrade.
    const bool useTls = a.has("tls");
    const std::string tlsCert = a.get("tls-cert");
    const std::string tlsPassword = a.get("tls-cert-password");
    if (useTls && tlsCert.empty()) {
        std::cerr << "error: --tls requires --tls-cert FILE\n";
        return 2;
    }
    if (!useTls &&
        (a.has("tls-cert") || a.has("tls-cert-password"))) {
        std::cerr << "error: --tls-cert/--tls-cert-password require "
                     "--tls\n";
        return 2;
    }

    // Load the cert up front so a bad cert fails before the db opens.
    std::unique_ptr<re_tls::TlsServer> tlsServer;
    if (useTls) {
        auto tls = re_tls::TlsServer::load(tlsCert, tlsPassword);
        if (!tls) {
            std::cerr << "error: " << tls.error << "\n";
            return 1;
        }
        tlsServer = std::move(tls.value);
    }

    // Plaintext warning: anything that is not a loopback literal gets a
    // loud banner. ("0.0.0.0" binds every interface — warn too.)
    const bool wildcard = opts.bindHost == "0.0.0.0";
    const bool loopback = isLoopbackHost(opts.bindHost) && !wildcard;
    if (!loopback && !useTls) {
        std::cerr
            << "WARNING: re-server is listening on '" << opts.bindHost
            << "' with PLAINTEXT TCP — the collab protocol has no "
               "authentication or encryption. Anyone who can reach this "
               "port can read and submit project edits. Bind to "
               "127.0.0.1 or restart with --tls.\n"
            << std::flush;
    }

    // POSIX: never let SIGPIPE kill the daemon. collab_server socket
    // writes already pass MSG_NOSIGNAL, but other send() paths in this
    // process (e.g. OpenSSL TLS record writes in tls.cpp) do not —
    // ignoring the signal process-wide turns every stray write on a
    // reset peer into a plain EPIPE/ECONNRESET error return instead.
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

    // The CollabServer always binds loopback: in TLS mode it is the
    // inner plaintext endpoint the TLS front-end pipes to; in
    // plaintext mode it IS the public endpoint (--host applies).
    dc::CollabServerOptions innerOpts = opts;
    if (useTls) innerOpts.bindHost = "127.0.0.1";
    auto server = dc::CollabServer::open(author, dbPath, innerOpts);
    if (!server) {
        std::cerr << "error: " << server.error << "\n";
        return 1;
    }

    // Load the db's existing .reops sidecar into the server engine so
    // clients catch up on ops recorded before the server started (the
    // db already reflects them — loadSidecar does not re-apply). No
    // clients are connected yet, so no locking is needed here.
    {
        SyncEngine& eng = (*server)->engine();
        eng.setSidecar(SyncEngine::sidecarPathFor(dbPath));
        std::ifstream probe(eng.sidecar(), std::ios::binary);
        if (probe.good()) {
            auto r = eng.loadSidecar();
            if (!r) {
                std::cerr << "error: " << r.error << "\n";
                return 1;
            }
        }
    }

    uint16_t listenPort = static_cast<uint16_t>(port);
    if (useTls) {
        // Inner plaintext endpoint on loopback, ephemeral port; the TLS
        // front-end owns the public --host/--port.
        auto innerBound = (*server)->start(0);
        if (!innerBound) {
            std::cerr << "error: " << innerBound.error << "\n";
            return 1;
        }
        auto outerBound = tlsServer->start(
            opts.bindHost, static_cast<uint16_t>(port), "127.0.0.1",
            *innerBound, opts.maxClients);
        if (!outerBound) {
            std::cerr << "error: " << outerBound.error << "\n";
            (*server)->stop();
            return 1;
        }
        listenPort = *outerBound;
    } else {
        auto bound = (*server)->start(listenPort);
        if (!bound) {
            std::cerr << "error: " << bound.error << "\n";
            return 1;
        }
        listenPort = *bound;
    }

    std::signal(SIGINT, onSigint);
    std::signal(SIGTERM, onSigint);

    // Machine-readable first line: "re-server listening on HOST:PORT".
    // Tests (tests/check_re_server.py) parse the port out of this.
    std::cout << "re-server listening on " << opts.bindHost << ":"
              << listenPort << " (db=" << dbPath << ", author=" << author
              << (useTls ? ", tls" : "") << ")\n"
              << std::flush;

    // CollabServer does not persist ops itself: mirror the engine log
    // back to the .reops sidecar whenever it grows (and once more on
    // shutdown). The op snapshot is taken under server->mutex() but the
    // file write happens AFTER unlocking: sidecar I/O on slow
    // filesystems (network mounts; WSL DrvFs/9p where a single
    // fsync/rename can stall for seconds) must not serialize client
    // request handling behind it.
    const std::string sidecarPath = (*server)->engine().sidecar();
    uint64_t savedSeq = 0;
    const auto interval = std::chrono::milliseconds(saveMs);
    while (!g_stop.load()) {
        std::this_thread::sleep_for(interval);
        std::vector<dc::Operation> snapshot;
        uint64_t snapMax = 0;
        {
            std::lock_guard<std::mutex> lk((*server)->mutex());
            snapMax = (*server)->engine().log().maxSeq();
            if (snapMax != savedSeq)
                snapshot = (*server)->engine().opsSince(0);
        }
        if (snapMax == savedSeq) continue;
        if (dc::SyncEngine::writeOpsToFile(sidecarPath, snapshot))
            savedSeq = snapMax;
    }
    {
        std::vector<dc::Operation> snapshot;
        {
            std::lock_guard<std::mutex> lk((*server)->mutex());
            snapshot = (*server)->engine().opsSince(0);
        }
        (void)dc::SyncEngine::writeOpsToFile(sidecarPath, snapshot);
    }
    if (tlsServer) tlsServer->stop();
    (*server)->stop();
    std::cout << "re-server stopped\n";
    return 0;
}
