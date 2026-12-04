// re-collab: standalone CLI front-end for the Phase 7 collaboration
// op-log engine (include/dc/collab.hpp) and the re-server TCP transport
// (include/dc/collab_server.hpp).
//
// The riscv-decomp binary records analyst edits straight into a .reproj
// database; re-collab is the tool that gives those edits an op-log
// identity so they can be shared between analysts/projects:
//
//   edit    submit one Operation (rename/type/comment/item/xref/...) to a
//           .reproj through SyncEngine::submit — applied to the db AND
//           recorded in the <db>.reops sidecar.
//   export  write the db's recorded op log (sidecar history) to a
//           .reops JSON-lines delta file ([--since N] for catch-up).
//   import  merge a remote .reops delta into the local db — ops go
//           through SyncEngine::importDelta so LWW conflict resolution
//           and db application match every other sync path.
//   info    print op-log statistics for a db's sidecar.
//   serve   run a re-server TCP endpoint (CollabServer) bound to a
//           .reproj until Ctrl+C.
//   sync    connect to a re-server as a CollabClient: full catch-up,
//           push local sidecar ops, pull the merged log back, save it.
//   watch   like sync but stays connected: every op the server merges
//           (and applies to DB through the client engine) is printed
//           as it arrives, until Ctrl+C. The merged log is saved to
//           the sidecar on exit.
//
// Persistence is entirely the existing ReprojDb (.reproj SQLite) plus
// the SyncEngine .reops JSON-lines sidecar — no new storage format.

#include "dc/collab.hpp"
#include "dc/collab_server.hpp"
#include "dc/db.hpp"
#include "dc/result.hpp"

// TLS transport (Schannel on Windows, OpenSSL elsewhere when the build
// found it) shared with re-server — see apps/re-server/tls.h.
// sync --tls runs a loopback relay so the plaintext-only
// dc::CollabClient can reach a TLS server; serve --tls fronts
// CollabServer with the same TLS acceptor re-server uses.
#include "../re-server/tls.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using dc::Addr;
using dc::Operation;
using dc::OpKind;
using dc::ReprojDb;
using dc::Result;
using dc::SyncEngine;

// ------------------------------- usage ------------------------------------

void usage() {
    std::cout
        << "usage: re-collab <command> [args]\n"
        << "\n"
        << "commands:\n"
        << "  edit DB --kind KIND [payload] [--author ID]\n"
        << "      submit one op to DB (applied + recorded in DB.reops).\n"
        << "      KIND: rename type clear-type comment make-code make-data\n"
        << "            undefine patch create-function set-function-end\n"
        << "            add-xref remove-xref\n"
        << "      payload flags: --addr ADDR (required except set-type/\n"
        << "      clear-type --target) --name S --sig S --text S --len N\n"
        << "      --end ADDR\n"
        << "      --to ADDR --count N --type-id N --bytes HEX\n"
        << "      --comment-kind pre|post|eol|repeatable|function\n"
        << "      --xref-kind call|jump|condjump|dataread|datawrite|\n"
        << "                 dataoffset|tailcall\n"
        << "  export DB OUT.reops [--since N]\n"
        << "      write the op log recorded in DB's sidecar as a delta.\n"
        << "  import DB IN.reops\n"
        << "      merge a .reops delta into DB (LWW conflicts resolved),\n"
        << "      then rewrite DB's sidecar with the merged log.\n"
        << "  info DB\n"
        << "      print op-log statistics (ops/conflicted/max seq).\n"
        << "  serve DB [--host H] [--port P] [--author ID] [--max-clients N]\n"
        << "      [--tls --tls-cert FILE [--tls-cert-password PW]]\n"
        << "      run a re-server TCP endpoint until Ctrl+C.\n"
        << "      --port 0 (default) picks an ephemeral port; the bound\n"
        << "      port is printed on stdout. --tls serves TLS\n"
        << "      (Schannel on Windows, OpenSSL elsewhere when built\n"
        << "      with it) in front of the plaintext protocol.\n"
        << "  sync DB --host H --port P [--author ID] [--tls]\n"
        << "      [--tls-insecure]\n"
        << "      connect to a re-server: catch up on remote ops, push\n"
        << "      local sidecar ops, save the merged log to the sidecar.\n"
        << "      --tls speaks TLS to the server (Schannel/OpenSSL);\n"
        << "      --tls-insecure skips server-cert validation (self-\n"
        << "      signed dev certs — channel stays encrypted).\n"
        << "  watch DB --host H --port P [--author ID] [--tls]\n"
        << "      [--tls-insecure] [--interval-ms N]\n"
        << "      connect like sync (catch-up + local push), then print\n"
        << "      each newly merged op until Ctrl+C; ops apply to DB\n"
        << "      through the same merge path as sync. The merged log\n"
        << "      is saved to the sidecar on exit.\n"
        << "\n"
        << "addresses accept 0x-hex or decimal; authors default to\n"
        << "'re-collab'. Sidecar path is derived from the db path\n"
        << "('x.reproj' -> 'x.reops').\n";
}

// ----------------------------- arg parsing ---------------------------------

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

    // First value of flag `name` ("" when absent or the flag has no value).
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

bool parseAddr(const std::string& s, Addr& out) {
    if (s.empty()) return false;
    const bool hex = s.size() > 2 && s[0] == '0' &&
                     (s[1] == 'x' || s[1] == 'X');
    const char* first = s.data() + (hex ? 2 : 0);
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(first, &endp, hex ? 16 : 10);
    if (endp == first || (endp && *endp != '\0')) return false;
    out = static_cast<Addr>(v);
    return true;
}

bool parseU64(const std::string& s, uint64_t& out) {
    Addr v = 0;
    if (!parseAddr(s, v)) return false;
    out = static_cast<uint64_t>(v);
    return true;
}

int commentKindValue(const std::string& s) {
    if (s == "pre") return dc::kCommentPre;
    if (s == "post") return dc::kCommentPost;
    if (s == "eol") return dc::kCommentEol;
    if (s == "repeatable") return dc::kCommentRepeatable;
    if (s == "function") return dc::kCommentFunctionHeader;
    if (!s.empty()) {
        char* endp = nullptr;
        const long v = std::strtol(s.c_str(), &endp, 10);
        if (endp && *endp == '\0' && v >= 0 &&
            v <= dc::kCommentFunctionHeader)
            return static_cast<int>(v);
    }
    return -1;
}

int xrefKindValue(const std::string& s) {
    if (s == "call") return dc::kXrefCall;
    if (s == "jump") return dc::kXrefJump;
    if (s == "condjump") return dc::kXrefCondJump;
    if (s == "dataread") return dc::kXrefDataRead;
    if (s == "datawrite") return dc::kXrefDataWrite;
    if (s == "dataoffset") return dc::kXrefDataOffset;
    if (s == "tailcall") return dc::kXrefTailCall;
    if (!s.empty()) {
        bool digits = true;
        for (char c : s)
            if (c < '0' || c > '9') { digits = false; break; }
        if (digits) {
            const long v = std::strtol(s.c_str(), nullptr, 10);
            if (v >= 0 && v <= dc::kXrefTailCall) return static_cast<int>(v);
        }
    }
    return -1;
}

// --------------------------- db / engine helpers ----------------------------

// Opens DB (creating when absent) and returns it by value. Callers then
// construct a SyncEngine bound to the LOCAL `db` object — the engine
// stores a raw pointer, so the db must not move after engine creation.
Result<ReprojDb> openDb(const std::string& dbPath) {
    return ReprojDb::open(dbPath);
}

// Wires the conventional .reops sidecar path onto a fresh engine.
SyncEngine makeEngine(ReprojDb& db, const std::string& author,
                      const std::string& dbPath) {
    SyncEngine eng(author, &db);
    eng.setSidecar(SyncEngine::sidecarPathFor(dbPath));
    return eng;
}

// Loads the sidecar log (no re-application — the db already reflects
// it). A missing sidecar is fine (empty log); a corrupt one is an error.
bool loadSidecar(SyncEngine& eng) {
    std::ifstream probe(eng.sidecar(), std::ios::binary);
    if (!probe.good()) return true;  // no sidecar yet
    auto r = eng.loadSidecar();
    if (!r) {
        std::cerr << "error: " << r.error << "\n";
        return false;
    }
    return true;
}

// --------------------------------- edit ------------------------------------

int cmdEdit(const Args& a) {
    if (a.pos.size() != 1) { usage(); return 2; }
    const std::string dbPath = a.pos[0];
    const std::string kindName = a.get("kind");
    const std::string author = a.get("author", "re-collab");
    if (kindName.empty()) {
        std::cerr << "error: edit requires --kind\n";
        return 2;
    }

    // Map the hyphenated CLI spellings onto OpKind (opKindFromName also
    // accepts the canonical camelCase names).
    std::string kn = kindName;
    for (char& c : kn) if (c == '-') c = ' ';
    OpKind ok = OpKind::Comment;
    bool known = false;
    struct { const char* cli; OpKind k; } kmap[] = {
        {"rename", OpKind::RenameFunction},
        {"type", OpKind::SetType},
        {"clear type", OpKind::ClearType},
        {"comment", OpKind::Comment},
        {"make code", OpKind::MakeCode},
        {"make data", OpKind::MakeData},
        {"undefine", OpKind::Undefine},
        {"patch", OpKind::PatchBytes},
        {"create function", OpKind::CreateFunction},
        {"set function end", OpKind::SetFunctionEnd},
        {"add xref", OpKind::AddXref},
        {"remove xref", OpKind::RemoveXref},
    };
    for (const auto& m : kmap)
        if (kn == m.cli) { ok = m.k; known = true; }
    if (!known) {
        if (auto k = dc::opKindFromName(kindName)) {
            ok = *k;
            known = true;
        }
    }
    if (!known) {
        std::cerr << "error: unknown --kind '" << kindName << "'\n";
        return 2;
    }

    Operation op;
    op.kind = ok;
    // --addr is required for every kind except name-targeted type ops
    // (SetType/ClearType may carry only --target).
    const bool needAddr =
        !((ok == OpKind::SetType || ok == OpKind::ClearType) &&
          !a.has("addr"));
    if (needAddr || a.has("addr")) {
        Addr addr = 0;
        if (!parseAddr(a.get("addr"), addr)) {
            std::cerr << "error: --addr required (0x-hex or decimal)\n";
            return 2;
        }
        op.addr = addr;
    }
    if (a.has("target")) op.target = a.get("target");
    if (a.has("name")) op.str = a.get("name");
    if (a.has("sig")) op.str = a.get("sig");
    if (a.has("text")) op.str = a.get("text");
    uint64_t u = 0;
    if (a.has("len") && parseU64(a.get("len"), u)) op.len = u;
    if (a.has("count") && parseU64(a.get("count"), u)) op.count = u;
    if (a.has("type-id") && parseU64(a.get("type-id"), u))
        op.typeId = static_cast<int64_t>(u);
    if (a.has("end")) {
        Addr e = 0;
        if (!parseAddr(a.get("end"), e)) {
            std::cerr << "error: bad --end address\n";
            return 2;
        }
        op.end = e;
    }
    if (a.has("to")) {
        Addr t = 0;
        if (!parseAddr(a.get("to"), t)) {
            std::cerr << "error: bad --to address\n";
            return 2;
        }
        op.to = t;
        op.from = op.addr;
    }
    if (a.has("comment-kind")) {
        const int ck = commentKindValue(a.get("comment-kind"));
        if (ck < 0) {
            std::cerr << "error: bad --comment-kind\n";
            return 2;
        }
        op.commentKind = static_cast<uint8_t>(ck);
    }
    if (a.has("xref-kind")) {
        const int xk = xrefKindValue(a.get("xref-kind"));
        if (xk < 0) {
            std::cerr << "error: bad --xref-kind\n";
            return 2;
        }
        op.xrefKind = static_cast<uint8_t>(xk);
    }
    if (a.has("bytes")) {
        // Contiguous hex (whitespace tolerated).
        std::string hex;
        for (char c : a.get("bytes"))
            if (c != ' ' && c != '\t') hex += c;
        if (hex.size() % 2 != 0) {
            std::cerr << "error: --bytes must be an even-length hex string\n";
            return 2;
        }
        auto hv = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < hex.size(); i += 2) {
            const int hi = hv(hex[i]), lo = hv(hex[i + 1]);
            if (hi < 0 || lo < 0) {
                std::cerr << "error: --bytes must be hex\n";
                return 2;
            }
            op.bytes.push_back(static_cast<uint8_t>(hi * 16 + lo));
        }
        op.len = op.bytes.size();
    }

    auto opened = openDb(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);
    SyncEngine eng = makeEngine(db, author, dbPath);
    if (!loadSidecar(eng)) {
        (void)db.close();
        return 1;
    }

    auto seq = eng.submit(std::move(op));
    if (!seq) {
        std::cerr << "error: " << seq.error << "\n";
        (void)db.close();
        return 1;
    }
    auto saved = eng.saveSidecar();
    if (!saved) {
        std::cerr << "error: " << saved.error << "\n";
        (void)db.close();
        return 1;
    }
    if (auto c = db.close(); !c) {
        std::cerr << "error: " << c.error << "\n";
        return 1;
    }
    std::cout << "op seq=" << *seq << " recorded (" << eng.sidecar() << ")\n";
    return 0;
}

// -------------------------------- export -----------------------------------

int cmdExport(const Args& a) {
    if (a.pos.size() != 2) { usage(); return 2; }
    const std::string dbPath = a.pos[0], outPath = a.pos[1];
    uint64_t since = 0;
    if (a.has("since") && !parseU64(a.get("since"), since)) {
        std::cerr << "error: bad --since\n";
        return 2;
    }
    auto opened = openDb(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);
    SyncEngine eng = makeEngine(db, "re-collab", dbPath);
    if (!loadSidecar(eng)) {
        (void)db.close();
        return 1;
    }
    auto n = eng.exportDelta(outPath, since);
    if (!n) {
        std::cerr << "error: " << n.error << "\n";
        (void)db.close();
        return 1;
    }
    (void)db.close();
    std::cout << "exported " << *n << " op(s) to " << outPath << "\n";
    return 0;
}

// --------------------------------- import ----------------------------------

int cmdImport(const Args& a) {
    if (a.pos.size() != 2) { usage(); return 2; }
    const std::string dbPath = a.pos[0], inPath = a.pos[1];
    auto opened = openDb(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);
    SyncEngine eng = makeEngine(db, "re-collab", dbPath);
    if (!loadSidecar(eng)) {
        (void)db.close();
        return 1;
    }
    auto n = eng.importDelta(inPath);
    if (!n) {
        std::cerr << "error: " << n.error << "\n";
        (void)db.close();
        return 1;
    }
    auto saved = eng.saveSidecar();
    if (!saved) {
        std::cerr << "error: " << saved.error << "\n";
        (void)db.close();
        return 1;
    }
    const size_t logSize = eng.log().size();
    if (auto c = db.close(); !c) {
        std::cerr << "error: " << c.error << "\n";
        return 1;
    }
    std::cout << "imported " << *n << " op(s) from " << inPath
              << " (log now " << logSize << " ops)\n";
    return 0;
}

// ---------------------------------- info -----------------------------------

int cmdInfo(const Args& a) {
    if (a.pos.size() != 1) { usage(); return 2; }
    auto opened = openDb(a.pos[0]);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);
    SyncEngine eng = makeEngine(db, "re-collab", a.pos[0]);
    if (!loadSidecar(eng)) {
        (void)db.close();
        return 1;
    }
    size_t conflicted = 0, live = 0;
    for (const auto& [seq, op] : eng.log().ops()) {
        (void)seq;
        if (op.conflicted) ++conflicted;
        else ++live;
    }
    std::cout << "re-collab: " << a.pos[0] << "\n"
              << "  sidecar:    " << eng.sidecar() << "\n"
              << "  ops:        " << eng.log().size() << "\n"
              << "  live:       " << live << "\n"
              << "  conflicted: " << conflicted << "\n"
              << "  maxSeq:     " << eng.log().maxSeq() << "\n";
    (void)db.close();
    return 0;
}

// ---------------------------------- serve ----------------------------------

std::atomic<bool> g_stop{false};
void onSigint(int) { g_stop.store(true); }

int cmdServe(const Args& a) {
    if (a.pos.size() != 1) { usage(); return 2; }
    const std::string dbPath = a.pos[0];
    const std::string author = a.get("author", "re-collab");
    dc::CollabServerOptions opts;
    if (a.has("host") && !a.get("host").empty()) opts.bindHost = a.get("host");
    if (a.has("max-clients")) {
        uint64_t mc = 0;
        if (!parseU64(a.get("max-clients"), mc) || mc == 0 ||
            mc > 0xFFFFFFFFull) {
            std::cerr << "error: bad --max-clients\n";
            return 2;
        }
        opts.maxClients = static_cast<uint32_t>(mc);
    }
    uint64_t port = 0;
    if (a.has("port")) {
        if (!parseU64(a.get("port"), port) || port > 0xFFFF) {
            std::cerr << "error: bad --port\n";
            return 2;
        }
    }

    // TLS options: same flags as re-server --tls (see apps/re-server/tls.h).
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
    std::unique_ptr<re_tls::TlsServer> tlsServer;
    // opts.bindHost stays the PUBLIC bind; in TLS mode the CollabServer
    // gets a loopback-only copy as its inner endpoint.
    dc::CollabServerOptions serverOpts = opts;
    if (useTls) {
        auto tls = re_tls::TlsServer::load(tlsCert, tlsPassword);
        if (!tls) {
            std::cerr << "error: " << tls.error << "\n";
            return 1;
        }
        tlsServer = std::move(tls.value);
        serverOpts.bindHost = "127.0.0.1";
    }

    auto server = dc::CollabServer::open(author, dbPath, serverOpts);
    if (!server) {
        std::cerr << "error: " << server.error << "\n";
        return 1;
    }
    // Load the db's existing .reops sidecar into the server engine so
    // clients catch up on ops recorded before the server started (the
    // db already reflects them — loadLog does not re-apply). No clients
    // are connected yet, so no locking is needed here.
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
    std::cout << "re-server listening on " << opts.bindHost << ":"
              << listenPort << " (db=" << dbPath << ", author="
              << author << (useTls ? ", tls" : "") << ")\n"
              << std::flush;
    // CollabServer does not persist ops itself: mirror the engine log
    // back to the .reops sidecar whenever it grows (and once more on
    // shutdown), serialized against client threads via server->mutex().
    uint64_t savedSeq = 0;
    while (!g_stop.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        std::lock_guard<std::mutex> lk((*server)->mutex());
        const uint64_t maxSeq = (*server)->engine().log().maxSeq();
        if (maxSeq != savedSeq) {
            auto r = (*server)->engine().saveSidecar();
            if (r) savedSeq = maxSeq;
        }
    }
    {
        std::lock_guard<std::mutex> lk((*server)->mutex());
        (void)(*server)->engine().saveSidecar();
    }
    if (tlsServer) tlsServer->stop();
    (*server)->stop();
    std::cout << "re-server stopped\n";
    return 0;
}

// ---------------------------------- sync -----------------------------------

int cmdSync(const Args& a) {
    if (a.pos.size() != 1 || !a.has("host") || !a.has("port")) {
        usage();
        return 2;
    }
    const std::string dbPath = a.pos[0];
    const std::string author = a.get("author", "re-collab");
    uint64_t port = 0;
    if (!parseU64(a.get("port"), port) || port == 0 || port > 0xFFFF) {
        std::cerr << "error: bad --port\n";
        return 2;
    }

    auto opened = openDb(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);
    const std::string sidecar = SyncEngine::sidecarPathFor(dbPath);

    // Snapshot the local sidecar ops BEFORE connecting (record-only
    // engine: loadLog never applies to the db — the db already
    // reflects them from when they were submitted).
    std::vector<Operation> localOps;
    {
        SyncEngine snap(author);  // db == nullptr: pure log view
        snap.setSidecar(sidecar);
        std::ifstream probe(sidecar, std::ios::binary);
        if (probe.good() && snap.loadSidecar()) localOps = snap.opsSince(0);
    }

    // --tls: dc::CollabClient only speaks plaintext TCP, so run a
    // loopback TLS relay and point the client at it. The relay
    // object lives until cmdSync returns (destructor stops it); every
    // exit path below is covered.
    std::string connectHost = a.get("host");
    uint64_t connectPort = port;
    std::unique_ptr<re_tls::TlsClientRelay> tlsRelay;
    if (a.has("tls")) {
        auto relay = re_tls::TlsClientRelay::start(
            a.get("host"), static_cast<uint16_t>(port),
            a.has("tls-insecure"));
        if (!relay) {
            std::cerr << "error: " << relay.error << "\n";
            (void)db.close();
            return 1;
        }
        tlsRelay = std::move(relay.value);
        connectHost = "127.0.0.1";
        connectPort = tlsRelay->port();
    }

    auto client = dc::CollabClient::connect(author, connectHost,
                                            static_cast<uint16_t>(connectPort),
                                            &db, 0);
    if (!client) {
        std::cerr << "error: " << client.error << "\n";
        (void)db.close();
        return 1;
    }
    (*client)->engine().setSidecar(sidecar);

    if (!localOps.empty()) {
        auto pushed = (*client)->push(localOps);
        if (!pushed) {
            std::cerr << "error: push: " << pushed.error << "\n";
            (*client)->disconnect();
            (void)db.close();
            return 1;
        }
        std::cout << "pushed " << localOps.size() << " local op(s) "
                  << "(ack: " << pushed->applied << " applied, "
                  << pushed->recorded << " recorded, "
                  << pushed->duplicates << " duplicates)\n";
    }

    // Pull the full merged log back so the client engine (and the
    // sidecar saved below) contains the ops we just pushed plus every
    // remote op — server seqs are per-engine, so a full pull is the
    // simplest correct catch-up here.
    auto pulled = (*client)->pull(0);
    if (!pulled) {
        std::cerr << "error: pull: " << pulled.error << "\n";
        (*client)->disconnect();
        (void)db.close();
        return 1;
    }
    const size_t logSize = (*client)->engine().log().size();

    // Ephemeral presence (proto >= 1): best-effort roster snapshot.
    // Presence is per-connection UI state — printed for information
    // only, never persisted to the .reops sidecar.
    const auto plist = (*client)->peers();
    if (!plist.empty()) {
        std::cout << "peers online: " << plist.size() << "\n";
        for (const auto& p : plist) {
            std::cout << "  " << p.author;
            if (!p.stateJson.empty() && p.stateJson != "{}")
                std::cout << "  " << p.stateJson;
            std::cout << "\n";
        }
    }

    (*client)->disconnect();

    auto saved = (*client)->engine().saveSidecar();
    if (!saved) {
        std::cerr << "error: " << saved.error << "\n";
        (void)db.close();
        return 1;
    }
    if (auto c = db.close(); !c) {
        std::cerr << "error: " << c.error << "\n";
        return 1;
    }
    std::cout << "synced " << logSize << " op(s) -> " << sidecar << "\n";
    return 0;
}

// ---------------------------------- watch ----------------------------------

// One-line rendering of an op for watch output: seq, author, kind and
// the kind-relevant payload, plus a "(conflicted)" marker for ops that
// lost their conflict key.
std::string fmtOp(const Operation& op) {
    std::string s;
    s += "seq=" + std::to_string(op.seq);
    s += " author=" + op.authorId;
    s += " kind=" +
         std::string(dc::opKindName(op.kind) != nullptr
                         ? dc::opKindName(op.kind)
                         : "?");
    char buf[32];
    auto hex = [&](const char* tag, Addr v) {
        std::snprintf(buf, sizeof(buf), " %s=0x%llx", tag,
                      static_cast<unsigned long long>(v));
        s += buf;
    };
    switch (op.kind) {
        case OpKind::AddXref:
        case OpKind::RemoveXref:
            hex("from", op.from);
            hex("to", op.to);
            s += " xrefKind=" + std::to_string(op.xrefKind);
            break;
        case OpKind::SetFunctionEnd:
            hex("addr", op.addr);
            hex("end", op.end);
            break;
        case OpKind::PatchBytes:
            hex("addr", op.addr);
            s += " bytes=" + std::to_string(op.bytes.size()) + "B";
            break;
        case OpKind::MakeCode:
        case OpKind::MakeData:
        case OpKind::Undefine:
            hex("addr", op.addr);
            s += " len=" + std::to_string(op.len);
            break;
        case OpKind::SetType:
        case OpKind::ClearType:
            if (!op.target.empty()) s += " target=" + op.target;
            hex("addr", op.addr);
            if (!op.str.empty()) s += " sig=" + op.str;
            break;
        default:
            hex("addr", op.addr);
            if (!op.str.empty()) s += " str=" + op.str;
            if (op.commentKind != dc::kCommentEol)
                s += " commentKind=" + std::to_string(op.commentKind);
            break;
    }
    if (op.conflicted) s += " (conflicted)";
    return s;
}

int cmdWatch(const Args& a) {
    if (a.pos.size() != 1 || !a.has("host") || !a.has("port")) {
        usage();
        return 2;
    }
    const std::string dbPath = a.pos[0];
    const std::string author = a.get("author", "re-collab");
    uint64_t port = 0;
    if (!parseU64(a.get("port"), port) || port == 0 || port > 0xFFFF) {
        std::cerr << "error: bad --port\n";
        return 2;
    }
    uint64_t intervalMs = 500;
    if (a.has("interval-ms") &&
        (!parseU64(a.get("interval-ms"), intervalMs) || intervalMs == 0 ||
         intervalMs > 60000)) {
        std::cerr << "error: bad --interval-ms\n";
        return 2;
    }

    auto opened = openDb(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);
    const std::string sidecar = SyncEngine::sidecarPathFor(dbPath);

    // Same local-op push as sync. The client engine is bound to `db`,
    // so every op the server merges (catch-up AND live broadcasts)
    // applies to the local .reproj through SyncEngine::applyToDb.
    std::vector<Operation> localOps;
    {
        SyncEngine snap(author);  // db == nullptr: pure log view
        snap.setSidecar(sidecar);
        std::ifstream probe(sidecar, std::ios::binary);
        if (probe.good() && snap.loadSidecar())
            localOps = snap.opsSince(0);
    }

    std::string connectHost = a.get("host");
    uint64_t connectPort = port;
    std::unique_ptr<re_tls::TlsClientRelay> tlsRelay;
    if (a.has("tls")) {
        auto relay = re_tls::TlsClientRelay::start(
            a.get("host"), static_cast<uint16_t>(port),
            a.has("tls-insecure"));
        if (!relay) {
            std::cerr << "error: " << relay.error << "\n";
            (void)db.close();
            return 1;
        }
        tlsRelay = std::move(relay.value);
        connectHost = "127.0.0.1";
        connectPort = tlsRelay->port();
    }

    auto client = dc::CollabClient::connect(author, connectHost,
                                            static_cast<uint16_t>(
                                                connectPort),
                                            &db, 0);
    if (!client) {
        std::cerr << "error: " << client.error << "\n";
        (void)db.close();
        return 1;
    }
    (*client)->engine().setSidecar(sidecar);

    if (!localOps.empty()) {
        auto pushed = (*client)->push(localOps);
        if (!pushed) {
            std::cerr << "error: push: " << pushed.error << "\n";
            (*client)->disconnect();
            (void)db.close();
            return 1;
        }
        std::cout << "pushed " << localOps.size() << " local op(s)\n";
    }

    // Catch-up baseline: ops already in the log (welcome delta + push
    // acks) are not re-printed — watch surfaces NEW merges only.
    uint64_t seen = 0;
    {
        std::lock_guard<std::mutex> lk((*client)->mutex());
        seen = (*client)->engine().log().maxSeq();
    }
    std::cout << "watching " << dbPath << " (log "
              << (*client)->engine().log().size() << " ops, author="
              << author << ") — Ctrl+C to stop\n"
              << std::flush;

    g_stop.store(false);
    std::signal(SIGINT, onSigint);
    std::signal(SIGTERM, onSigint);
    while (!g_stop.load()) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(intervalMs));
        std::vector<Operation> fresh;
        {
            std::lock_guard<std::mutex> lk((*client)->mutex());
            fresh = (*client)->engine().opsSince(seen);
            if (!fresh.empty()) seen = fresh.back().seq;
        }
        for (const Operation& op : fresh) {
            std::cout << "  " << fmtOp(op) << "\n";
        }
        if (!fresh.empty()) std::cout << std::flush;
        if (!(*client)->connected()) {
            std::cerr << "watch: server connection lost ("
                      << (*client)->lastError() << ")\n";
            break;
        }
    }

    (*client)->disconnect();
    // Persist the merged log like sync does — ops already applied to
    // the db stay applied; the sidecar records them for the next run.
    {
        std::lock_guard<std::mutex> lk((*client)->mutex());
        auto saved = (*client)->engine().saveSidecar();
        if (!saved) std::cerr << "error: " << saved.error << "\n";
    }
    if (auto c = db.close(); !c) {
        std::cerr << "error: " << c.error << "\n";
        return 1;
    }
    std::cout << "watch stopped\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const std::string cmd = argv[1];
    Args a = Args::parse(argc, argv, 2);
    if (cmd == "edit") return cmdEdit(a);
    if (cmd == "export") return cmdExport(a);
    if (cmd == "import") return cmdImport(a);
    if (cmd == "info") return cmdInfo(a);
    if (cmd == "serve") return cmdServe(a);
    if (cmd == "sync") return cmdSync(a);
    if (cmd == "watch") return cmdWatch(a);
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        usage();
        return 0;
    }
    std::cerr << "error: unknown command '" << cmd << "'\n";
    usage();
    return 2;
}
