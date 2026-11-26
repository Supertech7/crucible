// --rpc headless daemon: newline-delimited JSON on stdin/stdout for the
// VS Code extension (vscode/extension.js DaemonClient + vscode/mock_rpc.js
// document the contract).
//
//   -> {"id":N,"method":"decompile","params":{"elf":"...","func":"main"}}
//   <- {"id":N,"result": ...}   or   {"id":N,"error":{"message":"..."}}
//
// Methods: inventory, decompile, disasm, xrefs, callers, callees, emulate,
// rename, setType (plus ping). Text methods return a JSON string; inventory
// returns {"entry","functions":[...]}; rename/setType return {"ok":true,...}.
//
// Transport rules: stdout carries ONLY protocol frames — every pipeline
// diagnostic (the language hint, progress, warnings) is captured per call
// and forwarded to stderr, where the extension logs it as "daemon stderr".
// Malformed lines, unknown methods, and missing parameters produce error
// frames; the daemon never dies on a bad request.
//
// Session model: the extension sends `params.elf` on every call (it may
// switch between workspace binaries), so sessions are keyed by elf path.
// Each ElfSession owns a CliSessionCache: the ELF load + discovery +
// DWARF/project prefix is built once and reused (builtCache retains
// per-function IR), exactly like the --mcp in-process path. rename/setType
// record session edits (--rename/--type equivalents) that replay on every
// subsequent call for that elf — the context key invalidates and rebuilds
// automatically, mirroring repeated CLI flags. When params.dbFile (or a
// remembered one) names a .reproj database the same edit is also persisted
// through ReprojDb, like --db-rename/--db-type.
//
// JSON: a small self-contained parser/serializer (same subset as mcp.cpp —
// null, bool, number, string with escapes, array, object). No external
// dependencies; numbers keep their literal text so large ids round-trip.

#include "cli_internal.hpp"

#include "dc/collab.hpp"  // Operation (op-log recording)
#include "dc/db.hpp"      // ReprojDb (rename/setType persistence)
#include "dc/rpcproto.hpp"  // Json/JsonParser/jsonDump + frame builder

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>

namespace dc {
namespace clidetail {
namespace {

// The JSON value type, parser/serializer, request param helpers and the
// per-line frame builder live in dc/rpcproto (include/dc/rpcproto.hpp,
// src/rpcproto.cpp) so libdc consumers — including the dc_fuzz harness —
// can exercise the wire format without linking the CLI. This file keeps
// only the method implementations (ElfSession + RpcServer::call).

// ---------------------------------------------------------------------------
// Per-elf session: cached pipeline context + accumulated session edits
// ---------------------------------------------------------------------------

struct ElfSession {
    CliSessionCache cache;
    // Session-scoped rename/type edits, replayed as --rename/--type on
    // every subsequent call for this elf (same semantics as repeated CLI
    // flags; the context key invalidates the cache automatically).
    std::vector<std::pair<std::string, std::string>> renames;
    std::vector<std::pair<std::string, std::string>> types;
    // .reproj database for rename/setType persistence (params.dbFile or a
    // remembered earlier value).
    std::string dbFile;
};

// streambuf merging nothing — captures one stream's text. Same role as
// pipeline.cpp's CaptureBuf, but kept stream-local here so stdout and
// stderr stay separate (stdout = protocol payload, stderr = diagnostics).
class CaptureBuf : public std::streambuf {
  public:
    int_type overflow(int_type ch) override {
        if (ch != traits_type::eof()) {
            std::lock_guard<std::mutex> lock(mu_);
            text_ += static_cast<char>(ch);
        }
        return ch;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::lock_guard<std::mutex> lock(mu_);
        text_.append(s, static_cast<size_t>(n));
        return n;
    }
    int sync() override { return 0; }
    std::string text() const {
        std::lock_guard<std::mutex> lock(mu_);
        return text_;
    }

  private:
    mutable std::mutex mu_;
    std::string text_;
};

struct CliOut {
    int code = -1;
    std::string out;  // captured stdout — the method payload
    std::string err;  // captured stderr — diagnostics + error detail
};

// Runs one CLI-shaped invocation in-process against the session cache,
// capturing stdout and stderr separately. Diagnostics are forwarded to the
// daemon's real stderr after the call so the extension's "daemon stderr"
// log keeps working; stdout NEVER leaks to the protocol stream.
CliOut invokeCli(ElfSession& sess, const std::vector<std::string>& args) {
    CliOut res;
    std::vector<std::string> storage;
    storage.reserve(args.size() + 1);
    storage.emplace_back("riscv-decomp");
    for (const std::string& a : args) storage.push_back(a);
    std::vector<char*> argv;
    argv.reserve(storage.size());
    for (std::string& s : storage) argv.push_back(s.data());

    CliOptions opt;
    int parseCode = 0;
    if (!parseCliArgs(static_cast<int>(argv.size()), argv.data(), opt,
                      parseCode)) {
        res.code = parseCode;
        return res;
    }
    if (opt.mcpMode || opt.rpcMode) {
        res.code = 2;  // unreachable: rpc builds its own arg vectors
        return res;
    }

    CaptureBuf outBuf;
    CaptureBuf errBuf;
    std::cout.flush();
    std::cerr.flush();
    std::streambuf* const oldOut = std::cout.rdbuf(&outBuf);
    std::streambuf* const oldErr = std::cerr.rdbuf(&errBuf);
    try {
        res.code = runCliParsed(opt, &sess.cache);
    } catch (...) {
        res.code = -1;
    }
    std::cout.rdbuf(oldOut);
    std::cerr.rdbuf(oldErr);
    res.out = outBuf.text();
    res.err = errBuf.text();
    if (!res.err.empty()) {
        std::cerr << res.err;
        if (res.err.back() != '\n') std::cerr << '\n';
    }
    return res;
}

// Session edits + spawn-time --raw base, prepended to every call's args.
std::vector<std::string> sessionArgs(const ElfSession& sess,
                                     std::optional<Addr> rawBase) {
    std::vector<std::string> args;
    if (rawBase) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "0x%08x",
                      static_cast<uint32_t>(*rawBase));
        args.push_back("--raw");
        args.push_back(buf);
    }
    for (const auto& [oldName, newName] : sess.renames) {
        args.push_back("--rename");
        args.push_back(oldName + "=" + newName);
    }
    for (const auto& [func, sig] : sess.types) {
        args.push_back("--type");
        args.push_back(func + "=" + sig);
    }
    return args;
}

std::vector<std::string> withSession(ElfSession& sess,
                                     std::optional<Addr> rawBase,
                                     std::vector<std::string> tail) {
    std::vector<std::string> args = sessionArgs(sess, rawBase);
    args.insert(args.end(), tail.begin(), tail.end());
    return args;
}

CliOut invokeChecked(ElfSession& sess, std::optional<Addr> rawBase,
                     std::vector<std::string> tail) {
    CliOut res = invokeCli(sess, withSession(sess, rawBase, std::move(tail)));
    if (res.code != 0) {
        std::string msg = "cli exited with code " + std::to_string(res.code);
        std::string detail = trimSpaces(res.err);
        if (!detail.empty()) msg += ": " + detail;
        throw RpcError(msg);
    }
    return res;
}

// Ensures the session's pipeline context is current for the recorded
// edits. --list is the cheapest full-context entry point; its output is
// discarded. The call is unconditional: runCliParsed's context key
// rebuilds only when path/--raw/edits actually changed, so repeat calls
// are cheap while a pending session edit is always reflected.
void ensureContext(ElfSession& sess, const std::string& elf,
                   std::optional<Addr> rawBase) {
    invokeChecked(sess, rawBase, {"--list", elf});
}

// ---------------------------------------------------------------------------
// rename / setType: session edit + optional .reproj persistence
// ---------------------------------------------------------------------------

// Resolves a function operand the way buildContext does for --type —
// numeric -> containing function's start (raw addr when interior to
// nothing); name -> exact match, then unique substring — but SILENT:
// resolveFunction prints ambiguous-match lists to stdout, which would
// corrupt the protocol stream when called outside invokeCli's capture.
// Returns false when a non-numeric name matches nothing (or ambiguously).
bool resolveFuncTarget(PipelineContext& ctx, const std::string& name,
                       Addr& addr) {
    if (parseAddress(name, addr)) {
        if (const dc::ElfSymbol* containing = ctx.elf->functionAt(addr))
            addr = containing->value;
        return true;
    }
    const dc::ElfSymbol* exact = nullptr;
    const dc::ElfSymbol* substr = nullptr;
    size_t substrCount = 0;
    for (const dc::ElfSymbol* sym : ctx.functions) {
        if (sym->name == name) {
            exact = sym;
            break;
        }
        if (sym->name.find(name) != std::string::npos) {
            ++substrCount;
            substr = sym;
        }
    }
    if (exact) {
        addr = exact->value;
        return true;
    }
    if (substrCount == 1) {
        addr = substr->value;
        return true;
    }
    return false;
}

// Validates that `old` names something --rename could hit: a function
// (name/address/interior), an object symbol, or an external. Exact-name
// semantics mirror buildContext's collectRenameHits.
bool renameTargetExists(PipelineContext& ctx, const std::string& old) {
    Addr addr = 0;
    const bool numeric = parseAddress(old, addr);
    for (const dc::ElfSymbol* sym : ctx.functions) {
        if (sym->name == old || (numeric && sym->value == addr)) return true;
    }
    for (const auto& obj : ctx.elf->objects()) {
        if (obj.name == old || (numeric && obj.value == addr)) return true;
    }
    for (const auto& sym : ctx.elf->discoveredSymbols()) {
        if (sym.name == old || (numeric && sym.value == addr)) return true;
    }
    if (!numeric) {
        for (const auto& e : ctx.elf->externals()) {
            if (e.name == old) return true;
        }
    }
    return false;
}

// Resolves a rename operand to an address for the .reproj write: numeric
// operands pass through; names match functions, then objects, then
// discovered symbols (externals have no address and return false).
bool resolveEditAddr(PipelineContext& ctx, const std::string& key,
                     Addr& addr) {
    if (parseAddress(key, addr)) return true;
    for (const dc::ElfSymbol* sym : ctx.functions) {
        if (sym->name == key) {
            addr = sym->value;
            return true;
        }
    }
    for (const auto& obj : ctx.elf->objects()) {
        if (obj.name == key) {
            addr = obj.value;
            return true;
        }
    }
    for (const auto& sym : ctx.elf->discoveredSymbols()) {
        if (sym.name == key) {
            addr = sym.value;
            return true;
        }
    }
    return false;
}

// Parses a db address operand (0x-hex or decimal) — same rule as the
// rename branch below. Returns false on malformed input.
bool parseDbAddr(const std::string& target, Addr& addr) {
    const bool hex = target.size() > 2 && target[0] == '0' &&
                     (target[1] == 'x' || target[1] == 'X');
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(
        target.c_str() + (hex ? 2 : 0), &endp, hex ? 16 : 10);
    if (endp == target.c_str() + (hex ? 2 : 0) ||
        (endp && *endp != '\0'))
        return false;
    addr = static_cast<Addr>(v);
    return true;
}

// Applies the db half of a rename/setType. `target` is the db operand
// (hex address for rename, function name/addr for retype). On success
// the edit is also mirrored into the <db>.reops op-log sidecar (Phase 7
// collab) so re-collab/re-server sync sees daemon edits.
void persistDbEdit(const std::string& dbFile, bool isRename,
                   const std::string& target, const std::string& value) {
    std::error_code ec;
    if (!std::filesystem::exists(dbFile, ec) || ec) {
        throw RpcError("no such .reproj database '" + dbFile + "'");
    }
    auto opened = dc::ReprojDb::open(dbFile);
    if (!opened) throw RpcError(opened.error);
    dc::ReprojDb db = std::move(opened.value);
    dc::Operation op;
    if (isRename) {
        Addr addr = 0;
        if (!parseDbAddr(target, addr))
            throw RpcError("rename: could not resolve address '" + target +
                           "'");
        if (auto r = db.renameFunction(addr, value); !r)
            throw RpcError(r.error);
        op = dc::Operation::renameFunction(addr, value);
    } else {
        if (auto r = db.retype(target, value); !r) throw RpcError(r.error);
        // Addr-keyed when the operand parses as an address (rpc always
        // sends hex); name-targeted otherwise — same conflict keys
        // re-collab --kind type produces.
        Addr taddr = 0;
        op = parseDbAddr(target, taddr)
                 ? dc::Operation::setTypeAt(taddr, value)
                 : dc::Operation::setType(target, value);
    }
    if (auto r = db.close(); !r) throw RpcError(r.error);
    // Op-log sidecar write is best-effort: the db edit already landed,
    // so a sidecar failure is a stderr diagnostic, not an error frame.
    auto rec = recordDbOpsToReops(dbFile, {op}, "riscv-decomp-rpc");
    if (!rec)
        std::fprintf(stderr, "rpc: op-log: %s\n", rec.error.c_str());
}

// ---------------------------------------------------------------------------
// Method dispatch
// ---------------------------------------------------------------------------

struct RpcServer {
    std::string defaultElf;              // positional arg at spawn, if any
    std::optional<Addr> rawBase;         // --raw base at spawn, if any
    // --reproj FILE at spawn doubles as the default .reproj database for
    // rename/setType persistence (params.dbFile overrides per session).
    std::string defaultDbFile;
    std::unordered_map<std::string, ElfSession> sessions;

    ElfSession& sessionFor(const std::string& elf) {
        return sessions[elf];
    }

    // Remembers params.dbFile on the session when present.
    void noteDbFile(ElfSession& sess, const Json& params) {
        const std::string db = rpcParamString(params, "dbFile");
        if (!db.empty()) sess.dbFile = db;
    }

    Json call(const std::string& method, const Json& params) {
        if (method == "ping") {
            Json r = Json::objectV();
            r.set("pong", Json::booleanV(true));
            return r;
        }
        // Reject unknown methods before requiring params.elf so the error
        // names the real problem.
        static const std::unordered_set<std::string> kMethods = {
            "inventory", "decompile", "disasm", "xrefs", "callers",
            "callees", "emulate", "rename", "setType"};
        if (!kMethods.count(method)) {
            throw RpcError("unknown method '" + method + "'");
        }
        const std::string elf = rpcRequestElf(params, defaultElf);
        ElfSession& sess = sessionFor(elf);
        noteDbFile(sess, params);

        if (method == "inventory") {
            // --json emits {"entry","functions":[{name,addr,size}]} on
            // stdout; parse it back into a real JSON object for the wire.
            CliOut res =
                invokeChecked(sess, rawBase, {"--json", elf});
            Json parsed;
            if (JsonParser::parse(res.out, parsed) &&
                parsed.type == Json::Type::Obj) {
                return parsed;
            }
            return Json::stringV(trimSpaces(res.out));
        }
        if (method == "decompile") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("decompile requires params.func");
            std::vector<std::string> tail;
            if (rpcParamBool(params, "withCallees")) tail.push_back("--with-callees");
            tail.push_back("--func");
            tail.push_back(func);
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "disasm") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("disasm requires params.func");
            return Json::stringV(invokeChecked(
                sess, rawBase,
                {"--dump-disasm", "--func", func, elf}).out);
        }
        if (method == "xrefs") {
            std::vector<std::string> tail{"--xrefs"};
            const std::string func = rpcParamString(params, "func");
            if (!func.empty()) {
                tail.push_back("--func");
                tail.push_back(func);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "callers") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("callers requires params.func");
            return Json::stringV(invokeChecked(
                sess, rawBase,
                {"--list-callers", "--func", func, elf}).out);
        }
        if (method == "callees") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("callees requires params.func");
            return Json::stringV(invokeChecked(
                sess, rawBase,
                {"--list-callees", "--func", func, elf}).out);
        }
        if (method == "emulate") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("emulate requires params.func");
            std::vector<std::string> tail{"--emulate", func};
            const Json* args = rpcParam(params, "args");
            if (args && args->type == Json::Type::Arr) {
                for (const Json& a : args->arr) {
                    tail.push_back(rpcJsonScalar(a));
                }
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "rename" || method == "setType") {
            return editMethod(method == "rename", sess, elf, params);
        }
        throw RpcError("unknown method '" + method + "'");  // unreachable
    }

    // rename {elf, old, new[, dbFile]} / setType {elf, func, sig[, dbFile]}
    // (the extension sends old/new AND func/sig with identical values).
    // Session edit is recorded first so later decompiles reflect it; the
    // .reproj write is attempted when a db is configured and reported.
    Json editMethod(bool isRename, ElfSession& sess, const std::string& elf,
                    const Json& params) {
        std::string key, val;
        if (isRename) {
            key = rpcParamString(params, "old");
            val = rpcParamString(params, "new");
            if (key.empty()) key = rpcParamString(params, "func");
            if (val.empty()) val = rpcParamString(params, "sig");
        } else {
            key = rpcParamString(params, "func");
            val = rpcParamString(params, "sig");
            if (key.empty()) key = rpcParamString(params, "old");
            if (val.empty()) val = rpcParamString(params, "new");
        }
        if (key.empty() || val.empty()) {
            throw RpcError(isRename
                               ? "rename requires params.old and params.new"
                               : "setType requires params.func and params.sig");
        }

        // Validate against the CURRENT context (before this edit) so a bad
        // operand errors out instead of poisoning every later call — a
        // failing --rename/--type rebuild would fail forever after.
        ensureContext(sess, elf, rawBase);
        PipelineContext& ctx = *sess.cache.ctx;
        Addr targetAddr = 0;
        if (isRename) {
            if (!renameTargetExists(ctx, key)) {
                throw RpcError("rename: no symbol matches '" + key + "'");
            }
            // Best-effort address for the db write (externals have none).
            resolveEditAddr(ctx, key, targetAddr);
        } else {
            if (!resolveFuncTarget(ctx, key, targetAddr)) {
                throw RpcError("setType: no function matches '" + key + "'");
            }
            // Reject malformed signatures up front (same parser the CLI
            // uses, minus the --retypes vocabulary).
            SigOverride ov;
            std::string sigErr;
            if (!parseSigOverride(val, ov, sigErr)) {
                throw RpcError("setType: " + sigErr);
            }
        }

        // Record the session edit (dedup: latest identical pair wins,
        // and a repeated rename of the same OLD replaces the stale one).
        if (isRename) {
            auto& v = sess.renames;
            v.erase(std::remove_if(v.begin(), v.end(),
                                   [&](const auto& p) { return p.first == key; }),
                    v.end());
            v.emplace_back(key, val);
        } else {
            auto& v = sess.types;
            v.erase(std::remove_if(v.begin(), v.end(),
                                   [&](const auto& p) { return p.first == key; }),
                    v.end());
            v.emplace_back(key, val);
        }

        Json result = Json::objectV();
        result.set("ok", Json::booleanV(true));
        result.set("session", Json::booleanV(true));

        // Persist into the .reproj when one is configured. The session
        // edit above already stands (it is what makes later decompiles
        // reflect the override); a missing db is still an error per the
        // daemon contract — edits are expected to land in the database.
        // The effective db: params.dbFile (remembered on the session)
        // wins, then the spawn-time --reproj default.
        const std::string& dbFile =
            !sess.dbFile.empty() ? sess.dbFile : defaultDbFile;
        if (dbFile.empty()) {
            throw RpcError(std::string(isRename ? "rename" : "setType") +
                           ": no .reproj database configured "
                           "(--reproj at spawn or params.dbFile); edit "
                           "applied to the session only");
        }
        if (isRename && targetAddr == 0) {
            // External-symbol rename: no address for the db row.
            throw RpcError("rename: '" + key +
                           "' has no address; cannot persist to " + dbFile);
        }
        // db operand: both ops accept a hex address (retype resolves it
        // through the db's own symbol table).
        char addrBuf[16];
        std::snprintf(addrBuf, sizeof(addrBuf), "0x%08x",
                      static_cast<uint32_t>(targetAddr));
        persistDbEdit(dbFile, isRename, addrBuf, val);
        result.set("db", Json::booleanV(true));
        result.set("dbFile", Json::stringV(dbFile));
        return result;
    }
};

// Builds the response frame for one request line (dc::rpcHandleLine does
// the parse/dispatch/error-frame work; the handler is RpcServer::call).
Json handleLine(const std::string& line, RpcServer& srv) {
    return rpcHandleLine(
        line, [&srv](const std::string& method, const Json& params) {
            return srv.call(method, params);
        });
}

}  // namespace

// Entry point from main(): newline-delimited JSON-RPC-ish daemon. `opt`
// carries the spawn-time positional ELF (optional default target) and
// --raw base. Runs until stdin EOF; always returns 0 (per-request errors
// are frames, not process failures).
int runRpcServer(const CliOptions& opt) {
    RpcServer srv;
    srv.defaultElf = opt.path;
    srv.rawBase = opt.rawBase;
    srv.defaultDbFile = opt.reprojPath;
    if (!srv.defaultElf.empty()) {
        std::fprintf(stderr, "rpc: daemon ready (default elf: %s)\n",
                     srv.defaultElf.c_str());
    } else {
        std::fprintf(stderr, "rpc: daemon ready\n");
    }
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find_first_not_of(" \t") == std::string::npos) continue;
        Json resp = handleLine(line, srv);
        std::cout << jsonDump(resp) << '\n' << std::flush;
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
