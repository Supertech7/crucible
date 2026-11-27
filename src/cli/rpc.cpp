// --rpc headless daemon: newline-delimited JSON on stdin/stdout for the
// VS Code extension (vscode/extension.js DaemonClient + vscode/mock_rpc.js
// document the contract).
//
//   -> {"id":N,"method":"decompile","params":{"elf":"...","func":"main"}}
//   <- {"id":N,"result": ...}   or   {"id":N,"error":{"message":"..."}}
//
// Methods: inventory, decompile, disasm, xrefs, callers, callees, emulate,
// rename, setType (plus ping) and the read-only query surface:
// search, objects, strings, fid, refs, path, dot, saveProject, and the
// session-scoped loadProject. Text methods return a JSON string;
// inventory returns {"entry","functions":[...]}; rename/setType return
// {"ok":true,...}; loadProject/saveProject return {"ok":true,...}.
//
// Navigation methods (structured results for goto-definition):
//   lookup {elf, name}   name-or-address -> {name,addr,size[,file,line]}
//   locate {elf, addr}   address -> {name,addr,offset,size[,file,line]}
// `name` accepts a function name (exact, then unique substring — the
// resolveFuncTarget rule) or a numeric address (0x-hex/decimal) naming
// the containing function. file/line come from the merged project/
// DWARF source maps when available and are omitted otherwise.
//
//   search     {elf, pattern, section?}   --search PAT [--search-in SEC]
//   objects    {elf}                      --list-objects
//   strings    {elf}                      --list-strings
//   fid        {elf}                      --fid (per-function FNV-1a)
//   refs       {elf, target, func?}        --refs TARGET
//   path       {elf, from, to}            --path FROM TO
//   dot        {elf}                      --dot (Graphviz call graph)
//   loadProject{elf, path}                session --load FILE ("" clears)
//   saveProject{elf, file, func?}         --func X|--all --save FILE
//
// Param extensions on existing methods:
//   decompile  {elf, func?, all?, withCallees?, dumpIr?, dumpCfg?,
//               noStructure?, depth?}   (func required unless all)
//   disasm     {elf, func, all?}
//   callers    {elf, func, transitive?, depth?}
//   callees    {elf, func?, all?, transitive?, depth?}
//   emulate    {elf, func, args?, trace?, replay?, rewind?, rewindTo?}
//               (trace/replay are .retrace paths; rewind/rewindTo are
//               post-replay inspections — same flags as the CLI)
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
    // Session-scoped --load project file (loadProject method), replayed
    // like --rename/--type on every subsequent call for this elf. Empty
    // means no project overlay.
    std::string loadPath;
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
    if (!sess.loadPath.empty()) {
        args.push_back("--load");
        args.push_back(sess.loadPath);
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

// Optional scalar param -> one CLI token (--depth N, --rewind N,
// --rewind-to ADDR, emulate args already use rpcJsonScalar directly).
// Absent -> "". Arrays/objects raise RpcError via rpcJsonScalar.
std::string rpcOptScalar(const Json& params, const char* key) {
    const Json* v = rpcParam(params, key);
    if (!v) return "";
    return rpcJsonScalar(*v);
}

// Appends "--flag VALUE" for an optional scalar param (skipped when the
// param is absent or empty).
void pushOptFlag(std::vector<std::string>& tail, const char* flag,
                 const std::string& value) {
    if (value.empty()) return;
    tail.push_back(flag);
    tail.push_back(value);
}

// Shared --func/--all selector tail for the decompile-family methods:
// pushes "--all" when params.all, else "--func FUNC" when params.func is
// non-empty. Returns true when a selector was emitted.
bool pushSelector(std::vector<std::string>& tail, const Json& params,
                  bool& all, std::string& func) {
    func = rpcParamString(params, "func");
    all = rpcParamBool(params, "all");
    if (all) {
        tail.push_back("--all");
        return true;
    }
    if (!func.empty()) {
        tail.push_back("--func");
        tail.push_back(func);
        return true;
    }
    return false;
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
// lookup / locate: navigation queries (name/address -> function + source loc)
// ---------------------------------------------------------------------------

// Lazily parses DWARF once per context for source locations. The pipeline
// only fills ctx.dwarfInfo when .debug_names exists or an emit-path call
// ran; navigation queries want line info regardless, so parse on demand
// (parseDwarf early-outs cheaply when .debug_info is absent).
const dc::DwarfInfo* ensureDwarf(PipelineContext& ctx) {
    if (!ctx.dwarfInfo && ctx.elf &&
        (ctx.elf->sectionBytes(".debug_info") ||
         ctx.elf->sectionBytes(".debug_info.dwo"))) {
        ctx.dwarfInfo = dc::parseDwarf(*ctx.elf);
    }
    return ctx.dwarfInfo ? &*ctx.dwarfInfo : nullptr;
}

// First ctx.functions entry covering `addr`: exact entry match wins,
// then the (single-pass) interior match over [value, value+size). Falls
// back to elf->functionAt so renamed discovered symbols and the bare
// entry fallback still resolve.
const dc::ElfSymbol* functionCovering(PipelineContext& ctx, Addr addr) {
    const dc::ElfSymbol* interior = nullptr;
    for (const dc::ElfSymbol* s : ctx.functions) {
        if (s->value == addr) return s;
        if (s->size != 0 && addr > s->value &&
            static_cast<uint64_t>(addr) <
                static_cast<uint64_t>(s->value) + s->size) {
            interior = s;
        }
    }
    if (interior) return interior;
    return ctx.elf ? ctx.elf->functionAt(addr) : nullptr;
}

// Best-effort {file,line} for `addr` inside function `fn` (fn may be
// nullptr for a bare address). Sources, in order: the merged
// project/DWARF per-function decl loc (ctx.sourceLocs, populated by
// --load or a prior decompile's metaDone merge), per-address line marks
// (ctx.lineMarks — instruction-level precision after a decompile), then
// a lazily-parsed DWARF line row / subprogram decl. Empty file = no
// source info; callers omit the fields.
void sourceLocFor(PipelineContext& ctx, const dc::ElfSymbol* fn, Addr addr,
                  std::string& file, int& line) {
    file.clear();
    line = 0;
    const Addr key = fn ? fn->value : addr;
    auto sit = ctx.sourceLocs.find(key);
    if (sit != ctx.sourceLocs.end() && !sit->second.file.empty()) {
        file = sit->second.file;
        line = sit->second.line;
    }
    if (file.empty()) {
        auto lit = ctx.lineMarks.find(key);
        if (lit != ctx.lineMarks.end()) {
            const dc::LineMark* best = nullptr;
            for (const dc::LineMark& m : lit->second) {
                if (m.addr == 0 || m.addr > addr) break;
                best = &m;
            }
            if (best && !best->file.empty()) {
                file = best->file;
                line = best->line;
            }
        }
    }
    if (!file.empty()) return;
    const dc::DwarfInfo* d = ensureDwarf(ctx);
    if (!d || !d->ok) return;
    // Function-entry lookups prefer the subprogram decl location;
    // interior addresses prefer the covering line-program row.
    const bool atEntry = fn && addr == fn->value;
    auto tryDecl = [&]() {
        if (!fn) return;
        auto df = d->funcs.find(fn->value);
        if (df != d->funcs.end() && !df->second.srcFile.empty()) {
            file = df->second.srcFile;
            line = df->second.srcLine;
        }
    };
    auto tryRow = [&]() {
        if (const dc::DwarfLineRow* row = d->lineForAddr(addr)) {
            if (!row->file.empty()) {
                file = row->file;
                line = row->line;
            }
        }
    };
    if (atEntry) {
        tryDecl();
        if (file.empty()) tryRow();
    } else {
        tryRow();
        if (file.empty()) tryDecl();
    }
}

// Shared result builder for lookup/locate: {name, addr, size[, file, line]}
// (+ offset for locate, added by the caller).
Json functionJson(PipelineContext& ctx, const dc::ElfSymbol* fn, Addr addr,
                  bool withOffset) {
    Json r = Json::objectV();
    r.set("name", Json::stringV(fn->name));
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08x",
                  static_cast<uint32_t>(fn->value));
    r.set("addr", Json::stringV(buf));
    r.set("size", Json::numberV(static_cast<double>(fn->size)));
    if (withOffset) {
        r.set("offset",
              Json::numberV(static_cast<double>(addr - fn->value)));
    }
    std::string file;
    int line = 0;
    sourceLocFor(ctx, fn, addr, file, line);
    if (!file.empty()) {
        r.set("file", Json::stringV(file));
        r.set("line", Json::numberV(static_cast<double>(line)));
    }
    return r;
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
            "callees", "emulate", "rename", "setType",
            "search", "objects", "strings", "fid", "refs", "path",
            "dot", "loadProject", "saveProject", "lookup", "locate"};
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
            std::vector<std::string> tail;
            bool all = false;
            std::string func;
            const bool haveSelector = pushSelector(tail, params, all, func);
            if (!haveSelector) {
                throw RpcError(
                    "decompile requires params.func (or params.all)");
            }
            if (rpcParamBool(params, "withCallees"))
                tail.push_back("--with-callees");
            if (rpcParamBool(params, "dumpIr")) tail.push_back("--dump-ir");
            if (rpcParamBool(params, "dumpCfg")) tail.push_back("--dump-cfg");
            if (rpcParamBool(params, "dumpDisasm"))
                tail.push_back("--dump-disasm");
            if (rpcParamBool(params, "noStructure"))
                tail.push_back("--no-structure");
            pushOptFlag(tail, "--depth", rpcOptScalar(params, "depth"));
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "disasm") {
            std::vector<std::string> tail{"--dump-disasm"};
            bool all = false;
            std::string func;
            const bool haveSelector = pushSelector(tail, params, all, func);
            if (!haveSelector) {
                throw RpcError("disasm requires params.func (or params.all)");
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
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
            std::vector<std::string> tail{"--list-callers", "--func", func};
            if (rpcParamBool(params, "transitive"))
                tail.push_back("--transitive");
            pushOptFlag(tail, "--depth", rpcOptScalar(params, "depth"));
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "callees") {
            std::vector<std::string> tail{"--list-callees"};
            bool all = false;
            std::string func;
            if (!pushSelector(tail, params, all, func)) {
                throw RpcError(
                    "callees requires params.func (or params.all)");
            }
            if (rpcParamBool(params, "transitive"))
                tail.push_back("--transitive");
            pushOptFlag(tail, "--depth", rpcOptScalar(params, "depth"));
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "emulate") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("emulate requires params.func");
            // --trace/--replay/--rewind* are --emulate modifiers; they go
            // BEFORE --emulate so the trailing emu args keep their
            // "immediately after FUNC" position in argv.
            std::vector<std::string> tail;
            const std::string trace = rpcParamString(params, "trace");
            const std::string replay = rpcParamString(params, "replay");
            pushOptFlag(tail, "--trace", trace);
            pushOptFlag(tail, "--replay", replay);
            pushOptFlag(tail, "--rewind", rpcOptScalar(params, "rewind"));
            pushOptFlag(tail, "--rewind-to",
                        rpcOptScalar(params, "rewindTo"));
            tail.push_back("--emulate");
            tail.push_back(func);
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
        // --search PATTERN [--search-in SECTION]: masked bytes / str: /
        // imm: / mn: / re: specs (see --search in usage()).
        if (method == "search") {
            const std::string pattern = rpcParamString(params, "pattern");
            if (pattern.empty())
                throw RpcError("search requires params.pattern");
            std::vector<std::string> tail{"--search", pattern};
            const std::string section = rpcParamString(params, "section");
            if (!section.empty()) {
                tail.push_back("--search-in");
                tail.push_back(section);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        // Inventory companions: data symbols, string literals, FNV-1a
        // function ids, incoming data refs, call path, DOT graph.
        if (method == "objects") {
            return Json::stringV(invokeChecked(
                sess, rawBase, {"--list-objects", elf}).out);
        }
        if (method == "strings") {
            return Json::stringV(invokeChecked(
                sess, rawBase, {"--list-strings", elf}).out);
        }
        if (method == "fid") {
            return Json::stringV(
                invokeChecked(sess, rawBase, {"--fid", elf}).out);
        }
        if (method == "refs") {
            const std::string target = rpcParamString(params, "target");
            if (target.empty())
                throw RpcError("refs requires params.target");
            std::vector<std::string> tail{"--refs", target};
            const std::string func = rpcParamString(params, "func");
            if (!func.empty()) {
                tail.push_back("--func");
                tail.push_back(func);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "path") {
            const std::string from = rpcParamString(params, "from");
            const std::string to = rpcParamString(params, "to");
            if (from.empty() || to.empty()) {
                throw RpcError("path requires params.from and params.to");
            }
            return Json::stringV(invokeChecked(
                sess, rawBase, {"--path", from, to, elf}).out);
        }
        if (method == "dot") {
            return Json::stringV(
                invokeChecked(sess, rawBase, {"--dot", elf}).out);
        }
        // lookup {elf, name}: name-or-address -> structured function
        // record for goto-definition. `name` resolves like setType's
        // operand (exact, then unique substring) and also accepts a
        // numeric address naming the containing function.
        if (method == "lookup") {
            const std::string name = rpcParamString(params, "name");
            if (name.empty())
                throw RpcError("lookup requires params.name");
            ensureContext(sess, elf, rawBase);
            PipelineContext& ctx = *sess.cache.ctx;
            Addr addr = 0;
            if (!resolveFuncTarget(ctx, name, addr)) {
                throw RpcError("lookup: no function matches '" + name +
                               "'");
            }
            const dc::ElfSymbol* fn = functionCovering(ctx, addr);
            if (!fn) {
                throw RpcError("lookup: no function covers '" + name +
                               "'");
            }
            return functionJson(ctx, fn, fn->value, false);
        }
        // locate {elf, addr}: address -> containing function + offset +
        // source location. The inverse direction of lookup, for
        // address->source navigation (e.g. clicking a disasm address).
        if (method == "locate") {
            const std::string text = rpcParamString(params, "addr");
            if (text.empty())
                throw RpcError("locate requires params.addr");
            Addr addr = 0;
            if (!parseAddress(text, addr)) {
                throw RpcError("locate: bad address '" + text + "'");
            }
            ensureContext(sess, elf, rawBase);
            PipelineContext& ctx = *sess.cache.ctx;
            const dc::ElfSymbol* fn = functionCovering(ctx, addr);
            if (!fn) {
                throw RpcError("locate: no function covers " + text);
            }
            return functionJson(ctx, fn, addr, true);
        }
        // loadProject {elf, path}: session-scoped --load FILE replayed on
        // every later call for this elf (MCP load_project parity). An
        // empty/missing path clears the overlay. Validated eagerly: the
        // context is rebuilt now so a bad project file errors on THIS
        // call instead of poisoning every later one.
        if (method == "loadProject") {
            const Json* pv = rpcParam(params, "path");
            if (!pv || pv->type != Json::Type::Str) {
                throw RpcError("loadProject requires params.path");
            }
            const std::string path = pv->str;
            const std::string prev = sess.loadPath;
            sess.loadPath = path;
            if (!path.empty()) {
                try {
                    ensureContext(sess, elf, rawBase);
                } catch (...) {
                    sess.loadPath = prev;  // don't poison later calls
                    throw;
                }
            }
            Json r = Json::objectV();
            r.set("ok", Json::booleanV(true));
            r.set("session", Json::booleanV(true));
            r.set("loaded", Json::booleanV(!path.empty()));
            if (!path.empty()) r.set("file", Json::stringV(path));
            return r;
        }
        // saveProject {elf, file, func?}: --save runs at the end of a
        // decompile pass, so pick --func or fall back to --all (same rule
        // as the MCP save_project tool).
        if (method == "saveProject") {
            const std::string file = rpcParamString(params, "file");
            if (file.empty())
                throw RpcError("saveProject requires params.file");
            std::vector<std::string> tail;
            bool all = false;
            std::string func;
            if (!pushSelector(tail, params, all, func)) {
                tail.push_back("--all");  // --save needs a decompile pass
            }
            tail.push_back("--save");
            tail.push_back(file);
            tail.push_back(elf);
            // Nonzero exit (unwritable path, decompile failure) throws.
            invokeChecked(sess, rawBase, std::move(tail));
            Json r = Json::objectV();
            r.set("ok", Json::booleanV(true));
            r.set("file", Json::stringV(file));
            // --save is silent on success; report only the confirmation
            // fields (the emitted pseudo-C stays out of the frame).
            return r;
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
