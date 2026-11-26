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

#include "dc/db.hpp"  // ReprojDb (rename/setType persistence)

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

// ---------------------------------------------------------------------------
// JSON value, parser, serializer (subset: null/bool/number/string/array/object)
// ---------------------------------------------------------------------------

struct Json {
    enum class Type { Null, Bool, Num, Str, Arr, Obj };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    // Original literal text for numbers, preserved verbatim so large
    // integer ids (>2^53) round-trip exactly through parse -> dump.
    std::string numRaw;
    std::string str;
    std::vector<Json> arr;
    std::vector<std::pair<std::string, Json>> obj;

    static Json booleanV(bool b) {
        Json j;
        j.type = Type::Bool;
        j.boolean = b;
        return j;
    }
    static Json numberV(double n) {
        Json j;
        j.type = Type::Num;
        j.number = n;
        return j;
    }
    static Json stringV(std::string s) {
        Json j;
        j.type = Type::Str;
        j.str = std::move(s);
        return j;
    }
    static Json arrayV() {
        Json j;
        j.type = Type::Arr;
        return j;
    }
    static Json objectV() {
        Json j;
        j.type = Type::Obj;
        return j;
    }

    // Linear lookup is fine: request/response objects are small and flat.
    const Json* find(const std::string& key) const {
        if (type != Type::Obj) return nullptr;
        for (const auto& [k, v] : obj) {
            if (k == key) return &v;
        }
        return nullptr;
    }
    Json& set(const std::string& key, Json value) {
        if (type != Type::Obj) {
            *this = objectV();
        }
        for (auto& [k, v] : obj) {
            if (k == key) {
                v = std::move(value);
                return v;
            }
        }
        obj.emplace_back(key, std::move(value));
        return obj.back().second;
    }
};

class JsonParser {
  public:
    // Returns true on success; `out` holds the parsed value.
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

    // Bounds recursion on attacker-controlled input.
    static constexpr size_t kMaxDepth = 512;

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
                out = Json::booleanV(true);
                return true;
            case 'f':
                if (!literal("false")) return false;
                out = Json::booleanV(false);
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
        // Strict JSON number grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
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
        out = Json::numberV(d);
        out.numRaw.assign(text_.data() + pos_,
                          static_cast<size_t>(p - (text_.data() + pos_)));
        pos_ += static_cast<size_t>(p - (text_.data() + pos_));
        return true;
    }

    // Decodes a \uXXXX escape into UTF-8, combining surrogate pairs.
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
            else if (c >= 'a' && c <= 'f') cp |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') cp |= static_cast<uint32_t>(c - 'A' + 10);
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
                out = Json::stringV(std::move(s));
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
        return false;  // unterminated string
    }

    bool array(Json& out) {
        if (!consume('[')) return false;
        out = Json::arrayV();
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
        out = Json::objectV();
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
    for (const unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
}

void jsonDumpInto(std::string& out, const Json& j) {
    switch (j.type) {
        case Json::Type::Null:
            out += "null";
            break;
        case Json::Type::Bool:
            out += j.boolean ? "true" : "false";
            break;
        case Json::Type::Num: {
            if (!j.numRaw.empty()) {
                out += j.numRaw;
                break;
            }
            char buf[64];
            const double ip = std::floor(j.number);
            if (j.number == ip && std::abs(j.number) < 1e15) {
                std::snprintf(buf, sizeof(buf), "%.0f", j.number);
            } else {
                std::snprintf(buf, sizeof(buf), "%.17g", j.number);
            }
            out += buf;
            break;
        }
        case Json::Type::Str: {
            out += '"';
            jsonEscapeInto(out, j.str);
            out += '"';
            break;
        }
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

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------

// Error thrown by handlers; caught per-request and turned into an
// {"error":{"message":...}} frame.
struct RpcError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

const Json* param(const Json& params, const char* key) {
    return params.find(key);
}

std::string paramString(const Json& params, const char* key,
                        const std::string& fallback = "") {
    const Json* v = param(params, key);
    if (!v || v->type != Json::Type::Str) return fallback;
    return v->str;
}

bool paramBool(const Json& params, const char* key) {
    const Json* v = param(params, key);
    return v && v->type == Json::Type::Bool && v->boolean;
}

// The binary under operation. The extension sends `elf` (absolute path);
// `path`/`file` are accepted as aliases, and a positional arg given at
// spawn (--rpc <elf>) is the fallback.
std::string requestElf(const Json& params, const std::string& fallback) {
    for (const char* key : {"elf", "path", "file", "binary"}) {
        const Json* v = param(params, key);
        if (v && v->type == Json::Type::Str && !v->str.empty())
            return v->str;
    }
    if (!fallback.empty()) return fallback;
    throw RpcError("missing params.elf (no binary opened at spawn either)");
}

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

// Stringify one JSON scalar for --emulate's numeric arg list.
std::string jsonScalar(const Json& v) {
    switch (v.type) {
        case Json::Type::Str: return v.str;
        case Json::Type::Num:
            if (!v.numRaw.empty()) return v.numRaw;
            return std::to_string(v.number);
        case Json::Type::Bool: return v.boolean ? "true" : "false";
        default:
            throw RpcError("emulate args must be strings or numbers");
    }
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

// Applies the db half of a rename/setType. `target` is the db operand
// (hex address for rename, function name/addr for retype).
void persistDbEdit(const std::string& dbFile, bool isRename,
                   const std::string& target, const std::string& value) {
    std::error_code ec;
    if (!std::filesystem::exists(dbFile, ec) || ec) {
        throw RpcError("no such .reproj database '" + dbFile + "'");
    }
    auto opened = dc::ReprojDb::open(dbFile);
    if (!opened) throw RpcError(opened.error);
    dc::ReprojDb db = std::move(opened.value);
    if (isRename) {
        Addr addr = 0;
        // opAddr-equivalent: hex or decimal.
        const bool hex = target.size() > 2 && target[0] == '0' &&
                         (target[1] == 'x' || target[1] == 'X');
        char* endp = nullptr;
        const unsigned long long v = std::strtoull(
            target.c_str() + (hex ? 2 : 0), &endp, hex ? 16 : 10);
        if (endp == target.c_str() + (hex ? 2 : 0) ||
            (endp && *endp != '\0'))
            throw RpcError("rename: could not resolve address '" + target +
                           "'");
        addr = static_cast<Addr>(v);
        if (auto r = db.renameFunction(addr, value); !r)
            throw RpcError(r.error);
    } else {
        if (auto r = db.retype(target, value); !r) throw RpcError(r.error);
    }
    if (auto r = db.close(); !r) throw RpcError(r.error);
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
        const std::string db = paramString(params, "dbFile");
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
        const std::string elf = requestElf(params, defaultElf);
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
            const std::string func = paramString(params, "func");
            if (func.empty()) throw RpcError("decompile requires params.func");
            std::vector<std::string> tail;
            if (paramBool(params, "withCallees")) tail.push_back("--with-callees");
            tail.push_back("--func");
            tail.push_back(func);
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "disasm") {
            const std::string func = paramString(params, "func");
            if (func.empty()) throw RpcError("disasm requires params.func");
            return Json::stringV(invokeChecked(
                sess, rawBase,
                {"--dump-disasm", "--func", func, elf}).out);
        }
        if (method == "xrefs") {
            std::vector<std::string> tail{"--xrefs"};
            const std::string func = paramString(params, "func");
            if (!func.empty()) {
                tail.push_back("--func");
                tail.push_back(func);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "callers") {
            const std::string func = paramString(params, "func");
            if (func.empty()) throw RpcError("callers requires params.func");
            return Json::stringV(invokeChecked(
                sess, rawBase,
                {"--list-callers", "--func", func, elf}).out);
        }
        if (method == "callees") {
            const std::string func = paramString(params, "func");
            if (func.empty()) throw RpcError("callees requires params.func");
            return Json::stringV(invokeChecked(
                sess, rawBase,
                {"--list-callees", "--func", func, elf}).out);
        }
        if (method == "emulate") {
            const std::string func = paramString(params, "func");
            if (func.empty()) throw RpcError("emulate requires params.func");
            std::vector<std::string> tail{"--emulate", func};
            const Json* args = param(params, "args");
            if (args && args->type == Json::Type::Arr) {
                for (const Json& a : args->arr) {
                    tail.push_back(jsonScalar(a));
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
            key = paramString(params, "old");
            val = paramString(params, "new");
            if (key.empty()) key = paramString(params, "func");
            if (val.empty()) val = paramString(params, "sig");
        } else {
            key = paramString(params, "func");
            val = paramString(params, "sig");
            if (key.empty()) key = paramString(params, "old");
            if (val.empty()) val = paramString(params, "new");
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

// Builds the response frame for one request line.
Json handleLine(const std::string& line, RpcServer& srv) {
    Json req;
    if (!JsonParser::parse(line, req) || req.type != Json::Type::Obj) {
        Json resp = Json::objectV();
        resp.set("id", Json{});
        Json err = Json::objectV();
        err.set("message", Json::stringV("parse error: not a JSON object"));
        resp.set("error", std::move(err));
        return resp;
    }
    Json resp = Json::objectV();
    if (const Json* id = req.find("id")) {
        resp.obj.emplace_back("id", *id);
    } else {
        resp.set("id", Json{});
    }
    try {
        const Json* m = req.find("method");
        if (!m || m->type != Json::Type::Str || m->str.empty()) {
            throw RpcError("missing method");
        }
        const Json* p = req.find("params");
        static const Json emptyParams = Json::objectV();
        const Json& params =
            (p && p->type == Json::Type::Obj) ? *p : emptyParams;
        resp.set("result", srv.call(m->str, params));
    } catch (const RpcError& e) {
        Json err = Json::objectV();
        err.set("message", Json::stringV(e.what()));
        resp.set("error", std::move(err));
    } catch (const std::exception& e) {
        Json err = Json::objectV();
        err.set("message", Json::stringV(std::string("internal error: ") +
                                       e.what()));
        resp.set("error", std::move(err));
    } catch (...) {
        Json err = Json::objectV();
        err.set("message", Json::stringV("internal error"));
        resp.set("error", std::move(err));
    }
    return resp;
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
