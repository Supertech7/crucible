// Minimal MCP (Model Context Protocol) stdio server.
//
// Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout, matching the
// MCP stdio transport. All diagnostics go to stderr; stdout carries only
// protocol frames.
//
// Scope: tools/call runs the CLI pipeline in-process when the host
// provides a CliRunner (main.cpp does: it caches the ELF/discovery/DWARF
// prefix across calls as a persistent session). When no runner is
// available — or it declines a call — the same executable is spawned as a
// child process with the equivalent CLI flags and its captured stdout is
// returned as the tool result text. Session tools (rename /
// type_override / load_project) record CLI flags that are applied to
// every subsequent call, mirroring repeated --rename/--type/--load on the
// command line.
//
// JSON: a small self-contained parser/serializer covering the subset the
// protocol needs (null, bool, number, string, array, object). No external
// dependencies.

#include "dc/mcp.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#include <sys/wait.h>
#define DC_POPEN  popen
#define DC_PCLOSE pclose
#endif

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// JSON value, parser, serializer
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

    // Linear lookup is fine: objects here are small and flat.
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

    // Bounds recursion on attacker-controlled input: parse(), the Json
    // destructor, and jsonDumpInto all recurse proportional to nesting.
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
        // strtod alone would also accept NaN/Infinity/hex floats/trailing-dot
        // forms, which would later be emitted as invalid JSON.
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
        out.numRaw.assign(text_.data() + pos_, static_cast<size_t>(p - (text_.data() + pos_)));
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
                                // Lone high surrogate: emit replacement.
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
            // Parsed literals round-trip verbatim (exact for big ints);
            // programmatically built numbers use the numeric formatting.
            if (!j.numRaw.empty()) {
                out += j.numRaw;
                break;
            }
            // Integers print without a fraction; others via shortest repr.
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
// Argument extraction helpers
// ---------------------------------------------------------------------------

const Json* member(const Json& obj, const char* key) {
    return obj.find(key);
}

bool argString(const Json& args, const char* key, std::string& out) {
    const Json* v = member(args, key);
    if (!v) return false;
    if (v->type != Json::Type::Str) return false;
    out = v->str;
    return true;
}

bool argBool(const Json& args, const char* key, bool& out) {
    const Json* v = member(args, key);
    if (!v) return false;
    if (v->type != Json::Type::Bool) return false;
    out = v->boolean;
    return true;
}

bool argInt(const Json& args, const char* key, long long& out) {
    const Json* v = member(args, key);
    if (!v) return false;
    if (v->type == Json::Type::Num) {
        out = static_cast<long long>(v->number);
        return true;
    }
    if (v->type == Json::Type::Str) {
        char* end = nullptr;
        const long long n = std::strtoll(v->str.c_str(), &end, 0);
        if (end && *end == '\0' && end != v->str.c_str()) {
            out = n;
            return true;
        }
    }
    return false;
}

bool argDouble(const Json& args, const char* key, double& out) {
    const Json* v = member(args, key);
    if (!v) return false;
    if (v->type == Json::Type::Num) {
        out = v->number;
        return true;
    }
    if (v->type == Json::Type::Str) {
        char* end = nullptr;
        const double d = std::strtod(v->str.c_str(), &end);
        if (end && *end == '\0' && end != v->str.c_str()) {
            out = d;
            return true;
        }
    }
    return false;
}

bool argStringArray(const Json& args, const char* key,
                    std::vector<std::string>& out) {
    const Json* v = member(args, key);
    if (!v || v->type != Json::Type::Arr) return false;
    out.clear();
    for (const Json& e : v->arr) {
        if (e.type == Json::Type::Str) {
            out.push_back(e.str);
        } else if (e.type == Json::Type::Num) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%.0f", e.number);
            out.push_back(buf);
        } else {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Child-process invocation of the CLI
// ---------------------------------------------------------------------------

// Quotes one argument for the cmd.exe command line. Rejects embedded
// double quotes (paths/symbols with quotes are not a real use case).
bool shellQuote(const std::string& arg, std::string& out) {
    if (arg.find('"') != std::string::npos) return false;
    out = '"';
    out += arg;
    out += '"';
    return true;
}

// POSIX variant for `sh -c` (popen): single-quote every argument so no
// expansion ($, `, ", !, etc.) can occur. Embedded single quotes use the
// '\'' idiom. Unlike double quotes this is fully inert under POSIX sh.
bool shellQuoteSh(const std::string& arg, std::string& out) {
    out = "'";
    for (const char c : arg) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out += c;
        }
    }
    out += "'";
    return true;
}

struct CliResult {
    int exitCode = -1;
    std::string output;  // stdout + stderr merged (2>&1)
};

#ifdef _WIN32
// Spawns the CLI via CreateProcess with stdout+stderr merged into one
// pipe. Avoids the cmd.exe quote-stripping quirks of _popen.
CliResult runCliWin(const std::string& exePath, const std::string& argv0,
                    const std::vector<std::string>& args) {
    CliResult res;
    const std::string& exe = exePath.empty() ? argv0 : exePath;

    std::string cmdline;
    std::string q;
    if (!shellQuote(exe, q)) {
        res.output = "error: executable path contains a quote\n";
        return res;
    }
    cmdline = q;
    for (const std::string& a : args) {
        if (!shellQuote(a, q)) {
            res.output = "error: argument contains a quote: " + a + "\n";
            return res;
        }
        cmdline += ' ';
        cmdline += q;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = nullptr;
    sa.bInheritHandle = TRUE;
    HANDLE readEnd = nullptr;
    HANDLE writeEnd = nullptr;
    if (!CreatePipe(&readEnd, &writeEnd, &sa, 0)) {
        res.output = "error: CreatePipe failed\n";
        return res;
    }
    // The read end must not be inherited by the child.
    SetHandleInformation(readEnd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    std::memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = writeEnd;
    si.hStdError = writeEnd;
    // Give the child a NUL stdin rather than inheriting ours: any future
    // stdin read in the CLI must not consume MCP protocol frames.
    HANDLE nulIn = CreateFileA("NUL", GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                               OPEN_EXISTING, 0, nullptr);
    si.hStdInput = nulIn ? nulIn : nullptr;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    std::memset(&pi, 0, sizeof(pi));

    // lpCommandLine must be writable.
    std::vector<char> cmdBuf(cmdline.begin(), cmdline.end());
    cmdBuf.push_back('\0');
    const BOOL created = CreateProcessA(
        nullptr, cmdBuf.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(writeEnd);
    if (!created) {
        CloseHandle(readEnd);
        res.output = "error: failed to spawn decompiler process (" +
                     std::to_string(GetLastError()) + ")\n";
        return res;
    }

    char buf[8192];
    DWORD got = 0;
    while (ReadFile(readEnd, buf, sizeof(buf), &got, nullptr) && got > 0) {
        res.output.append(buf, got);
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    res.exitCode = static_cast<int>(code);
    CloseHandle(readEnd);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (nulIn) CloseHandle(nulIn);
    return res;
}
#endif

CliResult runCli(const std::string& exePath, const std::string& argv0,
                 const std::vector<std::string>& args) {
    CliResult res;
#ifdef _WIN32
    return runCliWin(exePath, argv0, args);
#else
    std::string cmd;
    std::string q;
    const std::string& exe = exePath.empty() ? argv0 : exePath;
    shellQuoteSh(exe, q);
    cmd = q;
    for (const std::string& a : args) {
        shellQuoteSh(a, q);
        cmd += ' ';
        cmd += q;
    }
    cmd += " 2>&1";

    FILE* pipe = DC_POPEN(cmd.c_str(), "r");
    if (!pipe) {
        res.output = "error: failed to spawn decompiler process\n";
        return res;
    }
    char buf[8192];
    while (std::fgets(buf, sizeof(buf), pipe) != nullptr) {
        res.output += buf;
    }
    const int status = DC_PCLOSE(pipe);
    if (WIFEXITED(status)) {
        res.exitCode = WEXITSTATUS(status);
    } else {
        res.exitCode = -1;
    }
    return res;
#endif
}

// ---------------------------------------------------------------------------
// MCP session
// ---------------------------------------------------------------------------

struct McpSession {
    std::string exePath;
    std::string argv0;
    std::string defaultPath;
    std::optional<Addr> rawBase;
    // Optional in-process runner (persistent session fast path). When it
    // returns a result the spawn path is skipped entirely.
    CliRunner inProcess;
    // CLI flags accumulated by session tools (rename/type/load). Applied
    // to every subsequent invocation, like repeated flags on the command
    // line.
    std::vector<std::string> sessionArgs;

    std::string resolvePath(const Json& args, std::string& err) const {
        std::string p;
        if (argString(args, "path", p) && !p.empty()) {
            // The path is passed as a bare positional argv token; a
            // '-'-leading value would be parsed as CLI options.
            if (p.front() == '-') {
                err = "invalid path: must not start with '-'";
                return {};
            }
            return p;
        }
        if (!defaultPath.empty()) return defaultPath;
        err = "no input ELF: pass \"path\" or start the server with one";
        return {};
    }

    // Builds the full argv (after the executable) for a tool call:
    // session args first so later session tools can chain.
    std::vector<std::string> argvFor(const Json& args, std::string& err) const {
        std::vector<std::string> argv = sessionArgs;
        if (rawBase) {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "0x%08x", static_cast<uint32_t>(*rawBase));
            argv.push_back("--raw");
            argv.push_back(buf);
        }
        std::string p = resolvePath(args, err);
        if (p.empty()) return {};
        argv.push_back(p);
        return argv;
    }
};

// Runs a tool: builds argv, invokes the CLI, wraps output as an MCP
// tool result. On protocol-level problems (bad args, unknown tool)
// returns a Null Json and sets errMsg for a JSON-RPC error instead.
Json callTool(McpSession& s, const std::string& name, const Json& args,
              std::string& errMsg) {
    std::vector<std::string> argv;
    std::string err;
    std::string saveFile;  // set by save_project for the confirmation text

    auto need = [&](const char* key, std::string& dst) -> bool {
        if (!argString(args, key, dst) || dst.empty()) {
            errMsg = std::string("missing or invalid argument: ") + key;
            return false;
        }
        return true;
    };
    auto opt = [&](const char* key) -> std::string {
        std::string v;
        argString(args, key, v);
        return v;
    };
    auto flag = [&](const char* key) -> bool {
        bool b = false;
        argBool(args, key, b);
        return b;
    };
    auto depthFlag = [&](const char* key) {
        long long d = -1;
        if (argInt(args, key, d) && d >= 0) {
            argv.push_back("--depth");
            argv.push_back(std::to_string(d));
        }
    };
    // Selector: --func X | --all | neither (CLI default behaviour).
    auto selector = [&]() {
        std::string f;
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        } else if (flag("all")) {
            argv.push_back("--all");
        }
    };
    // Session args accumulate forever otherwise; the Windows command-line
    // limit (~32k chars) makes unbounded growth a spawn-failure bug.
    auto recordSessionArg = [&](const char* flag, const std::string& value) {
        if (s.sessionArgs.size() >= 512) {
            errMsg = "session override limit reached; call clear_overrides";
            return false;
        }
        s.sessionArgs.push_back(flag);
        s.sessionArgs.push_back(value);
        return true;
    };

    const bool isSessionTool =
        name == "rename" || name == "type_override" ||
        name == "load_project" || name == "clear_overrides";

    if (name == "decompile") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        selector();
        if (flag("with_callees")) argv.push_back("--with-callees");
        depthFlag("depth");
        if (flag("no_structure")) argv.push_back("--no-structure");
        if (flag("dump_ir")) argv.push_back("--dump-ir");
        if (flag("dump_cfg")) argv.push_back("--dump-cfg");
        if (flag("dump_disasm")) argv.push_back("--dump-disasm");
        const std::string out = opt("output");
        if (!out.empty()) {
            argv.push_back("--output");
            argv.push_back(out);
        }
    } else if (name == "list_functions") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back(flag("json") ? "--json" : "--list");
    } else if (name == "list_objects") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--list-objects");
    } else if (name == "list_strings") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--list-strings");
    } else if (name == "fid") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--fid");
    } else if (name == "xrefs") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--xrefs");
        // Whole-program scan unless a function is named (mirrors --xrefs
        // semantics: --func limits the scan).
        std::string f;
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        }
    } else if (name == "refs") {
        std::string target;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("target", target)) return Json{};
        argv.push_back("--refs");
        argv.push_back(target);
    } else if (name == "callees" || name == "callers") {
        std::string f;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back(name == "callees" ? "--list-callees" : "--list-callers");
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        } else if (flag("all")) {
            argv.push_back("--all");
        } else if (name == "callers") {
            errMsg = "callers requires \"function\"";
            return Json{};
        } else {
            errMsg = "callees requires \"function\" or \"all\": true";
            return Json{};
        }
        if (flag("transitive")) argv.push_back("--transitive");
        depthFlag("depth");
    } else if (name == "call_path") {
        std::string from, to;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("from", from) || !need("to", to)) return Json{};
        argv.push_back("--path");
        argv.push_back(from);
        argv.push_back(to);
    } else if (name == "emulate") {
        std::string f;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("function", f)) return Json{};
        argv.push_back("--emulate");
        argv.push_back(f);
        std::vector<std::string> emuArgs;
        if (argStringArray(args, "args", emuArgs)) {
            for (const std::string& a : emuArgs) {
                // Emulate args trail --emulate and are positional in the
                // child CLI; '-'-leading values would parse as options.
                if (!a.empty() && a.front() == '-') {
                    errMsg = "invalid emulate arg (must not start with '-'): " + a;
                    return Json{};
                }
                argv.push_back(a);
            }
        }
        // Optional execution-trace controls (CLI --trace/--replay/
        // --rewind/--rewind-to): record a .retrace, or replay one and
        // step the emulator state backwards through recorded history.
        std::string traceFile, replayFile, rewindTo;
        long long rewindN = -1;
        argString(args, "trace", traceFile);
        argString(args, "replay", replayFile);
        argInt(args, "rewind", rewindN);
        argString(args, "rewind_to", rewindTo);
        if (!traceFile.empty() && !replayFile.empty()) {
            errMsg = "emulate: \"trace\" and \"replay\" are mutually exclusive";
            return Json{};
        }
        if (rewindN >= 0 && !rewindTo.empty()) {
            errMsg = "emulate: \"rewind\" and \"rewind_to\" are mutually exclusive";
            return Json{};
        }
        if ((rewindN >= 0 || !rewindTo.empty()) && replayFile.empty()) {
            errMsg = "emulate: \"rewind\"/\"rewind_to\" require \"replay\"";
            return Json{};
        }
        if (!traceFile.empty()) {
            argv.push_back("--trace");
            argv.push_back(traceFile);
        }
        if (!replayFile.empty()) {
            argv.push_back("--replay");
            argv.push_back(replayFile);
        }
        if (rewindN >= 0) {
            argv.push_back("--rewind");
            argv.push_back(std::to_string(rewindN));
        }
        if (!rewindTo.empty()) {
            argv.push_back("--rewind-to");
            argv.push_back(rewindTo);
        }
    } else if (name == "search") {
        std::string pattern;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("pattern", pattern)) return Json{};
        argv.push_back("--search");
        argv.push_back(pattern);
        std::string section;
        if (argString(args, "section", section) && !section.empty()) {
            argv.push_back("--search-in");
            argv.push_back(section);
        }
    } else if (name == "disasm") {
        std::string f;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--dump-disasm");
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        } else if (flag("all")) {
            argv.push_back("--all");
        } else {
            errMsg = "disasm requires \"function\" or \"all\": true";
            return Json{};
        }
    } else if (name == "get_cfg") {
        std::string f;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--dump-cfg");
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        } else if (flag("all")) {
            argv.push_back("--all");
        } else {
            errMsg = "get_cfg requires \"function\" or \"all\": true";
            return Json{};
        }
    } else if (name == "entropy") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--entropy");
    } else if (name == "unpack") {
        std::string addr;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("address", addr)) return Json{};
        argv.push_back("--unpack");
        argv.push_back(addr);
        long long steps = -1;
        if (argInt(args, "max_steps", steps) && steps > 0) {
            argv.push_back("--unpack-max-steps");
            argv.push_back(std::to_string(steps));
        }
        std::string dump, out;
        if (argString(args, "dump", dump) && !dump.empty()) {
            argv.push_back("--unpack-dump");
            argv.push_back(dump);
        }
        if (argString(args, "out", out) && !out.empty()) {
            argv.push_back("--unpack-out");
            argv.push_back(out);
        }
    } else if (name == "call_graph") {
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back("--dot");
    } else if (name == "reproj") {
        std::string file;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        argv.push_back("--reproj");
        argv.push_back(file);
    } else if (name == "db_decompile") {
        std::string file, f;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        argv.push_back("--db-decompile");
        argv.push_back(file);
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        } else if (flag("all")) {
            argv.push_back("--all");
        } else {
            errMsg = "db_decompile requires \"function\" or \"all\": true";
            return Json{};
        }
    } else if (name == "sig_match") {
        std::string file;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        argv.push_back("--sig");
        argv.push_back(file);
    } else if (name == "sig_build") {
        std::string file;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        argv.push_back("--sig-build");
        argv.push_back(file);
        if (flag("binary")) argv.push_back("--sig-build-binary");
    } else if (name == "undo" || name == "redo") {
        // --db-undo/--db-redo are standalone .reproj edits: they take no
        // ELF positional and ignore session overrides, so argv stays bare.
        std::string file;
        if (!need("file", file)) return Json{};
        argv.push_back(name == "undo" ? "--db-undo" : "--db-redo");
        argv.push_back(file);
        long long n = -1;
        if (argInt(args, "count", n)) {
            if (n < 0) {
                errMsg = std::string(name) + ": \"count\" must be >= 0";
                return Json{};
            }
            argv.push_back(std::to_string(n));
        }
    } else if (name == "reproj_info") {
        std::string file;
        if (!need("file", file)) return Json{};
        argv.push_back("--reproj-info");
        argv.push_back(file);
    } else if (name == "reproj_export") {
        std::string db, out;
        if (!need("db", db) || !need("out", out)) return Json{};
        argv.push_back("--reproj-export");
        argv.push_back(db);
        argv.push_back(out);
    } else if (name == "reproj_search") {
        std::string file, pattern;
        if (!need("file", file) || !need("pattern", pattern)) return Json{};
        argv.push_back("--reproj-search");
        argv.push_back(file);
        argv.push_back(pattern);
        std::string lo, hi;
        const bool hasLo = argString(args, "range_start", lo) && !lo.empty();
        const bool hasHi = argString(args, "range_end", hi) && !hi.empty();
        if (hasLo != hasHi) {
            errMsg = "reproj_search: \"range_start\" and \"range_end\" "
                     "must be given together";
            return Json{};
        }
        if (hasLo) {
            argv.push_back("--search-range");
            argv.push_back(lo);
            argv.push_back(hi);
        }
    } else if (name == "diff") {
        std::string a, b;
        if (!need("a", a) || !need("b", b)) return Json{};
        argv.push_back("--diff");
        argv.push_back(a);
        argv.push_back(b);
        double minScore = 0.0;
        if (argDouble(args, "min_score", minScore)) {
            argv.push_back("--min-score");
            argv.push_back(std::to_string(minScore));
        }
        long long limit = -1;
        if (argInt(args, "limit", limit) && limit > 0) {
            argv.push_back("--diff-limit");
            argv.push_back(std::to_string(limit));
        }
        if (flag("json")) argv.push_back("--diff-json");
        if (flag("lsh")) argv.push_back("--diff-lsh");
    } else if (name == "bsim_query") {
        // BSim query shape over the standalone --diff engine: the query
        // side is the session image ("path" overrides, default: server
        // path) and "corpus" is the candidate image. There is no
        // persisted BSim feature index (BsimIndex is in-memory only),
        // so a query is a pairwise feature match against another image.
        // Bare argv like diff: --diff rejects a positional ELF input.
        std::string query, corpus;
        if (argString(args, "path", query) && !query.empty()) {
            if (query.front() == '-') {
                errMsg = "invalid path: must not start with '-'";
                return Json{};
            }
        } else if (!s.defaultPath.empty()) {
            query = s.defaultPath;
        } else {
            errMsg = "no query image: pass \"path\" or start the server "
                     "with one";
            return Json{};
        }
        if (!need("corpus", corpus)) return Json{};
        argv.push_back("--diff");
        argv.push_back(query);
        argv.push_back(corpus);
        double minScore = 0.0;
        if (argDouble(args, "min_score", minScore)) {
            argv.push_back("--min-score");
            argv.push_back(std::to_string(minScore));
        }
        long long limit = -1;
        if (argInt(args, "limit", limit) && limit > 0) {
            argv.push_back("--diff-limit");
            argv.push_back(std::to_string(limit));
        }
        if (flag("json")) argv.push_back("--diff-json");
        if (flag("lsh")) argv.push_back("--diff-lsh");
    } else if (name == "add_comment") {
        // --db-comment is a standalone .reproj edit like --db-undo: it
        // carries its own FILE operand, needs no ELF positional, and
        // ignores session overrides, so argv stays bare. Argv order is
        // FILE ADDR [KIND] TEXT — the parser treats a kind word followed
        // by TEXT as KIND, anything else as TEXT.
        std::string file, addr, text, kind;
        if (!need("file", file) || !need("address", addr) ||
            !need("text", text)) return Json{};
        if (argString(args, "kind", kind) && !kind.empty() &&
            kind != "pre" && kind != "post" && kind != "eol" &&
            kind != "repeatable" && kind != "function") {
            errMsg = "add_comment: invalid \"kind\" "
                     "(pre|post|eol|repeatable|function)";
            return Json{};
        }
        argv.push_back("--db-comment");
        argv.push_back(file);
        argv.push_back(addr);
        if (!kind.empty()) argv.push_back(kind);
        argv.push_back(text);
    } else if (name == "rename") {
        std::string oldName, newName;
        if (!need("old", oldName) || !need("new", newName)) return Json{};
        if (!recordSessionArg("--rename", oldName + "=" + newName)) return Json{};
    } else if (name == "type_override") {
        std::string fn, sig;
        if (!need("function", fn) || !need("signature", sig)) return Json{};
        if (!recordSessionArg("--type", fn + "=" + sig)) return Json{};
    } else if (name == "load_project") {
        std::string file;
        if (!need("file", file)) return Json{};
        if (!recordSessionArg("--load", file)) return Json{};
    } else if (name == "clear_overrides") {
        s.sessionArgs.clear();
    } else if (name == "save_project") {
        std::string file;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        saveFile = file;
        // --save runs at the end of a normal decompile pass; pick the
        // requested function or fall back to --all.
        std::string f;
        if (argString(args, "function", f) && !f.empty()) {
            argv.push_back("--func");
            argv.push_back(f);
        } else {
            argv.push_back("--all");
        }
        argv.push_back("--save");
        argv.push_back(file);
    } else {
        errMsg = "unknown tool: " + name;
        return Json{};
    }

    Json result = Json::objectV();
    Json content = Json::arrayV();

    if (isSessionTool) {
        // Session mutations produce no CLI output; confirm what was recorded.
        std::string msg;
        if (name == "rename") {
            msg = "rename recorded; applies to subsequent tool calls";
        } else if (name == "type_override") {
            msg = "type override recorded; applies to subsequent tool calls";
        } else if (name == "load_project") {
            msg = "project load recorded; applies to subsequent tool calls";
        } else {
            msg = "session overrides cleared";
        }
        Json item = Json::objectV();
        item.set("type", Json::stringV("text"));
        item.set("text", Json::stringV(msg));
        content.arr.push_back(std::move(item));
        result.set("content", std::move(content));
        return result;
    }

    // Fast path: run the pipeline in-process when the host supplied a
    // runner. nullopt (or an exception) falls back to spawning the CLI.
    CliResult cli;
    bool haveResult = false;
    if (s.inProcess) {
        try {
            if (const auto cap = s.inProcess(argv)) {
                cli.exitCode = cap->exitCode;
                cli.output = cap->output;
                haveResult = true;
            }
        } catch (...) {
            haveResult = false;
        }
    }
    if (!haveResult) cli = runCli(s.exePath, s.argv0, argv);
    std::string text = cli.output;
    if (name == "save_project" && cli.exitCode == 0 && !saveFile.empty() &&
        text.find("saved") == std::string::npos) {
        // --save is silent on success; append a confirmation line.
        if (!text.empty() && text.back() != '\n') text += '\n';
        text += "project saved to " + saveFile + "\n";
    }
    Json item = Json::objectV();
    item.set("type", Json::stringV("text"));
    item.set("text", Json::stringV(std::move(text)));
    content.arr.push_back(std::move(item));
    result.set("content", std::move(content));
    if (cli.exitCode != 0) result.set("isError", Json::booleanV(true));
    return result;
}

// ---------------------------------------------------------------------------
// Tool descriptors (tools/list)
// ---------------------------------------------------------------------------

Json strProp(const char* desc) {
    Json p = Json::objectV();
    p.set("type", Json::stringV("string"));
    if (desc) p.set("description", Json::stringV(desc));
    return p;
}

Json boolProp(const char* desc) {
    Json p = Json::objectV();
    p.set("type", Json::stringV("boolean"));
    if (desc) p.set("description", Json::stringV(desc));
    return p;
}

Json numProp(const char* desc) {
    Json p = Json::objectV();
    p.set("type", Json::stringV("number"));
    if (desc) p.set("description", Json::stringV(desc));
    return p;
}

Json toolSchema(std::initializer_list<std::pair<const char*, Json>> props,
                std::initializer_list<const char*> required) {
    Json schema = Json::objectV();
    schema.set("type", Json::stringV("object"));
    Json propsObj = Json::objectV();
    for (const auto& [k, v] : props) propsObj.set(k, std::move(v));
    schema.set("properties", std::move(propsObj));
    if (!required.empty()) {
        Json req = Json::arrayV();
        for (const char* r : required) req.arr.push_back(Json::stringV(r));
        schema.set("required", std::move(req));
    }
    return schema;
}

Json makeTool(const char* name, const char* desc, Json schema) {
    Json t = Json::objectV();
    t.set("name", Json::stringV(name));
    t.set("description", Json::stringV(desc));
    t.set("inputSchema", std::move(schema));
    return t;
}

Json toolsList() {
    Json tools = Json::arrayV();

    const Json pathProp = strProp("input ELF path (default: server path)");
    const Json funcProp = strProp("function name, 0xADDR, or decimal address");
    const Json depthProp = numProp("depth limit (0 = roots only)");

    tools.arr.push_back(makeTool(
        "decompile",
        "Decompile an RV32IMC/RVC ELF function (or all with \"all\": true) "
        "to pseudo-C. Optional dump_ir/dump_cfg/dump_disasm, with_callees "
        "recursive export, depth limit, no_structure.",
        toolSchema({{"path", pathProp}, {"function", funcProp},
                    {"all", boolProp("decompile every function")},
                    {"with_callees", boolProp("include direct callees")},
                    {"depth", depthProp},
                    {"no_structure", boolProp("emit labels/gotos")},
                    {"dump_ir", boolProp("print lifted IR")},
                    {"dump_cfg", boolProp("print CFG")},
                    {"dump_disasm", boolProp("print disassembly")},
                    {"output", strProp("write pseudo-C to file")}}, {})));

    tools.arr.push_back(makeTool(
        "list_functions",
        "List function symbols (name, address, size). Set \"json\": true "
        "for a machine-readable inventory.",
        toolSchema({{"path", pathProp},
                    {"json", boolProp("emit JSON inventory")}}, {})));

    tools.arr.push_back(makeTool(
        "list_objects",
        "List STT_OBJECT data symbols.",
        toolSchema({{"path", pathProp}}, {})));

    tools.arr.push_back(makeTool(
        "list_strings",
        "List discovered string literals with addresses.",
        toolSchema({{"path", pathProp}}, {})));

    tools.arr.push_back(makeTool(
        "fid",
        "Print a per-function FNV-1a hash of raw bytes (library fingerprint).",
        toolSchema({{"path", pathProp}}, {})));

    tools.arr.push_back(makeTool(
        "xrefs",
        "List data references (objects/strings) per function. Pass "
        "\"function\" to scan one function; otherwise scans all.",
        toolSchema({{"path", pathProp}, {"function", funcProp}}, {})));

    tools.arr.push_back(makeTool(
        "refs",
        "List functions referencing a data target (object name, string "
        "name str_<hex>, or address).",
        toolSchema({{"path", pathProp},
                    {"target", strProp("object/string name or address")}},
                   {"target"})));

    tools.arr.push_back(makeTool(
        "callees",
        "List direct (or \"transitive\": true) callees of a function, or "
        "of all functions with \"all\": true.",
        toolSchema({{"path", pathProp}, {"function", funcProp},
                    {"all", boolProp("all functions")},
                    {"transitive", boolProp("reachable callees")},
                    {"depth", depthProp}}, {})));

    tools.arr.push_back(makeTool(
        "callers",
        "List direct (or \"transitive\": true) callers of a function.",
        toolSchema({{"path", pathProp}, {"function", funcProp},
                    {"transitive", boolProp("reachable callers")},
                    {"depth", depthProp}}, {"function"})));

    tools.arr.push_back(makeTool(
        "call_path",
        "Print a call path between two functions.",
        toolSchema({{"path", pathProp},
                    {"from", funcProp}, {"to", funcProp}},
                   {"from", "to"})));

    {
        Json argsArr = Json::objectV();
        argsArr.set("type", Json::stringV("array"));
        argsArr.set("description",
                    Json::stringV("numeric args for a0..a7"));
        tools.arr.push_back(makeTool(
            "emulate",
            "Run a function in the RV32IMC interpreter; optional numeric "
            "args go to a0..a7. Returns a0 on success. Optional "
            "trace/replay controls record or reload a .retrace execution "
            "history; rewind/rewind_to step the emulated state backwards "
            "through a replayed trace.",
            toolSchema({{"path", pathProp}, {"function", funcProp},
                        {"args", std::move(argsArr)},
                        {"trace", strProp("write a .retrace execution trace")},
                        {"replay", strProp("load a .retrace and rewind it")},
                        {"rewind", numProp("records to step back (needs replay)")},
                        {"rewind_to", strProp("rewind to address (needs replay)")}},
                       {"function"})));
    }

    tools.arr.push_back(makeTool(
        "search",
        "Search image bytes. \"pattern\" is a --search spec: bare hex or "
        "bytes:HEX[?] byte pattern, str:\"text\", imm:VALUE, mn:MNEMONIC, "
        "or re:\"regex\". Optional \"section\" restricts to one section.",
        toolSchema({{"path", pathProp},
                    {"pattern", strProp("search spec (bytes/str/imm/mn/re)")},
                    {"section", strProp("restrict to named section")}},
                   {"pattern"})));

    tools.arr.push_back(makeTool(
        "disasm",
        "Print disassembly for one function (\"function\") or every "
        "function (\"all\": true); pseudo-C follows the listing.",
        toolSchema({{"path", pathProp}, {"function", funcProp},
                    {"all", boolProp("disassemble every function")}}, {})));

    tools.arr.push_back(makeTool(
        "get_cfg",
        "Print the lifted control-flow graph for one function "
        "(\"function\") or every function (\"all\": true); the pseudo-C "
        "output follows the CFG listing.",
        toolSchema({{"path", pathProp}, {"function", funcProp},
                    {"all", boolProp("dump every function's CFG")}}, {})));

    tools.arr.push_back(makeTool(
        "entropy",
        "Print a Shannon-entropy report over the image's allocated "
        "sections (packed/encrypted-region detection).",
        toolSchema({{"path", pathProp}}, {})));

    tools.arr.push_back(makeTool(
        "unpack",
        "Bounded-emulate code at \"address\" under the instruction "
        "engines; reports stop reason, steps, and captured writes. "
        "Optional \"dump\" (ADDR:SIZE) snapshots memory after emulation "
        "to \"out\" (raw bytes) or stderr (hex).",
        toolSchema({{"path", pathProp},
                    {"address", strProp("entry address (0xADDR or decimal)")},
                    {"max_steps", numProp("instruction budget")},
                    {"dump", strProp("region to snapshot, ADDR:SIZE")},
                    {"out", strProp("raw dump output file")}},
                   {"address"})));

    tools.arr.push_back(makeTool(
        "call_graph",
        "Export the whole-program call graph as Graphviz DOT on stdout.",
        toolSchema({{"path", pathProp}}, {})));

    tools.arr.push_back(makeTool(
        "reproj",
        "Build/refresh a .reproj project database for the input image "
        "(imports segments/symbols, runs auto-analysis). Idempotent: an "
        "existing database with a matching image fingerprint is left "
        "untouched.",
        toolSchema({{"path", pathProp},
                    {"file", strProp(".reproj database path")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "db_decompile",
        "Decompile using analyst edits stored in a .reproj database "
        "(renames, retypes, comments, manual items/xrefs). Db edits win "
        "over DWARF/--type/--rename. Requires \"function\" or \"all\".",
        toolSchema({{"path", pathProp},
                    {"file", strProp(".reproj database path")},
                    {"function", funcProp},
                    {"all", boolProp("decompile every function")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "sig_match",
        "Match functions against a signature corpus (FLIRT-style DCSG "
        "binary or 'DCSG 1' text). Matches are reported and matched names "
        "fill synthesized sub_* fallbacks only.",
        toolSchema({{"path", pathProp},
                    {"file", strProp("signature corpus file")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "sig_build",
        "Export a signature corpus for this image ('DCSG 1' text, or "
        "binary with \"binary\": true). Re-importable via sig_match.",
        toolSchema({{"path", pathProp},
                    {"file", strProp("output corpus path")},
                    {"binary", boolProp("write binary DCSG format")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "undo",
        "Undo the last N transactions in a .reproj database (standalone; "
        "no ELF needed). Consecutive edits in one invocation commit as a "
        "single undo step.",
        toolSchema({{"file", strProp(".reproj database path")},
                    {"count", numProp("transactions to undo (default 1)")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "redo",
        "Redo the last N undone transactions in a .reproj database.",
        toolSchema({{"file", strProp(".reproj database path")},
                    {"count", numProp("transactions to redo (default 1)")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "add_comment",
        "Set a comment at an address in a .reproj database (like "
        "--db-comment FILE ADDR [KIND] TEXT; standalone, no ELF "
        "needed). \"kind\": pre|post|eol|repeatable|function "
        "(default eol).",
        toolSchema({{"file", strProp(".reproj database path")},
                    {"address", strProp("comment address (0xADDR or decimal)")},
                    {"text", strProp("comment text")},
                    {"kind", strProp("pre|post|eol|repeatable|function")}},
                   {"file", "address", "text"})));

    tools.arr.push_back(makeTool(
        "reproj_info",
        "Print a .reproj database's metadata and per-table row counts "
        "(standalone; no ELF needed).",
        toolSchema({{"file", strProp(".reproj database path")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "reproj_export",
        "Write a .reproj's patched binary to \"out\" (standalone; no ELF "
        "needed).",
        toolSchema({{"db", strProp(".reproj database path")},
                    {"out", strProp("output binary path")}},
                   {"db", "out"})));

    tools.arr.push_back(makeTool(
        "reproj_search",
        "Search a .reproj's stored segment bytes (including recorded byte "
        "patches) with the same pattern spec as \"search\". Optional "
        "\"range_start\"/\"range_end\" restrict hits to an address range.",
        toolSchema({{"file", strProp(".reproj database path")},
                    {"pattern", strProp("search spec (bytes/str/imm/mn/re)")},
                    {"range_start", strProp("range start address")},
                    {"range_end", strProp("range end address")}},
                   {"file", "pattern"})));

    tools.arr.push_back(makeTool(
        "diff",
        "Binary similarity report (BSim) between two inputs \"a\" and \"b\" "
        "(standalone; each side loads like a positional input). \"json\": "
        "true emits a machine-readable report.",
        toolSchema({{"a", strProp("first input path")},
                    {"b", strProp("second input path")},
                    {"min_score", numProp("match floor 0..1 (default 0.5)")},
                    {"limit", numProp("max features per side (default 256)")},
                    {"json", boolProp("machine-readable report")},
                    {"lsh", boolProp("MinHash/LSH candidate retrieval")}},
                   {"a", "b"})));

    tools.arr.push_back(makeTool(
        "bsim_query",
        "Binary-similarity query (BSim): extract normalized function "
        "features from the query image (\"path\", default: the server "
        "image) and match them against the functions of \"corpus\" — "
        "another binary image. There is no persisted feature index, so "
        "each call is a pairwise --diff match; \"lsh\": true retrieves "
        "candidates via the MinHash/LSH index, \"json\": true emits a "
        "machine-readable report.",
        toolSchema({{"path", pathProp},
                    {"corpus", strProp("candidate/corpus image path")},
                    {"min_score", numProp("match floor 0..1 (default 0.5)")},
                    {"limit", numProp("max features per side (default 256)")},
                    {"json", boolProp("machine-readable report")},
                    {"lsh", boolProp("MinHash/LSH candidate retrieval")}},
                   {"corpus"})));

    tools.arr.push_back(makeTool(
        "rename",
        "Rename a symbol for all subsequent tool calls (like --rename "
        "OLD=NEW).",
        toolSchema({{"old", strProp("current symbol name or address")},
                    {"new", strProp("new name")}}, {"old", "new"})));

    tools.arr.push_back(makeTool(
        "type_override",
        "Override a function signature for all subsequent tool calls "
        "(like --type FUNC=SIG, e.g. uint32_t(uint32_t,int32_t *)).",
        toolSchema({{"function", funcProp},
                    {"signature", strProp("SIG grammar")}},
                   {"function", "signature"})));

    tools.arr.push_back(makeTool(
        "load_project",
        "Apply a --save project file for all subsequent tool calls.",
        toolSchema({{"file", strProp("project file path")}}, {"file"})));

    tools.arr.push_back(makeTool(
        "save_project",
        "Write a project file with recovered metadata (names, signatures, "
        "struct layouts). Runs one decompile pass; optional \"function\" "
        "limits it, otherwise all functions are processed.",
        toolSchema({{"path", pathProp}, {"file", strProp("output path")},
                    {"function", funcProp}}, {"file"})));

    tools.arr.push_back(makeTool(
        "clear_overrides",
        "Clear session rename/type/load overrides.",
        toolSchema({}, {})));

    return tools;
}

// ---------------------------------------------------------------------------
// JSON-RPC dispatch
// ---------------------------------------------------------------------------

Json rpcError(const Json& id, int code, const std::string& message) {
    Json err = Json::objectV();
    err.set("code", Json::numberV(static_cast<double>(code)));
    err.set("message", Json::stringV(message));
    Json resp = Json::objectV();
    resp.set("jsonrpc", Json::stringV("2.0"));
    resp.set("id", id.type == Json::Type::Null ? Json{} : id);
    resp.set("error", std::move(err));
    return resp;
}

Json rpcResult(const Json& id, Json result) {
    Json resp = Json::objectV();
    resp.set("jsonrpc", Json::stringV("2.0"));
    resp.set("id", id);
    resp.set("result", std::move(result));
    return resp;
}

// Handles one parsed request. Returns the response Json, or a Null Json
// for notifications (no response). `shutdown` is set on EOF-independent
// requests we choose to honour (none currently — EOF ends the loop).
Json handleRequest(McpSession& s, const Json& req, bool& shutdown) {
    (void)shutdown;
    const Json* idV = member(req, "id");
    const bool isNotification = idV == nullptr;
    // Echo the request id verbatim (JSON-RPC allows string/number/null).
    const Json nullId;
    const Json& id = idV ? *idV : nullId;
    const Json* methodV = member(req, "method");
    if (!methodV || methodV->type != Json::Type::Str) {
        if (isNotification) return Json{};
        return rpcError(id, -32600, "invalid request: missing method");
    }
    const std::string& method = methodV->str;
    const Json* paramsV = member(req, "params");
    const Json emptyParams = Json::objectV();
    const Json& params =
        (paramsV && paramsV->type == Json::Type::Obj) ? *paramsV : emptyParams;

    auto respond = [&](Json result) -> Json {
        if (isNotification) return Json{};
        return rpcResult(id, std::move(result));
    };

    if (method == "initialize") {
        // Echo the client's protocol version when provided; MCP clients
        // negotiate, and skeleton servers commonly pass it through.
        std::string version = "2024-11-05";
        if (const Json* pv = member(params, "protocolVersion")) {
            if (pv->type == Json::Type::Str && !pv->str.empty()) {
                version = pv->str;
            }
        }
        Json result = Json::objectV();
        result.set("protocolVersion", Json::stringV(version));
        Json caps = Json::objectV();
        Json toolsCap = Json::objectV();
        toolsCap.set("listChanged", Json::booleanV(false));
        caps.set("tools", std::move(toolsCap));
        result.set("capabilities", std::move(caps));
        Json info = Json::objectV();
        info.set("name", Json::stringV("riscv-decomp"));
        info.set("version", Json::stringV("1.0"));
        result.set("serverInfo", std::move(info));
        return respond(std::move(result));
    }
    if (method == "ping") {
        return respond(Json::objectV());
    }
    if (method == "tools/list") {
        Json result = Json::objectV();
        result.set("tools", toolsList());
        return respond(std::move(result));
    }
    if (method == "tools/call") {
        std::string toolName;
        if (!argString(params, "name", toolName) || toolName.empty()) {
            if (isNotification) return Json{};
            return rpcError(id, -32602, "tools/call requires a tool name");
        }
        const Json* targsV = member(params, "arguments");
        const Json emptyArgs = Json::objectV();
        const Json& targs =
            (targsV && targsV->type == Json::Type::Obj) ? *targsV : emptyArgs;

        std::string errMsg;
        Json result = callTool(s, toolName, targs, errMsg);
        if (!errMsg.empty() && result.type == Json::Type::Null) {
            // Protocol-level failure (bad args / unknown tool).
            if (isNotification) return Json{};
            return rpcError(id, -32602, errMsg);
        }
        return respond(std::move(result));
    }
    // Unknown method: error for requests, silence for notifications.
    if (isNotification) return Json{};
    return rpcError(id, -32601, "method not found: " + method);
}

}  // namespace

std::string currentExePath() {
#ifdef _WIN32
    char buf[MAX_PATH];
    const DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) return std::string(buf, n);
#elif defined(__APPLE__)
    char buf[4096];
    uint32_t size = sizeof(buf);
    if (_NSGetExecutablePath(buf, &size) == 0) return std::string(buf);
#else
    char buf[4096];
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return std::string(buf, static_cast<size_t>(n));
    }
#endif
    return {};
}

int runMcpServer(const std::string& exePath, const std::string& argv0,
                 const std::string& defaultPath,
                 std::optional<Addr> rawBase, CliRunner inProcess) {
    McpSession session;
    session.exePath = exePath;
    session.argv0 = argv0;
    session.defaultPath = defaultPath;
    session.rawBase = rawBase;
    session.inProcess = std::move(inProcess);

    std::fprintf(stderr,
                 "riscv-decomp MCP server: %zu tools, stdin/stdout JSON-RPC\n",
                 toolsList().arr.size());
    if (!defaultPath.empty()) {
        std::fprintf(stderr, "default input: %s\n", defaultPath.c_str());
    }

    std::string line;
    while (std::getline(std::cin, line)) {
        // Skip blank lines and stray non-JSON noise.
        const size_t first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos) continue;
        Json req;
        if (!JsonParser::parse(line, req)) {
            Json resp = rpcError(Json{}, -32700, "parse error");
            std::cout << jsonDump(resp) << "\n" << std::flush;
            continue;
        }
        // JSON-RPC requests must be objects. Valid-JSON non-objects —
        // including batch arrays, which this server does not support —
        // get -32600 rather than silence so clients do not hang.
        if (req.type != Json::Type::Obj) {
            Json resp = rpcError(Json{}, -32600,
                                 "invalid request: expected an object");
            std::cout << jsonDump(resp) << "\n" << std::flush;
            continue;
        }
        bool shutdown = false;
        const Json resp = handleRequest(session, req, shutdown);
        if (resp.type != Json::Type::Null) {
            std::cout << jsonDump(resp) << "\n" << std::flush;
        }
        (void)shutdown;
    }
    std::fprintf(stderr, "mcp: stdin closed, shutting down\n");
    return 0;
}

}  // namespace dc
