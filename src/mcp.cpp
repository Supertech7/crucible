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

#include "dc/collab.hpp"  // SyncEngine/OpLog (collab_conflicts .reops reader)
#include "dc/firmware_profiles.hpp"
#include "dc/image.hpp"
#include "dc/jsonutil.hpp"
#include "dc/string_deobf.hpp"
#include "dc/vm_dispatch.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
// winsock2 must precede windows.h (windows.h pulls winsock.h otherwise).
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/wait.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#define DC_POPEN  popen
#define DC_PCLOSE pclose

// MSG_NOSIGNAL keeps a peer's abrupt disconnect (RST/close without
// reading our last frame) from raising SIGPIPE: without it, send() on
// a reset socket delivers SIGPIPE BEFORE returning EPIPE, and the
// default disposition kills the whole process — one flapping re-gui
// bridge would take down the MCP server with it. Same convention as
// src/collab_server.cpp and apps/re-server/tls.cpp. Defined as 0
// where the platform lacks it (send flags then behave as before).
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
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
// Debug sessions: persistent `--rpc` children driving live emulation
// ---------------------------------------------------------------------------
//
// The debug_* tools need a live emulator, which the one-shot CLI spawn
// cannot provide. `riscv-decomp --rpc` (src/cli/rpc.cpp) already exposes a
// session-scoped live-emulation API — emuOpen/emuStep/emuRun/emuRegs/
// emuMemRead/emuMemWrite/emuReset/emuClose — over every engine the
// --image --emulate path supports (RV32 ELF/raw, RV64, AArch64, x86-64;
// see EmuSession in rpc.cpp). Each MCP debug session therefore owns one
// `<exe> --rpc` child process and forwards newline-delimited JSON
// requests; the child loads the image lazily at emuOpen. This keeps
// mcp.cpp (lib dc) free of any dependency on the instruction-engine
// libraries, which only the executable links.
//
// Sessions are keyed by caller-chosen ids ("dbg1", ...), capped at
// kMaxDebugSessions with LRU eviction; debug_stop — or server shutdown —
// kills the child. Child stderr is inherited so daemon diagnostics reach
// the MCP host's stderr channel like every other diagnostic here.

constexpr size_t kMaxDebugSessions = 8;

// One `exe --rpc` child with synchronous request/response exchange:
// one JSON line out, one JSON line back. Blocking like runCli — a long
// emuRun simply blocks the MCP loop, same as a long decompile does.
class RpcChild {
  public:
    RpcChild() = default;
    ~RpcChild() { close(); }
    RpcChild(const RpcChild&) = delete;
    RpcChild& operator=(const RpcChild&) = delete;

    // Spawns `<exe> --rpc`. `err` receives a human-readable reason on
    // failure. The child's stdin/stdout are pipes; stderr is inherited.
    bool spawn(const std::string& exe, std::string& err);
    void close();
    bool alive() const { return alive_; }

    // Sends {"id":N,"method":M,"params":P}\n and reads the single
    // response line. On success returns true and `result` holds the
    // response's "result" member; daemon/transport failures return false
    // with `err` set (the session is then dead).
    bool call(const std::string& method, const Json& params,
              Json& result, std::string& err);

  private:
    bool writeAll(const char* data, size_t n);
    bool readLine(std::string& line);

#ifdef _WIN32
    HANDLE inW_ = nullptr;   // parent writes -> child stdin
    HANDLE outR_ = nullptr;  // parent reads  <- child stdout
    HANDLE proc_ = nullptr;
    HANDLE thread_ = nullptr;
#else
    int inFd_ = -1;
    int outFd_ = -1;
    pid_t pid_ = -1;
#endif
    std::string buf_;        // partial-line accumulator for readLine
    uint64_t nextId_ = 1;
    bool alive_ = false;
};

struct DebugSession {
    std::string id;
    std::string elf;
    std::unique_ptr<RpcChild> child;
    std::string arch;
    std::string pc;      // last reported pc (hex text from the daemon)
    double steps = 0;    // last reported cumulative step count
    uint64_t lastUsed = 0;
};

bool RpcChild::spawn(const std::string& exe, std::string& err) {
#ifdef _WIN32
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = nullptr;
    sa.bInheritHandle = TRUE;
    HANDLE inRead = nullptr;
    HANDLE inWrite = nullptr;
    HANDLE outRead = nullptr;
    HANDLE outWrite = nullptr;
    if (!CreatePipe(&inRead, &inWrite, &sa, 0) ||
        !CreatePipe(&outRead, &outWrite, &sa, 0)) {
        err = "CreatePipe failed";
        if (inRead) CloseHandle(inRead);
        if (inWrite) CloseHandle(inWrite);
        if (outRead) CloseHandle(outRead);
        if (outWrite) CloseHandle(outWrite);
        return false;
    }
    // The parent ends must not be inherited by the child.
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);

    std::string cmdline;
    std::string q;
    if (!shellQuote(exe, q)) {
        err = "executable path contains a quote";
        CloseHandle(inRead); CloseHandle(inWrite);
        CloseHandle(outRead); CloseHandle(outWrite);
        return false;
    }
    cmdline = q;
    cmdline += " \"--rpc\"";

    STARTUPINFOA si;
    std::memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdInput = inRead;
    si.hStdOutput = outWrite;
    // Daemon diagnostics ("rpc: daemon ready", warnings) go to our stderr.
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    std::memset(&pi, 0, sizeof(pi));

    std::vector<char> cmdBuf(cmdline.begin(), cmdline.end());
    cmdBuf.push_back('\0');
    const BOOL created = CreateProcessA(
        nullptr, cmdBuf.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(inRead);
    CloseHandle(outWrite);
    if (!created) {
        err = "failed to spawn --rpc child (" +
              std::to_string(GetLastError()) + ")";
        CloseHandle(inWrite);
        CloseHandle(outRead);
        return false;
    }
    inW_ = inWrite;
    outR_ = outRead;
    proc_ = pi.hProcess;
    thread_ = pi.hThread;
    alive_ = true;
    return true;
#else
    int inPipe[2] = {-1, -1};
    int outPipe[2] = {-1, -1};
    if (pipe(inPipe) != 0 || pipe(outPipe) != 0) {
        err = "pipe failed";
        if (inPipe[0] >= 0) ::close(inPipe[0]);
        if (inPipe[1] >= 0) ::close(inPipe[1]);
        if (outPipe[0] >= 0) ::close(outPipe[0]);
        if (outPipe[1] >= 0) ::close(outPipe[1]);
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        err = "fork failed";
        ::close(inPipe[0]); ::close(inPipe[1]);
        ::close(outPipe[0]); ::close(outPipe[1]);
        return false;
    }
    if (pid == 0) {
        // Child: stdin <- inPipe[0], stdout -> outPipe[1]; stderr stays
        // inherited so daemon diagnostics reach the MCP host's stderr.
        dup2(inPipe[0], STDIN_FILENO);
        dup2(outPipe[1], STDOUT_FILENO);
        ::close(inPipe[0]); ::close(inPipe[1]);
        ::close(outPipe[0]); ::close(outPipe[1]);
        char* argv[] = {const_cast<char*>(exe.c_str()),
                        const_cast<char*>("--rpc"), nullptr};
        execvp(argv[0], argv);
        _exit(127);   // exec failed
    }
    ::close(inPipe[0]);
    ::close(outPipe[1]);
    inFd_ = inPipe[1];
    outFd_ = outPipe[0];
    pid_ = pid;
    alive_ = true;
    return true;
#endif
}

void RpcChild::close() {
#ifdef _WIN32
    if (inW_) {
        CloseHandle(inW_);
        inW_ = nullptr;
    }
    if (proc_) {
        // Closing stdin makes runRpcServer exit on EOF; give it a moment,
        // then force it down — emu state is disposable either way.
        if (WaitForSingleObject(proc_, 1000) == WAIT_TIMEOUT) {
            TerminateProcess(proc_, 1);
        }
        CloseHandle(proc_);
        proc_ = nullptr;
        if (thread_) {
            CloseHandle(thread_);
            thread_ = nullptr;
        }
    }
    if (outR_) {
        CloseHandle(outR_);
        outR_ = nullptr;
    }
#else
    if (inFd_ >= 0) {
        ::close(inFd_);
        inFd_ = -1;
    }
    if (pid_ > 0) {
        int status = 0;
        pid_t r = waitpid(pid_, &status, WNOHANG);
        for (int i = 0; r == 0 && i < 100; ++i) {   // ~2s grace
            usleep(20000);
            r = waitpid(pid_, &status, WNOHANG);
        }
        if (r == 0) {
            kill(pid_, SIGKILL);
            waitpid(pid_, &status, 0);
        }
        pid_ = -1;
    }
    if (outFd_ >= 0) {
        ::close(outFd_);
        outFd_ = -1;
    }
#endif
    alive_ = false;
    buf_.clear();
}

bool RpcChild::writeAll(const char* data, size_t n) {
    while (n > 0) {
#ifdef _WIN32
        DWORD wrote = 0;
        if (!WriteFile(inW_, data, static_cast<DWORD>(n), &wrote,
                       nullptr) ||
            wrote == 0) {
            return false;
        }
        data += wrote;
        n -= wrote;
#else
        // A dead child closes the pipe's read end, and write() on it
        // raises SIGPIPE — unlike send() there is no MSG_NOSIGNAL flag,
        // so block the signal around the call and let EPIPE surface as
        // an ordinary write error instead of killing the MCP server.
        sigset_t blocked, prev;
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGPIPE);
        sigprocmask(SIG_BLOCK, &blocked, &prev);
        const ssize_t w = ::write(inFd_, data, n);
        sigprocmask(SIG_SETMASK, &prev, nullptr);
        if (w <= 0) return false;
        data += w;
        n -= static_cast<size_t>(w);
#endif
    }
    return true;
}

bool RpcChild::readLine(std::string& line) {
    for (;;) {
        const size_t nl = buf_.find('\n');
        if (nl != std::string::npos) {
            line.assign(buf_, 0, nl);
            buf_.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        // Cap the pending buffer: a daemon emitting a giant line is a
        // protocol bug, not something to buffer without bound.
        if (buf_.size() > (size_t{16} << 20)) return false;
        char tmp[8192];
#ifdef _WIN32
        DWORD got = 0;
        if (!ReadFile(outR_, tmp, sizeof(tmp), &got, nullptr) || got == 0) {
            return false;
        }
        buf_.append(tmp, got);
#else
        const ssize_t got = ::read(outFd_, tmp, sizeof(tmp));
        if (got <= 0) return false;
        buf_.append(tmp, static_cast<size_t>(got));
#endif
    }
}

bool RpcChild::call(const std::string& method, const Json& params,
                    Json& result, std::string& err) {
    if (!alive_) {
        err = "debug child is not running";
        return false;
    }
    Json req = Json::objectV();
    req.set("id", Json::numberV(static_cast<double>(nextId_++)));
    req.set("method", Json::stringV(method));
    req.set("params", params);
    std::string line = jsonDump(req);
    line += '\n';
    if (!writeAll(line.data(), line.size())) {
        alive_ = false;
        err = "debug child stdin write failed";
        return false;
    }
    std::string resp;
    if (!readLine(resp)) {
        alive_ = false;
        err = "debug child closed stdout (process exited?)";
        return false;
    }
    Json r;
    if (!JsonParser::parse(resp, r) || r.type != Json::Type::Obj) {
        // The daemon emits only protocol frames; a non-JSON line means
        // the stream is desynced — fail the session rather than guess.
        alive_ = false;
        err = "debug child sent a malformed frame: " +
              resp.substr(0, 120);
        return false;
    }
    if (const Json* e = r.find("error")) {
        const Json* m = e->find("message");
        err = (m && m->type == Json::Type::Str) ? m->str
                                              : "debug rpc error";
        return false;
    }
    const Json* res = r.find("result");
    if (!res) {
        err = "debug rpc: response has neither result nor error";
        return false;
    }
    result = *res;
    return true;
}

// ---------------------------------------------------------------------------
// gui_* tools: live re-gui WorkspaceController bridge (Phase 7)
// ---------------------------------------------------------------------------
//
// `re-gui --gui-bridge PORT` serves a newline-delimited JSON op protocol
// on 127.0.0.1 only (apps/re-gui/src/GuiBridge.cpp). The gui_* tools are
// an explicit client for it — NO transparent routing: the headless
// tools (decompile/disasm/xrefs/rename/...) are untouched, and gui_*
// calls hit the live GUI session's WorkspaceController state (its
// renames, signature overrides, and session comments) instead of a
// fresh --rpc/CLI child.
//
// Degradation: with no endpoint configured the gui_* tools return a
// clear "not connected" error; gui_connect stores the endpoint and a
// dead socket is re-established automatically (once per call) so a GUI
// closed mid-session surfaces as a clean error, never a hang — socket
// I/O uses a 300s recv timeout and a 5s connect timeout.

// Socket handle for the gui_* bridge client: SOCKET on Windows, fd on
// POSIX. kGuiSockInvalid is the disconnected sentinel on both.
#ifdef _WIN32
using GuiSock = SOCKET;
constexpr GuiSock kGuiSockInvalid = INVALID_SOCKET;
#else
using GuiSock = int;
constexpr GuiSock kGuiSockInvalid = -1;
#endif

struct GuiSession {
    std::string host = "127.0.0.1";
    uint16_t port = 0;
    std::string endpoint;    // "host:port" display + reconnect key
    bool endpointSet = false;
    GuiSock sock = kGuiSockInvalid;
    std::string buf;         // partial-line accumulator
    uint64_t nextId = 1;
    std::string lastError;
};

// ---------------------------------------------------------------------------
// MCP session
// ---------------------------------------------------------------------------

// Maps a named architecture to its CLI spelling. appendArchArg emits the
// CLI flag form for a startup --arch/--arch-id value: named architectures
// use --arch; plugin backend ids (7..15, cast into ArchId by the CLI
// parser) use --arch-id. It returns false for values outside both
// representations.
const char* archCliName(ArchId arch) {
    switch (arch) {
        case ArchId::RV32: return "rv32";
        case ArchId::RV64: return "rv64";
        case ArchId::X86: return "x86";
        case ArchId::X64: return "x64";
        case ArchId::ARM: return "arm";
        case ArchId::AARCH64: return "aarch64";
        case ArchId::SLEIGH: return "sleigh";
    }
    return nullptr;
}

bool appendArchArg(std::vector<std::string>& argv, ArchId arch) {
    const unsigned n = static_cast<unsigned>(arch);
    if (const char* name = archCliName(arch)) {
        argv.push_back("--arch");
        argv.push_back(name);
        return true;
    }
    if (n >= 7 && n <= 15) {
        argv.push_back("--arch-id");
        argv.push_back(std::to_string(n));
        return true;
    }
    return false;
}

struct McpSession {
    std::string exePath;
    std::string argv0;
    std::string defaultPath;
    std::optional<Addr> rawBase;
    bool defaultImage = false;
    std::optional<ArchId> defaultArch;
    std::vector<std::string> defaultImageArgs;
    // Optional in-process runner (persistent session fast path). When it
    // returns a result the spawn path is skipped entirely.
    CliRunner inProcess;
    // CLI flags accumulated by session tools (rename/type/load). Applied
    // to every subsequent invocation, like repeated flags on the command
    // line.
    std::vector<std::string> sessionArgs;
    // Live-debug sessions (debug_* tools): each owns a persistent
    // `<exe> --rpc` child; capped at kMaxDebugSessions with LRU eviction.
    // See the debug section below.
    std::map<std::string, std::unique_ptr<DebugSession>> debugSessions;
    uint64_t debugClock = 0;
    uint64_t nextDebugId = 1;
    // Live re-gui bridge client (gui_* tools). Empty until gui_connect.
    GuiSession gui;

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
        err = "no input binary: pass \"path\" or start the server with one";
        return {};
    }

    // Builds the full argv (after the executable) for a tool call:
    // session args first so later session tools can chain. Target-mode
    // arguments are deliberately explicit: "image" selects the generic
    // --image loader for this call (defaulting to the server startup
    // mode, with false overriding it), and "arch" is accepted only for
    // image-mode targets so it cannot silently no-op on the legacy
    // ELF32 pipeline. imageCapable=false marks the ELF32-bound tools
    // (--xrefs/--refs/--search/--db-decompile/project save): they stay
    // on the legacy pipeline even when the server default is --image,
    // and explicit multi-arch target arguments fail as argument errors
    // instead of surfacing later as unrelated CLI flag conflicts.
    std::vector<std::string> argvFor(const Json& args, std::string& err,
                                     bool imageCapable = true) const {
        std::vector<std::string> argv = sessionArgs;
        if (rawBase) {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "0x%08x",
                          static_cast<uint32_t>(*rawBase));
            argv.push_back("--raw");
            argv.push_back(buf);
        }

        bool requestedImage = false;
        bool useImage = imageCapable && defaultImage;
        if (member(args, "image")) {
            bool b = false;
            if (!argBool(args, "image", b)) {
                err = "target argument \"image\" must be boolean";
                return {};
            }
            requestedImage = b;
            useImage = imageCapable && b;
        }
        std::string archName;
        if (member(args, "arch")) {
            if (!argString(args, "arch", archName) || archName.empty()) {
                err = "target argument \"arch\" must be a non-empty string";
                return {};
            }
        }
        if (!imageCapable) {
            if (requestedImage) {
                err = "this tool does not support target argument \"image\"";
                return {};
            }
            if (!archName.empty()) {
                err = "this tool does not support target argument \"arch\"";
                return {};
            }
            useImage = false;
        }
        if (!archName.empty() && !useImage) {
            err = "target argument \"arch\" requires \"image\": true";
            return {};
        }
        if (useImage) {
            argv.push_back("--image");
            // Startup backend-selection flags belong to the startup target:
            // an explicit per-call arch is an override and must not be
            // silently pulled back to the startup SLEIGH/plugin backend.
            if (archName.empty()) {
                argv.insert(argv.end(), defaultImageArgs.begin(),
                            defaultImageArgs.end());
            }
        }
        if (!archName.empty()) {
            argv.push_back("--arch");
            argv.push_back(archName);
        } else if (useImage && defaultArch) {
            appendArchArg(argv, *defaultArch);
        }

        std::string p = resolvePath(args, err);
        if (p.empty()) return {};
        argv.push_back(p);
        return argv;
    }
};

// ---------------------------------------------------------------------------
// debug_* tools: live emulation over per-session `--rpc` children
// ---------------------------------------------------------------------------
//
// Tool surface (all ELF-bound — they need "path" or the server default,
// resolved exactly like emulate's):
//   debug_start     {path?, function?|address?, args?} -> {session, arch, ..}
//                   native mode: {pid?|exe?|target?, args?, backend?}
//                   opens a REAL process (emuOpenNative win32|ptrace)
//   debug_step      {session, count?}                 step N insns (default 1)
//   debug_step_over {session}                          step over a call
//   debug_step_out  {session}                          step out of the frame
//   debug_continue  {session, until_address?, max_steps?}
//   debug_read_mem  {session, address, size?}
//   debug_write_mem {session, address, data?|value?, size?}
//   debug_read_reg  {session, reg?}                   reg dump / single reg
//   debug_write_reg {session, reg, value?|data?}      set a register
//   debug_set_pc    {session, address}                jump pc
//   debug_watch     {session, address, size?, kind?}  rv32-only watchpoint
//   debug_unwatch   {session}                         clear watchpoints
//   debug_break     {session, address}                pc-match breakpoint
//   debug_unbreak   {session, address?}               remove bp (all if omitted)
//   debug_breaks    {session}                         list breakpoints
//   debug_threads   {session}                         OS thread list
//   debug_stack     {session, tid?, max_frames?}      native-only unwind
//   debug_rewind    {session, steps?}                 reverse N traced steps
//   debug_rewind_to {session, address}                rewind to before pc
//   debug_reset     {session, entry?, args?}          re-prime the machine
//   debug_stop      {session}                          kill the child
//   debug_list      {}                                 list live sessions
//
// The daemon's stop codes (emuStep/emuRun "rc"): 0 running, 1 halt,
// -1 fault, -2 step budget, -3 syscall/exception, -4 unsupported,
// -5 watchpoint hit (rv32 only), -6 breakpoint hit. Breakpoints set via
// debug_break are enforced by the daemon after every step, so they stop
// debug_step, debug_step_out, and both debug_continue paths (emuRun
// steps internally and
// checks pc per step — there is no un-hooked native run). Reverse
// execution (debug_rewind / debug_rewind_to) works on every arch:
// emuOpen/emuReset record a bounded WritesOnly trace automatically
// (4096 records by default), so only the most recent ~traceCap steps
// are reachable.
// debug_continue semantics: without until_address it is one emuRun to a
// terminal rc, a breakpoint, or the absolute step cap; with
// until_address it steps one instruction per RPC until pc ==
// until_address (checked at instruction boundaries, so the instruction
// AT the address has not executed), a terminal rc, a breakpoint, or
// the cap — slower by design since until_address is a client-side
// check.
// debug_step_over/debug_step_out forward to the daemon's emuStepOver/
// emuStepOut verbs (same {stop, rc, pc, steps[, ret][, error]} shape as
// emuStep). Capability-honest: the daemon reports rc=-4 /
// stop=unsupported when the engine lacks the capability — stepOver is
// real call-step-over on rv32 only; stepOut uses the link-register
// heuristic on rv32/rv64/aarch64 and is unsupported on x86-64 (no link
// register). An unsupported stop is surfaced as an isError tool result
// naming the missing capability.

// Scalar argument as text: strings pass through, numbers keep their
// literal (numRaw) so >2^53 addresses round-trip exactly.
bool argText(const Json& args, const char* key, std::string& out) {
    const Json* v = member(args, key);
    if (!v) return false;
    if (v->type == Json::Type::Str) {
        out = v->str;
        return true;
    }
    if (v->type == Json::Type::Num) {
        if (!v->numRaw.empty()) {
            out = v->numRaw;
        } else {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%.0f", v->number);
            out = buf;
        }
        return true;
    }
    return false;
}

// "0x.." hex or decimal text -> uint64. No symbol names (the daemon
// resolves those only inside emuOpen).
bool parseAddrText(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(s.c_str(), &end, 0);
    if (end == s.c_str() || *end != '\0') return false;
    out = static_cast<uint64_t>(v);
    return true;
}

Json debugTextResult(const std::string& text, bool isErr) {
    Json result = Json::objectV();
    Json content = Json::arrayV();
    Json item = Json::objectV();
    item.set("type", Json::stringV("text"));
    item.set("text", Json::stringV(text));
    content.arr.push_back(std::move(item));
    result.set("content", std::move(content));
    if (isErr) result.set("isError", Json::booleanV(true));
    return result;
}

// Copies the daemon's status fields (pc/steps/arch) onto the session.
void debugNoteState(DebugSession& ds, const Json& res) {
    if (const Json* pc = res.find("pc")) {
        if (pc->type == Json::Type::Str) ds.pc = pc->str;
    }
    if (const Json* st = res.find("steps")) {
        if (st->type == Json::Type::Num) ds.steps = st->number;
    }
    if (const Json* a = res.find("arch")) {
        if (a->type == Json::Type::Str) ds.arch = a->str;
    }
}

// Looks up a live session by the "session" argument. Returns nullptr and
// sets errMsg (-32602) on missing/unknown/dead sessions.
DebugSession* debugFindSession(McpSession& s, const Json& args,
                               std::string& errMsg) {
    std::string id;
    if (!argString(args, "session", id) || id.empty()) {
        errMsg = "missing or invalid argument: session";
        return nullptr;
    }
    auto it = s.debugSessions.find(id);
    if (it == s.debugSessions.end()) {
        errMsg = "unknown debug session: " + id;
        return nullptr;
    }
    DebugSession* ds = it->second.get();
    if (!ds->child->alive()) {
        errMsg = "debug session " + id +
                 ": child process exited (call debug_start again)";
        return nullptr;
    }
    ds->lastUsed = ++s.debugClock;
    return ds;
}

// Sends one request to the session's --rpc child; every request carries
// params.elf so the daemon keys its ElfSession correctly.
bool debugRpc(DebugSession& ds, const std::string& method, Json params,
              Json& result, std::string& err) {
    params.set("elf", Json::stringV(ds.elf));
    return ds.child->call(method, params, result, err);
}

void debugEvictLru(McpSession& s) {
    if (s.debugSessions.size() < kMaxDebugSessions) return;
    auto oldest = s.debugSessions.begin();
    for (auto it = s.debugSessions.begin(); it != s.debugSessions.end();
         ++it) {
        if (it->second->lastUsed < oldest->second->lastUsed) oldest = it;
    }
    s.debugSessions.erase(oldest);   // ~RpcChild kills the child
}

// Formats the daemon's {stop,rc,pc,steps[,ret][,error]} status object as
// human-readable text. `prefix` names the operation (e.g. "step").
std::string debugStatusText(const std::string& prefix, const Json& res) {
    std::string out = prefix;
    auto put = [&](const char* key) {
        if (const Json* v = res.find(key)) {
            out += ' ';
            out += key;
            out += '=';
            if (v->type == Json::Type::Str) {
                out += v->str;
            } else if (v->type == Json::Type::Num) {
                char buf[40];
                std::snprintf(buf, sizeof(buf), "%.0f", v->number);
                out += buf;
            } else {
                out += jsonDump(*v);
            }
        }
    };
    put("stop");
    put("rc");
    put("pc");
    put("steps");
    put("halted");
    put("ret");
    if (const Json* e = res.find("error")) {
        out += " error=";
        out += jsonDump(*e);
    }
    out += '\n';
    return out;
}

// Scalar register value -> text (regs may be >64-bit vectors).
std::string debugRegText(const Json& v) {
    if (v.type == Json::Type::Str) return v.str;
    if (v.type == Json::Type::Arr) {
        std::string s = "[";
        for (size_t i = 0; i < v.arr.size(); ++i) {
            if (i) s += ", ";
            s += jsonDump(v.arr[i]);
        }
        s += "]";
        return s;
    }
    return jsonDump(v);
}

// Byte count -> "0x.." hex (lowercase, no padding games — parseAddress
// on the daemon side accepts both).
std::string hex64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(v));
    return buf;
}

// Classic 16-byte hexdump of `hex` (2 chars/byte) starting at `addr`.
std::string debugHexDump(uint64_t addr, const std::string& hex) {
    std::string out;
    const size_t n = hex.size() / 2;
    static const char* kDigits = "0123456789abcdef";
    char line[128];
    for (size_t off = 0; off < n; off += 16) {
        const size_t chunk = std::min<size_t>(16, n - off);
        char* p = line;
        p += std::snprintf(p, sizeof(line) - (p - line), "%016llx  ",
                           static_cast<unsigned long long>(addr + off));
        char ascii[17];
        size_t ai = 0;
        for (size_t i = 0; i < chunk; ++i) {
            const size_t hb = (off + i) * 2;
            unsigned byte = 0;
            for (int k = 0; k < 2; ++k) {
                const char c = hex[hb + k];
                byte <<= 4;
                if (c >= '0' && c <= '9') byte |= c - '0';
                else if (c >= 'a' && c <= 'f') byte |= c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') byte |= c - 'A' + 10;
            }
            p += std::snprintf(p, sizeof(line) - (p - line), "%02x ", byte);
            ascii[ai++] = (byte >= 0x20 && byte < 0x7f)
                              ? static_cast<char>(byte) : '.';
            if (i == 7) {
                p += std::snprintf(p, sizeof(line) - (p - line), " ");
            }
        }
        for (size_t i = chunk; i < 16; ++i) {
            p += std::snprintf(p, sizeof(line) - (p - line), "   ");
            if (i == 7)
                p += std::snprintf(p, sizeof(line) - (p - line), " ");
        }
        ascii[ai] = '\0';
        p += std::snprintf(p, sizeof(line) - (p - line), " |%s|", ascii);
        out.append(line, static_cast<size_t>(p - line));
        out += '\n';
    }
    return out;
}

// Runs a debug_* tool. Returns the tool-result Json, or a Null Json with
// errMsg set for -32602 protocol errors (bad/missing args).
Json debugCallTool(McpSession& s, const std::string& name, const Json& args,
                   std::string& errMsg) {
    auto rpcFail = [&](const std::string& what, const std::string& err) {
        return debugTextResult(what + ": " + err, true);
    };

    if (name == "debug_start") {
        // Native sessions (emuOpenNative): "pid" attaches, "exe"/"target"
        // launches a real process through the win32/ptrace backend —
        // required for debug_threads/debug_stack (emuThreads/emuStack).
        // Any of those args flips the open verb; the "path"/default ELF
        // then only labels the daemon session key (it is NOT loaded).
        const bool wantNative =
            member(args, "pid") != nullptr ||
            member(args, "exe") != nullptr ||
            member(args, "target") != nullptr;
        std::string elf;
        if (wantNative) {
            std::string p;
            if (argString(args, "path", p) && !p.empty() &&
                p.front() != '-') {
                elf = p;
            } else {
                std::string t;
                if (argString(args, "exe", t) && !t.empty()) elf = t;
                else if (argString(args, "target", t) && !t.empty())
                    elf = t;
                else elf = "native";
            }
        } else {
            std::string pathErr;
            elf = s.resolvePath(args, pathErr);
            if (elf.empty()) {
                errMsg = pathErr;
                return Json{};
            }
        }
        std::string func, addrTxt;
        argString(args, "function", func);
        argText(args, "address", addrTxt);
        if (addrTxt.empty()) argText(args, "entry", addrTxt);  // alias
        if (!func.empty() && !addrTxt.empty()) {
            errMsg = "debug_start: \"function\" and \"address\" are "
                     "mutually exclusive";
            return Json{};
        }
        if (wantNative && (!func.empty() || !addrTxt.empty())) {
            errMsg = "debug_start: native sessions take \"pid\"/\"exe\"/"
                     "\"target\", not \"function\"/\"address\"";
            return Json{};
        }

        debugEvictLru(s);
        auto ds = std::make_unique<DebugSession>();
        ds->id = "dbg" + std::to_string(s.nextDebugId++);
        ds->elf = elf;
        ds->child = std::make_unique<RpcChild>();
        const std::string exe =
            s.exePath.empty() ? s.argv0 : s.exePath;
        std::string spawnErr;
        if (!ds->child->spawn(exe, spawnErr)) {
            return debugTextResult("debug_start: " + spawnErr, true);
        }

        Json open;
        std::string err;
        if (wantNative) {
            Json params = Json::objectV();
            std::string pidTxt;
            if (argText(args, "pid", pidTxt) && !pidTxt.empty())
                params.set("pid", Json::stringV(pidTxt));
            for (const char* key : {"exe", "target"}) {
                std::string v;
                if (argString(args, key, v) && !v.empty())
                    params.set(key, Json::stringV(v));
            }
            if (const Json* emuArgs = member(args, "args")) {
                if (emuArgs->type != Json::Type::Arr) {
                    errMsg = "debug_start: \"args\" must be an array";
                    return Json{};
                }
                params.set("args", *emuArgs);
            }
            std::string backend;
            if (argString(args, "backend", backend) && !backend.empty())
                params.set("backend", Json::stringV(backend));
            if (s.rawBase)
                params.set("rawBase", Json::stringV(hex64(*s.rawBase)));
            if (!debugRpc(*ds, "emuOpenNative", std::move(params), open,
                          err)) {
                return rpcFail("debug_start", err);
            }
        } else {
            Json params = Json::objectV();
            if (!func.empty()) {
                params.set("func", Json::stringV(func));
            } else if (!addrTxt.empty()) {
                uint64_t a = 0;
                if (!parseAddrText(addrTxt, a)) {
                    errMsg = "debug_start: invalid \"address\": " + addrTxt;
                    return Json{};
                }
                params.set("addr", Json::stringV(hex64(a)));
            }
            if (const Json* emuArgs = member(args, "args")) {
                if (emuArgs->type != Json::Type::Arr) {
                    errMsg = "debug_start: \"args\" must be an array";
                    return Json{};
                }
                for (const Json& a : emuArgs->arr) {
                    if (a.type != Json::Type::Str &&
                        a.type != Json::Type::Num &&
                        a.type != Json::Type::Bool) {
                        errMsg = "debug_start: \"args\" elements must be "
                                 "strings or numbers";
                        return Json{};
                    }
                }
                params.set("args", *emuArgs);
            }
            if (s.rawBase) {
                params.set("rawBase",
                           Json::stringV(hex64(*s.rawBase)));
            }
            std::string archName;
            if (member(args, "arch")) {
                if (!argString(args, "arch", archName) || archName.empty()) {
                    errMsg = "debug_start: \"arch\" must be a non-empty string";
                    return Json{};
                }
                params.set("arch", Json::stringV(archName));
            } else if (s.defaultArch) {
                if (const char* n = archCliName(*s.defaultArch))
                    params.set("arch", Json::stringV(n));
            }

            if (!debugRpc(*ds, "emuOpen", std::move(params), open, err)) {
                return rpcFail("debug_start", err);
            }
        }
        debugNoteState(*ds, open);
        ds->lastUsed = ++s.debugClock;

        std::string out = "debug session " + ds->id + " open" +
                          (wantNative ? " (native)" : "") + "\n";
        out += "  key:   " + elf + "\n";
        if (const Json* be = open.find("backend"))
            out += "  backend: " + debugRegText(*be) + "\n";
        if (const Json* pid = open.find("pid"))
            out += "  pid:   " + debugRegText(*pid) + "\n";
        if (const Json* ex = open.find("exe"))
            out += "  exe:   " + debugRegText(*ex) + "\n";
        if (const Json* ib = open.find("imageBase"))
            out += "  image: " + debugRegText(*ib) + "\n";
        if (const Json* a = open.find("arch"))
            out += "  arch:  " + debugRegText(*a) + "\n";
        if (const Json* e = open.find("entry"))
            out += "  entry: " + debugRegText(*e) + "\n";
        out += "  pc:    " + ds->pc + "\n";
        if (wantNative) {
            if (const Json* note = open.find("note"))
                out += "  note:  " + debugRegText(*note) + "\n";
        } else if (const Json* regs = open.find("regions")) {
            if (regs->type == Json::Type::Arr) {
                out += "  regions (" + std::to_string(regs->arr.size()) +
                       "):\n";
                for (const Json& r : regs->arr) {
                    const Json* b = r.find("base");
                    const Json* z = r.find("size");
                    out += "    ";
                    out += b && b->type == Json::Type::Str ? b->str : "?";
                    out += " + ";
                    if (z && z->type == Json::Type::Num) {
                        char buf[32];
                        std::snprintf(buf, sizeof(buf), "0x%llx",
                                      static_cast<unsigned long long>(
                                          z->number));
                        out += buf;
                    } else {
                        out += "?";
                    }
                    out += '\n';
                }
            }
        }
        const std::string id = ds->id;
        s.debugSessions.emplace(id, std::move(ds));
        return debugTextResult(out, false);
    }

    if (name == "debug_stop" || name == "debug_list") {
        if (name == "debug_list") {
            if (s.debugSessions.empty()) {
                return debugTextResult("no debug sessions\n", false);
            }
            std::string out;
            for (const auto& [id, ds] : s.debugSessions) {
                out += id + ": elf=" + ds->elf;
                if (!ds->arch.empty()) out += " arch=" + ds->arch;
                if (!ds->pc.empty()) out += " pc=" + ds->pc;
                char buf[32];
                std::snprintf(buf, sizeof(buf), " steps=%.0f",
                              ds->steps);
                out += buf;
                out += ds->child->alive() ? "\n" : " (child dead)\n";
            }
            return debugTextResult(out, false);
        }
        std::string id;
        if (!argString(args, "session", id) || id.empty()) {
            errMsg = "missing or invalid argument: session";
            return Json{};
        }
        const auto it = s.debugSessions.find(id);
        if (it == s.debugSessions.end()) {
            errMsg = "unknown debug session: " + id;
            return Json{};
        }
        s.debugSessions.erase(it);   // ~RpcChild kills the --rpc child
        return debugTextResult("debug session " + id + " stopped\n",
                               false);
    }

    // All remaining debug tools require a live session.
    DebugSession* ds = debugFindSession(s, args, errMsg);
    if (!ds) return Json{};

    if (name == "debug_step") {
        long long n = 1;
        if (argInt(args, "count", n)) {
            if (n < 1 || n > 10000000) {
                errMsg = "debug_step: \"count\" must be 1..10000000";
                return Json{};
            }
        }
        Json params = Json::objectV();
        params.set("n", Json::numberV(static_cast<double>(n)));
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuStep", std::move(params), res, err)) {
            return rpcFail("debug_step", err);
        }
        debugNoteState(*ds, res);
        const std::string text = debugStatusText(
            "session " + ds->id + ": stepped", res);
        const Json* stop = res.find("stop");
        const bool bad = stop && stop->type == Json::Type::Str &&
                         (stop->str == "fault" ||
                          stop->str == "unsupported");
        return debugTextResult(text, bad);
    }

    if (name == "debug_step_over" || name == "debug_step_out") {
        const bool over = name == "debug_step_over";
        Json res;
        std::string err;
        if (!debugRpc(*ds, over ? "emuStepOver" : "emuStepOut",
                      Json::objectV(), res, err)) {
            return rpcFail(name, err);
        }
        debugNoteState(*ds, res);
        const std::string verb = over ? "step_over" : "step_out";
        std::string text = debugStatusText(
            "session " + ds->id + ": " + verb, res);
        const Json* stop = res.find("stop");
        const bool unsupported =
            stop && stop->type == Json::Type::Str &&
            stop->str == "unsupported";
        if (unsupported) {
            // rc=-4 from the daemon: name the missing capability and the
            // arches that do support it instead of a bare "unsupported".
            const std::string arch =
                ds->arch.empty() ? "unknown" : ds->arch;
            text += "capability: " + name + " is unsupported on " +
                    arch + " (";
            text += over
                        ? "real call-step-over requires rv32"
                        : "link-register step-out requires rv32, rv64 "
                          "or aarch64 (x86-64 has no link register)";
            text += ")\n";
            return debugTextResult(text, true);
        }
        const bool bad = stop && stop->type == Json::Type::Str &&
                         stop->str == "fault";
        return debugTextResult(text, bad);
    }

    if (name == "debug_continue") {
        uint64_t maxSteps = 10000000;
        std::string msTxt;
        if (argText(args, "max_steps", msTxt) && !msTxt.empty()) {
            if (!parseAddrText(msTxt, maxSteps) || maxSteps == 0) {
                errMsg = "debug_continue: invalid \"max_steps\": " + msTxt;
                return Json{};
            }
            if (maxSteps > 10000000) maxSteps = 10000000;
        }
        std::string untilTxt;
        const bool hasUntil = argText(args, "until_address", untilTxt) &&
                              !untilTxt.empty();
        uint64_t until = 0;
        if (hasUntil && !parseAddrText(untilTxt, until)) {
            errMsg = "debug_continue: invalid \"until_address\": " +
                     untilTxt;
            return Json{};
        }

        if (!hasUntil) {
            // Fast path: the daemon loops natively until a terminal rc
            // or the absolute cumulative step cap.
            Json params = Json::objectV();
            params.set("maxSteps", Json::stringV(
                std::to_string(maxSteps)));
            Json res;
            std::string err;
            if (!debugRpc(*ds, "emuRun", std::move(params), res, err)) {
                return rpcFail("debug_continue", err);
            }
            debugNoteState(*ds, res);
            return debugTextResult(
                debugStatusText("session " + ds->id + ": continue", res),
                false);
        }

        // until_address: emuRun cannot stop at an address, so step one
        // instruction per RPC until pc == until (checked at instruction
        // boundaries — the insn AT `until` has not executed), a terminal
        // rc, the cap, or no forward progress.
        uint64_t pcNow = 0;
        parseAddrText(ds->pc, pcNow);
        if (pcNow == until) {
            return debugTextResult(
                "session " + ds->id + ": already at until_address " +
                    hex64(until) + " (pc=" + ds->pc + ", steps=" +
                    std::to_string(static_cast<uint64_t>(ds->steps)) +
                    ")\n",
                false);
        }
        const uint64_t untilCap =
            maxSteps > 1000000 ? 1000000 : maxSteps;   // RPC-per-insn bound
        std::string stopReason = "step_cap";
        Json last;
        uint64_t prevSteps = static_cast<uint64_t>(ds->steps);
        for (;;) {
            Json params = Json::objectV();
            params.set("n", Json::numberV(1));
            std::string err;
            if (!debugRpc(*ds, "emuStep", std::move(params), last, err)) {
                return rpcFail("debug_continue", err);
            }
            debugNoteState(*ds, last);
            const uint64_t steps =
                static_cast<uint64_t>(ds->steps);
            int rc = 0;
            if (const Json* r = last.find("rc"))
                if (r->type == Json::Type::Num) rc = static_cast<int>(r->number);
            uint64_t pc = 0;
            if (const Json* p = last.find("pc"))
                if (p->type == Json::Type::Str) parseAddrText(p->str, pc);
            if (rc != 0) {
                if (const Json* st = last.find("stop"))
                    if (st->type == Json::Type::Str) stopReason = st->str;
                else
                    stopReason = "halt";
                break;
            }
            if (pc == until) {
                stopReason = "address";
                break;
            }
            if (steps >= untilCap || steps == prevSteps) {
                stopReason = steps == prevSteps ? "stalled" : "step_cap";
                break;
            }
            prevSteps = steps;
        }
        const std::string prefix =
            "session " + ds->id + ": continue -> stop=" + stopReason +
            " until=" + hex64(until);
        return debugTextResult(debugStatusText(prefix, last), false);
    }

    if (name == "debug_read_mem") {
        std::string addrTxt;
        if (!argText(args, "address", addrTxt) || addrTxt.empty()) {
            errMsg = "missing or invalid argument: address";
            return Json{};
        }
        uint64_t addr = 0;
        if (!parseAddrText(addrTxt, addr)) {
            errMsg = "debug_read_mem: invalid \"address\": " + addrTxt;
            return Json{};
        }
        long long size = 64;
        if (argInt(args, "size", size)) {
            if (size < 1 || size > 1048576) {
                errMsg = "debug_read_mem: \"size\" must be 1..1048576";
                return Json{};
            }
        }
        Json params = Json::objectV();
        params.set("addr", Json::stringV(hex64(addr)));
        params.set("len", Json::numberV(static_cast<double>(size)));
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuMemRead", std::move(params), res, err)) {
            return rpcFail("debug_read_mem", err);
        }
        const Json* data = res.find("data");
        const std::string hex =
            (data && data->type == Json::Type::Str) ? data->str : "";
        std::string out = "session " + ds->id + ": mem[" + hex64(addr) +
                          ", " + std::to_string(size) + " bytes]\n";
        out += debugHexDump(addr, hex);
        return debugTextResult(out, false);
    }

    if (name == "debug_write_mem") {
        std::string addrTxt;
        if (!argText(args, "address", addrTxt) || addrTxt.empty()) {
            errMsg = "missing or invalid argument: address";
            return Json{};
        }
        uint64_t addr = 0;
        if (!parseAddrText(addrTxt, addr)) {
            errMsg = "debug_write_mem: invalid \"address\": " + addrTxt;
            return Json{};
        }
        Json params = Json::objectV();
        params.set("addr", Json::stringV(hex64(addr)));
        std::string dataHex;
        if (argString(args, "data", dataHex) && !dataHex.empty()) {
            if (dataHex.size() % 2 != 0) {
                errMsg = "debug_write_mem: \"data\" must be even-length hex";
                return Json{};
            }
            for (const char c : dataHex) {
                const bool ok = (c >= '0' && c <= '9') ||
                                (c >= 'a' && c <= 'f') ||
                                (c >= 'A' && c <= 'F');
                if (!ok) {
                    errMsg = "debug_write_mem: \"data\" must be hex";
                    return Json{};
                }
            }
            params.set("data", Json::stringV(dataHex));
        } else {
            std::string valTxt;
            if (!argText(args, "value", valTxt) || valTxt.empty()) {
                errMsg = "debug_write_mem: requires \"data\" (hex) or "
                         "\"value\"";
                return Json{};
            }
            long long sz = 8;
            if (argInt(args, "size", sz)) {
                if (sz < 1 || sz > 8) {
                    errMsg = "debug_write_mem: \"size\" must be 1..8";
                    return Json{};
                }
            }
            params.set("value", Json::stringV(valTxt));
            params.set("size", Json::numberV(static_cast<double>(sz)));
        }
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuMemWrite", std::move(params), res, err)) {
            return rpcFail("debug_write_mem", err);
        }
        double written = 0;
        if (const Json* w = res.find("written"))
            if (w->type == Json::Type::Num) written = w->number;
        return debugTextResult(
            "session " + ds->id + ": wrote " +
                std::to_string(static_cast<uint64_t>(written)) +
                " bytes at " + hex64(addr) + "\n",
            false);
    }

    if (name == "debug_read_reg") {
        Json params = Json::objectV();
        std::string regName;
        const bool one = argString(args, "reg", regName) &&
                         !regName.empty();
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuRegs", std::move(params), res, err)) {
            return rpcFail("debug_read_reg", err);
        }
        debugNoteState(*ds, res);
        const Json* regs = res.find("regs");
        if (!regs || regs->type != Json::Type::Obj) {
            return debugTextResult(
                "session " + ds->id + ": emuRegs returned no regs\n",
                true);
        }
        if (one) {
            for (const auto& [k, v] : regs->obj) {
                if (k == regName) {
                    return debugTextResult(
                        "session " + ds->id + ": " + k + " = " +
                            debugRegText(v) + "\n",
                        false);
                }
            }
            std::string names;
            for (const auto& [k, v] : regs->obj) {
                (void)v;
                if (!names.empty()) names += ", ";
                names += k;
            }
            errMsg = "debug_read_reg: unknown register '" + regName +
                     "' (valid: " + names + ")";
            return Json{};
        }
        std::string out = "session " + ds->id + ": regs\n";
        out += "  arch=" + (ds->arch.empty() ? "?" : ds->arch);
        out += " pc=" + (ds->pc.empty() ? "?" : ds->pc);
        char buf[48];
        std::snprintf(buf, sizeof(buf), " steps=%.0f\n", ds->steps);
        out += buf;
        for (const auto& [k, v] : regs->obj) {
            out += "  " + k + " = " + debugRegText(v) + "\n";
        }
        return debugTextResult(out, false);
    }

    if (name == "debug_reset") {
        Json params = Json::objectV();
        std::string entryTxt;
        if (argText(args, "entry", entryTxt) && !entryTxt.empty()) {
            uint64_t e = 0;
            if (!parseAddrText(entryTxt, e)) {
                errMsg = "debug_reset: invalid \"entry\": " + entryTxt;
                return Json{};
            }
            params.set("entry", Json::stringV(hex64(e)));
        }
        if (const Json* emuArgs = member(args, "args")) {
            if (emuArgs->type != Json::Type::Arr) {
                errMsg = "debug_reset: \"args\" must be an array";
                return Json{};
            }
            params.set("args", *emuArgs);
        }
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuReset", std::move(params), res, err)) {
            return rpcFail("debug_reset", err);
        }
        debugNoteState(*ds, res);
        ds->steps = 0;   // reset re-primes the machine: steps restart
        return debugTextResult(
            debugStatusText("session " + ds->id + ": reset", res), false);
    }

    if (name == "debug_write_reg") {
        std::string regName;
        if (!argString(args, "reg", regName) || regName.empty()) {
            errMsg = "missing or invalid argument: reg";
            return Json{};
        }
        // Validate against the live emuRegs table (same source
        // debug_read_reg uses) so typos fail here with the valid names
        // instead of a bare daemon error.
        Json probe;
        std::string err;
        if (!debugRpc(*ds, "emuRegs", Json::objectV(), probe, err)) {
            return rpcFail("debug_write_reg", err);
        }
        const Json* regs = probe.find("regs");
        bool known = false;
        std::string names;
        if (regs && regs->type == Json::Type::Obj) {
            for (const auto& [k, v] : regs->obj) {
                (void)v;
                if (!names.empty()) names += ", ";
                names += k;
                if (k == regName) known = true;
            }
        }
        if (!known) {
            errMsg = "debug_write_reg: unknown register '" + regName +
                     "' (valid: " + names + ")";
            return Json{};
        }
        Json params = Json::objectV();
        params.set("reg", Json::stringV(regName));
        std::string dataHex;
        if (argString(args, "data", dataHex) && !dataHex.empty()) {
            // Raw little-endian register bytes (for >64-bit regs like
            // xmmN); the daemon enforces even length + width.
            params.set("data", Json::stringV(dataHex));
        } else {
            std::string valTxt;
            if (!argText(args, "value", valTxt) || valTxt.empty()) {
                errMsg = "debug_write_reg: requires \"value\" or \"data\"";
                return Json{};
            }
            params.set("value", Json::stringV(valTxt));
        }
        Json res;
        if (!debugRpc(*ds, "emuRegWrite", std::move(params), res, err)) {
            return rpcFail("debug_write_reg", err);
        }
        std::string out = "session " + ds->id + ": " + regName + " = ";
        if (const Json* v = res.find("value"))
            out += debugRegText(*v);
        else
            out += "?";
        out += '\n';
        return debugTextResult(out, false);
    }

    if (name == "debug_set_pc") {
        std::string addrTxt;
        if (!argText(args, "address", addrTxt) || addrTxt.empty()) {
            errMsg = "missing or invalid argument: address";
            return Json{};
        }
        uint64_t addr = 0;
        if (!parseAddrText(addrTxt, addr)) {
            errMsg = "debug_set_pc: invalid \"address\": " + addrTxt;
            return Json{};
        }
        Json params = Json::objectV();
        params.set("addr", Json::stringV(hex64(addr)));
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuSetPc", std::move(params), res, err)) {
            return rpcFail("debug_set_pc", err);
        }
        debugNoteState(*ds, res);
        return debugTextResult(
            debugStatusText("session " + ds->id + ": set_pc", res),
            false);
    }

    if (name == "debug_watch" || name == "debug_unwatch") {
        if (name == "debug_unwatch") {
            Json res;
            std::string err;
            if (!debugRpc(*ds, "emuUnwatch", Json::objectV(), res, err)) {
                return rpcFail("debug_unwatch", err);
            }
            return debugTextResult(
                "session " + ds->id + ": watchpoints cleared\n", false);
        }
        std::string addrTxt;
        if (!argText(args, "address", addrTxt) || addrTxt.empty()) {
            errMsg = "missing or invalid argument: address";
            return Json{};
        }
        uint64_t addr = 0;
        if (!parseAddrText(addrTxt, addr)) {
            errMsg = "debug_watch: invalid \"address\": " + addrTxt;
            return Json{};
        }
        Json params = Json::objectV();
        params.set("addr", Json::stringV(hex64(addr)));
        long long size = 4;
        if (argInt(args, "size", size)) {
            if (size < 1 || size > 16) {
                errMsg = "debug_watch: \"size\" must be 1..16";
                return Json{};
            }
            params.set("size", Json::numberV(static_cast<double>(size)));
        }
        std::string kind;
        if (argString(args, "kind", kind) && !kind.empty()) {
            if (kind != "write" && kind != "read" &&
                kind != "readwrite" && kind != "access" && kind != "rw") {
                errMsg = "debug_watch: \"kind\" must be "
                         "write|read|readwrite";
                return Json{};
            }
            params.set("kind", Json::stringV(kind));
        }
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuWatch", std::move(params), res, err)) {
            return rpcFail("debug_watch", err);
        }
        std::string out = "session " + ds->id + ": watch set at ";
        out += hex64(addr);
        if (const Json* w = res.find("watch")) {
            if (const Json* k = w->find("kind"))
                if (k->type == Json::Type::Str)
                    out += " (" + k->str + ")";
        }
        out += " — rv32 sessions only; hits stop step/continue with "
               "rc=-5\n";
        return debugTextResult(out, false);
    }

    if (name == "debug_break" || name == "debug_unbreak" ||
        name == "debug_breaks") {
        if (name == "debug_breaks") {
            Json res;
            std::string err;
            if (!debugRpc(*ds, "emuBreaks", Json::objectV(), res, err)) {
                return rpcFail("debug_breaks", err);
            }
            std::string out = "session " + ds->id + ": breakpoints";
            const Json* list = res.find("breakpoints");
            if (list && list->type == Json::Type::Arr &&
                !list->arr.empty()) {
                out += " (" + std::to_string(list->arr.size()) + ")";
                for (const Json& b : list->arr) {
                    out += " ";
                    out += debugRegText(b);
                }
            } else {
                out += ": none";
            }
            out += '\n';
            return debugTextResult(out, false);
        }
        if (name == "debug_break") {
            std::string addrTxt;
            if (!argText(args, "address", addrTxt) || addrTxt.empty()) {
                errMsg = "missing or invalid argument: address";
                return Json{};
            }
            uint64_t addr = 0;
            if (!parseAddrText(addrTxt, addr)) {
                errMsg = "debug_break: invalid \"address\": " + addrTxt;
                return Json{};
            }
            Json params = Json::objectV();
            params.set("addr", Json::stringV(hex64(addr)));
            Json res;
            std::string err;
            if (!debugRpc(*ds, "emuBreak", std::move(params), res, err)) {
                return rpcFail("debug_break", err);
            }
            std::string out = "session " + ds->id + ": breakpoint set at " +
                              hex64(addr) +
                              " — stops debug_step/debug_step_out/"
                              "debug_continue "
                              "(rc=-6) when pc reaches it\n";
            return debugTextResult(out, false);
        }
        // debug_unbreak: "address" removes one; omitted clears all.
        Json params = Json::objectV();
        std::string addrTxt;
        const bool one = argText(args, "address", addrTxt) &&
                         !addrTxt.empty();
        if (one) {
            uint64_t addr = 0;
            if (!parseAddrText(addrTxt, addr)) {
                errMsg = "debug_unbreak: invalid \"address\": " + addrTxt;
                return Json{};
            }
            params.set("addr", Json::stringV(hex64(addr)));
        }
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuUnbreak", std::move(params), res, err)) {
            return rpcFail("debug_unbreak", err);
        }
        double removed = 0;
        if (const Json* rm = res.find("removed"))
            if (rm->type == Json::Type::Num) removed = rm->number;
        std::string out = "session " + ds->id + ": removed " +
                          std::to_string(static_cast<uint64_t>(removed)) +
                          (one ? " breakpoint\n" : " breakpoint(s)\n");
        return debugTextResult(out, false);
    }

    if (name == "debug_rewind" || name == "debug_rewind_to") {
        Json params = Json::objectV();
        std::string method;
        if (name == "debug_rewind") {
            method = "emuRewind";
            long long steps = 1;
            if (argInt(args, "steps", steps)) {
                if (steps < 1 || steps > 10000000) {
                    errMsg = "debug_rewind: \"steps\" must be 1..10000000";
                    return Json{};
                }
            }
            params.set("steps", Json::numberV(static_cast<double>(steps)));
        } else {
            method = "emuRewindTo";
            std::string addrTxt;
            if (!argText(args, "address", addrTxt) || addrTxt.empty()) {
                errMsg = "missing or invalid argument: address";
                return Json{};
            }
            uint64_t addr = 0;
            if (!parseAddrText(addrTxt, addr)) {
                errMsg = "debug_rewind_to: invalid \"address\": " +
                         addrTxt;
                return Json{};
            }
            params.set("pc", Json::stringV(hex64(addr)));
        }
        Json res;
        std::string err;
        if (!debugRpc(*ds, method, std::move(params), res, err)) {
            return rpcFail(name, err);
        }
        debugNoteState(*ds, res);
        return debugTextResult(
            debugStatusText("session " + ds->id + ": " + name, res),
            false);
    }

    if (name == "debug_threads") {
        // emuThreads: real OS thread list on native (emuOpenNative)
        // sessions; the emu backend honestly reports count=1.
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuThreads", Json::objectV(), res, err)) {
            return rpcFail("debug_threads", err);
        }
        std::string out = "session " + ds->id + ": threads";
        if (const Json* c = res.find("count"))
            if (c->type == Json::Type::Num)
                out += " (count=" +
                       std::to_string(static_cast<uint64_t>(c->number)) +
                       ")";
        out += "\n";
        if (const Json* os = res.find("osThreads"))
            if (os->type == Json::Type::Num)
                out += "  osThreads=" +
                       std::to_string(
                           static_cast<uint64_t>(os->number)) + "\n";
        const Json* list = res.find("threads");
        if (list && list->type == Json::Type::Arr) {
            for (const Json& t : list->arr) {
                out += "  tid=";
                if (const Json* tid = t.find("tid"))
                    out += tid->type == Json::Type::Num
                               ? std::to_string(
                                     static_cast<uint64_t>(tid->number))
                               : debugRegText(*tid);
                if (const Json* pc = t.find("pc"))
                    out += " pc=" + debugRegText(*pc);
                if (const Json* sp = t.find("sp"))
                    out += " sp=" + debugRegText(*sp);
                if (const Json* st = t.find("stopped"))
                    if (st->type == Json::Type::Bool)
                        out += st->boolean ? " stopped" : " running";
                if (const Json* cu = t.find("current"))
                    if (cu->type == Json::Type::Bool && cu->boolean)
                        out += " current";
                out += "\n";
            }
        }
        if (const Json* note = res.find("note"))
            if (note->type == Json::Type::Str)
                out += "note: " + note->str + "\n";
        return debugTextResult(out, false);
    }

    if (name == "debug_stack") {
        // emuStack: call-stack unwind — native (emuOpenNative)
        // sessions only; the daemon rejects emu sessions with
        // "only supported on native sessions", surfaced as isError.
        Json params = Json::objectV();
        std::string tidTxt;
        if (argText(args, "tid", tidTxt) && !tidTxt.empty())
            params.set("tid", Json::stringV(tidTxt));
        long long maxFrames = -1;
        if (argInt(args, "max_frames", maxFrames) && maxFrames > 0)
            params.set("maxFrames",
                       Json::numberV(static_cast<double>(maxFrames)));
        Json res;
        std::string err;
        if (!debugRpc(*ds, "emuStack", std::move(params), res, err)) {
            return rpcFail("debug_stack", err);
        }
        std::string out = "session " + ds->id + ": stack";
        if (const Json* c = res.find("count"))
            if (c->type == Json::Type::Num)
                out += " (" +
                       std::to_string(static_cast<uint64_t>(c->number)) +
                       " frames)";
        if (const Json* tid = res.find("tid"))
            if (tid->type == Json::Type::Num)
                out += " tid=" +
                       std::to_string(static_cast<uint64_t>(tid->number));
        out += "\n";
        const Json* frames = res.find("frames");
        if (frames && frames->type == Json::Type::Arr) {
            size_t idx = 0;
            for (const Json& f : frames->arr) {
                out += "  #" + std::to_string(idx++) + " ";
                if (const Json* fn = f.find("function"))
                    if (fn->type == Json::Type::Str && !fn->str.empty()) {
                        out += fn->str;
                        if (const Json* off = f.find("offset"))
                            if (off->type == Json::Type::Num)
                                out += "+0x" +
                                       ([&] {
                                           char b[32];
                                           std::snprintf(
                                               b, sizeof(b), "%llx",
                                               static_cast<
                                                   unsigned long long>(
                                                   off->number));
                                           return std::string(b);
                                       })();
                        out += " ";
                    }
                if (const Json* pc = f.find("pc"))
                    out += "pc=" + debugRegText(*pc) + " ";
                if (const Json* sp = f.find("sp"))
                    out += "sp=" + debugRegText(*sp);
                if (const Json* mod = f.find("module"))
                    if (mod->type == Json::Type::Str && !mod->str.empty())
                        out += " [" + mod->str + "]";
                out += "\n";
            }
        }
        if (const Json* note = res.find("note"))
            if (note->type == Json::Type::Str)
                out += "note: " + note->str + "\n";
        return debugTextResult(out, false);
    }

    errMsg = "unknown tool: " + name;
    return Json{};
}

// ---------------------------------------------------------------------------
// gui_* tools: client for the re-gui --gui-bridge JSON-lines server
// ---------------------------------------------------------------------------
//
// Wire protocol (mirrors apps/re-gui/src/GuiBridge.cpp): one request
// {"id":N,"op":"<op>","args":{...}} per '\n'-terminated line; one reply
// {"id":N,"ok":true,"result":{...}} or {"id":N,"ok":false,"error":".."}.
// Ops are curated WorkspaceController calls — see the gui_* tool
// schemas in toolsList() for the surface.

#ifdef _WIN32
bool guiWsaInit() {
    static const bool ok = [] {
        WSADATA wsa;
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    return ok;
}

void guiDisconnect(GuiSession& g) {
    if (g.sock != kGuiSockInvalid) {
        closesocket(g.sock);
        g.sock = kGuiSockInvalid;
    }
    g.buf.clear();
    g.lastError.clear();
}

// Non-blocking connect with a 5s select timeout, then back to blocking
// mode with a 300s recv timeout (single-function decompiles can be
// slow; the MCP call is synchronous anyway).
bool guiConnect(GuiSession& g, const std::string& host, uint16_t port,
                std::string& err) {
    guiDisconnect(g);
    if (!guiWsaInit()) {
        err = "WSAStartup failed";
        return false;
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;   // bridge binds IPv4 loopback only
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const std::string portStr = std::to_string(port);
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 ||
        res == nullptr) {
        err = "cannot resolve host: " + host;
        return false;
    }
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        err = "socket() failed: " + std::to_string(WSAGetLastError());
        return false;
    }
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    const int rc = connect(s, res->ai_addr,
                           static_cast<int>(res->ai_addrlen));
    freeaddrinfo(res);
    if (rc == SOCKET_ERROR) {
        const int werr = WSAGetLastError();
        if (werr != WSAEWOULDBLOCK && werr != WSAEINPROGRESS) {
            closesocket(s);
            err = "connect failed: " + std::to_string(werr);
            return false;
        }
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(s, &wf);
        timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        const int sel = select(0, nullptr, &wf, nullptr, &tv);
        if (sel <= 0) {
            closesocket(s);
            err = sel == 0 ? "connect timed out (5s)"
                           : "connect select failed: " +
                                 std::to_string(WSAGetLastError());
            return false;
        }
        int soerr = 0;
        int slen = sizeof(soerr);
        getsockopt(s, SOL_SOCKET, SO_ERROR,
                   reinterpret_cast<char*>(&soerr), &slen);
        if (soerr != 0) {
            closesocket(s);
            err = "connect failed: " + std::to_string(soerr) +
                  " (is re-gui running with --gui-bridge " +
                  std::to_string(port) + "?)";
            return false;
        }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    const DWORD rcvMs = 300000;  // 5 min: big-function decompiles
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvMs), sizeof(rcvMs));
    g.sock = s;
    g.buf.clear();
    g.lastError.clear();
    return true;
}

bool guiSockSendAll(GuiSession& g, const char* data, size_t n) {
    while (n > 0) {
        const int w = send(g.sock, data, static_cast<int>(n), 0);
        if (w <= 0) return false;
        data += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

bool guiSockReadLine(GuiSession& g, std::string& line) {
    for (;;) {
        const size_t nl = g.buf.find('\n');
        if (nl != std::string::npos) {
            line.assign(g.buf, 0, nl);
            g.buf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        if (g.buf.size() > (size_t{16} << 20)) return false;
        char tmp[8192];
        const int got = recv(g.sock, tmp, sizeof(tmp), 0);
        if (got <= 0) return false;
        g.buf.append(tmp, static_cast<size_t>(got));
    }
}
#else  // POSIX: same protocol over BSD sockets

bool guiWsaInit() { return true; }  // no WSAStartup needed

void guiDisconnect(GuiSession& g) {
    if (g.sock != kGuiSockInvalid) {
        ::close(g.sock);
        g.sock = kGuiSockInvalid;
    }
    g.buf.clear();
    g.lastError.clear();
}

// Non-blocking connect with a 5s select timeout, then back to blocking
// mode with a 300s recv timeout — mirrors the Windows path above.
bool guiConnect(GuiSession& g, const std::string& host, uint16_t port,
                std::string& err) {
    guiDisconnect(g);
    addrinfo hints{};
    hints.ai_family = AF_INET;   // bridge binds IPv4 loopback only
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const std::string portStr = std::to_string(port);
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 ||
        res == nullptr) {
        err = "cannot resolve host: " + host;
        return false;
    }
    const int s = socket(res->ai_family, res->ai_socktype,
                         res->ai_protocol);
    if (s < 0) {
        freeaddrinfo(res);
        err = "socket() failed: " + std::string(std::strerror(errno));
        return false;
    }
    const int flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
    const int rc = connect(s, res->ai_addr,
                           static_cast<socklen_t>(res->ai_addrlen));
    freeaddrinfo(res);
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            ::close(s);
            err = "connect failed: " + std::string(std::strerror(errno));
            return false;
        }
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(s, &wf);
        timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        const int sel = select(s + 1, nullptr, &wf, nullptr, &tv);
        if (sel <= 0) {
            ::close(s);
            err = sel == 0 ? "connect timed out (5s)"
                           : "connect select failed";
            return false;
        }
        int soerr = 0;
        socklen_t slen = sizeof(soerr);
        getsockopt(s, SOL_SOCKET, SO_ERROR,
                   reinterpret_cast<void*>(&soerr), &slen);
        if (soerr != 0) {
            ::close(s);
            err = "connect failed: " + std::to_string(soerr) +
                  " (is re-gui running with --gui-bridge " +
                  std::to_string(port) + "?)";
            return false;
        }
    }
    fcntl(s, F_SETFL, flags);  // restore blocking mode
    const timeval rcv{300, 0};  // 5 min: big-function decompiles
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));
    g.sock = s;
    g.buf.clear();
    g.lastError.clear();
    return true;
}

bool guiSockSendAll(GuiSession& g, const char* data, size_t n) {
    while (n > 0) {
        const ssize_t w = send(g.sock, data, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        data += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

bool guiSockReadLine(GuiSession& g, std::string& line) {
    for (;;) {
        const size_t nl = g.buf.find('\n');
        if (nl != std::string::npos) {
            line.assign(g.buf, 0, nl);
            g.buf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        if (g.buf.size() > (size_t{16} << 20)) return false;
        char tmp[8192];
        const ssize_t got = recv(g.sock, tmp, sizeof(tmp), 0);
        if (got == 0) return false;
        if (got < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        g.buf.append(tmp, static_cast<size_t>(got));
    }
}
#endif

// Sends one op and reads the single response line. Returns true with
// `resp` = the full response object on transport success; `ok` receives
// the bridge's ok flag and `err` the bridge error text (or transport
// error). Transport failures disconnect the session.
bool guiRoundTrip(GuiSession& g, const std::string& op,
                  const Json& args, Json& resp, bool& ok,
                  std::string& err) {
    ok = false;
    Json req = Json::objectV();
    req.set("id", Json::numberV(static_cast<double>(g.nextId++)));
    req.set("op", Json::stringV(op));
    req.set("args", args);
    std::string line = jsonDump(req);
    line += '\n';
    std::string rline;  // filled by guiSockReadLine
    if (g.sock == kGuiSockInvalid) {
        err = "not connected";
        return false;
    }
    if (!guiSockSendAll(g, line.data(), line.size())) {
        guiDisconnect(g);
        err = "send failed (connection lost)";
        g.lastError = err;
        return false;
    }
    if (!guiSockReadLine(g, rline)) {
        guiDisconnect(g);
        err = "recv failed/timeout (connection lost)";
        g.lastError = err;
        return false;
    }
    if (!JsonParser::parse(rline, resp) || resp.type != Json::Type::Obj) {
        err = "bridge sent a malformed frame: " + rline.substr(0, 120);
        g.lastError = err;
        return false;
    }
    if (const Json* e = resp.find("error")) {
        // Envelope-level failure (parse/unknown op/bridge-side error):
        // still a well-formed response — surface the text, ok stays
        // false so callers take their normal error path.
        if (e->type == Json::Type::Str) err = e->str;
        else {
            const Json* m = e->find("message");
            err = (m && m->type == Json::Type::Str) ? m->str
                                                    : "bridge error";
        }
        return true;
    }
    const Json* okv = resp.find("ok");
    ok = okv && okv->type == Json::Type::Bool && okv->boolean;
    if (ok) {
        const Json* res = resp.find("result");
        if (res) {
            // Copy through a temp: `res` points INTO resp, so a direct
            // `resp = *res` would be a self-referential copy (the map
            // assignment can destroy the source element mid-copy).
            const Json payload = *res;
            resp = payload;
        }
    } else {
        const Json* e = resp.find("error");
        if (e && e->type == Json::Type::Str) err = e->str;
        else err = "bridge op failed";
    }
    return true;
}

// Small Json field readers for result formatting.
std::string jfStr(const Json& j, const char* key,
                  const std::string& fallback = "") {
    const Json* v = j.find(key);
    return (v && v->type == Json::Type::Str) ? v->str : fallback;
}
double jfNum(const Json& j, const char* key, double fallback = 0) {
    const Json* v = j.find(key);
    return (v && v->type == Json::Type::Num) ? v->number : fallback;
}
bool jfBool(const Json& j, const char* key, bool fallback = false) {
    const Json* v = j.find(key);
    return (v && v->type == Json::Type::Bool) ? v->boolean : fallback;
}
const Json* jfArr(const Json& j, const char* key) {
    const Json* v = j.find(key);
    return (v && v->type == Json::Type::Arr) ? v : nullptr;
}

std::string guiAddrText(const Json& j, const char* key) {
    // Bridge emits addresses as "0x.." strings; tolerate numbers too.
    const Json* v = j.find(key);
    if (!v) return "?";
    if (v->type == Json::Type::Str) return v->str;
    if (v->type == Json::Type::Num) return hex64(
        static_cast<uint64_t>(v->number));
    return "?";
}

// Formats a bridge result payload as MCP tool-result text.
std::string guiFormatResult(const std::string& op, const Json& res) {
    std::string out;
    if (op == "decompile") {
        out = jfStr(res, "text");
        const std::string nm = jfStr(res, "name");
        if (!nm.empty()) out = "/* " + nm + " */\n" + out;
        return out;
    }
    if (op == "functions" || op == "objects" || op == "strings" ||
        op == "entropy" || op == "comments" || op == "findings" ||
        op == "search" || op == "hits") {
        // Bare-array results (functions/objects/strings/entropy) or
        // object-wrapped lists (comments/findings/search).
        const Json* arr = nullptr;
        std::string key;
        if (res.type == Json::Type::Arr) {
            arr = &res;
        } else {
            for (const char* k : {"comments", "findings", "hits"}) {
                if ((arr = jfArr(res, k)) != nullptr) {
                    key = k;
                    break;
                }
            }
        }
        if (!arr) return jsonDump(res) + "\n";
        if (!key.empty()) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%s (%zu):\n",
                          key.c_str(), arr->arr.size());
            out = buf;
        }
        size_t shown = 0;
        for (const Json& item : arr->arr) {
            if (op == "functions" || op == "objects") {
                out += guiAddrText(item, "addr") + "  " +
                       jfStr(item, "name") + "  size=" +
                       std::to_string(
                           static_cast<uint64_t>(jfNum(item, "size"))) +
                       "\n";
            } else if (op == "strings") {
                out += guiAddrText(item, "addr") + "  \"" +
                       jfStr(item, "text") + "\"\n";
            } else if (op == "entropy") {
                out += guiAddrText(item, "start") + "-" +
                       guiAddrText(item, "end") + "  " +
                       jfStr(item, "section") + "  H=" +
                       std::to_string(jfNum(item, "meanEntropy")) +
                       (jfBool(item, "executable") ? "  x" : "") + "\n";
            } else if (op == "comments") {
                out += guiAddrText(item, "addr") + "  [" +
                       jfStr(item, "kind") + "] " +
                       jfStr(item, "text") + "\n";
            } else if (op == "findings") {
                out += guiAddrText(item, "addr") + "  [" +
                       jfStr(item, "ruleId") + "] " +
                       jfStr(item, "level") + ": " +
                       jfStr(item, "message") +
                       (jfStr(item, "function").empty()
                            ? ""
                            : "  (" + jfStr(item, "function") + ")") +
                       "\n";
            } else {  // search hits
                out += jfStr(item, "kind") + "  " +
                       guiAddrText(item, "addr") + "  " +
                       jfStr(item, "name") +
                       (jfStr(item, "text").empty()
                            ? ""
                            : "  \"" + jfStr(item, "text") + "\"") +
                       "\n";
            }
            if (++shown >= 2000) {
                out += "... (truncated at 2000 rows)\n";
                break;
            }
        }
        if (op == "search") {
            out = "search \"" + jfStr(res, "pattern") + "\": " +
                  std::to_string(
                      static_cast<size_t>(jfNum(res, "count"))) +
                  " hit(s)" +
                  (jfBool(res, "truncated") ? " (truncated)" : "") + "\n" +
                  out;
        }
        return out;
    }
    if (op == "status") {
        out = "re-gui bridge status\n";
        for (const char* k :
             {"protocol", "image", "hasImage", "entryPoint",
              "functionCount", "stringCount", "objectCount",
              "analysisReady", "analysisRunning", "mutableSymbols"}) {
            const Json* v = res.find(k);
            if (!v) continue;
            out += "  ";
            out += k;
            out += " = ";
            if (v->type == Json::Type::Str) out += v->str;
            else if (v->type == Json::Type::Bool)
                out += v->boolean ? "true" : "false";
            else if (v->type == Json::Type::Num) {
                char buf[40];
                std::snprintf(buf, sizeof(buf), "%.0f", v->number);
                out += buf;
            }
            out += "\n";
        }
        return out;
    }
    if (op == "disasm") {
        const Json* lines = jfArr(res, "lines");
        if (!lines) return jsonDump(res) + "\n";
        out = "disasm " + guiAddrText(res, "address") + ": " +
              std::to_string(lines->arr.size()) + " line(s)\n";
        for (const Json& l : lines->arr) {
            out += "  " + guiAddrText(l, "addr") + "  " +
                   jfStr(l, "bytes") + "  " + jfStr(l, "text") + "\n";
            if (out.size() > 200000) {
                out += "  ... (truncated)\n";
                break;
            }
        }
        return out;
    }
    if (op == "cfg") {
        out = "cfg " + jfStr(res, "name") + " entry=" +
              guiAddrText(res, "entry") +
              (jfBool(res, "ok") ? "" : "  FAILED") + "\n";
        const std::string gerr = jfStr(res, "error");
        if (!gerr.empty()) out += "  error: " + gerr + "\n";
        const Json* blocks = jfArr(res, "blocks");
        const Json* edges = jfArr(res, "edges");
        if (blocks) {
            out += "blocks (" + std::to_string(blocks->arr.size()) +
                   "):\n";
            for (const Json& b : blocks->arr) {
                out += "  [" + std::to_string(
                           static_cast<int>(jfNum(b, "insnCount"))) +
                       "] " + guiAddrText(b, "start") + "-" +
                       guiAddrText(b, "end") + "  " +
                       jfStr(b, "term") +
                       (jfBool(b, "external") ? "  (external)" : "") +
                       "\n";
            }
        }
        if (edges) {
            out += "edges (" + std::to_string(edges->arr.size()) +
                   "):\n";
            for (const Json& e : edges->arr) {
                out += "  " + std::to_string(
                           static_cast<int>(jfNum(e, "from"))) +
                       " -> " +
                       std::to_string(static_cast<int>(jfNum(e, "to"))) +
                       "  " + jfStr(e, "kind") + "  " + jfStr(e, "label") +
                       "\n";
            }
        }
        return out;
    }
    if (op == "xrefs") {
        out = "xrefs for " + guiAddrText(res, "address") + " (" +
              jfStr(res, "name") + "):\n";
        const Json* rows = jfArr(res, "rows");
        if (!rows || rows->arr.empty()) {
            out += "  (none)\n";
            return out;
        }
        for (const Json& x : rows->arr) {
            // caller rows: the producing site is `from`; callee rows:
            // the target is `to` (mirrors XrefsDock's jumpTo choice).
            const std::string side =
                jfStr(x, "direction") == "caller" ? jfStr(x, "fromText")
                                                 : jfStr(x, "toText");
            out += "  " + jfStr(x, "direction") + "  " +
                   jfStr(x, "kind") + "  " + guiAddrText(x, "from") +
                   " -> " + guiAddrText(x, "to") + "  (" + side +
                   ")\n";
        }
        return out;
    }
    if (op == "read_bytes") {
        const std::string hex = jfStr(res, "hex");
        out = guiAddrText(res, "address") + "  " +
              std::to_string(static_cast<uint64_t>(jfNum(res, "size"))) +
              " byte(s)\n";
        // Cap the echoed hex — read_bytes allows up to 1 MiB.
        const size_t maxHex = 8192;
        out += hex.substr(0, maxHex);
        if (hex.size() > maxHex)
            out += "\n... (" + std::to_string(hex.size() - maxHex) +
                   " more hex chars truncated)";
        out += "\n";
        return out;
    }
    if (op == "rename") {
        return "renamed " + guiAddrText(res, "address") + " -> " +
               jfStr(res, "name") +
               (jfBool(res, "mutableSymbols")
                    ? " (symbol table)\n"
                    : " (session override — decompile text keeps the "
                      "file spelling)\n");
    }
    if (op == "type_override" || op == "signature") {
        out = guiAddrText(res, "address") + "  " + jfStr(res, "name") +
              "\n  signature: " +
              (jfStr(res, "signature").empty()
                   ? std::string("(none)")
                   : jfStr(res, "signature")) +
              "\n";
        return out;
    }
    if (op == "add_comment") {
        return "comment [" + jfStr(res, "kind") + "] @ " +
               guiAddrText(res, "address") + ": " +
               jfStr(res, "text") + "\n";
    }
    // Fallback: compact JSON dump for any op without a formatter.
    return jsonDump(res) + "\n";
}

// Runs a gui_* tool. Protocol-level problems (bad args) set errMsg for
// a JSON-RPC -32602; bridge/op failures return an isError tool result.
Json guiCallTool(McpSession& s, const std::string& name, const Json& args,
                 std::string& errMsg) {
    GuiSession& g = s.gui;

    auto text = [](const std::string& t, bool isErr) {
        return debugTextResult(t, isErr);
    };

    if (name == "gui_connect") {
        std::string host;
        if (!argString(args, "host", host) || host.empty())
            host = "127.0.0.1";
        long long port = 0;
        std::string portStr;
        if (argInt(args, "port", port)) {
            portStr = std::to_string(port);
        } else if (argString(args, "port", portStr)) {
            port = std::strtoll(portStr.c_str(), nullptr, 0);
        }
        if (port < 1 || port > 65535) {
            errMsg = "gui_connect: \"port\" must be 1..65535";
            return Json{};
        }
        std::string err;
        if (!guiConnect(g, host, static_cast<uint16_t>(port), err)) {
            return text("gui_connect: " + err, true);
        }
        g.host = host;
        g.port = static_cast<uint16_t>(port);
        g.endpoint = host + ":" + std::to_string(port);
        g.endpointSet = true;
        // Verify the peer speaks the bridge protocol.
        Json resp;
        bool ok = false;
        std::string oerr;
        if (!guiRoundTrip(g, "ping", Json::objectV(), resp, ok, oerr) ||
            !ok) {
            guiDisconnect(g);
            return text("gui_connect: connected to " + g.endpoint +
                            " but ping failed: " + oerr,
                        true);
        }
        return text("connected to re-gui bridge at " + g.endpoint +
                        " (loopback JSON-lines, gui-bridge/1)\n",
                    false);
    }

    if (name == "gui_disconnect") {
        guiDisconnect(g);
        g.endpointSet = false;
        g.host.clear();
        g.port = 0;
        g.endpoint.clear();
        return text("gui bridge disconnected\n", false);
    }

    if (name == "gui_status") {
        const bool connected = g.sock != kGuiSockInvalid;
        if (!connected) {
            return text(g.endpointSet
                            ? "gui bridge: not connected (endpoint " +
                                  g.endpoint +
                                  "; will auto-reconnect on next gui_* "
                                  "call)\n"
                            : "gui bridge: not connected — call "
                              "gui_connect {\"host\",\"port\"} first\n",
                        false);
        }
        Json resp;
        bool ok = false;
        std::string err;
        if (!guiRoundTrip(g, "status", Json::objectV(), resp, ok, err) ||
            !ok) {
            return text("gui_status: " + err, true);
        }
        return text("connected: " + g.endpoint + "\n" +
                        guiFormatResult("status", resp),
                    false);
    }

    // All remaining gui_* tools forward one bridge op. Auto-reconnect
    // once when an endpoint is known (GUI restart on the same port).
    if (g.sock == kGuiSockInvalid) {
        if (!g.endpointSet) {
            return text("gui: not connected — call gui_connect "
                        "{\"host\",\"port\"} first\n",
                        true);
        }
        std::string err;
        if (!guiConnect(g, g.host, g.port, err)) {
            return text("gui: reconnect to " + g.endpoint +
                            " failed: " + err + "\n",
                        true);
        }
    }

    // Map tool name -> bridge op. Args are forwarded VERBATIM (the
    // whole arguments object): the bridge ignores keys it does not
    // know, and copying Json preserves numRaw so >2^53 addresses
    // round-trip exactly.
    static const std::map<std::string, std::string> kToolOps = {
        {"gui_functions", "functions"},
        {"gui_strings", "strings"},
        {"gui_objects", "objects"},
        {"gui_entropy", "entropy"},
        {"gui_decompile", "decompile"},
        {"gui_disasm", "disasm"},
        {"gui_cfg", "cfg"},
        {"gui_xrefs", "xrefs"},
        {"gui_read_bytes", "read_bytes"},
        {"gui_rename", "rename"},
        {"gui_type_override", "type_override"},
        {"gui_signature", "signature"},
        {"gui_add_comment", "add_comment"},
        {"gui_comments", "comments"},
        {"gui_findings", "findings"},
        {"gui_search", "search"},
    };
    const auto it = kToolOps.find(name);
    if (it == kToolOps.end()) {
        errMsg = "unknown tool: " + name;
        return Json{};
    }
    const std::string op = it->second;
    const Json opArgs = args;

    // Client-side required-arg checks for the destructive/mutating ops
    // (the bridge validates too; failing fast gives a cleaner -32602).
    if (name == "gui_rename" &&
        (!member(args, "name") ||
         (member(args, "name")->type == Json::Type::Str &&
          member(args, "name")->str.empty()))) {
        errMsg = "gui_rename: missing or empty \"name\"";
        return Json{};
    }
    if (name == "gui_type_override" && !member(args, "signature")) {
        errMsg = "gui_type_override: missing \"signature\" "
                 "(pass \"\" to clear the override)";
        return Json{};
    }
    if (name == "gui_add_comment" && !member(args, "text")) {
        errMsg = "gui_add_comment: missing \"text\"";
        return Json{};
    }
    if (name == "gui_search" && !member(args, "pattern")) {
        errMsg = "gui_search: missing \"pattern\"";
        return Json{};
    }

    Json resp;
    bool ok = false;
    std::string err;
    if (!guiRoundTrip(g, op, opArgs, resp, ok, err)) {
        return text("gui " + op + ": " + err, true);
    }
    if (!ok) {
        return text("gui " + op + " failed: " + err, true);
    }
    return text(guiFormatResult(op, resp), false);
}

// ---------------------------------------------------------------------------
// collab_conflicts: read a .reops op-log sidecar in-process
// ---------------------------------------------------------------------------
//
// The collab sync engine (include/dc/collab.hpp) records every analyst
// edit as an Operation in an append-only log; ops that lost their
// conflict key carry conflicted=true. re-collab persists the log as a
// JSON-lines sidecar next to the .reproj ("x.reproj" -> "x.reops").
// This tool loads that file record-only (SyncEngine with no attached
// ReprojDb — loadLog never re-applies ops) and reports the conflicted
// losers plus, for each, the live winner on the same conflict key.
// "file" may name the .reops directly or the .reproj it sits beside.

Json collabConflicts(const Json& args, std::string& errMsg) {
    std::string file;
    if (!argString(args, "file", file) || file.empty()) {
        errMsg = "missing or invalid argument: file";
        return Json{};
    }
    std::string path = file;
    if (path.size() < 6 ||
        path.compare(path.size() - 6, 6, ".reops") != 0) {
        path = SyncEngine::sidecarPathFor(path);
    }

    SyncEngine eng("mcp", nullptr);   // record-only: no db to apply to
    auto loaded = eng.loadLog(path);
    if (!loaded) {
        return debugTextResult("collab_conflicts: " + path + ": " +
                                   loaded.error,
                               true);
    }

    size_t total = 0;
    size_t conflicted = 0;
    std::string out = "op log " + path + ": " +
                      std::to_string(*loaded) + " ops\n";
    for (const auto& [seq, op] : eng.log().ops()) {
        ++total;
        if (!op.conflicted) continue;
        ++conflicted;
        out += "  conflicted seq=" + std::to_string(seq) +
               " kind=" +
               (opKindName(op.kind) ? opKindName(op.kind) : "?") +
               " author=" + op.authorId +
               " addr=" + hex64(op.addr) +
               " lamport=" + std::to_string(op.lamport);
        if (!op.str.empty()) out += " str=\"" + op.str + "\"";
        if (op.len != 0)
            out += " len=" + std::to_string(op.len);
        const Operation* win =
            eng.log().liveForKey(conflictKeyOf(op));
        if (win && win->seq != seq) {
            out += "  -> live winner: opId=" + win->opId +
                   " author=" + win->authorId +
                   " lamport=" + std::to_string(win->lamport);
        }
        out += "\n";
    }
    out += "summary: " + std::to_string(total) + " ops, " +
           std::to_string(conflicted) + " conflicted, " +
           std::to_string(total - conflicted) + " live\n";
    if (conflicted == 0)
        out += "no conflicted ops — every op won its conflict key\n";
    return debugTextResult(out, false);
}

bool parseU64Arg(const Json& args, const char* key, uint64_t& out) {
    const Json* v = member(args, key);
    if (!v) return false;
    if (v->type == Json::Type::Num) {
        if (!std::isfinite(v->number) || v->number < 0.0) return false;
        out = static_cast<uint64_t>(v->number);
        return true;
    }
    if (v->type == Json::Type::Str && !v->str.empty()) {
        char* end = nullptr;
        errno = 0;
        const unsigned long long val = std::strtoull(v->str.c_str(), &end, 0);
        if (errno == 0 && end && *end == '\0' && end != v->str.c_str()) {
            out = static_cast<uint64_t>(val);
            return true;
        }
    }
    return false;
}

bool parseKeyBytes(const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    std::string hex;
    hex.reserve(text.size());
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == ':' || c == '-' || c == '_') continue;
        hex.push_back(c);
    }
    if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
        hex.erase(0, 2);
    }
    if (hex.empty() || (hex.size() % 2) != 0) return false;
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
            if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
            return -1;
        };
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return !out.empty();
}

Json mcpListFirmwareProfiles() {
    Json arr = Json::arrayV();
    for (const FirmwareProfile& p : listFirmwareProfiles()) {
        Json obj = Json::objectV();
        obj.set("name", Json::stringV(std::string(p.name)));
        obj.set("arch_label", Json::stringV(std::string(p.archLabel)));
        obj.set("endianness", Json::stringV(std::string(p.endianness)));
        obj.set("pointer_bits",
                Json::numberV(static_cast<double>(p.pointerBits)));
        obj.set("default_load_base", Json::stringV(hex64(p.defaultLoadBase)));
        obj.set("alignment", Json::numberV(static_cast<double>(p.alignment)));
        obj.set("sleigh_required", Json::booleanV(p.sleighRequired));
        obj.set("cli_arch_arg", Json::stringV(std::string(p.cliArchArg)));
        obj.set("sleigh_spec_hint",
                Json::stringV(std::string(p.sleighSpecHint)));
        obj.set("notes", Json::stringV(std::string(p.notes)));
        obj.set("cli_hint", Json::stringV(formatCliHint(p)));
        arr.arr.push_back(std::move(obj));
    }
    return debugTextResult(jsonDump(arr), false);
}

Json mcpDeobfuscateStrings(const McpSession& s, const Json& args,
                           std::string& errMsg) {
    constexpr uint64_t kMaxDeobfLen = 4096;
    constexpr long long kMaxDeobfStrings = 256;

    std::string pathErr;
    const std::string path = s.resolvePath(args, pathErr);
    if (path.empty()) {
        errMsg = pathErr;
        return Json{};
    }

    uint64_t addr = 0;
    if (!parseU64Arg(args, "addr", addr)) {
        errMsg = "deobfuscate_strings requires numeric/hex \"addr\"";
        return Json{};
    }

    uint64_t len = 0;
    if (member(args, "len")) {
        if (!parseU64Arg(args, "len", len) || len > kMaxDeobfLen) {
            errMsg = "deobfuscate_strings: \"len\" must be in 0..4096";
            return Json{};
        }
    }

    std::string methodStr = "xor";
    if (member(args, "method")) {
        if (!argString(args, "method", methodStr) || methodStr.empty()) {
            errMsg = "deobfuscate_strings: \"method\" must be a non-empty string";
            return Json{};
        }
    }
    StringDeobfMethod method = StringDeobfMethod::XorSingle;
    if (methodStr == "xor") {
        method = StringDeobfMethod::XorSingle;
    } else if (methodStr == "rolling_xor" || methodStr == "rolling") {
        method = StringDeobfMethod::XorRolling;
    } else if (methodStr == "add") {
        method = StringDeobfMethod::AddKey;
    } else if (methodStr == "sub") {
        method = StringDeobfMethod::SubKey;
    } else {
        errMsg = "deobfuscate_strings: \"method\" must be one of "
                 "xor|rolling_xor|add|sub";
        return Json{};
    }

    uint64_t keyVal = 0;
    std::vector<uint8_t> keyBytes;
    const Json* keyJson = member(args, "key");
    if (!keyJson) {
        errMsg = "deobfuscate_strings requires \"key\"";
        return Json{};
    }
    if (keyJson->type == Json::Type::Num) {
        if (!parseU64Arg(args, "key", keyVal)) {
            errMsg = "deobfuscate_strings: invalid numeric \"key\"";
            return Json{};
        }
    } else if (keyJson->type == Json::Type::Str && !keyJson->str.empty()) {
        if (method == StringDeobfMethod::XorRolling) {
            if (!parseKeyBytes(keyJson->str, keyBytes)) {
                errMsg = "deobfuscate_strings: rolling_xor \"key\" must be "
                         "even-length hex bytes";
                return Json{};
            }
        } else if (!parseU64Arg(args, "key", keyVal)) {
            if (!parseKeyBytes(keyJson->str, keyBytes) || keyBytes.empty()) {
                errMsg = "deobfuscate_strings: invalid \"key\"";
                return Json{};
            }
            keyVal = keyBytes[0];
        }
    } else {
        errMsg = "deobfuscate_strings: invalid \"key\"";
        return Json{};
    }

    long long maxStrings = 16;
    if (member(args, "max_strings")) {
        if (!argInt(args, "max_strings", maxStrings) || maxStrings < 1 ||
            maxStrings > kMaxDeobfStrings) {
            errMsg = "deobfuscate_strings: \"max_strings\" must be in 1..256";
            return Json{};
        }
    }

    std::optional<Addr> rawBaseOverride = s.rawBase;
    if (member(args, "raw_base")) {
        uint64_t rb = 0;
        if (!parseU64Arg(args, "raw_base", rb)) {
            errMsg = "deobfuscate_strings: invalid \"raw_base\"";
            return Json{};
        }
        rawBaseOverride = static_cast<Addr>(rb);
    }

    Result<BinaryImage> imgRes =
        rawBaseOverride
            ? [&]() {
                  RawImageOptions ro;
                  ro.base = *rawBaseOverride;
                  if (s.defaultArch) ro.arch = *s.defaultArch;
                  return BinaryImage::loadRawImage(path, ro);
              }()
            : BinaryImage::load(path);
    if (!imgRes) {
        return debugTextResult("deobfuscate_strings: " + imgRes.error, true);
    }

    ImageProgramView view(*imgRes);
    DecryptorCallSite site;
    site.bufAddr = static_cast<Addr>(addr);
    site.length = static_cast<size_t>(len);
    site.key = keyVal;
    site.keyBytes = std::move(keyBytes);
    site.method = method;

    StringDeobfOptions dopt;
    dopt.maxStrings = static_cast<size_t>(maxStrings);
    dopt.maxStringLen =
        (len > 0) ? static_cast<size_t>(std::min<long long>(len, kMaxDeobfLen))
                  : 256;
    dopt.tryEmulate = false;

    const auto recovered = deobfuscateStrings(view, {site}, dopt);
    Json items = Json::arrayV();
    for (const DecryptedString& ds : recovered) {
        Json o = Json::objectV();
        o.set("call_site", Json::stringV(hex64(ds.callSite)));
        o.set("target_addr", Json::stringV(hex64(ds.targetAddr)));
        o.set("text", Json::stringV(ds.text));
        o.set("method", Json::stringV(ds.method));
        o.set("confidence", Json::numberV(static_cast<double>(ds.confidence)));
        o.set("steps", Json::numberV(static_cast<double>(ds.steps)));
        items.arr.push_back(std::move(o));
    }

    Json out = Json::objectV();
    out.set("count", Json::numberV(static_cast<double>(recovered.size())));
    out.set("strings", std::move(items));
    return debugTextResult(jsonDump(out), false);
}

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

    // debug_* tools drive persistent `--rpc` emulator children; they
    // never build a CLI argv.
    if (name.rfind("debug_", 0) == 0) {
        return debugCallTool(s, name, args, errMsg);
    }

    // gui_* tools drive a live re-gui --gui-bridge session; they never
    // build a CLI argv either.
    if (name.rfind("gui_", 0) == 0) {
        return guiCallTool(s, name, args, errMsg);
    }

    // collab_conflicts reads a .reops op-log sidecar in-process; no CLI
    // flag or argv exists for it.
    if (name == "collab_conflicts") {
        return collabConflicts(args, errMsg);
    }

    if (name == "list_firmware_profiles") {
        return mcpListFirmwareProfiles();
    }

    if (name == "deobfuscate_strings") {
        return mcpDeobfuscateStrings(s, args, errMsg);
    }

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
        argv = s.argvFor(args, err, false);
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
        argv = s.argvFor(args, err, false);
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
        argv = s.argvFor(args, err, false);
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
    } else if (name == "list_vm_targets") {
        Json arr = Json::arrayV();
        for (const std::string_view t : dc::vm::listVmTargets()) {
            arr.arr.push_back(Json::stringV(std::string(t)));
        }
        Json out = Json::objectV();
        out.set("targets", std::move(arr));
        return debugTextResult(jsonDump(out), false);
    } else if (name == "disassemble_vm") {
        std::vector<uint8_t> bytes;
        std::string vmPath;
        std::string vmHex;
        if (argString(args, "hex", vmHex) && !vmHex.empty()) {
            constexpr size_t kMaxHexChars = 256 * 1024;
            if (vmHex.size() > kMaxHexChars) {
                errMsg = "disassemble_vm: hex input exceeds size cap";
                return Json{};
            }
            std::string clean;
            clean.reserve(vmHex.size());
            for (char ch : vmHex) {
                if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
                clean.push_back(ch);
            }
            if ((clean.size() % 2) != 0) {
                errMsg = "disassemble_vm: hex string must have even length";
                return Json{};
            }
            bytes.reserve(clean.size() / 2);
            auto hexVal = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            for (size_t i = 0; i < clean.size(); i += 2) {
                const int hi = hexVal(clean[i]);
                const int lo = hexVal(clean[i + 1]);
                if (hi < 0 || lo < 0) {
                    errMsg = "disassemble_vm: invalid hex digit";
                    return Json{};
                }
                bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
            }
        } else if (argString(args, "path", vmPath) && !vmPath.empty()) {
            std::ifstream ifs(vmPath, std::ios::binary);
            if (!ifs) {
                errMsg = "disassemble_vm: cannot open '" + vmPath + "'";
                return Json{};
            }
            constexpr size_t kMaxFileBytes = 1024 * 1024;
            bytes.resize(kMaxFileBytes);
            ifs.read(reinterpret_cast<char*>(bytes.data()),
                     static_cast<std::streamsize>(kMaxFileBytes));
            bytes.resize(static_cast<size_t>(ifs.gcount()));
        } else {
            errMsg = "disassemble_vm requires \"path\" or \"hex\"";
            return Json{};
        }

        std::string vmArch;
        argString(args, "arch", vmArch);
        if (vmArch.empty()) {
            const std::string_view sniffed =
                dc::vm::detectVmContainer(bytes.data(), bytes.size());
            if (sniffed.empty()) {
                errMsg = "disassemble_vm: could not auto-detect VM arch; specify \"arch\"";
                return Json{};
            }
            vmArch = std::string(sniffed);
        }

        dc::Addr baseAddr = 0;
        std::string baseStr;
        if (argString(args, "base", baseStr) && !baseStr.empty()) {
            char* endp = nullptr;
            errno = 0;
            const unsigned long long v = std::strtoull(baseStr.c_str(), &endp, 0);
            if (errno != 0 || endp == baseStr.c_str() || *endp != '\0') {
                errMsg = "disassemble_vm: invalid \"base\" address";
                return Json{};
            }
            baseAddr = static_cast<dc::Addr>(v);
        }

        std::string disasm;
        if (!dc::vm::disassembleVm(vmArch, bytes.data(), bytes.size(),
                                   baseAddr, disasm)) {
            errMsg = "disassemble_vm: unknown arch '" + vmArch + "'";
            return Json{};
        }
        constexpr size_t kMaxOutBytes = 64 * 1024;
        if (disasm.size() > kMaxOutBytes) {
            disasm.resize(kMaxOutBytes);
            disasm += "\n... (truncated)\n";
        }
        dc::Function lifted;
        dc::vm::liftVm(vmArch, bytes.data(), bytes.size(), baseAddr,
                       vmArch + "_entry", lifted);
        size_t stmtCount = 0;
        for (const auto& bb : lifted.blocks) stmtCount += bb.stmts.size();

        Json out = Json::objectV();
        out.set("arch", Json::stringV(vmArch));
        out.set("bytes", Json::numberV(static_cast<double>(bytes.size())));
        out.set("blocks", Json::numberV(static_cast<double>(lifted.blocks.size())));
        out.set("stmts", Json::numberV(static_cast<double>(stmtCount)));
        out.set("disasm", Json::stringV(std::move(disasm)));
        return debugTextResult(jsonDump(out), false);
    } else if (name == "get_cfg") {
        std::string f;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        argv.push_back(flag("dot") ? "--dump-cfg-dot" : "--dump-cfg");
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
        argv = s.argvFor(args, err, false);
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
    } else if (name == "meta_export") {
        // --meta-export FILE: dc-funcmeta (Lumina-style) JSON-lines DB
        // over the post-naming function list. --list is appended so the
        // call stays an inventory pass — the export itself runs during
        // context build, before the --list early-return.
        std::string file;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        argv.push_back("--meta-export");
        argv.push_back(file);
        argv.push_back("--list");
    } else if (name == "meta_import") {
        // --meta-import FILE: match a dc-funcmeta DB against this image
        // and upgrade synthesized sub_*/entry fallbacks (same
        // fallback-only rule as --sig, plus an equal-score ambiguity
        // gate). Optional "function"/"all" selector picks a decompile
        // pass — which is also what prints the "meta:" match report;
        // without one the call lists functions with applied names.
        std::string file;
        argv = s.argvFor(args, err);
        if (argv.empty()) { errMsg = err; return Json{}; }
        if (!need("file", file)) return Json{};
        argv.push_back("--meta-import");
        argv.push_back(file);
        selector();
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
        argv = s.argvFor(args, err, false);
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
    if (required.size() != 0) {  // initializer_list has no empty() pre-C++26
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

    const Json pathProp = strProp("input binary path (default: server path)");
    const Json funcProp = strProp("function name, 0xADDR, or decimal address");
    const Json depthProp = numProp("depth limit (0 = roots only)");
    const Json imageProp = boolProp(
        "use the generic --image loader for this call (ELF64/PE/Mach-O/"
        "firmware/raw; default: the server's startup --image mode; false "
        "forces the legacy ELF32 pipeline)");
    const Json archProp = strProp(
        "architecture for --image raw input: rv32, rv64, x86, x64, arm, "
        "aarch64, or sleigh (requires image mode)");
    const Json debugArchProp = strProp(
        "emulation architecture hint for raw/ambiguous input: rv32, rv64, "
        "x86, x64, arm, or aarch64");

    tools.arr.push_back(makeTool(
        "decompile",
        "Decompile a function (or all with \"all\": true) to pseudo-C. "
        "Supports RV32, RV64, x86-64, and AArch64 binaries (pass "
        "\"image\": true for ELF64, PE, Mach-O, firmware, and "
        "explicit-architecture raw input via \"arch\"). Optional "
        "dump_ir/dump_cfg/dump_disasm, with_callees recursive export, "
        "depth limit, no_structure.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}, {"function", funcProp},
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
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
                    {"json", boolProp("emit JSON inventory")}}, {})));

    tools.arr.push_back(makeTool(
        "list_objects",
        "List STT_OBJECT data symbols.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}}, {})));

    tools.arr.push_back(makeTool(
        "list_strings",
        "List discovered string literals with addresses.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}}, {})));

    tools.arr.push_back(makeTool(
        "fid",
        "Print a per-function FNV-1a hash of raw bytes (library fingerprint).",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}}, {})));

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
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}, {"function", funcProp},
                    {"all", boolProp("all functions")},
                    {"transitive", boolProp("reachable callees")},
                    {"depth", depthProp}}, {})));

    tools.arr.push_back(makeTool(
        "callers",
        "List direct (or \"transitive\": true) callers of a function.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}, {"function", funcProp},
                    {"transitive", boolProp("reachable callers")},
                    {"depth", depthProp}}, {"function"})));

    tools.arr.push_back(makeTool(
        "call_path",
        "Print a call path between two functions.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
                    {"from", funcProp}, {"to", funcProp}},
                   {"from", "to"})));

    {
        Json argsArr = Json::objectV();
        argsArr.set("type", Json::stringV("array"));
        argsArr.set("description",
                    Json::stringV("numeric args for a0..a7"));
        tools.arr.push_back(makeTool(
            "emulate",
            "Run a function in the target instruction emulator "
            "(RV32, RV64, x86-64, or AArch64 — pass image:true for "
            "ELF64/PE/Mach-O/raw --image engines); "
            "optional numeric args go to a0..a7/x0..x7/the SysV integer "
            "argument registers. Returns the integer return register on "
            "success. Optional "
            "trace/replay controls record or reload a .retrace execution "
            "history; rewind/rewind_to step the emulated state backwards "
            "through a replayed trace.",
            toolSchema({{"path", pathProp}, {"image", imageProp},
                        {"arch", archProp}, {"function", funcProp},
                        {"args", std::move(argsArr)},
                        {"trace", strProp("write a .retrace execution trace")},
                        {"replay", strProp("load a .retrace and rewind it")},
                        {"rewind", numProp("records to step back (needs replay)")},
                        {"rewind_to", strProp("rewind to address (needs replay)")}},
                       {"function"})));
    }

    {
        Json dbgSession = strProp("debug session id from debug_start");
        Json dbgAddr = strProp("address (0xADDR or decimal)");
        Json dbgArgs = Json::objectV();
        dbgArgs.set("type", Json::stringV("array"));
        dbgArgs.set("description",
                    Json::stringV("emu mode: numeric args for a0..a7; "
                                  "native mode: extra command-line "
                                  "arguments"));
        tools.arr.push_back(makeTool(
            "debug_start",
            "Open a live-debug session (spawns a private --rpc engine "
            "child). Emulation mode (default): runs the input image "
            "(\"path\" or the server default) under the instruction "
            "engines — all arches --image --emulate supports: rv32, "
            "rv64, aarch64, x86-64. Optional \"function\" or \"address\" "
            "picks the entry (default: image entry); \"args\" primes "
            "a0..a7. Native mode: pass \"pid\" (attach) or \"exe\"/"
            "\"target\" (launch) — opens a REAL process via the "
            "win32/ptrace backend (\"backend\": auto|win32|ptrace, "
            "default auto); required for debug_threads/debug_stack. "
            "Returns a session id for the other debug_* tools. Max 8 "
            "sessions, LRU eviction.",
            toolSchema({{"path", pathProp}, {"function", funcProp},
                        {"arch", debugArchProp},
                        {"address", dbgAddr},
                        {"entry", dbgAddr},
                        {"pid", strProp("native: attach to process id")},
                        {"exe", strProp("native: launch this executable")},
                        {"target", strProp("native: launch target (alias)")},
                        {"backend", strProp("native: auto|win32|ptrace")},
                        {"args", std::move(dbgArgs)}}, {})));

        tools.arr.push_back(makeTool(
            "debug_step",
            "Step a debug session forward \"count\" instructions "
            "(default 1). Returns stop reason (running/halt/fault/"
            "budget/syscall/unsupported/breakpoint rc=-6/watchpoint "
            "rc=-5), pc, and cumulative steps. Honors breakpoints set "
            "via debug_break — a hit stops with stop=breakpoint before "
            "the instruction at the address executes.",
            toolSchema({{"session", dbgSession},
                        {"count", numProp("instructions to step")}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_step_over",
            "Step over a call in a debug session (runs until the "
            "instruction after the call returns). Real call-step-over "
            "is rv32-only — other arches return stop=unsupported "
            "rc=-4 as an error naming the capability. The engine runs "
            "the whole step-over internally: breakpoints inside the "
            "call are not checked mid-over (only the landing pc after "
            "it); watchpoints are checked once after it returns "
            "(rc=-5 on a hit).",
            toolSchema({{"session", dbgSession}}, {"session"})));

        tools.arr.push_back(makeTool(
            "debug_step_out",
            "Step out of the current call frame: runs until pc reaches "
            "the link register's return address (ra on RISC-V, x30 on "
            "aarch64). Supported on rv32/rv64/aarch64; x86-64 returns "
            "stop=unsupported rc=-4 as an error (no link register). "
            "A lost return address runs to the step budget "
            "(stop=budget rc=-2).",
            toolSchema({{"session", dbgSession}}, {"session"})));

        tools.arr.push_back(makeTool(
            "debug_continue",
            "Continue a debug session until halt/fault/syscall/"
            "unsupported, a debug_break breakpoint (rc=-6), or the "
            "step cap. \"max_steps\" is the absolute cumulative budget "
            "since debug_start/debug_reset (default 10M). With "
            "\"until_address\" it stops when pc reaches that address "
            "(checked per instruction — the insn at the address has "
            "not executed) or a breakpoint hits; that mode steps one "
            "insn per RPC and is capped at 1M steps.",
            toolSchema({{"session", dbgSession},
                        {"until_address", dbgAddr},
                        {"max_steps", numProp(
                            "absolute step budget since reset")}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_read_mem",
            "Read \"size\" bytes (default 64, max 1MiB) of emulated "
            "memory at \"address\" as a hexdump.",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr},
                        {"size", numProp("bytes to read")}},
                       {"session", "address"})));

        tools.arr.push_back(makeTool(
            "debug_write_mem",
            "Write emulated memory at \"address\": either \"data\" as an "
            "even-length hex string, or \"value\" + \"size\" (1..8 bytes, "
            "little-endian).",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr},
                        {"data", strProp("even-length hex bytes")},
                        {"value", strProp("scalar value, LE bytes")},
                        {"size", numProp("value width 1..8 (default 8)")}},
                       {"session", "address"})));

        tools.arr.push_back(makeTool(
            "debug_read_reg",
            "Dump the debug session's register file, or a single "
            "register by name (e.g. a0, ra, sp, pc; names are the "
            "daemon's GDB-conventional per-arch table).",
            toolSchema({{"session", dbgSession},
                        {"reg", strProp("register name")}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_write_reg",
            "Write a register in a debug session by name (names are the "
            "daemon's GDB-conventional per-arch table — same keys "
            "debug_read_reg reports; \"pc\"/\"rip\" also work). Pass "
            "\"value\" (0x hex or decimal) or \"data\" (even-length "
            "little-endian hex, for >64-bit regs like xmmN).",
            toolSchema({{"session", dbgSession},
                        {"reg", strProp("register name")},
                        {"value", strProp("new value (0x hex or decimal)")},
                        {"data", strProp("raw LE hex bytes (wide regs)")}},
                       {"session", "reg"})));

        tools.arr.push_back(makeTool(
            "debug_set_pc",
            "Set a debug session's program counter to \"address\" "
            "(0xADDR or decimal) — the next step/continue resumes "
            "there.",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr}},
                       {"session", "address"})));

        tools.arr.push_back(makeTool(
            "debug_break",
            "Set a pc-match breakpoint at \"address\" (0xADDR or "
            "decimal) in a debug session. Breakpoints are enforced "
            "after every step on all arches: debug_step, "
            "debug_step_out, "
            "debug_continue (both the emuRun fast path and the "
            "until_address per-insn path) stop with rc=-6 / "
            "stop=breakpoint when execution lands on the address — "
            "the instruction there has not executed yet. "
            "debug_step_over runs the whole call internally and only "
            "checks the pc it lands on afterwards. Breakpoints "
            "are cleared by debug_reset and die with the session "
            "(debug_stop).",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr}},
                       {"session", "address"})));

        tools.arr.push_back(makeTool(
            "debug_unbreak",
            "Remove a breakpoint from a debug session: \"address\" "
            "removes that one; omit it to clear all breakpoints.",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_breaks",
            "List a debug session's breakpoints (addresses set via "
            "debug_break).",
            toolSchema({{"session", dbgSession}}, {"session"})));

        tools.arr.push_back(makeTool(
            "debug_threads",
            "List a debug session's threads (tid, pc, sp, stopped/"
            "current). Native sessions (debug_start with \"pid\"/\"exe\"/"
            "\"target\") report the real OS thread list; emulation "
            "sessions honestly report count=1 (single-threaded).",
            toolSchema({{"session", dbgSession}}, {"session"})));

        tools.arr.push_back(makeTool(
            "debug_stack",
            "Unwind a debug session's call stack (pc/sp/fp, module, "
            "function+offset per frame). Native sessions only "
            "(debug_start with \"pid\"/\"exe\"/\"target\") — emulation "
            "sessions return an isError naming the missing capability. "
            "\"tid\" selects a thread (0 = current); \"max_frames\" caps "
            "the unwind (daemon default 64).",
            toolSchema({{"session", dbgSession},
                        {"tid", strProp("thread id (default: current)")},
                        {"max_frames", numProp("frame cap (default 64)")}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_watch",
            "Set a data watchpoint at \"address\" (\"size\" bytes, "
            "default 4, max 16; \"kind\" write|read|readwrite, default "
            "write). Currently implemented on RV32 emulation sessions — "
            "other architectures return an error. "
            "A hit stops debug_step/debug_step_out/debug_continue "
            "with rc=-5 and a "
            "\"watch\" detail object.",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr},
                        {"size", numProp("watched byte count 1..16")},
                        {"kind", strProp("write|read|readwrite")}},
                       {"session", "address"})));

        tools.arr.push_back(makeTool(
            "debug_unwatch",
            "Clear all watchpoints and hit history in a debug session.",
            toolSchema({{"session", dbgSession}}, {"session"})));

        tools.arr.push_back(makeTool(
            "debug_rewind",
            "Reverse-execute \"steps\" instructions (default 1) in a "
            "debug session. Works on every arch via the engine's "
            "recorded trace (bounded ring, ~4096 steps by default — "
            "older history is gone). Fails when the requested depth "
            "exceeds retained history.",
            toolSchema({{"session", dbgSession},
                        {"steps", numProp("instructions to undo")}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_rewind_to",
            "Rewind a debug session to just before the most recent "
            "recorded execution of the instruction at \"address\" "
            "(pc == address afterwards). Same trace limits as "
            "debug_rewind.",
            toolSchema({{"session", dbgSession},
                        {"address", dbgAddr}},
                       {"session", "address"})));

        tools.arr.push_back(makeTool(
            "debug_reset",
            "Re-prime a debug session's machine (like emuReset): "
            "optional \"entry\" address and \"args\" for a0..a7; steps "
            "restart at 0.",
            toolSchema({{"session", dbgSession},
                        {"entry", dbgAddr},
                        {"args", [&] {
                            Json a = Json::objectV();
                            a.set("type", Json::stringV("array"));
                            a.set("description",
                                  Json::stringV("numeric args a0..a7"));
                            return a;
                        }()}},
                       {"session"})));

        tools.arr.push_back(makeTool(
            "debug_stop",
            "Stop a debug session and kill its emulation child.",
            toolSchema({{"session", dbgSession}}, {"session"})));

        tools.arr.push_back(makeTool(
            "debug_list",
            "List live debug sessions (id, elf, arch, pc, steps).",
            toolSchema({}, {})));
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
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}, {"function", funcProp},
                    {"all", boolProp("disassemble every function")}}, {})));

    tools.arr.push_back(makeTool(
        "list_vm_targets",
        "List supported standalone VM / bytecode architectures (eBPF, Wasm, "
        "EVM, JVM, Dalvik, Lua 5.4, .NET CIL, CPython .pyc).",
        toolSchema({}, {})));

    tools.arr.push_back(makeTool(
        "disassemble_vm",
        "Disassemble and lift standalone VM bytecode from \"path\" or \"hex\". "
        "If \"arch\" is omitted, auto-detects container magic (Wasm, Dalvik, "
        "JVM .class, CPython 3.11-3.13 .pyc, ELF EM_BPF).",
        toolSchema({{"path", pathProp},
                    {"hex", strProp("raw bytecode bytes as hex string")},
                    {"arch", strProp("VM target (ebpf|wasm|evm|jvm|dalvik|luavm|cil|pyc)")},
                    {"base", strProp("optional base address (hex or decimal)")}}, {})));

    tools.arr.push_back(makeTool(
        "get_cfg",
        "Print the lifted control-flow graph for one function "
        "(\"function\") or every function (\"all\": true); set "
        "\"dot\": true for Graphviz DOT output.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}, {"function", funcProp},
                    {"all", boolProp("dump every function's CFG")},
                    {"dot", boolProp("emit Graphviz DOT instead of plain text")}}, {})));

    tools.arr.push_back(makeTool(
        "entropy",
        "Print a Shannon-entropy report over the image's allocated "
        "sections (packed/encrypted-region detection).",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}}, {})));

    tools.arr.push_back(makeTool(
        "unpack",
        "Bounded-emulate code at \"address\" under the instruction "
        "engines; reports stop reason, steps, and captured writes. "
        "Optional \"dump\" (ADDR:SIZE) snapshots memory after emulation "
        "to \"out\" (raw bytes) or stderr (hex).",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
                    {"address", strProp("entry address (0xADDR or decimal)")},
                    {"max_steps", numProp("instruction budget")},
                    {"dump", strProp("region to snapshot, ADDR:SIZE")},
                    {"out", strProp("raw dump output file")}},
                   {"address"})));

    tools.arr.push_back(makeTool(
        "call_graph",
        "Export the whole-program call graph as Graphviz DOT on stdout.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}}, {})));

    tools.arr.push_back(makeTool(
        "reproj",
        "Build/refresh a .reproj project database for the input image "
        "(imports segments/symbols, runs auto-analysis). Idempotent: an "
        "existing database with a matching image fingerprint is left "
        "untouched.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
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
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
                    {"file", strProp("signature corpus file")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "sig_build",
        "Export a signature corpus for this image ('DCSG 1' text, or "
        "binary with \"binary\": true). Re-importable via sig_match.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
                    {"file", strProp("output corpus path")},
                    {"binary", boolProp("write binary DCSG format")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "meta_export",
        "Export a dc-funcmeta function-metadata database (Lumina-style "
        "JSON-lines: per-function masked byte patterns + recovered "
        "names) to \"file\". Covers the post-naming function list, so "
        "session renames/meta_import results are captured. Runs as an "
        "inventory pass (--list); re-importable via meta_import.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp},
                    {"file", strProp("output .json meta DB path")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "meta_import",
        "Match a dc-funcmeta database (\"file\", from meta_export or "
        "--meta-export) against this image and upgrade synthesized "
        "sub_*/entry fallback names — same fallback-only rule as "
        "--sig, plus an equal-score/different-name ambiguity gate. "
        "Optional \"function\"/\"all\" runs a decompile pass, which is "
        "also what prints the \"meta:\" match report; without a "
        "selector the call lists functions with applied names.",
        toolSchema({{"path", pathProp}, {"image", imageProp},
                    {"arch", archProp}, {"function", funcProp},
                    {"all", boolProp("apply + decompile every function")},
                    {"file", strProp("dc-funcmeta DB path")}},
                   {"file"})));

    tools.arr.push_back(makeTool(
        "collab_conflicts",
        "List conflicted operations in a collaboration op log "
        "(standalone; no ELF needed). \"file\" may name a .reops "
        "sidecar directly or the .reproj it sits beside (\"x.reproj\" "
        "-> \"x.reops\"). Reports each op that lost its conflict key "
        "(LWW resolution) with kind/author/address and the live winner.",
        toolSchema({{"file", strProp(".reops path or .reproj path")}},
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

    tools.arr.push_back(makeTool(
        "list_firmware_profiles",
        "List built-in embedded firmware ISA profiles (endianness, pointer "
        "width, default load base, alignment, native vs. SLEIGH status, and "
        "CLI invocation hint) as JSON.",
        toolSchema({}, {})));

    tools.arr.push_back(makeTool(
        "deobfuscate_strings",
        "Decode obfuscated strings from a bounded byte range in the loaded "
        "binary using xor, rolling_xor, add, or sub.",
        toolSchema({{"path", pathProp},
                    {"addr", strProp("buffer virtual address (0xHEX or dec)")},
                    {"len", numProp("bytes to decode (0..4096; 0 = scan to NUL)")},
                    {"key", strProp("scalar byte key (0xHEX/dec) or hex bytes "
                                    "for rolling_xor")},
                    {"method", strProp("xor|rolling_xor|add|sub (default xor)")},
                    {"max_strings", numProp("max strings to return (1..256)")},
                    {"raw_base", strProp("optional raw load base (0xHEX/dec)")}},
                   {"addr", "key"})));

    // ---- gui_* tools: live re-gui --gui-bridge session (Phase 7) ----
    //
    // Explicit client for `re-gui --gui-bridge PORT` (loopback-only
    // newline-JSON TCP server over WorkspaceController). These tools
    // do NOT route the headless tools — they hit the live GUI
    // session's state (its renames/signature-overrides/comments)
    // instead of a fresh CLI/--rpc child. gui_connect stores the
    // endpoint; a dead socket auto-reconnects once per call.
    {
        const Json guiHost = strProp("bridge host (default 127.0.0.1)");
        const Json guiPort =
            strProp("bridge port (1..65535; the re-gui --gui-bridge "
                    "PORT value)");
        const Json gaddr = strProp(
            "address (0xADDR hex or decimal; interior addresses resolve "
            "to the function entry)");
        const Json gfunc = strProp(
            "function name (exact, unique substring, or sub_<hex>)");
        tools.arr.push_back(makeTool(
            "gui_connect",
            "Connect to a running re-gui instance's --gui-bridge "
            "server (re-gui --gui-bridge PORT; loopback only). Sends a "
            "ping to verify the peer. The endpoint is remembered: a "
            "dead socket auto-reconnects on the next gui_* call.",
            toolSchema({{"host", guiHost}, {"port", guiPort}},
                       {"port"})));
        tools.arr.push_back(makeTool(
            "gui_disconnect",
            "Close the gui bridge connection and forget the endpoint.",
            toolSchema({}, {})));
        tools.arr.push_back(makeTool(
            "gui_status",
            "Report the gui bridge connection state, or — when "
            "connected — the live WorkspaceController status (image "
            "path, entry point, inventory counts, analysis state).",
            toolSchema({}, {})));
        tools.arr.push_back(makeTool(
            "gui_functions",
            "List the live GUI session's function inventory "
            "(address, name incl. session renames, size).",
            toolSchema({}, {})));
        tools.arr.push_back(makeTool(
            "gui_strings",
            "List the live GUI session's discovered strings "
            "(address, text).",
            toolSchema({}, {})));
        tools.arr.push_back(makeTool(
            "gui_objects",
            "List the live GUI session's data objects (STT_OBJECT "
            "equivalents: address, name, size).",
            toolSchema({}, {})));
        tools.arr.push_back(makeTool(
            "gui_entropy",
            "Shannon-entropy regions of the live GUI session's image "
            "(packed/encrypted-region report).",
            toolSchema({}, {})));
        tools.arr.push_back(makeTool(
            "gui_decompile",
            "Decompile a function in the LIVE GUI session "
            "(WorkspaceController::decompileFunction — honors the "
            "GUI's Decompile-options toggles and session "
            "renames/signature overrides). \"address\" or \"function\" "
            "required.",
            toolSchema({{"address", gaddr}, {"function", gfunc}}, {})));
        tools.arr.push_back(makeTool(
            "gui_disasm",
            "Linear disassembly from the live GUI session: the "
            "function containing \"address\"/\"function\", or an "
            "explicit \"start\"/\"end\" range (\"max_lines\" caps it, "
            "default 200000).",
            toolSchema({{"address", gaddr}, {"function", gfunc},
                        {"start", gaddr}, {"end", gaddr},
                        {"max_lines", numProp("instruction cap")}}, {})));
        tools.arr.push_back(makeTool(
            "gui_cfg",
            "Control-flow graph of the live GUI session's function "
            "(blocks, terminators, edges; external call targets as "
            "pseudo-nodes).",
            toolSchema({{"address", gaddr}, {"function", gfunc}}, {})));
        tools.arr.push_back(makeTool(
            "gui_xrefs",
            "Xrefs for a function in the live GUI session: incoming "
            "call/jump edges from the analyzer db plus outgoing call "
            "edges from the lifted IR.",
            toolSchema({{"address", gaddr}, {"function", gfunc}}, {})));
        tools.arr.push_back(makeTool(
            "gui_read_bytes",
            "Read \"size\" raw bytes (default 256, max 1MiB) at "
            "\"address\" from the live GUI session's image; hex "
            "output (display capped).",
            toolSchema({{"address", gaddr},
                        {"size", numProp("bytes to read")}},
                       {"address"})));
        tools.arr.push_back(makeTool(
            "gui_rename",
            "Rename a function in the LIVE GUI session "
            "(WorkspaceController::renameFunction — mutates ELF32 "
            "symbol tables where possible, else a session override). "
            "Applies to the GUI itself, unlike the headless 'rename' "
            "tool.",
            toolSchema({{"address", gaddr}, {"function", gfunc},
                        {"name", strProp("new symbol name")}},
                       {"name"})));
        tools.arr.push_back(makeTool(
            "gui_type_override",
            "Set/clear a function signature override in the LIVE GUI "
            "session (the GUI's Set Function Signature… path). Pass "
            "\"signature\": \"\" or \"auto\" to clear. \"signature\" "
            "is required (may be empty).",
            toolSchema({{"address", gaddr}, {"function", gfunc},
                        {"signature", strProp(
                            "SIG grammar, e.g. uint32_t(uint32_t); "
                            "empty clears")}},
                       {"signature"})));
        tools.arr.push_back(makeTool(
            "gui_signature",
            "Read the live GUI session's signature override for a "
            "function (\"\" when none).",
            toolSchema({{"address", gaddr}, {"function", gfunc}}, {})));
        tools.arr.push_back(makeTool(
            "gui_add_comment",
            "Add a comment at \"address\" in the live GUI session's "
            "analysis db (session-scoped, like GUI renames). \"kind\": "
            "pre|post|eol|repeatable|function (default eol).",
            toolSchema({{"address", gaddr},
                        {"text", strProp("comment text")},
                        {"kind", strProp(
                            "pre|post|eol|repeatable|function")}},
                       {"address", "text"})));
        tools.arr.push_back(makeTool(
            "gui_comments",
            "List comments in the live GUI session's analysis db: at "
            "\"address\" when given, else all (capped).",
            toolSchema({{"address", gaddr},
                        {"limit", numProp("max rows (default 1000)")}},
                       {})));
        tools.arr.push_back(makeTool(
            "gui_findings",
            "SARIF findings ([sarif:...] comments) from a .reproj "
            "database — the Findings dock's data. \"db\" optional: "
            "defaults to the image's sibling .reproj probe "
            "(\"<image>.reproj\" then \"<base>.reproj\").",
            toolSchema({{"db", strProp(".reproj database path")}}, {})));
        tools.arr.push_back(makeTool(
            "gui_search",
            "Case-insensitive substring search over the live GUI "
            "session's inventory: function names, object names, and "
            "string contents. \"in\": all (default)|functions|"
            "objects|strings.",
            toolSchema({{"pattern", strProp("substring to find")},
                        {"in", strProp(
                            "all|functions|objects|strings")}},
                       {"pattern"})));
    }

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
                 std::optional<Addr> rawBase, CliRunner inProcess,
                 McpTargetDefaults targetDefaults) {
    McpSession session;
    session.exePath = exePath;
    session.argv0 = argv0;
    session.defaultPath = defaultPath;
    session.rawBase = rawBase;
    session.defaultImage = targetDefaults.image;
    session.defaultArch = targetDefaults.arch;
    session.defaultImageArgs = std::move(targetDefaults.imageArgs);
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
