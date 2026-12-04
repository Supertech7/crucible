// Collaboration / multi-analyst sync engine (BUILD_PLAN Phase 7 first
// slice). See include/dc/collab.hpp for the design + conflict policy.
//
// Layout:
//   1. minimal JSON value/parser/dumper — same subset and hardening as
//      src/cli/rpc.cpp (that copy is file-local to the CLI, so a second
//      self-contained copy lives here; no new dependency).
//   2. Operation factories, kind names, conflict keys, LWW ordering.
//   3. OpLog — append-only seq log + opId dedup + live-op index.
//   4. SyncEngine — submit/merge + .reops JSON-lines import/export.

#include "dc/collab.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>

namespace dc {

namespace {

// ---------------------------------------------------------------------------
// Minimal JSON (subset: null/bool/number/string/array/object) — adapted
// from src/cli/rpc.cpp's file-local copy. Recursive-descent with a depth
// cap; numbers keep their literal text so uint64 fields round-trip.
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
        return false;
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

Json jsonStr(std::string s) { return Json::stringV(std::move(s)); }
Json jsonNum(uint64_t v) {
    Json j = Json::numberV(static_cast<double>(v));
    j.numRaw = std::to_string(v);
    return j;
}
Json jsonNumI(int64_t v) {
    Json j = Json::numberV(static_cast<double>(v));
    j.numRaw = std::to_string(v);
    return j;
}

// Strict uint64 field read: accepts a JSON number (integral, in range)
// or a decimal/0x string. Returns false on wrong type/range.
bool jsonToU64(const Json* j, uint64_t& out) {
    if (!j) return false;
    if (j->type == Json::Type::Num) {
        const std::string& raw = j->numRaw.empty()
                                     ? std::string()
                                     : j->numRaw;
        if (!raw.empty()) {
            // numRaw is guaranteed a valid JSON number literal; parse as
            // unsigned when it has no '-'/'+'/'.'/e/E.
            bool simple = raw.find_first_of("-+.eE") == std::string::npos;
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

bool jsonToI64(const Json* j, int64_t& out) {
    if (!j) return false;
    if (j->type == Json::Type::Num) {
        const std::string& raw = j->numRaw;
        if (!raw.empty()) {
            bool simple = raw.find_first_of(".eE") == std::string::npos;
            if (simple) {
                errno = 0;
                char* end = nullptr;
                const long long v = std::strtoll(raw.c_str(), &end, 10);
                if (errno == 0 && end && *end == '\0') {
                    out = v;
                    return true;
                }
            }
        }
        if (std::floor(j->number) == j->number &&
            std::abs(j->number) <= 9007199254740991.0) {
            out = static_cast<int64_t>(j->number);
            return true;
        }
        return false;
    }
    if (j->type == Json::Type::Str) {
        errno = 0;
        char* end = nullptr;
        const long long v = std::strtoll(j->str.c_str(), &end, 0);
        if (errno == 0 && end && *end == '\0' && !j->str.empty()) {
            out = v;
            return true;
        }
    }
    return false;
}

bool jsonToStr(const Json* j, std::string& out) {
    if (!j || j->type != Json::Type::Str) return false;
    out = j->str;
    return true;
}

bool jsonToBool(const Json* j, bool& out) {
    if (!j || j->type != Json::Type::Bool) return false;
    out = j->boolean;
    return true;
}

std::string hexU64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(v));
    return buf;
}

// Parses "0x..."/decimal/hex string or JSON number into Addr.
bool jsonToAddr(const Json* j, Addr& out) {
    uint64_t v = 0;
    if (jsonToU64(j, v)) {
        out = static_cast<Addr>(v);
        return true;
    }
    return false;
}

// ---- small shared helpers ----

uint64_t nowMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

// Reads a whole file; fails on open error or size > kMaxFileBytes.
Result<std::string> readWholeFile(const std::string& path) {
    constexpr uint64_t kMaxFileBytes = 256ull * 1024 * 1024;
    std::error_code ec;
    const auto sz = std::filesystem::file_size(path, ec);
    if (ec) {
        return Result<std::string>::failure(path + ": " + ec.message());
    }
    if (sz > kMaxFileBytes) {
        return Result<std::string>::failure(path + ": file too large");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<std::string>::failure(path + ": cannot open for read");
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) {
        return Result<std::string>::failure(path + ": read error");
    }
    return Result<std::string>::success(ss.str());
}

// Writes `data` to `path` atomically-ish: tmp file + rename (target is
// removed first — std::filesystem::rename won't replace on Windows).
Result<void> writeWholeFile(const std::string& path,
                            const std::string& data) {
    const std::filesystem::path p(path);
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return Result<void>::failure(tmp + ": cannot open for write");
        }
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        out.close();
        if (!out) {
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            return Result<void>::failure(tmp + ": write failed");
        }
    }
    std::error_code ec;
#ifdef _WIN32
    // rename() won't clobber on Windows — remove the target first. On
    // POSIX rename(2) replaces atomically, so skip the extra unlink:
    // every metadata op is a synchronous round-trip on network/9p
    // filesystems (WSL DrvFs), where it measurably adds latency.
    std::filesystem::remove(p, ec);
#endif
    std::filesystem::rename(tmp, p, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return Result<void>::failure(path + ": " + ec.message());
    }
    return Result<void>::success();
}

// Splits a JSON-lines file into trimmed non-empty lines.
std::vector<std::string> splitLines(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        const size_t nl = text.find('\n', start);
        std::string line = text.substr(
            start, nl == std::string::npos ? std::string::npos : nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        // Skip whitespace-only lines (blank lines are tolerated; content
        // lines must parse strictly).
        bool blank = true;
        for (char c : line) {
            if (c != ' ' && c != '\t') {
                blank = false;
                break;
            }
        }
        if (!blank) lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return lines;
}

// Semantic validation for an op about to enter a log. Returns "" when ok.
std::string validateOperation(const Operation& op) {
    if (op.opId.empty()) return "missing opId";
    if (op.authorId.empty()) return "missing authorId";
    if (opKindName(op.kind) == nullptr) return "unknown op kind";
    switch (op.kind) {
        case OpKind::RenameFunction:
            if (op.str.empty()) return "renameFunction: empty name";
            break;
        case OpKind::SetType:
            if (op.str.empty()) return "setType: empty signature";
            break;
        case OpKind::ClearType:
            if (op.target.empty() && op.addr == 0)
                return "clearType: no target";
            break;
        case OpKind::Comment:
            if (op.commentKind > kCommentFunctionHeader)
                return "comment: bad commentKind";
            break;
        case OpKind::MakeCode:
        case OpKind::MakeData:
        case OpKind::Undefine:
            if (op.len == 0 || op.len > 0xFFFFFFFFull)
                return "item op: bad length";
            break;
        case OpKind::PatchBytes:
            if (op.bytes.empty()) return "patchBytes: empty bytes";
            if (op.len != 0 && op.len != op.bytes.size())
                return "patchBytes: len/bytes mismatch";
            break;
        case OpKind::SetFunctionEnd:
            if (op.end == 0) return "setFunctionEnd: end==0";
            break;
        case OpKind::AddXref:
        case OpKind::RemoveXref:
            if (op.xrefKind > kXrefTailCall) return "xref: bad kind";
            break;
        default:
            break;
    }
    return "";
}

// Conflict group per OpKind (see header docs). Item claims share group 4;
// xref ops share group 8 and key on from->to.
uint8_t conflictGroup(OpKind kind) {
    switch (kind) {
        case OpKind::RenameFunction: return 1;
        case OpKind::SetType:
        case OpKind::ClearType: return 2;
        case OpKind::Comment: return 3;
        case OpKind::MakeCode:
        case OpKind::MakeData:
        case OpKind::Undefine: return 4;
        case OpKind::PatchBytes: return 5;
        case OpKind::CreateFunction: return 6;
        case OpKind::SetFunctionEnd: return 7;
        case OpKind::AddXref:
        case OpKind::RemoveXref: return 8;
    }
    return 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// Operation factories / names / ordering
// ---------------------------------------------------------------------------

Operation Operation::renameFunction(Addr addr, std::string name) {
    Operation op;
    op.kind = OpKind::RenameFunction;
    op.addr = addr;
    op.str = std::move(name);
    return op;
}
Operation Operation::setType(std::string target, std::string sig) {
    Operation op;
    op.kind = OpKind::SetType;
    op.target = std::move(target);
    op.str = std::move(sig);
    return op;
}
Operation Operation::setTypeAt(Addr addr, std::string sig) {
    Operation op = setType("", std::move(sig));
    op.addr = addr;
    return op;
}
Operation Operation::clearType(std::string target) {
    Operation op;
    op.kind = OpKind::ClearType;
    op.target = std::move(target);
    return op;
}
Operation Operation::clearTypeAt(Addr addr) {
    Operation op = clearType("");
    op.addr = addr;
    return op;
}
Operation Operation::comment(Addr addr, uint8_t kind, std::string text) {
    Operation op;
    op.kind = OpKind::Comment;
    op.addr = addr;
    op.commentKind = kind;
    op.str = std::move(text);
    return op;
}
Operation Operation::makeCode(Addr addr, uint32_t len) {
    Operation op;
    op.kind = OpKind::MakeCode;
    op.addr = addr;
    op.len = len;
    return op;
}
Operation Operation::makeData(Addr addr, uint32_t len, int64_t typeId,
                              uint32_t count) {
    Operation op;
    op.kind = OpKind::MakeData;
    op.addr = addr;
    op.len = len;
    op.typeId = typeId;
    op.count = count;
    return op;
}
Operation Operation::undefine(Addr addr, uint32_t len) {
    Operation op;
    op.kind = OpKind::Undefine;
    op.addr = addr;
    op.len = len;
    return op;
}
Operation Operation::patchBytes(Addr addr, std::vector<uint8_t> bytes) {
    Operation op;
    op.kind = OpKind::PatchBytes;
    op.addr = addr;
    op.len = bytes.size();
    op.bytes = std::move(bytes);
    return op;
}
Operation Operation::createFunction(Addr addr) {
    Operation op;
    op.kind = OpKind::CreateFunction;
    op.addr = addr;
    return op;
}
Operation Operation::setFunctionEnd(Addr addr, Addr end) {
    Operation op;
    op.kind = OpKind::SetFunctionEnd;
    op.addr = addr;
    op.end = end;
    return op;
}
Operation Operation::addXref(Addr from, Addr to, uint8_t kind) {
    Operation op;
    op.kind = OpKind::AddXref;
    op.from = from;
    op.to = to;
    op.xrefKind = kind;
    return op;
}
Operation Operation::removeXref(Addr from, Addr to, uint8_t kind) {
    Operation op;
    op.kind = OpKind::RemoveXref;
    op.from = from;
    op.to = to;
    op.xrefKind = kind;
    return op;
}

const char* opKindName(OpKind kind) {
    switch (kind) {
        case OpKind::RenameFunction: return "renameFunction";
        case OpKind::SetType: return "setType";
        case OpKind::ClearType: return "clearType";
        case OpKind::Comment: return "comment";
        case OpKind::MakeCode: return "makeCode";
        case OpKind::MakeData: return "makeData";
        case OpKind::Undefine: return "undefine";
        case OpKind::PatchBytes: return "patchBytes";
        case OpKind::CreateFunction: return "createFunction";
        case OpKind::SetFunctionEnd: return "setFunctionEnd";
        case OpKind::AddXref: return "addXref";
        case OpKind::RemoveXref: return "removeXref";
    }
    return nullptr;
}

std::optional<OpKind> opKindFromName(const std::string& name) {
    for (uint8_t i = 0;
         i <= static_cast<uint8_t>(OpKind::ClearType); ++i) {
        const OpKind k = static_cast<OpKind>(i);
        const char* n = opKindName(k);
        if (n && name == n) return k;
    }
    return std::nullopt;
}

std::string conflictKeyOf(const Operation& op) {
    const uint8_t group = conflictGroup(op.kind);
    std::string target;
    uint64_t aux = 0;
    if (op.kind == OpKind::AddXref || op.kind == OpKind::RemoveXref) {
        // Xref ops conflict per (from,to) edge, not per endpoint.
        target = hexU64(op.from) + ">" + hexU64(op.to);
    } else if (!op.target.empty()) {
        // Name-keyed ops (SetType by symbol name) key on the name.
        target = "n:" + op.target;
    } else {
        target = hexU64(op.addr);
    }
    if (op.kind == OpKind::Comment) aux = op.commentKind;
    return std::to_string(group) + "|" + target + "|" + std::to_string(aux);
}

bool opOutranks(const Operation& a, const Operation& b) {
    if (a.lamport != b.lamport) return a.lamport > b.lamport;
    if (a.authorId != b.authorId) return a.authorId > b.authorId;
    return a.opId > b.opId;
}

std::string newOpId() {
    static std::atomic<uint64_t> counter{0};
    const uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    const uint64_t r = rng();
    const uint64_t c = counter.fetch_add(1, std::memory_order_relaxed);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "op-%016llx%016llx%016llx",
                  static_cast<unsigned long long>(ns ^ (r << 1)),
                  static_cast<unsigned long long>(r ^ (ns >> 3)),
                  static_cast<unsigned long long>(c));
    return buf;
}

// ---------------------------------------------------------------------------
// OpLog
// ---------------------------------------------------------------------------

std::optional<uint64_t> OpLog::append(Operation op) {
    if (op.opId.empty()) op.opId = newOpId();
    if (opIdToSeq_.count(op.opId)) return std::nullopt;  // dedup
    if (op.lamport == 0) {
        op.lamport = ++lamport_;
    } else if (op.lamport > lamport_) {
        lamport_ = op.lamport;
    }
    return store(std::move(op));
}

std::optional<uint64_t> OpLog::record(Operation op) {
    if (op.opId.empty()) op.opId = newOpId();
    if (opIdToSeq_.count(op.opId)) return std::nullopt;  // dedup
    if (op.lamport > lamport_) lamport_ = op.lamport;
    return store(std::move(op));
}

uint64_t OpLog::store(Operation op) {
    uint64_t seq = 0;
    // Preserve a caller-supplied seq (sidecar reload) only when it is
    // beyond the current tail — seqs must stay unique.
    if (op.seq != 0 && op.seq >= nextSeq_) {
        seq = op.seq;
        nextSeq_ = seq + 1;
    } else {
        seq = nextSeq_++;
    }
    op.seq = seq;
    ops_.emplace(seq, op);
    opIdToSeq_.emplace(op.opId, seq);
    if (!op.conflicted) {
        liveKeyToSeq_[conflictKeyOf(op)] = seq;
    }
    return seq;
}

const Operation* OpLog::findByOpId(const std::string& opId) const {
    auto it = opIdToSeq_.find(opId);
    if (it == opIdToSeq_.end()) return nullptr;
    return at(it->second);
}

const Operation* OpLog::at(uint64_t seq) const {
    auto it = ops_.find(seq);
    return it == ops_.end() ? nullptr : &it->second;
}

const Operation* OpLog::liveForKey(const std::string& conflictKey) const {
    auto it = liveKeyToSeq_.find(conflictKey);
    if (it == liveKeyToSeq_.end()) return nullptr;
    return at(it->second);
}

bool OpLog::isConflicted(uint64_t seq) const {
    const Operation* op = at(seq);
    return op != nullptr && op->conflicted;
}

void OpLog::markConflicted(uint64_t seq) {
    auto it = ops_.find(seq);
    if (it == ops_.end() || it->second.conflicted) return;
    it->second.conflicted = true;
    const std::string key = conflictKeyOf(it->second);
    auto live = liveKeyToSeq_.find(key);
    if (live != liveKeyToSeq_.end() && live->second == seq) {
        liveKeyToSeq_.erase(live);
    }
}

std::vector<Operation> OpLog::opsSince(uint64_t sinceSeq) const {
    std::vector<Operation> out;
    for (const auto& [seq, op] : ops_) {
        if (seq > sinceSeq) out.push_back(op);
    }
    return out;
}

// ---------------------------------------------------------------------------
// SyncEngine
// ---------------------------------------------------------------------------

SyncEngine::SyncEngine(std::string authorId, ReprojDb* db)
    : authorId_(std::move(authorId)), db_(db) {}

namespace {
// Collapses Result<T> (T ignored) into Result<void> for applyToDb.
template <typename T>
Result<void> asVoid(Result<T> r) {
    if (!r) return Result<void>::failure(std::move(r.error));
    return Result<void>::success();
}
}  // namespace

Result<void> SyncEngine::applyToDb(const Operation& op) {
    if (db_ == nullptr) return Result<void>::success();
    switch (op.kind) {
        case OpKind::RenameFunction:
            return db_->renameFunction(op.addr, op.str);
        case OpKind::SetType: {
            const std::string target =
                op.target.empty() ? hexU64(op.addr) : op.target;
            return asVoid(db_->retype(target, op.str));
        }
        case OpKind::ClearType: {
            const std::string target =
                op.target.empty() ? hexU64(op.addr) : op.target;
            return asVoid(db_->clearType(target));
        }
        case OpKind::Comment:
            return asVoid(
                db_->setComment(op.addr, op.commentKind, op.str));
        case OpKind::MakeCode:
            return db_->makeCode(op.addr, static_cast<uint32_t>(op.len));
        case OpKind::MakeData:
            return db_->makeData(op.addr, static_cast<uint32_t>(op.len),
                                 static_cast<int32_t>(op.typeId),
                                 static_cast<uint32_t>(op.count));
        case OpKind::Undefine:
            return db_->undefine(op.addr, static_cast<uint32_t>(op.len));
        case OpKind::PatchBytes:
            return asVoid(db_->patchBytes(
                op.addr, std::span<const uint8_t>(op.bytes.data(),
                                                  op.bytes.size())));
        case OpKind::CreateFunction:
            return db_->createFunction(op.addr);
        case OpKind::SetFunctionEnd:
            return db_->setFunctionEnd(op.addr, op.end);
        case OpKind::AddXref:
            return db_->addManualXref(op.from, op.to, op.xrefKind);
        case OpKind::RemoveXref: {
            auto r = db_->removeXref(op.from, op.to, op.xrefKind);
            if (!r) return Result<void>::failure(r.error);
            return Result<void>::success();
        }
    }
    return Result<void>::failure("unknown op kind");
}

SyncEngine::IngestOutcome SyncEngine::ingest(Operation op, bool isLocal) {
    IngestOutcome out;
    if (isLocal) {
        op.authorId = authorId_;
        if (op.opId.empty()) op.opId = newOpId();
        op.timestampMs = nowMs();
        op.lamport = log_.lamport() + 1;
    }

    // Dedup by opId (same-author replays and re-imports land here).
    if (log_.findByOpId(op.opId)) {
        out.duplicate = true;
        return out;
    }

    // Conflict resolution: at most one live op per conflict key — the
    // maximum under (lamport, authorId, opId).
    const std::string key = conflictKeyOf(op);
    const Operation* live = log_.liveForKey(key);
    if (live != nullptr && opOutranks(*live, op)) {
        // Existing live op strictly outranks this one: record the loser
        // (conflicted) without touching the db.
        op.conflicted = true;
        const uint64_t seq = log_.record(std::move(op)).value_or(0);
        out.seq = seq;
        out.recorded = true;
        out.conflicted = true;
        out.winner = live;
        out.loser = log_.at(seq);
        return out;
    }

    // This op is (or becomes) the live winner. Apply FIRST: a db
    // failure leaves the log untouched so the op can be retried after
    // its target exists, and the displaced op stays live.
    auto applied = applyToDb(op);
    if (!applied) {
        out.applyError = applied.error;
        return out;
    }

    // Winner path: displace the previous live op (if any), then record.
    if (live != nullptr) {
        out.loser = live;  // pointer stays valid (std::map node)
        log_.markConflicted(live->seq);
    }
    const uint64_t seq = log_.record(std::move(op)).value_or(0);
    out.seq = seq;
    out.recorded = true;
    out.applied = db_ != nullptr;
    out.winner = log_.at(seq);
    return out;
}

Result<uint64_t> SyncEngine::submit(Operation op) {
    // Fill identity fields before validation so opId/authorId checks
    // pass; ingest(isLocal) re-derives lamport/timestamp deterministically.
    op.authorId = authorId_;
    if (op.opId.empty()) op.opId = newOpId();
    const std::string verr = validateOperation(op);
    if (!verr.empty()) {
        return Result<uint64_t>::failure("submit: " + verr);
    }
    IngestOutcome oc = ingest(std::move(op), true);
    if (oc.duplicate) {
        return Result<uint64_t>::failure("submit: duplicate opId");
    }
    if (!oc.applyError.empty()) {
        return Result<uint64_t>::failure("submit: " + oc.applyError);
    }
    return Result<uint64_t>::success(oc.seq);
}

std::vector<Operation> SyncEngine::localOps() const {
    std::vector<Operation> out;
    for (const auto& [seq, op] : log_.ops()) {
        (void)seq;
        if (op.authorId == authorId_) out.push_back(op);
    }
    return out;
}

std::vector<Operation> SyncEngine::opsSince(uint64_t sinceSeq) const {
    return log_.opsSince(sinceSeq);
}

Result<MergeReport> SyncEngine::merge(std::span<const Operation> remote) {
    MergeReport report;

    // Sort DESCENDING by the LWW total order: the eventual winner of a
    // conflict key is applied first and losers are recorded conflicted
    // without touching the db — deterministic regardless of input order.
    std::vector<const Operation*> sorted;
    sorted.reserve(remote.size());
    for (const Operation& op : remote) sorted.push_back(&op);
    std::sort(sorted.begin(), sorted.end(),
              [](const Operation* a, const Operation* b) {
                  return opOutranks(*a, *b);
              });

    for (const Operation* pop : sorted) {
        const std::string verr = validateOperation(*pop);
        if (!verr.empty()) {
            report.rejected.push_back({pop->opId, "merge: " + verr});
            continue;
        }
        IngestOutcome oc = ingest(*pop, false);
        if (oc.duplicate) {
            ++report.duplicates;
            continue;
        }
        if (!oc.applyError.empty()) {
            report.rejected.push_back({pop->opId, oc.applyError});
            continue;
        }
        ++report.recorded;
        if (oc.applied) ++report.applied;
        if (oc.conflicted) ++report.conflicted;
        // Cross-author resolutions only: same-author supersede is normal
        // causal ordering, not a "conflict" for reporting purposes.
        if (oc.winner != nullptr && oc.loser != nullptr &&
            oc.winner->authorId != oc.loser->authorId) {
            report.conflicts.push_back({*oc.winner, *oc.loser});
        }
    }
    return Result<MergeReport>::success(std::move(report));
}

// ---- .reops JSON-lines codec ----

std::string operationToJson(const Operation& op) {
    Json j = Json::objectV();
    j.obj.emplace_back("v", jsonNum(1));
    j.obj.emplace_back("opId", jsonStr(op.opId));
    j.obj.emplace_back("author", jsonStr(op.authorId));
    j.obj.emplace_back("lamport", jsonNum(op.lamport));
    j.obj.emplace_back("ts", jsonNum(op.timestampMs));
    j.obj.emplace_back("seq", jsonNum(op.seq));
    j.obj.emplace_back("kind",
                       jsonStr(opKindName(op.kind) != nullptr
                                   ? opKindName(op.kind)
                                   : ""));
    j.obj.emplace_back("addr", jsonStr(hexU64(op.addr)));
    if (!op.target.empty()) j.obj.emplace_back("target", jsonStr(op.target));
    if (!op.str.empty()) j.obj.emplace_back("str", jsonStr(op.str));
    if (op.len != 0) j.obj.emplace_back("len", jsonNum(op.len));
    if (op.typeId != -1) j.obj.emplace_back("typeId", jsonNumI(op.typeId));
    if (op.count != 0) j.obj.emplace_back("count", jsonNum(op.count));
    if (op.end != 0) j.obj.emplace_back("end", jsonStr(hexU64(op.end)));
    if (op.from != 0) j.obj.emplace_back("from", jsonStr(hexU64(op.from)));
    if (op.to != 0) j.obj.emplace_back("to", jsonStr(hexU64(op.to)));
    if (op.xrefKind != 0) j.obj.emplace_back("xrefKind", jsonNum(op.xrefKind));
    if (op.commentKind != kCommentEol)
        j.obj.emplace_back("commentKind", jsonNum(op.commentKind));
    if (!op.bytes.empty()) {
        std::string hex;
        hex.reserve(op.bytes.size() * 2);
        for (uint8_t b : op.bytes) {
            char buf[4];
            std::snprintf(buf, sizeof(buf), "%02x", b);
            hex += buf;
        }
        j.obj.emplace_back("bytes", jsonStr(hex));
    }
    if (op.conflicted) j.obj.emplace_back("conflicted", Json::booleanV(true));

    std::string out;
    jsonDumpInto(out, j);
    return out;
}

Result<Operation> parseOperationJson(const std::string& line) {
    Json j;
    if (!JsonParser::parse(line, j) || j.type != Json::Type::Obj) {
        return Result<Operation>::failure("invalid JSON object");
    }
    Operation op;

    // Format version: required, must be 1.
    const Json* v = j.find("v");
    uint64_t ver = 0;
    if (!jsonToU64(v, ver) || ver != 1) {
        return Result<Operation>::failure("unsupported/missing format version");
    }

    auto reqStr = [&](const char* key, std::string& dst) -> bool {
        return jsonToStr(j.find(key), dst) && !dst.empty();
    };
    if (!reqStr("opId", op.opId))
        return Result<Operation>::failure("missing/empty opId");
    if (!reqStr("author", op.authorId))
        return Result<Operation>::failure("missing/empty author");

    // kind (required)
    std::string kindName;
    if (!jsonToStr(j.find("kind"), kindName))
        return Result<Operation>::failure("missing kind");
    auto kind = opKindFromName(kindName);
    if (!kind)
        return Result<Operation>::failure("unknown kind '" + kindName + "'");
    op.kind = *kind;

    // identity/ordering (optional on the wire; defaults are sane)
    uint64_t tmp = 0;
    if (const Json* f = j.find("lamport")) {
        if (!jsonToU64(f, tmp)) return Result<Operation>::failure("bad lamport");
        op.lamport = tmp;
    }
    if (const Json* f = j.find("ts")) {
        if (!jsonToU64(f, tmp)) return Result<Operation>::failure("bad ts");
        op.timestampMs = tmp;
    }
    if (const Json* f = j.find("seq")) {
        if (!jsonToU64(f, tmp)) return Result<Operation>::failure("bad seq");
        op.seq = tmp;
    }
    jsonToBool(j.find("conflicted"), op.conflicted);

    // addresses (emitted as "0x..." strings; numbers tolerated)
    auto optAddr = [&](const char* key, Addr& dst) -> bool {
        const Json* f = j.find(key);
        if (!f) return true;
        return jsonToAddr(f, dst);
    };
    if (!optAddr("addr", op.addr))
        return Result<Operation>::failure("bad addr");
    if (!optAddr("end", op.end))
        return Result<Operation>::failure("bad end");
    if (!optAddr("from", op.from))
        return Result<Operation>::failure("bad from");
    if (!optAddr("to", op.to))
        return Result<Operation>::failure("bad to");

    // payload
    jsonToStr(j.find("target"), op.target);
    jsonToStr(j.find("str"), op.str);
    if (const Json* f = j.find("len")) {
        if (!jsonToU64(f, tmp))
            return Result<Operation>::failure("bad len");
        op.len = tmp;
    }
    if (const Json* f = j.find("typeId")) {
        int64_t t = -1;
        if (!jsonToI64(f, t))
            return Result<Operation>::failure("bad typeId");
        op.typeId = t;
    }
    if (const Json* f = j.find("count")) {
        if (!jsonToU64(f, tmp))
            return Result<Operation>::failure("bad count");
        op.count = tmp;
    }
    if (const Json* f = j.find("xrefKind")) {
        if (!jsonToU64(f, tmp) || tmp > 0xFF)
            return Result<Operation>::failure("bad xrefKind");
        op.xrefKind = static_cast<uint8_t>(tmp);
    }
    if (const Json* f = j.find("commentKind")) {
        if (!jsonToU64(f, tmp) || tmp > 0xFF)
            return Result<Operation>::failure("bad commentKind");
        op.commentKind = static_cast<uint8_t>(tmp);
    }
    if (const Json* f = j.find("bytes")) {
        if (f->type != Json::Type::Str)
            return Result<Operation>::failure("bad bytes");
        const std::string& hex = f->str;
        if (hex.size() % 2 != 0)
            return Result<Operation>::failure("odd-length bytes hex");
        op.bytes.reserve(hex.size() / 2);
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < hex.size(); i += 2) {
            const int hi = nib(hex[i]), lo = nib(hex[i + 1]);
            if (hi < 0 || lo < 0)
                return Result<Operation>::failure("bad bytes hex");
            op.bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
        }
    }

    const std::string verr = validateOperation(op);
    if (!verr.empty()) {
        return Result<Operation>::failure(verr);
    }
    return Result<Operation>::success(std::move(op));
}

// ---- file-based sync ----

std::string SyncEngine::sidecarPathFor(const std::string& dbPath) {
    std::filesystem::path p(dbPath);
    if (p.extension() == ".reproj") {
        p.replace_extension(".reops");
    } else {
        p += ".reops";
    }
    return p.string();
}

namespace {
// Parses every non-blank line of `text` as an Operation. Two-phase:
// returns failure on the FIRST bad line (with 1-based line number),
// having applied nothing.
Result<std::vector<Operation>> parseOpLines(const std::string& path,
                                            const std::string& text) {
    std::vector<Operation> ops;
    const std::vector<std::string> lines = splitLines(text);
    for (size_t i = 0; i < lines.size(); ++i) {
        auto op = parseOperationJson(lines[i]);
        if (!op) {
            return Result<std::vector<Operation>>::failure(
                path + ":" + std::to_string(i + 1) + ": " + op.error);
        }
        ops.push_back(std::move(op.value));
    }
    return Result<std::vector<Operation>>::success(std::move(ops));
}

Result<void> writeOpsFile(const std::string& path,
                          std::span<const Operation> ops) {
    std::string data;
    data.reserve(ops.size() * 160);
    for (const Operation& op : ops) {
        data += operationToJson(op);
        data += '\n';
    }
    return writeWholeFile(path, data);
}
}  // namespace

Result<void> SyncEngine::writeOpsToFile(const std::string& path,
                                        std::span<const Operation> ops) {
    return writeOpsFile(path, ops);
}

Result<void> SyncEngine::saveLog(const std::string& path) const {
    std::vector<Operation> ops;
    ops.reserve(log_.size());
    for (const auto& [seq, op] : log_.ops()) {
        (void)seq;
        ops.push_back(op);
    }
    return writeOpsFile(path, ops);
}

Result<size_t> SyncEngine::loadLog(const std::string& path) {
    auto text = readWholeFile(path);
    if (!text) return Result<size_t>::failure(text.error);
    auto parsed = parseOpLines(path, text.value);
    if (!parsed) return Result<size_t>::failure(parsed.error);
    // Missing file = empty log, not an error? Keep strict: caller asked
    // to load a specific path; absence is a clean failure they can
    // special-case via std::filesystem::exists.
    size_t recorded = 0;
    for (Operation& op : parsed.value) {
        if (log_.record(std::move(op))) ++recorded;
    }
    return Result<size_t>::success(recorded);
}

Result<size_t> SyncEngine::exportDelta(const std::string& path,
                                       uint64_t sinceSeq) const {
    const std::vector<Operation> ops = log_.opsSince(sinceSeq);
    auto w = writeOpsFile(path, ops);
    if (!w) return Result<size_t>::failure(w.error);
    return Result<size_t>::success(ops.size());
}

Result<size_t> SyncEngine::importDelta(const std::string& path) {
    auto text = readWholeFile(path);
    if (!text) return Result<size_t>::failure(text.error);
    // Two-phase: parse everything before applying anything, so a
    // corrupt file leaves the engine untouched.
    auto parsed = parseOpLines(path, text.value);
    if (!parsed) return Result<size_t>::failure(parsed.error);
    auto report = merge(parsed.value);
    if (!report) return Result<size_t>::failure(report.error);
    return Result<size_t>::success(report.value.recorded);
}

Result<void> SyncEngine::saveSidecar() const {
    if (sidecar_.empty()) {
        return Result<void>::failure("no sidecar path set");
    }
    return saveLog(sidecar_);
}

Result<size_t> SyncEngine::loadSidecar() {
    if (sidecar_.empty()) {
        return Result<size_t>::failure("no sidecar path set");
    }
    return loadLog(sidecar_);
}

}  // namespace dc
