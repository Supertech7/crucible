// JSON-lines RPC protocol primitives — see include/dc/rpcproto.hpp.
// Extracted from src/cli/rpc.cpp so the wire-format layer (JSON parse,
// param accessors, per-line frame building) is linkable from libdc
// consumers such as the dc_fuzz harness, not just the riscv-decomp exe.

#include "dc/rpcproto.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace dc {

// ---------------------------------------------------------------------------
// JSON value, parser, serializer (subset: null/bool/number/string/array/object)
// ---------------------------------------------------------------------------

JsonParser::JsonParser(const std::string& text)
    : text_(text), pos_(0), depth_(0) {}

bool JsonParser::parse(const std::string& text, Json& out) {
    JsonParser p(text);
    p.skipWs();
    if (!p.value(out)) return false;
    p.skipWs();
    return p.pos_ == p.text_.size();
}

void JsonParser::skipWs() {
    while (pos_ < text_.size() &&
           (text_[pos_] == ' ' || text_[pos_] == '\t' ||
            text_[pos_] == '\n' || text_[pos_] == '\r')) {
        ++pos_;
    }
}
bool JsonParser::consume(char c) {
    if (pos_ < text_.size() && text_[pos_] == c) {
        ++pos_;
        return true;
    }
    return false;
}
bool JsonParser::literal(const char* word) {
    const size_t n = std::strlen(word);
    if (text_.compare(pos_, n, word) == 0) {
        pos_ += n;
        return true;
    }
    return false;
}

bool JsonParser::value(Json& out) {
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

bool JsonParser::number(Json& out) {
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
void JsonParser::appendUtf8(std::string& out, uint32_t cp) {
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

bool JsonParser::hex4(uint32_t& cp) {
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

bool JsonParser::string(Json& out) {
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

bool JsonParser::array(Json& out) {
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

bool JsonParser::object(Json& out) {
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

namespace {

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

}  // namespace

std::string jsonDump(const Json& j) {
    std::string out;
    jsonDumpInto(out, j);
    return out;
}

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------

const Json* rpcParam(const Json& params, const char* key) {
    return params.find(key);
}

std::string rpcParamString(const Json& params, const char* key,
                           const std::string& fallback) {
    const Json* v = rpcParam(params, key);
    if (!v || v->type != Json::Type::Str) return fallback;
    return v->str;
}

bool rpcParamBool(const Json& params, const char* key) {
    const Json* v = rpcParam(params, key);
    return v && v->type == Json::Type::Bool && v->boolean;
}

std::string rpcRequestElf(const Json& params, const std::string& fallback) {
    for (const char* key : {"elf", "path", "file", "binary"}) {
        const Json* v = rpcParam(params, key);
        if (v && v->type == Json::Type::Str && !v->str.empty())
            return v->str;
    }
    if (!fallback.empty()) return fallback;
    throw RpcError("missing params.elf (no binary opened at spawn either)");
}

std::string rpcJsonScalar(const Json& v) {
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

// ---------------------------------------------------------------------------
// Per-line frame builder
// ---------------------------------------------------------------------------

Json rpcHandleLine(const std::string& line, const RpcMethodFn& call) {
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
        resp.set("result", call(m->str, params));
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

}  // namespace dc
