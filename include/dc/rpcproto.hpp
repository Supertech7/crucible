#pragma once

// JSON-lines RPC protocol primitives shared by the --rpc daemon
// (src/cli/rpc.cpp) and the fuzz harness (tests/fuzz/fuzz_driver.cpp).
//
// This header owns the wire-format layer ONLY — the JSON value type, the
// recursive-descent parser/serializer (null/bool/number/string/array/
// object subset, depth-capped), the request parameter accessors, and the
// per-line frame builder (parse -> dispatch -> {id,result|error}). The
// method implementations (decompile/disasm/rename/...) stay in the CLI;
// callers supply a method handler via RpcMethodFn.
//
//   -> {"id":N,"method":"decompile","params":{"elf":"...","func":"main"}}
//   <- {"id":N,"result": ...}   or   {"id":N,"error":{"message":"..."}}
//
// JSON: numbers keep their literal text (numRaw) so large ids round-trip
// exactly through parse -> dump. No external dependencies.

#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dc {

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
    static bool parse(const std::string& text, Json& out);

  private:
    explicit JsonParser(const std::string& text);

    const std::string& text_;
    size_t pos_;
    size_t depth_;

    // Bounds recursion on attacker-controlled input.
    static constexpr size_t kMaxDepth = 512;

    void skipWs();
    bool consume(char c);
    bool literal(const char* word);
    bool value(Json& out);
    bool number(Json& out);
    static void appendUtf8(std::string& out, uint32_t cp);
    bool hex4(uint32_t& cp);
    bool string(Json& out);
    bool array(Json& out);
    bool object(Json& out);
};

// Serializes a Json value to its JSON text form.
std::string jsonDump(const Json& j);

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------

// Error thrown by method handlers; caught per-request by rpcHandleLine and
// turned into an {"error":{"message":...}} frame.
struct RpcError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

const Json* rpcParam(const Json& params, const char* key);

std::string rpcParamString(const Json& params, const char* key,
                           const std::string& fallback = "");

bool rpcParamBool(const Json& params, const char* key);

// The binary under operation. The extension sends `elf` (absolute path);
// `path`/`file`/`binary` are accepted as aliases. `fallback` is the
// spawn-time positional ELF. Throws RpcError when nothing names a binary.
std::string rpcRequestElf(const Json& params, const std::string& fallback);

// Stringify one JSON scalar for --emulate's numeric arg list.
std::string rpcJsonScalar(const Json& v);

// ---------------------------------------------------------------------------
// Per-line frame builder
// ---------------------------------------------------------------------------

// Method dispatch callback: given the method name and the request's
// params object, return the result Json (or throw RpcError /
// std::exception to produce an error frame).
using RpcMethodFn = std::function<Json(const std::string& method,
                                       const Json& params)>;

// Builds the response frame for one request line: parse -> extract
// {id,method,params} -> call `call` -> {id,result} or {id,error}.
// Malformed lines, unknown ids, missing methods and handler exceptions
// all produce error frames; the caller (daemon or fuzz stub) never dies
// on a bad request.
Json rpcHandleLine(const std::string& line, const RpcMethodFn& call);

}  // namespace dc
