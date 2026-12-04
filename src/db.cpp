// Persistent interactive program database (`.reproj`) — see db.hpp for the
// design overview. Slice 1: schema, CRUD, WAL storage, command-pattern
// undo/redo persisted in undo_log/user_tx, BinaryImage + legacy .dcproj
// importers.
//
// Undo model: every row-level mutation is bracketed by loggedWrite(), which
// snapshots the affected row as JSON before/after the write and appends a
// (tx_id, seq, table, op, rowid, old_json, new_json) delta. undo()/redo()
// replay deltas inside their own SQLite transaction with replaying_=true so
// replay itself is never logged. user_tx.state tracks done/undone/dead:
// undo picks the newest 'done', redo the oldest 'undone', and any new
// commit marks all 'undone' rows 'dead' (standard redo-stack invalidation).
// Because undo_log is ordinary table data, history survives close/reopen.
//
// JSON delta encoding (internal, not a general JSON impl): rows serialize
// as {"col":scalar,...} where scalar is null | integer | "string" |
// {"__blob__":"<hex>"}. The parser accepts exactly that shape.

#include "dc/db.hpp"
#include "dc/demangle.hpp"

#include "sqlite3.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <map>
#include <set>
#include <unordered_map>

namespace dc {

// Prepared-statement RAII (private nested type, defined here for db.cpp).
struct ReprojDb::Stmt {
    sqlite3_stmt* s = nullptr;
    ~Stmt() { sqlite3_finalize(s); }
    Stmt() = default;
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& o) noexcept : s(o.s) { o.s = nullptr; }
    Stmt& operator=(Stmt&& o) noexcept {
        if (this != &o) {
            sqlite3_finalize(s);
            s = o.s;
            o.s = nullptr;
        }
        return *this;
    }
};

namespace {

constexpr const char* kSchemaVersionKey = "schema_version";

// Defined in the PB (de)serialization block near the bottom of this file
// (functions.proto format, shared with serializeExtras).
bool deserializeExtras(std::span<const uint8_t> d, FunctionExtras& out);
std::vector<uint8_t> serializeExtras(const FunctionExtras& e);

std::string nowString() {
    return std::to_string(static_cast<long long>(std::time(nullptr)));
}

std::string sqliteErr(sqlite3* db, const std::string& what) {
    char buf[512];
    std::snprintf(buf, sizeof(buf), "%s: %s", what.c_str(),
                  db ? sqlite3_errmsg(db) : "no database");
    return buf;
}

// ---- bind helpers ----

Result<void> bindInt(sqlite3_stmt* st, int idx, int64_t v) {
    if (sqlite3_bind_int64(st, idx, v) != SQLITE_OK)
        return Result<void>::failure("bind int failed");
    return Result<void>::success();
}
Result<void> bindText(sqlite3_stmt* st, int idx, const std::string& v) {
    if (sqlite3_bind_text(st, idx, v.data(),
                          static_cast<int>(v.size()), SQLITE_TRANSIENT) !=
        SQLITE_OK)
        return Result<void>::failure("bind text failed");
    return Result<void>::success();
}
Result<void> bindBlob(sqlite3_stmt* st, int idx,
                      std::span<const uint8_t> v) {
    // sqlite3_bind_blob with a null pointer binds SQL NULL, not an empty
    // blob — use a valid pointer so empty blobs stay NOT NULL-safe.
    static const uint8_t kEmpty = 0;
    const void* ptr = v.empty() ? static_cast<const void*>(&kEmpty)
                                : static_cast<const void*>(v.data());
    if (sqlite3_bind_blob(st, idx, ptr, static_cast<int>(v.size()),
                          SQLITE_TRANSIENT) != SQLITE_OK)
        return Result<void>::failure("bind blob failed");
    return Result<void>::success();
}
Result<void> bindNull(sqlite3_stmt* st, int idx) {
    if (sqlite3_bind_null(st, idx) != SQLITE_OK)
        return Result<void>::failure("bind null failed");
    return Result<void>::success();
}

// ---- step / column helpers ----

// Returns true when a row is available, false on SQLITE_DONE.
Result<bool> stepRow(sqlite3_stmt* st, sqlite3* db) {
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) return Result<bool>::success(true);
    if (rc == SQLITE_DONE) return Result<bool>::success(false);
    return Result<bool>::failure(sqliteErr(db, "step failed"));
}

Result<void> stepDone(sqlite3_stmt* st, sqlite3* db) {
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) return Result<void>::success();
    return Result<void>::failure(sqliteErr(db, "step failed"));
}

int64_t colInt(sqlite3_stmt* st, int i) {
    return sqlite3_column_int64(st, i);
}
std::string colText(sqlite3_stmt* st, int i) {
    const auto* p = sqlite3_column_text(st, i);
    const int n = sqlite3_column_bytes(st, i);
    if (!p || n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p),
                       static_cast<size_t>(n));
}
std::vector<uint8_t> colBlob(sqlite3_stmt* st, int i) {
    const auto* p = sqlite3_column_blob(st, i);
    const int n = sqlite3_column_bytes(st, i);
    std::vector<uint8_t> out;
    if (p && n > 0)
        out.assign(static_cast<const uint8_t*>(p),
                   static_cast<const uint8_t*>(p) + n);
    return out;
}
bool colIsNull(sqlite3_stmt* st, int i) {
    return sqlite3_column_type(st, i) == SQLITE_NULL;
}

// ---- hex helpers for blob JSON encoding ----

std::string toHex(std::span<const uint8_t> data) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0xf]);
    }
    return out;
}

bool hexVal(char c, int& v) {
    if (c >= '0' && c <= '9') { v = c - '0'; return true; }
    if (c >= 'a' && c <= 'f') { v = c - 'a' + 10; return true; }
    if (c >= 'A' && c <= 'F') { v = c - 'A' + 10; return true; }
    return false;
}

Result<std::vector<uint8_t>> fromHex(const std::string& hex) {
    if (hex.size() % 2 != 0)
        return Result<std::vector<uint8_t>>::failure("odd hex length");
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = 0, lo = 0;
        if (!hexVal(hex[i], hi) || !hexVal(hex[i + 1], lo))
            return Result<std::vector<uint8_t>>::failure("bad hex digit");
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

// ---- minimal JSON for undo deltas ----
// Value kinds: null | integer | string | blob (hex in s).

struct JVal {
    enum Kind : uint8_t { Null, Int, Str, Blob } kind = Null;
    int64_t i = 0;
    std::string s;
};

std::string jsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

void appendJVal(std::string& out, const JVal& v) {
    switch (v.kind) {
        case JVal::Null: out += "null"; break;
        case JVal::Int: out += std::to_string(v.i); break;
        case JVal::Str: out += '"'; out += jsonEscape(v.s); out += '"'; break;
        case JVal::Blob:
            out += "{\"__blob__\":\"";
            out += v.s;
            out += "\"}";
            break;
    }
}

// Row -> JSON: {"col":scalar,...} in sqlite column order.
std::string rowToJsonImpl(sqlite3_stmt* st) {
    const int n = sqlite3_column_count(st);
    std::string out = "{";
    for (int i = 0; i < n; ++i) {
        if (i) out += ',';
        out += '"';
        out += jsonEscape(sqlite3_column_name(st, i));
        out += "\":";
        JVal v;
        switch (sqlite3_column_type(st, i)) {
            case SQLITE_INTEGER:
                v.kind = JVal::Int;
                v.i = sqlite3_column_int64(st, i);
                break;
            case SQLITE_TEXT:
                v.kind = JVal::Str;
                v.s = colText(st, i);
                break;
            case SQLITE_BLOB:
                v.kind = JVal::Blob;
                v.s = toHex(colBlob(st, i));
                break;
            default:
                v.kind = JVal::Null;
                break;
        }
        appendJVal(out, v);
    }
    out += '}';
    return out;
}

// ---- JSON parser (subset: flat object of scalars + {"__blob__":hex}) ----

struct JParser {
    const char* p;
    const char* end;
    std::string err;

    void ws() {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
            ++p;
    }
    bool fail(const char* m) {
        if (err.empty()) err = m;
        return false;
    }
    bool lit(const char* w) {
        const size_t n = std::strlen(w);
        if (static_cast<size_t>(end - p) < n || std::memcmp(p, w, n) != 0)
            return fail("bad literal");
        p += n;
        return true;
    }
    static void utf8(std::string& out, uint32_t cp) {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else {
            out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        }
    }
    bool hex4(uint32_t& v) {
        if (end - p < 4) return fail("truncated \\u");
        v = 0;
        for (int i = 0; i < 4; ++i) {
            int d;
            if (!hexVal(p[i], d)) return fail("bad \\u digit");
            v = (v << 4) | static_cast<uint32_t>(d);
        }
        p += 4;
        return true;
    }
    bool parseString(std::string& out) {
        if (p >= end || *p != '"') return fail("expected string");
        ++p;
        out.clear();
        while (p < end) {
            char c = *p++;
            if (c == '"') return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (p >= end) return fail("trailing escape");
            char e = *p++;
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp;
                    if (!hex4(cp)) return false;
                    if (cp >= 0xd800 && cp <= 0xdbff && end - p >= 6 &&
                        p[0] == '\\' && p[1] == 'u') {
                        p += 2;
                        uint32_t lo;
                        if (!hex4(lo)) return false;
                        if (lo >= 0xdc00 && lo <= 0xdfff) {
                            cp = 0x10000 + ((cp - 0xd800) << 10) +
                                 (lo - 0xdc00);
                        } else {
                            utf8(out, 0xfffd);
                            utf8(out, lo);
                            continue;
                        }
                    } else if (cp >= 0xd800 && cp <= 0xdfff) {
                        utf8(out, 0xfffd);
                        continue;
                    }
                    utf8(out, cp);
                    break;
                }
                default: return fail("bad escape");
            }
        }
        return fail("unterminated string");
    }
    bool parseInt(int64_t& v) {
        const char* start = p;
        if (p < end && *p == '-') ++p;
        if (p >= end || !std::isdigit(static_cast<unsigned char>(*p)))
            return fail("bad number");
        while (p < end && std::isdigit(static_cast<unsigned char>(*p))) ++p;
        // rowToJson only emits integers; reject fractions/exponents loudly.
        if (p < end && (*p == '.' || *p == 'e' || *p == 'E'))
            return fail("non-integer number");
        v = std::strtoll(std::string(start, p).c_str(), nullptr, 10);
        return true;
    }
    bool parseValue(JVal& v) {
        ws();
        if (p >= end) return fail("eof in value");
        switch (*p) {
            case 'n':
                if (!lit("null")) return false;
                v.kind = JVal::Null;
                return true;
            case 't':
                if (!lit("true")) return false;
                v.kind = JVal::Int; v.i = 1;
                return true;
            case 'f':
                if (!lit("false")) return false;
                v.kind = JVal::Int; v.i = 0;
                return true;
            case '"':
                v.kind = JVal::Str;
                return parseString(v.s);
            case '{':
                return parseBlobMarker(v);
            default:
                if (*p == '-' || std::isdigit(static_cast<unsigned char>(*p))) {
                    v.kind = JVal::Int;
                    return parseInt(v.i);
                }
                return fail("bad value");
        }
    }
    // {"__blob__":"<hex>"} -> JVal::Blob. Any other object is an error:
    // row JSON values are scalars only.
    bool parseBlobMarker(JVal& v) {
        ++p;  // '{'
        ws();
        std::string key;
        if (!parseString(key)) return false;
        ws();
        if (p >= end || *p != ':') return fail("expected ':'");
        ++p;
        JVal val;
        if (!parseValue(val)) return false;
        ws();
        if (p >= end || *p != '}') return fail("expected '}'");
        ++p;
        if (key != "__blob__" || val.kind != JVal::Str)
            return fail("unsupported nested object");
        v.kind = JVal::Blob;
        v.s = val.s;
        return true;
    }
};

// Parses a top-level row object into ordered (column, value) pairs.
bool parseRowJson(const std::string& json,
                  std::vector<std::pair<std::string, JVal>>& out,
                  std::string& err) {
    JParser ps{json.data(), json.data() + json.size(), {}};
    ps.ws();
    if (ps.p >= ps.end || *ps.p != '{') {
        err = "row json is not an object";
        return false;
    }
    ++ps.p;
    ps.ws();
    if (ps.p < ps.end && *ps.p == '}') {
        err = "empty row json";
        return false;
    }
    while (true) {
        ps.ws();
        std::string key;
        if (!ps.parseString(key)) { err = ps.err; return false; }
        ps.ws();
        if (ps.p >= ps.end || *ps.p != ':') { err = "expected ':'"; return false; }
        ++ps.p;
        JVal val;
        if (!ps.parseValue(val)) { err = ps.err; return false; }
        out.emplace_back(std::move(key), std::move(val));
        ps.ws();
        if (ps.p >= ps.end) { err = "unterminated row json"; return false; }
        if (*ps.p == ',') { ++ps.p; continue; }
        if (*ps.p == '}') { ++ps.p; break; }
        err = "expected ',' or '}'";
        return false;
    }
    ps.ws();
    if (ps.p != ps.end) { err = "trailing data in row json"; return false; }
    return true;
}

// ---- schema ----

const char* kSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS segments(
    id INTEGER PRIMARY KEY,
    vaddr INTEGER NOT NULL,
    memsz INTEGER NOT NULL,
    filesz INTEGER NOT NULL,
    perms INTEGER NOT NULL,
    space INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS segment_bytes(
    segment_id INTEGER PRIMARY KEY,
    data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sections(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    addr INTEGER NOT NULL,
    size INTEGER NOT NULL,
    perms INTEGER NOT NULL,
    fileBacked INTEGER NOT NULL,
    fileOffset INTEGER NOT NULL,
    ord INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS items(
    addr INTEGER PRIMARY KEY,
    length INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    typeId INTEGER NOT NULL,
    count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS functions(
    addr INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    endAddr INTEGER NOT NULL,
    frameSize INTEGER NOT NULL,
    flags INTEGER NOT NULL,
    proto BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS symbols(
    id INTEGER PRIMARY KEY,
    addr INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind INTEGER NOT NULL,
    demangled TEXT NOT NULL,
    size INTEGER NOT NULL,
    priority INTEGER NOT NULL,
    src TEXT NOT NULL,
    ord INTEGER NOT NULL,
    UNIQUE(addr, name)
);
CREATE INDEX IF NOT EXISTS idx_symbols_addr ON symbols(addr);
CREATE TABLE IF NOT EXISTS xrefs(
    id INTEGER PRIMARY KEY,
    from_addr INTEGER NOT NULL,
    to_addr INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    UNIQUE(from_addr, to_addr, kind)
);
CREATE INDEX IF NOT EXISTS idx_xrefs_from ON xrefs(from_addr);
CREATE INDEX IF NOT EXISTS idx_xrefs_to ON xrefs(to_addr);
CREATE TABLE IF NOT EXISTS comments(
    id INTEGER PRIMARY KEY,
    addr INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_comments_addr ON comments(addr);
-- Structured findings (SARIF --sarif-in today; future native scanners).
-- `src` tags the producer so bulk clears stay scoped; `props` is a raw
-- JSON object carrying producer extras (section/peakEntropy/
-- fingerprints). `addr` is the finding's own anchor (0 = unanchored) —
-- unlike comments it is NOT snapped to a function entry.
CREATE TABLE IF NOT EXISTS findings(
    id INTEGER PRIMARY KEY,
    addr INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    uri TEXT NOT NULL,
    props TEXT NOT NULL,
    src TEXT NOT NULL,
    ord INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_addr ON findings(addr);
CREATE INDEX IF NOT EXISTS idx_findings_src ON findings(src);
CREATE TABLE IF NOT EXISTS bookmarks(
    addr INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS types(
    id INTEGER PRIMARY KEY,
    blob BLOB NOT NULL,
    label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS byte_patches(
    id INTEGER PRIMARY KEY,
    addr INTEGER NOT NULL,
    len INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    orig BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_byte_patches_addr ON byte_patches(addr);
CREATE TABLE IF NOT EXISTS relocations(
    id INTEGER PRIMARY KEY,
    offset INTEGER NOT NULL,
    target INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    addend INTEGER NOT NULL,
    symbol TEXT NOT NULL,
    ord INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS entry_points(
    ord INTEGER PRIMARY KEY,
    addr INTEGER NOT NULL
);
-- Retained source file image for patched-binary export (single row).
-- `format` is the BinaryImage::sourceFormat() tag (elf32/elf64/pe/
-- macho/ihex/srec/raw); `data` the original file bytes. Written
-- WITHOUT undo logging by importFromImage (the blob can be tens of
-- MiB and undo_log stores row JSON).
CREATE TABLE IF NOT EXISTS source_image(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    format TEXT NOT NULL,
    data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS undo_log(
    tx_id INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    table_name TEXT NOT NULL,
    op TEXT NOT NULL,
    rowid INTEGER NOT NULL,
    old_json TEXT,
    new_json TEXT,
    PRIMARY KEY(tx_id, seq)
);
CREATE TABLE IF NOT EXISTS user_tx(
    tx_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    state TEXT NOT NULL   -- open | done | undone | dead
);
)SQL";

// Image-derived tables cleared by importFromImage (analyst tables —
// functions, comments, bookmarks, types — are preserved).
const char* kImageTables[] = {
    "segment_bytes", "segments",     "sections",     "symbols",
    "relocations",   "entry_points", "items",        "xrefs",
    "byte_patches",
};

// Applies recorded byte_patches over one segment's pristine bytes.
void applyPatchesToSegment(std::vector<uint8_t>& buf, Addr vaddr,
                           const std::vector<BytePatch>& patches) {
    const Addr end = vaddr + buf.size();
    for (const auto& p : patches) {
        const Addr pend = p.addr + p.bytes.size();
        if (pend <= vaddr || p.addr >= end) continue;
        const Addr lo = std::max(p.addr, vaddr);
        const Addr hi = std::min(pend, end);
        const size_t srcOff = static_cast<size_t>(lo - p.addr);
        const size_t dstOff = static_cast<size_t>(lo - vaddr);
        const size_t n = static_cast<size_t>(hi - lo);
        if (srcOff + n <= p.bytes.size())
            std::memcpy(buf.data() + dstOff, p.bytes.data() + srcOff, n);
    }
}

// ==================== interactive-edit helpers ====================
// Item-interval surgery for the analyst edit ops (makeCode/makeData/
// undefine). Mirrors the claimRange/ensureUnexploredCoverage partitioning
// used by the analyzer (src/disasm.cpp, file-local there) but with
// analyst-wins semantics: EVERY overlapping item — Code/Data/String/
// Unexplored alike — is split into the parts outside the claim, which
// survive as remainder rows preserving kind/typeId/count.

// Effective covered end of an item row (length==0 reads as one byte,
// matching itemsInRange's overlap test).
uint64_t editItemEnd(const Item& it) {
    return it.addr + (it.length != 0 ? it.length : 1);
}

std::string editHex(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

// Fills every gap in [a,b) not covered by an existing item with
// kItemUnexplored rows (same algorithm as the analyzer's
// ensureUnexploredCoverage).
Result<void> fillUnexploredGaps(ReprojDb& db, Addr a, Addr b) {
    if (b <= a) return Result<void>::success();
    auto ovsR = db.itemsInRange(a, b);
    if (!ovsR) return Result<void>::failure(ovsR.error);
    const std::vector<Item>& ovs = ovsR.value;
    Addr cur = a;
    for (size_t guard = 0; guard < 4 * ovs.size() + 8 && cur < b; ++guard) {
        Addr reach = cur;
        for (const Item& it : ovs) {
            if (it.addr <= cur && editItemEnd(it) > cur &&
                editItemEnd(it) > reach)
                reach = static_cast<Addr>(editItemEnd(it));
        }
        if (reach > cur) {
            cur = std::min<Addr>(reach, b);
            continue;
        }
        Addr gapEnd = b;
        for (const Item& it : ovs) {
            if (it.addr > cur && it.addr < gapEnd) gapEnd = it.addr;
        }
        if (gapEnd <= cur) break;
        Item u;
        u.addr = cur;
        u.length = static_cast<uint32_t>(std::min<uint64_t>(
            gapEnd - cur, 0xffffffffull));
        u.kind = kItemUnexplored;
        u.typeId = -1;
        if (auto p = db.putItem(u); !p) return Result<void>::failure(p.error);
        cur = gapEnd;
    }
    return Result<void>::success();
}

// Replaces coverage of [start,end) with one item row of `kind`, splitting
// every overlapped item into its outside-the-claim remainders. See
// db.hpp for the exact contract (claim wins; Unexplored filler for
// unanchorable tails).
Result<void> replaceItemRange(ReprojDb& db, Addr start, Addr end,
                              uint8_t kind, int32_t typeId,
                              uint32_t count) {
    if (end <= start)
        return Result<void>::failure("empty item range");
    if (end - start > 0xffffffffull) end = start + 0xffffffffull;
    const uint32_t len = static_cast<uint32_t>(end - start);

    auto ovsR = db.itemsInRange(start, end);
    if (!ovsR) return Result<void>::failure(ovsR.error);
    const std::vector<Item>& ovs = ovsR.value;

    std::vector<Item> lefts;
    // Right tails all re-anchor at `end`; keep the furthest-reaching one
    // (first wins ties — itemsInRange is addr-ordered). Overlapping
    // items past `end` are inherently ambiguous; documented in db.hpp.
    Addr rightEnd = 0;
    Item rightProto;
    bool haveRight = false;

    for (const Item& u : ovs) {
        const Addr ue = static_cast<Addr>(editItemEnd(u));
        if (auto d = db.deleteItem(u.addr); !d)
            return Result<void>::failure(d.error);
        if (u.addr < start) {
            Item l;
            l.addr = u.addr;
            l.length = static_cast<uint32_t>(std::min<uint64_t>(
                start - u.addr, 0xffffffffull));
            l.kind = u.kind;
            l.typeId = u.typeId;
            l.count = u.count;
            lefts.push_back(l);
        }
        if (ue > end && (!haveRight || ue > rightEnd)) {
            rightEnd = ue;
            rightProto = u;
            haveRight = true;
        }
    }

    // The claim row.
    Item claim;
    claim.addr = start;
    claim.length = len;
    claim.kind = kind;
    claim.typeId = typeId;
    claim.count = count;
    if (auto p = db.putItem(claim); !p)
        return Result<void>::failure(p.error);

    // Left remainders keep their original start addresses (freed by the
    // deletes above — items.addr is unique).
    for (const Item& lr : lefts) {
        if (auto p = db.putItem(lr); !p)
            return Result<void>::failure(p.error);
    }

    // Right tail: anchor at the first address >= `end` that no surviving
    // item uses as its start (items.addr is the PK — putItem would
    // otherwise clobber the occupant). Advancing past an occupant's end
    // keeps the tail contiguous with the coverage that replaced it;
    // whatever [end,anchor) the survivors do not cover is refilled with
    // Unexplored below.
    if (haveRight) {
        Addr anchor = end;
        for (int guard = 0; guard < 128 && anchor < rightEnd; ++guard) {
            auto occ = db.getItem(anchor);
            if (!occ) return Result<void>::failure(occ.error);
            if (!occ->has_value()) break;
            const Addr oe = static_cast<Addr>(editItemEnd(*occ.value));
            if (oe <= anchor) {
                ++anchor;  // defensive: zero-progress occupant
                continue;
            }
            anchor = oe;
        }
        if (anchor < rightEnd) {
            Item r;
            r.addr = anchor;
            r.length = static_cast<uint32_t>(std::min<uint64_t>(
                rightEnd - anchor, 0xffffffffull));
            r.kind = rightProto.kind;
            r.typeId = rightProto.typeId;
            r.count = rightProto.count;
            if (auto p = db.putItem(r); !p)
                return Result<void>::failure(p.error);
        }
        if (auto f = fillUnexploredGaps(db, end, rightEnd); !f)
            return Result<void>::failure(f.error);
    }
    return Result<void>::success();
}

// Parses "0x.." hex or decimal into an Addr (mirrors the CLI's
// parseAddress but at u64 width for db-internal use).
bool parseDbAddr(const std::string& text, Addr& value) {
    if (text.empty()) return false;
    const bool hex = text.size() > 2 && text[0] == '0' &&
                     (text[1] == 'x' || text[1] == 'X');
    const char* const first = text.data() + (hex ? 2 : 0);
    const char* const last = text.data() + text.size();
    uint64_t parsed = 0;
    const auto result = std::from_chars(first, last, parsed,
                                        hex ? 16 : 10);
    if (result.ec != std::errc() || result.ptr != last) return false;
    value = parsed;
    return true;
}

// Splits a comma-separated "0x.." list (the dirty_functions meta set).
std::vector<Addr> parseAddrList(const std::string& text) {
    std::vector<Addr> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        const size_t comma = text.find(',', pos);
        const std::string tok = text.substr(
            pos, comma == std::string::npos ? std::string::npos
                                            : comma - pos);
        Addr a = 0;
        if (parseDbAddr(tok, a)) out.push_back(a);
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return out;
}

}  // namespace

// ============================ lifecycle ============================

ReprojDb::~ReprojDb() { close(); }

ReprojDb::ReprojDb(ReprojDb&& o) noexcept
    : db_(o.db_), path_(std::move(o.path_)), inUserTx_(o.inUserTx_),
      implicitTx_(o.implicitTx_), replaying_(o.replaying_), txId_(o.txId_),
      undoSeq_(o.undoSeq_) {
    o.db_ = nullptr;
    o.inUserTx_ = o.implicitTx_ = o.replaying_ = false;
    o.txId_ = o.undoSeq_ = 0;
}

ReprojDb& ReprojDb::operator=(ReprojDb&& o) noexcept {
    if (this != &o) {
        close();
        db_ = o.db_;
        path_ = std::move(o.path_);
        inUserTx_ = o.inUserTx_;
        implicitTx_ = o.implicitTx_;
        replaying_ = o.replaying_;
        txId_ = o.txId_;
        undoSeq_ = o.undoSeq_;
        o.db_ = nullptr;
        o.inUserTx_ = o.implicitTx_ = o.replaying_ = false;
        o.txId_ = o.undoSeq_ = 0;
    }
    return *this;
}

Result<void> ReprojDb::exec(const std::string& sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : sqlite3_errmsg(db_);
        sqlite3_free(err);
        return Result<void>::failure("sqlite exec failed: " + msg);
    }
    return Result<void>::success();
}

Result<ReprojDb::Stmt> ReprojDb::prepare(const std::string& sql) {
    ReprojDb::Stmt st;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr) != SQLITE_OK)
        return Result<ReprojDb::Stmt>::failure(
            sqliteErr(db_, "prepare failed: " + sql));
    return Result<ReprojDb::Stmt>::success(std::move(st));
}

std::string ReprojDb::lastError() const {
    return db_ ? sqlite3_errmsg(db_) : "no database";
}

Result<ReprojDb> ReprojDb::open(const std::string& path) {
    ReprojDb db;
    db.path_ = path;
    if (sqlite3_open(path.c_str(), &db.db_) != SQLITE_OK) {
        std::string msg = db.db_ ? sqlite3_errmsg(db.db_) : "open failed";
        if (db.db_) sqlite3_close(db.db_);
        db.db_ = nullptr;
        return Result<ReprojDb>::failure("cannot open reproj '" + path +
                                         "': " + msg);
    }
    // WAL + busy timeout per plan; synchronous=NORMAL is the standard
    // WAL durability/perf point.
    auto pragma = [&](const char* sql) {
        char* err = nullptr;
        sqlite3_exec(db.db_, sql, nullptr, nullptr, &err);
        if (err) sqlite3_free(err);
    };
    pragma("PRAGMA journal_mode=WAL");
    pragma("PRAGMA busy_timeout=5000");
    pragma("PRAGMA synchronous=NORMAL");
    pragma("PRAGMA foreign_keys=ON");

    // meta must exist before the version probe (fresh files have no
    // tables at all); the rest of the schema is created after the gate.
    if (auto r = db.exec(
            "CREATE TABLE IF NOT EXISTS meta("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL)");
        !r) {
        db.close();
        return Result<ReprojDb>::failure(r.error);
    }

    // Schema version gate: refuse databases written by a newer build.
    auto verStmt = db.prepare(
        "SELECT value FROM meta WHERE key='" +
        std::string(kSchemaVersionKey) + "'");
    if (!verStmt) {
        db.close();
        return Result<ReprojDb>::failure(verStmt.error);
    }
    auto row = stepRow(verStmt->s, db.db_);
    if (!row) {
        db.close();
        return Result<ReprojDb>::failure(row.error);
    }
    const bool isNew = !*row;
    if (!isNew) {
        const std::string v = colText(verStmt->s, 0);
        uint32_t ver = 0;
        try {
            ver = static_cast<uint32_t>(std::stoul(v));
        } catch (...) {
            ver = 0;
        }
        if (ver > kReprojSchemaVersion) {
            db.close();
            return Result<ReprojDb>::failure(
                "reproj schema version " + std::to_string(ver) +
                " is newer than supported " +
                std::to_string(kReprojSchemaVersion));
        }
    }
    sqlite3_finalize(verStmt->s);
    verStmt->s = nullptr;

    if (auto r = db.exec(kSchemaSql); !r) {
        db.close();
        return Result<ReprojDb>::failure(r.error);
    }
    if (isNew) {
        auto s1 = db.setMetaRaw(kSchemaVersionKey,
                                std::to_string(kReprojSchemaVersion));
        auto s2 = db.setMetaRaw("created", nowString());
        auto s3 = db.setMetaRaw("modified", nowString());
        auto s4 = db.setMetaRaw("tx_next", "0");
        if (!s1 || !s2 || !s3 || !s4) {
            std::string e = !s1 ? s1.error : !s2 ? s2.error
                              : !s3 ? s3.error : s4.error;
            db.close();
            return Result<ReprojDb>::failure(e);
        }
    }
    return Result<ReprojDb>::success(std::move(db));
}

Result<void> ReprojDb::close() {
    if (!db_) return Result<void>::success();
    if (inUserTx_) {
        exec("ROLLBACK");
        inUserTx_ = implicitTx_ = false;
        txId_ = undoSeq_ = 0;
    }
    sqlite3* d = db_;
    db_ = nullptr;
    inUserTx_ = implicitTx_ = replaying_ = false;
    if (sqlite3_close(d) != SQLITE_OK) {
        sqlite3_close(d);
        return Result<void>::failure("sqlite close failed");
    }
    return Result<void>::success();
}

template <typename F>
auto ReprojDb::withTx(const char* autoName, F&& fn)
    -> std::invoke_result_t<F> {
    using R = std::invoke_result_t<F>;
    if (inUserTx_) return fn();
    auto b = beginTxInternal(autoName, true);
    if (!b) return R::failure(b.error);
    R r = fn();
    if (r.ok) {
        auto c = commit();
        if (!c.ok) return R::failure(c.error);
    } else {
        rollback();
    }
    return r;
}

// ============================ meta ============================

Result<std::optional<std::string>> ReprojDb::getMeta(
    const std::string& key) {
    auto st = prepare("SELECT value FROM meta WHERE key=?1");
    if (!st) return Result<std::optional<std::string>>::failure(st.error);
    if (auto b = bindText(st->s, 1, key); !b)
        return Result<std::optional<std::string>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r) return Result<std::optional<std::string>>::failure(r.error);
    if (!*r)
        return Result<std::optional<std::string>>::success(std::nullopt);
    return Result<std::optional<std::string>>::success(colText(st->s, 0));
}

// Internal meta write WITHOUT undo logging — used for bookkeeping keys
// (schema_version, created, tx_next) during open/beginTx.
Result<void> ReprojDb::setMetaRaw(const std::string& key,
                                  const std::string& value) {
    auto st = prepare(
        "INSERT INTO meta(key,value) VALUES(?1,?2) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value");
    if (!st) return Result<void>::failure(st.error);
    if (auto b = bindText(st->s, 1, key); !b) return b;
    if (auto b = bindText(st->s, 2, value); !b) return b;
    return stepDone(st->s, db_);
}

Result<void> ReprojDb::setMeta(const std::string& key,
                               const std::string& value) {
    return withTx("set meta", [&]() -> Result<void> {
        // meta has a TEXT PK, so rowid != key; resolve it first.
        int64_t rid = -1;
        {
            auto st = prepare("SELECT rowid FROM meta WHERE key=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindText(st->s, 1, key); !b) return b;
            auto r = stepRow(st->s, db_);
            if (!r) return Result<void>::failure(r.error);
            if (*r) rid = colInt(st->s, 0);
        }
        return loggedWrite("meta", rid, [&]() -> Result<void> {
            if (rid >= 0) {
                auto st = prepare("UPDATE meta SET value=?1 WHERE key=?2");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindText(st->s, 1, value); !b) return b;
                if (auto b = bindText(st->s, 2, key); !b) return b;
                return stepDone(st->s, db_);
            }
            auto st = prepare("INSERT INTO meta(key,value) VALUES(?1,?2)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindText(st->s, 1, key); !b) return b;
            if (auto b = bindText(st->s, 2, value); !b) return b;
            return stepDone(st->s, db_);
        });
    });
}

// ============================ transactions & undo ============================

Result<void> ReprojDb::beginTxInternal(const std::string& name,
                                      bool implicit) {
    if (!db_) return Result<void>::failure("database is not open");
    if (inUserTx_)
        return Result<void>::failure("transaction already active");
    if (auto r = exec("BEGIN IMMEDIATE"); !r) return r;

    // Allocate a persistent tx id from the meta counter (survives
    // rollback-free commits; gaps after rollback are harmless).
    uint64_t next = 1;
    {
        auto st = prepare("SELECT value FROM meta WHERE key='tx_next'");
        if (!st) { exec("ROLLBACK"); return Result<void>::failure(st.error); }
        auto r = stepRow(st->s, db_);
        if (!r) { exec("ROLLBACK"); return Result<void>::failure(r.error); }
        if (*r) {
            try {
                next = std::stoull(colText(st->s, 0)) + 1;
            } catch (...) {
                next = 1;
            }
        }
    }
    if (auto r = setMetaRaw("tx_next", std::to_string(next)); !r) {
        exec("ROLLBACK");
        return r;
    }
    {
        auto st = prepare(
            "INSERT INTO user_tx(tx_id,name,state) VALUES(?1,?2,'open')");
        if (!st) { exec("ROLLBACK"); return Result<void>::failure(st.error); }
        if (auto b = bindInt(st->s, 1, static_cast<int64_t>(next)); !b) {
            exec("ROLLBACK");
            return b;
        }
        if (auto b = bindText(st->s, 2, name); !b) {
            exec("ROLLBACK");
            return b;
        }
        if (auto r = stepDone(st->s, db_); !r) {
            exec("ROLLBACK");
            return r;
        }
    }
    txId_ = next;
    undoSeq_ = 0;
    inUserTx_ = true;
    implicitTx_ = implicit;
    return Result<void>::success();
}

Result<void> ReprojDb::beginUserTransaction(const std::string& name) {
    return beginTxInternal(name, false);
}

Result<void> ReprojDb::commit() {
    if (!db_ || !inUserTx_)
        return Result<void>::failure("no user transaction active");
    // Invalidate the redo stack, then mark this tx done — all inside the
    // SQLite transaction so a failed COMMIT stays consistent.
    if (auto r = exec("UPDATE user_tx SET state='dead' "
                      "WHERE state='undone'");
        !r) {
        exec("ROLLBACK");
        inUserTx_ = implicitTx_ = false;
        return r;
    }
    {
        auto st = prepare(
            "UPDATE user_tx SET state='done' WHERE tx_id=?1");
        if (!st) {
            exec("ROLLBACK");
            inUserTx_ = false;
            return Result<void>::failure(st.error);
        }
        if (auto b = bindInt(st->s, 1, static_cast<int64_t>(txId_)); !b) {
            exec("ROLLBACK");
            inUserTx_ = false;
            return b;
        }
        if (auto r = stepDone(st->s, db_); !r) {
            exec("ROLLBACK");
            inUserTx_ = false;
            return r;
        }
    }
    {
        auto st = prepare("UPDATE meta SET value=?1 WHERE key='modified'");
        if (st) {
            bindText(st->s, 1, nowString());
            stepDone(st->s, db_);
        }
    }
    if (auto r = exec("COMMIT"); !r) {
        exec("ROLLBACK");
        inUserTx_ = implicitTx_ = false;
        return r;
    }
    inUserTx_ = implicitTx_ = false;
    txId_ = 0;
    undoSeq_ = 0;
    return Result<void>::success();
}

Result<void> ReprojDb::rollback() {
    if (!db_) return Result<void>::failure("database is not open");
    if (!inUserTx_)
        return Result<void>::failure("no user transaction active");
    // ROLLBACK also discards the user_tx row and undo_log deltas written
    // inside this transaction.
    if (auto r = exec("ROLLBACK"); !r) return r;
    inUserTx_ = implicitTx_ = false;
    txId_ = 0;
    undoSeq_ = 0;
    return Result<void>::success();
}

// ============================ undo logging ============================

std::string ReprojDb::rowToJson(sqlite3_stmt* stmt) {
    return rowToJsonImpl(stmt);
}

Result<std::optional<std::string>> ReprojDb::rowJson(const char* table,
                                                     int64_t rowid) {
    if (rowid < 0)
        return Result<std::optional<std::string>>::success(std::nullopt);
    std::string sql = "SELECT * FROM \"";
    sql += table;
    sql += "\" WHERE rowid=?1";
    auto st = prepare(sql);
    if (!st) return Result<std::optional<std::string>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, rowid); !b)
        return Result<std::optional<std::string>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r) return Result<std::optional<std::string>>::failure(r.error);
    if (!*r)
        return Result<std::optional<std::string>>::success(std::nullopt);
    return Result<std::optional<std::string>>::success(rowToJson(st->s));
}

void ReprojDb::logDelta(int64_t txId, uint64_t seq, const char* table,
                        const char* op, int64_t rowid,
                        const std::optional<std::string>& oldJson,
                        const std::optional<std::string>& newJson) {
    // Called only inside a user transaction with replaying_ == false.
    auto st = prepare(
        "INSERT INTO undo_log(tx_id,seq,table_name,op,rowid,old_json,"
        "new_json) VALUES(?1,?2,?3,?4,?5,?6,?7)");
    if (!st) return;  // a logging failure must not corrupt the write path
    bindInt(st->s, 1, txId);
    bindInt(st->s, 2, static_cast<int64_t>(seq));
    bindText(st->s, 3, table);
    bindText(st->s, 4, op);
    bindInt(st->s, 5, rowid);
    if (oldJson) bindText(st->s, 6, *oldJson); else bindNull(st->s, 6);
    if (newJson) bindText(st->s, 7, *newJson); else bindNull(st->s, 7);
    stepDone(st->s, db_);
}

Result<void> ReprojDb::loggedWrite(
    const char* table, int64_t rowid,
    const std::function<Result<void>()>& write) {
    // Snapshot BEFORE the write (only when logging is active).
    std::optional<std::string> oldJson;
    if (inUserTx_ && !replaying_) {
        auto old = rowJson(table, rowid);
        if (!old) return Result<void>::failure(old.error);
        oldJson = *old;
    }
    auto w = write();
    if (!w) return w;
    if (!inUserTx_ || replaying_) return Result<void>::success();

    // Inserts pass rowid=-1; recover the assigned rowid.
    const int64_t eff = rowid >= 0 ? rowid : sqlite3_last_insert_rowid(db_);
    auto nw = rowJson(table, eff);
    if (!nw) return Result<void>::failure(nw.error);

    const char* op = nullptr;
    if (!oldJson.has_value() && nw->has_value()) op = "insert";
    else if (oldJson.has_value() && !nw->has_value()) op = "delete";
    else if (oldJson.has_value() && nw->has_value()) op = "update";
    if (!op) return Result<void>::success();  // row unchanged
    logDelta(txId_, ++undoSeq_, table, op, eff, oldJson, *nw);
    return Result<void>::success();
}

Result<void> ReprojDb::applyJsonRow(const char* table, int64_t rowid,
                                    const std::string& json,
                                    bool insert) {
    std::vector<std::pair<std::string, JVal>> cols;
    std::string err;
    if (!parseRowJson(json, cols, err))
        return Result<void>::failure("corrupt undo json for " +
                                     std::string(table) + ": " + err);
    if (cols.empty())
        return Result<void>::failure("empty column set in undo json");

    auto quote = [](const std::string& ident) {
        std::string q = "\"";
        for (char c : ident) {
            if (c == '"') q += "\"\"";
            else q.push_back(c);
        }
        q += "\"";
        return q;
    };

    std::string sql;
    int bindBase = 1;
    if (insert) {
        sql = "INSERT INTO " + quote(table) + " (";
        for (size_t i = 0; i < cols.size(); ++i) {
            if (i) sql += ',';
            sql += quote(cols[i].first);
        }
        sql += ") VALUES (";
        for (size_t i = 0; i < cols.size(); ++i) {
            if (i) sql += ',';
            sql += '?';
        }
        sql += ')';
    } else {
        sql = "UPDATE " + quote(table) + " SET ";
        for (size_t i = 0; i < cols.size(); ++i) {
            if (i) sql += ',';
            sql += quote(cols[i].first) + "=?" + std::to_string(i + 1);
        }
        sql += " WHERE rowid=?" + std::to_string(cols.size() + 1);
        bindBase = 0;  // rowid binds at cols.size()+1
    }

    auto st = prepare(sql);
    if (!st) return Result<void>::failure(st.error);
    for (size_t i = 0; i < cols.size(); ++i) {
        const JVal& v = cols[i].second;
        const int idx = static_cast<int>(i + 1);
        Result<void> b = Result<void>::success();
        switch (v.kind) {
            case JVal::Null: b = bindNull(st->s, idx); break;
            case JVal::Int: b = bindInt(st->s, idx, v.i); break;
            case JVal::Str: b = bindText(st->s, idx, v.s); break;
            case JVal::Blob: {
                auto bytes = fromHex(v.s);
                if (!bytes) return Result<void>::failure(bytes.error);
                b = bindBlob(st->s, idx, *bytes);
                break;
            }
        }
        if (!b) return b;
    }
    if (!insert) {
        if (auto b = bindInt(st->s, static_cast<int>(cols.size()) + 1,
                             rowid); !b)
            return b;
    }
    (void)bindBase;
    return stepDone(st->s, db_);
}

Result<void> ReprojDb::applyDelta(
    const std::string& table, int64_t rowid, const std::string& op,
    const std::optional<std::string>& oldJson,
    const std::optional<std::string>& newJson, bool forward) {
    // Resolve which JSON payload and direction apply.
    const std::optional<std::string>* payload = nullptr;
    bool insert = false;
    bool del = false;
    if (forward) {
        if (op == "insert") { payload = &newJson; insert = true; }
        else if (op == "delete") del = true;
        else if (op == "update") { payload = &newJson; insert = false; }
    } else {
        if (op == "insert") del = true;
        else if (op == "delete") { payload = &oldJson; insert = true; }
        else if (op == "update") { payload = &oldJson; insert = false; }
    }
    if (del) {
        auto st = prepare("DELETE FROM \"" + table + "\" WHERE rowid=?1");
        if (!st) return Result<void>::failure(st.error);
        if (auto b = bindInt(st->s, 1, rowid); !b) return b;
        return stepDone(st->s, db_);
    }
    if (!payload || !payload->has_value())
        return Result<void>::failure("corrupt undo delta for " + table);
    return applyJsonRow(table.c_str(), rowid, **payload, insert);
}

// ---- undo / redo stack queries ----

Result<std::optional<std::pair<int64_t, std::string>>> ReprojDb::nextTxImpl(
    int dir) {
    const char* state = dir > 0 ? "done" : "undone";
    const char* ord = dir > 0 ? "DESC" : "ASC";
    auto st = prepare(
        std::string("SELECT tx_id,name FROM user_tx WHERE state='") + state +
        "' ORDER BY tx_id " + ord + " LIMIT 1");
    if (!st)
        return Result<std::optional<std::pair<int64_t, std::string>>>::
            failure(st.error);
    auto r = stepRow(st->s, db_);
    if (!r)
        return Result<std::optional<std::pair<int64_t, std::string>>>::
            failure(r.error);
    if (!*r)
        return Result<std::optional<std::pair<int64_t, std::string>>>::
            success(std::nullopt);
    return Result<std::optional<std::pair<int64_t, std::string>>>::success(
        std::make_pair(colInt(st->s, 0), colText(st->s, 1)));
}

Result<void> ReprojDb::undo() {
    if (!db_) return Result<void>::failure("database is not open");
    if (inUserTx_)
        return Result<void>::failure("cannot undo inside a transaction");
    if (auto r = exec("BEGIN IMMEDIATE"); !r) return r;

    auto tx = nextTxImpl(+1);
    if (!tx) { exec("ROLLBACK"); return Result<void>::failure(tx.error); }
    if (!tx->has_value()) {
        exec("ROLLBACK");
        return Result<void>::failure("nothing to undo");
    }
    const int64_t undoTxId = tx->value().first;

    replaying_ = true;
    Result<void> result = Result<void>::success();
    {
        auto st = prepare(
            "SELECT seq,table_name,op,rowid,old_json,new_json FROM "
            "undo_log WHERE tx_id=?1 ORDER BY seq DESC");
        if (!st) {
            result = Result<void>::failure(st.error);
        } else {
            if (auto b = bindInt(st->s, 1, undoTxId); !b) result = b;
            while (result.ok) {
                auto r = stepRow(st->s, db_);
                if (!r) { result = Result<void>::failure(r.error); break; }
                if (!*r) break;
                const int64_t seq = colInt(st->s, 0);
                (void)seq;
                const std::string table = colText(st->s, 1);
                const std::string op = colText(st->s, 2);
                const int64_t rowid = colInt(st->s, 3);
                std::optional<std::string> oldJ, newJ;
                if (!colIsNull(st->s, 4)) oldJ = colText(st->s, 4);
                if (!colIsNull(st->s, 5)) newJ = colText(st->s, 5);
                result = applyDelta(table, rowid, op, oldJ, newJ, false);
                if (!result.ok) break;
            }
        }
    }
    if (result.ok) {
        auto st = prepare(
            "UPDATE user_tx SET state='undone' WHERE tx_id=?1");
        if (!st) {
            result = Result<void>::failure(st.error);
        } else {
            if (auto b = bindInt(st->s, 1, undoTxId); !b) result = b;
            else result = stepDone(st->s, db_);
        }
    }
    replaying_ = false;
    if (result.ok) {
        if (auto r = exec("COMMIT"); !r) result = r;
    } else {
        exec("ROLLBACK");
    }
    return result;
}

Result<void> ReprojDb::redo() {
    if (!db_) return Result<void>::failure("database is not open");
    if (inUserTx_)
        return Result<void>::failure("cannot redo inside a transaction");
    if (auto r = exec("BEGIN IMMEDIATE"); !r) return r;

    auto tx = nextTxImpl(-1);
    if (!tx) { exec("ROLLBACK"); return Result<void>::failure(tx.error); }
    if (!tx->has_value()) {
        exec("ROLLBACK");
        return Result<void>::failure("nothing to redo");
    }
    const int64_t redoTxId = tx->value().first;

    replaying_ = true;
    Result<void> result = Result<void>::success();
    {
        auto st = prepare(
            "SELECT seq,table_name,op,rowid,old_json,new_json FROM "
            "undo_log WHERE tx_id=?1 ORDER BY seq ASC");
        if (!st) {
            result = Result<void>::failure(st.error);
        } else {
            if (auto b = bindInt(st->s, 1, redoTxId); !b) result = b;
            while (result.ok) {
                auto r = stepRow(st->s, db_);
                if (!r) { result = Result<void>::failure(r.error); break; }
                if (!*r) break;
                const std::string table = colText(st->s, 1);
                const std::string op = colText(st->s, 2);
                const int64_t rowid = colInt(st->s, 3);
                std::optional<std::string> oldJ, newJ;
                if (!colIsNull(st->s, 4)) oldJ = colText(st->s, 4);
                if (!colIsNull(st->s, 5)) newJ = colText(st->s, 5);
                result = applyDelta(table, rowid, op, oldJ, newJ, true);
                if (!result.ok) break;
            }
        }
    }
    if (result.ok) {
        auto st = prepare(
            "UPDATE user_tx SET state='done' WHERE tx_id=?1");
        if (!st) {
            result = Result<void>::failure(st.error);
        } else {
            if (auto b = bindInt(st->s, 1, redoTxId); !b) result = b;
            else result = stepDone(st->s, db_);
        }
    }
    replaying_ = false;
    if (result.ok) {
        if (auto r = exec("COMMIT"); !r) result = r;
    } else {
        exec("ROLLBACK");
    }
    return result;
}

bool ReprojDb::canUndo() {
    auto st = prepare(
        "SELECT 1 FROM user_tx WHERE state='done' LIMIT 1");
    if (!st) return false;
    auto r = stepRow(st->s, db_);
    return r.ok && *r;
}

bool ReprojDb::canRedo() {
    auto st = prepare(
        "SELECT 1 FROM user_tx WHERE state='undone' LIMIT 1");
    if (!st) return false;
    auto r = stepRow(st->s, db_);
    return r.ok && *r;
}

std::string ReprojDb::undoName() {
    auto tx = nextTxImpl(+1);
    return (tx && tx->has_value()) ? tx->value().second : std::string();
}

std::string ReprojDb::redoName() {
    auto tx = nextTxImpl(-1);
    return (tx && tx->has_value()) ? tx->value().second : std::string();
}

// ============================ segments ============================

Result<uint64_t> ReprojDb::addSegment(const ImageSegment& seg,
                                      std::span<const uint8_t> bytes) {
    return withTx("add segment", [&]() -> Result<uint64_t> {
        uint64_t id = 0;
        auto ins = loggedWrite("segments", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO segments(vaddr,memsz,filesz,perms,space) "
                "VALUES(?1,?2,?3,?4,?5)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(seg.vaddr));
                !b) return b;
            if (auto b = bindInt(st->s, 2,
                                 static_cast<int64_t>(seg.memsz)); !b) return b;
            if (auto b = bindInt(st->s, 3,
                                 static_cast<int64_t>(seg.filesz)); !b) return b;
            if (auto b = bindInt(
                    st->s, 4,
                    static_cast<int64_t>(static_cast<uint8_t>(seg.perms)));
                !b) return b;
            if (auto b = bindInt(
                    st->s, 5,
                    static_cast<int64_t>(static_cast<uint8_t>(seg.space)));
                !b) return b;
            auto r = stepDone(st->s, db_);
            if (!r) return r;
            id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db_));
            return Result<void>::success();
        });
        if (!ins) return Result<uint64_t>::failure(ins.error);

        auto insBytes = loggedWrite(
            "segment_bytes", static_cast<int64_t>(id), [&]() -> Result<void> {
                auto st = prepare(
                    "INSERT INTO segment_bytes(segment_id,data) "
                    "VALUES(?1,?2)");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id));
                    !b) return b;
                if (auto b = bindBlob(st->s, 2, bytes); !b) return b;
                return stepDone(st->s, db_);
            });
        if (!insBytes) return Result<uint64_t>::failure(insBytes.error);
        return Result<uint64_t>::success(id);
    });
}

Result<std::vector<SegmentRow>> ReprojDb::segments() {
    auto st = prepare(
        "SELECT id,vaddr,memsz,filesz,perms,space FROM segments "
        "ORDER BY vaddr,id");
    if (!st) return Result<std::vector<SegmentRow>>::failure(st.error);
    std::vector<SegmentRow> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<SegmentRow>>::failure(r.error);
        if (!*r) break;
        SegmentRow s;
        s.id = static_cast<uint64_t>(colInt(st->s, 0));
        s.vaddr = static_cast<Addr>(colInt(st->s, 1));
        s.memsz = static_cast<uint64_t>(colInt(st->s, 2));
        s.filesz = static_cast<uint64_t>(colInt(st->s, 3));
        s.perms = static_cast<Perm>(
            static_cast<uint8_t>(colInt(st->s, 4)));
        s.space = static_cast<AddrSpace>(
            static_cast<uint8_t>(colInt(st->s, 5)));
        out.push_back(s);
    }
    return Result<std::vector<SegmentRow>>::success(std::move(out));
}

Result<std::optional<std::vector<uint8_t>>> ReprojDb::segmentBytes(
    uint64_t id) {
    auto st = prepare(
        "SELECT data FROM segment_bytes WHERE segment_id=?1");
    if (!st)
        return Result<std::optional<std::vector<uint8_t>>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id)); !b)
        return Result<std::optional<std::vector<uint8_t>>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r)
        return Result<std::optional<std::vector<uint8_t>>>::failure(r.error);
    if (!*r)
        return Result<std::optional<std::vector<uint8_t>>>::success(
            std::nullopt);
    return Result<std::optional<std::vector<uint8_t>>>::success(colBlob(
        st->s, 0));
}

Result<bool> ReprojDb::removeSegment(uint64_t id) {
    return withTx("remove segment", [&]() -> Result<bool> {
        auto del = [&](const char* table) -> Result<void> {
            return loggedWrite(table, static_cast<int64_t>(id),
                               [&]() -> Result<void> {
                auto st = prepare("DELETE FROM \"" +
                                  std::string(table) +
                                  "\" WHERE rowid=?1");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1,
                                     static_cast<int64_t>(id)); !b)
                    return b;
                return stepDone(st->s, db_);
            });
        };
        // segment_bytes.rowid == segment_id; segments.rowid == id.
        if (auto r = del("segment_bytes"); !r) return Result<bool>::failure(r.error);
        if (auto r = del("segments"); !r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ============================ items ============================

Result<void> ReprojDb::putItem(const Item& item) {
    return withTx("put item", [&]() -> Result<void> {
        return loggedWrite("items", static_cast<int64_t>(item.addr),
                           [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO items(addr,length,kind,typeId,count) "
                "VALUES(?1,?2,?3,?4,?5) "
                "ON CONFLICT(addr) DO UPDATE SET "
                "length=excluded.length, kind=excluded.kind, "
                "typeId=excluded.typeId, count=excluded.count");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(item.addr)); !b)
                return b;
            if (auto b = bindInt(st->s, 2, item.length); !b) return b;
            if (auto b = bindInt(st->s, 3, item.kind); !b) return b;
            if (auto b = bindInt(st->s, 4, item.typeId); !b) return b;
            if (auto b = bindInt(st->s, 5, item.count); !b) return b;
            return stepDone(st->s, db_);
        });
    });
}

Result<std::optional<Item>> ReprojDb::getItem(Addr addr) {
    auto st = prepare(
        "SELECT length,kind,typeId,count FROM items WHERE addr=?1");
    if (!st)
        return Result<std::optional<Item>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
        return Result<std::optional<Item>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r) return Result<std::optional<Item>>::failure(r.error);
    if (!*r) return Result<std::optional<Item>>::success(std::nullopt);
    Item it;
    it.addr = addr;
    it.length = static_cast<uint32_t>(colInt(st->s, 0));
    it.kind = static_cast<uint8_t>(colInt(st->s, 1));
    it.typeId = static_cast<int32_t>(colInt(st->s, 2));
    it.count = static_cast<uint32_t>(colInt(st->s, 3));
    return Result<std::optional<Item>>::success(it);
}

Result<bool> ReprojDb::deleteItem(Addr addr) {
    return withTx("delete item", [&]() -> Result<bool> {
        auto r = loggedWrite("items", static_cast<int64_t>(addr),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM items WHERE addr=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(addr)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

Result<std::vector<Item>> ReprojDb::itemsInRange(Addr start, Addr end) {
    // Overlap test; length==0 items are treated as single points.
    auto st = prepare(
        "SELECT addr,length,kind,typeId,count FROM items "
        "WHERE addr < ?2 AND "
        "addr + CASE WHEN length > 0 THEN length ELSE 1 END > ?1 "
        "ORDER BY addr");
    if (!st) return Result<std::vector<Item>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(start)); !b)
        return Result<std::vector<Item>>::failure(b.error);
    if (auto b = bindInt(st->s, 2, static_cast<int64_t>(end)); !b)
        return Result<std::vector<Item>>::failure(b.error);
    std::vector<Item> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Item>>::failure(r.error);
        if (!*r) break;
        Item it;
        it.addr = static_cast<Addr>(colInt(st->s, 0));
        it.length = static_cast<uint32_t>(colInt(st->s, 1));
        it.kind = static_cast<uint8_t>(colInt(st->s, 2));
        it.typeId = static_cast<int32_t>(colInt(st->s, 3));
        it.count = static_cast<uint32_t>(colInt(st->s, 4));
        out.push_back(it);
    }
    return Result<std::vector<Item>>::success(std::move(out));
}

Result<std::vector<Item>> ReprojDb::items() {
    auto st = prepare(
        "SELECT addr,length,kind,typeId,count FROM items ORDER BY addr");
    if (!st) return Result<std::vector<Item>>::failure(st.error);
    std::vector<Item> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Item>>::failure(r.error);
        if (!*r) break;
        Item it;
        it.addr = static_cast<Addr>(colInt(st->s, 0));
        it.length = static_cast<uint32_t>(colInt(st->s, 1));
        it.kind = static_cast<uint8_t>(colInt(st->s, 2));
        it.typeId = static_cast<int32_t>(colInt(st->s, 3));
        it.count = static_cast<uint32_t>(colInt(st->s, 4));
        out.push_back(it);
    }
    return Result<std::vector<Item>>::success(std::move(out));
}

// ============================ functions ============================

Result<void> ReprojDb::upsertFunction(const FunctionRow& fn) {
    return withTx("upsert function", [&]() -> Result<void> {
        return loggedWrite("functions", static_cast<int64_t>(fn.addr),
                           [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO functions(addr,name,endAddr,frameSize,flags,"
                "proto) VALUES(?1,?2,?3,?4,?5,?6) "
                "ON CONFLICT(addr) DO UPDATE SET "
                "name=excluded.name, endAddr=excluded.endAddr, "
                "frameSize=excluded.frameSize, flags=excluded.flags, "
                "proto=excluded.proto");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(fn.addr)); !b)
                return b;
            if (auto b = bindText(st->s, 2, fn.name); !b) return b;
            if (auto b = bindInt(st->s, 3,
                                 static_cast<int64_t>(fn.end)); !b)
                return b;
            if (auto b = bindInt(st->s, 4, fn.frameSize); !b) return b;
            if (auto b = bindInt(st->s, 5, fn.flags); !b) return b;
            if (auto b = bindBlob(st->s, 6, fn.proto); !b) return b;
            return stepDone(st->s, db_);
        });
    });
}

Result<std::optional<FunctionRow>> ReprojDb::getFunction(Addr addr) {
    auto st = prepare(
        "SELECT name,endAddr,frameSize,flags,proto FROM functions "
        "WHERE addr=?1");
    if (!st)
        return Result<std::optional<FunctionRow>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
        return Result<std::optional<FunctionRow>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r) return Result<std::optional<FunctionRow>>::failure(r.error);
    if (!*r)
        return Result<std::optional<FunctionRow>>::success(std::nullopt);
    FunctionRow fn;
    fn.addr = addr;
    fn.name = colText(st->s, 0);
    fn.end = static_cast<Addr>(colInt(st->s, 1));
    fn.frameSize = colInt(st->s, 2);
    fn.flags = static_cast<uint32_t>(colInt(st->s, 3));
    fn.proto = colBlob(st->s, 4);
    return Result<std::optional<FunctionRow>>::success(fn);
}

Result<std::vector<FunctionRow>> ReprojDb::functions() {
    auto st = prepare(
        "SELECT addr,name,endAddr,frameSize,flags,proto FROM functions "
        "ORDER BY addr");
    if (!st) return Result<std::vector<FunctionRow>>::failure(st.error);
    std::vector<FunctionRow> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<FunctionRow>>::failure(r.error);
        if (!*r) break;
        FunctionRow fn;
        fn.addr = static_cast<Addr>(colInt(st->s, 0));
        fn.name = colText(st->s, 1);
        fn.end = static_cast<Addr>(colInt(st->s, 2));
        fn.frameSize = colInt(st->s, 3);
        fn.flags = static_cast<uint32_t>(colInt(st->s, 4));
        fn.proto = colBlob(st->s, 5);
        out.push_back(std::move(fn));
    }
    return Result<std::vector<FunctionRow>>::success(std::move(out));
}

Result<std::optional<FunctionExtras>> ReprojDb::functionExtras(Addr addr) {
    if (!db_)
        return Result<std::optional<FunctionExtras>>::failure(
            "database is not open");
    auto st = prepare("SELECT proto FROM functions WHERE addr=?1");
    if (!st)
        return Result<std::optional<FunctionExtras>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
        return Result<std::optional<FunctionExtras>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r)
        return Result<std::optional<FunctionExtras>>::failure(r.error);
    if (!*r)
        return Result<std::optional<FunctionExtras>>::success(std::nullopt);
    const std::vector<uint8_t> blob = colBlob(st->s, 0);
    if (blob.empty())
        return Result<std::optional<FunctionExtras>>::success(std::nullopt);
    FunctionExtras out;
    if (!deserializeExtras(blob, out))
        return Result<std::optional<FunctionExtras>>::failure(
            "functionExtras: malformed functions.proto blob at " +
            editHex(addr));
    return Result<std::optional<FunctionExtras>>::success(std::move(out));
}

Result<void> ReprojDb::setFunctionExtras(Addr addr,
                                         const FunctionExtras& e) {
    return withTx(("set function extras " + editHex(addr)).c_str(),
                  [&]() -> Result<void> {
        auto existing = getFunction(addr);
        if (!existing) return Result<void>::failure(existing.error);
        if (!existing->has_value())
            return Result<void>::failure(
                "setFunctionExtras: no function at " + editHex(addr));
        FunctionRow fn = existing->value();
        fn.proto = serializeExtras(e);
        return upsertFunction(fn);
    });
}

Result<bool> ReprojDb::deleteFunction(Addr addr) {
    return withTx("delete function", [&]() -> Result<bool> {
        auto r = loggedWrite("functions", static_cast<int64_t>(addr),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM functions WHERE addr=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(addr)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ============================ symbols ============================

Result<void> ReprojDb::upsertSymbol(const Symbol& sym) {
    return withTx("upsert symbol", [&]() -> Result<void> {
        int64_t existingId = -1;
        int64_t existingPrio = 0;
        {
            auto st = prepare(
                "SELECT id,priority FROM symbols WHERE addr=?1 AND name=?2");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(sym.addr)); !b)
                return b;
            if (auto b = bindText(st->s, 2, sym.name); !b) return b;
            auto r = stepRow(st->s, db_);
            if (!r) return Result<void>::failure(r.error);
            if (*r) {
                existingId = colInt(st->s, 0);
                existingPrio = colInt(st->s, 1);
            }
        }
        if (existingId >= 0) {
            // Priority rule: only overwrite with an equal-or-stronger claim.
            if (static_cast<int>(sym.priority) >
                static_cast<int>(existingPrio))
                return Result<void>::success();
            return loggedWrite("symbols", existingId, [&]() -> Result<void> {
                auto st = prepare(
                    "UPDATE symbols SET kind=?1,demangled=?2,size=?3,"
                    "priority=?4,src=?5,ord=?6 WHERE id=?7");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1,
                                     static_cast<int64_t>(sym.kind)); !b)
                    return b;
                if (auto b = bindText(st->s, 2, sym.demangled); !b) return b;
                if (auto b = bindInt(st->s, 3,
                                     static_cast<int64_t>(sym.size)); !b)
                    return b;
                if (auto b = bindInt(
                        st->s, 4,
                        static_cast<int64_t>(sym.priority)); !b)
                    return b;
                if (auto b = bindText(st->s, 5, sym.src); !b) return b;
                if (auto b = bindInt(st->s, 6, sym.ord); !b) return b;
                if (auto b = bindInt(st->s, 7, existingId); !b) return b;
                return stepDone(st->s, db_);
            });
        }
        return loggedWrite("symbols", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO symbols(addr,name,kind,demangled,size,"
                "priority,src,ord) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(sym.addr)); !b)
                return b;
            if (auto b = bindText(st->s, 2, sym.name); !b) return b;
            if (auto b = bindInt(st->s, 3,
                                 static_cast<int64_t>(sym.kind)); !b)
                return b;
            if (auto b = bindText(st->s, 4, sym.demangled); !b) return b;
            if (auto b = bindInt(st->s, 5,
                                 static_cast<int64_t>(sym.size)); !b)
                return b;
            if (auto b = bindInt(
                    st->s, 6,
                    static_cast<int64_t>(sym.priority)); !b)
                return b;
            if (auto b = bindText(st->s, 7, sym.src); !b) return b;
            if (auto b = bindInt(st->s, 8, sym.ord); !b) return b;
            return stepDone(st->s, db_);
        });
    });
}

namespace {
Symbol readSymbolRow(sqlite3_stmt* st) {
    Symbol s;
    s.id = static_cast<uint64_t>(colInt(st, 0));
    s.addr = static_cast<Addr>(colInt(st, 1));
    s.name = colText(st, 2);
    s.kind = static_cast<SymbolKind>(
        static_cast<uint8_t>(colInt(st, 3)));
    s.demangled = colText(st, 4);
    s.size = static_cast<uint64_t>(colInt(st, 5));
    s.priority = static_cast<SymbolPriority>(
        static_cast<uint8_t>(colInt(st, 6)));
    s.src = colText(st, 7);
    s.ord = static_cast<uint32_t>(colInt(st, 8));
    return s;
}
}  // namespace

Result<std::vector<Symbol>> ReprojDb::symbolsAt(Addr addr) {
    auto st = prepare(
        "SELECT id,addr,name,kind,demangled,size,priority,src,ord "
        "FROM symbols WHERE addr=?1 ORDER BY priority,ord,id");
    if (!st) return Result<std::vector<Symbol>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
        return Result<std::vector<Symbol>>::failure(b.error);
    std::vector<Symbol> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Symbol>>::failure(r.error);
        if (!*r) break;
        out.push_back(readSymbolRow(st->s));
    }
    return Result<std::vector<Symbol>>::success(std::move(out));
}

Result<std::vector<Symbol>> ReprojDb::symbols() {
    auto st = prepare(
        "SELECT id,addr,name,kind,demangled,size,priority,src,ord "
        "FROM symbols ORDER BY addr,priority,ord,id");
    if (!st) return Result<std::vector<Symbol>>::failure(st.error);
    std::vector<Symbol> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Symbol>>::failure(r.error);
        if (!*r) break;
        out.push_back(readSymbolRow(st->s));
    }
    return Result<std::vector<Symbol>>::success(std::move(out));
}

Result<bool> ReprojDb::deleteSymbol(uint64_t id) {
    return withTx("delete symbol", [&]() -> Result<bool> {
        auto r = loggedWrite("symbols", static_cast<int64_t>(id),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM symbols WHERE id=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ============================ xrefs ============================

Result<void> ReprojDb::addXref(Addr from, Addr to, uint8_t kind) {
    return withTx("add xref", [&]() -> Result<void> {
        {
            auto st = prepare(
                "SELECT id FROM xrefs WHERE from_addr=?1 AND to_addr=?2 "
                "AND kind=?3");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(from)); !b)
                return b;
            if (auto b = bindInt(st->s, 2, static_cast<int64_t>(to)); !b)
                return b;
            if (auto b = bindInt(st->s, 3, kind); !b) return b;
            auto r = stepRow(st->s, db_);
            if (!r) return Result<void>::failure(r.error);
            if (*r) return Result<void>::success();  // dedup: no change
        }
        return loggedWrite("xrefs", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO xrefs(from_addr,to_addr,kind) "
                "VALUES(?1,?2,?3)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(from)); !b)
                return b;
            if (auto b = bindInt(st->s, 2, static_cast<int64_t>(to)); !b)
                return b;
            if (auto b = bindInt(st->s, 3, kind); !b) return b;
            return stepDone(st->s, db_);
        });
    });
}

Result<std::vector<Xref>> ReprojDb::xrefsQuery(const char* whereClause,
                                             Addr addr) {
    auto st = prepare(
        std::string("SELECT id,from_addr,to_addr,kind FROM xrefs ") +
        whereClause + " ORDER BY from_addr,to_addr,kind");
    if (!st) return Result<std::vector<Xref>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
        return Result<std::vector<Xref>>::failure(b.error);
    std::vector<Xref> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Xref>>::failure(r.error);
        if (!*r) break;
        Xref x;
        x.id = static_cast<uint64_t>(colInt(st->s, 0));
        x.from = static_cast<Addr>(colInt(st->s, 1));
        x.to = static_cast<Addr>(colInt(st->s, 2));
        x.kind = static_cast<uint8_t>(colInt(st->s, 3));
        out.push_back(x);
    }
    return Result<std::vector<Xref>>::success(std::move(out));
}

Result<std::vector<Xref>> ReprojDb::xrefsFrom(Addr addr) {
    return xrefsQuery("WHERE from_addr=?1", addr);
}

Result<std::vector<Xref>> ReprojDb::xrefsTo(Addr addr) {
    return xrefsQuery("WHERE to_addr=?1", addr);
}

Result<bool> ReprojDb::removeXref(Addr from, Addr to, uint8_t kind) {
    return withTx("remove xref", [&]() -> Result<bool> {
        int64_t id = -1;
        {
            auto st = prepare(
                "SELECT id FROM xrefs WHERE from_addr=?1 AND to_addr=?2 "
                "AND kind=?3");
            if (!st) return Result<bool>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(from)); !b)
                return Result<bool>::failure(b.error);
            if (auto b = bindInt(st->s, 2, static_cast<int64_t>(to)); !b)
                return Result<bool>::failure(b.error);
            if (auto b = bindInt(st->s, 3, kind); !b)
                return Result<bool>::failure(b.error);
            auto r = stepRow(st->s, db_);
            if (!r) return Result<bool>::failure(r.error);
            if (*r) id = colInt(st->s, 0);
        }
        if (id < 0) return Result<bool>::success(false);
        auto r = loggedWrite("xrefs", id, [&]() -> Result<void> {
            auto st = prepare("DELETE FROM xrefs WHERE id=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, id); !b) return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

Result<uint64_t> ReprojDb::removeXrefsFromRange(Addr start, Addr end) {
    return withTx("remove xrefs in range", [&]() -> Result<uint64_t> {
        // Collect rowids first (deleting while iterating skips rows).
        std::vector<int64_t> rids;
        {
            auto st = prepare(
                "SELECT id FROM xrefs WHERE from_addr>=?1 AND from_addr<?2");
            if (!st) return Result<uint64_t>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(start)); !b)
                return Result<uint64_t>::failure(b.error);
            if (auto b = bindInt(st->s, 2, static_cast<int64_t>(end)); !b)
                return Result<uint64_t>::failure(b.error);
            while (true) {
                auto r = stepRow(st->s, db_);
                if (!r) return Result<uint64_t>::failure(r.error);
                if (!*r) break;
                rids.push_back(colInt(st->s, 0));
            }
        }
        for (int64_t rid : rids) {
            auto d = loggedWrite("xrefs", rid, [&]() -> Result<void> {
                auto st = prepare("DELETE FROM xrefs WHERE id=?1");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1, rid); !b) return b;
                return stepDone(st->s, db_);
            });
            if (!d) return Result<uint64_t>::failure(d.error);
        }
        return Result<uint64_t>::success(rids.size());
    });
}

// ============================ comments ============================

Result<uint64_t> ReprojDb::addComment(Addr addr, uint8_t kind,
                                      const std::string& text) {
    return withTx("add comment", [&]() -> Result<uint64_t> {
        uint64_t id = 0;
        auto r = loggedWrite("comments", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO comments(addr,kind,text) VALUES(?1,?2,?3)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
                return b;
            if (auto b = bindInt(st->s, 2, kind); !b) return b;
            if (auto b = bindText(st->s, 3, text); !b) return b;
            auto done = stepDone(st->s, db_);
            if (!done) return done;
            id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db_));
            return Result<void>::success();
        });
        if (!r) return Result<uint64_t>::failure(r.error);
        return Result<uint64_t>::success(id);
    });
}

Result<std::vector<Comment>> ReprojDb::commentsAt(Addr addr) {
    auto st = prepare(
        "SELECT id,addr,kind,text FROM comments WHERE addr=?1 ORDER BY id");
    if (!st) return Result<std::vector<Comment>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
        return Result<std::vector<Comment>>::failure(b.error);
    std::vector<Comment> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Comment>>::failure(r.error);
        if (!*r) break;
        Comment c;
        c.id = static_cast<uint64_t>(colInt(st->s, 0));
        c.addr = static_cast<Addr>(colInt(st->s, 1));
        c.kind = static_cast<uint8_t>(colInt(st->s, 2));
        c.text = colText(st->s, 3);
        out.push_back(std::move(c));
    }
    return Result<std::vector<Comment>>::success(std::move(out));
}

Result<std::vector<Comment>> ReprojDb::commentsInRange(Addr start,
                                                     Addr end) {
    auto st = prepare(
        "SELECT id,addr,kind,text FROM comments WHERE addr>=?1 AND addr<?2 "
        "ORDER BY addr,id");
    if (!st) return Result<std::vector<Comment>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(start)); !b)
        return Result<std::vector<Comment>>::failure(b.error);
    if (auto b = bindInt(st->s, 2, static_cast<int64_t>(end)); !b)
        return Result<std::vector<Comment>>::failure(b.error);
    std::vector<Comment> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Comment>>::failure(r.error);
        if (!*r) break;
        Comment c;
        c.id = static_cast<uint64_t>(colInt(st->s, 0));
        c.addr = static_cast<Addr>(colInt(st->s, 1));
        c.kind = static_cast<uint8_t>(colInt(st->s, 2));
        c.text = colText(st->s, 3);
        out.push_back(std::move(c));
    }
    return Result<std::vector<Comment>>::success(std::move(out));
}

Result<void> ReprojDb::setCommentText(uint64_t id,
                                      const std::string& text) {
    return withTx("set comment", [&]() -> Result<void> {
        return loggedWrite("comments", static_cast<int64_t>(id),
                           [&]() -> Result<void> {
            auto st = prepare(
                "UPDATE comments SET text=?1 WHERE id=?2");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindText(st->s, 1, text); !b) return b;
            if (auto b = bindInt(st->s, 2, static_cast<int64_t>(id)); !b)
                return b;
            return stepDone(st->s, db_);
        });
    });
}

Result<bool> ReprojDb::deleteComment(uint64_t id) {
    return withTx("delete comment", [&]() -> Result<bool> {
        auto r = loggedWrite("comments", static_cast<int64_t>(id),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM comments WHERE id=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ============================ findings ============================
// Structured scan/SARIF results. Same undo model as comments: every
// write goes through loggedWrite inside withTx, so a caller-wrapped
// user transaction (e.g. "sarif import") is one undo step.

Result<uint64_t> ReprojDb::addFinding(const Finding& f) {
    return withTx("add finding", [&]() -> Result<uint64_t> {
        uint64_t id = 0;
        auto r = loggedWrite("findings", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO findings(addr,rule_id,level,message,uri,"
                "props,src,ord) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(f.addr));
                !b) return b;
            if (auto b = bindText(st->s, 2, f.ruleId); !b) return b;
            if (auto b = bindText(st->s, 3, f.level); !b) return b;
            if (auto b = bindText(st->s, 4, f.message); !b) return b;
            if (auto b = bindText(st->s, 5, f.uri); !b) return b;
            if (auto b = bindText(st->s, 6, f.propsJson); !b) return b;
            if (auto b = bindText(st->s, 7, f.src); !b) return b;
            if (auto b = bindInt(st->s, 8, f.ord); !b) return b;
            auto done = stepDone(st->s, db_);
            if (!done) return done;
            id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db_));
            return Result<void>::success();
        });
        if (!r) return Result<uint64_t>::failure(r.error);
        return Result<uint64_t>::success(id);
    });
}

Result<std::vector<Finding>> ReprojDb::findings() {
    return findingsInRange(0,
        static_cast<Addr>(std::numeric_limits<int64_t>::max()));
}

Result<std::vector<Finding>> ReprojDb::findingsInRange(Addr start,
                                                     Addr end) {
    auto st = prepare(
        "SELECT id,addr,rule_id,level,message,uri,props,src,ord FROM "
        "findings WHERE addr>=?1 AND addr<?2 ORDER BY addr,ord,id");
    if (!st) return Result<std::vector<Finding>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(start)); !b)
        return Result<std::vector<Finding>>::failure(b.error);
    if (auto b = bindInt(st->s, 2, static_cast<int64_t>(end)); !b)
        return Result<std::vector<Finding>>::failure(b.error);
    std::vector<Finding> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Finding>>::failure(r.error);
        if (!*r) break;
        Finding f;
        f.id = static_cast<uint64_t>(colInt(st->s, 0));
        f.addr = static_cast<Addr>(colInt(st->s, 1));
        f.ruleId = colText(st->s, 2);
        f.level = colText(st->s, 3);
        f.message = colText(st->s, 4);
        f.uri = colText(st->s, 5);
        f.propsJson = colText(st->s, 6);
        f.src = colText(st->s, 7);
        f.ord = static_cast<uint32_t>(colInt(st->s, 8));
        out.push_back(std::move(f));
    }
    return Result<std::vector<Finding>>::success(std::move(out));
}

Result<uint64_t> ReprojDb::deleteFindingsBySrc(const std::string& src) {
    return withTx("delete findings", [&]() -> Result<uint64_t> {
        // Collect rowids first (deleting while iterating skips rows) —
        // same pattern as removeXrefsFromRange.
        std::vector<int64_t> rids;
        {
            auto st = prepare("SELECT id FROM findings WHERE src=?1");
            if (!st) return Result<uint64_t>::failure(st.error);
            if (auto b = bindText(st->s, 1, src); !b)
                return Result<uint64_t>::failure(b.error);
            while (true) {
                auto r = stepRow(st->s, db_);
                if (!r) return Result<uint64_t>::failure(r.error);
                if (!*r) break;
                rids.push_back(colInt(st->s, 0));
            }
        }
        for (int64_t rid : rids) {
            auto d = loggedWrite("findings", rid, [&]() -> Result<void> {
                auto st = prepare("DELETE FROM findings WHERE id=?1");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1, rid); !b) return b;
                return stepDone(st->s, db_);
            });
            if (!d) return Result<uint64_t>::failure(d.error);
        }
        return Result<uint64_t>::success(rids.size());
    });
}

// ============================ bookmarks ============================

Result<void> ReprojDb::addBookmark(Addr addr, const std::string& name) {
    return withTx("add bookmark", [&]() -> Result<void> {
        return loggedWrite("bookmarks", static_cast<int64_t>(addr),
                           [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO bookmarks(addr,name) VALUES(?1,?2) "
                "ON CONFLICT(addr) DO UPDATE SET name=excluded.name");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
                return b;
            if (auto b = bindText(st->s, 2, name); !b) return b;
            return stepDone(st->s, db_);
        });
    });
}

Result<std::vector<Bookmark>> ReprojDb::bookmarks() {
    auto st = prepare("SELECT addr,name FROM bookmarks ORDER BY addr");
    if (!st) return Result<std::vector<Bookmark>>::failure(st.error);
    std::vector<Bookmark> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<Bookmark>>::failure(r.error);
        if (!*r) break;
        Bookmark b;
        b.addr = static_cast<Addr>(colInt(st->s, 0));
        b.name = colText(st->s, 1);
        out.push_back(std::move(b));
    }
    return Result<std::vector<Bookmark>>::success(std::move(out));
}

Result<bool> ReprojDb::removeBookmark(Addr addr) {
    return withTx("remove bookmark", [&]() -> Result<bool> {
        auto r = loggedWrite("bookmarks", static_cast<int64_t>(addr),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM bookmarks WHERE addr=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1,
                                 static_cast<int64_t>(addr)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ============================ types ============================

Result<uint64_t> ReprojDb::addType(const std::vector<uint8_t>& blob,
                                   const std::string& label) {
    return withTx("add type", [&]() -> Result<uint64_t> {
        uint64_t id = 0;
        auto r = loggedWrite("types", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO types(blob,label) VALUES(?1,?2)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindBlob(st->s, 1, blob); !b) return b;
            if (auto b = bindText(st->s, 2, label); !b) return b;
            auto done = stepDone(st->s, db_);
            if (!done) return done;
            id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db_));
            return Result<void>::success();
        });
        if (!r) return Result<uint64_t>::failure(r.error);
        return Result<uint64_t>::success(id);
    });
}

Result<std::optional<std::vector<uint8_t>>> ReprojDb::getType(uint64_t id) {
    auto st = prepare("SELECT blob FROM types WHERE id=?1");
    if (!st)
        return Result<std::optional<std::vector<uint8_t>>>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id)); !b)
        return Result<std::optional<std::vector<uint8_t>>>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r)
        return Result<std::optional<std::vector<uint8_t>>>::failure(r.error);
    if (!*r)
        return Result<std::optional<std::vector<uint8_t>>>::success(
            std::nullopt);
    return Result<std::optional<std::vector<uint8_t>>>::success(
        colBlob(st->s, 0));
}

Result<bool> ReprojDb::deleteType(uint64_t id) {
    return withTx("delete type", [&]() -> Result<bool> {
        auto r = loggedWrite("types", static_cast<int64_t>(id),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM types WHERE id=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ============================ byte patches ============================

Result<std::optional<std::vector<uint8_t>>> ReprojDb::readBytes(
    Addr addr, size_t len) {
    if (len == 0)
        return Result<std::optional<std::vector<uint8_t>>>::success(
            std::vector<uint8_t>{});
    const Addr end = addr + len;
    if (end < addr)
        return Result<std::optional<std::vector<uint8_t>>>::success(
            std::nullopt);

    // Fetch pristine segment bytes covering the range, verifying the
    // coverage is contiguous from `addr`.
    std::vector<uint8_t> out(len, 0);
    {
        auto st = prepare(
            "SELECT s.id,s.vaddr,s.memsz FROM segments s "
            "WHERE s.vaddr < ?2 AND s.vaddr + s.memsz > ?1 "
            "ORDER BY s.vaddr");
        if (!st)
            return Result<std::optional<std::vector<uint8_t>>>::failure(
                st.error);
        if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
            return Result<std::optional<std::vector<uint8_t>>>::failure(b.error);
        if (auto b = bindInt(st->s, 2, static_cast<int64_t>(end)); !b)
            return Result<std::optional<std::vector<uint8_t>>>::failure(b.error);

        struct SegSpan { int64_t id; Addr vaddr; uint64_t memsz; };
        std::vector<SegSpan> spans;
        while (true) {
            auto r = stepRow(st->s, db_);
            if (!r)
                return Result<std::optional<std::vector<uint8_t>>>::failure(
                    r.error);
            if (!*r) break;
            spans.push_back({colInt(st->s, 0),
                             static_cast<Addr>(colInt(st->s, 1)),
                             static_cast<uint64_t>(colInt(st->s, 2))});
        }
        Addr cursor = addr;
        for (const auto& sp : spans) {
            const Addr lo = std::max(addr, sp.vaddr);
            const Addr hi = std::min(end, sp.vaddr + sp.memsz);
            if (hi <= lo) continue;
            if (lo > cursor)
                return Result<std::optional<std::vector<uint8_t>>>::success(
                    std::nullopt);  // gap in coverage
            auto bytes = segmentBytes(static_cast<uint64_t>(sp.id));
            if (!bytes) return Result<std::optional<std::vector<uint8_t>>>::failure(bytes.error);
            const auto& bvec = *bytes;
            if (!bvec.has_value() || bvec->size() < sp.memsz)
                return Result<std::optional<std::vector<uint8_t>>>::failure(
                    "segment " + std::to_string(sp.id) +
                    " missing stored bytes");
            const size_t srcOff = static_cast<size_t>(lo - sp.vaddr);
            const size_t dstOff = static_cast<size_t>(lo - addr);
            const size_t n = static_cast<size_t>(hi - lo);
            std::memcpy(out.data() + dstOff, bvec->data() + srcOff, n);
            cursor = std::max(cursor, hi);
            if (cursor >= end) break;
        }
        if (cursor < end)
            return Result<std::optional<std::vector<uint8_t>>>::success(
                std::nullopt);
    }

    // Apply recorded patches in insertion order.
    {
        auto st = prepare(
            "SELECT addr,len,bytes FROM byte_patches "
            "WHERE addr < ?2 AND addr + len > ?1 ORDER BY id");
        if (!st)
            return Result<std::optional<std::vector<uint8_t>>>::failure(
                st.error);
        if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
            return Result<std::optional<std::vector<uint8_t>>>::failure(b.error);
        if (auto b = bindInt(st->s, 2, static_cast<int64_t>(end)); !b)
            return Result<std::optional<std::vector<uint8_t>>>::failure(b.error);
        while (true) {
            auto r = stepRow(st->s, db_);
            if (!r)
                return Result<std::optional<std::vector<uint8_t>>>::failure(
                    r.error);
            if (!*r) break;
            const Addr paddr = static_cast<Addr>(colInt(st->s, 0));
            const uint64_t plen = static_cast<uint64_t>(colInt(st->s, 1));
            const auto pbytes = colBlob(st->s, 2);
            const Addr pend = paddr + plen;
            const Addr lo = std::max(paddr, addr);
            const Addr hi = std::min(pend, end);
            if (hi <= lo) continue;
            const size_t srcOff = static_cast<size_t>(lo - paddr);
            const size_t dstOff = static_cast<size_t>(lo - addr);
            const size_t n = static_cast<size_t>(hi - lo);
            if (srcOff + n <= pbytes.size())
                std::memcpy(out.data() + dstOff, pbytes.data() + srcOff, n);
        }
    }
    return Result<std::optional<std::vector<uint8_t>>>::success(
        std::move(out));
}

Result<uint64_t> ReprojDb::patchBytes(Addr addr,
                                      std::span<const uint8_t> bytes) {
    return withTx("patch bytes", [&]() -> Result<uint64_t> {
        if (bytes.empty())
            return Result<uint64_t>::failure("empty patch");
        // orig = current effective bytes (pre-patch view).
        auto cur = readBytes(addr, bytes.size());
        if (!cur)
            return Result<uint64_t>::failure("readBytes failed: " + cur.error);
        if (!cur->has_value())
            return Result<uint64_t>::failure(
                "patch range not covered by stored segments");

        uint64_t id = 0;
        auto r = loggedWrite("byte_patches", -1, [&]() -> Result<void> {
            auto st = prepare(
                "INSERT INTO byte_patches(addr,len,bytes,orig) "
                "VALUES(?1,?2,?3,?4)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(addr)); !b)
                return b;
            if (auto b = bindInt(st->s, 2,
                                 static_cast<int64_t>(bytes.size())); !b)
                return b;
            if (auto b = bindBlob(st->s, 3, bytes); !b) return b;
            if (auto b = bindBlob(st->s, 4, **cur); !b) return b;
            auto done = stepDone(st->s, db_);
            if (!done) return done;
            id = static_cast<uint64_t>(sqlite3_last_insert_rowid(db_));
            return Result<void>::success();
        });
        if (!r) return Result<uint64_t>::failure(r.error);
        // Byte patches leave item/function rows stale: dirty-mark the
        // covering function(s) AND their callers (one hop) so the next
        // analyze() rebuilds them — the same persisted dirty_functions
        // mechanism markCodeDirty() exposes. Done here (not only in the
        // CLI op) so every patch path — --db-asm/--db-patch-hex, script
        // bindings, collab replay — invalidates stale analysis rows.
        // Idempotent with callers that also invoke markCodeDirty().
        auto dirty = invalidateCodeRange(addr, addr + bytes.size(), true);
        if (!dirty) return Result<uint64_t>::failure(dirty.error);
        return Result<uint64_t>::success(id);
    });
}

// ==================== incremental invalidation ====================
// Helpers behind the persisted "dirty_functions" meta set — see the
// private-method block in db.hpp for the tracked edge classes and the
// honest list of edits that deliberately do NOT invalidate.

Result<bool> ReprojDb::containingFunction(Addr a, Addr& out) {
    auto st = prepare(
        "SELECT addr FROM functions WHERE addr<=?1 AND "
        "endAddr>?1 ORDER BY addr DESC LIMIT 1");
    if (!st) return Result<bool>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(a)); !b)
        return Result<bool>::failure(b.error);
    auto r = stepRow(st->s, db_);
    if (!r) return Result<bool>::failure(r.error);
    if (!*r) return Result<bool>::success(false);
    out = static_cast<Addr>(colInt(st->s, 0));
    return Result<bool>::success(true);
}

Result<void> ReprojDb::callersOf(Addr fnAddr, Addr fnEnd,
                                 std::set<Addr>& out) {
    // Incoming edges: xrefs whose target lies inside the function
    // extent. Matching the whole extent (not just the entry) also
    // catches calls/jumps into interior addresses — shared tails and
    // split chunks still make the source function depend on this one's
    // bytes. An unknown extent (end<=addr) degrades to the entry-only
    // match the original retype() scan used.
    const bool ranged = fnEnd > fnAddr;
    auto st = prepare(ranged
                          ? "SELECT from_addr FROM xrefs WHERE "
                            "to_addr>=?1 AND to_addr<?2"
                          : "SELECT from_addr FROM xrefs WHERE to_addr=?1");
    if (!st) return Result<void>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(fnAddr)); !b)
        return Result<void>::failure(b.error);
    if (ranged) {
        if (auto b = bindInt(st->s, 2, static_cast<int64_t>(fnEnd)); !b)
            return Result<void>::failure(b.error);
    }
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<void>::failure(r.error);
        if (!*r) break;
        Addr owner = 0;
        auto cf = containingFunction(
            static_cast<Addr>(colInt(st->s, 0)), owner);
        if (!cf) return Result<void>::failure(cf.error);
        if (*cf) out.insert(owner);
    }
    return Result<void>::success();
}

Result<void> ReprojDb::calleesOf(Addr fnAddr, Addr fnEnd,
                                 std::set<Addr>& out) {
    // Outgoing edges: xrefs originating inside the extent, resolved to
    // the function containing their target. Only real function rows are
    // collected — raw xref endpoints belonging to no known function are
    // skipped so analyze() never seeds mid-function.
    if (fnEnd <= fnAddr) return Result<void>::success();
    auto st = prepare(
        "SELECT to_addr FROM xrefs WHERE from_addr>=?1 AND "
        "from_addr<?2");
    if (!st) return Result<void>::failure(st.error);
    if (auto b = bindInt(st->s, 1, static_cast<int64_t>(fnAddr)); !b)
        return Result<void>::failure(b.error);
    if (auto b = bindInt(st->s, 2, static_cast<int64_t>(fnEnd)); !b)
        return Result<void>::failure(b.error);
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<void>::failure(r.error);
        if (!*r) break;
        Addr owner = 0;
        auto cf = containingFunction(
            static_cast<Addr>(colInt(st->s, 0)), owner);
        if (!cf) return Result<void>::failure(cf.error);
        if (*cf) out.insert(owner);
    }
    return Result<void>::success();
}

Result<std::vector<FunctionRow>> ReprojDb::functionsCoveringRows(
    Addr start, Addr end) {
    if (end <= start) end = start + 1;
    auto fns = functions();
    if (!fns) return Result<std::vector<FunctionRow>>::failure(fns.error);
    // Function rows intersecting [start,end): known extents use
    // [addr,endAddr); end==0 placeholders count when their entry is
    // inside the range.
    std::vector<FunctionRow> out;
    for (const FunctionRow& f : *fns) {
        if (f.end != 0) {
            if (f.addr < end && f.end > start) out.push_back(f);
        } else if (f.addr >= start && f.addr < end) {
            out.push_back(f);
        }
    }
    return Result<std::vector<FunctionRow>>::success(std::move(out));
}

Result<void> ReprojDb::mergeDirtyFunctions(const std::set<Addr>& addrs) {
    if (addrs.empty()) return Result<void>::success();
    std::set<Addr> all;
    {
        auto cur = getMeta("dirty_functions");
        if (!cur) return Result<void>::failure(cur.error);
        if (cur->has_value()) {
            for (Addr a : parseAddrList(**cur)) all.insert(a);
        }
    }
    all.insert(addrs.begin(), addrs.end());
    std::string joined;
    for (Addr a : all) {
        if (!joined.empty()) joined += ',';
        joined += editHex(a);
    }
    return setMeta("dirty_functions", joined);
}

Result<uint64_t> ReprojDb::invalidateCodeRange(Addr start, Addr end,
                                               bool withCallers) {
    auto rows = functionsCoveringRows(start, end);
    if (!rows) return Result<uint64_t>::failure(rows.error);
    std::set<Addr> all;
    for (const FunctionRow& f : *rows) all.insert(f.addr);
    if (withCallers) {
        // One hop only: callers of patched/redefined functions may have
        // inlined their bodies or folded call facts into stored rows.
        // Callees are deliberately NOT marked — their analysis does not
        // read the edited bytes.
        for (const FunctionRow& f : *rows) {
            auto cl = callersOf(f.addr, f.end, all);
            if (!cl) return Result<uint64_t>::failure(cl.error);
        }
    }
    if (auto m = mergeDirtyFunctions(all); !m)
        return Result<uint64_t>::failure(m.error);
    return Result<uint64_t>::success(rows->size());
}

Result<uint64_t> ReprojDb::markCodeDirty(Addr start, Addr end) {
    return withTx(("mark dirty " + editHex(start)).c_str(),
                  [&]() -> Result<uint64_t> {
        // Covering functions plus their callers (one hop). See
        // invalidateCodeRange / db.hpp for the tracked edge classes.
        return invalidateCodeRange(start, end, true);
    });
}

Result<std::vector<BytePatch>> ReprojDb::patches() {
    // id order == insertion order, matching readBytes()' replay order —
    // required for overlapping patches at different addresses to
    // reproduce the same final bytes everywhere (toImage/export).
    auto st = prepare(
        "SELECT id,addr,len,bytes,orig FROM byte_patches "
        "ORDER BY id");
    if (!st) return Result<std::vector<BytePatch>>::failure(st.error);
    std::vector<BytePatch> out;
    while (true) {
        auto r = stepRow(st->s, db_);
        if (!r) return Result<std::vector<BytePatch>>::failure(r.error);
        if (!*r) break;
        BytePatch p;
        p.id = static_cast<uint64_t>(colInt(st->s, 0));
        p.addr = static_cast<Addr>(colInt(st->s, 1));
        p.bytes = colBlob(st->s, 3);
        p.orig = colBlob(st->s, 4);
        out.push_back(std::move(p));
    }
    return Result<std::vector<BytePatch>>::success(std::move(out));
}

Result<bool> ReprojDb::removePatch(uint64_t id) {
    return withTx("remove patch", [&]() -> Result<bool> {
        auto r = loggedWrite("byte_patches", static_cast<int64_t>(id),
                             [&]() -> Result<void> {
            auto st = prepare("DELETE FROM byte_patches WHERE id=?1");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(id)); !b)
                return b;
            return stepDone(st->s, db_);
        });
        if (!r) return Result<bool>::failure(r.error);
        return Result<bool>::success(true);
    });
}

// ==================== interactive edits ============================
// Analyst edit ops — see db.hpp for contracts. Every op runs inside its
// own named user transaction (withTx auto-wraps when the caller has not
// opened one), so each is a single undo step and composes under
// beginUserTransaction().

// Item surgery invalidates analysis rows the same way a byte patch
// does: any function whose extent intersects the claimed range (and
// its callers, one hop) is dirty-marked via invalidateCodeRange() so
// the next analyze() rebuilds it against the new item coverage.
// Ranges over pure data areas match no function rows and cost one
// functions-table scan.
Result<void> ReprojDb::makeCode(Addr addr, uint32_t len) {
    if (len == 0)
        return Result<void>::failure("makeCode: length must be > 0");
    if (addr + len < addr)
        return Result<void>::failure("makeCode: range wraps");
    return withTx(("make code " + editHex(addr)).c_str(), [&]() -> Result<void> {
        auto r = replaceItemRange(*this, addr, addr + len, kItemCode, -1, 0);
        if (!r) return r;
        auto d = invalidateCodeRange(addr, addr + len, true);
        if (!d) return Result<void>::failure(d.error);
        return Result<void>::success();
    });
}

Result<void> ReprojDb::makeData(Addr addr, uint32_t len, int32_t typeId,
                                uint32_t count) {
    if (len == 0)
        return Result<void>::failure("makeData: length must be > 0");
    if (addr + len < addr)
        return Result<void>::failure("makeData: range wraps");
    return withTx(("make data " + editHex(addr)).c_str(), [&]() -> Result<void> {
        auto r = replaceItemRange(*this, addr, addr + len, kItemData,
                                  typeId, count);
        if (!r) return r;
        auto d = invalidateCodeRange(addr, addr + len, true);
        if (!d) return Result<void>::failure(d.error);
        return Result<void>::success();
    });
}

Result<void> ReprojDb::undefine(Addr addr, uint32_t len) {
    if (len == 0)
        return Result<void>::failure("undefine: length must be > 0");
    if (addr + len < addr)
        return Result<void>::failure("undefine: range wraps");
    return withTx(("undefine " + editHex(addr)).c_str(), [&]() -> Result<void> {
        auto r = replaceItemRange(*this, addr, addr + len, kItemUnexplored,
                                  -1, 0);
        if (!r) return r;
        auto d = invalidateCodeRange(addr, addr + len, true);
        if (!d) return Result<void>::failure(d.error);
        return Result<void>::success();
    });
}

Result<void> ReprojDb::createFunction(Addr addr) {
    return withTx(("create function " + editHex(addr)).c_str(), [&]() -> Result<void> {
        auto fn = getFunction(addr);
        if (!fn) return Result<void>::failure(fn.error);
        auto syms = symbolsAt(addr);
        if (!syms) return Result<void>::failure(syms.error);

        // Name: existing function row wins, then the strongest symbol,
        // then a synthesized sub_<hex>.
        std::string name;
        if (fn->has_value()) name = fn->value().name;
        if (name.empty() && !syms->empty()) name = (*syms)[0].name;
        if (name.empty()) name = "sub_" + editHex(addr).substr(2);

        if (!fn->has_value()) {
            FunctionRow row;
            row.addr = addr;
            row.name = name;
            row.end = 0;  // unanalyzed placeholder (see functionAnalyzed)
            if (auto u = upsertFunction(row); !u) return u;
        }

        // Ensure a User-priority Function symbol carries the name,
        // preserving the strongest existing row's metadata when present.
        Symbol s;
        s.addr = addr;
        s.name = name;
        s.kind = SymbolKind::Function;
        s.priority = SymbolPriority::User;
        s.src = kSymSrcSymbols;
        if (!syms->empty()) {
            s.demangled = (*syms)[0].demangled;
            s.size = (*syms)[0].size;
            s.src = (*syms)[0].src;
            s.ord = (*syms)[0].ord;
        }
        return upsertSymbol(s);
    });
}

Result<void> ReprojDb::setFunctionEnd(Addr addr, Addr end) {
    if (end <= addr)
        return Result<void>::failure("setFunctionEnd: end must exceed addr");
    return withTx(("set function end " + editHex(addr)).c_str(),
                  [&]() -> Result<void> {
        auto fn = getFunction(addr);
        if (!fn) return Result<void>::failure(fn.error);
        if (!fn->has_value())
            return Result<void>::failure(
                "setFunctionEnd: no function at " + editHex(addr));
        const Addr oldEnd = fn->value().end;
        fn->value().end = end;
        if (auto u = upsertFunction(fn->value()); !u) return u;
        // Keep a Code item anchored at the entry sized to the extent.
        auto it = getItem(addr);
        if (!it) return Result<void>::failure(it.error);
        if (it->has_value() && it->value().kind == kItemCode) {
            Item resized = it->value();
            resized.length = static_cast<uint32_t>(
                std::min<uint64_t>(end - addr, 0xffffffffull));
            if (auto p = putItem(resized); !p) return p;
        }
        if (oldEnd > end) {
            // Shrinking strands the tail: xrefs that originated in
            // [end,oldEnd) no longer belong to this function (they
            // would keep feeding stale dependency edges), and the item
            // map has a hole where the resized Code item used to reach.
            // Drop the tail edges and restore Unexplored coverage.
            if (auto xr = removeXrefsFromRange(end, oldEnd); !xr)
                return Result<void>::failure(xr.error);
            if (auto f = fillUnexploredGaps(*this, end, oldEnd); !f)
                return Result<void>::failure(f.error);
        }
        // The stored rows (extent, item length, outgoing xref set) no
        // longer match the analyst-chosen extent — dirty-mark so the
        // next analyze()/reanalyzeFunction() rebuilds them. Callers are
        // unaffected: they reference the entry, which did not move.
        return mergeDirtyFunctions({addr});
    });
}

Result<void> ReprojDb::renameSymbol(Addr addr, const std::string& name) {
    if (name.empty())
        return Result<void>::failure("renameSymbol: empty name");
    return withTx(("rename " + editHex(addr)).c_str(), [&]() -> Result<void> {
        auto rowsR = symbolsAt(addr);
        if (!rowsR) return Result<void>::failure(rowsR.error);
        const std::vector<Symbol>& rows = *rowsR;
        if (!rows.empty() && rows[0].name == name) {
            // Already the effective name — just make sure it is User.
            if (rows[0].priority == SymbolPriority::User)
                return Result<void>::success();
            Symbol s = rows[0];
            s.priority = SymbolPriority::User;
            return upsertSymbol(s);
        }
        Symbol s;
        if (rows.empty()) {
            s.addr = addr;
            s.name = name;
            auto fn = getFunction(addr);
            if (!fn) return Result<void>::failure(fn.error);
            s.kind = fn->has_value() ? SymbolKind::Function
                                     : SymbolKind::Label;
            s.priority = SymbolPriority::User;
            s.src = kSymSrcSymbols;
        } else {
            // Demote-and-replace: drop the current effective row and
            // upsert `name` at User priority, preserving its metadata.
            // (A weaker row already named `name` is upgraded in place by
            // upsertSymbol's priority rule.)
            s = rows[0];
            if (auto d = deleteSymbol(s.id); !d)
                return Result<void>::failure(d.error);
            s.name = name;
            s.priority = SymbolPriority::User;
        }
        return upsertSymbol(s);
    });
}

Result<void> ReprojDb::renameFunction(Addr addr,
                                      const std::string& name) {
    return withTx(("rename function " + editHex(addr)).c_str(),
                  [&]() -> Result<void> {
        if (auto r = renameSymbol(addr, name); !r) return r;
        auto fn = getFunction(addr);
        if (!fn) return Result<void>::failure(fn.error);
        if (fn->has_value() && fn->value().name != name) {
            fn->value().name = name;
            return upsertFunction(fn->value());
        }
        return Result<void>::success();
    });
}

Result<Addr> ReprojDb::retype(const std::string& target,
                              const std::string& sig) {
    if (sig.empty())
        return Result<Addr>::failure("retype: empty signature");
    return withTx(("retype " + target).c_str(), [&]() -> Result<Addr> {
        // Resolve target: address first, then symbol/function name.
        Addr t = 0;
        bool resolved = parseDbAddr(target, t);
        if (!resolved) {
            auto syms = symbols();
            if (!syms) return Result<Addr>::failure(syms.error);
            for (const Symbol& s : *syms) {
                if (s.name == target) { t = s.addr; resolved = true; break; }
            }
            if (!resolved) {
                auto fns = functions();
                if (!fns) return Result<Addr>::failure(fns.error);
                for (const FunctionRow& f : *fns) {
                    if (f.name == target) { t = f.addr; resolved = true; break; }
                }
            }
        }
        if (!resolved)
            return Result<Addr>::failure(
                "retype: cannot resolve '" + target + "'");

        Addr fnAddr = t;
        Addr fnEnd = 0;
        {
            auto st = prepare(
                "SELECT addr,endAddr FROM functions WHERE addr<=?1 AND "
                "endAddr>?1 ORDER BY addr DESC LIMIT 1");
            if (!st) return Result<Addr>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(t)); !b)
                return Result<Addr>::failure(b.error);
            auto r = stepRow(st->s, db_);
            if (!r) return Result<Addr>::failure(r.error);
            if (*r) {
                fnAddr = static_cast<Addr>(colInt(st->s, 0));
                fnEnd = static_cast<Addr>(colInt(st->s, 1));
            }
        }

        // Dependency set: the function itself + callers (xrefs whose
        // `to` lies inside the extent — entry or interior target) +
        // callees (xrefs originating inside the extent, resolved to
        // their containing function). Only real function rows are
        // marked — raw xref endpoints that belong to no known function
        // are skipped so analyze() never seeds mid-function.
        std::set<Addr> dirty;
        dirty.insert(fnAddr);
        {
            auto cl = callersOf(fnAddr, fnEnd, dirty);
            if (!cl) return Result<Addr>::failure(cl.error);
            auto ce = calleesOf(fnAddr, fnEnd, dirty);
            if (!ce) return Result<Addr>::failure(ce.error);
        }

        // Persist the signature as an opaque types blob; the meta key
        // records which types.id belongs to this function.
        const std::vector<uint8_t> blob(sig.begin(), sig.end());
        auto tid = addType(blob, "retype@" + editHex(fnAddr));
        if (!tid) return Result<Addr>::failure(tid.error);
        if (auto m = setMeta("fn_type_" + editHex(fnAddr),
                             std::to_string(*tid));
            !m) return Result<Addr>::failure(m.error);

        // Merge into the persisted dirty set (consumed by the next
        // Analyzer::analyze — see disasm.cpp).
        if (auto m = mergeDirtyFunctions(dirty); !m)
            return Result<Addr>::failure(m.error);
        return Result<Addr>::success(fnAddr);
    });
}

Result<Addr> ReprojDb::clearType(const std::string& target) {
    return withTx(("clear type " + target).c_str(), [&]() -> Result<Addr> {
        // Resolve target: address first, then symbol/function name —
        // identical precedence to retype() so a ClearType collab op
        // addresses the same function a SetType would have.
        Addr t = 0;
        bool resolved = parseDbAddr(target, t);
        if (!resolved) {
            auto syms = symbols();
            if (!syms) return Result<Addr>::failure(syms.error);
            for (const Symbol& s : *syms) {
                if (s.name == target) { t = s.addr; resolved = true; break; }
            }
            if (!resolved) {
                auto fns = functions();
                if (!fns) return Result<Addr>::failure(fns.error);
                for (const FunctionRow& f : *fns) {
                    if (f.name == target) { t = f.addr; resolved = true; break; }
                }
            }
        }
        if (!resolved)
            return Result<Addr>::failure(
                "clearType: cannot resolve '" + target + "'");

        Addr fnAddr = t;
        Addr fnEnd = 0;
        {
            auto st = prepare(
                "SELECT addr,endAddr FROM functions WHERE addr<=?1 AND "
                "endAddr>?1 ORDER BY addr DESC LIMIT 1");
            if (!st) return Result<Addr>::failure(st.error);
            if (auto b = bindInt(st->s, 1, static_cast<int64_t>(t)); !b)
                return Result<Addr>::failure(b.error);
            auto r = stepRow(st->s, db_);
            if (!r) return Result<Addr>::failure(r.error);
            if (*r) {
                fnAddr = static_cast<Addr>(colInt(st->s, 0));
                fnEnd = static_cast<Addr>(colInt(st->s, 1));
            }
        }

        // Same dependency set as retype(): the function plus callers
        // and callees reachable through the xref graph.
        std::set<Addr> dirty;
        dirty.insert(fnAddr);
        {
            auto cl = callersOf(fnAddr, fnEnd, dirty);
            if (!cl) return Result<Addr>::failure(cl.error);
            auto ce = calleesOf(fnAddr, fnEnd, dirty);
            if (!ce) return Result<Addr>::failure(ce.error);
        }

        // Drop the meta key that maps this function to its recorded
        // signature's types.id. The types blob stays (append-only,
        // possibly shared); readers fall back to the functions.proto
        // extras channel / inference once the key is gone. Absent key
        // = already clear = success (idempotent under LWW replay).
        const std::string key = "fn_type_" + editHex(fnAddr);
        int64_t rid = -1;
        {
            auto st = prepare("SELECT rowid FROM meta WHERE key=?1");
            if (!st) return Result<Addr>::failure(st.error);
            if (auto b = bindText(st->s, 1, key); !b)
                return Result<Addr>::failure(b.error);
            auto r = stepRow(st->s, db_);
            if (!r) return Result<Addr>::failure(r.error);
            if (*r) rid = colInt(st->s, 0);
        }
        if (rid >= 0) {
            // loggedWrite needs the real rowid: rowid=-1 would resolve
            // to sqlite3_last_insert_rowid and log a bogus delta.
            auto del = loggedWrite("meta", rid, [&]() -> Result<void> {
                auto st = prepare("DELETE FROM meta WHERE key=?1");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindText(st->s, 1, key); !b) return b;
                return stepDone(st->s, db_);
            });
            if (!del) return Result<Addr>::failure(del.error);
        }

        if (auto m = mergeDirtyFunctions(dirty); !m)
            return Result<Addr>::failure(m.error);
        return Result<Addr>::success(fnAddr);
    });
}

Result<uint64_t> ReprojDb::setComment(Addr addr, uint8_t kind,
                                      const std::string& text) {
    return withTx(("set comment " + editHex(addr)).c_str(), [&]() -> Result<uint64_t> {
        auto rows = commentsAt(addr);
        if (!rows) return Result<uint64_t>::failure(rows.error);
        for (const Comment& c : *rows) {
            if (c.kind == kind) {
                if (auto r = setCommentText(c.id, text); !r)
                    return Result<uint64_t>::failure(r.error);
                return Result<uint64_t>::success(c.id);
            }
        }
        return addComment(addr, kind, text);
    });
}

Result<bool> ReprojDb::deleteCommentAt(Addr addr,
                                       std::optional<uint8_t> kind) {
    return withTx(("delete comment " + editHex(addr)).c_str(),
                  [&]() -> Result<bool> {
        auto rows = commentsAt(addr);
        if (!rows) return Result<bool>::failure(rows.error);
        bool removed = false;
        for (const Comment& c : *rows) {
            if (kind.has_value() && c.kind != *kind) continue;
            if (auto d = deleteComment(c.id); !d)
                return Result<bool>::failure(d.error);
            removed = true;
        }
        return Result<bool>::success(removed);
    });
}

Result<void> ReprojDb::addManualXref(Addr from, Addr to, uint8_t kind) {
    return withTx(("add manual xref " + editHex(from) + "->" + editHex(to)).c_str(),
                  [&]() -> Result<void> {
        return addXref(from, to, kind);
    });
}

// ============================ image import / export ============================


Result<void> ReprojDb::importFromImage(const BinaryImage& img) {
    return withTx("import image", [&]() -> Result<void> {
        // Raw image-table row inserters — all go through loggedWrite so the
        // whole import is one undoable transaction.
        auto insertSectionRow = [&](const ImageSection& s,
                                    uint32_t ord) -> Result<void> {
            return loggedWrite("sections", -1, [&]() -> Result<void> {
                auto st = prepare(
                    "INSERT INTO sections(name,addr,size,perms,fileBacked,"
                    "fileOffset,ord) VALUES(?1,?2,?3,?4,?5,?6,?7)");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindText(st->s, 1, s.name); !b) return b;
                if (auto b = bindInt(st->s, 2,
                                     static_cast<int64_t>(s.addr)); !b)
                    return b;
                if (auto b = bindInt(st->s, 3,
                                     static_cast<int64_t>(s.size)); !b)
                    return b;
                if (auto b = bindInt(
                        st->s, 4,
                        static_cast<int64_t>(
                            static_cast<uint8_t>(s.perms))); !b)
                    return b;
                if (auto b = bindInt(st->s, 5, s.fileBacked ? 1 : 0); !b)
                    return b;
                if (auto b = bindInt(st->s, 6,
                                     static_cast<int64_t>(s.fileOffset));
                    !b)
                    return b;
                if (auto b = bindInt(st->s, 7, ord); !b) return b;
                return stepDone(st->s, db_);
            });
        };
        auto insertSymbolRowRaw = [&](const Symbol& s) -> Result<void> {
            // UNIQUE(addr,name) cannot hold the same entity twice, but
            // BinaryImage::fromElf legitimately emits a defined global
            // into BOTH symbols and exports (and undefined names can
            // repeat across imports). Skip duplicates up front — an
            // INSERT OR IGNORE inside loggedWrite would leave
            // last_insert_rowid stale and corrupt the undo log. First
            // row wins (image order: symbols, imports, exports); `src`
            // cannot represent the duplicate anyway.
            {
                auto st = prepare(
                    "SELECT id FROM symbols WHERE addr=?1 AND name=?2");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1,
                                     static_cast<int64_t>(s.addr)); !b)
                    return b;
                if (auto b = bindText(st->s, 2, s.name); !b) return b;
                auto r = stepRow(st->s, db_);
                if (!r) return Result<void>::failure(r.error);
                if (*r) return Result<void>::success();
            }
            return loggedWrite("symbols", -1, [&]() -> Result<void> {
                auto st = prepare(
                    "INSERT INTO symbols(addr,name,kind,demangled,size,"
                    "priority,src,ord) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1,
                                     static_cast<int64_t>(s.addr)); !b)
                    return b;
                if (auto b = bindText(st->s, 2, s.name); !b) return b;
                if (auto b = bindInt(st->s, 3,
                                     static_cast<int64_t>(s.kind)); !b)
                    return b;
                if (auto b = bindText(st->s, 4, s.demangled); !b) return b;
                if (auto b = bindInt(st->s, 5,
                                     static_cast<int64_t>(s.size)); !b)
                    return b;
                if (auto b = bindInt(
                        st->s, 6,
                        static_cast<int64_t>(s.priority)); !b)
                    return b;
                if (auto b = bindText(st->s, 7, s.src); !b) return b;
                if (auto b = bindInt(st->s, 8, s.ord); !b) return b;
                return stepDone(st->s, db_);
            });
        };
        auto insertRelocRow = [&](const RelocRow& r) -> Result<void> {
            return loggedWrite("relocations", -1, [&]() -> Result<void> {
                auto st = prepare(
                    "INSERT INTO relocations(offset,target,kind,addend,"
                    "symbol,ord) VALUES(?1,?2,?3,?4,?5,?6)");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1,
                                     static_cast<int64_t>(r.offset)); !b)
                    return b;
                if (auto b = bindInt(st->s, 2,
                                     static_cast<int64_t>(r.target)); !b)
                    return b;
                if (auto b = bindInt(st->s, 3,
                                     static_cast<int64_t>(r.kind)); !b)
                    return b;
                if (auto b = bindInt(st->s, 4, r.addend); !b) return b;
                if (auto b = bindText(st->s, 5, r.symbol); !b) return b;
                if (auto b = bindInt(st->s, 6, r.ord); !b) return b;
                return stepDone(st->s, db_);
            });
        };
        auto insertEntryRow = [&](Addr addr, uint32_t ord) -> Result<void> {
            return loggedWrite("entry_points", static_cast<int64_t>(ord),
                               [&]() -> Result<void> {
                auto st = prepare(
                    "INSERT INTO entry_points(ord,addr) VALUES(?1,?2)");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1, ord); !b) return b;
                if (auto b = bindInt(st->s, 2,
                                     static_cast<int64_t>(addr)); !b)
                    return b;
                return stepDone(st->s, db_);
            });
        };
        auto clearImageTable = [&](const char* table) -> Result<void> {
            // Collect rowids first (deleting while iterating skips rows).
            std::vector<int64_t> rids;
            {
                auto st = prepare(std::string("SELECT rowid FROM \"") +
                                  table + "\"");
                if (!st) return Result<void>::failure(st.error);
                while (true) {
                    auto r = stepRow(st->s, db_);
                    if (!r) return Result<void>::failure(r.error);
                    if (!*r) break;
                    rids.push_back(colInt(st->s, 0));
                }
            }
            for (int64_t rid : rids) {
                auto d = loggedWrite(table, rid, [&]() -> Result<void> {
                    auto st = prepare(std::string("DELETE FROM \"") + table +
                                      "\" WHERE rowid=?1");
                    if (!st) return Result<void>::failure(st.error);
                    if (auto b = bindInt(st->s, 1, rid); !b) return b;
                    return stepDone(st->s, db_);
                });
                if (!d) return d;
            }
            return Result<void>::success();
        };

        // Reset image-derived tables (one undo step for the whole import).
        for (const char* t : kImageTables) {
            if (auto r = clearImageTable(t); !r) return r;
        }

        // Source-image retention for patched-binary export. Deliberately
        // NOT undo-logged (see schema comment): the blob is derived data
        // that a re-import recreates, and hex-encoding it into undo_log
        // would be pathological.
        if (auto r = exec("DELETE FROM source_image"); !r) return r;
        if (!img.sourceFormat().empty() || !img.sourceBytes().empty()) {
            auto st = prepare(
                "INSERT INTO source_image(id,format,data) "
                "VALUES(1,?1,?2)");
            if (!st) return Result<void>::failure(st.error);
            if (auto b = bindText(st->s, 1, img.sourceFormat()); !b)
                return b;
            if (auto b = bindBlob(st->s, 2, img.sourceBytes()); !b)
                return b;
            if (auto r = stepDone(st->s, db_); !r) return r;
        }

        if (auto r = setMeta("arch", std::to_string(
                                 static_cast<int>(img.arch())));
            !r) return r;
        if (auto r = setMeta("image_base",
                             std::to_string(img.imageBase()));
            !r) return r;
        if (auto r = setMeta("image_sha256", img.sha256()); !r) return r;
        if (auto r = setMeta("import_fingerprint",
                             std::to_string(img.fingerprint()));
            !r) return r;
        {
            auto created = getMeta("created");
            if (!created) return Result<void>::failure(created.error);
            if (!created->has_value())
                if (auto r = setMeta("created", nowString()); !r) return r;
        }

        // Sections (order preserved via ord).
        for (size_t i = 0; i < img.sections.size(); ++i) {
            if (auto r = insertSectionRow(img.sections[i],
                                          static_cast<uint32_t>(i));
                !r) return r;
        }

        // Segments + materialized bytes. view() covers the whole segment
        // (memsz, zero-filled tail included). Image patch history is
        // baked into these stored bytes AND recorded as byte_patches
        // rows below: baking alone would make the deltas invisible to
        // exportPatchedBinary() (which overlays the patch log onto the
        // retained source file). Re-applying identical bytes through
        // readBytes()/toImage() is a no-op, so reads are unaffected.
        for (const auto& seg : img.segments) {
            auto bytes = img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
            if (!bytes)
                return Result<void>::failure(
                    "image segment at " + std::to_string(seg.vaddr) +
                    " is not viewable");
            ImageSegment desc = seg;
            auto id = addSegment(desc, *bytes);
            if (!id) return Result<void>::failure(id.error);
        }

        // Image patch log -> byte_patches rows (in log order). `orig`
        // snapshots the post-bake effective bytes — the true pre-patch
        // bytes are unrecoverable once baked, and orig is revert
        // metadata no consumer reads. Rows are image-derived: cleared
        // with the other image tables on re-import.
        for (const auto& ip : img.patches()) {
            if (ip.bytes.empty()) continue;
            auto cur = readBytes(ip.addr, ip.bytes.size());
            if (!cur) return Result<void>::failure(cur.error);
            const std::vector<uint8_t> orig =
                cur->has_value() ? **cur : std::vector<uint8_t>{};
            auto ins = loggedWrite("byte_patches", -1,
                                   [&]() -> Result<void> {
                auto st = prepare(
                    "INSERT INTO byte_patches(addr,len,bytes,orig) "
                    "VALUES(?1,?2,?3,?4)");
                if (!st) return Result<void>::failure(st.error);
                if (auto b = bindInt(st->s, 1,
                                     static_cast<int64_t>(ip.addr)); !b)
                    return b;
                if (auto b = bindInt(
                        st->s, 2,
                        static_cast<int64_t>(ip.bytes.size())); !b)
                    return b;
                if (auto b = bindBlob(st->s, 3, ip.bytes); !b) return b;
                if (auto b = bindBlob(st->s, 4, orig); !b) return b;
                return stepDone(st->s, db_);
            });
            if (!ins) return Result<void>::failure(ins.error);
        }

        // Symbols / imports / exports — order-preserving via ord.
        auto importSyms = [&](const std::vector<ImageSymbol>& v,
                              const char* src) -> Result<void> {
            for (size_t i = 0; i < v.size(); ++i) {
                Symbol s;
                s.addr = v[i].value;
                s.name = v[i].name;
                s.kind = v[i].kind;
                s.demangled = v[i].demangled;
                if (s.demangled.empty()) {
                    // Populate the reserved field: keep it empty when the
                    // name isn't a recognized mangled symbol.
                    std::string d = dc::demangle(v[i].name);
                    if (d != v[i].name) s.demangled = std::move(d);
                }
                s.size = v[i].size;
                s.priority = SymbolPriority::Auto;
                s.src = src;
                s.ord = static_cast<uint32_t>(i);
                if (auto r = insertSymbolRowRaw(s); !r) return r;
            }
            return Result<void>::success();
        };
        if (auto r = importSyms(img.symbols, kSymSrcSymbols); !r) return r;
        if (auto r = importSyms(img.imports, kSymSrcImports); !r) return r;
        if (auto r = importSyms(img.exports, kSymSrcExports); !r) return r;

        for (size_t i = 0; i < img.relocations.size(); ++i) {
            const auto& rr = img.relocations[i];
            RelocRow row;
            row.offset = rr.offset;
            row.target = rr.target;
            row.kind = rr.kind;
            row.addend = rr.addend;
            row.symbol = rr.symbol;
            row.ord = static_cast<uint32_t>(i);
            if (auto r = insertRelocRow(row); !r) return r;
        }

        for (size_t i = 0; i < img.entryPoints.size(); ++i) {
            if (auto r = insertEntryRow(img.entryPoints[i],
                                        static_cast<uint32_t>(i));
                !r) return r;
            // Seed entry points as Code items + empty functions so the
            // disassembler has anchors (documented slice-1 choice).
            Item it;
            it.addr = img.entryPoints[i];
            it.length = 0;
            it.kind = kItemCode;
            it.typeId = -1;
            if (auto r = putItem(it); !r) return r;
            FunctionRow fn;
            fn.addr = img.entryPoints[i];
            if (auto r = upsertFunction(fn); !r) return r;
        }

        // Unexplored items covering every mapped segment byte. Entry-point
        // Code items were seeded first and win on a shared start address
        // (items.addr is the PK) — skip rather than overwrite them.
        for (const auto& seg : img.segments) {
            if (seg.memsz == 0) continue;
            auto existing = getItem(seg.vaddr);
            if (!existing) return Result<void>::failure(existing.error);
            if (existing->has_value()) continue;
            Item it;
            it.addr = seg.vaddr;
            it.length = static_cast<uint32_t>(
                std::min<uint64_t>(seg.memsz, 0xffffffffull));
            it.kind = kItemUnexplored;
            it.typeId = -1;
            if (auto r = putItem(it); !r) return r;
        }
        return Result<void>::success();
    });
}

Result<BinaryImage> ReprojDb::toImage() {
    BinaryImage img;

    auto archMeta = getMeta("arch");
    if (!archMeta) return Result<BinaryImage>::failure(archMeta.error);
    if (archMeta->has_value()) {
        try {
            img.setArch(static_cast<ArchId>(
                std::stoi(**archMeta)));
        } catch (...) {
            img.setArch(ArchId::RV32);
        }
    }
    auto baseMeta = getMeta("image_base");
    if (!baseMeta) return Result<BinaryImage>::failure(baseMeta.error);
    if (baseMeta->has_value()) {
        try {
            img.setImageBase(
                static_cast<Addr>(std::stoull(**baseMeta)));
        } catch (...) {
            img.setImageBase(0);
        }
    }

    auto patchList = patches();
    if (!patchList) return Result<BinaryImage>::failure(patchList.error);

    auto segs = segments();
    if (!segs) return Result<BinaryImage>::failure(segs.error);
    for (const auto& s : *segs) {
        auto bytes = segmentBytes(s.id);
        if (!bytes) return Result<BinaryImage>::failure(bytes.error);
        const auto& bopt = *bytes;
        if (!bopt.has_value() || bopt->size() < s.memsz)
            return Result<BinaryImage>::failure(
                "segment " + std::to_string(s.id) +
                " has no stored bytes");
        std::vector<uint8_t> buf = *bopt;
        buf.resize(static_cast<size_t>(s.memsz));
        applyPatchesToSegment(buf, s.vaddr, *patchList);
        ImageSegment desc;
        desc.vaddr = s.vaddr;
        desc.memsz = s.memsz;
        desc.filesz = s.filesz;
        desc.perms = s.perms;
        desc.space = s.space;
        img.addSegment(desc, std::move(buf));
    }

    {
        auto st = prepare(
            "SELECT name,addr,size,perms,fileBacked,fileOffset,ord "
            "FROM sections ORDER BY ord");
        if (!st) return Result<BinaryImage>::failure(st.error);
        while (true) {
            auto r = stepRow(st->s, db_);
            if (!r) return Result<BinaryImage>::failure(r.error);
            if (!*r) break;
            ImageSection sec;
            sec.name = colText(st->s, 0);
            sec.addr = static_cast<Addr>(colInt(st->s, 1));
            sec.size = static_cast<uint64_t>(colInt(st->s, 2));
            sec.perms = static_cast<Perm>(
                static_cast<uint8_t>(colInt(st->s, 3)));
            sec.fileBacked = colInt(st->s, 4) != 0;
            sec.fileOffset = static_cast<uint64_t>(colInt(st->s, 5));
            img.sections.push_back(std::move(sec));
        }
    }
    {
        auto loadSyms = [&](const char* src,
                            std::vector<ImageSymbol>& dst)
            -> Result<void> {
            auto st = prepare(
                std::string("SELECT name,addr,kind,demangled,size,ord "
                            "FROM symbols WHERE src='") +
                src + "' ORDER BY ord");
            if (!st) return Result<void>::failure(st.error);
            while (true) {
                auto r = stepRow(st->s, db_);
                if (!r) return Result<void>::failure(r.error);
                if (!*r) break;
                ImageSymbol s;
                s.name = colText(st->s, 0);
                s.value = static_cast<Addr>(colInt(st->s, 1));
                s.kind = static_cast<SymbolKind>(
                    static_cast<uint8_t>(colInt(st->s, 2)));
                s.demangled = colText(st->s, 3);
                s.size = static_cast<uint64_t>(colInt(st->s, 4));
                dst.push_back(std::move(s));
            }
            return Result<void>::success();
        };
        if (auto r = loadSyms(kSymSrcSymbols, img.symbols); !r)
            return Result<BinaryImage>::failure(r.error);
        if (auto r = loadSyms(kSymSrcImports, img.imports); !r)
            return Result<BinaryImage>::failure(r.error);
        if (auto r = loadSyms(kSymSrcExports, img.exports); !r)
            return Result<BinaryImage>::failure(r.error);
    }
    {
        auto st = prepare(
            "SELECT offset,target,kind,addend,symbol,ord FROM relocations "
            "ORDER BY ord");
        if (!st) return Result<BinaryImage>::failure(st.error);
        while (true) {
            auto r = stepRow(st->s, db_);
            if (!r) return Result<BinaryImage>::failure(r.error);
            if (!*r) break;
            RelocEntry re;
            re.offset = static_cast<Addr>(colInt(st->s, 0));
            re.target = static_cast<Addr>(colInt(st->s, 1));
            re.kind = static_cast<RelocKind>(
                static_cast<uint8_t>(colInt(st->s, 2)));
            re.addend = colInt(st->s, 3);
            re.symbol = colText(st->s, 4);
            img.relocations.push_back(std::move(re));
        }
    }
    {
        auto st = prepare("SELECT addr FROM entry_points ORDER BY ord");
        if (!st) return Result<BinaryImage>::failure(st.error);
        while (true) {
            auto r = stepRow(st->s, db_);
            if (!r) return Result<BinaryImage>::failure(r.error);
            if (!*r) break;
            img.entryPoints.push_back(
                static_cast<Addr>(colInt(st->s, 0)));
        }
    }

    // Retained source image for patched-binary export (absent on dbs
    // imported before source retention or built without it).
    {
        auto st = prepare(
            "SELECT format,data FROM source_image WHERE id=1");
        if (!st) return Result<BinaryImage>::failure(st.error);
        auto r = stepRow(st->s, db_);
        if (!r) return Result<BinaryImage>::failure(r.error);
        if (*r) {
            img.setSourceFormat(colText(st->s, 0));
            img.setSourceBytes(colBlob(st->s, 1));
        }
    }

    // Replay the recorded deltas into the image's patch log so
    // exportPatched()/exportPatchedBinary() observe them (the segment
    // bytes already carry the patched contents — patchBytes rewrites
    // identical bytes and only appends the log entry). Patches are
    // clipped per segment because BinaryImage::patchBytes requires the
    // whole write inside ONE segment while db patches may span
    // segments. Best-effort: a patch piece that cannot be logged (e.g.
    // a segment without Perm::Read) still has its bytes in storage.
    if (patchList) {
        for (const auto& bp : *patchList) {
            if (bp.bytes.empty()) continue;
            const Addr start = bp.addr;
            const size_t total = bp.bytes.size();
            const Addr pend = start + total;
            if (pend < start) continue;  // wrapped range (hostile row)
            size_t off = 0;
            while (off < total) {
                const Addr cur = start + off;
                const ImageSegment* seg = img.segmentAt(cur);
                if (!seg) break;
                const uint64_t left =
                    seg->vaddr + seg->memsz - cur;
                const size_t n = static_cast<size_t>(
                    std::min<uint64_t>(left, total - off));
                img.patchBytes(
                    cur, std::span<const uint8_t>(bp.bytes.data() + off,
                                                  n));
                off += n;
            }
        }
    }
    return Result<BinaryImage>::success(std::move(img));
}

Result<BinaryExportInfo> ReprojDb::exportPatchedBinary(
    const std::string& path) {
    auto imgRes = toImage();
    if (!imgRes) {
        return Result<BinaryExportInfo>::failure(imgRes.error);
    }
    return imgRes->exportPatchedBinary(path);
}

// ============================ legacy .dcproj import ============================

namespace {
// Compact LE serializer for functions.proto (slice-1 private format;
// versioned independently of the .dcproj container format).
struct PBWriter {
    std::vector<uint8_t> buf;
    void u8(uint8_t v) { buf.push_back(v); }
    void u32(uint64_t v) {
        for (int i = 0; i < 4; ++i)
            buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void i32(int64_t v) { u32(static_cast<uint64_t>(v)); }
    void i64(int64_t v) {
        for (int i = 0; i < 8; ++i)
            buf.push_back(static_cast<uint8_t>(
                static_cast<uint64_t>(v) >> (8 * i)));
    }
    void boolean(bool b) { u8(b ? 1 : 0); }
    void str(const std::string& s) {
        u32(s.size());
        buf.insert(buf.end(), s.begin(), s.end());
    }
};

struct PBReader {
    std::span<const uint8_t> d;
    size_t pos = 0;
    bool ok = true;
    uint8_t u8() {
        if (pos + 1 > d.size()) { ok = false; return 0; }
        return d[pos++];
    }
    uint64_t u32() {
        if (pos + 4 > d.size()) { ok = false; return 0; }
        uint64_t v = 0;
        for (int i = 0; i < 4; ++i)
            v |= static_cast<uint64_t>(d[pos + i]) << (8 * i);
        pos += 4;
        return v;
    }
    int64_t i64() {
        if (pos + 8 > d.size()) { ok = false; return 0; }
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<uint64_t>(d[pos + i]) << (8 * i);
        pos += 8;
        return static_cast<int64_t>(v);
    }
    int64_t i32() { return static_cast<int64_t>(u32()); }
    bool boolean() { return u8() != 0; }
    std::string str() {
        const uint64_t n = u32();
        if (n > d.size() - pos) { ok = false; return {}; }
        std::string s(reinterpret_cast<const char*>(d.data() + pos),
                      static_cast<size_t>(n));
        pos += static_cast<size_t>(n);
        return s;
    }
};

void putMembersPB(PBWriter& w, const std::vector<StructMemberOverride>& m) {
    w.u32(m.size());
    for (const auto& mm : m) {
        w.str(mm.name);
        w.i64(mm.offset);
        w.i32(mm.width);
        w.str(mm.type);
        w.i64(mm.bitOffset);
        w.i32(mm.bitSize);
    }
}

bool getMembersPB(PBReader& r, std::vector<StructMemberOverride>& m) {
    const uint64_t n = r.u32();
    if (!r.ok || n > r.d.size() - r.pos) { r.ok = false; return false; }
    m.clear();
    m.reserve(static_cast<size_t>(n));
    for (uint64_t i = 0; i < n; ++i) {
        StructMemberOverride mm;
        mm.name = r.str();
        mm.offset = r.i64();
        mm.width = static_cast<int>(r.i32());
        mm.type = r.str();
        mm.bitOffset = r.i64();
        mm.bitSize = static_cast<int>(r.i32());
        if (!r.ok) return false;
        m.push_back(std::move(mm));
    }
    return true;
}

void putStructPB(PBWriter& w, const StructOverride& so) {
    w.str(so.name);
    putMembersPB(w, so.members);
}

void putSigPB(PBWriter& w, const SigOverride& ov) {
    w.boolean(ov.returnsValue);
    w.boolean(ov.hasRetType);
    w.str(ov.retType);
    w.boolean(ov.hasParams);
    w.u32(ov.params.size());
    for (const auto& p : ov.params) w.str(p);
    w.boolean(ov.variadic);
}

void putSlotPB(PBWriter& w, const FrameSlot& fs) {
    w.i64(fs.fbreg);
    w.str(fs.name);
    w.str(fs.type);
    w.i32(fs.width);
    w.boolean(fs.isParam);
    w.str(fs.structName);
    putMembersPB(w, fs.structMembers);
    w.i32(fs.structSize);
}

// ---- readers (mirror the writers above; used by functionExtras) ----

bool getSigPB(PBReader& r, SigOverride& ov) {
    ov.returnsValue = r.boolean();
    ov.hasRetType = r.boolean();
    ov.retType = r.str();
    ov.hasParams = r.boolean();
    const uint64_t n = r.u32();
    // Bound the count before reserving: a corrupt length must not turn
    // into a huge allocation.
    if (!r.ok || n > r.d.size() - r.pos) { r.ok = false; return false; }
    ov.params.clear();
    ov.params.reserve(static_cast<size_t>(n));
    for (uint64_t i = 0; i < n; ++i) ov.params.push_back(r.str());
    ov.variadic = r.boolean();
    return r.ok;
}

bool getStructPB(PBReader& r, StructOverride& so) {
    so.name = r.str();
    return getMembersPB(r, so.members) && r.ok;
}

bool getSlotPB(PBReader& r, FrameSlot& fs) {
    fs.fbreg = r.i64();
    fs.name = r.str();
    fs.type = r.str();
    fs.width = static_cast<int>(r.i32());
    fs.isParam = r.boolean();
    fs.structName = r.str();
    if (!getMembersPB(r, fs.structMembers)) return false;
    fs.structSize = static_cast<int>(r.i32());
    return r.ok;
}

// Inverse of serializeExtras. Returns false on any malformed input
// (bad version, truncated field, trailing garbage is tolerated — future
// format revisions may append channels).
bool deserializeExtras(std::span<const uint8_t> d, FunctionExtras& out) {
    PBReader r{d, 0, true};
    if (d.size() < 2) return false;
    const uint8_t version = r.u8();
    if (version != 1 || !r.ok) return false;
    const uint8_t flags = r.u8();
    if (flags & 1) {  // sig
        SigOverride ov;
        if (!getSigPB(r, ov)) return false;
        out.sig = std::move(ov);
    }
    if (flags & 2) {  // structs: u32 count of (u32 reg, StructOverride)
        const uint64_t n = r.u32();
        if (!r.ok || n > r.d.size() - r.pos) return false;
        for (uint64_t i = 0; i < n; ++i) {
            const uint32_t reg = static_cast<uint32_t>(r.u32());
            StructOverride so;
            if (!getStructPB(r, so)) return false;
            out.structs[reg] = std::move(so);
        }
    }
    if (flags & 4) {  // regNames: u32 count of (u32 reg, str name)
        const uint64_t n = r.u32();
        if (!r.ok || n > r.d.size() - r.pos) return false;
        for (uint64_t i = 0; i < n; ++i) {
            const uint32_t reg = static_cast<uint32_t>(r.u32());
            out.regNames[reg] = r.str();
            if (!r.ok) return false;
        }
    }
    if (flags & 8) {  // frameSlots: u32 count of FrameSlot
        const uint64_t n = r.u32();
        if (!r.ok || n > r.d.size() - r.pos) return false;
        for (uint64_t i = 0; i < n; ++i) {
            FrameSlot fs;
            if (!getSlotPB(r, fs)) return false;
            out.frameSlots.push_back(std::move(fs));
        }
    }
    if (flags & 16) {  // source loc
        SourceLoc loc;
        loc.file = r.str();
        loc.line = static_cast<int>(r.i32());
        if (!r.ok) return false;
        out.loc = std::move(loc);
    }
    if (flags & 32) {  // line marks: u32 count of (u32 addr, str, i32)
        const uint64_t n = r.u32();
        if (!r.ok || n > r.d.size() - r.pos) return false;
        for (uint64_t i = 0; i < n; ++i) {
            LineMark m;
            m.addr = static_cast<Addr>(r.u32());
            m.file = r.str();
            m.line = static_cast<int>(r.i32());
            if (!r.ok) return false;
            out.marks.push_back(std::move(m));
        }
    }
    return r.ok;
}

// Per-function extras accumulated from a ProjectData before serialization.
// Same layout as the public FunctionExtras read back by functionExtras().
using FnExtras = FunctionExtras;

std::vector<uint8_t> serializeExtras(const FnExtras& e) {
    PBWriter w;
    w.u8(1);  // proto format version
    uint8_t flags = 0;
    if (e.sig) flags |= 1;
    if (!e.structs.empty()) flags |= 2;
    if (!e.regNames.empty()) flags |= 4;
    if (!e.frameSlots.empty()) flags |= 8;
    if (e.loc) flags |= 16;
    if (!e.marks.empty()) flags |= 32;
    w.u8(flags);
    if (e.sig) putSigPB(w, *e.sig);
    if (!e.structs.empty()) {
        // Deterministic register order.
        std::vector<std::pair<uint32_t, StructOverride>> regs(
            e.structs.begin(), e.structs.end());
        std::sort(regs.begin(), regs.end(),
                  [](const auto& a, const auto& b) {
                      return a.first < b.first;
                  });
        w.u32(regs.size());
        for (const auto& [reg, so] : regs) {
            w.u32(reg);
            putStructPB(w, so);
        }
    }
    if (!e.regNames.empty()) {
        std::vector<std::pair<uint32_t, std::string>> regs(
            e.regNames.begin(), e.regNames.end());
        std::sort(regs.begin(), regs.end(),
                  [](const auto& a, const auto& b) {
                      return a.first < b.first;
                  });
        w.u32(regs.size());
        for (const auto& [reg, name] : regs) {
            w.u32(reg);
            w.str(name);
        }
    }
    if (!e.frameSlots.empty()) {
        w.u32(e.frameSlots.size());
        for (const auto& fs : e.frameSlots) putSlotPB(w, fs);
    }
    if (e.loc) {
        w.str(e.loc->file);
        w.i32(e.loc->line);
    }
    if (!e.marks.empty()) {
        w.u32(e.marks.size());
        for (const auto& m : e.marks) {
            w.u32(m.addr);
            w.str(m.file);
            w.i32(m.line);
        }
    }
    return std::move(w.buf);
}
}  // namespace

// Public codec wrappers (dc/db.hpp): the functions.proto extras blob is
// also the dc-funcmeta "types" payload, so metadb.cpp round-trips the
// identical channel set without a second serialization.
Result<std::vector<uint8_t>> serializeFunctionExtras(
    const FunctionExtras& e) {
    return Result<std::vector<uint8_t>>::success(serializeExtras(e));
}

Result<FunctionExtras> deserializeFunctionExtras(
    std::span<const uint8_t> d) {
    FunctionExtras out;
    if (!deserializeExtras(d, out))
        return Result<FunctionExtras>::failure(
            "malformed functions.proto extras blob");
    return Result<FunctionExtras>::success(std::move(out));
}

Result<void> ReprojDb::importProject(const ProjectData& project) {
    return withTx("import project", [&]() -> Result<void> {
        // symbolNames -> User-priority symbols; existing functions get
        // renamed in place (objects have no function row to update).
        for (const auto& [addr, name] : project.symbolNames) {
            Symbol s;
            s.addr = addr;
            s.name = name;
            s.kind = SymbolKind::Label;  // kind unknown from .dcproj
            s.priority = SymbolPriority::User;
            s.src = kSymSrcSymbols;
            if (auto r = upsertSymbol(s); !r) return r;
            if (auto fn = getFunction(addr); !fn) {
                return Result<void>::failure(fn.error);
            } else if (fn->has_value()) {
                fn->value().name = name;
                if (auto r = upsertFunction(fn->value()); !r) return r;
            }
        }

        // Per-function extras -> functions.proto blob.
        std::map<Addr, FnExtras> extras;
        auto slot = [&](Addr a) -> FnExtras& { return extras[a]; };
        for (const auto& [addr, ov] : project.typeOverrides)
            slot(addr).sig = ov;
        for (const auto& [addr, byReg] : project.structOverrides)
            slot(addr).structs = byReg;
        for (const auto& [addr, names] : project.regNames)
            slot(addr).regNames = names;
        for (const auto& [addr, slots] : project.frameSlots)
            slot(addr).frameSlots = slots;
        for (const auto& [addr, loc] : project.sourceLocs)
            slot(addr).loc = loc;
        for (const auto& [addr, marks] : project.lineMarks)
            slot(addr).marks = marks;
        for (auto& [addr, e] : extras) {
            FunctionRow fn;
            auto existing = getFunction(addr);
            if (!existing) return Result<void>::failure(existing.error);
            if (existing->has_value()) {
                fn = existing->value();
            } else {
                // Extras imply a function context — seed the row with the
                // user symbol name when one was imported for this address.
                fn.addr = addr;
                for (const auto& [a, n] : project.symbolNames)
                    if (a == addr) {
                        fn.name = n;
                        break;
                    }
            }
            fn.proto = serializeExtras(e);
            if (auto r = upsertFunction(fn); !r) return r;
        }

        if (project.elfFingerprint)
            if (auto r = setMeta("legacy_elf_fingerprint",
                                 std::to_string(*project.elfFingerprint));
                !r) return r;
        if (!project.externalRenames.empty())
            if (auto r = setMeta(
                    "import_dropped_external_renames",
                    std::to_string(project.externalRenames.size()));
                !r) return r;
        return Result<void>::success();
    });
}

Result<std::vector<DbTableCount>> ReprojDb::tableCounts() {
    if (!db_)
        return Result<std::vector<DbTableCount>>::failure(
            "database is not open");
    std::vector<std::string> tables;
    {
        auto st = prepare(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name");
        if (!st)
            return Result<std::vector<DbTableCount>>::failure(st.error);
        while (true) {
            auto r = stepRow(st->s, db_);
            if (!r)
                return Result<std::vector<DbTableCount>>::failure(r.error);
            if (!*r) break;
            tables.push_back(colText(st->s, 0));
        }
    }
    std::vector<DbTableCount> out;
    out.reserve(tables.size());
    for (const std::string& t : tables) {
        // Table names come from sqlite_master (our own schema); quoting
        // keeps the statement safe regardless.
        auto st = prepare("SELECT COUNT(*) FROM \"" + t + "\"");
        if (!st)
            return Result<std::vector<DbTableCount>>::failure(st.error);
        auto r = stepRow(st->s, db_);
        if (!r)
            return Result<std::vector<DbTableCount>>::failure(r.error);
        DbTableCount c;
        c.table = t;
        c.rows = *r ? static_cast<uint64_t>(colInt(st->s, 0)) : 0;
        out.push_back(std::move(c));
    }
    return Result<std::vector<DbTableCount>>::success(std::move(out));
}

}  // namespace dc
