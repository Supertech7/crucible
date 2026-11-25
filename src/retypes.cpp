// ".retypes" type archive — see include/dc/retypes.hpp for the format
// spec. Two halves:
//   * serializeRetypes(): simulates the parser's allocation order over
//     the source factory's id DAG (aggregate shells reserve their
//     position before member subtrees; all other nodes reserve after
//     children), remaps every child reference to that position, and
//     emits records in position order. The parser replays the same
//     DFS, so rebuilt TypeIds equal record positions and
//     serialize->parse->serialize is byte-identical.
//   * parseRetypes(): bounds-checked decode into an intermediate
//     record table, then a memoized DFS materializes each record into
//     a fresh TypeFactory (incomplete-struct shells handle recursion;
//     the factory's own completeStruct cycle check is the backstop
//     for crafted by-value cycles).

#include "dc/retypes.hpp"

#include <cstring>
#include <functional>

namespace dc {

namespace {

constexpr uint32_t kRetypesMagic = 0x50595452;  // 'R','T','Y','P' LE
constexpr uint32_t kRetypesVersion = 1;
constexpr uint32_t kNoRef = 0;                  // positions are 1-based
constexpr uint8_t kFlagForward = 0x01;          // struct/union flags
constexpr uint8_t kFlagVariadic = 0x01;         // funcproto flags
constexpr uint8_t kFlagNoreturn = 0x02;

// TypeKind/CallConv ordinals are part of the format — static_asserts
// pin them so a future enum reorder fails loudly at compile time.
static_assert(static_cast<uint8_t>(TypeKind::Opaque) == 13);
static_assert(static_cast<uint8_t>(CallConv::SysV) == 7);

bool isAggregateKind(TypeKind k) {
    return k == TypeKind::Struct || k == TypeKind::Union;
}

// -- writer ---------------------------------------------------------------

struct Writer {
    std::vector<uint8_t> out;
    void u8(uint8_t v) { out.push_back(v); }
    void u16(uint16_t v) {
        out.push_back(static_cast<uint8_t>(v));
        out.push_back(static_cast<uint8_t>(v >> 8));
    }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i)
            out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i)
            out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void bytes(std::string_view s) {
        out.insert(out.end(), s.begin(), s.end());
    }
    void str(const std::string& s) {
        u32(static_cast<uint32_t>(s.size()));
        bytes(s);
    }
};

// -- serialize: allocation-order simulation --------------------------------

struct Sim {
    const TypeFactory& tf;
    const RetypesOptions& opt;
    std::vector<uint32_t> posOf;    // old TypeId -> 1-based position
    std::vector<uint8_t> state;     // 0=new 1=visiting 2=done (by old id)
    std::vector<size_t> dpt;        // longest child chain + 1 (by old id)
    std::vector<TypeId> order;      // old ids in allocation order
    uint32_t next = 1;
    std::string error;

    Sim(const TypeFactory& f, const RetypesOptions& o)
        : tf(f), opt(o),
          posOf(f.count(), 0), state(f.count(), 0), dpt(f.count(), 0) {
        order.reserve(f.count());
    }

    // Depth-first "ensure": assigns `id`'s emission position at the same
    // logical point the parser will allocate its TypeId — aggregate
    // shells at ensure-entry, every other node at ensure-exit.
    bool ensure(TypeId id, size_t depth) {
        if (!tf.valid(id)) { error = "invalid type reference"; return false; }
        if (state[id] == 2) return true;
        if (state[id] == 1) {
            // Re-entering an aggregate shell is the recursion path
            // (struct Node { struct Node *next; }); its position is
            // already assigned. Re-entering anything else is a cycle
            // the factory cannot produce — reject defensively.
            if (isAggregateKind(tf.kind(id))) return true;
            error = "non-aggregate type cycle";
            return false;
        }
        if (depth > opt.maxDepth) { error = "type DAG too deep"; return false; }
        const TypeNode& n = tf.type(id);
        state[id] = 1;
        // Longest-path depth: memoized children would otherwise hide
        // chain depth from the `depth` parameter (which only bounds the
        // live DFS path). Re-entrant aggregate shells contribute 0 —
        // the cycle edge adds no finite depth.
        size_t maxKid = 0;
        auto kid = [&](TypeId c) {
            if (dpt[c] > maxKid) maxKid = dpt[c];
        };
        if (isAggregateKind(n.kind)) {
            posOf[id] = next++;
            order.push_back(id);
            if (n.members.size() > opt.maxMembersPerRecord) {
                error = "too many struct/union members";
                return false;
            }
            for (const StructMember& m : n.members) {
                if (!ensure(m.type, depth + 1)) return false;
                kid(m.type);
            }
        } else {
            auto childOk = [&](TypeId c) {
                if (!ensure(c, depth + 1)) return false;
                kid(c);
                return true;
            };
            switch (n.kind) {
                case TypeKind::Ptr:
                case TypeKind::Array:
                    if (!childOk(n.child)) return false;
                    break;
                case TypeKind::Enum:
                case TypeKind::Typedef:
                    if (!childOk(n.child)) return false;
                    break;
                case TypeKind::FuncProto:
                    if (!childOk(n.ret)) return false;
                    if (n.params.size() > opt.maxParamsPerRecord) {
                        error = "too many function parameters";
                        return false;
                    }
                    for (TypeId p : n.params)
                        if (!childOk(p)) return false;
                    break;
                default:
                    break;  // leaves have no children
            }
            posOf[id] = next++;
            order.push_back(id);
        }
        dpt[id] = maxKid + 1;
        if (dpt[id] > opt.maxDepth) {
            error = "type DAG too deep";
            return false;
        }
        state[id] = 2;
        return true;
    }
};

}  // namespace

Result<std::vector<uint8_t>> serializeRetypes(const TypeFactory& tf,
                                              const RetypesOptions& options) {
    const size_t recordCount = tf.count() - 1;  // exclude sentinel id 0
    if (recordCount > options.maxRecords)
        return Result<std::vector<uint8_t>>::failure("too many type records");

    Sim sim(tf, options);
    for (TypeId id = 1; id < tf.count(); ++id) {
        if (!sim.ensure(id, 0))
            return Result<std::vector<uint8_t>>::failure(sim.error);
        if (sim.next - 1 > options.maxRecords)
            return Result<std::vector<uint8_t>>::failure("too many type records");
    }
    if (sim.order.size() != recordCount)
        return Result<std::vector<uint8_t>>::failure(
            "internal: unassigned type records");

    // Inverse map: position -> old TypeId, for emitting in order.
    std::vector<TypeId> inv(sim.next, kInvalidTypeId);
    for (TypeId id : sim.order) inv[sim.posOf[id]] = id;

    auto refOf = [&](TypeId child) -> uint32_t {
        if (!tf.valid(child)) return kNoRef;
        return sim.posOf[child];
    };
    auto nameOk = [&](const std::string& s) {
        return s.size() <= options.maxNameBytes;
    };

    Writer w;
    w.out.reserve(64 + recordCount * 24);
    for (int i = 0; i < 4; ++i)
        w.u8(static_cast<uint8_t>(kRetypesMagic >> (8 * i)));
    w.u32(kRetypesVersion);
    w.u32(static_cast<uint32_t>(recordCount));
    w.u32(0);

    for (uint32_t pos = 1; pos < sim.next; ++pos) {
        const TypeId oid = inv[pos];
        const TypeNode& n = tf.type(oid);
        if (!nameOk(n.name))
            return Result<std::vector<uint8_t>>::failure("type name too long");
        w.u8(static_cast<uint8_t>(n.kind));
        switch (n.kind) {
            case TypeKind::Void:
            case TypeKind::Bool:
            case TypeKind::Float:
            case TypeKind::Double:
                break;
            case TypeKind::Int:
                w.u8(n.isSigned ? 1 : 0);
                w.u16(n.widthBits);
                break;
            case TypeKind::LongDouble:
                // getLongDouble() accepts arbitrary widths; the archive
                // only round-trips the two ABI widths, so reject others
                // rather than emit an unparseable record.
                if (n.widthBits != 80 && n.widthBits != 128)
                    return Result<std::vector<uint8_t>>::failure(
                        "unsupported long double width");
                w.u16(n.widthBits);
                break;
            case TypeKind::Opaque:
                w.str(n.name);
                break;
            case TypeKind::Ptr:
                if (!tf.valid(n.child))
                    return Result<std::vector<uint8_t>>::failure(
                        "pointer with invalid pointee");
                w.u32(refOf(n.child));
                w.u8(n.addrSpace);
                break;
            case TypeKind::Array:
                if (!tf.valid(n.child))
                    return Result<std::vector<uint8_t>>::failure(
                        "array with invalid element type");
                w.u32(refOf(n.child));
                w.u64(n.arrayCount);
                break;
            case TypeKind::Enum:
            case TypeKind::Typedef:
                if (!tf.valid(n.child))
                    return Result<std::vector<uint8_t>>::failure(
                        "named type with invalid target");
                w.u32(refOf(n.child));
                w.str(n.name);
                break;
            case TypeKind::Struct:
            case TypeKind::Union: {
                w.u8(n.forwardDeclared ? kFlagForward : 0);
                w.str(n.name);
                w.u32(static_cast<uint32_t>(n.members.size()));
                for (const StructMember& m : n.members) {
                    if (m.name.size() > options.maxNameBytes)
                        return Result<std::vector<uint8_t>>::failure(
                            "member name too long");
                    if (!tf.valid(m.type))
                        return Result<std::vector<uint8_t>>::failure(
                            "member with invalid type");
                    w.str(m.name);
                    w.u32(refOf(m.type));
                    w.u64(m.offsetBits);
                    w.u32(m.bitWidth);
                }
                break;
            }
            case TypeKind::FuncProto: {
                if (!tf.valid(n.ret))
                    return Result<std::vector<uint8_t>>::failure(
                        "function with invalid return type");
                for (TypeId p : n.params)
                    if (!tf.valid(p))
                        return Result<std::vector<uint8_t>>::failure(
                            "function with invalid parameter type");
                if (static_cast<uint8_t>(n.callConv) >
                    static_cast<uint8_t>(CallConv::SysV))
                    return Result<std::vector<uint8_t>>::failure(
                        "unsupported calling convention");
                w.u8(static_cast<uint8_t>(
                    (n.variadic ? kFlagVariadic : 0) |
                    (n.noreturn ? kFlagNoreturn : 0)));
                w.u8(static_cast<uint8_t>(n.callConv));
                w.u32(refOf(n.ret));
                w.u32(static_cast<uint32_t>(n.params.size()));
                for (TypeId p : n.params) w.u32(refOf(p));
                break;
            }
        }
    }
    return Result<std::vector<uint8_t>>::success(std::move(w.out));
}

// -- parse ------------------------------------------------------------------

namespace {

struct MemberRec {
    std::string name;
    uint32_t typePos = kNoRef;
    uint64_t offsetBits = kNoMemberOffset;
    uint32_t bitWidth = 0;
};

struct Rec {
    TypeKind kind = TypeKind::Opaque;
    bool isSigned = true;
    uint16_t widthBits = 0;
    uint8_t addrSpace = 0;
    uint8_t flags = 0;
    uint8_t callConv = 0;
    uint32_t childPos = kNoRef;
    uint64_t arrayCount = 0;
    uint32_t retPos = kNoRef;
    std::string name;
    std::vector<MemberRec> members;
    std::vector<uint32_t> params;
};

// Bounds-checked little-endian reader. Every read validates remaining
// bytes; callers additionally cap counts/strings before allocating.
struct Reader {
    std::string_view d;
    size_t p = 0;
    std::string error;

    bool need(size_t n) {
        if (n > d.size() - p) { error = "truncated archive"; return false; }
        return true;
    }
    bool u8(uint8_t& v) {
        if (!need(1)) return false;
        v = static_cast<uint8_t>(d[p++]);
        return true;
    }
    bool u16(uint16_t& v) {
        if (!need(2)) return false;
        v = static_cast<uint16_t>(static_cast<uint8_t>(d[p]) |
               (static_cast<uint16_t>(static_cast<uint8_t>(d[p + 1])) << 8));
        p += 2;
        return true;
    }
    bool u32(uint32_t& v) {
        if (!need(4)) return false;
        v = 0;
        for (int i = 0; i < 4; ++i)
            v |= static_cast<uint32_t>(static_cast<uint8_t>(d[p + i]))
                 << (8 * i);
        p += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (!need(8)) return false;
        v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<uint64_t>(static_cast<uint8_t>(d[p + i]))
                 << (8 * i);
        p += 8;
        return true;
    }
    bool str(std::string& s, size_t maxLen) {
        uint32_t len = 0;
        if (!u32(len)) return false;
        if (len > maxLen) { error = "string too long"; return false; }
        if (!need(len)) return false;
        s.assign(d.data() + p, len);
        p += len;
        return true;
    }
};

bool readRecords(std::string_view bytes, const RetypesOptions& opt,
                 std::vector<Rec>& out, std::string& error) {
    if (bytes.size() > opt.maxInputBytes) {
        error = "archive too large";
        return false;
    }
    Reader r{bytes, 0, {}};
    uint8_t magic[4];
    for (int i = 0; i < 4; ++i)
        if (!r.u8(magic[i])) { error = r.error; return false; }
    if (std::memcmp(magic, "RTYP", 4) != 0) {
        error = "bad magic (not a .retypes archive)";
        return false;
    }
    uint32_t version = 0, count = 0, reserved = 0;
    if (!r.u32(version) || !r.u32(count) || !r.u32(reserved)) {
        error = r.error;
        return false;
    }
    if (version != kRetypesVersion) {
        error = "unsupported .retypes version";
        return false;
    }
    if (count > opt.maxRecords) { error = "too many type records"; return false; }
    if (reserved != 0) { error = "nonzero reserved header field"; return false; }
    out.clear();
    out.reserve(count < 4096 ? count : 4096);

    for (uint32_t i = 0; i < count; ++i) {
        Rec rec;
        uint8_t kind = 0;
        if (!r.u8(kind)) { error = r.error; return false; }
        if (kind > static_cast<uint8_t>(TypeKind::Opaque)) {
            error = "invalid type kind";
            return false;
        }
        rec.kind = static_cast<TypeKind>(kind);
        // Minimum remaining bytes for the largest fixed tail any kind
        // can still legally contain is irrelevant — per-kind reads below
        // bounds-check individually. Count fields are capped before use.
        switch (rec.kind) {
            case TypeKind::Void:
            case TypeKind::Bool:
            case TypeKind::Float:
            case TypeKind::Double:
                break;
            case TypeKind::Int: {
                uint8_t sign = 0;
                if (!r.u8(sign) || !r.u16(rec.widthBits)) {
                    error = r.error; return false;
                }
                rec.isSigned = sign != 0;
                if (rec.widthBits < 8 || rec.widthBits > 128) {
                    error = "integer width out of range";
                    return false;
                }
                break;
            }
            case TypeKind::LongDouble:
                if (!r.u16(rec.widthBits)) { error = r.error; return false; }
                if (rec.widthBits != 80 && rec.widthBits != 128) {
                    error = "long double width must be 80 or 128";
                    return false;
                }
                break;
            case TypeKind::Opaque:
                if (!r.str(rec.name, opt.maxNameBytes)) {
                    error = r.error; return false;
                }
                break;
            case TypeKind::Ptr:
                if (!r.u32(rec.childPos) || !r.u8(rec.addrSpace)) {
                    error = r.error; return false;
                }
                break;
            case TypeKind::Array:
                if (!r.u32(rec.childPos) || !r.u64(rec.arrayCount)) {
                    error = r.error; return false;
                }
                break;
            case TypeKind::Enum:
            case TypeKind::Typedef:
                if (!r.u32(rec.childPos) ||
                    !r.str(rec.name, opt.maxNameBytes)) {
                    error = r.error; return false;
                }
                break;
            case TypeKind::Struct:
            case TypeKind::Union: {
                if (!r.u8(rec.flags) ||
                    !r.str(rec.name, opt.maxNameBytes)) {
                    error = r.error; return false;
                }
                uint32_t nmem = 0;
                if (!r.u32(nmem)) { error = r.error; return false; }
                // Smallest legal member blob is 20 bytes (empty name);
                // reject counts that cannot possibly fit before looping.
                if (nmem > opt.maxMembersPerRecord ||
                    nmem > (r.d.size() - r.p) / 20) {
                    error = "too many struct/union members";
                    return false;
                }
                rec.members.reserve(nmem < 1024 ? nmem : 1024);
                for (uint32_t m = 0; m < nmem; ++m) {
                    MemberRec mr;
                    if (!r.str(mr.name, opt.maxNameBytes) ||
                        !r.u32(mr.typePos) || !r.u64(mr.offsetBits) ||
                        !r.u32(mr.bitWidth)) {
                        error = r.error; return false;
                    }
                    rec.members.push_back(std::move(mr));
                }
                break;
            }
            case TypeKind::FuncProto: {
                if (!r.u8(rec.flags) || !r.u8(rec.callConv) ||
                    !r.u32(rec.retPos)) {
                    error = r.error; return false;
                }
                if (rec.callConv > static_cast<uint8_t>(CallConv::SysV)) {
                    error = "invalid calling convention";
                    return false;
                }
                uint32_t npar = 0;
                if (!r.u32(npar)) { error = r.error; return false; }
                if (npar > opt.maxParamsPerRecord ||
                    npar > (r.d.size() - r.p) / 4) {  // each param = 4 bytes
                    error = "too many function parameters";
                    return false;
                }
                rec.params.reserve(npar < 1024 ? npar : 1024);
                for (uint32_t k = 0; k < npar; ++k) {
                    uint32_t pref = 0;
                    if (!r.u32(pref)) { error = r.error; return false; }
                    rec.params.push_back(pref);
                }
                break;
            }
        }
        out.push_back(std::move(rec));
    }
    if (r.p != r.d.size()) {
        error = "trailing bytes after last record";
        return false;
    }
    return true;
}

// Validate every stored reference: positions are 1-based and must be
// <= record count. 0 is never legal (no record has position 0).
bool refsValid(const std::vector<Rec>& recs, std::string& error) {
    const uint32_t n = static_cast<uint32_t>(recs.size());
    auto ok = [&](uint32_t pos) {
        return pos >= 1 && pos <= n;
    };
    for (const Rec& rec : recs) {
        switch (rec.kind) {
            case TypeKind::Ptr:
            case TypeKind::Array:
            case TypeKind::Enum:
            case TypeKind::Typedef:
                if (!ok(rec.childPos)) { error = "dangling child reference"; return false; }
                break;
            case TypeKind::Struct:
            case TypeKind::Union:
                if ((rec.flags & kFlagForward) && !rec.members.empty()) {
                    error = "forward declaration carries members";
                    return false;
                }
                for (const MemberRec& m : rec.members)
                    if (!ok(m.typePos)) {
                        error = "dangling member type reference";
                        return false;
                    }
                break;
            case TypeKind::FuncProto:
                if (!ok(rec.retPos)) { error = "dangling return type reference"; return false; }
                for (uint32_t p : rec.params)
                    if (!ok(p)) { error = "dangling parameter reference"; return false; }
                break;
            default:
                break;
        }
    }
    return true;
}

// Materialize record `pos` (1-based) into `tf`. nid[]/mstate[] are
// indexed by position; mstate: 0=new 1=visiting 2=done.
bool materialize(uint32_t pos, const std::vector<Rec>& recs, TypeFactory& tf,
                 std::vector<TypeId>& nid, std::vector<uint8_t>& mstate,
                 const RetypesOptions& opt, size_t depth, std::string& error,
                 std::vector<uint32_t>& doneOrder) {
    if (pos == kNoRef || pos > recs.size()) {
        error = "dangling type reference";
        return false;
    }
    const Rec& rec = recs[pos - 1];
    if (mstate[pos] == 2) return true;
    if (mstate[pos] == 1) {
        // Re-entering an aggregate shell = legal recursion (the shell
        // id was assigned before member materialization). Anything else
        // is a crafted cycle the format cannot express.
        if (isAggregateKind(rec.kind)) return true;
        error = "non-aggregate type cycle";
        return false;
    }
    if (depth > opt.maxDepth) { error = "type DAG too deep"; return false; }
    mstate[pos] = 1;

    auto child = [&](uint32_t ref, TypeId& out) -> bool {
        if (!materialize(ref, recs, tf, nid, mstate, opt, depth + 1, error,
                         doneOrder))
            return false;
        out = nid[ref];
        if (!tf.valid(out)) { error = "invalid materialized type"; return false; }
        return true;
    };

    switch (rec.kind) {
        case TypeKind::Void:   nid[pos] = tf.getVoid(); break;
        case TypeKind::Bool:   nid[pos] = tf.getBool(); break;
        case TypeKind::Float:  nid[pos] = tf.getFloat(); break;
        case TypeKind::Double: nid[pos] = tf.getDouble(); break;
        case TypeKind::Int:
            nid[pos] = tf.getInt(rec.widthBits, rec.isSigned);
            break;
        case TypeKind::LongDouble:
            nid[pos] = tf.getLongDouble(rec.widthBits);
            break;
        case TypeKind::Opaque:
            nid[pos] = tf.getOpaque(rec.name);
            break;
        case TypeKind::Ptr: {
            TypeId c;
            if (!child(rec.childPos, c)) return false;
            nid[pos] = tf.getPointer(c, rec.addrSpace);
            break;
        }
        case TypeKind::Array: {
            TypeId c;
            if (!child(rec.childPos, c)) return false;
            nid[pos] = tf.getArray(c, rec.arrayCount);
            break;
        }
        case TypeKind::Enum: {
            TypeId c;
            if (!child(rec.childPos, c)) return false;
            nid[pos] = tf.getEnum(rec.name, c);
            break;
        }
        case TypeKind::Typedef: {
            TypeId c;
            if (!child(rec.childPos, c)) return false;
            nid[pos] = tf.getTypedef(rec.name, c);
            break;
        }
        case TypeKind::Struct:
        case TypeKind::Union: {
            // Reserve the shell id BEFORE members so self-references
            // (through Ptr/Array, or rejected by-value cycles) resolve.
            const bool isStruct = rec.kind == TypeKind::Struct;
            TypeId shell = isStruct ? tf.getIncompleteStruct(rec.name)
                                    : tf.getIncompleteUnion(rec.name);
            if (!tf.valid(shell)) { error = "factory exhausted"; return false; }
            nid[pos] = shell;   // visiting refs resolve to the shell
            if ((rec.flags & kFlagForward) != 0) {
                break;          // members validated empty; stay fwd
            }
            std::vector<StructMember> members;
            members.reserve(rec.members.size());
            for (const MemberRec& mr : rec.members) {
                TypeId mt;
                if (!child(mr.typePos, mt)) return false;
                StructMember m;
                m.name = mr.name;
                m.type = mt;
                m.offsetBits = mr.offsetBits;
                m.bitWidth = mr.bitWidth;
                members.push_back(std::move(m));
            }
            TypeId done = isStruct ? tf.completeStruct(shell, std::move(members))
                                   : tf.completeUnion(shell, std::move(members));
            if (!tf.valid(done)) {
                error = "invalid aggregate completion (by-value cycle?)";
                return false;
            }
            nid[pos] = done;    // may differ from shell on dedup
            break;
        }
        case TypeKind::FuncProto: {
            TypeId ret;
            if (!child(rec.retPos, ret)) return false;
            std::vector<TypeId> params;
            params.reserve(rec.params.size());
            for (uint32_t pref : rec.params) {
                TypeId pt;
                if (!child(pref, pt)) return false;
                params.push_back(pt);
            }
            nid[pos] = tf.getFuncProto(
                ret, std::move(params),
                static_cast<CallConv>(rec.callConv),
                (rec.flags & kFlagVariadic) != 0,
                (rec.flags & kFlagNoreturn) != 0);
            break;
        }
    }
    if (!tf.valid(nid[pos])) {
        error = "factory rejected materialized type";
        return false;
    }
    mstate[pos] = 2;
    doneOrder.push_back(pos);
    return true;
}

}  // namespace

Result<RetypesArchive> parseRetypes(std::string_view bytes,
                                    const RetypesOptions& options) {
    std::vector<Rec> recs;
    std::string error;
    if (!readRecords(bytes, options, recs, error))
        return Result<RetypesArchive>::failure(std::move(error));
    if (!refsValid(recs, error))
        return Result<RetypesArchive>::failure(std::move(error));

    RetypesArchive arch;
    const uint32_t n = static_cast<uint32_t>(recs.size());
    std::vector<TypeId> nid(n + 1, kInvalidTypeId);
    std::vector<uint8_t> mstate(n + 1, 0);
    std::vector<uint32_t> doneOrder;
    doneOrder.reserve(n);
    for (uint32_t pos = 1; pos <= n; ++pos) {
        if (!materialize(pos, recs, arch.tf, nid, mstate, options, 0,
                         error, doneOrder))
            return Result<RetypesArchive>::failure(std::move(error));
    }
    // Longest-path depth in completion order: memoized children would
    // otherwise hide chain depth (the `depth` parameter only bounds the
    // live recursion). Positions later in doneOrder are cycle edges
    // (aggregate self/mutual recursion) and contribute nothing.
    std::vector<size_t> dpt(n + 1, 0);
    for (uint32_t pos : doneOrder) {
        size_t d = 1;
        auto consider = [&](uint32_t ref) {
            // dpt[ref]==0 means the child completes later in doneOrder —
            // only possible for aggregate cycle edges (self/mutual
            // recursion), which contribute no finite depth.
            if (ref == kNoRef || ref > n || dpt[ref] == 0) return;
            if (dpt[ref] + 1 > d) d = dpt[ref] + 1;
        };
        const Rec& rec = recs[pos - 1];
        switch (rec.kind) {
            case TypeKind::Ptr:
            case TypeKind::Array:
            case TypeKind::Enum:
            case TypeKind::Typedef:
                consider(rec.childPos);
                break;
            case TypeKind::Struct:
            case TypeKind::Union:
                for (const MemberRec& mr : rec.members) consider(mr.typePos);
                break;
            case TypeKind::FuncProto:
                consider(rec.retPos);
                for (uint32_t pref : rec.params) consider(pref);
                break;
            default:
                break;
        }
        dpt[pos] = d;
        if (d > options.maxDepth)
            return Result<RetypesArchive>::failure("type DAG too deep");
    }
    // Name maps: typedef aliases and struct/union/enum tags in their
    // own namespaces (C semantics). Empty names (anonymous tags,
    // untagged opaque blobs) are not nameable — skipped.
    for (uint32_t pos = 1; pos <= n; ++pos) {
        const Rec& rec = recs[pos - 1];
        const TypeId id = nid[pos];
        if (rec.name.empty() || id == kInvalidTypeId) continue;
        switch (rec.kind) {
            case TypeKind::Typedef:
                arch.typedefs[rec.name] = id;
                break;
            case TypeKind::Struct:
            case TypeKind::Union:
            case TypeKind::Enum:
                arch.tags[rec.name] = id;
                break;
            default:
                break;
        }
    }
    return Result<RetypesArchive>::success(std::move(arch));
}

Result<RetypesArchive> parseRetypes(const std::vector<uint8_t>& bytes,
                                    const RetypesOptions& options) {
    return parseRetypes(
        std::string_view(reinterpret_cast<const char*>(bytes.data()),
                         bytes.size()),
        options);
}

Result<std::vector<uint8_t>> retypesFromCHeader(
    std::string_view text, const ParseOptions& popts) {
    TypeFactory tf;
    auto parsed = parseCHeader(text, tf, popts);
    if (!parsed)
        return Result<std::vector<uint8_t>>::failure(parsed.error);
    return serializeRetypes(tf);
}

}  // namespace dc
