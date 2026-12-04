#pragma once

// Collaboration / multi-analyst sync foundation (BUILD_PLAN Phase 7,
// "Multi-User Collaboration" workstream — first slice).
//
// This header defines a transport-agnostic operation-log sync engine:
//
//   * Operation  — one typed edit mirroring the ReprojDb analyst-mutation
//                  API (renameFunction, retype, clearType, comment,
//                  makeCode, makeData, undefine, patchBytes,
//                  createFunction, setFunctionEnd, add/remove xref).
//   * OpLog      — append-only, seq-numbered log with opId dedup and a
//                  per-conflict-key "live op" index.
//   * SyncEngine — submits local ops (applying them to an attached
//                  ReprojDb), merges remote op batches with deterministic
//                  conflict resolution, and imports/exports deltas as a
//                  `.reops` JSON-lines sidecar file next to the .reproj.
//
// Conflict policy (documented, deterministic):
//   * Every op maps to a conflict key = (group, addr, aux). Ops in
//     DIFFERENT groups never conflict, so e.g. a PatchBytes and a
//     RenameFunction on the same function coexist, as do a Comment and a
//     MakeCode on the same address.
//   * Within one conflict key there is at most ONE live (non-conflicted)
//     op — the maximum under the total order
//         (lamport, authorId, opId)   (lexicographic).
//     This is last-writer-wins. When a new op loses, it is recorded with
//     conflicted=true and its effect is NOT applied; when it wins, the
//     previous live op is marked conflicted and the winner's effect is
//     applied (overwriting the loser's db state — rename/retype/
//     comment-upsert/patch are idempotent overwrites).
//   * "conflicted" therefore means "did not win its conflict key" — it
//     covers both cross-author conflicts AND same-author supersede
//     (an author's later op on the same key retires their earlier one).
//     MergeReport::conflicts lists only cross-author resolutions.
//   * SetType/ClearType have no field-level merge: ReprojDb::retype
//     stores ONE opaque signature blob per function, so two analysts'
//     signatures cannot be merged field-wise in this slice — they
//     resolve by the same LWW rule (documented policy choice; a
//     structured ret/params merge is deferred until retype stores
//     structured data). ClearType shares SetType's conflict group and
//     key, so a clear and a set on the same function are mutually
//     exclusive under LWW — the winner decides whether the function
//     carries a signature override.
//   * Item-claim ops (MakeCode/MakeData/Undefine) share one conflict
//     group keyed by start address only — overlapping-but-not-identical
//     ranges are NOT detected as conflicts yet (range-overlap indexing
//     is deferred; the db's interval surgery still yields a sane state).
//
// Convergence: because resolution is "global max per conflict key,
// everything else conflicted", every engine that sees the same op set
// converges to the same live op per key regardless of arrival order.
//
// Clock model: each SyncEngine owns a Lamport clock (localOps get
// lamport = ++clock) plus a per-engine seq assigned by OpLog. There are
// no vector clocks yet — exportDelta(sinceSeq)/opsSince(seq) cover the
// file-sync flow; a socket transport (re-server) is a later slice.
//
// Persistence: ops serialize as JSON-lines into a sidecar `<db>.reops`
// file NEXT TO the .reproj (the db schema has no op-log table; a
// sidecar keeps the engine decoupled from schema versioning). Format:
// one JSON object per line, {"v":1,...}; see src/collab.cpp.
//   * saveLog/loadLog  — full-log snapshot of THIS engine's history.
//     loadLog records ops WITHOUT re-applying them (they are assumed
//     already reflected in the .reproj).
//   * exportDelta/importDelta — ops with seq > sinceSeq / whole file
//     merged through the conflict pipeline (applied + recorded).
//
// Thread-safety: like ReprojDb, SyncEngine is NOT internally
// synchronized; the caller serializes access.

#include "dc/arch.hpp"  // Addr
#include "dc/db.hpp"    // ReprojDb
#include "dc/result.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// ---- operation kinds (mirror the ReprojDb edit API) ----
enum class OpKind : uint8_t {
    RenameFunction = 0,  // renameFunction(addr, str)
    SetType = 1,         // retype(target|addr, str=sig)
    Comment = 2,         // setComment(addr, commentKind, str)
    MakeCode = 3,        // makeCode(addr, len)
    MakeData = 4,        // makeData(addr, len, typeId, count)
    Undefine = 5,        // undefine(addr, len)
    PatchBytes = 6,      // patchBytes(addr, bytes)
    CreateFunction = 7,  // createFunction(addr)
    SetFunctionEnd = 8,  // setFunctionEnd(addr, end)
    AddXref = 9,         // addManualXref(from, to, xrefKind)
    RemoveXref = 10,     // removeXref(from, to, xrefKind)
    ClearType = 11,      // clearType(target|addr) — drop sig override
};

// One edit operation. Identity/ordering fields are filled by OpLog/
// SyncEngine; payload fields are kind-specific (unused fields stay at
// their defaults and are omitted from the JSON form).
struct Operation {
    // ---- identity & ordering ----
    std::string opId;      // unique id ("op-<hex>" when auto-generated)
    std::string authorId;  // engineer/session id, e.g. "alice@host"
    uint64_t lamport = 0;  // Lamport clock value at issue time
    uint64_t timestampMs = 0;  // wall clock (informational only)
    uint64_t seq = 0;      // OpLog sequence number (assigned on record)
    bool conflicted = false;   // lost its conflict key (see header docs)

    // ---- effect ----
    OpKind kind = OpKind::Comment;
    Addr addr = 0;        // primary address target
    // Payload (interpretation depends on kind):
    std::string target;   // SetType: name-based target ("" = use addr)
    std::string str;      // RenameFunction: new name; SetType: sig;
                          // Comment: text
    uint64_t len = 0;     // Make*/Undefine/PatchBytes extent/byte count
    int64_t typeId = -1;  // MakeData: types.id (-1 = untyped)
    uint64_t count = 0;   // MakeData: element count
    Addr end = 0;         // SetFunctionEnd: exclusive end address
    Addr from = 0;        // Xref ops: source address
    Addr to = 0;          // Xref ops: target address
    uint8_t xrefKind = 0;     // Xref ops: kXref* constant
    uint8_t commentKind = kCommentEol;  // Comment: kComment* constant
    std::vector<uint8_t> bytes;         // PatchBytes: new byte contents

    // ---- factories (payload fields only; clocks/ids assigned later) ----
    static Operation renameFunction(Addr addr, std::string name);
    static Operation setType(std::string target, std::string sig);
    static Operation setTypeAt(Addr addr, std::string sig);
    // ClearType: removes the analyst signature override recorded by
    // retype() (meta "fn_type_<hex>" -> types.id). Carries only
    // target/addr — no payload. Shares SetType's conflict key so the
    // two kinds LWW against each other on the same function.
    static Operation clearType(std::string target);
    static Operation clearTypeAt(Addr addr);
    static Operation comment(Addr addr, uint8_t kind, std::string text);
    static Operation makeCode(Addr addr, uint32_t len);
    static Operation makeData(Addr addr, uint32_t len, int64_t typeId = -1,
                              uint32_t count = 0);
    static Operation undefine(Addr addr, uint32_t len);
    static Operation patchBytes(Addr addr, std::vector<uint8_t> bytes);
    static Operation createFunction(Addr addr);
    static Operation setFunctionEnd(Addr addr, Addr end);
    static Operation addXref(Addr from, Addr to, uint8_t kind);
    static Operation removeXref(Addr from, Addr to, uint8_t kind);
};

// Stable string name for an OpKind ("renameFunction", ...); "" when the
// kind value is out of range. Used by the .reops JSON form.
const char* opKindName(OpKind kind);
// Inverse of opKindName; nullopt on unknown/empty names.
std::optional<OpKind> opKindFromName(const std::string& name);

// Conflict key for an op: "<group>:<addr-hex>:<aux>". group is derived
// from OpKind (item claims share one group; xref ops key on from:to).
// Two ops with equal keys are mutually exclusive — one live winner.
std::string conflictKeyOf(const Operation& op);

// Total order used for LWW: (lamport, authorId, opId) lexicographic.
// Returns true when `a` strictly outranks `b`.
bool opOutranks(const Operation& a, const Operation& b);

// Generates a fresh op id ("op-<hex>"; time + counter + random).
std::string newOpId();

// ---- append-only operation log ----

class OpLog {
public:
    OpLog() = default;

    // Local append: assigns seq (always) and, when op.lamport==0, the
    // next Lamport value; generates opId when empty. Returns the seq,
    // or nullopt when the opId was already present (dedup — the op is
    // NOT re-recorded and NOT marked conflicted).
    std::optional<uint64_t> append(Operation op);

    // Record an op received from a peer (or restored from a sidecar):
    // assigns a fresh local seq (preserving a caller-supplied seq only
    // when it is beyond the current tail — used by loadLog), keeps the
    // op's lamport/authorId/opId, honors op.conflicted, and maintains
    // the live-op index. Dedup by opId like append().
    std::optional<uint64_t> record(Operation op);

    // Lookups.
    const Operation* findByOpId(const std::string& opId) const;
    const Operation* at(uint64_t seq) const;
    // The single live (non-conflicted) op for a conflict key, if any.
    const Operation* liveForKey(const std::string& conflictKey) const;
    bool isConflicted(uint64_t seq) const;
    // Marks the op at `seq` conflicted and drops it from the live index.
    // No-op when already conflicted/unknown.
    void markConflicted(uint64_t seq);

    // All ops in seq order.
    const std::map<uint64_t, Operation>& ops() const { return ops_; }
    size_t size() const { return ops_.size(); }
    uint64_t maxSeq() const { return ops_.empty() ? 0 : ops_.rbegin()->first; }
    uint64_t lamport() const { return lamport_; }
    // Ops with seq > `sinceSeq` (delta export / catch-up queries).
    std::vector<Operation> opsSince(uint64_t sinceSeq) const;

private:
    std::map<uint64_t, Operation> ops_;  // seq -> op (seqs are dense-ish)
    std::unordered_map<std::string, uint64_t> opIdToSeq_;
    // conflictKey -> seq of the live op for that key.
    std::unordered_map<std::string, uint64_t> liveKeyToSeq_;
    uint64_t nextSeq_ = 1;
    uint64_t lamport_ = 0;

    // Shared tail of append()/record(): stores op under a fresh seq,
    // registers opId dedup + live index. op.seq is overwritten.
    uint64_t store(Operation op);
};

// ---- sync engine ----

// Outcome of merging one batch of remote ops.
struct RejectedOp {
    std::string opId;
    std::string error;  // db apply failure detail ("" when not attempted)
};

struct ConflictRecord {
    Operation winner;   // the op that stayed live
    Operation loser;    // the op marked conflicted
};

struct MergeReport {
    size_t applied = 0;       // remote ops whose effect ran on the db
    size_t recorded = 0;      // remote ops added to the local log
    size_t duplicates = 0;    // opIds already known (no-op)
    size_t conflicted = 0;    // remote ops that lost their key
    std::vector<ConflictRecord> conflicts;  // cross-author resolutions only
    std::vector<RejectedOp> rejected;       // db apply failures
};

// One analyst's view of the op log. Owns an OpLog; optionally applies
// every winning op to an attached ReprojDb (nullptr = record-only,
// e.g. a pure relay/merge node).
class SyncEngine {
public:
    // `authorId` identifies this analyst ("alice@host", session guid…).
    // `db` may be nullptr; setDb() attaches/detaches later. The engine
    // does NOT own the db.
    SyncEngine(std::string authorId, ReprojDb* db = nullptr);

    const std::string& authorId() const { return authorId_; }
    ReprojDb* db() const { return db_; }
    void setDb(ReprojDb* db) { db_ = db; }
    OpLog& log() { return log_; }
    const OpLog& log() const { return log_; }

    // Submits a local edit: fills opId (when empty), authorId, lamport,
    // timestampMs and seq; resolves conflicts against the live op on the
    // same key; applies the effect to the attached db when the op wins
    // (or has no contender). Returns the assigned seq. A duplicate opId
    // fails with "duplicate opId".
    Result<uint64_t> submit(Operation op);

    // Ops authored by THIS engine (all seqs), in seq order.
    std::vector<Operation> localOps() const;
    // All ops (any author) with seq > sinceSeq — the catch-up/delta view.
    std::vector<Operation> opsSince(uint64_t sinceSeq) const;

    // Merges remote ops (from a peer's exportDelta or a socket feed).
    // Ops are processed in DESCENDING total order so the eventual winner
    // of each conflict key is applied first and losers never touch the
    // db. Two-phase: the whole batch is validated before anything is
    // recorded/applied, so a malformed op rejects the batch cleanly.
    // Returns per-batch stats; never fails on individual bad ops — see
    // MergeReport::rejected for db-level apply failures.
    Result<MergeReport> merge(std::span<const Operation> remote);

    // ---- .reops JSON-lines persistence ----
    // Sidecar path convention: "foo.reproj" -> "foo.reops";
    // anything else gets ".reops" appended.
    static std::string sidecarPathFor(const std::string& dbPath);

    // Rewrites `path` with every op in the log (atomic tmp+rename).
    Result<void> saveLog(const std::string& path) const;
    // Loads a saved log WITHOUT applying ops to the db (they are assumed
    // already reflected there). Dedups by opId; preserves stored seqs.
    // Two-phase parse: a corrupt line fails the whole load.
    Result<size_t> loadLog(const std::string& path);

    // Exports ops with seq > sinceSeq to `path` (full-file rewrite).
    // Returns the number of ops written.
    Result<size_t> exportDelta(const std::string& path,
                               uint64_t sinceSeq = 0) const;
    // Reads a delta file and merges every op through the conflict
    // pipeline (applied + recorded like merge()). Two-phase: parse all
    // lines first — a corrupt file applies NOTHING and returns a clean
    // error naming the offending line. Returns ops newly recorded
    // (duplicates excluded).
    Result<size_t> importDelta(const std::string& path);

    // Convenience: remember a sidecar path for saveSidecar/loadSidecar.
    void setSidecar(const std::string& path) { sidecar_ = path; }
    const std::string& sidecar() const { return sidecar_; }
    Result<void> saveSidecar() const;
    Result<size_t> loadSidecar();

    // Writes an explicit op list to `path` in .reops JSON-lines format
    // (same tmp+rename atomic write as saveLog). Static and engine-free:
    // callers can snapshot opsSince(0) while holding their engine lock
    // and perform the file I/O AFTER unlocking, so a slow filesystem
    // (network mounts, WSL DrvFs/9p where a single fsync/rename can
    // stall for seconds) cannot block the engine's other threads.
    // re-server's sidecar mirror relies on this.
    static Result<void> writeOpsToFile(const std::string& path,
                                       std::span<const Operation> ops);

private:
    // Applies one winning op's effect to the attached db. No-op
    // (success) when db_ == nullptr.
    Result<void> applyToDb(const Operation& op);
    // Shared ingest path for submit()/merge(): conflict resolution +
    // record + conditional apply. `isLocal` assigns clock fields first.
    // Returns the op's final state via out-params for reporting.
    struct IngestOutcome {
        uint64_t seq = 0;
        bool recorded = false;    // added to the log (false = duplicate)
        bool applied = false;     // effect ran on the db
        bool conflicted = false;  // lost its conflict key
        bool duplicate = false;
        std::string applyError;   // non-empty: db apply failed, NOT recorded
        const Operation* winner = nullptr;  // live op after resolution
        const Operation* loser = nullptr;   // op displaced, if any
    };
    IngestOutcome ingest(Operation op, bool isLocal);

    std::string authorId_;
    ReprojDb* db_ = nullptr;
    OpLog log_;
    std::string sidecar_;
};

// ---- single-op JSON-lines codec (used by the .reops files) ----
// One op per line; addresses serialize as "0x..." strings, patch bytes
// as hex. parseOperationJson rejects malformed input with a clean error.
std::string operationToJson(const Operation& op);
Result<Operation> parseOperationJson(const std::string& line);

}  // namespace dc
