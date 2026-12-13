// Unit tests for the Phase 7 collaboration op-log sync engine
// (dc::SyncEngine / OpLog / Operation, include/dc/collab.hpp).
// Standalone executable (own main), linked against libdc.
//
// Covers: clean cross-author merges, same-key LWW conflict resolution
// (deterministic winner + conflicted marking + convergence), patch/rename
// coexistence, opId dedup on re-import, .reops sidecar round-trip,
// and corrupt/truncated op-file handling.
#include "dc/collab.hpp"
#include "dc/db.hpp"
#include "dc/image.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace dc;

namespace {
int failures = 0;
#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

struct TempDir {
    std::filesystem::path dir;
    explicit TempDir(const char* tag) {
        dir = std::filesystem::temp_directory_path() /
              (std::string("dc_collab_test_") + tag + "_" +
               std::to_string(
                   static_cast<unsigned long long>(
                       std::chrono::steady_clock::now()
                           .time_since_epoch()
                           .count())));
        std::filesystem::create_directories(dir);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string file(const char* name) const {
        return (dir / name).string();
    }
};

// Opens a .reproj and seeds it with: one RX segment covering
// [0x1000,0x1010) (for patchBytes), a data segment [0x2000,0x2008),
// and two function rows f1@0x1000, f2@0x2000.
ReprojDb openSeededDb(const std::string& path) {
    auto opened = ReprojDb::open(path);
    if (!opened) {
        std::cerr << "openSeededDb: " << opened.error << "\n";
        return ReprojDb{};
    }
    ReprojDb db = std::move(opened.value);

    ImageSegment seg;
    seg.vaddr = 0x1000;
    seg.memsz = 0x100;
    seg.filesz = 0x100;
    seg.perms = Perm::Read | Perm::Exec;
    seg.space = AddrSpace::Ram;
    std::vector<uint8_t> bytes(0x100, 0x11);
    if (!db.addSegment(seg, bytes)) {
        std::cerr << "addSegment failed\n";
    }
    FunctionRow f1{0x1000, "f1", 0x1010, 0, kFnFlagNone, {}};
    FunctionRow f2{0x2000, "f2", 0x2010, 0, kFnFlagNone, {}};
    if (!db.upsertFunction(f1) || !db.upsertFunction(f2)) {
        std::cerr << "upsertFunction failed\n";
    }
    return db;
}

std::string fnName(ReprojDb& db, Addr addr) {
    auto f = db.getFunction(addr);
    if (!f || !f->has_value()) return "<none>";
    return f->value().name;
}

// The single local op an engine just submitted (tests submit exactly
// one op per engine before merging).
Operation onlyLocalOp(const SyncEngine& e) {
    auto ops = e.localOps();
    return ops.empty() ? Operation{} : ops.front();
}

// ---------------------------------------------------------------------------

void testCleanMergeDifferentTargets() {
    TempDir td("clean");
    const std::string dbPath = td.file("shared.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);  // second WAL connection, same file
    CHECK(dbA.isOpen() && dbB.isOpen());

    SyncEngine engA("alice", &dbA);
    SyncEngine engB("bob", &dbB);

    CHECK(engA.submit(Operation::renameFunction(0x1000, "alpha")));
    CHECK(engB.submit(Operation::renameFunction(0x2000, "beta")));
    CHECK(std::string(fnName(dbA, 0x1000)) == "alpha");
    CHECK(std::string(fnName(dbB, 0x2000)) == "beta");

    // A -> B delta: only A's op is new to B.
    const std::string dA = td.file("a.reops");
    auto exp = engA.exportDelta(dA);
    CHECK(exp && *exp == 1);
    auto imp = engB.importDelta(dA);
    CHECK(imp && *imp == 1);
    CHECK(std::string(fnName(dbB, 0x1000)) == "alpha");
    CHECK(std::string(fnName(dbB, 0x2000)) == "beta");

    // B -> A delta: B's log holds its own op + the imported A op;
    // A dedups its own opId and applies only B's.
    const std::string dB = td.file("b.reops");
    CHECK(engB.exportDelta(dB));
    auto imp2 = engA.importDelta(dB);
    CHECK(imp2 && *imp2 == 1);  // recorded: bob's op only
    CHECK(std::string(fnName(dbA, 0x2000)) == "beta");

    // Converged logs: both engines know both ops.
    CHECK(engA.log().size() == 2);
    CHECK(engB.log().size() == 2);
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testSameFunctionConflictDeterministic() {
    TempDir td("conflict");
    const std::string dbPath = td.file("shared.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("alice", &dbA);
    SyncEngine engB("bob", &dbB);

    CHECK(engA.submit(Operation::renameFunction(0x1000, "name_a")));
    CHECK(engB.submit(Operation::renameFunction(0x1000, "name_b")));

    // Compute the deterministic winner with the public LWW order.
    const Operation opA = onlyLocalOp(engA);
    const Operation opB = onlyLocalOp(engB);
    CHECK(!opA.opId.empty() && !opB.opId.empty());
    const bool bobWins = opOutranks(opB, opA);
    const std::string& winnerName = bobWins ? std::string("name_b")
                                             : std::string("name_a");

    // A -> B: B already has its own live op on the same key.
    const std::string dA = td.file("a.reops");
    CHECK(engA.exportDelta(dA));
    auto imp = engB.importDelta(dA);
    CHECK(imp && *imp == 1);  // alice's op recorded (as conflicted)

    // B's log now holds both ops; exactly one is live on the key.
    const std::string key = conflictKeyOf(Operation::renameFunction(0x1000, ""));
    const Operation* liveB = engB.log().liveForKey(key);
    CHECK(liveB != nullptr);
    if (liveB) {
        CHECK(liveB->str == winnerName);
        CHECK(!liveB->conflicted);
    }
    // The loser is marked conflicted in B's log.
    const Operation* loserB = engB.log().findByOpId(
        bobWins ? opA.opId : opB.opId);
    CHECK(loserB && loserB->conflicted);

    // B -> A: A applies the resolution symmetrically.
    const std::string dB = td.file("b.reops");
    CHECK(engB.exportDelta(dB));
    auto impA = engA.importDelta(dB);
    CHECK(impA && *impA >= 1);

    // Both engines converge: same live winner, same db name.
    const Operation* liveA = engA.log().liveForKey(key);
    CHECK(liveA && liveA->opId == (bobWins ? opB.opId : opA.opId));
    CHECK(std::string(fnName(dbA, 0x1000)) == winnerName);
    CHECK(std::string(fnName(dbB, 0x1000)) == winnerName);
    CHECK(engA.log().liveForKey(key)->opId ==
          engB.log().liveForKey(key)->opId);

    // Conflict was reported on at least one side (cross-author).
    // (importDelta returns only a count; use merge() directly for the
    // report on a fresh pair below.)
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testMergeReportConflicts() {
    TempDir td("report");
    const std::string dbPath = td.file("r.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("carol", &dbA);
    SyncEngine engB("dave", &dbB);

    CHECK(engA.submit(Operation::setTypeAt(0x1000, "int32_t")));
    CHECK(engB.submit(Operation::setTypeAt(0x1000, "void*")));

    // Merge A's ops into B in-memory and inspect the report.
    std::vector<Operation> remote = engA.opsSince(0);
    auto rep = engB.merge(remote);
    CHECK(rep);
    if (rep) {
        CHECK(rep->conflicts.size() == 1);
        if (!rep->conflicts.empty()) {
            CHECK(rep->conflicts[0].winner.authorId !=
                  rep->conflicts[0].loser.authorId);
            CHECK(rep->conflicts[0].winner.opId !=
                  rep->conflicts[0].loser.opId);
        }
        CHECK(rep->conflicted == 1 || rep->applied == 1);
    }

    // Deterministic winner: "dave" > "carol" lexicographically, equal
    // lamports -> dave's setType wins; B's db keeps its own sig.
    const std::string key = conflictKeyOf(Operation::setTypeAt(0x1000, ""));
    const Operation* live = engB.log().liveForKey(key);
    CHECK(live && live->authorId == "dave");
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testPatchAndRenameCoexist() {
    TempDir td("coexist");
    const std::string dbPath = td.file("c.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("erin", &dbA);
    SyncEngine engB("frank", &dbB);

    CHECK(engA.submit(
        Operation::patchBytes(0x1000, {0xDE, 0xAD, 0xBE, 0xEF})));
    CHECK(engB.submit(Operation::renameFunction(0x1000, "patched_fn")));

    const std::string dA = td.file("a.reops");
    CHECK(engA.exportDelta(dA));
    auto imp = engB.importDelta(dA);
    CHECK(imp && *imp == 1);
    const std::string dB = td.file("b.reops");
    CHECK(engB.exportDelta(dB));
    auto impA = engA.importDelta(dB);
    CHECK(impA && *impA == 1);

    // Both effects present on the shared db; no conflicts anywhere.
    CHECK(std::string(fnName(dbA, 0x1000)) == "patched_fn");
    CHECK(std::string(fnName(dbB, 0x1000)) == "patched_fn");
    auto rb = dbB.readBytes(0x1000, 4);
    CHECK(rb && rb->has_value() && rb->value()[0] == 0xDE &&
          rb->value()[1] == 0xAD && rb->value()[2] == 0xBE &&
          rb->value()[3] == 0xEF);
    // Distinct conflict keys -> both ops live.
    CHECK(engA.log().liveForKey(
              conflictKeyOf(Operation::patchBytes(0x1000, {}))) !=
          nullptr);
    CHECK(engA.log().liveForKey(
              conflictKeyOf(Operation::renameFunction(0x1000, ""))) !=
          nullptr);
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testDedupReimport() {
    TempDir td("dedup");
    const std::string dbPath = td.file("d.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("gina", &dbA);
    SyncEngine engB("hank", &dbB);

    CHECK(engA.submit(Operation::addXref(0x1000, 0x2000, kXrefCall)));
    const std::string d = td.file("a.reops");
    CHECK(engA.exportDelta(d));

    auto first = engB.importDelta(d);
    CHECK(first && *first == 1);
    auto second = engB.importDelta(d);
    CHECK(second && *second == 0);  // all duplicates
    CHECK(engB.log().size() == 1);
    // Xref applied exactly once.
    auto xf = dbB.xrefsFrom(0x1000);
    CHECK(xf && xf->size() == 1);

    // opsSince respects the seq watermark.
    CHECK(engB.opsSince(0).size() == 1);
    CHECK(engB.opsSince(1).empty());
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testCorruptOpFile() {
    TempDir td("corrupt");
    ReprojDb db = openSeededDb(td.file("x.reproj"));
    SyncEngine eng("ivan", &db);

    const std::string bad1 = td.file("bad1.reops");
    { std::ofstream o(bad1); o << "this is not json\n"; }
    CHECK(!eng.importDelta(bad1));

    const std::string bad2 = td.file("bad2.reops");
    { std::ofstream o(bad2); o << "{\"v\":1,\"opId\":\"x\"\n"; }  // truncated
    CHECK(!eng.importDelta(bad2));

    const std::string bad3 = td.file("bad3.reops");
    {
        std::ofstream o(bad3);
        o << "{\"v\":2,\"opId\":\"a\",\"author\":\"x\",\"kind\":\"comment\"}\n";
    }
    CHECK(!eng.importDelta(bad3));  // unsupported version

    const std::string bad4 = td.file("bad4.reops");
    {
        std::ofstream o(bad4);
        o << "{\"v\":1,\"opId\":\"a\",\"author\":\"x\",\"kind\":\"bogus\"}\n";
    }
    CHECK(!eng.importDelta(bad4));  // unknown kind

    const std::string bad5 = td.file("bad5.reops");
    {
        std::ofstream o(bad5);
        // Valid op on line 1, corrupt line 2: NOTHING may be applied
        // (two-phase parse).
        Operation good = Operation::comment(0x1000, kCommentEol, "hi");
        good.opId = "good-1";
        good.authorId = "remote";
        good.lamport = 5;
        o << operationToJson(good) << "\n";
        o << "{\"v\":1,\"opId\":\n";  // broken JSON
    }
    CHECK(!eng.importDelta(bad5));
    CHECK(eng.log().size() == 0);  // clean failure: nothing recorded

    // Semantically invalid op inside merge() -> rejected, not fatal.
    Operation bad;
    bad.opId = "bad-op";
    bad.authorId = "remote";
    bad.lamport = 1;
    bad.kind = OpKind::RenameFunction;  // empty name
    const Operation badArr[] = {bad};
    auto rep = eng.merge(badArr);
    CHECK(rep);
    if (rep) {
        CHECK(rep->rejected.size() == 1);
        CHECK(rep->recorded == 0);
    }
    CHECK(eng.log().size() == 0);
    CHECK(db.close());
}

void testSidecarRoundTrip() {
    TempDir td("sidecar");
    const std::string dbPath = td.file("s.reproj");
    const std::string sidecar = SyncEngine::sidecarPathFor(dbPath);
    CHECK(sidecar.find(".reops") != std::string::npos);

    ReprojDb dbA = openSeededDb(dbPath);
    SyncEngine engA("judy", &dbA);
    CHECK(engA.submit(Operation::renameFunction(0x1000, "rt_fn")));
    CHECK(engA.submit(Operation::comment(0x1000, kCommentEol, "note")));
    engA.setSidecar(sidecar);
    CHECK(engA.saveSidecar());
    CHECK(std::filesystem::exists(sidecar));

    // Fresh engine (no db): loadLog restores history without applying.
    SyncEngine engC("relay", nullptr);
    engC.setSidecar(sidecar);
    auto loaded = engC.loadSidecar();
    CHECK(loaded && *loaded == 2);
    CHECK(engC.log().size() == 2);
    CHECK(engC.log().maxSeq() == engA.log().maxSeq());
    // Loaded ops keep their conflicted/live state and author ids.
    auto localish = engC.localOps();
    CHECK(localish.empty());  // authored by judy, not relay
    CHECK(engC.opsSince(0).size() == 2);

    // A delta exported by engC (seq>0 = everything) re-imports into engA
    // as pure duplicates.
    const std::string d = td.file("c.reops");
    CHECK(engC.exportDelta(d));
    auto imp = engA.importDelta(d);
    CHECK(imp && *imp == 0);
    CHECK(dbA.close());
}

void testCreateFunctionAndEndOps() {
    TempDir td("fnops");
    const std::string dbPath = td.file("f.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("kyle", &dbA);
    SyncEngine engB("laura", &dbB);

    CHECK(engA.submit(Operation::createFunction(0x3000)));
    CHECK(engA.submit(Operation::setFunctionEnd(0x3000, 0x3010)));
    const std::string d = td.file("a.reops");
    CHECK(engA.exportDelta(d));
    auto imp = engB.importDelta(d);
    CHECK(imp && *imp == 2);
    auto f = dbB.getFunction(0x3000);
    CHECK(f && f->has_value() && f->value().end == 0x3010);
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testClearTypeOp() {
    TempDir td("cleartype");
    const std::string dbPath = td.file("t.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("mia", &dbA);
    SyncEngine engB("nick", &dbB);

    // SetType records the override (meta "fn_type_0x1000" -> types.id).
    CHECK(engA.submit(Operation::setTypeAt(0x1000, "int f(void)")));
    {
        auto m = dbA.getMeta("fn_type_0x1000");
        CHECK(m && m->has_value());
    }

    // ClearType shares SetType's conflict key: same author supersede —
    // the set op is retired and the meta key is deleted.
    const std::string key =
        conflictKeyOf(Operation::clearTypeAt(0x1000));
    CHECK(key == conflictKeyOf(Operation::setTypeAt(0x1000, "")));
    CHECK(engA.submit(Operation::clearTypeAt(0x1000)));
    {
        auto m = dbA.getMeta("fn_type_0x1000");
        CHECK(m && !m->has_value());
        const Operation* live = engA.log().liveForKey(key);
        CHECK(live && live->kind == OpKind::ClearType &&
              !live->conflicted);
    }

    // Peer convergence: B imports both ops; the clear wins the shared
    // key and B's db ends with no recorded signature.
    const std::string d = td.file("a.reops");
    CHECK(engA.exportDelta(d));
    auto imp = engB.importDelta(d);
    CHECK(imp && *imp == 2);
    {
        auto m = dbB.getMeta("fn_type_0x1000");
        CHECK(m && !m->has_value());
        const Operation* live = engB.log().liveForKey(key);
        CHECK(live && live->kind == OpKind::ClearType);
    }

    // A later SetType outranks the clear under LWW and re-records.
    CHECK(engA.submit(Operation::setTypeAt(0x1000, "void g(void)")));
    {
        auto m = dbA.getMeta("fn_type_0x1000");
        CHECK(m && m->has_value());
    }
    const std::string d2 = td.file("a2.reops");
    CHECK(engA.exportDelta(d2, /*sinceSeq=*/2));
    auto imp2 = engB.importDelta(d2);
    CHECK(imp2 && *imp2 == 1);
    {
        auto m = dbB.getMeta("fn_type_0x1000");
        CHECK(m && m->has_value());
        const Operation* live = engB.log().liveForKey(key);
        CHECK(live && live->kind == OpKind::SetType);
    }
    CHECK(dbA.close());
    CHECK(dbB.close());
}

void testItemOpsAndRemoveXref() {
    TempDir td("itemops");
    const std::string dbPath = td.file("i.reproj");
    ReprojDb dbA = openSeededDb(dbPath);
    ReprojDb dbB = openSeededDb(dbPath);
    SyncEngine engA("olivia", &dbA);
    SyncEngine engB("peter", &dbB);

    // Item-claim ops (MakeCode/MakeData/Undefine) share conflict group
    // 4 keyed by start address — distinct addrs coexist.
    CHECK(engA.submit(Operation::makeCode(0x1000, 0x10)));
    CHECK(engA.submit(Operation::makeData(0x1010, 8, /*typeId=*/-1,
                                          /*count=*/4)));
    CHECK(engA.submit(Operation::undefine(0x1020, 4)));

    // Xref add on B, removed by A after seeing it — exercises both
    // apply directions for the xref ops.
    CHECK(engB.submit(Operation::addXref(0x1000, 0x2000, kXrefCall)));
    const std::string dB = td.file("b.reops");
    CHECK(engB.exportDelta(dB));
    auto impA = engA.importDelta(dB);
    // B's log holds only its own xref op — one new op for A.
    CHECK(impA && *impA == 1);

    // A removes the xref it just learned about.
    CHECK(engA.submit(Operation::removeXref(0x1000, 0x2000, kXrefCall)));

    // Push everything to B: item ops + xref add + xref remove.
    const std::string dA = td.file("a.reops");
    CHECK(engA.exportDelta(dA));
    auto imp = engB.importDelta(dA);
    CHECK(imp && *imp >= 4);

    // B's db reflects the item surgery and the net-removed xref.
    auto code = dbB.getItem(0x1000);
    CHECK(code && code->has_value() && code->value().kind == kItemCode &&
          code->value().length == 0x10);
    auto data = dbB.getItem(0x1010);
    CHECK(data && data->has_value() && data->value().kind == kItemData &&
          data->value().count == 4);
    auto un = dbB.getItem(0x1020);
    CHECK(un && un->has_value() && un->value().kind == kItemUnexplored);
    auto xf = dbB.xrefsFrom(0x1000);
    CHECK(xf && xf->empty());
    CHECK(dbA.close());
    CHECK(dbB.close());
}

}  // namespace

int main() {
    testCleanMergeDifferentTargets();
    testSameFunctionConflictDeterministic();
    testMergeReportConflicts();
    testPatchAndRenameCoexist();
    testDedupReimport();
    testCorruptOpFile();
    testSidecarRoundTrip();
    testCreateFunctionAndEndOps();
    testClearTypeOp();
    testItemOpsAndRemoveXref();

    if (failures == 0) {
        std::printf("collab tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "collab tests: %d check(s) failed\n", failures);
    return 1;
}
