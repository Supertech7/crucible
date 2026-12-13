// Unit tests for the .reproj program database (dc_db slice 1).
// Owned by the dc_db workstream; add tests here, not in tests/tests.cpp.
// runDbTests() returns the failure count.
#include "dc/db.hpp"
#include "dc/image.hpp"
#include "dc/project.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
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
              (std::string("dc_db_test_") + tag + "_" +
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

// Builds a small synthetic RV32 image: one RX segment, one data segment,
// a couple of symbols/imports/exports, a relocation, an entry point.
BinaryImage makeTestImage() {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x8000);
    // Entry point inside .text but not at the segment start, so it does
    // not collide with the per-segment Unexplored item (items.addr PK).
    img.entryPoints.push_back(0x8004);

    ImageSection text;
    text.name = ".text";
    text.addr = 0x8000;
    text.size = 16;
    text.perms = Perm::Read | Perm::Exec;
    text.fileBacked = true;
    text.fileOffset = 0;
    img.sections.push_back(text);

    ImageSection data;
    data.name = ".data";
    data.addr = 0x9000;
    data.size = 8;
    data.perms = Perm::Read | Perm::Write;
    data.fileBacked = true;
    data.fileOffset = 16;
    img.sections.push_back(data);

    ImageSegment t;
    t.vaddr = 0x8000;
    t.memsz = 16;
    t.filesz = 16;
    t.perms = Perm::Read | Perm::Exec;
    t.space = AddrSpace::Ram;
    std::vector<uint8_t> tbytes(16);
    for (int i = 0; i < 16; ++i) tbytes[i] = static_cast<uint8_t>(0x10 + i);
    img.addSegment(t, tbytes);

    // Second segment has a 4-byte BSS tail (memsz > filesz).
    ImageSegment d;
    d.vaddr = 0x9000;
    d.memsz = 12;
    d.filesz = 8;
    d.perms = Perm::Read | Perm::Write;
    d.space = AddrSpace::Ram;
    std::vector<uint8_t> dbytes(8, 0xAA);
    img.addSegment(d, dbytes);

    ImageSymbol fn;
    fn.name = "main";
    fn.value = 0x8000;
    fn.size = 8;
    fn.kind = SymbolKind::Function;
    img.symbols.push_back(fn);

    ImageSymbol glob;
    glob.name = "g_var";
    glob.value = 0x9000;
    glob.size = 4;
    glob.kind = SymbolKind::Object;
    img.symbols.push_back(glob);

    ImageSymbol imp;
    imp.name = "printf";
    imp.kind = SymbolKind::External;
    img.imports.push_back(imp);

    ImageSymbol exp;
    exp.name = "exported_fn";
    exp.value = 0x8010;
    exp.kind = SymbolKind::Function;
    img.exports.push_back(exp);

    RelocEntry rel;
    rel.offset = 0x8004;
    rel.target = 0x9000;
    rel.kind = RelocKind::Absolute32;
    rel.addend = 0;
    rel.symbol = "g_var";
    img.relocations.push_back(rel);

    return img;
}

void testCrudAndUndo() {
    TempDir td("crud");
    auto opened = ReprojDb::open(td.file("test.reproj"));
    CHECK(opened);
    if (!opened) return;
    ReprojDb db = std::move(*opened);

    // meta
    CHECK(db.setMeta("image_base", "0x8000"));
    auto base = db.getMeta("image_base");
    CHECK(base && base->has_value() && *base == "0x8000");
    auto missing = db.getMeta("nope");
    CHECK(missing && !missing->has_value());

    // ---- transaction 1: items + symbol + function + comment ----
    CHECK(db.beginUserTransaction("tx1"));
    CHECK(db.inTransaction());
    Item it;
    it.addr = 0x1000;
    it.length = 4;
    it.kind = kItemCode;
    CHECK(db.putItem(it));
    Symbol sym;
    sym.addr = 0x1000;
    sym.name = "foo";
    sym.kind = SymbolKind::Function;
    sym.priority = SymbolPriority::User;
    CHECK(db.upsertSymbol(sym));
    FunctionRow fn;
    fn.addr = 0x1000;
    fn.name = "foo";
    fn.end = 0x1010;
    fn.frameSize = 32;
    fn.flags = kFnNoreturn;
    fn.proto = {0x01, 0x02, 0x03};
    CHECK(db.upsertFunction(fn));
    auto cid = db.addComment(0x1000, kCommentEol, "first comment");
    CHECK(cid);
    CHECK(db.addXref(0x1000, 0x2000, kXrefCall));
    CHECK(db.addBookmark(0x1000, "bm"));
    CHECK(db.commit());
    CHECK(!db.inTransaction());
    CHECK(db.canUndo());
    CHECK(db.undoName() == "tx1");

    // state present
    auto gi = db.getItem(0x1000);
    CHECK(gi && gi->has_value() && gi->value().kind == kItemCode);
    auto gs = db.symbolsAt(0x1000);
    CHECK(gs && gs->size() == 1 && (*gs)[0].name == "foo");
    auto gf = db.getFunction(0x1000);
    CHECK(gf && gf->has_value() && gf->value().frameSize == 32 &&
          gf->value().proto.size() == 3);
    auto gc = db.commentsAt(0x1000);
    CHECK(gc && gc->size() == 1);
    auto xf = db.xrefsFrom(0x1000);
    CHECK(xf && xf->size() == 1 && (*xf)[0].to == 0x2000);
    auto xt = db.xrefsTo(0x2000);
    CHECK(xt && xt->size() == 1);

    // ---- transaction 2: mutate (update item, new comment, delete fn) ----
    CHECK(db.beginUserTransaction("tx2"));
    Item it2 = it;
    it2.kind = kItemData;
    it2.typeId = 7;
    it2.count = 3;
    CHECK(db.putItem(it2));  // update in place
    CHECK(db.addComment(0x1000, kCommentPre, "second"));
    CHECK(db.setCommentText(*cid, "edited"));
    CHECK(db.deleteFunction(0x1000));
    auto tid = db.addType({9, 8, 7}, "mytype");
    CHECK(tid);
    CHECK(db.commit());

    gi = db.getItem(0x1000);
    CHECK(gi && gi->has_value() && gi->value().kind == kItemData &&
          gi->value().typeId == 7);
    gc = db.commentsAt(0x1000);
    CHECK(gc && gc->size() == 2);
    CHECK(!db.getFunction(0x1000)->has_value());

    // ---- undo tx2: everything from tx1 must be restored exactly ----
    CHECK(db.undo());
    gi = db.getItem(0x1000);
    CHECK(gi && gi->has_value() && gi->value().kind == kItemCode &&
          gi->value().typeId == -1);
    gc = db.commentsAt(0x1000);
    CHECK(gc && gc->size() == 1 && (*gc)[0].text == "first comment");
    gf = db.getFunction(0x1000);
    CHECK(gf && gf->has_value() && gf->value().name == "foo" &&
          gf->value().proto.size() == 3);
    auto gt = db.getType(*tid);
    CHECK(!gt->has_value());  // type insert undone
    CHECK(db.canRedo());
    CHECK(db.redoName() == "tx2");

    // ---- redo tx2 ----
    CHECK(db.redo());
    gi = db.getItem(0x1000);
    CHECK(gi && gi->has_value() && gi->value().kind == kItemData);
    gc = db.commentsAt(0x1000);
    CHECK(gc && gc->size() == 2);
    gt = db.getType(*tid);
    CHECK(gt && gt->has_value() && gt->value().size() == 3);

    // ---- undo tx2 then tx1: db returns to empty-of-these-rows state ----
    CHECK(db.undo());  // tx2
    CHECK(db.undo());  // tx1
    CHECK(db.undo());  // implicit setMeta tx — nothing left to undo
    CHECK(!db.getItem(0x1000)->has_value());
    CHECK(db.symbolsAt(0x1000)->empty());
    CHECK(db.commentsAt(0x1000)->empty());
    CHECK(db.xrefsFrom(0x1000)->empty());
    auto gb = db.getMeta("image_base");
    CHECK(gb && !gb->has_value());
    CHECK(!db.canUndo());

    // rollback discards a whole transaction
    CHECK(db.beginUserTransaction("doomed"));
    CHECK(db.putItem(it));
    CHECK(db.rollback());
    CHECK(!db.getItem(0x1000)->has_value());
    CHECK(!db.canUndo());

    // persistence across close/reopen + cross-session undo
    CHECK(db.setMeta("persist_check", "yes"));
    CHECK(db.close());

    auto reopened = ReprojDb::open(td.file("test.reproj"));
    CHECK(reopened);
    if (!reopened) return;
    ReprojDb db2 = std::move(*reopened);
    auto pc = db2.getMeta("persist_check");
    CHECK(pc && pc->has_value() && *pc == "yes");
    // The earlier undos left no undoable txs; do a fresh tx, close, reopen,
    // and undo it cross-session.
    CHECK(db2.putItem(it));  // implicit tx
    CHECK(db2.close());
    auto reopened2 = ReprojDb::open(td.file("test.reproj"));
    CHECK(reopened2);
    if (!reopened2) return;
    ReprojDb db3 = std::move(*reopened2);
    CHECK(db3.canUndo());
    CHECK(db3.undo());
    CHECK(!db3.getItem(0x1000)->has_value());
    CHECK(db3.close());
}

void testWalSecondConnection() {
    TempDir td("wal");
    const std::string path = td.file("wal.reproj");
    {
        auto a = ReprojDb::open(path);
        CHECK(a);
        if (!a) return;
        CHECK(a->setMeta("writer", "one"));
        // Second connection sees committed WAL state.
        auto b = ReprojDb::open(path);
        CHECK(b);
        if (b) {
            auto v = b->getMeta("writer");
            CHECK(v && v->has_value() && *v == "one");
            CHECK(b->setMeta("writer2", "two"));
        }
        CHECK(a->close());
    }
    {
        auto c = ReprojDb::open(path);
        CHECK(c);
        if (c) {
            auto v = c->getMeta("writer2");
            CHECK(v && v->has_value() && *v == "two");
            CHECK(c->close());
        }
    }
}

void testImportExportImage() {
    TempDir td("img");
    auto opened = ReprojDb::open(td.file("img.reproj"));
    CHECK(opened);
    if (!opened) return;
    ReprojDb db = std::move(*opened);

    BinaryImage img = makeTestImage();
    const uint64_t fp = img.fingerprint();
    const std::string sha = img.sha256();
    auto imp = db.importFromImage(img);
    if (!imp) std::cerr << "importFromImage error: " << imp.error << std::endl;
    CHECK(imp);

    auto segs = db.segments();
    CHECK(segs && segs->size() == 2);
    if (segs && segs->size() == 2) {
        CHECK((*segs)[0].vaddr == 0x8000 && (*segs)[0].memsz == 16);
        CHECK((*segs)[1].vaddr == 0x9000 && (*segs)[1].memsz == 12 &&
              (*segs)[1].filesz == 8);
    }
    // BSS tail zero-filled through readBytes; patch applies on top.
    auto rb = db.readBytes(0x9004, 8);
    CHECK(rb && rb->has_value() && rb->value().size() == 8);
    if (rb && rb->has_value()) {
        CHECK(rb->value()[0] == 0xAA && rb->value()[4] == 0x00);  // bytes 4..7 are BSS
    }
    auto pb = db.patchBytes(0x8000, std::vector<uint8_t>{0xDE, 0xAD});
    CHECK(pb);
    rb = db.readBytes(0x8000, 4);
    CHECK(rb && rb->has_value() && rb->value()[0] == 0xDE &&
          rb->value()[1] == 0xAD && rb->value()[2] == 0x12);
    // Unmapped read fails.
    auto rbBad = db.readBytes(0x7000, 4);
    CHECK(rbBad && !rbBad->has_value());

    auto syms = db.symbols();
    CHECK(syms);
    if (syms) {
        // 2 image symbols + 1 import + 1 export
        CHECK(syms->size() == 4);
        bool sawMain = false, sawPrintf = false;
        for (const auto& s : *syms) {
            if (s.name == "main") sawMain = true;
            if (s.name == "printf") sawPrintf = true;
        }
        CHECK(sawMain && sawPrintf);
    }
    auto items = db.items();
    CHECK(items);
    if (items) {
        // 2 Unexplored segment items + 1 Code entry item
        CHECK(items->size() == 3);
        bool sawUnexplored = false, sawCode = false;
        for (const auto& it : *items) {
            if (it.kind == kItemUnexplored) sawUnexplored = true;
            if (it.kind == kItemCode && it.addr == 0x8004) sawCode = true;
        }
        CHECK(sawUnexplored && sawCode);
    }
    auto fns = db.getFunction(0x8004);
    CHECK(fns && fns->has_value());

    // toImage: fingerprint + sha256 round-trip (pre-patch state is baked;
    // the recorded patch is applied on top, so sha256 differs — compare
    // fingerprint of a FRESH import instead for exactness below).
    auto out = db.toImage();
    CHECK(out);
    if (out) {
        CHECK(out->entryPoints.size() == 1 &&
              out->entryPoints[0] == 0x8004);
        CHECK(out->symbols.size() == 2);
        CHECK(out->imports.size() == 1);
        CHECK(out->exports.size() == 1);
        CHECK(out->relocations.size() == 1);
        CHECK(out->sections.size() == 2);
        // patched byte visible
        auto v = out->readU32(0x8000);
        CHECK(v && (*v & 0xffff) == 0xadde);  // LE: bytes DE AD patched in
    }

    // Exact round-trip on an unpatched fresh db.
    auto opened2 = ReprojDb::open(td.file("img2.reproj"));
    CHECK(opened2);
    if (!opened2) return;
    ReprojDb db2 = std::move(*opened2);
    CHECK(db2.importFromImage(img));
    auto out2 = db2.toImage();
    CHECK(out2);
    if (out2) {
        CHECK(out2->fingerprint() == fp);
        CHECK(out2->sha256() == sha);
    }
    CHECK(db2.close());
}

void testUndoImportImage() {
    TempDir td("impundo");
    auto opened = ReprojDb::open(td.file("i.reproj"));
    CHECK(opened);
    if (!opened) return;
    ReprojDb db = std::move(*opened);
    BinaryImage img = makeTestImage();
    CHECK(db.importFromImage(img));
    CHECK(db.canUndo());
    CHECK(db.undoName() == "import image");
    // One undo reverts the entire import.
    CHECK(db.undo());
    CHECK(db.segments()->empty());
    CHECK(db.symbols()->empty());
    CHECK(db.items()->empty());
    CHECK(!db.canUndo());
    CHECK(db.close());
}

void testImportProject() {
    TempDir td("proj");
    auto opened = ReprojDb::open(td.file("p.reproj"));
    CHECK(opened);
    if (!opened) return;
    ReprojDb db = std::move(*opened);

    ProjectData pd;
    pd.symbolNames.emplace_back(0x4000, "renamed_fn");
    pd.elfFingerprint = 0x12345678ull;
    SigOverride ov;
    ov.returnsValue = true;
    ov.hasRetType = true;
    ov.retType = "int32_t";
    ov.hasParams = true;
    ov.params = {"int32_t", "int32_t"};
    pd.typeOverrides[0x4000] = ov;
    SourceLoc loc;
    loc.file = "main.c";
    loc.line = 42;
    pd.sourceLocs[0x4000] = loc;
    pd.externalRenames.emplace_back("old", "new");

    CHECK(db.importProject(pd));
    auto syms = db.symbolsAt(0x4000);
    CHECK(syms && syms->size() == 1 && (*syms)[0].name ==
                                     "renamed_fn" &&
          (*syms)[0].priority == SymbolPriority::User);
    auto fn = db.getFunction(0x4000);
    CHECK(fn && fn->has_value());
    if (fn && fn->has_value()) {
        CHECK(fn->value().name == "renamed_fn");
        CHECK(!fn->value().proto.empty());
    }
    auto fp = db.getMeta("legacy_elf_fingerprint");
    CHECK(fp && fp->has_value() && *fp == "305419896");
    auto drop = db.getMeta("import_dropped_external_renames");
    CHECK(drop && drop->has_value() && *drop == "1");
    CHECK(db.close());
}

void testInteractiveEdits() {
    TempDir td("edit");
    auto opened = ReprojDb::open(td.file("edit.reproj"));
    CHECK(opened);
    if (!opened) return;
    ReprojDb db = std::move(*opened);

    BinaryImage img = makeTestImage();
    CHECK(db.importFromImage(img));
    // Undo the import so edit-op undos are unambiguous.
    CHECK(db.undo());
    CHECK(db.importFromImage(img));

    // Items after import: Unexplored [0x8000,16), point Code @0x8004,
    // Unexplored [0x9000,12). getItem() only matches row-start addresses,
    // so probe the interior of the first Unexplored run via itemsInRange.
    auto cov = db.itemsInRange(0x8008, 0x8009);
    CHECK(cov && cov->size() == 1 && (*cov)[0].kind == kItemUnexplored &&
          (*cov)[0].addr == 0x8000 && (*cov)[0].length == 16);

    // ---- makeCode splits the covering Unexplored item ----
    CHECK(db.makeCode(0x8008, 4));
    {
        auto l = db.getItem(0x8000);
        CHECK(l && l->has_value() && l->value().kind == kItemUnexplored &&
              l->value().length == 8);
        auto c = db.getItem(0x8008);
        CHECK(c && c->has_value() && c->value().kind == kItemCode &&
              c->value().length == 4);
        auto r = db.getItem(0x800c);
        CHECK(r && r->has_value() && r->value().kind == kItemUnexplored &&
              r->value().length == 4);
        // The entry point's point-Code item is untouched.
        auto e = db.getItem(0x8004);
        CHECK(e && e->has_value() && e->value().kind == kItemCode);
    }
    // makeCode is one undo step: restores the single Unexplored row.
    CHECK(db.undo());
    {
        auto u = db.getItem(0x8000);
        CHECK(u && u->has_value() && u->value().kind == kItemUnexplored &&
              u->value().length == 16);
        CHECK(!db.getItem(0x8008)->has_value() ||
              db.getItem(0x8008)->value().kind == kItemUnexplored);
    }
    CHECK(db.redo());
    CHECK(db.getItem(0x8008)->value().kind == kItemCode);

    // ---- analyst claim wins over an existing Code item ----
    CHECK(db.makeData(0x8008, 4, 42, 2));
    {
        auto d = db.getItem(0x8008);
        CHECK(d && d->has_value() && d->value().kind == kItemData &&
              d->value().typeId == 42 && d->value().count == 2);
    }
    // undefine restores Unexplored over the same range.
    CHECK(db.undefine(0x8008, 4));
    CHECK(db.getItem(0x8008)->value().kind == kItemUnexplored);

    // ---- renameSymbol / renameFunction ----
    CHECK(db.renameSymbol(0x8000, "entry_main"));
    {
        auto rows = db.symbolsAt(0x8000);
        CHECK(rows && !rows->empty() && (*rows)[0].name == "entry_main" &&
              (*rows)[0].priority == SymbolPriority::User);
    }
    // renameFunction also updates functions.name (entry placeholder @0x8004
    // exists from import; give it a real row first via createFunction path).
    CHECK(db.upsertFunction(FunctionRow{0x9004, "data_fn", 0x9008, 0, 0, {}}));
    CHECK(db.renameFunction(0x9004, "renamed_data_fn"));
    {
        auto f = db.getFunction(0x9004);
        CHECK(f && f->has_value() && f->value().name == "renamed_data_fn");
        auto rows = db.symbolsAt(0x9004);
        CHECK(rows && !rows->empty() && (*rows)[0].name == "renamed_data_fn");
    }

    // ---- grouped transaction: rename + comment = ONE undo step ----
    CHECK(db.beginUserTransaction("batch edit"));
    CHECK(db.renameFunction(0x8004, "real_entry"));
    auto cmid = db.setComment(0x8004, kCommentEol, "hello");
    CHECK(cmid);
    CHECK(db.commit());
    CHECK(db.undoName() == "batch edit");
    CHECK(db.undo());  // single undo reverts BOTH ops
    {
        auto f = db.getFunction(0x8004);
        CHECK(f && f->has_value() && f->value().name.empty());
        CHECK(db.commentsAt(0x8004)->empty());
    }
    CHECK(db.redo());
    CHECK(db.getFunction(0x8004)->value().name == "real_entry");
    CHECK(db.commentsAt(0x8004)->size() == 1);

    // ---- comment upsert + deleteCommentAt ----
    auto c2 = db.setComment(0x9000, kCommentPre, "first");
    CHECK(c2);
    auto c2b = db.setComment(0x9000, kCommentPre, "edited");
    CHECK(c2b && *c2b == *c2);  // same row updated in place
    {
        auto cs = db.commentsAt(0x9000);
        CHECK(cs && cs->size() == 1 && (*cs)[0].text == "edited");
    }
    CHECK(db.setComment(0x9000, kCommentPost, "second"));
    {
        auto cs = db.commentsAt(0x9000);
        CHECK(cs && cs->size() == 2);
    }
    CHECK(db.deleteCommentAt(0x9000, kCommentPre));
    {
        auto cs = db.commentsAt(0x9000);
        CHECK(cs && cs->size() == 1 && (*cs)[0].kind == kCommentPost);
    }
    CHECK(db.deleteCommentAt(0x9000, std::nullopt));
    CHECK(db.commentsAt(0x9000)->empty());

    // ---- manual xref ----
    CHECK(db.addManualXref(0x8004, 0x9000, kXrefDataRead));
    {
        auto xf = db.xrefsFrom(0x8004);
        CHECK(xf && xf->size() == 1 && (*xf)[0].to == 0x9000 &&
              (*xf)[0].kind == kXrefDataRead);
    }
    // dedup: same triple is a no-op (no second undo step needed but the
    // call still succeeds).
    CHECK(db.addManualXref(0x8004, 0x9000, kXrefDataRead));
    CHECK(db.xrefsFrom(0x8004)->size() == 1);

    // ---- createFunction / setFunctionEnd ----
    CHECK(db.createFunction(0x9010));
    {
        auto f = db.getFunction(0x9010);
        CHECK(f && f->has_value() && f->value().end == 0);
        auto rows = db.symbolsAt(0x9010);
        CHECK(rows && !rows->empty() &&
              (*rows)[0].priority == SymbolPriority::User);
    }
    CHECK(db.setFunctionEnd(0x9010, 0x9018));
    CHECK(db.getFunction(0x9010)->value().end == 0x9018);
    // setFunctionEnd on a missing function fails.
    CHECK(!db.setFunctionEnd(0x7777, 0x7780));

    // ---- retype: types row + meta + persisted dirty set ----
    // Set up a caller/callee pair around 0x9010.
    CHECK(db.upsertFunction(
        FunctionRow{0x9020, "caller_fn", 0x9040, 0, 0, {}}));
    CHECK(db.addXref(0x9024, 0x9010, kXrefCall));   // caller -> 0x9010
    CHECK(db.upsertFunction(
        FunctionRow{0x9050, "callee_fn", 0x9060, 0, 0, {}}));
    CHECK(db.addXref(0x9014, 0x9050, kXrefCall));   // 0x9010 -> callee
    auto rt = db.retype("0x9010", "uint32_t(uint32_t)");
    CHECK(rt && *rt == 0x9010);
    {
        auto tidMeta = db.getMeta("fn_type_0x9010");
        CHECK(tidMeta && tidMeta->has_value());
        if (tidMeta && tidMeta->has_value()) {
            auto blob = db.getType(
                static_cast<uint64_t>(std::stoull(**tidMeta)));
            CHECK(blob && blob->has_value());
            if (blob && blob->has_value()) {
                const auto& vec = blob->value();
                const std::string text(vec.begin(), vec.end());
                CHECK(text == "uint32_t(uint32_t)");
            }
        }
        // dirty_functions: the function + caller + callee.
        auto dirty = db.getMeta("dirty_functions");
        CHECK(dirty && dirty->has_value());
        if (dirty && dirty->has_value()) {
            const std::string& d = **dirty;
            CHECK(d.find("0x9010") != std::string::npos);
            CHECK(d.find("0x9020") != std::string::npos);
            CHECK(d.find("0x9050") != std::string::npos);
        }
    }
    // Name resolution path: retype by symbol name.
    CHECK(db.renameFunction(0x9050, "my_callee"));
    auto rt2 = db.retype("my_callee", "void()");
    CHECK(rt2 && *rt2 == 0x9050);
    // Unresolvable target fails.
    CHECK(!db.retype("no_such_symbol_xyz", "int()"));

    // ---- persistence: rename + dirty set survive reopen ----
    CHECK(db.close());
    auto reopened = ReprojDb::open(td.file("edit.reproj"));
    CHECK(reopened);
    if (!reopened) return;
    ReprojDb db2 = std::move(*reopened);
    {
        auto rows = db2.symbolsAt(0x8000);
        CHECK(rows && !rows->empty() && (*rows)[0].name == "entry_main");
        auto f = db2.getFunction(0x8004);
        CHECK(f && f->has_value() && f->value().name == "real_entry");
        auto dirty = db2.getMeta("dirty_functions");
        CHECK(dirty && dirty->has_value() &&
              (**dirty).find("0x9010") != std::string::npos);
        CHECK(db2.canUndo());
        CHECK(db2.undo());  // reverts the last auto-wrapped edit op
    }
    CHECK(db2.close());
}

// Builds a synthetic ELF32 fixture on disk and loads it through
// BinaryImage::load (the format-sniffing dispatcher), exercising
// source-image retention + patched-binary export end to end.
//
// Layout: ehdr(52) phdrs(2*32) .text(8 @0x1000) .data(16 @0x1010)
//         .bss(NOBITS 8 @0x1020) .shstrtab shdrs(5*40)
// PT_LOAD1 RX filesz=memsz=8; PT_LOAD2 RW filesz=16 memsz=24 (8-byte
// BSS tail inside the segment, covered by the .bss section).
struct ExportFixture {
    std::vector<uint8_t> bytes;
    size_t textOff = 0;
    size_t dataOff = 0;
    size_t shstrOff = 0;
    size_t shoff = 0;
};

ExportFixture makeExportElf() {
    ExportFixture f;
    size_t off = 52 + 2 * 32;
    f.textOff = off; off += 8;
    f.dataOff = off; off += 16;
    f.shstrOff = off;
    const char* shstr = "\0.text\0.data\0.bss\0.shstrtab\0";
    const size_t shstrLen = std::strlen(shstr) + 1;  // include NUL
    off += shstrLen;
    f.shoff = (off + 3) & ~static_cast<size_t>(3);
    f.bytes.assign(f.shoff + 5 * 40, 0);
    auto& bytes = f.bytes;
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };

    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 2);        // ET_EXEC
    put16(18, 243);      // EM_RISCV
    put32(20, 1);
    put32(24, 0x1000);   // entry -> .text
    put32(28, 52);       // phoff
    put32(32, static_cast<uint32_t>(f.shoff));
    put16(40, 52);
    put16(42, 32);
    put16(44, 2);        // phnum
    put16(46, 40);
    put16(48, 5);        // shnum
    put16(50, 4);        // shstrndx

    const auto putPh = [&](uint32_t idx, uint32_t offset, uint32_t vaddr,
                           uint32_t filesz, uint32_t memsz, uint32_t flags) {
        const size_t p = 52 + static_cast<size_t>(idx) * 32;
        put32(p + 0, 1);  // PT_LOAD
        put32(p + 4, offset);
        put32(p + 8, vaddr);
        put32(p + 16, filesz);
        put32(p + 20, memsz);
        put32(p + 24, flags);
    };
    putPh(0, static_cast<uint32_t>(f.textOff), 0x1000, 8, 8, 5);   // R+X
    putPh(1, static_cast<uint32_t>(f.dataOff), 0x1010, 16, 24, 6); // R+W

    put32(f.textOff, 0x00000013u);      // nop
    put32(f.textOff + 4, 0x00000013u);  // nop
    for (int i = 0; i < 16; ++i)
        bytes[f.dataOff + i] = static_cast<uint8_t>(0x30 + i);
    for (size_t i = 0; i < shstrLen; ++i)
        bytes[f.shstrOff + i] = static_cast<uint8_t>(shstr[i]);

    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint32_t flags, uint32_t addr, uint32_t offset,
                             uint32_t size) {
        const size_t o = f.shoff + idx * 40;
        put32(o + 0, name);
        put32(o + 4, type);
        put32(o + 8, flags);
        put32(o + 12, addr);
        put32(o + 16, offset);
        put32(o + 20, size);
    };
    // name offsets into shstr: .text=1 .data=7 .bss=13 .shstrtab=18
    putShdr(1, 1, 1, 0x6, 0x1000, static_cast<uint32_t>(f.textOff), 8);
    putShdr(2, 7, 1, 0x3, 0x1010, static_cast<uint32_t>(f.dataOff), 16);
    putShdr(3, 13, 8, 0x3, 0x1020, 0, 8);  // .bss: SHT_NOBITS
    putShdr(4, 18, 3, 0, 0, static_cast<uint32_t>(f.shstrOff),
            static_cast<uint32_t>(shstrLen));
    return f;
}

std::vector<uint8_t> readWhole(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>());
}

void testPatchedBinaryExport() {
    TempDir td("export");
    const ExportFixture fx = makeExportElf();
    const std::string elfPath = td.file("src.elf");
    {
        std::ofstream out(elfPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(fx.bytes.data()),
                  static_cast<std::streamsize>(fx.bytes.size()));
    }

    // ---- load through the dispatcher: source retention must happen ----
    auto imgRes = BinaryImage::load(elfPath);
    CHECK(imgRes);
    if (!imgRes) return;
    BinaryImage img = std::move(imgRes.value);
    CHECK(img.sourceFormat() == "elf32");
    CHECK(img.sourceBytes() == fx.bytes);
    CHECK(img.segments.size() == 2);

    // Image-level patches (baked into the db's stored bytes).
    const std::vector<uint8_t> textPatch = {0x6F, 0x00, 0x00, 0x00};
    const std::vector<uint8_t> dataPatch = {0xAA, 0xBB, 0xCC, 0xDD};
    CHECK(img.patchBytes(0x1000, textPatch));
    CHECK(img.patchBytes(0x1010, dataPatch));

    auto opened = ReprojDb::open(td.file("p.reproj"));
    CHECK(opened);
    if (!opened) return;
    ReprojDb db = std::move(*opened);
    CHECK(db.importFromImage(img));
    // Db-level patches: one in .data, one in the BSS tail (no file bytes).
    const std::vector<uint8_t> dbPatch = {0x11, 0x22, 0x33, 0x44};
    const std::vector<uint8_t> bssPatch = {0x55, 0x66, 0x77, 0x88};
    CHECK(db.patchBytes(0x1014, dbPatch));
    CHECK(db.patchBytes(0x1020, bssPatch));

    const std::string outPath = td.file("out.elf");
    auto info = db.exportPatchedBinary(outPath);
    CHECK(info);
    if (!info) {
        std::cerr << "exportPatchedBinary error: " << info.error << "\n";
        return;
    }
    CHECK(info->bytesWritten == fx.bytes.size());
    CHECK(info->patchRecords == 4);   // 2 image + 2 db patch rows
    CHECK(info->skippedBytes == 4);   // the BSS patch has no file bytes
    CHECK(!info->flat);

    const std::vector<uint8_t> outBytes = readWhole(outPath);
    CHECK(outBytes.size() == fx.bytes.size());
    if (outBytes.size() != fx.bytes.size()) return;
    // Patched file offsets: .text at textOff, .data at dataOff.
    CHECK(std::equal(textPatch.begin(), textPatch.end(),
                     outBytes.begin() + fx.textOff));
    CHECK(std::equal(dataPatch.begin(), dataPatch.end(),
                     outBytes.begin() + fx.dataOff));
    CHECK(std::equal(dbPatch.begin(), dbPatch.end(),
                     outBytes.begin() + fx.dataOff + 4));
    // Everything outside the patched file ranges is byte-identical.
    for (size_t i = 0; i < outBytes.size(); ++i) {
        const bool inText = i >= fx.textOff && i < fx.textOff + 4;
        const bool inData = i >= fx.dataOff && i < fx.dataOff + 8;
        if (!inText && !inData) {
            if (outBytes[i] != fx.bytes[i]) {
                std::cerr << "unexpected diff at file offset " << i << "\n";
                CHECK(false);
                break;
            }
        }
    }

    // ---- round-trip: the patched file reloads with patched bytes ----
    auto img2Res = BinaryImage::load(outPath);
    CHECK(img2Res);
    if (img2Res) {
        CHECK(img2Res->sourceFormat() == "elf32");
        auto v = img2Res->readU32(0x1000);
        CHECK(v && *v == 0x0000006F);
        v = img2Res->readU32(0x1010);
        CHECK(v && *v == 0xDDCCBBAA);
        v = img2Res->readU32(0x1014);
        CHECK(v && *v == 0x44332211);
        // BSS is not file-backed: the bss patch cannot appear in the
        // exported file, but re-importing still yields a consistent db.
        auto opened2 = ReprojDb::open(td.file("p2.reproj"));
        CHECK(opened2);
        if (opened2) {
            ReprojDb db2 = std::move(*opened2);
            CHECK(db2.importFromImage(*img2Res));
            auto img3 = db2.toImage();
            CHECK(img3);
            if (img3) {
                v = img3->readU32(0x1014);
                CHECK(v && *v == 0x44332211);
                // The patched file re-imports cleanly: the deltas are
                // now ordinary file bytes, so there is no patch log.
                CHECK(img3->exportPatched().empty());
            }
            CHECK(db2.close());
        }
    }

    // ---- error case: overlay format without retained source bytes ----
    {
        dc::BinaryImage noSrc;
        noSrc.setSourceFormat("elf32");  // format but NO source bytes
        dc::ImageSection s;
        s.name = ".text";
        s.addr = 0x1000;
        s.size = 4;
        s.perms = Perm::Read | Perm::Exec;
        s.fileBacked = true;
        s.fileOffset = 0;
        noSrc.sections.push_back(s);
        dc::ImageSegment g;
        g.vaddr = 0x1000;
        g.memsz = 4;
        g.filesz = 4;
        g.perms = Perm::Read | Perm::Exec;
        noSrc.addSegment(g, std::vector<uint8_t>{1, 2, 3, 4});
        auto opened3 = ReprojDb::open(td.file("nosrc.reproj"));
        CHECK(opened3);
        if (opened3) {
            ReprojDb db3 = std::move(*opened3);
            CHECK(db3.importFromImage(noSrc));
            auto bad = db3.exportPatchedBinary(td.file("nosrc.bin"));
            CHECK(!bad);
            if (!bad) {
                CHECK(bad.error.find("no retained source bytes") !=
                      std::string::npos);
            }
            CHECK(db3.close());
        }
    }

    // ---- truncated source: patches beyond the file are skipped ----
    {
        dc::BinaryImage truncImg = img;  // copy retains source bytes
        const auto& src = truncImg.sourceBytes();
        truncImg.setSourceBytes(std::vector<uint8_t>(src.begin(),
                                                     src.begin() + 100));
        auto opened4 = ReprojDb::open(td.file("trunc.reproj"));
        CHECK(opened4);
        if (opened4) {
            ReprojDb db4 = std::move(*opened4);
            CHECK(db4.importFromImage(truncImg));
            auto tinfo = db4.exportPatchedBinary(td.file("trunc.elf"));
            CHECK(tinfo);
            if (tinfo) {
                CHECK(tinfo->bytesWritten == 100);
                // Both image patches (8 bytes) land past EOF -> skipped.
                CHECK(tinfo->skippedBytes == 8);
            }
            CHECK(db4.close());
        }
    }

    // ---- flat path: raw firmware exports as a flat blob ----
    {
        const std::string rawPath = td.file("fw.bin");
        std::vector<uint8_t> rawBytes(16);
        for (int i = 0; i < 16; ++i)
            rawBytes[i] = static_cast<uint8_t>(0x40 + i);
        {
            std::ofstream out(rawPath, std::ios::binary);
            out.write(reinterpret_cast<const char*>(rawBytes.data()), 16);
        }
        dc::RawImageOptions ro;
        ro.base = 0x8000;
        auto rawRes = BinaryImage::loadRawImage(rawPath, ro);
        CHECK(rawRes);
        if (!rawRes) return;
        const std::vector<uint8_t> rawPatch = {0xDE, 0xAD, 0xBE, 0xEF};
        CHECK(rawRes->patchBytes(0x8000, rawPatch));
        auto opened5 = ReprojDb::open(td.file("raw.reproj"));
        CHECK(opened5);
        if (!opened5) return;
        ReprojDb db5 = std::move(*opened5);
        CHECK(db5.importFromImage(*rawRes));
        const std::string flatOut = td.file("fw.patched.bin");
        auto finfo = db5.exportPatchedBinary(flatOut);
        CHECK(finfo);
        if (finfo) {
            CHECK(finfo->flat);
            CHECK(finfo->bytesWritten == 16);
            CHECK(finfo->skippedBytes == 0);
        }
        const std::vector<uint8_t> flatBytes = readWhole(flatOut);
        CHECK(flatBytes.size() == 16);
        if (flatBytes.size() == 16) {
            CHECK(flatBytes[0] == 0xDE && flatBytes[1] == 0xAD &&
                  flatBytes[2] == 0xBE && flatBytes[3] == 0xEF);
            CHECK(flatBytes[4] == 0x44 && flatBytes[15] == 0x4F);
        }
        // Reload the flat blob at the same base: patched bytes visible.
        auto reRes = BinaryImage::loadRawImage(flatOut, ro);
        CHECK(reRes);
        if (reRes) {
            auto v = reRes->readU32(0x8000);
            CHECK(v && *v == 0xEFBEADDE);
        }
        CHECK(db5.close());
    }

    CHECK(db.close());
}

}  // namespace

int runDbTests() {
    testCrudAndUndo();
    testWalSecondConnection();
    testImportExportImage();
    testUndoImportImage();
    testImportProject();
    testInteractiveEdits();
    testPatchedBinaryExport();
    return failures;
}
