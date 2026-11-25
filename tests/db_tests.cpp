// Unit tests for the .reproj program database (dc_db slice 1).
// Owned by the dc_db workstream; add tests here, not in tests/tests.cpp.
// runDbTests() returns the failure count.
#include "dc/db.hpp"
#include "dc/image.hpp"
#include "dc/project.hpp"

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
#define CHECK(condition)                                                          \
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

}  // namespace

int runDbTests() {
    testCrudAndUndo();
    testWalSecondConnection();
    testImportExportImage();
    testUndoImportImage();
    testImportProject();
    testInteractiveEdits();
    return failures;
}
