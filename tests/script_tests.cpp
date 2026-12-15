// ScriptContext tests (Phase 7 first slice): the scripting/plugin facade
// over a real image. Runs against the make_fixture.py sample.elf (path
// from argv[1]); registered as dc_script_tests with FIXTURES_REQUIRED.
//
// Covers: open/functions/findFunction/functionAt, decompile() through
// the real pass chain, session rename + db rename, setType signature
// override, masked-hex + str: search, attachDb/analyze/xrefs/undo,
// openReproj db-only queries, and the registerHook event channel.
#include "dc/script.hpp"

#include <cstdint>
#include <filesystem>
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

const ScriptFunctionInfo* findFn(const std::vector<ScriptFunctionInfo>& fns,
                                 const std::string& name) {
    for (const auto& f : fns) {
        if (f.name == name) return &f;
    }
    return nullptr;
}

void testOpenAndQuery(const char* path) {
    auto ctx = ScriptContext::open(path);
    CHECK(ctx);
    if (!ctx) return;
    CHECK(ctx->arch() == ArchId::RV32);
    CHECK(ctx->entry() != 0);
    CHECK(ctx->label() == path);
    CHECK(!ctx->hasDb());

    const auto fns = ctx->functions();
    CHECK(findFn(fns, "add") != nullptr);
    CHECK(findFn(fns, "main") != nullptr);
    CHECK(findFn(fns, "sum_to") != nullptr);

    auto byName = ctx->findFunction("add");
    CHECK(byName);
    if (byName) {
        CHECK(byName->name == "add");
        CHECK(byName->addr != 0);
    }
    // Substring resolution: unique hit required ("bytefr" -> byteframe).
    auto sub = ctx->findFunction("bytefr");
    CHECK(sub);
    if (sub) CHECK(sub->name == "byteframe");
    auto amb = ctx->findFunction("oo");  // many functions contain "oo"
    CHECK(!amb);
    auto bad = ctx->findFunction("no_such_fn_xyz");
    CHECK(!bad);
    if (!bad) CHECK(!bad.error.empty());

    // functionAt by address and by decimal spelling.
    if (byName) {
        auto at = ctx->functionAt(byName->addr);
        CHECK(at);
        if (at) CHECK(at->name == "add");
        auto dec = ctx->functionAt(
            static_cast<Addr>(std::stoull(std::to_string(byName->addr))));
        CHECK(dec);
    }
    auto miss = ctx->functionAt(0xdeadbeefULL);
    CHECK(!miss);
}

void testDecompile(const char* path) {
    auto ctx = ScriptContext::open(path);
    CHECK(ctx);
    if (!ctx) return;

    auto doc = ctx->decompile("add");
    CHECK(doc);
    if (doc) {
        CHECK(doc->find("add") != std::string::npos);
        CHECK(doc->find('{') != std::string::npos);
        CHECK(doc->size() > 10);
    }
    // Address form resolves too.
    auto info = ctx->findFunction("add");
    if (info) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "0x%llx",
                      static_cast<unsigned long long>(info->addr));
        auto byAddr = ctx->decompile(buf);
        CHECK(byAddr);
    }
    auto bad = ctx->decompile("definitely_not_a_function");
    CHECK(!bad);
}

void testRenameAndType(const char* path) {
    auto ctx = ScriptContext::open(path);
    CHECK(ctx);
    if (!ctx) return;

    auto add = ctx->findFunction("add");
    CHECK(add);
    if (!add) return;

    // Session-level rename (no db attached): functions()/decompile()
    // reflect it immediately.
    auto rn = ctx->rename(add->addr, "my_add");
    CHECK(rn);
    const auto fns = ctx->functions();
    CHECK(findFn(fns, "my_add") != nullptr);
    CHECK(findFn(fns, "add") == nullptr);
    auto doc = ctx->decompile("my_add");
    CHECK(doc);
    if (doc) CHECK(doc->find("my_add") != std::string::npos);

    // Signature override applies to the next decompile.
    auto st = ctx->setType("my_add", "void(int,int)");
    CHECK(st);
    doc = ctx->decompile("my_add");
    CHECK(doc);
    if (doc) {
        CHECK(doc->find("void my_add(") != std::string::npos);
    }
    auto badSig = ctx->setType("my_add", "not a sig (((");
    CHECK(!badSig);
}

void testSearch(const char* path) {
    auto ctx = ScriptContext::open(path);
    CHECK(ctx);
    if (!ctx) return;
    auto add = ctx->findFunction("add");
    CHECK(add);
    if (!add) return;

    // Build a masked-hex pattern from add's first 4 instruction bytes.
    auto bytes = ctx->view().view(add->addr, 4);
    CHECK(bytes.has_value());
    if (!bytes) return;
    char pat[16];
    std::snprintf(pat, sizeof pat, "%02x %02x %02x %02x",
                  (*bytes)[0], (*bytes)[1], (*bytes)[2], (*bytes)[3]);
    const auto hits = ctx->search(pat);
    CHECK(!hits.empty());
    bool found = false;
    for (const auto& h : hits) {
        if (h.addr == add->addr) found = true;
    }
    CHECK(found);

    // Wildcard form still matches.
    const auto wild = ctx->search("?? ?? ?? ??");
    CHECK(wild.size() >= hits.size() || !wild.empty());

    // str: form over the same bytes is unlikely to hit printable text;
    // verify the empty-pattern path doesn't crash.
    CHECK(ctx->search("str:").empty());
}

void testDbLifecycle(const char* path) {
    auto ctx = ScriptContext::open(path);
    CHECK(ctx);
    if (!ctx) return;

    // Edits require a database.
    auto add = ctx->findFunction("add");
    CHECK(add);
    if (!add) return;
    CHECK(!ctx->comment(add->addr, "hi"));
    CHECK(!ctx->xrefs(add->addr));

    auto att = ctx->attachDb(":memory:");
    CHECK(att);
    CHECK(ctx->hasDb());
    CHECK(ctx->db() != nullptr);

    auto an = ctx->analyze(0);
    CHECK(an);

    // After analysis the db knows the functions and the xref graph.
    auto xr = ctx->xrefs(add->addr);
    CHECK(xr);
    if (xr) {
        bool incoming = false;
        for (const auto& x : *xr) {
            if (!x.outgoing && x.to == add->addr) incoming = true;
        }
        // main (or sum_to) calls add in the fixture — expect >=1 caller.
        CHECK(incoming);
    }

    // rename now goes through ReprojDb too.
    CHECK(ctx->rename(add->addr, "add_renamed"));
    CHECK(findFn(ctx->functions(), "add_renamed") != nullptr);

    // undo/redo round-trip the rename transaction in both the durable db
    // and the session-visible function/type caches.
    CHECK(ctx->undo());
    CHECK(findFn(ctx->functions(), "add") != nullptr);
    CHECK(findFn(ctx->functions(), "add_renamed") == nullptr);
    CHECK(ctx->redo());
    CHECK(findFn(ctx->functions(), "add_renamed") != nullptr);
    CHECK(findFn(ctx->functions(), "add") == nullptr);

    // Type overrides participate in the same db/session resynchronization.
    CHECK(ctx->setType("add_renamed", "void(int,int)"));
    auto typed = ctx->decompile("add_renamed");
    CHECK(typed);
    if (typed) CHECK(typed->find("void add_renamed(") != std::string::npos);
    CHECK(ctx->undo());
    auto untyped = ctx->decompile("add_renamed");
    CHECK(untyped);
    if (untyped) {
        CHECK(untyped->find("void add_renamed(") == std::string::npos);
        CHECK(untyped->find("int32_t add_renamed(") != std::string::npos);
    }
    CHECK(ctx->redo());
    typed = ctx->decompile("add_renamed");
    CHECK(typed);
    if (typed) CHECK(typed->find("void add_renamed(") != std::string::npos);

    CHECK(ctx->closeDb());
    CHECK(!ctx->hasDb());
    // Re-attach to the same in-memory handle is impossible; a second
    // attach to a fresh :memory: db re-imports cleanly.
    CHECK(ctx->attachDb(":memory:"));
}

void testOpenReproj(const char* path) {
    // Build a real .reproj file, then reopen it image-less.
    const auto tmp =
        std::filesystem::temp_directory_path() / "dc_script_test.reproj";
    const std::string dbPath = tmp.string();
    std::error_code ec;
    std::filesystem::remove(dbPath, ec);

    {
        auto ctx = ScriptContext::open(path);
        CHECK(ctx);
        if (!ctx) return;
        CHECK(ctx->attachDb(dbPath));
        CHECK(ctx->analyze(0));
        auto add = ctx->findFunction("add");
        CHECK(add);
        if (add) {
            CHECK(ctx->rename(add->addr, "persisted_add"));
            CHECK(ctx->setType("persisted_add", "void(int,int)"));
        }
        CHECK(ctx->closeDb());
    }

    // Attaching the existing project beside its original image must adopt
    // durable db renames/types into the session-visible view.
    {
        auto ctx = ScriptContext::open(path);
        CHECK(ctx);
        if (!ctx) {
            std::filesystem::remove(dbPath, ec);
            return;
        }
        CHECK(ctx->attachDb(dbPath));
        CHECK(findFn(ctx->functions(), "persisted_add") != nullptr);
        auto typed = ctx->decompile("persisted_add");
        CHECK(typed);
        if (typed)
            CHECK(typed->find("void persisted_add(") != std::string::npos);
        CHECK(ctx->closeDb());
    }

    auto ro = ScriptContext::openReproj(dbPath);
    CHECK(ro);
    if (!ro) {
        std::filesystem::remove(dbPath, ec);
        return;
    }
    CHECK(ro->hasDb());
    const auto fns = ro->functions();
    CHECK(!fns.empty());
    CHECK(findFn(fns, "persisted_add") != nullptr);
    // xrefs work off the stored graph.
    auto any = ro->functions().empty() ? Addr{0} : ro->functions().front().addr;
    if (any != 0) {
        auto xr = ro->xrefs(any);
        CHECK(xr);  // may be empty vector; must not error
    }
    // attachDb is refused on an image-less context.
    CHECK(!ro->attachDb(":memory:"));
    CHECK(ro->closeDb());
    std::filesystem::remove(dbPath, ec);
}

void testHooks(const char* path) {
    auto ctx = ScriptContext::open(path);
    CHECK(ctx);
    if (!ctx) return;
    auto add = ctx->findFunction("add");
    CHECK(add);
    if (!add) return;

    int renamed = 0, decompiled = 0;
    const uint64_t h1 = ctx->registerHook(
        ScriptEvent::FunctionRenamed,
        [&](ScriptEvent, Addr, const std::string& detail) {
            CHECK(detail == "hooked_add");
            ++renamed;
        });
    const uint64_t h2 = ctx->registerHook(
        ScriptEvent::FunctionDecompiled,
        [&](ScriptEvent, Addr addr, const std::string&) {
            CHECK(addr == add->addr);
            ++decompiled;
        });
    CHECK(h1 != 0 && h2 != 0 && h1 != h2);

    CHECK(ctx->rename(add->addr, "hooked_add"));
    CHECK(renamed == 1);
    auto doc = ctx->decompile("hooked_add");
    CHECK(doc);
    CHECK(decompiled == 1);

    CHECK(ctx->unregisterHook(h1));
    CHECK(!ctx->unregisterHook(h1));
    CHECK(ctx->rename(add->addr, "hooked_add2"));
    CHECK(renamed == 1);  // unregistered: no second fire
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: dc_script_tests <sample.elf>\n";
        return 2;
    }
    testOpenAndQuery(argv[1]);
    testDecompile(argv[1]);
    testRenameAndType(argv[1]);
    testSearch(argv[1]);
    testDbLifecycle(argv[1]);
    testOpenReproj(argv[1]);
    testHooks(argv[1]);
    if (failures == 0) {
        std::cout << "dc_script_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_script_tests: " << failures << " check(s) failed\n";
    return 1;
}
