// PluginManager / C-ABI plugin tests (Phase 7 plugin SDK v1+v2).
//
// Loads tests/plugin_sample.cpp built as the dc_test_plugin DLL
// (argv[2]) against the make_fixture.py sample.elf (argv[1], same
// FIXTURES_REQUIRED gating as dc_script_tests). Verifies:
//   * load validates descriptor/ABI and returns a plugin id
//   * host queries (image info, function list) work inside the plugin
//   * the registered IR pass runs inside ScriptContext::decompile()
//   * hook subscribers fire on rename/decompile events
//   * unload detaches hooks/passes and frees the DLL; unloadAll on ctx
//     destruction cleans up; bad paths/ids fail cleanly.
//   * v2: API negotiation (env-clamped desc.api_version -> served
//     dc_host_api.version), and the v2 mutation channel — a pass that
//     comments + renames complex functions lands real rows in the
//     ReprojDb; a v1-negotiated plugin cannot mutate.

#include "dc/plugin.hpp"
#include "dc/script.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>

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

// Test hook: the sample plugin reads DC_TEST_PLUGIN_API_VERSION in
// dc_plugin_get_desc to clamp its declared api_version, exercising both
// negotiation paths with one DLL. Must be set before loadPlugin().
void setPluginApi(const char* v) {
#if defined(_WIN32)
    _putenv_s("DC_TEST_PLUGIN_API_VERSION", v);
#else
    if (v && *v) {
        setenv("DC_TEST_PLUGIN_API_VERSION", v, 1);
    } else {
        unsetenv("DC_TEST_PLUGIN_API_VERSION");
    }
#endif
}

// Stat that must exist (plugin already reported it).
uint64_t stat(ScriptContext& ctx, uint64_t plugin, const char* name) {
    uint64_t v = 0;
    CHECK(ctx.pluginStat(plugin, name, v));
    return v;
}

// Stat that may not exist yet (0 when absent) — for before-snapshots.
uint64_t statOrZero(ScriptContext& ctx, uint64_t plugin, const char* name) {
    uint64_t v = 0;
    ctx.pluginStat(plugin, name, v);
    return v;
}

bool hasName(const std::vector<ScriptFunctionInfo>& fns,
             const std::string& name) {
    for (const auto& f : fns) {
        if (f.name == name) return true;
    }
    return false;
}

// True when some comment at `addr` contains `needle`.
bool commentHasText(ScriptContext& ctx, Addr addr, const char* needle) {
    if (!ctx.db()) return false;
    auto cs = ctx.db()->commentsAt(addr);
    if (!cs) return false;
    for (const Comment& c : *cs) {
        if (c.text.find(needle) != std::string::npos) return true;
    }
    return false;
}

size_t commentCount(ScriptContext& ctx, Addr addr) {
    if (!ctx.db()) return 0;
    auto cs = ctx.db()->commentsAt(addr);
    return cs ? cs->size() : 0;
}

// v1 path: api_version=1 -> host serves dc_host_api.version=1, the v2
// mutation pass is never registered, and all v1 behavior is unchanged.
void testLoadAndQuery(const char* elf, const char* dll) {
    setPluginApi("1");
    auto ctx = ScriptContext::open(elf);
    CHECK(ctx);
    if (!ctx) return;
    CHECK(ctx->pluginCount() == 0);

    // Bad path fails cleanly.
    CHECK(!ctx->loadPlugin("definitely/not/a/plugin.dll"));
    CHECK(ctx->pluginCount() == 0);

    auto loaded = ctx->loadPlugin(dll);
    CHECK(loaded);
    if (!loaded) return;
    const uint64_t pid = *loaded;
    CHECK(pid != 0);
    CHECK(ctx->pluginCount() == 1);

    // Negotiated v1: plugin saw api_version == 1, v2 pass disabled.
    CHECK(stat(*ctx, pid, "api_version") == 1);
    CHECK(stat(*ctx, pid, "v2_enabled") == 0);

    // Host queries ran during plugin init.
    CHECK(stat(*ctx, pid, "fn_count_at_init") > 0);
    CHECK(stat(*ctx, pid, "first_fn_addr") != 0);

    // IR pass runs inside decompile(); hook fires on FunctionDecompiled.
    // sum_to has real IR statements (add is a single return — 0 stmts).
    auto sum = ctx->findFunction("sum_to");
    CHECK(sum);
    if (!sum) return;
    const uint64_t passesBefore = statOrZero(*ctx, pid, "pass_runs");
    const uint64_t stmtsBefore = statOrZero(*ctx, pid, "stmts_seen");
    const uint64_t hooksBefore = statOrZero(*ctx, pid, "hooks_fired");

    auto doc = ctx->decompile("sum_to");
    CHECK(doc);
    CHECK(stat(*ctx, pid, "pass_runs") == passesBefore + 1);
    CHECK(stat(*ctx, pid, "stmts_seen") > stmtsBefore);
    CHECK(stat(*ctx, pid, "hooks_fired") > hooksBefore);
    CHECK(stat(*ctx, pid, "last_event") == DC_EVENT_FUNCTION_DECOMPILED);
    CHECK(stat(*ctx, pid, "last_event_addr") == sum->addr);

    // Rename fires FunctionRenamed with the new name as detail.
    auto add = ctx->findFunction("add");
    CHECK(add);
    if (!add) return;
    const uint64_t hooksPreRename = stat(*ctx, pid, "hooks_fired");
    CHECK(ctx->rename(add->addr, "plugin_add"));
    CHECK(stat(*ctx, pid, "hooks_fired") > hooksPreRename);
    CHECK(stat(*ctx, pid, "last_event") == DC_EVENT_FUNCTION_RENAMED);
    CHECK(stat(*ctx, pid, "last_event_addr") == add->addr);

    // Unknown plugin id / stat name fail cleanly.
    CHECK(!ctx->unloadPlugin(9999));
    uint64_t missing = 0;
    CHECK(!ctx->pluginStat(pid, "no_such_stat", missing));

    // Unload detaches everything and frees the DLL.
    CHECK(ctx->unloadPlugin(pid));
    CHECK(ctx->pluginCount() == 0);
    CHECK(!ctx->pluginStat(pid, "pass_runs", missing));

    // A second decompile must not crash and cannot reach the plugin.
    CHECK(ctx->decompile("plugin_add"));
}

// v2 path: api_version=2 -> the mutation pass annotates complex
// functions; the edits must land in the ReprojDb like CLI edits.
void testV2Mutations(const char* elf, const char* dll) {
    setPluginApi("2");
    auto ctx = ScriptContext::open(elf);
    CHECK(ctx);
    if (!ctx) return;
    // Database + analysis so rename_function has function rows to hit
    // (same requirement as ScriptContext::rename through the db).
    CHECK(ctx->attachDb(":memory:"));
    CHECK(ctx->analyze(0));

    auto loaded = ctx->loadPlugin(dll);
    CHECK(loaded);
    if (!loaded) return;
    const uint64_t pid = *loaded;
    CHECK(stat(*ctx, pid, "api_version") == 2);
    CHECK(stat(*ctx, pid, "v2_enabled") == 1);

    auto sum = ctx->findFunction("sum_to");
    CHECK(sum);
    auto add = ctx->findFunction("add");
    CHECK(add);
    if (!sum || !add) return;

    const uint64_t commentsBefore = stat(*ctx, pid, "comments_added");
    const uint64_t renamesBefore = stat(*ctx, pid, "renames_done");

    // sum_to's loop => >= 3 blocks => comment + "_cx" rename.
    auto doc = ctx->decompile("sum_to");
    CHECK(doc);
    CHECK(stat(*ctx, pid, "v2_pass_runs") >= 1);
    CHECK(stat(*ctx, pid, "comments_added") > commentsBefore);
    CHECK(stat(*ctx, pid, "renames_done") > renamesBefore);

    // The mutation is real db state, not just a plugin-side counter:
    // commentsAt() returns the pass-written comment at the func addr.
    CHECK(commentHasText(*ctx, sum->addr, "suspicious"));
    CHECK(commentHasText(*ctx, sum->addr, "blocks"));
    // rename went through ScriptContext::rename -> session override +
    // db symbol row.
    CHECK(hasName(ctx->functions(), "sum_to_cx"));

    // add is a single basic block => below threshold => untouched.
    const uint64_t commentsMid = stat(*ctx, pid, "comments_added");
    const size_t addCommentsBefore = commentCount(*ctx, add->addr);
    auto doc2 = ctx->decompile("add");
    CHECK(doc2);
    CHECK(stat(*ctx, pid, "comments_added") == commentsMid);
    CHECK(commentCount(*ctx, add->addr) == addCommentsBefore);
    CHECK(!commentHasText(*ctx, add->addr, "suspicious"));

    CHECK(ctx->unloadPlugin(pid));
    CHECK(ctx->pluginCount() == 0);
}

// v1 plugin against a database: negotiation still yields api v1, the
// mutation pass is absent, and decompile produces NO db mutations.
void testV1NoMutation(const char* elf, const char* dll) {
    setPluginApi("1");
    auto ctx = ScriptContext::open(elf);
    CHECK(ctx);
    if (!ctx) return;
    CHECK(ctx->attachDb(":memory:"));

    auto loaded = ctx->loadPlugin(dll);
    CHECK(loaded);
    if (!loaded) return;
    const uint64_t pid = *loaded;
    CHECK(stat(*ctx, pid, "api_version") == 1);
    CHECK(stat(*ctx, pid, "v2_enabled") == 0);

    auto sum = ctx->findFunction("sum_to");
    CHECK(sum);
    if (!sum) return;
    const size_t commentsBefore = commentCount(*ctx, sum->addr);
    auto doc = ctx->decompile("sum_to");
    CHECK(doc);
    // Passes ran (v1 observer) but nothing was annotated.
    CHECK(stat(*ctx, pid, "pass_runs") >= 1);
    CHECK(stat(*ctx, pid, "v2_pass_runs") == 0);
    CHECK(commentCount(*ctx, sum->addr) == commentsBefore);
    CHECK(!commentHasText(*ctx, sum->addr, "suspicious"));
    CHECK(hasName(ctx->functions(), "sum_to"));
    CHECK(!hasName(ctx->functions(), "sum_to_cx"));

    CHECK(ctx->unloadPlugin(pid));
}

void testUnloadAllOnDestroy(const char* elf, const char* dll) {
    setPluginApi("1");
    {
        auto ctx = ScriptContext::open(elf);
        CHECK(ctx);
        if (!ctx) return;
        auto loaded = ctx->loadPlugin(dll);
        CHECK(loaded);
        if (!loaded) return;
        // Two loads of the same DLL are independent plugin records.
        auto second = ctx->loadPlugin(dll);
        CHECK(second);
        CHECK(second && *second != *loaded);
        CHECK(ctx->pluginCount() == 2);
        CHECK(ctx->unloadPlugins());
        CHECK(ctx->pluginCount() == 0);
    }
    // Context destruction with a plugin still loaded exercises the
    // PluginManager destructor path (unloadAll -> deinit -> FreeLibrary).
    {
        auto ctx = ScriptContext::open(elf);
        CHECK(ctx);
        if (!ctx) return;
        CHECK(ctx->loadPlugin(dll));
        CHECK(ctx->pluginCount() == 1);
    }
    setPluginApi("");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: dc_plugin_tests <sample.elf> <dc_test_plugin.dll>\n";
        return 2;
    }
    setPluginApi("");
    testLoadAndQuery(argv[1], argv[2]);
    testV2Mutations(argv[1], argv[2]);
    testV1NoMutation(argv[1], argv[2]);
    testUnloadAllOnDestroy(argv[1], argv[2]);
    if (failures == 0) {
        std::cout << "dc_plugin_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_plugin_tests: " << failures << " check(s) failed\n";
    return 1;
}
