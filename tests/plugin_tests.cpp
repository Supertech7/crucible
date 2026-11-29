// PluginManager / C-ABI plugin tests (Phase 7 plugin SDK v1).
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

#include "dc/plugin.hpp"
#include "dc/script.hpp"

#include <cstdint>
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

void testLoadAndQuery(const char* elf, const char* dll) {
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

void testUnloadAllOnDestroy(const char* elf, const char* dll) {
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
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: dc_plugin_tests <sample.elf> <dc_test_plugin.dll>\n";
        return 2;
    }
    testLoadAndQuery(argv[1], argv[2]);
    testUnloadAllOnDestroy(argv[1], argv[2]);
    if (failures == 0) {
        std::cout << "dc_plugin_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_plugin_tests: " << failures << " check(s) failed\n";
    return 1;
}
