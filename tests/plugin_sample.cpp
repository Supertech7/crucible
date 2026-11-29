// Sample plugin (dc_test_plugin DLL) for dc_plugin_tests — SDK v1+v2.
// Exercises every live capability: host queries at init, an IR observer
// pass that counts statements, a hook subscriber on all four events,
// set_stat reporting, host->alloc/free — plus, when the host negotiates
// API v2, a mutation pass that annotates complex functions through the
// v2 structured-edit callbacks (add_comment / rename_function).
//
// API negotiation demo: dc_plugin_get_desc reads the env var
// DC_TEST_PLUGIN_API_VERSION ("1" or "2", default = host max) so the
// SAME dll can be loaded as a v1 or v2 plugin — the host then serves
// dc_host_api.version = min(desc.api_version, host max) and the plugin
// only touches v2 callbacks when version >= 2. (Env lookup is a test
// hook; real plugins would just declare their compiled-in max.)
//
// Built with the same toolchain here, but the ABI is pure C so a
// different CRT would load identically.

#include "dc/plugin.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

// Functions at or above this block count get annotated. sum_to's loop
// produces >= 3 blocks; add's straight-line body produces 1.
constexpr uint64_t kComplexBlockThreshold = 3;

dc_host_api* g_host = nullptr;
uint64_t g_apiVersion = 0;        // negotiated dc_host_api.version
uint64_t g_passRuns = 0;
uint64_t g_stmtsSeen = 0;
uint64_t g_hooksFired = 0;
uint64_t g_lastEvent = UINT64_MAX;
uint64_t g_lastEventAddr = 0;
uint64_t g_commentsAdded = 0;
uint64_t g_renamesDone = 0;
uint64_t g_v2Runs = 0;
uint64_t g_lastBlocks = 0;
char g_lastDetail[128] = {};

void reportStats() {
    if (!g_host) return;
    g_host->set_stat(g_host->user, "api_version", g_apiVersion);
    g_host->set_stat(g_host->user, "v2_enabled",
                     g_apiVersion >= 2 ? 1 : 0);
    g_host->set_stat(g_host->user, "pass_runs", g_passRuns);
    g_host->set_stat(g_host->user, "stmts_seen", g_stmtsSeen);
    g_host->set_stat(g_host->user, "hooks_fired", g_hooksFired);
    g_host->set_stat(g_host->user, "last_event", g_lastEvent);
    g_host->set_stat(g_host->user, "last_event_addr", g_lastEventAddr);
    g_host->set_stat(g_host->user, "comments_added", g_commentsAdded);
    g_host->set_stat(g_host->user, "renames_done", g_renamesDone);
    g_host->set_stat(g_host->user, "v2_pass_runs", g_v2Runs);
    g_host->set_stat(g_host->user, "last_blocks", g_lastBlocks);
}

// IR observer pass (v1): accumulate stmt_count across decompiles and
// record what it saw.
void countStmts(dc_host_api* host, void* /*user*/,
                const dc_ir_view* view) {
    ++g_passRuns;
    g_stmtsSeen += view->stmt_count;
    g_lastBlocks = view->block_count;
    char msg[192];
    std::snprintf(msg, sizeof msg, "pass saw %s @0x%llx: %llu blocks, "
                  "%llu stmts", view->func_name ? view->func_name : "?",
                  static_cast<unsigned long long>(view->func_addr),
                  static_cast<unsigned long long>(view->block_count),
                  static_cast<unsigned long long>(view->stmt_count));
    host->log(host->user, 0, msg);
    reportStats();
}

// v2 mutation pass: passes stay IR observers, but API v2 lets them
// ANNOTATE through the host's structured-edit channel (the same db ops
// the CLI uses — undoable/auditable, NOT raw IR rewriting). Functions
// with >= kComplexBlockThreshold blocks get an EOL comment and a "_cx"
// rename suffix (once).
void annotateComplex(dc_host_api* host, void* /*user*/,
                     const dc_ir_view* view) {
    ++g_v2Runs;
    g_lastBlocks = view->block_count;
    if (view->block_count < kComplexBlockThreshold) {
        reportStats();
        return;
    }
    char text[160];
    std::snprintf(text, sizeof text, "suspicious: %llu blocks, %llu stmts",
                  static_cast<unsigned long long>(view->block_count),
                  static_cast<unsigned long long>(view->stmt_count));
    const int32_t crc =
        host->add_comment(host->user, view->func_addr, DC_COMMENT_EOL,
                          text);
    if (crc == DC_PLUGIN_OK) {
        ++g_commentsAdded;
    } else {
        char msg[128];
        std::snprintf(msg, sizeof msg, "add_comment rc=%d", crc);
        host->log(host->user, 2, msg);
    }
    // Rename once: skip names already carrying the suffix.
    const char* nm = view->func_name ? view->func_name : "";
    const size_t nl = std::strlen(nm);
    const bool already = nl >= 3 && std::strcmp(nm + nl - 3, "_cx") == 0;
    if (!already) {
        char newName[160];
        std::snprintf(newName, sizeof newName, "%s_cx", nm);
        const int32_t rrc =
            host->rename_function(host->user, view->func_addr, newName);
        if (rrc == DC_PLUGIN_OK) {
            ++g_renamesDone;
        } else {
            char msg[128];
            std::snprintf(msg, sizeof msg, "rename_function rc=%d", rrc);
            host->log(host->user, 2, msg);
        }
    }
    reportStats();
}

// One hook for every event: count fires and remember the last payload.
void onEvent(dc_host_api* host, void* /*user*/, uint32_t event,
             uint64_t addr, const char* detail) {
    ++g_hooksFired;
    g_lastEvent = event;
    g_lastEventAddr = addr;
    if (detail) {
        const size_t n = std::strlen(detail);
        const size_t c = n < sizeof g_lastDetail - 1
                             ? n
                             : sizeof g_lastDetail - 1;
        std::memcpy(g_lastDetail, detail, c);
        g_lastDetail[c] = '\0';
    }
    char msg[192];
    std::snprintf(msg, sizeof msg, "event %u @0x%llx: %s", event,
                  static_cast<unsigned long long>(addr),
                  detail ? detail : "");
    host->log(host->user, 0, msg);
    reportStats();
}

// Highest host API this plugin build understands, possibly clamped by
// the DC_TEST_PLUGIN_API_VERSION test hook (see file header).
uint32_t declaredApiVersion() {
    const char* e = std::getenv("DC_TEST_PLUGIN_API_VERSION");
    if (!e || !*e) return DC_PLUGIN_API_VERSION;
    const int v = std::atoi(e);
    if (v < 1) return 1;
    if (v > static_cast<int>(DC_PLUGIN_API_VERSION)) {
        return DC_PLUGIN_API_VERSION;
    }
    return static_cast<uint32_t>(v);
}

}  // namespace

extern "C" {

DC_PLUGIN_EXPORT const dc_plugin_desc* dc_plugin_get_desc(void) {
    static dc_plugin_desc desc = {
        DC_PLUGIN_ABI_VERSION,
        DC_PLUGIN_API_VERSION,  // patched per-load below
        "dc-test-plugin",
        "1.1",
        DC_PLUGIN_CAP_HOST_QUERY | DC_PLUGIN_CAP_PASSES |
            DC_PLUGIN_CAP_HOOKS,
    };
    desc.api_version = declaredApiVersion();
    return &desc;
}

DC_PLUGIN_EXPORT int32_t dc_plugin_init(dc_host_api* host) {
    if (!host || host->version < 1 ||
        host->version > DC_HOST_API_VERSION) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    g_host = host;
    g_apiVersion = host->version;

    // Host query at init: image info + function count.
    dc_image_info info{};
    if (host->get_image_info(host->user, &info) == DC_PLUGIN_OK) {
        char msg[160];
        std::snprintf(msg, sizeof msg,
                      "image: base=0x%llx entry=0x%llx arch=%s "
                      "(%u) segments=%llu",
                      static_cast<unsigned long long>(info.image_base),
                      static_cast<unsigned long long>(info.entry),
                      info.arch_name,
                      static_cast<unsigned>(info.arch_id),
                      static_cast<unsigned long long>(info.segment_count));
        host->log(host->user, 1, msg);
    }
    uint64_t fnCount = 0;
    if (host->get_function_count(host->user, &fnCount) == DC_PLUGIN_OK) {
        host->set_stat(host->user, "fn_count_at_init", fnCount);
        dc_function_info first{};
        if (fnCount > 0 &&
            host->get_function(host->user, 0, &first) == DC_PLUGIN_OK) {
            host->set_stat(host->user, "first_fn_addr", first.addr);
        }
    }

    // Exercise host->alloc/free for boundary-crossing memory.
    char* tmp = static_cast<char*>(host->alloc(host->user, 32));
    if (tmp) {
        std::snprintf(tmp, 32, "alloc-ok");
        host->log(host->user, 0, tmp);
        host->free(host->user, tmp);
    }

    // IR observer pass — always available (v1 capability).
    if (host->register_pass(host->user, "stmt-counter", &countStmts,
                            nullptr) == 0) {
        host->log(host->user, 2, "register_pass failed");
    }

    // v2 mutation pass — only when the host negotiated API >= 2 (the
    // v2 fields exist in our header regardless, but a v1-negotiated
    // table must not be touched: the callbacks may be absent in a
    // hypothetical older host, so NULL-check too).
    if (host->version >= 2 && host->add_comment &&
        host->rename_function) {
        if (host->register_pass(host->user, "complex-annotator",
                                &annotateComplex, nullptr) == 0) {
            host->log(host->user, 2, "register_pass(v2) failed");
        } else {
            host->log(host->user, 1, "v2 mutation pass registered");
        }
    } else {
        host->log(host->user, 1, "api v1 negotiated — mutation pass off");
    }

    // Subscribe to every event.
    for (uint32_t ev = 0; ev <= DC_EVENT_TYPE_CHANGED; ++ev) {
        if (host->subscribe_hook(host->user, ev, &onEvent, nullptr) == 0) {
            host->log(host->user, 2, "subscribe_hook failed");
        }
    }

    // Publish negotiation stats immediately (tests read them pre-decompile).
    reportStats();
    host->log(host->user, 1, "dc-test-plugin initialized");
    return DC_PLUGIN_OK;
}

DC_PLUGIN_EXPORT void dc_plugin_deinit(void) {
    if (g_host) {
        g_host->log(g_host->user, 1, "dc-test-plugin deinit");
    }
    g_host = nullptr;
    g_apiVersion = 0;
}

}  // extern "C"
