// Sample v1 plugin (dc_test_plugin DLL) for dc_plugin_tests. Exercises
// every live capability: host queries at init, an IR observer pass that
// counts statements, a hook subscriber on all four events, set_stat
// reporting, and host->alloc/free. Built with the same toolchain here,
// but the ABI is pure C so a different CRT would load identically.

#include "dc/plugin.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

dc_host_api* g_host = nullptr;
uint64_t g_passRuns = 0;
uint64_t g_stmtsSeen = 0;
uint64_t g_hooksFired = 0;
uint64_t g_lastEvent = UINT64_MAX;
uint64_t g_lastEventAddr = 0;
char g_lastDetail[128] = {};

void reportStats() {
    if (!g_host) return;
    g_host->set_stat(g_host->user, "pass_runs", g_passRuns);
    g_host->set_stat(g_host->user, "stmts_seen", g_stmtsSeen);
    g_host->set_stat(g_host->user, "hooks_fired", g_hooksFired);
    g_host->set_stat(g_host->user, "last_event", g_lastEvent);
    g_host->set_stat(g_host->user, "last_event_addr", g_lastEventAddr);
}

// IR observer pass: accumulate stmt_count across decompiles and record
// the function name it saw (last one wins).
void countStmts(dc_host_api* host, void* /*user*/,
                const dc_ir_view* view) {
    ++g_passRuns;
    g_stmtsSeen += view->stmt_count;
    char msg[160];
    std::snprintf(msg, sizeof msg, "pass saw %s @0x%llx: %llu blocks, "
                  "%llu stmts", view->func_name ? view->func_name : "?",
                  static_cast<unsigned long long>(view->func_addr),
                  static_cast<unsigned long long>(view->block_count),
                  static_cast<unsigned long long>(view->stmt_count));
    host->log(host->user, 0, msg);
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

}  // namespace

extern "C" {

DC_PLUGIN_EXPORT const dc_plugin_desc* dc_plugin_get_desc(void) {
    static const dc_plugin_desc desc = {
        DC_PLUGIN_ABI_VERSION,
        DC_PLUGIN_API_VERSION,
        "dc-test-plugin",
        "1.0",
        DC_PLUGIN_CAP_HOST_QUERY | DC_PLUGIN_CAP_PASSES |
            DC_PLUGIN_CAP_HOOKS,
    };
    return &desc;
}

DC_PLUGIN_EXPORT int32_t dc_plugin_init(dc_host_api* host) {
    if (!host || host->version != DC_HOST_API_VERSION) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    g_host = host;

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

    // IR observer pass.
    if (host->register_pass(host->user, "stmt-counter", &countStmts,
                            nullptr) == 0) {
        host->log(host->user, 2, "register_pass failed");
    }

    // Subscribe to every event.
    for (uint32_t ev = 0; ev <= DC_EVENT_TYPE_CHANGED; ++ev) {
        if (host->subscribe_hook(host->user, ev, &onEvent, nullptr) == 0) {
            host->log(host->user, 2, "subscribe_hook failed");
        }
    }

    host->log(host->user, 1, "dc-test-plugin initialized");
    return DC_PLUGIN_OK;
}

DC_PLUGIN_EXPORT void dc_plugin_deinit(void) {
    if (g_host) {
        g_host->log(g_host->user, 1, "dc-test-plugin deinit");
    }
    g_host = nullptr;
}

}  // extern "C"
