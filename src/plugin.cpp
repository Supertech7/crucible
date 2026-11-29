// PluginManager implementation (Phase 7 plugin SDK v1+v2) — see
// include/dc/plugin.hpp for the ABI contract, version negotiation, and
// capability/mutation notes.
//
// Windows: LoadLibraryW/GetProcAddress/FreeLibrary. The C ABI means the
// plugin may be built with any CRT — all cross-boundary allocation that
// must outlive a call goes through host->alloc/host->free (host CRT).
//
// Non-Windows: every entry point compiles but load() reports
// DC_PLUGIN_ERR_UNSUPPORTED; the rest are no-ops.

#include "dc/plugin.hpp"

#include "dc/arch.hpp"
#include "dc/script.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace dc {
namespace {

// Per-plugin host-side state. dc_host_api::user points here; every host
// callback recovers it. Owned by the Plugin record and freed only after
// the plugin's hooks/passes are detached (so no callback can fire into
// freed state).
struct PluginHost {
    PluginManager* mgr = nullptr;
    ScriptContext* ctx = nullptr;   // snapshot at load; see bind() note
    uint64_t pluginId = 0;
    std::string pluginName;
    dc_host_api api{};              // api.user == this

    // Registrations owned by this plugin (ids are manager-unique).
    struct Pass {
        uint64_t id = 0;
        std::string name;
        dc_pass_fn fn = nullptr;
        void* user = nullptr;
    };
    struct Hook {
        uint64_t subId = 0;          // manager subscription id
        uint64_t ctxHookId = 0;      // ScriptContext::registerHook id
        dc_hook_fn fn = nullptr;
        void* user = nullptr;
    };
    std::vector<Pass> passes;
    std::vector<Hook> hooks;
    uint64_t nextLocalId = 1;

    // Named stats set via dc_host_api::set_stat.
    std::unordered_map<std::string, uint64_t> stats;
};

struct Plugin {
    uint64_t id = 0;
    std::string path;
    dc_plugin_desc desc{};
    std::string descName;           // owned copy (desc.name is plugin mem)
    std::string descVersion;
#if defined(_WIN32)
    HMODULE module = nullptr;
#endif
    dc_plugin_init_fn init = nullptr;
    dc_plugin_deinit_fn deinit = nullptr;  // may be null
    PluginHost host;
};

uint64_t makeLocalId(PluginHost& h) { return h.nextLocalId++; }

// ---- dc_host_api callback implementations ---------------------------------
// All take the PluginHost* as `user` (dc_host_api::user).

void hostLog(void* user, int32_t level, const char* message) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!message) return;
    static const char* kLevel[] = {"debug", "info", "warn", "error"};
    const char* lv = (level >= 0 && level <= 3) ? kLevel[level] : "info";
    std::fprintf(stderr, "[dc-plugin %s|%s] %s\n",
                 h ? h->pluginName.c_str() : "?", lv, message);
}

int32_t hostGetImageInfo(void* user, dc_image_info* out) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !out) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    out->version = DC_IMAGE_INFO_VERSION;
    out->arch_id = static_cast<uint32_t>(h->ctx->arch());
    out->image_base = h->ctx->image().imageBase();
    out->entry = h->ctx->entry();
    out->segment_count = h->ctx->image().segments.size();
    const ArchInfo* ai = archById(h->ctx->arch());
    const char* name = ai ? ai->name.c_str() : "?";
    std::snprintf(out->arch_name, sizeof out->arch_name, "%s", name);
    return DC_PLUGIN_OK;
}

int32_t hostGetFunctionCount(void* user, uint64_t* count) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !count) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    *count = h->ctx->functions().size();
    return DC_PLUGIN_OK;
}

int32_t hostGetFunction(void* user, uint64_t index, dc_function_info* out) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !out) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    const auto fns = h->ctx->functions();
    if (index >= fns.size()) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    out->addr = fns[index].addr;
    out->size = fns[index].size;
    std::snprintf(out->name, sizeof out->name, "%s", fns[index].name.c_str());
    return DC_PLUGIN_OK;
}

uint64_t hostRegisterPass(void* user, const char* name, dc_pass_fn fn,
                          void* pass_user) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !name || !fn) return 0;
    PluginHost::Pass p;
    p.id = makeLocalId(*h);
    p.name = name;
    p.fn = fn;
    p.user = pass_user;
    h->passes.push_back(std::move(p));
    return h->passes.back().id;
}

int32_t hostUnregisterPass(void* user, uint64_t id) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    for (auto it = h->passes.begin(); it != h->passes.end(); ++it) {
        if (it->id == id) {
            h->passes.erase(it);
            return DC_PLUGIN_OK;
        }
    }
    return DC_PLUGIN_ERR_NOT_FOUND;
}

uint64_t hostSubscribeHook(void* user, uint32_t event, dc_hook_fn fn,
                           void* hook_user) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !fn) return 0;
    if (event > static_cast<uint32_t>(ScriptEvent::TypeChanged)) return 0;
    PluginHost::Hook hk;
    hk.subId = makeLocalId(*h);
    hk.fn = fn;
    hk.user = hook_user;
    // The ScriptHook lambda captures the PluginHost* — safe because
    // unload() detaches every subscription before FreeLibrary, and the
    // PluginHost outlives the ScriptContext hook table entry by
    // construction (Impl destroys plugins before hooks can fire again).
    hk.ctxHookId = h->ctx->registerHook(
        static_cast<ScriptEvent>(event),
        [h, fn, hook_user](ScriptEvent ev, Addr addr,
                           const std::string& detail) {
            fn(&h->api, hook_user, static_cast<uint32_t>(ev), addr,
               detail.c_str());
        });
    h->hooks.push_back(std::move(hk));
    return hk.subId;
}

int32_t hostUnsubscribeHook(void* user, uint64_t id) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    for (auto it = h->hooks.begin(); it != h->hooks.end(); ++it) {
        if (it->subId == id) {
            h->ctx->unregisterHook(it->ctxHookId);
            h->hooks.erase(it);
            return DC_PLUGIN_OK;
        }
    }
    return DC_PLUGIN_ERR_NOT_FOUND;
}

int32_t hostRegisterArchBackend(void* user, const dc_arch_backend_v1* be) {
    (void)user;
    (void)be;
    // v1: bridging a C-ABI backend into dc::IArchBackend requires C
    // representations of Insn/DecodedInsn/LiftedInsn — deferred to ABI v2.
    return DC_PLUGIN_ERR_UNSUPPORTED;
}

void hostSetStat(void* user, const char* name, uint64_t value) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !name) return;
    h->stats[name] = value;
}

void* hostAlloc(void* user, size_t size) {
    (void)user;
    return std::malloc(size);
}

void hostFree(void* user, void* ptr) {
    (void)user;
    std::free(ptr);
}

// ---- v2 structured mutations ---------------------------------------------
// Thin forwards onto ScriptContext's analyst-edit API — the same db ops
// the CLI uses, so undo/redo/audit/events behave identically. All are
// safe during pass/hook callbacks (single-threaded context; see
// plugin.hpp reentrancy notes).

int32_t hostAddComment(void* user, uint64_t addr, uint32_t kind,
                       const char* text) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !text) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (kind > DC_COMMENT_KIND_MAX) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (!h->ctx->hasDb()) return DC_PLUGIN_ERR_UNSUPPORTED;
    auto r = h->ctx->comment(static_cast<Addr>(addr),
                             static_cast<uint8_t>(kind), text);
    return r ? DC_PLUGIN_OK : DC_PLUGIN_ERR_GENERIC;
}

int32_t hostRenameFunction(void* user, uint64_t addr, const char* name) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !name || !*name) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    auto r = h->ctx->rename(static_cast<Addr>(addr), name);
    return r ? DC_PLUGIN_OK : DC_PLUGIN_ERR_GENERIC;
}

int32_t hostSetType(void* user, uint64_t addr, const char* typestr) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !typestr || !*typestr) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    // ScriptContext::setType resolves name-or-address strings; a decimal
    // spelling hits the address path in Impl::resolve.
    auto r = h->ctx->setType(std::to_string(addr), typestr);
    return r ? DC_PLUGIN_OK : DC_PLUGIN_ERR_GENERIC;
}

// `servedVersion` is the negotiated API version
// (min(desc.api_version, DC_HOST_API_VERSION)): v1 plugins get 1 and a
// table whose v2 tail they never touch; v2 plugins get 2.
void fillHostApi(dc_host_api& api, PluginHost& host,
                 uint32_t servedVersion) {
    api.version = servedVersion;
    api.user = &host;
    api.log = hostLog;
    api.get_image_info = hostGetImageInfo;
    api.get_function_count = hostGetFunctionCount;
    api.get_function = hostGetFunction;
    api.register_pass = hostRegisterPass;
    api.unregister_pass = hostUnregisterPass;
    api.subscribe_hook = hostSubscribeHook;
    api.unsubscribe_hook = hostUnsubscribeHook;
    api.register_arch_backend = hostRegisterArchBackend;
    api.set_stat = hostSetStat;
    api.alloc = hostAlloc;
    api.free = hostFree;
    api.add_comment = hostAddComment;
    api.rename_function = hostRenameFunction;
    api.set_type = hostSetType;
}

#if defined(_WIN32)

// UTF-8 path -> UTF-16 for LoadLibraryW.
std::wstring toWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(),
                                      static_cast<int>(utf8.size()),
                                      nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(),
                        static_cast<int>(utf8.size()), w.data(), n);
    return w;
}

#endif  // _WIN32

}  // namespace

// ---- PluginManager::Impl ---------------------------------------------------

struct PluginManager::Impl {
    ScriptContext* ctx = nullptr;
    // deque of heap Plugins: PluginHost addresses are baked into
    // api.user and ScriptContext hook lambdas — they must stay stable
    // for the plugin's whole lifetime (no vector reallocation, no moves).
    std::deque<std::unique_ptr<Plugin>> plugins;
    uint64_t nextPluginId = 1;

    Plugin* find(uint64_t id) {
        for (auto& up : plugins)
            if (up->id == id) return up.get();
        return nullptr;
    }

    // Detach everything a plugin registered with the context, without
    // calling into the DLL. Called before deinit/FreeLibrary.
    void detachPlugin(Plugin& p) {
        for (const PluginHost::Hook& hk : p.host.hooks) {
            if (p.host.ctx) p.host.ctx->unregisterHook(hk.ctxHookId);
        }
        p.host.hooks.clear();
        p.host.passes.clear();
    }
};

// ---- PluginManager -----------------------------------------------------------

PluginManager::PluginManager() : impl_(std::make_unique<Impl>()) {}
PluginManager::~PluginManager() { (void)unloadAll(); }

void PluginManager::bind(ScriptContext* ctx) { impl_->ctx = ctx; }
ScriptContext* PluginManager::context() const { return impl_->ctx; }

size_t PluginManager::size() const { return impl_->plugins.size(); }

Result<uint64_t> PluginManager::load(const std::string& path) {
#if defined(_WIN32)
    if (path.empty()) {
        return Result<uint64_t>::failure("empty plugin path");
    }
    const std::wstring wpath = toWide(path);
    if (wpath.empty()) {
        return Result<uint64_t>::failure("plugin path is not valid UTF-8");
    }
    HMODULE mod = LoadLibraryW(wpath.c_str());
    if (!mod) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "%lu",
                      static_cast<unsigned long>(GetLastError()));
        return Result<uint64_t>::failure(
            "LoadLibrary failed (error " + std::string(buf) + "): " + path);
    }
    auto getDesc = reinterpret_cast<dc_plugin_get_desc_fn>(
        GetProcAddress(mod, DC_PLUGIN_GET_DESC_SYM));
    auto init = reinterpret_cast<dc_plugin_init_fn>(
        GetProcAddress(mod, DC_PLUGIN_INIT_SYM));
    auto deinit = reinterpret_cast<dc_plugin_deinit_fn>(
        GetProcAddress(mod, DC_PLUGIN_DEINIT_SYM));  // optional
    if (!getDesc || !init) {
        FreeLibrary(mod);
        return Result<uint64_t>::failure(
            "missing plugin entry points (need " DC_PLUGIN_GET_DESC_SYM
            " and " DC_PLUGIN_INIT_SYM "): " + path);
    }

    auto p = std::make_unique<Plugin>();
    p->id = impl_->nextPluginId++;
    p->path = path;
    p->module = mod;
    p->init = init;
    p->deinit = deinit;

    const dc_plugin_desc* desc = getDesc();
    if (!desc) {
        FreeLibrary(mod);
        return Result<uint64_t>::failure(
            "dc_plugin_get_desc returned null: " + path);
    }
    if (desc->abi_version != DC_PLUGIN_ABI_VERSION) {
        FreeLibrary(mod);
        return Result<uint64_t>::failure(
            "plugin ABI version mismatch (plugin=" +
            std::to_string(desc->abi_version) + " host=" +
            std::to_string(DC_PLUGIN_ABI_VERSION) + "): " + path);
    }
    if (desc->api_version == 0 ||
        desc->api_version > DC_PLUGIN_API_VERSION) {
        FreeLibrary(mod);
        return Result<uint64_t>::failure(
            "plugin API version " + std::to_string(desc->api_version) +
            " incompatible with host " + std::to_string(DC_PLUGIN_API_VERSION) +
            ": " + path);
    }
    p->desc = *desc;
    p->descName = desc->name ? desc->name : "(unnamed)";
    p->descVersion = desc->version ? desc->version : "";

    // Host state before init so callbacks can register during init. The
    // Plugin is heap-allocated: &p->host stays valid for the plugin's
    // whole lifetime (api.user and hook lambdas capture it).
    p->host.mgr = this;
    p->host.ctx = impl_->ctx;
    p->host.pluginId = p->id;
    p->host.pluginName = p->descName;
    // Version negotiation: the plugin declared the highest API it
    // understands; serve min(that, host max). A v1 plugin sees
    // api.version == 1 and only the v1 prefix of the table is meaningful
    // to it (the appended v2 fields are simply never dereferenced).
    const uint32_t servedApi =
        desc->api_version < DC_HOST_API_VERSION ? desc->api_version
                                                : DC_HOST_API_VERSION;
    fillHostApi(p->host.api, p->host, servedApi);

    const int32_t rc = p->init(&p->host.api);
    if (rc != DC_PLUGIN_OK) {
        impl_->detachPlugin(*p);
        FreeLibrary(mod);
        return Result<uint64_t>::failure(
            "dc_plugin_init failed (rc=" + std::to_string(rc) + "): " + path);
    }

    const uint64_t id = p->id;
    impl_->plugins.push_back(std::move(p));
    return Result<uint64_t>::success(id);
#else
    (void)path;
    return Result<uint64_t>::failure(
        "plugin loading is not supported on this platform");
#endif
}

Result<void> PluginManager::unload(uint64_t pluginId) {
#if defined(_WIN32)
    Plugin* p = impl_->find(pluginId);
    if (!p) {
        return Result<void>::failure("no such plugin id " +
                                     std::to_string(pluginId));
    }
    // Detach FIRST: after this no host callback can reach the plugin.
    impl_->detachPlugin(*p);
    if (p->deinit) p->deinit();
    FreeLibrary(p->module);
    for (auto it = impl_->plugins.begin(); it != impl_->plugins.end(); ++it) {
        if ((*it)->id == pluginId) {
            impl_->plugins.erase(it);
            break;
        }
    }
    return Result<void>::success();
#else
    (void)pluginId;
    return Result<void>::failure(
        "plugin loading is not supported on this platform");
#endif
}

Result<void> PluginManager::unloadAll() {
#if defined(_WIN32)
    while (!impl_->plugins.empty()) {
        auto r = unload(impl_->plugins.back()->id);
        if (!r) return r;
    }
    return Result<void>::success();
#else
    return Result<void>::success();
#endif
}

bool PluginManager::stat(uint64_t pluginId, const char* name,
                         uint64_t& value) const {
    if (!name) return false;
    for (const auto& up : impl_->plugins) {
        const Plugin& p = *up;
        if (p.id != pluginId) continue;
        auto it = p.host.stats.find(name);
        if (it == p.host.stats.end()) return false;
        value = it->second;
        return true;
    }
    return false;
}

void PluginManager::runPasses(const dc_ir_view& view) {
    for (auto& up : impl_->plugins) {
        Plugin& p = *up;
        for (const PluginHost::Pass& pass : p.host.passes) {
            try {
                pass.fn(&p.host.api, pass.user, &view);
            } catch (...) {
                // Plugin code must never take down the host.
            }
        }
    }
}

}  // namespace dc
