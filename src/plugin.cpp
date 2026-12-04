// PluginManager implementation (Phase 7 plugin SDK v1+v5) — see
// include/dc/plugin.hpp for the ABI contract, version negotiation, and
// capability/mutation notes.
//
// Windows: LoadLibraryW/GetProcAddress/FreeLibrary. POSIX: dlopen/
// dlsym/dlclose (librt/dl is folded into libc on modern glibc). The C
// ABI means the plugin may be built with any CRT — all cross-boundary
// allocation that must outlive a call goes through host->alloc/
// host->free (host CRT).

#include "dc/plugin.hpp"

#include "dc/arch.hpp"
#include "dc/arch_backend.hpp"
#include "dc/script.hpp"

#include <algorithm>
#include <cstddef>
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
#else
#include <dlfcn.h>
#endif

namespace dc {
namespace {

// Opaque shared-object handle: HMODULE on Windows, dlopen handle
// (void*) on POSIX. pluginOpenModule/pluginModuleSym/pluginCloseModule
// below wrap the platform loader so PluginManager::load/unload share
// one code path.
#if defined(_WIN32)
using PluginModule = HMODULE;
#else
using PluginModule = void*;
#endif

struct PluginHost;
class PluginArchBackend;  // defined below; tombstoned on unload (see note)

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
    // v5 per-function transform hook (API v5): runs inside runPasses
    // after all passes; returned text is collected as an emit
    // annotation (see PluginManager::emitAnnotations).
    struct Transform {
        uint64_t id = 0;
        std::string name;
        dc_transform_fn fn = nullptr;
        void* user = nullptr;
    };
    std::vector<Pass> passes;
    std::vector<Hook> hooks;
    std::vector<Transform> transforms;
    uint64_t nextLocalId = 1;

    // Plugin arch backends registered through register_arch_backend_v2.
    // The IArchBackend registry (dc::registerArchBackend) has NO
    // unregister, so these adapter objects are deliberately leaked and
    // tombstoned on unload: PluginArchBackend::kill() flips `alive` and
    // every method then fails cleanly instead of calling into the
    // unloaded DLL. The slot stays claimed until another backend
    // registers the same arch_id (last-wins).
    std::vector<PluginArchBackend*> archBackends;

    // Named stats set via dc_host_api::set_stat.
    std::unordered_map<std::string, uint64_t> stats;
};

struct Plugin {
    uint64_t id = 0;
    std::string path;
    dc_plugin_desc desc{};
    std::string descName;           // owned copy (desc.name is plugin mem)
    std::string descVersion;
    PluginModule module = nullptr;
    dc_plugin_init_fn init = nullptr;
    dc_plugin_deinit_fn deinit = nullptr;  // may be null
    PluginHost host;
};

uint64_t makeLocalId(PluginHost& h) { return h.nextLocalId++; }

// ---- plugin arch backend adapter (API v3) ---------------------------------
//
// Bridges dc_arch_backend_v2's flat C descriptors into dc::IArchBackend.
// The dc::Insn carrier is RV32-shaped but every field is a plain integer,
// so a plugin backend's dc_plugin_insn packs into it losslessly:
//   pc->pc, opcode->funct3, aux->funct7, rd/rs1/rs2 direct,
//   imm (int64) split across imm (low 32) and word (high 32 — repurposed;
//   a plugin backend's Insn is opaque, raw bytes live in
//   DecodedInsn::bytes), length->length, id=InsnId::Invalid marker.
// formatInsn/lift only ever see this packed Insn, so unpack is exact.

namespace {

constexpr uint32_t kPluginArchIdMin = 7;    // 0/1=RV32/RV64 hardwired,
constexpr uint32_t kPluginArchIdMax = 15;   // 3/5=x64/arm64, 2/4/6 rsvd
constexpr uint32_t kPluginMaxInsnBytes = 64;
constexpr uint32_t kPluginLiftUnknownSyscall = 0xFFFFFFF0u;

Insn packPluginInsn(const dc_plugin_insn& p) {
    Insn in;
    in.pc = p.pc;
    in.id = InsnId::Invalid;  // marker: not a RISC-V insn id
    in.rd = p.rd;
    in.rs1 = p.rs1;
    in.rs2 = p.rs2;
    in.funct3 = p.opcode;
    in.funct7 = p.aux;
    in.imm = static_cast<int32_t>(static_cast<uint32_t>(p.imm));
    in.word = static_cast<uint32_t>(
        static_cast<uint64_t>(p.imm) >> 32);  // imm high bits
    in.length = p.length;
    return in;
}

dc_plugin_insn unpackPluginInsn(const Insn& in) {
    dc_plugin_insn p{};
    p.version = DC_PLUGIN_INSN_VERSION;
    p.pc = in.pc;
    p.opcode = in.funct3;
    p.rd = in.rd;
    p.rs1 = in.rs1;
    p.rs2 = in.rs2;
    p.aux = in.funct7;
    p.imm = static_cast<int64_t>(
        (static_cast<uint64_t>(static_cast<uint32_t>(in.word)) << 32) |
        static_cast<uint64_t>(static_cast<uint32_t>(in.imm)));
    p.length = in.length;
    return p;
}

void fillPluginInsnRaw(dc_plugin_insn& p, const uint8_t* raw, size_t n) {
    const size_t c = n < DC_PLUGIN_INSN_RAW ? n : DC_PLUGIN_INSN_RAW;
    if (c) std::memcpy(p.raw, raw, c);
}

BinOp pluginBinOp(uint32_t op) {
    switch (static_cast<dc_plugin_binop>(op)) {
        case DC_BINOP_ADD: return BinOp::Add;
        case DC_BINOP_SUB: return BinOp::Sub;
        case DC_BINOP_MUL: return BinOp::Mul;
        case DC_BINOP_AND: return BinOp::And;
        case DC_BINOP_OR:  return BinOp::Or;
        case DC_BINOP_XOR: return BinOp::Xor;
        case DC_BINOP_SHL: return BinOp::Shl;
        case DC_BINOP_SHR: return BinOp::Shr;
        case DC_BINOP_SAR: return BinOp::Sar;
        case DC_BINOP_EQ:  return BinOp::Eq;
        case DC_BINOP_NE:  return BinOp::Ne;
        case DC_BINOP_LT:  return BinOp::Lt;
        case DC_BINOP_LE:  return BinOp::Le;
        case DC_BINOP_GT:  return BinOp::Gt;
        case DC_BINOP_GE:  return BinOp::Ge;
        case DC_BINOP_LTU: return BinOp::LtU;
        case DC_BINOP_LEU: return BinOp::LeU;
        case DC_BINOP_GTU: return BinOp::GtU;
        case DC_BINOP_GEU: return BinOp::GeU;
        default:           return BinOp::Add;  // unreachable (pre-checked)
    }
}

bool pluginBinOpKnown(uint32_t op) {
    return op <= static_cast<uint32_t>(DC_BINOP_GEU);
}

}  // namespace

class PluginArchBackend final : public IArchBackend {
public:
    PluginArchBackend(const dc_arch_backend_v2& desc, dc_host_api& api)
        : desc_(desc), api_(&api) {
        buildArchInfo();
        maxBytes_ = desc_.max_insn_bytes;
        minBytes_ = desc_.min_insn_bytes ? desc_.min_insn_bytes : 1;
        if (minBytes_ > maxBytes_) minBytes_ = maxBytes_;
    }

    void kill() { alive_ = false; }

    ArchId archId() const override {
        return static_cast<ArchId>(desc_.arch_id);
    }
    const ArchInfo& archInfo() const override { return info_; }
    size_t maxInsnBytes() const override { return maxBytes_; }
    size_t minInsnBytes() const override { return minBytes_; }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override {
        if (!alive_) {
            return Result<DecodedInsn>::failure(
                "plugin arch backend unloaded");
        }
        if (!desc_.decode) {
            return Result<DecodedInsn>::failure(
                "plugin backend has no decode callback");
        }
        dc_plugin_insn pin{};
        int32_t rc = DC_PLUGIN_ERR_GENERIC;
        try {
            rc = desc_.decode(api_, desc_.user, pc, bytes.data(),
                              static_cast<uint32_t>(bytes.size()), &pin);
        } catch (...) {
            return Result<DecodedInsn>::failure(
                "plugin decode callback threw");
        }
        if (rc != DC_PLUGIN_OK) {
            return Result<DecodedInsn>::failure(
                "plugin decode failed rc=" + std::to_string(rc));
        }
        if (pin.length == 0 || pin.length > bytes.size() ||
            pin.length > maxBytes_) {
            return Result<DecodedInsn>::failure(
                "plugin decode returned bad length " +
                std::to_string(pin.length));
        }
        DecodedInsn out;
        out.insn = packPluginInsn(pin);
        out.bytes.assign(bytes.begin(),
                         bytes.begin() + static_cast<std::ptrdiff_t>(
                                               pin.length));
        return Result<DecodedInsn>::success(std::move(out));
    }

    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* /*symResolver*/)
        const override {
        return formatPin(unpackPluginInsn(insn));
    }

    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* /*symResolver*/)
        const override {
        dc_plugin_insn pin = unpackPluginInsn(decoded.insn);
        fillPluginInsnRaw(pin, decoded.bytes.data(), decoded.bytes.size());
        return formatPin(pin);
    }

    LiftedInsn lift(const Insn& insn) const override {
        return liftPin(unpackPluginInsn(insn));
    }

    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override {
        dc_plugin_insn pin = unpackPluginInsn(decoded.insn);
        fillPluginInsnRaw(pin, decoded.bytes.data(), decoded.bytes.size());
        return liftPin(pin);
    }

private:
    const dc_arch_backend_v2 desc_;
    dc_host_api* api_ = nullptr;
    ArchInfo info_;
    size_t maxBytes_ = 4;
    size_t minBytes_ = 2;
    bool alive_ = true;

    void buildArchInfo() {
        info_.id = archId();
        info_.name = desc_.name ? desc_.name : "dc-plugin";
        const dc_plugin_arch* a = desc_.arch;
        if (!a || a->version != DC_PLUGIN_ARCH_VERSION) {
            info_.addrBits = 64;  // safe default: maskAddr pass-through
            return;
        }
        info_.addrBits = static_cast<uint8_t>(
            a->addr_bits ? a->addr_bits : 64);
        // The arch descriptor's name is the arch tag ("toy-isa"); the
        // backend record's name is the adapter's display name.
        if (a->name[0]) {
            // Fixed buffer may lack a NUL — bound the scan.
            size_t nl = 0;
            while (nl < DC_PLUGIN_NAME_LEN && a->name[nl]) ++nl;
            info_.name.assign(a->name, nl);
        }

        RegisterFile& rf = info_.regs;
        const uint32_t n =
            a->reg_count > DC_PLUGIN_MAX_REGS ? DC_PLUGIN_MAX_REGS
                                              : a->reg_count;
        for (uint32_t i = 0; i < n; ++i) {
            const dc_plugin_reg& r = a->regs[i];
            RegisterInfo ri;
            ri.id = r.id;
            ri.isFp = r.is_fp != 0;
            size_t nl = 0;
            while (nl < sizeof r.name && r.name[nl]) ++nl;
            ri.name.assign(r.name, nl);
            rf.entries.push_back(std::move(ri));
        }
        std::sort(rf.entries.begin(), rf.entries.end(),
                  [](const RegisterInfo& x, const RegisterInfo& y) {
                      return x.id < y.id;
                  });

        CallingConv& c = info_.conv;
        auto copyRegs = [](const uint32_t* src, uint32_t count,
                           uint32_t cap, std::vector<uint32_t>& dst) {
            const uint32_t m = count > cap ? cap : count;
            dst.assign(src, src + m);
        };
        copyRegs(a->int_arg_regs, a->int_arg_count,
                 DC_PLUGIN_MAX_ARG_REGS, c.intArgRegs);
        copyRegs(a->fp_arg_regs, a->fp_arg_count,
                 DC_PLUGIN_MAX_ARG_REGS, c.fpArgRegs);
        c.retReg = a->ret_reg;
        c.fpRetReg = a->fp_ret_reg;
        c.stackPointer = a->stack_pointer;
        c.framePointer = a->frame_pointer;
        c.linkRegister = a->link_register;
        c.zeroReg = a->zero_reg;
        c.intRegCount = a->int_reg_count;
        c.fpRegCount = a->fp_reg_count;
        c.variadic = a->variadic != 0;
        auto fillSet = [](const uint32_t* src, uint32_t count,
                          uint32_t cap,
                          std::unordered_set<uint32_t>& dst) {
            const uint32_t m = count > cap ? cap : count;
            dst.clear();
            for (uint32_t i = 0; i < m; ++i) dst.insert(src[i]);
        };
        fillSet(a->caller_saved, a->caller_saved_count,
                DC_PLUGIN_MAX_SAVED_REGS, c.callerSaved);
        fillSet(a->callee_saved, a->callee_saved_count,
                DC_PLUGIN_MAX_SAVED_REGS, c.calleeSaved);
        const uint32_t sc = a->scratch_count > DC_PLUGIN_MAX_SAVED_REGS
                                ? DC_PLUGIN_MAX_SAVED_REGS
                                : a->scratch_count;
        c.scratchRegs.assign(a->scratch_regs, a->scratch_regs + sc);
    }

    std::string formatPin(const dc_plugin_insn& pin) const {
        if (alive_ && desc_.format) {
            char buf[256];
            buf[0] = '\0';
            int32_t rc = DC_PLUGIN_ERR_GENERIC;
            try {
                rc = desc_.format(api_, desc_.user, &pin, buf,
                                  sizeof buf);
            } catch (...) {
                return "<plugin format threw>";
            }
            if (rc == DC_PLUGIN_OK && buf[0]) return buf;
        }
        // Fallback (no format callback, dead backend, or plugin error):
        // still useful for debugging, never crashes.
        char tmp[96];
        std::snprintf(tmp, sizeof tmp, "dc-plugin-insn op=%u pc=0x%llx",
                      static_cast<unsigned>(pin.opcode),
                      static_cast<unsigned long long>(pin.pc));
        return tmp;
    }

    LiftedInsn liftPin(const dc_plugin_insn& pin) const {
        LiftedInsn out;
        dc_plugin_lift pl{};
        // No lift callback (or dead backend) -> documented NOP+Fall.
        // A lift callback that FAILS -> unknown kind -> opaque syscall
        // marker below, so a broken plugin cannot silently drop insns.
        uint32_t kind = static_cast<uint32_t>(DC_PLIFT_NOP);
        if (alive_ && desc_.lift) {
            bool ok = false;
            try {
                ok = desc_.lift(api_, desc_.user, &pin, &pl) ==
                         DC_PLUGIN_OK &&
                     pl.version == DC_PLUGIN_LIFT_VERSION;
            } catch (...) {
                ok = false;
            }
            kind = ok ? pl.kind : UINT32_MAX;
        }
        switch (static_cast<dc_plugin_lift_kind>(kind)) {
            case DC_PLIFT_NOP:
            case DC_PLIFT_JUMP:      // terminator-only kinds: no stmts
            case DC_PLIFT_RETURN:
                break;
            case DC_PLIFT_ASSIGN_IMM: {
                Stmt s = Stmt::makeAssign(pl.dst, Expr::makeImm(pl.imm));
                s.insnAddr = pin.pc;
                out.stmts.push_back(std::move(s));
                break;
            }
            case DC_PLIFT_ASSIGN_REG: {
                Stmt s =
                    Stmt::makeAssign(pl.dst, Expr::makeReg(pl.src1));
                s.insnAddr = pin.pc;
                out.stmts.push_back(std::move(s));
                break;
            }
            case DC_PLIFT_BINOP:
                if (pluginBinOpKnown(pl.binop)) {
                    const ExprPtr rhs =
                        (pl.flags & DC_PLIFT_BINOP_REG_SRC2)
                            ? Expr::makeReg(pl.src2)
                            : Expr::makeImm(pl.imm);
                    Stmt s = Stmt::makeAssign(
                        pl.dst,
                        Expr::makeBin(pluginBinOp(pl.binop),
                                      Expr::makeReg(pl.src1), rhs));
                    s.insnAddr = pin.pc;
                    out.stmts.push_back(std::move(s));
                    break;
                }
                [[fallthrough]];
            case DC_PLIFT_OPAQUE: {
                Stmt s = Stmt::makeAssign(pl.dst, Expr::makeOpaque());
                s.insnAddr = pin.pc;
                out.stmts.push_back(std::move(s));
                break;
            }
            default: {
                // Unknown lift kind or failed callback: an opaque
                // side-effect marker beats silently dropping the insn.
                Stmt s =
                    Stmt::makeSyscall(kPluginLiftUnknownSyscall);
                s.insnAddr = pin.pc;
                out.stmts.push_back(std::move(s));
                break;
            }
        }

        Terminator& t = out.term;
        t.insnAddr = pin.pc;
        switch (static_cast<dc_plugin_lift_kind>(kind)) {
            case DC_PLIFT_JUMP:
                t.kind = TermKind::Jump;
                t.target = maskAddr(pl.target, info_.addrBits);
                break;
            case DC_PLIFT_RETURN:
                t.kind = TermKind::Return;
                t.retIsFp = false;
                switch (pl.ret_sel) {
                    case DC_PLIFT_RET_IMM:
                        t.retVal = Expr::makeImm(pl.imm);
                        break;
                    case DC_PLIFT_RET_REG:
                        t.retVal = Expr::makeReg(pl.src1);
                        break;
                    default:
                        t.retVal = nullptr;
                        break;
                }
                break;
            default:
                t.kind = TermKind::Fall;
                break;
        }
        return out;
    }
};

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
    // v1 descriptor has no callbacks — the v3 bridge is
    // register_arch_backend_v2 below. Keep rejecting the v1 entry point.
    return DC_PLUGIN_ERR_UNSUPPORTED;
}

int32_t hostRegisterArchBackendV2(void* user,
                                  const dc_arch_backend_v2* be) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !be) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (be->version != DC_ARCH_BACKEND_V2_VERSION) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    if (!be->decode) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (be->arch_id < kPluginArchIdMin || be->arch_id > kPluginArchIdMax) {
        // 0/1 are hardwired RV32/RV64 in backendFor()'s switch (the
        // registry is never consulted for them); 3/5 are claimed by
        // dc_x86/dc_arm self-registration; 2/4/6 are reserved.
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    if (be->max_insn_bytes == 0 ||
        be->max_insn_bytes > kPluginMaxInsnBytes) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    const uint32_t minB = be->min_insn_bytes ? be->min_insn_bytes : 1;
    if (minB > be->max_insn_bytes) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (be->arch && be->arch->version != DC_PLUGIN_ARCH_VERSION) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    // The adapter is intentionally leaked: dc::registerArchBackend has
    // no unregister, so the object must outlive the plugin DLL. On
    // unload detachPlugin() tombstones it (alive_=false -> every method
    // fails cleanly) until another backend claims the arch_id slot.
    auto* backend = new PluginArchBackend(*be, h->api);
    dc::registerArchBackend(static_cast<ArchId>(be->arch_id), *backend);
    h->archBackends.push_back(backend);
    return DC_PLUGIN_OK;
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

// ---- v4 signature query + batch mutations -------------------------------

int32_t hostGetFunctionSignature(void* user, uint64_t addr, char* buf,
                                 uint32_t buflen, uint32_t* out_len) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !out_len) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    // Decimal spelling resolves through the address path in
    // Impl::resolve, which also maps interior addresses to the
    // containing function — same convention as hostSetType.
    auto sig = h->ctx->signatureOf(std::to_string(addr));
    if (!sig) return DC_PLUGIN_ERR_GENERIC;
    if (!sig->has_value()) {
        // No recorded override: the emitter will infer the signature.
        *out_len = 0;
        if (buf && buflen) buf[0] = '\0';
        return DC_PLUGIN_ERR_NOT_FOUND;
    }
    const std::string& s = **sig;
    *out_len = static_cast<uint32_t>(s.size());
    if (buf && buflen) {
        const size_t n = s.size() < buflen ? s.size()
                                           : static_cast<size_t>(buflen) - 1;
        std::memcpy(buf, s.data(), n);
        buf[n] = '\0';
    }
    return DC_PLUGIN_OK;
}

int32_t hostApplyMutations(void* user, const dc_plugin_mutation* muts,
                           uint64_t count, int32_t* results) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (count != 0 && !muts) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    if (count > 4096) count = 4096;  // sanity cap on a single batch
    for (uint64_t i = 0; i < count; ++i) {
        const dc_plugin_mutation& m = muts[i];
        int32_t rc = DC_PLUGIN_ERR_BAD_ARGUMENT;
        const bool textOk = m.text != nullptr;
        switch (m.kind) {
            case DC_PL_MUT_COMMENT:
                // aux carries the DC_COMMENT_* kind selector.
                rc = textOk
                         ? hostAddComment(user, m.addr, m.aux, m.text)
                         : DC_PLUGIN_ERR_BAD_ARGUMENT;
                break;
            case DC_PL_MUT_RENAME:
                rc = textOk
                         ? hostRenameFunction(user, m.addr, m.text)
                         : DC_PLUGIN_ERR_BAD_ARGUMENT;
                break;
            case DC_PL_MUT_SET_TYPE:
                rc = textOk ? hostSetType(user, m.addr, m.text)
                            : DC_PLUGIN_ERR_BAD_ARGUMENT;
                break;
            default:
                rc = DC_PLUGIN_ERR_BAD_ARGUMENT;
                break;
        }
        // A stale/foreign struct version is rejected up front: the
        // fields we read may not mean what the plugin intended.
        if (m.version != DC_PLUGIN_MUTATION_VERSION)
            rc = DC_PLUGIN_ERR_BAD_ARGUMENT;
        if (results) results[i] = rc;
    }
    return DC_PLUGIN_OK;
}

// ---- v5 transform registration + comment queries -------------------------

uint64_t hostRegisterTransform(void* user, const char* name,
                               dc_transform_fn fn, void* transform_user) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !name || !fn) return 0;
    PluginHost::Transform t;
    t.id = makeLocalId(*h);
    t.name = name;
    t.fn = fn;
    t.user = transform_user;
    h->transforms.push_back(std::move(t));
    return h->transforms.back().id;
}

int32_t hostUnregisterTransform(void* user, uint64_t id) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    for (auto it = h->transforms.begin(); it != h->transforms.end(); ++it) {
        if (it->id == id) {
            h->transforms.erase(it);
            return DC_PLUGIN_OK;
        }
    }
    return DC_PLUGIN_ERR_NOT_FOUND;
}

// Fetches the comment rows at `addr` once; returns nullptr (with *err
// set) on db/query failure. Callers must not hold the result across
// other db calls.
std::unique_ptr<std::vector<Comment>> hostCommentsAt(ScriptContext* ctx,
                                                     uint64_t addr,
                                                     int32_t& err) {
    err = DC_PLUGIN_OK;
    if (!ctx || !ctx->db()) {
        err = DC_PLUGIN_ERR_UNSUPPORTED;
        return nullptr;
    }
    auto rows = ctx->db()->commentsAt(static_cast<Addr>(addr));
    if (!rows) {
        err = DC_PLUGIN_ERR_GENERIC;
        return nullptr;
    }
    return std::make_unique<std::vector<Comment>>(std::move(*rows));
}

int32_t hostGetCommentCount(void* user, uint64_t addr, uint64_t* count) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !count) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    int32_t err = DC_PLUGIN_OK;
    auto rows = hostCommentsAt(h->ctx, addr, err);
    if (!rows) return err;
    *count = rows->size();
    return DC_PLUGIN_OK;
}

int32_t hostGetComment(void* user, uint64_t addr, uint64_t index,
                       uint32_t* kind, char* buf, uint32_t buflen,
                       uint32_t* out_len) {
    PluginHost* h = static_cast<PluginHost*>(user);
    if (!h || !h->ctx || !kind || !out_len) {
        return DC_PLUGIN_ERR_BAD_ARGUMENT;
    }
    int32_t err = DC_PLUGIN_OK;
    auto rows = hostCommentsAt(h->ctx, addr, err);
    if (!rows) return err;
    if (index >= rows->size()) {
        *out_len = 0;
        if (buf && buflen) buf[0] = '\0';
        return DC_PLUGIN_ERR_NOT_FOUND;
    }
    const Comment& c = (*rows)[index];
    *kind = c.kind;
    const std::string& s = c.text;
    *out_len = static_cast<uint32_t>(s.size());
    if (buf && buflen) {
        const size_t n = s.size() < buflen ? s.size()
                                           : static_cast<size_t>(buflen) - 1;
        std::memcpy(buf, s.data(), n);
        buf[n] = '\0';
    }
    return DC_PLUGIN_OK;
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
    api.register_arch_backend_v2 = hostRegisterArchBackendV2;
    api.get_function_signature = hostGetFunctionSignature;
    api.apply_mutations = hostApplyMutations;
    api.register_transform = hostRegisterTransform;
    api.unregister_transform = hostUnregisterTransform;
    api.get_comment_count = hostGetCommentCount;
    api.get_comment = hostGetComment;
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

PluginModule pluginOpenModule(const std::string& path, std::string& err) {
    const std::wstring wpath = toWide(path);
    if (wpath.empty()) {
        err = "plugin path is not valid UTF-8";
        return nullptr;
    }
    HMODULE mod = LoadLibraryW(wpath.c_str());
    if (!mod) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "%lu",
                      static_cast<unsigned long>(GetLastError()));
        err = "LoadLibrary failed (error " + std::string(buf) + ")";
    }
    return mod;
}

void* pluginModuleSym(PluginModule m, const char* name) {
    return reinterpret_cast<void*>(GetProcAddress(m, name));
}

void pluginCloseModule(PluginModule m) { FreeLibrary(m); }

#else  // POSIX dlopen

PluginModule pluginOpenModule(const std::string& path, std::string& err) {
    // RTLD_LOCAL: plugin symbols must not interpose on the host's.
    void* h = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char* e = dlerror();
        err = std::string("dlopen failed: ") + (e ? e : "unknown error");
    }
    return h;
}

void* pluginModuleSym(PluginModule m, const char* name) {
    return dlsym(m, name);
}

void pluginCloseModule(PluginModule m) {
    if (m) dlclose(m);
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
    // v5 emit annotations collected by transform hooks during the most
    // recent runPasses() call, keyed by function address. Cleared at
    // the start of every runPasses() — it reflects only the last
    // function processed (see plugin.hpp "v5 additions").
    std::unordered_map<uint64_t, std::vector<PluginEmitAnnotation>>
        annotations;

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
        p.host.transforms.clear();
        // Tombstone arch backends: the IArchBackend registry has no
        // unregister, so the (leaked) adapter stays reachable through
        // backendFor() but must never call into the unloaded DLL.
        for (PluginArchBackend* be : p.host.archBackends) be->kill();
        p.host.archBackends.clear();
    }
};

// ---- PluginManager -----------------------------------------------------------

PluginManager::PluginManager() : impl_(std::make_unique<Impl>()) {}
PluginManager::~PluginManager() { (void)unloadAll(); }

void PluginManager::bind(ScriptContext* ctx) {
    impl_->ctx = ctx;
    // Propagate to already-loaded plugins: PluginHost::ctx is captured
    // at load() time, so a manager bound (or re-bound) after load would
    // otherwise leave every host service dead for those plugins. Note
    // hook subscriptions attempted while unbound were already rejected
    // inside dc_plugin_init (subscribe_hook returned 0) and are NOT
    // retried — late binding revives queries/mutations/passes only.
    for (auto& up : impl_->plugins) up->host.ctx = ctx;
}
ScriptContext* PluginManager::context() const { return impl_->ctx; }

size_t PluginManager::size() const { return impl_->plugins.size(); }

Result<uint64_t> PluginManager::load(const std::string& path) {
    if (path.empty()) {
        return Result<uint64_t>::failure("empty plugin path");
    }
    std::string openErr;
    PluginModule mod = pluginOpenModule(path, openErr);
    if (!mod) {
        return Result<uint64_t>::failure(openErr + ": " + path);
    }
    auto getDesc = reinterpret_cast<dc_plugin_get_desc_fn>(
        pluginModuleSym(mod, DC_PLUGIN_GET_DESC_SYM));
    auto init = reinterpret_cast<dc_plugin_init_fn>(
        pluginModuleSym(mod, DC_PLUGIN_INIT_SYM));
    auto deinit = reinterpret_cast<dc_plugin_deinit_fn>(
        pluginModuleSym(mod, DC_PLUGIN_DEINIT_SYM));  // optional
    if (!getDesc || !init) {
        pluginCloseModule(mod);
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
        pluginCloseModule(mod);
        return Result<uint64_t>::failure(
            "dc_plugin_get_desc returned null: " + path);
    }
    if (desc->abi_version != DC_PLUGIN_ABI_VERSION) {
        pluginCloseModule(mod);
        return Result<uint64_t>::failure(
            "plugin ABI version mismatch (plugin=" +
            std::to_string(desc->abi_version) + " host=" +
            std::to_string(DC_PLUGIN_ABI_VERSION) + "): " + path);
    }
    if (desc->api_version == 0 ||
        desc->api_version > DC_PLUGIN_API_VERSION) {
        pluginCloseModule(mod);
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
        pluginCloseModule(mod);
        return Result<uint64_t>::failure(
            "dc_plugin_init failed (rc=" + std::to_string(rc) + "): " + path);
    }

    const uint64_t id = p->id;
    impl_->plugins.push_back(std::move(p));
    return Result<uint64_t>::success(id);
}

Result<void> PluginManager::unload(uint64_t pluginId) {
    Plugin* p = impl_->find(pluginId);
    if (!p) {
        return Result<void>::failure("no such plugin id " +
                                     std::to_string(pluginId));
    }
    // Detach FIRST: after this no host callback can reach the plugin.
    impl_->detachPlugin(*p);
    if (p->deinit) p->deinit();
    pluginCloseModule(p->module);
    for (auto it = impl_->plugins.begin(); it != impl_->plugins.end(); ++it) {
        if ((*it)->id == pluginId) {
            impl_->plugins.erase(it);
            break;
        }
    }
    return Result<void>::success();
}

Result<void> PluginManager::unloadAll() {
    while (!impl_->plugins.empty()) {
        auto r = unload(impl_->plugins.back()->id);
        if (!r) return r;
    }
    return Result<void>::success();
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
    impl_->annotations.clear();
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
    // v5 transform hooks run AFTER every plugin's passes for this
    // function, in plugin-registration order — still on the serialized
    // calling thread (never inside emitProgram's --jobs pool). Each
    // hook may annotate the function; non-empty text is collected for
    // emitAnnotations(). Two-call string protocol: probe for length,
    // then fetch. Plugin errors are skipped, never fatal.
    constexpr uint32_t kMaxAnnotation = 64u * 1024u;
    for (auto& up : impl_->plugins) {
        Plugin& p = *up;
        for (const PluginHost::Transform& t : p.host.transforms) {
            uint32_t needed = 0;
            int32_t rc = DC_PLUGIN_ERR_GENERIC;
            try {
                rc = t.fn(&p.host.api, t.user, &view, nullptr, 0,
                          &needed);
            } catch (...) {
                continue;
            }
            if (rc != DC_PLUGIN_OK || needed == 0 ||
                needed > kMaxAnnotation) {
                continue;
            }
            std::string buf(static_cast<size_t>(needed) + 1, '\0');
            uint32_t written = 0;
            try {
                rc = t.fn(&p.host.api, t.user, &view, buf.data(),
                          static_cast<uint32_t>(buf.size()), &written);
            } catch (...) {
                continue;
            }
            if (rc != DC_PLUGIN_OK) continue;
            // `written` is the FULL length; the buffer holds at most
            // buflen-1 chars + NUL. A misbehaving hook that reports a
            // smaller written than it filled is bounded by the NUL we
            // pre-seeded; clamp defensively anyway.
            size_t n = buf.size() - 1;
            const size_t nul = buf.find('\0');
            if (nul != std::string::npos) n = nul;
            if (written < n) n = written;
            if (n == 0) continue;
            PluginEmitAnnotation ann;
            ann.plugin = p.descName;
            ann.text.assign(buf.data(), n);
            impl_->annotations[view.func_addr].push_back(std::move(ann));
        }
    }
}

std::vector<PluginEmitAnnotation> PluginManager::emitAnnotations(
    uint64_t funcAddr) const {
    const auto it = impl_->annotations.find(funcAddr);
    if (it == impl_->annotations.end()) return {};
    return it->second;
}

}  // namespace dc
