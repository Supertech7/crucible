// PluginManager / C-ABI plugin tests (Phase 7 plugin SDK v1+v5).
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
//   * v5: transform hooks return per-function emit annotations that
//     ScriptContext::decompile renders above the function, and the
//     get_comment_count/get_comment channel reads db comments back.

#include "dc/plugin.hpp"
#include "dc/script.hpp"

// IArchBackend lives in the dc_arch static lib, whose PUBLIC include dir
// is not on this target's include path (dc links dc_arch PRIVATE, so the
// objects are linked but the headers are not propagated). The relative
// include reaches libs/dc_arch/include; its own "dc/..." includes still
// resolve through dc's public include dir.
#include "../libs/dc_arch/include/dc/arch_backend.hpp"

#include <cstdint>
#include <cstdlib>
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

// The sample plugin gates its v4 apply_mutations batch on
// DC_TEST_PLUGIN_V4_BATCH=1 (the metadb CLI test loads the same DLL
// without it and must see only the v2 mutations).
void setPluginV4Batch(bool on) {
#if defined(_WIN32)
    _putenv_s("DC_TEST_PLUGIN_V4_BATCH", on ? "1" : "");
#else
    if (on) {
        setenv("DC_TEST_PLUGIN_V4_BATCH", "1", 1);
    } else {
        unsetenv("DC_TEST_PLUGIN_V4_BATCH");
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

// v3 path: api_version=3 -> the sample plugin registers its toy
// 4-byte-fixed-width arch backend (arch_id 7). The test reaches it
// through backendFor() — the same registry the pipeline's
// viewBackend() consults — and exercises decode/format/lift directly.
// (Full buildFunction() coverage is not reachable here: ProgramView::
// arch comes from the ELF header, which can only produce RV32/RV64, so
// the plugin arch is exercised at the IArchBackend level.) Also covers
// the unload tombstone: after unloadPlugin the leaked adapter must fail
// cleanly instead of calling into the freed DLL.
void testArchBackend(const char* elf, const char* dll) {
    setPluginApi("3");
    auto ctx = ScriptContext::open(elf);
    CHECK(ctx);
    if (!ctx) return;

    auto loaded = ctx->loadPlugin(dll);
    CHECK(loaded);
    if (!loaded) return;
    const uint64_t pid = *loaded;
    CHECK(stat(*ctx, pid, "api_version") == 3);
    CHECK(stat(*ctx, pid, "v2_enabled") == 1);
    CHECK(stat(*ctx, pid, "arch_backend_rc") == 0);
    const uint64_t archId = stat(*ctx, pid, "arch_backend_id");
    CHECK(archId >= 7 && archId <= 15);

    const IArchBackend* be = backendFor(static_cast<ArchId>(archId));
    CHECK(be != nullptr);
    if (!be) return;
    CHECK(be->archId() == static_cast<ArchId>(archId));
    CHECK(be->archInfo().name == "toy-isa");
    CHECK(be->archInfo().addrBits == 32);
    CHECK(be->maxInsnBytes() == 4);
    CHECK(be->minInsnBytes() == 4);
    CHECK(be->registerFile().find(4) != nullptr);   // "r3"
    CHECK(be->callingConventions().intArgRegs.size() == 4);

    // Toy encoding: byte0=opcode, byte1 lo nibble=rd-1, hi nibble=rs1-1,
    // bytes2-3 = signed imm16 (LE).
    const auto enc = [](uint32_t op, uint32_t rd, uint32_t rs1,
                        int32_t imm) {
        return std::vector<uint8_t>{
            static_cast<uint8_t>(op),
            static_cast<uint8_t>(((rs1 - 1) << 4) | (rd - 1)),
            static_cast<uint8_t>(imm & 0xFF),
            static_cast<uint8_t>((imm >> 8) & 0xFF)};
    };

    const uint64_t pc = 0x1000;

    // li r3, 42  (rd id 4 -> "r3")
    {
        auto bytes = enc(0x01, 4, 1, 42);
        auto dec = be->decode(bytes, pc);
        CHECK(dec);
        if (!dec) return;
        CHECK(dec->insn.length == 4);
        CHECK(dec->insn.pc == pc);
        CHECK(dec->bytes.size() == 4);
        CHECK(be->formatDecoded(*dec) == "li r3, 42");
        const LiftedInsn li = be->liftDecoded(*dec);
        CHECK(li.stmts.size() == 1);
        CHECK(li.stmts[0].kind == StmtKind::Assign);
        CHECK(li.stmts[0].dst == 4);
        CHECK(li.stmts[0].value && li.stmts[0].value->kind ==
                                   Expr::Kind::Imm);
        CHECK(li.stmts[0].value->imm == 42);
        CHECK(li.term.kind == TermKind::Fall);
    }

    // add r2, r4, 7  -> dst = Bin(Add, Reg(5), Imm(7))
    // (positive imm: makeBin canonicalizes `x + -c` to `x - c`, so a
    // negative immediate would legitimately surface as BinOp::Sub.)
    {
        auto bytes = enc(0x02, 3, 5, 7);
        auto dec = be->decode(bytes, pc + 4);
        CHECK(dec);
        if (!dec) return;
        CHECK(be->formatInsn(dec->insn) == "add r2, r4, 7");
        const LiftedInsn li = be->lift(dec->insn);
        CHECK(li.stmts.size() == 1);
        CHECK(li.stmts[0].dst == 3);
        CHECK(li.stmts[0].value &&
              li.stmts[0].value->kind == Expr::Kind::Bin);
        CHECK(li.stmts[0].value->binOp == BinOp::Add);
        CHECK(li.stmts[0].value->lhs &&
              li.stmts[0].value->lhs->kind == Expr::Kind::Reg);
        CHECK(li.stmts[0].value->lhs->reg == 5);
        CHECK(li.stmts[0].value->rhs &&
              li.stmts[0].value->rhs->kind == Expr::Kind::Imm);
        CHECK(li.stmts[0].value->rhs->imm == 7);
        CHECK(li.term.kind == TermKind::Fall);
    }

    // jmp +8 at pc -> Jump terminator to pc+8
    {
        auto bytes = enc(0x04, 1, 1, 8);
        auto dec = be->decode(bytes, pc);
        CHECK(dec);
        if (!dec) return;
        CHECK(be->formatDecoded(*dec) == "jmp 0x1008");
        const LiftedInsn li = be->liftDecoded(*dec);
        CHECK(li.stmts.empty());
        CHECK(li.term.kind == TermKind::Jump);
        CHECK(li.term.target == pc + 8);
    }

    // ret -> Return terminator reading r1 (id 2)
    {
        auto bytes = enc(0x05, 1, 1, 0);
        auto dec = be->decode(bytes, pc + 12);
        CHECK(dec);
        if (!dec) return;
        CHECK(be->formatDecoded(*dec) == "ret");
        const LiftedInsn li = be->liftDecoded(*dec);
        CHECK(li.term.kind == TermKind::Return);
        CHECK(li.term.retVal && li.term.retVal->kind == Expr::Kind::Reg);
        CHECK(li.term.retVal->reg == 2);
    }

    // Undecodable opcode -> decode error, no crash.
    {
        auto bytes = enc(0x7F, 1, 1, 0);
        auto dec = be->decode(bytes, pc);
        CHECK(!dec);
    }

    // Callbacks actually ran plugin-side.
    CHECK(stat(*ctx, pid, "be_decode_calls") >= 5);
    CHECK(stat(*ctx, pid, "be_format_calls") >= 4);
    CHECK(stat(*ctx, pid, "be_lift_calls") >= 4);

    // Unload tombstones the backend: backendFor still returns the slot
    // (registry has no unregister) but decode must fail cleanly rather
    // than call into the freed DLL.
    CHECK(ctx->unloadPlugin(pid));
    CHECK(ctx->pluginCount() == 0);
    {
        auto bytes = enc(0x01, 4, 1, 1);
        auto dec = be->decode(bytes, pc);
        CHECK(!dec);
        // format/lift degrade to placeholders, never crash.
        Insn dead;
        dead.pc = pc;
        dead.funct3 = 0x01;
        dead.rd = 4;
        dead.imm = 1;
        dead.length = 4;
        CHECK(be->formatInsn(dead).find("dc-plugin-insn") !=
              std::string::npos);
        const LiftedInsn li = be->lift(dead);
        CHECK(li.term.kind == TermKind::Fall);
    }

    // Re-registering the same arch_id revives the slot (last-wins).
    auto reloaded = ctx->loadPlugin(dll);
    CHECK(reloaded);
    if (reloaded) {
        const IArchBackend* be2 =
            backendFor(static_cast<ArchId>(archId));
        CHECK(be2 != nullptr);
        if (be2) {
            auto bytes = enc(0x00, 1, 1, 0);  // nop
            auto dec = be2->decode(bytes, pc);
            CHECK(dec);
            if (dec) CHECK(be2->formatDecoded(*dec) == "nop");
        }
        CHECK(ctx->unloadPlugin(*reloaded));
    }
}

// v4 path: api_version=4 -> the sample plugin queries
// get_function_signature on every decompile (NOT_FOUND before any
// override exists, OK once set_type lands) and — with the batch env
// gate on — applies a 3-entry apply_mutations batch whose rename must
// reach the session overrides like a single-shot rename_function.
void testV4SignatureAndBatch(const char* elf, const char* dll) {
    setPluginApi("4");
    setPluginV4Batch(true);
    auto ctx = ScriptContext::open(elf);
    CHECK(ctx);
    if (!ctx) return;
    CHECK(ctx->attachDb(":memory:"));
    CHECK(ctx->analyze(0));

    auto loaded = ctx->loadPlugin(dll);
    CHECK(loaded);
    if (!loaded) {
        setPluginV4Batch(false);
        return;
    }
    const uint64_t pid = *loaded;
    CHECK(stat(*ctx, pid, "api_version") == 4);
    CHECK(stat(*ctx, pid, "v4_enabled") == 1);

    auto sum = ctx->findFunction("sum_to");
    auto add = ctx->findFunction("add");
    CHECK(sum);
    CHECK(add);
    if (!sum || !add) {
        setPluginV4Batch(false);
        return;
    }

    // "add" has no signature override: the observer-pass query must
    // return DC_PLUGIN_ERR_NOT_FOUND (emitter will infer).
    const uint64_t nfBefore = statOrZero(*ctx, pid, "sig_query_notfound");
    auto docAdd = ctx->decompile("add");
    CHECK(docAdd);
    CHECK(stat(*ctx, pid, "sig_query_notfound") > nfBefore);

    // sum_to: the mutation pass sets a signature override, queries it
    // back (must see "int32_t"), then the env-gated batch applies
    // comment + rename + set_type and the post-batch query must see
    // "uint32_t".
    const uint64_t okBefore = statOrZero(*ctx, pid, "sig_query_ok");
    const uint64_t batchBefore = statOrZero(*ctx, pid, "batch_calls");
    auto doc = ctx->decompile("sum_to");
    CHECK(doc);
    CHECK(stat(*ctx, pid, "sig_query_ok") > okBefore);
    CHECK(stat(*ctx, pid, "batch_calls") > batchBefore);
    CHECK(stat(*ctx, pid, "batch_ok_count") >= 3);
    CHECK(stat(*ctx, pid, "v4_post_batch_sig_ok") == 1);
    // The batch rename produced a "_sigok" suffix — proof the pre-batch
    // signature query returned the override containing "int32_t".
    CHECK(hasName(ctx->functions(), "sum_to_sigok"));
    CHECK(commentHasText(*ctx, sum->addr, "v4 batch note"));

    CHECK(ctx->unloadPlugin(pid));
    setPluginV4Batch(false);
}

// v5 path: api_version=5 -> the sample plugin registers a transform
// hook that annotates complex functions; ScriptContext::decompile must
// render the annotation as a `/* plugin dc-test-plugin: ... */` line
// above the function. The transform also reads comments back through
// get_comment_count/get_comment — the v2 pass's add_comment lands
// before transforms run, so a db-attached host reports rows > 0. A
// below-threshold function (add) gets no annotation.
void testV5TransformsAndComments(const char* elf, const char* dll) {
    setPluginApi("5");
    auto ctx = ScriptContext::open(elf);
    CHECK(ctx);
    if (!ctx) return;
    CHECK(ctx->attachDb(":memory:"));
    CHECK(ctx->analyze(0));

    auto loaded = ctx->loadPlugin(dll);
    CHECK(loaded);
    if (!loaded) return;
    const uint64_t pid = *loaded;
    CHECK(stat(*ctx, pid, "api_version") == 5);
    CHECK(stat(*ctx, pid, "v5_enabled") == 1);

    auto sum = ctx->findFunction("sum_to");
    auto add = ctx->findFunction("add");
    CHECK(sum);
    CHECK(add);
    if (!sum || !add) {
        CHECK(ctx->unloadPlugin(pid));
        return;
    }

    const uint64_t trBefore = statOrZero(*ctx, pid, "transform_runs");
    const uint64_t annBefore = statOrZero(*ctx, pid, "annotations_sent");
    const uint64_t cqBefore = statOrZero(*ctx, pid, "comment_query_calls");
    const uint64_t rowsBefore = statOrZero(*ctx, pid, "comment_rows_seen");
    const uint64_t fetchBefore = statOrZero(*ctx, pid, "comment_fetches");

    auto doc = ctx->decompile("sum_to");
    CHECK(doc);
    if (doc) {
        CHECK(doc->find("/* plugin dc-test-plugin: v5 emit note:") !=
              std::string::npos);
        // The annotation sits ABOVE the emitted function text.
        const size_t annPos = doc->find("v5 emit note:");
        const size_t fnPos = doc->find("sum_to");
        CHECK(annPos != std::string::npos);
        CHECK(fnPos != std::string::npos);
        if (annPos != std::string::npos && fnPos != std::string::npos) {
            CHECK(annPos < fnPos);
        }
    }
    CHECK(stat(*ctx, pid, "transform_runs") > trBefore);
    CHECK(stat(*ctx, pid, "annotations_sent") > annBefore);
    CHECK(stat(*ctx, pid, "comment_query_calls") > cqBefore);
    // get_comment_count saw the v2 pass's comment rows (passes run
    // before transforms) and get_comment fetched one back.
    CHECK(stat(*ctx, pid, "comment_rows_seen") > rowsBefore);
    CHECK(stat(*ctx, pid, "comment_fetches") > fetchBefore);
    CHECK(stat(*ctx, pid, "comment_query_rc") ==
          static_cast<uint64_t>(DC_PLUGIN_OK));

    // Below-threshold function: transform runs but emits no annotation.
    const uint64_t annMid = stat(*ctx, pid, "annotations_sent");
    auto doc2 = ctx->decompile("add");
    CHECK(doc2);
    if (doc2) {
        CHECK(doc2->find("v5 emit note:") == std::string::npos);
    }
    CHECK(stat(*ctx, pid, "annotations_sent") == annMid);

    // No-db host: the comment query reports UNSUPPORTED (counted via
    // comment_query_rc as the last rc — add had no comments anyway, so
    // check the fresh-context path separately below).
    CHECK(ctx->unloadPlugin(pid));
    CHECK(ctx->pluginCount() == 0);

    // Fresh context WITHOUT a database: transform still annotates, the
    // comment query returns DC_PLUGIN_ERR_UNSUPPORTED.
    {
        auto ctx2 = ScriptContext::open(elf);
        CHECK(ctx2);
        if (!ctx2) return;
        auto l2 = ctx2->loadPlugin(dll);
        CHECK(l2);
        if (!l2) return;
        const uint64_t pid2 = *l2;
        auto doc3 = ctx2->decompile("sum_to");
        CHECK(doc3);
        if (doc3) {
            CHECK(doc3->find("v5 emit note:") != std::string::npos);
        }
        CHECK(stat(*ctx2, pid2, "comment_query_rc") ==
              static_cast<uint64_t>(DC_PLUGIN_ERR_UNSUPPORTED));
        CHECK(ctx2->unloadPlugin(pid2));
    }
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
    testArchBackend(argv[1], argv[2]);
    testV4SignatureAndBatch(argv[1], argv[2]);
    testV5TransformsAndComments(argv[1], argv[2]);
    testUnloadAllOnDestroy(argv[1], argv[2]);
    if (failures == 0) {
        std::cout << "dc_plugin_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_plugin_tests: " << failures << " check(s) failed\n";
    return 1;
}
