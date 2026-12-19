// Sample plugin (dc_test_plugin DLL) for dc_plugin_tests — SDK v1+v5.
// Exercises every live capability: host queries at init, an IR observer
// pass that counts statements, a hook subscriber on all four events,
// set_stat reporting, host->alloc/free — plus, when the host negotiates
// API v2, a mutation pass that annotates complex functions through the
// v2 structured-edit callbacks (add_comment / rename_function).
//
// API negotiation demo: dc_plugin_get_desc reads the env var
// DC_TEST_PLUGIN_API_VERSION ("1".."4", default = host max) so the
// SAME dll can be loaded as a v1/v2/v3/v4 plugin — the host then serves
// dc_host_api.version = min(desc.api_version, host max) and the plugin
// only touches newer callbacks when version permits. (Env lookup is a
// test hook; real plugins would just declare their compiled-in max.)
//
// API v3 demo: when the host negotiates version >= 3 the plugin also
// registers a toy 4-byte-fixed-width arch backend (arch_id 7) through
// register_arch_backend_v2 — decode/format/lift all run plugin-side.
//
// API v4 demo: when the host negotiates version >= 4 the observer pass
// queries get_function_signature for every decompiled function, and the
// mutation pass — after its v2 set_type — queries the signature again
// (must see the override it just wrote), then applies a 3-entry
// apply_mutations batch (comment + rename + set_type). The batch is
// gated on env DC_TEST_PLUGIN_V4_BATCH=1 so the metadb CLI test, which
// loads this same DLL without the env, sees only the v2 mutations it
// expects.
//
// API v5 demo: when the host negotiates version >= 5 the plugin also
// registers a per-function TRANSFORM hook (register_transform) that
// returns an emit annotation for complex functions — the host renders
// it as a `/* plugin dc-test-plugin: ... */` line above the function in
// ScriptContext::decompile() output. The transform also exercises the
// get_comment_count/get_comment read-back channel (the v2 pass's
// add_comment lands before transforms run, so the count is nonzero on
// db-attached hosts; UNSUPPORTED without a db — counted, not fatal).
//
// Toy ISA encoding (one 32-bit little-endian word per insn):
//   bits [7:0]   opcode    bits [11:8]  rd     bits [15:12] rs1
//   bits [31:16] imm16 (signed)
// Opcodes: 0x00 nop, 0x01 li rd,imm, 0x02 add rd,rs1,imm, 0x03 mov
// rd,rs1, 0x04 jmp pc+imm, 0x05 ret. Register ids are 1..16 ("r0".."r15").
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
uint64_t g_typesSet = 0;
uint64_t g_v2Runs = 0;
uint64_t g_lastBlocks = 0;
uint64_t g_backendRc = UINT64_MAX;   // register_arch_backend_v2 rc
uint64_t g_backendId = 0;            // arch_id claimed on success
uint64_t g_decodeCalls = 0;
uint64_t g_formatCalls = 0;
uint64_t g_liftCalls = 0;
// v4 signature query + batch mutation counters.
uint64_t g_sigQueries = 0;
int64_t  g_sigQueryRc = -999;        // last get_function_signature rc
uint64_t g_sigQueryOk = 0;
uint64_t g_sigQueryNotFound = 0;
uint64_t g_batchCalls = 0;
uint64_t g_batchOkCount = 0;
uint64_t g_v4PostBatchSigOk = 0;
// v5 transform + comment-query counters.
uint64_t g_transformRuns = 0;
uint64_t g_annotationsSent = 0;
uint64_t g_commentQueries = 0;
int64_t  g_lastCommentQueryRc = -999;
uint64_t g_commentRowsSeen = 0;
uint64_t g_commentFetches = 0;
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
    g_host->set_stat(g_host->user, "types_set", g_typesSet);
    g_host->set_stat(g_host->user, "v2_pass_runs", g_v2Runs);
    g_host->set_stat(g_host->user, "last_blocks", g_lastBlocks);
    g_host->set_stat(g_host->user, "arch_backend_rc", g_backendRc);
    g_host->set_stat(g_host->user, "arch_backend_id", g_backendId);
    g_host->set_stat(g_host->user, "be_decode_calls", g_decodeCalls);
    g_host->set_stat(g_host->user, "be_format_calls", g_formatCalls);
    g_host->set_stat(g_host->user, "be_lift_calls", g_liftCalls);
    g_host->set_stat(g_host->user, "v4_enabled",
                     g_apiVersion >= 4 ? 1 : 0);
    g_host->set_stat(g_host->user, "sig_query_calls", g_sigQueries);
    g_host->set_stat(g_host->user, "sig_query_rc",
                     static_cast<uint64_t>(g_sigQueryRc));
    g_host->set_stat(g_host->user, "sig_query_ok", g_sigQueryOk);
    g_host->set_stat(g_host->user, "sig_query_notfound",
                     g_sigQueryNotFound);
    g_host->set_stat(g_host->user, "batch_calls", g_batchCalls);
    g_host->set_stat(g_host->user, "batch_ok_count", g_batchOkCount);
    g_host->set_stat(g_host->user, "v4_post_batch_sig_ok",
                     g_v4PostBatchSigOk);
    g_host->set_stat(g_host->user, "v5_enabled",
                     g_apiVersion >= 5 ? 1 : 0);
    g_host->set_stat(g_host->user, "transform_runs", g_transformRuns);
    g_host->set_stat(g_host->user, "annotations_sent", g_annotationsSent);
    g_host->set_stat(g_host->user, "comment_query_calls", g_commentQueries);
    g_host->set_stat(g_host->user, "comment_query_rc",
                     static_cast<uint64_t>(g_lastCommentQueryRc));
    g_host->set_stat(g_host->user, "comment_rows_seen", g_commentRowsSeen);
    g_host->set_stat(g_host->user, "comment_fetches", g_commentFetches);
}

// v4 signature query helper: returns the callback rc and leaves the
// (possibly truncated) signature in `buf`/`len`. Counts every call.
int32_t querySignature(dc_host_api* host, uint64_t addr, char* buf,
                       uint32_t buflen, uint32_t* len) {
    ++g_sigQueries;
    const int32_t rc = host->get_function_signature(host->user, addr, buf,
                                                 buflen, len);
    g_sigQueryRc = rc;
    if (rc == DC_PLUGIN_OK) {
        ++g_sigQueryOk;
    } else if (rc == DC_PLUGIN_ERR_NOT_FOUND) {
        ++g_sigQueryNotFound;
    }
    return rc;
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
    // v4: read-only signature query on every decompiled function. For
    // functions with no recorded override this must return
    // DC_PLUGIN_ERR_NOT_FOUND (emitter will infer).
    if (host->version >= 4 && host->get_function_signature) {
        char sigbuf[128];
        uint32_t siglen = 0;
        querySignature(host, view->func_addr, sigbuf, sizeof sigbuf,
                       &siglen);
    }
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
    // Signature override: exercises the third v2 mutation channel. The
    // grammar mirrors --type/ScriptContext::setType; applied at
    // emission (and, on db-attached hosts, persisted via retype).
    if (host->set_type) {
        const int32_t trc = host->set_type(
            host->user, view->func_addr, "int32_t(int32_t,int32_t)");
        if (trc == DC_PLUGIN_OK) {
            ++g_typesSet;
        } else {
            char msg[128];
            std::snprintf(msg, sizeof msg, "set_type rc=%d", trc);
            host->log(host->user, 2, msg);
        }
    }
    // v4: signature query + batch mutations. The query must now see the
    // override set_type just recorded; the batch (env-gated) applies a
    // comment + rename + set_type in one call and the post-batch query
    // must see the batch's signature.
    if (host->version >= 4 && host->get_function_signature &&
        host->apply_mutations) {
        char sigbuf[192];
        uint32_t siglen = 0;
        const int32_t qrc =
            querySignature(host, view->func_addr, sigbuf,
                           sizeof sigbuf, &siglen);
        const bool sawInt32 = qrc == DC_PLUGIN_OK &&
                              std::strstr(sigbuf, "int32_t") != nullptr;
        const bool v4Batch = [] {
#ifdef _MSC_VER
            char* buf = nullptr;
            size_t len = 0;
            const bool set =
                (_dupenv_s(&buf, &len, "DC_TEST_PLUGIN_V4_BATCH") == 0 && buf);
            std::free(buf);
            return set;
#else
            return std::getenv("DC_TEST_PLUGIN_V4_BATCH") != nullptr;
#endif
        }();
        if (v4Batch) {
            char batchName[160];
            std::snprintf(batchName, sizeof batchName, "%s_%s", nm,
                          sawInt32 ? "sigok" : "sigbad");
            dc_plugin_mutation ops[3] = {};
            ops[0].version = DC_PLUGIN_MUTATION_VERSION;
            ops[0].kind = DC_PL_MUT_COMMENT;
            ops[0].addr = view->func_addr;
            ops[0].aux = DC_COMMENT_EOL;
            ops[0].text = "v4 batch note";
            ops[1].version = DC_PLUGIN_MUTATION_VERSION;
            ops[1].kind = DC_PL_MUT_RENAME;
            ops[1].addr = view->func_addr;
            ops[1].text = batchName;
            ops[2].version = DC_PLUGIN_MUTATION_VERSION;
            ops[2].kind = DC_PL_MUT_SET_TYPE;
            ops[2].addr = view->func_addr;
            ops[2].text = "uint32_t(uint32_t)";
            int32_t results[3] = {DC_PLUGIN_ERR_GENERIC,
                                  DC_PLUGIN_ERR_GENERIC,
                                  DC_PLUGIN_ERR_GENERIC};
            const int32_t brc = host->apply_mutations(host->user, ops, 3,
                                                      results);
            ++g_batchCalls;
            if (brc == DC_PLUGIN_OK) {
                for (int32_t r : results) {
                    if (r == DC_PLUGIN_OK) ++g_batchOkCount;
                }
            } else {
                char msg[96];
                std::snprintf(msg, sizeof msg, "apply_mutations rc=%d",
                              brc);
                host->log(host->user, 2, msg);
            }
            // Post-batch query: must see the batch's set_type.
            char sig2[192];
            uint32_t len2 = 0;
            if (querySignature(host, view->func_addr, sig2, sizeof sig2,
                               &len2) == DC_PLUGIN_OK &&
                std::strstr(sig2, "uint32_t") != nullptr) {
                g_v4PostBatchSigOk = 1;
            }
        }
    }
    reportStats();
}

// v5 transform hook: runs after all passes for each decompiled
// function. Returns an emit annotation for complex functions via the
// two-call string protocol, and queries the recorded comments at the
// function address (the v2 pass's add_comment already landed — passes
// run before transforms). Annotation-only: no mutations, so CLI
// whole-program runs are unaffected.
int32_t emitNote(dc_host_api* host, void* /*user*/,
                 const dc_ir_view* view, char* buf, uint32_t buflen,
                 uint32_t* out_len) {
    ++g_transformRuns;
    if (!out_len) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    *out_len = 0;
    // Comment-query channel demo (independent of annotation gating so
    // the counters move on every function).
    if (host->version >= 5 && host->get_comment_count &&
        host->get_comment) {
        uint64_t cc = 0;
        const int32_t crc = host->get_comment_count(
            host->user, view->func_addr, &cc);
        ++g_commentQueries;
        g_lastCommentQueryRc = crc;
        if (crc == DC_PLUGIN_OK) {
            g_commentRowsSeen += cc;
            // Fetch the first comment to exercise get_comment too.
            uint32_t kind = 0;
            char cbuf[160];
            uint32_t clen = 0;
            if (host->get_comment(host->user, view->func_addr, 0, &kind,
                                  cbuf, sizeof cbuf, &clen) ==
                DC_PLUGIN_OK) {
                ++g_commentFetches;
            }
        }
    }
    if (view->block_count < kComplexBlockThreshold) {
        reportStats();
        return DC_PLUGIN_OK;
    }
    char text[192];
    std::snprintf(text, sizeof text, "v5 emit note: %s (%llu blocks)",
                  view->func_name ? view->func_name : "?",
                  static_cast<unsigned long long>(view->block_count));
    const uint32_t len = static_cast<uint32_t>(std::strlen(text));
    if (!buf || buflen == 0) {
        // Length probe: report the full size, write nothing.
        *out_len = len;
        reportStats();
        return DC_PLUGIN_OK;
    }
    const uint32_t n = len < buflen ? len : buflen - 1;
    std::memcpy(buf, text, n);
    buf[n] = '\0';
    *out_len = len;
    ++g_annotationsSent;
    reportStats();
    return DC_PLUGIN_OK;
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

// ---- toy arch backend (API v3) --------------------------------------------
// See the file header for the encoding. Reg ids are 1..16 = "r0".."r15".

constexpr uint32_t kToyArchId = 7;   // first plugin-reserved ArchId slot

uint32_t toyOpcode(const uint8_t* b) { return b[0] & 0xFFu; }
int32_t toyImm(const uint8_t* b) {
    const uint32_t v =
        (static_cast<uint32_t>(b[2])) | (static_cast<uint32_t>(b[3]) << 8);
    return static_cast<int32_t>(v << 16) >> 16;  // sign-extend imm16
}
uint32_t toyRd(const uint8_t* b) { return (b[1] & 0x0Fu) + 1; }
uint32_t toyRs1(const uint8_t* b) { return (b[1] >> 4) + 1; }
const char* toyRegName(uint32_t id, char* buf, size_t n) {
    if (id >= 1 && id <= 16) {
        std::snprintf(buf, n, "r%u", static_cast<unsigned>(id - 1));
    } else {
        std::snprintf(buf, n, "r%u?", static_cast<unsigned>(id));
    }
    return buf;
}

void bumpStat(dc_host_api* host, const char* name, uint64_t* counter) {
    if (!host || !counter) return;
    ++*counter;
    host->set_stat(host->user, name, *counter);
}

int32_t toyDecode(dc_host_api* host, void* /*user*/, uint64_t pc,
                  const uint8_t* bytes, uint32_t len,
                  dc_plugin_insn* out) {
    bumpStat(host, "be_decode_calls", &g_decodeCalls);
    if (!bytes || !out || len < 4) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    const uint32_t op = toyOpcode(bytes);
    if (op > 0x05) return DC_PLUGIN_ERR_GENERIC;  // undecodable
    dc_plugin_insn p{};
    p.version = DC_PLUGIN_INSN_VERSION;
    p.pc = pc;
    p.opcode = op;
    p.rd = toyRd(bytes);
    p.rs1 = toyRs1(bytes);
    p.imm = toyImm(bytes);
    p.length = 4;
    std::memcpy(p.raw, bytes, 4);
    *out = p;
    return DC_PLUGIN_OK;
}

int32_t toyFormat(dc_host_api* host, void* /*user*/,
                  const dc_plugin_insn* insn, char* buf,
                  uint32_t buflen) {
    bumpStat(host, "be_format_calls", &g_formatCalls);
    if (!insn || !buf || buflen == 0) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    char r0[16], r1[16];
    switch (insn->opcode) {
        case 0x00:
            std::snprintf(buf, buflen, "nop");
            break;
        case 0x01:
            std::snprintf(buf, buflen, "li %s, %lld",
                          toyRegName(insn->rd, r0, sizeof r0),
                          static_cast<long long>(insn->imm));
            break;
        case 0x02:
            std::snprintf(buf, buflen, "add %s, %s, %lld",
                          toyRegName(insn->rd, r0, sizeof r0),
                          toyRegName(insn->rs1, r1, sizeof r1),
                          static_cast<long long>(insn->imm));
            break;
        case 0x03:
            std::snprintf(buf, buflen, "mov %s, %s",
                          toyRegName(insn->rd, r0, sizeof r0),
                          toyRegName(insn->rs1, r1, sizeof r1));
            break;
        case 0x04:
            std::snprintf(buf, buflen, "jmp 0x%llx",
                          static_cast<unsigned long long>(
                              insn->pc + insn->imm));
            break;
        case 0x05:
            std::snprintf(buf, buflen, "ret");
            break;
        default:
            return DC_PLUGIN_ERR_GENERIC;
    }
    return DC_PLUGIN_OK;
}

int32_t toyLift(dc_host_api* host, void* /*user*/,
                const dc_plugin_insn* insn, dc_plugin_lift* out) {
    bumpStat(host, "be_lift_calls", &g_liftCalls);
    if (!insn || !out) return DC_PLUGIN_ERR_BAD_ARGUMENT;
    dc_plugin_lift l{};
    l.version = DC_PLUGIN_LIFT_VERSION;
    switch (insn->opcode) {
        case 0x00:
            l.kind = DC_PLIFT_NOP;
            break;
        case 0x01:
            l.kind = DC_PLIFT_ASSIGN_IMM;
            l.dst = insn->rd;
            l.imm = insn->imm;
            break;
        case 0x02:
            l.kind = DC_PLIFT_BINOP;
            l.binop = DC_BINOP_ADD;
            l.dst = insn->rd;
            l.src1 = insn->rs1;
            l.imm = insn->imm;
            break;
        case 0x03:
            l.kind = DC_PLIFT_ASSIGN_REG;
            l.dst = insn->rd;
            l.src1 = insn->rs1;
            break;
        case 0x04:
            l.kind = DC_PLIFT_JUMP;
            l.target = static_cast<uint64_t>(insn->pc + insn->imm);
            break;
        case 0x05:
            l.kind = DC_PLIFT_RETURN;
            l.ret_sel = DC_PLIFT_RET_REG;
            l.src1 = 2;  // r1 — the toy return register
            break;
        default:
            return DC_PLUGIN_ERR_GENERIC;
    }
    *out = l;
    return DC_PLUGIN_OK;
}

// Static storage: the host reads the arch descriptor once at
// registration and the backend record once per callback setup, so
// plugin-lifetime statics are sufficient.
dc_plugin_arch g_toyArch = {};
dc_arch_backend_v2 g_toyBackend = {};

void initToyArch() {
    dc_plugin_arch& a = g_toyArch;
    a.version = DC_PLUGIN_ARCH_VERSION;
    a.arch_id = kToyArchId;
    a.addr_bits = 32;
    std::snprintf(a.name, sizeof a.name, "toy-isa");
    a.reg_count = 16;
    for (uint32_t i = 0; i < 16; ++i) {
        dc_plugin_reg& r = a.regs[i];
        r.id = i + 1;
        r.is_fp = 0;
        std::snprintf(r.name, sizeof r.name, "r%u",
                      static_cast<unsigned>(i));
    }
    // Toy calling convention: r1..r4 args, r1 return, r0 hardwired zero,
    // r14 sp, r13 fp, r2 link; r1..r8 caller-saved, r9..r12 callee-saved.
    a.int_arg_count = 4;
    a.int_arg_regs[0] = 2; a.int_arg_regs[1] = 3;
    a.int_arg_regs[2] = 4; a.int_arg_regs[3] = 5;
    a.ret_reg = 2;
    a.stack_pointer = 15;
    a.frame_pointer = 14;
    a.link_register = 3;
    a.zero_reg = 1;
    a.int_reg_count = 16;
    a.fp_reg_count = 0;
    a.caller_saved_count = 8;
    for (uint32_t i = 0; i < 8; ++i) a.caller_saved[i] = i + 1;
    a.callee_saved_count = 4;
    for (uint32_t i = 0; i < 4; ++i) a.callee_saved[i] = i + 9;
}

void initToyBackend() {
    dc_arch_backend_v2& b = g_toyBackend;
    b.version = DC_ARCH_BACKEND_V2_VERSION;
    b.name = "dc-toy-backend";
    b.arch_id = kToyArchId;
    b.max_insn_bytes = 4;
    b.min_insn_bytes = 4;
    b.arch = &g_toyArch;
    b.user = nullptr;
    b.decode = &toyDecode;
    b.format = &toyFormat;
    b.lift = &toyLift;
}

// Highest host API this plugin build understands, possibly clamped by
// the DC_TEST_PLUGIN_API_VERSION test hook (see file header).
uint32_t declaredApiVersion() {
    bool hasEnv = false;
    int v = 0;
#ifdef _MSC_VER
    {
        char* buf = nullptr;
        size_t len = 0;
        if (_dupenv_s(&buf, &len, "DC_TEST_PLUGIN_API_VERSION") == 0 && buf && *buf) {
            hasEnv = true;
            v = std::atoi(buf);
        }
        std::free(buf);
    }
#else
    if (const char* e = std::getenv("DC_TEST_PLUGIN_API_VERSION"); e && *e) {
        hasEnv = true;
        v = std::atoi(e);
    }
#endif
    if (!hasEnv) return DC_PLUGIN_API_VERSION;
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
            DC_PLUGIN_CAP_HOOKS | DC_PLUGIN_CAP_ARCH_BACKEND |
            DC_PLUGIN_CAP_SIGNATURE_QUERY | DC_PLUGIN_CAP_BATCH_MUTATIONS |
            DC_PLUGIN_CAP_TRANSFORMS | DC_PLUGIN_CAP_COMMENT_QUERY,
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

    // v3 arch backend — only when the host negotiated API >= 3 (the
    // register_arch_backend_v2 field does not exist for v1/v2 plugins).
    if (host->version >= 3 && host->register_arch_backend_v2) {
        initToyArch();
        initToyBackend();
        const int32_t brc =
            host->register_arch_backend_v2(host->user, &g_toyBackend);
        g_backendRc = static_cast<uint64_t>(brc);
        if (brc == DC_PLUGIN_OK) {
            g_backendId = kToyArchId;
            host->log(host->user, 1, "toy arch backend registered");
        } else {
            char msg[96];
            std::snprintf(msg, sizeof msg,
                          "register_arch_backend_v2 rc=%d", brc);
            host->log(host->user, 2, msg);
        }
    } else {
        host->log(host->user, 1,
                  "api < v3 — arch backend registration skipped");
    }

    // v5 transform hook — only when the host negotiated API >= 5 (the
    // register_transform/get_comment_* fields do not exist for older
    // negotiated versions; gate on version AND non-NULL like v3/v4).
    if (host->version >= 5 && host->register_transform &&
        host->get_comment_count) {
        if (host->register_transform(host->user, "emit-note",
                                     &emitNote, nullptr) == 0) {
            host->log(host->user, 2, "register_transform failed");
        } else {
            host->log(host->user, 1, "v5 transform hook registered");
        }
    } else {
        host->log(host->user, 1,
                  "api < v5 — transform hook registration skipped");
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
    g_backendRc = UINT64_MAX;
    g_backendId = 0;
    g_sigQueries = 0;
    g_sigQueryRc = -999;
    g_sigQueryOk = 0;
    g_sigQueryNotFound = 0;
    g_batchCalls = 0;
    g_batchOkCount = 0;
    g_v4PostBatchSigOk = 0;
    g_transformRuns = 0;
    g_annotationsSent = 0;
    g_commentQueries = 0;
    g_lastCommentQueryRc = -999;
    g_commentRowsSeen = 0;
    g_commentFetches = 0;
}

}  // extern "C"
