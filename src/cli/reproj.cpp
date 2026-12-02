// .reproj project-database CLI modes (BUILD_PLAN Phase 1, slice 1 CLI
// wiring): `--reproj FILE` builds/refreshes a persistent project database
// for the loaded image and `--reproj-info FILE` dumps its contents.
//
// --reproj semantics:
//   * The input binary (ELF or --raw) is adapted to a BinaryImage and
//     imported (segments/sections/symbols/items) via
//     ReprojDb::importFromImage, then dc::Analyzer::analyze fills in
//     functions/Code items/xrefs — all inside the db's own transactions.
//   * Idempotent reopen: when FILE already exists and its meta
//     image_sha256 (falling back to import_fingerprint) matches the
//     loaded image, the import is skipped. Analysis is also skipped when
//     the functions table is already populated, so analyst edits are
//     never clobbered and repeat runs are read-only. A .reproj whose
//     fingerprint does NOT match is a hard error — the CLI refuses to
//     overwrite a database built from a different image.
//   * --jobs maps onto AnalysisOptions::jobs (parallel build workers;
//     db writes stay strictly ordered, so the database is identical at
//     any job count); --progress maps onto the analyzer's progress
//     callback.
//
// --reproj-info is standalone: it needs no ELF input and only reads the
// database (meta keys + per-table row counts).

#include "cli_internal.hpp"

#include "dc/collab.hpp"
#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/image.hpp"
#include "dc/riscv_asm.hpp"

#include <cstdlib>
#include <limits>
#include <map>
#include <memory>

namespace dc {
namespace clidetail {

namespace {

// Prints "table: rows" lines for every table in the database.
int printTableCounts(dc::ReprojDb& db) {
    auto counts = db.tableCounts();
    if (!counts) {
        std::cerr << "error: " << counts.error << "\n";
        return 1;
    }
    std::cout << "tables:\n";
    for (const dc::DbTableCount& c : *counts) {
        std::cout << "  " << c.table << ": " << c.rows << "\n";
    }
    return 0;
}

// Row count of one table, or -1 on error (error text already reported).
int64_t tableRowCount(dc::ReprojDb& db, const char* table) {
    auto counts = db.tableCounts();
    if (!counts) {
        std::cerr << "error: " << counts.error << "\n";
        return -1;
    }
    for (const dc::DbTableCount& c : *counts) {
        if (c.table == table) return static_cast<int64_t>(c.rows);
    }
    return 0;
}

// Reads a whole file for source-image retention on the imported
// BinaryImage (best-effort: a read failure leaves the image without
// source bytes and a later --reproj-export reports it cleanly).
std::optional<std::vector<uint8_t>> readFileBytes(
    const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) return std::nullopt;
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(data.data()), end))
        return std::nullopt;
    return data;
}

// ============================ --db-* interactive edits ======================
// Standalone edit mode (no ELF): each --db-<op> flag carries its own FILE
// operand like --reproj-info. Consecutive edit ops on the same file are
// grouped into ONE user transaction named "interactive edits" (a single
// undo step per invocation); --db-undo/--db-redo flush the pending edit
// transaction first, then replay committed history. Any failure rolls
// the file's pending transaction back — a batch is all-or-nothing.

// comments.kind name -> value (-1 when unrecognized).
int commentKindValue(const std::string& s) {
    if (s == "pre") return kCommentPre;
    if (s == "post") return kCommentPost;
    if (s == "eol") return kCommentEol;
    if (s == "repeatable") return kCommentRepeatable;
    if (s == "function") return kCommentFunctionHeader;
    return -1;
}

// xrefs.kind name or decimal 0-6 -> value (-1 when unrecognized).
int xrefKindValue(const std::string& s) {
    if (s == "call") return kXrefCall;
    if (s == "jump") return kXrefJump;
    if (s == "condjump") return kXrefCondJump;
    if (s == "dataread") return kXrefDataRead;
    if (s == "datawrite") return kXrefDataWrite;
    if (s == "dataoffset") return kXrefDataOffset;
    if (s == "tailcall") return kXrefTailCall;
    if (!s.empty()) {
        bool digits = true;
        for (char c : s)
            if (c < '0' || c > '9') { digits = false; break; }
        if (digits) {
            const long v = std::strtol(s.c_str(), nullptr, 10);
            if (v >= 0 && v <= 6) return static_cast<int>(v);
        }
    }
    return -1;
}

// Parses an address operand (0x-hex or decimal, u64) for a db op.
bool opAddr(const std::string& s, Addr& out) {
    if (s.empty()) return false;
    const bool hex = s.size() > 2 && s[0] == '0' &&
                     (s[1] == 'x' || s[1] == 'X');
    const char* const first = s.data() + (hex ? 2 : 0);
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(first, &endp, hex ? 16 : 10);
    if (endp == first || (endp && *endp != '\0')) return false;
    out = static_cast<Addr>(v);
    return true;
}

// Parses a u32 length operand.
bool opLen(const std::string& s, uint32_t& out) {
    Addr v = 0;
    if (!opAddr(s, v) || v == 0 || v > 0xffffffffull) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

// Executes one non-undo edit op against an open db. Prints a one-line
// confirmation on success; returns false (error already reported) on
// failure. On success `rec` (when non-null) receives the collab
// Operation mirroring the edit, for .reops op-log recording — left
// untouched for edits with no OpKind (comment delete).
bool execDbOp(dc::ReprojDb& db, const DbOp& op,
              std::optional<dc::Operation>& rec) {
    const std::string& tag = op.file;
    auto bad = [&](const std::string& msg) {
        std::cerr << "error: " << tag << ": " << msg << "\n";
        return false;
    };
    switch (op.kind) {
        case DbOpKind::Rename: {
            Addr a = 0;
            if (op.args.size() != 2 || !opAddr(op.args[0], a))
                return bad("--db-rename expects ADDR NAME");
            if (auto r = db.renameFunction(a, op.args[1]); !r)
                return bad(r.error);
            rec = dc::Operation::renameFunction(a, op.args[1]);
            std::cout << "db: renamed " << hexAddr(a) << " -> "
                      << op.args[1] << "\n";
            return true;
        }
        case DbOpKind::Comment: {
            Addr a = 0;
            if (op.args.size() < 2 || op.args.size() > 3 ||
                !opAddr(op.args[0], a))
                return bad("--db-comment expects ADDR [KIND] TEXT");
            int kind = kCommentEol;
            const std::string* text = &op.args.back();
            if (op.args.size() == 3) {
                const int k = commentKindValue(op.args[1]);
                if (k < 0) return bad("unknown comment kind '" + op.args[1] + "'");
                kind = k;
            }
            if (auto r = db.setComment(a, static_cast<uint8_t>(kind), *text);
                !r)
                return bad(r.error);
            rec = dc::Operation::comment(a, static_cast<uint8_t>(kind),
                                         *text);
            std::cout << "db: comment " << hexAddr(a) << " ["
                      << (*text) << "]\n";
            return true;
        }
        case DbOpKind::CommentDel: {
            Addr a = 0;
            if (op.args.empty() || op.args.size() > 2 ||
                !opAddr(op.args[0], a))
                return bad("--db-comment-del expects ADDR [KIND]");
            std::optional<uint8_t> kind;
            if (op.args.size() == 2) {
                const int k = commentKindValue(op.args[1]);
                if (k < 0) return bad("unknown comment kind '" + op.args[1] + "'");
                kind = static_cast<uint8_t>(k);
            }
            auto r = db.deleteCommentAt(a, kind);
            if (!r) return bad(r.error);
            std::cout << "db: deleted comment(s) " << hexAddr(a)
                      << (*r ? "" : " (none)") << "\n";
            return true;
        }
        case DbOpKind::MakeCode:
        case DbOpKind::MakeData:
        case DbOpKind::Undefine: {
            Addr a = 0;
            uint32_t len = 0;
            const size_t want =
                op.kind == DbOpKind::MakeData ? 3 : 2;  // max args
            if (op.args.size() < 2 || op.args.size() > want ||
                !opAddr(op.args[0], a) || !opLen(op.args[1], len))
                return bad("expects ADDR LEN");
            Result<void> r = Result<void>::success();
            int32_t recTypeId = -1;
            if (op.kind == DbOpKind::MakeCode) {
                r = db.makeCode(a, len);
            } else if (op.kind == DbOpKind::MakeData) {
                int32_t typeId = -1;
                if (op.args.size() == 3) {
                    Addr tv = 0;
                    if (!opAddr(op.args[2], tv) || tv > 0x7fffffff)
                        return bad("invalid TYPEID '" + op.args[2] + "'");
                    typeId = static_cast<int32_t>(tv);
                }
                r = db.makeData(a, len, typeId, 0);
                recTypeId = typeId;
            } else {
                r = db.undefine(a, len);
            }
            if (!r) return bad(r.error);
            if (op.kind == DbOpKind::MakeCode)
                rec = dc::Operation::makeCode(a, len);
            else if (op.kind == DbOpKind::MakeData)
                rec = dc::Operation::makeData(a, len, recTypeId, 0);
            else
                rec = dc::Operation::undefine(a, len);
            const char* what = op.kind == DbOpKind::MakeCode ? "code"
                                : op.kind == DbOpKind::MakeData ? "data"
                                                                 : "unexplored";
            std::cout << "db: " << what << " item " << hexAddr(a) << " +"
                      << len << "\n";
            return true;
        }
        case DbOpKind::NewFunction: {
            Addr a = 0;
            if (op.args.size() != 1 || !opAddr(op.args[0], a))
                return bad("--db-new-function expects ADDR");
            if (auto r = db.createFunction(a); !r) return bad(r.error);
            rec = dc::Operation::createFunction(a);
            std::cout << "db: function " << hexAddr(a) << "\n";
            return true;
        }
        case DbOpKind::FunctionEnd: {
            Addr a = 0, e = 0;
            if (op.args.size() != 2 || !opAddr(op.args[0], a) ||
                !opAddr(op.args[1], e))
                return bad("--db-function-end expects ADDR END");
            if (auto r = db.setFunctionEnd(a, e); !r) return bad(r.error);
            rec = dc::Operation::setFunctionEnd(a, e);
            std::cout << "db: function " << hexAddr(a) << " end "
                      << hexAddr(e) << "\n";
            return true;
        }
        case DbOpKind::Xref: {
            Addr from = 0, to = 0;
            int kind = kXrefCall;
            if (op.args.size() < 2 || op.args.size() > 3 ||
                !opAddr(op.args[0], from) || !opAddr(op.args[1], to))
                return bad("--db-xref expects FROM TO [KIND]");
            if (op.args.size() == 3) {
                const int k = xrefKindValue(op.args[2]);
                if (k < 0) return bad("unknown xref kind '" + op.args[2] + "'");
                kind = k;
            }
            if (auto r = db.addManualXref(from, to,
                                          static_cast<uint8_t>(kind));
                !r)
                return bad(r.error);
            rec = dc::Operation::addXref(from, to,
                                         static_cast<uint8_t>(kind));
            std::cout << "db: xref " << hexAddr(from) << " -> "
                      << hexAddr(to) << "\n";
            return true;
        }
        case DbOpKind::Type: {
            if (op.args.size() != 2)
                return bad("--db-type expects FUNC SIG");
            auto r = db.retype(op.args[0], op.args[1]);
            if (!r) return bad(r.error);
            // Addr-targeted when FUNC parses as an address (conflict key
            // stays address-based like re-collab --kind type --addr);
            // name-targeted otherwise.
            Addr ta = 0;
            if (opAddr(op.args[0], ta))
                rec = dc::Operation::setTypeAt(ta, op.args[1]);
            else
                rec = dc::Operation::setType(op.args[0], op.args[1]);
            std::cout << "db: type " << op.args[0] << " = " << op.args[1]
                      << " (fn " << hexAddr(*r) << ")\n";
            return true;
        }
        case DbOpKind::Asm:
        case DbOpKind::PatchHex: {
            Addr a = 0;
            if (op.args.size() != 2 || !opAddr(op.args[0], a))
                return bad(op.kind == DbOpKind::Asm
                               ? "--db-asm expects ADDR TEXT"
                               : "--db-patch-hex expects ADDR HEX");
            // Assemble first (pure, no db state), then patch + dirty-mark
            // inside the caller's "interactive edits" transaction.
            auto bytes =
                op.kind == DbOpKind::Asm
                    ? dc::assembleBlock(op.args[1], a)
                    : dc::assembleHexPatch(op.args[1]);
            if (!bytes) return bad(bytes.error);
            if (auto r = db.patchBytes(a, *bytes); !r) return bad(r.error);
            rec = dc::Operation::patchBytes(a, *bytes);
            // Byte patches leave item/function rows stale: dirty-mark the
            // covering function(s) so the next analyze() rebuilds them
            // (persisted dirty_functions set — see db.hpp).
            auto dirty = db.markCodeDirty(a, a + bytes->size());
            if (!dirty) return bad(dirty.error);
            std::cout << "db: "
                      << (op.kind == DbOpKind::Asm ? "asm " : "patch-hex ")
                      << hexAddr(a) << " +" << bytes->size()
                      << " byte(s)";
            if (*dirty > 0)
                std::cout << " (" << *dirty
                          << " function(s) dirty-marked)";
            std::cout << "\n";
            return true;
        }
        case DbOpKind::Undo:
        case DbOpKind::Redo: {
            // Handled by the caller (needs the tx-flush protocol).
            return bad("internal: undo/redo handled separately");
        }
    }
    return bad("unknown db op");
}

}  // namespace

// Phase 7 collab bridge (declared in cli_internal.hpp): appends
// already-applied .reproj edits to the <db>.reops sidecar. The engine
// is record-only (db == nullptr) — submit() still assigns opId/author/
// lamport/seq, resolves conflicts against the loaded sidecar log, and
// marks losers conflicted, but never touches the database (the direct
// ReprojDb mutation already happened). An absent sidecar starts an
// empty log; a corrupt one fails cleanly.
Result<void> recordDbOpsToReops(const std::string& dbPath,
                                const std::vector<dc::Operation>& ops,
                                const std::string& author) {
    if (ops.empty()) return Result<void>::success();
    dc::SyncEngine eng(author, nullptr);
    eng.setSidecar(dc::SyncEngine::sidecarPathFor(dbPath));
    std::error_code ec;
    if (std::filesystem::exists(eng.sidecar(), ec) && !ec) {
        auto loaded = eng.loadSidecar();
        if (!loaded) return Result<void>::failure(loaded.error);
    }
    for (const dc::Operation& op : ops) {
        auto seq = eng.submit(op);
        if (!seq) return Result<void>::failure(seq.error);
    }
    return eng.saveSidecar();
}

int runDbEdits(const CliOptions& opt) {
    struct DbSlot {
        std::unique_ptr<dc::ReprojDb> db;
        bool txOpen = false;
        // Collab ops mirrored from successful edits, recorded into the
        // .reops sidecar only after the "interactive edits" transaction
        // commits (a rollback must not leave phantom ops in the log).
        std::vector<dc::Operation> ops;
    };
    std::map<std::string, DbSlot> slots;

    // Opens (must already exist) and returns the slot, or nullptr after
    // reporting the error.
    auto slotFor = [&](const std::string& file) -> DbSlot* {
        auto it = slots.find(file);
        if (it != slots.end()) return &it->second;
        std::error_code ec;
        if (!std::filesystem::exists(file, ec) || ec) {
            std::cerr << "error: --db-*: no such file '" << file << "'\n";
            return nullptr;
        }
        auto opened = dc::ReprojDb::open(file);
        if (!opened) {
            std::cerr << "error: " << opened.error << "\n";
            return nullptr;
        }
        DbSlot slot;
        slot.db = std::make_unique<dc::ReprojDb>(std::move(opened.value));
        auto [ins, _] = slots.emplace(file, std::move(slot));
        return &ins->second;
    };

    auto ensureTx = [&](DbSlot& slot) -> bool {
        if (slot.txOpen) return true;
        if (auto r = slot.db->beginUserTransaction("interactive edits"); !r) {
            std::cerr << "error: " << r.error << "\n";
            return false;
        }
        slot.txOpen = true;
        return true;
    };
    auto commitTx = [&](DbSlot& slot) -> bool {
        if (!slot.txOpen) return true;
        slot.txOpen = false;
        if (auto r = slot.db->commit(); !r) {
            std::cerr << "error: " << r.error << "\n";
            return false;
        }
        return true;
    };

    auto rollbackAll = [&]() {
        for (auto& [file, slot] : slots) {
            if (slot.txOpen) slot.db->rollback();
            slot.db->close();
        }
        slots.clear();
    };

    for (const DbOp& op : opt.dbOps) {
        DbSlot* slot = slotFor(op.file);
        if (!slot) {
            rollbackAll();
            return 1;
        }
        if (op.kind == DbOpKind::Undo || op.kind == DbOpKind::Redo) {
            // History ops are not part of the edit transaction.
            if (!commitTx(*slot)) {
                rollbackAll();
                return 1;
            }
            int count = 1;
            if (!op.args.empty()) {
                char* endp = nullptr;
                const long n = std::strtol(op.args[0].c_str(), &endp, 10);
                if (!endp || *endp != '\0' || n < 1 || n > 1000) {
                    std::cerr << "error: " << op.file << ": --db-"
                              << (op.kind == DbOpKind::Undo ? "undo"
                                                             : "redo")
                              << " count must be 1-1000\n";
                    rollbackAll();
                    return 1;
                }
                count = static_cast<int>(n);
            }
            const bool isUndo = op.kind == DbOpKind::Undo;
            for (int n = 0; n < count; ++n) {
                const std::string name =
                    isUndo ? slot->db->undoName() : slot->db->redoName();
                auto r = isUndo ? slot->db->undo() : slot->db->redo();
                if (!r) {
                    std::cerr << "error: " << op.file << ": " << r.error
                              << "\n";
                    rollbackAll();
                    return 1;
                }
                std::cout << "db: " << (isUndo ? "undo" : "redo") << " '"
                          << name << "'\n";
            }
            continue;
        }
        std::optional<dc::Operation> rec;
        if (!ensureTx(*slot) || !execDbOp(*slot->db, op, rec)) {
            rollbackAll();
            return 1;
        }
        if (rec) slot->ops.push_back(std::move(*rec));
    }
    // Flush every pending edit transaction.
    for (auto& [file, slot] : slots) {
        if (!commitTx(slot)) {
            rollbackAll();
            return 1;
        }
    }
    // Mirror the committed edits into each db's .reops op-log sidecar so
    // re-collab/re-server sync sees CLI --db-* edits. Best-effort: a
    // sidecar failure warns but does not fail the committed edits.
    for (auto& [file, slot] : slots) {
        if (slot.ops.empty()) continue;
        auto rec = recordDbOpsToReops(file, slot.ops, "riscv-decomp");
        if (!rec)
            std::cerr << "warning: " << file << ": op-log: " << rec.error
                      << "\n";
    }
    for (auto& [file, slot] : slots) {
        if (auto r = slot.db->close(); !r) {
            std::cerr << "error: " << r.error << "\n";
            return 1;
        }
    }
    return 0;
}

int runReprojExport(const std::string& dbPath, const std::string& outPath) {
    std::error_code ec;
    if (!std::filesystem::exists(dbPath, ec) || ec) {
        std::cerr << "error: --reproj-export: no such file '" << dbPath
                  << "'\n";
        return 1;
    }
    auto opened = dc::ReprojDb::open(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    dc::ReprojDb db = std::move(opened.value);
    auto info = db.exportPatchedBinary(outPath);
    if (!info) {
        std::cerr << "error: " << info.error << "\n";
        return 1;
    }
    std::cerr << "export: " << outPath << " (" << info->bytesWritten
              << " bytes, " << info->patchRecords << " patch record(s)";
    if (info->skippedBytes != 0) {
        std::cerr << ", " << info->skippedBytes
                  << " patch byte(s) skipped (no file backing)";
    }
    if (info->flat) std::cerr << ", flat image";
    std::cerr << ")\n";
    return 0;
}

int runReprojInfo(const std::string& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        std::cerr << "error: --reproj-info: no such file '" << path << "'\n";
        return 1;
    }
    auto opened = dc::ReprojDb::open(path);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    dc::ReprojDb db = std::move(opened.value);
    std::cout << "reproj: " << path << "\n";
    // Known meta keys; absent keys are skipped (older/foreign dbs).
    static const char* kKeys[] = {
        "schema_version", "arch",     "image_base", "image_sha256",
        "import_fingerprint", "created", "modified", "legacy_elf_fingerprint",
    };
    for (const char* key : kKeys) {
        auto v = db.getMeta(key);
        if (!v) {
            std::cerr << "error: " << v.error << "\n";
            return 1;
        }
        if (v->has_value()) std::cout << "  " << key << ": " << **v << "\n";
    }
    const int rc = printTableCounts(db);
    if (rc != 0) return rc;
    // Structured-findings breakdown (tableCounts already printed the
    // raw row total under "findings:"): group by producer src, then
    // SARIF level, so --sarif-in output is visible at a glance.
    auto fnd = db.findingsInRange(
        0, static_cast<dc::Addr>(std::numeric_limits<int64_t>::max()));
    if (!fnd) {
        std::cerr << "error: " << fnd.error << "\n";
        return 1;
    }
    if (!fnd->empty()) {
        std::map<std::string, std::map<std::string, uint64_t>> bySrc;
        for (const dc::Finding& f : *fnd) ++bySrc[f.src][f.level];
        std::cout << "  findings detail:";
        for (const auto& [src, levels] : bySrc) {
            std::cout << " " << src << "[";
            bool first = true;
            for (const auto& [level, n] : levels) {
                if (!first) std::cout << ",";
                std::cout << level << "=" << n;
                first = false;
            }
            std::cout << "]";
        }
        std::cout << "\n";
    }
    return 0;
}

// Applies --sig matches to a freshly analyzed database: only functions
// whose strongest symbol name is still a synthesized fallback
// (sub_*/entry) receive the corpus name, upserted at Sig priority so
// User/Debug analyst names always win and even Auto (real symbol) names
// are never touched — the fallback gate excludes them first.
// functions.name is updated only when it is itself a fallback spelling,
// keeping the row consistent with the symbol table. Returns the number
// of symbols actually upserted.
size_t applySigHitNamesToDb(dc::ReprojDb& db,
                            const std::vector<SigHit>& hits) {
    size_t applied = 0;
    std::unordered_set<std::string> used;
    for (const SigHit& h : hits) {
        const std::string& name = h.name;
        if (name.empty() ||
            isGeneratedSymbolName(name) ||
            isGeneratedSymbolName(sanitizeName(name))) {
            continue;
        }
        if (!used.insert(name).second) continue;  // same sig, second addr
        auto syms = db.symbolsAt(h.addr);
        if (!syms || syms->empty()) continue;
        const dc::Symbol& top = syms->front();  // strongest priority first
        if (!isSigFallbackName(top.name, h.addr)) continue;
        dc::Symbol sym;
        sym.addr = h.addr;
        sym.name = name;
        sym.kind = dc::SymbolKind::Function;
        sym.size = top.size;
        sym.priority = dc::SymbolPriority::Sig;
        sym.src = top.src;
        sym.ord = top.ord;
        if (!db.upsertSymbol(sym)) continue;
        ++applied;
        auto fn = db.getFunction(h.addr);
        if (fn && fn->has_value() &&
            isSigFallbackName((*fn)->name, h.addr)) {
            (*fn)->name = name;
            (void)db.upsertFunction(**fn);
        }
    }
    return applied;
}

// Shared --reproj core: fingerprint gate -> import (skipped on match) ->
// Analyzer pass (skipped when functions already exist). `img` must carry
// its source bytes/format already (ELF path sets them from the file;
// image path keeps the loader-retained ones). `view` is the
// ProgramView the Analyzer lifts through — ElfFile for ELF inputs,
// ImageProgramView for --image inputs. `discovered` carries the
// CLI-local discovery list for --image stripped inputs (the view's
// discoveredSymbols() is empty there); nullptr elsewhere.
int reprojBuildCore(const CliOptions& opt, const dc::BinaryImage& img,
                    const dc::ProgramView& view, const std::string& path,
                    const std::vector<ElfSymbol>* discovered) {
    const std::string sha = img.sha256();
    const uint64_t fp = img.fingerprint();

    // open() creates the file, so probe existence first.
    std::error_code ec;
    const bool existed = std::filesystem::exists(path, ec);
    if (ec) {
        std::cerr << "error: --reproj: cannot stat '" << path << "'\n";
        return 1;
    }

    auto opened = dc::ReprojDb::open(path);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    dc::ReprojDb db = std::move(opened.value);

    // Language hint (Go pclntab / Rust fingerprint) — surfaced in the
    // reproj report so the db's provenance is visible. Also enables
    // Rust string-slice recovery inside the Analyzer below.
    const LanguageInfo lang = detectLanguage(view);
    std::cout << "reproj: " << lang.hint << "\n";

    // --sig FILE: match the corpus against the same candidate set the
    // Analyzer sees (view functions + discovered symbols — via
    // SigCandidateView for --image stripped inputs whose discovery list
    // is CLI-local). The report prints on stderr at the end; names are
    // applied ONLY when this invocation runs the analysis — an
    // already-analyzed database may hold analyst renames, so it is left
    // untouched (use --db-rename for explicit edits there).
    SigCorpusAny sigCorpus;
    std::vector<SigHit> sigHits;
    const bool sigRequested = !opt.sigPath.empty();
    if (sigRequested) {
        int sigCode = 0;
        if (!loadSigCorpusAny(opt.sigPath, sigCorpus, sigCode))
            return sigCode;
        std::unique_ptr<SigCandidateView> sigView;
        const ProgramView* matchView = &view;
        if (discovered && !discovered->empty()) {
            sigView =
                std::make_unique<SigCandidateView>(view, *discovered);
            matchView = sigView.get();
        }
        auto hits = matchSigCorpusAny(*matchView, sigCorpus);
        if (!hits) {
            std::cerr << "error: --sig " << opt.sigPath << ": "
                      << hits.error << "\n";
            return 1;
        }
        sigHits = std::move(*hits);
    }

    // --meta-import FILE: function-metadata DB (metadb.cpp) — same
    // Sig-priority db application as --sig, plus the equal-score
    // different-name ambiguity gate (filtered inside
    // runMetaImportMatch). Names land only when this invocation runs
    // the analysis, same rule as --sig.
    MetaImportOutcome metaOutcome;
    size_t metaRenamed = 0;
    size_t metaTypesApplied = 0;
    const bool metaRequested = !opt.metaImportPath.empty();
    if (metaRequested) {
        std::unique_ptr<SigCandidateView> metaView;
        const ProgramView* metaMatchView = &view;
        if (discovered && !discovered->empty()) {
            metaView =
                std::make_unique<SigCandidateView>(view, *discovered);
            metaMatchView = metaView.get();
        }
        const int metaRc =
            runMetaImportMatch(opt.metaImportPath, *metaMatchView,
                               metaOutcome);
        if (metaRc != 0) return metaRc;
    }

    bool skipImport = false;
    bool skipAnalysis = false;
    if (existed) {
        // Fingerprint gate: a .reproj built from a DIFFERENT image must
        // never be silently overwritten — analyst edits live in it.
        auto shaMeta = db.getMeta("image_sha256");
        if (!shaMeta) {
            std::cerr << "error: " << shaMeta.error << "\n";
            return 1;
        }
        bool match = false;
        bool haveFingerprint = false;
        if (shaMeta->has_value()) {
            haveFingerprint = true;
            match = **shaMeta == sha;
        } else {
            auto fpMeta = db.getMeta("import_fingerprint");
            if (!fpMeta) {
                std::cerr << "error: " << fpMeta.error << "\n";
                return 1;
            }
            if (fpMeta->has_value()) {
                haveFingerprint = true;
                try {
                    match = std::stoull(**fpMeta) == fp;
                } catch (...) {
                    match = false;
                }
            }
        }
        if (!match) {
            if (!haveFingerprint) {
                // No image fingerprint at all: either a foreign/empty db.
                // An empty database (no segments) is safe to adopt; a
                // populated one is analyst work we must not clobber.
                auto segs = db.segments();
                if (!segs) {
                    std::cerr << "error: " << segs.error << "\n";
                    return 1;
                }
                if (!segs->empty()) {
                    std::cerr << "error: --reproj: '" << path
                              << "' is a .reproj database with no image "
                                 "fingerprint and existing content; "
                                 "choose a different file\n";
                    return 1;
                }
            } else {
                std::cerr << "error: --reproj: '" << path
                          << "' was built from a different image "
                             "(image sha256 mismatch); refusing to "
                             "overwrite — pick a different file or "
                             "delete it\n";
                return 1;
            }
        } else {
            skipImport = true;
            // Re-analysis is only needed when the db has image rows but
            // no analyzed functions yet (e.g. an import-only database).
            const int64_t fnRows = tableRowCount(db, "functions");
            if (fnRows < 0) return 1;
            skipAnalysis = fnRows > 0;
        }
    }

    if (skipImport) {
        std::cerr << "reproj: '" << path
                  << "' already matches this image; skipping re-import\n";
    } else {
        auto imp = db.importFromImage(img);
        if (!imp) {
            std::cerr << "error: " << imp.error << "\n";
            return 1;
        }
    }

    if (skipAnalysis) {
        std::cerr << "reproj: analysis already present; nothing to do\n";
    } else {
        dc::Analyzer analyzer;
        dc::AnalysisOptions aopt;
        // opt.jobs is already resolved (default = hardware concurrency,
        // --jobs 1 = serial). The analyzer's parallel path produces an
        // identical database at any job count — writes are applied in
        // worklist order on the calling thread.
        aopt.jobs = opt.jobs;
        if (opt.progress) {
            aopt.progress = [](size_t done, size_t total) {
                std::cerr << "reproj: analysis " << done << "/" << total
                          << "\n";
            };
        }
        auto rep = analyzer.analyze(view, db, aopt);
        if (!rep) {
            std::cerr << "error: " << rep.error << "\n";
            return 1;
        }
        if (rep->cancelled) {
            std::cerr << "error: reproj analysis cancelled\n";
            return 1;
        }
        std::cout << "reproj: " << path << "\n"
                  << "  analysis: seeds=" << rep->seedsQueued
                  << " functions_written=" << rep->functionsWritten
                  << " functions_skipped=" << rep->functionsSkipped
                  << " functions_failed=" << rep->functionsFailed
                  << " items=" << rep->itemsWritten
                  << " xrefs=" << rep->xrefsWritten
                  << " strings=" << rep->stringItems
                  << " rust_strings=" << rep->rustStrings
                  << " data_items=" << rep->dataItems << "\n";
        for (const std::string& e : rep->errors) {
            std::cerr << "  warning: analysis: " << e << "\n";
        }
        // --sig names land only on a database this invocation just
        // analyzed (see the sigRequested comment above).
        if (sigRequested) applySigHitNamesToDb(db, sigHits);
        if (metaRequested) {
            metaRenamed = applySigHitNamesToDb(db, metaOutcome.hits);
            // Recovered type payloads seed the database's functions.proto
            // extras fill-if-absent (an existing fn_type_ retype keeps
            // the signature channel) — same fallback-only trust model
            // as the names above, and likewise only on a database this
            // invocation just analyzed.
            metaTypesApplied =
                applyMetaTypesToDb(db, metaOutcome);
        }
    }
    const int rc = printTableCounts(db);
    if (sigRequested) {
        printSigMatchesAny(opt.sigPath, sigCorpus, sigHits, view.arch());
    }
    if (metaRequested) {
        printMetaMatchReport(opt.metaImportPath, metaOutcome.corpus,
                             metaOutcome.hits, metaOutcome.ambiguous,
                             metaRenamed, view.arch());
        if (metaTypesApplied)
            std::cerr << "meta: " << metaTypesApplied
                      << " type seed(s) applied\n";
    }
    // --meta-export FILE with --reproj: export the database's learned
    // function names (analyst renames included) as a dc-funcmeta DB.
    if (!opt.metaExportPath.empty()) {
        const int metaRc =
            runMetaExportFromDb(db, view, opt.metaExportPath);
        if (metaRc != 0) return metaRc;
    }
    return rc;
}

int runReprojBuild(const CliOptions& opt, PipelineContext& ctx) {
    const std::string& path = opt.reprojPath;
    auto& elf = ctx.elf;

    // Adapt the loaded image once: needed both for the fingerprint check
    // and (on a fresh/mismatched-free db) for importFromImage.
    dc::BinaryImage img = dc::BinaryImage::fromElf(*elf);
    // Retain the source file so a later --reproj-export can rebuild a
    // patched binary. ELF inputs overlay patches onto the file image;
    // --raw inputs export as a flat blob at the raw base. Read fresh
    // (not elf->data_) so ELF32 exports stay pristine — ElfFile applies
    // relocations in place.
    img.setSourceFormat(opt.rawBase ? "raw" : "elf32");
    if (auto bytes = readFileBytes(opt.path)) {
        img.setSourceBytes(std::move(*bytes));
    }
    return reprojBuildCore(opt, img, *elf, path, nullptr);
}

int runReprojBuildImage(const CliOptions& opt, dc::BinaryImage& img,
                        const dc::ProgramView& view,
                        const std::vector<ElfSymbol>* discovered) {
    // Loaders already retain source bytes + a format tag (elf64/pe/macho/
    // ihex/srec/raw); top up best-effort for hand-built/older images so
    // --reproj-export still has something to overlay.
    if (img.sourceBytes().empty()) {
        if (auto bytes = readFileBytes(opt.path)) {
            img.setSourceBytes(std::move(*bytes));
        }
    }
    if (img.sourceFormat().empty() && opt.rawBase) {
        img.setSourceFormat("raw");
    }
    return reprojBuildCore(opt, img, view, opt.reprojPath, discovered);
}

}  // namespace clidetail
}  // namespace dc
