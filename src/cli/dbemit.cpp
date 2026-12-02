// --db-decompile bridge (BUILD_PLAN Phase 1): runs the normal ELF
// decompile pipeline but sources analyst overrides from a .reproj
// project database instead of ignoring it.
//
// What the db contributes, and how it merges with the existing sources
// (DWARF / --load project / --type / --rename):
//
//   * Symbol renames — symbols rows with User priority (the strongest;
//     written by --db-rename/--db-new-function/importProject) are applied
//     to the ELF symbol tables via ElfFile::renameSymbolAt, exactly like
//     --rename does, plus the local `discovered` copy that backs the
//     `functions` pointers on stripped binaries. Auto/Debug/Sig-priority
//     rows (image imports) are NOT re-applied: they already match the
//     ELF and re-applying them would clobber a same-run --rename. Db
//     renames therefore win over --rename for addresses the db covers —
//     they are explicit analyst actions applied last.
//
//   * functions.proto extras — deserialized by ReprojDb::functionExtras
//     into the emit.hpp override types and merged per-channel. Db values
//     win over DWARF/project data for the same function: struct/regName
//     entries overwrite per-register, frameSlots/sourceLocs/lineMarks
//     replace the whole per-function entry.
//
//   * retype signatures — stored as types blobs referenced by
//     "fn_type_<hexaddr>" meta keys (functions.proto is untouched by
//     retype). Parsed with the same grammar as --type and merged
//     field-wise; db-specified fields win over DWARF/--type.
//
//   * comments — gathered per function extent ([entry, end); entry-only
//     when end is unknown) and emitted as `//` lines above each function
//     through the new FnComments emit channel. Comment kind is not
//     distinguished in phase 1.
//
//   * dirty_functions — ignored here: --db-decompile always lifts from
//     the current ELF bytes (the lifter needs ElfFile; db byte_patches
//     and re-analysis are deferred — see USER_MANUAL).
//
// Fingerprint gate: like --reproj, a db whose image_sha256 (or
// import_fingerprint fallback) does not match the loaded ELF is a hard
// error. A db with no fingerprint at all is accepted (it may be an
// import-only or hand-built database).

#include "cli_internal.hpp"

#include "dc/db.hpp"
#include "dc/image.hpp"

#include <cstdio>
#include <filesystem>

namespace dc {
namespace clidetail {
namespace {

// "0x%llx" — the same spelling db.cpp's editHex() uses for fn_type_
// meta keys and the dirty_functions set.
std::string dbHex(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

// Field-wise signature merge: db-specified fields win over whatever
// --type/DWARF/project already put in `dst`. Mirrors the merge style of
// the DWARF/project blocks in runPipeline.
void mergeSigDb(dc::SigOverride& dst, const dc::SigOverride& src) {
    if (src.hasRetType) {
        dst.hasRetType = true;
        dst.retType = src.retType;
        dst.returnsValue = src.returnsValue;
    } else if (!src.returnsValue) {
        // Bare `void` retTok: explicit void return, no ret type.
        dst.returnsValue = false;
        dst.hasRetType = false;
    }
    if (src.hasParams) {
        dst.hasParams = true;
        dst.params = src.params;
    }
    if (src.variadic) dst.variadic = true;
}

}  // namespace

Result<std::unique_ptr<ReprojDb>> openDbForDecompile(const CliOptions& opt,
                                                   PipelineContext& ctx) {
    const std::string& path = opt.dbDecompilePath;
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        return Result<std::unique_ptr<ReprojDb>>::failure(
            "--db-decompile: no such file '" + path + "'");
    }
    auto opened = ReprojDb::open(path);
    if (!opened)
        return Result<std::unique_ptr<ReprojDb>>::failure(opened.error);
    auto db = std::make_unique<ReprojDb>(std::move(opened.value));

    // Fingerprint gate (same rule as --reproj): refuse to apply analyst
    // edits recorded against a different image.
    const dc::BinaryImage img = dc::BinaryImage::fromElf(*ctx.elf);
    const std::string sha = img.sha256();
    const uint64_t fp = img.fingerprint();
    auto shaMeta = db->getMeta("image_sha256");
    if (!shaMeta)
        return Result<std::unique_ptr<ReprojDb>>::failure(shaMeta.error);
    if (shaMeta->has_value() && **shaMeta != sha) {
        return Result<std::unique_ptr<ReprojDb>>::failure(
            "--db-decompile: '" + path + "' was built from a different "
            "image (image sha256 mismatch); refusing to apply its edits\n");
    }
    if (!shaMeta->has_value()) {
        auto fpMeta = db->getMeta("import_fingerprint");
        if (!fpMeta)
            return Result<std::unique_ptr<ReprojDb>>::failure(fpMeta.error);
        if (fpMeta->has_value()) {
            try {
                if (std::stoull(**fpMeta) != fp) {
                    return Result<std::unique_ptr<ReprojDb>>::failure(
                        "--db-decompile: '" + path + "' was built from a "
                        "different image (import fingerprint mismatch); "
                        "refusing to apply its edits\n");
                }
            } catch (...) {
                // Unparseable fingerprint: treat as absent, not fatal.
            }
        }
    }
    return Result<std::unique_ptr<ReprojDb>>::success(std::move(db));
}

Result<void> applyDbRenames(ReprojDb& db, ElfFile& elf,
                            std::vector<ElfSymbol>& discovered) {
    auto syms = db.symbols();
    if (!syms) return Result<void>::failure(syms.error);
    // Only analyst-edit rows apply: User-priority rows are explicit
    // renames; Sig-priority rows are --sig corpus matches (both beat the
    // image-imported Auto names, which are skipped entirely — they would
    // only re-apply ELF names and could clobber a same-run --rename).
    // Debug rows stay unapplied, matching prior behavior. symbols() is
    // ordered (addr, priority, ord, id), so the first row seen per
    // (addr, priority) is the effective one; a stronger priority always
    // replaces a weaker pick and equal priority keeps the later row
    // (same last-wins order the old per-row loop had).
    struct RenamePick {
        SymbolPriority priority;
        std::string name;
    };
    std::unordered_map<Addr, RenamePick> best;
    for (const Symbol& s : *syms) {
        if (s.priority != SymbolPriority::User &&
            s.priority != SymbolPriority::Sig) {
            continue;
        }
        const auto it = best.find(s.addr);
        if (it == best.end() ||
            s.priority <= it->second.priority) {
            best[s.addr] = {s.priority, s.name};
        }
    }
    for (const auto& [addr, pick] : best) {
        elf.renameSymbolAt(addr, pick.name);
        // The local `discovered` vector backs `functions` pointers for
        // stripped binaries (same patching --load performs).
        for (auto& sym : discovered) {
            if (sym.value == addr) sym.name = pick.name;
        }
    }
    return Result<void>::success();
}

Result<void> mergeDbOverrides(ReprojDb& db, PipelineContext& ctx,
                              FnComments& comments) {
    auto fns = db.functions();
    if (!fns) return Result<void>::failure(fns.error);
    for (const FunctionRow& fr : *fns) {
        // functions.proto extras -> emit override maps (db wins per
        // channel entry; see file header for the merge rules).
        auto ex = db.functionExtras(fr.addr);
        if (!ex) return Result<void>::failure(ex.error);
        if (ex->has_value()) {
            const FunctionExtras& e = **ex;
            for (const auto& [reg, so] : e.structs)
                ctx.structOverrides[fr.addr][reg] = so;
            for (const auto& [reg, nm] : e.regNames)
                ctx.regNames[fr.addr][reg] = nm;
            // functions.proto sig channel: previously serialized but
            // never read (retype() uses fn_type_ meta instead). Now
            // honored field-wise — db data is the strongest channel,
            // so src wins per mergeSigDb; --meta-import only seeds it
            // when no fn_type_ retype exists.
            if (e.sig) mergeSigDb(ctx.typeOverrides[fr.addr], *e.sig);
            if (!e.frameSlots.empty())
                ctx.frameSlots[fr.addr] = e.frameSlots;
            if (e.loc) ctx.sourceLocs[fr.addr] = *e.loc;
            if (!e.marks.empty()) {
                auto& marks = ctx.lineMarks[fr.addr];
                marks = e.marks;
                std::sort(marks.begin(), marks.end(),
                          [](const LineMark& a, const LineMark& b) {
                              return a.addr < b.addr;
                          });
            }
        }
        // retype signature (types blob via fn_type_<hex> meta).
        auto tid = db.getMeta("fn_type_" + dbHex(fr.addr));
        if (!tid) return Result<void>::failure(tid.error);
        if (tid->has_value()) {
            Addr typeId = 0;
            try {
                typeId = static_cast<Addr>(
                    std::stoull(**tid, nullptr, 10));
            } catch (...) {
                typeId = 0;
            }
            auto blob = db.getType(typeId);
            if (!blob) return Result<void>::failure(blob.error);
            if (blob->has_value() && !blob->value().empty()) {
                const std::vector<uint8_t>& bytes = blob->value();
                const std::string sig(reinterpret_cast<const char*>(
                                          bytes.data()),
                                      bytes.size());
                SigOverride ov;
                std::string sigError;
                if (parseSigOverride(sig, ov, sigError)) {
                    mergeSigDb(ctx.typeOverrides[fr.addr], ov);
                } else {
                    std::cerr << "warning: --db-decompile: ignoring "
                              "unparseable retype signature '" << sig
                              << "' for " << dbHex(fr.addr) << ": "
                              << sigError << "\n";
                }
            }
        }
        // comments inside the function extent -> FnComments. Entry-addr
        // comments print verbatim; interior comments are prefixed with
        // their address so the // line stays attributable.
        const Addr cend = fr.end > fr.addr ? fr.end : fr.addr + 1;
        auto rows = db.commentsInRange(fr.addr, cend);
        if (!rows) return Result<void>::failure(rows.error);
        for (const Comment& c : *rows) {
            std::string text = c.text;
            if (c.addr != fr.addr) text = dbHex(c.addr) + ": " + text;
            comments[fr.addr].push_back(std::move(text));
        }
    }
    return Result<void>::success();
}

}  // namespace clidetail
}  // namespace dc
