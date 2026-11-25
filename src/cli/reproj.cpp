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
//   * --jobs does not apply (Analyzer is single-threaded in slice 1);
//     --progress maps onto the analyzer's progress callback.
//
// --reproj-info is standalone: it needs no ELF input and only reads the
// database (meta keys + per-table row counts).

#include "cli_internal.hpp"

#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/image.hpp"

#include <cstdlib>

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

}  // namespace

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
    return printTableCounts(db);
}

int runReprojBuild(const CliOptions& opt, PipelineContext& ctx) {
    const std::string& path = opt.reprojPath;
    auto& elf = ctx.elf;

    // Adapt the loaded image once: needed both for the fingerprint check
    // and (on a fresh/mismatched-free db) for importFromImage.
    dc::BinaryImage img = dc::BinaryImage::fromElf(*elf);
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
        if (opt.progress) {
            aopt.progress = [](size_t done, size_t total) {
                std::cerr << "reproj: analysis " << done << "/" << total
                          << "\n";
            };
        }
        auto rep = analyzer.analyze(*elf, db, aopt);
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
                  << " data_items=" << rep->dataItems << "\n";
        for (const std::string& e : rep->errors) {
            std::cerr << "  warning: analysis: " << e << "\n";
        }
    }
    return printTableCounts(db);
}

}  // namespace clidetail
}  // namespace dc
