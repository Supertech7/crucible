#include "WorkspaceController.hpp"

#include "MetaDb.hpp"

#include "dc/arch_backend.hpp"
#include "dc/cfg.hpp"
#include "dc/collab.hpp"  // OpKind (applyItemClaim opKind parameter)
#include "dc/elf.hpp"
#include "dc/entropy.hpp"
#include "dc/passes.hpp"
#include "dc/pdb.hpp"
#include "dc/resig.hpp"
#include "dc/rpcproto.hpp"
#include "dc/sig.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QReadWriteLock>
#include <QRunnable>
#include <QSaveFile>
#include <QSet>
#include <QStringList>
#include <QTimer>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

// QRunnable adapter for controller query jobs (autoDelete is on by
// default, so the pool frees each job after run()).
struct QueryJob : QRunnable {
    std::function<void()> fn;
    explicit QueryJob(std::function<void()> f) : fn(std::move(f)) {}
    void run() override { fn(); }
};

}  // namespace

// ---- decompile options ----------------------------------------------------
//
// DecompileOptions packs into this bitmask so worker threads can read it
// with a single atomic load. The defaults reproduce the CLI pipeline's
// output (all steps on, structured emission).
namespace {
constexpr std::uint32_t kOptStructure = 1u << 0;
constexpr std::uint32_t kOptResolveIndirect = 1u << 1;
constexpr std::uint32_t kOptFoldConstData = 1u << 2;
constexpr std::uint32_t kOptRecoverFrame = 1u << 3;
constexpr std::uint32_t kOptAll = kOptStructure | kOptResolveIndirect |
                                 kOptFoldConstData | kOptRecoverFrame;
}  // namespace

WorkspaceController::DecompileOptions
WorkspaceController::decompileOptions() const {
    DecompileOptions opt;
    const std::uint32_t f =
        decompileFlags_.load(std::memory_order_relaxed);
    opt.structure = (f & kOptStructure) != 0;
    opt.resolveIndirect = (f & kOptResolveIndirect) != 0;
    opt.foldConstData = (f & kOptFoldConstData) != 0;
    opt.recoverFrame = (f & kOptRecoverFrame) != 0;
    return opt;
}

void WorkspaceController::setDecompileOptions(
    const DecompileOptions& options) {
    std::uint32_t f = 0;
    if (options.structure) f |= kOptStructure;
    if (options.resolveIndirect) f |= kOptResolveIndirect;
    if (options.foldConstData) f |= kOptFoldConstData;
    if (options.recoverFrame) f |= kOptRecoverFrame;
    decompileFlags_.store(f, std::memory_order_relaxed);
}

WorkspaceController::WorkspaceController(QObject* parent) : QObject(parent),
    decompileFlags_(kOptAll) {
    // Bound the pool: decompile/CFG jobs are heavyweight, and
    // superseded requests are dropped on delivery anyway, so there is
    // no benefit in running one per core.
    queryPool_.setMaxThreadCount(4);
}

WorkspaceController::~WorkspaceController() {
    stopAnalysis();
    // Drain the query pool before members are torn down: in-flight jobs
    // capture `this` and read view_/db_, so they must all be finished
    // (or dequeued) while the object is still alive. Their trailing
    // QMetaObject::invokeMethod deliveries are context-guarded and are
    // simply dropped during ~QObject.
    queryPool_.clear();
    queryPool_.waitForDone();
}

const dc::ArchInfo& WorkspaceController::archInfo() const {
    if (view_) {
        if (const dc::ArchInfo* ai = dc::archById(view_->arch())) return *ai;
    }
    return dc::rv32Arch();
}

dc::Addr WorkspaceController::entryPoint() const {
    return view_ ? view_->entry() : 0;
}

bool WorkspaceController::openImage(const QString& path, QString* error) {
    // Stop any in-flight analysis of the previous image first: it reads
    // view_, which is about to be replaced.
    stopAnalysis();

    const std::string ps = path.toUtf8().toStdString();

    // Load into locals first so the (potentially slow) file I/O does
    // not hold queryLock_ and queries against the current image can
    // keep running until the swap below. Locals are declared in
    // ownership order: imageView_ borrows *newImage_, so it is
    // destroyed first on the failure path.
    std::unique_ptr<dc::ElfFile> newElf;
    std::unique_ptr<dc::BinaryImage> newImage;
    std::unique_ptr<dc::ImageProgramView> newImageView;
    dc::ProgramView* newView = nullptr;
    QString loadError;

    // Preferred path: ElfFile — the decompiler's native ELF32 loader.
    // (ELF64/PE/Mach-O fail here and fall through to BinaryImage.)
    if (auto elf = dc::ElfFile::load(ps)) {
        newElf = std::make_unique<dc::ElfFile>(std::move(*elf));
        newView = newElf.get();
    } else {
        // Format-agnostic fallback: ELF64, PE/PE+, Mach-O, Intel HEX,
        // S-record (bare raw binaries are not auto-detected — they need
        // an explicit base via BinaryImage::loadRawImage).
        auto img = dc::BinaryImage::load(ps);
        if (!img) {
            loadError = QString::fromUtf8(img.error.c_str());
        } else {
            newImage = std::make_unique<dc::BinaryImage>(std::move(*img));
            newImageView =
                std::make_unique<dc::ImageProgramView>(*newImage);
            newView = newImageView.get();
        }
    }

    if (!newView) {
        if (error) *error = loadError;
        emit imageLoadFailed(path, loadError);
        return false;
    }

    // Auto-discover sibling `<dir>/<stem>.pdb` for PE images (non-fatal
    // if missing or corrupt). Performed outside queryLock_ alongside
    // image loading.
    QString newPdbPath;
    int newPdbTypeCount = 0;
    if (newImage && newImage->sourceFormat() == "pe") {
        const QFileInfo fi(path);
        const QString candidate =
            QDir(fi.absolutePath())
                .filePath(fi.completeBaseName() + QStringLiteral(".pdb"));
        const QFileInfo pdbFi(candidate);
        if (pdbFi.exists() && pdbFi.isFile()) {
            auto pdb = dc::PdbFile::load(candidate.toUtf8().toStdString());
            if (pdb) {
                newPdbPath = pdbFi.absoluteFilePath();
                newPdbTypeCount = static_cast<int>(pdb->types().size());
            }
        }
    }

    // Swap image state under the write lock: waits for in-flight query
    // jobs (they hold the read side) so view_/db_ are never freed under
    // a running query. The generation bump + pool clear drop results
    // computed against the previous image.
    {
        QWriteLocker locker(&queryLock_);
        ++queryGen_;
        queryPool_.clear();
        // Drop the old decorator while its inner view is still alive;
        // the fresh one below wraps the new backend with an empty patch
        // set (bytePatches_ is cleared further down).
        patchedView_.reset();
        elf_ = std::move(newElf);
        image_ = std::move(newImage);
        imageView_ = std::move(newImageView);
        view_ = newView;
        patchedView_ =
            std::make_unique<dc::PatchedProgramView>(*newView);
        imagePath_ = path;
        pdbPath_ = std::move(newPdbPath);
        pdbTypeCount_ = newPdbTypeCount;
        // Session rename overrides, signature overrides and the collab
        // structural-op overlays are per-image.
        {
            QWriteLocker nlocker(&namesLock_);
            nameOverrides_.clear();
            sigOverrides_.clear();
            collabFunctions_.clear();
            functionEndOverrides_.clear();
        }
        {
            QWriteLocker plocker(&patchesLock_);
            bytePatches_.clear();
        }
    }
    // Per-image re-analysis state: no patches are owed against the new
    // image, no debounce timer is pending (its context-bound shot is
    // harmless anyway — startReanalysis() re-checks view_/db_), and
    // peer xref overrides / item claims do not carry across images.
    analysisDirty_ = false;
    reanalysisScheduled_ = false;
    xrefOverrides_.clear();
    itemClaims_.clear();

    emit imageLoaded(path);
    startAnalysis();
    return true;
}

// ---- background auto-analysis -------------------------------------------

void WorkspaceController::startAnalysis() {
    if (!view_) return;

    // Fresh in-memory .reproj database; the Analyzer fills functions,
    // items and the xref graph. Created here (GUI thread) so a schema
    // failure surfaces synchronously instead of inside the worker.
    auto opened = dc::ReprojDb::open(":memory:");
    if (!opened) {
        emit analysisFinished(false, QString::fromUtf8(opened.error.c_str()));
        return;
    }
    auto newDb = std::make_unique<dc::ReprojDb>(std::move(opened.value));
    // Write side: xrefsFor reads the db_ pointer under the read lock.
    {
        QWriteLocker locker(&queryLock_);
        db_ = std::move(newDb);
    }

    analyzer_.reset();
    // Analyze through the patch-aware decorator, not the pristine
    // backend: patches that landed between openImage() and this pass
    // (or mid-pass — the patch set swaps atomically per read) are
    // already reflected, and analysisDirty_ schedules a follow-up
    // pass for anything that raced.
    const dc::ProgramView* view = patchedView_.get();
    dc::ReprojDb* db = db_.get();
    const std::uint64_t gen = ++analysisGen_;
    analysisThread_ = QThread::create([this, view, db, gen]() {
        dc::AnalysisOptions opt;
        // Parallel build half: bounded worker pool inside analyze();
        // db writes stay serialized on this thread (see disasm.hpp).
        const unsigned hw = std::thread::hardware_concurrency();
        opt.jobs = std::min(8u, std::max(1u, hw));
        auto rep = analyzer_.analyze(*view, *db, opt);
        const bool ok = rep.has_value();
        const QString err = ok ? QString()
                               : QString::fromUtf8(rep.error.c_str());
        // Queued delivery on the GUI thread: sets analysisReady_ and
        // emits analysisFinished. The context object (this) drops the
        // call if the controller is destroyed first.
        QMetaObject::invokeMethod(
            this,
            [this, ok, err, gen]() {
                if (gen != analysisGen_) return;  // superseded run
                if (analysisThread_) {
                    analysisThread_->wait();
                    analysisThread_->deleteLater();
                    analysisThread_ = nullptr;
                }
                if (ok) {
                    // Write side: query workers read analysisReady_/db_
                    // under the read lock, so the flip must exclude them.
                    {
                        QWriteLocker locker(&queryLock_);
                        analysisReady_ = true;
                    }
                    emit analysisFinished(true, QString());
                    // A PatchBytes op landed while this pass ran (or
                    // before it): the db reflects patchedView_ reads
                    // but mid-run patch swaps can leave stragglers —
                    // run the convergence pass.
                    if (analysisDirty_) scheduleReanalysis();
                } else {
                    emit analysisFinished(false, err);
                }
            },
            Qt::QueuedConnection);
    });
    analysisThread_->start();
}

void WorkspaceController::stopAnalysis() {
    ++analysisGen_;  // invalidate any in-flight delivery
    if (analysisThread_) {
        analyzer_.cancel();  // analyze() polls this between work items
        analysisThread_->wait();
        analysisThread_->deleteLater();
        analysisThread_ = nullptr;
    }
    // Write side: query workers read db_/analysisReady_ under the read
    // lock (xrefsFor), so dropping them must exclude in-flight queries.
    {
        QWriteLocker locker(&queryLock_);
        db_.reset();
        analysisReady_ = false;
    }
}

// ---- patch-triggered re-analysis -----------------------------------------
//
// Why a fresh db instead of Analyzer::markFunctionDirty + a second
// analyze() into db_: ReprojDb is a single unsynchronized sqlite3*
// handle. The initial analyze() is safe only because db_ is unpublished
// until analysisReady_ flips; a second pass into the LIVE db_ would
// race every query worker (xrefsFor/commentsAt) and every GUI-thread
// mutation (applyXref/addComment/setCommentAt) that holds the read or
// write side of queryLock_. Building into a private ReprojDb needs no
// locking at all — patchedView_ is const and its patch snapshots are
// atomic — and the swap is one short write-lock section. The cost is a
// FULL rebuild per patch burst (no incremental skip: the fresh db has
// no functions rows), which is the same cost as image-open analysis —
// acceptable because collab PatchBytes ops are rare, human-paced
// events, and the pass runs on the background analysis thread while
// the old db keeps serving every query.
//
// Session state that must survive the swap:
//   * comments — the session db's comment multiset is copied row-for-
//     row (addComment preserves duplicates; ids are irrelevant to the
//     GUI). Mutations landing mid-pass went into the OLD db_ and are
//     captured by this end-of-pass copy.
//   * xref overrides — peer AddXref/RemoveXref desired end-states
//     (xrefOverrides_) are replayed; analyze()'s clearFunctionRows
//     would otherwise drop manual edges inside rebuilt extents and
//     resurrect peer-removed auto edges.
//   * function renames — NOT copied: the GUI never reads db_
//     functions.name/symbols rows (inventory/labels come from the
//     view + nameOverrides_), and writeFnRows re-derives names from
//     the (rename-aware) view anyway.
//   * CreateFunction/SetFunctionEnd — session overlays
//     (collabFunctions_/functionEndOverrides_), untouched by the swap.
//     Known gap (pre-existing): the Analyzer seeds only view symbols,
//     so collab-created functions never gain caller xref rows — they
//     show callee rows from the lifted IR only.
//   * MakeCode/MakeData/Undefine — itemClaims_, replayed into the
//     fresh db BEFORE analyze() runs (see startReanalysis): analyst
//     item rows steer the pass's seed-skip/claim rules and their
//     dirty_functions meta, matching persisted-.reproj semantics.
//     Unlike the post-pass comment/xref replay, claims must exist
//     before the pass starts.

void WorkspaceController::scheduleReanalysis() {
    // GUI thread only (applyBytePatch / analysisFinished deliveries).
    if (reanalysisScheduled_) return;
    reanalysisScheduled_ = true;
    // Debounce: a burst of PatchBytes ops (one remoteEdits batch, or
    // several poll ticks) coalesces into a single pass. The context-
    // bound shot is dropped if the controller dies first; openImage
    // resets the flag and startReanalysis re-validates anyway.
    QTimer::singleShot(400, this, [this] {
        reanalysisScheduled_ = false;
        startReanalysis();
    });
}

void WorkspaceController::startReanalysis() {
    // GUI thread only.
    if (!view_ || !analysisDirty_) return;
    // An analysis pass (initial or re-) is already in flight, or there
    // is no live db to replace (initial analysis failed — nothing to
    // invalidate into). Either way analysisDirty_ stays set: the
    // in-flight pass's completion re-schedules via the same flag.
    if (analysisThread_ || !db_ || !analysisReady_) return;
    // Consumed: patches landing while this pass runs re-set it.
    analysisDirty_ = false;

    const dc::ProgramView* pview = patchedView_.get();
    const std::uint64_t gen = ++analysisGen_;
    analyzer_.reset();
    // Item-claim snapshot (GUI thread): replayed into the fresh db
    // BEFORE analyze() — claims steer the pass exactly like analyst
    // items in a persisted .reproj. Captured by value so the worker
    // never touches GUI-thread state.
    const QVector<ItemClaim> claims = itemClaims_;
    analysisThread_ = QThread::create(
        [this, pview, gen, claims]() {
            QString err;
            bool ok = false;
            std::unique_ptr<dc::ReprojDb> newDb;
            auto opened = dc::ReprojDb::open(":memory:");
            if (opened) {
                newDb = std::make_unique<dc::ReprojDb>(
                    std::move(opened.value));
                // Pre-pass replay: item claims must exist before
                // analyze() — they steer seedSkipped/claimRange and
                // seed the dirty_functions meta the pass consumes.
                // Arrival order is the converged op order, so plain
                // sequential application reproduces the shared state.
                for (const ItemClaim& c : claims) {
                    auto cr = claimToDb(*newDb, c);
                    if (!cr) {
                        ok = false;
                        err = QString::fromUtf8(cr.error.c_str());
                        break;
                    }
                }
                if (err.isEmpty()) {
                    dc::AnalysisOptions opt;
                    const unsigned hw =
                        std::thread::hardware_concurrency();
                    opt.jobs = std::min(8u, std::max(1u, hw));
                    auto rep = analyzer_.analyze(*pview, *newDb, opt);
                    // cancelledRun() reports success with rep.cancelled —
                    // treat it as a failure here: the rolled-back db is
                    // empty and must NOT be swapped in. (cancel() only
                    // comes from stopAnalysis, which also bumps
                    // analysisGen_, so this is belt-and-braces.)
                    ok = rep.has_value() && !rep->cancelled;
                    if (!ok) {
                        err = rep.has_value()
                                  ? QStringLiteral("cancelled")
                                  : QString::fromUtf8(rep.error.c_str());
                    }
                }
            } else {
                err = QString::fromUtf8(opened.error.c_str());
            }
            QMetaObject::invokeMethod(
                this,
                [this, ok, err, gen,
                 newDb = std::move(newDb)]() mutable {
                    if (gen != analysisGen_) return;  // superseded
                    if (analysisThread_) {
                        analysisThread_->wait();
                        analysisThread_->deleteLater();
                        analysisThread_ = nullptr;
                    }
                    if (!ok || !newDb) {
                        // Keep serving the previous db — stale but a
                        // consistent snapshot. Re-arm the dirty flag
                        // so the state stays honest and the next patch
                        // retries the pass.
                        analysisDirty_ = true;
                        emit analysisFinished(false, err);
                        return;
                    }
                    {
                        // Write side: no query worker or GUI mutation
                        // may observe the swap mid-copy. The old db_
                        // stays valid until db_ is replaced below.
                        QWriteLocker locker(&queryLock_);
                        if (db_) {
                            // Comments: copy the whole multiset —
                            // addComment inserts unconditionally, so
                            // duplicate (addr,kind) rows survive and
                            // mid-pass mutations (which landed in the
                            // old db_) are captured.
                            auto cs = db_->commentsInRange(
                                0, static_cast<dc::Addr>(
                                       std::numeric_limits<
                                           int64_t>::max()));
                            if (cs) {
                                for (const dc::Comment& c : *cs) {
                                    (void)newDb->addComment(
                                        c.addr, c.kind, c.text);
                                }
                            }
                        }
                        // Xref overrides: replay desired end-state —
                        // adds dedup against analyzer-generated edges,
                        // removes delete regenerated edges the peer
                        // had suppressed.
                        for (const auto& kv : xrefOverrides_) {
                            const dc::Addr from = std::get<0>(kv.first);
                            const dc::Addr to = std::get<1>(kv.first);
                            const int kind = std::get<2>(kv.first);
                            if (kv.second) {
                                (void)newDb->addManualXref(
                                    from, to,
                                    static_cast<uint8_t>(kind));
                            } else {
                                (void)newDb->removeXref(
                                    from, to,
                                    static_cast<uint8_t>(kind));
                            }
                        }
                        db_ = std::move(newDb);
                        analysisReady_ = true;
                    }
                    // analysisFinished is also the views' refresh
                    // trigger (xrefs panel, comment layer, decompile).
                    emit analysisFinished(true, QString());
                    // Patches that landed while this pass ran re-set
                    // analysisDirty_ — schedule the convergence pass.
                    if (analysisDirty_) scheduleReanalysis();
                },
                Qt::QueuedConnection);
        });
    analysisThread_->start();
}

// ---- inventory -----------------------------------------------------------

QList<WorkspaceController::FunctionInfo> WorkspaceController::functions() const {
    QList<FunctionInfo> out;
    if (!view_) return out;

    // One read-lock acquisition for the whole inventory: overrides are
    // sparse, but per-row locking would still be wasteful.
    QReadLocker nlocker(&namesLock_);

    const auto add = [&](const dc::ElfSymbol& s) {
        FunctionInfo fi;
        fi.addr = s.value;
        fi.name = QString::fromUtf8(s.name.c_str());
        if (auto it = nameOverrides_.find(fi.addr);
            it != nameOverrides_.end())
            fi.name = QString::fromUtf8(it->second.c_str());
        if (fi.name.isEmpty()) {
            fi.name = QStringLiteral("sub_0x%1").arg(fi.addr, 0, 16);
        }
        fi.size = s.size;
        // Collab SetFunctionEnd replay: the analyst-chosen exclusive
        // end overrides the symbol-derived size (session-scoped).
        if (auto it = functionEndOverrides_.find(fi.addr);
            it != functionEndOverrides_.end() && it->second > fi.addr)
            fi.size = it->second - fi.addr;
        out.append(fi);
    };

    for (const dc::ElfSymbol* s : view_->functions()) add(*s);
    for (const dc::ElfSymbol& s : view_->discoveredSymbols()) add(s);

    // Collab CreateFunction replay: session-created entries the image
    // has no symbol for (peers' create-function ops). Skipped when the
    // address is already inventoried — the symbol row wins and only
    // its end override applies (handled in `add` above).
    {
        QSet<dc::Addr> present;
        present.reserve(out.size());
        for (const FunctionInfo& f : out) present.insert(f.addr);
        for (const dc::Addr entry : collabFunctions_) {
            if (present.contains(entry)) continue;
            FunctionInfo fi;
            fi.addr = entry;
            // namesLock_ read side is already held above — look the
            // override up directly (overrideName() would re-lock).
            if (auto it = nameOverrides_.find(entry);
                it != nameOverrides_.end())
                fi.name = QString::fromUtf8(it->second.c_str());
            if (fi.name.isEmpty())
                fi.name = QStringLiteral("sub_0x%1").arg(entry, 0, 16);
            if (auto it = functionEndOverrides_.find(entry);
                it != functionEndOverrides_.end() && it->second > entry)
                fi.size = it->second - entry;
            out.append(fi);
        }
    }
    std::sort(out.begin(), out.end(),
              [](const FunctionInfo& a, const FunctionInfo& b) { return a.addr < b.addr; });
    return out;
}

QList<QPair<dc::Addr, QString>> WorkspaceController::strings() const {
    QList<QPair<dc::Addr, QString>> out;
    if (!view_) return out;
    for (const dc::ElfString& s : view_->strings()) {
        out.append({s.addr, QString::fromUtf8(s.text.c_str())});
    }
    return out;
}

QList<WorkspaceController::FunctionInfo> WorkspaceController::objects() const {
    QList<FunctionInfo> out;
    if (!view_) return out;

    // Same read-lock pattern as functions(): one acquisition for the
    // whole inventory.
    QReadLocker nlocker(&namesLock_);
    for (const dc::ElfSymbol& s : view_->objects()) {
        FunctionInfo fi;
        fi.addr = s.value;
        fi.name = QString::fromUtf8(s.name.c_str());
        if (fi.name.isEmpty()) {
            fi.name = QStringLiteral("sub_0x%1").arg(fi.addr, 0, 16);
        }
        fi.size = s.size;
        out.append(fi);
    }
    std::sort(out.begin(), out.end(),
              [](const FunctionInfo& a, const FunctionInfo& b) { return a.addr < b.addr; });
    return out;
}

// ---- comments (session analysis db) ---------------------------------------
//
// The session ReprojDb (db_) is ":memory:"-backed and filled by the
// background Analyzer; its comments table is the same store the CLI's
// --db-comment writes into a .reproj file. Reads mirror xrefsFor's
// `db_ && analysisReady_` gate; writes take the queryLock_ write side
// like renameFunction's db_ mutation.

namespace {

const char* commentKindName(uint8_t kind) {
    switch (kind) {
        case dc::kCommentPre:             return "pre";
        case dc::kCommentPost:            return "post";
        case dc::kCommentEol:             return "eol";
        case dc::kCommentRepeatable:      return "repeatable";
        case dc::kCommentFunctionHeader:  return "function";
        default:                          return "unknown";
    }
}

// Empty kind maps to eol (the db default / --db-comment default).
bool parseCommentKind(const QString& kind, uint8_t& out) {
    const QString k = kind.trimmed().toLower();
    if (k.isEmpty() || k == QLatin1String("eol")) {
        out = dc::kCommentEol;
        return true;
    }
    if (k == QLatin1String("pre")) { out = dc::kCommentPre; return true; }
    if (k == QLatin1String("post")) { out = dc::kCommentPost; return true; }
    if (k == QLatin1String("repeatable")) {
        out = dc::kCommentRepeatable;
        return true;
    }
    if (k == QLatin1String("function")) {
        out = dc::kCommentFunctionHeader;
        return true;
    }
    return false;
}

WorkspaceController::CommentInfo toCommentInfo(const dc::Comment& c) {
    WorkspaceController::CommentInfo ci;
    ci.id = c.id;
    ci.addr = c.addr;
    ci.kind = QString::fromLatin1(commentKindName(c.kind));
    ci.text = QString::fromUtf8(c.text.c_str());
    return ci;
}

}  // namespace

QList<WorkspaceController::CommentInfo>
WorkspaceController::commentsAt(dc::Addr addr) const {
    QList<CommentInfo> out;
    if (!view_ || !db_ || !analysisReady_) return out;
    auto cs = db_->commentsAt(addr);
    if (!cs) return out;
    for (const dc::Comment& c : *cs) out.append(toCommentInfo(c));
    return out;
}

QList<WorkspaceController::CommentInfo>
WorkspaceController::allComments(quint64 limit) const {
    QList<CommentInfo> out;
    if (!view_ || !db_ || !analysisReady_) return out;
    // commentsInRange binds its bounds as int64_t, so the widest usable
    // end is INT64_MAX (same clamp sarifFindings uses).
    auto cs = db_->commentsInRange(
        0, static_cast<dc::Addr>(std::numeric_limits<int64_t>::max()));
    if (!cs) return out;
    for (const dc::Comment& c : *cs) {
        if (static_cast<quint64>(out.size()) >= limit) break;
        out.append(toCommentInfo(c));
    }
    return out;
}

bool WorkspaceController::addComment(dc::Addr addr, const QString& kind,
                                     const QString& text,
                                     QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (text.trimmed().isEmpty()) {
        if (error) *error = QStringLiteral("empty comment text");
        return false;
    }
    uint8_t k = dc::kCommentEol;
    if (!parseCommentKind(kind, k)) {
        if (error)
            *error = QStringLiteral(
                "invalid comment kind '%1' (pre|post|eol|repeatable|"
                "function)").arg(kind);
        return false;
    }
    // Write side of queryLock_: db_ readers (xrefsFor et al.) hold the
    // read side, so the mutation must exclude in-flight queries — same
    // rule as renameFunction's db_->renameFunction. Scoped so the
    // commentChanged signal emits AFTER the lock is released (its
    // receivers re-issue queries).
    bool ok = false;
    {
        QWriteLocker locker(&queryLock_);
        if (!db_ || !analysisReady_) {
            if (error)
                *error = QStringLiteral(
                    "no session database (image analysis not ready)");
            return false;
        }
        const std::string utf8 = text.toUtf8().toStdString();
        auto r = db_->addComment(addr, k, utf8);
        if (!r) {
            if (error) *error = QString::fromUtf8(r.error.c_str());
            return false;
        }
        ok = true;
    }
    if (ok) emit commentChanged(addr);
    return ok;
}

bool WorkspaceController::setCommentAt(dc::Addr addr,
                                      const QString& kind,
                                      const QString& text,
                                      QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (text.trimmed().isEmpty()) {
        if (error) *error = QStringLiteral("empty comment text");
        return false;
    }
    uint8_t k = dc::kCommentEol;
    if (!parseCommentKind(kind, k)) {
        if (error)
            *error = QStringLiteral(
                "invalid comment kind '%1' (pre|post|eol|repeatable|"
                "function)").arg(kind);
        return false;
    }
    // Same write-side hold as addComment: db_ mutation must exclude
    // in-flight query readers. Scoped so commentChanged emits after
    // the lock is released.
    bool ok = false;
    {
        QWriteLocker locker(&queryLock_);
        if (!db_ || !analysisReady_) {
            if (error)
                *error = QStringLiteral(
                    "no session database (image analysis not ready)");
            return false;
        }
        const std::string utf8 = text.toUtf8().toStdString();
        auto r = db_->setComment(addr, k, utf8);
        if (!r) {
            if (error) *error = QString::fromUtf8(r.error.c_str());
            return false;
        }
        ok = true;
    }
    if (ok) emit commentChanged(addr);
    return ok;
}

// ---- collab structural ops (remote peer replay) -------------------------
//
// The session overlays below mirror what SyncEngine::applyToDb writes
// into a real .reproj — except the workspace views the image through a
// read-only ProgramView, so byte patches live in a query-time overlay
// and function ops in session maps rather than db rows. Everything is
// session-scoped: lost when the image closes, exactly like renames on
// non-ElfFile views.

void WorkspaceController::syncBytePatchesToView() {
    if (!patchedView_) return;
    std::vector<dc::PatchedProgramView::Patch> patches;
    {
        QReadLocker locker(&patchesLock_);
        patches.reserve(static_cast<size_t>(bytePatches_.size()));
        for (const BytePatch& p : bytePatches_) {
            const char* d = p.bytes.constData();
            patches.push_back(
                {p.addr,
                 std::vector<uint8_t>(
                     reinterpret_cast<const uint8_t*>(d),
                     reinterpret_cast<const uint8_t*>(d) +
                         static_cast<size_t>(p.bytes.size()))});
        }
    }
    patchedView_->setPatches(std::move(patches));
}

bool WorkspaceController::applyBytePatch(dc::Addr addr,
                                         const QByteArray& bytes,
                                         QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (bytes.isEmpty()) {
        if (error) *error = QStringLiteral("empty patch");
        return false;
    }
    constexpr qsizetype kMaxPatch = 1 << 20;  // 1 MiB per op
    if (bytes.size() > kMaxPatch) {
        if (error)
            *error = QStringLiteral("patch too large (%1 bytes)")
                         .arg(bytes.size());
        return false;
    }
    // The overlay can only show what the image backs — reject patches
    // over unmapped space up front (mirrors ReprojDb::patchBytes'
    // coverage requirement).
    if (!view_->view(addr, static_cast<size_t>(bytes.size()))) {
        if (error)
            *error = QStringLiteral(
                "0x%1..0x%2 is not fully backed by the image")
                         .arg(addr, 0, 16)
                         .arg(addr + static_cast<dc::Addr>(bytes.size()),
                              0, 16);
        return false;
    }
    {
        QWriteLocker locker(&patchesLock_);
        bytePatches_.append({addr, bytes});
        // Bound the overlay: collab sessions are long-lived and a hostile
        // peer could otherwise grow it without limit. 4096 patches cover
        // any realistic session; oldest entries drop first.
        constexpr int kMaxPatches = 4096;
        while (bytePatches_.size() > kMaxPatches) bytePatches_.removeFirst();
    }
    // Publish the new set to the view decorator (immutable snapshot
    // swap — in-flight queries keep their consistent view).
    syncBytePatchesToView();
    // The session analysis db's function/item/xref rows were computed
    // from pre-patch bytes: mark it stale and schedule the background
    // re-analysis (debounced — a burst of peer patches coalesces).
    // analysisDirty_ is also set when the pass can't launch yet (no
    // live db / analysis in flight); the completion path re-checks it.
    analysisDirty_ = true;
    scheduleReanalysis();
    return true;
}

bool WorkspaceController::applyXref(dc::Addr from, dc::Addr to, int kind,
                                    bool add, QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (kind < 0 || kind > dc::kXrefTailCall) {
        if (error)
            *error = QStringLiteral("bad xref kind %1").arg(kind);
        return false;
    }
    // Write side of queryLock_: db_ readers (xrefsFor et al.) hold the
    // read lock, and the Analyzer owns db_ until analysisReady_ — same
    // gate as setCommentAt.
    QWriteLocker locker(&queryLock_);
    if (!db_ || !analysisReady_) {
        if (error)
            *error = QStringLiteral(
                "no session database (image analysis not ready)");
        return false;
    }
    if (add) {
        auto r = db_->addManualXref(from, to, static_cast<uint8_t>(kind));
        if (!r) {
            if (error) *error = QString::fromUtf8(r.error.c_str());
            return false;
        }
    } else {
        auto r = db_->removeXref(from, to, static_cast<uint8_t>(kind));
        if (!r) {
            if (error) *error = QString::fromUtf8(r.error.c_str());
            return false;
        }
        // r->value()==false just means no matching row existed — the
        // desired end state (no such xref) already holds.
    }
    // Record the desired end-state for re-analysis replay: analyze()
    // clears and rewrites xref rows inside rebuilt function extents,
    // which would drop manual edges and resurrect peer-removed auto
    // edges. GUI-thread state (see xrefOverrides_ in the header).
    xrefOverrides_[std::make_tuple(from, to, kind)] = add;
    return true;
}

bool WorkspaceController::applyFunctionCreate(dc::Addr addr,
                                              QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (!view_->isExecutableAddress(addr)) {
        if (error)
            *error = QStringLiteral("0x%1 is not an executable address")
                         .arg(addr, 0, 16);
        return false;
    }
    QWriteLocker nlocker(&namesLock_);
    collabFunctions_.insert(addr);
    return true;
}

bool WorkspaceController::applyFunctionEnd(dc::Addr addr, dc::Addr end,
                                           QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    // Resolve interior addresses to the function entry — the override
    // map is keyed by entry, same as nameOverrides_.
    dc::Addr entry = addr;
    dc::ElfSymbol sym;
    QString seedErr;
    if (functionSeed(addr, &sym, &seedErr)) entry = sym.value;
    if (entry == 0 || end <= entry) {
        if (error)
            *error = QStringLiteral(
                "bad function end 0x%1 for 0x%2")
                         .arg(end, 0, 16)
                         .arg(entry, 0, 16);
        return false;
    }
    QWriteLocker nlocker(&namesLock_);
    functionEndOverrides_[entry] = end;
    return true;
}

dc::Result<void> WorkspaceController::claimToDb(dc::ReprojDb& db,
                                                const ItemClaim& claim) {
    // Mirrors SyncEngine::applyToDb's MakeCode/MakeData/Undefine arms —
    // the itemKind stored on the claim selects the same public op so
    // interval surgery + dirty-marking stay identical to a real
    // .reproj apply.
    switch (claim.itemKind) {
        case dc::kItemCode:
            return db.makeCode(claim.addr, claim.len);
        case dc::kItemData:
            return db.makeData(claim.addr, claim.len, claim.typeId,
                               claim.count);
        case dc::kItemUnexplored:
            return db.undefine(claim.addr, claim.len);
        default:
            return dc::Result<void>::failure("bad item kind");
    }
}

bool WorkspaceController::applyItemClaim(dc::Addr addr, quint64 len,
                                         int opKind, qint64 typeId,
                                         quint64 count,
                                         QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    uint8_t itemKind;
    switch (static_cast<dc::OpKind>(opKind)) {
        case dc::OpKind::MakeCode: itemKind = dc::kItemCode; break;
        case dc::OpKind::MakeData: itemKind = dc::kItemData; break;
        case dc::OpKind::Undefine: itemKind = dc::kItemUnexplored; break;
        default:
            if (error)
                *error = QStringLiteral("not an item-claim op kind");
            return false;
    }
    // ReprojDb item ops take a u32 length and reject 0/wrap; the op
    // payload's u64 len must fit before it reaches the db.
    if (len == 0 || len > 0xffffffffull ||
        addr + static_cast<dc::Addr>(len) < addr) {
        if (error)
            *error = QStringLiteral("bad claim range 0x%1 len 0x%2")
                         .arg(addr, 0, 16)
                         .arg(len, 0, 16);
        return false;
    }
    ItemClaim claim;
    claim.addr = addr;
    claim.len = static_cast<uint32_t>(len);
    claim.itemKind = itemKind;
    claim.typeId = static_cast<int32_t>(typeId);
    claim.count = static_cast<uint32_t>(count);

    // Same gate as applyXref: the session db exists only while the
    // analyzer owns it — item claims are db rows, so they cannot land
    // before analysisReady_ (the claim is skipped, not queued).
    {
        QWriteLocker locker(&queryLock_);
        if (!db_ || !analysisReady_) {
            if (error)
                *error = QStringLiteral(
                    "no session database (image analysis not ready)");
            return false;
        }
        auto r = claimToDb(*db_, claim);
        if (!r) {
            if (error) *error = QString::fromUtf8(r.error.c_str());
            return false;
        }
    }
    // Record for re-analysis replay (arrival order = converged op
    // order). Bounded like the patch overlay: collab sessions are
    // long-lived and a hostile peer could otherwise grow it.
    itemClaims_.append(claim);
    constexpr int kMaxItemClaims = 4096;
    while (itemClaims_.size() > kMaxItemClaims) itemClaims_.removeFirst();
    // Item ops dirty-mark covering functions (invalidateCodeRange ->
    // dirty_functions meta): the session db's analysis rows are stale
    // exactly like after a byte patch, so schedule the same fresh-db
    // re-analysis — the replayed claims steer that pass.
    analysisDirty_ = true;
    scheduleReanalysis();
    return true;
}

QList<WorkspaceController::EntropyRegionInfo>
WorkspaceController::entropyRegions() const {
    QList<EntropyRegionInfo> out;
    if (!view_) return out;
    // Default EntropyScanOptions (256B window, step 128, 7.0 threshold,
    // 512B min region) — same numbers the --entropy CLI reports.
    for (const dc::EntropyRegion& r : dc::scanEntropy(*view_)) {
        EntropyRegionInfo ri;
        ri.start = r.start;
        ri.end = r.start + r.size;
        ri.section = QString::fromUtf8(r.section.c_str());
        ri.meanEntropy = r.entropy;
        ri.peakEntropy = r.peak;
        ri.size = r.size;
        ri.executable = r.executable;
        out.append(ri);
    }
    return out;
}

// ---- disassembly ---------------------------------------------------------

// Shared linear-decode loop for disassembleFunction/disassembleRange.
// Decodes [start, end) with the view's IArchBackend; undecodable bytes
// resync by minInsnBytes and print as .byte lines. `guard` caps total
// lines so a hostile extent cannot spin the UI. Reads go through
// patchedView_ — the session byte-patch overlay (collab PatchBytes
// replay) is applied inside the decorator, so disasm sees the same
// patched bytes decompile/CFG do.
QVector<WorkspaceController::DisasmLine> WorkspaceController::decodeRange(
    dc::Addr start, dc::Addr end, size_t maxLines) const {
    QVector<DisasmLine> lines;
    const dc::IArchBackend* backend = dc::backendFor(view_->arch());
    if (!backend || end <= start) return lines;

    const size_t fetch = std::max<size_t>(backend->maxInsnBytes(), 1);
    const size_t minFetch = std::max<size_t>(backend->minInsnBytes(), 1);
    dc::Addr pc = start;
    size_t guard = 0;
    while (pc < end && guard++ < maxLines) {
        // Bound the request to [pc, end) and shrink down to minInsnBytes
        // (matching cfg.cpp's decodeAt) so functions smaller than
        // maxInsnBytes or at a section/segment edge still decode instead
        // of view() failing on the over-long window.
        size_t want = std::min<size_t>(fetch, static_cast<size_t>(end - pc));
        std::optional<std::span<const uint8_t>> bytes;
        for (; want >= minFetch; --want) {
            bytes = patchedView_->view(pc, want);
            if (bytes && !bytes->empty()) break;
        }
        if (!bytes || bytes->empty()) break;
        const size_t avail =
            std::min<size_t>(bytes->size(), static_cast<size_t>(end - pc));
        const std::span<const uint8_t> in(bytes->data(), avail);
        auto dec = backend->decode(in, pc);

        WorkspaceController::DisasmLine line;
        line.addr = pc;
        if (dec) {
            const size_t n = std::min<size_t>(dec->bytes.size(), avail);
            static const char* kHex = "0123456789abcdef";
            QString hex;
            hex.reserve(static_cast<int>(n * 2));
            for (size_t i = 0; i < n; ++i) {
                const uint8_t b = dec->bytes[i];
                hex.append(QChar(kHex[b >> 4]));
                hex.append(QChar(kHex[b & 0xf]));
                if (i + 1 < n) hex.append(QLatin1Char(' '));
            }
            line.bytes = hex;
            line.text = QString::fromStdString(
                backend->formatDecoded(*dec));
            const size_t step = std::max<size_t>(dec->bytes.size(),
                                                 backend->minInsnBytes());
            pc = dc::maskAddr(pc + static_cast<dc::Addr>(step),
                              archInfo());
        } else {
            // Undecodable byte: show it as data and resync.
            line.bytes = QStringLiteral("(bad)");
            line.text = QStringLiteral(".byte 0x%1  ; %2")
                            .arg(pc, 0, 16)
                            .arg(QString::fromUtf8(dec.error.c_str()));
            pc = dc::maskAddr(
                pc + static_cast<dc::Addr>(backend->minInsnBytes()),
                archInfo());
        }
        lines.append(line);
    }
    return lines;
}

QVector<WorkspaceController::DisasmLine> WorkspaceController::disassembleFunction(
    dc::Addr addr) const {
    if (!view_) return {};

    // Extent: sized function symbol wins; otherwise bound by the
    // containing section (matches buildFunction's size==0 fallback).
    dc::Addr start = addr;
    dc::Addr end = 0;
    if (const dc::ElfSymbol* sym = view_->functionAt(addr)) {
        start = sym->value;
        if (sym->size != 0) end = start + sym->size;
    }
    if (end == 0 || end <= start) end = view_->sectionEnd(start);
    // Collab SetFunctionEnd replay: the analyst-chosen exclusive end
    // overrides the symbol/section bound (session-scoped).
    {
        QReadLocker nlocker(&namesLock_);
        if (auto it = functionEndOverrides_.find(start);
            it != functionEndOverrides_.end() && it->second > start)
            end = it->second;
    }
    if (end <= start) return {};

    return decodeRange(start, end, 200000);
}

QVector<WorkspaceController::DisasmLine> WorkspaceController::disassembleRange(
    dc::Addr start, dc::Addr end, size_t maxLines) const {
    if (!view_ || end <= start) return {};
    return decodeRange(start, end, maxLines);
}

// ---- decompile -----------------------------------------------------------

bool WorkspaceController::functionSeed(dc::Addr addr, dc::ElfSymbol* sym,
                                       QString* error) const {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }

    // Exact function lookup first, then the function/symbol tables by
    // entry address, then a synthesized sub_<addr> seed for executable
    // addresses (mirrors Analyzer's reanalyzeFunction fallback).
    bool found = false;
    if (const dc::ElfSymbol* s = view_->functionAt(addr)) {
        *sym = *s;
        found = true;
    } else {
        for (const dc::ElfSymbol* s : view_->functions()) {
            if (s->value == addr) { *sym = *s; found = true; break; }
        }
        if (!found) {
            for (const dc::ElfSymbol& s : view_->symbols()) {
                if (s.value == addr) { *sym = s; found = true; break; }
            }
        }
        if (!found) {
            for (const dc::ElfSymbol& s : view_->discoveredSymbols()) {
                if (s.value == addr) { *sym = s; found = true; break; }
            }
        }
        if (!found) {
            if (!view_->isExecutableAddress(addr)) {
                if (error)
                    *error = QStringLiteral("0x%1 is not an executable address")
                                 .arg(addr, 0, 16);
                return false;
            }
            char buf[32];
            std::snprintf(buf, sizeof(buf), "sub_%llx",
                          static_cast<unsigned long long>(addr));
            sym->name = buf;
            sym->value = addr;
        }
    }
    return true;
}

namespace {

// Session-db comment rendering for decompileFunction(). The emitter's
// FnComments channel only prints `//` lines above the signature and
// does not distinguish comment kinds or anchor positions, so the GUI
// renders the session db's comments itself on top of the finished
// EmitDocument:
//
//   * pre/function comments — and eol/post/repeatable comments whose
//     anchor address maps to no emitted statement line — become
//     `// [kind] ...` lines inserted above the `/* name @ 0xADDR */`
//     header (a uniform line shift keeps every TokenSpan/SourceSpan
//     valid; each inserted line gets a Comment-kind span).
//   * eol/post/repeatable comments anchored at an address that IS an
//     emitted statement's insnAddr are appended to that line's end as
//     ` // [kind] text` plus a Comment-kind TokenSpan, so they read as
//     end-of-line annotations and highlight like emitter comments.
//
// Kind and (for non-entry anchors) the machine address are tagged into
// the text — the same attribution --db-decompile gives interior
// comments. CR/LF inside a comment folds to spaces: one db row always
// occupies one emitted line (the emitter's FnComments rule).
void renderSessionComments(dc::ReprojDb& db, const dc::Function& fn,
                           dc::EmitDocument& doc) {
    const dc::Addr cend =
        fn.size != 0 ? fn.address + fn.size : fn.address + 1;
    auto rows = db.commentsInRange(fn.address, cend);
    if (!rows || rows->empty()) return;

    // insnAddr -> emitted line (first statement covering it).
    std::unordered_map<dc::Addr, int> addrToLine;
    addrToLine.reserve(doc.sources.size());
    for (const dc::SourceSpan& s : doc.sources) {
        if (s.insnAddr != 0) addrToLine.emplace(s.insnAddr, s.line);
    }

    auto tag = [](uint8_t kind) {
        return std::string("[") + commentKindName(kind) + "]";
    };
    auto clean = [](std::string t) {
        for (char& ch : t) {
            if (ch == '\n' || ch == '\r') ch = ' ';
        }
        return t;
    };
    auto hexAddr = [](dc::Addr a) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "0x%llx",
                      static_cast<unsigned long long>(a));
        return std::string(buf);
    };
    // "[kind] text" with an address tag for non-entry anchors.
    auto headerText = [&](const dc::Comment& c) {
        std::string t = tag(c.kind) + " ";
        if (c.addr != fn.address) t += hexAddr(c.addr) + ": ";
        t += clean(c.text);
        return t;
    };

    // line -> eol suffixes (" // [kind] text"), and standalone `//`
    // header lines for comments with no emitted-line anchor.
    std::map<int, std::vector<std::string>> eol;
    std::vector<std::string> header;
    for (const dc::Comment& c : *rows) {
        const bool inlineKind =
            c.kind == dc::kCommentEol || c.kind == dc::kCommentPost ||
            c.kind == dc::kCommentRepeatable;
        int line = 0;
        if (inlineKind) {
            const auto it = addrToLine.find(c.addr);
            if (it != addrToLine.end()) line = it->second;
        }
        if (line != 0) {
            eol[line].push_back(" // " + tag(c.kind) + " " + clean(c.text));
        } else {
            header.push_back(headerText(c));
        }
    }

    // End-of-line pass: rebuild the text appending each line's comment
    // suffixes at its end. Appending never disturbs existing spans —
    // they all end inside the original line content — and each suffix
    // gets its own Comment span starting at the appended byte column.
    if (!eol.empty()) {
        std::vector<size_t> starts;
        starts.push_back(0);
        for (size_t i = 0; i < doc.text.size(); ++i) {
            if (doc.text[i] == '\n') starts.push_back(i + 1);
        }
        std::string out;
        out.reserve(doc.text.size() + eol.size() * 48);
        for (size_t li = 0; li < starts.size(); ++li) {
            const size_t start = starts[li];
            const size_t end = (li + 1 < starts.size())
                                    ? starts[li + 1] - 1
                                    : doc.text.size();
            out.append(doc.text, start, end - start);
            const int lineNo = static_cast<int>(li) + 1;
            const auto it = eol.find(lineNo);
            if (it != eol.end()) {
                size_t col = end - start;  // byte column past content
                for (const std::string& suf : it->second) {
                    dc::TokenSpan sp;
                    sp.line = lineNo;
                    sp.colStart = static_cast<int>(col);
                    sp.colEnd = static_cast<int>(col + suf.size());
                    sp.kind = dc::TokenSpan::Kind::Comment;
                    doc.spans.push_back(sp);
                    out += suf;
                    col += suf.size();
                }
            }
            if (li + 1 < starts.size()) out += '\n';
        }
        doc.text = std::move(out);
    }

    // Header pass: `//` lines above the function header comment. Every
    // existing span/source line shifts down uniformly.
    if (!header.empty()) {
        std::string block;
        block.reserve(header.size() * 48);
        std::vector<int> lens;
        lens.reserve(header.size());
        for (const std::string& h : header) {
            const std::string line = "// " + h;
            lens.push_back(static_cast<int>(line.size()));
            block += line;
            block += '\n';
        }
        doc.text = block + doc.text;
        const int shift = static_cast<int>(header.size());
        for (dc::TokenSpan& sp : doc.spans) sp.line += shift;
        for (dc::SourceSpan& s : doc.sources) s.line += shift;
        for (size_t i = 0; i < header.size(); ++i) {
            dc::TokenSpan sp;
            sp.line = static_cast<int>(i) + 1;
            sp.colStart = 0;
            sp.colEnd = lens[i];
            sp.kind = dc::TokenSpan::Kind::Comment;
            doc.spans.push_back(sp);
        }
    }

    // SourceSpan::offset is a byte offset into doc.text; the edits
    // above invalidated it. Re-derive from (line, colStart) — both are
    // byte-based, so offset = line start + colStart.
    if (!doc.sources.empty()) {
        std::vector<size_t> lstarts;
        lstarts.push_back(0);
        for (size_t i = 0; i < doc.text.size(); ++i) {
            if (doc.text[i] == '\n') lstarts.push_back(i + 1);
        }
        for (dc::SourceSpan& s : doc.sources) {
            if (s.line >= 1 && s.line <= static_cast<int>(lstarts.size()))
                s.offset = lstarts[s.line - 1] +
                           static_cast<size_t>(s.colStart);
        }
    }
}

}  // namespace

std::optional<dc::EmitDocument> WorkspaceController::decompileFunction(
    dc::Addr addr, QString* error) const {
    dc::ElfSymbol sym;
    if (!functionSeed(addr, &sym, error)) return std::nullopt;

    // Same build sequence as cli/pipeline.cpp buildOne(), gated by the
    // session DecompileOptions (each flag maps to a real pipeline step;
    // defaults reproduce the CLI output). The flags are read once so a
    // mid-flight setDecompileOptions() cannot tear the pass sequence.
    const std::uint32_t flags =
        decompileFlags_.load(std::memory_order_relaxed);
    const dc::ArchInfo& arch = archInfo();
    // patchedView_ overlays the session byte-patch set, so a collab
    // PatchBytes op decompiles exactly as the patched disasm shows.
    auto fn = dc::buildFunction(*patchedView_, sym);
    if (!fn) {
        if (error) *error = QString::fromUtf8(fn.error.c_str());
        return std::nullopt;
    }
    if (flags & kOptResolveIndirect)
        dc::resolveIndirectCallTargets(*fn, *patchedView_, nullptr, arch);
    dc::prepareCalls(*fn, *patchedView_, arch);
    dc::simplifyFunction(*fn, arch);
    if (flags & kOptFoldConstData)
        dc::foldConstDataLoads(*fn, *patchedView_, nullptr, arch);
    if (flags & kOptRecoverFrame) dc::recoverFrame(*fn, arch);

    // Signature overrides are keyed by entry address and read by the
    // emitter for this function AND as callee types, so hand emitFunction
    // the whole map. Copy under a brief read hold — the map is tiny and
    // holding namesLock_ across the emit would stall GUI-thread
    // inventory calls (functions() takes the same lock).
    dc::TypeOverrides sigCopy;
    {
        QReadLocker nlocker(&namesLock_);
        sigCopy = sigOverrides_;
    }
    const dc::TypeOverrides* overrides =
        sigCopy.empty() ? nullptr : &sigCopy;

    dc::EmitDocument doc = dc::emitFunction(
        *fn, *patchedView_, (flags & kOptStructure) != 0,
        /*callReturns=*/nullptr, /*callParams=*/nullptr,
        overrides, /*scalarObjects=*/nullptr,
        /*structOverrides=*/nullptr, /*regNames=*/nullptr,
        /*frameSlots=*/nullptr, /*sourceLocs=*/nullptr,
        /*lineMarks=*/nullptr, arch);
    // Session-db analyst comments render into the document (see
    // renderSessionComments). Same `db_ && analysisReady_` gate as
    // xrefsFor; callers hold the queryLock_ read side.
    if (db_ && analysisReady_) renderSessionComments(*db_, *fn, doc);
    // (db_ dereferences to a non-const ReprojDb& even in this const
    // method — unique_ptr constness does not propagate.)
    return doc;
}

// ---- SARIF findings (.reproj findings table + legacy comments) -----------
//
// --sarif-in (src/cli/sarif.cpp) DUAL-WRITES each SARIF result: a
// structured row in the `findings` table (src="sarif", raw result
// address, uri, props JSON) AND a display comment "[sarif:<ruleId>]
// <level>: <message>" anchored at the containing function's entry.
// This scan reads BOTH channels: findings-table rows are canonical
// (kind="table", full uri/props/src); "[sarif:" comments that do not
// duplicate a table row are the legacy fallback (kind="sarif" /
// "sarif (raw)"). The "[sarif:" prefix is also the ownership tag the
// importer uses for idempotent re-import.
//
// Dedupe: a table finding's addr is the RAW result address while its
// comment is anchored at the function entry, so the key snaps the
// table addr through the same anchorFor() the importer applies
// (largest function extent containing the address, else the address
// itself) and compares ruleId + level + whitespace-normalized message.
// Table rows always win; only unmatched comments are appended.

namespace {

// Parses "[sarif:<ruleId>] <level>: <message>". Tolerant by design:
// rule ids and messages may contain almost anything except the ']'
// delimiter and the level ':' separator; whitespace inside the message
// is preserved (the importer already collapsed newlines). Returns
// false when the bracket/level scaffolding is absent — the caller
// still surfaces the comment as a raw row.
bool parseSarifCommentText(const QString& text,
                           WorkspaceController::FindingInfo& f) {
    constexpr QLatin1String kPrefix("[sarif:");
    if (!text.startsWith(kPrefix)) return false;
    const int close = text.indexOf(QLatin1Char(']'), kPrefix.size());
    if (close < 0) return false;
    f.ruleId = text.mid(kPrefix.size(), close - kPrefix.size());

    // After ']': " <level>: <message>". The level is the first
    // whitespace-free token before the first ':'.
    int i = close + 1;
    while (i < text.size() && text[i].isSpace()) ++i;
    const int levelStart = i;
    while (i < text.size() && text[i] != QLatin1Char(':') &&
           !text[i].isSpace())
        ++i;
    if (i >= text.size() || text[i] != QLatin1Char(':')) return false;
    f.level = text.mid(levelStart, i - levelStart);
    if (f.level.isEmpty()) return false;
    f.message = text.mid(i + 1).trimmed();
    if (f.message.isEmpty()) f.message = QStringLiteral("(no message)");
    return true;
}

// Whitespace-normalized message for the table/comment dedupe key: the
// comment channel collapses whitespace runs (sarifOneLine in
// src/cli/sarif.cpp) and substitutes "(no message)" for empty text,
// while findings.message keeps the raw SARIF message.text — normalize
// both sides so a dual-written finding collapses to one row.
QString findingKeyMessage(const QString& message) {
    const QString s = message.simplified();
    return s.isEmpty() ? QStringLiteral("(no message)") : s;
}

}  // namespace

QList<WorkspaceController::FindingInfo>
WorkspaceController::sarifFindings(const QString& dbPath,
                                   QString* error) const {
    QList<FindingInfo> out;
    if (!QFileInfo::exists(dbPath)) {
        if (error)
            *error = QStringLiteral("no such file: %1").arg(dbPath);
        return out;
    }
    auto opened =
        dc::ReprojDb::open(dbPath.toUtf8().toStdString());
    if (!opened) {
        if (error)
            *error = QString::fromUtf8(opened.error.c_str());
        return out;
    }
    dc::ReprojDb db = std::move(opened.value);

    // Function-name resolution + comment-anchor snapping: the .reproj's
    // own functions table first (it is the db the findings live in),
    // then the loaded image's inventory as a fallback.
    std::vector<dc::FunctionRow> dbFns;
    if (auto fns = db.functions(); fns) dbFns = std::move(*fns);

    // Snap a raw finding address to its containing function's entry —
    // the same anchorFor() src/cli/sarif.cpp applies when writing the
    // dual display comment (functions are ordered by entry address).
    auto anchorFor = [&](dc::Addr a) -> dc::Addr {
        dc::Addr best = a;
        for (const dc::FunctionRow& fr : dbFns) {
            if (fr.addr > a) break;
            const bool inside =
                fr.end > fr.addr ? (a >= fr.addr && a < fr.end)
                                 : (a == fr.addr);
            if (inside) best = fr.addr;
        }
        return best;
    };
    auto dbFnName = [&](dc::Addr addr) -> QString {
        for (const dc::FunctionRow& fr : dbFns) {
            const bool inside =
                fr.end > fr.addr ? (addr >= fr.addr && addr < fr.end)
                                 : (addr == fr.addr);
            if (inside && !fr.name.empty())
                return QString::fromUtf8(fr.name.c_str());
        }
        return QString();
    };
    // Image inventory fallback: functions() is sorted by entry; match
    // entry exactly or an interior address within [addr, addr+size).
    const auto imgFns = functions();
    auto imgFnName = [&](dc::Addr addr) -> QString {
        for (const FunctionInfo& f : imgFns) {
            if (f.addr == addr) return f.name;
        }
        for (const FunctionInfo& f : imgFns) {
            if (f.size != 0 && addr >= f.addr && addr < f.addr + f.size)
                return f.name;
        }
        return QString();
    };
    auto fnName = [&](dc::Addr addr) -> QString {
        QString n = dbFnName(addr);
        if (n.isEmpty()) n = imgFnName(addr);
        if (n.isEmpty() && addr != 0)
            n = QStringLiteral("0x%1").arg(addr, 0, 16);
        return n;
    };

    // Dedupe keys for rows already emitted from the findings table, so
    // the dual-written "[sarif:" comments don't double-report.
    std::set<std::tuple<QString, QString, QString, dc::Addr>> seen;

    // ---- canonical channel: the structured findings table ----
    // A findings() failure is not fatal — databases predating the
    // table (or with a damaged one) still get the comment fallback.
    if (auto fnd = db.findings(); fnd) {
        for (const dc::Finding& f : *fnd) {
            FindingInfo fi;
            fi.addr = f.addr;
            fi.ruleId = QString::fromUtf8(f.ruleId.c_str());
            fi.level = QString::fromUtf8(f.level.c_str());
            fi.message = QString::fromUtf8(f.message.c_str());
            if (fi.message.isEmpty())
                fi.message = QStringLiteral("(no message)");
            fi.uri = QString::fromUtf8(f.uri.c_str());
            fi.props = QString::fromUtf8(f.propsJson.c_str());
            fi.src = QString::fromUtf8(f.src.c_str());
            fi.kind = QStringLiteral("table");
            fi.function = fnName(f.addr);
            out.append(fi);
            seen.emplace(fi.ruleId, fi.level,
                         findingKeyMessage(fi.message), anchorFor(f.addr));
        }
    }

    // ---- legacy channel: "[sarif:" eol comments ----
    // commentsInRange binds its bounds as int64_t, so the widest usable
    // end is INT64_MAX (same clamp src/cli/sarif.cpp uses).
    auto comments = db.commentsInRange(
        0, static_cast<dc::Addr>(std::numeric_limits<int64_t>::max()));
    if (!comments) {
        // Table rows collected above still return; the caller shows
        // them with the error noted.
        if (error)
            *error = QString::fromUtf8(comments.error.c_str());
        return out;
    }

    for (const dc::Comment& c : *comments) {
        const QString text = QString::fromUtf8(c.text.c_str());
        if (!text.startsWith(QLatin1String("[sarif:"))) continue;
        FindingInfo f;
        f.addr = c.addr;
        f.kind = QStringLiteral("sarif");
        if (!parseSarifCommentText(text, f)) {
            // Malformed sarif-tagged comment: keep the row (dropping
            // analyst data silently is worse) with the raw text.
            f.ruleId = QStringLiteral("(unparsed)");
            f.level = QStringLiteral("(raw)");
            f.message = text;
        }
        // Skip comments the findings table already covers (dual-write).
        if (seen.count(std::make_tuple(f.ruleId, f.level,
                                       findingKeyMessage(f.message),
                                       f.addr)) != 0)
            continue;
        f.function = fnName(f.addr);
        out.append(f);
    }
    return out;
}

// ---- xrefs ----------------------------------------------------------------

QString WorkspaceController::overrideName(dc::Addr addr) const {
    QReadLocker locker(&namesLock_);
    const auto it = nameOverrides_.find(addr);
    return it == nameOverrides_.end()
               ? QString()
               : QString::fromUtf8(it->second.c_str());
}

QString WorkspaceController::labelFor(dc::Addr addr) const {
    if (!view_ || addr == 0) return QStringLiteral("0x0");

    // Resolve the display base name plus the function entry the
    // session overrides are keyed by. functionAt covers exact-start,
    // containing-symbol, and discovered-symbol lookups.
    dc::Addr entry = 0;
    QString base;
    const auto pick = [&](const dc::ElfSymbol& s) {
        entry = s.value;
        base = s.name.empty()
                   ? QStringLiteral("sub_0x%1").arg(s.value, 0, 16)
                   : QString::fromUtf8(s.name.c_str());
    };
    if (const dc::ElfSymbol* s = view_->functionAt(addr)) {
        pick(*s);
    } else {
        // Exact-entry lookup across the function/discovered tables
        // (functionAt may miss size-0 symbols).
        for (const dc::ElfSymbol* s : view_->functions()) {
            if (s->value == addr) { pick(*s); break; }
        }
        if (base.isEmpty()) {
            for (const dc::ElfSymbol& s : view_->discoveredSymbols()) {
                if (s.value == addr) { pick(s); break; }
            }
        }
    }

    if (base.isEmpty()) {
        // No symbol row at all: an override may still name it.
        const QString o = overrideName(addr);
        return o.isEmpty() ? QStringLiteral("0x%1").arg(addr, 0, 16) : o;
    }
    const QString o = overrideName(entry);
    return o.isEmpty() ? base : o;
}

// ---- renames ---------------------------------------------------------------

bool WorkspaceController::isValidSymbolName(const QString& name) {
    const QString t = name.trimmed();
    if (t.isEmpty()) return false;
    for (const QChar c : t) {
        const char16_t u = c.unicode();
        if (u <= 0x20 || u == 0x7f) return false;
    }
    return true;
}

dc::Addr WorkspaceController::functionEntryFor(dc::Addr addr) const {
    if (!view_ || addr == 0) return 0;
    dc::ElfSymbol sym;
    QString err;
    return functionSeed(addr, &sym, &err) ? sym.value : 0;
}

dc::Addr WorkspaceController::functionEntryForName(
    const QString& name) const {
    if (!view_) return 0;
    const QString t = name.trimmed();
    if (t.isEmpty()) return 0;

    const auto funcs = functions();
    for (const auto& f : funcs) {
        if (f.name == t) return f.addr;
    }
    // Unique substring fallback (same rule as the Compare dialog's
    // resolveFunctionRef): ambiguous partial names resolve to nothing.
    dc::Addr found = 0;
    int hits = 0;
    for (const auto& f : funcs) {
        if (f.name.contains(t, Qt::CaseInsensitive)) {
            found = f.addr;
            ++hits;
        }
    }
    if (hits == 1) return found;

    // Address-derived fallback spellings. The emitter prints
    // "sub_<hex>" (hexDigits, no 0x prefix); the inventory fallback
    // prints "sub_0x<hex>"; elf.cpp's unnamed-symbol fallback is
    // "sub_<dec>". Hex is tried first (the common emitter spelling);
    // the candidate must be an executable address — functionEntryFor
    // then normalizes it to the function entry.
    if (t.startsWith(QLatin1String("sub_"))) {
        QString digits = t.mid(4);
        bool had0x = digits.startsWith(QLatin1String("0x")) ||
                     digits.startsWith(QLatin1String("0X"));
        if (had0x) digits = digits.mid(2);
        // "0x"-prefixed spellings are hex-only; bare spellings try hex
        // (the emitter's form) then decimal (elf.cpp's sub_<dec>).
        const int bases[] = {16, 10};
        const int nBases = had0x ? 1 : 2;
        for (int i = 0; i < nBases; ++i) {
            const int base = bases[i];
            bool ok = false;
            const qulonglong v = digits.toULongLong(&ok, base);
            if (!ok || v == 0) continue;
            const dc::Addr addr = static_cast<dc::Addr>(v);
            if (!view_->isExecutableAddress(addr)) continue;
            const dc::Addr entry = functionEntryFor(addr);
            if (entry != 0) return entry;
        }
    }
    return 0;
}

bool WorkspaceController::hasMutableSymbols() const {
    return view_ != nullptr &&
           dynamic_cast<dc::ElfFile*>(view_) != nullptr;
}

bool WorkspaceController::renameFunction(dc::Addr addr, const QString& name,
                                         QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    const QString trimmed = name.trimmed();
    if (!isValidSymbolName(trimmed)) {
        if (error)
            *error = QStringLiteral(
                "invalid symbol name (empty or contains whitespace)");
        return false;
    }
    const std::string utf8 = trimmed.toUtf8().toStdString();

    // Resolve interior addresses to the function entry — symbol tables
    // and the override map are keyed by entry.
    dc::Addr entry = addr;
    dc::ElfSymbol sym;
    QString seedErr;
    if (functionSeed(addr, &sym, &seedErr)) entry = sym.value;

    bool renamed = false;
    {
        // Write side of queryLock_: workers read view_/db_ under the
        // read lock, so the symbol-table mutation and the db rename
        // must exclude in-flight queries.
        QWriteLocker locker(&queryLock_);
        if (dc::ElfFile* elf = dynamic_cast<dc::ElfFile*>(view_)) {
            renamed = elf->renameSymbolAt(entry, utf8);
            if (!renamed && elf->isExecutableAddress(entry)) {
                // No symbol row at the entry (e.g. a synthesized
                // sub_<addr> seed the user is naming for the first
                // time): register a discovered symbol so the name
                // flows into functionAt()/emission the same way
                // Analyzer discoveries do.
                dc::ElfSymbol d;
                d.name = utf8;
                d.value = entry;
                d.info = 0x12;  // STB_GLOBAL | STT_FUNC
                elf->addDiscoveredSymbol(d);
                renamed = true;
            }
        }
        if (db_ && analysisReady_) {
            // Best-effort consistency for the in-memory analysis db.
            // It is ":memory:"-backed — there is no .reproj file and
            // no .reops sidecar to record into (recordDbOpsToRepros is
            // in src/cli, not linked here), so the rename is
            // session-scoped and lost when the image closes.
            (void)db_->renameFunction(entry, utf8);
        }
    }
    if (!renamed) {
        // ImageProgramView (ELF64/PE/Mach-O) has no mutation API:
        // session override keeps inventory/xref/CFG labels honest;
        // pseudo-C and disassembly text keep the file's spelling.
        QWriteLocker nlocker(&namesLock_);
        nameOverrides_[entry] = utf8;
        renamed = true;
    }

    emit functionRenamed(entry, trimmed);
    return true;
}

// ---- signature overrides --------------------------------------------------
//
// Grammar mirrors src/script.cpp parseSig (the ReprojDb setType path):
// `void` | TYPE | TYPE(p0,p1,...) | void(p0,...). Unlike the CLI's
// --type there is no --retypes vocabulary here — type tokens are stored
// and printed verbatim, so users can spell `struct S *`, `int`, etc.
// The extra validation below only rejects tokens that could never emit
// balanced C (empty tokens, stray parens).

namespace {

bool badTypeToken(const QString& tok) {
    return tok.contains(QLatin1Char('(')) ||
           tok.contains(QLatin1Char(')'));
}

bool parseSignatureSpec(const QString& spec, dc::SigOverride& out,
                        QString& error) {
    out = dc::SigOverride{};
    const QString s = spec.trimmed();
    if (s.isEmpty()) {
        error = QStringLiteral("empty signature");
        return false;
    }
    const int paren = s.indexOf(QLatin1Char('('));
    const QString head =
        (paren < 0 ? s : s.left(paren)).trimmed();
    QString params;
    bool hasParens = false;
    if (paren >= 0) {
        if (!s.endsWith(QLatin1Char(')'))) {
            error = QStringLiteral(
                "signature parameter list must end with ')'");
            return false;
        }
        hasParens = true;
        params = s.mid(paren + 1, s.size() - paren - 2);
    }
    if (head.isEmpty() || badTypeToken(head)) {
        error = QStringLiteral("invalid return type '%1'").arg(head);
        return false;
    }
    if (head == QLatin1String("void")) {
        out.returnsValue = false;
    } else {
        out.returnsValue = true;
        out.hasRetType = true;
        out.retType = head.toUtf8().toStdString();
    }
    if (hasParens) {
        out.hasParams = true;
        // Top-level comma split — type tokens never contain commas.
        const QStringList parts = params.split(QLatin1Char(','));
        for (QString tok : parts) {
            tok = tok.trimmed();
            if (tok == QLatin1String("...")) {
                out.variadic = true;
                continue;
            }
            if (tok.isEmpty() || badTypeToken(tok)) {
                error = QStringLiteral("invalid parameter type '%1'")
                            .arg(tok);
                return false;
            }
            out.params.push_back(tok.toUtf8().toStdString());
        }
    }
    return true;
}

// Inverse of parseSignatureSpec for dialog prefill/status text.
QString formatSignatureOverride(const dc::SigOverride& ov) {
    QString head;
    if (!ov.returnsValue) {
        head = QStringLiteral("void");
    } else if (ov.hasRetType) {
        head = QString::fromUtf8(ov.retType.c_str());
    } else {
        head = QStringLiteral("auto");  // unreachable from our parser
    }
    if (!ov.hasParams) return head;
    QStringList ps;
    ps.reserve(static_cast<int>(ov.params.size()) + 1);
    for (const std::string& p : ov.params)
        ps.append(QString::fromUtf8(p.c_str()));
    if (ov.variadic) ps.append(QStringLiteral("..."));
    return head + QStringLiteral("(") + ps.join(QStringLiteral(", ")) +
           QStringLiteral(")");
}

}  // namespace

bool WorkspaceController::setSignatureOverride(dc::Addr addr,
                                               const QString& spec,
                                               QString* error) {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    // Resolve interior addresses to the function entry — the map and
    // the emitter's findOverride are both keyed by entry.
    const dc::Addr entry = functionEntryFor(addr);
    if (entry == 0) {
        if (error)
            *error = QStringLiteral("0x%1 is not a function")
                         .arg(addr, 0, 16);
        return false;
    }

    const QString s = spec.trimmed();
    QWriteLocker nlocker(&namesLock_);
    if (s.isEmpty() ||
        s.compare(QLatin1String("auto"), Qt::CaseInsensitive) == 0) {
        sigOverrides_.erase(entry);
        return true;
    }
    dc::SigOverride ov;
    QString perr;
    if (!parseSignatureSpec(s, ov, perr)) {
        if (error) *error = perr;
        return false;
    }
    sigOverrides_[entry] = ov;
    return true;
}

QString WorkspaceController::signatureOverrideFor(dc::Addr addr) const {
    const dc::Addr entry = functionEntryFor(addr);
    if (entry == 0) return QString();
    QReadLocker nlocker(&namesLock_);
    const auto it = sigOverrides_.find(entry);
    return it == sigOverrides_.end()
               ? QString()
               : formatSignatureOverride(it->second);
}

bool WorkspaceController::hasSignatureOverride(dc::Addr addr) const {
    return !signatureOverrideFor(addr).isEmpty();
}

namespace {

const char* xrefKindName(uint8_t kind) {
    switch (kind) {
        case dc::kXrefCall:       return "call";
        case dc::kXrefJump:       return "jump";
        case dc::kXrefCondJump:   return "cond jump";
        case dc::kXrefDataRead:   return "data read";
        case dc::kXrefDataWrite:  return "data write";
        case dc::kXrefDataOffset: return "data offset";
        case dc::kXrefTailCall:   return "tail call";
        default:                  return "xref";
    }
}

}  // namespace

QList<WorkspaceController::XrefRow>
WorkspaceController::xrefsFor(dc::Addr addr) const {
    QList<XrefRow> rows;
    if (!view_) return rows;

    dc::ElfSymbol sym;
    QString err;
    if (!functionSeed(addr, &sym, &err)) return rows;
    const dc::Addr entry = sym.value;

    // ---- callees: outgoing call edges from the lifted IR ----
    // Mirrors cli/callgraph.cpp's collectCallTargets + disasm.cpp's
    // collectXrefs call handling (raw lifted IR + resolved indirect
    // targets; the db's xref table has no range query for "from inside
    // [entry,end)", so the IR is the available source).
    {
        const dc::ArchInfo& arch = archInfo();
        auto fn = dc::buildFunction(*patchedView_, sym);
        if (fn) {
            dc::IndirectCallTargets multi;
            dc::resolveIndirectCallTargets(*fn, *patchedView_, &multi,
                                            arch);

            std::set<dc::Addr> blockStarts;
            for (const dc::BasicBlock& b : fn->blocks) blockStarts.insert(b.start);
            const dc::Addr fnEnd = fn->address + fn->size;
            auto inside = [&](dc::Addr a) {
                return a >= fn->address && a < fnEnd;
            };
            std::set<std::tuple<dc::Addr, dc::Addr, std::string>> seen;
            auto push = [&](dc::Addr from, dc::Addr to,
                            const std::string& kind) {
                if (to == 0 && kind != "call ?") return;
                if (!seen.emplace(from, to, kind).second) return;
                XrefRow r;
                r.direction = QStringLiteral("callee");
                r.kind = QString::fromStdString(kind);
                r.from = from;
                r.to = to;
                r.fromText = labelFor(from);
                r.toText = to == 0 ? QStringLiteral("?indirect?")
                                   : labelFor(to);
                r.jumpTo = to;
                rows.append(r);
            };

            for (const dc::BasicBlock& block : fn->blocks) {
                const dc::Addr blockFrom = block.term.insnAddr != 0
                                               ? block.term.insnAddr
                                               : block.start;
                for (const dc::Stmt& stmt : block.stmts) {
                    if (stmt.kind != dc::StmtKind::Call || !stmt.callee)
                        continue;
                    const dc::Addr from = stmt.insnAddr != 0
                                              ? stmt.insnAddr
                                              : block.start;
                    if (stmt.callee->kind == dc::Expr::Kind::Imm) {
                        push(from, static_cast<dc::Addr>(stmt.callee->imm),
                             "call");
                        continue;
                    }
                    const auto mi = multi.find(&stmt);
                    if (mi == multi.end()) {
                        push(from, 0, "call ?");
                    } else {
                        for (dc::Addr t : mi->second) push(from, t, "call");
                    }
                }
                const dc::Terminator& term = block.term;
                if (term.kind == dc::TermKind::TailCall) {
                    push(blockFrom, term.target, "tail call");
                } else if (term.kind == dc::TermKind::CondJump) {
                    // An edge leaving the function extent is a conditional
                    // tail call (same rule as collectCallTargets).
                    if (!inside(term.target) &&
                        !blockStarts.count(term.target))
                        push(blockFrom, term.target, "tail call");
                    if (!inside(term.fallthrough) &&
                        !blockStarts.count(term.fallthrough))
                        push(blockFrom, term.fallthrough, "tail call");
                }
            }
        }
    }

    // ---- callers: xrefs recorded by the background Analyzer pass ----
    // xrefsTo(entry) returns every edge targeting the function entry;
    // `from` is the producing instruction inside the caller, resolved to
    // its containing function for display.
    if (db_ && analysisReady_) {
        auto xr = db_->xrefsTo(entry);
        if (xr) {
            for (const dc::Xref& x : *xr) {
                if (x.from == 0 && x.kind != dc::kXrefCall) continue;
                XrefRow r;
                r.direction = QStringLiteral("caller");
                r.kind = QString::fromLatin1(xrefKindName(x.kind));
                r.from = x.from;
                r.to = x.to;
                r.fromText = x.from == 0 ? QStringLiteral("?indirect?")
                                         : labelFor(x.from);
                r.toText = labelFor(x.to);
                r.jumpTo = x.from;
                rows.append(r);
            }
        }
    }
    return rows;
}

// ---- raw bytes / CFG -------------------------------------------------------

QByteArray WorkspaceController::readBytes(dc::Addr addr,
                                          quint64 length) const {
    QByteArray out;
    if (!view_ || length == 0) return out;
    length = std::min<quint64>(length, 1u << 20);

    // Chunked accumulation: ProgramView::view requires the whole range
    // to be backed, so a window straddling an unmapped gap returns the
    // backed prefix instead of nothing. Reads go through patchedView_,
    // so the session byte-patch overlay (collab PatchBytes replay)
    // applies inside the decorator.
    dc::Addr cur = addr;
    quint64 left = length;
    while (left != 0) {
        const size_t chunk = static_cast<size_t>(std::min<quint64>(left, 0x400));
        auto span = patchedView_->view(cur, chunk);
        if (!span || span->empty()) break;
        const size_t n = std::min<size_t>(span->size(), chunk);
        out.append(reinterpret_cast<const char*>(span->data()),
                   static_cast<int>(n));
        cur = dc::maskAddr(cur + static_cast<dc::Addr>(n), archInfo());
        left -= n;
        if (n < chunk) break;  // partial backing at a boundary
    }
    return out;
}

dc::Addr WorkspaceController::sectionEnd(dc::Addr addr) const {
    return view_ ? view_->sectionEnd(addr) : 0;
}

namespace {

const char* blockTermName(dc::TermKind kind) {
    switch (kind) {
        case dc::TermKind::Fall:         return "fall";
        case dc::TermKind::Jump:         return "jump";
        case dc::TermKind::CondJump:     return "cond";
        case dc::TermKind::Return:       return "ret";
        case dc::TermKind::IndirectJump: return "indirect";
        case dc::TermKind::TailCall:     return "tail call";
    }
    return "?";
}

}  // namespace

WorkspaceController::CfgGraph WorkspaceController::cfgForFunction(
    dc::Addr addr) const {
    CfgGraph g;
    dc::ElfSymbol sym;
    QString err;
    if (!functionSeed(addr, &sym, &err)) {
        g.error = err;
        return g;
    }

    // Raw lifted CFG only — no IR passes (unlike decompileFunction),
    // so this stays cheap enough to run on every function activation.
    // patchedView_ keeps CFG edges consistent with patched disasm.
    auto fn = dc::buildFunction(*patchedView_, sym);
    if (!fn) {
        g.error = QString::fromUtf8(fn.error.c_str());
        return g;
    }

    g.name = QString::fromStdString(fn->name);
    if (const QString o = overrideName(fn->address); !o.isEmpty())
        g.name = o;
    g.entry = fn->address;
    g.ok = true;

    const int n = static_cast<int>(fn->blocks.size());
    g.blocks.reserve(n);

    // Block-start lookup for internal edge targets.
    std::unordered_map<dc::Addr, int> blockAt;
    for (int i = 0; i < n; ++i) blockAt[fn->blocks[i].start] = i;

    // External call/tail-call targets become leaf pseudo-blocks so the
    // view can draw call edges leaving the function.
    std::map<dc::Addr, int> externalAt;
    const auto externalNode = [&](dc::Addr target) -> int {
        auto it = externalAt.find(target);
        if (it != externalAt.end()) return it->second;
        CfgBlock b;
        b.start = target;
        b.external = true;
        b.term = QStringLiteral("external");
        const int idx = static_cast<int>(g.blocks.size());
        g.blocks.append(b);
        externalAt[target] = idx;
        return idx;
    };

    const dc::Addr fnEnd = fn->address + fn->size;
    const auto inside = [&](dc::Addr a) {
        return a >= fn->address && a < fnEnd;
    };

    // Edge dedupe on (from, to, kind). `label` is the edge caption the
    // view draws: terminator disassembly text for control-flow edges
    // when it is short enough, otherwise the edge kind.
    std::set<std::tuple<int, int, std::string>> seen;
    const auto addEdge = [&](int from, int to, const char* kind,
                             const QString& label = QString()) {
        if (from < 0 || to < 0 || from == to) return;
        if (!seen.emplace(from, to, kind).second) return;
        g.edges.append({from, to, QString::fromLatin1(kind), label});
    };

    for (int i = 0; i < n; ++i) {
        const dc::BasicBlock& b = fn->blocks[i];
        CfgBlock cb;
        cb.start = b.start;
        cb.end = b.end;
        cb.insnCount = static_cast<int>(b.disasm.size());
        cb.term = QString::fromLatin1(blockTermName(b.term.kind));
        g.blocks.append(cb);
    }

    for (int i = 0; i < n; ++i) {
        const dc::BasicBlock& b = fn->blocks[i];

        // Terminator caption: the last disasm line of a non-Fall block
        // is the branch/jump/call instruction itself. Use it as the
        // edge label when short; long forms fall back to the kind.
        QString termLabel;
        if (b.term.kind != dc::TermKind::Fall && !b.disasm.empty()) {
            const std::string& t = b.disasm.back();
            if (t.size() <= 48) termLabel = QString::fromStdString(t);
        }
        const auto caption = [&](const char* kind) {
            return termLabel.isEmpty() ? QString::fromLatin1(kind)
                                       : termLabel;
        };

        const auto edgeTo = [&](dc::Addr target, const char* kind,
                                const QString& label = QString()) {
            auto it = blockAt.find(target);
            if (it != blockAt.end()) {
                addEdge(i, it->second, kind, label);
            } else {
                addEdge(i, externalNode(target), kind, label);
            }
        };

        switch (b.term.kind) {
            case dc::TermKind::Fall:
                if (blockAt.count(b.end))
                    addEdge(i, blockAt[b.end], "fall",
                            QStringLiteral("fall"));
                break;
            case dc::TermKind::Jump:
                edgeTo(b.term.target, "jump", caption("jump"));
                break;
            case dc::TermKind::CondJump:
                edgeTo(b.term.target, "branch", caption("branch"));
                edgeTo(b.term.fallthrough, "fall",
                       QStringLiteral("fall"));
                break;
            case dc::TermKind::TailCall:
                edgeTo(b.term.target, "call", caption("call"));
                break;
            case dc::TermKind::Return:
            case dc::TermKind::IndirectJump:
                break;  // no static successors
        }

        // Direct calls are Stmts, not terminators: surface them as call
        // edges (internal target when it is a block start, external
        // pseudo-node otherwise). Same Imm-callee rule as xrefsFor.
        for (const dc::Stmt& stmt : b.stmts) {
            if (stmt.kind != dc::StmtKind::Call || !stmt.callee) continue;
            if (stmt.callee->kind != dc::Expr::Kind::Imm) continue;
            const dc::Addr target =
                static_cast<dc::Addr>(stmt.callee->imm);
            if (target == 0) continue;
            if (inside(target) && blockAt.count(target)) {
                addEdge(i, blockAt[target], "call",
                        QStringLiteral("call"));
            } else {
                addEdge(i, externalNode(target), "call",
                        QStringLiteral("call"));
            }
        }
    }

    // ---- cap external pseudo-nodes ----
    // Functions with many distinct callees would sprout one leaf per
    // target and drown the layout. Keep the 8 most-referenced external
    // targets as individual nodes and fold the rest into a single
    // "+N more" aggregate (start==0 marks it; it is not clickable).
    {
        std::vector<int> ext;
        for (int i = 0; i < static_cast<int>(g.blocks.size()); ++i)
            if (g.blocks[i].external) ext.push_back(i);
        if (ext.size() > 8) {
            std::map<int, int> refs;
            for (const auto& e : g.edges) {
                if (e.to >= 0 && e.to < static_cast<int>(g.blocks.size()) &&
                    g.blocks[e.to].external)
                    ++refs[e.to];
            }
            std::sort(ext.begin(), ext.end(), [&](int a, int b) {
                const int ra = refs[a], rb = refs[b];
                if (ra != rb) return ra > rb;
                return g.blocks[a].start < g.blocks[b].start;
            });
            std::vector<char> hidden(g.blocks.size(), 0);
            int hiddenCount = 0;
            for (size_t i = 8; i < ext.size(); ++i) {
                hidden[ext[i]] = 1;
                ++hiddenCount;
            }
            const int agg = static_cast<int>(g.blocks.size());
            CfgBlock ab;
            ab.external = true;
            ab.term = QStringLiteral("+%1 more").arg(hiddenCount);
            g.blocks.append(ab);

            // Remap edges pointing at hidden externals onto the
            // aggregate and re-dedupe (merging can create parallels).
            std::set<std::tuple<int, int, QString>> seen2;
            QVector<CfgEdge> edges2;
            edges2.reserve(g.edges.size());
            for (const CfgEdge& e : g.edges) {
                CfgEdge r = e;
                if (r.to >= 0 && r.to < static_cast<int>(hidden.size()) &&
                    hidden[r.to])
                    r.to = agg;
                if (r.from < 0 || r.to < 0 || r.from == r.to) continue;
                if (!seen2.emplace(r.from, r.to, r.kind).second) continue;
                edges2.append(r);
            }
            g.edges = edges2;
        }
    }
    return g;
}

// ---- async queries --------------------------------------------------------
//
// Each request*() snapshots the request generation, tags the request as
// the newest of its kind, and runs the matching synchronous query on
// queryPool_ under the read side of queryLock_. The result is delivered
// back on the GUI thread via a queued QMetaObject::invokeMethod (same
// pattern as the analysis pass above); the delivery lambda re-checks
// the generation and the latest-request tag so superseded or
// cross-image results are dropped before any signal is emitted.

quint64 WorkspaceController::requestDecompile(dc::Addr addr) {
    if (!view_) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastDecompileReq_ = id;
    queryPool_.start(new QueryJob(
        [this, addr, id, gen]() {
            std::optional<dc::EmitDocument> doc;
            QString err;
            {
                QReadLocker locker(&queryLock_);
                doc = decompileFunction(addr, &err);
            }
            QMetaObject::invokeMethod(
                this,
                [this, addr, id, gen, doc = std::move(doc),
                 err = std::move(err)]() mutable {
                    if (gen != queryGen_ || id != lastDecompileReq_) return;
                    emit decompileFinished(addr, doc, err);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestXrefs(dc::Addr addr) {
    if (!view_) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastXrefsReq_ = id;
    queryPool_.start(new QueryJob(
        [this, addr, id, gen]() {
            QList<XrefRow> rows;
            {
                QReadLocker locker(&queryLock_);
                rows = xrefsFor(addr);
            }
            QMetaObject::invokeMethod(
                this,
                [this, addr, id, gen, rows = std::move(rows)]() mutable {
                    if (gen != queryGen_ || id != lastXrefsReq_) return;
                    emit xrefsFinished(addr, rows);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestCfg(dc::Addr addr) {
    if (!view_) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastCfgReq_ = id;
    queryPool_.start(new QueryJob(
        [this, addr, id, gen]() {
            CfgGraph g;
            {
                QReadLocker locker(&queryLock_);
                g = cfgForFunction(addr);
            }
            QMetaObject::invokeMethod(
                this,
                [this, addr, id, gen, g = std::move(g)]() mutable {
                    if (gen != queryGen_ || id != lastCfgReq_) return;
                    emit cfgFinished(addr, g);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestDisasmFunction(dc::Addr addr) {
    if (!view_) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastDisasmReq_ = id;
    queryPool_.start(new QueryJob(
        [this, addr, id, gen]() {
            QVector<DisasmLine> lines;
            {
                QReadLocker locker(&queryLock_);
                lines = disassembleFunction(addr);
            }
            QMetaObject::invokeMethod(
                this,
                [this, addr, id, gen, lines = std::move(lines)]() mutable {
                    if (gen != queryGen_ || id != lastDisasmReq_) return;
                    emit disasmFinished(addr, lines);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestCompare(dc::Addr a, dc::Addr b) {
    if (!view_) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastCompareReq_ = id;
    queryPool_.start(new QueryJob(
        [this, a, b, id, gen]() {
            std::optional<dc::EmitDocument> docA, docB;
            QString errA, errB;
            {
                QReadLocker locker(&queryLock_);
                // Sequential on purpose: one worker holds the read
                // lock for both decompiles, so a compare never needs
                // two pool slots and stays ordered.
                docA = decompileFunction(a, &errA);
                docB = decompileFunction(b, &errB);
            }
            QMetaObject::invokeMethod(
                this,
                [this, a, b, id, gen, docA = std::move(docA),
                 docB = std::move(docB), errA = std::move(errA),
                 errB = std::move(errB)]() mutable {
                    if (gen != queryGen_ || id != lastCompareReq_) return;
                    emit compareFinished(a, b, docA, docB, errA, errB);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestDecompileAll() {
    if (!view_) return 0;

    // Snapshot the inventory here on the GUI thread: view_ is stable
    // (openImage runs on this thread too), so the worker never has to
    // touch it outside a queryLock_ read hold. Dedup by entry address —
    // a symbol row and a discovered row can share one.
    QList<FunctionInfo> funcs = functions();
    {
        std::set<dc::Addr> seen;
        QList<FunctionInfo> uniq;
        uniq.reserve(funcs.size());
        for (const FunctionInfo& f : funcs) {
            if (seen.insert(f.addr).second) uniq.append(f);
        }
        funcs = std::move(uniq);
    }
    if (funcs.isEmpty()) return 0;

    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastExportReq_ = id;
    const QString imageName = imagePath_;
    const int total = static_cast<int>(funcs.size());

    queryPool_.start(new QueryJob(
        [this, funcs = std::move(funcs), id, gen, imageName,
         total]() mutable {
            QString out;
            out += QStringLiteral(
                       "/* decompiled by re-gui from %1 — %2 functions */\n\n")
                       .arg(imageName)
                       .arg(total);
            int done = 0;
            int exported = 0;
            int failed = 0;
            QString firstErr;
            for (const FunctionInfo& f : funcs) {
                std::optional<dc::EmitDocument> doc;
                QString err;
                {
                    // One function at a time: the read hold covers only
                    // this decompile, so openImage's write side can
                    // interleave between functions.
                    QReadLocker locker(&queryLock_);
                    doc = decompileFunction(f.addr, &err);
                }
                if (doc) {
                    ++exported;
                    out += QString::fromStdString(doc->text);
                    if (!out.endsWith(QLatin1Char('\n')))
                        out += QLatin1Char('\n');
                    out += QLatin1Char('\n');
                } else {
                    ++failed;
                    if (firstErr.isEmpty()) firstErr = err;
                    out += QStringLiteral(
                               "/* %1 @ 0x%2: decompile failed — %3 */\n\n")
                               .arg(f.name)
                               .arg(f.addr, 0, 16)
                               .arg(err);
                }
                ++done;
                QMetaObject::invokeMethod(
                    this,
                    [this, id, gen, done, total]() {
                        if (gen != queryGen_ || id != lastExportReq_) return;
                        emit exportAllProgress(done, total);
                    },
                    Qt::QueuedConnection);
                // Abort promptly on image swap: a short read-lock probe
                // observes the generation without waiting behind the
                // next (potentially long) decompile.
                {
                    QReadLocker locker(&queryLock_);
                    if (gen != queryGen_) return;
                }
            }
            QMetaObject::invokeMethod(
                this,
                [this, id, gen, out = std::move(out), exported, failed,
                 total, firstErr = std::move(firstErr)]() mutable {
                    if (gen != queryGen_ || id != lastExportReq_) return;
                    const QString err =
                        failed
                            ? QStringLiteral("%1 of %2 functions failed "
                                             "(first: %3)")
                                  .arg(failed)
                                  .arg(total)
                                  .arg(firstErr)
                            : QString();
                    emit exportAllFinished(true, out, err, exported,
                                           failed);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestBytes(dc::Addr addr,
                                          quint64 length) {
    if (!view_ || length == 0) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    // No latest-request tag: byte pages are consumed sequentially by
    // HexView, which matches completions by id.
    queryPool_.start(new QueryJob(
        [this, addr, length, id, gen]() {
            QByteArray bytes;
            {
                QReadLocker locker(&queryLock_);
                bytes = readBytes(addr, length);
            }
            QMetaObject::invokeMethod(
                this,
                [this, addr, id, gen, bytes = std::move(bytes)]() mutable {
                    if (gen != queryGen_) return;
                    emit bytesFinished(id, addr, bytes);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestSigMatch(const QString& corpusPath) {
    if (!view_ || corpusPath.isEmpty()) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastSigMatchReq_ = id;
    queryPool_.start(new QueryJob(
        [this, corpusPath, id, gen]() {
            QList<SigMatchRow> rows;
            QString err;
            {
                QReadLocker locker(&queryLock_);
                // Sniff the corpus format by magic: "DCRS" is the
                // resig bundle codec; anything else goes through the
                // DCSG loader (binary or "DCSG 1" text).
                QFile f(corpusPath);
                const QByteArray head = f.open(QIODevice::ReadOnly)
                                            ? f.read(4)
                                            : QByteArray();
                if (head == QByteArrayLiteral("DCRS")) {
                    auto bundle =
                        dc::loadResigFile(corpusPath.toStdString());
                    if (!bundle) {
                        err = QString::fromUtf8(bundle.error.c_str());
                    } else {
                        dc::ResigMatchOptions opt;
                        opt.maxResults = 256;
                        opt.useTailRefs = true;
                        auto matches =
                            dc::matchResig(*view_, *bundle, opt);
                        if (!matches) {
                            err = QString::fromUtf8(matches.error.c_str());
                        } else {
                            rows.reserve(
                                static_cast<int>(matches->size()));
                            for (const dc::ResigMatch& m : *matches) {
                                SigMatchRow r;
                                r.score = m.score;
                                r.addr = m.addr;
                                r.funcName = QString::fromUtf8(
                                    m.funcName.c_str());
                                if (r.funcName.isEmpty()) {
                                    r.funcName = QStringLiteral("sub_0x%1")
                                                     .arg(m.addr, 0, 16);
                                }
                                r.sigName = QString::fromUtf8(
                                    bundle->entries[m.entry].name.c_str());
                                r.engine = QStringLiteral("resig");
                                r.tailHits = m.tailHits;
                                r.tailTotal = m.tailTotal;
                                rows.append(r);
                            }
                        }
                    }
                } else {
                    auto corpus =
                        dc::loadSigFile(corpusPath.toStdString());
                    if (!corpus) {
                        err = QString::fromUtf8(corpus.error.c_str());
                    } else {
                        dc::SigMatchOptions opt;
                        opt.maxResults = 256;
                        auto matches =
                            dc::matchSignatures(*view_, *corpus, opt);
                        if (!matches) {
                            err = QString::fromUtf8(matches.error.c_str());
                        } else {
                            rows.reserve(
                                static_cast<int>(matches->size()));
                            for (const dc::SigMatch& m : *matches) {
                                SigMatchRow r;
                                r.score = m.score;
                                r.coverage = m.coverage;
                                r.addr = m.addr;
                                r.funcName = QString::fromUtf8(
                                    m.funcName.c_str());
                                if (r.funcName.isEmpty()) {
                                    r.funcName = QStringLiteral("sub_0x%1")
                                                     .arg(m.addr, 0, 16);
                                }
                                r.sigName = QString::fromUtf8(
                                    corpus->sigs[m.sigIndex].name.c_str());
                                r.engine = QStringLiteral("dcsg");
                                r.matchedTokens = m.matchedTokens;
                                rows.append(r);
                            }
                        }
                    }
                }
            }
            QMetaObject::invokeMethod(
                this,
                [this, corpusPath, id, gen, rows = std::move(rows),
                 err = std::move(err)]() mutable {
                    if (gen != queryGen_ || id != lastSigMatchReq_)
                        return;
                    emit sigMatchFinished(corpusPath, rows, err);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

// ---- dc-funcmeta metadata DB (GUI half of --meta-import/export) ---------
//
// The .db format and its match/apply semantics live in src/cli/metadb.cpp
// + heuristics.cpp, which are not linked into this target; MetaDb.hpp
// reimplements the loader and the fallback/generated-name gates on libdc
// primitives, and the code below mirrors runMetaImportMatch /
// applySigHitNames / exportMetaTargets row-for-row.

namespace {

// Ports src/cli/metadb.cpp's filterAmbiguousMetaHits onto SigMatchRow:
// rows arrive score-sorted (best first); an address whose TOP-scoring
// hits carry more than one distinct DB name is dropped entirely —
// every hit for it, weaker second matches included. `ambiguous` counts
// the dropped addresses.
QList<WorkspaceController::SigMatchRow>
filterAmbiguousMetaRows(const QList<WorkspaceController::SigMatchRow>& rows,
                        int& ambiguous) {
    ambiguous = 0;
    if (rows.isEmpty()) return rows;
    // Group row indices by address, preserving first-appearance order.
    std::map<dc::Addr, QList<int>> byAddr;
    for (int i = 0; i < rows.size(); ++i) byAddr[rows[i].addr].append(i);
    std::vector<char> drop(rows.size(), 0);
    for (const auto& [addr, idxs] : byAddr) {
        (void)addr;
        const double top = rows[idxs.first()].score;
        std::unordered_set<std::string> topNames;
        for (int i : idxs) {
            if (rows[i].score != top) break;  // sorted: rest are weaker
            topNames.insert(rows[i].sigName.toUtf8().toStdString());
        }
        if (topNames.size() > 1) {
            ++ambiguous;
            for (int i : idxs) drop[i] = 1;
        }
    }
    QList<WorkspaceController::SigMatchRow> kept;
    kept.reserve(rows.size() - ambiguous);
    for (int i = 0; i < rows.size(); ++i)
        if (!drop[i]) kept.append(rows[i]);
    return kept;
}

}  // namespace

int WorkspaceController::applyMetaRenames(
    const QList<SigMatchRow>& rows, QString* error,
    QVector<dc::Addr>* renamed) {
    if (error) error->clear();
    if (renamed) renamed->clear();
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return 0;
    }
    if (rows.isEmpty()) return 0;

    // wanted: addr -> DB name; rows arrive score-sorted so the first
    // entry per address is the best one (applySigHitNames' emplace
    // rule). DB names in the generated namespace never apply — same
    // gate as applySigHitNames.
    std::unordered_map<dc::Addr, std::string> wanted;
    for (const SigMatchRow& r : rows) {
        const std::string name = r.sigName.toUtf8().toStdString();
        if (name.empty()) continue;
        if (funmeta::isGeneratedDbName(name) ||
            funmeta::isGeneratedDbName(dc::sanitizeName(name)))
            continue;
        wanted.emplace(r.addr, name);
    }
    if (wanted.empty()) {
        if (error) *error = QStringLiteral("no applicable DB names");
        return 0;
    }

    // taken: names already present on any function stay taken — a DB
    // name colliding with a live symbol is skipped rather than emitted
    // twice (renameFallbackFunctions' rule). `used` dedupes two
    // addresses wanting the same name, first-come.
    std::unordered_set<std::string> taken;
    std::unordered_set<std::string> used;
    std::unordered_map<dc::Addr, QString> display;
    for (const FunctionInfo& f : functions()) {
        display.emplace(f.addr, f.name);
        const std::string n = f.name.toUtf8().toStdString();
        taken.insert(n);
        taken.insert(dc::sanitizeName(n));
    }

    int applied = 0, keptExplicit = 0, skipped = 0;
    std::unordered_set<dc::Addr> done;
    for (const SigMatchRow& r : rows) {
        if (done.count(r.addr)) continue;
        const auto wit = wanted.find(r.addr);
        if (wit == wanted.end()) continue;
        done.insert(r.addr);

        const dc::Addr entry = functionEntryFor(r.addr);
        if (entry == 0) {
            ++skipped;
            continue;
        }
        const auto nit = display.find(entry);
        const std::string curName =
            (nit != display.end() ? nit->second : QString())
                .toUtf8()
                .toStdString();
        // Fallback-only gate: explicit names — symbol table, DWARF,
        // --rename, session overrides — always win over a DB match.
        if (!funmeta::isFallbackFuncName(curName, entry)) {
            ++keptExplicit;
            continue;
        }
        const std::string& name = wit->second;
        const std::string san = dc::sanitizeName(name);
        if (!isValidSymbolName(QString::fromUtf8(name.c_str())) ||
            used.count(name) || used.count(san) || taken.count(name) ||
            taken.count(san)) {
            ++skipped;
            continue;
        }
        QString rerr;
        if (!renameFunction(entry, QString::fromUtf8(name.c_str()),
                            &rerr)) {
            ++skipped;
            continue;
        }
        used.insert(name);
        used.insert(san);
        ++applied;
        if (renamed) renamed->append(entry);
    }
    if (error) {
        *error = QStringLiteral(
                     "%1 renamed, %2 kept (explicit names), %3 skipped")
                     .arg(applied)
                     .arg(keptExplicit)
                     .arg(skipped);
    }
    return applied;
}

quint64 WorkspaceController::requestMetaMatch(const QString& dbPath) {
    if (!view_ || dbPath.isEmpty()) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastMetaMatchReq_ = id;
    queryPool_.start(new QueryJob(
        [this, dbPath, id, gen]() {
            QList<SigMatchRow> rows;
            int ambiguous = 0;
            QString err;
            {
                QReadLocker locker(&queryLock_);
                // dc-funcmeta v1 JSON-lines -> ResigBundle (MetaDb.hpp
                // mirrors src/cli/metadb.cpp's loadMetaDbFile).
                auto bundle =
                    funmeta::loadFuncMetaDb(dbPath.toStdString());
                if (!bundle) {
                    err = QString::fromUtf8(bundle.error.c_str());
                } else {
                    // Same engine --meta-import drives via
                    // matchSigCorpusAny; tailRefs are always empty in
                    // meta DBs so useTailRefs is a no-op kept for
                    // parity.
                    dc::ResigMatchOptions opt;
                    opt.useTailRefs = true;
                    auto matches =
                        dc::matchResig(*view_, *bundle, opt);
                    if (!matches) {
                        err = QString::fromUtf8(matches.error.c_str());
                    } else {
                        QList<SigMatchRow> raw;
                        raw.reserve(static_cast<int>(matches->size()));
                        for (const dc::ResigMatch& m : *matches) {
                            SigMatchRow r;
                            r.score = m.score;
                            r.addr = m.addr;
                            r.funcName = QString::fromUtf8(
                                m.funcName.c_str());
                            if (r.funcName.isEmpty()) {
                                r.funcName = QStringLiteral("sub_0x%1")
                                                 .arg(m.addr, 0, 16);
                            }
                            r.sigName = QString::fromUtf8(
                                (m.entry < bundle->entries.size()
                                     ? bundle->entries[m.entry].name
                                     : std::string("?"))
                                    .c_str());
                            r.engine = QStringLiteral("meta");
                            r.tailHits = m.tailHits;
                            r.tailTotal = m.tailTotal;
                            raw.append(r);
                        }
                        rows = filterAmbiguousMetaRows(raw, ambiguous);
                    }
                }
            }
            QMetaObject::invokeMethod(
                this,
                [this, dbPath, id, gen, rows = std::move(rows),
                 ambiguous, err = std::move(err)]() mutable {
                    if (gen != queryGen_ || id != lastMetaMatchReq_)
                        return;
                    // Enrich on the GUI thread with the session-aware
                    // display name (rename overrides applied) and the
                    // fallback-only flag applyMetaRenames will re-check.
                    if (err.isEmpty() && !rows.isEmpty()) {
                        std::unordered_map<dc::Addr, QString> names;
                        for (const FunctionInfo& f : functions())
                            names.emplace(f.addr, f.name);
                        for (SigMatchRow& r : rows) {
                            const auto it = names.find(r.addr);
                            if (it == names.end()) continue;
                            r.currentName = it->second;
                            r.fallbackName = funmeta::isFallbackFuncName(
                                it->second.toUtf8().toStdString(), r.addr);
                        }
                    }
                    emit metaMatchFinished(dbPath, rows, ambiguous, err);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestMetaExport(const QString& outPath) {
    if (!view_ || outPath.isEmpty()) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastMetaExportReq_ = id;

    // Snapshot the session-aware inventory on the GUI thread (same
    // dedup-by-entry rule as requestDecompileAll) so the DB carries
    // session renames/overrides and the worker never walks view_
    // outside a read hold.
    QList<FunctionInfo> funcs = functions();
    {
        std::set<dc::Addr> seen;
        QList<FunctionInfo> uniq;
        uniq.reserve(funcs.size());
        for (const FunctionInfo& f : funcs) {
            if (seen.insert(f.addr).second) uniq.append(f);
        }
        funcs = std::move(uniq);
    }
    if (funcs.isEmpty()) return 0;

    queryPool_.start(new QueryJob(
        [this, funcs = std::move(funcs), outPath, id, gen]() mutable {
            int entries = 0, failed = 0;
            QString err;
            {
                QReadLocker locker(&queryLock_);
                // One buildResigEntry per target keeps entry<->target
                // pairing exact (the multi-target buildResig overload
                // skips failures and would misalign provenance) — same
                // recipe as exportMetaTargets in src/cli/metadb.cpp.
                std::vector<dc::ResigEntry> built;
                std::vector<dc::Addr> addrs;
                std::vector<quint64> sizes;
                built.reserve(funcs.size());
                addrs.reserve(funcs.size());
                sizes.reserve(funcs.size());
                for (const FunctionInfo& f : funcs) {
                    const std::string name =
                        f.name.toUtf8().toStdString();
                    if (!funmeta::metaExportableName(name, f.addr))
                        continue;
                    auto e = dc::buildResigEntry(*view_, f.addr, name);
                    if (!e) {
                        ++failed;
                        continue;
                    }
                    built.push_back(std::move(e.value));
                    addrs.push_back(f.addr);
                    sizes.push_back(f.size);
                }
                entries = static_cast<int>(built.size());

                // JSON-lines codec identical to --meta-export:
                // header line then one row per entry. tailRefs are
                // positional within a source bundle and are not
                // carried (documented format limitation).
                std::ofstream out(outPath.toStdString(),
                                  std::ios::binary | std::ios::trunc);
                if (!out) {
                    err = QStringLiteral("cannot write %1")
                              .arg(outPath);
                } else {
                    dc::Json header = dc::Json::objectV();
                    header.set("format",
                               dc::Json::stringV("dc-funcmeta"));
                    header.set("version", dc::Json::numberV(1));
                    out << dc::jsonDump(header) << "\n";
                    for (size_t i = 0; i < built.size(); ++i) {
                        const dc::ResigEntry& e = built[i];
                        dc::Json row = dc::Json::objectV();
                        row.set("name", dc::Json::stringV(e.name));
                        char addrBuf[24];
                        std::snprintf(
                            addrBuf, sizeof(addrBuf), "0x%llx",
                            static_cast<unsigned long long>(addrs[i]));
                        row.set("addr", dc::Json::stringV(addrBuf));
                        row.set("size", dc::Json::numberV(
                                         static_cast<double>(sizes[i])));
                        row.set("arch", dc::Json::numberV(
                                         static_cast<double>(
                                             static_cast<uint8_t>(
                                                 e.arch))));
                        row.set("crc", dc::Json::numberV(e.crc));
                        row.set("pat", dc::Json::stringV(
                                         funmeta::hexEncode(e.bytes)));
                        row.set("mask", dc::Json::stringV(
                                         funmeta::hexEncode(e.mask)));
                        out << dc::jsonDump(row) << "\n";
                    }
                    if (!out)
                        err = QStringLiteral("write failed on %1")
                                  .arg(outPath);
                }
                // Honest degradation: an image whose every pattern
                // build failed is a failure, not an empty DB.
                if (err.isEmpty() && entries == 0 && failed > 0)
                    err = QStringLiteral(
                        "no signatures produced (%1 build failures)")
                              .arg(failed);
            }
            QMetaObject::invokeMethod(
                this,
                [this, outPath, id, gen, entries,
                 err = std::move(err)]() mutable {
                    if (gen != queryGen_ || id != lastMetaExportReq_)
                        return;
                    if (!err.isEmpty()) entries = 0;
                    emit metaExportFinished(outPath, err.isEmpty(),
                                            err, entries);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestBsimFeatures() {
    if (!view_) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastBsimReq_ = id;

    // Snapshot the inventory on the GUI thread (same dedup-by-entry
    // rule as requestDecompileAll) so the worker never walks view_
    // state outside a read hold.
    QList<FunctionInfo> funcs = functions();
    {
        std::set<dc::Addr> seen;
        QList<FunctionInfo> uniq;
        uniq.reserve(funcs.size());
        for (const FunctionInfo& f : funcs) {
            if (seen.insert(f.addr).second) uniq.append(f);
        }
        funcs = std::move(uniq);
    }
    if (funcs.isEmpty()) return 0;

    queryPool_.start(new QueryJob(
        [this, funcs = std::move(funcs), id, gen]() mutable {
            BsimFeatureSet set;
            // Strings snapshot once under a short read hold;
            // buildFunction/featureFromFunction per function get
            // their own holds so an image swap can interleave.
            dc::BsimStrings strings;
            dc::ArchId arch = dc::ArchId::RV32;
            {
                QReadLocker locker(&queryLock_);
                arch = view_->arch();
                strings.reserve(view_->strings().size());
                for (const dc::ElfString& s : view_->strings())
                    strings.emplace_back(s.addr, s.text);
            }
            dc::BsimExtractOptions xopt;
            xopt.strings = &strings;

            set.addrs.reserve(funcs.size());
            set.features.reserve(funcs.size());
            for (const FunctionInfo& f : funcs) {
                {
                    QReadLocker locker(&queryLock_);
                    dc::ElfSymbol sym;
                    QString seedErr;
                    if (!functionSeed(f.addr, &sym, &seedErr)) continue;
                    auto fn = dc::buildFunction(*patchedView_, sym);
                    if (!fn) continue;
                    dc::FuncFeature feat =
                        dc::featureFromFunction(*fn, arch, xopt);
                    if (feat.name.empty())
                        feat.name = f.name.toStdString();
                    if (feat.name.empty()) {
                        char buf[32];
                        std::snprintf(buf, sizeof(buf), "sub_%llx",
                                      static_cast<unsigned long long>(f.addr));
                        feat.name = buf;
                    }
                    set.addrs.append(f.addr);
                    set.features.push_back(std::move(feat));
                }
                // Abort promptly on image swap.
                {
                    QReadLocker locker(&queryLock_);
                    if (gen != queryGen_) return;
                }
            }
            QMetaObject::invokeMethod(
                this,
                [this, id, gen, set = std::move(set)]() mutable {
                    if (gen != queryGen_ || id != lastBsimReq_) return;
                    emit bsimFeaturesFinished(set);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

quint64 WorkspaceController::requestFindings(const QString& dbPath) {
    if (dbPath.isEmpty()) return 0;
    const quint64 id = ++nextQueryId_;
    const quint64 gen = queryGen_;
    lastFindingsReq_ = id;
    queryPool_.start(new QueryJob(
        [this, dbPath, id, gen]() {
            QList<FindingInfo> rows;
            QString err;
            {
                // Read hold: sarifFindings() resolves function names
                // through functions(), which reads view_/nameOverrides_.
                QReadLocker locker(&queryLock_);
                rows = sarifFindings(dbPath, &err);
            }
            QMetaObject::invokeMethod(
                this,
                [this, dbPath, id, gen, rows = std::move(rows),
                 err = std::move(err)]() mutable {
                    if (gen != queryGen_ || id != lastFindingsReq_) return;
                    emit findingsFinished(dbPath, rows, err);
                },
                Qt::QueuedConnection);
        }));
    return id;
}


// ---- project (.reproj) version diff ---------------------------------------
//
// A .reproj stores only latest analyst state (functions/symbols/
// comments/types — no history), so the honest diff is between TWO
// project files. loadProjectSnapshot() reduces each database to an
// addr -> ProjectFnSnap map; diffProjectSnapshots() compares the maps.
// Both helpers are file-local: they touch no controller state, so the
// synchronous projectDiff() and its async requestProjectDiff() wrapper
// need no queryLock_.

namespace {

// Canonical typestr rendering of a db-persisted SigOverride — the
// inverse of the setType grammar ("void" | TYPE | TYPE(p0,...[, ...]))
// . Port of src/script.cpp's renderSigOverride(), which is not linked
// into this target.
QString renderSigOverrideText(const dc::SigOverride& o) {
    QString s;
    if (o.returnsValue) {
        s = (o.hasRetType && !o.retType.empty())
                ? QString::fromStdString(o.retType)
                : QStringLiteral("auto");
    } else {
        s = QStringLiteral("void");
    }
    if (o.hasParams) {
        s += QLatin1Char('(');
        for (size_t i = 0; i < o.params.size(); ++i) {
            if (i != 0) s += QStringLiteral(", ");
            s += QString::fromStdString(o.params[i]);
        }
        if (o.variadic) {
            if (!o.params.empty()) s += QStringLiteral(", ");
            s += QStringLiteral("...");
        }
        s += QLatin1Char(')');
    }
    return s;
}

// One function's analyst-visible state inside a .reproj snapshot.
struct ProjectFnSnap {
    dc::Addr addr = 0;
    QString name;          // display name ("(comments)" for orphans)
    dc::Addr end = 0;      // exclusive end, 0 = unknown
    QByteArray proto;      // functions.proto extras blob (opaque)
    QString sig;           // recorded signature typestr ("" = inferred)
    QStringList comments;  // sorted "kind: text" lines in extent
    bool commentGroup = false;  // orphan-comment pseudo-entry
};

using ProjectSnapMap = std::map<dc::Addr, ProjectFnSnap>;

// Recorded signature for one function, mirroring
// ScriptContext::signatureOf()'s db-side precedence: the retype()
// channel (meta "fn_type_0x<hex>" -> types.id -> raw spec blob) wins;
// the functions.proto SigOverride extras channel is the fallback.
QString projectFnSig(dc::ReprojDb& db, dc::Addr addr) {
    char key[40];
    std::snprintf(key, sizeof(key), "fn_type_0x%llx",
                  static_cast<unsigned long long>(addr));
    if (auto tid = db.getMeta(key)) {
        // tid: Result<optional<string>> — *tid engages the optional,
        // **tid reaches the string (same dance as script.cpp).
        if (tid && *tid && !(*tid)->empty()) {
            try {
                const uint64_t id = std::stoull(**tid);
                if (auto blob = db.getType(id)) {
                    if (blob && *blob && !(*blob)->empty()) {
                        const std::vector<uint8_t>& bytes = *(*blob);
                        return QString::fromUtf8(
                            reinterpret_cast<const char*>(bytes.data()),
                            static_cast<qsizetype>(bytes.size()));
                    }
                }
            } catch (...) {
                // Malformed meta value: fall through to extras.
            }
        }
    }
    if (auto ex = db.functionExtras(addr)) {
        if (ex && *ex && (*ex)->sig)
            return renderSigOverrideText(*(*ex)->sig);
    }
    return QString();
}

// Loads one .reproj into an addr -> snap map. Fails (error filled)
// on missing file, open failure, or an unreadable functions table.
bool loadProjectSnapshot(const QString& path, ProjectSnapMap& out,
                         QString* error) {
    if (!QFileInfo::exists(path)) {
        if (error) *error = QStringLiteral("no such file: %1").arg(path);
        return false;
    }
    auto opened = dc::ReprojDb::open(path.toUtf8().toStdString());
    if (!opened) {
        if (error)
            *error = QString::fromUtf8(opened.error.c_str());
        return false;
    }
    dc::ReprojDb db = std::move(opened.value);

    auto fns = db.functions();
    if (!fns) {
        if (error)
            *error = QString::fromUtf8(fns.error.c_str());
        return false;
    }
    // Symbol-name fallback: functions.name may be empty on databases
    // that never ran analysis; the strongest symbol at the entry is
    // the next-best display name. symbols() rows carry a priority
    // enum (User < Debug < Sig < Auto) — lowest value wins.
    std::map<dc::Addr, std::pair<int, QString>> symNames;
    if (auto syms = db.symbols(); syms) {
        for (const dc::Symbol& s : *syms) {
            const int prio = static_cast<int>(s.priority);
            const QString nm = QString::fromUtf8(s.name.c_str());
            if (nm.isEmpty()) continue;
            auto it = symNames.find(s.addr);
            if (it == symNames.end() || prio < it->second.first)
                symNames[s.addr] = {prio, nm};
        }
    }

    std::vector<dc::Addr> entries;  // sorted for comment containment
    entries.reserve(fns->size());
    for (const dc::FunctionRow& fr : *fns) {
        ProjectFnSnap snap;
        snap.addr = fr.addr;
        snap.end = fr.end;
        snap.proto = QByteArray(
            reinterpret_cast<const char*>(fr.proto.data()),
            static_cast<qsizetype>(fr.proto.size()));
        snap.name = QString::fromUtf8(fr.name.c_str());
        if (snap.name.isEmpty()) {
            if (auto it = symNames.find(fr.addr); it != symNames.end())
                snap.name = it->second.second;
        }
        if (snap.name.isEmpty())
            snap.name = QStringLiteral("sub_0x%1").arg(fr.addr, 0, 16);
        snap.sig = projectFnSig(db, fr.addr);
        out[fr.addr] = std::move(snap);
        entries.push_back(fr.addr);
    }
    std::sort(entries.begin(), entries.end());

    // Comments: assign each to the function whose extent contains it
    // (same containment rule dbemit.cpp uses — [addr, end), or just
    // the entry when end is unknown). Comments inside no function
    // extent group into "(comments)" pseudo-entries keyed by their
    // own address so orphan analyst notes still diff.
    auto comments = db.commentsInRange(
        0, static_cast<dc::Addr>(std::numeric_limits<int64_t>::max()));
    if (!comments) {
        if (error)
            *error = QString::fromUtf8(comments.error.c_str());
        return false;
    }
    for (const dc::Comment& c : *comments) {
        // Last function entry <= c.addr is the only containment
        // candidate (function extents cannot overlap).
        auto it = std::upper_bound(entries.begin(), entries.end(), c.addr);
        ProjectFnSnap* snap = nullptr;
        if (it != entries.begin()) {
            const dc::Addr entry = *std::prev(it);
            auto fit = out.find(entry);
            if (fit != out.end()) {
                const dc::Addr end = fit->second.end > fit->second.addr
                                          ? fit->second.end
                                          : fit->second.addr + 1;
                if (c.addr >= entry && c.addr < end) snap = &fit->second;
            }
        }
        const QString line =
            QString::fromLatin1(commentKindName(c.kind)) +
            QStringLiteral(": ") + QString::fromUtf8(c.text.c_str());
        if (snap) {
            snap->comments.append(line);
        } else {
            ProjectFnSnap& g = out[c.addr];
            if (g.name.isEmpty()) {
                g.addr = c.addr;
                g.name = QStringLiteral("(comments)");
                g.commentGroup = true;
            }
            g.comments.append(line);
        }
    }
    // Deterministic comment order for multiset comparison.
    for (auto& kv : out) kv.second.comments.sort();
    return true;
}

QString projectSizeText(dc::Addr addr, dc::Addr end) {
    if (end <= addr) return QString();
    return QStringLiteral("0x%1").arg(end - addr, 0, 16);
}

QString projectCommentsText(const QStringList& lines) {
    return lines.join(QLatin1Char('\n'));
}

QList<WorkspaceController::ProjectDiffRow>
diffProjectSnapshots(const ProjectSnapMap& a, const ProjectSnapMap& b) {
    QList<WorkspaceController::ProjectDiffRow> rows;
    std::set<dc::Addr> addrs;
    for (const auto& kv : a) addrs.insert(kv.first);
    for (const auto& kv : b) addrs.insert(kv.first);

    for (dc::Addr addr : addrs) {
        const auto ia = a.find(addr);
        const auto ib = b.find(addr);
        const bool inA = ia != a.end();
        const bool inB = ib != b.end();
        using Kind = WorkspaceController::ProjectDiffRow::Kind;
        auto base = [&]() {
            WorkspaceController::ProjectDiffRow r;
            r.addr = addr;
            if (inA) {
                r.nameA = ia->second.name;
                r.sigA = ia->second.sig;
                r.sizeA = projectSizeText(addr, ia->second.end);
                r.commentsA = projectCommentsText(ia->second.comments);
            }
            if (inB) {
                r.nameB = ib->second.name;
                r.sigB = ib->second.sig;
                r.sizeB = projectSizeText(addr, ib->second.end);
                r.commentsB =
                    projectCommentsText(ib->second.comments);
            }
            return r;
        };

        if (!inB) {  // only in A
            auto r = base();
            r.kind = Kind::Removed;
            rows.append(r);
            continue;
        }
        if (!inA) {  // only in B
            auto r = base();
            r.kind = Kind::Added;
            rows.append(r);
            continue;
        }
        const ProjectFnSnap& sa = ia->second;
        const ProjectFnSnap& sb = ib->second;
        // One row per change kind — a renamed+retyped function shows
        // both so each row stays single-cause.
        if (sa.name != sb.name) {
            auto r = base();
            r.kind = Kind::Renamed;
            rows.append(r);
        }
        if (sa.sig != sb.sig || sa.proto != sb.proto) {
            auto r = base();
            r.kind = Kind::Retyped;
            r.note = sa.sig != sb.sig
                         ? QStringLiteral("signature changed")
                         : QStringLiteral("type metadata changed");
            rows.append(r);
        }
        if (sa.end != sb.end &&
            (sa.end > sa.addr || sb.end > sb.addr)) {
            auto r = base();
            r.kind = Kind::Resized;
            rows.append(r);
        }
        if (sa.comments != sb.comments) {
            auto r = base();
            r.kind = Kind::Comments;
            r.note = QStringLiteral("%1 -> %2 comment(s)")
                         .arg(sa.comments.size())
                         .arg(sb.comments.size());
            rows.append(r);
        }
    }
    return rows;
}

}  // namespace

QList<WorkspaceController::ProjectDiffRow>
WorkspaceController::projectDiff(const QString& pathA,
                                 const QString& pathB,
                                 QString* error) const {
    ProjectSnapMap a, b;
    if (!loadProjectSnapshot(pathA, a, error)) return {};
    QString errB;
    if (!loadProjectSnapshot(pathB, b, &errB)) {
        if (error)
            *error = QStringLiteral("%1: %2").arg(
                QFileInfo(pathB).fileName(), errB);
        return {};
    }
    return diffProjectSnapshots(a, b);
}

quint64 WorkspaceController::requestProjectDiff(const QString& pathA,
                                                const QString& pathB) {
    if (pathA.isEmpty() || pathB.isEmpty()) return 0;
    const quint64 id = ++nextQueryId_;
    lastProjectDiffReq_ = id;
    queryPool_.start(new QueryJob(
        [this, pathA, pathB, id]() {
            QString err;
            QList<ProjectDiffRow> rows = projectDiff(pathA, pathB, &err);
            QMetaObject::invokeMethod(
                this,
                [this, pathA, pathB, id, rows = std::move(rows),
                 err = std::move(err)]() mutable {
                    if (id != lastProjectDiffReq_) return;
                    emit projectDiffFinished(pathA, pathB, rows, err);
                },
                Qt::QueuedConnection);
        }));
    return id;
}

// ---- triage report export (JSON / self-contained dark-mode HTML) ----------

namespace {

constexpr int kTriageMaxFunctions = 500;
constexpr int kTriageMaxStrings = 500;
constexpr int kTriageMaxComments = 500;
constexpr int kTriageMaxFindings = 500;

struct TriageReportData {
    QString generatedUtc;
    QString imagePath;
    QString format;
    QString arch;
    dc::Addr entryPoint = 0;
    bool analysisReady = false;
    QString pdbPath;
    int pdbTypeCount = 0;

    qsizetype totalFunctions = 0;
    qsizetype totalStrings = 0;
    qsizetype totalObjects = 0;
    QList<WorkspaceController::FunctionInfo> functions;
    QList<QPair<dc::Addr, QString>> strings;
    QList<WorkspaceController::CommentInfo> comments;
    QList<WorkspaceController::FindingInfo> findings;
};

QString triageHexAddr(dc::Addr addr) {
    return QStringLiteral("0x%1").arg(static_cast<qulonglong>(addr), 0, 16);
}

bool writeAtomicReportFile(const QString& path, const QByteArray& bytes,
                           QString* error) {
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = file.errorString();
        return false;
    }
    if (file.write(bytes) != bytes.size()) {
        if (error) *error = file.errorString();
        file.cancelWriting();
        return false;
    }
    if (!file.commit()) {
        if (error) *error = file.errorString();
        return false;
    }
    return true;
}

QByteArray renderTriageJson(const TriageReportData& data) {
    QJsonObject imageObj;
    imageObj.insert(QStringLiteral("path"), data.imagePath);
    imageObj.insert(QStringLiteral("format"), data.format);
    imageObj.insert(QStringLiteral("arch"), data.arch);
    imageObj.insert(QStringLiteral("entryPoint"),
                    triageHexAddr(data.entryPoint));
    imageObj.insert(QStringLiteral("analysisReady"), data.analysisReady);

    QJsonObject pdbObj;
    pdbObj.insert(QStringLiteral("found"), !data.pdbPath.isEmpty());
    pdbObj.insert(QStringLiteral("path"), data.pdbPath);
    pdbObj.insert(QStringLiteral("typeCount"), data.pdbTypeCount);

    QJsonObject summaryObj;
    summaryObj.insert(QStringLiteral("totalFunctions"),
                      static_cast<qint64>(data.totalFunctions));
    summaryObj.insert(QStringLiteral("exportedFunctions"),
                      static_cast<qint64>(data.functions.size()));
    summaryObj.insert(QStringLiteral("functionsTruncated"),
                      data.totalFunctions > data.functions.size());
    summaryObj.insert(QStringLiteral("totalStrings"),
                      static_cast<qint64>(data.totalStrings));
    summaryObj.insert(QStringLiteral("exportedStrings"),
                      static_cast<qint64>(data.strings.size()));
    summaryObj.insert(QStringLiteral("stringsTruncated"),
                      data.totalStrings > data.strings.size());
    summaryObj.insert(QStringLiteral("totalObjects"),
                      static_cast<qint64>(data.totalObjects));
    summaryObj.insert(QStringLiteral("exportedComments"),
                      static_cast<qint64>(data.comments.size()));
    summaryObj.insert(QStringLiteral("exportedFindings"),
                      static_cast<qint64>(data.findings.size()));

    QJsonArray fnArr;
    for (const auto& f : data.functions) {
        QJsonObject o;
        o.insert(QStringLiteral("addr"), triageHexAddr(f.addr));
        o.insert(QStringLiteral("name"), f.name);
        o.insert(QStringLiteral("size"), static_cast<qint64>(f.size));
        fnArr.append(o);
    }

    QJsonArray strArr;
    for (const auto& s : data.strings) {
        QJsonObject o;
        o.insert(QStringLiteral("addr"), triageHexAddr(s.first));
        o.insert(QStringLiteral("text"), s.second);
        strArr.append(o);
    }

    QJsonArray cmtArr;
    for (const auto& c : data.comments) {
        QJsonObject o;
        o.insert(QStringLiteral("addr"), triageHexAddr(c.addr));
        o.insert(QStringLiteral("kind"), c.kind);
        o.insert(QStringLiteral("text"), c.text);
        cmtArr.append(o);
    }

    QJsonArray findArr;
    for (const auto& f : data.findings) {
        QJsonObject o;
        o.insert(QStringLiteral("addr"), triageHexAddr(f.addr));
        o.insert(QStringLiteral("ruleId"), f.ruleId);
        o.insert(QStringLiteral("level"), f.level);
        o.insert(QStringLiteral("message"), f.message);
        o.insert(QStringLiteral("function"), f.function);
        o.insert(QStringLiteral("uri"), f.uri);
        o.insert(QStringLiteral("src"), f.src);
        o.insert(QStringLiteral("kind"), f.kind);
        findArr.append(o);
    }

    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("dc-triage-report/1"));
    root.insert(QStringLiteral("generatedUtc"), data.generatedUtc);
    root.insert(QStringLiteral("image"), imageObj);
    root.insert(QStringLiteral("pdb"), pdbObj);
    root.insert(QStringLiteral("summary"), summaryObj);
    root.insert(QStringLiteral("functions"), fnArr);
    root.insert(QStringLiteral("strings"), strArr);
    root.insert(QStringLiteral("comments"), cmtArr);
    root.insert(QStringLiteral("findings"), findArr);
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QString htmlLevelBadge(const QString& level) {
    const QString lower = level.toLower();
    QString cls = QStringLiteral("badge");
    if (lower == QLatin1String("error")) {
        cls = QStringLiteral("badge badge-err");
    } else if (lower == QLatin1String("warning")) {
        cls = QStringLiteral("badge badge-warn");
    } else if (lower == QLatin1String("note")) {
        cls = QStringLiteral("badge badge-note");
    }
    return QStringLiteral("<span class=\"%1\">%2</span>")
        .arg(cls, level.toHtmlEscaped());
}

QByteArray renderTriageHtml(const TriageReportData& data) {
    QString html;
    html.reserve(16384);
    html += QStringLiteral(
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<title>Triage Report — ");
    html += QFileInfo(data.imagePath).fileName().toHtmlEscaped();
    html += QStringLiteral(
        "</title>\n"
        "<style>\n"
        ":root{color-scheme:dark;}\n"
        "body{margin:0;padding:24px;background:#121418;color:#e6eaf0;"
        "font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;"
        "font-size:14px;line-height:1.45;}\n"
        "h1{margin:0 0 4px;font-size:22px;font-weight:600;}\n"
        "h2{margin:24px 0 8px;font-size:16px;font-weight:600;"
        "border-bottom:1px solid #2b313d;padding-bottom:6px;}\n"
        ".meta{color:#9aa4b2;font-size:12px;margin-bottom:16px;}\n"
        ".card{background:#1a1d24;border:1px solid #2b313d;border-radius:8px;"
        "padding:14px 16px;margin-bottom:16px;}\n"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));"
        "gap:10px;}\n"
        ".kv-k{color:#9aa4b2;font-size:11px;text-transform:uppercase;"
        "letter-spacing:.04em;}\n"
        ".kv-v{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;"
        "font-size:13px;word-break:break-all;}\n"
        "table{width:100%;border-collapse:collapse;background:#1a1d24;"
        "border:1px solid #2b313d;border-radius:6px;overflow:hidden;}\n"
        "th,td{padding:6px 10px;border-bottom:1px solid #252a34;"
        "text-align:left;vertical-align:top;}\n"
        "th{background:#20242d;color:#b8c2d0;font-weight:600;font-size:12px;}\n"
        "td.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;"
        "white-space:nowrap;color:#8ab4f8;}\n"
        "td.wrap{word-break:break-word;}\n"
        ".empty{color:#8c96a6;font-style:italic;margin:6px 0;}\n"
        ".note{color:#9aa4b2;font-size:12px;margin:4px 0 8px;}\n"
        ".badge{display:inline-block;padding:1px 7px;border-radius:10px;"
        "font-size:11px;font-weight:600;background:#2f3644;color:#d6dce5;}\n"
        ".badge-err{background:#5a1f24;color:#ffb4b8;}\n"
        ".badge-warn{background:#544019;color:#ffe099;}\n"
        ".badge-note{background:#1b3b55;color:#a8d4ff;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<h1>Binary Triage Report</h1>\n");
    html += QStringLiteral("<div class=\"meta\">Generated %1</div>\n")
                .arg(data.generatedUtc.toHtmlEscaped());

    // Image summary card
    html += QStringLiteral("<div class=\"card\"><div class=\"grid\">\n");
    auto addKv = [&](const QString& k, const QString& v) {
        html += QStringLiteral(
                    "<div><div class=\"kv-k\">%1</div>"
                    "<div class=\"kv-v\">%2</div></div>\n")
                    .arg(k.toHtmlEscaped(), v.toHtmlEscaped());
    };
    addKv(QStringLiteral("Image"), data.imagePath);
    addKv(QStringLiteral("Format"),
          data.format.isEmpty() ? QStringLiteral("unknown") : data.format);
    addKv(QStringLiteral("Architecture"), data.arch);
    addKv(QStringLiteral("Entry Point"), triageHexAddr(data.entryPoint));
    addKv(QStringLiteral("Functions"),
          QString::number(data.totalFunctions));
    addKv(QStringLiteral("Strings"), QString::number(data.totalStrings));
    addKv(QStringLiteral("Objects"), QString::number(data.totalObjects));
    addKv(QStringLiteral("Comments"),
          QString::number(data.comments.size()));
    addKv(QStringLiteral("Findings"),
          QString::number(data.findings.size()));
    if (!data.pdbPath.isEmpty()) {
        addKv(QStringLiteral("Sibling PDB"), data.pdbPath);
        addKv(QStringLiteral("PDB Types"),
              QString::number(data.pdbTypeCount));
    }
    html += QStringLiteral("</div></div>\n");

    // Findings section
    html += QStringLiteral("<h2>SARIF Findings (%1)</h2>\n")
                .arg(data.findings.size());
    if (data.findings.isEmpty()) {
        html += QStringLiteral("<p class=\"empty\">No findings recorded.</p>\n");
    } else {
        html += QStringLiteral(
            "<table><thead><tr>"
            "<th>Address</th><th>Level</th><th>Rule</th>"
            "<th>Function</th><th>Message</th>"
            "</tr></thead><tbody>\n");
        for (const auto& f : data.findings) {
            html += QStringLiteral(
                        "<tr><td class=\"mono\">%1</td><td>%2</td>"
                        "<td class=\"wrap\">%3</td><td class=\"wrap\">%4</td>"
                        "<td class=\"wrap\">%5</td></tr>\n")
                        .arg(triageHexAddr(f.addr).toHtmlEscaped(),
                             htmlLevelBadge(f.level),
                             f.ruleId.toHtmlEscaped(),
                             f.function.toHtmlEscaped(),
                             f.message.toHtmlEscaped());
        }
        html += QStringLiteral("</tbody></table>\n");
    }

    // Functions section
    html += QStringLiteral("<h2>Functions (%1 of %2)</h2>\n")
                .arg(data.functions.size())
                .arg(data.totalFunctions);
    if (data.totalFunctions > data.functions.size()) {
        html += QStringLiteral(
                    "<p class=\"note\">Capped at first %1 entries.</p>\n")
                    .arg(data.functions.size());
    }
    if (data.functions.isEmpty()) {
        html += QStringLiteral("<p class=\"empty\">No functions found.</p>\n");
    } else {
        html += QStringLiteral(
            "<table><thead><tr>"
            "<th>Address</th><th>Size</th><th>Name</th>"
            "</tr></thead><tbody>\n");
        for (const auto& f : data.functions) {
            html += QStringLiteral(
                        "<tr><td class=\"mono\">%1</td>"
                        "<td class=\"mono\">%2</td>"
                        "<td class=\"wrap\">%3</td></tr>\n")
                        .arg(triageHexAddr(f.addr).toHtmlEscaped(),
                             QString::number(f.size).toHtmlEscaped(),
                             f.name.toHtmlEscaped());
        }
        html += QStringLiteral("</tbody></table>\n");
    }

    // Strings section
    html += QStringLiteral("<h2>Strings (%1 of %2)</h2>\n")
                .arg(data.strings.size())
                .arg(data.totalStrings);
    if (data.totalStrings > data.strings.size()) {
        html += QStringLiteral(
                    "<p class=\"note\">Capped at first %1 entries.</p>\n")
                    .arg(data.strings.size());
    }
    if (data.strings.isEmpty()) {
        html += QStringLiteral("<p class=\"empty\">No strings found.</p>\n");
    } else {
        html += QStringLiteral(
            "<table><thead><tr>"
            "<th>Address</th><th>Text</th>"
            "</tr></thead><tbody>\n");
        for (const auto& s : data.strings) {
            html += QStringLiteral(
                        "<tr><td class=\"mono\">%1</td>"
                        "<td class=\"wrap\">%2</td></tr>\n")
                        .arg(triageHexAddr(s.first).toHtmlEscaped(),
                             s.second.toHtmlEscaped());
        }
        html += QStringLiteral("</tbody></table>\n");
    }

    // Comments section
    html += QStringLiteral("<h2>Comments (%1)</h2>\n")
                .arg(data.comments.size());
    if (data.comments.isEmpty()) {
        html += QStringLiteral("<p class=\"empty\">No comments recorded.</p>\n");
    } else {
        html += QStringLiteral(
            "<table><thead><tr>"
            "<th>Address</th><th>Kind</th><th>Text</th>"
            "</tr></thead><tbody>\n");
        for (const auto& c : data.comments) {
            html += QStringLiteral(
                        "<tr><td class=\"mono\">%1</td>"
                        "<td>%2</td><td class=\"wrap\">%3</td></tr>\n")
                        .arg(triageHexAddr(c.addr).toHtmlEscaped(),
                             c.kind.toHtmlEscaped(),
                             c.text.toHtmlEscaped());
        }
        html += QStringLiteral("</tbody></table>\n");
    }

    html += QStringLiteral("</body>\n</html>\n");
    return html.toUtf8();
}

TriageReportData collectTriageData(
    const QString& imagePath, const QString& format, const QString& arch,
    dc::Addr entryPoint, bool analysisReady, const QString& pdbPath,
    int pdbTypeCount, QList<WorkspaceController::FunctionInfo> allFns,
    QList<QPair<dc::Addr, QString>> allStrs, qsizetype totalObjects,
    QList<WorkspaceController::CommentInfo> comments, dc::ReprojDb* db) {
    TriageReportData data;
    data.generatedUtc =
        QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    data.imagePath = imagePath;
    data.format = format;
    data.arch = arch;
    data.entryPoint = entryPoint;
    data.analysisReady = analysisReady;
    data.pdbPath = pdbPath;
    data.pdbTypeCount = pdbTypeCount;

    data.totalFunctions = allFns.size();
    if (allFns.size() > kTriageMaxFunctions) {
        allFns.resize(kTriageMaxFunctions);
    }
    data.functions = std::move(allFns);

    data.totalStrings = allStrs.size();
    if (allStrs.size() > kTriageMaxStrings) {
        allStrs.resize(kTriageMaxStrings);
    }
    data.strings = std::move(allStrs);

    data.totalObjects = totalObjects;
    data.comments = std::move(comments);

    if (db && analysisReady) {
        auto fnName = [&](dc::Addr addr) -> QString {
            for (const auto& f : data.functions) {
                if (f.addr == addr) return f.name;
            }
            return addr != 0 ? triageHexAddr(addr) : QString();
        };
        std::set<std::tuple<QString, QString, QString, dc::Addr>> seen;
        if (auto fnd = db->findings(); fnd) {
            for (const dc::Finding& f : *fnd) {
                if (data.findings.size() >= kTriageMaxFindings) break;
                WorkspaceController::FindingInfo fi;
                fi.addr = f.addr;
                fi.ruleId = QString::fromUtf8(f.ruleId.c_str());
                fi.level = QString::fromUtf8(f.level.c_str());
                fi.message = QString::fromUtf8(f.message.c_str());
                if (fi.message.isEmpty())
                    fi.message = QStringLiteral("(no message)");
                fi.uri = QString::fromUtf8(f.uri.c_str());
                fi.props = QString::fromUtf8(f.propsJson.c_str());
                fi.src = QString::fromUtf8(f.src.c_str());
                fi.kind = QStringLiteral("table");
                fi.function = fnName(f.addr);
                seen.emplace(fi.ruleId, fi.level,
                             findingKeyMessage(fi.message), f.addr);
                data.findings.append(fi);
            }
        }
        for (const auto& c : data.comments) {
            if (data.findings.size() >= kTriageMaxFindings) break;
            if (!c.text.startsWith(QLatin1String("[sarif:"))) continue;
            WorkspaceController::FindingInfo fi;
            fi.addr = c.addr;
            fi.function = fnName(c.addr);
            if (parseSarifCommentText(c.text, fi)) {
                fi.kind = QStringLiteral("sarif");
            } else {
                fi.kind = QStringLiteral("sarif (raw)");
                fi.level = QStringLiteral("(raw)");
                fi.message = c.text;
            }
            const auto key = std::make_tuple(
                fi.ruleId, fi.level, findingKeyMessage(fi.message), c.addr);
            if (seen.find(key) != seen.end()) continue;
            data.findings.append(fi);
        }
    }

    return data;
}

}  // namespace

bool WorkspaceController::exportTriageReportJson(const QString& path,
                                                 QString* error) const {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (path.isEmpty()) {
        if (error) *error = QStringLiteral("empty output path");
        return false;
    }

    const QString format = image_
                               ? QString::fromStdString(image_->sourceFormat())
                               : (elf_ ? QStringLiteral("elf32") : QString());
    const TriageReportData data = collectTriageData(
        imagePath_, format, QString::fromStdString(archInfo().name),
        entryPoint(), analysisReady_, pdbPath_, pdbTypeCount_, functions(),
        strings(), objects().size(),
        allComments(static_cast<quint64>(kTriageMaxComments)), db_.get());
    return writeAtomicReportFile(path, renderTriageJson(data), error);
}

bool WorkspaceController::exportTriageReportHtml(const QString& path,
                                                 QString* error) const {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return false;
    }
    if (path.isEmpty()) {
        if (error) *error = QStringLiteral("empty output path");
        return false;
    }

    const QString format = image_
                               ? QString::fromStdString(image_->sourceFormat())
                               : (elf_ ? QStringLiteral("elf32") : QString());
    const TriageReportData data = collectTriageData(
        imagePath_, format, QString::fromStdString(archInfo().name),
        entryPoint(), analysisReady_, pdbPath_, pdbTypeCount_, functions(),
        strings(), objects().size(),
        allComments(static_cast<quint64>(kTriageMaxComments)), db_.get());
    return writeAtomicReportFile(path, renderTriageHtml(data), error);
}
