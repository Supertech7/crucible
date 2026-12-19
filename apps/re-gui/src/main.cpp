#include "MainWindow.hpp"
#include "WorkspaceController.hpp"

#include "dc/arch_backend.hpp"

#include "AiAssist.hpp"
#include "GuiBridge.hpp"
#include "AiAssistDock.hpp"
#include "CfgView.hpp"
#include "CompareView.hpp"
#include "DecompileSearchBar.hpp"
#include "DecompileView.hpp"
#include "FunctionListDock.hpp"
#include "LinearDisasmView.hpp"
#include "ScriptDock.hpp"
#include "StringsDock.hpp"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFontInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStatusBar>
#include <QSettings>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <vector>

namespace {

// Process the event loop until `pred()` is true or `timeoutMs` elapses.
// Async WorkspaceController queries deliver their results through
// queued signals, so selftest waits on flags set by those deliveries.
template <typename Pred>
bool waitFor(Pred&& pred, int timeoutMs) {
    QEventLoop loop;
    QTimer poll;
    poll.setInterval(5);
    QObject::connect(&poll, &QTimer::timeout, &loop,
                     [&] {
                         if (pred()) loop.quit();
                     });
    QTimer::singleShot(timeoutMs, &loop, [&] { loop.quit(); });
    poll.start();
    loop.exec();
    return pred();
}

// Headless smoke path: `re-gui --selftest <binary>` runs the same
// WorkspaceController pipeline the docks use — load, auto-analysis,
// then the async decompile/disasm/xrefs/CFG/bytes queries — without
// instantiating any widgets. Prints a compact report to stdout; exit
// code is the number of failed checks (0 = pass). Useful for
// CI/offscreen smoke tests where the GUI cannot be driven.
int selfTest(int argc, char** argv, const QString& path,
             dc::Addr xrefAddr = 0) {
    QCoreApplication app(argc, argv);
    WorkspaceController controller;

    int failures = 0;
    QString err;
    if (!controller.openImage(path, &err)) {
        std::fprintf(stderr, "selftest: load failed: %s\n",
                     err.toUtf8().constData());
        return 1;
    }
    std::printf("selftest: loaded %s\n", path.toUtf8().constData());

    // Wait for the background analysis pass (bounded).
    QEventLoop loop;
    bool analysisOk = false;
    QString analysisErr;
    QObject::connect(&controller, &WorkspaceController::analysisFinished,
                     &loop,
                     [&](bool ok, const QString& e) {
                         analysisOk = ok;
                         analysisErr = e;
                         loop.quit();
                     });
    QTimer::singleShot(120000, &loop, [&] {
        std::fprintf(stderr, "selftest: analysis timeout\n");
        loop.quit();
    });
    loop.exec();
    std::printf("selftest: analysis ok=%d err=%s\n", analysisOk ? 1 : 0,
                analysisErr.toUtf8().constData());
    if (!analysisOk) ++failures;

    const auto funcs = controller.functions();
    const auto strs = controller.strings();
    std::printf("selftest: %lld functions, %lld strings\n",
                static_cast<long long>(funcs.size()),
                static_cast<long long>(strs.size()));

    // Inventory sanity for the Functions panel: addresses must be
    // strictly increasing (populateFunctionList relies on the sort).
    if (!funcs.isEmpty()) {
        bool sortedOk = true;
        for (int i = 1; i < funcs.size(); ++i) {
            if (funcs[i].addr <= funcs[i - 1].addr) {
                sortedOk = false;
                break;
            }
        }
        std::printf("selftest: functions sorted=%d first=0x%llx\n",
                    sortedOk ? 1 : 0,
                    static_cast<unsigned long long>(funcs.first().addr));
        if (!sortedOk) ++failures;
    }

    // Strings panel spot check: the first all-printable-ASCII string's
    // bytes at its address must match its text (validates both the
    // inventory and the readBytes path the hex view follows).
    {
        int checked = 0;
        for (const auto& [saddr, stext] : strs) {
            bool printable = stext.size() >= 4;
            for (const QChar c : stext) {
                if (c.unicode() < 0x20 || c.unicode() > 0x7e) {
                    printable = false;
                    break;
                }
            }
            if (!printable) continue;
            const QByteArray raw = controller.readBytes(
                saddr, qMin<quint64>(stext.toUtf8().size(), 256));
            const QByteArray want = stext.toUtf8().left(raw.size());
            ++checked;
            std::printf("selftest: string spot-check 0x%llx \"%s\" -> %d "
                        "bytes match=%d\n",
                        static_cast<unsigned long long>(saddr),
                        stext.left(32).toUtf8().constData(),
                        static_cast<int>(raw.size()),
                        (!raw.isEmpty() && raw == want) ? 1 : 0);
            if (raw.isEmpty() || raw != want) ++failures;
            break;  // one deterministic spot check is enough
        }
        if (checked == 0)
            std::printf("selftest: no printable strings to spot-check\n");
    }

    // Decompile + xrefs for the entry point (or first function).
    dc::Addr target = xrefAddr != 0 ? xrefAddr : controller.entryPoint();
    if (target == 0 && !funcs.isEmpty()) target = funcs.first().addr;
    if (target != 0) {
        // Issue all async queries up front (they run on the controller's
        // worker pool), then wait for each delivery with a timeout.
        bool gotDoc = false, gotXrefs = false, gotCfg = false;
        bool gotDisasm = false, gotBytes = false;
        std::optional<dc::EmitDocument> doc;
        QString derr;
        QList<WorkspaceController::XrefRow> xrefs;
        WorkspaceController::CfgGraph cfg;
        QVector<WorkspaceController::DisasmLine> disasm;
        QByteArray bytes;

        QObject::connect(
            &controller, &WorkspaceController::decompileFinished, &controller,
            [&](dc::Addr a, const std::optional<dc::EmitDocument>& d,
                const QString& e) {
                if (a == target) {
                    doc = d;
                    derr = e;
                    gotDoc = true;
                }
            });
        QObject::connect(
            &controller, &WorkspaceController::xrefsFinished, &controller,
            [&](dc::Addr a, const QList<WorkspaceController::XrefRow>& r) {
                if (a == target) {
                    xrefs = r;
                    gotXrefs = true;
                }
            });
        QObject::connect(
            &controller, &WorkspaceController::cfgFinished, &controller,
            [&](dc::Addr a, const WorkspaceController::CfgGraph& g) {
                if (a == target) {
                    cfg = g;
                    gotCfg = true;
                }
            });
        QObject::connect(
            &controller, &WorkspaceController::disasmFinished, &controller,
            [&](dc::Addr a,
                const QVector<WorkspaceController::DisasmLine>& l) {
                if (a == target) {
                    disasm = l;
                    gotDisasm = true;
                }
            });
        const quint64 bytesReq = controller.requestBytes(target, 16);
        QObject::connect(
            &controller, &WorkspaceController::bytesFinished, &controller,
            [&](quint64 id, dc::Addr, const QByteArray& b) {
                if (id == bytesReq) {
                    bytes = b;
                    gotBytes = true;
                }
            });

        controller.requestDecompile(target);
        controller.requestXrefs(target);
        controller.requestCfg(target);
        controller.requestDisasmFunction(target);

        // Deterministic waits: each flag is set by the queued delivery
        // on this (the GUI) thread's event loop.
        if (!waitFor([&] { return gotDoc; }, 120000)) {
            std::fprintf(stderr, "selftest: decompile timeout\n");
            ++failures;
        } else if (doc) {
            std::printf("selftest: decompiled 0x%llx: %zu bytes C, "
                        "%zu token spans, %zu sources\n",
                        static_cast<unsigned long long>(target),
                        doc->text.size(), doc->spans.size(),
                        doc->sources.size());
            if (doc->text.empty() || doc->spans.empty()) ++failures;
        } else {
            std::fprintf(stderr, "selftest: decompile failed: %s\n",
                         derr.toUtf8().constData());
            ++failures;
        }

        if (!waitFor([&] { return gotXrefs; }, 60000)) {
            std::fprintf(stderr, "selftest: xrefs timeout\n");
            ++failures;
        } else {
            std::printf("selftest: %lld xref rows for 0x%llx\n",
                        static_cast<long long>(xrefs.size()),
                        static_cast<unsigned long long>(target));
            for (const auto& x : xrefs) {
                std::printf("  %-6s %-10s 0x%llx -> 0x%llx  (%s)\n",
                            x.direction.toUtf8().constData(),
                            x.kind.toUtf8().constData(),
                            static_cast<unsigned long long>(x.from),
                            static_cast<unsigned long long>(x.to),
                            (x.direction == QLatin1String("caller")
                                 ? x.fromText
                                 : x.toText)
                                .toUtf8()
                                .constData());
            }
        }

        if (!waitFor([&] { return gotCfg; }, 60000)) {
            std::fprintf(stderr, "selftest: cfg timeout\n");
            ++failures;
        } else {
            std::printf("selftest: cfg ok=%d blocks=%lld edges=%lld "
                        "entry=0x%llx err=%s\n",
                        cfg.ok ? 1 : 0,
                        static_cast<long long>(cfg.blocks.size()),
                        static_cast<long long>(cfg.edges.size()),
                        static_cast<unsigned long long>(cfg.entry),
                        cfg.error.toUtf8().constData());
            if (doc && (!cfg.ok || cfg.blocks.isEmpty())) ++failures;

            // CFG panel polish invariants: every edge carries a
            // caption, and external pseudo-nodes are capped at 8
            // individuals + at most one "+N more" aggregate.
            if (cfg.ok) {
                bool labelsOk = true;
                int rich = 0;
                for (const auto& e : cfg.edges) {
                    if (e.label.isEmpty()) {
                        labelsOk = false;
                    } else if (e.label != e.kind) {
                        ++rich;
                    }
                }
                int extNodes = 0, aggNodes = 0;
                for (const auto& b : cfg.blocks) {
                    if (!b.external) continue;
                    if (b.start == 0) ++aggNodes;
                    else ++extNodes;
                }
                // Aggregate exists only when exactly 8 externals were
                // kept and the rest folded in.
                const bool capOk = extNodes <= 8 && aggNodes <= 1 &&
                                   !(aggNodes == 1 && extNodes != 8);
                std::printf("selftest: cfg labels ok=%d rich=%d "
                            "externals=%d aggregate=%d cap-ok=%d\n",
                            labelsOk ? 1 : 0, rich, extNodes, aggNodes,
                            capOk ? 1 : 0);
                if (!labelsOk || !capOk) ++failures;

                // CFG export (headless): the static helpers run the
                // same layout buildGraph() uses — DOT text must carry
                // the graph structure, and the median sweep must not
                // increase the forward-edge crossing count.
                const QString dot = CfgView::dotSourceForGraph(cfg);
                const auto crossings = CfgView::crossingStats(cfg);
                const QString dotPath = QDir::temp().filePath(
                    QStringLiteral("re-gui-selftest-%1.dot")
                        .arg(QCoreApplication::applicationPid()));
                QFile dotFile(dotPath);
                const bool wrote =
                    dotFile.open(QIODevice::WriteOnly | QIODevice::Text) &&
                    dotFile.write(dot.toUtf8()) == dot.size();
                dotFile.close();
                const bool dotOk =
                    !dot.isEmpty() && wrote &&
                    dot.contains(QLatin1String("digraph")) &&
                    dot.contains(QLatin1String("label=")) &&
                    QFileInfo(dotPath).size() > 0;
                const bool crossOk =
                    crossings.first < 0 || crossings.second <= crossings.first;
                std::printf("selftest: cfg export dot-ok=%d "
                            "crossings %d -> %d\n",
                            dotOk ? 1 : 0, crossings.first,
                            crossings.second);
                if (!dotOk || !crossOk) ++failures;
                QFile::remove(dotPath);
            }
        }

        if (!waitFor([&] { return gotDisasm; }, 60000)) {
            std::fprintf(stderr, "selftest: disasm timeout\n");
            ++failures;
        } else {
            std::printf("selftest: disasm -> %lld lines for 0x%llx\n",
                        static_cast<long long>(disasm.size()),
                        static_cast<unsigned long long>(target));
            if (disasm.isEmpty()) ++failures;
        }

        if (bytesReq == 0 ||
            !waitFor([&] { return gotBytes; }, 30000)) {
            std::fprintf(stderr, "selftest: readBytes timeout\n");
            ++failures;
        } else {
            std::printf("selftest: readBytes -> %d bytes at 0x%llx\n",
                        static_cast<int>(bytes.size()),
                        static_cast<unsigned long long>(target));
            if (bytes.isEmpty()) ++failures;
        }

        // ---- goto-definition (Ctrl+click on call tokens) ----
        // Exercises the resolution half of the decompile-view
        // navigation: WorkspaceController::functionEntryForName for
        // inventory/sub_<hex>/miss spellings, and
        // DecompileView::tokenSpanAt for byte-column hit-testing over
        // the delivered EmitDocument's TokenSpans (the same lookup
        // DecompileView::resolveTokenAt runs on Ctrl+click).
        {
            bool nameOk = false;
            for (const auto& f : funcs) {
                if (f.name.isEmpty()) continue;
                if (controller.functionEntryForName(f.name) == f.addr) {
                    nameOk = true;
                    break;
                }
            }
            const bool missOk =
                controller.functionEntryForName(
                    QStringLiteral("zz_no_such_function_zzz")) == 0 &&
                controller.functionEntryForName(QString()) == 0;
            // "sub_<hex>" (emitter spelling, no 0x) resolves through the
            // executable-address fallback to the target's entry.
            const dc::Addr subAddr = controller.functionEntryForName(
                QStringLiteral("sub_%1").arg(target, 0, 16));
            const bool subOk =
                subAddr == controller.functionEntryFor(target);

            // Hit-test every Function token: tokenSpanAt must return
            // exactly the span it was queried from (edge and middle
            // columns), and the resolveTokenAt-equivalent lookup
            // (insnAddr provenance, else name resolution) is counted.
            int fnTokens = 0, resolved = 0;
            bool spanOk = true;
            if (doc) {
                // Byte offset of each 1-based line start in doc->text.
                std::vector<size_t> lineStart(1, 0);
                for (size_t i = 0; i < doc->text.size(); ++i)
                    if (doc->text[i] == '\n') lineStart.push_back(i + 1);
                for (const auto& sp : doc->spans) {
                    if (sp.kind != dc::TokenSpan::Kind::Function)
                        continue;
                    if (sp.line < 1 ||
                        sp.line >
                            static_cast<int>(lineStart.size()))
                        continue;
                    ++fnTokens;
                    const dc::TokenSpan* hit =
                        DecompileView::tokenSpanAt(
                            doc->spans, sp.line, sp.colStart,
                            dc::TokenSpan::Kind::Function);
                    const dc::TokenSpan* hitMid =
                        DecompileView::tokenSpanAt(
                            doc->spans, sp.line,
                            sp.colStart +
                                (sp.colEnd - sp.colStart) / 2,
                            dc::TokenSpan::Kind::Function);
                    if (hit != &sp || hitMid != &sp) {
                        spanOk = false;
                        break;
                    }
                    dc::Addr a = 0;
                    if (sp.insnAddr != 0)
                        a = controller.functionEntryFor(sp.insnAddr);
                    if (a == 0) {
                        const size_t ls = lineStart[sp.line - 1];
                        size_t le = doc->text.find('\n', ls);
                        if (le == std::string::npos)
                            le = doc->text.size();
                        if (sp.colEnd <= le - ls &&
                            sp.colEnd > sp.colStart) {
                            const std::string tok = doc->text.substr(
                                ls + sp.colStart,
                                sp.colEnd - sp.colStart);
                            a = controller.functionEntryForName(
                                QString::fromUtf8(tok.data(),
                                                  tok.size()));
                        }
                    }
                    if (a != 0) ++resolved;
                }
            }
            std::printf("selftest: goto-def name-ok=%d miss-ok=%d "
                        "sub-ok=%d fn-tokens=%d resolved=%d span-ok=%d\n",
                        nameOk ? 1 : 0, missOk ? 1 : 0, subOk ? 1 : 0,
                        fnTokens, resolved, spanOk ? 1 : 0);
            if (!nameOk || !missOk || !subOk || !spanOk || fnTokens == 0)
                ++failures;
        }
    } else {
        std::fprintf(stderr, "selftest: no functions found\n");
        ++failures;
    }

    // ---- rename (session-scoped symbol edit) ----
    // Exercises WorkspaceController::renameFunction end-to-end: name
    // validation, the symbol-table mutation (ElfFile) or session
    // override (other views), and the inventory reflection in
    // functions(). The decompile/xref queries above ran pre-rename; a
    // GUI refresh would re-issue them.
    if (target != 0) {
        const QString probe = QStringLiteral("zz_selftest_rename");
        QString rerr;
        const bool validOk =
            WorkspaceController::isValidSymbolName(probe) &&
            WorkspaceController::isValidSymbolName(
                QStringLiteral("  spaced  "));
        const bool invalidRejected =
            !WorkspaceController::isValidSymbolName(QString()) &&
            !WorkspaceController::isValidSymbolName(
                QStringLiteral("has space")) &&
            !WorkspaceController::isValidSymbolName(
                QStringLiteral("tab\tname"));
        const bool renamed =
            controller.renameFunction(target, probe, &rerr);
        const dc::Addr entry = controller.functionEntryFor(target);
        bool inventoryOk = false;
        if (renamed && entry != 0) {
            for (const auto& f : controller.functions()) {
                if (f.addr == entry && f.name == probe) {
                    inventoryOk = true;
                    break;
                }
            }
        }
        const bool badNameRejected = !controller.renameFunction(
            target, QStringLiteral("bad name"), &rerr);

        // Propagation check on mutable views (ElfFile/ELF32): emit
        // reads the symbol tables, so a fresh decompile must contain
        // the new name. Read-only views (ELF64/PE/Mach-O) keep the
        // file spelling by design — the check is vacuous there.
        bool emitOk = true;
        if (renamed && controller.hasMutableSymbols()) {
            // The earlier query stage connected decompileFinished
            // lambdas that captured stack locals now out of scope;
            // drop every controller->controller connection before
            // re-issuing the query.
            QObject::disconnect(&controller, nullptr, &controller,
                                nullptr);
            std::optional<dc::EmitDocument> rdoc;
            QString rderr;
            bool gotRenameDoc = false;
            QObject::connect(
                &controller, &WorkspaceController::decompileFinished,
                &controller,
                [&](dc::Addr a,
                    const std::optional<dc::EmitDocument>& d,
                    const QString& e) {
                    if (a == target) {
                        rdoc = d;
                        rderr = e;
                        gotRenameDoc = true;
                    }
                });
            controller.requestDecompile(target);
            if (!waitFor([&] { return gotRenameDoc; }, 120000)) {
                std::fprintf(stderr,
                             "selftest: rename decompile timeout\n");
                ++failures;
                emitOk = false;
            } else {
                emitOk = rdoc &&
                         rdoc->text.find(probe.toUtf8().constData()) !=
                             std::string::npos;
                if (rdoc && !emitOk) {
                    std::fprintf(stderr,
                                 "selftest: rename emit missing name; "
                                 "doc:\n%.400s\n",
                                 rdoc->text.c_str());
                }
                if (!emitOk) ++failures;
            }
        }
        std::printf("selftest: rename valid=%d invalid-rejected=%d "
                    "applied=%d inventory=%d bad-name-rejected=%d "
                    "emit-name=%d err=%s\n",
                    validOk ? 1 : 0, invalidRejected ? 1 : 0,
                    renamed ? 1 : 0, inventoryOk ? 1 : 0,
                    badNameRejected ? 1 : 0, emitOk ? 1 : 0,
                    rerr.toUtf8().constData());
        if (!validOk || !invalidRejected || !renamed || !inventoryOk ||
            !badNameRejected || !emitOk)
            ++failures;
    }

    // ---- signature overrides (session --type edits) ----
    // Exercises WorkspaceController::setSignatureOverride end-to-end:
    // spec rejection, the session map round-trip, and — the point of
    // the feature — emitFunction honoring the override inside
    // decompileFunction output. Unlike renames this works on every
    // view backend (the map feeds emitFunction directly).
    if (target != 0) {
        QString serr;
        const bool badSigRejected =
            !controller.setSignatureOverride(
                target, QStringLiteral("int32_t(unclosed"), &serr) &&
            !controller.setSignatureOverride(
                target, QStringLiteral("int32_t(a,,b)"), &serr) &&
            !controller.setSignatureOverride(
                target, QStringLiteral("(a)"), &serr);
        const dc::Addr sentry = controller.functionEntryFor(target);
        const bool sigSet = controller.setSignatureOverride(
            target, QStringLiteral("uint64_t(uint64_t, uint64_t)"),
            &serr);
        bool sigEmit = false;
        if (sigSet && sentry != 0) {
            QString derr;
            auto sdoc = controller.decompileFunction(sentry, &derr);
            sigEmit = sdoc &&
                      sdoc->text.find("uint64_t") != std::string::npos;
            if (!sigEmit) {
                std::fprintf(stderr,
                             "selftest: signature emit missing override; "
                             "doc head:\n%.300s\nerr=%s\n",
                             sdoc ? sdoc->text.substr(0, 300).c_str()
                                  : "<none>",
                             derr.toUtf8().constData());
            }
        }
        const bool sigStored =
            sigSet && controller.hasSignatureOverride(target) &&
            controller.signatureOverrideFor(target) ==
                QStringLiteral("uint64_t(uint64_t, uint64_t)");
        const bool sigCleared =
            controller.setSignatureOverride(target, QString(), &serr) &&
            !controller.hasSignatureOverride(target);
        std::printf("selftest: signature bad-rejected=%d set=%d "
                    "stored=%d emit=%d cleared=%d err=%s\n",
                    badSigRejected ? 1 : 0, sigSet ? 1 : 0,
                    sigStored ? 1 : 0, sigEmit ? 1 : 0,
                    sigCleared ? 1 : 0, serr.toUtf8().constData());
        if (!badSigRejected || !sigSet || !sigStored || !sigEmit ||
            !sigCleared)
            ++failures;
    }

    // ---- compare (paired decompile + line diff) ----
    // Pure-helper checks first: diffRows alignment invariants and
    // unifiedDiff context folding, independent of the loaded image.
    {
        const auto sameRows = CompareView::diffRows(
            QStringLiteral("a\nb\nc"), QStringLiteral("a\nb\nc"));
        const auto chgRows = CompareView::diffRows(
            QStringLiteral("a\nb\nc\nd"), QStringLiteral("a\nx\nc"));
        int sameDiff = 0, chgDiff = 0;
        for (const auto& r : sameRows)
            if (r.kind != CompareView::DiffRow::Same) ++sameDiff;
        for (const auto& r : chgRows)
            if (r.kind != CompareView::DiffRow::Same) ++chgDiff;
        const QString ud = CompareView::unifiedDiff(
            QStringLiteral("a\nb\nc\nd"), QStringLiteral("a\nx\nc"));
        // Expect: Same(a), Changed(b->x), Same(c), OnlyA(d).
        const bool helperOk =
            sameRows.size() == 3 && sameDiff == 0 && chgRows.size() == 4 &&
            chgDiff == 2 &&
            chgRows[1].kind == CompareView::DiffRow::Changed &&
            chgRows[1].left == QLatin1String("b") &&
            chgRows[1].right == QLatin1String("x") &&
            chgRows[3].kind == CompareView::DiffRow::OnlyA &&
            ud.contains(QLatin1String("- b")) &&
            ud.contains(QLatin1String("+ x")) &&
            ud.contains(QLatin1String("- d"));
        std::printf("selftest: diff helpers same=%d chg-rows=%lld "
                    "chg-diff=%d unified-ok=%d\n",
                    sameDiff == 0 ? 1 : 0,
                    static_cast<long long>(chgRows.size()), chgDiff,
                    helperOk ? 1 : 0);
        if (!helperOk) ++failures;
    }

    // Image-backed compare: requestCompare(target, other) must deliver
    // both EmitDocuments; the aligned rows must reconstruct each side's
    // text exactly (invariant holds regardless of how similar the two
    // functions' output is).
    if (target != 0) {
        dc::Addr other = 0;
        for (const auto& f : funcs) {
            if (f.addr != target) {
                other = f.addr;
                break;
            }
        }
        const dc::Addr cmpB = other != 0 ? other : target;
        bool gotCmp = false;
        std::optional<dc::EmitDocument> cdocA, cdocB;
        QString cerrA, cerrB;
        QObject::connect(
            &controller, &WorkspaceController::compareFinished,
            &controller,
            [&](dc::Addr a, dc::Addr b,
                const std::optional<dc::EmitDocument>& dA,
                const std::optional<dc::EmitDocument>& dB,
                const QString& eA, const QString& eB) {
                if (a == target && b == cmpB) {
                    cdocA = dA;
                    cdocB = dB;
                    cerrA = eA;
                    cerrB = eB;
                    gotCmp = true;
                }
            });
        controller.requestCompare(target, cmpB);
        if (!waitFor([&] { return gotCmp; }, 180000)) {
            std::fprintf(stderr, "selftest: compare timeout\n");
            ++failures;
        } else if (!cdocA || !cdocB) {
            std::fprintf(stderr,
                         "selftest: compare decompile failed: %s / %s\n",
                         cerrA.toUtf8().constData(),
                         cerrB.toUtf8().constData());
            ++failures;
        } else {
            const QString ta =
                QString::fromUtf8(cdocA->text.c_str());
            const QString tb =
                QString::fromUtf8(cdocB->text.c_str());
            const auto rows = CompareView::diffRows(ta, tb);
            QStringList ra, rb;
            int diff = 0;
            for (const auto& r : rows) {
                if (r.kind != CompareView::DiffRow::Same) ++diff;
                if (r.kind != CompareView::DiffRow::OnlyB)
                    ra.append(r.left);
                if (r.kind != CompareView::DiffRow::OnlyA)
                    rb.append(r.right);
            }
            const bool reconOk =
                ra.join(QLatin1Char('\n')) == ta &&
                rb.join(QLatin1Char('\n')) == tb;
            std::printf("selftest: compare 0x%llx vs 0x%llx -> %lld "
                        "rows, %d differing, reconstruct-ok=%d\n",
                        static_cast<unsigned long long>(target),
                        static_cast<unsigned long long>(cmpB),
                        static_cast<long long>(rows.size()), diff,
                        reconOk ? 1 : 0);
            if (!reconOk || rows.isEmpty()) ++failures;
            if (cmpB == target && diff != 0) {
                std::fprintf(stderr,
                             "selftest: identical compare has %d "
                             "differing rows\n",
                             diff);
                ++failures;
            }
        }
    }

    // ---- decompile options ----
    // WorkspaceController::DecompileOptions backs the GUI's Decompile
    // menu; every flag gates a real pipeline step (emitFunction's
    // `structure` arg = CLI --no-structure's inverse; the rest are the
    // buildOne() passes). Verify the get/set round-trip, then flip each
    // option alone across the largest functions and count how many
    // emitted texts change — proof the toggles reach the emitter.
    if (!funcs.isEmpty()) {
        const auto base = controller.decompileOptions();
        bool rtOk = base.structure && base.resolveIndirect &&
                    base.foldConstData && base.recoverFrame;
        auto alt = base;
        alt.structure = !alt.structure;
        alt.resolveIndirect = !alt.resolveIndirect;
        alt.foldConstData = !alt.foldConstData;
        alt.recoverFrame = !alt.recoverFrame;
        controller.setDecompileOptions(alt);
        const auto got = controller.decompileOptions();
        rtOk = rtOk && got.structure == alt.structure &&
               got.resolveIndirect == alt.resolveIndirect &&
               got.foldConstData == alt.foldConstData &&
               got.recoverFrame == alt.recoverFrame;
        controller.setDecompileOptions(base);

        // Probe set: up to 6 largest functions (most likely to exercise
        // frames, branches and constant data loads).
        std::vector<WorkspaceController::FunctionInfo> bySize;
        bySize.reserve(funcs.size());
        for (const auto& f : funcs) bySize.push_back(f);
        std::sort(bySize.begin(), bySize.end(),
                  [](const auto& a, const auto& b) {
                      return a.size > b.size;
                  });
        int diffs[4] = {0, 0, 0, 0};
        int probesOk = 0;
        const size_t nProbes = std::min<size_t>(bySize.size(), 6);
        for (size_t i = 0; i < nProbes; ++i) {
            const dc::Addr pa = bySize[i].addr;
            QString perr;
            auto d0 = controller.decompileFunction(pa, &perr);
            if (!d0) continue;
            ++probesOk;
            const std::string baseText = d0->text;
            for (int k = 0; k < 4; ++k) {
                auto opt = base;
                switch (k) {
                    case 0: opt.structure = !opt.structure; break;
                    case 1: opt.resolveIndirect = !opt.resolveIndirect; break;
                    case 2: opt.foldConstData = !opt.foldConstData; break;
                    case 3: opt.recoverFrame = !opt.recoverFrame; break;
                }
                controller.setDecompileOptions(opt);
                auto d1 = controller.decompileFunction(pa, &perr);
                controller.setDecompileOptions(base);
                if (d1 && d1->text != baseText) ++diffs[k];
            }
        }
        controller.setDecompileOptions(base);  // defensive restore
        const int totalDiffs = diffs[0] + diffs[1] + diffs[2] + diffs[3];
        std::printf("selftest: decompile options rt-ok=%d probes=%d "
                    "diffs structure=%d indirect=%d constdata=%d "
                    "frame=%d\n",
                    rtOk ? 1 : 0, probesOk, diffs[0], diffs[1],
                    diffs[2], diffs[3]);
        if (!rtOk || probesOk == 0 || totalDiffs == 0) ++failures;
    }

    // ---- decompile-all export ----
    // requestDecompileAll() walks the whole inventory on one worker
    // job and concatenates each function's EmitDocument verbatim. The
    // delivered document must carry the banner plus exactly one
    // `/* name @ 0xADDR */` header per successfully exported function,
    // the exported+failed tallies must add up to the deduped
    // inventory size, and progress must have been reported.
    if (!funcs.isEmpty()) {
        bool gotAll = false, gotProg = false;
        bool allOk = false;
        QString allText, allErr;
        int allExported = -1, allFailed = -1;
        int progDone = -1, progTotal = -1;
        QObject::connect(
            &controller, &WorkspaceController::exportAllProgress,
            &controller,
            [&](int d, int t) {
                gotProg = true;
                progDone = d;
                progTotal = t;
            });
        QObject::connect(
            &controller, &WorkspaceController::exportAllFinished,
            &controller,
            [&](bool ok, const QString& text, const QString& e, int ex,
                int fl) {
                allOk = ok;
                allText = text;
                allErr = e;
                allExported = ex;
                allFailed = fl;
                gotAll = true;
            });
        const quint64 req = controller.requestDecompileAll();
        if (req == 0 || !waitFor([&] { return gotAll; }, 600000)) {
            std::fprintf(stderr, "selftest: export-all timeout\n");
            ++failures;
        } else {
            // Every inventory entry leaves exactly one " @ 0x" marker:
            // exported functions via their `/* name @ 0x<hex> */` header
            // comment, failures via the `/* name @ 0x<hex>: decompile
            // failed` placeholder — so the marker count must equal
            // exported+failed.
            const int markers = allText.count(QLatin1String(" @ 0x"));
            std::set<dc::Addr> uniqSet;
            for (const auto& f : funcs) uniqSet.insert(f.addr);
            const int uniqFuncs = static_cast<int>(uniqSet.size());
            const bool shapeOk =
                allOk && allExported > 0 && allFailed >= 0 &&
                allExported + allFailed == uniqFuncs &&
                markers == allExported + allFailed &&
                allText.contains(
                    QStringLiteral("decompiled by re-gui")) &&
                gotProg && progTotal == uniqFuncs &&
                progDone == progTotal;
            std::printf("selftest: export-all ok=%d exported=%d "
                        "failed=%d headers=%d uniq=%d progress=%d/%d "
                        "err=%s\n",
                        allOk ? 1 : 0, allExported, allFailed, markers,
                        uniqFuncs, progDone, progTotal,
                        allErr.toUtf8().constData());
            if (!shapeOk) ++failures;
        }
    }

    // Synthetic crossing fixture — independent of the loaded image.
    // Columns [A] [B C] [D E] with edges A->B, A->C, B->E, C->D:
    // address order puts D above E (1 crossing); the median sweep must
    // reorder column 2 to E,D (0 crossings).
    {
        WorkspaceController::CfgGraph synth;
        synth.ok = true;
        synth.name = QStringLiteral("synthetic");
        synth.entry = 0x1000;
        const quint64 starts[] = {0x1000, 0x1010, 0x1020, 0x1030, 0x1040};
        for (const quint64 s : starts) {
            WorkspaceController::CfgBlock b;
            b.start = s;
            b.end = s + 0x10;
            b.insnCount = 2;
            b.term = QStringLiteral("jump");
            synth.blocks.append(b);
        }
        const int edges[][2] = {{0, 1}, {0, 2}, {1, 4}, {2, 3}};
        for (const auto& e : edges) {
            WorkspaceController::CfgEdge ce;
            ce.from = e[0];
            ce.to = e[1];
            ce.kind = QStringLiteral("jump");
            ce.label = QStringLiteral("jump");
            synth.edges.append(ce);
        }
        const auto sc = CfgView::crossingStats(synth);
        const QString sdot = CfgView::dotSourceForGraph(synth);
        const bool synthOk = sc.first == 1 && sc.second == 0 &&
                             sdot.contains(QLatin1String("digraph")) &&
                             sdot.contains(QLatin1String("n4"));
        std::printf("selftest: synthetic cfg crossings %d -> %d "
                    "dot-ok=%d\n",
                    sc.first, sc.second, synthOk ? 1 : 0);
        if (!synthOk) ++failures;
    }
    return failures;
}

// Widget-level smoke path: `re-gui --selftest-gui <binary>` drives the
// real MainWindow (needs a QPA — run with QT_QPA_PLATFORM=offscreen).
// Verifies the panels deterministically: dock row counts vs the
// controller inventories, filter boxes, string-activation navigation,
// and the function-activation path through to the async CFG view.
// Exit code is the number of failed checks, same as --selftest.
int selfTestGui(int argc, char** argv, const QString& path) {
    // GUI-subsystem exe: stdout may be a fully-buffered pipe, and a
    // late crash would lose the whole report — unbuffer up front.
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    QApplication app(argc, argv);
    MainWindow window;

    int failures = 0;
    if (!window.openImage(path) || !window.controller()->hasImage()) {
        std::fprintf(stderr, "selftest-gui: load failed: %s\n",
                     path.toUtf8().constData());
        return 1;
    }
    std::printf("selftest-gui: loaded %s\n", path.toUtf8().constData());

    WorkspaceController* ctl = window.controller();
    auto* funcsDock = window.findChild<FunctionListDock*>();
    auto* strsDock = window.findChild<StringsDock*>();
    auto* cfgView = window.findChild<CfgView*>();
    auto* disasm = window.findChild<LinearDisasmView*>();
    if (!funcsDock || !strsDock || !cfgView || !disasm) {
        std::fprintf(stderr, "selftest-gui: dock widgets not found\n");
        return 1;
    }

    const auto funcs = ctl->functions();
    const auto strs = ctl->strings();

    // ---- inventory counts ----
    std::printf("selftest-gui: functions dock %d/%lld, strings dock "
                "%d/%lld\n",
                funcsDock->count(),
                static_cast<long long>(funcs.size()), strsDock->rowCount(),
                static_cast<long long>(strs.size()));
    if (funcsDock->count() != funcs.size()) ++failures;
    if (strsDock->rowCount() != strs.size()) ++failures;

    // Entropy dock: populated synchronously on image load; row count
    // must mirror the controller's scan (0 regions is a valid result).
    const int entropyRows = window.entropyRegionCount();
    const auto entropyRegs = ctl->entropyRegions();
    std::printf("selftest-gui: entropy dock %d/%lld regions\n",
                entropyRows,
                static_cast<long long>(entropyRegs.size()));
    if (entropyRows != entropyRegs.size()) ++failures;

    // Findings dock auto-probe: onImageLoaded already scanned for a
    // sibling "<image>.reproj"/"<base>.reproj". Report what it found
    // (0 is expected unless the test image has a sibling .reproj —
    // the explicit loadFindingsDatabase check below covers parsing).
    std::printf("selftest-gui: findings auto-probe rows=%d\n",
                window.findingCount());

    // ---- findings dock ----
    // Builds a throwaway .reproj carrying the --sarif-in dual-write
    // shape: structured findings-table rows AND the legacy
    // "[sarif:..." eol comments. One finding exists in BOTH channels
    // (same rule/level/message/anchor) to exercise the dedupe; the
    // other two are comment-only rows (the legacy-project shape). The
    // dock is fed asynchronously (requestFindings/findingsFinished),
    // so the row-count check waits on the event loop; the
    // controller-side field checks stay synchronous via
    // sarifFindings().
    if (!funcs.isEmpty()) {
        const QString reprojPath = QDir::temp().filePath(
            QStringLiteral("re-gui-selftest-findings-%1.reproj")
                .arg(QCoreApplication::applicationPid()));
        for (const QString& suffix :
             {QString(), QStringLiteral("-wal"), QStringLiteral("-shm")})
            QFile::remove(reprojPath + suffix);
        bool dbOk = false;
        {
            auto opened = dc::ReprojDb::open(
                reprojPath.toUtf8().toStdString());
            if (opened) {
                dc::Finding tf;
                tf.addr = funcs[0].addr;
                tf.ruleId = QStringLiteral("gui-test-table-rule")
                                .toStdString();
                tf.level = "error";
                tf.message = "table probe message";
                tf.uri = "file:///gui-test-table-rule.sarif";
                tf.src = "sarif";
                dbOk = opened.value.addFinding(tf).has_value() &&
                       opened.value
                           .addComment(
                               funcs[0].addr, dc::kCommentEol,
                               "[sarif:gui-test-table-rule] error: "
                               "table probe message")
                           .has_value() &&
                       opened.value
                           .addComment(
                               funcs[0].addr, dc::kCommentEol,
                               "[sarif:gui-test-rule] warning: findings "
                               "probe message")
                           .has_value() &&
                       opened.value
                           .addComment(
                               funcs[0].addr, dc::kCommentEol,
                               "[sarif:broken-no-close")
                           .has_value();
                opened.value.close();
            }
        }
        const bool loaded = window.loadFindingsDatabase(reprojPath);
        const auto findings = ctl->sarifFindings(reprojPath);
        bool fieldsOk = findings.size() == 3;
        if (fieldsOk) {
            const auto& tbl = findings[0];   // table row (canonical)
            const auto& good = findings[1];  // comment-only fallback
            const auto& raw = findings[2];   // malformed comment
            fieldsOk = tbl.kind == QLatin1String("table") &&
                       tbl.ruleId ==
                           QLatin1String("gui-test-table-rule") &&
                       tbl.level == QLatin1String("error") &&
                       tbl.src == QLatin1String("sarif") &&
                       tbl.uri ==
                           QLatin1String("file:///gui-test-table-rule.sarif") &&
                       tbl.message.contains(
                           QLatin1String("table probe")) &&
                       tbl.addr == funcs[0].addr &&
                       !tbl.function.isEmpty() &&
                       good.ruleId == QLatin1String("gui-test-rule") &&
                       good.level == QLatin1String("warning") &&
                       good.message.contains(
                           QLatin1String("findings probe")) &&
                       good.addr == funcs[0].addr &&
                       !good.function.isEmpty() &&
                       good.kind == QLatin1String("sarif") &&
                       good.src.isEmpty() &&
                       raw.kind == QLatin1String("sarif") &&
                       raw.ruleId == QLatin1String("(unparsed)") &&
                       raw.message ==
                           QLatin1String("[sarif:broken-no-close");
        }
        // Async delivery: requestFindings -> findingsFinished -> dock.
        const bool dockOk =
            waitFor(
                [&] {
                    return window.findingCount() ==
                           static_cast<int>(findings.size());
                },
                30000) &&
            window.findingCount() ==
                static_cast<int>(findings.size());
        std::printf("selftest-gui: findings db-ok=%d loaded=%d rows=%lld "
                    "dock=%d fields-ok=%d\n",
                    dbOk ? 1 : 0, loaded ? 1 : 0,
                    static_cast<long long>(findings.size()),
                    dockOk ? 1 : 0, fieldsOk ? 1 : 0);
        if (!dbOk || !loaded || findings.size() != 3 || !dockOk ||
            !fieldsOk)
            ++failures;
        for (const QString& suffix :
             {QString(), QStringLiteral("-wal"), QStringLiteral("-shm")})
            QFile::remove(reprojPath + suffix);
    }

    // ---- project diff dock ----
    // Builds two throwaway .reproj files with hand-picked analyst
    // state and diffs them (file-vs-file — .reproj stores no
    // history). Db A vs db B at shared addresses:
    //   0x1000 renamed + retyped + comment changed -> 3 rows
    //   0x2000 only in A -> removed; 0x4000 only in B -> added
    //   0x3000 identical -> no row
    //   orphan comment at 0x9000 identical in both -> no row
    // Expected: 5 rows total.
    {
        const QString diffA = QDir::temp().filePath(
            QStringLiteral("re-gui-selftest-diff-a-%1.reproj")
                .arg(QCoreApplication::applicationPid()));
        const QString diffB = QDir::temp().filePath(
            QStringLiteral("re-gui-selftest-diff-b-%1.reproj")
                .arg(QCoreApplication::applicationPid()));
        for (const QString& p : {diffA, diffB})
            for (const QString& suffix :
                 {QString(), QStringLiteral("-wal"),
                  QStringLiteral("-shm")})
                QFile::remove(p + suffix);

        auto fnRow = [](dc::Addr addr, const char* name,
                        dc::Addr end) {
            dc::FunctionRow fr;
            fr.addr = addr;
            fr.name = name;
            fr.end = end;
            return fr;
        };
        bool dbOk = false;
        {
            auto openedA = dc::ReprojDb::open(
                diffA.toUtf8().toStdString());
            auto openedB = dc::ReprojDb::open(
                diffB.toUtf8().toStdString());
            if (openedA && openedB) {
                dbOk =
                    openedA.value.upsertFunction(
                        fnRow(0x1000, "alpha", 0x1040)).ok &&
                    openedA.value.upsertFunction(
                        fnRow(0x2000, "beta", 0x2080)).ok &&
                    openedA.value.upsertFunction(
                        fnRow(0x3000, "gamma", 0x30c0)).ok &&
                    openedA.value.retype("0x1000", "int alpha(int)")
                        .has_value() &&
                    openedA.value.addComment(
                        0x1000, dc::kCommentEol, "note A").has_value() &&
                    openedA.value.addComment(
                        0x1010, dc::kCommentPre, "inner A").has_value() &&
                    openedA.value.addComment(
                        0x9000, dc::kCommentEol, "orphan note")
                        .has_value() &&
                    openedB.value.upsertFunction(
                        fnRow(0x1000, "alpha2", 0x1040)).ok &&
                    openedB.value.upsertFunction(
                        fnRow(0x3000, "gamma", 0x30c0)).ok &&
                    openedB.value.upsertFunction(
                        fnRow(0x4000, "delta", 0x4080)).ok &&
                    openedB.value.retype("0x1000", "void alpha2(void)")
                        .has_value() &&
                    openedB.value.addComment(
                        0x1000, dc::kCommentEol, "note B").has_value() &&
                    openedB.value.addComment(
                        0x9000, dc::kCommentEol, "orphan note")
                        .has_value();
                openedA.value.close();
                openedB.value.close();
            }
        }

        // Synchronous field check via the controller API.
        QString diffErr;
        const auto rows = ctl->projectDiff(diffA, diffB, &diffErr);
        int nRenamed = 0, nRetyped = 0, nRemoved = 0, nAdded = 0,
            nComments = 0;
        bool fieldsOk = rows.size() == 5 && diffErr.isEmpty();
        for (const auto& r : rows) {
            using Kind = WorkspaceController::ProjectDiffRow::Kind;
            switch (r.kind) {
                case Kind::Renamed:
                    ++nRenamed;
                    fieldsOk = fieldsOk && r.addr == 0x1000 &&
                               r.nameA == QLatin1String("alpha") &&
                               r.nameB == QLatin1String("alpha2");
                    break;
                case Kind::Retyped:
                    ++nRetyped;
                    fieldsOk = fieldsOk && r.addr == 0x1000 &&
                               r.sigA.contains(
                                   QLatin1String("int alpha")) &&
                               r.sigB.contains(
                                   QLatin1String("void alpha2"));
                    break;
                case Kind::Removed:
                    ++nRemoved;
                    fieldsOk = fieldsOk && r.addr == 0x2000 &&
                               r.nameA == QLatin1String("beta") &&
                               r.nameB.isEmpty();
                    break;
                case Kind::Added:
                    ++nAdded;
                    fieldsOk = fieldsOk && r.addr == 0x4000 &&
                               r.nameB == QLatin1String("delta");
                    break;
                case Kind::Comments:
                    ++nComments;
                    fieldsOk = fieldsOk && r.addr == 0x1000 &&
                               r.commentsA.contains(
                                   QLatin1String("note A")) &&
                               r.commentsB.contains(
                                   QLatin1String("note B"));
                    break;
                case Kind::Resized:
                    fieldsOk = false;
                    break;
            }
        }
        fieldsOk = fieldsOk && nRenamed == 1 && nRetyped == 1 &&
                   nRemoved == 1 && nAdded == 1 && nComments == 1;

        // Async path: dock fills when projectDiffFinished lands.
        const bool launched = window.projectDiffCompare(diffA, diffB);
        const bool dockOk =
            launched &&
            waitFor([&] {
                return window.projectDiffRowCount() ==
                       static_cast<int>(rows.size());
            }, 30000) &&
            window.projectDiffRowCount() ==
                static_cast<int>(rows.size());
        std::printf("selftest-gui: project-diff db-ok=%d rows=%lld "
                    "dock=%d fields-ok=%d\n",
                    dbOk ? 1 : 0,
                    static_cast<long long>(rows.size()),
                    dockOk ? 1 : 0, fieldsOk ? 1 : 0);
        if (!dbOk || !launched || !dockOk || !fieldsOk) ++failures;
        for (const QString& p : {diffA, diffB})
            for (const QString& suffix :
                 {QString(), QStringLiteral("-wal"),
                  QStringLiteral("-shm")})
                QFile::remove(p + suffix);
    }

    // ---- filter boxes ----
    funcsDock->setFilterText(QStringLiteral("zzz_no_such_function_zzz"));
    if (funcsDock->visibleCount() != 0) ++failures;
    funcsDock->setFilterText(QString());
    if (funcsDock->visibleCount() != funcsDock->count()) ++failures;
    if (!strs.isEmpty()) {
        strsDock->setFilterText(QStringLiteral("zzz_no_such_string_zzz"));
        if (strsDock->visibleRowCount() != 0) ++failures;
        strsDock->setFilterText(QString());
        if (strsDock->visibleRowCount() != strsDock->rowCount())
            ++failures;
    }
    std::printf("selftest-gui: filters ok\n");

    // ---- string activation -> disassembly window (synchronous) ----
    if (!strs.isEmpty()) {
        const dc::Addr saddr = strs.first().first;
        const int before = disasm->rowCount();
        strsDock->stringActivated(saddr);  // direct-connection emit
        std::printf("selftest-gui: string 0x%llx activated, disasm rows "
                    "%d -> %d\n",
                    static_cast<unsigned long long>(saddr), before,
                    disasm->rowCount());
        if (disasm->rowCount() == 0) ++failures;
    } else {
        std::printf("selftest-gui: no strings, skipping string nav\n");
    }

    // ---- function activation -> async disasm + CFG ----
    // Emit the dock signal directly (same path as a row click); the
    // slot clears both views synchronously then queues worker queries,
    // so nodeCount/rowCount only go positive when fresh results land.
    if (!funcs.isEmpty()) {
        const dc::Addr target =
            funcs.size() > 1 ? funcs[1].addr : funcs.first().addr;
        funcsDock->functionActivated(target);
        const bool ok = waitFor(
            [&] { return disasm->rowCount() > 0 &&
                         cfgView->nodeCount() > 0; },
            60000);
        std::printf("selftest-gui: function 0x%llx -> disasm rows=%d "
                    "cfg nodes=%d edges=%d rich-labels=%d crossings=%d "
                    "(%s)\n",
                    static_cast<unsigned long long>(target),
                    disasm->rowCount(), cfgView->nodeCount(),
                    cfgView->edgeCount(), cfgView->richLabelCount(),
                    cfgView->crossingCount(), ok ? "ok" : "TIMEOUT");
        if (!ok) ++failures;

        // CFG export smoke: .dot must be Graphviz text, .png a real
        // PNG (magic bytes + non-trivial size).
        if (cfgView->nodeCount() > 0) {
            const QString base = QDir::temp().filePath(
                QStringLiteral("re-gui-selftest-gui-%1")
                    .arg(QCoreApplication::applicationPid()));
            QString exErr;
            const bool dotWrote =
                cfgView->exportToFile(base + QStringLiteral(".dot"), &exErr);
            const bool pngWrote =
                cfgView->exportToFile(base + QStringLiteral(".png"), &exErr);
            QFile df(base + QStringLiteral(".dot"));
            const QByteArray dotData =
                df.open(QIODevice::ReadOnly) ? df.readAll() : QByteArray();
            df.close();
            QFile pf(base + QStringLiteral(".png"));
            const QByteArray pngHead =
                pf.open(QIODevice::ReadOnly) ? pf.read(8) : QByteArray();
            pf.close();
            const bool dotOk =
                dotWrote && dotData.contains("digraph") &&
                dotData.contains("label=");
            const bool pngOk =
                pngWrote && pngHead == QByteArray("\x89PNG\r\n\x1a\n") &&
                QFileInfo(base + QStringLiteral(".png")).size() > 1000;
            std::printf("selftest-gui: cfg export dot-ok=%d png-ok=%d "
                        "(%s)\n",
                        dotOk ? 1 : 0, pngOk ? 1 : 0,
                        exErr.toUtf8().constData());
            if (!dotOk || !pngOk) ++failures;
            // RE_GUI_KEEP_EXPORT=1 leaves the artifacts for inspection.
            if (qEnvironmentVariableIsEmpty("RE_GUI_KEEP_EXPORT")) {
                QFile::remove(base + QStringLiteral(".dot"));
                QFile::remove(base + QStringLiteral(".png"));
            } else {
                std::printf("selftest-gui: kept %s.dot / %s.png\n",
                            base.toUtf8().constData(),
                            base.toUtf8().constData());
            }
        }
    } else {
        std::fprintf(stderr, "selftest-gui: no functions found\n");
        ++failures;
    }

    // ---- rename smoke ----
    // Drives the same prompt-less path as Edit → Rename Function… /
    // the Functions dock context menu (QInputDialog cannot be driven
    // offscreen). Verifies rejection of a bad name, the controller
    // mutation, the repopulated dock inventory (via the filter box),
    // and — when the renamed function is the active one — that the
    // side views re-query without corrupting state.
    if (!funcs.isEmpty()) {
        const dc::Addr rtarget =
            funcs.size() > 1 ? funcs[1].addr : funcs.first().addr;
        const QString probe = QStringLiteral("zz_gui_rename_probe");
        QString rerr;
        const bool rejected = !ctl->renameFunction(
            rtarget, QStringLiteral("bad name"), &rerr);
        const bool applied = window.renameFunctionAt(rtarget, probe);
        const dc::Addr rentry = ctl->functionEntryFor(rtarget);
        bool invOk = false;
        for (const auto& f : ctl->functions()) {
            if (f.addr == rentry && f.name == probe) {
                invOk = true;
                break;
            }
        }
        // renameFunctionAt -> populateFunctionList rebuilt the dock;
        // filtering by the unique probe name must leave exactly one
        // visible row.
        funcsDock->setFilterText(probe);
        const int vis = funcsDock->visibleCount();
        funcsDock->setFilterText(QString());
        const bool dockOk = vis == 1;
        std::printf("selftest-gui: rename rejected=%d applied=%d "
                    "inventory=%d dock-visible=%d\n",
                    rejected ? 1 : 0, applied ? 1 : 0, invOk ? 1 : 0,
                    dockOk ? 1 : 0);
        if (!rejected || !applied || !invOk || !dockOk) ++failures;
    }

    // ---- signature override ----
    // Drives MainWindow::setSignatureAt — the prompt-less path behind
    // Edit → Set Function Signature… and the Functions dock context
    // menu (QInputDialog cannot be driven offscreen). Verifies spec
    // rejection, the controller round-trip (hasSignatureOverride /
    // signatureOverrideFor), the emitted-signature change in the
    // central decompile view, and clearing back to the original text.
    if (!funcs.isEmpty()) {
        auto* dv = window.findChild<DecompileView*>();
        const dc::Addr starget = funcs[0].addr;
        const dc::Addr sentry = ctl->functionEntryFor(starget);
        // Activate the target so its decompile doc is on screen; the
        // menu action findChild check covers the Edit-menu plumbing.
        QAction* sigMenuAct = window.findChild<QAction*>(
            QStringLiteral("setFunctionSignature"));
        const bool menuOk = sigMenuAct != nullptr;
        const bool badRejected =
            !window.setSignatureAt(starget,
                                   QStringLiteral("int32_t(unclosed"));
        // Activate the target so its decompile doc is on screen. The
        // title check ("0x<hex>") pins the wait to THIS function's doc —
        // a still-in-flight decompile of the previously active function
        // is superseded by the new request and can never showDocument.
        const QString wantTitle =
            QStringLiteral("0x%1").arg(starget, 0, 16);
        const quint64 sAct = dv ? dv->documentSerial() : 0;
        funcsDock->functionActivated(starget);
        if (dv) {
            waitFor([&] {
                return dv->documentSerial() != sAct &&
                       dv->currentTitle() == wantTitle &&
                       !dv->toPlainText().isEmpty();
            }, 120000);
        }
        const QString baseText = dv ? dv->toPlainText() : QString();

        const bool applied = window.setSignatureAt(
            starget, QStringLiteral("uint64_t(uint64_t, uint64_t)"));
        const bool stored =
            ctl->hasSignatureOverride(starget) &&
            ctl->signatureOverrideFor(starget) ==
                QStringLiteral("uint64_t(uint64_t, uint64_t)");
        // setSignatureAt re-issues the active function's decompile —
        // wait for the fresh document, then check the emitted
        // signature carries the override types verbatim.
        bool emitOk = false;
        if (applied && dv && sentry != 0) {
            const quint64 s0 = dv->documentSerial();
            const bool landed = waitFor(
                [&] {
                    return dv->documentSerial() != s0 &&
                           dv->currentTitle() == wantTitle &&
                           !dv->toPlainText().isEmpty();
                },
                120000);
            const QString text = dv->toPlainText();
            emitOk = landed && text.contains(QStringLiteral("uint64_t")) &&
                     text != baseText;
        }
        // Clear the override: output must return to the pre-override
        // text (decompile is deterministic for a fixed image/options).
        bool clearedOk = false;
        if (applied) {
            const bool cleared = window.setSignatureAt(starget, QString());
            const bool gone = !ctl->hasSignatureOverride(starget);
            if (cleared && gone && dv) {
                const quint64 s1 = dv->documentSerial();
                clearedOk = waitFor(
                    [&] {
                        return dv->documentSerial() != s1 &&
                               dv->currentTitle() == wantTitle &&
                               !dv->toPlainText().isEmpty();
                    },
                    120000) &&
                            dv->toPlainText() == baseText;
            } else {
                clearedOk = cleared && gone;
            }
        }
        std::printf("selftest-gui: signature menu=%d bad-rejected=%d "
                    "applied=%d stored=%d emit=%d cleared=%d\n",
                    menuOk ? 1 : 0, badRejected ? 1 : 0,
                    applied ? 1 : 0, stored ? 1 : 0, emitOk ? 1 : 0,
                    clearedOk ? 1 : 0);
        if (!menuOk || !badRejected || !applied || !stored || !emitOk ||
            !clearedOk)
            ++failures;
    }

    // ---- compare dock ----
    // Drives MainWindow::compareFunctions (the same path as View →
    // Compare Function…): two distinct functions must produce a
    // populated side-by-side diff; comparing a function with itself
    // must yield zero differing rows. compareSerial() distinguishes
    // fresh deliveries from the previous comparison's rows.
    auto* cmpView = window.findChild<CompareView*>();
    if (!cmpView) {
        std::fprintf(stderr, "selftest-gui: compare view not found\n");
        ++failures;
    } else if (funcs.size() < 2) {
        std::printf("selftest-gui: <2 functions, skipping compare\n");
    } else {
        const dc::Addr ca = funcs[0].addr;
        const dc::Addr cb = funcs[1].addr;
        const quint64 s0 = cmpView->compareSerial();
        const bool issued = window.compareFunctions(ca, cb);
        const bool ok = waitFor(
            [&] {
                return cmpView->compareSerial() != s0 &&
                       cmpView->rowCount() > 0;
            },
            180000);
        const bool shapeOk =
            cmpView->leftLines().size() == cmpView->rowCount() &&
            cmpView->rightLines().size() == cmpView->rowCount() &&
            cmpView->addrA() == ca && cmpView->addrB() == cb &&
            !cmpView->titleA().isEmpty() && !cmpView->titleB().isEmpty();
        std::printf("selftest-gui: compare 0x%llx vs 0x%llx -> rows=%d "
                    "differing=%d titles-ok=%d (%s)\n",
                    static_cast<unsigned long long>(ca),
                    static_cast<unsigned long long>(cb),
                    cmpView->rowCount(), cmpView->differingRowCount(),
                    shapeOk ? 1 : 0, ok ? "ok" : "TIMEOUT");
        if (!issued || !ok || !shapeOk) ++failures;

        // Identical pair: every row must be Same.
        const quint64 s1 = cmpView->compareSerial();
        window.compareFunctions(ca, ca);
        const bool okSame = waitFor(
            [&] {
                return cmpView->compareSerial() != s1 &&
                       cmpView->rowCount() > 0;
            },
            180000);
        const bool sameOk = okSame && cmpView->differingRowCount() == 0;
        std::printf("selftest-gui: compare self -> rows=%d differing=%d "
                    "(%s)\n",
                    cmpView->rowCount(), cmpView->differingRowCount(),
                    sameOk ? "ok" : "FAIL");
        if (!sameOk) ++failures;

        // Unified mode renders the same rows folded with context —
        // switching the combo must not change the diff bookkeeping.
        cmpView->findChild<QComboBox*>()->setCurrentIndex(1);
        if (cmpView->rowCount() != cmpView->leftLines().size())
            ++failures;
    }

    // ---- decompile options menu ----
    // The Decompile menu's checkable actions drive
    // WorkspaceController::DecompileOptions through
    // MainWindow::setDecompileOptions: toggling must update the
    // controller, flip the action state, resync on programmatic
    // changes, and re-issue the active function's async decompile
    // (DecompileView::documentSerial bump). The output-diff proof for
    // each flag lives in --selftest; here we verify the menu plumbing
    // and that the central view actually refreshes.
    {
        auto* decompView = window.findChild<DecompileView*>();
        QAction* structAct = window.decompileOptionAction(
            QStringLiteral("decompOptStructure"));
        QAction* frameAct = window.decompileOptionAction(
            QStringLiteral("decompOptRecoverFrame"));
        const bool foundOk =
            decompView && structAct && frameAct &&
            structAct->isCheckable() && structAct->isChecked() &&
            frameAct->isCheckable() && frameAct->isChecked();
        bool toggledOk = false, refreshOk = false, resyncOk = false;
        if (foundOk && !funcs.isEmpty()) {
            // Let the activation-time decompile land first so s0/textBefore
            // describe a settled document, not an in-flight one.
            waitFor([&] { return !decompView->toPlainText().isEmpty(); },
                    120000);
            const quint64 s0 = decompView->documentSerial();
            const QString textBefore = decompView->toPlainText();
            structAct->trigger();  // flips checked + emits triggered
            const auto opt = ctl->decompileOptions();
            toggledOk = !opt.structure && !structAct->isChecked() &&
                        opt.resolveIndirect && opt.foldConstData &&
                        opt.recoverFrame;
            refreshOk = waitFor(
                [&] {
                    return decompView->documentSerial() != s0 &&
                           !decompView->toPlainText().isEmpty();
                },
                120000);
            // Capture the flat-emission text before restoring defaults —
            // informational only (a branch-free function legitimately
            // produces identical output; plumbing is what we assert).
            const QString flatText = decompView->toPlainText();
            // Programmatic path: restoring defaults must flip the
            // action back on (menu/controller resync).
            WorkspaceController::DecompileOptions def;
            const bool applied = window.setDecompileOptions(def);
            resyncOk = applied && structAct->isChecked() &&
                      ctl->decompileOptions().structure;
            const bool restored = waitFor(
                [&] {
                    return decompView->documentSerial() != s0 + 2 &&
                           !decompView->toPlainText().isEmpty();
                },
                120000);
            resyncOk = resyncOk && restored;
            std::printf("selftest-gui: decompile options found=%d "
                        "toggled=%d refresh=%d resync=%d "
                        "text-changed=%d\n",
                        foundOk ? 1 : 0, toggledOk ? 1 : 0,
                        refreshOk ? 1 : 0, resyncOk ? 1 : 0,
                        (textBefore != flatText) ? 1 : 0);
        } else {
            std::printf("selftest-gui: decompile options skipped "
                        "(found=%d funcs=%lld)\n",
                        foundOk ? 1 : 0,
                        static_cast<long long>(funcs.size()));
        }
        if (!foundOk || !toggledOk || !refreshOk || !resyncOk)
            ++failures;
    }

    // ---- goto-definition navigation ----
    // Drives the Ctrl+click path end-to-end minus the synthesized
    // mouse event: pick a Function token from the live document,
    // resolve it the same way DecompileView::resolveTokenAt does
    // (insnAddr provenance first, else functionEntryForName), emit
    // gotoDefinition, and verify MainWindow navigates — documentSerial
    // bumps and the title becomes the target's "0x<hex>". Also emits
    // gotoDefinitionMissed to cover the status-bar hint path.
    {
        auto* dv = window.findChild<DecompileView*>();
        // Find a function with at least one resolvable outgoing call:
        // xrefsFor's callee rows come from the lifted IR (no analyzer
        // dependency). Bounded scan — callees are plentiful in any
        // real image; images with zero call edges skip gracefully.
        dc::Addr callerAddr = 0;
        const int scanMax = std::min<int>(funcs.size(), 32);
        for (int i = 0; i < scanMax && callerAddr == 0; ++i) {
            for (const auto& x : ctl->xrefsFor(funcs[i].addr)) {
                if (x.direction != QLatin1String("callee") ||
                    x.jumpTo == 0)
                    continue;
                const dc::Addr e = ctl->functionEntryFor(x.jumpTo);
                if (e != 0 && e != funcs[i].addr) {
                    callerAddr = funcs[i].addr;
                    break;
                }
            }
        }
        // Show that caller so its decompile doc carries call tokens.
        if (callerAddr != 0 && dv) {
            const quint64 sAct = dv->documentSerial();
            funcsDock->functionActivated(callerAddr);
            waitFor([&] {
                return dv->documentSerial() != sAct &&
                       !dv->toPlainText().isEmpty();
            }, 120000);
        }
        const dc::Addr activeEntry =
            callerAddr != 0 ? ctl->functionEntryFor(callerAddr) : 0;
        dc::Addr dest = 0;
        QString destTok;
        if (dv && !dv->tokenSpans().empty() && activeEntry != 0) {
            const QStringList lines = dv->toPlainText().split('\n');
            for (const auto& sp : dv->tokenSpans()) {
                if (sp.kind != dc::TokenSpan::Kind::Function) continue;
                if (sp.line < 1 || sp.line > lines.size()) continue;
                const QByteArray u8 = lines[sp.line - 1].toUtf8();
                if (sp.colEnd <= sp.colStart || sp.colEnd > u8.size())
                    continue;
                const QString tok = QString::fromUtf8(
                    u8.constData() + sp.colStart,
                    sp.colEnd - sp.colStart);
                dc::Addr a = 0;
                if (sp.insnAddr != 0)
                    a = ctl->functionEntryFor(sp.insnAddr);
                if (a == 0) a = ctl->functionEntryForName(tok);
                if (a != 0 && a != activeEntry) {
                    dest = a;
                    destTok = tok;
                    break;
                }
            }
        }
        bool navOk = false;
        if (dest != 0) {
            const quint64 s0 = dv->documentSerial();
            const QString wantTitle =
                QStringLiteral("0x%1").arg(dest, 0, 16);
            dv->gotoDefinition(dest);  // direct emit, like row clicks
            navOk = waitFor(
                [&] {
                    return dv->documentSerial() != s0 &&
                           dv->currentTitle() == wantTitle;
                },
                120000);
        }
        if (dv) dv->gotoDefinitionMissed(QStringLiteral("zz_no_such_fn"));
        std::printf("selftest-gui: goto-def caller=0x%llx token='%s' "
                    "-> 0x%llx nav=%d\n",
                    static_cast<unsigned long long>(callerAddr),
                    destTok.toUtf8().constData(),
                    static_cast<unsigned long long>(dest),
                    navOk ? 1 : 0);
        if (callerAddr == 0) {
            std::printf("selftest-gui: no outgoing call edge found, "
                        "skipping goto-def nav\n");
        } else if (dest == 0 || !navOk) {
            ++failures;
        }

        // Context-menu "Find References" path: DecompileView emits
        // findReferences(entry) -> MainWindow::onFindReferences ->
        // refreshXrefs + Xrefs dock raise. The slot runs synchronously,
        // so the status-bar message is the deterministic observable
        // (xref rows themselves may legitimately be empty).
        if (dest != 0) {
            dv->findReferences(dest);
            const bool refsMsg = window.statusBar()
                                     ->currentMessage()
                                     .contains(QStringLiteral(
                                         "References to"));
            std::printf("selftest-gui: find-references msg=%d\n",
                        refsMsg ? 1 : 0);
            if (!refsMsg) ++failures;
        }
    }

    // ---- decompile search (Ctrl+F find bar) ----
    // Drives DecompileView::findAll/stepSearch/jumpToMatch — the same
    // recompute path the bar's controls emit — plus the show/hide
    // plumbing the central layout relies on. The query is the first
    // identifier in the live document so >=1 match is guaranteed; an
    // impossible query must yield 0.
    {
        auto* dv = window.findChild<DecompileView*>();
        auto* bar = window.findChild<DecompileSearchBar*>(
            QStringLiteral("decompileSearchBar"));
        QString word;
        if (dv) {
            const QString plain = dv->toPlainText();
            for (int i = 0; i < plain.size(); ++i) {
                const QChar c = plain[i];
                if (c.isLetter() || c == QLatin1Char('_')) {
                    int j = i + 1;
                    while (j < plain.size() &&
                           (plain[j].isLetterOrNumber() ||
                            plain[j] == QLatin1Char('_')))
                        ++j;
                    word = plain.mid(i, j - i);
                    break;
                }
            }
        }
        int bogus = -1, total = -1, cur0 = -2, cur1 = -2;
        bool stepped = false, jumped = false, selOk = false;
        bool rowsOk = false, visOk = false, hideOk = false;
        if (dv && bar && !word.isEmpty()) {
            bogus = dv->findAll(QStringLiteral("zz_no_such_search_zzz"));
            total = dv->findAll(word);
            cur0 = dv->currentMatchIndex();
            stepped = dv->stepSearch(1);
            cur1 = dv->currentMatchIndex();
            jumped = dv->jumpToMatch(0);
            selOk = jumped && dv->currentMatchIndex() == 0 &&
                    !dv->extraSelections().isEmpty();
            rowsOk = bar->resultRowCount() ==
                     qMin(total, DecompileSearchBar::kMaxResultRows);
            dv->showSearchBar();
            visOk = dv->searchBarVisible() && !bar->isHidden();
            dv->hideSearchBar();
            hideOk = !dv->searchBarVisible() &&
                     dv->extraSelections().isEmpty() &&
                     dv->matchCount() == 0;
        }
        const bool stepOk =
            stepped && cur0 == 0 && cur1 == (total > 1 ? 1 : 0);
        std::printf("selftest-gui: search bar=%d bogus=%d total=%d "
                    "cur %d->%d step=%d jump=%d sel=%d rows=%d "
                    "vis=%d hide=%d\n",
                    (bar != nullptr) ? 1 : 0, bogus, total, cur0, cur1,
                    stepOk ? 1 : 0, jumped ? 1 : 0, selOk ? 1 : 0,
                    rowsOk ? 1 : 0, visOk ? 1 : 0, hideOk ? 1 : 0);
        if (bogus != 0 || total <= 0 || !stepOk || !jumped || !selOk ||
            !rowsOk || !visOk || !hideOk)
            ++failures;
    }

    // ---- decompile-all export ----
    // Drives MainWindow::exportAllDecompilation — the prompt-less path
    // behind Decompile → Export All Decompilation… (the QFileDialog
    // cannot be driven offscreen). Verifies the menu action exists, the
    // batch request starts, and the finished document is written to
    // the chosen path with one `/* name @ 0xADDR */` marker per
    // inventory function (exported or failed-placeholder alike).
    {
        QAction* exportAct = window.findChild<QAction*>(
            QStringLiteral("exportAllDecompile"));
        const bool actOk = exportAct != nullptr;
        int exportedCount = -1;
        QObject::connect(
            ctl, &WorkspaceController::exportAllFinished, &window,
            [&](bool ok, const QString&, const QString&, int ex, int) {
                if (ok) exportedCount = ex;
            });
        const QString outPath = QDir::temp().filePath(
            QStringLiteral("re-gui-selftest-gui-export-%1.c")
                .arg(QCoreApplication::applicationPid()));
        QFile::remove(outPath);
        const bool started =
            actOk && window.exportAllDecompilation(outPath);
        bool fileOk = false;
        int markers = 0;
        qint64 fileSize = 0;
        if (started) {
            const bool wrote = waitFor(
                [&] { return QFileInfo(outPath).size() > 0; }, 600000);
            if (wrote) {
                QFile f(outPath);
                const QByteArray data =
                    f.open(QIODevice::ReadOnly) ? f.readAll()
                                                : QByteArray();
                f.close();
                fileSize = data.size();
                const QString text = QString::fromUtf8(data);
                markers = text.count(QLatin1String(" @ 0x"));
                std::set<dc::Addr> uniqSet;
                for (const auto& f : funcs) uniqSet.insert(f.addr);
                fileOk =
                    exportedCount > 0 &&
                    markers == static_cast<int>(uniqSet.size()) &&
                    text.contains(
                        QStringLiteral("decompiled by re-gui"));
            }
        }
        std::printf("selftest-gui: export-all action=%d started=%d "
                    "exported=%d markers=%d bytes=%lld file-ok=%d\n",
                    actOk ? 1 : 0, started ? 1 : 0, exportedCount,
                    markers, static_cast<long long>(fileSize),
                    fileOk ? 1 : 0);
        if (!actOk || !started || !fileOk) ++failures;
        // RE_GUI_KEEP_EXPORT=1 leaves the artifact for inspection.
        if (qEnvironmentVariableIsEmpty("RE_GUI_KEEP_EXPORT"))
            QFile::remove(outPath);
    }

    // ---- signature corpus match (.resig / DCSG) ----
    // Optional argv[3]: a signature corpus file. Drives the same
    // prompt-less path as the Signatures dock's "Match Corpus…"
    // button; a self-built corpus must produce >=1 match row.
    if (argc >= 4) {
        const QString corpus = QString::fromLocal8Bit(argv[3]);
        bool sigDone = false;
        int sigRows = -1;
        QObject::connect(
            ctl, &WorkspaceController::sigMatchFinished, &window,
            [&](const QString&, const QList<WorkspaceController::SigMatchRow>& rows,
                const QString& err) {
                sigRows = rows.size();
                sigDone = err.isEmpty();
            });
        const bool issued = window.matchSignatureCorpus(corpus);
        waitFor([&] { return sigDone; }, 300000);
        std::printf("selftest-gui: sig-match issued=%d rows=%d (%s)\n",
                    issued ? 1 : 0, sigRows,
                    sigRows > 0 ? "ok" : "FAIL");
        if (!issued || sigRows <= 0) ++failures;
    }

    // ---- cross-image BSim diff ----
    // Optional argv[4]: a second image. Drives DiffDock's prompt-less
    // path (open -> extract features on both controllers -> match);
    // a self-pair must yield >=1 match row.
    if (argc >= 5) {
        const QString cmpPath = QString::fromLocal8Bit(argv[4]);
        const bool opened = window.diffOpenCompareImage(cmpPath);
        const bool kicked = opened && window.diffExtractFeatures();
        const bool feats =
            kicked && waitFor(
                         [&] {
                             return window.diffFeatureCountA() > 0 &&
                                    window.diffFeatureCountB() > 0;
                         },
                         600000);
        bool rowsOk = false;
        int matchRows = 0;
        if (feats && window.diffRunMatch()) {
            matchRows = window.diffMatchRowCount();
            rowsOk = matchRows > 0 ||
                     waitFor([&] { return window.diffMatchRowCount() > 0; },
                             60000);
            matchRows = window.diffMatchRowCount();
        }
        std::printf("selftest-gui: diff opened=%d feats=%d/%d "
                    "match=%d rows=%d (%s)\n",
                    opened ? 1 : 0, window.diffFeatureCountA(),
                    window.diffFeatureCountB(), rowsOk ? 1 : 0,
                    matchRows, rowsOk ? "ok" : "FAIL");
        if (!opened || !feats || !rowsOk) ++failures;
    }

    // ---- AI assist dock (Phase 7) ----
    // Widget existence + provider-settings round-trip through a temp
    // INI — deliberately no network I/O (no live endpoint calls).
    {
        auto* aiDock = window.findChild<AiAssistDock*>();
        const bool dockOk =
            aiDock != nullptr && aiDock->assist() != nullptr;

        const QString iniPath = QDir::temp().filePath(
            QStringLiteral("re-gui-selftest-ai-%1.ini")
                .arg(QCoreApplication::applicationPid()));
        QFile::remove(iniPath);
        QSettings store(iniPath, QSettings::IniFormat);

        AiAssist::Config cfg;
        cfg.enabled = true;
        cfg.provider = AiAssist::Provider::Anthropic;
        cfg.baseUrl = QStringLiteral("https://example.invalid");
        cfg.model = QStringLiteral("selftest-model");
        cfg.apiKey = QStringLiteral("dummy-selftest-key");
        cfg.systemPrompt = QStringLiteral("selftest prompt");
        AiAssist writer;
        writer.setConfig(cfg);
        writer.saveSettings(&store);

        AiAssist reader;
        reader.loadSettings(&store);
        const AiAssist::Config& rc = reader.config();
        const bool roundTrip =
            rc.enabled &&
            rc.provider == AiAssist::Provider::Anthropic &&
            rc.baseUrl == cfg.baseUrl && rc.model == cfg.model &&
            rc.apiKey == cfg.apiKey &&
            rc.systemPrompt == cfg.systemPrompt && reader.isReady();

        // A default (disabled) adapter must reject sends without
        // touching the network.
        AiAssist unconfigured;
        const bool rejects =
            unconfigured.sendChat(
                {{QStringLiteral("user"), QStringLiteral("ping")}}) == 0;

        // URL validation gate used by isReady().
        const bool urlOk =
            AiAssist::isValidBaseUrl(QStringLiteral("https://x")) &&
            !AiAssist::isValidBaseUrl(QStringLiteral("ftp://x")) &&
            !AiAssist::isValidBaseUrl(QStringLiteral(""));

        std::printf("selftest-gui: ai-dock=%d settings-rt=%d "
                    "reject-unconfigured=%d url-check=%d\n",
                    dockOk ? 1 : 0, roundTrip ? 1 : 0,
                    rejects ? 1 : 0, urlOk ? 1 : 0);
        if (!dockOk || !roundTrip || !rejects || !urlOk) ++failures;
        QFile::remove(iniPath);
    }

    // ---- AI streaming (SSE) ----
    // A loopback QTcpServer fixture serves scripted responses so the
    // real QNetworkAccessManager + SSE parser path is exercised with
    // no external endpoint: OpenAI-style data:-only SSE, Anthropic
    // event:/data: SSE, a plain-JSON reply to a stream:true request
    // (provider ignoring streaming → fallback), a normal non-stream
    // JSON reply, and a never-answering route for cancelAll().
    {
        QTcpServer aiServer;
        const bool listening =
            aiServer.listen(QHostAddress::LocalHost, 0);

        const QByteArray openAiSse =
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":"
            "\"assistant\",\"content\":\"Hel\"}}]}\n\n"
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":"
            "\"lo!\"}}]}\n\n"
            "data: {\"choices\":[{\"index\":0,\"delta\":{},"
            "\"finish_reason\":\"stop\"}]}\n\n"
            "data: [DONE]\n\n";
        const QByteArray jsonReply =
            "{\"choices\":[{\"message\":{\"role\":\"assistant\","
            "\"content\":\"json fallback ok\"}}]}";
        const QByteArray anthropicSse =
            "event: message_start\n"
            "data: {\"type\":\"message_start\",\"message\":{\"id\":"
            "\"msg_1\",\"type\":\"message\",\"role\":\"assistant\","
            "\"content\":[],\"model\":\"m\",\"usage\":{\"input_tokens\":"
            "1,\"output_tokens\":1}}}\n\n"
            "event: content_block_start\n"
            "data: {\"type\":\"content_block_start\",\"index\":0,"
            "\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"
            "event: content_block_delta\n"
            "data: {\"type\":\"content_block_delta\",\"index\":0,"
            "\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi \"}}\n\n"
            "event: content_block_delta\n"
            "data: {\"type\":\"content_block_delta\",\"index\":0,"
            "\"delta\":{\"type\":\"text_delta\",\"text\":\"there\"}}"
            "\n\n"
            "event: content_block_stop\n"
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
            "event: message_delta\n"
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":"
            "\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_"
            "tokens\":2}}\n\n"
            "event: message_stop\n"
            "data: {\"type\":\"message_stop\"}\n\n";

        auto respond = [](QTcpSocket* s, const char* mime,
                          const QByteArray& body) {
            const QByteArray head =
                QByteArray("HTTP/1.1 200 OK\r\nContent-Type: ") + mime +
                "\r\nContent-Length: " +
                QByteArray::number(body.size()) +
                "\r\nConnection: close\r\n\r\n";
            s->write(head + body);
            s->flush();
            s->disconnectFromHost();
        };

        if (listening) {
            QObject::connect(&aiServer, &QTcpServer::newConnection,
                             &aiServer, [&] {
                while (QTcpSocket* s =
                           aiServer.nextPendingConnection()) {
                    // Request bytes accumulate in a socket property —
                    // no manual lifetime to get wrong. One request per
                    // connection (server replies Connection: close).
                    s->setProperty("aiReqBuf", QByteArray());
                    QObject::connect(s, &QTcpSocket::disconnected, s,
                                     [s] { s->deleteLater(); });
                    QObject::connect(
                        s, &QTcpSocket::readyRead, s,
                        [s, respond, openAiSse, jsonReply,
                         anthropicSse]() {
                            QByteArray buf =
                                s->property("aiReqBuf").toByteArray();
                            buf += s->readAll();
                            s->setProperty("aiReqBuf", buf);
                            const int hdrEnd =
                                buf.indexOf("\r\n\r\n");
                            if (hdrEnd < 0) return;
                            int contentLength = 0;
                            const QList<QByteArray> headLines =
                                buf.left(hdrEnd).split('\n');
                            for (const QByteArray& line : headLines) {
                                if (line.toLower()
                                        .startsWith("content-length:"))
                                    contentLength =
                                        line.mid(15).trimmed().toInt();
                            }
                            const int bodyStart = hdrEnd + 4;
                            if (buf.size() <
                                bodyStart + contentLength)
                                return;  // body still arriving
                            const QByteArray reqHead =
                                buf.left(bodyStart);
                            const QByteArray reqBody = buf.mid(
                                bodyStart, contentLength);
                            if (reqBody.contains("hang-model")) {
                                // Never answer — exercises the
                                // cancelAll() abort path.
                                return;
                            }
                            if (reqHead.contains("POST /v1/messages"))
                                respond(s, "text/event-stream",
                                        anthropicSse);
                            else if (reqBody.contains("sse-model"))
                                respond(s, "text/event-stream",
                                        openAiSse);
                            else
                                respond(s, "application/json",
                                        jsonReply);
                            s->setProperty("aiReqBuf", QByteArray());
                        });
                }
            });
        }

        struct StreamResult {
            QStringList partials;
            bool finished = false;
            bool ok = false;
            QString reply;
            QString error;
        };
        // Sends one user turn on `ai` and waits (bounded) for
        // chatFinished. Each test uses a fresh AiAssist so the result
        // lambdas never outlive their captures.
        auto runChat = [](AiAssist& ai) {
            StreamResult r;
            QObject::connect(&ai, &AiAssist::chatPartial, &ai,
                             [&r](quint64, const QString& t) {
                                 r.partials << t;
                             });
            QObject::connect(&ai, &AiAssist::chatFinished, &ai,
                             [&r](quint64, bool ok,
                                  const QString& rep,
                                  const QString& err) {
                                 r.finished = true;
                                 r.ok = ok;
                                 r.reply = rep;
                                 r.error = err;
                             });
            if (ai.sendChat({{QStringLiteral("user"),
                              QStringLiteral("hi")}}) == 0)
                return r;
            waitFor([&] { return r.finished; }, 10000);
            return r;
        };
        auto baseCfg = [&](const QString& model, bool stream) {
            AiAssist::Config c;
            c.enabled = true;
            c.provider = AiAssist::Provider::OpenAiCompatible;
            c.baseUrl =
                QStringLiteral("http://127.0.0.1:%1/v1")
                    .arg(aiServer.serverPort());
            c.model = model;
            c.streaming = stream;
            c.timeoutMs = 8000;
            return c;
        };

        int streamChecks = 0, streamFails = 0;
        auto check = [&](bool ok, const char* what) {
            ++streamChecks;
            if (!ok) {
                ++streamFails;
                std::fprintf(stderr,
                             "selftest-gui: stream check failed: %s\n",
                             what);
            }
        };

        if (!listening) {
            std::fprintf(stderr,
                         "selftest-gui: ai fixture listen failed\n");
            ++failures;
        } else {
            // 1) OpenAI-style SSE: cumulative partials, final text.
            {
                AiAssist ai;
                ai.setConfig(baseCfg(QStringLiteral("sse-model"),
                                     true));
                const StreamResult r = runChat(ai);
                const bool ok =
                    r.finished && r.ok &&
                    r.reply == QLatin1String("Hello!") &&
                    r.partials.size() >= 2 &&
                    r.partials.first() == QLatin1String("Hel") &&
                    r.partials.last() == r.reply;
                std::printf("selftest-gui: ai-stream openai sse=%d "
                            "partials=%d reply='%s'\n",
                            ok ? 1 : 0,
                            static_cast<int>(r.partials.size()),
                            r.reply.toUtf8().constData());
                check(ok, "openai SSE stream");
            }
            // 2) stream:true but plain JSON reply -> transparent
            //    fallback through the non-streaming extractor.
            {
                AiAssist ai;
                ai.setConfig(baseCfg(QStringLiteral("json-model"),
                                     true));
                const StreamResult r = runChat(ai);
                const bool ok =
                    r.finished && r.ok &&
                    r.reply == QLatin1String("json fallback ok") &&
                    r.partials.isEmpty();
                std::printf("selftest-gui: ai-stream json-fallback=%d "
                            "reply='%s'\n",
                            ok ? 1 : 0,
                            r.reply.toUtf8().constData());
                check(ok, "JSON fallback for stream:true");
            }
            // 3) Explicit non-streaming request still works.
            {
                AiAssist ai;
                ai.setConfig(baseCfg(QStringLiteral("json-model"),
                                     false));
                const StreamResult r = runChat(ai);
                const bool ok =
                    r.finished && r.ok &&
                    r.reply == QLatin1String("json fallback ok") &&
                    r.partials.isEmpty();
                std::printf("selftest-gui: ai-nonstream=%d reply='%s'\n",
                            ok ? 1 : 0,
                            r.reply.toUtf8().constData());
                check(ok, "non-streaming request");
            }
            // 4) Anthropic event:/data: SSE with text_delta blocks.
            {
                AiAssist ai;
                AiAssist::Config c = baseCfg(
                    QStringLiteral("claude-selftest"), true);
                c.provider = AiAssist::Provider::Anthropic;
                c.baseUrl = QStringLiteral("http://127.0.0.1:%1")
                                .arg(aiServer.serverPort());
                ai.setConfig(c);
                const StreamResult r = runChat(ai);
                const bool ok =
                    r.finished && r.ok &&
                    r.reply == QLatin1String("Hi there") &&
                    !r.partials.isEmpty() &&
                    r.partials.last() == r.reply;
                std::printf("selftest-gui: ai-stream anthropic=%d "
                            "partials=%d reply='%s'\n",
                            ok ? 1 : 0,
                            static_cast<int>(r.partials.size()),
                            r.reply.toUtf8().constData());
                check(ok, "anthropic SSE stream");
            }
            // 5) cancelAll() aborts an in-flight stream mid-wait.
            {
                AiAssist ai;
                ai.setConfig(baseCfg(QStringLiteral("hang-model"),
                                     true));
                StreamResult r;
                QObject::connect(&ai, &AiAssist::chatFinished, &ai,
                                 [&r](quint64, bool ok,
                                      const QString& rep,
                                      const QString& err) {
                                     r.finished = true;
                                     r.ok = ok;
                                     r.reply = rep;
                                     r.error = err;
                                 });
                const quint64 id = ai.sendChat(
                    {{QStringLiteral("user"),
                      QStringLiteral("hi")}});
                // Let the request reach the fixture, then abort while
                // the (never-arriving) stream is still open.
                waitFor([] { return false; }, 300);
                ai.cancelAll();
                waitFor([&] { return r.finished; }, 5000);
                const bool ok = id != 0 && r.finished && !r.ok &&
                                r.error == QLatin1String("cancelled");
                std::printf("selftest-gui: ai-stream cancel=%d "
                            "err='%s'\n",
                            ok ? 1 : 0,
                            r.error.toUtf8().constData());
                check(ok, "cancel mid-stream");
            }
        }
        failures += streamFails;
        std::printf("selftest-gui: ai-stream checks=%d failures=%d\n",
                    streamChecks, streamFails);
    }

    // ---- MCP->GUI bridge (Phase 7) ----
    // Starts the real GuiBridge on an ephemeral loopback port and
    // exercises the wire protocol end-to-end through
    // GuiBridge::roundTrip — a genuine TCP client, so framing, JSON
    // (de)serialization, op dispatch, and the queryLock_ read hold are
    // all covered. Ops under test map 1:1 onto the WorkspaceController
    // calls the GUI itself uses.
    {
        GuiBridge bridge(ctl, &window);
        // Bridge mutations (rename/type_override/add_comment) stream
        // into the collab session like menu edits — no-op without one.
        QObject::connect(&bridge, &GuiBridge::localEditApplied, &window,
                         [&window](int kind, quint64 addr,
                                  const QString& a, const QString& b) {
                             window.streamCollabEdit(kind, addr, a, b);
                         });
        QString berr;
        const bool started = bridge.start(0, &berr);
        int bridgeChecks = 0, bridgeFails = 0;
        auto check = [&](bool ok, const char* what) {
            ++bridgeChecks;
            if (!ok) {
                ++bridgeFails;
                std::fprintf(stderr, "selftest-gui: bridge check failed: "
                                     "%s\n", what);
            }
        };
        auto reqJson = [](int id, const char* op,
                          const QJsonObject& args = {}) {
            QJsonObject o;
            o.insert(QStringLiteral("id"), id);
            o.insert(QStringLiteral("op"), QString::fromLatin1(op));
            o.insert(QStringLiteral("args"), args);
            return QString::fromUtf8(
                QJsonDocument(o).toJson(QJsonDocument::Compact));
        };
        auto call = [&](const QString& req, int timeoutMs = 30000,
                        QJsonObject* respObj = nullptr) {
            bool ok = false;
            const QString line =
                GuiBridge::roundTrip(bridge.port(), req, timeoutMs, &ok);
            if (!ok || respObj == nullptr) return ok;
            const QJsonDocument d = QJsonDocument::fromJson(line.toUtf8());
            if (d.isObject()) *respObj = d.object();
            return ok;
        };
        auto resultObj = [](const QJsonObject& resp) {
            return resp.value(QStringLiteral("result")).toObject();
        };
        auto resultVal = [](const QJsonObject& resp) {
            return resp.value(QStringLiteral("result"));
        };
        auto okFlag = [](const QJsonObject& resp) {
            return resp.value(QStringLiteral("ok")).toBool(false);
        };

        if (!started) {
            std::fprintf(stderr,
                         "selftest-gui: bridge start failed: %s\n",
                         berr.toUtf8().constData());
            ++failures;
        } else {
            QJsonObject r;

            // ping + malformed frame + unknown op (protocol edges).
            check(call(reqJson(1, "ping"), 10000, &r) && okFlag(r) &&
                      resultObj(r).value(QStringLiteral("pong")).toBool(),
                  "ping");
            {
                bool ok = false;
                const QString bad = GuiBridge::roundTrip(
                    bridge.port(), QStringLiteral("{not json"), 10000,
                    &ok);
                check(ok && bad.contains(QStringLiteral("\"ok\":false")),
                      "malformed frame -> ok:false");
            }
            check(call(reqJson(2, "bogus_op"), 10000, &r) &&
                      !okFlag(r) &&
                      r.value(QStringLiteral("error")).toString()
                          .contains(QStringLiteral("unknown op")),
                  "unknown op -> ok:false");

            // status: live image state mirrors the controller.
            check(call(reqJson(3, "status"), 10000, &r) && okFlag(r) &&
                      resultObj(r).value(QStringLiteral("hasImage"))
                          .toBool() &&
                      resultObj(r)
                              .value(QStringLiteral("functionCount"))
                              .toInt(-1) == funcs.size(),
                  "status");

            // functions inventory: row count matches the dock's source
            // (the op result is a bare JSON array of rows).
            check(call(reqJson(4, "functions"), 30000, &r) && okFlag(r) &&
                      resultVal(r).toArray().size() == funcs.size(),
                  "functions");

            // disasm + read_bytes + xrefs on the first function —
            // real WorkspaceController decode paths over the wire.
            if (!funcs.isEmpty()) {
                QJsonObject a;
                a.insert(QStringLiteral("address"),
                         QStringLiteral("0x%1")
                             .arg(funcs[0].addr, 0, 16));
                check(call(reqJson(5, "disasm", a), 60000, &r) &&
                          okFlag(r) &&
                          !resultObj(r)
                               .value(QStringLiteral("lines"))
                               .toArray()
                               .isEmpty(),
                      "disasm");
                check(call(reqJson(6, "xrefs", a), 60000, &r) &&
                          okFlag(r),
                      "xrefs");
                QJsonObject b;
                b.insert(QStringLiteral("address"),
                         QStringLiteral("0x%1")
                             .arg(funcs[0].addr, 0, 16));
                b.insert(QStringLiteral("size"), 32);
                check(call(reqJson(7, "read_bytes", b), 30000, &r) &&
                          okFlag(r) &&
                          !resultObj(r)
                               .value(QStringLiteral("hex"))
                               .toString()
                               .isEmpty(),
                      "read_bytes");
            }

            // search: substring over the inventory must find the
            // first function's own name (literal contains, CI).
            if (!funcs.isEmpty() && !funcs[0].name.isEmpty()) {
                QJsonObject a;
                a.insert(QStringLiteral("pattern"), funcs[0].name);
                a.insert(QStringLiteral("in"),
                         QStringLiteral("functions"));
                check(call(reqJson(8, "search", a), 30000, &r) &&
                          okFlag(r) &&
                          resultObj(r)
                                  .value(QStringLiteral("count"))
                                  .toInt(0) >= 1,
                      "search");
            }

            // mutations: type_override -> signature -> clear, then
            // add_comment -> comments round-trip in the session db.
            if (!funcs.isEmpty()) {
                QJsonObject a;
                a.insert(QStringLiteral("address"),
                         QStringLiteral("0x%1")
                             .arg(funcs[0].addr, 0, 16));
                a.insert(QStringLiteral("signature"),
                         QStringLiteral("uint32_t(uint32_t)"));
                check(call(reqJson(9, "type_override", a), 30000, &r) &&
                          okFlag(r) &&
                          resultObj(r)
                                  .value(QStringLiteral("hasOverride"))
                                  .toBool(),
                      "type_override");
                check(call(reqJson(10, "signature", a), 30000, &r) &&
                          okFlag(r) &&
                          resultObj(r)
                                  .value(QStringLiteral("signature"))
                                  .toString()
                                  .contains(QStringLiteral("uint32_t")),
                      "signature readback");
                a.insert(QStringLiteral("signature"), QString());
                check(call(reqJson(11, "type_override", a), 30000, &r) &&
                          okFlag(r) &&
                          !resultObj(r)
                               .value(QStringLiteral("hasOverride"))
                               .toBool(),
                      "type_override clear");

                QJsonObject c;
                c.insert(QStringLiteral("address"),
                         QStringLiteral("0x%1")
                             .arg(funcs[0].addr, 0, 16));
                c.insert(QStringLiteral("kind"),
                         QStringLiteral("eol"));
                c.insert(QStringLiteral("text"),
                         QStringLiteral("bridge selftest comment"));
                check(call(reqJson(12, "add_comment", c), 30000, &r) &&
                          okFlag(r),
                      "add_comment");
                bool commentsOk = false;
                if (call(reqJson(13, "comments", c), 30000, &r) &&
                    okFlag(r)) {
                    const QJsonArray rows =
                        resultObj(r)
                            .value(QStringLiteral("comments"))
                            .toArray();
                    for (const QJsonValue& row : rows) {
                        if (row.toObject()
                                .value(QStringLiteral("text"))
                                .toString()
                                .contains(QStringLiteral(
                                    "bridge selftest"))) {
                            commentsOk = true;
                            break;
                        }
                    }
                }
                check(commentsOk, "comments readback");

                // rename last: it mutates the session inventory.
                QJsonObject rn;
                rn.insert(QStringLiteral("address"),
                          QStringLiteral("0x%1")
                              .arg(funcs[0].addr, 0, 16));
                rn.insert(QStringLiteral("name"),
                          QStringLiteral("zz_bridge_probe"));
                check(call(reqJson(14, "rename", rn), 30000, &r) &&
                          okFlag(r),
                      "rename");
            }

            // findings with a bogus db must fail cleanly (error path).
            {
                QJsonObject a;
                a.insert(QStringLiteral("db"),
                         QStringLiteral("Z:/no/such/findings.reproj"));
                check(call(reqJson(15, "findings", a), 30000, &r) &&
                          !okFlag(r),
                      "findings bad db -> ok:false");
            }

            // decompile over the wire (heaviest op; generous timeout).
            if (!funcs.isEmpty()) {
                QJsonObject a;
                a.insert(QStringLiteral("function"),
                         QStringLiteral("zz_bridge_probe"));
                check(call(reqJson(16, "decompile", a), 180000, &r) &&
                          okFlag(r) &&
                          !resultObj(r)
                               .value(QStringLiteral("text"))
                               .toString()
                               .isEmpty(),
                      "decompile");
            }

            std::printf("selftest-gui: bridge port=%d checks=%d "
                        "failures=%d\n",
                        bridge.port(), bridgeChecks, bridgeFails);
            failures += bridgeFails;
        }
    }

    // ---- font zoom ----
    // adjustCodeZoom/adjustUiZoom are the exact View-menu action paths.
    // Verifies fixed-pitch widget scaling, application-font scaling,
    // independence of the two levels, and reset-to-baseline (the zoom
    // application is absolute from a per-widget snapshot, so reset must
    // restore the construction-time size exactly).
    {
        QWidget* mono = nullptr;
        const QString fixedFamily =
            QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
        const QList<QWidget*> all = window.findChildren<QWidget*>();
        for (QWidget* w : all) {
            const QFont f = w->font();
            if (QFontInfo(f).fixedPitch() ||
                f.family().compare(fixedFamily, Qt::CaseInsensitive) == 0) {
                mono = w;
                break;
            }
        }
        if (!mono) {
            std::printf("selftest-gui: zoom: no fixed-pitch widget\n");
            ++failures;
        } else {
            const double monoBase = mono->font().pointSizeF();
            const double uiBase = QApplication::font().pointSizeF();
            window.adjustCodeZoom(1);  // 110%
            const double monoUp = mono->font().pointSizeF();
            const double uiAfterCode = QApplication::font().pointSizeF();
            window.adjustUiZoom(1);  // 110%
            const double uiUp = QApplication::font().pointSizeF();
            const double monoAfterUi = mono->font().pointSizeF();
            window.resetCodeZoom();
            window.resetUiZoom();
            const double monoReset = mono->font().pointSizeF();
            const double uiReset = QApplication::font().pointSizeF();
            auto close = [](double a, double b) {
                return std::abs(a - b) < 0.01;
            };
            const bool codeScaled = monoUp > monoBase * 1.05;
            const bool uiUntouchedByCode = close(uiAfterCode, uiBase);
            const bool uiScaled = uiUp > uiBase * 1.05;
            const bool monoUntouchedByUi = close(monoAfterUi, monoUp);
            const bool resetsOk =
                close(monoReset, monoBase) && close(uiReset, uiBase);
            const bool levelsOk = window.codeZoomPercent() == 100 &&
                                  window.uiZoomPercent() == 100;
            std::printf("selftest-gui: zoom mono %.1f->%.1f ui %.1f->%.1f "
                        "independent=%d reset=%d\n",
                        monoBase, monoUp, uiBase, uiUp,
                        (uiUntouchedByCode && monoUntouchedByUi) ? 1 : 0,
                        resetsOk ? 1 : 0);
            if (!codeScaled || !uiUntouchedByCode || !uiScaled ||
                !monoUntouchedByUi || !resetsOk || !levelsOk)
                ++failures;
        }
    }

    std::printf("selftest-gui: %s (%d failures)\n",
                failures == 0 ? "PASS" : "FAIL", failures);
    return failures;
}

}  // namespace

int main(int argc, char** argv) {
    // Explicitly register x64 and AArch64 backends so static linkers retain
    // their object files (dc_x86 / dc_arm are otherwise unreferenced by re-gui).
    dc::registerArchBackend(dc::ArchId::X64, dc::x64Backend());
    dc::registerArchBackend(dc::ArchId::AARCH64, dc::arm64Backend());

    // Hidden smoke-test entries: no visible window required for
    // --selftest; --selftest-gui instantiates MainWindow and needs a
    // QPA (QT_QPA_PLATFORM=offscreen).
    if (argc >= 3 && QString::fromLocal8Bit(argv[1]) ==
                        QLatin1String("--selftest")) {
        return selfTest(argc, argv, QString::fromLocal8Bit(argv[2]),
                        argc >= 4 ? std::strtoull(argv[3], nullptr, 0) : 0);
    }
    if (argc >= 3 && QString::fromLocal8Bit(argv[1]) ==
                        QLatin1String("--selftest-gui")) {
        return selfTestGui(argc, argv, QString::fromLocal8Bit(argv[2]));
    }

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("re-gui"));
    QApplication::setOrganizationName(QStringLiteral("dc"));
    QApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    // Argument scan: --gui-bridge PORT (alias --mcp-bridge, also
    // --gui-bridge=PORT) opens the Phase-7 MCP->GUI JSON-lines bridge
    // on 127.0.0.1; --script <file> (also --script=<file>) runs a
    // ScriptDock batch file after analysis loads; the first non-flag
    // argument is the image to open (same positional convention as before).
    quint16 bridgePort = 0;
    QString scriptPath;
    int imageArg = -1;
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        QString portText;
        if (a == QLatin1String("--script")) {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "re-gui: --script requires a file path\n");
                return 2;
            }
            scriptPath = QString::fromLocal8Bit(argv[++i]);
            continue;
        } else if (a.startsWith(QLatin1String("--script="))) {
            scriptPath = a.mid(a.indexOf(QLatin1Char('=')) + 1);
            continue;
        } else if (a == QLatin1String("--gui-bridge") ||
                   a == QLatin1String("--mcp-bridge")) {
            if (i + 1 >= argc) {
                std::fprintf(stderr,
                             "re-gui: %s requires a port number\n",
                             a.toUtf8().constData());
                return 2;
            }
            portText = QString::fromLocal8Bit(argv[++i]);
        } else if (a.startsWith(QLatin1String("--gui-bridge=")) ||
                   a.startsWith(QLatin1String("--mcp-bridge="))) {
            portText = a.mid(a.indexOf(QLatin1Char('=')) + 1);
        } else if (!a.startsWith(QLatin1Char('-')) && imageArg < 0) {
            imageArg = i;
            continue;
        } else {
            continue;  // unknown flag: ignore (forward-compat)
        }
        bool ok = false;
        const int p = portText.toInt(&ok);
        if (!ok || p < 1 || p > 65535) {
            std::fprintf(stderr,
                         "re-gui: invalid bridge port '%s' "
                         "(want 1..65535)\n",
                         portText.toUtf8().constData());
            return 2;
        }
        bridgePort = static_cast<quint16>(p);
    }

    MainWindow window;
    window.show();

    // Optional positional arg: binary to open immediately (handy for
    // smoke tests: `re-gui sample.elf`).
    bool imageOpened = false;
    if (imageArg >= 0) {
        imageOpened = window.openImage(QString::fromLocal8Bit(argv[imageArg]));
    }

    // Optional --script <file>: run after analysis completes when an
    // image is loaded, otherwise run on the next event-loop turn.
    if (!scriptPath.isEmpty() && window.scriptDock()) {
        if (imageOpened) {
            QObject::connect(
                window.controller(), &WorkspaceController::analysisFinished,
                &window,
                [&window, scriptPath](bool, const QString&) {
                    if (window.scriptDock()) {
                        window.scriptDock()->show();
                        window.scriptDock()->raise();
                        window.scriptDock()->runScriptFile(scriptPath);
                    }
                },
                Qt::SingleShotConnection);
        } else {
            QTimer::singleShot(0, &window, [&window, scriptPath] {
                if (window.scriptDock()) {
                    window.scriptDock()->show();
                    window.scriptDock()->raise();
                    window.scriptDock()->runScriptFile(scriptPath);
                }
            });
        }
    }

    if (bridgePort != 0) {
        // Parent to the window so the bridge (and its worker thread)
        // dies with the GUI session.
        auto* bridge = new GuiBridge(window.controller(), &window);
        // Bridge mutations stream into the collab session (see the
        // selftest bridge wiring above).
        QObject::connect(bridge, &GuiBridge::localEditApplied, &window,
                         [&window](int kind, quint64 addr,
                                  const QString& a, const QString& b) {
                             window.streamCollabEdit(kind, addr, a, b);
                         });
        QString berr;
        if (bridge->start(bridgePort, &berr)) {
            std::fprintf(stderr,
                         "re-gui: MCP->GUI bridge listening on "
                         "127.0.0.1:%d (loopback only)\n",
                         bridge->port());
        } else {
            std::fprintf(stderr, "re-gui: gui bridge failed: %s\n",
                         berr.toUtf8().constData());
            delete bridge;
        }
    }

    return app.exec();
}
