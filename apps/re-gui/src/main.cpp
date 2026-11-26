#include "MainWindow.hpp"
#include "WorkspaceController.hpp"

#include <QApplication>
#include <QCoreApplication>
#include <QEventLoop>
#include <QTimer>

#include <cstdio>
#include <cstdlib>

namespace {

// Headless smoke path: `re-gui --selftest <binary>` runs the same
// WorkspaceController pipeline the docks use — load, auto-analysis,
// decompile, xrefs — without instantiating any widgets. Prints a compact
// report to stdout; exit code is the number of failed checks (0 = pass).
// Useful for CI/offscreen smoke tests where the GUI cannot be driven.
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
    std::printf("selftest: %lld functions, %lld strings\n",
                static_cast<long long>(funcs.size()),
                static_cast<long long>(controller.strings().size()));

    // Decompile + xrefs for the entry point (or first function).
    dc::Addr target = xrefAddr != 0 ? xrefAddr : controller.entryPoint();
    if (target == 0 && !funcs.isEmpty()) target = funcs.first().addr;
    if (target != 0) {
        QString derr;
        auto doc = controller.decompileFunction(target, &derr);
        if (doc) {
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

        const auto xrefs = controller.xrefsFor(target);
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
                             ? x.fromText : x.toText)
                            .toUtf8()
                            .constData());
        }

        // Raw-byte + CFG accessors backing the hex/CFG docks.
        const QByteArray bytes = controller.readBytes(target, 16);
        std::printf("selftest: readBytes -> %d bytes at 0x%llx\n",
                    static_cast<int>(bytes.size()),
                    static_cast<unsigned long long>(target));
        if (bytes.isEmpty()) ++failures;

        const auto cfg = controller.cfgForFunction(target);
        std::printf("selftest: cfg ok=%d blocks=%lld edges=%lld "
                    "entry=0x%llx err=%s\n",
                    cfg.ok ? 1 : 0,
                    static_cast<long long>(cfg.blocks.size()),
                    static_cast<long long>(cfg.edges.size()),
                    static_cast<unsigned long long>(cfg.entry),
                    cfg.error.toUtf8().constData());
        if (doc && (!cfg.ok || cfg.blocks.isEmpty())) ++failures;
    } else {
        std::fprintf(stderr, "selftest: no functions found\n");
        ++failures;
    }
    return failures;
}

}  // namespace

int main(int argc, char** argv) {
    // Hidden smoke-test entry: no widgets, exits when done.
    if (argc >= 3 && QString::fromLocal8Bit(argv[1]) ==
                        QLatin1String("--selftest")) {
        return selfTest(argc, argv, QString::fromLocal8Bit(argv[2]),
                        argc >= 4 ? std::strtoull(argv[3], nullptr, 0) : 0);
    }

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("re-gui"));
    QApplication::setOrganizationName(QStringLiteral("dc"));
    QApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    MainWindow window;
    window.show();

    // Optional positional arg: binary to open immediately (handy for
    // smoke tests: `re-gui sample.elf`).
    if (argc > 1) {
        window.openImage(QString::fromLocal8Bit(argv[1]));
    }

    return app.exec();
}
