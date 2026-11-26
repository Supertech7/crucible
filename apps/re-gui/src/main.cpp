#include "MainWindow.hpp"

#include <QApplication>

int main(int argc, char** argv) {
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
