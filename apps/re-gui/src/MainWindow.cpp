#include "MainWindow.hpp"

#include "DecompileView.hpp"
#include "FunctionListDock.hpp"
#include "LinearDisasmView.hpp"
#include "StringsDock.hpp"
#include "WorkspaceController.hpp"

#include "dc/arch.hpp"

#include <QAction>
#include <QCloseEvent>
#include <QFileDialog>
#include <QKeySequence>
#include <QLabel>
#include <QMessageBox>
#include <QMenuBar>
#include <QSettings>
#include <QStatusBar>

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    controller_ = new WorkspaceController(this);
    buildUi();

    connect(controller_, &WorkspaceController::imageLoaded,
            this, &MainWindow::onImageLoaded);
    connect(controller_, &WorkspaceController::imageLoadFailed,
            this, &MainWindow::onImageLoadFailed);
    connect(functionsDock_, &FunctionListDock::functionActivated,
            this, &MainWindow::onFunctionActivated);
    connect(disasmView_, &LinearDisasmView::addressActivated,
            this, &MainWindow::onFunctionActivated);

    const QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    restoreGeometry(settings.value(QStringLiteral("geometry")).toByteArray());
    restoreState(settings.value(QStringLiteral("windowState")).toByteArray());
}

MainWindow::~MainWindow() = default;

void MainWindow::buildUi() {
    setWindowTitle(QStringLiteral("re-gui — decompiler workbench"));
    resize(1280, 800);

    // Central decompiler view.
    decompileView_ = new DecompileView(this);
    setCentralWidget(decompileView_);

    // Function inventory (left).
    functionsDock_ = new FunctionListDock(this);
    addDockWidget(Qt::LeftDockWidgetArea, functionsDock_);

    // Strings inventory (right).
    stringsDock_ = new StringsDock(this);
    addDockWidget(Qt::RightDockWidgetArea, stringsDock_);

    // Linear disassembly (bottom) — the view itself is a QTableWidget,
    // so it needs a QDockWidget wrapper to live in a dock area.
    disasmView_ = new LinearDisasmView(this);
    auto* disasmDock = new QDockWidget(QStringLiteral("Disassembly"), this);
    disasmDock->setObjectName(QStringLiteral("DisasmDock"));
    disasmDock->setWidget(disasmView_);
    addDockWidget(Qt::BottomDockWidgetArea, disasmDock);

    // Menu bar.
    QMenu* fileMenu = menuBar()->addMenu(QStringLiteral("&File"));
    QAction* openAct = fileMenu->addAction(QStringLiteral("&Open…"));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, &MainWindow::onOpenImage);
    fileMenu->addSeparator();
    QAction* exitAct = fileMenu->addAction(QStringLiteral("E&xit"));
    exitAct->setShortcut(QKeySequence::Quit);
    connect(exitAct, &QAction::triggered, this, [this] { close(); });

    statusBar()->showMessage(QStringLiteral("No image loaded — File → Open"));
}

bool MainWindow::openImage(const QString& path) {
    QString error;
    if (!controller_->openImage(path, &error)) {
        statusBar()->showMessage(QStringLiteral("Load failed: %1").arg(error), 10000);
        return false;
    }
    // onImageLoaded does the rest via the controller signal.
    return true;
}

void MainWindow::onOpenImage() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Open binary"), QString(),
        QStringLiteral("All files (*)"));
    if (!path.isEmpty()) openImage(path);
}

void MainWindow::onImageLoaded(const QString& path) {
    populateFunctionList();

    // Strings dock.
    QList<QPair<dc::Addr, QString>> strs = controller_->strings();
    stringsDock_->setEntries(strs);

    // Auto-select the entry point (or first function) for a useful first
    // frame.
    const auto funcs = controller_->functions();
    dc::Addr target = controller_->entryPoint();
    if (target == 0 && !funcs.isEmpty()) target = funcs.first().addr;
    if (target != 0) onFunctionActivated(target);

    statusBar()->showMessage(
        QStringLiteral("Loaded %1 — %2 functions, %3 strings")
            .arg(path)
            .arg(funcs.size())
            .arg(strs.size()),
        8000);
}

void MainWindow::populateFunctionList() {
    QList<QPair<QString, dc::Addr>> entries;
    const auto funcs = controller_->functions();
    entries.reserve(funcs.size());
    for (const auto& f : funcs) {
        entries.append({QStringLiteral("%1   0x%2   %3 B")
                            .arg(f.name)
                            .arg(f.addr, 0, 16)
                            .arg(f.size),
                        f.addr});
    }
    functionsDock_->setEntries(entries);
}

void MainWindow::onImageLoadFailed(const QString& path,
                                   const QString& error) {
    QMessageBox::warning(this, QStringLiteral("Load failed"),
                         QStringLiteral("%1\n\n%2").arg(path, error));
    statusBar()->showMessage(QStringLiteral("Load failed: %1").arg(error), 10000);
}

void MainWindow::onFunctionActivated(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;

    // Disassembly view first (cheap), then the synchronous decompile.
    disasmView_->setLines(controller_->disassembleFunction(addr));

    QString error;
    auto doc = controller_->decompileFunction(addr, &error);
    if (doc) {
        decompileView_->showDocument(
            QStringLiteral("0x%1").arg(addr, 0, 16), *doc);
        statusBar()->showMessage(
            QStringLiteral("Decompiled 0x%1 (%2 bytes of C)")
                .arg(addr, 0, 16)
                .arg(doc->text.size()),
            5000);
    } else {
        decompileView_->clearDocument();
        statusBar()->showMessage(
            QStringLiteral("Decompile failed at 0x%1: %2")
                .arg(addr, 0, 16)
                .arg(error),
            10000);
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    settings.setValue(QStringLiteral("geometry"), saveGeometry());
    settings.setValue(QStringLiteral("windowState"), saveState());
    QMainWindow::closeEvent(event);
}
