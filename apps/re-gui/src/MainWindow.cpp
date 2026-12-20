#include "MainWindow.hpp"

#include "AiAssistDock.hpp"
#include "CollabDock.hpp"
#include "CommentsDock.hpp"
#include "DecompileView.hpp"
#include "DebugDock.hpp"
#include "CompareView.hpp"
#include "CfgView.hpp"
#include "DiffDock.hpp"
#include "EntropyDock.hpp"
#include "FindingsDock.hpp"
#include "FunctionListDock.hpp"
#include "HexView.hpp"
#include "LinearDisasmView.hpp"
#include "ProjectDiffDock.hpp"
#include "ScriptDock.hpp"
#include "SigDock.hpp"
#include "StringsDock.hpp"
#include "WorkspaceController.hpp"
#include "XrefsDock.hpp"

#include "dc/arch.hpp"
#include "dc/vm_dispatch.hpp"
#include "dc/vm_sections.hpp"

#include <QAbstractScrollArea>
#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QDesktopServices>
#include <QDialog>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFontInfo>
#include <QGuiApplication>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QMenuBar>
#include <QPlainTextEdit>
#include <QScreen>
#include <QSettings>
#include <QStatusBar>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>
#include <QWheelEvent>
#include <QWidget>

#include <algorithm>
#include <functional>

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    controller_ = new WorkspaceController(this);
    buildUi();

    connect(controller_, &WorkspaceController::imageLoaded,
            this, &MainWindow::onImageLoaded);
    connect(controller_, &WorkspaceController::imageLoadFailed,
            this, &MainWindow::onImageLoadFailed);
    connect(functionsDock_, &FunctionListDock::functionActivated,
            this, &MainWindow::onFunctionActivated);
    connect(functionsDock_, &FunctionListDock::renameRequested,
            this, &MainWindow::onRenameFunctionAt);
    connect(functionsDock_, &FunctionListDock::signatureRequested,
            this, &MainWindow::onSetSignatureAt);
    connect(disasmView_, &LinearDisasmView::addressActivated,
            this, &MainWindow::onFunctionActivated);
    connect(stringsDock_, &StringsDock::stringActivated,
            this, &MainWindow::onStringActivated);
    connect(commentsDock_, &CommentsDock::commentActivated,
            this, &MainWindow::onCommentActivated);
    connect(disasmView_, &LinearDisasmView::addressChanged,
            hexView_, &HexView::followAddress);
    connect(disasmView_, &LinearDisasmView::addressChanged,
            this, &MainWindow::onDisasmCursorChanged);
    connect(hexView_, &HexView::addressActivated,
            this, &MainWindow::onFunctionActivated);
    connect(hexView_, &HexView::addressChanged,
            this, &MainWindow::onHexCursorChanged);
    connect(cfgView_, &CfgView::blockActivated,
            this, &MainWindow::onCfgBlockActivated);
    connect(controller_, &WorkspaceController::analysisFinished,
            this, &MainWindow::onAnalysisFinished);
    connect(controller_, &WorkspaceController::decompileFinished,
            this, &MainWindow::onDecompileFinished);
    connect(controller_, &WorkspaceController::disasmFinished,
            this, &MainWindow::onDisasmFinished);
    connect(controller_, &WorkspaceController::xrefsFinished,
            this, &MainWindow::onXrefsFinished);
    connect(controller_, &WorkspaceController::exportAllProgress,
            this, &MainWindow::onExportAllProgress);
    connect(controller_, &WorkspaceController::exportAllFinished,
            this, &MainWindow::onExportAllFinished);
    connect(controller_, &WorkspaceController::sigMatchFinished,
            this, &MainWindow::onSigMatchFinished);
    connect(controller_, &WorkspaceController::metaMatchFinished,
            this, &MainWindow::onMetaMatchFinished);
    connect(controller_, &WorkspaceController::metaExportFinished,
            this, &MainWindow::onMetaExportFinished);
    connect(controller_, &WorkspaceController::findingsFinished,
            this, &MainWindow::onFindingsFinished);
    connect(controller_, &WorkspaceController::commentChanged,
            this, &MainWindow::onCommentChanged);

    // Versioned windowState: bumping this discards old saved dock layouts
    // (e.g. un-tabified right-column stacks that crushed and overlapped).
    constexpr int kDockLayoutVersion = 2;
    const QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    restoreGeometry(settings.value(QStringLiteral("geometry")).toByteArray());
    restoreState(settings.value(QStringLiteral("windowState")).toByteArray(),
                 kDockLayoutVersion);
    // Keep the entire window (including the status bar and bottom dock) inside
    // the screen's usable area above the OS taskbar, even after DPI changes or
    // restoring geometry from a larger monitor.
    if (QScreen* scr = screen() ? screen() : QGuiApplication::primaryScreen()) {
        const QRect avail = scr->availableGeometry();
        // Reserve ~40 logical px for Windows frame/titlebar decorations before show().
        const int maxW = qMax(640, avail.width() - 16);
        const int maxH = qMax(480, avail.height() - 48);
        const int newW = qMin(width(), maxW);
        const int newH = qMin(height(), maxH);
        if (newW != width() || newH != height()) {
            resize(newW, newH);
        }
        int nx = qBound(avail.left(), x(), avail.right() - newW + 1);
        int ny = qBound(avail.top(), y(), qMax(avail.top(), avail.bottom() - newH - 36));
        if (nx != x() || ny != y()) {
            move(nx, ny);
        }
    }

    // Font zoom restore. baseUiFontSize_ must be captured before
    // applyUiZoom scales the application font for the first time — the
    // QApplication font is otherwise indistinguishable from an
    // already-scaled one. applyCodeZoom needs every text widget in
    // existence, which buildUi() guarantees (all views are constructed
    // up front; nothing creates monospace widgets lazily later).
    baseUiFontSize_ = QApplication::font().pointSizeF();
    codeZoomPercent_ = qBound(
        50, settings.value(QStringLiteral("codeFontZoom"), 100).toInt(), 400);
    uiZoomPercent_ = qBound(
        50, settings.value(QStringLiteral("uiFontZoom"), 100).toInt(), 400);
    if (uiZoomPercent_ != 100) applyUiZoom();
    if (codeZoomPercent_ != 100) applyCodeZoom();
    qApp->installEventFilter(this);
}

MainWindow::~MainWindow() = default;

void MainWindow::buildUi() {
    setWindowTitle(QStringLiteral("re-gui — decompiler workbench"));
    if (QScreen* scr = QGuiApplication::primaryScreen()) {
        const QRect avail = scr->availableGeometry();
        resize(qMin(1280, qMax(640, avail.width() - 16)),
               qMin(800, qMax(480, avail.height() - 48)));
    } else {
        resize(1280, 720);
    }

    // Central decompiler view. Ctrl+click on a call/name token is
    // goto-definition: the view resolves it and asks us to navigate.
    decompileView_ = new DecompileView(this);
    decompileView_->setController(controller_);
    connect(decompileView_, &DecompileView::gotoDefinition,
            this, &MainWindow::onGotoDefinition);
    connect(decompileView_, &DecompileView::gotoDefinitionMissed,
            this, &MainWindow::onGotoDefinitionMissed);
    connect(decompileView_, &DecompileView::findReferences,
            this, &MainWindow::onFindReferences);

    // Central area: the find bar sits in the layout above the view and
    // is hidden until Ctrl+F (DecompileView::showSearchBar). Keeping it
    // in a layout — rather than overlaying the viewport — means the
    // document never hides underneath it.
    auto* central = new QWidget(this);
    auto* centralLayout = new QVBoxLayout(central);
    centralLayout->setContentsMargins(0, 0, 0, 0);
    centralLayout->setSpacing(0);
    centralLayout->addWidget(decompileView_->searchBarWidget());
    centralLayout->addWidget(decompileView_, 1);
    setCentralWidget(central);

    // Function inventory (left).
    functionsDock_ = new FunctionListDock(this);
    addDockWidget(Qt::LeftDockWidgetArea, functionsDock_);

    // Strings inventory (right, top).
    stringsDock_ = new StringsDock(this);
    addDockWidget(Qt::RightDockWidgetArea, stringsDock_);

    // Comments inventory (right, tabbed with Strings): every session-db
    // comment including anchors outside every function extent — the
    // decompile view only renders in-function comments.
    commentsDock_ = new CommentsDock(this);
    addDockWidget(Qt::RightDockWidgetArea, commentsDock_);
    tabifyDockWidget(stringsDock_, commentsDock_);

    // Xrefs panel (right, below strings).
    xrefsDock_ = new XrefsDock(this);
    addDockWidget(Qt::RightDockWidgetArea, xrefsDock_);
    connect(xrefsDock_, &XrefsDock::xrefActivated,
            this, &MainWindow::onXrefActivated);

    // Linear disassembly (bottom) — the view itself is a QTableWidget,
    // so it needs a QDockWidget wrapper to live in a dock area.
    disasmView_ = new LinearDisasmView(this);
    disasmDock_ = new QDockWidget(QStringLiteral("Disassembly"), this);
    disasmDock_->setObjectName(QStringLiteral("DisasmDock"));
    disasmDock_->setWidget(disasmView_);
    addDockWidget(Qt::BottomDockWidgetArea, disasmDock_);

    // Hex dump (bottom, tabbed with disassembly — both are
    // address-driven views of the same bytes).
    hexView_ = new HexView(this);
    hexView_->setController(controller_);
    hexDock_ = new QDockWidget(QStringLiteral("Hex"), this);
    hexDock_->setObjectName(QStringLiteral("HexDock"));
    hexDock_->setWidget(hexView_);
    addDockWidget(Qt::BottomDockWidgetArea, hexDock_);
    tabifyDockWidget(disasmDock_, hexDock_);

    // CFG view (right, tabbed with xrefs — both describe the selected
    // function). Built lazily per activation via buildFunction.
    cfgView_ = new CfgView(this);
    cfgView_->setController(controller_);
    cfgDock_ = new QDockWidget(QStringLiteral("Control Flow"), this);
    cfgDock_->setObjectName(QStringLiteral("CfgDock"));
    cfgDock_->setWidget(cfgView_);
    addDockWidget(Qt::RightDockWidgetArea, cfgDock_);
    tabifyDockWidget(xrefsDock_, cfgDock_);

    // Compare dock (right, tabbed with xrefs/CFG): side-by-side or
    // unified line diff of two decompilations.
    compareView_ = new CompareView(this);
    compareView_->setController(controller_);
    compareDock_ = new QDockWidget(QStringLiteral("Compare"), this);
    compareDock_->setObjectName(QStringLiteral("CompareDock"));
    compareDock_->setWidget(compareView_);
    addDockWidget(Qt::RightDockWidgetArea, compareDock_);
    tabifyDockWidget(cfgDock_, compareDock_);

    // Phase 6 report docks (right column, tabbed with xrefs/CFG):
    // packed-region entropy scan, signature-corpus matching, and the
    // cross-image BSim diff panel.
    entropyDock_ = new EntropyDock(this);
    addDockWidget(Qt::RightDockWidgetArea, entropyDock_);
    connect(entropyDock_, &EntropyDock::regionActivated,
            this, &MainWindow::onEntropyRegionActivated);

    sigDock_ = new SigDock(this);
    addDockWidget(Qt::RightDockWidgetArea, sigDock_);
    connect(sigDock_, &SigDock::corpusMatchRequested,
            this, &MainWindow::onSigCorpusMatchRequested);
    connect(sigDock_, &SigDock::metaMatchRequested,
            this, &MainWindow::onMetaMatchRequested);
    connect(sigDock_, &SigDock::applyMetaRequested,
            this, &MainWindow::onApplyMetaNames);
    connect(sigDock_, &SigDock::matchApplyRequested,
            this, &MainWindow::onMatchApplyRequested);
    connect(sigDock_, &SigDock::matchActivated,
            this, &MainWindow::onSigMatchActivated);

    diffDock_ = new DiffDock(this);
    diffDock_->setPrimaryController(controller_);
    addDockWidget(Qt::RightDockWidgetArea, diffDock_);
    connect(diffDock_, &DiffDock::comparePairRequested,
            this, &MainWindow::onDiffComparePair);
    connect(diffDock_, &DiffDock::statusMessage,
            this, &MainWindow::onDiffStatus);
    tabifyDockWidget(compareDock_, entropyDock_);
    tabifyDockWidget(entropyDock_, sigDock_);
    tabifyDockWidget(sigDock_, diffDock_);

    // Findings dock (right column, tabbed with the report docks):
    // findings that --sarif-in stored in a .reproj database's
    // structured findings table (plus legacy "[sarif:..." comment
    // fallback). Populated on image load when a sibling .reproj is
    // found, or explicitly via View → Load Findings Database….
    findingsDock_ = new FindingsDock(this);
    addDockWidget(Qt::RightDockWidgetArea, findingsDock_);
    tabifyDockWidget(diffDock_, findingsDock_);
    connect(findingsDock_, &FindingsDock::findingActivated,
            this, &MainWindow::onFindingActivated);

    // Project Diff dock (right column, tabbed with the report docks):
    // file-vs-file diff of two .reproj databases — functions matched
    // by entry address, compared on name/signature/extent/comments.
    // Image-independent like the Findings dock; row activation jumps
    // like xref rows when the address exists in the loaded image.
    projectDiffDock_ = new ProjectDiffDock(this);
    projectDiffDock_->setController(controller_);
    addDockWidget(Qt::RightDockWidgetArea, projectDiffDock_);
    connect(projectDiffDock_, &ProjectDiffDock::functionActivated,
            this, &MainWindow::onFunctionActivated);
    connect(projectDiffDock_, &ProjectDiffDock::statusMessage,
            this, &MainWindow::onDiffStatus);
    tabifyDockWidget(findingsDock_, projectDiffDock_);

    // AI Assist dock (Phase 7): LLM chat about the active function's
    // decompilation. Disabled until the user configures a provider in
    // the dock's settings block; sends only happen on explicit Send.
    aiDock_ = new AiAssistDock(this);
    aiDock_->setController(controller_);
    addDockWidget(Qt::RightDockWidgetArea, aiDock_);
    connect(aiDock_, &AiAssistDock::statusMessage, this,
            &MainWindow::onDiffStatus);
    tabifyDockWidget(projectDiffDock_, aiDock_);

    // Collaboration dock (Phase 7): op-log conflict resolution. Owns a
    // worker-thread CollabSession — either a dc::CollabClient
    // connection to a re-server/`re-collab serve`, or an offline
    // .reproj + .reops sidecar. Row activation jumps like xref rows.
    collabDock_ = new CollabDock(this);
    addDockWidget(Qt::RightDockWidgetArea, collabDock_);
    connect(collabDock_, &CollabDock::conflictActivated, this,
            &MainWindow::onXrefActivated);
    connect(collabDock_, &CollabDock::statusMessage, this,
            &MainWindow::onDiffStatus);
    connect(collabDock_, &CollabDock::peersUpdated, this,
            &MainWindow::onPeersUpdated);
    connect(collabDock_, &CollabDock::remoteEdits, this,
            &MainWindow::onCollabRemoteEdits);
    tabifyDockWidget(aiDock_, collabDock_);

    // Embedded interactive scripting console (right column, tabbed
    // with Collab): built-in commands backed by WorkspaceController.
    scriptDock_ = new ScriptDock(this);
    scriptDock_->setController(controller_);
    addDockWidget(Qt::RightDockWidgetArea, scriptDock_);
    connect(scriptDock_, &ScriptDock::statusMessage, this,
            &MainWindow::onDiffStatus);
    tabifyDockWidget(collabDock_, scriptDock_);

    // Clean initial foreground tabs (overridden by valid v2 windowState).
    stringsDock_->raise();
    xrefsDock_->raise();
    disasmDock_->raise();

    // Debug dock (bottom, tabbed with Disassembly/Hex): drives a
    // `riscv-decomp --rpc` child process for live emu/native debugging
    // (step/regs/mem/breakpoints — see DebugDock.hpp for the verb map
    // and honest limits).
    debugDock_ = new DebugDock(this);
    addDockWidget(Qt::BottomDockWidgetArea, debugDock_);
    tabifyDockWidget(hexDock_, debugDock_);
    connect(debugDock_, &DebugDock::statusMessage, this,
            &MainWindow::onDiffStatus);

    // Menu bar.
    QMenu* fileMenu = menuBar()->addMenu(QStringLiteral("&File"));
    QAction* openAct = fileMenu->addAction(QStringLiteral("&Open…"));
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, &MainWindow::onOpenImage);
    fileMenu->addSeparator();
    // Function-metadata DB export — the GUI half of --meta-export:
    // resig masked patterns + session-aware names as dc-funcmeta
    // JSON-lines, importable here or by the CLI's --meta-import.
    QAction* metaExportAct = fileMenu->addAction(
        QStringLiteral("Export Function &Metadata (.dc-funcmeta)…"));
    metaExportAct->setObjectName(QStringLiteral("exportFunctionMetadata"));
    connect(metaExportAct, &QAction::triggered, this,
            &MainWindow::onExportMetaDb);
    QAction* triageJsonAct = fileMenu->addAction(
        QStringLiteral("Export Triage Report (&JSON)…"));
    triageJsonAct->setObjectName(QStringLiteral("exportTriageReportJson"));
    connect(triageJsonAct, &QAction::triggered, this,
            &MainWindow::onExportTriageReportJson);
    QAction* triageHtmlAct = fileMenu->addAction(
        QStringLiteral("Export Triage Report (&HTML)…"));
    triageHtmlAct->setObjectName(QStringLiteral("exportTriageReportHtml"));
    connect(triageHtmlAct, &QAction::triggered, this,
            &MainWindow::onExportTriageReportHtml);
    fileMenu->addSeparator();
    QAction* exitAct = fileMenu->addAction(QStringLiteral("E&xit"));
    exitAct->setShortcut(QKeySequence::Quit);
    connect(exitAct, &QAction::triggered, this, [this] { close(); });

    // Edit menu: session rename of the active function (F2, the
    // IDA/Ghidra convention). The Functions dock's context menu reaches
    // the same slot via renameRequested.
    QMenu* editMenu = menuBar()->addMenu(QStringLiteral("&Edit"));
    QAction* renameAct =
        editMenu->addAction(QStringLiteral("&Rename Function…"));
    renameAct->setShortcut(QKeySequence(Qt::Key_F2));
    connect(renameAct, &QAction::triggered, this,
            &MainWindow::onRenameFunction);
    // Signature override: the session --type equivalent — the new
    // signature flows into decompiled C (unlike renames, it works on
    // every image backend). No default shortcut: F2 stays rename.
    QAction* sigAct =
        editMenu->addAction(QStringLiteral("Set Function &Signature…"));
    sigAct->setObjectName(QStringLiteral("setFunctionSignature"));
    connect(sigAct, &QAction::triggered, this,
            &MainWindow::onSetSignature);
    // Analyst comment at an address (default: the disassembly cursor,
    // else the active function entry). Session-db row + collab op.
    QAction* commentAct =
        editMenu->addAction(QStringLiteral("Add &Comment…"));
    commentAct->setObjectName(QStringLiteral("addComment"));
    connect(commentAct, &QAction::triggered, this,
            &MainWindow::onAddComment);
    // Find bar over the central decompile view (Ctrl+F — the view also
    // catches the shortcut itself when it has focus).
    QAction* findAct =
        editMenu->addAction(QStringLiteral("Find in Decompile &Output…"));
    findAct->setObjectName(QStringLiteral("findInDecompile"));
    findAct->setShortcut(QKeySequence::Find);
    connect(findAct, &QAction::triggered, this, [this] {
        decompileView_->showSearchBar();
    });

    // Decompile menu: session toggles for the per-function pipeline —
    // the same options WorkspaceController::DecompileOptions carries.
    // All default on, matching the CLI's default output. Toggling an
    // action re-applies the option set and re-decompiles the active
    // function (superseded async results drop on delivery).
    QMenu* decompMenu = menuBar()->addMenu(QStringLiteral("&Decompile"));
    const auto addOption =
        [&](const QString& text, const char* key, QAction** slot) {
            QAction* act = decompMenu->addAction(text);
            act->setObjectName(QString::fromLatin1(key));
            act->setCheckable(true);
            act->setChecked(true);
            *slot = act;
            connect(act, &QAction::triggered, this,
                    &MainWindow::onDecompileOptionToggled);
        };
    addOption(QStringLiteral("&Structured output (if/else, loops)"),
              "decompOptStructure", &decompileStructuredAct_);
    addOption(QStringLiteral("&Resolve indirect calls"),
              "decompOptResolveIndirect", &decompileResolveIndirectAct_);
    addOption(QStringLiteral("Fold constant &data loads"),
              "decompOptFoldConstData", &decompileFoldConstDataAct_);
    addOption(QStringLiteral("Recover stack &frames"),
              "decompOptRecoverFrame", &decompileRecoverFrameAct_);
    decompMenu->addSeparator();
    // Batch export: decompile every inventory function (honoring the
    // option toggles above) into one concatenated .c document. Runs on
    // the controller's worker pool with status-bar progress.
    exportAllAct_ =
        decompMenu->addAction(QStringLiteral("Export &All Decompilation…"));
    exportAllAct_->setObjectName(QStringLiteral("exportAllDecompile"));
    connect(exportAllAct_, &QAction::triggered, this,
            &MainWindow::onExportAllDecompile);
    decompMenu->addSeparator();
    QAction* decompResetAct =
        decompMenu->addAction(QStringLiteral("Reset to &Defaults"));
    connect(decompResetAct, &QAction::triggered, this, [this] {
        WorkspaceController::DecompileOptions opt;
        setDecompileOptions(opt);
    });

    // View menu: graph export for the CFG dock's current function.
    QMenu* viewMenu = menuBar()->addMenu(QStringLiteral("&View"));

    // Command Palette (Ctrl+K / Ctrl+P): quick fuzzy jump across
    // functions, strings, docks, and menu actions.
    auto* paletteAct = viewMenu->addAction(QStringLiteral("Command &Palette…"));
    paletteAct->setObjectName(QStringLiteral("commandPalette"));
    paletteAct->setShortcuts({QKeySequence(Qt::CTRL | Qt::Key_K),
                              QKeySequence(Qt::CTRL | Qt::Key_P)});
    connect(paletteAct, &QAction::triggered, this,
            &MainWindow::showCommandPalette);
    viewMenu->addSeparator();

    // Font zoom controls. Two independent zoom levels: the code/text
    // views (monospace) on Ctrl+=/Ctrl+-/Ctrl+0 — also Ctrl+wheel over
    // any fixed-pitch widget — and the application UI font on the
    // Ctrl+Alt+ variants. Levels persist across sessions.
    auto* zoomInAct = viewMenu->addAction(QStringLiteral("Zoom &In (Text Views)"));
    zoomInAct->setShortcuts({QKeySequence::ZoomIn,
                             QKeySequence(Qt::CTRL | Qt::Key_Equal)});
    connect(zoomInAct, &QAction::triggered, this, [this] { adjustCodeZoom(1); });
    auto* zoomOutAct = viewMenu->addAction(QStringLiteral("Zoom &Out (Text Views)"));
    zoomOutAct->setShortcuts({QKeySequence::ZoomOut,
                              QKeySequence(Qt::CTRL | Qt::Key_Minus)});
    connect(zoomOutAct, &QAction::triggered, this, [this] { adjustCodeZoom(-1); });
    auto* zoomResetAct = viewMenu->addAction(QStringLiteral("&Reset Text Zoom"));
    zoomResetAct->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_0));
    connect(zoomResetAct, &QAction::triggered, this, [this] { resetCodeZoom(); });
    auto* uiZoomInAct = viewMenu->addAction(QStringLiteral("Zoom In (&UI Font)"));
    uiZoomInAct->setShortcut(QKeySequence(Qt::CTRL | Qt::ALT | Qt::Key_Equal));
    connect(uiZoomInAct, &QAction::triggered, this, [this] { adjustUiZoom(1); });
    auto* uiZoomOutAct = viewMenu->addAction(QStringLiteral("Zoom Out (U&I Font)"));
    uiZoomOutAct->setShortcut(QKeySequence(Qt::CTRL | Qt::ALT | Qt::Key_Minus));
    connect(uiZoomOutAct, &QAction::triggered, this, [this] { adjustUiZoom(-1); });
    auto* uiZoomResetAct = viewMenu->addAction(QStringLiteral("Reset U&I Zoom"));
    uiZoomResetAct->setShortcut(QKeySequence(Qt::CTRL | Qt::ALT | Qt::Key_0));
    connect(uiZoomResetAct, &QAction::triggered, this, [this] { resetUiZoom(); });
    auto* resetLayoutAct = viewMenu->addAction(QStringLiteral("Reset &Layout"));
    connect(resetLayoutAct, &QAction::triggered, this,
            [this] { resetDockLayout(); });
    viewMenu->addSeparator();

    QAction* exportCfgAct =
        viewMenu->addAction(QStringLiteral("Export &CFG…"));
    connect(exportCfgAct, &QAction::triggered, this,
            &MainWindow::onExportCfg);
    QAction* compareAct =
        viewMenu->addAction(QStringLiteral("&Compare Function…"));
    // Ctrl+Shift+C: plain Ctrl+C stays copy-to-clipboard in the editors.
    compareAct->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_C));
    connect(compareAct, &QAction::triggered, this,
            &MainWindow::onCompareFunction);
    QAction* vmInspectAct = viewMenu->addAction(
        QStringLiteral("Inspect &VM / Bytecode…"));
    vmInspectAct->setObjectName(QStringLiteral("inspectVmBytecode"));
    connect(vmInspectAct, &QAction::triggered, this,
            &MainWindow::onInspectVmBytecode);
    QAction* fnSummaryAct = viewMenu->addAction(
        QStringLiteral("&Function Inventory Summary…"));
    fnSummaryAct->setObjectName(QStringLiteral("showFunctionSummary"));
    connect(fnSummaryAct, &QAction::triggered, this,
            &MainWindow::onShowFunctionSummary);
    viewMenu->addSeparator();
    // Findings come from a .reproj database (CLI --sarif-in target);
    // there is no fixed naming convention, so the user picks the file.
    QAction* findingsAct = viewMenu->addAction(
        QStringLiteral("Load Findings Database (.reproj)…"));
    findingsAct->setObjectName(QStringLiteral("loadFindingsDatabase"));
    connect(findingsAct, &QAction::triggered, this,
            &MainWindow::onLoadFindingsDatabase);
    // .reproj files carry no history, so the project diff is always
    // between two project files — the dock owns the pickers.
    QAction* projDiffAct = viewMenu->addAction(
        QStringLiteral("Compare Project Files (.reproj)…"));
    projDiffAct->setObjectName(QStringLiteral("compareProjects"));
    connect(projDiffAct, &QAction::triggered, this, [this] {
        projectDiffDock_->show();
        projectDiffDock_->raise();
    });
    viewMenu->addSeparator();
    // Collaboration session/conflict dock (Phase 7).
    QAction* collabAct =
        viewMenu->addAction(QStringLiteral("Collaboration Session…"));
    collabAct->setObjectName(QStringLiteral("collaborationSession"));
    connect(collabAct, &QAction::triggered, this, [this] {
        collabDock_->show();
        collabDock_->raise();
    });

    QMenu* helpMenu = menuBar()->addMenu(QStringLiteral("&Help"));
    QAction* archPdfAct =
        helpMenu->addAction(QStringLiteral("Supported &Architectures (PDF)…"));
    archPdfAct->setObjectName(QStringLiteral("openArchitecturesPdf"));
    connect(archPdfAct, &QAction::triggered, this,
            &MainWindow::onOpenArchitecturesPdf);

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
    hexView_->clearView();
    cfgView_->clearGraph();
    compareView_->clearComparison();
    populateFunctionList();
    lastXrefAddr_ = 0;
    xrefsDock_->setNote(QStringLiteral("auto-analysis running…"));

    // Strings dock.
    QList<QPair<dc::Addr, QString>> strs = controller_->strings();
    stringsDock_->setEntries(strs);
    refreshComments();

    // Phase 6 report docks: entropy scan is a synchronous byte pass
    // (fast even on large images); signature/diff panels clear until
    // the user supplies a corpus/compare image.
    entropyDock_->setRegions(controller_->entropyRegions());
    sigDock_->clearRows();
    diffDock_->clearResults();

    // Findings dock: --sarif-in writes structured rows into a .reproj
    // database's findings table (plus legacy "[sarif:..." display
    // comments), which is a separate file from the image. Probe the
    // two conventional sibling names ("<image>.reproj" then
    // "<base>.reproj"); View → Load Findings Database… covers any
    // other location. No file watching — re-run after re-import.
    findingsDbPath_.clear();
    const QString imgPath = controller_->imagePath();
    const QString baseReproj =
        QFileInfo(imgPath).absoluteDir().filePath(
            QFileInfo(imgPath).completeBaseName() +
            QStringLiteral(".reproj"));
    for (const QString& cand :
         {imgPath + QStringLiteral(".reproj"), baseReproj}) {
        if (QFileInfo::exists(cand)) {
            findingsDbPath_ = cand;
            break;
        }
    }
    if (!findingsDbPath_.isEmpty()) {
        findingsDock_->setNote(QStringLiteral(
            "scanning %1 for findings…")
            .arg(QFileInfo(findingsDbPath_).fileName()));
        controller_->requestFindings(findingsDbPath_);
    } else {
        findingsDock_->clearFindings();
        findingsDock_->setNote(QStringLiteral(
            "no sibling .reproj found — View → Load Findings "
            "Database…"));
    }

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

void MainWindow::refreshComments() {
    // The session comment db only becomes readable once analysis has
    // populated it (analysisReady_); before that — and with no image —
    // the dock shows empty.
    QList<CommentsDock::Entry> entries;
    if (controller_->hasImage() && controller_->analysisReady()) {
        const auto rows = controller_->allComments(1000000);
        entries.reserve(rows.size());
        for (const auto& c : rows)
            entries.push_back({c.addr, c.kind, c.text});
    }
    commentsDock_->setEntries(entries);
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
    activeAddr_ = addr;
    followPendingCursor_ = 0;  // any pending follow select is stale
    cursorAddr_ = 0;  // cleared; the disasm listing re-arms it
    if (aiDock_) aiDock_->setCurrentFunction(addr);

    // Ephemeral collab presence (proto >= 1): tell peers which
    // function this analyst is viewing. Fire-and-forget — a no-op
    // when the Collaboration dock has no server session.
    broadcastPresence(/*immediate=*/true);

    // All heavyweight queries run on the controller's worker pool;
    // results land in the *Finished slots which drop stale addrs.
    // Disassembly first (clears the previous listing), then the async
    // decompile/xref/CFG requests.
    disasmView_->clearLines();
    decompileView_->clearDocument();
    controller_->requestDisasmFunction(addr);

    // Address-driven side views: hex follows the function entry, CFG
    // rebuilds from buildFunction (raw lifted blocks, no IR passes).
    hexView_->followAddress(addr);
    cfgView_->setFunction(addr);

    controller_->requestDecompile(addr);
    refreshXrefs(addr);
}

void MainWindow::onDecompileFinished(
    dc::Addr addr, const std::optional<dc::EmitDocument>& doc,
    const QString& error) {
    if (addr != activeAddr_) return;  // stale: newer activation won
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

void MainWindow::onDisasmFinished(
    dc::Addr addr,
    const QVector<WorkspaceController::DisasmLine>& lines) {
    if (addr != activeAddr_) return;
    disasmView_->setLines(lines);
    // Follow-peer: a pending cursor lands once its function's listing
    // arrives (requestDisasmFunction is async). One-shot — cleared
    // whether or not the address matched a row.
    if (followPendingCursor_ != 0) {
        const dc::Addr want = followPendingCursor_;
        followPendingCursor_ = 0;
        disasmView_->selectAddress(want);
    }
}

void MainWindow::refreshXrefs(dc::Addr addr) {
    lastXrefAddr_ = addr;
    xrefsDock_->setNote(QStringLiteral("loading xrefs…"));
    controller_->requestXrefs(addr);
}

void MainWindow::onXrefsFinished(
    dc::Addr addr, const QList<WorkspaceController::XrefRow>& rows) {
    if (addr != lastXrefAddr_) return;  // stale
    if (rows.isEmpty() && controller_->analysisRunning()) {
        // Callees need the lifted IR; when even that fails (non-function
        // address) the panel still shows the analysis status.
        xrefsDock_->setNote(QStringLiteral("auto-analysis running…"));
    } else if (rows.isEmpty() && !controller_->analysisReady()) {
        xrefsDock_->setNote(QStringLiteral("no xrefs (analysis pending)"));
    } else {
        xrefsDock_->setRows(rows);
    }
}

void MainWindow::onDisasmCursorChanged(dc::Addr addr) {
    cursorAddr_ = addr;
    broadcastPresence(/*immediate=*/false);
}

void MainWindow::onHexCursorChanged(dc::Addr addr) {
    hexCursorAddr_ = addr;
    broadcastPresence(/*immediate=*/false);
}

QString MainWindow::presenceJson() const {
    QJsonObject state;
    state[QStringLiteral("view")] = QStringLiteral("decompile");
    if (activeAddr_ != 0 && controller_->hasImage()) {
        const dc::Addr entry = controller_->functionEntryFor(activeAddr_);
        QString fname;
        for (const auto& f : controller_->functions()) {
            if (f.addr == entry) {
                fname = f.name;
                break;
            }
        }
        if (fname.isEmpty())
            fname = QStringLiteral("0x%1").arg(entry, 0, 16);
        state[QStringLiteral("func")] = fname;
        state[QStringLiteral("addr")] =
            QStringLiteral("0x%1").arg(entry, 0, 16);
    }
    // "cursor" = address of the disassembly row under the cursor —
    // the CollabDock peers list renders it verbatim (see its
    // well-known key table). Omitted when no row is selected.
    if (cursorAddr_ != 0)
        state[QStringLiteral("cursor")] =
            QStringLiteral("0x%1").arg(cursorAddr_, 0, 16);
    // "hex" = row under the cursor in the Hex dock (distinct key so it
    // doesn't masquerade as the disassembly cursor). CollabDock
    // renders it via its well-known key table.
    if (hexCursorAddr_ != 0)
        state[QStringLiteral("hex")] =
            QStringLiteral("0x%1").arg(hexCursorAddr_, 0, 16);
    return QString::fromUtf8(
        QJsonDocument(state).toJson(QJsonDocument::Compact));
}

void MainWindow::broadcastPresence(bool immediate) {
    if (!collabDock_ || !controller_->hasImage()) return;
    const QString json = presenceJson();
    if (json == lastPresenceJson_) {
        presenceTrailing_ = false;
        return;
    }
    // Cursor moves fire per selected row; coalesce bursts into at
    // most one frame per 500 ms with a trailing-edge send carrying
    // the latest state. Function activation (immediate) skips this.
    if (!immediate && presenceClock_.isValid() &&
        presenceClock_.elapsed() < 500) {
        if (!presenceTrailing_) {
            presenceTrailing_ = true;
            QTimer::singleShot(500 - presenceClock_.elapsed(), this,
                               [this] {
                                   presenceTrailing_ = false;
                                   broadcastPresence(
                                       /*immediate=*/true);
                               });
        }
        return;
    }
    lastPresenceJson_ = json;
    presenceClock_.start();
    collabDock_->setLocalPresence(json);
}

namespace {

// Parses a presence address string ("0x…" hex, as presenceJson() and
// the CollabDock peers list emit) into an Addr. Returns 0 on anything
// else — presence state is opaque, so be liberal in what we accept
// but never trust it blindly.
dc::Addr presenceAddr(const QJsonValue& v) {
    if (!v.isString()) return 0;
    QString s = v.toString().trimmed();
    if (s.startsWith(QLatin1String("0x")) ||
        s.startsWith(QLatin1String("0X")))
        s = s.mid(2);
    if (s.isEmpty()) return 0;
    bool ok = false;
    const qulonglong a = s.toULongLong(&ok, 16);
    return ok ? static_cast<dc::Addr>(a) : 0;
}

}  // namespace

void MainWindow::onPeersUpdated(
    const QList<CollabSession::PeerRow>& peers) {
    if (!collabDock_ || !controller_->hasImage()) return;
    const QString target = collabDock_->followPeer();
    if (target.isEmpty()) return;
    for (const auto& p : peers) {
        if (p.author == target) {
            onFollowPeerState(p.stateJson);
            return;
        }
    }
    // The followed peer left the roster (disconnect). peersUpdated
    // only fires on roster change, so this status is one-shot.
    statusBar()->showMessage(
        QStringLiteral("Follow: peer '%1' left the session")
            .arg(target),
        5000);
}

void MainWindow::onFollowPeerState(const QString& stateJson) {
    if (!controller_->hasImage() || stateJson.isEmpty()) return;
    QJsonParseError perr;
    const QJsonDocument doc =
        QJsonDocument::fromJson(stateJson.toUtf8(), &perr);
    if (perr.error || !doc.isObject()) return;
    const QJsonObject state = doc.object();

    const dc::Addr cursor = presenceAddr(state.value("cursor"));
    const dc::Addr funcAddr = presenceAddr(state.value("addr"));
    const dc::Addr hexAddr = presenceAddr(state.value("hex"));

    // Resolve which function the peer is in: prefer their disasm
    // cursor (interior addresses normalize to the entry), then the
    // reported function entry itself.
    dc::Addr entry = cursor != 0 ? controller_->functionEntryFor(cursor)
                                 : 0;
    dc::Addr cursorInFunc = 0;
    if (entry != 0 && cursor != 0 &&
        controller_->functionEntryFor(cursor) == entry) {
        cursorInFunc = cursor;
    }
    if (entry == 0 && funcAddr != 0)
        entry = controller_->functionEntryFor(funcAddr);
    if (entry == 0) {
        // Peer reports an address we can't map to a function (data
        // view, different image, or analysis pending) — fall back to
        // the hex view when they gave us a hex cursor.
        if (hexAddr != 0) hexView_->followAddress(hexAddr);
        return;
    }

    const dc::Addr activeEntry =
        controller_->functionEntryFor(activeAddr_);
    if (entry != activeEntry) {
        // Jump functions first; the cursor select is armed for when
        // the async disasm listing lands (onDisasmFinished).
        onFunctionActivated(entry);
        followPendingCursor_ = cursorInFunc;
        statusBar()->showMessage(
            QStringLiteral("Following peer -> 0x%1")
                .arg(entry, 0, 16),
            3000);
        return;
    }

    // Same function: scroll the disasm listing to the peer's row.
    // selectAddress emits addressChanged, which updates our own
    // presence cursor + the hex view — the same path a user click
    // takes, so no special casing is needed.
    if (cursorInFunc != 0 &&
        !disasmView_->selectAddress(cursorInFunc)) {
        // Listing may still be loading; retry on next disasmFinished.
        followPendingCursor_ = cursorInFunc;
    } else if (cursorInFunc == 0 && hexAddr != 0) {
        hexView_->followAddress(hexAddr);
    }
}

void MainWindow::onXrefActivated(dc::Addr addr) {
    // Jump to the edge's far end: decompile + disassemble the function
    // containing it (functionAt resolves interior addresses).
    onFunctionActivated(addr);
}

void MainWindow::onGotoDefinition(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;
    // Normalize to the function entry (call tokens can carry interior
    // or already-entry addresses; functionEntryFor also rejects
    // non-executable provenance).
    const dc::Addr entry = controller_->functionEntryFor(addr);
    if (entry == 0) {
        statusBar()->showMessage(
            QStringLiteral("Goto-definition: 0x%1 is not a function")
                .arg(addr, 0, 16),
            5000);
        return;
    }
    if (entry == controller_->functionEntryFor(activeAddr_)) {
        // Ctrl+click on the signature's own name (or a self-call):
        // already showing it — don't burn a full re-query cycle.
        statusBar()->showMessage(
            QStringLiteral("Goto-definition: already viewing 0x%1")
                .arg(entry, 0, 16),
            3000);
        return;
    }
    statusBar()->showMessage(
        QStringLiteral("Goto-definition -> 0x%1").arg(entry, 0, 16),
        3000);
    onFunctionActivated(entry);
}

void MainWindow::onGotoDefinitionMissed(const QString& name) {
    statusBar()->showMessage(
        QStringLiteral("Goto-definition: no function named '%1'")
            .arg(name),
        5000);
}

void MainWindow::onFindReferences(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;
    const dc::Addr entry = controller_->functionEntryFor(addr);
    if (entry == 0) {
        statusBar()->showMessage(
            QStringLiteral("Find references: 0x%1 is not a function")
                .arg(addr, 0, 16),
            5000);
        return;
    }
    // Same refresh path as function activation's xref query; raising
    // the dock makes the result visible even when tabified away.
    refreshXrefs(entry);
    xrefsDock_->show();
    xrefsDock_->raise();
    statusBar()->showMessage(
        QStringLiteral("References to 0x%1").arg(entry, 0, 16),
        5000);
}

void MainWindow::onCfgBlockActivated(dc::Addr start, dc::Addr end) {
    if (!controller_->hasImage() || start == 0) return;
    // Show just this block's extent in the disassembly dock — a block
    // is not a function, so no decompile/xref refresh here.
    const dc::Addr blockEnd = end != 0 ? end : start + 0x100;
    disasmView_->setLines(
        controller_->disassembleRange(start, blockEnd, 512));
    hexView_->followAddress(start);
    statusBar()->showMessage(
        QStringLiteral("Block 0x%1 – 0x%2")
            .arg(start, 0, 16)
            .arg(blockEnd, 0, 16),
        4000);
}

void MainWindow::onStringActivated(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;
    // Strings live in data sections — there is no function extent to
    // decode, so show a bounded linear-decode window starting at the
    // string address (mostly .byte lines for ASCII data, which at least
    // exposes the raw bytes in the hex column).
    disasmView_->setLines(
        controller_->disassembleRange(addr, addr + 0x800, 256));
    hexView_->followAddress(addr);
    statusBar()->showMessage(
        QStringLiteral("String at 0x%1 — linear decode window")
            .arg(addr, 0, 16),
        5000);
}

void MainWindow::onRenameFunction() { onRenameFunctionAt(activeAddr_); }

void MainWindow::onRenameFunctionAt(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;

    // Prefill with the current display name when `addr` is a listed
    // function entry (interior addresses just show the address).
    QString current = QStringLiteral("sub_0x%1").arg(addr, 0, 16);
    for (const auto& f : controller_->functions()) {
        if (f.addr == addr) {
            current = f.name;
            break;
        }
    }

    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("Rename Function"),
        QStringLiteral("New name for function at 0x%1:")
            .arg(addr, 0, 16),
        QLineEdit::Normal, current, &ok);
    if (!ok) return;
    renameFunctionAt(addr, name);
}

bool MainWindow::renameFunctionAt(dc::Addr addr, const QString& name) {
    if (!controller_->hasImage() || addr == 0) return false;
    QString error;
    if (!controller_->renameFunction(addr, name, &error)) {
        statusBar()->showMessage(
            QStringLiteral("Rename failed: %1").arg(error), 8000);
        return false;
    }
    refreshRenameViews(addr);
    // Op streaming (collab): broadcast the rename through the active
    // Collab session so it merges into the shared .reops op log —
    // server mode pushes it to peers, file mode records it into the
    // sidecar. No-op when no session is open.
    if (collabDock_) {
        const dc::Addr entry = controller_->functionEntryFor(addr);
        collabDock_->submitRenameFunction(
            entry != 0 ? entry : addr, name.trimmed());
    }
    statusBar()->showMessage(
        QStringLiteral("Renamed function at 0x%1 -> %2")
            .arg(addr, 0, 16)
            .arg(name.trimmed()),
        5000);
    return true;
}

void MainWindow::refreshRenameViews(dc::Addr addr) {
    // Refresh everything derived from symbol names: the inventory
    // always; the side views only when the renamed function is the one
    // they are showing (queries re-issue under activeAddr_ so the
    // stale-address guards accept the fresh results — renaming a
    // different function must not supersede the active decompile).
    populateFunctionList();
    const dc::Addr renamedEntry = controller_->functionEntryFor(addr);
    const dc::Addr activeEntry = controller_->functionEntryFor(activeAddr_);
    if (renamedEntry != 0 && renamedEntry == activeEntry) {
        controller_->requestDisasmFunction(activeAddr_);
        controller_->requestDecompile(activeAddr_);
        cfgView_->setFunction(activeAddr_);
        refreshXrefs(activeAddr_);
    }
}

void MainWindow::streamCollabEdit(int kind, quint64 addr,
                                  const QString& a, const QString& b) {
    if (!collabDock_) return;
    switch (kind) {
        case 0:  // rename — a = new name
            collabDock_->submitRenameFunction(
                static_cast<dc::Addr>(addr), a);
            break;
        case 1:  // setType — a = signature spec
            collabDock_->submitSetType(static_cast<dc::Addr>(addr), a);
            break;
        case 2:  // comment — a = kind, b = text
            collabDock_->submitComment(static_cast<dc::Addr>(addr), a, b);
            break;
        default:
            break;
    }
}

void MainWindow::onSetSignature() { onSetSignatureAt(activeAddr_); }

void MainWindow::onSetSignatureAt(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) {
        statusBar()->showMessage(
            QStringLiteral("Set signature needs a loaded image"), 5000);
        return;
    }
    const dc::Addr entry = controller_->functionEntryFor(addr);
    if (entry == 0) {
        statusBar()->showMessage(
            QStringLiteral("Set signature: 0x%1 is not a function")
                .arg(addr, 0, 16),
            5000);
        return;
    }
    bool ok = false;
    const QString spec = QInputDialog::getText(
        this, QStringLiteral("Set Function Signature"),
        QStringLiteral("Signature for function at 0x%1\n"
                       "(void | TYPE | TYPE(param, …) | void(…); "
                       "empty or 'auto' clears):")
            .arg(entry, 0, 16),
        QLineEdit::Normal, controller_->signatureOverrideFor(entry),
        &ok);
    if (!ok) return;
    setSignatureAt(entry, spec);
}

bool MainWindow::setSignatureAt(dc::Addr addr, const QString& spec) {
    if (!controller_->hasImage() || addr == 0) return false;
    QString error;
    if (!controller_->setSignatureOverride(addr, spec, &error)) {
        statusBar()->showMessage(
            QStringLiteral("Signature rejected: %1").arg(error), 8000);
        return false;
    }
    const dc::Addr entry = controller_->functionEntryFor(addr);
    const QString s = spec.trimmed();
    const bool cleared =
        s.isEmpty() ||
        s.compare(QLatin1String("auto"), Qt::CaseInsensitive) == 0;

    // Op streaming (collab): broadcast the override through the active
    // session — same channel as renames. Clears stream as
    // OpKind::ClearType (the delete-type verb); submitSetType maps the
    // empty/`auto` spelling onto it.
    if (collabDock_)
        collabDock_->submitSetType(entry != 0 ? entry : addr, s);

    // Refresh the views that embed decompiled text. Only the central
    // view and a populated compare pair show signatures — disassembly,
    // hex, CFG and xrefs are unaffected (same scope as the Decompile
    // options refresh). Re-issue under activeAddr_ so the stale-address
    // guards accept the fresh result.
    refreshSignatureViews(entry);
    statusBar()->showMessage(
        cleared
            ? QStringLiteral("Signature override cleared for 0x%1")
                  .arg(entry, 0, 16)
            : QStringLiteral("Signature set for 0x%1: %2")
                  .arg(entry, 0, 16)
                  .arg(s),
        5000);
    return true;
}

void MainWindow::onAddComment() {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Add comment needs a loaded image"), 5000);
        return;
    }
    // Anchor at the disassembly cursor when one is selected (eol
    // comments want instruction granularity), else the active function.
    const dc::Addr addr =
        cursorAddr_ != 0 ? cursorAddr_ : activeAddr_;
    if (addr == 0) {
        statusBar()->showMessage(
            QStringLiteral("Add comment: no address selected"), 5000);
        return;
    }
    bool ok = false;
    const QString kind = QInputDialog::getItem(
        this, QStringLiteral("Add Comment"),
        QStringLiteral("Comment kind at 0x%1:").arg(addr, 0, 16),
        {QStringLiteral("eol"), QStringLiteral("pre"),
         QStringLiteral("post"), QStringLiteral("repeatable"),
         QStringLiteral("function")},
        0, false, &ok);
    if (!ok) return;
    const QString text = QInputDialog::getText(
        this, QStringLiteral("Add Comment"),
        QStringLiteral("Comment at 0x%1 [%2]:")
            .arg(addr, 0, 16)
            .arg(kind),
        QLineEdit::Normal, QString(), &ok);
    if (!ok || text.trimmed().isEmpty()) return;
    addCommentAt(addr, kind, text);
}

bool MainWindow::addCommentAt(dc::Addr addr, const QString& kind,
                              const QString& text) {
    if (!controller_->hasImage() || addr == 0) {
        statusBar()->showMessage(
            QStringLiteral("Add comment needs a loaded image"), 5000);
        return false;
    }
    QString error;
    // setCommentAt (upsert by (addr, kind)) rather than addComment:
    // re-adding the same kind at the same address edits in place
    // instead of stacking duplicate rows — and it is the same write
    // the collab Comment op applies, so local adds and remote replay
    // converge identically.
    if (!controller_->setCommentAt(addr, kind, text, &error)) {
        statusBar()->showMessage(
            QStringLiteral("Comment rejected: %1").arg(error), 8000);
        return false;
    }
    // View refresh rides the commentChanged signal — the same path
    // remote collab comment ops and GuiBridge add_comment take (see
    // onCommentChanged), so every writer refreshes identically.
    // Op streaming (collab): broadcast through the active session —
    // server mode pushes to peers, file mode records into the .reops
    // sidecar. No-op when no session is open.
    if (collabDock_) {
        QString k = kind.trimmed().toLower();
        if (k.isEmpty()) k = QStringLiteral("eol");
        collabDock_->submitComment(addr, k, text);
    }
    statusBar()->showMessage(
        QStringLiteral("Comment [%1] at 0x%2")
            .arg(kind.trimmed().isEmpty()
                     ? QStringLiteral("eol")
                     : kind.trimmed())
            .arg(addr, 0, 16),
        5000);
    return true;
}

void MainWindow::onCommentChanged(dc::Addr addr) {
    // Comment layer refresh: comments render inside the decompiled
    // document of the function whose extent contains their anchor, so
    // only the displayed function's document needs re-issuing. The
    // async result is dropped by the stale-address guard if the user
    // navigated away while it ran.
    if (controller_->hasImage() && activeAddr_ != 0 && addr != 0) {
        const dc::Addr activeEntry =
            controller_->functionEntryFor(activeAddr_);
        if (activeEntry != 0 &&
            controller_->functionEntryFor(addr) == activeEntry) {
            controller_->requestDecompile(activeAddr_);
        }
    }
    // The Comments dock lists every session-db row — including anchors
    // outside every function extent — so it refreshes on every comment
    // write, not just in-function ones.
    refreshComments();
}

void MainWindow::onCommentActivated(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;
    // Same split as finding activation: anchors inside a function get
    // the full decompile path (with the disasm cursor parked on the
    // comment row); out-of-function anchors get a bounded decode
    // window + hex follow since there is no extent to decompile.
    const dc::Addr entry = controller_->functionEntryFor(addr);
    if (entry != 0) {
        onFunctionActivated(entry);
        // Arm the disasm cursor select for when the async listing
        // lands (onFunctionActivated clears the pending slot itself —
        // set it after, same ordering as follow-peer).
        followPendingCursor_ = addr;
    } else {
        disasmView_->setLines(
            controller_->disassembleRange(addr, addr + 0x400, 128));
        hexView_->followAddress(addr);
        statusBar()->showMessage(
            QStringLiteral("Comment at 0x%1 (not a function)")
                .arg(addr, 0, 16),
            5000);
    }
}

void MainWindow::refreshSignatureViews(dc::Addr entry) {
    decompileView_->clearDocument();
    const dc::Addr activeEntry = controller_->functionEntryFor(activeAddr_);
    if (entry != 0 && entry == activeEntry && activeAddr_ != 0)
        controller_->requestDecompile(activeAddr_);
    if (compareView_ && compareView_->hasComparison()) {
        compareView_->compare(compareView_->addrA(),
                              compareView_->addrB());
    }
}

void MainWindow::onCollabRemoteEdits(
    const QList<CollabSession::RemoteEdit>& edits) {
    if (!controller_->hasImage() || edits.isEmpty()) return;
    int applied = 0;
    int skipped = 0;
    bool bytesPatched = false;
    bool xrefsChanged = false;
    bool funcStructChanged = false;
    // Applied patch ranges, for deciding whether the hex window shows
    // stale bytes (it only reloads when the cursor sits inside one).
    QVector<QPair<dc::Addr, dc::Addr>> patchedRanges;
    for (const auto& e : edits) {
        const dc::Addr addr = static_cast<dc::Addr>(e.addr);
        QString err;
        switch (static_cast<dc::OpKind>(e.kind)) {
            case dc::OpKind::RenameFunction: {
                if (!controller_->renameFunction(addr, e.text, &err)) {
                    ++skipped;
                    break;
                }
                refreshRenameViews(addr);
                ++applied;
                break;
            }
            case dc::OpKind::SetType:
            case dc::OpKind::ClearType: {
                // Name-keyed ops resolve through the inventory; the
                // address-keyed ones go straight to the override map
                // (setSignatureOverride resolves interior addresses).
                // ClearType carries an empty `text`, which is exactly
                // the override map's clear spelling.
                dc::Addr target = addr;
                if (!e.target.isEmpty()) {
                    target = controller_->functionEntryForName(e.target);
                    if (target == 0) {
                        ++skipped;
                        break;
                    }
                }
                if (!controller_->setSignatureOverride(target, e.text,
                                                       &err)) {
                    ++skipped;
                    break;
                }
                refreshSignatureViews(
                    controller_->functionEntryFor(target));
                ++applied;
                break;
            }
            case dc::OpKind::Comment: {
                // RemoteEdit.commentKind is the dc::kComment* value;
                // setCommentAt takes the display-kind name.
                QString kindName;
                switch (e.commentKind) {
                    case dc::kCommentPre: kindName = QStringLiteral("pre"); break;
                    case dc::kCommentPost: kindName = QStringLiteral("post"); break;
                    case dc::kCommentEol: kindName = QStringLiteral("eol"); break;
                    case dc::kCommentRepeatable: kindName = QStringLiteral("repeatable"); break;
                    case dc::kCommentFunctionHeader: kindName = QStringLiteral("function"); break;
                    default: ++skipped; break;
                }
                if (kindName.isEmpty()) break;
                if (!controller_->setCommentAt(addr, kindName, e.text,
                                               &err)) {
                    ++skipped;
                    break;
                }
                ++applied;
                break;
            }
            case dc::OpKind::PatchBytes: {
                // Session byte-patch overlay: disassembly, hex, decompile
                // and CFG all read through the patch-aware ProgramView
                // decorator, so every view agrees on the patched bytes.
                if (e.bytes.isEmpty() ||
                    !controller_->applyBytePatch(addr, e.bytes, &err)) {
                    ++skipped;
                    break;
                }
                patchedRanges.append(
                    {addr, addr + static_cast<dc::Addr>(e.bytes.size())});
                bytesPatched = true;
                ++applied;
                break;
            }
            case dc::OpKind::AddXref:
            case dc::OpKind::RemoveXref: {
                if (!controller_->applyXref(
                        static_cast<dc::Addr>(e.from),
                        static_cast<dc::Addr>(e.to), e.xrefKind,
                        e.kind ==
                            static_cast<int>(dc::OpKind::AddXref),
                        &err)) {
                    ++skipped;
                    break;
                }
                xrefsChanged = true;
                ++applied;
                break;
            }
            case dc::OpKind::CreateFunction: {
                if (!controller_->applyFunctionCreate(addr, &err)) {
                    ++skipped;
                    break;
                }
                funcStructChanged = true;
                ++applied;
                break;
            }
            case dc::OpKind::SetFunctionEnd: {
                if (!controller_->applyFunctionEnd(
                        addr, static_cast<dc::Addr>(e.end), &err)) {
                    ++skipped;
                    break;
                }
                funcStructChanged = true;
                ++applied;
                break;
            }
            case dc::OpKind::MakeCode:
            case dc::OpKind::MakeData:
            case dc::OpKind::Undefine: {
                // Item-claim ops land in the session analysis db and
                // steer re-analysis (applyItemClaim); the byte-driven
                // views do not restyle, so no per-kind view refresh —
                // the scheduled re-analysis's analysisFinished covers
                // xref/comment/decompile convergence.
                if (!controller_->applyItemClaim(
                        addr, e.len, static_cast<int>(e.kind), e.typeId,
                        e.count, &err)) {
                    ++skipped;
                    break;
                }
                ++applied;
                break;
            }
            default:
                break;  // unknown/future kinds stay log-only
        }
    }

    // View refreshes for the structural kinds (the text kinds refresh
    // themselves through commentChanged/functionRenamed signals).
    if (bytesPatched) {
        // Re-decode AND re-lift the active function through the patch-
        // aware view — decompile/CFG read the same patched bytes disasm
        // does now, so a patched jump target re-structures correctly.
        // Other functions' views are not cached anywhere: navigating
        // to them issues fresh queries against patchedView_.
        if (activeAddr_ != 0) {
            controller_->requestDisasmFunction(activeAddr_);
            controller_->requestDecompile(activeAddr_);
            cfgView_->setFunction(activeAddr_);
        }
        // The xrefs panel may be showing a different function than the
        // active one (Find References sets lastXrefAddr_ independently)
        // — refresh it too. Callee rows update immediately (live IR);
        // caller rows stay stale only until the patch-triggered
        // re-analysis swaps in the fresh db (analysisFinished then
        // re-issues this same refresh).
        if (lastXrefAddr_ != 0) refreshXrefs(lastXrefAddr_);
        // A populated compare pair embeds two decompilations — re-issue
        // it (async, supersede-on-new-request). Cross-image pairs have
        // addrA_/addrB_ == 0 and hasComparison()==false, and the patch
        // only affects THIS controller's image anyway.
        if (compareView_ && compareView_->hasComparison()) {
            compareView_->compare(compareView_->addrA(),
                                  compareView_->addrB());
        }
        // Entropy regions were scanned once at image load over pristine
        // bytes — rescan (synchronous byte pass, cheap per the dock's
        // own docs). Strings keep pristine text by design: the
        // PatchedProgramView decorator deliberately does not patch
        // stringAt()/strings() (documented limit).
        entropyDock_->setRegions(controller_->entropyRegions());
        // Reload the hex window when the FETCHED BUFFER intersects a
        // patched range — not just when the cursor sits inside one
        // (the old cursor check left stale bytes visible elsewhere in
        // the dump). Reload at the intersection's first byte.
        for (const auto& r : patchedRanges) {
            const dc::Addr at =
                hexView_->reloadAddressFor(r.first, r.second);
            if (at != 0) {
                hexView_->clearView();
                hexView_->followAddress(at);
                break;
            }
        }
    }
    if (xrefsChanged && lastXrefAddr_ != 0) refreshXrefs(lastXrefAddr_);
    if (funcStructChanged) {
        populateFunctionList();
        // A SetFunctionEnd on the displayed function changes its
        // disassembly extent — re-issue the listing.
        if (activeAddr_ != 0) {
            const dc::Addr activeEntry =
                controller_->functionEntryFor(activeAddr_);
            for (const auto& e : edits) {
                if (static_cast<dc::OpKind>(e.kind) !=
                        dc::OpKind::SetFunctionEnd)
                    continue;
                if (controller_->functionEntryFor(
                        static_cast<dc::Addr>(e.addr)) == activeEntry) {
                    controller_->requestDisasmFunction(activeAddr_);
                    break;
                }
            }
        }
    }
    if (applied > 0) {
        statusBar()->showMessage(
            QStringLiteral("Applied %1 remote collab edit(s)%2")
                .arg(applied)
                .arg(skipped > 0
                         ? QStringLiteral(" (%1 skipped)").arg(skipped)
                         : QString()),
            5000);
    } else if (skipped > 0) {
        statusBar()->showMessage(
            QStringLiteral("Remote collab edits skipped: %1")
                .arg(skipped),
            5000);
    }
}

void MainWindow::onCompareFunction() {
    if (!controller_->hasImage() || activeAddr_ == 0) {
        statusBar()->showMessage(
            QStringLiteral("Compare needs an active function"), 5000);
        return;
    }
    bool ok = false;
    const QString text = QInputDialog::getText(
        this, QStringLiteral("Compare Function"),
        QStringLiteral("Compare function at 0x%1 with "
                       "(address 0x… or function name):")
            .arg(activeAddr_, 0, 16),
        QLineEdit::Normal, QString(), &ok);
    if (!ok) return;
    const dc::Addr other = resolveFunctionRef(text);
    if (other == 0) {
        statusBar()->showMessage(
            QStringLiteral("Cannot resolve '%1' to a function")
                .arg(text.trimmed()),
            8000);
        return;
    }
    compareFunctions(activeAddr_, other);
}

dc::Addr MainWindow::resolveFunctionRef(const QString& text) const {
    const QString t = text.trimmed();
    if (t.isEmpty() || !controller_->hasImage()) return 0;

    // Hex address first (0x… prefix or bare hex digits).
    QString digits = t;
    if (digits.startsWith(QLatin1String("0x")) ||
        digits.startsWith(QLatin1String("0X")))
        digits = digits.mid(2);
    bool ok = false;
    const qulonglong v = digits.toULongLong(&ok, 16);
    if (ok && v != 0) return v;

    // Exact function-name match, then unique substring match.
    const auto funcs = controller_->functions();
    for (const auto& f : funcs) {
        if (f.name == t) return f.addr;
    }
    dc::Addr found = 0;
    int hits = 0;
    for (const auto& f : funcs) {
        if (f.name.contains(t, Qt::CaseInsensitive)) {
            found = f.addr;
            ++hits;
        }
    }
    return hits == 1 ? found : 0;
}

bool MainWindow::compareFunctions(dc::Addr a, dc::Addr b) {
    if (!controller_->hasImage() || a == 0 || b == 0) return false;
    compareView_->compare(a, b);
    compareDock_->raise();
    compareDock_->show();
    statusBar()->showMessage(
        QStringLiteral("Comparing 0x%1 vs 0x%2…")
            .arg(a, 0, 16)
            .arg(b, 0, 16),
        5000);
    return true;
}

void MainWindow::onDecompileOptionToggled() {
    WorkspaceController::DecompileOptions opt =
        controller_->decompileOptions();
    opt.structure = decompileStructuredAct_->isChecked();
    opt.resolveIndirect = decompileResolveIndirectAct_->isChecked();
    opt.foldConstData = decompileFoldConstDataAct_->isChecked();
    opt.recoverFrame = decompileRecoverFrameAct_->isChecked();
    setDecompileOptions(opt);
}

void MainWindow::syncDecompileOptionActions() {
    const WorkspaceController::DecompileOptions opt =
        controller_->decompileOptions();
    // setChecked only — no triggered emission, so this cannot recurse
    // through onDecompileOptionToggled.
    decompileStructuredAct_->setChecked(opt.structure);
    decompileResolveIndirectAct_->setChecked(opt.resolveIndirect);
    decompileFoldConstDataAct_->setChecked(opt.foldConstData);
    decompileRecoverFrameAct_->setChecked(opt.recoverFrame);
}

QAction* MainWindow::decompileOptionAction(const QString& key) const {
    for (QAction* act : findChildren<QAction*>()) {
        if (act->objectName() == key) return act;
    }
    return nullptr;
}

bool MainWindow::setDecompileOptions(
    const WorkspaceController::DecompileOptions& opt) {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Decompile options need a loaded image"), 5000);
        return false;
    }
    controller_->setDecompileOptions(opt);
    syncDecompileOptionActions();

    // Refresh the views that embed decompiled text. The central view
    // clears and re-issues its async decompile (same pattern as
    // onFunctionActivated); disassembly/xrefs/CFG are unaffected —
    // they never run the decompile pipeline. A populated compare dock
    // re-issues its paired request so its diff reflects the options.
    decompileView_->clearDocument();
    if (activeAddr_ != 0) controller_->requestDecompile(activeAddr_);
    if (compareView_ && compareView_->hasComparison()) {
        compareView_->compare(compareView_->addrA(),
                              compareView_->addrB());
    }
    statusBar()->showMessage(
        QStringLiteral("Decompile options applied — re-decompiling"),
        4000);
    return true;
}

void MainWindow::onExportCfg() {
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export CFG"), QString(),
        QStringLiteral("PNG image (*.png);;Graphviz DOT (*.dot *.gv);;"
                       "All files (*)"));
    if (path.isEmpty()) return;
    QString error;
    if (cfgView_->exportToFile(path, &error)) {
        statusBar()->showMessage(
            QStringLiteral("CFG exported to %1").arg(path), 5000);
    } else {
        statusBar()->showMessage(
            QStringLiteral("CFG export failed: %1").arg(error), 10000);
    }
}

void MainWindow::onExportAllDecompile() {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Export needs a loaded image"), 5000);
        return;
    }
    const QString suggested =
        QFileInfo(controller_->imagePath()).completeBaseName() +
        QStringLiteral(".c");
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export all decompilation"), suggested,
        QStringLiteral("C source (*.c);;All files (*)"));
    if (path.isEmpty()) return;
    exportAllDecompilation(path);
}

bool MainWindow::exportAllDecompilation(const QString& path) {
    if (!controller_->hasImage() || path.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Export needs a loaded image"), 5000);
        return false;
    }
    if (exportAllRunning_) {
        statusBar()->showMessage(
            QStringLiteral("A decompile-all export is already running"),
            5000);
        return false;
    }
    const quint64 id = controller_->requestDecompileAll();
    if (id == 0) {
        statusBar()->showMessage(
            QStringLiteral("No functions to export"), 5000);
        return false;
    }
    pendingExportPath_ = path;
    exportAllRunning_ = true;
    if (exportAllAct_) exportAllAct_->setEnabled(false);
    statusBar()->showMessage(
        QStringLiteral("Decompiling all functions for export…"), 5000);
    return true;
}

void MainWindow::onExportAllProgress(int done, int total) {
    if (!exportAllRunning_) return;
    statusBar()->showMessage(
        QStringLiteral("Decompiling all functions: %1/%2")
            .arg(done)
            .arg(total));
}

void MainWindow::onExportAllFinished(bool ok, const QString& text,
                                     const QString& error, int exported,
                                     int failed) {
    if (!exportAllRunning_) return;  // stale/superseded delivery
    exportAllRunning_ = false;
    if (exportAllAct_) exportAllAct_->setEnabled(true);
    const QString path = pendingExportPath_;
    pendingExportPath_.clear();

    if (!ok) {
        statusBar()->showMessage(
            QStringLiteral("Export failed: %1").arg(error), 10000);
        return;
    }
    QFile out(path);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Text)) {
        statusBar()->showMessage(
            QStringLiteral("Export failed: cannot write %1").arg(path),
            10000);
        return;
    }
    const QByteArray bytes = text.toUtf8();
    const bool wrote = out.write(bytes) == bytes.size();
    out.close();
    if (!wrote) {
        statusBar()->showMessage(
            QStringLiteral("Export failed: write error on %1").arg(path),
            10000);
        return;
    }
    statusBar()->showMessage(
        QStringLiteral("Exported %1 functions (%2 failed) to %3")
            .arg(exported)
            .arg(failed)
            .arg(path),
        failed ? 10000 : 8000);
}

void MainWindow::onAnalysisFinished(bool ok, const QString& error) {
    if (ok) {
        statusBar()->showMessage(QStringLiteral("Auto-analysis complete"),
                                 5000);
        // Caller rows only exist once the db is populated — refresh the
        // panel for whatever function is currently selected.
        if (lastXrefAddr_ != 0) refreshXrefs(lastXrefAddr_);
        // The session comment db only becomes readable at
        // analysisReady_; re-issue the displayed function's decompile
        // so its comment layer (rendered from that db) fills in.
        if (activeAddr_ != 0) controller_->requestDecompile(activeAddr_);
        refreshComments();
    } else {
        statusBar()->showMessage(
            QStringLiteral("Auto-analysis failed: %1").arg(error), 10000);
        if (lastXrefAddr_ != 0) refreshXrefs(lastXrefAddr_);
    }
}

void MainWindow::onEntropyRegionActivated(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;
    // Packed regions are data, not functions — same bounded
    // linear-decode + hex jump as string activation.
    disasmView_->setLines(
        controller_->disassembleRange(addr, addr + 0x400, 128));
    hexView_->followAddress(addr);
    statusBar()->showMessage(
        QStringLiteral("High-entropy region at 0x%1").arg(addr, 0, 16),
        5000);
}

void MainWindow::onSigCorpusMatchRequested(const QString& path) {
    matchSignatureCorpus(path);
}

bool MainWindow::matchSignatureCorpus(const QString& path) {
    if (!controller_->hasImage() || path.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Signature match needs a loaded image"),
            5000);
        return false;
    }
    sigDock_->setNote(QStringLiteral("matching %1…")
                          .arg(QFileInfo(path).fileName()));
    controller_->requestSigMatch(path);
    return true;
}

void MainWindow::onSigMatchFinished(
    const QString& corpusPath,
    const QList<WorkspaceController::SigMatchRow>& rows,
    const QString& error) {
    Q_UNUSED(corpusPath);
    if (!error.isEmpty()) {
        sigDock_->clearRows();
        sigDock_->setNote(QStringLiteral("match failed: %1").arg(error));
        statusBar()->showMessage(
            QStringLiteral("Signature match failed: %1").arg(error),
            10000);
        return;
    }
    sigDock_->setRows(rows);
    statusBar()->showMessage(
        QStringLiteral("Signature match: %1 hit(s)").arg(rows.size()),
        5000);
}

int MainWindow::signatureMatchRowCount() const {
    return sigDock_ ? sigDock_->rowCount() : 0;
}

int MainWindow::entropyRegionCount() const {
    return entropyDock_ ? entropyDock_->rowCount() : 0;
}

void MainWindow::onSigMatchActivated(dc::Addr addr) {
    // Match rows are function entries — full activation path.
    onFunctionActivated(addr);
}

// ---- dc-funcmeta metadata DB ---------------------------------------------

void MainWindow::onMetaMatchRequested(const QString& path) {
    if (!controller_->hasImage() || path.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Metadata match needs a loaded image"),
            5000);
        return;
    }
    sigDock_->setNote(QStringLiteral("matching metadata DB %1…")
                          .arg(QFileInfo(path).fileName()));
    controller_->requestMetaMatch(path);
}

void MainWindow::onMetaMatchFinished(
    const QString& dbPath,
    const QList<WorkspaceController::SigMatchRow>& rows, int ambiguous,
    const QString& error) {
    Q_UNUSED(dbPath);
    if (!error.isEmpty()) {
        sigDock_->clearRows();
        sigDock_->setNote(QStringLiteral("metadata match failed: %1")
                              .arg(error));
        statusBar()->showMessage(
            QStringLiteral("Metadata match failed: %1").arg(error),
            10000);
        return;
    }
    sigDock_->setRows(rows);
    if (ambiguous > 0)
        sigDock_->setNote(sigDock_->rows().isEmpty()
                              ? QStringLiteral(
                                    "%1 ambiguous skipped")
                                    .arg(ambiguous)
                              : QStringLiteral(
                                    "%1 match(es), %2 ambiguous skipped")
                                    .arg(rows.size())
                                    .arg(ambiguous));
    statusBar()->showMessage(
        QStringLiteral("Metadata match: %1 hit(s), %2 ambiguous skipped")
            .arg(rows.size())
            .arg(ambiguous),
        5000);
}

void MainWindow::onApplyMetaNames() {
    applyMetaRows(sigDock_->rows());
}

void MainWindow::onMatchApplyRequested(dc::Addr addr,
                                       const QString& dbName) {
    WorkspaceController::SigMatchRow r;
    r.addr = addr;
    r.sigName = dbName;
    r.engine = QStringLiteral("meta");
    applyMetaRows({r});
}

void MainWindow::applyMetaRows(
    const QList<WorkspaceController::SigMatchRow>& rows) {
    if (!controller_->hasImage() || rows.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Metadata apply needs a loaded image"),
            5000);
        return;
    }
    QString err;
    QVector<dc::Addr> renamed;
    const int applied =
        controller_->applyMetaRenames(rows, &err, &renamed);
    if (applied > 0) {
        populateFunctionList();
        // Refresh the views only when the ACTIVE function was renamed
        // (same scope as renameFunctionAt's refresh).
        const dc::Addr activeEntry =
            controller_->functionEntryFor(activeAddr_);
        if (activeEntry != 0 && renamed.contains(activeEntry)) {
            controller_->requestDisasmFunction(activeAddr_);
            controller_->requestDecompile(activeAddr_);
            cfgView_->setFunction(activeAddr_);
            refreshXrefs(activeAddr_);
        }
        statusBar()->showMessage(
            QStringLiteral("Metadata apply: %1").arg(err), 8000);
    } else {
        statusBar()->showMessage(
            QStringLiteral("Metadata apply: nothing renamed — %1")
                .arg(err),
            8000);
    }
}

void MainWindow::onExportMetaDb() {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Metadata export needs a loaded image"),
            5000);
        return;
    }
    const QString suggested =
        QFileInfo(controller_->imagePath()).completeBaseName() +
        QStringLiteral(".dc-funcmeta");
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export function metadata"), suggested,
        QStringLiteral("dc-funcmeta DB (*.db *.jsonl *.txt);;"
                       "All files (*)"));
    if (path.isEmpty()) return;
    sigDock_->setNote(QStringLiteral("exporting metadata to %1…")
                          .arg(QFileInfo(path).fileName()));
    if (controller_->requestMetaExport(path) == 0) {
        statusBar()->showMessage(
            QStringLiteral("Metadata export rejected"), 5000);
    }
}

void MainWindow::onExportTriageReportJson() {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Triage report export needs a loaded image"),
            5000);
        return;
    }
    const QString suggested =
        QFileInfo(controller_->imagePath()).completeBaseName() +
        QStringLiteral(".triage.json");
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export triage report (JSON)"), suggested,
        QStringLiteral("JSON files (*.json);;All files (*)"));
    if (path.isEmpty()) return;
    QString error;
    if (!controller_->exportTriageReportJson(path, &error)) {
        statusBar()->showMessage(
            QStringLiteral("Triage JSON export failed: %1").arg(error),
            10000);
        return;
    }
    statusBar()->showMessage(
        QStringLiteral("Exported triage report to %1")
            .arg(QFileInfo(path).fileName()),
        8000);
}

void MainWindow::onExportTriageReportHtml() {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Triage report export needs a loaded image"),
            5000);
        return;
    }
    const QString suggested =
        QFileInfo(controller_->imagePath()).completeBaseName() +
        QStringLiteral(".triage.html");
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export triage report (HTML)"), suggested,
        QStringLiteral("HTML files (*.html *.htm);;All files (*)"));
    if (path.isEmpty()) return;
    QString error;
    if (!controller_->exportTriageReportHtml(path, &error)) {
        statusBar()->showMessage(
            QStringLiteral("Triage HTML export failed: %1").arg(error),
            10000);
        return;
    }
    statusBar()->showMessage(
        QStringLiteral("Exported triage report to %1")
            .arg(QFileInfo(path).fileName()),
        8000);
}

void MainWindow::onInspectVmBytecode() {
    constexpr qint64 kMaxVmBytes = 2 * 1024 * 1024;
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Inspect VM / Bytecode File"), QString(),
        QStringLiteral(
            "VM / Bytecode (*.wasm *.class *.dex *.pyc *.o *.bpf *.bin);;"
            "All files (*)"));
    if (path.isEmpty()) return;

    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        statusBar()->showMessage(
            QStringLiteral("Failed to open %1: %2")
                .arg(QFileInfo(path).fileName(), f.errorString()),
            8000);
        return;
    }
    const QByteArray data = f.read(kMaxVmBytes);
    f.close();
    if (data.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("%1 is empty").arg(QFileInfo(path).fileName()),
            5000);
        return;
    }

    const auto* rawPtr = reinterpret_cast<const uint8_t*>(data.constData());
    const size_t rawLen = static_cast<size_t>(data.size());
    std::string target(dc::vm::detectVmContainer(rawPtr, rawLen));
    if (target.empty()) {
        QStringList items;
        for (const std::string_view t : dc::vm::listVmTargets()) {
            items.push_back(QString::fromUtf8(t.data(), static_cast<qsizetype>(t.size())));
        }
        bool ok = false;
        const QString picked = QInputDialog::getItem(
            this, QStringLiteral("Select VM / Bytecode Target"),
            QStringLiteral("Could not auto-detect container format. Target:"),
            items, 0, false, &ok);
        if (!ok || picked.isEmpty()) return;
        target = picked.toStdString();
    }

    const dc::vm::ExtractedCode extracted =
        dc::vm::extractVmCode(target, rawPtr, rawLen);
    const uint8_t* codePtr = extracted.extracted ? extracted.bytes.data() : rawPtr;
    const size_t codeLen = extracted.extracted ? extracted.bytes.size() : rawLen;
    const dc::Addr baseAddr = extracted.extracted ? extracted.baseOffset : 0;

    std::string disasm;
    if (!dc::vm::disassembleVm(target, codePtr, codeLen, baseAddr, disasm)) {
        statusBar()->showMessage(
            QStringLiteral("VM target '%1' failed to disassemble")
                .arg(QString::fromStdString(target)),
            8000);
        return;
    }
    dc::Function lifted;
    const bool liftOk = dc::vm::liftVm(
        target, codePtr, codeLen, baseAddr,
        QFileInfo(path).completeBaseName().toStdString(), lifted);
    size_t stmtCount = 0;
    if (liftOk) {
        for (const auto& bb : lifted.blocks) stmtCount += bb.stmts.size();
    }

    auto* dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(QStringLiteral("VM / Bytecode — %1")
                            .arg(QFileInfo(path).fileName()));
    dlg->resize(760, 520);

    auto* layout = new QVBoxLayout(dlg);
    const QString sectionLabel =
        extracted.extracted ? QString::fromStdString(extracted.label)
                            : QStringLiteral("(raw buffer)");
    auto* summary = new QLabel(
        QStringLiteral("Target: <b>%1</b> &nbsp;|&nbsp; Section: <b>%2</b> "
                       "&nbsp;|&nbsp; Bytes: %3 &nbsp;|&nbsp; Blocks: %4 "
                       "&nbsp;|&nbsp; Statements: %5")
            .arg(QString::fromStdString(target), sectionLabel)
            .arg(static_cast<qulonglong>(codeLen))
            .arg(static_cast<qulonglong>(liftOk ? lifted.blocks.size() : 0))
            .arg(static_cast<qulonglong>(stmtCount)),
        dlg);
    layout->addWidget(summary);

    auto* editor = new QPlainTextEdit(dlg);
    editor->setReadOnly(true);
    editor->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    editor->setPlainText(
        QString::fromUtf8(disasm.data(), static_cast<qsizetype>(disasm.size())));
    layout->addWidget(editor, 1);

    dlg->show();
}

void MainWindow::onShowFunctionSummary() {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Function inventory summary needs a loaded image"),
            5000);
        return;
    }

    QList<WorkspaceController::FunctionInfo> funcs = controller_->functions();
    std::sort(funcs.begin(), funcs.end(),
              [](const WorkspaceController::FunctionInfo& a,
                 const WorkspaceController::FunctionInfo& b) {
                  return a.size > b.size;
              });

    quint64 totalBytes = 0;
    for (const auto& f : funcs) totalBytes += f.size;

    auto* dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(QStringLiteral("Function Inventory Summary — %1")
                            .arg(QFileInfo(controller_->imagePath()).fileName()));
    dlg->resize(680, 480);

    auto* layout = new QVBoxLayout(dlg);
    const QString largestName = funcs.isEmpty() ? QStringLiteral("—")
                                                : funcs.first().name;
    const quint64 largestSize = funcs.isEmpty() ? 0 : funcs.first().size;
    auto* summary = new QLabel(
        QStringLiteral("Functions: <b>%1</b> &nbsp;|&nbsp; Total code bytes: "
                       "<b>%2</b> &nbsp;|&nbsp; Largest: <b>%3</b> (%4 bytes)")
            .arg(funcs.size())
            .arg(totalBytes)
            .arg(largestName.toHtmlEscaped())
            .arg(largestSize),
        dlg);
    layout->addWidget(summary);

    auto* table = new QTableWidget(static_cast<int>(funcs.size()), 3, dlg);
    table->setHorizontalHeaderLabels(
        {QStringLiteral("Name"), QStringLiteral("Address"),
         QStringLiteral("Size (bytes)")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    table->horizontalHeader()->setSectionResizeMode(
        1, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(
        2, QHeaderView::ResizeToContents);

    for (qsizetype i = 0; i < funcs.size(); ++i) {
        const auto& f = funcs[i];
        table->setItem(static_cast<int>(i), 0, new QTableWidgetItem(f.name));
        table->setItem(
            static_cast<int>(i), 1,
            new QTableWidgetItem(
                QStringLiteral("0x%1").arg(static_cast<qulonglong>(f.addr), 0, 16)));
        table->setItem(static_cast<int>(i), 2,
                       new QTableWidgetItem(QString::number(f.size)));
    }
    layout->addWidget(table, 1);

    dlg->show();
}

void MainWindow::onOpenArchitecturesPdf() {
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        appDir + QStringLiteral("/crucible-architectures.pdf"),
        appDir + QStringLiteral("/../crucible-architectures.pdf"),
        appDir + QStringLiteral("/../docs/crucible-architectures.pdf"),
        appDir + QStringLiteral("/../../docs/crucible-architectures.pdf"),
    };
    for (const QString& candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.exists() && info.isFile()) {
            const QString canonical = info.canonicalFilePath();
            if (QDesktopServices::openUrl(QUrl::fromLocalFile(canonical))) {
                statusBar()->showMessage(
                    QStringLiteral("Opened %1").arg(info.fileName()), 5000);
            } else {
                statusBar()->showMessage(
                    QStringLiteral("Failed to open %1").arg(canonical), 8000);
            }
            return;
        }
    }
    statusBar()->showMessage(
        QStringLiteral("crucible-architectures.pdf not found beside application"),
        8000);
}

void MainWindow::onMetaExportFinished(const QString& outPath, bool ok,
                                      const QString& error,
                                      int entries) {
    Q_UNUSED(outPath);
    if (!ok) {
        sigDock_->setNote(QStringLiteral("metadata export failed: %1")
                              .arg(error));
        statusBar()->showMessage(
            QStringLiteral("Metadata export failed: %1").arg(error),
            10000);
        return;
    }
    sigDock_->setNote(QStringLiteral("metadata DB written: %1 entries")
                          .arg(entries));
    statusBar()->showMessage(
        QStringLiteral("Exported %1 function signatures to metadata DB")
            .arg(entries),
        entries ? 8000 : 10000);
}

void MainWindow::onDiffStatus(const QString& text) {
    statusBar()->showMessage(text, 8000);
}

void MainWindow::onDiffComparePair(dc::Addr a, dc::Addr b) {
    // Cross-image pair: `a` lives in the primary image, `b` in the
    // Diff dock's compare image. Decompile each side synchronously —
    // single functions are quick — then hand the documents to the
    // Compare view's shared diff renderer.
    WorkspaceController* other = diffDock_->compareController();
    if (!controller_->hasImage() || !other || !other->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Diff compare needs both images loaded"),
            5000);
        return;
    }
    QString errA, errB;
    auto docA = controller_->decompileFunction(a, &errA);
    auto docB = other->decompileFunction(b, &errB);
    const QString titleA =
        QStringLiteral("%1: 0x%2")
            .arg(QFileInfo(controller_->imagePath()).fileName())
            .arg(a, 0, 16);
    const QString titleB =
        QStringLiteral("%1: 0x%2")
            .arg(QFileInfo(other->imagePath()).fileName())
            .arg(b, 0, 16);
    compareView_->showDocuments(titleA, docA, errA, titleB, docB, errB);
    compareDock_->show();
    compareDock_->raise();
}

bool MainWindow::diffOpenCompareImage(const QString& path) {
    return diffDock_ && diffDock_->openCompareImage(path);
}

bool MainWindow::diffExtractFeatures() {
    return diffDock_ && diffDock_->extractFeatures();
}

bool MainWindow::diffRunMatch() {
    return diffDock_ && diffDock_->runMatch();
}

bool MainWindow::hasDiffCompareImage() const {
    return diffDock_ && diffDock_->hasCompareImage();
}

int MainWindow::diffFeatureCountA() const {
    return diffDock_ ? diffDock_->featureCountA() : 0;
}

int MainWindow::diffFeatureCountB() const {
    return diffDock_ ? diffDock_->featureCountB() : 0;
}

int MainWindow::diffMatchRowCount() const {
    return diffDock_ ? diffDock_->matchRowCount() : 0;
}

void MainWindow::onLoadFindingsDatabase() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Load Findings Database"), QString(),
        QStringLiteral("reproj database (*.reproj);;All files (*)"));
    if (!path.isEmpty()) loadFindingsDatabase(path);
}

bool MainWindow::loadFindingsDatabase(const QString& path) {
    if (!controller_->hasImage()) {
        statusBar()->showMessage(
            QStringLiteral("Findings need a loaded image"), 5000);
        return false;
    }
    if (path.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Findings database path is empty"), 5000);
        return false;
    }
    // Async scan (WorkspaceController::requestFindings): the dock
    // fills when findingsFinished lands; onFindingsFinished owns the
    // result handling.
    findingsDbPath_ = path;
    findingsDock_->clearFindings();
    findingsDock_->setNote(QStringLiteral("scanning %1…")
                               .arg(QFileInfo(path).fileName()));
    const quint64 req = controller_->requestFindings(path);
    if (req == 0) {
        findingsDbPath_.clear();
        findingsDock_->clearFindings();
        statusBar()->showMessage(
            QStringLiteral("Findings request rejected"), 5000);
        return false;
    }
    statusBar()->showMessage(
        QStringLiteral("Findings: scanning %1")
            .arg(QFileInfo(path).fileName()),
        5000);
    return true;
}

void MainWindow::onFindingsFinished(
    const QString& dbPath,
    const QList<WorkspaceController::FindingInfo>& rows,
    const QString& error) {
    // Only the newest request delivers (controller-side supersede),
    // but findingsDbPath_ may have moved on — drop anything else.
    if (dbPath != findingsDbPath_) return;
    if (rows.isEmpty() && !error.isEmpty()) {
        findingsDock_->clearFindings();
        findingsDock_->setNote(
            QStringLiteral("findings scan failed: %1").arg(error));
        return;
    }
    findingsDock_->setFindings(rows);
    QString note = QStringLiteral("%1 finding(s) — %2")
                       .arg(rows.size())
                       .arg(QFileInfo(dbPath).fileName());
    if (!error.isEmpty())
        note += QStringLiteral(" (%1)").arg(error);
    findingsDock_->setNote(note);
}

int MainWindow::findingCount() const {
    return findingsDock_ ? findingsDock_->rowCount() : 0;
}

bool MainWindow::projectDiffCompare(const QString& pathA,
                                    const QString& pathB) {
    if (pathA.isEmpty() || pathB.isEmpty()) {
        statusBar()->showMessage(
            QStringLiteral("Project diff needs two .reproj paths"), 5000);
        return false;
    }
    // The dock owns the request + delivery (it holds the controller
    // and connects projectDiffFinished itself); this is the same path
    // its Compare button runs minus the file dialogs.
    return projectDiffDock_->compareProjects(pathA, pathB);
}

int MainWindow::projectDiffRowCount() const {
    return projectDiffDock_ ? projectDiffDock_->rowCount() : 0;
}

void MainWindow::onFindingActivated(dc::Addr addr) {
    if (!controller_->hasImage() || addr == 0) return;
    // Findings are anchored at function entries by --sarif-in, but a
    // hand-written comment can point anywhere: full decompile path for
    // function addresses, bounded decode window otherwise (same split
    // as entropy/string activation).
    const dc::Addr entry = controller_->functionEntryFor(addr);
    if (entry != 0) {
        onFunctionActivated(entry);
    } else {
        disasmView_->setLines(
            controller_->disassembleRange(addr, addr + 0x400, 128));
        hexView_->followAddress(addr);
        statusBar()->showMessage(
            QStringLiteral("Finding at 0x%1 (not a function)")
                .arg(addr, 0, 16),
            5000);
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    // Kill the Debug dock's --rpc child before tearing down.
    if (debugDock_) debugDock_->shutdown();
    QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    settings.setValue(QStringLiteral("geometry"), saveGeometry());
    settings.setValue(QStringLiteral("windowState"), saveState(2));
    QMainWindow::closeEvent(event);
}

// ---- font zoom -------------------------------------------------------

namespace {
constexpr int kZoomStepPercent = 10;
constexpr int kZoomMinPercent = 50;
constexpr int kZoomMaxPercent = 400;

int clampZoom(int percent) {
    return qBound(kZoomMinPercent, percent, kZoomMaxPercent);
}

// Fixed-pitch detection that survives platform font matching: the
// explicit family comparison catches fonts that QFontInfo's fixedPitch
// bit misses when the family was requested by name (e.g. "Consolas" in
// the CFG view) but is itself the platform's fixed font.
bool isFixedPitchFont(const QFont& font, const QString& fixedFamily) {
    if (QFontInfo(font).fixedPitch()) return true;
    return font.family().compare(fixedFamily, Qt::CaseInsensitive) == 0;
}
}  // namespace

void MainWindow::adjustCodeZoom(int direction) {
    const int next = clampZoom(codeZoomPercent_ + direction * kZoomStepPercent);
    if (next == codeZoomPercent_) return;
    codeZoomPercent_ = next;
    applyCodeZoom();
    saveZoomState();
    statusBar()->showMessage(
        QStringLiteral("Text zoom: %1%").arg(codeZoomPercent_), 2000);
}

void MainWindow::adjustUiZoom(int direction) {
    const int next = clampZoom(uiZoomPercent_ + direction * kZoomStepPercent);
    if (next == uiZoomPercent_) return;
    uiZoomPercent_ = next;
    applyUiZoom();
    saveZoomState();
    statusBar()->showMessage(
        QStringLiteral("UI font zoom: %1%").arg(uiZoomPercent_), 2000);
}

void MainWindow::resetCodeZoom() {
    if (codeZoomPercent_ == 100) return;
    codeZoomPercent_ = 100;
    applyCodeZoom();
    saveZoomState();
    statusBar()->showMessage(QStringLiteral("Text zoom reset"), 2000);
}

void MainWindow::resetUiZoom() {
    if (uiZoomPercent_ == 100) return;
    uiZoomPercent_ = 100;
    applyUiZoom();
    saveZoomState();
    statusBar()->showMessage(QStringLiteral("UI font zoom reset"), 2000);
}

void MainWindow::resetDockLayout() {
    QDockWidget* const allDocks[] = {
        functionsDock_, stringsDock_, commentsDock_, xrefsDock_,
        disasmDock_,    hexDock_,     cfgDock_,      compareDock_,
        entropyDock_,   sigDock_,     diffDock_,     findingsDock_,
        projectDiffDock_, aiDock_,    collabDock_,   scriptDock_,
        debugDock_,
    };
    for (QDockWidget* d : allDocks) {
        if (!d) continue;
        d->setFloating(false);
        d->show();
    }

    addDockWidget(Qt::LeftDockWidgetArea, functionsDock_);
    addDockWidget(Qt::BottomDockWidgetArea, disasmDock_);
    addDockWidget(Qt::BottomDockWidgetArea, hexDock_);
    tabifyDockWidget(disasmDock_, hexDock_);
    addDockWidget(Qt::BottomDockWidgetArea, debugDock_);
    tabifyDockWidget(hexDock_, debugDock_);

    addDockWidget(Qt::RightDockWidgetArea, stringsDock_);
    addDockWidget(Qt::RightDockWidgetArea, commentsDock_);
    tabifyDockWidget(stringsDock_, commentsDock_);

    addDockWidget(Qt::RightDockWidgetArea, xrefsDock_);
    addDockWidget(Qt::RightDockWidgetArea, cfgDock_);
    tabifyDockWidget(xrefsDock_, cfgDock_);
    addDockWidget(Qt::RightDockWidgetArea, compareDock_);
    tabifyDockWidget(cfgDock_, compareDock_);
    addDockWidget(Qt::RightDockWidgetArea, entropyDock_);
    tabifyDockWidget(compareDock_, entropyDock_);
    addDockWidget(Qt::RightDockWidgetArea, sigDock_);
    tabifyDockWidget(entropyDock_, sigDock_);
    addDockWidget(Qt::RightDockWidgetArea, diffDock_);
    tabifyDockWidget(sigDock_, diffDock_);
    addDockWidget(Qt::RightDockWidgetArea, findingsDock_);
    tabifyDockWidget(diffDock_, findingsDock_);
    addDockWidget(Qt::RightDockWidgetArea, projectDiffDock_);
    tabifyDockWidget(findingsDock_, projectDiffDock_);
    addDockWidget(Qt::RightDockWidgetArea, aiDock_);
    tabifyDockWidget(projectDiffDock_, aiDock_);
    addDockWidget(Qt::RightDockWidgetArea, collabDock_);
    tabifyDockWidget(aiDock_, collabDock_);
    addDockWidget(Qt::RightDockWidgetArea, scriptDock_);
    tabifyDockWidget(collabDock_, scriptDock_);

    stringsDock_->raise();
    xrefsDock_->raise();
    disasmDock_->raise();

    QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    settings.setValue(QStringLiteral("windowState"), saveState(2));
    statusBar()->showMessage(QStringLiteral("Dock layout reset"), 2000);
}

void MainWindow::applyCodeZoom() {
    const double factor = codeZoomPercent_ / 100.0;
    const QString fixedFamily =
        QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
    // findChildren is recursive: every dock/editor in the object tree.
    // All monospace widgets are constructed in buildUi, so none escape
    // the walk; any future lazily-created one joins at its natural
    // size on the next zoom action (base snapshot on first encounter).
    const QList<QWidget*> widgets = findChildren<QWidget*>();
    for (QWidget* w : widgets) {
        // Skip internal scroll-area children (viewport, scrollbars);
        // they inherit the scroll area's font naturally and would
        // otherwise receive a separate frozen reZoomBase snapshot.
        if (qobject_cast<QAbstractScrollArea*>(w->parentWidget())) continue;
        const QFont current = w->font();
        if (!isFixedPitchFont(current, fixedFamily)) continue;
        double base = w->property("reZoomBase").toDouble();
        if (base <= 0.0) {
            base = current.pointSizeF();
            if (base <= 0.0) continue;  // pixel-sized fonts: leave alone
            w->setProperty("reZoomBase", base);
        }
        if (!(factor > 0.0)) continue;
        QFont scaled = current;
        scaled.setPointSizeF(base * factor);
        w->setFont(scaled);
    }
    if (cfgView_) cfgView_->setFontZoomPercent(codeZoomPercent_);
}

void MainWindow::applyUiZoom() {
    if (baseUiFontSize_ <= 0.0) return;
    QFont appFont = QApplication::font();
    appFont.setPointSizeF(baseUiFontSize_ * uiZoomPercent_ / 100.0);
    // QApplication::setFont propagates to every widget that never set an
    // explicit font (menus, dock chrome, labels, non-monospace panels);
    // the monospace views are untouched — that is what the two zoom
    // levels independent means in practice.
    QApplication::setFont(appFont);
}

void MainWindow::saveZoomState() {
    QSettings settings(QStringLiteral("dc"), QStringLiteral("re-gui"));
    settings.setValue(QStringLiteral("codeFontZoom"), codeZoomPercent_);
    settings.setValue(QStringLiteral("uiFontZoom"), uiZoomPercent_);
}

bool MainWindow::eventFilter(QObject* obj, QEvent* event) {
    if (event->type() == QEvent::Wheel) {
        auto* wheel = static_cast<QWheelEvent*>(event);
        if (wheel->modifiers() & Qt::ControlModifier) {
            // Wheel events usually target the viewport() of a scroll
            // area rather than the scroll area itself; the viewport
            // inherits the parent's font, so the fixed-pitch check
            // resolves either way.
            if (auto* w = qobject_cast<QWidget*>(obj)) {
                const QString fixedFamily =
                    QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
                if (isFixedPitchFont(w->font(), fixedFamily)) {
                    adjustCodeZoom(wheel->angleDelta().y() > 0 ? 1 : -1);
                    return true;  // consume: zoom instead of scroll
                }
            }
        }
    }
    return QMainWindow::eventFilter(obj, event);
}

namespace {

constexpr qsizetype kPaletteMaxStrings = 500;
constexpr int kPaletteMaxVisible = 200;

struct PaletteItem {
    QString kind;
    QString label;
    QString searchText;
    std::function<void()> run;
};

// Returns >= 0 on match (higher is better), -1 on non-match.
int paletteFuzzyScore(const QString& query, const QString& candidate) {
    if (query.isEmpty()) return 0;
    const int subIdx = candidate.indexOf(query, 0, Qt::CaseInsensitive);
    if (subIdx >= 0) {
        return 1000 - subIdx;
    }
    qsizetype qi = 0;
    int score = 0;
    qsizetype lastMatch = -2;
    for (qsizetype ci = 0; ci < candidate.size() && qi < query.size(); ++ci) {
        if (candidate.at(ci).toLower() == query.at(qi).toLower()) {
            score += (ci == lastMatch + 1) ? 10 : 3;
            lastMatch = ci;
            ++qi;
        }
    }
    return (qi == query.size()) ? score : -1;
}

class CommandPaletteDialog final : public QDialog {
public:
    CommandPaletteDialog(QVector<PaletteItem> items, QWidget* parent)
        : QDialog(parent), items_(std::move(items)) {
        setWindowTitle(QStringLiteral("Command Palette"));
        setModal(true);
        resize(560, 420);

        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(8, 8, 8, 8);
        layout->setSpacing(6);

        filter_ = new QLineEdit(this);
        filter_->setObjectName(QStringLiteral("commandPaletteFilter"));
        filter_->setPlaceholderText(
            QStringLiteral("Jump to function, string, dock, or action…"));
        filter_->installEventFilter(this);
        layout->addWidget(filter_);

        list_ = new QListWidget(this);
        list_->setObjectName(QStringLiteral("commandPaletteList"));
        list_->setUniformItemSizes(true);
        layout->addWidget(list_, 1);

        connect(filter_, &QLineEdit::textChanged, this,
                [this](const QString& text) { rebuildList(text); });
        connect(filter_, &QLineEdit::returnPressed, this,
                [this] { activateCurrent(); });
        connect(list_, &QListWidget::itemActivated, this,
                [this](QListWidgetItem*) { activateCurrent(); });
        connect(list_, &QListWidget::itemDoubleClicked, this,
                [this](QListWidgetItem*) { activateCurrent(); });

        rebuildList(QString());
        filter_->setFocus();
    }

    std::function<void()> chosenAction() const { return chosen_; }

protected:
    bool eventFilter(QObject* obj, QEvent* event) override {
        if (obj == filter_ && event->type() == QEvent::KeyPress) {
            auto* keyEvent = static_cast<QKeyEvent*>(event);
            if (keyEvent->key() == Qt::Key_Down && list_->count() > 0) {
                const int next = qMin(list_->currentRow() + 1, list_->count() - 1);
                list_->setCurrentRow(next);
                return true;
            }
            if (keyEvent->key() == Qt::Key_Up && list_->count() > 0) {
                const int prev = qMax(list_->currentRow() - 1, 0);
                list_->setCurrentRow(prev);
                return true;
            }
        }
        return QDialog::eventFilter(obj, event);
    }

private:
    void rebuildList(const QString& rawQuery) {
        const QString query = rawQuery.trimmed();
        struct Scored {
            int score;
            int index;
        };
        std::vector<Scored> matches;
        matches.reserve(static_cast<size_t>(items_.size()));
        for (int i = 0; i < items_.size(); ++i) {
            const int sc = paletteFuzzyScore(query, items_.at(i).searchText);
            if (sc >= 0) matches.push_back({sc, i});
        }
        if (!query.isEmpty()) {
            std::stable_sort(matches.begin(), matches.end(),
                             [](const Scored& a, const Scored& b) {
                                 return a.score > b.score;
                             });
        }
        list_->clear();
        const int limit =
            qMin(static_cast<int>(matches.size()), kPaletteMaxVisible);
        for (int i = 0; i < limit; ++i) {
            const PaletteItem& item = items_.at(matches[static_cast<size_t>(i)].index);
            auto* row = new QListWidgetItem(
                QStringLiteral("[%1]  %2").arg(item.kind, item.label), list_);
            row->setData(Qt::UserRole, matches[static_cast<size_t>(i)].index);
        }
        if (list_->count() > 0) list_->setCurrentRow(0);
    }

    void activateCurrent() {
        QListWidgetItem* cur = list_->currentItem();
        if (!cur) return;
        const int idx = cur->data(Qt::UserRole).toInt();
        if (idx >= 0 && idx < items_.size()) {
            chosen_ = items_.at(idx).run;
            accept();
        }
    }

    QVector<PaletteItem> items_;
    QLineEdit* filter_ = nullptr;
    QListWidget* list_ = nullptr;
    std::function<void()> chosen_;
};

void collectMenuActions(QMenu* menu, const QString& prefix,
                        QVector<PaletteItem>* out) {
    if (!menu || !out) return;
    for (QAction* act : menu->actions()) {
        if (!act || act->isSeparator()) continue;
        if (act->menu()) {
            QString subTitle = act->text();
            subTitle.remove(QLatin1Char('&'));
            const QString nextPrefix =
                prefix.isEmpty() ? subTitle
                                 : QStringLiteral("%1 → %2").arg(prefix, subTitle);
            collectMenuActions(act->menu(), nextPrefix, out);
            continue;
        }
        if (!act->isEnabled() ||
            act->objectName() == QLatin1String("commandPalette")) {
            continue;
        }
        QString label = act->text();
        label.remove(QLatin1Char('&'));
        const QString full =
            prefix.isEmpty() ? label : QStringLiteral("%1 → %2").arg(prefix, label);
        const QString shortcut = act->shortcut().toString(QKeySequence::NativeText);
        const QString display =
            shortcut.isEmpty() ? full : QStringLiteral("%1  (%2)").arg(full, shortcut);
        out->push_back({QStringLiteral("Action"), display, full,
                        [act] { act->trigger(); }});
    }
}

}  // namespace

void MainWindow::showCommandPalette() {
    QVector<PaletteItem> items;

    // Menu actions.
    if (menuBar()) {
        for (QAction* top : menuBar()->actions()) {
            if (!top || !top->menu()) continue;
            QString title = top->text();
            title.remove(QLatin1Char('&'));
            collectMenuActions(top->menu(), title, &items);
        }
    }

    // Docks.
    const QList<QDockWidget*> docks = findChildren<QDockWidget*>();
    for (QDockWidget* dock : docks) {
        if (!dock) continue;
        const QString title = dock->windowTitle();
        if (title.isEmpty()) continue;
        items.push_back({QStringLiteral("Dock"), title, title, [dock] {
                             dock->show();
                             dock->raise();
                         }});
    }

    // Functions and strings (when an image is loaded).
    if (controller_ && controller_->hasImage()) {
        const auto funcs = controller_->functions();
        items.reserve(items.size() + funcs.size());
        for (const auto& f : funcs) {
            const QString addrHex = QStringLiteral("0x%1").arg(f.addr, 0, 16);
            const QString label = QStringLiteral("%1  %2").arg(f.name, addrHex);
            const dc::Addr addr = f.addr;
            items.push_back({QStringLiteral("Func"), label, label,
                             [this, addr] { onFunctionActivated(addr); }});
        }
        const auto strs = controller_->strings();
        const qsizetype cap = qMin(strs.size(), kPaletteMaxStrings);
        for (qsizetype i = 0; i < cap; ++i) {
            const auto& pair = strs.at(i);
            QString preview = pair.second;
            preview.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
            preview.replace(QLatin1Char('\r'), QStringLiteral("\\r"));
            if (preview.size() > 80) preview = preview.left(80) + QStringLiteral("…");
            const QString addrHex = QStringLiteral("0x%1").arg(pair.first, 0, 16);
            const QString label =
                QStringLiteral("%1  \"%2\"").arg(addrHex, preview);
            const dc::Addr addr = pair.first;
            items.push_back({QStringLiteral("Str"), label, label,
                             [this, addr] { onStringActivated(addr); }});
        }
    }

    CommandPaletteDialog dlg(std::move(items), this);
    if (dlg.exec() == QDialog::Accepted) {
        if (auto fn = dlg.chosenAction()) fn();
    }
}
