# apps/re-gui — optional Qt 6 desktop shell (BUILD_PLAN Phase 4 scaffold).
#
# This directory is only entered from the top-level CMakeLists when
# DC_GUI=ON. Qt 6 is located QUIETly: a missing/unusable Qt installation
# skips the target with a status message instead of failing the build.
#
# Requirements once enabled: Qt 6.5+ Widgets (6.8 LTS recommended), MSVC
# or MinGW with a matching Qt kit. See README.md for setup.

find_package(Qt6 6.5 COMPONENTS Widgets Network QUIET)
if(NOT Qt6_FOUND)
    message(STATUS
        "apps/re-gui: Qt 6 Widgets not found — skipping GUI target "
        "(install Qt 6 and re-run CMake to enable)")
    return()
endif()

# Q_OBJECT macros in the view/controller headers need AUTOMOC; rcc/uic are
# unused for now but enabled so later agents can drop in .ui/.qrc files.
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

add_executable(re-gui
    src/main.cpp
    src/MainWindow.cpp
    src/WorkspaceController.cpp
    src/DecompileView.cpp
    src/CHeaderHighlighter.cpp
    src/LinearDisasmView.cpp
    src/FunctionListDock.cpp
    src/StringsDock.cpp
    src/CommentsDock.cpp
)

# dc_x86/dc_arm are linked (not just dc) so their IArchBackend
# self-registration static initializers run — backendFor() then covers
# X64/AARCH64 images (PE/Mach-O) in addition to the built-in RV32/RV64.
target_link_libraries(re-gui PRIVATE
    dc
    dc_x86
    dc_arm
    Qt6::Widgets
    Qt6::Network)

set_target_properties(re-gui PROPERTIES
    WIN32_EXECUTABLE TRUE
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON)

# Deploy the Qt runtime next to the executable on Windows. dist packaging
# copies this directory verbatim, so relying on a manual windeployqt run
# would make release artifacts non-reproducible (and easy to build without
# the platform plugins). --compiler-runtime also stages the MSVC runtime
# needed on machines without the Visual C++ redistributable installed.
if(WIN32)
    get_filename_component(_dc_qt_prefix "${Qt6_DIR}/../../.." ABSOLUTE)
    find_program(DC_QT_WINDEPLOYQT_EXECUTABLE
        NAMES windeployqt windeployqt.exe
        HINTS "${_dc_qt_prefix}/bin"
        NO_DEFAULT_PATH)
    if(DC_QT_WINDEPLOYQT_EXECUTABLE)
        add_custom_command(TARGET re-gui POST_BUILD
            COMMAND "${DC_QT_WINDEPLOYQT_EXECUTABLE}"
                    --no-translations --compiler-runtime
                    "$<TARGET_FILE:re-gui>"
            COMMENT "Deploying Qt runtime beside re-gui.exe"
            VERBATIM)
    else()
        message(WARNING
            "windeployqt not found beside ${Qt6_DIR}; re-gui.exe will run "
            "from this build tree but will not be redistributable")
    endif()
endif()

# Xrefs panel (split out after the initial scaffold; appended to keep
# the shared file diff minimal).
target_sources(re-gui PRIVATE src/XrefsDock.cpp)

# Hex dump + CFG graph views (WorkspaceController gained readBytes /
# sectionEnd / cfgForFunction accessors for them).
target_sources(re-gui PRIVATE src/HexView.cpp src/CfgView.cpp)

# Compare dock: paired decompile + line diff (WorkspaceController gained
# requestCompare/compareFinished for it).
target_sources(re-gui PRIVATE src/CompareView.cpp)

# Decompile-view find bar (Ctrl+F search + match list; DecompileView
# owns the match model).
target_sources(re-gui PRIVATE src/DecompileSearchBar.cpp)

# Cross-image BSim diff dock (own second WorkspaceController for the
# compare image; emits comparePairRequested for the host to decompile
# both sides into CompareView::showDocuments).
target_sources(re-gui PRIVATE src/DiffDock.cpp)

# Phase 6 report docks: packed-region entropy table + signature-corpus
# match results (.resig bundles and DCSG corpora via
# WorkspaceController::requestSigMatch).
target_sources(re-gui PRIVATE src/EntropyDock.cpp src/SigDock.cpp)

# dc-funcmeta metadata DB (the GUI half of --meta-export/--meta-import):
# JSON-lines loader + fallback/generated-name gates on libdc primitives
# (src/cli/metadb.cpp + heuristics.cpp are not linked here). Consumed by
# WorkspaceController::requestMetaMatch/requestMetaExport/
# applyMetaRenames and the SigDock "Match Meta DB…"/"Apply Names" UI.
target_sources(re-gui PRIVATE src/MetaDb.cpp)

# Findings dock: SARIF results re-parsed from "[sarif:...]" comments in
# a .reproj database (WorkspaceController::sarifFindings; the CLI's
# --sarif-in import is the writer).
target_sources(re-gui PRIVATE src/FindingsDock.cpp)

# Project-diff dock: file-vs-file diff of two .reproj databases
# (WorkspaceController::requestProjectDiff/projectDiff — functions
# matched by entry address, compared on name/signature/extent/comments).
target_sources(re-gui PRIVATE src/ProjectDiffDock.cpp)

# Debug dock: live emu/native debugging via a `riscv-decomp --rpc`
# QProcess child speaking the newline-JSON emu* verbs (JSON value type
# from dc/rpcproto.hpp — already in libdc).
target_sources(re-gui PRIVATE src/DebugDock.cpp)

# AI Assist dock (Phase 7): provider-agnostic LLM chat panel.
# AiAssist is the QNetworkAccessManager-backed adapter (OpenAI-
# compatible /chat/completions + Anthropic /v1/messages); AiAssistDock
# is the UI with per-message context attachment.
target_sources(re-gui PRIVATE src/AiAssist.cpp src/AiAssistDock.cpp)

# MCP->GUI bridge (Phase 7): --gui-bridge PORT opens a loopback-only
# (127.0.0.1) newline-JSON TCP server exposing WorkspaceController ops
# to the riscv-decomp MCP server's gui_* tools.
target_sources(re-gui PRIVATE src/GuiBridge.cpp)

# Collaboration conflict dock (Phase 7): CollabSession owns a
# worker-thread dc::CollabClient (re-server / `re-collab serve`) or an
# offline .reproj+.reops SyncEngine session; CollabDock is the UI.
# On Windows the same Schannel loopback TLS relay re-collab sync uses
# (apps/re-server/tls.cpp — compiled in read-only, not modified) gives
# the dock's TLS checkbox a transport; non-Windows hides it.
target_sources(re-gui PRIVATE src/CollabSession.cpp src/CollabDock.cpp)
if(WIN32)
    target_sources(re-gui PRIVATE ../re-server/tls.cpp)
    target_link_libraries(re-gui PRIVATE secur32 ws2_32 crypt32)
endif()

# Embedded interactive scripting console dock (WorkspaceController-backed,
# no external Python runtime required).
target_sources(re-gui PRIVATE src/ScriptDock.cpp)

# Stage the supported-architectures reference PDF beside re-gui.exe so
# Help -> Supported Architectures (PDF)... works directly from the app dir.
if(EXISTS "${CMAKE_SOURCE_DIR}/docs/crucible-architectures.pdf")
    add_custom_command(TARGET re-gui POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${CMAKE_SOURCE_DIR}/docs/crucible-architectures.pdf"
                "$<TARGET_FILE_DIR:re-gui>/crucible-architectures.pdf"
        COMMENT "Staging crucible-architectures.pdf beside re-gui.exe"
        VERBATIM)
endif()
