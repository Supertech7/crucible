#pragma once

// WorkspaceController — the Phase-4 engine/session seam (BUILD_PLAN
// Phase 4, Workstream 1): the single object views talk to for image
// loading, function/string inventory, disassembly text, and
// decompilation. It wraps libdc in-process (ProgramView + the same
// buildFunction/pass/emit pipeline the CLI uses) — never the CLI binary.
//
// Today the surface is pull-based (views call functions()/strings()/
// decompileFunction() and read the results). Later slices add the
// pub/sub notifications (CursorChanged, SymbolRenamed, TypeChanged,
// FunctionInvalidated, BytesPatched, DebugStateChanged) and the
// background worker pool with cancellation tokens described in the plan;
// views should subscribe to controller signals rather than reaching into
// dc:: types directly so that migration is localized here.

#include "dc/arch.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/image.hpp"
#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <QList>
#include <QObject>
#include <QPair>
#include <QString>
#include <QVector>

#include <cstdint>
#include <memory>
#include <optional>

class WorkspaceController : public QObject {
    Q_OBJECT

public:
    // One row of the function inventory (symbol or discovered function).
    struct FunctionInfo {
        dc::Addr addr = 0;
        QString name;
        quint64 size = 0;
    };

    // One decoded instruction for the linear disassembly view.
    struct DisasmLine {
        dc::Addr addr = 0;
        QString bytes;   // raw instruction bytes, hex
        QString text;    // formatted mnemonic + operands
    };

    explicit WorkspaceController(QObject* parent = nullptr);
    ~WorkspaceController() override;

    WorkspaceController(const WorkspaceController&) = delete;
    WorkspaceController& operator=(const WorkspaceController&) = delete;

    // ---- image lifecycle ----
    bool hasImage() const { return view_ != nullptr; }
    const QString& imagePath() const { return imagePath_; }
    dc::Addr entryPoint() const;

    // Loads `path` through the format-agnostic engine: ElfFile first
    // (the decompiler's native ELF32 path), then BinaryImage::load +
    // ImageProgramView (ELF64, PE/PE+, Mach-O, Intel HEX, S-record;
    // raw needs an explicit base and is not auto-detected). Emits
    // imageLoaded/imageLoadFailed; returns false with `error` filled on
    // failure.
    bool openImage(const QString& path, QString* error = nullptr);

    // ---- inventory (pull API; const, cheap) ----
    QList<FunctionInfo> functions() const;
    // (address, text) pairs from ProgramView::strings().
    QList<QPair<dc::Addr, QString>> strings() const;

    // ---- per-function queries ----
    // Linear decode of the function containing `addr` (or the containing
    // section when no function symbol matches). Uses the view's
    // IArchBackend (RV32/RV64/X64/AArch64 once their backends are linked).
    // Empty when the arch has no backend or the extent is unreadable.
    QVector<DisasmLine> disassembleFunction(dc::Addr addr) const;

    // Runs the decompiler pipeline for the function at `addr` — the same
    // sequence cli/pipeline.cpp's buildOne() uses — and returns the
    // EmitDocument (text + token/source annotations). SYNCHRONOUS: runs
    // on the calling (GUI) thread; move behind a worker before large
    // images. `error` receives the build/emit failure text.
    std::optional<dc::EmitDocument> decompileFunction(dc::Addr addr,
                                                      QString* error = nullptr) const;

signals:
    void imageLoaded(const QString& path);
    void imageLoadFailed(const QString& path, const QString& error);

private:
    QString imagePath_;

    // Ownership order matters: imageView_ borrows *image_, so image_ is
    // declared (and destroyed) after it — members are destroyed in
    // reverse declaration order.
    std::unique_ptr<dc::ElfFile> elf_;
    std::unique_ptr<dc::BinaryImage> image_;
    std::unique_ptr<dc::ImageProgramView> imageView_;
    // Non-owning view of whichever backend is active.
    dc::ProgramView* view_ = nullptr;

    // Arch descriptor for the passes (archById(view_->arch()), RV32
    // fallback for ids without a descriptor).
    const dc::ArchInfo& archInfo() const;
};
