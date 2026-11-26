#include "WorkspaceController.hpp"

#include "dc/arch_backend.hpp"
#include "dc/cfg.hpp"
#include "dc/passes.hpp"

#include <QDebug>

#include <algorithm>
#include <cstdio>

WorkspaceController::WorkspaceController(QObject* parent) : QObject(parent) {}
WorkspaceController::~WorkspaceController() = default;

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
    elf_.reset();
    imageView_.reset();
    image_.reset();
    view_ = nullptr;
    imagePath_.clear();

    const std::string p = path.toUtf8().toStdString();

    // Preferred path: ElfFile — the decompiler's native ELF32 loader.
    // (ELF64/PE/Mach-O fail here and fall through to BinaryImage.)
    if (auto elf = dc::ElfFile::load(p)) {
        elf_ = std::make_unique<dc::ElfFile>(std::move(*elf));
        view_ = elf_.get();
    } else {
        // Format-agnostic fallback: ELF64, PE/PE+, Mach-O, Intel HEX,
        // S-record (bare raw binaries are not auto-detected — they need
        // an explicit base via BinaryImage::loadRawImage).
        auto img = dc::BinaryImage::load(p);
        if (!img) {
            const QString msg = QString::fromUtf8(img.error.c_str());
            if (error) *error = msg;
            emit imageLoadFailed(path, msg);
            return false;
        }
        image_ = std::make_unique<dc::BinaryImage>(std::move(*img));
        imageView_ = std::make_unique<dc::ImageProgramView>(*image_);
        view_ = imageView_.get();
    }

    imagePath_ = path;
    emit imageLoaded(path);
    return true;
}

QList<WorkspaceController::FunctionInfo> WorkspaceController::functions() const {
    QList<FunctionInfo> out;
    if (!view_) return out;

    const auto add = [&](const dc::ElfSymbol& s) {
        FunctionInfo fi;
        fi.addr = s.value;
        fi.name = QString::fromUtf8(s.name.c_str());
        if (fi.name.isEmpty()) {
            fi.name = QStringLiteral("sub_0x%1").arg(fi.addr, 0, 16);
        }
        fi.size = s.size;
        out.append(fi);
    };

    for (const dc::ElfSymbol* s : view_->functions()) add(*s);
    for (const dc::ElfSymbol& s : view_->discoveredSymbols()) add(s);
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

QVector<WorkspaceController::DisasmLine> WorkspaceController::disassembleFunction(
    dc::Addr addr) const {
    QVector<DisasmLine> lines;
    if (!view_) return lines;

    const dc::IArchBackend* backend = dc::backendFor(view_->arch());
    if (!backend) return lines;  // arch has no decode backend yet

    // Extent: sized function symbol wins; otherwise bound by the
    // containing section (matches buildFunction's size==0 fallback).
    dc::Addr start = addr;
    dc::Addr end = 0;
    if (const dc::ElfSymbol* sym = view_->functionAt(addr)) {
        start = sym->value;
        if (sym->size != 0) end = start + sym->size;
    }
    if (end == 0 || end <= start) end = view_->sectionEnd(start);
    if (end <= start) return lines;

    const dc::ArchInfo& arch = archInfo();
    const size_t fetch = std::max<size_t>(backend->maxInsnBytes(), 1);
    dc::Addr pc = start;
    // Decode halts are real (data in code, truncated tail); resync by the
    // backend's minimum instruction size and cap total lines so a hostile
    // extent cannot spin the UI.
    size_t guard = 0;
    while (pc < end && guard++ < 200000) {
        auto bytes = view_->view(pc, fetch);
        if (!bytes || bytes->empty()) break;
        const size_t avail =
            std::min<size_t>(bytes->size(), static_cast<size_t>(end - pc));
        auto dec = backend->decode(
            std::span<const uint8_t>(bytes->data(), avail), pc);

        DisasmLine line;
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
            pc = dc::maskAddr(pc + static_cast<dc::Addr>(step), arch);
        } else {
            // Undecodable byte: show it as data and resync.
            const size_t n = std::min<size_t>(avail, 4);
            line.bytes = QStringLiteral("(bad)");
            line.text = QStringLiteral(".byte 0x%1  ; %2")
                            .arg(pc, 0, 16)
                            .arg(QString::fromUtf8(dec.error.c_str()));
            (void)n;
            pc = dc::maskAddr(pc + static_cast<dc::Addr>(backend->minInsnBytes()), arch);
        }
        lines.append(line);
    }
    return lines;
}

std::optional<dc::EmitDocument> WorkspaceController::decompileFunction(
    dc::Addr addr, QString* error) const {
    if (!view_) {
        if (error) *error = QStringLiteral("no image loaded");
        return std::nullopt;
    }

    // Resolve the buildFunction seed: exact function lookup first, then
    // the function/symbol tables by entry address, then a synthesized
    // sub_<addr> seed for executable addresses (mirrors Analyzer's
    // reanalyzeFunction fallback).
    dc::ElfSymbol sym;
    bool found = false;
    if (const dc::ElfSymbol* s = view_->functionAt(addr)) {
        sym = *s;
        found = true;
    } else {
        for (const dc::ElfSymbol* s : view_->functions()) {
            if (s->value == addr) { sym = *s; found = true; break; }
        }
        if (!found) {
            for (const dc::ElfSymbol& s : view_->symbols()) {
                if (s.value == addr) { sym = s; found = true; break; }
            }
        }
        if (!found) {
            for (const dc::ElfSymbol& s : view_->discoveredSymbols()) {
                if (s.value == addr) { sym = s; found = true; break; }
            }
        }
    }
    if (!found) {
        if (!view_->isExecutableAddress(addr)) {
            if (error) *error = QStringLiteral("0x%1 is not an executable address")
                                    .arg(addr, 0, 16);
            return std::nullopt;
        }
        char buf[32];
        std::snprintf(buf, sizeof(buf), "sub_%llx",
                      static_cast<unsigned long long>(addr));
        sym.name = buf;
        sym.value = addr;
    }

    // Same build sequence as cli/pipeline.cpp buildOne().
    const dc::ArchInfo& arch = archInfo();
    auto fn = dc::buildFunction(*view_, sym);
    if (!fn) {
        if (error) *error = QString::fromUtf8(fn.error.c_str());
        return std::nullopt;
    }
    dc::resolveIndirectCallTargets(*fn, *view_, nullptr, arch);
    dc::prepareCalls(*fn, *view_, arch);
    dc::simplifyFunction(*fn, arch);
    dc::foldConstDataLoads(*fn, *view_, nullptr, arch);
    dc::recoverFrame(*fn, arch);

    dc::EmitDocument doc = dc::emitFunction(
        *fn, *view_, /*structure=*/true,
        /*callReturns=*/nullptr, /*callParams=*/nullptr,
        /*typeOverrides=*/nullptr, /*scalarObjects=*/nullptr,
        /*structOverrides=*/nullptr, /*regNames=*/nullptr,
        /*frameSlots=*/nullptr, /*sourceLocs=*/nullptr,
        /*lineMarks=*/nullptr, arch);
    return doc;
}
