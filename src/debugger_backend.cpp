// IDebuggerBackend concrete implementation over the existing emulation
// machinery — see include/dc/debugger.hpp for the contract and scope
// notes. This file lives in lib dc_gdbemu (not dc) for the same
// static-lib-cycle reason as gdbemu_adapters.cpp: it instantiates
// Arm64GdbEmu/X64GdbEmu/Rv64GdbEmu, which wrap engines in
// dc_arm_emu/dc_x64_emu/dc_rv64_emu that reach back into dc.
//
// EmuDebuggerBackend is the session layer the --rpc emu* methods used
// to carry inline: it owns the GdbEmu machine adapter, the concrete
// engine (for lastError()), the pc-match breakpoint set, and the
// open-time entry/args/symbols. The step loop is the old emuStepUntil
// verbatim — breakpoints are pc-match checks evaluated after EVERY
// step on every forward-run path (stepN/run); watchpoint hits surface
// as rc -5 on engines with access hooks (RV32 only).
//
// EmuDebuggerBackend::open absorbs the old emuOpen dispatch: BinaryImage
// supplies arch + materialized segments for the 64-bit engines (plus a
// private stack via the same mapStack probe order as imagepipe.cpp);
// RV32 reloads through ElfFile because dc::Emulator consumes ElfFile,
// not flat segments.

#include "dc/debugger.hpp"

#include "dc/arm64_interp.hpp"
#include "dc/elf.hpp"
#include "dc/image.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <cstring>
#include <type_traits>
#include <utility>

namespace dc {

namespace {

// Maps every materialized segment of `img` into `emu` — same caps and
// logic as imagepipe.cpp's mapImageSegmentsForEmu (64 MiB/region,
// 512 MiB total; oversized regions skipped).
template <typename Emu>
bool mapImageSegmentsForEmu(const BinaryImage& img, Emu& emu) {
    uint64_t totalBytes = 0;
    constexpr uint64_t kMaxRegionBytes = 64ull << 20;
    constexpr uint64_t kMaxTotalBytes = 512ull << 20;
    for (const auto& seg : img.segments) {
        if (seg.memsz == 0) continue;
        if (seg.memsz > kMaxRegionBytes ||
            totalBytes + seg.memsz > kMaxTotalBytes)
            continue;
        auto bytes = img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
        if (!bytes) return false;
        if (!emu.map(seg.vaddr, bytes->data(), bytes->size())) return false;
        totalBytes += seg.memsz;
    }
    return true;
}

// Private 1 MiB stack; mapStack() rejects overlaps, so probe candidate
// bases high-first (same order as imagepipe.cpp's mapEmuStackRegion).
template <typename Emu>
bool mapEmuStackRegion(Emu& emu) {
    static constexpr Addr kBases[] = {
        0x7f000000, 0x60000000, 0x50000000, 0x40000000, 0x30000000,
        0x20000000, 0x10000000, 0x08000000};
    for (const Addr base : kBases) {
        if (emu.mapStack(base, 0x100000)) return true;
    }
    return false;
}

using BackendResult = Result<std::unique_ptr<IDebuggerBackend>>;

// Step-out budget: same order as the engines' kStepBudget (interp.hpp)
// so a lost return address degrades to rc -2, not a hang.
constexpr uint64_t kStepBudgetOut = 10000000;

}  // namespace

// ---------------------------------------------------------------------------
// EmuDebuggerBackend
// ---------------------------------------------------------------------------

EmuDebuggerBackend::EmuDebuggerBackend(std::unique_ptr<GdbEmu> view,
                                       std::string archName)
    : view_(std::move(view)), arch_(std::move(archName)) {}

EmuDebuggerBackend::~EmuDebuggerBackend() = default;

// ---- capabilities ----

bool EmuDebuggerBackend::supportsWatchpoints() const {
    return view_->watchpointsSupported();
}
bool EmuDebuggerBackend::supportsReverse() const {
    return view_->reverseSupported();
}
bool EmuDebuggerBackend::supportsStepOver() const {
    // GdbEmu::stepOver() is only meaningfully overridden by the RV32
    // adapter (dc::Emulator::stepOver — real call-step-over); the
    // 64-bit adapters inherit the step() default. The arch tag is the
    // honest capability signal until/unless GdbEmu grows a query.
    return arch_ == "rv32";
}

// ---- machine access (forwards to the GdbEmu adapter) ----

const std::vector<GdbRegDesc>& EmuDebuggerBackend::regDesc() const {
    return view_->regDesc();
}
bool EmuDebuggerBackend::regRead(int idx, uint8_t* out,
                                 size_t nbytes) const {
    return view_->regRead(idx, out, nbytes);
}
bool EmuDebuggerBackend::regWrite(int idx, const uint8_t* in,
                                  size_t nbytes) {
    return view_->regWrite(idx, in, nbytes);
}
Addr EmuDebuggerBackend::pc() const { return view_->pc(); }
void EmuDebuggerBackend::setPc(Addr pc) { view_->setPc(pc); }
uint64_t EmuDebuggerBackend::steps() const { return view_->steps(); }
bool EmuDebuggerBackend::readMem(Addr addr, uint32_t size,
                                 uint64_t& out) const {
    return view_->readMem(addr, size, out);
}
bool EmuDebuggerBackend::writeMem(Addr addr, uint32_t size,
                                  uint64_t val) {
    return view_->writeMem(addr, size, val);
}
size_t EmuDebuggerBackend::regionCount() const {
    return view_->regionCount();
}
Addr EmuDebuggerBackend::regionBase(size_t i) const {
    return view_->regionBase(i);
}
uint64_t EmuDebuggerBackend::regionSize(size_t i) const {
    return view_->regionSize(i);
}
bool EmuDebuggerBackend::regionWritable(size_t i) const {
    return view_->regionWritable(i);
}

// ---- lifecycle ----

void EmuDebuggerBackend::reset(Addr entry,
                               const std::vector<uint64_t>& args) {
    view_->reset(entry, args);
    entry_ = entry;
    args_ = args;
    // Breakpoints are session state tied to the current run — a reset
    // drops them (documented RPC behavior, kept verbatim).
    breakpoints_.clear();
    lastBpHit_ = 0;
}

// ---- execution ----

DebugRunResult EmuDebuggerBackend::unsupportedResult() const {
    DebugRunResult r;
    r.rc = -4;  // unsupported
    r.pc = view_->pc();
    r.steps = view_->steps();
    return r;
}

DebugRunResult EmuDebuggerBackend::runToStepTarget(uint64_t target) {
    DebugRunResult r;
    int rc = 0;
    const bool watch = view_->watchpointsSupported();
    const size_t hitsBefore =
        watch ? view_->watchHits().size() : 0;
    const bool bps = !breakpoints_.empty();
    while (view_->steps() < target) {
        const uint64_t before = view_->steps();
        rc = view_->step();
        if (rc != 0 || view_->steps() == before) break;
        if (watch && view_->watchHits().size() > hitsBefore) {
            rc = -5;  // watchpoint hit
            break;
        }
        if (bps && breakpoints_.count(view_->pc()) != 0) {
            lastBpHit_ = view_->pc();
            rc = -6;  // breakpoint hit
            break;
        }
    }
    r.rc = rc;
    r.pc = view_->pc();
    r.steps = view_->steps();
    return r;
}

DebugRunResult EmuDebuggerBackend::stepN(uint64_t n) {
    const uint64_t cur = view_->steps();
    // Saturating add: a huge n must not wrap the target backwards.
    const uint64_t target =
        n > ~uint64_t{0} - cur ? ~uint64_t{0} : cur + n;
    return runToStepTarget(target);
}

DebugRunResult EmuDebuggerBackend::run(uint64_t maxSteps) {
    // Absolute since-reset budget (the emuRun maxSteps convention).
    return runToStepTarget(maxSteps);
}

DebugRunResult EmuDebuggerBackend::stepOver() {
    if (!supportsStepOver()) return unsupportedResult();
    // The engine runs the whole step-over internally, so breakpoints
    // and watchpoints are checked once, after it returns (documented
    // limitation — see debugger.hpp).
    const size_t hitsBefore = view_->watchHits().size();
    const int rc = view_->stepOver();
    DebugRunResult r;
    r.rc = rc;
    r.pc = view_->pc();
    r.steps = view_->steps();
    if (rc == 0) {
        if (view_->watchpointsSupported() &&
            view_->watchHits().size() > hitsBefore) {
            r.rc = -5;
        } else if (!breakpoints_.empty() &&
                   breakpoints_.count(view_->pc()) != 0) {
            lastBpHit_ = view_->pc();
            r.rc = -6;
        }
    }
    return r;
}

DebugRunResult EmuDebuggerBackend::stepOut() {
    // Link-register step-out (see debugger.hpp): snapshot the ABI link
    // register — "ra" (x1) on RISC-V, "x30" (lr) on AArch64 — then step
    // until pc reaches that address, i.e. until the current call
    // returns. No frame info is consulted: this is the standard
    // fallback for engines without call-stack visibility, honest about
    // its limits (a callee that never returns to the link value runs
    // to the step budget; breakpoints/watchpoints still stop it).
    // x86-64 stays unsupported — ret pops the stack, there is no link
    // register to track.
    if (!supportsStepOut()) return unsupportedResult();
    const char* linkName = arch_ == "aarch64" ? "x30" : "ra";
    const auto& descs = view_->regDesc();
    int linkIdx = -1;
    for (size_t i = 0; i < descs.size(); ++i) {
        if (std::strcmp(descs[i].name, linkName) == 0) {
            linkIdx = static_cast<int>(i);
            break;
        }
    }
    if (linkIdx < 0) return unsupportedResult();
    const uint64_t retPc = view_->regValue(linkIdx);

    // Same step-loop shape as runToStepTarget plus the pc == retPc
    // exit; budget-capped so a lost return address cannot spin forever
    // (the engines' own lifetime budget would fire first anyway).
    const uint64_t cur = view_->steps();
    const uint64_t target =
        kStepBudgetOut > ~uint64_t{0} - cur ? ~uint64_t{0} : cur + kStepBudgetOut;
    const bool watch = view_->watchpointsSupported();
    const size_t hitsBefore = watch ? view_->watchHits().size() : 0;
    const bool bps = !breakpoints_.empty();
    int rc = 0;
    while (view_->steps() < target) {
        if (view_->pc() == retPc) break;  // returned to the caller
        const uint64_t before = view_->steps();
        rc = view_->step();
        if (rc != 0 || view_->steps() == before) break;
        if (watch && view_->watchHits().size() > hitsBefore) {
            rc = -5;
            break;
        }
        if (bps && breakpoints_.count(view_->pc()) != 0) {
            lastBpHit_ = view_->pc();
            rc = -6;
            break;
        }
    }
    if (rc == 0 && view_->steps() >= target && view_->pc() != retPc)
        rc = -2;  // step-out budget exhausted without reaching retPc
    DebugRunResult r;
    r.rc = rc;
    r.pc = view_->pc();
    r.steps = view_->steps();
    return r;
}

// ---- breakpoints ----

bool EmuDebuggerBackend::addBreakpoint(Addr addr) {
    return breakpoints_.insert(addr).second;
}
bool EmuDebuggerBackend::removeBreakpoint(Addr addr) {
    const bool removed = breakpoints_.erase(addr) != 0;
    // Any removal clears the recorded hit (the old emuUnbreak rule).
    lastBpHit_ = 0;
    return removed;
}
void EmuDebuggerBackend::clearBreakpoints() {
    breakpoints_.clear();
    lastBpHit_ = 0;
}
std::vector<Addr> EmuDebuggerBackend::breakpoints() const {
    return std::vector<Addr>(breakpoints_.begin(), breakpoints_.end());
}
Addr EmuDebuggerBackend::lastBreakpointHit() const { return lastBpHit_; }

// ---- watchpoints ----

bool EmuDebuggerBackend::addWatchpoint(Addr addr, uint32_t size,
                                       WatchKind kind) {
    return view_->addWatchpoint(addr, size, kind);
}
void EmuDebuggerBackend::clearWatchpoints() { view_->clearWatchpoints(); }
void EmuDebuggerBackend::clearWatchHits() { view_->clearWatchHits(); }
const std::deque<WatchHit>& EmuDebuggerBackend::watchHits() const {
    return view_->watchHits();
}

// ---- reverse execution ----

bool EmuDebuggerBackend::rewind(uint64_t nSteps) {
    return view_->rewind(nSteps);
}
bool EmuDebuggerBackend::rewindTo(Addr pc) { return view_->rewindTo(pc); }
bool EmuDebuggerBackend::tracing() const { return view_->tracing(); }
bool EmuDebuggerBackend::enableReverse(uint64_t capacity) {
    if (capacity == 0 || !view_->reverseSupported() || view_->tracing())
        return false;
    view_->startTrace(TraceMode::WritesOnly, capacity);
    return true;
}

// ---- session metadata ----

std::string EmuDebuggerBackend::lastError() const {
    // Same rule as the old emuEngineError(): the concrete engines own
    // the diagnostic; the RV32 Emulator exposes none -> "".
    if (arm64_) return arm64_->lastError();
    if (x64_) return x64_->lastError();
    if (rv64_) return rv64_->lastError();
    return "";
}

// ---------------------------------------------------------------------------
// open(): image load + engine/adapter construction (the old emuOpen path)
// ---------------------------------------------------------------------------

Result<std::unique_ptr<IDebuggerBackend>> EmuDebuggerBackend::openRv32(
    const std::string& path, const ElfFile& elfFile, Addr imageEntry,
    EmuImageInfo& info) {
    (void)path;
    auto emuRes = Emulator::create(elfFile);
    if (!emuRes) return BackendResult::failure(emuRes.error);
    auto eng = std::make_unique<Emulator>(std::move(emuRes.value));
    Emulator* const ep = eng.get();
    auto dbg = std::make_unique<EmuDebuggerBackend>(
        std::make_unique<Rv32GdbEmu>(*ep), "rv32");
    dbg->rv32_ = std::move(eng);
    info.arch = "rv32";
    info.entry = imageEntry;
    for (const ElfSymbol& sym : elfFile.symbols()) {
        if (sym.shndx != 0 && !sym.name.empty())
            info.symbols.emplace_back(sym.name, sym.value);
    }
    dbg->symbols_ = info.symbols;
    return BackendResult::success(std::move(dbg));
}

template <typename Emu>
Result<std::unique_ptr<IDebuggerBackend>> EmuDebuggerBackend::openImageEmu(
    const std::string& path, const BinaryImage& img, EmuImageInfo& info) {
    (void)path;
    auto emu = std::make_unique<Emu>();
    if (!mapImageSegmentsForEmu(img, *emu) || !mapEmuStackRegion(*emu)) {
        return BackendResult::failure("failed to map image memory");
    }
    Emu* const ep = emu.get();
    std::unique_ptr<GdbEmu> view;
    std::string archName;
    // Stash the engine in the right member, then adapt it.
    auto dbg = std::make_unique<EmuDebuggerBackend>(nullptr, "");
    if constexpr (std::is_same_v<Emu, Arm64Emu>) {
        dbg->arm64_ = std::move(emu);
        view = std::make_unique<Arm64GdbEmu>(*ep);
        archName = "aarch64";
    } else if constexpr (std::is_same_v<Emu, X64Emu>) {
        dbg->x64_ = std::move(emu);
        view = std::make_unique<X64GdbEmu>(*ep);
        archName = "x86-64";
    } else {
        dbg->rv64_ = std::move(emu);
        view = std::make_unique<Rv64GdbEmu>(*ep);
        archName = "rv64";
    }
    dbg->view_ = std::move(view);
    dbg->arch_ = archName;
    info.arch = archName;
    info.entry = img.entry();
    for (const ImageSymbol& sym : img.symbols) {
        if (sym.kind != SymbolKind::External && !sym.name.empty())
            info.symbols.emplace_back(sym.name, sym.value);
    }
    for (const ImageSymbol& sym : img.exports) {
        if (!sym.name.empty()) info.symbols.emplace_back(sym.name, sym.value);
    }
    dbg->symbols_ = info.symbols;
    return BackendResult::success(std::move(dbg));
}

Result<std::unique_ptr<IDebuggerBackend>> EmuDebuggerBackend::open(
    const std::string& path, const EmuOpenParams& params,
    EmuImageInfo& info) {
    // Generic image load: authoritative arch + materialized segments.
    Result<BinaryImage> imgRes;
    if (params.rawBase) {
        RawImageOptions ro;
        ro.base = *params.rawBase;
        if (params.archHint) ro.arch = *params.archHint;
        imgRes = BinaryImage::loadRawImage(path, ro);
    } else {
        imgRes = BinaryImage::load(path);
    }
    if (!imgRes) {
        // ELF32 fallback: the generic dispatcher may decline inputs the
        // ELF32 loader still accepts (RV32 is the only ELF32 engine).
        auto elfRes =
            params.rawBase ? ElfFile::loadRaw(path, *params.rawBase)
                           : ElfFile::load(path);
        if (!elfRes) return BackendResult::failure(imgRes.error);
        return openRv32(path, elfRes.value, elfRes.value.entry(), info);
    }
    BinaryImage img = std::move(imgRes.value);
    const ArchId archId = img.arch();

    if (archId == ArchId::RV32) {
        // RV32: Emulator needs ElfFile; reload like imagepipe does.
        auto elfRes =
            params.rawBase ? ElfFile::loadRaw(path, *params.rawBase)
                           : ElfFile::load(path);
        if (!elfRes) {
            return BackendResult::failure(
                "rv32 emulation needs an ELF32 input ('" + path + "': " +
                elfRes.error + ")");
        }
        return openRv32(path, elfRes.value, img.entry(), info);
    }
    if (archId == ArchId::AARCH64) {
        return openImageEmu<Arm64Emu>(path, img, info);
    }
    if (archId == ArchId::X64) {
        return openImageEmu<X64Emu>(path, img, info);
    }
    if (archId == ArchId::RV64) {
        return openImageEmu<Rv64Emu>(path, img, info);
    }
    const ArchInfo* ai = archById(archId);
    return BackendResult::failure(
        "no execution engine for architecture '" +
        (ai ? ai->name : std::to_string(static_cast<int>(archId))) +
        "' (supported: rv32 ELF/raw, rv64, aarch64, x86-64)");
}

}  // namespace dc
