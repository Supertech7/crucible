#pragma once

// Format-agnostic program view (BUILD_PLAN Phase-2 prerequisite).
//
// ProgramView is the read-only byte/symbol abstraction the decompiler
// pipeline consumes: CFG building (cfg.cpp), the IR passes
// (resolveIndirectCallTargets / foldConstDataLoads / recoverSwitches /
// const-init recovery), the emission layer, and the dc_disasm Analyzer.
// ElfFile implements it directly; ImageProgramView adapts a
// BinaryImage (ELF64, PE, Mach-O, firmware, raw) onto the same surface
// so the pipeline can run on non-ELF32 images.
//
// The Elf*-prefixed record types below are plain data structs, not
// ELF-specific: they predate the format-agnostic image model and are
// reused verbatim as the ProgramView currency (renaming them is out of
// scope). Adapters convert their native symbol/section models into
// these records.
//
// Contract:
//   * All queries are CONST and read-only. Implementations must be safe
//     for concurrent calls from multiple threads — Analyzer fans
//     buildFunction/resolveIndirectCallTargets out to worker threads
//     while only reading the view.
//   * Returned references, pointers, and spans must remain valid for the
//     lifetime of the view object (same rule ElfFile already follows).
//   * Mutation APIs (renameSymbol*, addDiscoveredSymbol, patching) are
//     deliberately NOT part of the interface — they stay on ElfFile and
//     the CLI layer.
//
// Known adapter gaps (documented, acceptable for Phase 2): there is no
// PLT-stub model (pltExternAt -> nullptr), no DWARF, and extern
// relocation slots are approximated from recorded RelocEntry tables —
// emission on non-ELF images is reduced-feature by design.

#include "dc/arch.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace dc {

// Section record (ELF section-header equivalent). `flags` carries the
// SHF_* bit values consumers already test (SHF_WRITE=0x1, SHF_ALLOC=0x2,
// SHF_EXECINSTR=0x4); `type` carries the SHT_* values where meaningful
// (SHT_NOBITS=8 marks zero-fill/non-file-backed ranges). Adapters map
// their native section permissions onto these bits.
struct ElfSection {
    std::string name;
    uint32_t type = 0;
    uint32_t flags = 0;
    Addr addr = 0;
    uint32_t offset = 0;
    Addr size = 0;
    uint32_t link = 0;
    uint32_t entsize = 0;
};

struct ElfSymbol {
    std::string name;
    Addr value = 0;
    Addr size = 0;
    uint8_t info = 0;
    uint8_t other = 0;
    uint16_t shndx = 0;
};

// An undefined dynamic symbol (SHN_UNDEF) referenced by at least one
// applied relocation. `function` marks call targets (STT_FUNC or any
// JUMP_SLOT reference) versus data objects; the emitter prints
// `extern int32_t name();` / `extern int32_t name;` for them.
struct ElfExternal {
    std::string name;
    bool function = false;
};

// A printable NUL-terminated string discovered in a read-only allocated
// section that no named STT_OBJECT covers (Ghidra's "defined strings").
struct ElfString {
    Addr addr = 0;
    std::string text;
};

class ProgramView {
public:
    virtual ~ProgramView() = default;

    // ---- byte access (through the image's current/relocated view) ----
    // [addr, addr+length) must be fully backed; nullopt otherwise.
    // length==0 yields an engaged empty span (ElfFile::view semantics).
    virtual std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const = 0;
    virtual std::optional<uint32_t> readU32(Addr addr) const = 0;
    virtual std::optional<uint16_t> readU16(Addr addr) const = 0;

    // ---- address classification ----
    // True when `addr` lies in an allocated executable section.
    // Implementations prefer an exec section over a non-exec overlap
    // (crafted images), matching ElfFile::isExecutableAddress.
    virtual bool isExecutableAddress(Addr addr) const = 0;
    // End address of the allocated section containing `addr` (exec
    // preferred on overlap), 0 when unmapped. Used to bound decode and
    // size-0 function extents.
    virtual Addr sectionEnd(Addr addr) const = 0;
    // True when [addr, addr+length) lies fully inside an allocated,
    // non-writable, non-executable, FILE-BACKED section — bytes there
    // are constants, so loads from them can fold.
    virtual bool isReadOnlyData(Addr addr, size_t length) const = 0;

    // ---- identity ----
    // Primary entry point; 0 when the image declares none.
    virtual Addr entry() const = 0;
    // Target architecture (ArchId::RV32/RV64/... as set by the loader —
    // BinaryImage::arch(), RV32 for ELF32). cfg.cpp resolves the
    // decode/lift backend via backendFor(arch()); a view whose arch has
    // no backend fails buildFunction/discoverFunctions cleanly.
    virtual ArchId arch() const = 0;
    // Cheap image fingerprint for --save/--load sanity checks ("is this
    // the same binary?"). Heuristic, not cryptographic.
    virtual uint64_t fingerprint() const = 0;

    // ---- symbols / strings / externals ----
    // Defined function symbols (STT_FUNC equivalent), sorted by address.
    virtual const std::vector<ElfSymbol>& symbols() const = 0;
    // Pointers into symbols() — one per defined function.
    virtual std::vector<const ElfSymbol*> functions() const = 0;
    // Exact-start lookup first, then containment inside a sized symbol;
    // discovered (traversal-found) symbols count as functions too.
    virtual const ElfSymbol* functionAt(Addr addr) const = 0;
    // Named data objects (STT_OBJECT in allocated non-exec sections).
    virtual const std::vector<ElfSymbol>& objects() const = 0;
    virtual const ElfSymbol* objectAt(Addr addr) const = 0;
    // Printable strings in allocated read-only sections, sorted by addr.
    virtual const std::vector<ElfString>& strings() const = 0;
    // Exact-start lookup, then interior references resolve to the
    // containing string.
    virtual const ElfString* stringAt(Addr addr) const = 0;
    // Undefined symbols referenced by relocations/imports, in
    // first-use order. Empty for images without an import model.
    virtual const std::vector<ElfExternal>& externals() const = 0;
    // The undefined symbol whose absolute-address relocation wrote the
    // word at `addr`, or nullptr. `addend`, when non-null, receives the
    // relocation addend.
    virtual const ElfExternal* externAt(Addr addr,
                                        int32_t* addend = nullptr) const = 0;
    // The undefined symbol a PLT stub at `addr` jumps to, or nullptr.
    // Adapters without a PLT model return nullptr.
    virtual const ElfExternal* pltExternAt(Addr addr) const = 0;
    // Functions discovered by traversal/sweep on stripped binaries and
    // registered via ElfFile::addDiscoveredSymbol. Read-only here.
    virtual const std::vector<ElfSymbol>& discoveredSymbols() const = 0;

    // ---- sections ----
    virtual const std::vector<ElfSection>& sections() const = 0;
};

// ---- patch-aware decorator ------------------------------------------------
//
// PatchedProgramView wraps any ProgramView and overlays a session set of
// byte patches on top of the pristine bytes — the view-layer half of the
// collab PatchBytes feature (WorkspaceController::applyBytePatch). It
// exists because ProgramView is read-only by contract: there is no
// mutation API, so patches cannot be written into ElfFile/ImageProgramView
// and must be applied at query time instead.
//
// Semantics (mirroring the GUI's previous query-time overlay):
//   * view()/readU16()/readU32() serve patched bytes; every other query
//     (symbols, sections, classification) delegates untouched — patches
//     never invent or move symbols, they only change the bytes read.
//   * Patch ranges may be unaligned and partial; a read window clips each
//     patch to the intersection, exactly like the old overlay.
//   * Overlapping patches resolve "later wins": patches are stored in
//     arrival order and applied in that order, so a later patch's bytes
//     overwrite an earlier patch's on the overlap.
//   * A read fully outside every patch range delegates to the inner view
//     with zero copies (the common case stays zero-copy).
//
// Implementation notes:
//   * Patch sets are immutable snapshots swapped in via setPatches()
//     (atomic shared_ptr), so concurrent readers on worker threads always
//     see a consistent set — mid-read patch arrival cannot tear a decode.
//   * A read that intersects a patch must return a contiguous span, which
//     the inner view cannot provide (pristine and patched bytes are not
//     adjacent in memory). Such reads are materialized into an
//     append-only arena owned by the decorator: spans stay valid for the
//     lifetime of the view object per the ProgramView contract, and
//     concurrent view() calls are serialized only for the arena append.
//     The arena grows by at most `length` bytes per patched-range read —
//     instruction fetches are a few bytes each, so this is tiny in
//     practice, but it is not reclaimed (documented limit: very long
//     sessions that decompile patched code heavily accumulate it).
//   * Overlap detection uses merged, sorted coverage intervals with a
//     binary search — O(log P) per read where P is the number of
//     disjoint patched regions (patch count itself is session-capped).
//
// Honest limits (inherited from the overlay design):
//   * Patches do not affect symbol/string/section tables — a patched
//     string still reports its pristine text via strings()/stringAt(),
//     and a patch cannot create or resize functions (functionAt,
//     sectionEnd, isExecutableAddress are all delegated).
//   * Patches outside the image's mapped bytes are rejected by the
//     caller before reaching the decorator (applyBytePatch validates
//     backing); a patch whose range the inner view cannot back simply
//     never engages because the read itself fails first.
//   * Consumers that cache lifted results across a patch (e.g. the
//     background Analyzer's xref db, BSim feature sets) keep whatever
//     bytes were live when they ran — the decorator makes each QUERY
//     consistent, not each session artifact.
class PatchedProgramView final : public ProgramView {
public:
    // One patch record: `bytes` written at `addr`. Ranges may be
    // unaligned/partial; `bytes` must be non-empty to take effect.
    struct Patch {
        Addr addr = 0;
        std::vector<uint8_t> bytes;
    };

    explicit PatchedProgramView(const ProgramView& inner) : inner_(inner) {}

    // Replaces the active patch set (arrival order preserved — later
    // entries win on overlap). Cheap; called on patch arrival, never on
    // the read path. Safe to call concurrently with reads.
    void setPatches(std::vector<Patch> patches) {
        patches_.store(makeSet(std::move(patches)),
                       std::memory_order_release);
    }

    // The wrapped pristine view (for callers that need concrete-type
    // access, e.g. dynamic_cast<ElfFile*> for mutable symbol tables).
    const ProgramView& inner() const { return inner_; }

    // ---- byte access (patched) ----
    std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const override {
        if (length == 0) return inner_.view(addr, 0);
        const std::shared_ptr<const PatchSet> ps =
            patches_.load(std::memory_order_acquire);
        if (ps && ps->coverageOverlaps(addr, length)) {
            auto base = inner_.view(addr, length);
            if (!base) return std::nullopt;
            // Materialize pristine+patched into the arena. The span
            // stays valid for the life of this view (append-only deque
            // of vectors — push_back never moves existing elements).
            std::vector<uint8_t> buf(base->begin(), base->end());
            const Addr wend = addr + static_cast<Addr>(buf.size());
            for (const Patch& p : ps->patches) {
                if (p.bytes.empty()) continue;
                const Addr pend =
                    p.addr + static_cast<Addr>(p.bytes.size());
                if (p.addr >= wend || addr >= pend) continue;
                const Addr lo = std::max(addr, p.addr);
                const Addr hi = std::min(wend, pend);
                const size_t off = static_cast<size_t>(lo - addr);
                const size_t poff = static_cast<size_t>(lo - p.addr);
                const size_t n = static_cast<size_t>(hi - lo);
                std::memcpy(buf.data() + off, p.bytes.data() + poff, n);
            }
            std::lock_guard<std::mutex> lk(arenaMutex_);
            arena_.push_back(std::move(buf));
            const std::vector<uint8_t>& v = arena_.back();
            return std::span<const uint8_t>(v.data(), v.size());
        }
        return inner_.view(addr, length);
    }

    std::optional<uint32_t> readU32(Addr addr) const override {
        auto b = view(addr, 4);
        if (!b || b->size() < 4) return std::nullopt;
        const uint8_t* p = b->data();
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }

    std::optional<uint16_t> readU16(Addr addr) const override {
        auto b = view(addr, 2);
        if (!b || b->size() < 2) return std::nullopt;
        const uint8_t* p = b->data();
        return static_cast<uint16_t>(p[0] | (p[1] << 8));
    }

    // ---- everything else delegates to the pristine view ----
    bool isExecutableAddress(Addr addr) const override {
        return inner_.isExecutableAddress(addr);
    }
    Addr sectionEnd(Addr addr) const override {
        return inner_.sectionEnd(addr);
    }
    bool isReadOnlyData(Addr addr, size_t length) const override {
        return inner_.isReadOnlyData(addr, length);
    }
    Addr entry() const override { return inner_.entry(); }
    ArchId arch() const override { return inner_.arch(); }
    uint64_t fingerprint() const override { return inner_.fingerprint(); }
    const std::vector<ElfSymbol>& symbols() const override {
        return inner_.symbols();
    }
    std::vector<const ElfSymbol*> functions() const override {
        return inner_.functions();
    }
    const ElfSymbol* functionAt(Addr addr) const override {
        return inner_.functionAt(addr);
    }
    const std::vector<ElfSymbol>& objects() const override {
        return inner_.objects();
    }
    const ElfSymbol* objectAt(Addr addr) const override {
        return inner_.objectAt(addr);
    }
    const std::vector<ElfString>& strings() const override {
        return inner_.strings();
    }
    const ElfString* stringAt(Addr addr) const override {
        return inner_.stringAt(addr);
    }
    const std::vector<ElfExternal>& externals() const override {
        return inner_.externals();
    }
    const ElfExternal* externAt(Addr addr,
                                int32_t* addend = nullptr) const override {
        return inner_.externAt(addr, addend);
    }
    const ElfExternal* pltExternAt(Addr addr) const override {
        return inner_.pltExternAt(addr);
    }
    const std::vector<ElfSymbol>& discoveredSymbols() const override {
        return inner_.discoveredSymbols();
    }
    const std::vector<ElfSection>& sections() const override {
        return inner_.sections();
    }

private:
    // Immutable patch snapshot: `patches` in arrival order (application
    // order — later wins); `coverage` the merged, sorted, disjoint
    // [start,end) intervals for binary-search overlap tests.
    struct PatchSet {
        std::vector<Patch> patches;
        std::vector<std::pair<Addr, Addr>> coverage;

        bool coverageOverlaps(Addr addr, size_t len) const {
            if (coverage.empty() || len == 0) return false;
            const Addr end = addr + static_cast<Addr>(len);
            // First interval with start > addr; the interval before it
            // is the only one that can contain `addr` (disjoint+sorted).
            auto it = std::upper_bound(
                coverage.begin(), coverage.end(), addr,
                [](Addr a, const std::pair<Addr, Addr>& iv) {
                    return a < iv.first;
                });
            if (it != coverage.begin() &&
                (it - 1)->second > addr)
                return true;
            return it != coverage.end() && it->first < end;
        }
    };

    static std::shared_ptr<const PatchSet>
    makeSet(std::vector<Patch> patches) {
        auto set = std::make_shared<PatchSet>();
        set->patches = std::move(patches);
        std::vector<std::pair<Addr, Addr>> raw;
        raw.reserve(set->patches.size());
        for (const Patch& p : set->patches) {
            if (p.bytes.empty()) continue;
            const Addr end =
                p.addr + static_cast<Addr>(p.bytes.size());
            if (end < p.addr) continue;  // wrapped range: ignore
            raw.emplace_back(p.addr, end);
        }
        std::sort(raw.begin(), raw.end());
        for (const auto& iv : raw) {
            if (!set->coverage.empty() &&
                iv.first <= set->coverage.back().second) {
                set->coverage.back().second =
                    std::max(set->coverage.back().second, iv.second);
            } else {
                set->coverage.push_back(iv);
            }
        }
        return set;
    }

    const ProgramView& inner_;
    std::atomic<std::shared_ptr<const PatchSet>> patches_;
    // Materialized patched-read buffers. Appended under arenaMutex_;
    // never cleared or reordered, so spans handed out stay valid.
    mutable std::mutex arenaMutex_;
    mutable std::deque<std::vector<uint8_t>> arena_;
};

}  // namespace dc
