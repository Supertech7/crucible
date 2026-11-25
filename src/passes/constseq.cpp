#include "passes_internal.hpp"

namespace dc {
using namespace detail;


std::vector<ConstInitRegion> recoverConstInitRegions(const Function& fn,
                                                     const ProgramView& elf, const ArchInfo& arch) {
    std::vector<ConstInitRegion> out;
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return out;

    // Lazily computed dominator info — only slot-assign candidates need it.
    ConstDomInfo dom;
    bool domTried = false;

    for (int bi = 0; bi < n; ++bi) {
        const auto& stmts = fn.blocks[bi].stmts;
        for (size_t i = 0; i < stmts.size();) {
            ConstCand first;
            if (!classifyConstStore(stmts[i], first, arch)) { ++i; continue; }
            first.stmt = i;
            // Maximal run of compatible candidates.
            std::vector<ConstCand> run{first};
            size_t j = i + 1;
            for (; j < stmts.size(); ++j) {
                ConstCand e;
                if (!classifyConstStore(stmts[j], e, arch)) break;
                if (!constCandCompatible(run.front(), e, arch)) break;
                e.stmt = j;
                run.push_back(std::move(e));
            }
            // Only slot candidates need dominators; check cheaply first.
            bool needsDom = false;
            for (const auto& e : run)
                if (e.group == 0) { needsDom = true; break; }
            if (needsDom && !domTried) {
                dom = constDomInfo(fn, arch);
                domTried = true;
            }
            collectConstRegions(fn, dom, elf, bi, run, out, arch);
            i = j;
        }
    }
    return out;
}


std::vector<ConstInitRegion> applyConstInitRecovery(Function& fn,
                                                   const ProgramView& elf, const ArchInfo& arch) {
    std::vector<ConstInitRegion> regions = recoverConstInitRegions(fn, elf, arch);
    if (regions.empty()) return regions;

    // Erase covered statement ranges. Regions were collected in block order
    // and stmt order, so per block the ranges are already sorted; erase
    // back-to-front to keep earlier indices valid.
    std::unordered_map<int, std::vector<std::pair<size_t, size_t>>> byBlock;
    for (const auto& r : regions)
        byBlock[r.block].push_back({r.firstStmt, r.firstStmt + r.stmtCount});
    for (auto& [bi, ranges] : byBlock) {
        if (bi < 0 || bi >= static_cast<int>(fn.blocks.size())) continue;
        auto& stmts = fn.blocks[bi].stmts;
        std::sort(ranges.begin(), ranges.end());
        for (auto it = ranges.rbegin(); it != ranges.rend(); ++it) {
            const size_t lo = it->first, hi = std::min(it->second, stmts.size());
            if (lo < hi) stmts.erase(stmts.begin() + lo, stmts.begin() + hi);
        }
    }
    return regions;
}

}  // namespace dc
