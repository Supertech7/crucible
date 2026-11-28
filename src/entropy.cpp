#include "dc/entropy.hpp"

#include <algorithm>
#include <cmath>

namespace dc {

// SHF_* / SHT_* values (program_view.hpp documents the mapping).
namespace {
constexpr uint32_t kShfAlloc = 0x2;
constexpr uint32_t kShfExecInstr = 0x4;
constexpr uint32_t kShtNoBits = 8;
constexpr size_t kChunkFallback = 1u << 20;  // 1 MiB
}  // namespace

double shannonEntropy(std::span<const uint8_t> data) {
    if (data.empty()) return 0.0;
    size_t counts[256] = {};
    for (const uint8_t b : data) ++counts[b];
    const double n = static_cast<double>(data.size());
    double h = 0.0;
    for (const size_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / n;
        h -= p * std::log2(p);
    }
    return h;
}

std::vector<EntropyWindow> entropyWindows(std::span<const uint8_t> data,
                                          size_t windowSize,
                                          size_t step) {
    std::vector<EntropyWindow> out;
    if (data.empty() || windowSize == 0) return out;
    if (step == 0) step = std::max<size_t>(1, windowSize / 2);
    for (size_t off = 0; off < data.size(); off += step) {
        const size_t len = std::min(windowSize, data.size() - off);
        out.push_back({off, shannonEntropy(data.subspan(off, len))});
    }
    return out;
}

std::vector<EntropyRegion> scanEntropyBytes(
    const std::vector<EntropySectionInput>& sections,
    const EntropyScanOptions& opt) {
    EntropyScanOptions o = opt;
    if (o.step == 0) o.step = std::max<size_t>(1, o.windowSize / 2);
    std::vector<EntropyRegion> regions;

    for (const EntropySectionInput& sec : sections) {
        const auto wins =
            entropyWindows(sec.bytes, o.windowSize, o.step);
        // Accumulate a run of qualifying windows. A window qualifies when
        // its score meets the threshold; the first failure closes the
        // region (no gap tolerance — predictable output).
        bool open = false;
        size_t rStartOff = 0, rEndOff = 0;
        double sum = 0.0, peak = 0.0;
        size_t count = 0;
        const auto closeRegion = [&] {
            if (!open) return;
            const size_t size = rEndOff - rStartOff;
            if (size >= o.minRegionSize) {
                EntropyRegion r;
                r.start = sec.addr + rStartOff;
                r.size = size;
                r.entropy = sum / static_cast<double>(count);
                r.peak = peak;
                r.section = sec.name;
                r.executable = sec.executable;
                regions.push_back(std::move(r));
            }
            open = false;
        };
        for (const EntropyWindow& w : wins) {
            const bool qual = w.entropy >= o.threshold;
            if (!qual) {
                closeRegion();
                continue;
            }
            const size_t wEnd =
                std::min(w.offset + o.windowSize, sec.bytes.size());
            if (!open) {
                open = true;
                rStartOff = w.offset;
                rEndOff = wEnd;
                sum = 0.0;
                peak = 0.0;
                count = 0;
            } else {
                rEndOff = std::max(rEndOff, wEnd);
            }
            sum += w.entropy;
            peak = std::max(peak, w.entropy);
            ++count;
        }
        closeRegion();
    }

    std::sort(regions.begin(), regions.end(),
              [](const EntropyRegion& a, const EntropyRegion& b) {
                  if (a.peak != b.peak) return a.peak > b.peak;
                  return a.start < b.start;
              });
    if (regions.size() > o.maxRegions) regions.resize(o.maxRegions);
    return regions;
}

std::vector<EntropyRegion> scanEntropy(const ProgramView& view,
                                       const EntropyScanOptions& opt) {
    EntropyScanOptions o = opt;
    std::vector<EntropySectionInput> inputs;
    for (const ElfSection& sec : view.sections()) {
        if (o.allocOnly && !(sec.flags & kShfAlloc)) continue;
        if (sec.type == kShtNoBits || sec.size == 0) continue;
        const bool exec = (sec.flags & kShfExecInstr) != 0;
        if (auto bytes = view.view(sec.addr, sec.size); bytes) {
            inputs.push_back({sec.name, sec.addr, *bytes, exec});
            continue;
        }
        // Whole-section view failed (sparse/partial mapping): retry in
        // bounded chunks. Regions cannot merge across chunk boundaries —
        // acceptable for a detection report.
        for (Addr off = 0; off < sec.size; off += kChunkFallback) {
            const size_t len =
                static_cast<size_t>(std::min<Addr>(
                    kChunkFallback, sec.size - off));
            auto chunk = view.view(sec.addr + off, len);
            if (!chunk) continue;
            inputs.push_back({sec.name, sec.addr + off, *chunk, exec});
        }
    }
    return scanEntropyBytes(inputs, o);
}

}  // namespace dc
