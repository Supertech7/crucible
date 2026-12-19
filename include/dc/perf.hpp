#pragma once

// Lightweight aggregate performance counters for diagnosing pipeline cost
// distribution. Enabled with DC_PERF=1; near-zero overhead when disabled
// (one predictable branch per scope). Counters are atomics because emission
// parallelizes across functions. Diagnostic-only tooling — not part of any
// correctness contract.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>

namespace dc {
namespace perf {

inline bool enabled() {
    static const bool on = [] {
#ifdef _MSC_VER
        char* buf = nullptr;
        size_t len = 0;
        if (_dupenv_s(&buf, &len, "DC_PERF") != 0 || !buf) return false;
        const bool set = buf[0] != 0 && buf[0] != '0';
        std::free(buf);
        return set;
#else
        const char* v = std::getenv("DC_PERF");
        return v && v[0] != 0 && v[0] != '0';
#endif
    }();
    return on;
}

struct Timer {
    std::atomic<uint64_t> ns{0};
    std::atomic<uint64_t> calls{0};
};

inline Timer inferTypes;
inline Timer specSplit;
inline Timer calleeInfo;
inline Timer argTypesFor;
inline Timer returnsFor;
inline Timer refineArity;
inline Timer cse;
inline Timer xblockCse;
inline Timer splitRegs;
inline Timer coalesceRegs;
inline Timer bodyEmit;
inline Timer emitterCtor;

inline Timer arityCalc;
inline std::atomic<uint64_t> arityScanHits{0};
inline std::atomic<uint64_t> arityDetHits{0};
inline std::atomic<uint64_t> arityComputes{0};
inline std::atomic<uint64_t> arityInProgress{0};
inline std::atomic<uint64_t> specFullPath{0};
inline std::atomic<uint64_t> specKept{0};
inline std::atomic<uint64_t> calleeInfoMisses{0};
inline std::atomic<uint64_t> snapshotHits{0};
inline std::atomic<uint64_t> computeWithFn{0};
inline std::atomic<uint64_t> computeEmpty{0};

struct Scope {
    Timer& t;
    std::chrono::steady_clock::time_point t0;
    explicit Scope(Timer& timer)
        : t(timer), t0(std::chrono::steady_clock::now()) {}
    ~Scope() {
        const uint64_t d = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());
        t.ns.fetch_add(d, std::memory_order_relaxed);
        t.calls.fetch_add(1, std::memory_order_relaxed);
    }
};

// PERF_SCOPE(dc::perf::inferTypes) — times the enclosing scope when enabled.
#define PERF_CONCAT_INNER(a, b) a##b
#define PERF_CONCAT(a, b) PERF_CONCAT_INNER(a, b)
#define PERF_SCOPE(timer)                                              \
    std::optional<::dc::perf::Scope> PERF_CONCAT(_perfScope, __LINE__); \
    if (::dc::perf::enabled()) PERF_CONCAT(_perfScope, __LINE__).emplace(timer)

inline void report() {
    if (!enabled()) return;
    const auto line = [](const char* name, const Timer& t) {
        const double ms = static_cast<double>(t.ns.load()) / 1e6;
        std::fprintf(stderr, "perf: %-16s ms=%.1f calls=%llu\n", name, ms,
                     static_cast<unsigned long long>(t.calls.load()));
    };
    line("inferTypes", inferTypes);
    line("specSplit", specSplit);
    line("calleeInfo", calleeInfo);
    line("argTypesFor", argTypesFor);
    line("returnsFor", returnsFor);
    line("refineArity", refineArity);
    line("cse", cse);
    line("xblockCse", xblockCse);
    line("splitRegs", splitRegs);
    line("coalesceRegs", coalesceRegs);
    line("emitterCtor", emitterCtor);
    line("bodyEmit", bodyEmit);
    line("arityCalc", arityCalc);
    std::fprintf(stderr, "perf: arityScanHits=%llu arityDetHits=%llu arityComputes=%llu arityInProgress=%llu\n",
                 static_cast<unsigned long long>(arityScanHits.load()),
                 static_cast<unsigned long long>(arityDetHits.load()),
                 static_cast<unsigned long long>(arityComputes.load()),
                 static_cast<unsigned long long>(arityInProgress.load()));
    std::fprintf(stderr, "perf: specFullPath=%llu specKept=%llu calleeInfoMisses=%llu\n",
                 static_cast<unsigned long long>(specFullPath.load()),
                 static_cast<unsigned long long>(specKept.load()),
                 static_cast<unsigned long long>(calleeInfoMisses.load()));
    std::fprintf(stderr, "perf: snapshotHits=%llu computeWithFn=%llu computeEmpty=%llu\n",
                 static_cast<unsigned long long>(snapshotHits.load()),
                 static_cast<unsigned long long>(computeWithFn.load()),
                 static_cast<unsigned long long>(computeEmpty.load()));
}

}  // namespace perf
}  // namespace dc
