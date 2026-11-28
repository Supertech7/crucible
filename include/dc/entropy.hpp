#pragma once

// Entropy analysis / packed-region detection (BUILD_PLAN Phase 6,
// deobfuscation WS4 first slice — the "detect high-entropy stubs" half
// of the static/emulated string & unpacking helpers).
//
// shannonEntropy() is the classic order-0 byte entropy in bits per
// byte ([0,8]): 0 for constant data, ~8 for uniformly random bytes.
// Compiled code typically sits around 5-6.5; encrypted/compressed
// blobs and packed sections approach 7.5-8.
//
// entropyWindows() scores a flat byte span at fixed window/step
// intervals; scanEntropyBytes() merges runs of above-threshold windows
// into EntropyRegion records per section; scanEntropy() is the
// ProgramView adapter that feeds it every allocated, file-backed
// section (SHF_ALLOC, non-NOBITS). The --entropy CLI flag prints the
// report.
//
// Slice-1 scope: detection only. No unpacking/emulation yet — regions
// are reported, not decoded. Windows are scored independently; a
// single low-entropy window inside an otherwise packed blob splits
// the region (no gap tolerance — keep it predictable).

#include "dc/program_view.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace dc {

// Order-0 Shannon entropy of `data` in bits per byte, in [0,8].
// Empty input returns 0.
double shannonEntropy(std::span<const uint8_t> data);

struct EntropyScanOptions {
    // Bytes per entropy window. Smaller windows give finer localization
    // but noisier scores; 256 is the conventional choice.
    size_t windowSize = 256;
    // Window stride; 0 -> windowSize / 2 (50% overlap). Must be >= 1.
    size_t step = 0;
    // Bits/byte at or above which a window counts as packed.
    double threshold = 7.0;
    // Regions covering fewer bytes than this are dropped.
    size_t minRegionSize = 512;
    // Cap on reported regions (sorted best-first before the cut).
    size_t maxRegions = 64;
    // Score only allocated, file-backed sections (SHF_ALLOC &&
    // !SHT_NOBITS). Always true for now — the flag exists so a future
    // caller can scan arbitrary overlays.
    bool allocOnly = true;
};

// One scored window: byte offset within its section's span plus the
// window's entropy.
struct EntropyWindow {
    size_t offset = 0;
    double entropy = 0;
};

// Scores `data` at [offset, offset+window) for offset = 0, step, 2*step,
// ... while a full-or-partial window remains (the tail window is clamped
// to the span end). Empty data yields no windows.
std::vector<EntropyWindow> entropyWindows(std::span<const uint8_t> data,
                                          size_t windowSize,
                                          size_t step);

// A maximal run of consecutive above-threshold windows inside one
// section, covering [start, start+size) in that section's vaddr space.
struct EntropyRegion {
    Addr start = 0;          // vaddr of the region's first byte
    size_t size = 0;         // covered byte length
    double entropy = 0;      // mean window entropy across the region
    double peak = 0;         // max single-window entropy
    std::string section;     // containing section name ("" if unknown)
    bool executable = false; // section had SHF_EXECINSTR
};

// Input record for scanEntropyBytes — one file-backed byte span with
// its vaddr base. The ProgramView adapter (scanEntropy) builds these;
// tests can build them directly from synthetic spans.
struct EntropySectionInput {
    std::string name;
    Addr addr = 0;
    std::span<const uint8_t> bytes;
    bool executable = false;
};

// Merges qualifying windows into regions across `sections`, filters by
// minRegionSize, sorts by (peak desc, start asc) — deterministic — and
// caps at opt.maxRegions. Regions never span sections.
std::vector<EntropyRegion> scanEntropyBytes(
    const std::vector<EntropySectionInput>& sections,
    const EntropyScanOptions& opt = {});

// ProgramView adapter: scans every eligible section (see
// EntropyScanOptions::allocOnly). Sections whose bytes are not fully
// view()-backed are retried in 1 MiB chunks so partially-mapped or
// sparse images still get coverage; chunk boundaries never merge
// regions. Sections that fail even chunked are skipped.
std::vector<EntropyRegion> scanEntropy(const ProgramView& view,
                                       const EntropyScanOptions& opt = {});

}  // namespace dc
