#pragma once

#include "dc/arch.hpp"

#include <cstdint>
#include <span>
#include <vector>

namespace dc {

// ---- .eh_frame / .gcc_except_table (exception-handling landing pads) ----
//
// C++ binaries route throws through the Itanium C++ ABI LSDA: each FDE's
// augmentation carries an LSDA pointer into .gcc_except_table, whose
// call-site table maps code ranges (call instructions that may throw) to
// landing-pad addresses plus action records (catch/cleanup filters).
// This parser recovers that mapping so consumers can annotate call sites
// with their exceptional edge instead of seeing a bare call.
//
// Scope of the v1 decoder (honest limits — see src/ehframe.cpp):
//   * .eh_frame CIE/FDE records: DWARF32 and DWARF64 lengths, CIE
//     augmentation letters 'z'/'R'/'P'/'L'/'S'/'G'. FDE pointer encoding
//     (the 'R' byte) supports absptr/udata/sdata/uleb/sleb/pcrel; the
//     'aligned' application bit, textrel/datarel/funcrel bases, and
//     indirect pointers outside the section are unsupported and make the
//     affected record decode honestly incomplete (skipped/0, never
//     guessed). 'B' and unknown augmentation letters invalidate the CIE.
//   * LSDA: landing-pad base, type-table encoding byte, call-site table
//     encoding + entries, and the first-level action record (raw type
//     filter index + next-action offset) per call site.
//   * NOT decoded: the type table / type_info objects (catch-type
//     identities), action chains beyond the first record, and the LSDA
//     region's end (it has no explicit length — decoding is bounded by
//     the call-site table length and action-record sanity).
//
// All addresses are absolute VAs produced by applying the section's load
// address to pcrel/absptr encodings; `ehFrameAddr`/`exceptTableAddr` are
// the sections' virtual addresses (sh_addr / ImageSection::addr).

// One call-site-table entry: the machine-code range a potentially
// throwing call occupies, plus where unwinding resumes.
struct EhCallSite {
    Addr start = 0;        // absolute VA of the first covered instruction
    Addr end = 0;          // exclusive end of the covered range
    Addr landingPad = 0;   // absolute VA of the landing pad; 0 = the
                           // entry has no landing pad (cleanup-only or
                           // rethrow path — lp offset 0 in the table)
    bool hasAction = false;  // action field nonzero: an action record exists
    int32_t typeFilter = 0;  // first action record's type filter index
                             // (raw sdata4: negative = catch clause index
                             // into the undecoded type table, positive =
                             // exception-spec, 0 = cleanup)
    uint32_t nextAction = 0;  // offset of the next action record within
                              // the action table (0 = chain end)
};

// One decoded FDE: the function's extent plus its exception metadata.
struct EhFde {
    Addr lowPc = 0;      // FDE initial_location (function start)
    Addr highPc = 0;     // exclusive end (lowPc + range)
    Addr personality = 0;  // CIE personality routine VA; 0 = none/undecoded
    Addr lsda = 0;         // decoded LSDA pointer (VA in .gcc_except_table);
                           // 0 = no LSDA / undecodable
    std::vector<EhCallSite> callSites;  // sorted by start
};

// The parsed exception-handling view of one image. `ok` reports whether
// the .eh_frame section itself parsed at all; individual FDEs/CIEs that
// failed validation are skipped without invalidating the rest.
struct EhFrameInfo {
    bool ok = false;            // .eh_frame section was present and yielded >=1 record
    bool hasExceptTable = false;  // .gcc_except_table section was supplied
    std::vector<EhFde> fdes;    // in .eh_frame order

    // First FDE whose [lowPc, highPc) contains `pc`, or nullptr.
    const EhFde* fdeFor(Addr pc) const;
    // Call-site entry of `fde` covering `pc` ([start, end)), or nullptr.
    // Call sites are sorted by start; a linear scan is fine (tables are
    // small and non-overlapping in practice).
    static const EhCallSite* callSiteCovering(const EhFde& fde, Addr pc);
};

// Parses .eh_frame + .gcc_except_table section bytes into an EhFrameInfo.
// `ehFrameAddr`/`exceptTableAddr` are the sections' virtual addresses —
// required because FDE pc_begin and LSDA pointers are pcrel-encoded
// against their own field addresses. `addrSize` is the target pointer
// size in bytes (4 for RV32, 8 for RV64/x86-64/AArch64); it only matters
// for DW_EH_PE_absptr encodings — pcrel|sdataN encodings dominate real
// .eh_frame output. Empty/malformed inputs yield ok=false (or partially
// populated fdes) — never a guess.
EhFrameInfo parseEhFrameSections(std::span<const uint8_t> ehFrame,
                                 Addr ehFrameAddr,
                                 std::span<const uint8_t> exceptTable,
                                 Addr exceptTableAddr,
                                 uint32_t addrSize = 8);

}  // namespace dc
