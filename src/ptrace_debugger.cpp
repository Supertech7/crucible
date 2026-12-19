// PtraceDebuggerBackend — Linux ptrace(2) implementation of
// IDebuggerBackend for REAL processes. See include/dc/debugger.hpp
// for the contract and the class-level honesty notes; the short
// version:
//
//   * launch via fork + PTRACE_TRACEME + execvp (stopped at the exec
//     SIGTRAP), or attach via PTRACE_ATTACH (stopped at the SIGSTOP);
//     PTRACE_O_TRACEEXEC|PTRACE_O_EXITKILL are set on both paths.
//   * guests: same-arch ELF64 only — x86-64 on x86-64 hosts,
//     aarch64 on aarch64 hosts (the register file is read through
//     PTRACE_GETREGS / PTRACE_GETREGSET NT_PRSTATUS). ELF32 guests,
//     cross-arch guests and non-ELF attach targets are refused at
//     open() with a clear error.
//   * clone/fork/vfork following (bounded): PTRACE_O_TRACECLONE|
//     TRACEFORK|TRACEVFORK are set, so every thread/child the tracee
//     creates is auto-attached and shows up as a PTRACE_EVENT_* /
//     signal stop in waitpid(-1, __WALL). New tracees are tracked in
//     Impl::tids and CONTinued so they run alongside the leader.
//     GROUP-STOP (best-effort all-stop): whenever the LEADER produces
//     a reportable stop (breakpoint hit, surfaced signal, completed
//     step, foreign SIGTRAP), haltAll() SIGSTOPs every other traced
//     tid via tkill and parks their pending stops in deferredStops —
//     they stay ptrace-stopped (registers/memory inspectable through
//     threads()/readMemTid) until the next resume, when waitForStop
//     replays the deferred statuses through the normal classification
//     path. NOT a true all-stop mode: the halt is bounded (an
//     adaptive quiet-drain cap with re-signals, ~sub-second worst
//     case) so tids in uninterruptible sleep may keep
//     running, deferred stops are classified lazily (a tid parked on
//     an unclassified worker breakpoint hit is rewound at detach),
//     and single-tracee sessions skip it entirely (byte-identical
//     legacy behavior). Only the LEADER tid drives DebugRunResult:
//     step/run/breakpoints operate on it. Worker-thread stops are
//     serviced inline:
//     clone-event/fork-event stops are consumed, the initial
//     ptrace-generated stop of each new tracee is suppressed,
//     non-SIGTRAP signals are forwarded (job-control stop signals
//     suppressed — documented), and SIGTRAPs get a real
//     classification: a software-breakpoint hit on a worker (shared
//     mm for clone threads) is restored/rewound on THAT tid and
//     re-armed after a per-tid single-step; a bp stays matched as
//     "ours" while ANY tid still owes its re-arm step
//     (bpRearmHolds), so a second tid's already-in-flight int3 trap
//     is never misclassified foreign; foreign SIGTRAPs are
//     forwarded first-chance. threads() lists every known traced
//     tid; pc/sp/contextOk are filled for tids that are
//     ptrace-stopped at call time — after a reportable stop the
//     group halt normally leaves ALL traced tids stopped
//     (contextOk=true); tids that missed the bounded halt or are
//     mid-resume honestly report contextOk=false. fork/vfork CHILDREN have a different mm:
//     they are tracked and listed; readMemTid() can READ their
//     address space (per-tid process_vm_readv//proc/<tid>/mem),
//     but registers, breakpoints and writeMem still target the
//     leader only (writes to other tracees unsupported). DR
//     watchpoints are the exception: DR0-DR3/DR7 are PER-THREAD,
//     so the same watch set is programmed into EVERY traced tid's
//     user debug area (PTRACE_POKEUSER u_debugreg[] works on any
//     ptrace-stopped tid). Hits are classified per-tid in
//     waitForStop: a leader hit surfaces as WatchHit (rc -5)
//     immediately; a non-leader hit is recorded in watchHits()
//     (WatchHit.pc = the hitting tid's pc) and reported as rc -5 at
//     the NEXT leader reportable stop — a worker's trap cannot stop
//     the session because the leader was never ptrace-stopped by
//     it. Watch addresses are raw VAs: for
//     fork/vfork children (a different mm) the same VA can alias
//     an unrelated mapping, so a child hit is address-true but
//     mm-ambiguous — documented, and clone threads (shared mm)
//     are the precise case.
//     PTRACE_EVENT_EXEC is handled per thread group: the leader's
//     exec reloads leaderImg (symbols()/entry()), a fork/vfork
//     child's exec reloads ITS procImages[tgid] entry — exposed via
//     procImage(); pre-exec children report the image inherited from
//     their forker.
//   * breakpoints are real trap patches — int3 (0xCC) on x86-64,
//     `brk #0` on aarch64 — with restore-on-hit and re-arm after the
//     restored instruction single-steps (same dance as the Win32
//     backend).
//   * single-step = PTRACE_SINGLESTEP; stepOver = call detect +
//     return-address trap + free-run; stepOut = [rsp]/x30 heuristic;
//     watchpoints = DR0-DR3/DR7/DR6 via PTRACE_POKEUSER on x86-64
//     only, armed on every traced tid (per-thread debug registers);
//     rewind honestly unsupported.
//
// This file is __linux__-guarded (and x86_64/aarch64-host-guarded):
// on other platforms open() fails with a clean error and every
// method is a safe no-op/failure — same pattern as
// src/win32_debugger.cpp's _WIN32 guard.

// Must precede the first libc header: exposes process_vm_readv /
// process_vm_writev (sys/uio.h) and PTRACE_* helpers.
#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#endif

#include "dc/debugger.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(__linux__) && \
    (defined(__x86_64__) || defined(__aarch64__))
#define DC_PTRACE_LINUX 1
#if defined(__x86_64__)
#define DC_PTRACE_X64 1
#else
#define DC_PTRACE_A64 1
#endif

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
#if defined(DC_PTRACE_X64)
#include <sys/user.h>     // struct user_regs_struct/user_fpregs_struct
#else
#include <asm/ptrace.h>   // struct user_pt_regs (aarch64)
#endif
#include <sys/wait.h>
#include <unistd.h>

// BinaryImage::loadElf64 supplies the open-time symbol table (ELF64
// symtab/dynsym -> ImageSymbol records) — same loader the emu
// backend's open() path uses for 64-bit images.
#include "dc/image.hpp"

#endif  // DC_PTRACE_LINUX

namespace dc {

namespace {

#ifdef DC_PTRACE_LINUX

// Software-breakpoint encodings: x86-64 int3 (1 byte) vs AArch64
// `brk #0` (4 bytes, little-endian 0xD4200000) — identical to the
// encodings the Win32 backend uses for its guests.
constexpr uint8_t kInt3Patch[1] = {0xCC};
constexpr uint8_t kBrkPatch[4] = {0x00, 0x00, 0x20, 0xD4};

// Guest architecture of the tracee — always the host arch (ptrace
// cannot cross ISAs); kept as an enum so the per-arch plumbing reads
// like the Win32 backend's GuestArch dispatch.
enum class GuestArch : uint8_t { X64, A64 };
constexpr GuestArch kGuestArch =
#ifdef DC_PTRACE_X64
    GuestArch::X64;
#else
    GuestArch::A64;
#endif

// Register-file type for one traced tid. On x86-64 this is the
// PTRACE_GETREGS user_regs_struct; on aarch64 the NT_PRSTATUS
// user_pt_regs. Multi-tid support needs per-tid register access, so
// the Impl plumbing is written against this alias rather than the
// concrete type.
#if defined(DC_PTRACE_X64)
using RegFile = struct user_regs_struct;
#else
using RegFile = struct user_pt_regs;
#endif

inline Addr regPcOf(const RegFile& r) {
#if defined(DC_PTRACE_X64)
    return r.rip;
#else
    return r.pc;
#endif
}
inline Addr regSpOf(const RegFile& r) {
#if defined(DC_PTRACE_X64)
    return r.rsp;
#else
    return r.sp;
#endif
}
inline void regSetPcOf(RegFile& r, Addr pc) {
#if defined(DC_PTRACE_X64)
    r.rip = pc;
#else
    r.pc = pc;
#endif
}

// Stop classification returned by the internal event pump (same
// names/meaning as the Win32 backend's StopKind).
enum class StopKind {
    StepDone,       // completed PTRACE_SINGLESTEP
    BpHit,          // our trap patch fired (bytes restored, pc rewound)
    WatchHit,       // DR watchpoint fired (SIGTRAP + Dr6.B0-B3)
    Exception,      // non-SIGTRAP signal stop while stepping
    ForeignBp,      // SIGTRAP that is not ours / not an event
    ProcessExit,    // WIFEXITED/WIFSIGNALED
};

// One committed-ish mapping for regionCount/Base/Size/Writable and
// for stackTrace()'s module lookup (path kept for naming only).
struct MemRegion {
    Addr base = 0;
    uint64_t size = 0;
    bool writable = false;
};

struct MapEntry {
    uint64_t start = 0;
    uint64_t end = 0;
    std::string perms;
    uint64_t offset = 0;
    uint32_t devMajor = 0;
    uint32_t devMinor = 0;
    uint64_t inode = 0;
    std::string path;
};

std::string ptraceErr(const char* what) {
    char buf[192];
    std::snprintf(buf, sizeof(buf), "%s failed: %s", what,
                  std::strerror(errno));
    return buf;
}

bool addrIn(const std::vector<Addr>& v, Addr a) {
    for (Addr x : v)
        if (x == a) return true;
    return false;
}

void vecErase(std::vector<Addr>& v, Addr a) {
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == a) {
            v.erase(v.begin() + static_cast<long>(i));
            return;
        }
    }
}

// x86-64 instruction-prefix bytes for the stepOver call scan — same
// table as the Win32 backend (REX range 0x40-0x4F IS prefixes in
// 64-bit mode).
bool isX86PrefixByte(uint8_t b) {
    switch (b) {
        case 0xF0: case 0xF2: case 0xF3:
        case 0x66: case 0x67:
        case 0x2E: case 0x36: case 0x3E:
        case 0x26: case 0x64: case 0x65:
            return true;
        default:
            return b >= 0x40 && b <= 0x4F;
    }
}

// ---- /proc helpers --------------------------------------------------------

// Parses /proc/<pid>/maps into MapEntry records. Returns false only
// when the file cannot be opened/read at all; individual malformed
// lines are skipped.
bool readMaps(pid_t pid, std::vector<MapEntry>& out) {
    out.clear();
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/maps", static_cast<int>(pid));
    FILE* fp = std::fopen(path, "r");
    if (!fp) return false;
    char line[1024];
    while (std::fgets(line, sizeof(line), fp)) {
        MapEntry m;
        char perms[8] = {};
        char dev[32] = {};
        unsigned long long start = 0, end = 0, offset = 0, inode = 0;
        unsigned int dmaj = 0, dmin = 0;
        // start-end perms offset dev inode [path]
        int n = std::sscanf(line, "%llx-%llx %7s %llx %x:%x %llu",
                            &start, &end, perms, &offset, &dmaj, &dmin,
                            &inode);
        if (n < 7) continue;
        m.start = start;
        m.end = end;
        m.perms = perms;
        m.offset = offset;
        m.devMajor = dmaj;
        m.devMinor = dmin;
        m.inode = inode;
        // Pathname: everything after the inode field, trimmed.
        const char* p = line;
        int fields = 0;
        while (*p && fields < 5) {
            while (*p == ' ' || *p == '\t') ++p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n') ++p;
            ++fields;
        }
        while (*p == ' ' || *p == '\t') ++p;
        if (*p && *p != '\n') {
            m.path.assign(p);
            while (!m.path.empty() &&
                   (m.path.back() == '\n' || m.path.back() == '\r' ||
                    m.path.back() == ' '))
                m.path.pop_back();
        }
        out.push_back(std::move(m));
    }
    std::fclose(fp);
    return true;
}

// Counts /proc/<pid>/task entries — the real OS thread count.
uint32_t countTasks(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/task", static_cast<int>(pid));
    DIR* d = opendir(path);
    if (!d) return 0;
    uint32_t n = 0;
    while (dirent* e = readdir(d)) {
        if (e->d_name[0] == '.') continue;
        bool numeric = true;
        for (const char* p = e->d_name; *p; ++p) {
            if (*p < '0' || *p > '9') { numeric = false; break; }
        }
        if (numeric) ++n;
    }
    closedir(d);
    return n;
}

// Resolves /proc/<pid>/exe to a filesystem path ("" on failure).
// A trailing " (deleted)" marker is stripped.
std::string exePathOf(pid_t pid) {
    char link[64];
    std::snprintf(link, sizeof(link), "/proc/%d/exe", static_cast<int>(pid));
    char buf[4096];
    const ssize_t n = readlink(link, buf, sizeof(buf) - 1);
    if (n <= 0) return "";
    buf[n] = '\0';
    std::string p(buf, static_cast<size_t>(n));
    const std::string suffix = " (deleted)";
    if (p.size() >= suffix.size() &&
        p.compare(p.size() - suffix.size(), suffix.size(), suffix) == 0)
        p.resize(p.size() - suffix.size());
    return p;
}

// Canonicalizes `path` for /proc/pid/maps pathname comparison
// (realpath; falls back to the input on failure).
std::string canonPath(const std::string& path) {
    char* rp = realpath(path.c_str(), nullptr);
    if (!rp) return path;
    std::string out(rp);
    std::free(rp);
    return out;
}

// ---- minimal ELF64 header reader ------------------------------------------
//
// Only what open() needs: e_type/e_machine/e_entry plus the lowest
// PT_LOAD p_vaddr (for the load-bias computation). ELF32 and non-ELF
// inputs report ok=false so the caller can refuse them honestly.
struct Elf64Info {
    bool ok = false;
    bool is64 = false;
    uint16_t type = 0;     // ET_*
    uint16_t machine = 0;  // EM_*
    uint64_t entry = 0;    // e_entry (link-time VA)
    uint64_t minLoad = 0;  // lowest PT_LOAD p_vaddr (0 when none)
    bool hasLoad = false;
};

bool readElfInfo(const std::string& path, Elf64Info& out) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](uint64_t off, void* dst, size_t n) -> bool {
        return std::fseek(fp, static_cast<long>(off), SEEK_SET) == 0 &&
               std::fread(dst, 1, n, fp) == n;
    };
    uint8_t ident[EI_NIDENT];
    bool ok = false;
    do {
        if (!rd(0, ident, sizeof(ident))) break;
        if (ident[EI_MAG0] != ELFMAG0 || ident[EI_MAG1] != ELFMAG1 ||
            ident[EI_MAG2] != ELFMAG2 || ident[EI_MAG3] != ELFMAG3)
            break;
        out.is64 = ident[EI_CLASS] == ELFCLASS64;
        if (!out.is64) break;  // ELF32 guests are refused by the caller
        uint8_t eh[64];
        if (!rd(0, eh, sizeof(eh))) break;
        std::memcpy(&out.type, eh + 16, 2);
        std::memcpy(&out.machine, eh + 18, 2);
        std::memcpy(&out.entry, eh + 24, 8);
        uint64_t phoff = 0;
        uint16_t phentsize = 0, phnum = 0;
        std::memcpy(&phoff, eh + 32, 8);
        std::memcpy(&phentsize, eh + 54, 2);
        std::memcpy(&phnum, eh + 56, 2);
        if (phentsize < 56 || phnum == 0 || phnum > 4096) break;
        out.minLoad = ~uint64_t{0};
        for (uint16_t i = 0; i < phnum; ++i) {
            uint8_t ph[56];
            if (!rd(phoff + static_cast<uint64_t>(i) * phentsize, ph,
                    sizeof(ph)))
                break;
            uint32_t ptype = 0;
            uint64_t pvaddr = 0;
            std::memcpy(&ptype, ph + 0, 4);
            std::memcpy(&pvaddr, ph + 16, 8);
            if (ptype == PT_LOAD) {
                out.hasLoad = true;
                if (pvaddr < out.minLoad) out.minLoad = pvaddr;
            }
        }
        if (out.minLoad == ~uint64_t{0}) out.minLoad = 0;
        ok = true;
    } while (false);
    std::fclose(fp);
    out.ok = ok;
    return ok;
}

// Machine type the host ptrace backend can debug.
#if defined(DC_PTRACE_X64)
constexpr uint16_t kHostMachine = EM_X86_64;
#else
constexpr uint16_t kHostMachine = EM_AARCH64;
#endif

// Finds the executable's own mappings in `maps` by (dev,inode) —
// robust against path renames/deletes — falling back to a pathname
// compare when stat fails. Returns the matches.
std::vector<const MapEntry*> exeMaps(const std::vector<MapEntry>& maps,
                                     const struct stat& st,
                                     const std::string& exeReal) {
    std::vector<const MapEntry*> out;
    const bool haveStat = st.st_ino != 0;
    for (const MapEntry& m : maps) {
        if (m.inode == 0 || m.path.empty()) continue;
        if (haveStat && m.devMajor == static_cast<uint32_t>(major(st.st_dev)) &&
            m.devMinor == static_cast<uint32_t>(minor(st.st_dev)) &&
            m.inode == static_cast<uint64_t>(st.st_ino)) {
            out.push_back(&m);
            continue;
        }
        if (!exeReal.empty() && m.path == exeReal) out.push_back(&m);
    }
    return out;
}

#endif  // DC_PTRACE_LINUX

}  // namespace

struct PtraceDebuggerBackend::Impl {
#ifdef DC_PTRACE_LINUX
    pid_t pid = 0;             // leader traced tid (the launching /
                               // attached thread — stepping, regs,
                               // memory and breakpoints target it)
    bool alive = false;        // process has not exited/been killed
    std::vector<uint64_t> args;

    // Per-process image state. `leaderImg` is the leader thread
    // group's image — the state symbols()/entry()/symbolNote() and
    // stackTrace() report. `procImages` holds one entry per OTHER
    // traced thread group (fork/vfork children — clone threads share
    // the leader's tgid and are covered by leaderImg), keyed by tgid.
    // A fork child's mm is a copy of its forker's at fork time, so the
    // entry is SEEDED from the forking tid's effective image at
    // discovery (inherited=true while it still matches the leader
    // image generation; a full snapshot when the forker was itself a
    // non-leader child). PTRACE_EVENT_EXEC on ANY traced tid refreshes
    // that tid's group image via /proc/<tid>/exe + /proc/<tid>/maps —
    // previously only the leader's exec reloaded symbols, leaving
    // fork-child execs stale.
    struct ProcImage {
        uint64_t imageBase = 0;   // lowest exe map start (0 unknown)
        uint64_t loadBias = 0;    // VA bias applied to ELF sym values
        Addr entry = 0;           // ELF entry VA of the current image
        std::vector<std::pair<std::string, Addr>> symbols;
        std::string symbolNote;   // same degrade policy as leader
        bool inherited = false;   // seeded image, no exec observed yet
        uint64_t leaderGen = 0;   // leader image generation at seed
    };
    ProcImage leaderImg;
    // Bumped on every leader-thread-group image reload; inherited
    // child entries stamped with an older generation no longer match
    // the leader's image (the leader exec'd after they forked).
    uint64_t leaderImageGen = 0;
    std::unordered_map<uint32_t, ProcImage> procImages;
    std::string lastError;
    uint64_t steps = 0;

    // Multi-tracee state (PTRACE_O_TRACECLONE|TRACEFORK|TRACEVFORK):
    // `tids` lists every ptrace-attached tid we know about — the
    // leader `pid` first (seeded in open()), then clone/fork/vfork
    // children in discovery order. New tracees are auto-CONTinued
    // so they run freely; only the leader's stops drive
    // DebugRunResult. `unprimed` holds tids whose initial
    // ptrace-generated stop has not been consumed yet (suppressed —
    // it is not a guest signal). `stepTids` holds non-leader tids
    // with an in-flight PTRACE_SINGLESTEP issued for breakpoint
    // re-arm; `tidPendingRearm` is the per-tid parked-bp list (the
    // leader keeps using bpPendingRearm). `tidTgid` caches each tid's
    // thread-group id for threads() reporting.
    std::vector<pid_t> tids;
    std::unordered_set<pid_t> unprimed;
    std::unordered_set<pid_t> stepTids;
    std::unordered_map<pid_t, std::vector<Addr>> tidPendingRearm;
    std::unordered_map<pid_t, uint32_t> tidTgid;

    // Group-stop support (best-effort all-stop): haltAll() sends
    // SIGSTOP via tkill to every non-leader traced tid, then drains
    // their pending wait statuses — bounded, WNOHANG — into
    // deferredStops WITHOUT classifying them. waitForStop replays
    // deferred entries through its normal classification path on
    // the next call, so worker breakpoint hits, signal forwarding
    // and clone/fork events keep identical semantics; the tids
    // simply stay ptrace-stopped (registers/memory inspectable via
    // threads()/readMemTid) until the next resume CONTinues them.
    // haltAll() runs automatically on every reportable leader
    // stop when tids.size() > 1 (single-tracee sessions are
    // byte-identical to the old behavior).
    struct DeferredStop {
        pid_t tid = 0;
        int status = 0;
    };
    std::deque<DeferredStop> deferredStops;

    // Cached register file — always mirrors the (stopped) LEADER
    // tracee. x86-64: PTRACE_GETREGS user_regs_struct +
    // PTRACE_GETFPREGS user_fpregs_struct (xmm/mxcsr/fpu block).
    // aarch64: PTRACE_GETREGSET NT_PRSTATUS user_pt_regs.
#if defined(DC_PTRACE_X64)
    RegFile regs{};
    struct user_fpregs_struct fpregs{};
    bool regsValid = false;
    bool fpValid = false;
    bool fpDirty = false;   // fpregs modified -> SETFPREGS on apply
#else
    RegFile regs{};
    bool regsValid = false;
#endif

    // The signal owed to the tracee from the most recent SURFACED
    // stop (a non-SIGTRAP signal reported as rc -1/-3). Delivered on
    // the next resume; 0 = nothing pending. Mirrors the Win32
    // backend's pendingStatus bookkeeping.
    int pendingSignal = 0;
    // True while a PTRACE_SINGLESTEP we issued is in flight — lets
    // waitForStop tell a completed step from a foreign SIGTRAP.
    bool stepRequested = false;
    // Set when a NON-LEADER tid's DR watchpoint fired: the hit is
    // already recorded in `hits` (with the hitting tid's pc), but
    // a worker's trap cannot stop the session — the leader was
    // never ptrace-stopped by it and keeps running. The next
    // leader reportable stop returns WatchHit (rc -5) instead of
    // its natural kind, so the hit surfaces exactly once.
    bool watchReportPending = false;

    // Software-breakpoint state (same model as the Win32 backend):
    // bpOrig = known bps' original bytes (1 used on x86-64, up to 4
    // on aarch64); bpArmed = currently patched; bpPendingRearm = hit,
    // bytes restored, pc rewound — the next resume must single-step
    // the restored insn before re-arming.
    std::unordered_map<Addr, std::array<uint8_t, 4>> bpOrig;
    std::vector<Addr> bpArmed;
    std::vector<Addr> bpPendingRearm;
    // Outstanding "hit, bytes restored, owes a single-step before
    // re-arm" holds per bp address, counted across the leader
    // (bpPendingRearm) AND every worker tid (tidPendingRearm). The
    // int3/brk byte is restored the moment the FIRST tid's trap is
    // classified, so a second tid whose trap was already in flight
    // arrives while the address sits in NEITHER bpArmed NOR any
    // armed list — yet it is still OUR breakpoint, not a foreign
    // trap (forwarding that SIGTRAP would kill the thread group).
    // SIGTRAP classification therefore matches the trap PC against
    // bpArmed OR bpRearmHolds, and the bp may only be re-patched
    // once EVERY holding tid has stepped the restored insn
    // (releaseRearm re-arms at count 0).
    std::unordered_map<Addr, uint32_t> bpRearmHolds;
    Addr lastBpHit = 0;

    size_t bpInsnLen() const {
        return kGuestArch == GuestArch::A64 ? 4 : 1;
    }
    const uint8_t* bpInsnPatch() const {
        return kGuestArch == GuestArch::A64 ? kBrkPatch : kInt3Patch;
    }

    // Hardware watchpoints — x86-64 DR0-DR3/DR7/DR6 only (see the
    // class notes; aarch64 has no user debug registers via ptrace).
    struct Watchpoint {
        Addr addr = 0;
        uint32_t size = 0;  // 1, 2, 4 or 8 (DR LEN encoding)
        WatchKind kind = WatchKind::Write;
    };
    std::vector<Watchpoint> watchpoints;
    std::deque<WatchHit> hits;
    // Tids whose DRs currently carry `watchpoints` (per-thread
    // debug registers — the same set is programmed into every
    // traced tid). The kernel discards debug registers across
    // execve, so exec events erase the exec'ing tid here and it is
    // re-armed at its next stop (ensureDrsArmed). Tids that were
    // running when addWatchpoint ran fail POKEUSER (ESRCH) and are
    // armed lazily the same way.
    std::unordered_set<pid_t> drsArmed;

    // Lazily-enumerated committed regions (refreshed on each stop).
    bool regionsValid = false;
    std::vector<MemRegion> regions;

    // Lazily-built (addr -> name) symbol index for stackTrace()
    // frame naming (same role as the Win32 backend's symIndex).
    bool symIndexBuilt = false;
    std::vector<std::pair<Addr, std::string>> symIndex;
    std::string unwindNote;

    // ---- ptrace plumbing ----
    // Raw per-tid register access (no lastError side effects —
    // used by threads() polling where ESRCH on a running tid is
    // expected, not an error).
    bool readRegsInto(pid_t t, RegFile& out);
    bool writeRegsFrom(pid_t t, const RegFile& in);
    bool getRegs();
    bool setRegs();
#if defined(DC_PTRACE_X64)
    bool getFpRegs();
    bool setFpRegs();
#endif
    // Byte-granular guest memory access (process_vm_* with a
    // /proc/<pid>/mem fallback). pmemReadT takes an explicit tid so
    // fork/vfork children (different mm) can be read too — see
    // readMemTid(); pmemRead/pmemWrite always use the leader.
    bool pmemRead(Addr addr, void* buf, size_t len) const;
    bool pmemReadT(pid_t t, Addr addr, void* buf, size_t len) const;
    bool pmemWrite(Addr addr, const void* buf, size_t len);
    // /proc/<pid>/maps -> MemRegion list (regionCount family).
    void enumerateRegions();
    // Parse /proc/<pid>/maps once for stackTrace() module naming.
    bool moduleMaps(std::vector<MapEntry>& out) const;
    // Nearest symbol <= pcAddr inside [lo,hi); false when none.
    bool lookupSymbolIn(Addr pcAddr, uint64_t lo, uint64_t hi,
                        std::string& name, Addr& symAddr);
    void buildSymIndex();

    Addr curPc() const;
    Addr curSp() const;
    Addr curFp() const;   // frame pointer (rbp / x29); 0 unknown
    void curSetPc(Addr pc);

    // Debug-register watchpoint plumbing (x86-64 only): program or
    // clear DR0-DR3 + DR7 on ONE traced tid; read+clear that tid's
    // DR6 hit bits and record WatchHits attributed to it. DRs are
    // per-thread, so every traced tid is armed independently —
    // applyDrsAll() covers the known set, ensureDrsArmed() lazily
    // arms tids discovered later or missed while running.
    bool applyDrsFor(pid_t t);
    bool applyDrsAll();        // every tid in `tids`; leader result
    void ensureDrsArmed(pid_t t);
    uint32_t peekDr6(pid_t t) const;
    void clearDr6(pid_t t);
    void noteWatchHits(pid_t t, Addr pc, uint32_t dr6);

    // The pending-stop event pump: blocks in waitpid until a
    // "reportable" stop (completed step, our breakpoint, watchpoint
    // hit, surfaced signal, foreign SIGTRAP, or process exit).
    // Bookkeeping is handled inline; the tracee is always left
    // stopped when this returns.
    StopKind waitForStop(bool stepping);
    // Multi-tid bookkeeping: noteTid registers a newly discovered
    // tracee (tids + unprimed + tgid cache + per-process image
    // seeding); hasTid/dropTid maintain the set; tgidOf reads
    // /proc/<tid>/status (0 on failure).
    bool hasTid(pid_t t) const;
    void noteTid(pid_t t, pid_t parentTid);
    void dropTid(pid_t t);
    uint32_t tgidOf(pid_t t) const;
    uint32_t leaderTgid() const;
    // Effective image state for a tgid: &leaderImg for the leader's
    // group, procImages[tg] otherwise (nullptr when untracked). An
    // inherited entry still matching leaderImageGen resolves to
    // &leaderImg — the child forked after the leader's last exec, so
    // its mm IS a copy of the leader's current image.
    const ProcImage* effectiveImage(uint32_t tg) const;
    // Seeds procImages[childTg] from the forker's effective image
    // (see noteTid). No-op for the leader's own tgid or when the
    // group already has state.
    void seedProcImage(uint32_t childTg, pid_t parentTid);
    // Group stop: SIGSTOP every non-leader traced tid and park
    // their pending stops in deferredStops (bounded drain, no
    // classification). No-op for single-tracee sessions.
    void haltAll();
    // True when haltAll()'s drain already reaped the leader's exit
    // status into deferredStops - the tid is dead but unreported, so
    // a CONT/STEP would fail ESRCH. Marks alive=false, consumes entry.
    bool leaderExitPending();
    // True when the leader's exit status is still sitting in the
    // kernel wait queue (waitpid has not consumed it). Peeks with
    // WNOWAIT first — a live, stopped leader is never disturbed —
    // then consumes the status, marks alive=false and records
    // lastError for signal deaths. Covers the case where the
    // leader was killed by a thread-group exit (a worker's fatal
    // signal terminates every tid, including a ptrace-stopped
    // leader) AFTER its last reported stop: without this, the next
    // run()/stepN() fails GETREGS/CONT with ESRCH and reports a
    // spurious rc -1 forever because the queued exit is never
    // reached (every call bails before waitForStop).
    bool consumeLeaderExit();
    // Definitive liveness probe for the leader TID: GETREGS
    // succeeds on a live ptrace-stopped tid and fails ESRCH once
    // the tid is gone. Used to classify ptrace-op failures on the
    // leader (GETREGS/CONT/SINGLESTEP ESRCH or EINVAL while the
    // exit status is still in flight) as process exit rather than
    // a spurious rc -1.
    bool leaderTidDead();

    // Re-arms every bp parked in bpPendingRearm (the restored insn
    // has now executed). Called after each completed step.
    void rearmBreakpoints();
    // Re-arms a single bp address (shared by the leader's
    // bpPendingRearm path and per-tid worker re-arms).
    void rearmAddr(Addr a);
    // Drops one outstanding re-arm hold on `a`; the bp is re-armed
    // only when the LAST holder (leader or worker tid) has stepped
    // the restored insn — concurrent hits on the same bp by several
    // tids must all pass the address before the int3/brk goes back.
    void releaseRearm(Addr a);
    // True when `a` names a known software bp: currently armed, or
    // parked awaiting re-arm by the leader or any worker tid.
    // SIGTRAP classification uses this so an in-flight second hit
    // is not mistaken for a foreign trap.
    bool bpAddrKnown(Addr a) const {
        return addrIn(bpArmed, a) || bpRearmHolds.count(a) != 0;
    }
    // Registers bpOrig's bytes back into the debuggee (destructor /
    // clearBreakpoints path).
    void restoreAllBreakpoints();
    // (Re)loads `symbols` from the exe's ELF via BinaryImage,
    // rebased by loadBias. Never fails the session — problems land
    // in symbolNote.
    void loadSymbols(const std::string& exePath);
    // Shared ELF-symbol lane behind loadSymbols()/refreshExecImageFor:
    // fills `out`/`note` rebased by `bias`. Never fails — problems
    // land in `note`.
    void loadSymbolsFor(const std::string& exePath, uint64_t bias,
                        std::vector<std::pair<std::string, Addr>>& out,
                        std::string& note);
    // PTRACE_EVENT_EXEC handling for ONE traced tid's process image:
    // execve replaced that tid's whole mm, so recompute
    // imageBase/loadBias/entry for the NEW /proc/<tid>/exe image and
    // reload its symbols into `img`. Serves the leader (img ==
    // leaderImg) and fork/vfork children (img == procImages[tgid])
    // alike — /proc/<tid>/* resolves per thread group. Best-effort —
    // failures degrade to empty symbols + symbolNote, never fatal.
    void refreshExecImageFor(pid_t t, ProcImage& img);
#endif
};

PtraceDebuggerBackend::PtraceDebuggerBackend() : impl_(new Impl) {}

#ifdef DC_PTRACE_LINUX

namespace {

// ---- DR register encoding (x86-64) -----------------------------------------
//
// DR0-DR3 = watch addresses, DR6 = hit status (B0-B3 per-slot, W1C),
// DR7 = control (L enables at bits 0-3, RW/LEN fields at bits
// 16-31 — same layout the Win32 backend programs). Linux exposes
// them through PTRACE_PEEK/POKEUSER on struct user::u_debugreg[]:
// u_debugreg[i] maps to DRi — indices 0-3 = DR0-DR3, 6 = DR6,
// 7 = DR7 (indices 4-5 are reserved DR4/DR5; writes fail EIO).

// LEN field encoding: 00->1, 01->2, 10->8, 11->4 bytes.
uint64_t drLenCode(uint32_t size) {
    switch (size) {
        case 1: return 0;
        case 2: return 1;
        case 8: return 2;
        default: return 3;  // 4
    }
}

int stopRc(StopKind k) {
    switch (k) {
        case StopKind::StepDone: return 0;
        case StopKind::BpHit: return -6;
        case StopKind::WatchHit: return -5;
        case StopKind::Exception: return -1;
        case StopKind::ForeignBp: return -3;  // exception/syscall bucket
        case StopKind::ProcessExit: return 1;
    }
    return -1;
}

}  // namespace

// ---- Impl: ptrace plumbing -------------------------------------------------

bool PtraceDebuggerBackend::Impl::readRegsInto(pid_t t, RegFile& out) {
#if defined(DC_PTRACE_X64)
    return ptrace(PTRACE_GETREGS, t, nullptr, &out) == 0;
#else
    struct iovec iov{};
    iov.iov_base = &out;
    iov.iov_len = sizeof(out);
    return ptrace(PTRACE_GETREGSET, t,
                  reinterpret_cast<void*>(NT_PRSTATUS),
                  &iov) == 0;
#endif
}

bool PtraceDebuggerBackend::Impl::writeRegsFrom(pid_t t,
                                                const RegFile& in) {
#if defined(DC_PTRACE_X64)
    return ptrace(PTRACE_SETREGS, t, nullptr,
                  const_cast<RegFile*>(&in)) == 0;
#else
    struct iovec iov{};
    iov.iov_base = const_cast<RegFile*>(&in);
    iov.iov_len = sizeof(in);
    return ptrace(PTRACE_SETREGSET, t,
                  reinterpret_cast<void*>(NT_PRSTATUS),
                  &iov) == 0;
#endif
}

bool PtraceDebuggerBackend::Impl::getRegs() {
    if (!readRegsInto(pid, regs)) {
        lastError = ptraceErr("PTRACE_GETREGS");
        regsValid = false;
        return false;
    }
    regsValid = true;
    return true;
}

bool PtraceDebuggerBackend::Impl::setRegs() {
    if (!regsValid) return false;
    if (!writeRegsFrom(pid, regs)) {
        lastError = ptraceErr("PTRACE_SETREGS");
        return false;
    }
    return true;
}

#if defined(DC_PTRACE_X64)
bool PtraceDebuggerBackend::Impl::getFpRegs() {
    if (ptrace(PTRACE_GETFPREGS, pid, nullptr, &fpregs) < 0) {
        lastError = ptraceErr("PTRACE_GETFPREGS");
        fpValid = false;
        return false;
    }
    fpValid = true;
    fpDirty = false;
    return true;
}

bool PtraceDebuggerBackend::Impl::setFpRegs() {
    if (!fpValid || !fpDirty) return fpValid;
    if (ptrace(PTRACE_SETFPREGS, pid, nullptr, &fpregs) < 0) {
        lastError = ptraceErr("PTRACE_SETFPREGS");
        return false;
    }
    fpDirty = false;
    return true;
}
#endif

// ---- guest memory -----------------------------------------------------------

bool PtraceDebuggerBackend::Impl::pmemRead(Addr addr, void* buf,
                                           size_t len) const {
    return pmemReadT(pid, addr, buf, len);
}

bool PtraceDebuggerBackend::Impl::pmemReadT(pid_t t, Addr addr,
                                            void* buf, size_t len) const {
    // Primary: process_vm_readv (single iovec; the contract caps
    // readMem at 8 bytes but breakpoint/bp scans use this for wider
    // reads too, so loop on short transfers). `t` may be ANY traced
    // tid: process_vm_readv resolves the task's mm, so clone threads
    // read the shared leader mm while fork/vfork children read their
    // own — this is what makes readMemTid() possible.
    size_t done = 0;
    while (done < len) {
        struct iovec local{};
        struct iovec remote{};
        local.iov_base = static_cast<uint8_t*>(buf) + done;
        local.iov_len = len - done;
        remote.iov_base = reinterpret_cast<void*>(
            static_cast<uintptr_t>(addr + done));
        remote.iov_len = len - done;
        const ssize_t n =
            process_vm_readv(t, &local, 1, &remote, 1, 0);
        if (n > 0) {
            done += static_cast<size_t>(n);
            continue;
        }
        break;  // error or partial-then-fail: try the fallback below
    }
    if (done == len) return true;
    // Fallback: /proc/<tid>/mem (prea­d loop; works where
    // process_vm_* is unavailable, e.g. very old kernels or
    // restricted LSM policies — though a ptrace-attached tracee
    // normally passes either way). /proc/<tid>/mem exists for every
    // task and reflects THAT task's mm.
    char mpath[64];
    std::snprintf(mpath, sizeof(mpath), "/proc/%d/mem",
                  static_cast<int>(t));
    const int fd = ::open(mpath, O_RDONLY);
    if (fd < 0) return false;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        const ssize_t n = pread(fd, static_cast<uint8_t*>(buf) + off,
                                len - off,
                                static_cast<off_t>(addr + off));
        if (n <= 0) { ok = false; break; }
        off += static_cast<size_t>(n);
    }
    close(fd);
    return ok;
}

bool PtraceDebuggerBackend::Impl::pmemWrite(Addr addr, const void* buf,
                                            size_t len) {
    size_t done = 0;
    while (done < len) {
        struct iovec local{};
        struct iovec remote{};
        local.iov_base = const_cast<uint8_t*>(
            static_cast<const uint8_t*>(buf) + done);
        local.iov_len = len - done;
        remote.iov_base = reinterpret_cast<void*>(
            static_cast<uintptr_t>(addr + done));
        remote.iov_len = len - done;
        const ssize_t n =
            process_vm_writev(pid, &local, 1, &remote, 1, 0);
        if (n > 0) {
            done += static_cast<size_t>(n);
            continue;
        }
        break;
    }
    if (done == len) return true;
    // Fallback 1: /proc/<pid>/mem pwrite (FOLL_FORCE — reaches
    // read-only private mappings such as .text).
    char mpath[64];
    std::snprintf(mpath, sizeof(mpath), "/proc/%d/mem",
                  static_cast<int>(pid));
    const int fd = ::open(mpath, O_WRONLY);
    if (fd >= 0) {
        size_t off = 0;
        bool ok = true;
        while (off < len) {
            const ssize_t n = pwrite(
                fd, static_cast<const uint8_t*>(buf) + off, len - off,
                static_cast<off_t>(addr + off));
            if (n <= 0) { ok = false; break; }
            off += static_cast<size_t>(n);
        }
        close(fd);
        if (ok) return true;
    }
    // Fallback 2: PTRACE_PEEK/POKEDATA word read-modify-write —
    // ptrace's access_process_vm uses FOLL_FORCE, so this is the
    // last-resort path that still reaches read-only text pages.
    const uint8_t* src = static_cast<const uint8_t*>(buf);
    size_t i = 0;
    while (i < len) {
        const Addr a = addr + i;
        const Addr waddr = a & ~static_cast<Addr>(sizeof(long) - 1);
        const size_t woff = static_cast<size_t>(a - waddr);
        const size_t chunk = std::min(len - i, sizeof(long) - woff);
        errno = 0;
        const long w = ptrace(PTRACE_PEEKDATA, pid,
                              reinterpret_cast<void*>(
                                  static_cast<uintptr_t>(waddr)),
                              nullptr);
        if (w == -1 && errno != 0) {
            lastError = ptraceErr("PTRACE_PEEKDATA(write)");
            return false;
        }
        uint8_t tmp[sizeof(long)];
        std::memcpy(tmp, &w, sizeof(long));
        for (size_t j = 0; j < chunk; ++j) tmp[woff + j] = src[i + j];
        long wout = 0;
        std::memcpy(&wout, tmp, sizeof(long));
        if (ptrace(PTRACE_POKEDATA, pid,
                   reinterpret_cast<void*>(
                       static_cast<uintptr_t>(waddr)),
                   reinterpret_cast<void*>(
                       static_cast<uintptr_t>(wout))) < 0) {
            lastError = ptraceErr("PTRACE_POKEDATA(write)");
            return false;
        }
        i += chunk;
    }
    return true;
}

void PtraceDebuggerBackend::Impl::enumerateRegions() {
    regions.clear();
    std::vector<MapEntry> maps;
    if (!readMaps(pid, maps)) return;
    for (const MapEntry& m : maps) {
        if (m.end <= m.start) continue;
        const bool writable = m.perms.size() > 1 && m.perms[1] == 'w';
        regions.push_back({m.start, m.end - m.start, writable});
    }
}

bool PtraceDebuggerBackend::Impl::moduleMaps(std::vector<MapEntry>& out)
    const {
    return readMaps(pid, out);
}

// ---- register-file accessors ------------------------------------------------

Addr PtraceDebuggerBackend::Impl::curPc() const {
#if defined(DC_PTRACE_X64)
    return regs.rip;
#else
    return regs.pc;
#endif
}

Addr PtraceDebuggerBackend::Impl::curSp() const {
#if defined(DC_PTRACE_X64)
    return regs.rsp;
#else
    return regs.sp;
#endif
}

Addr PtraceDebuggerBackend::Impl::curFp() const {
#if defined(DC_PTRACE_X64)
    return regs.rbp;
#else
    return regs.regs[29];  // x29 = frame pointer under the PCS
#endif
}

void PtraceDebuggerBackend::Impl::curSetPc(Addr pc) {
#if defined(DC_PTRACE_X64)
    regs.rip = pc;
#else
    regs.pc = pc;
#endif
}

// ---- watchpoints (x86-64 debug registers) ------------------------------------

// u_debugreg[] is indexed by debug-register NUMBER on Linux x86-64:
// indices 0-3 = DR0-DR3 (watch addresses), 6 = DR6 (hit status),
// 7 = DR7 (control). Indices 4-5 are DR4/DR5 — reserved for kernel
// use; PTRACE_POKEUSER on them fails with EIO (verified on kernel
// 6.18). offsetof() needs a constant designator, so the array base
// offset plus i*sizeof(long) is used instead.
#ifdef DC_PTRACE_X64
size_t drRegOff(int i) {
    return offsetof(struct user, u_debugreg) +
           static_cast<size_t>(i) * sizeof(long);
}
constexpr int kDr6Idx = 6;
constexpr int kDr7Idx = 7;
#endif

// Programs the current `watchpoints` set into ONE traced thread's
// debug registers, or clears them all when the set is empty.
// DR0-DR7 are per-thread state: PTRACE_POKEUSER u_debugreg[] on any
// ptrace-stopped tid arms THAT tid independently, so multi-tid
// sessions get the same watch set everywhere. The kernel drops DRs
// on execve — callers erase the tid from drsArmed on exec events
// and ensureDrsArmed() re-arms at the tid's next stop. `t` must be
// ptrace-stopped or the pokes fail ESRCH (callers treat that as
// "arm later", not fatal).
bool PtraceDebuggerBackend::Impl::applyDrsFor(pid_t t) {
#ifdef DC_PTRACE_X64
    if (watchpoints.empty()) {
        // Clear all slots: zero DR0-3 and the watch fields of DR7.
        for (int i = 0; i < 4; ++i) {
            if (ptrace(PTRACE_POKEUSER, t,
                       reinterpret_cast<void*>(drRegOff(i)),
                       nullptr) < 0) {
                lastError = ptraceErr("PTRACE_POKEUSER(DR clear)");
                return false;
            }
        }
        errno = 0;
        const long dr7 =
            ptrace(PTRACE_PEEKUSER, t,
                   reinterpret_cast<void*>(drRegOff(kDr7Idx)),
                   nullptr);
        if (dr7 == -1 && errno != 0) {
            lastError = ptraceErr("PTRACE_PEEKUSER(DR7)");
            return false;
        }
        // Preserve bits 8-15 (LE/GE/reserved), clear enables+fields.
        const long dr7New = dr7 & ~0xFFFF00FFL;
        if (ptrace(PTRACE_POKEUSER, t,
                   reinterpret_cast<void*>(drRegOff(kDr7Idx)),
                   reinterpret_cast<void*>(dr7New)) < 0) {
            lastError = ptraceErr("PTRACE_POKEUSER(DR7 clear)");
            return false;
        }
        drsArmed.erase(t);
        return true;
    }
    // Read DR7 first (preserve non-watch bits), then program slots.
    errno = 0;
    long dr7 =
        ptrace(PTRACE_PEEKUSER, t,
               reinterpret_cast<void*>(drRegOff(kDr7Idx)),
               nullptr);
    if (dr7 == -1 && errno != 0) {
        lastError = ptraceErr("PTRACE_PEEKUSER(DR7)");
        return false;
    }
    dr7 &= ~0xFFFF00FFL;  // keep bits 8-15 only, like the Win32 mask
    const size_t n =
        watchpoints.size() < 4 ? watchpoints.size() : 4;
    for (size_t i = 0; i < n; ++i) {
        const Watchpoint& w = watchpoints[i];
        if (ptrace(PTRACE_POKEUSER, t,
                   reinterpret_cast<void*>(drRegOff(
                       static_cast<int>(i))),
                   reinterpret_cast<void*>(
                       static_cast<uintptr_t>(w.addr))) < 0) {
            lastError = ptraceErr("PTRACE_POKEUSER(DR addr)");
            return false;
        }
        dr7 |= 1L << i;  // L(i): local enable for slot i
        // RW: 01 = data writes, 11 = data reads+writes (read-only is
        // not expressible — addWatchpoint refuses WatchKind::Read).
        const long rw = w.kind == WatchKind::Write ? 1L : 3L;
        dr7 |= rw << (16 + 4 * static_cast<int>(i));
        dr7 |= static_cast<long>(drLenCode(w.size))
               << (18 + 4 * static_cast<int>(i));
    }
    if (ptrace(PTRACE_POKEUSER, t,
               reinterpret_cast<void*>(drRegOff(kDr7Idx)),
               reinterpret_cast<void*>(dr7)) < 0) {
        lastError = ptraceErr("PTRACE_POKEUSER(DR7)");
        return false;
    }
    drsArmed.insert(t);
    return true;
#else
    (void)t;
    return false;  // aarch64: no user debug registers via ptrace
#endif
}

// Arms (or disarms, when `watchpoints` is empty) EVERY known traced
// tid. Returns the LEADER's result — worker failures (a tid that is
// mid-resume and fails ESRCH, or one that died between waitpid and
// poke) are tolerated: ensureDrsArmed() retries them at their next
// stop, so coverage converges without failing the API call.
bool PtraceDebuggerBackend::Impl::applyDrsAll() {
#ifdef DC_PTRACE_X64
    bool leaderOk = true;
    for (pid_t t : tids) {
        const bool ok = applyDrsFor(t);
        if (!ok && t == pid) leaderOk = false;
    }
    return leaderOk;
#else
    return false;
#endif
}

// Lazily arm `t` when the session has watchpoints and `t` is not
// yet in drsArmed — called from waitForStop where `t` is guaranteed
// ptrace-stopped (newly discovered tracees, tids that missed
// applyDrsAll because they were running, and post-exec re-arms).
// No-op otherwise; a failed poke simply retries at the next stop.
void PtraceDebuggerBackend::Impl::ensureDrsArmed(pid_t t) {
#ifdef DC_PTRACE_X64
    if (t <= 0 || watchpoints.empty() || drsArmed.count(t) != 0)
        return;
    applyDrsFor(t);
#endif
}

uint32_t PtraceDebuggerBackend::Impl::peekDr6(pid_t t) const {
#ifdef DC_PTRACE_X64
    errno = 0;
    const long v =
        ptrace(PTRACE_PEEKUSER, t,
               reinterpret_cast<void*>(drRegOff(kDr6Idx)),
               nullptr);
    if (v == -1 && errno != 0) return 0;
    return static_cast<uint32_t>(v & 0xFFFFu);
#else
    (void)t;
    return 0;
#endif
}

void PtraceDebuggerBackend::Impl::clearDr6(pid_t t) {
#ifdef DC_PTRACE_X64
    // DR6 B0-B3 (and BS) are write-1-to-clear: write back the read
    // value with the low flag bits set so they clear, preserving the
    // rest as read.
    errno = 0;
    const long v =
        ptrace(PTRACE_PEEKUSER, t,
               reinterpret_cast<void*>(drRegOff(kDr6Idx)),
               nullptr);
    if (v == -1 && errno != 0) return;
    ptrace(PTRACE_POKEUSER, t,
           reinterpret_cast<void*>(drRegOff(kDr6Idx)),
           reinterpret_cast<void*>(v | 0x400FL));  // B0-B3 + BS
#else
    (void)t;
#endif
}

// Record every set DR6.B0-B3 bit on tid `t` as a WatchHit, then
// clear the sticky bits. Mirrors the Win32 backend's noteWatchHits:
// DR6 does not record the access direction or exact address, so
// WatchHit.addr is the watch base and write reflects the armed
// kind. `pc` is the HITTING tid's pc (trap: pc is PAST the
// accessing insn) — callers pass it because the leader's cached
// register file does not describe worker tids. `dr6` is the DR6
// value the caller ALREADY read for this stop — re-reading it here
// can observe a different value (the bits must be consumed from
// the same snapshot that classified the stop).
void PtraceDebuggerBackend::Impl::noteWatchHits(pid_t t, Addr pc,
                                                uint32_t dr6) {
    const unsigned bits = dr6 & 0xFULL;
    if (bits == 0) return;
    for (int i = 0; i < 4; ++i) {
        if (!((bits >> i) & 1u)) continue;
        if (static_cast<size_t>(i) >= watchpoints.size()) continue;
        const Watchpoint& w = watchpoints[static_cast<size_t>(i)];
        WatchHit h{};
        h.watchAddr = w.addr;
        h.pc = pc;
        h.write = w.kind == WatchKind::Write;
        h.addr = w.addr;   // exact access address is not recoverable
        h.size = w.size;
        h.value = 0;
        hits.push_back(h);
    }
    if (hits.size() > 128) hits.erase(hits.begin(),
                                     hits.end() - 128);
    clearDr6(t);
}

// ---- multi-tid bookkeeping ---------------------------------------------------

// Reads /proc/<tid>/status for the Tgid: field (the thread-group
// leader's tid). 0 on any failure. Threads of the main process
// report tgid == leader pid; fork/vfork children report their own
// pid as tgid.
uint32_t PtraceDebuggerBackend::Impl::tgidOf(pid_t t) const {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/status",
                  static_cast<int>(t));
    FILE* fp = std::fopen(path, "r");
    if (!fp) return 0;
    char line[256];
    uint32_t tg = 0;
    while (std::fgets(line, sizeof(line), fp)) {
        if (std::strncmp(line, "Tgid:", 5) == 0) {
            tg = static_cast<uint32_t>(
                std::strtoul(line + 5, nullptr, 10));
            break;
        }
    }
    std::fclose(fp);
    return tg;
}

bool PtraceDebuggerBackend::Impl::hasTid(pid_t t) const {
    for (pid_t x : tids)
        if (x == t) return true;
    return false;
}

uint32_t PtraceDebuggerBackend::Impl::leaderTgid() const {
    auto it = tidTgid.find(pid);
    if (it != tidTgid.end()) return it->second;
    return pid > 0 ? static_cast<uint32_t>(pid) : 0;
}

const PtraceDebuggerBackend::Impl::ProcImage*
PtraceDebuggerBackend::Impl::effectiveImage(uint32_t tg) const {
    if (tg == 0) return nullptr;
    if (tg == leaderTgid()) return &leaderImg;
    auto it = procImages.find(tg);
    if (it == procImages.end()) return nullptr;
    // A child forked after the leader's last exec shares the
    // leader's CURRENT image — resolve through to it so seeding and
    // procImage() see the live symbol table, not a stale copy.
    if (it->second.inherited && it->second.leaderGen == leaderImageGen)
        return &leaderImg;
    return &it->second;
}

void PtraceDebuggerBackend::Impl::seedProcImage(uint32_t childTg,
                                                pid_t parentTid) {
    if (childTg == 0 || childTg == leaderTgid()) return;
    if (procImages.find(childTg) != procImages.end()) return;
    // Resolve the forking process's effective image. parentTid is
    // the tid that reported the clone/fork/vfork event; 0 (the
    // child's own initial stop surfacing first) falls back to the
    // leader image as a best effort — documented approximation.
    const ProcImage* src = nullptr;
    if (parentTid != 0 && hasTid(parentTid)) {
        uint32_t ptg = 0;
        auto gi = tidTgid.find(parentTid);
        ptg = gi != tidTgid.end() ? gi->second : tgidOf(parentTid);
        src = effectiveImage(ptg);
    }
    if (src == nullptr) src = &leaderImg;
    ProcImage& dst = procImages[childTg];
    if (src == &leaderImg) {
        // The child's mm is a copy of the leader's CURRENT image —
        // track it as inherited; the symbol table resolves
        // dynamically through effectiveImage() while the
        // generations match (zero-copy: fork children are common
        // enough that snapshotting up-to-256k symbols each is not).
        dst.inherited = true;
        dst.leaderGen = leaderImageGen;
        dst.imageBase = leaderImg.imageBase;
        dst.loadBias = leaderImg.loadBias;
        dst.entry = leaderImg.entry;
        dst.symbols.clear();
        dst.symbolNote.clear();
    } else {
        // The forker was a non-leader child with its own (possibly
        // stale-inherited) image: snapshot it — the child's mm is a
        // frozen copy at fork time, so later execs of either process
        // must not leak into this entry.
        dst = *src;
    }
}

void PtraceDebuggerBackend::Impl::noteTid(pid_t t, pid_t parentTid) {
    if (t <= 0 || hasTid(t)) return;
    tids.push_back(t);
    unprimed.insert(t);
    const uint32_t tg = tgidOf(t);
    tidTgid[t] = tg;
    seedProcImage(tg, parentTid);
}

void PtraceDebuggerBackend::Impl::dropTid(pid_t t) {
    uint32_t tg = 0;
    {
        auto gi = tidTgid.find(t);
        if (gi != tidTgid.end()) tg = gi->second;
    }
    for (size_t i = 0; i < tids.size(); ++i) {
        if (tids[i] == t) {
            tids.erase(tids.begin() + static_cast<long>(i));
            break;
        }
    }
    unprimed.erase(t);
    stepTids.erase(t);
    drsArmed.erase(t);
    // A tid that dies with a breakpoint parked in tidPendingRearm
    // will never run its re-arm step — release its holds instead
    // of leaving the bp silently disarmed. releaseRearm re-arms
    // only once every OTHER holder has stepped too.
    auto pi = tidPendingRearm.find(t);
    if (pi != tidPendingRearm.end()) {
        for (Addr a : pi->second) releaseRearm(a);
        tidPendingRearm.erase(pi);
    }
    tidTgid.erase(t);
    // Last traced tid of a non-leader thread group is gone -> drop
    // its per-process image state too (keeps procImages bounded; a
    // pid cannot be re-forked while we still hold stale state for
    // it, but tid reuse across sessions is impossible anyway).
    if (tg != 0 && tg != leaderTgid()) {
        bool any = false;
        for (pid_t x : tids) {
            auto xg = tidTgid.find(x);
            if (xg != tidTgid.end() && xg->second == tg) {
                any = true;
                break;
            }
        }
        if (!any) procImages.erase(tg);
    }
}

// ---- group stop ---------------------------------------------------------------

// Best-effort all-stop: SIGSTOP every non-leader traced tid, then
// drain their pending wait statuses into deferredStops. The drain
// is WNOHANG + bounded: an adaptive quiet cap (~384 consecutive
// empty polls, ~190ms+ of no progress) with up to two re-signal
// rounds for still-uncovered tids and a 4096-poll hard cap, so a
// tid in uninterruptible sleep cannot deadlock the session — tids
// that do not stop in time simply keep running and report
// contextOk=false in threads() (honest partial halt). The old
// fixed ~64ms quiet cap could give up on a merely slow-to-stop tid
// under artificial parallel load; progress (any reaped status)
// still resets the quiet counter, so the extra budget is only
// spent when coverage is genuinely stalled. Stops are NOT
// classified here: waitForStop replays deferredStops through its
// normal path on the next call, preserving every existing
// worker-stop semantic (bp restore/rewind/step/re-arm, signal
// forwarding, event consumption, exit reaping).
//
// Tids already parked in deferredStops are EXCLUDED from the
// coverage target (and from the tkill sweep): their wait status
// was already consumed by waitpid, so they are ptrace-stopped (or
// dead) and a fresh SIGSTOP can never produce another report for
// them. Counting them used to force a full quiet-cap timeout on
// every halt — e.g. a tid whose exit status was parked for replay
// stayed in `tids`, could never be "covered" by a new stop, and
// reported contextOk=false even though it was already stopped.
//
// tkill (per-thread) is used instead of tgkill: tgkill would
// SIGSTOP every thread in the group, including UNTRACED
// pre-existing threads of an attached process — those have no
// tracer to suppress/resume the stop and would be stranded
// stopped. tkill only reaches tids we actually trace.
void PtraceDebuggerBackend::Impl::haltAll() {
    if (!alive || pid == 0 || tids.size() <= 1) return;
    std::unordered_set<pid_t> parked;
    for (const DeferredStop& d : deferredStops) parked.insert(d.tid);
    size_t want = 0;
    for (pid_t t : tids) {
        if (t == pid || parked.count(t) != 0) continue;
        ++want;
        syscall(SYS_tkill, static_cast<long>(t), SIGSTOP);
    }
    // Drain until every known non-leader tid that was actually
    // signalled has produced at least one status (a stop OR an
    // exit — a tid that died mid-halt is covered too; its exit is
    // classified on replay). Stops for tids outside `tids`
    // (brand-new auto-attached children) are deferred as well —
    // replay registers them via noteTid().
    std::unordered_set<pid_t> covered;
    int quiet = 0;       // consecutive polls with no new coverage
    int resignals = 0;   // re-SIGSTOP rounds for still-running tids
    for (int spins = 0; spins < 4096 && covered.size() < want; ++spins) {
        int status = 0;
        const pid_t w = waitpid(-1, &status, __WALL | WNOHANG);
        if (w == 0) {
            usleep(500);
            if (++quiet > 384) {
                if (resignals >= 2) break;  // bounded: honest partial halt
                // Coverage stalled with tids still outstanding:
                // their first SIGSTOP may have raced a transient
                // state (exec/exit in flight, or simply no CPU
                // under load). Re-signal the uncovered tids once
                // per round — tkill on an already-stopped tid is
                // harmless — then keep draining with a fresh quiet
                // budget. Two rounds bound the stall tolerance at
                // ~3x the quiet cap.
                ++resignals;
                quiet = 0;
                for (pid_t t : tids) {
                    if (t == pid || covered.count(t) != 0 ||
                        parked.count(t) != 0)
                        continue;
                    syscall(SYS_tkill, static_cast<long>(t), SIGSTOP);
                }
                continue;
            }
            continue;
        }
        quiet = 0;
        if (w < 0) {
            if (errno == EINTR) continue;
            break;  // ECHILD etc. — nothing more will arrive
        }
        if (deferredStops.size() < 4096)
            deferredStops.push_back({w, status});
        // Only coverage for tids we still NEED counts: the leader,
        // already-parked tids, and brand-new tracees reporting
        // again must not satisfy `want` for a tid still running.
        if (w != pid && parked.count(w) == 0 && hasTid(w))
            covered.insert(w);
    }
}


// Leader exit already reaped by haltAll()'s WNOHANG drain sits in
// deferredStops unclassified; the tid is dead, so issuing
// PTRACE_CONT/PTRACE_SINGLESTEP on it fails ESRCH. Surface it as
// ProcessExit semantics instead of a spurious error.
bool PtraceDebuggerBackend::Impl::leaderExitPending() {
    for (auto it = deferredStops.begin(); it != deferredStops.end(); ++it) {
        if (it->tid == pid && (WIFEXITED(it->status) || WIFSIGNALED(it->status))) {
            if (WIFSIGNALED(it->status)) {
                char buf[96];
                std::snprintf(buf, sizeof(buf),
                              "tracee killed by signal %d", WTERMSIG(it->status));
                lastError = buf;
            }
            deferredStops.erase(it);
            alive = false;
            return true;
        }
    }
    return false;
}

bool PtraceDebuggerBackend::Impl::consumeLeaderExit() {
    if (!alive || pid <= 0) return false;
    // Peek without consuming: a live leader that is merely stopped
    // (the normal state at run()/stepN() entry) must not lose a
    // pending stop status to this check.
    int pst = 0;
    pid_t pr = waitpid(pid, &pst, __WALL | WNOHANG | WNOWAIT);
    if (pr != pid || !(WIFEXITED(pst) || WIFSIGNALED(pst)))
        return false;
    int st = 0;
    pid_t r = 0;
    do {
        r = waitpid(pid, &st, __WALL);
    } while (r < 0 && errno == EINTR);
    if (r != pid || !(WIFEXITED(st) || WIFSIGNALED(st)))
        return false;  // status vanished between peek and take
    alive = false;
    if (WIFSIGNALED(st)) {
        char buf[96];
        std::snprintf(buf, sizeof(buf),
                      "tracee killed by signal %d", WTERMSIG(st));
        lastError = buf;
    }
    return true;
}

bool PtraceDebuggerBackend::Impl::leaderTidDead() {
    if (!alive || pid <= 0) return false;
    RegFile probe{};
    if (readRegsInto(pid, probe)) return false;
    return errno == ESRCH;
}

// ---- event pump ---------------------------------------------------------------

StopKind PtraceDebuggerBackend::Impl::waitForStop(bool stepping) {
    for (;;) {
        int status = 0;
        pid_t w = 0;
        if (!deferredStops.empty()) {
            // Replay a stop parked by haltAll(): identical
            // classification path as a live waitpid report, so a
            // deferred worker breakpoint hit / signal / clone event
            // is handled exactly as if it had just arrived.
            const DeferredStop d = deferredStops.front();
            deferredStops.pop_front();
            w = d.tid;
            status = d.status;
        } else {
            // __WALL: required for PTRACE_ATTACH'd non-child tracees
            // AND for auto-attached clone/fork/vfork children (they
            // are not our children in the waitpid sense).
            w = waitpid(-1, &status, __WALL);
            if (w < 0) {
                if (errno == EINTR) continue;
                lastError = ptraceErr("waitpid");
                alive = false;
                return StopKind::ProcessExit;
            }
        }
        const bool leader = (w == pid);
        // A tid we have never seen is an auto-attached clone/fork/
        // vfork child (PTRACE_O_TRACE*). Register it; its initial
        // ptrace-generated stop is suppressed below.
        if (!leader && !hasTid(w)) noteTid(w, 0);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (leader) {
                alive = false;
                if (WIFSIGNALED(status)) {
                    char buf[96];
                    std::snprintf(buf, sizeof(buf),
                                  "tracee killed by signal %d",
                                  WTERMSIG(status));
                    lastError = buf;
                }
                if (watchReportPending) {
                    // A worker tid's watchpoint fired and the leader
                    // then exited before any other reportable stop:
                    // surface the hit now (rc -5) — the process is
                    // dead either way and the next run reports exit.
                    watchReportPending = false;
                    return StopKind::WatchHit;
                }
                return StopKind::ProcessExit;
            }
            // A worker/fork child exited — drop it and keep waiting
            // for the leader.
            dropTid(w);
            continue;
        }
        if (!WIFSTOPPED(status)) continue;
        // Arm DR watchpoints on this tid when the session has any
        // and they are not yet programmed (new tracee, tid that was
        // running at addWatchpoint time, post-exec re-arm). The tid
        // is ptrace-stopped here, so the pokes succeed; a failure
        // just retries at the next stop.
        ensureDrsArmed(w);
        const int sig = WSTOPSIG(status);
        const int event = status >> 16;  // ptrace event << 8 | SIGTRAP
        regionsValid = false;

        if (event != 0) {
            // Ptrace event stop. With TRACECLONE|TRACEFORK|TRACEVFORK
            // these now include CLONE/FORK/VFORK (new tracee id in
            // PTRACE_GETEVENTMSG) and EXIT; TRACEEXEC reports image
            // changes for ANY traced tid. The exec'ing tid's whole mm
            // was replaced: refresh the symbol/bias state of ITS
            // thread group — leaderImg for the leader's group
            // (including a same-group thread exec, where w is the
            // surviving tid), procImages[tgid] for fork/vfork
            // children. /proc/<tid>/exe + /proc/<tid>/maps resolve
            // per thread group, so refreshExecImageFor serves both.
            if (event == PTRACE_EVENT_EXEC) {
                const uint32_t ltg = leaderTgid();
                uint32_t tg = 0;
                if (!leader) {
                    auto gi = tidTgid.find(w);
                    tg = gi != tidTgid.end() ? gi->second : tgidOf(w);
                }
                if (leader || tg == ltg) {
                    // Leader-group exec. For a plain leader exec w ==
                    // pid; for a same-group THREAD exec w is the
                    // surviving tid (the old leader tid is dead —
                    // register/breakpoint ops on it fail honestly).
                    // execve dropped w's debug registers: mark it
                    // unarmed and re-program below.
                    drsArmed.erase(w);
                    symIndexBuilt = false;
                    // The image changed under us: the cached register
                    // file is stale (rip is the new entry/interpreter
                    // stop pc) — refresh it (best-effort: fails on a
                    // dead leader tid after a thread exec).
                    getRegs();
#if defined(DC_PTRACE_X64)
                    getFpRegs();
#endif
                    // exePath was captured at open; reload symbols AND
                    // the load bias/entry for the (possibly new)
                    // image — a differently-based exec target would
                    // otherwise leave every symbol mis-rebased.
                    refreshExecImageFor(w, leaderImg);
                    ++leaderImageGen;
                    // Re-arm DR watchpoints on the exec'ing tid —
                    // the kernel discarded its debug registers. For
                    // a same-group thread exec w is the surviving
                    // tid (arming it is strictly better than the old
                    // leader-only poke, which targeted the dead tid).
                    if (!watchpoints.empty()) applyDrsFor(w);
                    // Software breakpoints: execve replaced the whole
                    // address space, so nothing is patched anymore —
                    // every bpOrig byte record is stale. Re-capture the
                    // CURRENT bytes as the new originals and re-patch
                    // only the addresses still mapped/readable; bps that
                    // no longer resolve are dropped honestly.
                    const size_t blen = bpInsnLen();
                    const uint8_t* patch = bpInsnPatch();
                    bpArmed.clear();
                    bpPendingRearm.clear();
                    // execve replaced every tid's mm: parked
                    // re-arm holds reference the OLD image's
                    // addresses — drop them (and the per-tid parked
                    // lists; tids still mid-step simply CONT on
                    // their step trap). The rebuild loop below
                    // re-arms every still-mapped bp fresh.
                    bpRearmHolds.clear();
                    tidPendingRearm.clear();
                    for (auto it = bpOrig.begin(); it != bpOrig.end();) {
                        if (pmemRead(it->first, it->second.data(), blen) &&
                            pmemWrite(it->first, patch, blen)) {
                            bpArmed.push_back(it->first);
                            ++it;
                        } else {
                            it = bpOrig.erase(it);
                        }
                    }
                } else if (tg != 0) {
                    // Fork/vfork CHILD exec'd into a new image:
                    // refresh ITS process image — the leader's
                    // symbols/bias are untouched (the child's mm is
                    // private). procImages[tg] was seeded at
                    // discovery; refreshExecImageFor replaces it with
                    // the new image's state. Unresolvable execs
                    // degrade to empty symbols + symbolNote inside —
                    // never fatal.
                    refreshExecImageFor(w, procImages[tg]);
                    // execve dropped this child's debug registers
                    // too — re-arm the shared watch set on it (it
                    // is ptrace-stopped at this event stop).
                    drsArmed.erase(w);
                    if (!watchpoints.empty()) applyDrsFor(w);
                }
                // tg == 0: the child's tgid is unreadable — skip
                // symbolization honestly rather than guess which
                // image changed.
            } else if (event == PTRACE_EVENT_CLONE ||
                       event == PTRACE_EVENT_FORK ||
                       event == PTRACE_EVENT_VFORK) {
                // New tracee id is in the event message (the child
                // also produces its own initial stop, consumed by
                // the unprimed-suppress path below).
                unsigned long msg = 0;
                if (ptrace(PTRACE_GETEVENTMSG, w, nullptr, &msg) == 0 &&
                    msg != 0 && msg != static_cast<unsigned long>(w))
                    noteTid(static_cast<pid_t>(msg), w);
            }
            // PTRACE_EVENT_EXIT and any other event: nothing to
            // classify — keep the tracee running.
            if (ptrace(PTRACE_CONT, w, nullptr, nullptr) < 0) {
                if (leader) {
                    lastError = ptraceErr("PTRACE_CONT(event)");
                    alive = false;
                    return StopKind::ProcessExit;
                }
                dropTid(w);  // already gone
            }
            continue;
        }

        // A newly discovered tracee's FIRST non-event stop is the
        // ptrace-generated initial stop (SIGTRAP for clone/fork
        // children under the TRACE* options, possibly a stop
        // signal) — it is not a guest signal; suppress it so the
        // tracee runs. Honest limit: if a brand-new tracee's very
        // first real stop were a genuine guest signal it would be
        // swallowed once — in practice the initial stop always
        // precedes any guest code.
        if (!leader && unprimed.erase(w) > 0) {
            if (ptrace(PTRACE_CONT, w, nullptr, nullptr) < 0)
                dropTid(w);
            continue;
        }

        if (sig == SIGTRAP) {
            if (!leader) {
                // ---- non-leader SIGTRAP --------------------------------
                // DR watchpoint check FIRST (same ordering as the
                // leader path): this tid's DR6 sticky bits must be
                // cleared and recorded even when the stop turns out
                // to be a breakpoint hit or a re-arm step. With DRs
                // armed on every traced tid, a worker's watchpoint
                // hit lands here as an ordinary SIGTRAP.
                bool watchFired = false;
#ifdef DC_PTRACE_X64
                // Read DR6 ONCE for this stop and reuse the value:
                // the classification and noteWatchHits must consume
                // the same snapshot (adjacent PEEKUSER reads of DR6
                // have been observed to disagree).
                const unsigned d6w =
                    watchpoints.empty() ? 0u : peekDr6(w);
                if ((d6w & 0xFULL) != 0) {
                    RegFile wr{};
                    // The hitting tid can be mid-death: a
                    // thread-group exit (leader exit_group, fatal
                    // signal) racing this already-queued stop kills
                    // the tid between the DR6 read and GETREGS, so
                    // readRegsInto fails ESRCH. Retry briefly for
                    // transient failures; a still-unreadable tid is
                    // gone — its DR6 hit is real but its pc is
                    // unknowable, so consume the trap WITHOUT
                    // recording a pc=0 phantom hit (recording one
                    // used to flake consumers that expect a real
                    // pc). DR6 is cleared best-effort so stale bits
                    // cannot re-fire on this tid's next stop.
                    bool rok = false;
                    for (int att = 0; att < 3 && !rok; ++att) {
                        rok = readRegsInto(w, wr);
                        if (!rok && att < 2) usleep(1000);
                    }
                    if (rok) {
                        noteWatchHits(w, regPcOf(wr), d6w);
                    } else {
                        clearDr6(w);
                    }
                    watchFired = true;
                }
#endif
                // Three cases: (a) the single-step we issued for
                // breakpoint re-arm completed; (b) a software-
                // breakpoint hit in this tid (clone threads share
                // the leader's mm, so armed int3/brk patches are
                // visible to them); (c) a foreign trap, forwarded
                // first-chance like the leader's free-run path.
                // A watchpoint hit on a WORKER tid cannot stop the
                // session by itself — the leader is not ptrace-
                // stopped by another tid's trap and keeps running.
                // The hit is recorded above; watchReportPending
                // makes the NEXT leader reportable stop surface as
                // WatchHit (rc -5) instead of its natural kind.
                if (watchFired) watchReportPending = true;
                if (stepTids.erase(w) > 0) {
                    auto it = tidPendingRearm.find(w);
                    if (it != tidPendingRearm.end()) {
                        for (Addr a : it->second) releaseRearm(a);
                        tidPendingRearm.erase(it);
                    }
                    if (ptrace(PTRACE_CONT, w, nullptr, nullptr) < 0)
                        dropTid(w);
                    continue;
                }
                RegFile r{};
                if (readRegsInto(w, r)) {
                    const Addr pcv = regPcOf(r);
                    const size_t blen = bpInsnLen();
                    Addr bpAddr = 0;
                    // Match against bpArmed OR bpRearmHolds: a bp
                    // parked by an earlier hit (this tid's own
                    // in-flight step aside) has its int3 already
                    // restored, so a second tid's in-flight trap
                    // lands here while the address is disarmed —
                    // it is still our breakpoint, not foreign.
                    if (pcv >= blen && bpAddrKnown(pcv - blen)) {
                        bpAddr = pcv - blen;
                    } else if (bpAddrKnown(pcv)) {
                        bpAddr = pcv;
                    }
                    if (bpAddr != 0) {
                        // Same dance as the leader path, but parked
                        // per-tid: restore bytes (a no-op write when
                        // the bp is already parked — the bytes were
                        // restored by the FIRST hitter), rewind THIS
                        // tid's pc, then single-step it once. The
                        // bp re-arms only after EVERY tid holding a
                        // re-arm for it has stepped (bpRearmHolds),
                        // so a tid that has not yet executed the
                        // restored insn cannot be re-trapped by a
                        // premature re-patch.
                        auto it = bpOrig.find(bpAddr);
                        const std::array<uint8_t, 4> orig =
                            it != bpOrig.end() ? it->second
                                               : std::array<uint8_t, 4>{};
                        if (!pmemWrite(bpAddr, orig.data(), blen)) {
                            lastError =
                                ptraceErr("breakpoint restore");
                        }
                        vecErase(bpArmed, bpAddr);
                        std::vector<Addr>& pend = tidPendingRearm[w];
                        if (!addrIn(pend, bpAddr)) {
                            pend.push_back(bpAddr);
                            ++bpRearmHolds[bpAddr];
                        }
                        regSetPcOf(r, bpAddr);
                        writeRegsFrom(w, r);
                        lastBpHit = bpAddr;
                        stepTids.insert(w);
                        if (ptrace(PTRACE_SINGLESTEP, w, nullptr,
                                   nullptr) < 0) {
                            stepTids.erase(w);
                            dropTid(w);
                        }
                        continue;
                    }
                }
                if (watchFired) {
                    // Pure DR watchpoint hit on a non-leader tid:
                    // DR6 was already read+cleared above and
                    // WatchHit.pc is this tid's pc; the pending
                    // report surfaces at the next leader stop. The
                    // SIGTRAP was ours (a data breakpoint, not a
                    // guest trap) — resume the tid with signal 0.
                    if (ptrace(PTRACE_CONT, w, nullptr, nullptr) < 0)
                        dropTid(w);
                    continue;
                }
                // Foreign SIGTRAP on a worker thread: forward the
                // signal (first-chance semantics, same as the
                // leader's free-run path).
                if (ptrace(PTRACE_CONT, w, nullptr,
                           reinterpret_cast<void*>(
                               static_cast<long>(sig))) < 0) {
                    dropTid(w);
                }
                continue;
            }
            // ---- leader SIGTRAP: the original classification ---------
            // Refresh the cached register file for classification.
            if (!getRegs()) {
                stepRequested = false;
                // The leader may have been killed by a thread-group
                // exit (a worker's fatal signal takes the whole
                // group down, including this stopped tid) between
                // waitpid and GETREGS — surface the pending exit as
                // ProcessExit instead of a spurious Exception. The
                // exit status may still be in flight, so also probe
                // liveness directly: ESRCH on the leader tid is
                // definitive proof it is gone.
                if (consumeLeaderExit() || leaderExitPending() ||
                    leaderTidDead()) {
                    haltAll();
                    return StopKind::ProcessExit;
                }
                haltAll();
                return StopKind::Exception;
            }
#if defined(DC_PTRACE_X64)
            getFpRegs();
#endif
            // Record any DR watchpoint hits FIRST (DR6 sticky bits
            // must be cleared even when the stop turns out to be a
            // breakpoint or a step).
            bool watchFired = false;
#ifdef DC_PTRACE_X64
            const uint32_t d6l =
                watchpoints.empty() ? 0u : peekDr6(pid);
            if ((d6l & 0xFULL) != 0) {
                noteWatchHits(pid, curPc(), d6l);
                watchFired = true;
            }
#endif
            // Breakpoint candidate: int3 leaves rip = bp+1 on x86-64;
            // `brk #0` leaves pc = bp+4 OR pc = bp depending on the
            // ARM64 exception-return convention, so check both
            // pc-insnLen and pc.
            const Addr pcv = curPc();
            const size_t blen = bpInsnLen();
            Addr bpAddr = 0;
            // Same extended match as the worker path: a bp parked
            // awaiting re-arm (bpRearmHolds) still owns traps at its
            // address — the leader's own trap may have been in
            // flight while a worker's hit restored the bytes.
            if (pcv >= blen && bpAddrKnown(pcv - blen)) {
                bpAddr = pcv - blen;
            } else if (bpAddrKnown(pcv)) {
                bpAddr = pcv;
            }
            if (bpAddr != 0) {
                // trap hit: restore original bytes, rewind pc, park
                // in pendingRearm.
                auto it = bpOrig.find(bpAddr);
                const std::array<uint8_t, 4> orig =
                    it != bpOrig.end() ? it->second
                                       : std::array<uint8_t, 4>{};
                const size_t olen = bpInsnLen();
                if (!pmemWrite(bpAddr, orig.data(), olen)) {
                    lastError = ptraceErr("breakpoint restore");
                }
                vecErase(bpArmed, bpAddr);
                if (!addrIn(bpPendingRearm, bpAddr)) {
                    bpPendingRearm.push_back(bpAddr);
                    ++bpRearmHolds[bpAddr];
                }
                curSetPc(bpAddr);
                setRegs();
                lastBpHit = bpAddr;
                stepRequested = false;
                haltAll();
                if (watchReportPending) {
                    // A worker tid's watchpoint fired while the
                    // leader ran: report it now that the session is
                    // stopped (the bp bookkeeping above already ran).
                    watchReportPending = false;
                    return StopKind::WatchHit;
                }
                return StopKind::BpHit;
            }
            if (stepRequested) {
                stepRequested = false;
                haltAll();
                if (watchFired || watchReportPending) {
                    // The stepped insn also hit a watchpoint (or a
                    // worker tid's did): it completed AND the watch
                    // fired (data breakpoints are traps — the access
                    // already happened).
                    watchReportPending = false;
                    return StopKind::WatchHit;
                }
                return StopKind::StepDone;
            }
            if (watchFired) {
                haltAll();
                return StopKind::WatchHit;
            }
            if (watchReportPending) {
                // Worker-tid watch hit pending: this foreign-trap
                // stop is the first leader reportable stop since —
                // surface the watch hit instead.
                watchReportPending = false;
                haltAll();
                return StopKind::WatchHit;
            }
            // SIGTRAP that is none of ours: during a step it means
            // the stepped context trapped (surface); during a free
            // run surface it too — same rule as the Win32 backend's
            // ForeignBp (an app int3/RaiseException is not silently
            // forwarded).
            stepRequested = false;
            haltAll();
            return StopKind::ForeignBp;
        }

        // Non-SIGTRAP signal stop. While stepping it surfaces as a
        // fault (the stepped instruction signaled); the signal stays
        // pending and is delivered on the next resume. During a free
        // run it is forwarded inline (first-chance semantics: the
        // tracee's handler runs, or the process dies -> exit).
        if (!leader) {
            // Worker/fork-child signal stop: forward real signals
            // first-chance; suppress job-control stop signals
            // (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) — delivering them
            // would just re-stop the tid and spin the event loop.
            // Documented divergence: a worker cannot be stopped via
            // job-control signals while traced.
            int inject = sig;
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN ||
                sig == SIGTTOU)
                inject = 0;
            if (ptrace(PTRACE_CONT, w, nullptr,
                       reinterpret_cast<void*>(
                           static_cast<long>(inject))) < 0) {
                dropTid(w);
            }
            continue;
        }
        stepRequested = false;
        if (stepping) {
            pendingSignal = sig;
            getRegs();  // best-effort: report the post-stop pc
            if (consumeLeaderExit() || leaderExitPending() ||
                leaderTidDead()) {
                haltAll();
                return StopKind::ProcessExit;
            }
            haltAll();
            return StopKind::Exception;
        }
        if (ptrace(PTRACE_CONT, pid, nullptr,
                   reinterpret_cast<void*>(static_cast<long>(sig))) < 0) {
            lastError = ptraceErr("PTRACE_CONT(sig)");
            alive = false;
            return StopKind::ProcessExit;
        }
    }
}

void PtraceDebuggerBackend::Impl::rearmAddr(Addr a) {
    const size_t blen = bpInsnLen();
    const uint8_t* patch = bpInsnPatch();
    if (pmemWrite(a, patch, blen)) {
        bpArmed.push_back(a);
    } else {
        // Re-arm failed: drop the record so the bp does not
        // linger half-registered.
        bpOrig.erase(a);
    }
}

void PtraceDebuggerBackend::Impl::rearmBreakpoints() {
    for (Addr a : bpPendingRearm) releaseRearm(a);
    bpPendingRearm.clear();
}

void PtraceDebuggerBackend::Impl::releaseRearm(Addr a) {
    auto it = bpRearmHolds.find(a);
    if (it == bpRearmHolds.end()) return;  // stale/duplicate release
    if (--it->second == 0) {
        bpRearmHolds.erase(it);
        rearmAddr(a);
    }
}

void PtraceDebuggerBackend::Impl::restoreAllBreakpoints() {
    for (const Addr a : bpArmed) {
        auto it = bpOrig.find(a);
        if (it != bpOrig.end()) pmemWrite(a, it->second.data(), bpInsnLen());
    }
    bpArmed.clear();
    bpPendingRearm.clear();
    bpRearmHolds.clear();
    tidPendingRearm.clear();
}

void PtraceDebuggerBackend::Impl::loadSymbolsFor(
    const std::string& exePath, uint64_t bias,
    std::vector<std::pair<std::string, Addr>>& out,
    std::string& note) {
    out.clear();
    note.clear();
    // BinaryImage::loadElf64 parses ELF64 headers/program headers/
    // sections and .symtab/.dynsym. Non-ELF64 or unreadable inputs
    // degrade to empty symbols + a note — never fatal.
    auto imgRes = BinaryImage::loadElf64(exePath);
    if (!imgRes) {
        note = "elf symbol load failed: " + imgRes.error;
        return;
    }
    const BinaryImage& img = imgRes.value;
    constexpr size_t kSymCap = 262144;
    for (const ImageSymbol& sym : img.symbols) {
        if (out.size() >= kSymCap) break;
        if (sym.kind == SymbolKind::External || sym.name.empty()) continue;
        out.emplace_back(sym.name, bias + sym.value);
    }
    for (const ImageSymbol& sym : img.exports) {
        if (out.size() >= kSymCap) break;
        if (sym.name.empty()) continue;
        out.emplace_back(sym.name, bias + sym.value);
    }
}

void PtraceDebuggerBackend::Impl::loadSymbols(const std::string& exePath) {
    loadSymbolsFor(exePath, leaderImg.loadBias, leaderImg.symbols,
                   leaderImg.symbolNote);
}

void PtraceDebuggerBackend::Impl::refreshExecImageFor(pid_t t,
                                                     ProcImage& img) {
    // /proc/<tid>/exe resolves to the NEW image of THAT tid's thread
    // group — execve has already committed when the
    // PTRACE_EVENT_EXEC stop is reported. Works for the leader and
    // for fork/vfork children alike: each traced tid's /proc entries
    // reflect its own mm.
    img.inherited = false;
    const std::string exe = exePathOf(t);
    if (exe.empty()) {
        // Cannot identify the new image at all: drop the stale
        // symbol table rather than mis-name frames.
        img.symbols.clear();
        img.symbolNote = "exec: /proc/<tid>/exe unreadable";
        return;
    }
    // Recompute imageBase/loadBias/entry for the new image — same
    // math open() performs: lowest exe-backed map start minus the
    // ELF's lowest PT_LOAD vaddr. exeMaps() matches mappings by
    // (dev,inode) via stat, falling back to the canonical path.
    Elf64Info einfo{};
    if (readElfInfo(exe, einfo) && einfo.ok && einfo.is64) {
        struct stat st {};
        if (stat(exe.c_str(), &st) == 0) {
            std::vector<MapEntry> maps;
            if (readMaps(t, maps)) {
                const auto mine = exeMaps(maps, st, canonPath(exe));
                uint64_t lowest = ~uint64_t{0};
                for (const MapEntry* m : mine) {
                    if (m->start < lowest) lowest = m->start;
                }
                if (lowest != ~uint64_t{0}) {
                    img.imageBase = lowest;
                    img.loadBias = lowest - einfo.minLoad;
                }
            }
        }
        if (einfo.entry != 0) img.entry = einfo.entry + img.loadBias;
    }
    // Reload the symbol table rebased by the (possibly new) bias.
    // Non-ELF64 exec targets (interpreter scripts etc.) degrade to
    // empty symbols + symbolNote inside loadSymbolsFor — never fatal.
    loadSymbolsFor(exe, img.loadBias, img.symbols, img.symbolNote);
}

void PtraceDebuggerBackend::Impl::buildSymIndex() {
    symIndex.clear();
    symIndex.reserve(leaderImg.symbols.size());
    for (const auto& s : leaderImg.symbols)
        symIndex.emplace_back(s.second, s.first);
    std::sort(symIndex.begin(), symIndex.end(),
              [](const std::pair<Addr, std::string>& a,
                 const std::pair<Addr, std::string>& b) {
                  return a.first < b.first;
              });
    symIndexBuilt = true;
}

bool PtraceDebuggerBackend::Impl::lookupSymbolIn(
    Addr pcAddr, uint64_t lo, uint64_t hi, std::string& name,
    Addr& symAddr) {
    if (!symIndexBuilt) buildSymIndex();
    auto it = std::lower_bound(
        symIndex.begin(), symIndex.end(),
        std::make_pair(static_cast<Addr>(lo), std::string()),
        [](const std::pair<Addr, std::string>& a,
           const std::pair<Addr, std::string>& b) {
            return a.first < b.first;
        });
    bool found = false;
    for (; it != symIndex.end() && it->first < hi; ++it) {
        if (it->first > pcAddr) break;
        name = it->second;
        symAddr = it->first;
        found = true;
    }
    return found;
}

#endif  // DC_PTRACE_LINUX

// ---- public API ---------------------------------------------------------------

Result<std::unique_ptr<IDebuggerBackend>> PtraceDebuggerBackend::open(
    const PtraceOpenParams& params, PtraceImageInfo& info) {
#ifdef DC_PTRACE_LINUX
    using Out = Result<std::unique_ptr<IDebuggerBackend>>;
    if (params.pid != 0 && !params.exePath.empty()) {
        return Out::failure(
            "ptrace open: give either pid (attach) or exePath "
            "(launch), not both");
    }
    if (params.pid == 0 && params.exePath.empty()) {
        return Out::failure("ptrace open: neither pid nor exePath given");
    }

    std::unique_ptr<PtraceDebuggerBackend> dbg(new PtraceDebuggerBackend());
    Impl& im = *dbg->impl_;

    std::string exeReal;   // canonical exe path for maps matching
    std::string exeReadPath;  // readable ELF path — /proc/<pid>/exe
                             // when the plain path is gone (deleted)
    Elf64Info einfo{};

    if (params.pid != 0) {
        // ---- attach ----
        if (ptrace(PTRACE_ATTACH, params.pid, nullptr, nullptr) < 0) {
            return Out::failure(
                "ptrace attach: PTRACE_ATTACH(" +
                std::to_string(params.pid) + ") failed: " +
                ptraceErr("PTRACE_ATTACH"));
        }
        im.pid = params.pid;
        // Wait for the attach SIGSTOP (EINTR retries; events for
        // other pids are skipped — __WALL can surface them).
        int status = 0;
        pid_t w = 0;
        bool stopped = false;
        for (;;) {
            w = waitpid(-1, &status, __WALL);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (w == params.pid && WIFSTOPPED(status)) {
                stopped = true;
                break;
            }
            if (w == params.pid && (WIFEXITED(status) || WIFSIGNALED(status)))
                break;  // died during attach
        }
        if (!stopped) {
            ptrace(PTRACE_DETACH, params.pid, nullptr, nullptr);
            return Out::failure(
                "ptrace attach: waitpid failed: " +
                ptraceErr("waitpid"));
        }
        // Guest check: /proc/<pid>/exe must be an ELF64 of the host
        // machine — ptrace cannot cross ISAs, and ELF32 register
        // layouts differ (refused honestly). A deleted exe still
        // opens through the /proc magic link, so retry the ELF read
        // there when the plain path fails.
        const std::string exeLink = exePathOf(params.pid);
        std::string exeRead = exeLink;
        if (!exeLink.empty() &&
            (!readElfInfo(exeLink, einfo) || !einfo.ok)) {
            char procExe[64];
            std::snprintf(procExe, sizeof(procExe), "/proc/%d/exe",
                          static_cast<int>(params.pid));
            Elf64Info alt{};
            if (readElfInfo(procExe, alt) && alt.ok) {
                einfo = alt;
                exeRead = procExe;
            }
        }
        if (exeLink.empty() || !einfo.ok || !einfo.is64) {
            ptrace(PTRACE_DETACH, params.pid, nullptr, nullptr);
            return Out::failure(
                "ptrace attach: " + exeLink +
                " is not a readable ELF64 image (ELF32 and non-ELF "
                "targets are unsupported)");
        }
        if (einfo.machine != kHostMachine ||
            (einfo.type != ET_EXEC && einfo.type != ET_DYN)) {
            ptrace(PTRACE_DETACH, params.pid, nullptr, nullptr);
            return Out::failure(
                "ptrace attach: unsupported guest machine/type "
                "(need ELF64 " +
                std::string(kHostMachine == EM_X86_64 ? "x86-64"
                                                    : "aarch64") +
                " ET_EXEC/ET_DYN)");
        }
        exeReal = exeLink;
        if (exeRead != exeLink) exeReadPath = exeRead;
        im.alive = true;
        im.leaderImg.entry = 0;  // unknown on attach
        info.pid = params.pid;
        info.entry = 0;
        info.exePath = exeReal.empty() ? "<attached>" : exeReal;
    } else {
        // ---- launch ----
        const std::string& exe = params.exePath;
        // Guest check BEFORE spawning: the exe must be an ELF64 of
        // the host machine.
        if (!readElfInfo(exe, einfo) || !einfo.ok || !einfo.is64) {
            return Out::failure(
                "ptrace launch: '" + exe +
                "' is not a readable ELF64 image (ELF32 and non-ELF "
                "targets are unsupported)");
        }
        if (einfo.machine != kHostMachine ||
            (einfo.type != ET_EXEC && einfo.type != ET_DYN)) {
            return Out::failure(
                "ptrace launch: unsupported guest machine/type "
                "(need ELF64 " +
                std::string(kHostMachine == EM_X86_64 ? "x86-64"
                                                    : "aarch64") +
                " ET_EXEC/ET_DYN)");
        }
        exeReal = canonPath(exe);

        // argv for execvp: argv[0] = exePath as given.
        std::vector<std::string> argvStore;
        argvStore.push_back(exe);
        for (const std::string& a : params.cmdArgs) argvStore.push_back(a);
        std::vector<char*> argv;
        argv.reserve(argvStore.size() + 1);
        for (std::string& s : argvStore) argv.push_back(s.data());
        argv.push_back(nullptr);

        const pid_t child = fork();
        if (child < 0) {
            return Out::failure(
                "ptrace launch: fork failed: " + ptraceErr("fork"));
        }
        if (child == 0) {
            // Child: become traced, then exec. Any failure exits
            // silently — the parent sees the exit status.
            ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
            execvp(argv[0], argv.data());
            _exit(127);
        }
        im.pid = child;
        // Wait for the post-exec SIGTRAP (TRACEME exec stop).
        int status = 0;
        pid_t w = 0;
        do {
            w = waitpid(child, &status, 0);
        } while (w >= 0 && !(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP));
        if (w != child || !WIFSTOPPED(status)) {
            // Never reached the exec trap — kill and report.
            kill(child, SIGKILL);
            waitpid(child, &status, 0);
            return Out::failure(
                "ptrace launch: child exited before exec stop "
                "(bad ELF/interpreter?)");
        }
        im.alive = true;
        info.pid = static_cast<uint32_t>(child);
        info.exePath = exe;
    }

    // Ptrace options for both paths: report execve stops (image
    // changes), follow clone/fork/vfork children (new tracees are
    // auto-attached and surface as PTRACE_EVENT_* stops + initial
    // stops in waitForStop — tracked in Impl::tids and CONTinued so
    // they run freely), kill the tracees if we die.
    if (ptrace(PTRACE_SETOPTIONS, im.pid, nullptr,
               reinterpret_cast<void*>(
                   static_cast<long>(PTRACE_O_TRACEEXEC |
                                     PTRACE_O_TRACECLONE |
                                     PTRACE_O_TRACEFORK |
                                     PTRACE_O_TRACEVFORK |
                                     PTRACE_O_EXITKILL))) < 0) {
        const std::string e = ptraceErr("PTRACE_SETOPTIONS");
        ptrace(PTRACE_DETACH, im.pid, nullptr, nullptr);
        im.alive = false;
        return Out::failure("ptrace open: " + e);
    }

    // Seed the traced-tid list with the leader BEFORE the tracee
    // runs: it is already stopped, so it needs no unprimed
    // suppression (its initial stop was consumed by open()).
    im.tids.push_back(im.pid);
    im.tidTgid[im.pid] = im.tgidOf(im.pid);

    // Maps -> imageBase + loadBias. imageBase = lowest mapping start
    // belonging to the exe file; loadBias = imageBase - minPT_LOAD
    // vaddr (0 for ET_EXEC loaded at its linked base, the real bias
    // for ET_DYN/PIE).
    std::vector<MapEntry> maps;
    if (readMaps(im.pid, maps)) {
        // stat() the exe so exeMaps() can match mappings by
        // (dev,inode) — robust against path renames; the pathname
        // compare inside exeMaps() remains the fallback.
        struct stat st {};
        if (!exeReal.empty()) stat(exeReal.c_str(), &st);
        const auto mine = exeMaps(maps, st, exeReal);
        uint64_t lowest = ~uint64_t{0};
        for (const MapEntry* m : mine) {
            if (m->start < lowest) lowest = m->start;
        }
        if (lowest != ~uint64_t{0}) {
            im.leaderImg.imageBase = lowest;
            im.leaderImg.loadBias = lowest - einfo.minLoad;
        }
    }
    info.imageBase = im.leaderImg.imageBase;

    // Entry VA: e_entry is link-time; add the bias (0 for ET_EXEC).
    if (!params.pid) {
        im.leaderImg.entry = einfo.entry + im.leaderImg.loadBias;
        info.entry = im.leaderImg.entry;
    }

    // Prime the register cache + regions while stopped at the
    // initial stop.
    im.getRegs();
#if defined(DC_PTRACE_X64)
    im.getFpRegs();
#endif
    im.enumerateRegions();
    im.regionsValid = true;
    // Open-time symbols from the exe's ELF (rebased by loadBias) —
    // prefer the readable path (deleted exes still open via the
    // /proc magic link).
    const std::string& symPath =
        !exeReadPath.empty() ? exeReadPath : exeReal;
    if (!symPath.empty()) im.loadSymbols(symPath);
    return Out::success(std::move(dbg));
#else
    (void)params;
    (void)info;
    return Result<std::unique_ptr<IDebuggerBackend>>::failure(
        "ptrace debugger backend requires Linux (__linux__, x86-64 "
        "or aarch64 host)");
#endif
}

// ---- registers / machine state ----------------------------------------------

const std::vector<GdbRegDesc>& PtraceDebuggerBackend::regDesc() const {
    // Same tables the Win32 backend publishes so emuRegs/emuRegWrite
    // callers see identical names/order per arch:
    //   x86-64 -> the 56-entry amd64 layout of X64GdbEmu
    //   aarch64 -> the 34-entry org.gnu.gdb.aarch64 layout of
    //             Arm64GdbEmu (x0..x30, sp, pc, pstate)
    Impl& im = *impl_;
    (void)im;
#if defined(DC_PTRACE_X64)
    static const std::vector<GdbRegDesc> kRegs = [] {
        std::vector<GdbRegDesc> v;
        v.reserve(56);
        static const char* kGprNames[16] = {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        };
        for (const char* n : kGprNames)
            v.push_back({n, 64, "int", "org.gnu.gdb.i386.core"});
        v.push_back({"rip", 64, "code_ptr", "org.gnu.gdb.i386.core"});
        v.push_back({"eflags", 32, "int", "org.gnu.gdb.i386.core"});
        for (const char* n : {"cs", "ss", "ds", "es", "fs", "gs"})
            v.push_back({n, 32, "int", "org.gnu.gdb.i386.core"});
        for (int i = 0; i < 8; ++i) {
            static char stNames[8][8];
            std::snprintf(stNames[i], sizeof(stNames[i]), "st%d", i);
            v.push_back({stNames[i], 80, "i387_ext",
                         "org.gnu.gdb.i386.i387"});
        }
        for (const char* n :
             {"fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg",
              "fooff"})
            v.push_back({n, 32, "int", "org.gnu.gdb.i386.i387"});
        for (int i = 0; i < 16; ++i) {
            static char xmmNames[16][8];
            std::snprintf(xmmNames[i], sizeof(xmmNames[i]), "xmm%d", i);
            v.push_back({xmmNames[i], 128, "vec128",
                         "org.gnu.gdb.i386.sse"});
        }
        v.push_back({"mxcsr", 32, "int", "org.gnu.gdb.i386.sse"});
        return v;
    }();
    return kRegs;
#elif defined(DC_PTRACE_A64)
    static const std::vector<GdbRegDesc> kRegsArm = [] {
        std::vector<GdbRegDesc> v;
        v.reserve(34);
        static char xNames[31][8];
        for (int i = 0; i < 31; ++i) {
            std::snprintf(xNames[i], sizeof(xNames[i]), "x%d", i);
            v.push_back({xNames[i], 64, "int", "org.gnu.gdb.aarch64"});
        }
        v.push_back({"sp", 64, "data_ptr", "org.gnu.gdb.aarch64"});
        v.push_back({"pc", 64, "code_ptr", "org.gnu.gdb.aarch64"});
        v.push_back({"pstate", 32, "int", "org.gnu.gdb.aarch64"});
        return v;
    }();
    return kRegsArm;
#else
    static const std::vector<GdbRegDesc> kEmpty;
    return kEmpty;
#endif
}

namespace {

#ifdef DC_PTRACE_LINUX

#if defined(DC_PTRACE_X64)
// GdbRegDesc index -> user_regs_struct / user_fpregs_struct storage.
// Mirrors the Win32 backend's RegMap: 0-15 gpr, 16 rip, 17 eflags,
// 18-23 segs, 24-31 st (unmodeled -> zeros), 32-38 fpu block,
// 39-54 xmm0-15, 55 mxcsr.
// user_regs_struct GPRs are `unsigned long long` on Linux x86-64 —
// NOT uint64_t (which is `unsigned long` on LP64), so the pointer
// type must match exactly.
unsigned long long* gprField(struct user_regs_struct& r, int i) {
    switch (i) {
        case 0: return &r.rax;
        case 1: return &r.rbx;
        case 2: return &r.rcx;
        case 3: return &r.rdx;
        case 4: return &r.rsi;
        case 5: return &r.rdi;
        case 6: return &r.rbp;
        case 7: return &r.rsp;
        case 8: return &r.r8;
        case 9: return &r.r9;
        case 10: return &r.r10;
        case 11: return &r.r11;
        case 12: return &r.r12;
        case 13: return &r.r13;
        case 14: return &r.r14;
        default: return &r.r15;
    }
}

uint32_t segField(const struct user_regs_struct& r, int i) {
    switch (i) {
        case 0: return static_cast<uint32_t>(r.cs);
        case 1: return static_cast<uint32_t>(r.ss);
        case 2: return static_cast<uint32_t>(r.ds);
        case 3: return static_cast<uint32_t>(r.es);
        case 4: return static_cast<uint32_t>(r.fs);
        default: return static_cast<uint32_t>(r.gs);
    }
}

void setSegField(struct user_regs_struct& r, int i, uint32_t v) {
    switch (i) {
        case 0: r.cs = v; break;
        case 1: r.ss = v; break;
        case 2: r.ds = v; break;
        case 3: r.es = v; break;
        case 4: r.fs = v; break;
        default: r.gs = v; break;
    }
}

// fctrl block order in regDesc: fctrl fstat ftag fiseg fioff foseg
// fooff -> FXSAVE-state fields. user_fpregs_struct carries the FXSAVE
// image: cwd/swd/ftw/fop, fip (rip), fdp (rdp), mxcsr — there are NO
// separate code/data segment selectors in the 64-bit FPU state, so
// fiseg/foseg read as 0 and writes to them are accepted-and-
// discarded (same unmodeled policy as st0-7).
uint32_t fpuField(const struct user_fpregs_struct& f, int i) {
    switch (i) {
        case 0: return f.cwd;    // fctrl
        case 1: return f.swd;    // fstat
        case 2: return f.ftw;    // ftag
        case 3: return 0;        // fiseg: not in FXSAVE state
        case 4: return static_cast<uint32_t>(f.rip & 0xFFFFFFFFu);  // fioff
        case 5: return 0;        // foseg: not in FXSAVE state
        default: return static_cast<uint32_t>(f.rdp & 0xFFFFFFFFu); // fooff
    }
}

void setFpuField(struct user_fpregs_struct& f, int i, uint32_t v) {
    switch (i) {
        case 0: f.cwd = static_cast<uint16_t>(v); break;
        case 1: f.swd = static_cast<uint16_t>(v); break;
        case 2: f.ftw = static_cast<uint16_t>(v); break;
        case 3: break;  // fiseg: unmodeled
        case 4: f.rip = (f.rip & 0xFFFFFFFF00000000ull) | v; break;
        case 5: break;  // foseg: unmodeled
        default: f.rdp = (f.rdp & 0xFFFFFFFF00000000ull) | v; break;
    }
}
#endif  // DC_PTRACE_X64

#endif  // DC_PTRACE_LINUX

}  // namespace

bool PtraceDebuggerBackend::regRead(int idx, uint8_t* out,
                                    size_t nbytes) const {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;  // unique_ptr propagates mutability through const
    const size_t maxRegs = regDesc().size();
    if (idx < 0 || static_cast<size_t>(idx) >= maxRegs || nbytes > 16 ||
        !out)
        return false;
    if (!im.alive) return false;
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) return false;

    std::memset(out, 0, nbytes);
    auto put64 = [&](uint64_t v, size_t w) {
        for (size_t i = 0; i < w && i < nbytes; ++i)
            out[i] = static_cast<uint8_t>(v >> (8 * i));
    };

#if defined(DC_PTRACE_X64)
    const struct user_regs_struct& r = im.regs;
    if (idx >= 0 && idx <= 15) {
        put64(*gprField(const_cast<struct user_regs_struct&>(r), idx),
              nbytes);
    } else if (idx == 16) {
        put64(r.rip, nbytes);
    } else if (idx == 17) {
        put64(r.eflags, nbytes);
    } else if (idx >= 18 && idx <= 23) {
        put64(segField(r, idx - 18), nbytes);
    } else if (idx >= 24 && idx <= 31) {
        // st0-7: unmodeled -> zeros (same policy as the Win32 backend)
    } else if (idx >= 32 && idx <= 38) {
        if (!im.fpValid) im.getFpRegs();
        if (!im.fpValid) return false;
        put64(fpuField(im.fpregs, idx - 32), nbytes);
    } else if (idx >= 39 && idx <= 54) {
        if (!im.fpValid) im.getFpRegs();
        if (!im.fpValid) return false;
        // xmm_space: 16 regs x 16 bytes at offset 16*i.
        const uint8_t* b = reinterpret_cast<const uint8_t*>(
            im.fpregs.xmm_space) + 16 * (idx - 39);
        for (size_t i = 0; i < nbytes; ++i) out[i] = b[i];
    } else if (idx == 55) {
        if (!im.fpValid) im.getFpRegs();
        if (!im.fpValid) return false;
        put64(im.fpregs.mxcsr, nbytes);
    } else {
        return false;
    }
    return true;
#elif defined(DC_PTRACE_A64)
    // idx layout mirrors Arm64GdbEmu: 0-30 x0..x30 (x30 = LR),
    // 31 sp, 32 pc, 33 pstate.
    if (idx < 0 || idx > 33 || nbytes > 8) return false;
    uint64_t v = 0;
    if (idx <= 30) {
        v = im.regs.regs[idx];
    } else if (idx == 31) {
        v = im.regs.sp;
    } else if (idx == 32) {
        v = im.regs.pc;
    } else {
        v = im.regs.pstate;
    }
    for (size_t i = 0; i < nbytes; ++i)
        out[i] = static_cast<uint8_t>(v >> (8 * i));
    return true;
#else
    (void)idx; (void)out; (void)nbytes;
    return false;
#endif
#else  // !DC_PTRACE_LINUX
    (void)idx; (void)out; (void)nbytes;
    return false;
#endif
}

bool PtraceDebuggerBackend::regWrite(int idx, const uint8_t* in,
                                     size_t nbytes) {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    const size_t maxRegs = regDesc().size();
    if (idx < 0 || static_cast<size_t>(idx) >= maxRegs || nbytes > 16 ||
        !in)
        return false;
    if (!im.alive) return false;
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) return false;

    auto get64 = [&]() -> uint64_t {
        uint64_t v = 0;
        for (size_t i = 0; i < nbytes && i < 8; ++i)
            v |= static_cast<uint64_t>(in[i]) << (8 * i);
        return v;
    };

#if defined(DC_PTRACE_X64)
    struct user_regs_struct& r = im.regs;
    bool fpTouched = false;
    if (idx >= 0 && idx <= 15) {
        *gprField(r, idx) = get64();
    } else if (idx == 16) {
        r.rip = get64();
    } else if (idx == 17) {
        r.eflags = static_cast<unsigned long>(get64());
    } else if (idx >= 18 && idx <= 23) {
        setSegField(r, idx - 18, static_cast<uint32_t>(get64()));
    } else if (idx >= 24 && idx <= 31) {
        // st0-7: unmodeled — accept-and-discard (emu parity)
    } else if (idx >= 32 && idx <= 38) {
        if (!im.fpValid) im.getFpRegs();
        if (!im.fpValid) return false;
        setFpuField(im.fpregs, idx - 32, static_cast<uint32_t>(get64()));
        fpTouched = true;
    } else if (idx >= 39 && idx <= 54) {
        if (!im.fpValid) im.getFpRegs();
        if (!im.fpValid) return false;
        uint8_t* b = reinterpret_cast<uint8_t*>(im.fpregs.xmm_space) +
                     16 * (idx - 39);
        for (size_t i = 0; i < 16; ++i) b[i] = i < nbytes ? in[i] : 0;
        fpTouched = true;
    } else if (idx == 55) {
        if (!im.fpValid) im.getFpRegs();
        if (!im.fpValid) return false;
        im.fpregs.mxcsr = static_cast<unsigned int>(get64());
        fpTouched = true;
    } else {
        return false;
    }
    if (fpTouched) im.fpDirty = true;
    if (!im.setRegs()) return false;
    if (fpTouched && !im.setFpRegs()) return false;
    return true;
#elif defined(DC_PTRACE_A64)
    if (idx < 0 || idx > 33 || nbytes > 8) return false;
    const uint64_t v = get64();
    if (idx <= 30) {
        im.regs.regs[idx] = v;
    } else if (idx == 31) {
        im.regs.sp = v;
    } else if (idx == 32) {
        im.regs.pc = v;
    } else {
        // pstate: only NZCV (bits 31..28) are writable — same mask as
        // the Win32 ARM64 backend.
        im.regs.pstate = (im.regs.pstate & ~0xF0000000ull) |
                         (v & 0xF0000000ull);
    }
    return im.setRegs();
#else
    (void)idx; (void)in; (void)nbytes;
    return false;
#endif
#else  // !DC_PTRACE_LINUX
    (void)idx; (void)in; (void)nbytes;
    return false;
#endif
}

Addr PtraceDebuggerBackend::pc() const {
#ifdef DC_PTRACE_LINUX
    return impl_->regsValid ? impl_->curPc() : 0;
#else
    return 0;
#endif
}

void PtraceDebuggerBackend::setPc(Addr pc) {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (!im.alive || !im.regsValid) return;
    im.curSetPc(pc);
    im.setRegs();
#else
    (void)pc;
#endif
}

uint64_t PtraceDebuggerBackend::steps() const {
#ifdef DC_PTRACE_LINUX
    return impl_->steps;
#else
    return 0;
#endif
}

// ---- memory ---------------------------------------------------------------

bool PtraceDebuggerBackend::readMem(Addr addr, uint32_t size,
                                    uint64_t& out) const {
#ifdef DC_PTRACE_LINUX
    if (size == 0 || size > 8 || !impl_->alive) return false;
    uint8_t buf[8] = {};
    if (!impl_->pmemRead(addr, buf, size)) return false;
    out = 0;
    for (uint32_t i = 0; i < size; ++i)
        out |= static_cast<uint64_t>(buf[i]) << (8 * i);
    return true;
#else
    (void)addr; (void)size; (void)out;
    return false;
#endif
}

bool PtraceDebuggerBackend::readMemTid(uint32_t tid, Addr addr,
                                       uint32_t size,
                                       uint64_t& out) const {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (size == 0 || size > 8 || !im.alive) return false;
    const pid_t t = static_cast<pid_t>(tid);
    // Only KNOWN traced tids are readable — an arbitrary pid would
    // escape the session's scope (and likely fail the ptrace access
    // check anyway).
    if (t <= 0 || !im.hasTid(t)) return false;
    uint8_t buf[8] = {};
    if (!im.pmemReadT(t, addr, buf, size)) return false;
    out = 0;
    for (uint32_t i = 0; i < size; ++i)
        out |= static_cast<uint64_t>(buf[i]) << (8 * i);
    return true;
#else
    (void)tid; (void)addr; (void)size; (void)out;
    return false;
#endif
}

bool PtraceDebuggerBackend::procImage(uint32_t tid,
                                      PtraceProcImage& out) const {
#ifdef DC_PTRACE_LINUX
    const Impl& im = *impl_;
    out = PtraceProcImage{};
    if (!im.alive || im.pid == 0) return false;
    const pid_t t = static_cast<pid_t>(tid);
    // Only KNOWN traced tids resolve — same scope rule as readMemTid.
    if (t <= 0 || !im.hasTid(t)) return false;
    uint32_t tg = 0;
    auto gi = im.tidTgid.find(t);
    tg = gi != im.tidTgid.end() ? gi->second : im.tgidOf(t);
    out.tgid = tg;
    const Impl::ProcImage* img = nullptr;
    if (t == im.pid || tg == im.leaderTgid()) {
        img = &im.leaderImg;
        out.isLeader = true;
    } else {
        auto it = im.procImages.find(tg);
        if (it == im.procImages.end()) return false;
        if (it->second.inherited &&
            it->second.leaderGen == im.leaderImageGen) {
            // Forked after the leader's last exec: the child's mm is
            // a copy of the leader's CURRENT image — report the
            // leader's live table (addresses are identical).
            img = &im.leaderImg;
            out.inherited = true;
        } else if (it->second.inherited) {
            // Forked BEFORE the leader's last exec and never exec'd
            // itself: its real image is the OLD one — the leader's
            // symbols no longer apply. Report the stored (empty)
            // state with an honest note.
            img = &it->second;
            out.inherited = true;
            out.imageBase = it->second.imageBase;
            out.loadBias = it->second.loadBias;
            out.entry = it->second.entry;
            out.symbolNote =
                "forked before the leader's last exec; the pre-exec "
                "image's symbols are unavailable";
            return true;
        } else {
            img = &it->second;
            out.inherited = false;
        }
    }
    if (img == nullptr) return false;
    out.imageBase = img->imageBase;
    out.loadBias = img->loadBias;
    out.entry = img->entry;
    out.symbols = img->symbols;
    out.symbolNote = img->symbolNote;
    return true;
#else
    (void)tid; (void)out;
    return false;
#endif
}

bool PtraceDebuggerBackend::writeMem(Addr addr, uint32_t size,
                                     uint64_t val) {
#ifdef DC_PTRACE_LINUX
    if (size == 0 || size > 8 || !impl_->alive) return false;
    uint8_t buf[8];
    for (uint32_t i = 0; i < size; ++i)
        buf[i] = static_cast<uint8_t>(val >> (8 * i));
    return impl_->pmemWrite(addr, buf, size);
#else
    (void)addr; (void)size; (void)val;
    return false;
#endif
}

size_t PtraceDebuggerBackend::regionCount() const {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;  // cache mutation is logically const
    if (!im.regionsValid && im.alive) {
        im.enumerateRegions();
        im.regionsValid = true;
    }
    return im.regions.size();
#else
    return 0;
#endif
}

Addr PtraceDebuggerBackend::regionBase(size_t i) const {
#ifdef DC_PTRACE_LINUX
    const Impl& im = *impl_;
    return i < im.regions.size() ? im.regions[i].base : 0;
#else
    (void)i;
    return 0;
#endif
}

uint64_t PtraceDebuggerBackend::regionSize(size_t i) const {
#ifdef DC_PTRACE_LINUX
    const Impl& im = *impl_;
    return i < im.regions.size() ? im.regions[i].size : 0;
#else
    (void)i;
    return 0;
#endif
}

bool PtraceDebuggerBackend::regionWritable(size_t i) const {
#ifdef DC_PTRACE_LINUX
    const Impl& im = *impl_;
    return i < im.regions.size() && im.regions[i].writable;
#else
    (void)i;
    return false;
#endif
}

// ---- lifecycle ------------------------------------------------------------

void PtraceDebuggerBackend::reset(Addr entry,
                                  const std::vector<uint64_t>& args) {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    im.leaderImg.entry = entry;
    im.args = args;
    clearBreakpoints();
    if (!im.alive) return;
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) return;
    // Best-effort re-prime per host ABI:
    //   x86-64 SysV : rip=entry, args -> rdi rsi rdx rcx r8 r9
    //   aarch64     : pc=entry, args -> x0..x7
    if (entry != 0) im.curSetPc(entry);
#if defined(DC_PTRACE_X64)
    static const int kArgGpr[6] = {5, 4, 3, 2, 8, 9};  // rdi rsi rdx rcx r8 r9
    for (size_t i = 0; i < args.size() && i < 6; ++i)
        *gprField(im.regs, kArgGpr[i]) = args[i];
#else
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        im.regs.regs[i] = args[i];
#endif
    im.setRegs();
#else
    (void)entry;
    (void)args;
#endif
}

// ---- execution ------------------------------------------------------------

DebugRunResult PtraceDebuggerBackend::stepN(uint64_t n) {
    DebugRunResult res;
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    if (im.leaderExitPending()) {
        res.rc = 1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    // Same thread-group-exit case as run(): a dead leader with its
    // exit status still queued must report ProcessExit, not -1.
    if (im.consumeLeaderExit()) {
        res.rc = 1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) {
        if (im.consumeLeaderExit() || im.leaderExitPending() ||
            im.leaderTidDead()) {
            res.rc = 1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        res.rc = -1;
        return res;
    }
    // Per-instruction loop: PTRACE_SINGLESTEP, wait for the trap (or
    // an earlier stop). The pending signal from a previously
    // surfaced stop is delivered with the first step.
    for (uint64_t i = 0; i < n; ++i) {
        int inject = im.pendingSignal;
        im.pendingSignal = 0;
        im.stepRequested = true;
        if (ptrace(PTRACE_SINGLESTEP, im.pid, nullptr,
                   reinterpret_cast<void*>(static_cast<long>(inject))) < 0) {
            im.stepRequested = false;
            if (errno == ESRCH) {
                int st = 0;
                const pid_t r =
                    waitpid(im.pid, &st, __WALL | WNOHANG);
                if (r == im.pid && (WIFEXITED(st) || WIFSIGNALED(st))) {
                    im.alive = false;
                    res.rc = 1;
                    break;
                }
                // Exit status still in flight — probe liveness:
                // ESRCH on the leader tid is definitive.
                if (im.consumeLeaderExit() || im.leaderExitPending() ||
                    im.leaderTidDead()) {
                    res.rc = 1;
                    break;
                }
            }
            // Non-ESRCH failures (e.g. EINVAL on a just-killed tid):
            // same dead-leader check before reporting an error.
            if (im.consumeLeaderExit() || im.leaderExitPending() ||
                im.leaderTidDead()) {
                res.rc = 1;
                break;
            }
            im.lastError = ptraceErr("PTRACE_SINGLESTEP");
            res.rc = -1;
            break;
        }
        const StopKind k = im.waitForStop(true);
        if (k == StopKind::StepDone) {
            ++im.steps;
            // The stepped insn has executed: safe to re-arm any bps
            // parked by a hit.
            im.rearmBreakpoints();
            res.rc = 0;
            continue;
        }
        if (k == StopKind::WatchHit) {
            // Single-threaded tracee: a DR hit during our step means
            // the stepped insn completed AND hit the watchpoint.
            ++im.steps;
            im.rearmBreakpoints();
            res.rc = -5;
            break;
        }
        res.rc = stopRc(k);
        break;
    }
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    (void)n;
    return res;
#endif
}

DebugRunResult PtraceDebuggerBackend::run(uint64_t maxSteps) {
    DebugRunResult res;
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    // maxSteps is accepted for contract compatibility but NOT
    // enforceable: ptrace does not count executed instructions.
    // Documented in debugger.hpp (same limit as the Win32 backend).
    (void)maxSteps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    // A leader exit drained by haltAll() into deferredStops is dead
    // but unreported - CONT would fail ESRCH. Surface as exit.
    if (im.leaderExitPending()) {
        res.rc = 1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    // Leader killed by a thread-group exit (e.g. a worker's fatal
    // signal) after its last reported stop: its exit status sits in
    // the kernel queue while alive is still true — surface Process
    // Exit instead of failing the first ptrace op below with ESRCH.
    if (im.consumeLeaderExit()) {
        res.rc = 1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) {
        // GETREGS failure on the leader means it died between stops;
        // report exit whenever the death is confirmable — the exit
        // status may still be in flight, so probe liveness too.
        if (im.consumeLeaderExit() || im.leaderExitPending() ||
            im.leaderTidDead()) {
            res.rc = 1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        res.rc = -1;
        return res;
    }
    // If the last stop was a bp hit, the restored insn must execute
    // once (single-stepped) before the bp re-arms — same dance as
    // stepN. Reuse one step for that, then continue freely.
    if (!im.bpPendingRearm.empty()) {
        DebugRunResult s = stepN(1);
        if (s.rc != 0) return s;
        if (!im.alive) {
            res.rc = 1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
    }
    int inject = im.pendingSignal;
    im.pendingSignal = 0;
    if (ptrace(PTRACE_CONT, im.pid, nullptr,
               reinterpret_cast<void*>(static_cast<long>(inject))) < 0) {
        if (errno == ESRCH) {
            // Leader may have exited with its status still in the
            // kernel (not yet drained by haltAll). Reap it as a
            // normal process exit instead of a spurious error.
            int st = 0;
            const pid_t r =
                waitpid(im.pid, &st, __WALL | WNOHANG);
            if (r == im.pid && (WIFEXITED(st) || WIFSIGNALED(st))) {
                im.alive = false;
                if (WIFSIGNALED(st)) {
                    char buf[96];
                    std::snprintf(buf, sizeof(buf),
                                  "tracee killed by signal %d",
                                  WTERMSIG(st));
                    im.lastError = buf;
                }
                res.rc = 1;
                res.pc = pc();
                res.steps = im.steps;
                return res;
            }
        }
        // CONT failed: the exit status may not be visible to
        // waitpid(pid) yet (still in flight), so give the kernel
        // queue AND a direct liveness probe one more look before
        // reporting a spurious error.
        if (im.consumeLeaderExit() || im.leaderExitPending() ||
            im.leaderTidDead()) {
            res.rc = 1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        im.lastError = ptraceErr("PTRACE_CONT");
        res.rc = -1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    const StopKind k = im.waitForStop(false);
    res.rc = stopRc(k);
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    (void)maxSteps;
    return res;
#endif
}

DebugRunResult PtraceDebuggerBackend::stepOver() {
    DebugRunResult res;
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) {
        res.rc = -1;
        return res;
    }
    bool isCall = false;
    if (kGuestArch == GuestArch::A64) {
        // Minimal call decode (same patterns as the Win32 ARM64
        // backend): BL imm26 (0x94......) and BLR Xn
        // (0xD63F0000|Rn). Everything else degrades to a single step.
        uint64_t insn = 0;
        if (readMem(im.curPc(), 4, insn)) {
            const uint32_t op = static_cast<uint32_t>(insn);
            isCall = (op & 0xFC000000u) == 0x94000000u ||
                     (op & 0xFFFFFC1Fu) == 0xD63F0000u;
        }
    } else {
        // x86-64: fetch up to 16 bytes at pc (readMem caps at 8 per
        // call). Prefix scan -> opcode; only near calls are
        // recognized: E8 rel32 and FF /2 (call r/m). FF /3 far calls
        // and everything else are plain steps — honest, documented
        // subset (same as the Win32 backend).
        const Addr pcv = im.curPc();
        uint8_t buf[16];
        size_t have = 0;
        for (size_t off = 0; off < sizeof(buf); off += 8) {
            uint64_t v = 0;
            if (!readMem(pcv + off, 8, v)) break;
            std::memcpy(buf + off, &v, 8);
            have = off + 8;
        }
        size_t i = 0;
        while (i < have && isX86PrefixByte(buf[i])) ++i;
        if (i < have && buf[i] == 0xE8) {
            isCall = true;
        } else if (i + 1 < have && buf[i] == 0xFF &&
                   ((buf[i + 1] >> 3) & 7) == 2) {
            isCall = true;
        }
    }
    if (!isCall) {
        // Not a call: stepOver degrades to a single step (same
        // contract as the emu engines).
        return stepN(1);
    }
    // Execute the call instruction itself. Afterwards the return
    // address is available without instruction-length decode:
    // [rsp] on x86-64 (the call pushed it), x30/LR on aarch64.
    DebugRunResult s = stepN(1);
    if (s.rc != 0) {
        res.rc = s.rc;
        res.pc = s.pc;
        res.steps = s.steps;
        return res;
    }
    Addr retAddr = 0;
#if defined(DC_PTRACE_A64)
    // stepN left the register cache fresh at the stop.
    retAddr = im.regs.regs[30];  // x30 = LR
#else
    {
        uint64_t v = 0;
        if (!readMem(im.curSp(), 8, v) || v == 0) {
            im.lastError =
                "stepOver: cannot read return address at rsp";
            res.rc = -1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        retAddr = v;
    }
#endif
    if (retAddr == 0) {
        im.lastError = "stepOver: null return address";
        res.rc = -1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    // One-shot breakpoint at the return address. If the user already
    // has a breakpoint there we do not add a second record — the run
    // loop below recognizes the address either way.
    bool addedTemp = false;
    if (im.bpOrig.find(retAddr) == im.bpOrig.end()) {
        if (!addBreakpoint(retAddr)) {
            im.lastError = "stepOver: cannot arm return breakpoint";
            res.rc = -1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
        addedTemp = true;
    }
    // Free-run until pc reaches the return address. Other breakpoint
    // hits are stepped over (emu parity: bps inside a step-over are
    // not surfaced); watchpoint hits (-5), exceptions and process
    // exit surface immediately.
    for (;;) {
        DebugRunResult r = run(0);
        if (r.rc == -6) {
            if (r.pc == retAddr) {
                res.rc = 0;  // returned: pc rewound to retAddr
                break;
            }
            continue;  // user/foreign bp — keep going
        }
        res = r;
        break;
    }
    if (addedTemp) removeBreakpoint(retAddr);
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    res.rc = -4;
    res.pc = pc();
    res.steps = steps();
    return res;
#endif
}

DebugRunResult PtraceDebuggerBackend::stepOut() {
    DebugRunResult res;
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive || !im.regsValid) {
        res.rc = -1;
        return res;
    }
    // Return-address heuristic, per arch:
    //   x86-64 : [rsp] holds the return address for a `call` frame.
    //   aarch64: x30 (LR) is the link/return register.
    uint64_t retAddr = 0;
#if defined(DC_PTRACE_A64)
    retAddr = im.regs.regs[30];
    if (retAddr == 0) {
        im.lastError = "stepOut: link register is null";
        res.rc = -1;
        return res;
    }
#else
    {
        uint64_t v = 0;
        if (!readMem(im.curSp(), 8, v) || v == 0) {
            im.lastError = "stepOut: cannot read return address at rsp";
            res.rc = -1;
            return res;
        }
        retAddr = v;
    }
#endif
    // Already there (e.g. stopped right at the return site)?
    if (pc() == retAddr) {
        res.rc = 0;
        return res;
    }
    constexpr uint64_t kStepOutBudget = 262144;
    for (uint64_t i = 0; i < kStepOutBudget; ++i) {
        DebugRunResult s = stepN(1);
        if (s.rc != 0) {
            res.rc = s.rc;
            res.pc = s.pc;
            res.steps = s.steps;
            return res;
        }
        if (pc() == retAddr) {
            res.rc = 0;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
    }
    im.lastError = "stepOut: step budget exhausted before return address";
    res.rc = -2;
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    res.rc = -4;
    return res;
#endif
}

// ---- breakpoints ----------------------------------------------------------

bool PtraceDebuggerBackend::addBreakpoint(Addr addr) {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (!im.alive) return false;
    if (im.bpOrig.count(addr)) return false;  // already known
    const size_t blen = im.bpInsnLen();
    const uint8_t* patch = im.bpInsnPatch();
    std::array<uint8_t, 4> orig{};
    // Read the original bytes, then patch. pmemWrite tries
    // process_vm_writev, /proc/<pid>/mem (FOLL_FORCE) and finally
    // PTRACE_POKEDATA — the ptrace path guarantees read-only text
    // pages are patchable, same as the Win32 backend's
    // WriteProcessMemory.
    if (!im.pmemRead(addr, orig.data(), blen) ||
        !im.pmemWrite(addr, patch, blen)) {
        im.lastError = ptraceErr("addBreakpoint: guest memory access");
        return false;
    }
    im.bpOrig[addr] = orig;
    im.bpArmed.push_back(addr);
    im.regionsValid = false;
    return true;
#else
    (void)addr;
    return false;
#endif
}

bool PtraceDebuggerBackend::removeBreakpoint(Addr addr) {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    auto oi = im.bpOrig.find(addr);
    if (oi == im.bpOrig.end()) {
        im.lastBpHit = 0;  // contract: any removal clears last hit
        return false;
    }
    // Restore the bytes only when still armed; a pendingRearm bp is
    // already restored (its insn simply never ran — leaving it
    // disarmed is correct since the bp is gone).
    if (addrIn(im.bpArmed, addr) && im.alive) {
        im.pmemWrite(addr, oi->second.data(), im.bpInsnLen());
        vecErase(im.bpArmed, addr);
    }
    vecErase(im.bpPendingRearm, addr);
    // Drop every outstanding re-arm hold on the removed bp —
    // leader AND per-tid worker parks — so bpRearmHolds cannot
    // leak a stale entry (bpAddrKnown would otherwise keep
    // matching this address as a "known" bp forever).
    im.bpRearmHolds.erase(addr);
    for (auto& kv : im.tidPendingRearm) vecErase(kv.second, addr);
    im.bpOrig.erase(oi);
    im.lastBpHit = 0;
    return true;
#else
    (void)addr;
    return false;
#endif
}

void PtraceDebuggerBackend::clearBreakpoints() {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (im.alive) im.restoreAllBreakpoints();
    else {
        im.bpArmed.clear();
        im.bpPendingRearm.clear();
        im.bpRearmHolds.clear();
        im.tidPendingRearm.clear();
    }
    im.bpOrig.clear();
    im.lastBpHit = 0;
#endif
}

std::vector<Addr> PtraceDebuggerBackend::breakpoints() const {
#ifdef DC_PTRACE_LINUX
    // Every registered breakpoint — including one parked in
    // bpPendingRearm between a hit and its re-arm — is bpOrig-keyed.
    std::vector<Addr> out;
    out.reserve(impl_->bpOrig.size());
    for (const auto& kv : impl_->bpOrig) out.push_back(kv.first);
    return out;
#else
    return {};
#endif
}

Addr PtraceDebuggerBackend::lastBreakpointHit() const {
#ifdef DC_PTRACE_LINUX
    return impl_->lastBpHit;
#else
    return 0;
#endif
}

// ---- watchpoints (x86-64 DR registers) / reverse (unsupported) ------------

bool PtraceDebuggerBackend::supportsWatchpoints() const {
#ifdef DC_PTRACE_LINUX
#ifdef DC_PTRACE_X64
    return true;  // DR0-DR3/DR7 via PTRACE_POKEUSER (limits in
                  // debugger.hpp: max 4 slots, sizes 1/2/4/8, no
                  // read-only kind, no access direction)
#else
    return false;  // aarch64: no user debug registers via ptrace
#endif
#else
    return false;
#endif
}

bool PtraceDebuggerBackend::supportsStepOver() const {
#ifdef DC_PTRACE_LINUX
    // x86: E8 / FF /2 detect + return-address breakpoint.
    // aarch64: BL/BLR decode + LR return breakpoint.
    return true;
#else
    return false;
#endif
}

std::string PtraceDebuggerBackend::archName() const {
#ifdef DC_PTRACE_LINUX
#ifdef DC_PTRACE_X64
    return "x86-64";
#else
    return "aarch64";
#endif
#else
    return "";
#endif
}

bool PtraceDebuggerBackend::addWatchpoint(Addr addr, uint32_t size,
                                          WatchKind kind) {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (!im.alive) return false;
#ifdef DC_PTRACE_X64
    // x86 DRs cannot express read-only data breakpoints.
    if (kind == WatchKind::Read) {
        im.lastError =
            "ptrace watchpoint: read-only watchpoints are not "
            "supported by x86 debug registers (use readwrite)";
        return false;
    }
#else
    im.lastError =
        "ptrace watchpoint: hardware watchpoints are only supported "
        "on x86-64 guests (aarch64 exposes no user debug registers "
        "through ptrace)";
    return false;
#endif
    // DR LEN expresses exactly the sizes we accept.
    if (size != 1 && size != 2 && size != 4 && size != 8) {
        im.lastError =
            "ptrace watchpoint: size must be 1, 2, 4 or 8 bytes";
        return false;
    }
    if (im.watchpoints.size() >= 4) {
        im.lastError =
            "ptrace watchpoint: all 4 hardware debug-register slots "
            "in use (clearWatchpoints first)";
        return false;
    }
    im.watchpoints.push_back({addr, size, kind});
    // Arm the watch set on EVERY known traced tid (DRs are
    // per-thread). applyDrsAll reports the leader's result; tids
    // that fail (running -> ESRCH) are armed lazily by
    // ensureDrsArmed at their next stop.
    if (!im.applyDrsAll()) {
        // Programming the leader's DRs failed — drop the record
        // rather than leave a watchpoint that can never fire, then
        // re-sync every tid to the shrunken set (a mid-loop failure
        // could otherwise leave tids armed with different slot
        // mappings -> misattributed hits).
        im.watchpoints.pop_back();
        im.applyDrsAll();
        return false;
    }
    return true;
#else
    (void)addr; (void)size; (void)kind;
    return false;
#endif
}

void PtraceDebuggerBackend::clearWatchpoints() {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (im.watchpoints.empty()) return;
    im.watchpoints.clear();
    im.applyDrsAll();  // empty set -> disarms every traced tid
#endif
}

void PtraceDebuggerBackend::clearWatchHits() {
#ifdef DC_PTRACE_LINUX
    impl_->hits.clear();
    impl_->watchReportPending = false;
#endif
}

const std::deque<WatchHit>& PtraceDebuggerBackend::watchHits() const {
#ifdef DC_PTRACE_LINUX
    return impl_->hits;
#else
    static const std::deque<WatchHit> kEmpty;
    return kEmpty;
#endif
}

bool PtraceDebuggerBackend::rewind(uint64_t) { return false; }
bool PtraceDebuggerBackend::rewindTo(Addr) { return false; }
bool PtraceDebuggerBackend::enableReverse(uint64_t) { return false; }

// ---- session metadata -----------------------------------------------------

const std::vector<std::pair<std::string, Addr>>&
PtraceDebuggerBackend::symbols() const {
#ifdef DC_PTRACE_LINUX
    return impl_->leaderImg.symbols;
#else
    static const std::vector<std::pair<std::string, Addr>> kEmpty;
    return kEmpty;
#endif
}

Addr PtraceDebuggerBackend::entry() const {
#ifdef DC_PTRACE_LINUX
    return impl_->leaderImg.entry;
#else
    return 0;
#endif
}

const std::vector<uint64_t>& PtraceDebuggerBackend::args() const {
#ifdef DC_PTRACE_LINUX
    return impl_->args;
#else
    static const std::vector<uint64_t> kEmpty;
    return kEmpty;
#endif
}

std::string PtraceDebuggerBackend::lastError() const {
#ifdef DC_PTRACE_LINUX
    return impl_->lastError;
#else
    return "";
#endif
}

std::string PtraceDebuggerBackend::symbolNote() const {
#ifdef DC_PTRACE_LINUX
    return impl_->leaderImg.symbolNote;
#else
    return "";
#endif
}

uint32_t PtraceDebuggerBackend::threadCount() const {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (!im.alive || im.pid == 0) return 0;
    // Real OS thread count of the leader's thread group via
    // /proc/<pid>/task. NOTE: this counts THREADS, not traced
    // tids — fork/vfork children (separate thread groups, also
    // traced and listed by threads()) are not included. See the
    // class notes for the traced/non-traced split.
    return countTasks(im.pid);
#else
    return 0;
#endif
}

std::vector<PtraceThreadInfo> PtraceDebuggerBackend::threads() const {
    std::vector<PtraceThreadInfo> out;
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    im.unwindNote.clear();
    if (!im.alive || im.pid == 0) return out;
    // One entry per KNOWN traced tid (leader first, then
    // clone/fork/vfork children in discovery order). pc/sp are
    // filled only when the tid is currently ptrace-stopped — the
    // leader normally (it is the tid every run/step leaves
    // stopped), a worker only while parked on a breakpoint
    // re-arm. Running tids honestly report contextOk=false; this
    // function deliberately does NOT waitpid (reaping a stop here
    // would swallow events waitForStop must classify).
    for (pid_t t : im.tids) {
        PtraceThreadInfo ti{};
        ti.tid = static_cast<uint32_t>(t);
        ti.isCurrent = (t == im.pid);
        auto gi = im.tidTgid.find(t);
        ti.tgid = gi != im.tidTgid.end() ? gi->second : 0;
        if (t == im.pid) {
            if (!im.regsValid) im.getRegs();
            ti.contextOk = im.regsValid;
            ti.pc = im.curPc();
            ti.sp = im.curSp();
        } else {
            RegFile r{};
            if (im.readRegsInto(t, r)) {
                ti.contextOk = true;
                ti.pc = regPcOf(r);
                ti.sp = regSpOf(r);
            }
        }
        out.push_back(ti);
    }
#endif
    return out;
}

void PtraceDebuggerBackend::haltAll() {
#ifdef DC_PTRACE_LINUX
    impl_->haltAll();
#else
    (void)0;
#endif
}

std::vector<PtraceStackFrame> PtraceDebuggerBackend::stackTrace(
    uint32_t tid, size_t maxFrames) const {
    std::vector<PtraceStackFrame> out;
    (void)tid;    // leader-thread walk — the param exists for RPC
                  // compatibility with the Win32 extension; worker
                  // tids are not unwound (their regs/mm differ only
                  // for fork children; clone threads share the mm
                  // but have no stop-driven register cache here)
    (void)maxFrames;
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    im.unwindNote.clear();
    auto note = [&](const std::string& s) { im.unwindNote = s; };
    if (!im.alive || im.pid == 0) {
        note("stackTrace: no live debug session");
        return out;
    }
    if (maxFrames == 0) maxFrames = 64;
    if (maxFrames > 256) maxFrames = 256;
    if (!im.regsValid) im.getRegs();
    if (!im.regsValid) {
        note("stackTrace: cannot read registers");
        return out;
    }
    // Module map for pc -> (module, base) naming.
    std::vector<MapEntry> maps;
    if (!im.moduleMaps(maps)) {
        note("stackTrace: cannot read /proc/<pid>/maps");
        return out;
    }
    auto moduleFor = [&](Addr a, uint64_t& base, std::string& name) {
        for (const MapEntry& m : maps) {
            if (a >= m.start && a < m.end) {
                base = m.start;
                // basename of the mapping path ("" for anon maps)
                const std::string& p = m.path;
                const size_t slash = p.find_last_of('/');
                name = slash == std::string::npos ? p : p.substr(slash + 1);
                return true;
            }
        }
        return false;
    };

    // Frame-pointer chain walk: frame 0 is the live pc; each deeper
    // frame's pc is the caller's return address stored at [fp+8]
    // (x86-64 rbp chain / aarch64 x29 chain — identical layout).
    Addr fp = im.curFp();
    Addr sp = im.curSp();
    Addr framePc = im.curPc();
    Addr prevPc = 0;
    for (size_t i = 0; i < maxFrames; ++i) {
        if (framePc == 0 || framePc == prevPc) break;
        PtraceStackFrame f;
        f.pc = framePc;
        f.sp = sp;
        f.fp = fp;
        uint64_t modBase = 0;
        std::string modName;
        if (moduleFor(framePc, modBase, modName)) {
            f.moduleBase = modBase;
            f.module = modName;
            std::string fname;
            Addr faddr = 0;
            // Symbol table covers the exe only — bound the lookup to
            // the module's map range.
            uint64_t modEnd = 0;
            for (const MapEntry& m : maps) {
                if (m.start == modBase) { modEnd = m.end; break; }
            }
            if (modEnd > modBase &&
                im.lookupSymbolIn(framePc, modBase, modEnd, fname,
                                   faddr)) {
                f.function = std::move(fname);
                f.functionAddr = faddr;
                f.offset = framePc - faddr;
            } else {
                f.offset = framePc - modBase;
            }
        }
        out.push_back(std::move(f));
        prevPc = framePc;
        if (fp == 0) break;  // leaf frame: no chain to follow
        // [fp] = caller's fp, [fp+8] = caller's return address.
        uint64_t nextFp = 0, retPc = 0;
        if (!im.pmemRead(fp, &nextFp, 8) ||
            !im.pmemRead(fp + 8, &retPc, 8))
            break;
        // Caller sp approximation: standard call frame puts the
        // caller's rsp at fp+16 (saved fp + return address).
        sp = fp + 16;
        fp = nextFp;
        framePc = retPc;
    }
    if (out.empty()) note("stackTrace: frame-pointer walk produced "
                          "no frames (missing unwind info or "
                          "unreadable memory)");
#endif
    return out;
}

std::string PtraceDebuggerBackend::unwindNote() const {
#ifdef DC_PTRACE_LINUX
    return impl_->unwindNote;
#else
    return "";
#endif
}

PtraceDebuggerBackend::~PtraceDebuggerBackend() {
#ifdef DC_PTRACE_LINUX
    Impl& im = *impl_;
    if (!im.alive || im.pid == 0) return;
    // Deferred group-stop entries were parked WITHOUT classification:
    // a worker tid stopped on a software-breakpoint SIGTRAP still
    // has pc = bp+trapLen with the trap consumed. Rewind such tids
    // to the bp address BEFORE the bytes are restored, so the
    // detach resume re-executes the restored instruction instead of
    // its tail (same rewind the live classification path does).
    {
        const size_t blen = im.bpInsnLen();
        for (const auto& d : im.deferredStops) {
            if (!WIFSTOPPED(d.status) || WSTOPSIG(d.status) != SIGTRAP)
                continue;
            if (d.tid == im.pid || !im.hasTid(d.tid)) continue;
            RegFile r{};
            if (!im.readRegsInto(d.tid, r)) continue;
            const Addr pcv = regPcOf(r);
            Addr bpAddr = 0;
            if (pcv >= blen && im.bpAddrKnown(pcv - blen)) {
                bpAddr = pcv - blen;
            } else if (im.bpAddrKnown(pcv)) {
                bpAddr = pcv;
            }
            if (bpAddr == 0) continue;
            regSetPcOf(r, bpAddr);
            im.writeRegsFrom(d.tid, r);
        }
    }
    // Restore every armed breakpoint's bytes while the tracee is
    // still stopped, then detach WITHOUT killing it. A surfaced-but-
    // undelivered signal is injected on detach so the tracee sees
    // the signal it was stopped for.
    im.restoreAllBreakpoints();
    // Disarm DR watchpoints on EVERY traced tid before detaching —
    // debug registers would otherwise stay programmed.
    im.watchpoints.clear();
    im.applyDrsAll();
    // Detach EVERY known traced tid (leader + clone/fork/vfork
    // children), not just the leader — otherwise followed children
    // would stay attached/stopped. A surfaced-but-undelivered signal
    // is injected on the leader's detach only; worker tids detach
    // clean (they run freely and any pending signal was already
    // forwarded by waitForStop).
    for (pid_t t : im.tids) {
        ptrace(PTRACE_DETACH, t, nullptr,
               reinterpret_cast<void*>(
                   static_cast<long>(t == im.pid ? im.pendingSignal
                                                 : 0)));
    }
    im.alive = false;
#endif
}

}  // namespace dc
