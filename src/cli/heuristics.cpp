#include "cli_internal.hpp"

#include "dc/entropy.hpp"
#include "dc/image.hpp"
#include "dc/resig.hpp"
#include "dc/rtti.hpp"
#include "dc/sigdb.hpp"
#include "dc/vtable.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace dc {
namespace clidetail {

// ---------------------------------------------------------------------------
// Heuristic function naming for stripped binaries
// ---------------------------------------------------------------------------
// Functions without a symbol (discovered `sub_<hex>` names, or the `sub_<dec>`
// names elf.cpp synthesizes for unnamed symtab entries) get one conservative
// upgrade: a body that is essentially `li a7, N; ecall; ret` — possibly with
// pure register-immediate argument shuffling in front — is an RV32 Linux
// syscall wrapper and is named `sys_<name>` from the asm-generic table.
//
// Precedence: this runs AFTER --load and --rename, and only fires on the
// exact synthesized fallback names, so every explicit naming channel
// (symbols, DWARF-derived names via --load, --rename) always wins.
namespace {

// asm-generic (RV32/RV64 Linux) syscall table, sorted by number. Compat
// suffixes are normalized to the common spelling (80 -> fstat, not fstat64;
// 62 -> lseek, not llseek; 222 -> mmap, not mmap2). Numbers 245-259 and
// 295-402 are reserved holes and are simply absent.
const std::pair<int32_t, const char*> kRv32Syscalls[] = {
    {0, "io_setup"}, {1, "io_destroy"}, {2, "io_submit"}, {3, "io_cancel"},
    {4, "io_getevents"}, {5, "setxattr"}, {6, "lsetxattr"}, {7, "fsetxattr"},
    {8, "getxattr"}, {9, "lgetxattr"}, {10, "fgetxattr"}, {11, "listxattr"},
    {12, "llistxattr"}, {13, "flistxattr"}, {14, "removexattr"},
    {15, "lremovexattr"}, {16, "fremovexattr"}, {17, "getcwd"},
    {18, "lookup_dcookie"}, {19, "eventfd2"}, {20, "epoll_create1"},
    {21, "epoll_ctl"}, {22, "epoll_pwait"}, {23, "dup"}, {24, "dup3"},
    {25, "fcntl"}, {26, "inotify_init1"}, {27, "inotify_add_watch"},
    {28, "inotify_rm_watch"}, {29, "ioctl"}, {30, "ioprio_set"},
    {31, "ioprio_get"}, {32, "flock"}, {33, "mknodat"}, {34, "mkdirat"},
    {35, "unlinkat"}, {36, "symlinkat"}, {37, "linkat"}, {38, "renameat"},
    {39, "umount2"}, {40, "mount"}, {41, "pivot_root"}, {42, "nfsservctl"},
    {43, "statfs"}, {44, "fstatfs"}, {45, "truncate"}, {46, "ftruncate"},
    {47, "fallocate"}, {48, "faccessat"}, {49, "chdir"}, {50, "fchdir"},
    {51, "chroot"}, {52, "fchmod"}, {53, "fchmodat"}, {54, "fchownat"},
    {55, "fchown"}, {56, "openat"}, {57, "close"}, {58, "vhangup"},
    {59, "pipe2"}, {60, "quotactl"}, {61, "getdents64"}, {62, "lseek"},
    {63, "read"}, {64, "write"}, {65, "readv"}, {66, "writev"},
    {67, "pread64"}, {68, "pwrite64"}, {69, "preadv"}, {70, "pwritev"},
    {71, "sendfile"}, {72, "pselect6"}, {73, "ppoll"}, {74, "signalfd4"},
    {75, "vmsplice"}, {76, "splice"}, {77, "tee"}, {78, "readlinkat"},
    {79, "fstatat"}, {80, "fstat"}, {81, "sync"}, {82, "fsync"},
    {83, "fdatasync"}, {84, "sync_file_range"}, {85, "timerfd_create"},
    {86, "timerfd_settime"}, {87, "timerfd_gettime"}, {88, "utimensat"},
    {89, "acct"}, {90, "capget"}, {91, "capset"}, {92, "personality"},
    {93, "exit"}, {94, "exit_group"}, {95, "waitid"}, {96, "set_tid_address"},
    {97, "unshare"}, {98, "futex"}, {99, "set_robust_list"},
    {100, "get_robust_list"}, {101, "nanosleep"}, {102, "getitimer"},
    {103, "setitimer"}, {104, "kexec_load"}, {105, "init_module"},
    {106, "delete_module"}, {107, "timer_create"}, {108, "timer_gettime"},
    {109, "timer_getoverrun"}, {110, "timer_settime"}, {111, "timer_delete"},
    {112, "clock_settime"}, {113, "clock_gettime"}, {114, "clock_getres"},
    {115, "clock_nanosleep"}, {116, "syslog"}, {117, "ptrace"},
    {118, "sched_setparam"}, {119, "sched_setscheduler"},
    {120, "sched_getscheduler"}, {121, "sched_getparam"},
    {122, "sched_setaffinity"}, {123, "sched_getaffinity"},
    {124, "sched_yield"}, {125, "sched_get_priority_max"},
    {126, "sched_get_priority_min"}, {127, "sched_rr_get_interval"},
    {128, "restart_syscall"}, {129, "kill"}, {130, "tkill"}, {131, "tgkill"},
    {132, "sigaltstack"}, {133, "rt_sigsuspend"}, {134, "rt_sigaction"},
    {135, "rt_sigprocmask"}, {136, "rt_sigpending"},
    {137, "rt_sigtimedwait"}, {138, "rt_sigqueueinfo"}, {139, "rt_sigreturn"},
    {140, "setpriority"}, {141, "getpriority"}, {142, "reboot"},
    {143, "setregid"}, {144, "setgid"}, {145, "setreuid"}, {146, "setuid"},
    {147, "setresuid"}, {148, "getresuid"}, {149, "setresgid"},
    {150, "getresgid"}, {151, "setfsuid"}, {152, "setfsgid"}, {153, "times"},
    {154, "setpgid"}, {155, "getpgid"}, {156, "getsid"}, {157, "setsid"},
    {158, "getgroups"}, {159, "setgroups"}, {160, "uname"},
    {161, "sethostname"}, {162, "setdomainname"}, {163, "getrlimit"},
    {164, "setrlimit"}, {165, "getrusage"}, {166, "umask"}, {167, "prctl"},
    {168, "getcpu"}, {169, "gettimeofday"}, {170, "settimeofday"},
    {171, "adjtimex"}, {172, "getpid"}, {173, "getppid"}, {174, "getuid"},
    {175, "geteuid"}, {176, "getgid"}, {177, "getegid"}, {178, "gettid"},
    {179, "sysinfo"}, {180, "mq_open"}, {181, "mq_unlink"},
    {182, "mq_timedsend"}, {183, "mq_timedreceive"}, {184, "mq_notify"},
    {185, "mq_getsetattr"}, {186, "msgget"}, {187, "msgctl"}, {188, "msgrcv"},
    {189, "msgsnd"}, {190, "semget"}, {191, "semctl"}, {192, "semtimedop"},
    {193, "semop"}, {194, "shmget"}, {195, "shmctl"}, {196, "shmat"},
    {197, "shmdt"}, {198, "socket"}, {199, "socketpair"}, {200, "bind"},
    {201, "listen"}, {202, "accept"}, {203, "connect"},
    {204, "getsockname"}, {205, "getpeername"}, {206, "sendto"},
    {207, "recvfrom"}, {208, "setsockopt"}, {209, "getsockopt"},
    {210, "shutdown"}, {211, "sendmsg"}, {212, "recvmsg"},
    {213, "readahead"}, {214, "brk"}, {215, "munmap"}, {216, "mremap"},
    {217, "add_key"}, {218, "request_key"}, {219, "keyctl"}, {220, "clone"},
    {221, "execve"}, {222, "mmap"}, {223, "fadvise64"}, {224, "swapon"},
    {225, "swapoff"}, {226, "mprotect"}, {227, "msync"}, {228, "mlock"},
    {229, "munlock"}, {230, "mlockall"}, {231, "munlockall"}, {232, "mincore"},
    {233, "madvise"}, {234, "remap_file_pages"}, {235, "mbind"},
    {236, "get_mempolicy"}, {237, "set_mempolicy"}, {238, "migrate_pages"},
    {239, "move_pages"}, {240, "rt_tgsigqueueinfo"}, {241, "perf_event_open"},
    {242, "accept4"}, {243, "recvmmsg"}, {260, "wait4"}, {261, "prlimit64"},
    {262, "fanotify_init"}, {263, "fanotify_mark"},
    {264, "name_to_handle_at"}, {265, "open_by_handle_at"},
    {266, "clock_adjtime"}, {267, "syncfs"}, {268, "setns"},
    {269, "sendmmsg"}, {270, "process_vm_readv"}, {271, "process_vm_writev"},
    {272, "kcmp"}, {273, "finit_module"}, {274, "sched_setattr"},
    {275, "sched_getattr"}, {276, "renameat2"}, {277, "seccomp"},
    {278, "getrandom"}, {279, "memfd_create"}, {280, "bpf"},
    {281, "execveat"}, {282, "userfaultfd"}, {283, "membarrier"},
    {284, "mlock2"}, {285, "copy_file_range"}, {286, "preadv2"},
    {287, "pwritev2"}, {288, "pkey_mprotect"}, {289, "pkey_alloc"},
    {290, "pkey_free"}, {291, "statx"}, {292, "io_pgetevents"},
    {293, "rseq"}, {294, "kexec_file_load"},
    // 32-bit time64 variants (403-423, with 415 reserved).
    {403, "clock_gettime64"}, {404, "clock_settime64"},
    {405, "clock_adjtime64"}, {406, "clock_getres_time64"},
    {407, "clock_nanosleep_time64"}, {408, "timer_gettime64"},
    {409, "timer_settime64"}, {410, "timerfd_gettime64"},
    {411, "timerfd_settime64"}, {412, "utimensat_time64"},
    {413, "pselect6_time64"}, {414, "ppoll_time64"},
    {416, "io_pgetevents_time64"}, {417, "recvmmsg_time64"},
    {418, "mq_timedsend_time64"}, {419, "mq_timedreceive_time64"},
    {420, "semtimedop_time64"}, {421, "rt_sigtimedwait_time64"},
    {422, "futex_time64"}, {423, "sched_rr_get_interval_time64"},
    {424, "pidfd_send_signal"}, {425, "io_uring_setup"},
    {426, "io_uring_enter"}, {427, "io_uring_register"},
    {428, "open_tree"}, {429, "move_mount"}, {430, "fsopen"},
    {431, "fsconfig"}, {432, "fsmount"}, {433, "fspick"}, {434, "pidfd_open"},
    {435, "clone3"}, {436, "close_range"}, {437, "openat2"},
    {438, "pidfd_getfd"}, {439, "faccessat2"}, {440, "process_madvise"},
    {441, "epoll_pwait2"}, {442, "mount_setattr"}, {443, "quotactl_fd"},
    {444, "landlock_create_ruleset"}, {445, "landlock_add_rule"},
    {446, "landlock_restrict_self"}, {447, "memfd_secret"},
    {448, "process_mrelease"}, {449, "futex_waitv"},
    {450, "set_mempolicy_home_node"}, {451, "cachestat"},
    {452, "fchmodat2"}, {453, "map_shadow_stack"}, {454, "futex_wake"},
    {455, "futex_wait"}, {456, "futex_requeue"}, {457, "statmount"},
    {458, "listmount"}, {459, "lsm_get_self_attr"}, {460, "lsm_set_self_attr"},
    {461, "lsm_list_modules"}, {462, "mseal"}, {463, "setxattrat"},
    {464, "getxattrat"}, {465, "listxattrat"}, {466, "removexattrat"},
    {467, "open_tree_attr"}, {468, "file_getattr"}, {469, "file_setattr"},
    {470, "listns"}, {471, "rseq_slice_yield"}, {472, "fchroot"},
};

const char* rv32SyscallName(int64_t nr) {
    const auto it = std::lower_bound(
        std::begin(kRv32Syscalls), std::end(kRv32Syscalls), nr,
        [](const std::pair<int32_t, const char*>& e, int64_t v) {
            return e.first < v;
        });
    if (it == std::end(kRv32Syscalls) || it->first != nr) return nullptr;
    return it->second;
}

// Pure integer register computation: no memory access, no control flow, no
// FP, no fences. Everything else in the pre-ecall prefix rejects the match.
bool isPureRegInsn(dc::InsnId id) {
    switch (id) {
        case dc::InsnId::Lui:
        case dc::InsnId::Addi: case dc::InsnId::Slti: case dc::InsnId::Sltiu:
        case dc::InsnId::Xori: case dc::InsnId::Ori: case dc::InsnId::Andi:
        case dc::InsnId::Slli: case dc::InsnId::Srli: case dc::InsnId::Srai:
        case dc::InsnId::Add: case dc::InsnId::Sub: case dc::InsnId::Sll:
        case dc::InsnId::Slt: case dc::InsnId::Sltu: case dc::InsnId::Xor:
        case dc::InsnId::Srl: case dc::InsnId::Sra: case dc::InsnId::Or:
        case dc::InsnId::And:
        case dc::InsnId::Mul: case dc::InsnId::Mulh: case dc::InsnId::Mulhsu:
        case dc::InsnId::Mulhu: case dc::InsnId::Div: case dc::InsnId::Divu:
        case dc::InsnId::Rem: case dc::InsnId::Remu:
        case dc::InsnId::Andn: case dc::InsnId::Orn: case dc::InsnId::Xnor:
        case dc::InsnId::Clz: case dc::InsnId::Ctz: case dc::InsnId::CPop:
        case dc::InsnId::Max: case dc::InsnId::Maxu:
        case dc::InsnId::Min: case dc::InsnId::Minu:
        case dc::InsnId::SextB: case dc::InsnId::SextH: case dc::InsnId::ZextH:
        case dc::InsnId::Rol: case dc::InsnId::Ror: case dc::InsnId::Rori:
        case dc::InsnId::Orcb: case dc::InsnId::Rev8:
        case dc::InsnId::Sh1Add: case dc::InsnId::Sh2Add:
        case dc::InsnId::Sh3Add: case dc::InsnId::AddUw:
        case dc::InsnId::SlliUw: case dc::InsnId::Sh1AddUw:
        case dc::InsnId::Sh2AddUw: case dc::InsnId::Sh3AddUw:
        case dc::InsnId::Bclr: case dc::InsnId::Bclri:
        case dc::InsnId::Bext: case dc::InsnId::Bexti:
        case dc::InsnId::Binv: case dc::InsnId::Binvi:
        case dc::InsnId::Bset: case dc::InsnId::Bseti:
        case dc::InsnId::Pack: case dc::InsnId::Packh:
        case dc::InsnId::Brev8: case dc::InsnId::Zip:
        case dc::InsnId::Unzip:
        case dc::InsnId::XpermN: case dc::InsnId::XpermB:
        case dc::InsnId::XpermH:
        case dc::InsnId::Clmul: case dc::InsnId::ClmulR:
        case dc::InsnId::ClmulH:
            return true;
        default:
            return false;
    }
}

// Exact minimal wrapper shape, decoded straight from the image bytes so IR
// passes cannot obscure it: a (possibly empty) prefix of pure register
// computation with at most one constant write to a7, then `ecall` and an
// immediate `ret` (`jalr x0, 0(ra)` — covers c.jr/c.ret via RVC expansion).
// No prologue, no memory ops, no branches/calls, no second ecall, and no
// writes to ra/sp. Returns "sys_<name>" or "".
//
// RV32-ONLY by construction: the input is a dc::ElfFile (arch() == RV32
// always) and the scan decodes with the RV32 decodeInsn/rv32Arch()
// helpers. RV64 images never reach this path — the CLI loads ElfFile,
// not ImageProgramView — so the hardcoded RV32 register ids and 32-bit
// address masking below are correct, not a missed generalization.
std::string syscallWrapperName(const dc::ElfFile& elf, const dc::ElfSymbol& sym) {
    const Addr start = sym.value;
    if (start == 0 || !elf.isExecutableAddress(start)) return "";
    const Addr end = dc::functionEnd(elf, sym);
    if (end <= start || end - start > 4096) return "";

    bool a7Set = false;
    int64_t a7Val = 0;
    bool sawEcall = false;
    int insns = 0;
    for (Addr pc = start; pc + 2 <= end && insns < 64;) {
        const auto half = elf.readU16(pc);
        if (!half) return "";
        uint32_t word = *half;
        if ((*half & 3u) == 3u) {
            if (pc + 4 > end) return "";
            const auto full = elf.readU32(pc);
            if (!full) return "";
            word = *full;
        }
        dc::Insn insn;
        if (!dc::decodeInsn(pc, word, insn).ok) return "";
        ++insns;
        pc += insn.length;

        if (sawEcall) {
            // Only an immediate ret may follow the ecall.
            if (insn.id == dc::InsnId::Jalr && insn.rd == dc::rv::X0 &&
                insn.rs1 == dc::rv::RA && insn.imm == 0) {
                const char* name = rv32SyscallName(a7Val);
                return name ? std::string("sys_") + name : "";
            }
            return "";
        }
        if (insn.id == dc::InsnId::Ecall) {
            if (!a7Set) return "";
            sawEcall = true;
            continue;
        }
        if (!isPureRegInsn(insn.id)) return "";
        if (insn.rd == dc::rv::RA || insn.rd == dc::rv::SP) return "";
        if (insn.rd == dc::rv::A7) {
            // The syscall number must be a single immediate `li`/`addi
            // a7, zero, N` (covers c.li via RVC expansion).
            if (a7Set || insn.id != dc::InsnId::Addi ||
                insn.rs1 != dc::rv::X0)
                return "";
            a7Set = true;
            a7Val = insn.imm;
        }
    }
    return "";
}

// Names already taken by any symbol/object/extern (raw or sanitized) or by
// an entry in `discovered`. Used by the heuristic naming passes so generated
// names never collide with existing or earlier-renamed symbols.
std::unordered_set<std::string> collectTakenNames(
    const dc::ElfFile& elf, const std::vector<dc::ElfSymbol>& discovered) {
    std::unordered_set<std::string> taken;
    const auto add = [&](const std::string& name) {
        taken.insert(name);
        taken.insert(dc::sanitizeName(name));
    };
    for (const auto& s : elf.symbols()) add(s.name);
    for (const auto& s : elf.objects()) add(s.name);
    for (const auto& e : elf.externals()) add(e.name);
    for (const auto& s : discovered) add(s.name);
    return taken;
}

}  // namespace

// Rename synthesized fallback names that match the syscall-wrapper shape.
// `functions` holds the pointers buildFunction will read names from;
// `discovered` is the mutable local copy for stripped binaries (patched
// directly, mirroring --rename); elf.renameSymbolAt covers the symbol,
// object, and discovered_ tables so call sites (functionAt) agree.
// Names already taken are skipped, keeping the sub_<hex> fallback.
void applyHeuristicNames(std::vector<const dc::ElfSymbol*>& functions,
                         std::vector<dc::ElfSymbol>& discovered,
                         dc::ElfFile& elf) {
    std::unordered_set<std::string> taken =
        collectTakenNames(elf, discovered);

    for (const dc::ElfSymbol* sym : functions) {
        // Only the synthesized fallbacks qualify: "sub_<hex>" (discovered
        // functions, cfg.cpp) or "sub_<dec>" (unnamed symtab entries,
        // elf.cpp). Anything else is an explicit name and wins.
        const bool fallback =
            sym->name == "sub_" + hexPlain(sym->value) ||
            sym->name == "sub_" + std::to_string(sym->value);
        if (!fallback) continue;
        const std::string heuristic = syscallWrapperName(elf, *sym);
        if (heuristic.empty() || taken.count(heuristic)) continue;
        taken.insert(heuristic);
        elf.renameSymbolAt(sym->value, heuristic);
        for (auto& d : discovered) {
            if (d.value == sym->value) d.name = heuristic;
        }
    }
}
namespace {

// Heuristic `main` detection for stripped _start images. RV32-ONLY like
// syscallWrapperName above: dc::ElfFile inputs are always RV32, so the
// decodeInsn scan, rv:: register ids, and rv32Arch().addrBits masking
// are exact. On RV32 the entry
// point materializes the address of `main` into a0 — typically a
// `lui`+`addi` or `auipc`+`addi` pair, possibly through `mv`/`li` chains —
// shortly before calling __libc_start_main(main, argc, argv, ...), where
// `main` is the first argument (a0). We decode the entry function linearly
// and track a simple per-register constant (only LUI/AUIPC/ADDI/ADD with
// known operands produce one); at every call instruction the constant in a0
// is a candidate when it names a function start.
//
// Deliberately strict — a wrong "main" is worse than "sub_<hex>":
//  - scanning stops at the first conditional branch, unconditional jump, or
//    return (linear constant tracking is unsound past control flow);
//  - after a call all caller-saved registers lose their constant;
//  - a rename happens only when exactly ONE distinct candidate address was
//    seen at calls, it is an exact-start function, and it still carries a
//    synthesized sub_<hex>/sub_<dec> fallback name.
// Not handled (documented limits): GOT/lw-based address materialization
// (PIE/relocatable images), main passed in a register other than a0, and
// bare-metal `call main(argc, argv)` where a0 holds argc — indistinguishable
// from any other call without symbol names.
std::optional<Addr> mainCandidate(const dc::ElfFile& elf,
                                      const dc::ElfSymbol& entry) {
    const Addr end = dc::functionEnd(elf, entry);
    if (end <= entry.value || end - entry.value > 8192) return std::nullopt;

    std::optional<Addr> known[32];
    std::unordered_set<Addr> candidates;
    const auto invalidate = [&](uint32_t r) {
        if (r != dc::rv::X0 && r < 32) known[r].reset();
    };
    const auto clearCallerSaved = [&] {
        for (const uint32_t r : {dc::rv::RA, dc::rv::T0, dc::rv::T1,
                                 dc::rv::T2, dc::rv::A0, dc::rv::A1,
                                 dc::rv::A2, dc::rv::A3, dc::rv::A4,
                                 dc::rv::A5, dc::rv::A6, dc::rv::A7,
                                 dc::rv::T3, dc::rv::T4, dc::rv::T5,
                                 dc::rv::T6}) {
            known[r].reset();
        }
    };
    const auto noteCall = [&] {
        if (known[dc::rv::A0] && elf.isExecutableAddress(*known[dc::rv::A0])) {
            const dc::ElfSymbol* target = elf.functionAt(*known[dc::rv::A0]);
            if (target && target->value == *known[dc::rv::A0]) {
                candidates.insert(target->value);
            }
        }
        clearCallerSaved();
    };

    int insns = 0;
    bool stop = false;
    for (Addr pc = entry.value; pc + 2 <= end && insns < 512 && !stop;) {
        const auto half = elf.readU16(pc);
        if (!half) break;  // undecodable tail: keep any candidate seen
        uint32_t word = *half;
        if ((*half & 3u) == 3u) {
            if (pc + 4 > end) break;
            const auto full = elf.readU32(pc);
            if (!full) break;
            word = *full;
        }
        dc::Insn insn;
        if (!dc::decodeInsn(pc, word, insn).ok) break;
        ++insns;
        pc += insn.length;

        switch (insn.id) {
            case dc::InsnId::Lui:
                if (insn.rd != dc::rv::X0)
                    known[insn.rd] = static_cast<uint32_t>(insn.imm);
                break;
            case dc::InsnId::Auipc:
                if (insn.rd != dc::rv::X0)
                    known[insn.rd] = maskAddr(insn.pc + static_cast<uint32_t>(insn.imm),
                                          dc::rv32Arch().addrBits);
                break;
            case dc::InsnId::Addi:
                if (insn.rd != dc::rv::X0) {
                    if (insn.rs1 == dc::rv::X0) {
                        known[insn.rd] = static_cast<uint32_t>(insn.imm);
                    } else if (known[insn.rs1]) {
                        known[insn.rd] = maskAddr(*known[insn.rs1] +
                                                     static_cast<uint32_t>(insn.imm),
                                                 dc::rv32Arch().addrBits);
                    } else {
                        known[insn.rd].reset();
                    }
                }
                break;
            case dc::InsnId::Add:
                if (insn.rd != dc::rv::X0) {
                    const bool lo = insn.rs2 == dc::rv::X0 && known[insn.rs1];
                    const bool both = known[insn.rs1] && known[insn.rs2];
                    const bool hi = insn.rs1 == dc::rv::X0 && known[insn.rs2];
                    if (lo) {
                        known[insn.rd] = *known[insn.rs1];
                    } else if (both) {
                        known[insn.rd] = maskAddr(*known[insn.rs1] + *known[insn.rs2],
                                          dc::rv32Arch().addrBits);
                    } else if (hi) {
                        known[insn.rd] = *known[insn.rs2];
                    } else {
                        known[insn.rd].reset();
                    }
                }
                break;
            case dc::InsnId::Jal:
                if (insn.rd == dc::rv::RA) {
                    noteCall();  // `jal ra, target`: direct call
                } else {
                    stop = true;  // jump or nonstandard link
                }
                break;
            case dc::InsnId::Jalr:
                if (insn.rd == dc::rv::RA) {
                    noteCall();  // `jalr ra, off(rs1)`: indirect call
                } else {
                    stop = true;  // ret (rd=x0) or odd link target
                }
                break;
            case dc::InsnId::Beq: case dc::InsnId::Bne:
            case dc::InsnId::Blt: case dc::InsnId::Bge:
            case dc::InsnId::Bltu: case dc::InsnId::Bgeu:
                stop = true;  // control flow: linear tracking ends
                break;
            default:
                // Any other instruction may write rd (loads, ALU ops; for
                // stores the rd field aliases rs2 — clearing it is merely
                // conservative). Never track through it.
                invalidate(insn.rd);
                break;
        }
        if (candidates.size() > 1) return std::nullopt;  // ambiguous
    }
    if (candidates.size() != 1) return std::nullopt;
    return *candidates.begin();
}

}  // namespace

// Rename the single _start candidate to "main". Runs before
// applyHeuristicNames so the more specific naming wins; the sys_* pass then
// skips it because the name is no longer a sub_<hex> fallback. Explicit
// symbols, --load names, and --rename always win: we bail when any "main"
// name already exists and only rename a function still carrying a
// synthesized fallback name.
void applyMainDetection(const std::vector<const dc::ElfSymbol*>& functions,
                        std::vector<dc::ElfSymbol>& discovered,
                        dc::ElfFile& elf) {
    std::unordered_set<std::string> taken =
        collectTakenNames(elf, discovered);
    if (taken.count("main") || taken.count(dc::sanitizeName("main"))) return;

    const dc::ElfSymbol* entrySym = nullptr;
    for (const dc::ElfSymbol* sym : functions) {
        if (sym->value == elf.entry()) {
            entrySym = sym;
            break;
        }
    }
    if (!entrySym) return;

    const std::optional<Addr> candidate = mainCandidate(elf, *entrySym);
    if (!candidate) return;

    const dc::ElfSymbol* target = elf.functionAt(*candidate);
    if (!target || target->value != *candidate) return;
    // Only synthesized fallbacks qualify; an explicit name always wins.
    const bool fallback =
        target->name == "sub_" + hexPlain(target->value) ||
        target->name == "sub_" + std::to_string(target->value);
    if (!fallback) return;

    elf.renameSymbolAt(target->value, "main");
    for (auto& d : discovered) {
        if (d.value == target->value) d.name = "main";
    }
}

// ABI register spellings (x0-x31 plus the FP ABI names ft0-11/fs0-11/
// fa0-7, live in RV32FD bodies) that generated variable names must not
// collide with. Shared by the DWARF-name filter below and the --rename
// target validation.
const std::unordered_set<std::string>& abiRegSpellings() {
    static const std::unordered_set<std::string> spellings = [] {
        std::unordered_set<std::string> s;
        for (uint32_t r = 0; r < 32; ++r) s.insert(dc::regName(r));
        for (uint32_t i = 0; i < dc::rv::FP_COUNT; ++i)
            s.insert(dc::regName(dc::rv::fpRegAt(i)));
        return s;
    }();
    return spellings;
}

// Generated variable-namespace names a user/DWARF identifier must not
// collide with: CSE temps (`tmp_N`/`tmpN`), frame-slot pseudo-regs
// (`local_N`), `csr`/`csr_*`, and SSA-split names (`<arch>_<seq>` where
// the base is an ABI/FP register spelling or a `tmp` prefix). `S_`/`L_`
// prefixes are struct-tag/label namespaces — no collision. Used for
// DWARF param/local names and to reject --rename targets in that
// namespace.
bool isGeneratedSymbolName(const std::string& nm) {
    const auto& regSpellings = abiRegSpellings();
    if (regSpellings.count(nm)) return true;
    if (nm == "csr" || nm.rfind("csr_", 0) == 0 ||
        nm.rfind("tmp_", 0) == 0 ||
        nm.rfind("local_", 0) == 0 ||
        nm.rfind("dc_", 0) == 0)
        return true;
    // Emitter/loader-synthesized globals: str_<addr> string objects,
    // sub_<addr> external prototypes, fn_<addr> .pdata/LC_FUNCTION_STARTS
    // inventory entries. All use lowercase hexDigits.
    for (const char* p : {"str_", "sub_", "fn_"}) {
        const size_t plen = std::strlen(p);
        if (nm.rfind(p, 0) == 0 && nm.size() > plen &&
            std::all_of(nm.begin() + static_cast<long>(plen), nm.end(),
                        [](char c) {
                            return (c >= '0' && c <= '9') ||
                                   (c >= 'a' && c <= 'f');
                        }))
            return true;
    }
    const auto us = nm.rfind('_');
    if (us != std::string::npos && us + 1 < nm.size() &&
        std::all_of(nm.begin() + static_cast<long>(us) + 1, nm.end(),
                    [](char c) { return c >= '0' && c <= '9'; })) {
        const std::string base = nm.substr(0, us);
        // Covers x-register and FP-register SSA-split bases.
        if (regSpellings.count(base)) return true;
        if (base.rfind("tmp", 0) == 0) return true;
    }
    return nm.rfind("tmp", 0) == 0 && nm.size() > 3 &&
           std::all_of(nm.begin() + 3, nm.end(),
                       [](char c) { return c >= '0' && c <= '9'; });
}

// ---------------------------------------------------------------------------
// Language detection / metadata enrichment (Phase 3 WS5 wiring)
// ---------------------------------------------------------------------------
// detectLanguage() runs once per pipeline entry and answers "what was this
// binary written in?" cheaply: a parseable Go pclntab is definitive (it is
// the compiler's own function table); otherwise the Rust fingerprint
// decides. The results feed three consumers:
//   * the `language:` hint line printed by every pipeline entry,
//   * goPclnFunctions() — pclntab functions become discovered symbols so
//     stripped Go binaries decompile with real names and extents,
//   * rustAugmentedView() — recovered &str slices join the string table
//     so emission/xref code sees Rust strings like ELF string entries.

LanguageInfo detectLanguage(const ProgramView& view) {
    LanguageInfo li;
    // Go first: a parseable pclntab is authoritative.
    if (auto go = GoPclnTab::parse(view); go.ok && go.value.nfunc() != 0) {
        li.kind = LanguageInfo::Kind::Go;
        li.tag = "go";
        li.go = std::move(go.value);
        li.hint = "language: go (pclntab, " +
                  std::to_string(li.go->nfunc()) + " funcs)";
        return li;
    }
    li.rust = fingerprintRust(view);
    if (li.rust.isRust) {
        li.kind = LanguageInfo::Kind::Rust;
        li.tag = "rust";
        li.hint = "language: rust";
        if (!li.rust.rustcVersion.empty()) {
            li.hint += " (rustc " + li.rust.rustcVersion;
            if (!li.rust.channel.empty()) li.hint += " " + li.rust.channel;
            li.hint += ")";
        }
    } else {
        li.tag = "unknown";
        li.hint = "language: unknown";
    }
    return li;
}

size_t goPclnFunctions(const GoPclnTab& tab, std::vector<ElfSymbol>& out,
                       const ProgramView& view) {
    const auto& secs = view.sections();
    size_t added = 0;
    for (const GoFuncInfo& gf : tab.functions()) {
        if (gf.entry == 0 || gf.name.empty()) continue;
        ElfSymbol sym;
        sym.name = gf.name;
        sym.value = gf.entry;
        // end is the next functab slot; it can overrun into padding or
        // be 0 — clamp to the containing section so discovery never
        // claims bytes outside the function's own section.
        Addr end = gf.end;
        if (end <= gf.entry) end = 0;
        for (size_t i = 0; i < secs.size(); ++i) {
            const ElfSection& s = secs[i];
            if (gf.entry >= s.addr && gf.entry - s.addr < s.size) {
                sym.shndx = static_cast<uint16_t>(i);
                if (end != 0 &&
                    !(end > s.addr && end - s.addr <= s.size))
                    end = s.addr + s.size;
                break;
            }
        }
        sym.size = end > gf.entry ? end - gf.entry : 0;
        // STB_GLOBAL|STT_FUNC — same info byte elf.cpp uses for real
        // function symbols so buildFunction/emission treat these like
        // any other defined function.
        sym.info = 0x12;
        out.push_back(sym);
        ++added;
    }
    return added;
}

void goPclnLineInfo(const GoPclnTab& tab, const Function& fn,
                    FnSourceLocs& sourceLocs, FnLineMarks& lineMarks) {
    const GoFuncInfo* gf = tab.functionAt(fn.address);
    if (!gf || gf->entry != fn.address) return;
    // Header source location: pclntab's pc->file/line at the entry PC,
    // falling back to the functab record's entry file/startLine (the
    // latter is absent before Go 1.20 and when line tables are missing).
    if (!sourceLocs.count(fn.address)) {
        const GoLineInfo li = tab.lineForPC(fn.address);
        SourceLoc loc;
        if (li.valid) {
            loc.file = li.file;
            loc.line = li.line;
        } else if (!gf->file.empty()) {
            loc.file = gf->file;
            loc.line = gf->startLine;
        }
        if (!loc.file.empty()) sourceLocs[fn.address] = std::move(loc);
    }
    // Per-address line marks: the emitter resolves "last mark at or
    // before" for label comments and per-statement SourceSpan file/line,
    // so sampling at the entry and every basic-block start gives each
    // emitted region the line of the nearest preceding pclntab row.
    // Sorted + deduped: fn.blocks order is not address order.
    if (lineMarks.count(fn.address)) return;
    std::vector<Addr> pcs;
    pcs.reserve(fn.blocks.size() + 1);
    pcs.push_back(fn.address);
    for (const BasicBlock& b : fn.blocks) pcs.push_back(b.start);
    std::sort(pcs.begin(), pcs.end());
    pcs.erase(std::unique(pcs.begin(), pcs.end()), pcs.end());
    std::vector<LineMark> marks;
    marks.reserve(pcs.size());
    for (const Addr pc : pcs) {
        const GoLineInfo li = tab.lineForPC(pc);
        if (!li.valid || li.file.empty()) continue;
        LineMark m;
        m.addr = pc;
        m.file = li.file;
        m.line = li.line;
        marks.push_back(std::move(m));
    }
    if (!marks.empty()) lineMarks[fn.address] = std::move(marks);
}

namespace {

// ProgramView decorator that serves a merged string table: the inner
// view's strings plus recovered Rust &str slices. Everything else
// delegates unchanged — the decompiler's string machinery (emitProgram's
// str_<addr> objects, xref comments) consumes strings()/stringAt()
// through the ProgramView interface, so this is the single injection
// point for Rust strings on both the ELF and --image pipelines.
class RustStringView final : public ProgramView {
public:
    RustStringView(const ProgramView& inner, std::vector<ElfString> extra)
        : inner_(inner) {
        strings_ = inner_.strings();
        strings_.insert(strings_.end(),
                        std::make_move_iterator(extra.begin()),
                        std::make_move_iterator(extra.end()));
        std::stable_sort(strings_.begin(), strings_.end(),
                         [](const ElfString& a, const ElfString& b) {
                             return a.addr < b.addr;
                         });
        // Extras never collide with inner strings (rustAugmentedView
        // skips addrs already covered by stringAt) but dedup defensively.
        strings_.erase(std::unique(strings_.begin(), strings_.end(),
                                   [](const ElfString& a,
                                      const ElfString& b) {
                                       return a.addr == b.addr;
                                   }),
                       strings_.end());
    }

    std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const override {
        return inner_.view(addr, length);
    }
    std::optional<uint32_t> readU32(Addr addr) const override {
        return inner_.readU32(addr);
    }
    std::optional<uint16_t> readU16(Addr addr) const override {
        return inner_.readU16(addr);
    }
    bool isExecutableAddress(Addr addr) const override {
        return inner_.isExecutableAddress(addr);
    }
    Addr sectionEnd(Addr addr) const override { return inner_.sectionEnd(addr); }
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
        return strings_;
    }
    const ElfString* stringAt(Addr addr) const override {
        // Same lookup contract as ElfFile::stringAt: exact start, then
        // interior references resolve to the containing string.
        const ElfString* best = nullptr;
        for (const ElfString& s : strings_) {
            if (s.addr == addr) return &s;
            if (s.addr < addr &&
                static_cast<uint64_t>(addr - s.addr) <
                    static_cast<uint64_t>(s.text.size())) {
                best = &s;
            } else if (s.addr > addr) {
                break;
            }
        }
        return best;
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
    const ProgramView& inner_;
    std::vector<ElfString> strings_;
};

}  // namespace

std::unique_ptr<ProgramView> rustAugmentedView(
    const ProgramView& view, const RustFingerprint& fp) {
    if (!fp.isRust) return nullptr;
    const std::vector<RustStringSlice> slices = recoverStringSlices(view);
    if (slices.empty()) return nullptr;
    std::vector<ElfString> extra;
    for (const RustStringSlice& s : slices) {
        // recoverStringSlices already caps len at maxLen (512); the
        // emitter prints strings verbatim so keep only sane sizes.
        if (s.len == 0 || s.len > 1024) continue;
        // Skip slices already covered by a discovered string (NUL-
        // terminated scan or an interior of one).
        if (view.stringAt(s.addr)) continue;
        auto bytes = view.view(s.addr, static_cast<size_t>(s.len));
        if (!bytes || bytes->size() != s.len) continue;
        // Rust &str data is not NUL-terminated; store the raw text.
        // The emitter's string comments handle embedded content the
        // same way as ELF strings (UTF-8 passes through).
        ElfString es;
        es.addr = s.addr;
        es.text.assign(reinterpret_cast<const char*>(bytes->data()),
                       bytes->size());
        extra.push_back(std::move(es));
    }
    if (extra.empty()) return nullptr;
    return std::make_unique<RustStringView>(view, std::move(extra));
}

// ---------------------------------------------------------------------------
// --sig FILE: signature-corpus matching report + fallback-name upgrade
// ---------------------------------------------------------------------------
// dc::loadSigFile auto-detects the binary ("DCSG" magic) and text
// ("DCSG 1" header) corpus formats; matchSignatures() does the anchored
// LCS scan. This section is the CLI glue: load errors, the deferred
// stderr report (printed LAST by the pipeline entries, next to the
// pdb/language hints), and the fallback-only rename pass.

namespace {

// Full-width lowercase hex — hexAddr()/hexPlain() truncate to u32 and
// are RV32-only, so --image x64 matches need their own formatter.
std::string sigHexAddr(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%08llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

// Parses `rest` as a non-negative integer in the given base; false on
// empty/invalid/trailing junk. Used to recognize "sub_<N>" fallbacks in
// both encodings (hex from cfg.cpp/discovery, decimal from elf.cpp's
// unnamed symtab entries).
bool parseSubTail(const std::string& rest, int base, unsigned long long& out) {
    if (rest.empty()) return false;
    for (char c : rest) {
        const bool ok = base == 16
            ? std::isxdigit(static_cast<unsigned char>(c)) != 0
            : (c >= '0' && c <= '9');
        if (!ok) return false;
    }
    out = std::strtoull(rest.c_str(), nullptr, base);
    return true;
}

}  // namespace

// True when `name` is one of the synthesized fallback spellings for
// `addr`: "entry" (bare entry fallback), "sub_<hex>" (cfg.cpp/discovery
// — also the disasm.cpp %llx form), "sub_<dec>" (elf.cpp unnamed
// symtab entries, cfg.cpp:180), or "fn_<hex>" (pe.cpp .pdata/macho.cpp
// LC_FUNCTION_STARTS inventory minting — the only fallback spelling
// stripped PE/Mach-O images ever carry). Anything else is an explicit
// name and always wins over enrichment names. Defined at namespace
// scope (declared in cli_internal.hpp) so the --reproj path can apply
// the same fallback-only gate to database symbol names.
bool isSigFallbackName(const std::string& name, Addr addr) {
    if (name == "entry") return true;
    unsigned long long v = 0;
    if (name.rfind("fn_", 0) == 0) {
        // pe.cpp/macho.cpp mint fn_%llx of the VA — hex only.
        if (parseSubTail(name.substr(3), 16, v) && v == addr) return true;
        return false;
    }
    if (name.rfind("sub_", 0) != 0) return false;
    const std::string rest = name.substr(4);
    if (parseSubTail(rest, 16, v) && v == addr) return true;
    if (parseSubTail(rest, 10, v) && v == addr) return true;
    return false;
}

bool loadSigCorpusFile(const std::string& path, dc::SigCorpus& out,
                       int& exitCode) {
    exitCode = 0;
    auto loaded = dc::loadSigFile(path);
    if (!loaded) {
        std::cerr << "error: --sig " << path << ": " << loaded.error << "\n";
        exitCode = 1;
        return false;
    }
    out = std::move(loaded.value);
    return true;
}

// Sniff the first four bytes for the resig bundle magic; anything else
// (including unreadable/short files) falls through to the DCSG loader,
// which produces the appropriate error.
static bool isResigCorpusFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    char head[4] = {};
    f.read(head, sizeof(head));
    return std::string(head, 4) == "DCRS";
}

bool loadSigCorpusAny(const std::string& path, SigCorpusAny& out,
                      int& exitCode) {
    exitCode = 0;
    out = SigCorpusAny{};
    if (isResigCorpusFile(path)) {
        out.isResig = true;
        auto bundle = dc::loadResigFile(path);
        if (!bundle) {
            std::cerr << "error: --sig " << path << ": " << bundle.error
                      << "\n";
            exitCode = 1;
            return false;
        }
        out.resig = std::move(bundle.value);
        return true;
    }
    dc::SigCorpus dcsg;
    if (!loadSigCorpusFile(path, dcsg, exitCode)) return false;
    out.dcsg = std::move(dcsg);
    return true;
}

dc::Result<std::vector<SigHit>> matchSigCorpusAny(
    const dc::ProgramView& view, const SigCorpusAny& corpus) {
    if (corpus.isResig) {
        // Tail-reference confirmation is cheap (only matched
        // candidates keep their pointer values) and purely
        // informational — enable it so the report can show refs=N/M.
        dc::ResigMatchOptions mopt;
        mopt.useTailRefs = true;
        auto matches = dc::matchResig(view, corpus.resig, mopt);
        if (!matches) return dc::Result<std::vector<SigHit>>::failure(
                               std::move(matches.error));
        std::vector<SigHit> hits;
        hits.reserve(matches->size());
        for (const dc::ResigMatch& m : *matches) {
            SigHit h;
            h.name = m.entry < corpus.resig.entries.size()
                         ? corpus.resig.entries[m.entry].name
                         : std::string("?");
            h.addr = m.addr;
            h.score = m.score;
            h.tailHits = m.tailHits;
            h.tailTotal = m.tailTotal;
            h.entryIndex = m.entry;
            hits.push_back(std::move(h));
        }
        return dc::Result<std::vector<SigHit>>::success(
            std::move(hits));
    }
    auto matches = dc::matchSignatures(view, corpus.dcsg);
    if (!matches)
        return dc::Result<std::vector<SigHit>>::failure(
            std::move(matches.error));
    std::vector<SigHit> hits;
    hits.reserve(matches->size());
    for (const dc::SigMatch& m : *matches) {
        SigHit h;
        h.name = m.sigIndex < corpus.dcsg.sigs.size()
                     ? corpus.dcsg.sigs[m.sigIndex].name
                     : std::string("?");
        h.addr = m.addr;
        h.score = m.score;
        hits.push_back(std::move(h));
    }
    return dc::Result<std::vector<SigHit>>::success(std::move(hits));
}

std::string sigCorpusAnySummary(const std::string& path,
                                const SigCorpusAny& corpus,
                                dc::ArchId arch) {
    size_t total = 0;
    size_t forArch = 0;
    if (corpus.isResig) {
        total = corpus.resig.entries.size();
        for (const dc::ResigEntry& e : corpus.resig.entries)
            if (e.arch == arch) ++forArch;
    } else {
        total = corpus.dcsg.sigs.size();
        for (const dc::FuncSignature& s : corpus.dcsg.sigs)
            if (s.arch == arch) ++forArch;
    }
    std::ostringstream oss;
    oss << "sig: " << path << ": " << total << " sigs ("
        << forArch << " for arch " << dc::archTag(arch) << ")";
    return oss.str();
}

std::string formatSigHitReport(const std::string& path,
                               const SigCorpusAny& corpus,
                               const std::vector<SigHit>& hits,
                               dc::ArchId arch) {
    std::ostringstream oss;
    oss << sigCorpusAnySummary(path, corpus, arch) << "\n";
    for (const SigHit& h : hits) {
        char score[32];
        std::snprintf(score, sizeof(score), "%.2f", h.score);
        oss << "sig: " << h.name << " @ " << sigHexAddr(h.addr)
            << " score=" << score;
        if (h.tailTotal != 0)
            oss << " refs=" << h.tailHits << "/" << h.tailTotal;
        oss << "\n";
    }
    return oss.str();
}

void printSigMatchesAny(const std::string& path,
                        const SigCorpusAny& corpus,
                        const std::vector<SigHit>& hits, dc::ArchId arch) {
    std::cerr << formatSigHitReport(path, corpus, hits, arch);
}

int runSigBuildExport(const CliOptions& opt, const dc::ProgramView& view) {
    if (opt.sigBuildPath.empty()) return 0;
    // View-driven overload: scans functions() + discoveredSymbols()
    // deduped by entry — byte-for-byte the candidate set the --sig
    // matcher sees, so a corpus built here self-matches at score 1.0.
    dc::SigBuildOptions buildOpt;
    dc::SigBuildStats stats;
    auto built = dc::buildSignatures(view, buildOpt, &stats);
    if (!built) {
        std::cerr << "error: --sig-build " << opt.sigBuildPath << ": "
                  << built.error << "\n";
        return 1;
    }
    dc::SigCorpus& corpus = built.value;
    const dc::Result<void> saved =
        opt.sigBuildBinary
            ? dc::saveSigFile(opt.sigBuildPath, corpus)
            : dc::saveSigTextFile(opt.sigBuildPath, corpus);
    if (!saved) {
        std::cerr << "error: --sig-build " << opt.sigBuildPath << ": "
                  << saved.error << "\n";
        return 1;
    }
    std::cerr << "sig-build: " << opt.sigBuildPath << ": "
              << corpus.sigs.size() << " sigs ("
              << (opt.sigBuildBinary ? "binary" : "text") << ") ["
              << stats.exported << " exported, " << stats.skipped
              << " skipped, " << stats.failed << " failed]\n";
    if (corpus.sigs.empty()) {
        // Not fatal: the file is a valid (empty) corpus and the rest of
        // the invocation proceeds normally.
        std::cerr << "warning: --sig-build " << opt.sigBuildPath
                  << ": no signatures produced\n";
    }
    return 0;
}

std::string sigCorpusSummary(const std::string& path,
                             const dc::SigCorpus& corpus, dc::ArchId arch) {
    size_t forArch = 0;
    for (const dc::FuncSignature& s : corpus.sigs) {
        if (s.arch == arch) ++forArch;
    }
    std::ostringstream oss;
    oss << "sig: " << path << ": " << corpus.sigs.size() << " sigs ("
        << forArch << " for arch " << dc::archTag(arch) << ")";
    return oss.str();
}

std::string formatSigMatchLine(const dc::SigCorpus& corpus,
                               const dc::SigMatch& match) {
    const std::string& name =
        match.sigIndex < corpus.sigs.size()
            ? corpus.sigs[match.sigIndex].name
            : std::string("?");
    char score[32];
    std::snprintf(score, sizeof(score), "%.2f", match.score);
    std::ostringstream oss;
    oss << "sig: " << name << " @ " << sigHexAddr(match.addr)
        << " score=" << score;
    return oss.str();
}

std::string formatSigMatchReport(const std::string& path,
                                 const dc::SigCorpus& corpus,
                                 const std::vector<dc::SigMatch>& matches,
                                 dc::ArchId arch) {
    std::ostringstream oss;
    oss << sigCorpusSummary(path, corpus, arch) << "\n";
    for (const dc::SigMatch& m : matches) {
        oss << formatSigMatchLine(corpus, m) << "\n";
    }
    return oss.str();
}

void printSigMatches(const std::string& path, const dc::SigCorpus& corpus,
                     const std::vector<dc::SigMatch>& matches,
                     dc::ArchId arch) {
    std::cerr << formatSigMatchReport(path, corpus, matches, arch);
}

namespace {

// Shared tail of the synthesized-fallback rename passes (--sig corpus
// names, DWARF .debug_names spellings): `wanted` maps a function entry
// address to its new name. Only fallback spellings ("entry",
// "sub_<hex>", "sub_<dec>") are upgraded — every explicit naming
// channel wins. Names already present on any candidate stay taken, and
// two addresses wanting the same name dedupe first-come. The mutable
// local `discovered` copy is patched first (it backs the `functions`
// pointers for stripped inputs on both paths), then the ELF tables
// (symbols_/objects_/discovered_) when present so functionAt()/callers
// agree, mirroring applyHeuristicNames. Returns renames applied.
size_t renameFallbackFunctions(
    const std::unordered_map<Addr, std::string>& wanted,
    const std::vector<const dc::ElfSymbol*>& functions,
    std::vector<dc::ElfSymbol>& discovered, dc::ElfFile* elf) {
    if (wanted.empty()) return 0;

    // Names already present on any candidate stay taken — a generated
    // name that collides with a live symbol is skipped rather than
    // emitted twice. `used` additionally dedupes two addresses wanting
    // the same name (first wins).
    std::unordered_set<std::string> taken;
    const auto addTaken = [&](const std::string& n) {
        taken.insert(n);
        taken.insert(sanitizeName(n));
    };
    for (const dc::ElfSymbol* s : functions) {
        if (s) addTaken(s->name);
    }
    for (const dc::ElfSymbol& s : discovered) addTaken(s.name);
    std::unordered_set<std::string> used;

    size_t renamed = 0;
    for (const dc::ElfSymbol* sym : functions) {
        if (!sym || !isSigFallbackName(sym->name, sym->value)) continue;
        const auto it = wanted.find(sym->value);
        if (it == wanted.end()) continue;
        const std::string& name = it->second;
        const std::string san = sanitizeName(name);
        if (used.count(name) || used.count(san) || taken.count(name) ||
            taken.count(san)) {
            continue;
        }
        bool applied = false;
        for (auto& d : discovered) {
            if (d.value == sym->value) {
                d.name = name;
                applied = true;
            }
        }
        if (elf && elf->renameSymbolAt(sym->value, name)) applied = true;
        if (!applied) continue;
        used.insert(name);
        used.insert(san);
        ++renamed;
    }
    return renamed;
}

// Chooses the emitted spelling for a .debug_names-named function:
// producers index both the linkage (mangled) and index (demangled/
// source) spellings of an entity, so `cands` (sorted) is scanned for
// the most source-like one — a candidate that survives sanitizeName
// unchanged and carries no Itanium/Rust mangling prefix ("_Z"/"_R").
// When none qualifies, the sanitized form of the first usable candidate
// is the fallback; "" means every candidate landed in the generated
// namespace.
}  // namespace

std::string pickDwarfFuncName(const std::vector<std::string>& cands) {
    std::string fallback;
    for (const std::string& c : cands) {
        const std::string san = sanitizeName(c);
        if (san.empty() || isGeneratedSymbolName(c) ||
            isGeneratedSymbolName(san))
            continue;
        if (fallback.empty()) fallback = san;
        if (san == c && c.rfind("_Z", 0) != 0 && c.rfind("_R", 0) != 0)
            return c;
    }
    return fallback;
}

size_t applySigFunctionNames(const dc::SigCorpus& corpus,
                             const std::vector<dc::SigMatch>& matches,
                             const std::vector<const dc::ElfSymbol*>& functions,
                             std::vector<dc::ElfSymbol>& discovered,
                             dc::ElfFile* elf) {
    if (matches.empty()) return 0;
    // addr -> corpus name; matches arrive score-sorted so the first entry
    // per address is the best one.
    std::unordered_map<Addr, std::string> wanted;
    for (const dc::SigMatch& m : matches) {
        if (m.sigIndex >= corpus.sigs.size()) continue;
        const std::string& name = corpus.sigs[m.sigIndex].name;
        if (name.empty()) continue;
        // Same rule --rename/applyPdbFunctionNames enforce: a corpus name
        // in the generated namespace (sub_*/str_*/tmp_*/...) is skipped.
        if (isGeneratedSymbolName(name) ||
            isGeneratedSymbolName(sanitizeName(name))) {
            continue;
        }
        wanted.emplace(m.addr, name);
    }
    return renameFallbackFunctions(wanted, functions, discovered, elf);
}

size_t applySigHitNames(const std::vector<SigHit>& hits,
                        const std::vector<const dc::ElfSymbol*>& functions,
                        std::vector<dc::ElfSymbol>& discovered,
                        dc::ElfFile* elf) {
    // addr -> hit name; hits arrive score-sorted so the first entry per
    // address is the best one (same rule as applySigFunctionNames).
    std::unordered_map<Addr, std::string> wanted;
    for (const SigHit& h : hits) {
        if (h.name.empty()) continue;
        if (isGeneratedSymbolName(h.name) ||
            isGeneratedSymbolName(sanitizeName(h.name))) {
            continue;
        }
        wanted.emplace(h.addr, h.name);
    }
    return renameFallbackFunctions(wanted, functions, discovered, elf);
}

// DWARF5 .debug_names -> synthesized-fallback function names. The
// accelerator index is resolved to entry addresses inside dwarf.cpp
// (DwarfInfo::funcNames); this pass only picks a spelling per address
// and applies the shared fallback-only rename. Explicit names — symbol
// table, --load project names, --rename, --db-* analyst renames —
// always win because they are never fallback spellings.
size_t applyDwarfFunctionNames(const dc::DwarfInfo& dwarf,
                               const std::vector<const dc::ElfSymbol*>& functions,
                               std::vector<dc::ElfSymbol>& discovered,
                               dc::ElfFile* elf) {
    if (dwarf.funcNames.empty()) return 0;
    std::unordered_map<Addr, std::string> wanted;
    for (const auto& [addr, cands] : dwarf.funcNames) {
        const std::string name = pickDwarfFuncName(cands);
        if (!name.empty()) wanted.emplace(addr, name);
    }
    return renameFallbackFunctions(wanted, functions, discovered, elf);
}

// RTTI vtable -> synthesized-fallback function names (dc/vtable.cpp).
// `seeds` comes from dc::vtableFunctionNames over a scanRtti inventory:
// each entry maps a vtable slot target to "<Class>::vfunc<N>" or a
// demangled _Z method name. Same fallback-only rule as every other
// seed channel — symbols, DWARF/--load/--rename names, and earlier
// fallback seeds always win. First seed per address applies.
size_t applyVtableFunctionNames(
    const std::vector<dc::VtableNameSeed>& seeds,
    const std::vector<const dc::ElfSymbol*>& functions,
    std::vector<dc::ElfSymbol>& discovered, dc::ElfFile* elf) {
    std::unordered_map<Addr, std::string> wanted;
    for (const dc::VtableNameSeed& s : seeds) {
        if (s.addr == 0 || s.name.empty()) continue;
        // Same rule --sig/--rename enforce: a seed in the generated
        // namespace (sub_*/str_*/tmp_*/...) is never adopted.
        if (isGeneratedSymbolName(s.name) ||
            isGeneratedSymbolName(sanitizeName(s.name))) {
            continue;
        }
        wanted.emplace(s.addr, s.name);
    }
    return renameFallbackFunctions(wanted, functions, discovered, elf);
}

// --entropy report: sliding-window Shannon entropy over the view's
// allocated file-backed sections (dc/entropy.cpp). Prints one line per
// above-threshold region, best peak first; a clean "no packed regions"
// line when nothing qualifies.
void printEntropyReport(const dc::ProgramView& view) {
    dc::EntropyScanOptions eo;
    const size_t step = eo.step ? eo.step : eo.windowSize / 2;
    const auto regions = dc::scanEntropy(view, eo);
    std::cout << "entropy: (window=" << eo.windowSize << ", step=" << step
              << ", threshold=" << std::fixed << std::setprecision(2)
              << eo.threshold << ")";
    if (regions.empty()) {
        std::cout << ": no packed regions\n";
        return;
    }
    std::cout << ": " << regions.size() << " packed region(s)\n";
    for (const dc::EntropyRegion& r : regions) {
        std::cout << "0x" << std::hex << r.start << "-0x" << (r.start + r.size)
                  << std::dec << "  " << std::left << std::setw(12)
                  << (r.section.empty() ? "?" : r.section)
                  << std::right << "  " << std::fixed << std::setprecision(2)
                  << r.entropy << " bits/B mean, " << r.peak
                  << " peak, " << r.size << " bytes"
                  << (r.executable ? "  [exec]" : "") << "\n";
    }
}

namespace {

const char* rttiOriginLabel(dc::RttiOrigin o) {
    switch (o) {
    case dc::RttiOrigin::StringScan: return "scan";
    case dc::RttiOrigin::Symbol: return "symbol";
    case dc::RttiOrigin::PointerScan: return "ptr";
    case dc::RttiOrigin::Derived: return "derived";
    }
    return "?";
}

} // namespace

// --rtti report: dc::scanRtti over a BinaryImage (dc/rtti.cpp). Prints a
// header with the three inventory counts, one row per recovered type
// name sorted by address and deduplicated on (addr, encoded), then
// typeinfo-object and vtable correlation rows when the pointer graph
// located any. A name in rodata is evidence a type exists in the image —
// it does NOT prove any particular function uses it (see rtti.hpp).
int printRttiReport(const dc::BinaryImage& img) {
    dc::RttiScanOptions opts;
    const dc::RttiInventory inv = dc::scanRtti(img, opts);

    // Names: sort by (addr, encoded), dedupe identical records.
    std::vector<const dc::RttiName*> names;
    names.reserve(inv.names.size());
    for (const dc::RttiName& n : inv.names) names.push_back(&n);
    std::sort(names.begin(), names.end(),
              [](const dc::RttiName* a, const dc::RttiName* b) {
                  if (a->addr != b->addr) return a->addr < b->addr;
                  return a->encoded < b->encoded;
              });
    names.erase(std::unique(names.begin(), names.end(),
                            [](const dc::RttiName* a,
                               const dc::RttiName* b) {
                                return a->addr == b->addr &&
                                       a->encoded == b->encoded &&
                                       a->encoding == b->encoding;
                            }),
                names.end());

    std::cout << "rtti: " << names.size() << " type name(s), "
              << inv.typeInfos.size() << " typeinfo object(s), "
              << inv.vtables.size() << " vtable(s)\n";
    for (const dc::RttiName* n : names) {
        const char* enc = n->encoding == dc::RttiEncoding::Itanium
                              ? "itanium"
                              : "msvc";
        std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0')
                  << n->addr << std::dec << std::setfill(' ') << "  "
                  << std::left << std::setw(8) << enc << std::right << "  "
                  << std::left << std::setw(8)
                  << rttiOriginLabel(n->origin) << std::right << "  "
                  << n->demangled;
        if (n->demangled != n->encoded)
            std::cout << "  (\"" << n->encoded << "\")";
        std::cout << "\n";
    }

    if (!inv.typeInfos.empty()) {
        std::cout << "typeinfo:\n";
        for (const dc::RttiTypeInfoRef& t : inv.typeInfos) {
            const dc::RttiName* n =
                t.nameIndex < inv.names.size() ? &inv.names[t.nameIndex]
                                                : nullptr;
            std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0')
                      << t.objectAddr << std::dec << std::setfill(' ') << "  "
                      << std::left << std::setw(8)
                      << rttiOriginLabel(t.origin) << std::right << "  "
                      << (n ? n->demangled : "?") << "\n";
        }
    }
    if (!inv.vtables.empty()) {
        std::cout << "vtables:\n";
        for (const dc::RttiVtableRef& v : inv.vtables) {
            const dc::RttiName* n =
                v.typeInfoIndex != ~size_t{0} &&
                        v.typeInfoIndex < inv.names.size()
                    ? &inv.names[v.typeInfoIndex]
                    : nullptr;
            std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0')
                      << v.addressPoint << std::dec << std::setfill(' ') << "  "
                      << std::left << std::setw(8)
                      << rttiOriginLabel(v.origin) << std::right << "  "
                      << (n ? n->demangled : "?")
                      << (v.heuristic ? "  [heuristic]" : "") << "\n";
        }
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
