// --rpc headless daemon: newline-delimited JSON on stdin/stdout for the
// VS Code extension (vscode/extension.js DaemonClient + vscode/mock_rpc.js
// document the contract).
//
//   -> {"id":N,"method":"decompile","params":{"elf":"...","func":"main"}}
//   <- {"id":N,"result": ...}   or   {"id":N,"error":{"message":"..."}}
//
// Methods: inventory, decompile, disasm, xrefs, callers, callees, emulate,
// rename, setType (plus ping) and the read-only query surface:
// search, objects, strings, fid, refs, path, dot, saveProject, and the
// session-scoped loadProject. Text methods return a JSON string;
// inventory returns {"entry","functions":[...]}; rename/setType return
// {"ok":true,...}; loadProject/saveProject return {"ok":true,...}.
//
// Navigation methods (structured results for goto-definition):
//   lookup {elf, name}   name-or-address -> {name,addr,size[,file,line]}
//   locate {elf, addr}   address -> {name,addr,offset,size[,file,line]}
// `name` accepts a function name (exact, then unique substring — the
// resolveFuncTarget rule) or a numeric address (0x-hex/decimal) naming
// the containing function. file/line come from the merged project/
// DWARF source maps when available and are omitted otherwise.
//
//   search     {elf, pattern, section?}   --search PAT [--search-in SEC]
//   objects    {elf}                      --list-objects
//   strings    {elf}                      --list-strings
//   fid        {elf}                      --fid (per-function FNV-1a)
//   refs       {elf, target, func?}        --refs TARGET
//   path       {elf, from, to}            --path FROM TO
//   dot        {elf}                      --dot (Graphviz call graph)
//   loadProject{elf, path}                session --load FILE ("" clears)
//   saveProject{elf, file, func?}         --func X|--all --save FILE
//
// Param extensions on existing methods:
//   decompile  {elf, func?, all?, withCallees?, dumpIr?, dumpCfg?,
//               noStructure?, depth?}   (func required unless all)
//   disasm     {elf, func, all?}
//   callers    {elf, func, transitive?, depth?}
//   callees    {elf, func?, all?, transitive?, depth?}
//   emulate    {elf, func, args?, trace?, replay?, rewind?, rewindTo?}
//               (trace/replay are .retrace paths; rewind/rewindTo are
//               post-replay inspections — same flags as the CLI)
//
// Live emulation sessions (all arches --image --emulate supports —
// rv32 ELF/raw, rv64, aarch64, x86-64 — behind the GdbEmu adapter
// interface):
//   emuOpenNative{elf, pid?|exe?|target?|path?, args?}
//               opens a REAL process via Win32DebuggerBackend (native
//               x86-64 debug API); `elf` is just the session key. All
//               other emu* verbs then operate on the live process.
//   emuOpen    {elf, func?|addr?|entry?, args?, rawBase?, arch?,
//               trace?, traceCap?}
//   emuStep    {elf, n?}          step n insns (default 1)
//   emuStepOver{elf}              step over a call (rv32 only today)
//   emuStepOut {elf}              step out of the current call frame
//                                 (link-register heuristic: rv32/rv64/
//                                 aarch64; x86-64 -> rc -4 unsupported)
//   emuRun     {elf, maxSteps?}   run to halt/fault/syscall/unsupported
//   emuRegs    {elf}              architectural register dump
//   emuRegWrite{elf, reg, value|data}   write a register by regDesc name
//   emuSetPc   {elf, addr}        set pc directly (like a GDB `c *addr`)
//   emuMemRead {elf, addr, len?}  -> {addr, len, data: hex}
//   emuMemWrite{elf, addr, data|value+size}
//   emuWatch   {elf, addr, size?, kind?}  rv32-only data watchpoint
//   emuUnwatch {elf}              clear all watchpoints + hit history
//   emuBreak   {elf, addr}        add a pc-match breakpoint
//   emuUnbreak {elf, addr?}       remove one breakpoint (all if addr
//                                 omitted)
//   emuBreaks  {elf}              list the session's breakpoints
//   emuRewind  {elf, steps?}      reverse-execute n traced steps
//   emuRewindTo{elf, pc|addr}     rewind to just before pc last ran
//   emuDisasm {elf, addr, count?}   decode `count` (default 64, max
//                                 4096) instructions starting at addr
//                                 through the session's arch backend;
//                                 bytes come from readMem so it works on
//                                 image emus AND native sessions. Result:
//                                 {arch, addr, pc, count, insns:[{addr,
//                                 bytes, text, len?}]}; undecodable bytes
//                                 yield {addr, bad:true, text:".byte ..."}
//                                 rows and the sweep resyncs by
//                                 minInsnBytes; an unmapped fetch stops
//                                 the sweep early (count < requested).
//   emuThreads {elf}              -> {threads:[{tid,pc,sp,stopped,
//                                 current}]} — win32 native sessions
//                                 only (the emu backend reports its
//                                 honest single-threaded count=1)
//   emuStack   {elf, tid?, maxFrames?}
//                                 -> {frames:[{pc,sp,fp,module,function,
//                                 offset}]} — win32 native sessions
//                                 only (StackWalk64 unwind)
//   emuReset   {elf, entry?, args?, trace?, traceCap?}
//   emuClose   {elf}
// Results carry {stop, rc, pc, steps[, ret, error]}; stop codes match
// the engines' step() convention (1 halt, -1 fault, -2 budget,
// -3 syscall/exception, -4 unsupported, -5 watchpoint hit, -6
// breakpoint hit).
//
// Transport rules: stdout carries ONLY protocol frames — every pipeline
// diagnostic (the language hint, progress, warnings) is captured per call
// and forwarded to stderr, where the extension logs it as "daemon stderr".
// Malformed lines, unknown methods, and missing parameters produce error
// frames; the daemon never dies on a bad request.
//
// Session model: the extension sends `params.elf` on every call (it may
// switch between workspace binaries), so sessions are keyed by elf path.
// Each ElfSession owns a CliSessionCache: the ELF load + discovery +
// DWARF/project prefix is built once and reused (builtCache retains
// per-function IR), exactly like the --mcp in-process path. rename/setType
// record session edits (--rename/--type equivalents) that replay on every
// subsequent call for that elf — the context key invalidates and rebuilds
// automatically, mirroring repeated CLI flags. When params.dbFile (or a
// remembered one) names a .reproj database the same edit is also persisted
// through ReprojDb, like --db-rename/--db-type.
//
// JSON: a small self-contained parser/serializer (same subset as mcp.cpp —
// null, bool, number, string with escapes, array, object). No external
// dependencies; numbers keep their literal text so large ids round-trip.

#include "cli_internal.hpp"

#include "dc/collab.hpp"        // Operation (op-log recording)
#include "dc/db.hpp"            // ReprojDb (rename/setType persistence)
#include "dc/debugger.hpp"      // IDebuggerBackend/EmuDebuggerBackend
#include "dc/arch_backend.hpp"  // IArchBackend decode/formatDecoded
#include "dc/rpcproto.hpp"      // Json/JsonParser/jsonDump + frame builder

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <set>
#include <stdexcept>
#include <type_traits>

namespace dc {
namespace clidetail {
namespace {

// The JSON value type, parser/serializer, request param helpers and the
// per-line frame builder live in dc/rpcproto (include/dc/rpcproto.hpp,
// src/rpcproto.cpp) so libdc consumers — including the dc_fuzz harness —
// can exercise the wire format without linking the CLI. This file keeps
// only the method implementations (ElfSession + RpcServer::call).

// ---------------------------------------------------------------------------
// emu* sessions: live emulation control over RPC
// ---------------------------------------------------------------------------
//
// One emu session per elf (ElfSession::emu; emuOpen replaces any live
// session). The session is a dc::IDebuggerBackend — concretely a
// dc::EmuDebuggerBackend (include/dc/debugger.hpp,
// src/debugger_backend.cpp) wrapping the same GdbEmu adapters the
// --gdb RSP stub and --image --emulate drive. All debugger state the
// engines do not own (pc-match breakpoints, last hit, open-time
// entry/args/symbols) lives in the backend; this file keeps only the
// JSON <-> backend translation.
//
//   emuOpen    {elf, func?|addr?|entry?, args?, rawBase?, arch?,
//               trace?, traceCap?}
//   emuStep    {elf, n?}             step up to n insns (default 1)
//   emuStepOver{elf}                 step over a call — real
//                                    call-step-over on rv32 only;
//                                    rc -4 unsupported elsewhere
//   emuStepOut {elf}                 step out to the caller — link-
//                                    register (ra/x30) heuristic on
//                                    rv32/rv64/aarch64; rc -4 on
//                                    x86-64 (no link register)
//   emuRun     {elf, maxSteps?}      run until halt/fault/syscall/
//                                    unsupported or the step cap
//   emuRegs    {elf}                 architectural register dump
//   emuRegWrite{elf, reg, value|data} write a register (regDesc name;
//                                    "pc" routes to setPc on every arch)
//   emuSetPc   {elf, addr}           set pc directly
//   emuMemRead {elf, addr, len?}     -> {addr, len, data: hex}
//   emuMemWrite{elf, addr, data|value+size}
//   emuWatch   {elf, addr, size?, kind?}  rv32-only data watchpoint
//                                    (kind: write|read|readwrite)
//   emuUnwatch {elf}                 clear watchpoints + hit history
//   emuBreak   {elf, addr}        add a pc-match breakpoint
//   emuUnbreak {elf, addr?}       remove one (all when addr omitted)
//   emuBreaks  {elf}              list breakpoints
//   emuRewind  {elf, steps?}         reverse-execute n traced steps
//   emuRewindTo{elf, pc|addr}        rewind to just before pc last ran
//   emuDisasm  {elf, addr, count?}   address-scoped linear disassembly
//                                    (see the schema note above)
//   emuReset   {elf, entry?, args?, trace?, traceCap?}
//   emuClose   {elf}
//
// Stop codes mirror the engines' step() convention, reported as `rc`
// plus a `stop` string: 0 running, 1 halt (link/return sentinel),
// -1 fault (fetch/decode/memory), -2 step budget, -3 syscall/exception/
// system insn, -4 unsupported IR/intrinsic, -5 watchpoint hit (rv32
// only — the image emus expose no memory-access hooks), -6 breakpoint
// hit. A -5 result also carries a `watch` object {addr, watch, pc,
// size, value, write} describing the last WatchHit; a -6 result
// carries a `bp` object {addr, pc, steps} naming the matched
// breakpoint.
//
// Breakpoints are server-side pc-match checks inside the backend's
// step loop (IDebuggerBackend::stepN/run): emuStep, emuRun, and any
// step-loop all funnel through them, so breakpoints are honored on
// every forward-run path — emuRun included. A hit stops BEFORE the
// instruction at the breakpoint executes (pc-match on arrival). They
// are cleared by emuReset and die with the session (emuClose /
// emuOpen-replace); they do not fire during rewind.
//
// Reverse execution: every engine keeps a rewind-capable trace, so
// emuOpen/emuReset automatically start a WritesOnly trace (capacity
// params.traceCap records, default 4096) unless params.trace == false
// or traceCap == 0, via IDebuggerBackend::enableReverse. emuRewind
// {steps} calls rewind(n); emuRewindTo{pc|addr} calls rewindTo(pc)
// (all four engines implement it). History is bounded by the ring:
// rewinding further back than the retained records fails with an
// RpcError. Caveats (same as the GDB server): host-side register/pc
// writes and emuMemWrite pokes are not trace records, so rewinding
// across them restores traced state only. Per-arch limits (see the
// interp headers): Arm64Emu models no SIMD above 64 bits and treats
// exclusive/CAS ops as single-hart NOPs; X64Emu leaves `ret imm16`
// imprecise, does not model segmentation, and reads unmodeled state
// (x87 stack, mxcsr, segment regs) as 0; the RV32 Emulator refuses
// debugger writes to non-SHF_WRITE regions while emulated stores stay
// permissive. All engines share a cumulative 10M-step lifetime budget
// per reset (emuReset clears it).
//
// Image loading moved into EmuDebuggerBackend::open
// (src/debugger_backend.cpp): BinaryImage supplies the arch +
// materialized segments for Arm64Emu/X64Emu/Rv64Emu (plus a private
// stack); RV32 reloads through ElfFile because dc::Emulator consumes
// ElfFile, not flat segments.

// ---------------------------------------------------------------------------
// Per-elf session: cached pipeline context + accumulated session edits
// ---------------------------------------------------------------------------

struct ElfSession {
    CliSessionCache cache;
    // Live emulation session (emuOpen..emuClose); nullptr when closed.
    // Concretely an EmuDebuggerBackend — see IDebuggerBackend.
    std::unique_ptr<IDebuggerBackend> emu;
    // Session-scoped rename/type edits, replayed as --rename/--type on
    // every subsequent call for this elf (same semantics as repeated CLI
    // flags; the context key invalidates the cache automatically).
    std::vector<std::pair<std::string, std::string>> renames;
    std::vector<std::pair<std::string, std::string>> types;
    // .reproj database for rename/setType persistence (params.dbFile or a
    // remembered earlier value).
    std::string dbFile;
    // Session-scoped --load project file (loadProject method), replayed
    // like --rename/--type on every subsequent call for this elf. Empty
    // means no project overlay.
    std::string loadPath;
};

std::string emuHex64(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%016llx",
                  static_cast<unsigned long long>(v));
    return buf;
}

// even-length hex string -> bytes; false on odd length/non-hex.
bool emuHexDecode(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 2 != 0) return false;
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// params.args -> full-width argument values (hex/dec via parseAddress).
// The RV32 adapter truncates to u32 itself; the 64-bit engines take the
// full values per AAPCS64/SysV.
std::vector<uint64_t> emuArgsParam(const Json& params) {
    std::vector<uint64_t> out;
    const Json* a = rpcParam(params, "args");
    if (!a || a->type != Json::Type::Arr) return out;
    for (const Json& v : a->arr) {
        const std::string t = rpcJsonScalar(v);
        Addr x = 0;
        if (!parseAddress(t, x))
            throw RpcError("emu args: bad value '" + t + "'");
        out.push_back(x);
    }
    return out;
}

// func name -> entry (exact, then unique substring — the
// resolveFuncTarget rule); addr/entry numeric params override nothing:
// func wins when present, else addr, else entry, else `fallback`.
Addr emuResolveEntry(const IDebuggerBackend& dbg, const Json& params,
                     Addr fallback) {
    const std::string func = rpcParamString(params, "func");
    if (!func.empty()) {
        const std::pair<std::string, Addr>* exact = nullptr;
        const std::pair<std::string, Addr>* substr = nullptr;
        size_t substrCount = 0;
        for (const auto& sym : dbg.symbols()) {
            if (sym.first == func) {
                exact = &sym;
                break;
            }
            if (sym.first.find(func) != std::string::npos) {
                ++substrCount;
                substr = &sym;
            }
        }
        if (exact) return exact->second;
        if (substrCount == 1) return substr->second;
        throw RpcError("emuOpen: no symbol matches '" + func + "'");
    }
    const std::string num =
        !rpcParamString(params, "addr").empty()
            ? rpcParamString(params, "addr")
            : rpcParamString(params, "entry");
    if (!num.empty()) {
        Addr a = 0;
        if (!parseAddress(num, a))
            throw RpcError("emuOpen: bad address '" + num + "'");
        return a;
    }
    return fallback;
}

// Defined below with the other emu* helpers; needed here because
// emuFinishOpen/emuReset start the rewind trace right after reset().
uint64_t emuUintParam(const Json& params, const char* key,
                      uint64_t fallback);

// Starts the rewind-capable execution trace after a reset (reset()
// discards any active trace on every engine, so this must run AFTER
// reset()). All four engines report reverse execution; the 64-bit
// engines map WritesOnly to their always-on delta undo trace.
// params.trace == false or params.traceCap == 0 disables recording;
// traceCap otherwise sizes the ring (default 4096 records — the same
// default the engines' own startTrace uses).
void emuStartTrace(IDebuggerBackend& dbg, const Json& params) {
    if (!dbg.supportsReverse() || dbg.tracing()) return;
    const Json* t = rpcParam(params, "trace");
    if (t && t->type == Json::Type::Bool && !t->boolean) return;
    const uint64_t cap = emuUintParam(params, "traceCap", 4096);
    dbg.enableReverse(cap);
}

// Common emuOpen tail: resolve entry, prime args via reset(), install
// the session, and build the {ok, arch, entry, pc, regions} response.
Json emuFinishOpen(ElfSession& sess, const std::string& elf,
                   const Json& params,
                   std::unique_ptr<IDebuggerBackend> dbg,
                   const EmuImageInfo& info) {
    const Addr entry = emuResolveEntry(*dbg, params, info.entry);
    const std::vector<uint64_t> args = emuArgsParam(params);
    dbg->reset(entry, args);
    emuStartTrace(*dbg, params);  // after reset: reset clears the trace

    Json r = Json::objectV();
    r.set("ok", Json::booleanV(true));
    r.set("session", Json::stringV(elf));
    r.set("arch", Json::stringV(dbg->archName()));
    r.set("entry", Json::stringV(emuHex64(entry)));
    r.set("pc", Json::stringV(emuHex64(dbg->pc())));
    r.set("halted", Json::booleanV(false));
    Json regs = Json::arrayV();
    for (size_t i = 0; i < dbg->regionCount(); ++i) {
        Json reg = Json::objectV();
        reg.set("base", Json::stringV(emuHex64(dbg->regionBase(i))));
        reg.set("size",
                Json::numberV(static_cast<double>(
                    dbg->regionSize(i))));
        regs.arr.push_back(std::move(reg));
    }
    r.set("regions", std::move(regs));
    sess.emu = std::move(dbg);
    return r;
}

// emuOpen {elf, func?|addr?|entry?, args?, rawBase?, arch?}: parses the
// transport params into EmuOpenParams, lets EmuDebuggerBackend::open
// pick the execution engine for the image's arch (rv32 ELF/raw, rv64,
// aarch64, x86-64), resolves the entry, primes args, and stores the
// backend on the elf's ElfSession.
Json emuOpenMethod(ElfSession& sess, const std::string& elf,
                   const Json& params, std::optional<Addr> spawnRaw) {
    sess.emu.reset();  // one emu session per elf; emuOpen replaces it

    std::optional<Addr> rawBase = spawnRaw;
    if (const Json* v = rpcParam(params, "rawBase")) {
        const std::string t = rpcJsonScalar(*v);
        Addr a = 0;
        if (!parseAddress(t, a))
            throw RpcError("emuOpen: bad rawBase '" + t + "'");
        rawBase = a;
    }
    std::optional<ArchId> archHint;
    const std::string archName = rpcParamString(params, "arch");
    if (!archName.empty()) {
        ArchId h = ArchId::RV32;
        if (!parseArchHint(archName, h))
            throw RpcError("emuOpen: unknown arch '" + archName + "'");
        archHint = h;
    }

    EmuOpenParams openParams;
    openParams.rawBase = rawBase;
    openParams.archHint = archHint;
    EmuImageInfo info;
    auto opened = EmuDebuggerBackend::open(elf, openParams, info);
    if (!opened) throw RpcError("emuOpen: " + opened.error);
    return emuFinishOpen(sess, elf, params, std::move(opened.value), info);
}

// emuOpenNative {elf, pid?|exe?|target?|path?, args?, backend?}:
// opens a REAL process through a native debugger backend and stores
// it in the same per-elf emu slot, so every emu* verb
// (emuStep/emuRun/emuRegs/emuMemRead/emuBreak/...) works on the live
// process unchanged. `elf` is only the session key — any label works
// (e.g. "dbg-notepad"); it is NOT loaded as an image.
//   pid (number)            -> attach
//   exe|target|path (str)   -> launch
//   args (string array)     -> extra command-line arguments (launch)
//   backend (string)        -> "win32" | "ptrace" | "auto" (default)
// Backends: Win32DebuggerBackend (src/win32_debugger.cpp — native
// Win32 Debug API, guests x86-64/WOW64-x86/ARM64) and
// PtraceDebuggerBackend (src/ptrace_debugger.cpp — Linux ptrace,
// same-arch ELF64 guests: x86-64 or aarch64). "auto" picks win32 on
// _WIN32 builds and ptrace on Linux; an explicit backend that the
// platform cannot provide fails with a clear error from open().
// Honest limits (guest arch auto-detected): no reverse on either
// native backend; win32 aarch64 guests lack watchpoints; ptrace
// aarch64 guests lack watchpoints too (no user debug registers via
// ptrace) and ELF32/cross-arch guests are refused at open; run()
// cannot count instructions (maxSteps unenforceable); ptrace traces
// a single thread (no clone following) while win32 freezes all
// threads at each debug event.
Json emuOpenNativeMethod(ElfSession& sess, const std::string& elf,
                         const Json& params) {
    sess.emu.reset();  // one emu session per elf; open replaces it
    const std::string backendName = rpcParamString(params, "backend");
    if (!backendName.empty() && backendName != "auto" &&
        backendName != "win32" && backendName != "ptrace") {
        throw RpcError("emuOpenNative: backend must be "
                       "auto|win32|ptrace");
    }
    // "auto" (or absent): the platform-native backend.
#if defined(_WIN32)
    const bool usePtrace = backendName == "ptrace";
#elif defined(__linux__)
    const bool usePtrace = backendName != "win32";
#else
    const bool usePtrace = backendName == "ptrace";
#endif
    if (usePtrace) {
        PtraceOpenParams pp;
        const Json* pidJ = rpcParam(params, "pid");
        if (pidJ) {
            const std::string t = rpcJsonScalar(*pidJ);
            Addr p = 0;
            if (!parseAddress(t, p) || p == 0 || p > 0xffffffffull) {
                throw RpcError("emuOpenNative: bad pid '" + t + "'");
            }
            pp.pid = static_cast<uint32_t>(p);
        }
        for (const char* key : {"exe", "target", "path"}) {
            const std::string t = rpcParamString(params, key);
            if (!t.empty()) {
                pp.exePath = t;
                break;
            }
        }
        const Json* argsJ = rpcParam(params, "args");
        if (argsJ && argsJ->type == Json::Type::Arr) {
            for (const Json& v : argsJ->arr)
                pp.cmdArgs.push_back(rpcJsonScalar(v));
        }
        PtraceImageInfo pinfo;
        auto opened = PtraceDebuggerBackend::open(pp, pinfo);
        if (!opened)
            throw RpcError("emuOpenNative(ptrace): " + opened.error);
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("session", Json::stringV(elf));
        r.set("backend", Json::stringV(opened.value->name()));
        r.set("arch", Json::stringV(opened.value->archName()));
        r.set("pid", Json::numberV(static_cast<double>(pinfo.pid)));
        r.set("exe", Json::stringV(pinfo.exePath));
        r.set("imageBase", Json::stringV(emuHex64(pinfo.imageBase)));
        r.set("entry", Json::stringV(emuHex64(pinfo.entry)));
        r.set("pc", Json::stringV(emuHex64(opened.value->pc())));
        r.set("halted", Json::booleanV(false));
        const std::string note =
            static_cast<PtraceDebuggerBackend*>(opened.value.get())
                ->symbolNote();
        if (!note.empty()) r.set("note", Json::stringV(note));
        sess.emu = std::move(opened.value);
        return r;
    }
    Win32OpenParams wp;
    const Json* pidJ = rpcParam(params, "pid");
    if (pidJ) {
        const std::string t = rpcJsonScalar(*pidJ);
        Addr p = 0;
        if (!parseAddress(t, p) || p == 0 || p > 0xffffffffull) {
            throw RpcError("emuOpenNative: bad pid '" + t + "'");
        }
        wp.pid = static_cast<uint32_t>(p);
    }
    for (const char* key : {"exe", "target", "path"}) {
        const std::string t = rpcParamString(params, key);
        if (!t.empty()) {
            wp.exePath = t;
            break;
        }
    }
    const Json* argsJ = rpcParam(params, "args");
    if (argsJ && argsJ->type == Json::Type::Arr) {
        for (const Json& v : argsJ->arr)
            wp.cmdArgs.push_back(rpcJsonScalar(v));
    }
    Win32ImageInfo info;
    auto opened = Win32DebuggerBackend::open(wp, info);
    if (!opened) throw RpcError("emuOpenNative: " + opened.error);

    Json r = Json::objectV();
    r.set("ok", Json::booleanV(true));
    r.set("session", Json::stringV(elf));
    r.set("backend", Json::stringV(opened.value->name()));
    r.set("arch", Json::stringV(opened.value->archName()));
    r.set("pid", Json::numberV(static_cast<double>(info.pid)));
    r.set("exe", Json::stringV(info.exePath));
    r.set("imageBase", Json::stringV(emuHex64(info.imageBase)));
    r.set("entry", Json::stringV(emuHex64(info.entry)));
    r.set("pc", Json::stringV(emuHex64(opened.value->pc())));
    r.set("halted", Json::booleanV(false));
    sess.emu = std::move(opened.value);
    return r;
}

const char* emuStopName(int rc) {
    switch (rc) {
        case 0: return "running";
        case 1: return "halt";
        case -1: return "fault";
        case -2: return "budget";
        case -3: return "syscall";
        case -4: return "unsupported";
        case -5: return "watchpoint";
        case -6: return "breakpoint";
        default: return "error";
    }
}

// Shared {stop, rc, pc, steps[, ret, error]} result for emuStep/emuRun.
Json emuStatusJson(IDebuggerBackend& s, int rc) {
    Json r = Json::objectV();
    r.set("stop", Json::stringV(emuStopName(rc)));
    r.set("rc", Json::numberV(static_cast<double>(rc)));
    r.set("pc", Json::stringV(emuHex64(s.pc())));
    r.set("steps", Json::numberV(static_cast<double>(s.steps())));
    r.set("halted", Json::booleanV(rc == 1));
    if (rc == 1) {
        // Architectural return register per engine (a0/x0/rax; RV64
        // shares the RISC-V a0 convention with RV32).
        const char* rn = (s.archName() == "rv32" || s.archName() == "rv64")
                             ? "a0"
                             : s.archName() == "aarch64" ? "x0"
                             : s.archName() == "x86-32" ? "eax" : "rax";
        const auto& descs = s.regDesc();
        for (size_t i = 0; i < descs.size(); ++i) {
            if (std::strcmp(descs[i].name, rn) == 0) {
                // Same width rule as emuRegs: architectural digits.
                const uint64_t v = s.regValue(static_cast<int>(i));
                char buf[32];
                std::snprintf(buf, sizeof(buf), "0x%0*llx",
                              static_cast<int>(descs[i].bits / 4),
                              static_cast<unsigned long long>(v));
                r.set("ret", Json::stringV(buf));
                break;
            }
        }
    }
    if (rc == -5) {
        // Watchpoint stop (rv32 only): report the newest WatchHit.
        const auto& hits = s.watchHits();
        if (!hits.empty()) {
            const WatchHit& h = hits.back();
            Json w = Json::objectV();
            w.set("addr", Json::stringV(emuHex64(h.addr)));
            w.set("watch", Json::stringV(emuHex64(h.watchAddr)));
            w.set("pc", Json::stringV(emuHex64(h.pc)));
            w.set("size", Json::numberV(static_cast<double>(h.size)));
            w.set("value", Json::stringV(emuHex64(h.value)));
            w.set("write", Json::booleanV(h.write));
            r.set("watch", std::move(w));
        }
    }
    if (rc == -6) {
        // pc-match breakpoint stop: report the matched address plus the
        // pc/steps at the stop (pc == addr — the insn there has not run).
        Json b = Json::objectV();
        b.set("addr", Json::stringV(emuHex64(s.lastBreakpointHit())));
        b.set("pc", Json::stringV(emuHex64(s.pc())));
        b.set("steps",
              Json::numberV(static_cast<double>(s.steps())));
        r.set("bp", std::move(b));
    }
    if (rc != 0) {
        const std::string err = s.lastError();
        if (!err.empty()) r.set("error", Json::stringV(err));
    }
    return r;
}

IDebuggerBackend& emuBackendFor(ElfSession& sess) {
    if (!sess.emu)
        throw RpcError("no emulation session for this elf "
                       "(call emuOpen first)");
    return *sess.emu;
}

uint64_t emuUintParam(const Json& params, const char* key,
                      uint64_t fallback) {
    // Same as rpcOptScalar (defined below): scalar param -> text, ""
    // when absent.
    const Json* pv = rpcParam(params, key);
    if (!pv) return fallback;
    const std::string t = rpcJsonScalar(*pv);
    if (t.empty()) return fallback;
    Addr val = 0;
    if (!parseAddress(t, val))
        throw RpcError(std::string("bad ") + key + " '" + t + "'");
    return static_cast<uint64_t>(val);
}

Json emuMethod(const std::string& method, ElfSession& sess,
               const std::string& elf, const Json& params,
               std::optional<Addr> rawBase) {
    if (method == "emuOpen") {
        return emuOpenMethod(sess, elf, params, rawBase);
    }
    if (method == "emuOpenNative") {
        return emuOpenNativeMethod(sess, elf, params);
    }
    IDebuggerBackend& s = emuBackendFor(sess);
    if (method == "emuClose") {
        sess.emu.reset();
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("closed", Json::booleanV(true));
        return r;
    }
    if (method == "emuStep") {
        uint64_t n = emuUintParam(params, "n", 1);
        if (n == 0) throw RpcError("emuStep: n must be >= 1");
        if (n > 10000000) n = 10000000;  // one-call sanity cap
        const DebugRunResult r = s.stepN(n);
        return emuStatusJson(s, r.rc);
    }
    if (method == "emuStepOver" || method == "emuStepOut") {
        // Same {stop, rc, pc, steps[, ret, error]} shape as emuStep.
        // stepOver is real call-step-over on rv32 only; stepOut uses
        // the link-register heuristic (rv32/rv64/aarch64) and reports
        // rc -4 unsupported on x86-64 — see IDebuggerBackend.
        const DebugRunResult r =
            method == "emuStepOver" ? s.stepOver() : s.stepOut();
        return emuStatusJson(s, r.rc);
    }
    if (method == "emuRun") {
        // Absolute cap on cumulative steps since reset (the engines also
        // enforce their own 10M budget inside step()).
        const uint64_t cap = emuUintParam(params, "maxSteps", 10000000);
        const DebugRunResult r = s.run(cap);
        return emuStatusJson(s, r.rc);
    }
    if (method == "emuRegs") {
        Json r = Json::objectV();
        r.set("arch", Json::stringV(s.archName()));
        r.set("pc", Json::stringV(emuHex64(s.pc())));
        r.set("steps", Json::numberV(static_cast<double>(s.steps())));
        const auto& descs = s.regDesc();
        Json regs = Json::objectV();
        for (size_t i = 0; i < descs.size(); ++i) {
            const uint32_t nbytes = descs[i].bits / 8;
            if (nbytes == 0 || nbytes > 16) continue;
            std::vector<uint8_t> b(nbytes);
            if (!s.regRead(static_cast<int>(i), b.data(), nbytes))
                continue;
            if (descs[i].bits <= 64) {
                uint64_t v = 0;
                for (uint32_t j = 0; j < nbytes && j < 8; ++j)
                    v |= static_cast<uint64_t>(b[j]) << (8 * j);
                char buf[32];
                std::snprintf(buf, sizeof(buf), "0x%0*llx",
                              static_cast<int>(descs[i].bits / 4),
                              static_cast<unsigned long long>(v));
                regs.set(descs[i].name, Json::stringV(buf));
            } else {
                // >64-bit regs (xmm/st): array of little-endian u64 words.
                Json words = Json::arrayV();
                for (uint32_t off = 0; off < nbytes; off += 8) {
                    uint64_t v = 0;
                    const uint32_t w =
                        std::min<uint32_t>(8, nbytes - off);
                    for (uint32_t j = 0; j < w; ++j)
                        v |= static_cast<uint64_t>(b[off + j])
                             << (8 * j);
                    words.arr.push_back(
                        Json::stringV(emuHex64(v)));
                }
                regs.set(descs[i].name, std::move(words));
            }
        }
        r.set("regs", std::move(regs));
        return r;
    }
    if (method == "emuMemRead") {
        const std::string addrTxt = rpcParamString(params, "addr");
        if (addrTxt.empty())
            throw RpcError("emuMemRead requires params.addr");
        Addr addr = 0;
        if (!parseAddress(addrTxt, addr))
            throw RpcError("emuMemRead: bad addr '" + addrTxt + "'");
        const uint64_t len = emuUintParam(params, "len", 64);
        if (len == 0 || len > (1ull << 20))
            throw RpcError("emuMemRead: len must be 1..1048576");
        std::string hex;
        hex.reserve(static_cast<size_t>(len) * 2);
        static const char* kDigits = "0123456789abcdef";
        for (uint64_t off = 0; off < len;) {
            const uint32_t n =
                static_cast<uint32_t>(std::min<uint64_t>(8, len - off));
            uint64_t v = 0;
            if (!s.readMem(addr + off, n, v)) {
                throw RpcError("emuMemRead: unmapped read at " +
                               emuHex64(addr + off));
            }
            for (uint32_t i = 0; i < n; ++i) {
                const uint32_t byte =
                    static_cast<uint32_t>((v >> (8 * i)) & 0xff);
                hex.push_back(kDigits[(byte >> 4) & 0xf]);
                hex.push_back(kDigits[byte & 0xf]);
            }
            off += n;
        }
        Json r = Json::objectV();
        r.set("addr", Json::stringV(emuHex64(addr)));
        r.set("len", Json::numberV(static_cast<double>(len)));
        r.set("data", Json::stringV(std::move(hex)));
        return r;
    }
    if (method == "emuMemWrite") {
        const std::string addrTxt = rpcParamString(params, "addr");
        if (addrTxt.empty())
            throw RpcError("emuMemWrite requires params.addr");
        Addr addr = 0;
        if (!parseAddress(addrTxt, addr))
            throw RpcError("emuMemWrite: bad addr '" + addrTxt + "'");
        std::vector<uint8_t> bytes;
        const Json* data = rpcParam(params, "data");
        if (data && data->type == Json::Type::Str) {
            if (!emuHexDecode(data->str, bytes))
                throw RpcError("emuMemWrite: data must be even-length hex");
        } else {
            // {value, size?}: scalar value written little-endian.
            const Json* vv = rpcParam(params, "value");
            if (!vv)
                throw RpcError(
                    "emuMemWrite requires params.data (hex) or params.value");
            const std::string t = rpcJsonScalar(*vv);
            Addr v = 0;
            if (!parseAddress(t, v))
                throw RpcError("emuMemWrite: bad value '" + t + "'");
            const uint64_t size = emuUintParam(params, "size", 8);
            if (size == 0 || size > 8)
                throw RpcError("emuMemWrite: size must be 1..8");
            for (uint64_t i = 0; i < size; ++i)
                bytes.push_back(static_cast<uint8_t>(v >> (8 * i)));
        }
        if (bytes.empty() || bytes.size() > (1ull << 20))
            throw RpcError("emuMemWrite: payload must be 1..1048576 bytes");
        // Commit in <=8-byte chunks (GdbEmu::writeMem granularity); a
        // mid-write failure leaves earlier chunks committed — reported.
        size_t off = 0;
        for (; off < bytes.size();) {
            const uint32_t n =
                static_cast<uint32_t>(std::min<size_t>(8, bytes.size() - off));
            uint64_t v = 0;
            for (uint32_t i = 0; i < n; ++i)
                v |= static_cast<uint64_t>(bytes[off + i]) << (8 * i);
            if (!s.writeMem(addr + off, n, v)) {
                throw RpcError("emuMemWrite: write failed at " +
                               emuHex64(addr + off) + " after " +
                               std::to_string(off) + " bytes");
            }
            off += n;
        }
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("written", Json::numberV(static_cast<double>(bytes.size())));
        return r;
    }
    if (method == "emuReset") {
        const Addr entry =
            emuResolveEntry(s, params, s.entry());
        // params.args present -> new priming args; absent -> reuse the
        // open-time args (an explicit "args": [] still clears them).
        const std::vector<uint64_t> args =
            rpcParam(params, "args") ? emuArgsParam(params) : s.args();
        // reset() stores entry/args, clears the rewind trace AND the
        // breakpoint set (unlike gdb, which keeps them; documented).
        s.reset(entry, args);
        emuStartTrace(s, params);  // after reset: reset clears the trace
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("entry", Json::stringV(emuHex64(entry)));
        r.set("pc", Json::stringV(emuHex64(s.pc())));
        return r;
    }
    if (method == "emuRegWrite") {
        const std::string reg = rpcParamString(params, "reg");
        if (reg.empty())
            throw RpcError("emuRegWrite requires params.reg");
        const auto& descs = s.regDesc();
        int idx = -1;
        for (size_t i = 0; i < descs.size(); ++i) {
            if (std::strcmp(descs[i].name, reg.c_str()) == 0) {
                idx = static_cast<int>(i);
                break;
            }
        }
        if (idx < 0) {
            throw RpcError("emuRegWrite: unknown register '" + reg +
                           "' (names are the emuRegs keys)");
        }
        const uint32_t regBytes = descs[idx].bits / 8;
        if (regBytes == 0 || regBytes > 16) {
            throw RpcError("emuRegWrite: register '" + reg +
                           "' has unsupported width");
        }
        // Full-width little-endian image of the new value; the adapter
        // zeroes bytes beyond nbytes, so a scalar write clears the
        // register's upper bits (standard debugger set-reg semantics).
        std::vector<uint8_t> bytes(regBytes, 0);
        const Json* data = rpcParam(params, "data");
        if (data && data->type == Json::Type::Str) {
            std::vector<uint8_t> raw;
            if (!emuHexDecode(data->str, raw))
                throw RpcError(
                    "emuRegWrite: data must be even-length hex");
            if (raw.size() > regBytes) {
                throw RpcError("emuRegWrite: data is " +
                               std::to_string(raw.size()) +
                               " bytes but '" + reg + "' is " +
                               std::to_string(regBytes) + " bytes");
            }
            std::copy(raw.begin(), raw.end(), bytes.begin());
        } else {
            const Json* vv = rpcParam(params, "value");
            if (!vv) {
                throw RpcError(
                    "emuRegWrite requires params.value or params.data");
            }
            const std::string t = rpcJsonScalar(*vv);
            Addr v = 0;
            if (!parseAddress(t, v))
                throw RpcError("emuRegWrite: bad value '" + t + "'");
            const uint64_t n =
                std::min<uint64_t>(regBytes, 8);
            for (uint64_t i = 0; i < n; ++i)
                bytes[i] = static_cast<uint8_t>(v >> (8 * i));
        }
        if (!s.regWrite(idx, bytes.data(), bytes.size())) {
            throw RpcError("emuRegWrite: write refused for '" + reg +
                           "'");
        }
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("reg", Json::stringV(reg));
        // Echo the architectural value back in emuRegs formatting.
        const uint64_t v = s.regValue(idx);
        char buf[32];
        std::snprintf(buf, sizeof(buf), "0x%0*llx",
                      static_cast<int>(descs[idx].bits / 4),
                      static_cast<unsigned long long>(v));
        r.set("value", Json::stringV(buf));
        return r;
    }
    if (method == "emuSetPc") {
        const std::string t = rpcParamString(params, "addr");
        if (t.empty())
            throw RpcError("emuSetPc requires params.addr");
        Addr a = 0;
        if (!parseAddress(t, a))
            throw RpcError("emuSetPc: bad addr '" + t + "'");
        s.setPc(a);
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("pc", Json::stringV(emuHex64(s.pc())));
        r.set("steps", Json::numberV(static_cast<double>(s.steps())));
        return r;
    }
    if (method == "emuWatch") {
        if (!s.supportsWatchpoints()) {
            throw RpcError("emuWatch: watchpoints are only supported on "
                           "rv32 sessions (arch '" + s.archName() + "')");
        }
        const std::string addrTxt = rpcParamString(params, "addr");
        if (addrTxt.empty())
            throw RpcError("emuWatch requires params.addr");
        Addr addr = 0;
        if (!parseAddress(addrTxt, addr))
            throw RpcError("emuWatch: bad addr '" + addrTxt + "'");
        const uint64_t size = emuUintParam(params, "size", 4);
        if (size == 0 || size > 16) {
            throw RpcError("emuWatch: size must be 1..16");
        }
        const std::string kindTxt = rpcParamString(params, "kind");
        WatchKind kind = WatchKind::Write;
        std::string kindName = "write";
        if (kindTxt == "read") {
            kind = WatchKind::Read;
            kindName = "read";
        } else if (kindTxt == "readwrite" || kindTxt == "access" ||
                   kindTxt == "rw") {
            kind = WatchKind::ReadWrite;
            kindName = "readwrite";
        } else if (!kindTxt.empty() && kindTxt != "write") {
            throw RpcError("emuWatch: kind must be write|read|readwrite");
        }
        if (!s.addWatchpoint(addr, static_cast<uint32_t>(size),
                                   kind)) {
            throw RpcError("emuWatch: engine refused the watchpoint");
        }
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        Json w = Json::objectV();
        w.set("addr", Json::stringV(emuHex64(addr)));
        w.set("size", Json::numberV(static_cast<double>(size)));
        w.set("kind", Json::stringV(kindName));
        r.set("watch", std::move(w));
        return r;
    }
    if (method == "emuUnwatch") {
        s.clearWatchpoints();
        s.clearWatchHits();
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("cleared", Json::booleanV(true));
        return r;
    }
    if (method == "emuBreak" || method == "emuUnbreak" ||
        method == "emuBreaks") {
        // Server-side pc-match breakpoint set (see the block comment
        // above ElfSession::emu). Enforcement lives in the backend's
        // step loop, so the breakpoints apply to emuStep/emuRun alike.
        if (method == "emuBreaks") {
            Json r = Json::objectV();
            Json list = Json::arrayV();
            const auto bps = s.breakpoints();
            for (Addr b : bps)
                list.arr.push_back(Json::stringV(emuHex64(b)));
            r.set("breakpoints", std::move(list));
            r.set("count",
                  Json::numberV(static_cast<double>(bps.size())));
            return r;
        }
        const std::string t = rpcParamString(params, "addr");
        if (method == "emuBreak") {
            if (t.empty())
                throw RpcError("emuBreak requires params.addr");
            Addr a = 0;
            if (!parseAddress(t, a))
                throw RpcError("emuBreak: bad addr '" + t + "'");
            // addBreakpoint can genuinely fail on the native backend
            // (int3 patch needs a writable/executable page); emu
            // pc-match never fails. Report it instead of silently
            // listing an empty set.
            if (!s.addBreakpoint(a)) {
                throw RpcError("emuBreak: could not set breakpoint at " +
                               emuHex64(a));
            }
            Json r = Json::objectV();
            r.set("ok", Json::booleanV(true));
            r.set("addr", Json::stringV(emuHex64(a)));
            Json list = Json::arrayV();
            for (Addr b : s.breakpoints())
                list.arr.push_back(Json::stringV(emuHex64(b)));
            r.set("breakpoints", std::move(list));
            return r;
        }
        // emuUnbreak: addr present -> remove that one; absent -> clear
        // the whole set.
        size_t removed = 0;
        if (t.empty()) {
            removed = s.breakpoints().size();
            s.clearBreakpoints();
        } else {
            Addr a = 0;
            if (!parseAddress(t, a))
                throw RpcError("emuUnbreak: bad addr '" + t + "'");
            removed = s.removeBreakpoint(a) ? 1 : 0;
        }
        Json r = Json::objectV();
        r.set("ok", Json::booleanV(true));
        r.set("removed", Json::numberV(static_cast<double>(removed)));
        Json list = Json::arrayV();
        for (Addr b : s.breakpoints())
            list.arr.push_back(Json::stringV(emuHex64(b)));
        r.set("breakpoints", std::move(list));
        return r;
    }
    if (method == "emuThreads") {
        // Real OS thread list — a Win32DebuggerBackend /
        // PtraceDebuggerBackend extension (threads() is not part of
        // IDebuggerBackend). The emu backend is single-threaded:
        // report the honest count=1. The ptrace backend traces a
        // single thread but reports the real OS thread count via
        // threadCount() and lists only the traced thread.
        Json r = Json::objectV();
        if (auto* p = dynamic_cast<PtraceDebuggerBackend*>(&s)) {
            const auto th = p->threads();
            Json list = Json::arrayV();
            for (const PtraceThreadInfo& t : th) {
                Json o = Json::objectV();
                o.set("tid", Json::numberV(
                               static_cast<double>(t.tid)));
                o.set("pc", Json::stringV(emuHex64(t.pc)));
                o.set("sp", Json::stringV(emuHex64(t.sp)));
                o.set("stopped",
                      Json::booleanV(t.contextOk));
                o.set("current",
                      Json::booleanV(t.isCurrent));
                list.arr.push_back(std::move(o));
            }
            r.set("threads", std::move(list));
            r.set("count",
                  Json::numberV(static_cast<double>(th.size())));
            r.set("osThreads",
                  Json::numberV(static_cast<double>(p->threadCount())));
            r.set("note", Json::stringV(
                "single traced thread; other process threads run "
                "untraced (no ptrace clone following)"));
            return r;
        }
        auto* w = dynamic_cast<Win32DebuggerBackend*>(&s);
        if (w) {
            const auto th = w->threads();
            Json list = Json::arrayV();
            for (const Win32ThreadInfo& t : th) {
                Json o = Json::objectV();
                o.set("tid", Json::numberV(
                               static_cast<double>(t.tid)));
                o.set("pc", Json::stringV(emuHex64(t.pc)));
                o.set("sp", Json::stringV(emuHex64(t.sp)));
                o.set("stopped",
                      Json::booleanV(t.contextOk));
                o.set("current",
                      Json::booleanV(t.isCurrent));
                list.arr.push_back(std::move(o));
            }
            r.set("threads", std::move(list));
            r.set("count",
                  Json::numberV(static_cast<double>(th.size())));
            const std::string note = w->unwindNote();
            if (!note.empty()) r.set("note", Json::stringV(note));
        } else {
            r.set("threads", Json::arrayV());
            r.set("count", Json::numberV(1));
            r.set("note", Json::stringV(
                "single-threaded emulation backend"));
        }
        return r;
    }
    if (method == "emuStack") {
        // Call-stack unwind — native-backend extension only
        // (Win32DebuggerBackend: StackWalk64 over .pdata; 
        // PtraceDebuggerBackend: frame-pointer walk). tid 0 = the
        // thread that produced the pending stop; maxFrames default
        // 64. The ptrace backend traces one thread and ignores tid.
        auto* pw = dynamic_cast<Win32DebuggerBackend*>(&s);
        auto* pp = dynamic_cast<PtraceDebuggerBackend*>(&s);
        if (!pw && !pp) {
            throw RpcError(
                "emuStack: only supported on native sessions "
                "(emuOpenNative win32|ptrace)");
        }
        uint32_t tid = 0;
        const std::string tidTxt = rpcParamString(params, "tid");
        if (!tidTxt.empty()) {
            Addr tv = 0;
            if (!parseAddress(tidTxt, tv) || tv == 0 ||
                tv > 0xffffffffull) {
                throw RpcError("emuStack: bad tid '" + tidTxt + "'");
            }
            tid = static_cast<uint32_t>(tv);
        }
        const uint64_t maxFrames =
            emuUintParam(params, "maxFrames", 64);
        std::vector<PtraceStackFrame> pframes;
        std::vector<Win32StackFrame> wframes;
        size_t nframes = 0;
        std::string note;
        if (pw) {
            wframes = pw->stackTrace(tid,
                                     static_cast<size_t>(maxFrames));
            nframes = wframes.size();
            note = pw->unwindNote();
        } else {
            pframes = pp->stackTrace(tid,
                                     static_cast<size_t>(maxFrames));
            nframes = pframes.size();
            note = pp->unwindNote();
        }
        Json r = Json::objectV();
        Json list = Json::arrayV();
        for (size_t fi = 0; fi < nframes; ++fi) {
            const uint64_t pc =
                pw ? wframes[fi].pc : pframes[fi].pc;
            const uint64_t sp =
                pw ? wframes[fi].sp : pframes[fi].sp;
            const uint64_t fp =
                pw ? wframes[fi].fp : pframes[fi].fp;
            const uint64_t moduleBase =
                pw ? wframes[fi].moduleBase : pframes[fi].moduleBase;
            const std::string& module =
                pw ? wframes[fi].module : pframes[fi].module;
            const std::string& function =
                pw ? wframes[fi].function : pframes[fi].function;
            const uint64_t functionAddr =
                pw ? wframes[fi].functionAddr : pframes[fi].functionAddr;
            const uint64_t offset =
                pw ? wframes[fi].offset : pframes[fi].offset;
            Json o = Json::objectV();
            o.set("pc", Json::stringV(emuHex64(pc)));
            o.set("sp", Json::stringV(emuHex64(sp)));
            o.set("fp", Json::stringV(emuHex64(fp)));
            o.set("moduleBase",
                  Json::stringV(emuHex64(moduleBase)));
            o.set("module", Json::stringV(module));
            o.set("function", Json::stringV(function));
            o.set("functionAddr",
                  Json::stringV(emuHex64(functionAddr)));
            o.set("offset",
                  Json::numberV(static_cast<double>(offset)));
            list.arr.push_back(std::move(o));
        }
        r.set("frames", std::move(list));
        r.set("count",
              Json::numberV(static_cast<double>(nframes)));
        r.set("tid", Json::numberV(static_cast<double>(tid)));
        if (!note.empty()) r.set("note", Json::stringV(note));
        return r;
    }
    if (method == "emuDisasm") {
        // Address-scoped linear disassembly (the `disasm` method is
        // function-scoped and image-only; this decodes raw bytes at any
        // address through the session backend's readMem, so it works on
        // image emus AND native sessions alike). The session arch tag
        // selects the IArchBackend decoder/formatter; "x86-32" native
        // guests have no backend and fail honestly.
        const std::string addrTxt = rpcParamString(params, "addr");
        if (addrTxt.empty())
            throw RpcError("emuDisasm requires params.addr");
        Addr addr = 0;
        if (!parseAddress(addrTxt, addr))
            throw RpcError("emuDisasm: bad addr '" + addrTxt + "'");
        const uint64_t count = emuUintParam(params, "count", 64);
        if (count == 0 || count > 4096)
            throw RpcError("emuDisasm: count must be 1..4096");

        const std::string an = s.archName();
        ArchId archId = ArchId::RV32;
        if (an == "rv32") archId = ArchId::RV32;
        else if (an == "rv64") archId = ArchId::RV64;
        else if (an == "aarch64") archId = ArchId::AARCH64;
        else if (an == "x86-64") archId = ArchId::X64;
        else if (an == "x86-32") archId = ArchId::X86;
        else {
            throw RpcError("emuDisasm: unknown session arch '" + an + "'");
        }
        const IArchBackend* backend = backendFor(archId);
        if (!backend) {
            throw RpcError("emuDisasm: no instruction decoder for arch '" +
                           an + "' (x86-32 native guests unsupported)");
        }
        const uint8_t addrBits = backend->archInfo().addrBits;

        // addr -> name resolver for branch/call target formatting.
        std::unordered_map<Addr, std::string> byAddr;
        for (const auto& sym : s.symbols())
            byAddr.emplace(sym.second, sym.first);
        InsnSymResolver resolver = [&byAddr](Addr a) -> std::string {
            const auto it = byAddr.find(a);
            return it == byAddr.end() ? std::string() : it->second;
        };

        static const char* kDigits = "0123456789abcdef";
        auto hexOf = [](const uint8_t* p, size_t n) {
            std::string h;
            h.reserve(n * 2);
            for (size_t i = 0; i < n; ++i) {
                h.push_back(kDigits[(p[i] >> 4) & 0xf]);
                h.push_back(kDigits[p[i] & 0xf]);
            }
            return h;
        };

        Json insns = Json::arrayV();
        size_t produced = 0;
        Addr pc = addr;
        while (produced < count) {
            // Fetch window: readMem is <=8 bytes/call; grab up to
            // maxInsnBytes, truncating at the first unreadable chunk
            // (region/segment edge or unmapped page).
            std::vector<uint8_t> buf;
            const size_t fetchHint = backend->maxInsnBytes();
            buf.reserve(fetchHint);
            for (size_t off = 0; off < fetchHint; off += 8) {
                const uint32_t n = static_cast<uint32_t>(
                    std::min<size_t>(8, fetchHint - off));
                uint64_t v = 0;
                if (!s.readMem(pc + off, n, v)) break;
                for (uint32_t i = 0; i < n; ++i)
                    buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
            }
            if (buf.empty()) break;  // unmapped: stop the sweep here

            Json ins = Json::objectV();
            ins.set("addr", Json::stringV(emuHex64(pc)));
            auto dec = backend->decode(
                std::span<const uint8_t>(buf.data(), buf.size()), pc);
            if (dec) {
                ins.set("bytes",
                        Json::stringV(hexOf(dec->bytes.data(),
                                            dec->bytes.size())));
                ins.set("text", Json::stringV(
                    backend->formatDecoded(*dec, &resolver)));
                const uint64_t len =
                    dec->insn.length != 0 ? dec->insn.length
                                          : dec->bytes.size();
                ins.set("len",
                        Json::numberV(static_cast<double>(len)));
                pc = maskAddr(pc + len, addrBits);
            } else {
                // Undecodable byte(s): emit a .byte row and resync by
                // minInsnBytes — the same rule the GUI's decodeRange
                // uses, so both surfaces agree on sweep behavior.
                ins.set("bad", Json::booleanV(true));
                ins.set("bytes",
                        Json::stringV(hexOf(buf.data(),
                                            backend->minInsnBytes() <
                                                    buf.size()
                                                ? backend->minInsnBytes()
                                                : buf.size())));
                std::string text = ".byte 0x";
                text += hexOf(buf.data(), 1);
                text += "  ; ";
                text += dec.error;
                ins.set("text", Json::stringV(std::move(text)));
                pc = maskAddr(pc + backend->minInsnBytes(), addrBits);
            }
            insns.arr.push_back(std::move(ins));
            ++produced;
        }

        Json r = Json::objectV();
        r.set("arch", Json::stringV(an));
        r.set("addr", Json::stringV(emuHex64(addr)));
        r.set("pc", Json::stringV(emuHex64(s.pc())));
        r.set("count",
              Json::numberV(static_cast<double>(produced)));
        if (produced < count) {
            // Stopped early: either an unmapped fetch at `pc` or the
            // count cap was not the limiter — report where it stopped.
            r.set("stoppedAt", Json::stringV(emuHex64(pc)));
        }
        r.set("insns", std::move(insns));
        return r;
    }
    if (method == "emuRewind" || method == "emuRewindTo") {
        if (!s.supportsReverse()) {
            throw RpcError(std::string(method) +
                           ": reverse execution not supported on arch '" +
                           s.archName() + "'");
        }
        bool ok = false;
        if (method == "emuRewind") {
            uint64_t n = emuUintParam(params, "steps", 1);
            if (n == 0) throw RpcError("emuRewind: steps must be >= 1");
            if (n > 10000000) n = 10000000;
            ok = s.rewind(n);
            if (!ok) {
                throw RpcError("emuRewind: cannot rewind " +
                               std::to_string(n) +
                               " step(s) — no recorded history (trace "
                               "disabled or the ring already wrapped)");
            }
        } else {
            std::string t = rpcParamString(params, "pc");
            if (t.empty()) t = rpcParamString(params, "addr");
            if (t.empty())
                throw RpcError("emuRewindTo requires params.pc (or addr)");
            Addr pc = 0;
            if (!parseAddress(t, pc))
                throw RpcError("emuRewindTo: bad pc '" + t + "'");
            // GdbEmu::rewindTo(pc) virtual — every adapter forwards to
            // its engine's rewindTo (same contract; see gdbrsp.hpp).
            ok = s.rewindTo(pc);
            if (!ok) {
                throw RpcError("emuRewindTo: no recorded instruction at " +
                               emuHex64(pc) +
                               " (never executed, or history wrapped)");
            }
        }
        return emuStatusJson(s, 0);
    }
    throw RpcError("unknown method '" + method + "'");  // unreachable
}

// streambuf merging nothing — captures one stream's text. Same role as
// pipeline.cpp's CaptureBuf, but kept stream-local here so stdout and
// stderr stay separate (stdout = protocol payload, stderr = diagnostics).
class CaptureBuf : public std::streambuf {
  public:
    int_type overflow(int_type ch) override {
        if (ch != traits_type::eof()) {
            std::lock_guard<std::mutex> lock(mu_);
            text_ += static_cast<char>(ch);
        }
        return ch;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::lock_guard<std::mutex> lock(mu_);
        text_.append(s, static_cast<size_t>(n));
        return n;
    }
    int sync() override { return 0; }
    std::string text() const {
        std::lock_guard<std::mutex> lock(mu_);
        return text_;
    }

  private:
    mutable std::mutex mu_;
    std::string text_;
};

struct CliOut {
    int code = -1;
    std::string out;  // captured stdout — the method payload
    std::string err;  // captured stderr — diagnostics + error detail
};

// Runs one CLI-shaped invocation in-process against the session cache,
// capturing stdout and stderr separately. Diagnostics are forwarded to the
// daemon's real stderr after the call so the extension's "daemon stderr"
// log keeps working; stdout NEVER leaks to the protocol stream.
CliOut invokeCli(ElfSession& sess, const std::vector<std::string>& args) {
    CliOut res;
    std::vector<std::string> storage;
    storage.reserve(args.size() + 1);
    storage.emplace_back("riscv-decomp");
    for (const std::string& a : args) storage.push_back(a);
    std::vector<char*> argv;
    argv.reserve(storage.size());
    for (std::string& s : storage) argv.push_back(s.data());

    CliOptions opt;
    int parseCode = 0;
    if (!parseCliArgs(static_cast<int>(argv.size()), argv.data(), opt,
                      parseCode)) {
        res.code = parseCode;
        return res;
    }
    if (opt.mcpMode || opt.rpcMode) {
        res.code = 2;  // unreachable: rpc builds its own arg vectors
        return res;
    }

    CaptureBuf outBuf;
    CaptureBuf errBuf;
    std::cout.flush();
    std::cerr.flush();
    std::streambuf* const oldOut = std::cout.rdbuf(&outBuf);
    std::streambuf* const oldErr = std::cerr.rdbuf(&errBuf);
    try {
        res.code = runCliParsed(opt, &sess.cache);
    } catch (...) {
        res.code = -1;
    }
    std::cout.rdbuf(oldOut);
    std::cerr.rdbuf(oldErr);
    res.out = outBuf.text();
    res.err = errBuf.text();
    if (!res.err.empty()) {
        std::cerr << res.err;
        if (res.err.back() != '\n') std::cerr << '\n';
    }
    return res;
}

// Session edits + spawn-time --raw base, prepended to every call's args.
std::vector<std::string> sessionArgs(const ElfSession& sess,
                                     std::optional<Addr> rawBase) {
    std::vector<std::string> args;
    if (rawBase) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "0x%08x",
                      static_cast<uint32_t>(*rawBase));
        args.push_back("--raw");
        args.push_back(buf);
    }
    if (!sess.loadPath.empty()) {
        args.push_back("--load");
        args.push_back(sess.loadPath);
    }
    for (const auto& [oldName, newName] : sess.renames) {
        args.push_back("--rename");
        args.push_back(oldName + "=" + newName);
    }
    for (const auto& [func, sig] : sess.types) {
        args.push_back("--type");
        args.push_back(func + "=" + sig);
    }
    return args;
}

std::vector<std::string> withSession(ElfSession& sess,
                                     std::optional<Addr> rawBase,
                                     std::vector<std::string> tail) {
    std::vector<std::string> args = sessionArgs(sess, rawBase);
    args.insert(args.end(), tail.begin(), tail.end());
    return args;
}

CliOut invokeChecked(ElfSession& sess, std::optional<Addr> rawBase,
                     std::vector<std::string> tail) {
    CliOut res = invokeCli(sess, withSession(sess, rawBase, std::move(tail)));
    if (res.code != 0) {
        std::string msg = "cli exited with code " + std::to_string(res.code);
        std::string detail = trimSpaces(res.err);
        if (!detail.empty()) msg += ": " + detail;
        throw RpcError(msg);
    }
    return res;
}

// Optional scalar param -> one CLI token (--depth N, --rewind N,
// --rewind-to ADDR, emulate args already use rpcJsonScalar directly).
// Absent -> "". Arrays/objects raise RpcError via rpcJsonScalar.
std::string rpcOptScalar(const Json& params, const char* key) {
    const Json* v = rpcParam(params, key);
    if (!v) return "";
    return rpcJsonScalar(*v);
}

// Appends "--flag VALUE" for an optional scalar param (skipped when the
// param is absent or empty).
void pushOptFlag(std::vector<std::string>& tail, const char* flag,
                 const std::string& value) {
    if (value.empty()) return;
    tail.push_back(flag);
    tail.push_back(value);
}

// Shared --func/--all selector tail for the decompile-family methods:
// pushes "--all" when params.all, else "--func FUNC" when params.func is
// non-empty. Returns true when a selector was emitted.
bool pushSelector(std::vector<std::string>& tail, const Json& params,
                  bool& all, std::string& func) {
    func = rpcParamString(params, "func");
    all = rpcParamBool(params, "all");
    if (all) {
        tail.push_back("--all");
        return true;
    }
    if (!func.empty()) {
        tail.push_back("--func");
        tail.push_back(func);
        return true;
    }
    return false;
}

// Ensures the session's pipeline context is current for the recorded
// edits. --list is the cheapest full-context entry point; its output is
// discarded. The call is unconditional: runCliParsed's context key
// rebuilds only when path/--raw/edits actually changed, so repeat calls
// are cheap while a pending session edit is always reflected.
void ensureContext(ElfSession& sess, const std::string& elf,
                   std::optional<Addr> rawBase) {
    invokeChecked(sess, rawBase, {"--list", elf});
}

// ---------------------------------------------------------------------------
// lookup / locate: navigation queries (name/address -> function + source loc)
// ---------------------------------------------------------------------------

// Lazily parses DWARF once per context for source locations. The pipeline
// only fills ctx.dwarfInfo when .debug_names exists or an emit-path call
// ran; navigation queries want line info regardless, so parse on demand
// (parseDwarf early-outs cheaply when .debug_info is absent).
const dc::DwarfInfo* ensureDwarf(PipelineContext& ctx) {
    if (!ctx.dwarfInfo && ctx.elf &&
        (ctx.elf->sectionBytes(".debug_info") ||
         ctx.elf->sectionBytes(".debug_info.dwo"))) {
        ctx.dwarfInfo = dc::parseDwarf(*ctx.elf);
    }
    return ctx.dwarfInfo ? &*ctx.dwarfInfo : nullptr;
}

// First ctx.functions entry covering `addr`: exact entry match wins,
// then the (single-pass) interior match over [value, value+size). Falls
// back to elf->functionAt so renamed discovered symbols and the bare
// entry fallback still resolve.
const dc::ElfSymbol* functionCovering(PipelineContext& ctx, Addr addr) {
    const dc::ElfSymbol* interior = nullptr;
    for (const dc::ElfSymbol* s : ctx.functions) {
        if (s->value == addr) return s;
        if (s->size != 0 && addr > s->value &&
            static_cast<uint64_t>(addr) <
                static_cast<uint64_t>(s->value) + s->size) {
            interior = s;
        }
    }
    if (interior) return interior;
    return ctx.elf ? ctx.elf->functionAt(addr) : nullptr;
}

// Best-effort {file,line} for `addr` inside function `fn` (fn may be
// nullptr for a bare address). Sources, in order: the merged
// project/DWARF per-function decl loc (ctx.sourceLocs, populated by
// --load or a prior decompile's metaDone merge), per-address line marks
// (ctx.lineMarks — instruction-level precision after a decompile), then
// a lazily-parsed DWARF line row / subprogram decl. Empty file = no
// source info; callers omit the fields.
void sourceLocFor(PipelineContext& ctx, const dc::ElfSymbol* fn, Addr addr,
                  std::string& file, int& line) {
    file.clear();
    line = 0;
    const Addr key = fn ? fn->value : addr;
    auto sit = ctx.sourceLocs.find(key);
    if (sit != ctx.sourceLocs.end() && !sit->second.file.empty()) {
        file = sit->second.file;
        line = sit->second.line;
    }
    if (file.empty()) {
        auto lit = ctx.lineMarks.find(key);
        if (lit != ctx.lineMarks.end()) {
            const dc::LineMark* best = nullptr;
            for (const dc::LineMark& m : lit->second) {
                if (m.addr == 0 || m.addr > addr) break;
                best = &m;
            }
            if (best && !best->file.empty()) {
                file = best->file;
                line = best->line;
            }
        }
    }
    if (!file.empty()) return;
    const dc::DwarfInfo* d = ensureDwarf(ctx);
    if (!d || !d->ok) return;
    // Function-entry lookups prefer the subprogram decl location;
    // interior addresses prefer the covering line-program row.
    const bool atEntry = fn && addr == fn->value;
    auto tryDecl = [&]() {
        if (!fn) return;
        auto df = d->funcs.find(fn->value);
        if (df != d->funcs.end() && !df->second.srcFile.empty()) {
            file = df->second.srcFile;
            line = df->second.srcLine;
        }
    };
    auto tryRow = [&]() {
        if (const dc::DwarfLineRow* row = d->lineForAddr(addr)) {
            if (!row->file.empty()) {
                file = row->file;
                line = row->line;
            }
        }
    };
    if (atEntry) {
        tryDecl();
        if (file.empty()) tryRow();
    } else {
        tryRow();
        if (file.empty()) tryDecl();
    }
}

// Shared result builder for lookup/locate: {name, addr, size[, file, line]}
// (+ offset for locate, added by the caller).
Json functionJson(PipelineContext& ctx, const dc::ElfSymbol* fn, Addr addr,
                  bool withOffset) {
    Json r = Json::objectV();
    r.set("name", Json::stringV(fn->name));
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08x",
                  static_cast<uint32_t>(fn->value));
    r.set("addr", Json::stringV(buf));
    r.set("size", Json::numberV(static_cast<double>(fn->size)));
    if (withOffset) {
        r.set("offset",
              Json::numberV(static_cast<double>(addr - fn->value)));
    }
    std::string file;
    int line = 0;
    sourceLocFor(ctx, fn, addr, file, line);
    if (!file.empty()) {
        r.set("file", Json::stringV(file));
        r.set("line", Json::numberV(static_cast<double>(line)));
    }
    return r;
}

// ---------------------------------------------------------------------------
// rename / setType: session edit + optional .reproj persistence
// ---------------------------------------------------------------------------

// Resolves a function operand the way buildContext does for --type —
// numeric -> containing function's start (raw addr when interior to
// nothing); name -> exact match, then unique substring — but SILENT:
// resolveFunction prints ambiguous-match lists to stdout, which would
// corrupt the protocol stream when called outside invokeCli's capture.
// Returns false when a non-numeric name matches nothing (or ambiguously).
bool resolveFuncTarget(PipelineContext& ctx, const std::string& name,
                       Addr& addr) {
    if (parseAddress(name, addr)) {
        if (const dc::ElfSymbol* containing = ctx.elf->functionAt(addr))
            addr = containing->value;
        return true;
    }
    const dc::ElfSymbol* exact = nullptr;
    const dc::ElfSymbol* substr = nullptr;
    size_t substrCount = 0;
    for (const dc::ElfSymbol* sym : ctx.functions) {
        if (sym->name == name) {
            exact = sym;
            break;
        }
        if (sym->name.find(name) != std::string::npos) {
            ++substrCount;
            substr = sym;
        }
    }
    if (exact) {
        addr = exact->value;
        return true;
    }
    if (substrCount == 1) {
        addr = substr->value;
        return true;
    }
    return false;
}

// Validates that `old` names something --rename could hit: a function
// (name/address/interior), an object symbol, or an external. Exact-name
// semantics mirror buildContext's collectRenameHits.
bool renameTargetExists(PipelineContext& ctx, const std::string& old) {
    Addr addr = 0;
    const bool numeric = parseAddress(old, addr);
    for (const dc::ElfSymbol* sym : ctx.functions) {
        if (sym->name == old || (numeric && sym->value == addr)) return true;
    }
    for (const auto& obj : ctx.elf->objects()) {
        if (obj.name == old || (numeric && obj.value == addr)) return true;
    }
    for (const auto& sym : ctx.elf->discoveredSymbols()) {
        if (sym.name == old || (numeric && sym.value == addr)) return true;
    }
    if (!numeric) {
        for (const auto& e : ctx.elf->externals()) {
            if (e.name == old) return true;
        }
    }
    return false;
}

// Resolves a rename operand to an address for the .reproj write: numeric
// operands pass through; names match functions, then objects, then
// discovered symbols (externals have no address and return false).
bool resolveEditAddr(PipelineContext& ctx, const std::string& key,
                     Addr& addr) {
    if (parseAddress(key, addr)) return true;
    for (const dc::ElfSymbol* sym : ctx.functions) {
        if (sym->name == key) {
            addr = sym->value;
            return true;
        }
    }
    for (const auto& obj : ctx.elf->objects()) {
        if (obj.name == key) {
            addr = obj.value;
            return true;
        }
    }
    for (const auto& sym : ctx.elf->discoveredSymbols()) {
        if (sym.name == key) {
            addr = sym.value;
            return true;
        }
    }
    return false;
}

// Parses a db address operand (0x-hex or decimal) — same rule as the
// rename branch below. Returns false on malformed input.
bool parseDbAddr(const std::string& target, Addr& addr) {
    const bool hex = target.size() > 2 && target[0] == '0' &&
                     (target[1] == 'x' || target[1] == 'X');
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(
        target.c_str() + (hex ? 2 : 0), &endp, hex ? 16 : 10);
    if (endp == target.c_str() + (hex ? 2 : 0) ||
        (endp && *endp != '\0'))
        return false;
    addr = static_cast<Addr>(v);
    return true;
}

// Applies the db half of a rename/setType. `target` is the db operand
// (hex address for rename, function name/addr for retype). On success
// the edit is also mirrored into the <db>.reops op-log sidecar (Phase 7
// collab) so re-collab/re-server sync sees daemon edits.
void persistDbEdit(const std::string& dbFile, bool isRename,
                   const std::string& target, const std::string& value) {
    std::error_code ec;
    if (!std::filesystem::exists(dbFile, ec) || ec) {
        throw RpcError("no such .reproj database '" + dbFile + "'");
    }
    auto opened = dc::ReprojDb::open(dbFile);
    if (!opened) throw RpcError(opened.error);
    dc::ReprojDb db = std::move(opened.value);
    dc::Operation op;
    if (isRename) {
        Addr addr = 0;
        if (!parseDbAddr(target, addr))
            throw RpcError("rename: could not resolve address '" + target +
                           "'");
        if (auto r = db.renameFunction(addr, value); !r)
            throw RpcError(r.error);
        op = dc::Operation::renameFunction(addr, value);
    } else {
        if (auto r = db.retype(target, value); !r) throw RpcError(r.error);
        // Addr-keyed when the operand parses as an address (rpc always
        // sends hex); name-targeted otherwise — same conflict keys
        // re-collab --kind type produces.
        Addr taddr = 0;
        op = parseDbAddr(target, taddr)
                 ? dc::Operation::setTypeAt(taddr, value)
                 : dc::Operation::setType(target, value);
    }
    if (auto r = db.close(); !r) throw RpcError(r.error);
    // Op-log sidecar write is best-effort: the db edit already landed,
    // so a sidecar failure is a stderr diagnostic, not an error frame.
    auto rec = recordDbOpsToReops(dbFile, {op}, "riscv-decomp-rpc");
    if (!rec)
        std::fprintf(stderr, "rpc: op-log: %s\n", rec.error.c_str());
}

// ---------------------------------------------------------------------------
// Method dispatch
// ---------------------------------------------------------------------------

struct RpcServer {
    std::string defaultElf;              // positional arg at spawn, if any
    std::optional<Addr> rawBase;         // --raw base at spawn, if any
    // --reproj FILE at spawn doubles as the default .reproj database for
    // rename/setType persistence (params.dbFile overrides per session).
    std::string defaultDbFile;
    std::unordered_map<std::string, ElfSession> sessions;

    ElfSession& sessionFor(const std::string& elf) {
        return sessions[elf];
    }

    // Remembers params.dbFile on the session when present.
    void noteDbFile(ElfSession& sess, const Json& params) {
        const std::string db = rpcParamString(params, "dbFile");
        if (!db.empty()) sess.dbFile = db;
    }

    Json call(const std::string& method, const Json& params) {
        if (method == "ping") {
            Json r = Json::objectV();
            r.set("pong", Json::booleanV(true));
            return r;
        }
        // Reject unknown methods before requiring params.elf so the error
        // names the real problem.
        static const std::unordered_set<std::string> kMethods = {
            "inventory", "decompile", "disasm", "xrefs", "callers",
            "callees", "emulate", "rename", "setType",
            "search", "objects", "strings", "fid", "refs", "path",
            "dot", "loadProject", "saveProject", "lookup", "locate",
            "emuOpen", "emuOpenNative", "emuStep", "emuStepOver",
            "emuStepOut",
            "emuRun", "emuRegs", "emuMemRead",
            "emuMemWrite", "emuReset", "emuClose", "emuRegWrite",
            "emuSetPc", "emuWatch", "emuUnwatch", "emuBreak",
            "emuUnbreak", "emuBreaks", "emuRewind",
            "emuRewindTo", "emuThreads", "emuStack", "emuDisasm"};
        if (!kMethods.count(method)) {
            throw RpcError("unknown method '" + method + "'");
        }
        const std::string elf = rpcRequestElf(params, defaultElf);
        ElfSession& sess = sessionFor(elf);
        noteDbFile(sess, params);

        // emu* live-emulation session methods (see the block comment
        // above ElfSession::emu / IDebuggerBackend for the schema and
        // per-arch limits). Explicit
        // names, not a prefix match: "emulate" is the one-shot
        // CLI-emulation method and must keep its own dispatch below.
        if (method == "emuOpen" || method == "emuOpenNative" ||
            method == "emuStep" ||
            method == "emuStepOver" || method == "emuStepOut" ||
            method == "emuRun" || method == "emuRegs" ||
            method == "emuMemRead" || method == "emuMemWrite" ||
            method == "emuReset" || method == "emuClose" ||
            method == "emuRegWrite" || method == "emuSetPc" ||
            method == "emuWatch" || method == "emuUnwatch" ||
            method == "emuBreak" || method == "emuUnbreak" ||
            method == "emuBreaks" ||
            method == "emuRewind" || method == "emuRewindTo" ||
            method == "emuThreads" || method == "emuStack" ||
            method == "emuDisasm") {
            return emuMethod(method, sess, elf, params, rawBase);
        }

        if (method == "inventory") {
            // --json emits {"entry","functions":[{name,addr,size}]} on
            // stdout; parse it back into a real JSON object for the wire.
            CliOut res =
                invokeChecked(sess, rawBase, {"--json", elf});
            Json parsed;
            if (JsonParser::parse(res.out, parsed) &&
                parsed.type == Json::Type::Obj) {
                return parsed;
            }
            return Json::stringV(trimSpaces(res.out));
        }
        if (method == "decompile") {
            std::vector<std::string> tail;
            bool all = false;
            std::string func;
            const bool haveSelector = pushSelector(tail, params, all, func);
            if (!haveSelector) {
                throw RpcError(
                    "decompile requires params.func (or params.all)");
            }
            if (rpcParamBool(params, "withCallees"))
                tail.push_back("--with-callees");
            if (rpcParamBool(params, "dumpIr")) tail.push_back("--dump-ir");
            if (rpcParamBool(params, "dumpCfg")) tail.push_back("--dump-cfg");
            if (rpcParamBool(params, "dumpDisasm"))
                tail.push_back("--dump-disasm");
            if (rpcParamBool(params, "noStructure"))
                tail.push_back("--no-structure");
            pushOptFlag(tail, "--depth", rpcOptScalar(params, "depth"));
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "disasm") {
            std::vector<std::string> tail{"--dump-disasm"};
            bool all = false;
            std::string func;
            const bool haveSelector = pushSelector(tail, params, all, func);
            if (!haveSelector) {
                throw RpcError("disasm requires params.func (or params.all)");
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "xrefs") {
            std::vector<std::string> tail{"--xrefs"};
            const std::string func = rpcParamString(params, "func");
            if (!func.empty()) {
                tail.push_back("--func");
                tail.push_back(func);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "callers") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("callers requires params.func");
            std::vector<std::string> tail{"--list-callers", "--func", func};
            if (rpcParamBool(params, "transitive"))
                tail.push_back("--transitive");
            pushOptFlag(tail, "--depth", rpcOptScalar(params, "depth"));
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "callees") {
            std::vector<std::string> tail{"--list-callees"};
            bool all = false;
            std::string func;
            if (!pushSelector(tail, params, all, func)) {
                throw RpcError(
                    "callees requires params.func (or params.all)");
            }
            if (rpcParamBool(params, "transitive"))
                tail.push_back("--transitive");
            pushOptFlag(tail, "--depth", rpcOptScalar(params, "depth"));
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "emulate") {
            const std::string func = rpcParamString(params, "func");
            if (func.empty()) throw RpcError("emulate requires params.func");
            // --trace/--replay/--rewind* are --emulate modifiers; they go
            // BEFORE --emulate so the trailing emu args keep their
            // "immediately after FUNC" position in argv.
            std::vector<std::string> tail;
            const std::string trace = rpcParamString(params, "trace");
            const std::string replay = rpcParamString(params, "replay");
            pushOptFlag(tail, "--trace", trace);
            pushOptFlag(tail, "--replay", replay);
            pushOptFlag(tail, "--rewind", rpcOptScalar(params, "rewind"));
            pushOptFlag(tail, "--rewind-to",
                        rpcOptScalar(params, "rewindTo"));
            tail.push_back("--emulate");
            tail.push_back(func);
            const Json* args = rpcParam(params, "args");
            if (args && args->type == Json::Type::Arr) {
                for (const Json& a : args->arr) {
                    tail.push_back(rpcJsonScalar(a));
                }
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        // --search PATTERN [--search-in SECTION]: masked bytes / str: /
        // imm: / mn: / re: specs (see --search in usage()).
        if (method == "search") {
            const std::string pattern = rpcParamString(params, "pattern");
            if (pattern.empty())
                throw RpcError("search requires params.pattern");
            std::vector<std::string> tail{"--search", pattern};
            const std::string section = rpcParamString(params, "section");
            if (!section.empty()) {
                tail.push_back("--search-in");
                tail.push_back(section);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        // Inventory companions: data symbols, string literals, FNV-1a
        // function ids, incoming data refs, call path, DOT graph.
        if (method == "objects") {
            return Json::stringV(invokeChecked(
                sess, rawBase, {"--list-objects", elf}).out);
        }
        if (method == "strings") {
            return Json::stringV(invokeChecked(
                sess, rawBase, {"--list-strings", elf}).out);
        }
        if (method == "fid") {
            return Json::stringV(
                invokeChecked(sess, rawBase, {"--fid", elf}).out);
        }
        if (method == "refs") {
            const std::string target = rpcParamString(params, "target");
            if (target.empty())
                throw RpcError("refs requires params.target");
            std::vector<std::string> tail{"--refs", target};
            const std::string func = rpcParamString(params, "func");
            if (!func.empty()) {
                tail.push_back("--func");
                tail.push_back(func);
            }
            tail.push_back(elf);
            return Json::stringV(
                invokeChecked(sess, rawBase, std::move(tail)).out);
        }
        if (method == "path") {
            const std::string from = rpcParamString(params, "from");
            const std::string to = rpcParamString(params, "to");
            if (from.empty() || to.empty()) {
                throw RpcError("path requires params.from and params.to");
            }
            return Json::stringV(invokeChecked(
                sess, rawBase, {"--path", from, to, elf}).out);
        }
        if (method == "dot") {
            return Json::stringV(
                invokeChecked(sess, rawBase, {"--dot", elf}).out);
        }
        // lookup {elf, name}: name-or-address -> structured function
        // record for goto-definition. `name` resolves like setType's
        // operand (exact, then unique substring) and also accepts a
        // numeric address naming the containing function.
        if (method == "lookup") {
            const std::string name = rpcParamString(params, "name");
            if (name.empty())
                throw RpcError("lookup requires params.name");
            ensureContext(sess, elf, rawBase);
            PipelineContext& ctx = *sess.cache.ctx;
            Addr addr = 0;
            if (!resolveFuncTarget(ctx, name, addr)) {
                throw RpcError("lookup: no function matches '" + name +
                               "'");
            }
            const dc::ElfSymbol* fn = functionCovering(ctx, addr);
            if (!fn) {
                throw RpcError("lookup: no function covers '" + name +
                               "'");
            }
            return functionJson(ctx, fn, fn->value, false);
        }
        // locate {elf, addr}: address -> containing function + offset +
        // source location. The inverse direction of lookup, for
        // address->source navigation (e.g. clicking a disasm address).
        if (method == "locate") {
            const std::string text = rpcParamString(params, "addr");
            if (text.empty())
                throw RpcError("locate requires params.addr");
            Addr addr = 0;
            if (!parseAddress(text, addr)) {
                throw RpcError("locate: bad address '" + text + "'");
            }
            ensureContext(sess, elf, rawBase);
            PipelineContext& ctx = *sess.cache.ctx;
            const dc::ElfSymbol* fn = functionCovering(ctx, addr);
            if (!fn) {
                throw RpcError("locate: no function covers " + text);
            }
            return functionJson(ctx, fn, addr, true);
        }
        // loadProject {elf, path}: session-scoped --load FILE replayed on
        // every later call for this elf (MCP load_project parity). An
        // empty/missing path clears the overlay. Validated eagerly: the
        // context is rebuilt now so a bad project file errors on THIS
        // call instead of poisoning every later one.
        if (method == "loadProject") {
            const Json* pv = rpcParam(params, "path");
            if (!pv || pv->type != Json::Type::Str) {
                throw RpcError("loadProject requires params.path");
            }
            const std::string path = pv->str;
            const std::string prev = sess.loadPath;
            sess.loadPath = path;
            if (!path.empty()) {
                try {
                    ensureContext(sess, elf, rawBase);
                } catch (...) {
                    sess.loadPath = prev;  // don't poison later calls
                    throw;
                }
            }
            Json r = Json::objectV();
            r.set("ok", Json::booleanV(true));
            r.set("session", Json::booleanV(true));
            r.set("loaded", Json::booleanV(!path.empty()));
            if (!path.empty()) r.set("file", Json::stringV(path));
            return r;
        }
        // saveProject {elf, file, func?}: --save runs at the end of a
        // decompile pass, so pick --func or fall back to --all (same rule
        // as the MCP save_project tool).
        if (method == "saveProject") {
            const std::string file = rpcParamString(params, "file");
            if (file.empty())
                throw RpcError("saveProject requires params.file");
            std::vector<std::string> tail;
            bool all = false;
            std::string func;
            if (!pushSelector(tail, params, all, func)) {
                tail.push_back("--all");  // --save needs a decompile pass
            }
            tail.push_back("--save");
            tail.push_back(file);
            tail.push_back(elf);
            // Nonzero exit (unwritable path, decompile failure) throws.
            invokeChecked(sess, rawBase, std::move(tail));
            Json r = Json::objectV();
            r.set("ok", Json::booleanV(true));
            r.set("file", Json::stringV(file));
            // --save is silent on success; report only the confirmation
            // fields (the emitted pseudo-C stays out of the frame).
            return r;
        }
        if (method == "rename" || method == "setType") {
            return editMethod(method == "rename", sess, elf, params);
        }
        throw RpcError("unknown method '" + method + "'");  // unreachable
    }

    // rename {elf, old, new[, dbFile]} / setType {elf, func, sig[, dbFile]}
    // (the extension sends old/new AND func/sig with identical values).
    // Session edit is recorded first so later decompiles reflect it; the
    // .reproj write is attempted when a db is configured and reported.
    Json editMethod(bool isRename, ElfSession& sess, const std::string& elf,
                    const Json& params) {
        std::string key, val;
        if (isRename) {
            key = rpcParamString(params, "old");
            val = rpcParamString(params, "new");
            if (key.empty()) key = rpcParamString(params, "func");
            if (val.empty()) val = rpcParamString(params, "sig");
        } else {
            key = rpcParamString(params, "func");
            val = rpcParamString(params, "sig");
            if (key.empty()) key = rpcParamString(params, "old");
            if (val.empty()) val = rpcParamString(params, "new");
        }
        if (key.empty() || val.empty()) {
            throw RpcError(isRename
                               ? "rename requires params.old and params.new"
                               : "setType requires params.func and params.sig");
        }

        // Validate against the CURRENT context (before this edit) so a bad
        // operand errors out instead of poisoning every later call — a
        // failing --rename/--type rebuild would fail forever after.
        ensureContext(sess, elf, rawBase);
        PipelineContext& ctx = *sess.cache.ctx;
        Addr targetAddr = 0;
        if (isRename) {
            if (!renameTargetExists(ctx, key)) {
                throw RpcError("rename: no symbol matches '" + key + "'");
            }
            // Best-effort address for the db write (externals have none).
            resolveEditAddr(ctx, key, targetAddr);
        } else {
            if (!resolveFuncTarget(ctx, key, targetAddr)) {
                throw RpcError("setType: no function matches '" + key + "'");
            }
            // Reject malformed signatures up front (same parser the CLI
            // uses, minus the --retypes vocabulary).
            SigOverride ov;
            std::string sigErr;
            if (!parseSigOverride(val, ov, sigErr)) {
                throw RpcError("setType: " + sigErr);
            }
        }

        // Record the session edit (dedup: latest identical pair wins,
        // and a repeated rename of the same OLD replaces the stale one).
        if (isRename) {
            auto& v = sess.renames;
            v.erase(std::remove_if(v.begin(), v.end(),
                                   [&](const auto& p) { return p.first == key; }),
                    v.end());
            v.emplace_back(key, val);
        } else {
            auto& v = sess.types;
            v.erase(std::remove_if(v.begin(), v.end(),
                                   [&](const auto& p) { return p.first == key; }),
                    v.end());
            v.emplace_back(key, val);
        }

        Json result = Json::objectV();
        result.set("ok", Json::booleanV(true));
        result.set("session", Json::booleanV(true));

        // Persist into the .reproj when one is configured. The session
        // edit above already stands (it is what makes later decompiles
        // reflect the override); a missing db is still an error per the
        // daemon contract — edits are expected to land in the database.
        // The effective db: params.dbFile (remembered on the session)
        // wins, then the spawn-time --reproj default.
        const std::string& dbFile =
            !sess.dbFile.empty() ? sess.dbFile : defaultDbFile;
        if (dbFile.empty()) {
            throw RpcError(std::string(isRename ? "rename" : "setType") +
                           ": no .reproj database configured "
                           "(--reproj at spawn or params.dbFile); edit "
                           "applied to the session only");
        }
        if (isRename && targetAddr == 0) {
            // External-symbol rename: no address for the db row.
            throw RpcError("rename: '" + key +
                           "' has no address; cannot persist to " + dbFile);
        }
        // db operand: both ops accept a hex address (retype resolves it
        // through the db's own symbol table).
        char addrBuf[16];
        std::snprintf(addrBuf, sizeof(addrBuf), "0x%08x",
                      static_cast<uint32_t>(targetAddr));
        persistDbEdit(dbFile, isRename, addrBuf, val);
        result.set("db", Json::booleanV(true));
        result.set("dbFile", Json::stringV(dbFile));
        return result;
    }
};

// Builds the response frame for one request line (dc::rpcHandleLine does
// the parse/dispatch/error-frame work; the handler is RpcServer::call).
Json handleLine(const std::string& line, RpcServer& srv) {
    return rpcHandleLine(
        line, [&srv](const std::string& method, const Json& params) {
            return srv.call(method, params);
        });
}

}  // namespace

// Entry point from main(): newline-delimited JSON-RPC-ish daemon. `opt`
// carries the spawn-time positional ELF (optional default target) and
// --raw base. Runs until stdin EOF; always returns 0 (per-request errors
// are frames, not process failures).
int runRpcServer(const CliOptions& opt) {
    RpcServer srv;
    srv.defaultElf = opt.path;
    srv.rawBase = opt.rawBase;
    srv.defaultDbFile = opt.reprojPath;
    if (!srv.defaultElf.empty()) {
        std::fprintf(stderr, "rpc: daemon ready (default elf: %s)\n",
                     srv.defaultElf.c_str());
    } else {
        std::fprintf(stderr, "rpc: daemon ready\n");
    }
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find_first_not_of(" \t") == std::string::npos) continue;
        Json resp = handleLine(line, srv);
        std::cout << jsonDump(resp) << '\n' << std::flush;
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
