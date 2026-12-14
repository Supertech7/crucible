#include "cli/cli_internal.hpp"

#include "dc/arm64_interp.hpp"
#include "dc/gdbtcp.hpp"
#include "dc/image.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <cstdlib>  // std::strtod (--min-score)

namespace dc {
namespace clidetail {

namespace {

// Tokens accepted as --db-comment KIND / --db-comment-del KIND operands
// (comments.kind values in dc/db.hpp).
bool isCommentKindTok(const std::string& s) {
    return s == "pre" || s == "post" || s == "eol" ||
           s == "repeatable" || s == "function";
}

// Tokens accepted as --db-xref KIND: the xrefs.kind names plus raw
// integers 0-6 (validated again at execution time).
bool isXrefKindTok(const std::string& s) {
    if (s == "call" || s == "jump" || s == "condjump" ||
        s == "dataread" || s == "datawrite" || s == "dataoffset" ||
        s == "tailcall")
        return true;
    if (s.empty()) return false;
    for (char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

// Nonempty all-decimal token (for optional LEN/TYPEID/N operands).
bool isUintTok(const std::string& s) {
    if (s.empty() || s[0] == '-') return false;
    for (char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

// Handles one "--db-<op> ..." argument (everything except --db-decompile,
// which stays inline in parseCliArgs). Extracted into a helper because the
// main parse loop's if/else-if chain sits at MSVC's nested-block limit —
// each else-if is a nesting level and adding branches trips C1061.
// `i` indexes argv at the flag; on return it indexes the last consumed
// operand. Operand reads are sequenced into locals before use — several
// argv[++i] inside one initializer have unspecified evaluation order on
// MSVC and can silently swap operands. Returns false with exitCode set
// on a usage error.
bool parseDbOpFlag(const std::string& arg, char** argv, int& i, int argc,
                   std::vector<DbOp>& dbOps, int& exitCode) {
    auto usage = [&](const std::string& msg) {
        std::cerr << "error: " << msg << "\n";
        exitCode = 2;
        return false;
    };
    if (arg == "--db-rename") {
        if (i + 3 >= argc)
            return usage("--db-rename requires FILE ADDR NAME");
        const std::string file = argv[++i];
        const std::string addr = argv[++i];
        const std::string name = argv[++i];
        dbOps.push_back({DbOpKind::Rename, file, {addr, name}});
    } else if (arg == "--db-comment") {
        if (i + 3 >= argc)
            return usage("--db-comment requires FILE ADDR TEXT");
        DbOp op{DbOpKind::Comment, argv[++i], {}};
        op.args.push_back(argv[++i]);  // ADDR
        // Optional KIND only when a kind word is followed by TEXT;
        // a lone kind-looking token is the comment text itself.
        if (i + 2 < argc && isCommentKindTok(argv[i + 1])) {
            op.args.push_back(argv[++i]);
        }
        op.args.push_back(argv[++i]);  // TEXT
        dbOps.push_back(std::move(op));
    } else if (arg == "--db-comment-del") {
        if (i + 2 >= argc)
            return usage("--db-comment-del requires FILE ADDR");
        DbOp op{DbOpKind::CommentDel, argv[++i], {}};
        op.args.push_back(argv[++i]);
        if (i + 1 < argc && isCommentKindTok(argv[i + 1]))
            op.args.push_back(argv[++i]);
        dbOps.push_back(std::move(op));
    } else if (arg == "--db-make-code" || arg == "--db-make-data" ||
               arg == "--db-undefine" || arg == "--db-function-end" ||
               arg == "--db-type" || arg == "--db-asm" ||
               arg == "--db-patch-hex") {
        // All take FILE ADDR <operand> (3 operands; --db-make-data adds
        // an optional TYPEID below).
        const char* operand =
            arg == "--db-function-end" ? "END"
            : arg == "--db-type"       ? "SIG"
            : arg == "--db-asm"        ? "TEXT"
            : arg == "--db-patch-hex"  ? "HEX"
                                       : "LEN";
        if (i + 3 >= argc) {
            return usage(std::string(arg) + " requires FILE ADDR " +
                         operand);
        }
        DbOpKind kind;
        if (arg == "--db-make-code") kind = DbOpKind::MakeCode;
        else if (arg == "--db-make-data") kind = DbOpKind::MakeData;
        else if (arg == "--db-undefine") kind = DbOpKind::Undefine;
        else if (arg == "--db-function-end") kind = DbOpKind::FunctionEnd;
        else if (arg == "--db-type") kind = DbOpKind::Type;
        else if (arg == "--db-asm") kind = DbOpKind::Asm;
        else kind = DbOpKind::PatchHex;
        const std::string file = argv[++i];
        const std::string a1 = argv[++i];
        const std::string a2 = argv[++i];
        DbOp op{kind, file, {a1, a2}};
        // --db-make-data's optional TYPEID.
        if (kind == DbOpKind::MakeData && i + 1 < argc &&
            isUintTok(argv[i + 1]))
            op.args.push_back(argv[++i]);
        dbOps.push_back(std::move(op));
    } else if (arg == "--db-new-function") {
        if (i + 2 >= argc)
            return usage("--db-new-function requires FILE ADDR");
        const std::string file = argv[++i];
        const std::string addr = argv[++i];
        dbOps.push_back({DbOpKind::NewFunction, file, {addr}});
    } else if (arg == "--db-xref") {
        if (i + 3 >= argc)
            return usage("--db-xref requires FILE FROM TO");
        DbOp op{DbOpKind::Xref, argv[++i], {}};
        op.args.push_back(argv[++i]);  // FROM
        op.args.push_back(argv[++i]);  // TO
        if (i + 1 < argc && isXrefKindTok(argv[i + 1]))
            op.args.push_back(argv[++i]);  // optional KIND
        dbOps.push_back(std::move(op));
    } else if (arg == "--db-undo" || arg == "--db-redo") {
        const bool isUndo = arg == "--db-undo";
        if (i + 1 >= argc)
            return usage(isUndo ? "--db-undo requires a file path"
                                : "--db-redo requires a file path");
        DbOp op{isUndo ? DbOpKind::Undo : DbOpKind::Redo, argv[++i], {}};
        if (i + 1 < argc && isUintTok(argv[i + 1]))
            op.args.push_back(argv[++i]);  // optional N
        dbOps.push_back(std::move(op));
    } else {
        return usage("unknown option '" + arg + "'");
    }
    return true;
}

// Handles --meta-export/--meta-import (single-path operand each).
// Extracted into a helper for the same MSVC nested-block reason as
// parseDbOpFlag. `i` indexes argv at the flag; on return it indexes the
// last consumed operand. Returns false with exitCode set on a usage
// error.
bool parseMetaFlag(const std::string& arg, char** argv, int& i, int argc,
                   std::string& metaExportPath, std::string& metaImportPath,
                   int& exitCode) {
    const bool isExport = arg == "--meta-export" ||
                          arg.rfind("--meta-export=", 0) == 0;
    const bool isImport = arg == "--meta-import" ||
                          arg.rfind("--meta-import=", 0) == 0;
    if (!isExport && !isImport) {
        std::cerr << "error: unknown option '" << arg << "'\n";
        exitCode = 2;
        return false;
    }
    std::string value;
    // "--meta-export=" / "--meta-import=" are 14 chars; the flag alone
    // is 13 and takes the next argv operand.
    if (arg.size() > 13 && arg[13] == '=') {
        value = arg.substr(14);
    } else {
        if (i + 1 >= argc) {
            std::cerr << "error: " << arg << " requires a file path\n";
            exitCode = 2;
            return false;
        }
        value = argv[++i];
    }
    if (value.empty()) {
        std::cerr << "error: " << arg << " requires a file path\n";
        exitCode = 2;
        return false;
    }
    if (isExport) metaExportPath = std::move(value);
    else metaImportPath = std::move(value);
    return true;
}

// Maps every materialized segment of `img` into `emu` (Arm64Emu/X64Emu
// share the map(base, data, size) shape). Mirrors imagepipe.cpp's
// mapImageSegmentsForEmu — duplicated here because that helper lives in
// imagepipe.cpp's anonymous namespace; the caps match
// Emulator::create's (64 MiB/region, 512 MiB total).
template <typename Emu>
bool gdbMapImageSegments(const dc::BinaryImage& img, Emu& emu) {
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

// Maps a private 1 MiB stack (mirrors imagepipe.cpp's
// mapEmuStackRegion): mapStack() rejects overlaps, so walk candidate
// bases high-to-low until one sticks.
template <typename Emu>
bool gdbMapEmuStack(Emu& emu) {
    static constexpr dc::Addr kBases[] = {
        0x7f000000, 0x60000000, 0x50000000, 0x40000000, 0x30000000,
        0x20000000, 0x10000000, 0x08000000};
    for (const dc::Addr base : kBases) {
        if (emu.mapStack(base, 0x100000)) return true;
    }
    return false;
}

}  // namespace

void usage() {
    std::cout << "usage: riscv-decomp <elf32-riscv> [options]\n"
                 "  --list            list function symbols and exit\n"
                 "  --list-objects    list STT_OBJECT data symbols and exit\n"
                 "  --list-strings    list discovered string literals and exit\n"
                 "  --search PAT       scan for a pattern and exit. PAT is a\n"
                 "                     prefixed spec: bare hex or bytes:DE AD\n"
                 "                     ?? EF (masked bytes, ??/?x/x? wildcards),\n"
                 "                     str:\"text\" (substring over section bytes),\n"
                 "                     imm:N (decoded immediate == N or printed\n"
                 "                     in disasm operands), mn:NAME (exact mnemonic;\n"
                 "                     mn:NAME* = prefix), re:REGEX (regex over\n"
                 "                     disassembly text). imm:/mn:/re: decode\n"
                 "                     executable sections (RVC-aware)\n"
                 "  --search-in SEC    restrict --search to one section\n"
                 "  --reproj-search FILE PAT\n"
                 "                     same --search patterns over a .reproj\n"
                 "                     database's stored segment bytes (no ELF\n"
                 "                     input needed; exec segments only for\n"
                 "                     imm:/mn:/re:)\n"
                 "  --search-range START END\n"
                 "                     restrict --reproj-search hits to\n"
                 "                     [START, END)\n"
                 "  --json            emit a JSON function inventory and exit\n"
                 "  --fid             print a per-function FNV-1a hash and exit\n"
                 "  --raw ADDR        treat input as a flat binary loaded at ADDR\n"
                 "  --image           treat the input as a generic binary image\n"
                 "                    (ELF64/RV64, PE, Mach-O, Intel HEX,\n"
                 "                    S-Record) via the format-agnostic loader\n"
                 "                    instead of the ELF32-only path; combines\n"
                 "                    with --raw ADDR. Decompile backends exist\n"
                 "                    for RV32/RV64, AArch64 and x86-64 images;\n"
                 "                    other arches fail cleanly. --emulate runs\n"
                 "                    AArch64, x86-64 and RV64 images\n"
                 "                    (Arm64Emu/X64Emu/Rv64Emu) and RV32\n"
                 "                    ELF/raw inputs; other\n"
                 "                    arches are rejected. --trace/--replay/\n"
                 "                    --rewind work with --emulate on\n"
                 "                    AArch64, x86-64 and RV64 images\n"
                 "                    (not on RV32 --image inputs).\n"
                 "                    Unsupported with --image:\n"
                 "                    --load/--save/\n"
                 "                    --search/--search-in/\n"
                 "                    --xrefs/--refs/--list-callees/--list-callers/\n"
                 "                    --path/--dot/--transitive/--db-decompile\n"
                 "                    (ELF32-only features)\n"
                 "  --arch NAME       with --image --raw: architecture of the\n"
                 "                    flat binary (rv32|rv64|x86|x64|arm|\n"
                 "                    aarch64|sleigh; default rv32). Container\n"
                 "                    formats carry their own arch\n"
                 "  --sleigh FILE     with --image: decode/lift the input via a\n"
                 "                    SLEIGH spec (.slaspec/.sinc source;\n"
                 "                    .include resolves relative to the spec\n"
                 "                    file). The spec supplies endianness and\n"
                 "                    addrsize; there is no symbol table, so\n"
                 "                    functions come from image symbols or\n"
                 "                    stripped-style sub_<hex> discovery —\n"
                 "                    use --all/--func. E.g.\n"
                 "                    --image --raw 0x8000 --sleigh cpu.sl blob.bin\n"
                 "  --sleigh-cspec F   with --sleigh: explicit .cspec calling-\n"
                 "                    convention file (default: auto-discover\n"
                 "                    <stem>.cspec next to the spec)\n"
                 "  --sleigh-variant V with --sleigh naming a .ldefs (or a\n"
                 "                    .pspec with a sibling .ldefs): select the\n"
                 "                    <language> variant exactly (e.g. the\n"
                 "                    non-default endian variant). Default:\n"
                 "                    *.opinion files beside the .ldefs refine\n"
                 "                    language+compiler selection from the\n"
                 "                    input's loader keys; else prefer variant\n"
                 "                    \"default\", else first\n"
                 "  --arch-id N        with --image --raw: numeric architecture\n"
                 "                    id for plugin backends (7-15; the range\n"
                 "                    dc::PluginManager reserves for C-ABI plugin\n"
                 "                    arch backends). Mutually exclusive with\n"
                 "                    --arch; requires the matching --plugin DLL\n"
                 "                    to have registered a backend for N\n"
                 "  --plugin FILE      load a versioned C-ABI plugin DLL\n"
                 "                    (repeatable; dc/plugin.hpp). On decompile\n"
                 "                    runs the plugin's IR observer passes run\n"
                 "                    per function before emission, event hooks\n"
                 "                    fire, and v2 mutations apply — persisted\n"
                 "                    to the .reproj with --db-decompile,\n"
                 "                    session-only otherwise. On --image, plugins\n"
                 "                    may also register arch backends (arch ids\n"
                 "                    7-15); select one with --arch-id N, e.g.\n"
                 "                    --image --raw 0x8000 --plugin isa.dll \\\n"
                 "                    --arch-id 7 blob.bin\n"
                 "  --xrefs           list data references (objects/strings) per function\n"
                 "  --refs TARGET     list functions referencing TARGET (name or address)\n"
                 "  --list-callees    list callee edges (--func/--all)\n"
                 "  --list-callers    list direct callers of the --func target\n"
                 "  --path FROM TO    print a call path between two functions\n"
                 "  --dot             export the call graph as Graphviz DOT\n"
                 "  --emulate FUNC [ARG ...]\n"
                 "                    run FUNC in the target's interpreter\n"
                 "                    (RV32IMC on ELF inputs; Arm64Emu on\n"
                 "                    AArch64 --image inputs, X64Emu on\n"
                 "                    x86-64 --image inputs, Rv64Emu on\n"
                 "                    RV64 --image inputs); up to 8\n"
                 "                    numeric args go to the ABI argument\n"
                 "                    registers (a0..a7 / x0..x7 / rdi..)\n"
                 "  --gdb PORT        start a GDB Remote Serial Protocol server\n"
                 "                    on 127.0.0.1:PORT (0 = ephemeral) instead of\n"
                 "                    decompiling: the ELF loads exactly like\n"
                 "                    --emulate and the RV32 emulator is primed at\n"
                 "                    --emulate/--func's target (or the ELF entry\n"
                 "                    point when neither is given; trailing\n"
                 "                    --emulate args still fill a0..a7). Single\n"
                 "                    client; exits on detach/kill/EOF. Connect\n"
                 "                    with: gdb -ex 'target remote :PORT'\n"
                 "                    (the input path is reported over\n"
                 "                    qXfer:exec-file:read)\n"
                 "  --trace FILE      with --emulate: record the run's\n"
                 "                    execution trace and write it as a\n"
                 "                    .retrace file (TraceMode::Full,\n"
                 "                    4096-record ring)\n"
                 "  --replay FILE     with --emulate: load a .retrace,\n"
                 "                    re-run the target to its end state,\n"
                 "                    install the trace ring, and print a\n"
                 "                    summary (records/capacity/baseSteps/\n"
                 "                    entryPc). --rewind N then steps back\n"
                 "                    N records printing pc/steps;\n"
                 "                    --rewind-to ADDR rewinds to the most\n"
                 "                    recent record at ADDR\n"
                 "  --rename OLD=NEW   rename a symbol (repeatable)\n"
                 "  --save FILE        write a project file with all recovered\n"
                 "                    metadata (names, signatures, struct layouts)\n"
                 "  --load FILE        apply a --save project file instead of\n"
                 "                    re-deriving DWARF metadata (works without -g)\n"
                 "  --reproj FILE      build/refresh a .reproj project database\n"
                 "                    for the input image: imports segments/\n"
                 "                    symbols, runs auto-analysis (functions,\n"
                 "                    items, xrefs), then prints row counts.\n"
                 "                    Idempotent: an existing database whose\n"
                 "                    image fingerprint matches is left\n"
                 "                    untouched; a mismatch is an error.\n"
                 "                    --jobs does not apply (analysis is\n"
                 "                    single-threaded); --progress reports\n"
                 "                    analyzer progress on stderr\n"
                 "  --reproj-info FILE print a .reproj database's metadata and\n"
                 "                    per-table row counts and exit (no ELF\n"
                 "                    input needed)\n"
                 "  --reproj-export DB OUT\n"
                 "                    write the .reproj's patched binary to\n"
                 "                    OUT and exit (no ELF input needed): the\n"
                 "                    retained source file bytes are copied\n"
                 "                    verbatim and recorded byte patches are\n"
                 "                    overlaid at their file offsets; raw/\n"
                 "                    Intel-HEX/S-Record images export as a\n"
                 "                    flat blob instead\n"
                 "  --db-decompile FILE\n"
                 "                    decompile the ELF input using analyst\n"
                 "                    edits stored in the .reproj database:\n"
                 "                    symbol renames, retypes, saved type/\n"
                 "                    struct/reg-name/frame-slot/source\n"
                 "                    metadata, and comments. Db edits win\n"
                 "                    over DWARF/--type/--rename for the\n"
                 "                    functions they cover. Requires the ELF\n"
                 "                    positional; works with --func/--all.\n"
                 "  --db-<op> FILE ... interactive .reproj edits (no ELF\n"
                 "                    needed; each op names its own FILE):\n"
                 "    --db-rename FILE ADDR NAME        rename symbol/function\n"
                 "    --db-comment FILE ADDR [KIND] TEXT\n"
                 "                    set comment (KIND: pre|post|eol|\n"
                 "                    repeatable|function; default eol)\n"
                 "    --db-comment-del FILE ADDR [KIND]\n"
                 "                    delete comments at ADDR\n"
                 "    --db-make-code FILE ADDR LEN     claim a Code item range\n"
                 "    --db-make-data FILE ADDR LEN [TYPEID]\n"
                 "                    claim a Data item range\n"
                 "    --db-undefine FILE ADDR LEN      restore Unexplored\n"
                 "    --db-new-function FILE ADDR      create a function row\n"
                 "    --db-function-end FILE ADDR END  set function extent end\n"
                 "    --db-xref FILE FROM TO [KIND]     add a manual xref\n"
                 "                    (KIND: call|jump|condjump|dataread|\n"
                 "                    datawrite|dataoffset|tailcall, or 0-6)\n"
                 "    --db-type FILE FUNC SIG          store a type signature\n"
                 "                    and dirty-mark the function's callers/\n"
                 "                    callees for the next analyze()\n"
                 "    --db-asm FILE ADDR TEXT         assemble RV32 asm text\n"
                 "                    (one insn or ;-separated block) and patch\n"
                 "                    the bytes at ADDR; covering functions are\n"
                 "                    dirty-marked for the next analyze()\n"
                 "    --db-patch-hex FILE ADDR HEX    write raw hex bytes at ADDR\n"
                 "    --db-undo FILE [N] / --db-redo FILE [N]\n"
                 "                    undo/redo the last N transactions\n"
                 "                    Consecutive edits in one invocation are\n"
                 "                    committed as a single undo step. Item\n"
                 "                    edits are metadata only — run --reproj\n"
                 "                    again (with the ELF) to refresh\n"
                 "                    disassembly/xrefs.\n"
                 "  --type FUNC=SIG    override a function signature (repeatable);\n"
                 "                    SIG is [ret][(p0,p1,...)] e.g. uint32_t(uint32_t,int32_t *)\n"
                 "  --retypes FILE     load a .retypes type archive: its typedef\n"
                 "                    and struct/union/enum tag names become valid\n"
                 "                    --type SIG types (with optional '*' suffixes),\n"
                 "                    and aggregate-typed parameters gain member\n"
                 "                    names in emitted struct accesses\n"
                 "  --retypes-out FILE export the type vocabulary in effect\n"
                 "                    (the --retypes archive plus DWARF-recovered\n"
                 "                    types on ELF inputs) as a canonical\n"
                 "                    .retypes archive; re-importable via\n"
                 "                    --retypes. Runs with any decompile or\n"
                 "                    inventory invocation\n"
                 "  --diff A B       binary similarity report (BSim): matches\n"
                 "                    functions between inputs A and B. Each\n"
                 "                    side loads like the positional input —\n"
                 "                    ELF32 first, generic --image formats as\n"
                 "                    fallback; --image forces the generic\n"
                 "                    loader for both, --raw sets the flat\n"
                 "                    base. Prints addr/name/score rows.\n"
                 "                    --min-score S (0..1, default 0.5) sets the\n"
                 "                    match floor; --diff-limit N (default 256)\n"
                 "                    caps features per side (largest by size);\n"
                 "                    --diff-json emits a machine-readable\n"
                 "                    report (matches + coverage stats) on\n"
                 "                    stdout instead of the text table;\n"
                 "                    --diff-lsh retrieves candidates via the\n"
                 "                    MinHash/LSH index (same pair scoring,\n"
                 "                    faster on large images, slightly lower\n"
                 "                    recall for dissimilar pairs)\n"
                 "  --sig FILE         match functions against a signature corpus\n"
                 "                    (FLIRT-style; binary DCSG or 'DCSG 1' text):\n"
                 "                    matches are reported on stderr and matched\n"
                 "                    names fill synthesized sub_*/entry fallbacks\n"
                 "                    only — symbol/DWARF/--load/--rename names win\n"
                 "  --sig-build FILE    export a signature corpus for this image:\n"
                 "                    every discovered function is exported through\n"
                 "                    the same candidate set --sig matches against\n"
                 "                    (independent of --func/--all — a corpus is a\n"
                 "                    corpus). Written as hand-editable 'DCSG 1'\n"
                 "                    text, re-importable via --sig FILE\n"
                 "  --sig-build-binary  with --sig-build, write the binary 'DCSG'\n"
                 "                    v1 corpus format instead of text\n"
                 "  --meta-export FILE  export a function-metadata database\n"
                 "                    (JSON-lines 'dc-funcmeta' v1: resig masked\n"
                 "                    patterns + recovered names + addr/size,\n"
                 "                    plus an optional 'types' payload carrying\n"
                 "                    functions.proto-format type channels)\n"
                 "                    for every non-fallback-named function.\n"
                 "                    Runs on ELF/--image inputs over the final\n"
                 "                    naming state, and with --reproj over the\n"
                 "                    database's function names. Composes with\n"
                 "                    --list/--func/--all like --sig-build\n"
                 "  --meta-import FILE  apply a --meta-export database to this\n"
                 "                    input: resig signature matches fill\n"
                 "                    synthesized sub_*/entry fallbacks only\n"
                 "                    (symbol/DWARF/--load/--rename/--sig names\n"
                 "                    win). Equal-score matches with different\n"
                 "                    names at one address are skipped and\n"
                 "                    counted; 'types' payloads seed type\n"
                 "                    channels fill-if-absent (explicit\n"
                 "                    --type/DWARF/db edits always win);\n"
                 "                    works on ELF/--image/--reproj\n"
                 "  --transitive      list reachable callees/callers instead of direct edges\n"
                 "  --func NAME|ADDR  decompile one function (name, 0xADDR, or decimal)\n"
                 "  --all             decompile every function symbol\n"
                 "  --dump-ir         print the lifted IR before the C output\n"
                 "  --dump-cfg        print the control-flow graph before the C output\n"
                 "  --dump-disasm     print the disassembly before the C output\n"
                 "  --no-structure    emit labels/gotos instead of if/else and loops\n"
                 "  --with-callees    include direct callees recursively (--func)\n"
                 "  --output FILE     write pseudo-C to FILE instead of stdout\n"
                 "  --stats           print decompilation statistics to stderr\n"
                 "  --progress        print per-function build start/completion to stderr\n"
                 "  --entropy         print a Shannon-entropy report over the\n"
                 "                    image's allocated sections (packed/\n"
                 "                    encrypted-region detection)\n"
                 "  --rtti            print an RTTI type-name inventory and\n"
                 "                    exit: recovered Itanium typeinfo-name\n"
                 "                    strings and MSVC TypeDescriptor names\n"
                 "                    (demangled), plus typeinfo-object and\n"
                 "                    vtable pointer-graph correlation. Works\n"
                 "                    on ELF32 and --image inputs\n"
                 "  --sarif FILE      run the decompile pipeline, then write a\n"
                 "                    SARIF 2.1.0 report of detected findings\n"
                 "                    (failed decompiles, high-entropy regions)\n"
                 "                    to FILE. With no --func/--all every\n"
                 "                    function is analyzed, like --xrefs;\n"
                 "                    works on ELF and --image inputs\n"
                 "  --sarif-in SARIF DB\n"
                 "                    import a SARIF 2.1.0 report into a\n"
                 "                    .reproj database (repeatable; no ELF\n"
                 "                    input needed). Each result carrying an\n"
                 "                    address (result.properties.address or\n"
                 "                    physicalLocation.address.address — the\n"
                 "                    shape --sarif writes, so export -> import\n"
                 "                    round-trips) becomes a '[sarif:ruleId]\n"
                 "                    level: message' comment anchored at the\n"
                 "                    containing function's entry (raw address\n"
                 "                    when no function covers it). Line-only\n"
                 "                    source SARIF results are skipped and\n"
                 "                    counted. Re-import replaces all prior\n"
                 "                    sarif-tagged comments (one undo step).\n"
                 "  --sarif-out DB OUT\n"
                 "                    export a .reproj database's findings\n"
                 "                    table as a SARIF 2.1.0 report to OUT\n"
                 "                    (repeatable; no ELF input needed).\n"
                 "                    One result per findings row — ruleId,\n"
                 "                    level, message, artifact uri, and\n"
                 "                    address round-trip the --sarif-in\n"
                 "                    shape, so import -> export preserves\n"
                 "                    every addressed finding. Unanchored\n"
                 "                    rows export with a properties note\n"
                 "                    instead of being dropped. Composes\n"
                 "                    with --sarif-in in one invocation.\n"
                 "  --unpack ADDR      bounded-emulate code at ADDR under the\n"
                 "                    instruction engines; report stop reason,\n"
                 "                    steps, and captured memory writes\n"
                 "  --unpack-dump A:S  snapshot region A:S after emulation\n"
                 "                    (--unpack-out FILE for raw bytes, else\n"
                 "                    a capped hex dump on stderr)\n"
                 "  --unpack-max-steps N  instruction budget (default 2000000)\n"
                 "  --jobs N          use up to N worker threads for non-recursive builds (default: auto)\n"
                 "  --depth N         limit --with-callees/--transitive depth (0 = roots only)\n"
                 "  DWARF: -g binaries also recover signatures, names, layouts,\n"
                 "                    and /* file:line */ source marks automatically\n"
                 "  --mcp             run as an MCP server (JSON-RPC 2.0 over\n"
                 "                    stdin/stdout); the input path becomes the\n"
                 "                    default target for tool calls\n"
                 "  --rpc             run as a headless daemon for the VS Code\n"
                 "                    extension: newline-delimited JSON requests\n"
                 "                    {\"id\":N,\"method\":M,\"params\":{...}} on\n"
                 "                    stdin, {\"id\":N,\"result\":...} or\n"
                 "                    {\"id\":N,\"error\":{\"message\":...}} on\n"
                 "                    stdout. Methods: inventory, decompile,\n"
                 "                    disasm, xrefs, callers, callees, emulate,\n"
                 "                    rename, setType. params.elf selects the\n"
                 "                    binary per call (an optional positional\n"
                 "                    path is the default); params.dbFile names\n"
                 "                    a .reproj database for rename/setType\n"
                 "                    (--reproj FILE at spawn is the default db)\n"
                 "  -h, --help        show this help\n";
}

bool parseCliArgs(int argc, char** argv, CliOptions& opt,
                       int& exitCode) {
    std::string path;
    std::string wanted;
    bool list = false;
    bool listObjects = false;
    bool listStrings = false;
    std::optional<std::string> searchPattern;
    std::optional<std::string> searchSection;
    bool jsonOut = false;
    bool fidOut = false;
    bool all = false;
    bool dumpIr = false;
    bool dumpCfg = false;
    bool structure = true;
    bool withCallees = false;
    std::string outputPath;
    bool listCallees = false;
    bool listCallers = false;
    bool dotOut = false;
    bool pathQuery = false;
    bool transitive = false;
    bool stats = false;
    bool progress = false;
    bool entropyReport = false;
    bool rttiReport = false;
    std::string sarifPath;
    std::vector<std::pair<std::string, std::string>> sarifInOps;
    std::vector<std::pair<std::string, std::string>> sarifOutOps;
    std::string unpackEntry, unpackDump, unpackOut, unpackMaxSteps;
    std::string jobsArg;
    std::string depthArg;
    bool jobsSet = false, depthSet = false, funcSet = false;
    std::string pathFrom;
    std::string pathTo;
    std::string emulateWanted;
    std::vector<Addr> emuArgs;
    bool collectEmuArgs = false;
    std::vector<std::pair<std::string, std::string>> renames;
    // --save. Externals have no address, so symbolNames cannot capture
    // them. Order is significant (chained renames).
    std::vector<std::pair<std::string, std::string>> externalRenames;
    std::vector<std::pair<std::string, std::string>> typeSpecs;
    std::optional<Addr> rawBase;
    bool imageMode = false;
    std::string archName;
    bool archSet = false;
    std::string sleighPath;
    std::string sleighCspecPath;
    std::string sleighVariant;
    std::string archIdName;
    bool archIdSet = false;
    std::vector<std::string> pluginPaths;
    bool xrefsOut = false;
    std::optional<std::string> refsTarget;
    std::string savePath;
    std::string loadPath;
    std::string retypesPath;
    std::string retypesOutPath;
    std::string tracePath;
    std::string replayPath;
    uint64_t rewindSteps = 0;
    bool rewindSet = false;
    Addr rewindToAddr = 0;
    bool rewindToSet = false;
    std::string diffPathA;
    std::string diffPathB;
    double diffMinScore = 0.5;
    unsigned diffLimit = 256;
    bool diffJson = false;
    bool diffLsh = false;
    std::string sigPath;
    std::string sigBuildPath;
    bool sigBuildBinary = false;
    std::string metaExportPath;
    std::string metaImportPath;
    std::string reprojPath;
    std::string reprojInfoPath;
    std::string reprojSearchPath;
    std::string reprojSearchPattern;
    std::string searchRangeStart;
    std::string searchRangeEnd;
    bool searchRangeSet = false;
    std::string reprojExportDb;
    std::string reprojExportOut;
    std::string dbDecompilePath;
    std::vector<DbOp> dbOps;
    bool mcpMode = false;
    bool rpcMode = false;

    bool dumpDisasmFlag = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            usage();
            exitCode = 0; return false;
        } else if (arg == "--list") {
            list = true;
        } else if (arg == "--list-objects") {
            listObjects = true;
        } else if (arg == "--list-strings") {
            listStrings = true;
        } else if (arg == "--search") {
            if (i + 1 >= argc) {
                std::cerr << "error: --search requires a pattern\n";
                exitCode = 2; return false;
            }
            searchPattern = argv[++i];
            if (searchPattern->empty()) {
                std::cerr << "error: --search pattern must not be empty\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--search=", 0) == 0) {
            searchPattern = arg.substr(9);
            if (searchPattern->empty()) {
                std::cerr << "error: --search pattern must not be empty\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--search-in") {
            if (i + 1 >= argc) {
                std::cerr << "error: --search-in requires a section name\n";
                exitCode = 2; return false;
            }
            searchSection = argv[++i];
        } else if (arg.rfind("--search-in=", 0) == 0) {
            searchSection = arg.substr(12);
        } else if (arg == "--search-range") {
            if (i + 2 >= argc) {
                std::cerr << "error: --search-range requires START and END\n";
                exitCode = 2; return false;
            }
            searchRangeStart = argv[++i];
            searchRangeEnd = argv[++i];
            searchRangeSet = true;
        } else if (arg.rfind("--search-range=", 0) == 0) {
            searchRangeStart = arg.substr(15);
            if (searchRangeStart.empty() || i + 1 >= argc) {
                std::cerr << "error: --search-range requires START and END\n";
                exitCode = 2; return false;
            }
            searchRangeEnd = argv[++i];
            if (searchRangeEnd.empty()) {
                std::cerr << "error: --search-range requires START and END\n";
                exitCode = 2; return false;
            }
            searchRangeSet = true;
        } else if (arg == "--json") {
            jsonOut = true;
        } else if (arg == "--fid") {
            fidOut = true;
        } else if (arg == "--raw") {
            if (i + 1 >= argc) {
                std::cerr << "error: --raw requires a base address\n";
                exitCode = 2; return false;
            }
            Addr base = 0;
            if (!parseAddress(argv[++i], base)) {
                std::cerr << "error: --raw requires a numeric base address\n";
                exitCode = 2; return false;
            }
            rawBase = base;
        } else if (arg.rfind("--raw=", 0) == 0) {
            Addr base = 0;
            if (!parseAddress(arg.substr(6), base)) {
                std::cerr << "error: --raw requires a numeric base address\n";
                exitCode = 2; return false;
            }
            rawBase = base;
        } else if (arg == "--image") {
            imageMode = true;
        } else if (arg == "--arch") {
            if (i + 1 >= argc) {
                std::cerr << "error: --arch requires an architecture name\n";
                exitCode = 2; return false;
            }
            archName = argv[++i];
            archSet = true;
        } else if (arg.rfind("--arch=", 0) == 0) {
            archName = arg.substr(6);
            archSet = true;
        } else if (arg == "--sleigh") {
            if (i + 1 >= argc) {
                std::cerr << "error: --sleigh requires a spec file path\n";
                exitCode = 2; return false;
            }
            sleighPath = argv[++i];
            if (sleighPath.empty()) {
                std::cerr << "error: --sleigh requires a spec file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--sleigh=", 0) == 0) {
            sleighPath = arg.substr(9);
            if (sleighPath.empty()) {
                std::cerr << "error: --sleigh requires a spec file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--sleigh-cspec") {
            if (i + 1 >= argc) {
                std::cerr << "error: --sleigh-cspec requires a file path\n";
                exitCode = 2; return false;
            }
            sleighCspecPath = argv[++i];
            if (sleighCspecPath.empty()) {
                std::cerr << "error: --sleigh-cspec requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--sleigh-cspec=", 0) == 0) {
            sleighCspecPath = arg.substr(15);
            if (sleighCspecPath.empty()) {
                std::cerr << "error: --sleigh-cspec requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--sleigh-variant") {
            if (i + 1 >= argc) {
                std::cerr << "error: --sleigh-variant requires a variant name\n";
                exitCode = 2; return false;
            }
            sleighVariant = argv[++i];
            if (sleighVariant.empty()) {
                std::cerr << "error: --sleigh-variant requires a variant name\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--sleigh-variant=", 0) == 0) {
            sleighVariant = arg.substr(17);
            if (sleighVariant.empty()) {
                std::cerr << "error: --sleigh-variant requires a variant name\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--arch-id") {
            if (i + 1 >= argc) {
                std::cerr << "error: --arch-id requires a numeric id\n";
                exitCode = 2; return false;
            }
            archIdName = argv[++i];
            archIdSet = true;
        } else if (arg.rfind("--arch-id=", 0) == 0) {
            archIdName = arg.substr(10);
            archIdSet = true;
        } else if (arg == "--plugin") {
            if (i + 1 >= argc) {
                std::cerr << "error: --plugin requires a DLL path\n";
                exitCode = 2; return false;
            }
            pluginPaths.push_back(argv[++i]);
            if (pluginPaths.back().empty()) {
                std::cerr << "error: --plugin requires a DLL path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--plugin=", 0) == 0) {
            pluginPaths.push_back(arg.substr(9));
            if (pluginPaths.back().empty()) {
                std::cerr << "error: --plugin requires a DLL path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--xrefs") {
            xrefsOut = true;
        } else if (arg == "--refs") {
            if (i + 1 >= argc) {
                std::cerr << "error: --refs requires a target (name or address)\n";
                exitCode = 2; return false;
            }
            refsTarget = argv[++i];
        } else if (arg.rfind("--refs=", 0) == 0) {
            refsTarget = arg.substr(7);
        } else if (arg == "--all") {
            all = true;
        } else if (arg == "--dump-ir") {
            dumpIr = true;
        } else if (arg == "--dump-disasm") {
            dumpDisasmFlag = true;
        } else if (arg == "--dump-cfg") {
            dumpCfg = true;
        } else if (arg == "--no-structure") {
            structure = false;
        } else if (arg == "--with-callees") {
            withCallees = true;
        } else if (arg == "--stats") {
            stats = true;
        } else if (arg == "--progress") {
            progress = true;
        } else if (arg == "--entropy") {
            entropyReport = true;
        } else if (arg == "--rtti") {
            rttiReport = true;
        } else if (arg == "--sarif") {
            if (i + 1 >= argc) {
                std::cerr << "error: --sarif requires a file path\n";
                exitCode = 2; return false;
            }
            sarifPath = argv[++i];
            if (sarifPath.empty()) {
                std::cerr << "error: --sarif requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--sarif=", 0) == 0) {
            sarifPath = arg.substr(8);
            if (sarifPath.empty()) {
                std::cerr << "error: --sarif requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--sarif-in") {
            if (i + 2 >= argc) {
                std::cerr << "error: --sarif-in requires SARIF and DB paths\n";
                exitCode = 2; return false;
            }
            // Sequential ++i: two argv[++i] in one expression have
            // unspecified evaluation order and can swap the operands.
            const std::string report = argv[++i];
            const std::string db = argv[++i];
            if (report.empty() || db.empty()) {
                std::cerr << "error: --sarif-in requires SARIF and DB paths\n";
                exitCode = 2; return false;
            }
            sarifInOps.emplace_back(report, db);
        } else if (arg.rfind("--sarif-in=", 0) == 0) {
            const std::string report = arg.substr(10);
            if (report.empty() || i + 1 >= argc) {
                std::cerr << "error: --sarif-in requires SARIF and DB paths\n";
                exitCode = 2; return false;
            }
            const std::string db = argv[++i];
            if (db.empty()) {
                std::cerr << "error: --sarif-in requires SARIF and DB paths\n";
                exitCode = 2; return false;
            }
            sarifInOps.emplace_back(report, db);
        } else if (arg == "--sarif-out") {
            if (i + 2 >= argc) {
                std::cerr << "error: --sarif-out requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
            // Sequential ++i: two argv[++i] in one expression have
            // unspecified evaluation order and can swap the operands.
            const std::string db = argv[++i];
            const std::string out = argv[++i];
            if (db.empty() || out.empty()) {
                std::cerr << "error: --sarif-out requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
            sarifOutOps.emplace_back(db, out);
        } else if (arg.rfind("--sarif-out=", 0) == 0) {
            const std::string db = arg.substr(12);
            if (db.empty() || i + 1 >= argc) {
                std::cerr << "error: --sarif-out requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
            const std::string out = argv[++i];
            if (out.empty()) {
                std::cerr << "error: --sarif-out requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
            sarifOutOps.emplace_back(db, out);
        } else if (arg == "--unpack") {
            if (i + 1 >= argc) {
                std::cerr << "error: --unpack requires an address\n";
                exitCode = 2; return false;
            }
            unpackEntry = argv[++i];
        } else if (arg.rfind("--unpack=", 0) == 0) {
            unpackEntry = arg.substr(9);
        } else if (arg == "--unpack-dump") {
            if (i + 1 >= argc) {
                std::cerr << "error: --unpack-dump requires ADDR:SIZE\n";
                exitCode = 2; return false;
            }
            unpackDump = argv[++i];
        } else if (arg.rfind("--unpack-dump=", 0) == 0) {
            unpackDump = arg.substr(14);
        } else if (arg == "--unpack-out") {
            if (i + 1 >= argc) {
                std::cerr << "error: --unpack-out requires a file path\n";
                exitCode = 2; return false;
            }
            unpackOut = argv[++i];
        } else if (arg.rfind("--unpack-out=", 0) == 0) {
            unpackOut = arg.substr(13);
        } else if (arg == "--unpack-max-steps") {
            if (i + 1 >= argc) {
                std::cerr << "error: --unpack-max-steps requires a count\n";
                exitCode = 2; return false;
            }
            unpackMaxSteps = argv[++i];
        } else if (arg.rfind("--unpack-max-steps=", 0) == 0) {
            unpackMaxSteps = arg.substr(19);
        } else if (arg == "--jobs") {
            if (i + 1 >= argc) {
                std::cerr << "error: --jobs requires an argument\n";
                exitCode = 2; return false;
            }
            jobsArg = argv[++i];
            jobsSet = true;
        } else if (arg.rfind("--jobs=", 0) == 0) {
            jobsArg = arg.substr(7);
            jobsSet = true;
            if (jobsArg.empty()) {
                std::cerr << "error: --jobs requires a worker count\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--depth") {
            if (i + 1 >= argc) {
                std::cerr << "error: --depth requires an argument\n";
                exitCode = 2; return false;
            }
            depthArg = argv[++i];
            depthSet = true;
        } else if (arg.rfind("--depth=", 0) == 0) {
            depthArg = arg.substr(8);
            depthSet = true;
            if (depthArg.empty()) {
                std::cerr << "error: --depth requires a depth limit\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--list-callees") {
            listCallees = true;
        } else if (arg == "--list-callers") {
            listCallers = true;
        } else if (arg == "--dot") {
            dotOut = true;
        } else if (arg == "--path") {
            if (i + 2 >= argc) {
                std::cerr << "error: --path requires FROM and TO arguments\n";
                exitCode = 2; return false;
            }
            pathFrom = argv[++i];
            pathTo = argv[++i];
            pathQuery = true;
        } else if (arg == "--emulate") {
            if (i + 1 >= argc) {
                std::cerr << "error: --emulate requires a function argument\n";
                exitCode = 2; return false;
            }
            emulateWanted = argv[++i];
            collectEmuArgs = true;
        } else if (arg.rfind("--emulate=", 0) == 0) {
            emulateWanted = arg.substr(10);
            if (emulateWanted.empty()) {
                std::cerr << "error: --emulate requires a function argument\n";
                exitCode = 2; return false;
            }
            collectEmuArgs = true;
        } else if (arg == "--transitive") {
            transitive = true;
        } else if (arg == "--rename") {
            if (i + 1 >= argc) {
                std::cerr << "error: --rename requires OLD=NEW\n";
                exitCode = 2; return false;
            }
            const std::string spec = argv[++i];
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --rename requires OLD=NEW\n";
                exitCode = 2; return false;
            }
            renames.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg.rfind("--rename=", 0) == 0) {
            const std::string spec = arg.substr(9);
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --rename requires OLD=NEW\n";
                exitCode = 2; return false;
            }
            renames.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg == "--type") {
            if (i + 1 >= argc) {
                std::cerr << "error: --type requires FUNC=SIG\n";
                exitCode = 2; return false;
            }
            const std::string spec = argv[++i];
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --type requires FUNC=SIG\n";
                exitCode = 2; return false;
            }
            typeSpecs.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg.rfind("--type=", 0) == 0) {
            const std::string spec = arg.substr(7);
            const size_t eq = spec.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 == spec.size()) {
                std::cerr << "error: --type requires FUNC=SIG\n";
                exitCode = 2; return false;
            }
            typeSpecs.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg == "--save") {
            if (i + 1 >= argc) {
                std::cerr << "error: --save requires a file path\n";
                exitCode = 2; return false;
            }
            savePath = argv[++i];
            if (savePath.empty()) {
                std::cerr << "error: --save requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--save=", 0) == 0) {
            savePath = arg.substr(7);
            if (savePath.empty()) {
                std::cerr << "error: --save requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--load") {
            if (i + 1 >= argc) {
                std::cerr << "error: --load requires a file path\n";
                exitCode = 2; return false;
            }
            loadPath = argv[++i];
            if (loadPath.empty()) {
                std::cerr << "error: --load requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--load=", 0) == 0) {
            loadPath = arg.substr(7);
            if (loadPath.empty()) {
                std::cerr << "error: --load requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--retypes") {
            if (i + 1 >= argc) {
                std::cerr << "error: --retypes requires a file path\n";
                exitCode = 2; return false;
            }
            retypesPath = argv[++i];
            if (retypesPath.empty()) {
                std::cerr << "error: --retypes requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--retypes=", 0) == 0) {
            retypesPath = arg.substr(10);
            if (retypesPath.empty()) {
                std::cerr << "error: --retypes requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--retypes-out") {
            if (i + 1 >= argc) {
                std::cerr << "error: --retypes-out requires a file path\n";
                exitCode = 2; return false;
            }
            retypesOutPath = argv[++i];
            if (retypesOutPath.empty()) {
                std::cerr << "error: --retypes-out requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--retypes-out=", 0) == 0) {
            retypesOutPath = arg.substr(14);
            if (retypesOutPath.empty()) {
                std::cerr << "error: --retypes-out requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--trace") {
            if (i + 1 >= argc) {
                std::cerr << "error: --trace requires a file path\n";
                exitCode = 2; return false;
            }
            tracePath = argv[++i];
            if (tracePath.empty()) {
                std::cerr << "error: --trace requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--trace=", 0) == 0) {
            tracePath = arg.substr(8);
            if (tracePath.empty()) {
                std::cerr << "error: --trace requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--replay") {
            if (i + 1 >= argc) {
                std::cerr << "error: --replay requires a file path\n";
                exitCode = 2; return false;
            }
            replayPath = argv[++i];
            if (replayPath.empty()) {
                std::cerr << "error: --replay requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--replay=", 0) == 0) {
            replayPath = arg.substr(9);
            if (replayPath.empty()) {
                std::cerr << "error: --replay requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--rewind") {
            if (i + 1 >= argc) {
                std::cerr << "error: --rewind requires a record count\n";
                exitCode = 2; return false;
            }
            Addr n = 0;
            if (!parseAddress(argv[++i], n)) {
                std::cerr << "error: --rewind requires a record count\n";
                exitCode = 2; return false;
            }
            rewindSteps = n;
            rewindSet = true;
        } else if (arg.rfind("--rewind=", 0) == 0) {
            Addr n = 0;
            if (!parseAddress(arg.substr(9), n)) {
                std::cerr << "error: --rewind requires a record count\n";
                exitCode = 2; return false;
            }
            rewindSteps = n;
            rewindSet = true;
        } else if (arg == "--rewind-to") {
            if (i + 1 >= argc) {
                std::cerr << "error: --rewind-to requires an address\n";
                exitCode = 2; return false;
            }
            if (!parseAddress(argv[++i], rewindToAddr)) {
                std::cerr << "error: --rewind-to requires an address\n";
                exitCode = 2; return false;
            }
            rewindToSet = true;
        } else if (arg.rfind("--rewind-to=", 0) == 0) {
            if (!parseAddress(arg.substr(12), rewindToAddr)) {
                std::cerr << "error: --rewind-to requires an address\n";
                exitCode = 2; return false;
            }
            rewindToSet = true;
        } else if (arg == "--diff") {
            if (i + 2 >= argc) {
                std::cerr << "error: --diff requires two input files\n";
                exitCode = 2; return false;
            }
            diffPathA = argv[++i];
            diffPathB = argv[++i];
            if (diffPathA.empty() || diffPathB.empty()) {
                std::cerr << "error: --diff requires two input files\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--diff=", 0) == 0) {
            diffPathA = arg.substr(7);
            if (diffPathA.empty() || i + 1 >= argc) {
                std::cerr << "error: --diff requires two input files\n";
                exitCode = 2; return false;
            }
            diffPathB = argv[++i];
            if (diffPathB.empty()) {
                std::cerr << "error: --diff requires two input files\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--min-score") {
            if (i + 1 >= argc) {
                std::cerr << "error: --min-score requires a value (0..1)\n";
                exitCode = 2; return false;
            }
            const std::string spec = argv[++i];
            char* end = nullptr;
            const double v = std::strtod(spec.c_str(), &end);
            if (spec.empty() || end != spec.c_str() + spec.size() ||
                !(v >= 0.0 && v <= 1.0)) {
                std::cerr << "error: --min-score requires a value (0..1)\n";
                exitCode = 2; return false;
            }
            diffMinScore = v;
        } else if (arg.rfind("--min-score=", 0) == 0) {
            const std::string spec = arg.substr(12);
            char* end = nullptr;
            const double v = std::strtod(spec.c_str(), &end);
            if (spec.empty() || end != spec.c_str() + spec.size() ||
                !(v >= 0.0 && v <= 1.0)) {
                std::cerr << "error: --min-score requires a value (0..1)\n";
                exitCode = 2; return false;
            }
            diffMinScore = v;
        } else if (arg == "--diff-limit") {
            if (i + 1 >= argc) {
                std::cerr << "error: --diff-limit requires a count\n";
                exitCode = 2; return false;
            }
            Addr n = 0;
            const std::string spec = argv[++i];
            if (!parseAddress(spec, n) || n > 4096) {
                std::cerr << "error: --diff-limit must be between 1 and 4096\n";
                exitCode = 2; return false;
            }
            diffLimit = static_cast<unsigned>(n);
        } else if (arg == "--diff-json") {
            diffJson = true;
        } else if (arg == "--diff-lsh") {
            diffLsh = true;
        } else if (arg.rfind("--diff-limit=", 0) == 0) {
            const std::string spec = arg.substr(13);
            Addr n = 0;
            if (!parseAddress(spec, n) || n > 4096) {
                std::cerr << "error: --diff-limit must be between 1 and 4096\n";
                exitCode = 2; return false;
            }
            diffLimit = static_cast<unsigned>(n);
        } else if (arg == "--sig") {
            if (i + 1 >= argc) {
                std::cerr << "error: --sig requires a file path\n";
                exitCode = 2; return false;
            }
            sigPath = argv[++i];
            if (sigPath.empty()) {
                std::cerr << "error: --sig requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--sig=", 0) == 0) {
            sigPath = arg.substr(6);
            if (sigPath.empty()) {
                std::cerr << "error: --sig requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--sig-build") {
            if (i + 1 >= argc) {
                std::cerr << "error: --sig-build requires a file path\n";
                exitCode = 2; return false;
            }
            sigBuildPath = argv[++i];
            if (sigBuildPath.empty()) {
                std::cerr << "error: --sig-build requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--sig-build=", 0) == 0) {
            sigBuildPath = arg.substr(12);
            if (sigBuildPath.empty()) {
                std::cerr << "error: --sig-build requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--sig-build-binary") {
            sigBuildBinary = true;
        } else if (arg.rfind("--meta-", 0) == 0) {
            // --meta-export/--meta-import share one helper (keeps this
            // chain under MSVC's nested-block limit — see
            // parseMetaFlag).
            if (!parseMetaFlag(arg, argv, i, argc, metaExportPath,
                               metaImportPath, exitCode))
                return false;
        } else if (arg == "--reproj") {
            if (i + 1 >= argc) {
                std::cerr << "error: --reproj requires a file path\n";
                exitCode = 2; return false;
            }
            reprojPath = argv[++i];
            if (reprojPath.empty()) {
                std::cerr << "error: --reproj requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--reproj=", 0) == 0) {
            reprojPath = arg.substr(9);
            if (reprojPath.empty()) {
                std::cerr << "error: --reproj requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--reproj-info") {
            if (i + 1 >= argc) {
                std::cerr << "error: --reproj-info requires a file path\n";
                exitCode = 2; return false;
            }
            reprojInfoPath = argv[++i];
            if (reprojInfoPath.empty()) {
                std::cerr << "error: --reproj-info requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--reproj-info=", 0) == 0) {
            reprojInfoPath = arg.substr(13);
            if (reprojInfoPath.empty()) {
                std::cerr << "error: --reproj-info requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--reproj-export") {
            if (i + 2 >= argc) {
                std::cerr << "error: --reproj-export requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
            reprojExportDb = argv[++i];
            reprojExportOut = argv[++i];
            if (reprojExportDb.empty() || reprojExportOut.empty()) {
                std::cerr << "error: --reproj-export requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--reproj-export=", 0) == 0) {
            reprojExportDb = arg.substr(16);
            if (reprojExportDb.empty() || i + 1 >= argc) {
                std::cerr << "error: --reproj-export requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
            reprojExportOut = argv[++i];
            if (reprojExportOut.empty()) {
                std::cerr << "error: --reproj-export requires DB and OUT paths\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--reproj-search") {
            if (i + 2 >= argc) {
                std::cerr << "error: --reproj-search requires FILE and PATTERN\n";
                exitCode = 2; return false;
            }
            reprojSearchPath = argv[++i];
            reprojSearchPattern = argv[++i];
            if (reprojSearchPath.empty() || reprojSearchPattern.empty()) {
                std::cerr << "error: --reproj-search requires FILE and PATTERN\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--reproj-search=", 0) == 0) {
            reprojSearchPath = arg.substr(16);
            if (reprojSearchPath.empty() || i + 1 >= argc) {
                std::cerr << "error: --reproj-search requires FILE and PATTERN\n";
                exitCode = 2; return false;
            }
            reprojSearchPattern = argv[++i];
            if (reprojSearchPattern.empty()) {
                std::cerr << "error: --reproj-search requires FILE and PATTERN\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--db-decompile") {
            if (i + 1 >= argc) {
                std::cerr << "error: --db-decompile requires a file path\n";
                exitCode = 2; return false;
            }
            dbDecompilePath = argv[++i];
            if (dbDecompilePath.empty()) {
                std::cerr << "error: --db-decompile requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--db-decompile=", 0) == 0) {
            dbDecompilePath = arg.substr(15);
            if (dbDecompilePath.empty()) {
                std::cerr << "error: --db-decompile requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--db-", 0) == 0) {
            // --db-decompile was handled above; every other --db-* op is
            // parsed by the helper (keeps this chain under MSVC's
            // nested-block limit — see parseDbOpFlag).
            if (!parseDbOpFlag(arg, argv, i, argc, dbOps, exitCode))
                return false;
        } else if (arg == "--mcp") {
            mcpMode = true;
        } else if (arg == "--rpc") {
            rpcMode = true;
        } else if (arg == "--output") {
            if (i + 1 >= argc) {
                std::cerr << "error: --output requires an argument\n";
                exitCode = 2; return false;
            }
            outputPath = argv[++i];
            if (outputPath.empty()) {
                std::cerr << "error: --output requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg.rfind("--output=", 0) == 0) {
            outputPath = arg.substr(9);
            if (outputPath.empty()) {
                std::cerr << "error: --output requires a file path\n";
                exitCode = 2; return false;
            }
        } else if (arg == "--func") {
            if (i + 1 >= argc) {
                std::cerr << "error: --func requires an argument\n";
                exitCode = 2; return false;
            }
            wanted = argv[++i];
            funcSet = true;
        } else if (arg.rfind("--func=", 0) == 0) {
            wanted = arg.substr(7);
            funcSet = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "error: unknown option '" << arg << "'\n";
            exitCode = 2; return false;
        } else if (collectEmuArgs) {
            Addr value = 0;
            if (emuArgs.size() < 8 && parseAddress(arg, value)) {
                emuArgs.push_back(value);
            } else if (path.empty() && !parseAddress(arg, value)) {
                // Non-numeric token (or 8 args already collected): the
                // input path, not another argument.
                path = arg;
                collectEmuArgs = false;
            } else if (emuArgs.size() >= 8 && parseAddress(arg, value)) {
                std::cerr << "error: --emulate accepts at most 8 arguments\n";
                exitCode = 2; return false;
            } else {
                std::cerr << "error: more than one input file\n";
                exitCode = 2; return false;
            }
        } else if (path.empty()) {
            path = arg;
        } else {
            std::cerr << "error: more than one input file\n";
            exitCode = 2; return false;
        }
    }
    opt.path = path;
    opt.wanted = wanted;
    opt.list = list;
    opt.listObjects = listObjects;
    opt.listStrings = listStrings;
    opt.jsonOut = jsonOut;
    opt.fidOut = fidOut;
    opt.searchPattern = searchPattern;
    opt.searchSection = searchSection;
    opt.all = all;
    opt.dumpIr = dumpIr;
    opt.dumpCfg = dumpCfg;
    opt.dumpDisasmFlag = dumpDisasmFlag;
    opt.structure = structure;
    opt.withCallees = withCallees;
    opt.outputPath = outputPath;
    opt.listCallees = listCallees;
    opt.listCallers = listCallers;
    opt.dotOut = dotOut;
    opt.pathQuery = pathQuery;
    opt.transitive = transitive;
    opt.stats = stats;
    opt.progress = progress;
    opt.entropyReport = entropyReport;
    opt.rttiReport = rttiReport;
    opt.sarifPath = sarifPath;
    opt.sarifInOps = std::move(sarifInOps);
    opt.sarifOutOps = std::move(sarifOutOps);
    opt.unpackEntry = unpackEntry;
    opt.unpackDump = unpackDump;
    opt.unpackOut = unpackOut;
    opt.unpackMaxSteps = unpackMaxSteps;
    opt.jobsArg = jobsArg;
    opt.depthArg = depthArg;
    opt.jobsSet = jobsSet;
    opt.depthSet = depthSet;
    opt.funcSet = funcSet;
    opt.pathFrom = pathFrom;
    opt.pathTo = pathTo;
    opt.emulateWanted = emulateWanted;
    opt.emuArgs = emuArgs;
    opt.renames = renames;
    opt.typeSpecs = typeSpecs;
    opt.rawBase = rawBase;
    opt.imageMode = imageMode;
    if (archSet && archIdSet) {
        std::cerr << "error: --arch and --arch-id are mutually exclusive\n";
        exitCode = 2; return false;
    }
    if (archSet) {
        dc::ArchId archId;
        if (archName.empty() || !parseArchHint(archName, archId)) {
            std::cerr << "error: --arch must be one of: rv32, rv64, x86, "
                         "x64, arm, aarch64, sleigh\n";
            exitCode = 2; return false;
        }
        opt.archHint = archId;
    }
    if (archIdSet) {
        // Plugin arch ids: 7..15 (see dc/plugin.hpp — 0/1 are hardwired
        // RV32/RV64, 3/5 are dc_x86/dc_arm, 2/4/6 reserved). The value
        // rides the same archHint channel --arch uses, so --raw raw
        // images record it and the imagepipe arch gate resolves the
        // backend through backendFor().
        dc::Addr n = 0;
        if (archIdName.empty() || !parseAddress(archIdName, n) || n < 7 ||
            n > 15) {
            std::cerr << "error: --arch-id must be an integer in 7..15 "
                         "(the plugin arch-backend range)\n";
            exitCode = 2; return false;
        }
        opt.archHint = static_cast<dc::ArchId>(n);
    }
    opt.sleighPath = sleighPath;
    opt.sleighCspecPath = sleighCspecPath;
    opt.sleighVariant = sleighVariant;
    opt.pluginPaths = pluginPaths;
    opt.xrefsOut = xrefsOut;
    opt.refsTarget = refsTarget;
    opt.savePath = savePath;
    opt.loadPath = loadPath;
    opt.retypesPath = retypesPath;
    opt.retypesOutPath = retypesOutPath;
    opt.tracePath = tracePath;
    opt.replayPath = replayPath;
    opt.rewindSteps = rewindSteps;
    opt.rewindSet = rewindSet;
    opt.rewindToAddr = rewindToAddr;
    opt.rewindToSet = rewindToSet;
    opt.diffPathA = diffPathA;
    opt.diffPathB = diffPathB;
    opt.diffMinScore = diffMinScore;
    opt.diffLimit = diffLimit;
    opt.diffJson = diffJson;
    opt.diffLsh = diffLsh;
    opt.sigPath = sigPath;
    opt.sigBuildPath = sigBuildPath;
    opt.sigBuildBinary = sigBuildBinary;
    opt.metaExportPath = metaExportPath;
    opt.metaImportPath = metaImportPath;
    opt.reprojPath = reprojPath;
    opt.reprojInfoPath = reprojInfoPath;
    opt.reprojSearchPath = reprojSearchPath;
    opt.reprojSearchPattern = reprojSearchPattern;
    opt.searchRangeStart = searchRangeStart;
    opt.searchRangeEnd = searchRangeEnd;
    opt.searchRangeSet = searchRangeSet;
    opt.reprojExportDb = reprojExportDb;
    opt.reprojExportOut = reprojExportOut;
    opt.dbDecompilePath = dbDecompilePath;
    opt.dbOps = std::move(dbOps);
    opt.mcpMode = mcpMode;
    opt.rpcMode = rpcMode;
    return true;
}

// --gdb PORT mode: prime a GdbEmu-backed engine at the resolved target,
// then serve GDB RSP over a loopback TCP socket until the client
// detaches or dies. Two input paths:
//
//   * ELF32 (default): the normal context builder (--raw/--load/
//     --rename/stripped discovery behave exactly like --emulate), an
//     RV32 dc::Emulator, Rv32GdbEmu.
//   * --image: the generic BinaryImage loader; arch dispatch picks
//     Arm64Emu+Arm64GdbEmu (AArch64), X64Emu+X64GdbEmu (x86-64),
//     Rv64Emu+Rv64GdbEmu (RV64), or a side ElfFile->Emulator for RV32
//     ELF/raw inputs (same as runImageEmulate). Other arches have no
//     engine and fail cleanly.
//
// Target resolution: a numeric --emulate/--func operand is used
// verbatim; on the ELF32 path a name goes through resolveFunction,
// on --image only numeric operands or the image entry point are
// supported (name resolution needs the full ProgramView pipeline).
// With neither flag the entry point is used. Runs in place of
// runCliParsed — decompile-only flags are ignored.
int runGdbCli(CliOptions& opt, uint32_t port) {
    if (opt.path.empty()) {
        std::cerr << "error: --gdb requires an input file\n";
        return 2;
    }

    // Target: --emulate's operand wins (it also owns emuArgs via
    // collectEmuArgs), then --func, then the image entry point.
    const std::string target =
        !opt.emulateWanted.empty() ? opt.emulateWanted
        : opt.funcSet && !opt.wanted.empty() ? opt.wanted
                                             : std::string();

    // Engines + adapter owned for the session; exactly one branch
    // below fills them. gdbEmu borrows the engine.
    std::unique_ptr<dc::Emulator> rvEmu;
    std::unique_ptr<dc::Arm64Emu> a64Emu;
    std::unique_ptr<dc::X64Emu> x64Emu;
    std::unique_ptr<dc::Rv64Emu> rv64Emu;
    std::unique_ptr<dc::GdbEmu> gdbEmu;
    dc::Addr entry = 0;

    if (opt.imageMode) {
        // ---- --image: generic BinaryImage load (same chain as
        // runImagePipeline's load step) ----
        dc::Result<dc::BinaryImage> imgRes;
        if (opt.rawBase) {
            dc::RawImageOptions rawOpts;
            rawOpts.base = *opt.rawBase;
            if (opt.archHint) rawOpts.arch = *opt.archHint;
            imgRes = dc::BinaryImage::loadRawImage(opt.path, rawOpts);
        } else {
            imgRes = dc::BinaryImage::load(opt.path);
        }
        if (!imgRes) {
            std::cerr << "error: " << imgRes.error << "\n";
            return 1;
        }
        dc::BinaryImage img = std::move(imgRes.value);

        if (!target.empty()) {
            if (dc::Addr numeric = 0; parseAddress(target, numeric)) {
                entry = numeric;
            } else {
                std::cerr << "error: --gdb --image: only numeric targets "
                             "(or the image entry point) are supported\n";
                return 2;
            }
        } else {
            entry = img.entry();
        }

        switch (img.arch()) {
        case dc::ArchId::AARCH64: {
            a64Emu = std::make_unique<dc::Arm64Emu>();
            if (!gdbMapImageSegments(img, *a64Emu) ||
                !gdbMapEmuStack(*a64Emu)) {
                std::cerr << "error: --gdb: failed to map image memory\n";
                return 1;
            }
            gdbEmu = std::make_unique<dc::Arm64GdbEmu>(*a64Emu);
            break;
        }
        case dc::ArchId::X64: {
            x64Emu = std::make_unique<dc::X64Emu>();
            if (!gdbMapImageSegments(img, *x64Emu) ||
                !gdbMapEmuStack(*x64Emu)) {
                std::cerr << "error: --gdb: failed to map image memory\n";
                return 1;
            }
            gdbEmu = std::make_unique<dc::X64GdbEmu>(*x64Emu);
            break;
        }
        case dc::ArchId::RV64: {
            rv64Emu = std::make_unique<dc::Rv64Emu>();
            if (!gdbMapImageSegments(img, *rv64Emu) ||
                !gdbMapEmuStack(*rv64Emu)) {
                std::cerr << "error: --gdb: failed to map image memory\n";
                return 1;
            }
            gdbEmu = std::make_unique<dc::Rv64GdbEmu>(*rv64Emu);
            break;
        }
        case dc::ArchId::RV32: {
            // RV32 --image: the GDB stub's RV32 engine is the ELF32
            // Emulator, so reload through ElfFile exactly like
            // runImageEmulate does (ELF32 via --image, or --raw flat
            // binaries; IHex/S-Record report RV32 too but fail to load).
            dc::Result<dc::ElfFile> elfRes =
                opt.rawBase ? dc::ElfFile::loadRaw(opt.path, *opt.rawBase)
                            : dc::ElfFile::load(opt.path);
            if (!elfRes) {
                std::cerr << "error: --gdb: " << elfRes.error << "\n";
                return 1;
            }
            auto emu = dc::Emulator::create(elfRes.value);
            if (!emu) {
                std::cerr << "error: " << emu.error << "\n";
                return 1;
            }
            rvEmu = std::make_unique<dc::Emulator>(std::move(emu.value));
            gdbEmu = std::make_unique<dc::Rv32GdbEmu>(*rvEmu);
            break;
        }
        default:
            std::cerr << "error: --gdb --image: no GDB stub support for "
                         "arch "
                      << static_cast<int>(img.arch()) << " (AArch64, "
                         "x86-64, RV64, and RV32 are supported)\n";
            return 2;
        }
    } else {
        // ---- ELF32 path: unchanged RV32 flow ----
        PipelineContext ctx;
        const int rc = buildContext(opt, ctx);
        if (rc != 0) return rc;
        if (!ctx.elf) {
            std::cerr << "error: --gdb: failed to load '" << opt.path
                      << "'\n";
            return 1;
        }

        if (!target.empty()) {
            if (dc::Addr numeric = 0; parseAddress(target, numeric)) {
                entry = numeric;
            } else {
                int code = 0;
                const dc::ElfSymbol* sym =
                    resolveFunction(ctx.functions, *ctx.elf, target, code);
                if (!sym) return code;
                entry = sym->value;
            }
        } else {
            entry = ctx.elf->entry();
        }

        auto emu = dc::Emulator::create(*ctx.elf);
        if (!emu) {
            std::cerr << "error: " << emu.error << "\n";
            return 1;
        }
        rvEmu = std::make_unique<dc::Emulator>(std::move(emu.value));
        gdbEmu = std::make_unique<dc::Rv32GdbEmu>(*rvEmu);
    }

    dc::GdbTcpListener listener;
    std::string err;
    if (!listener.listen(static_cast<uint16_t>(port), err)) {
        std::cerr << "error: gdb: " << err << "\n";
        return 1;
    }
    std::fprintf(stderr, "gdb: listening on 127.0.0.1:%u\n",
                 static_cast<unsigned>(listener.port()));

    auto conn = listener.accept(err);
    if (!conn) {
        std::cerr << "error: gdb: " << err << "\n";
        return 1;
    }
    dc::GdbRspServer server(*conn, *gdbEmu);
    // Third arg: the input path is served to GDB over
    // qXfer:exec-file:read so `info files`/solib bookkeeping see a real
    // exec-file instead of an anonymous stub target. emuArgs are
    // full-width Addr values — the adapters prime the arch's argument
    // registers (a0..a7 / x0..x7 / SysV rdi..) from them.
    return server.serve(entry, opt.emuArgs, opt.path);
}

}  // namespace clidetail
}  // namespace dc

using namespace dc::clidetail;

int main(int argc, char** argv) {
    // --gdb PORT is peeled off here rather than inside parseCliArgs:
    // CliOptions (cli_internal.hpp) has no gdb field and runCliParsed
    // (pipeline.cpp) owns the decompile dispatch, so the flag is
    // stripped from argv up front and handled by runGdbCli below.
    // Supports "--gdb PORT" and "--gdb=PORT".
    uint32_t gdbPort = 0;
    bool gdbMode = false;
    {
        std::vector<std::string> kept;
        kept.reserve(static_cast<size_t>(argc));
        kept.emplace_back(argv[0]);
        for (int i = 1; i < argc; ++i) {
            const std::string a = argv[i];
            std::string portText;
            bool isGdb = false;
            if (a == "--gdb") {
                if (i + 1 >= argc) {
                    std::cerr << "error: --gdb requires a port\n";
                    return 2;
                }
                portText = argv[++i];
                isGdb = true;
            } else if (a.rfind("--gdb=", 0) == 0) {
                portText = a.substr(6);
                isGdb = true;
            }
            if (isGdb) {
                if (gdbMode) {
                    std::cerr << "error: --gdb given more than once\n";
                    return 2;
                }
                dc::Addr p = 0;
                if (portText.empty() || !parseAddress(portText, p) ||
                    p > 65535) {
                    std::cerr << "error: --gdb requires a port (0-65535)\n";
                    return 2;
                }
                gdbPort = static_cast<uint32_t>(p);
                gdbMode = true;
                continue;
            }
            kept.push_back(a);
        }
        if (gdbMode) {
            std::vector<char*> pargv;
            pargv.reserve(kept.size());
            for (std::string& s : kept) pargv.push_back(s.data());
            CliOptions opt;
            int parseCode = 0;
            if (!parseCliArgs(static_cast<int>(pargv.size()), pargv.data(),
                              opt, parseCode))
                return parseCode;
            if (opt.mcpMode || opt.rpcMode || !opt.sarifPath.empty() ||
                !opt.sarifInOps.empty() || !opt.sarifOutOps.empty()) {
                std::cerr << "error: --gdb cannot be combined with "
                             "--mcp/--rpc/--sarif/--sarif-in/--sarif-out\n";
                return 2;
            }
            return runGdbCli(opt, gdbPort);
        }
    }

    CliOptions opt;
    int parseCode = 0;
    if (!parseCliArgs(argc, argv, opt, parseCode)) return parseCode;

    // --mcp: JSON-RPC 2.0 server on stdin/stdout. Takes over before any
    // pipeline work; the positional path (optional), --raw base, --image,
    // --arch/--arch-id, and the image backend-selection flags become the
    // default tool-call target. Other decompile flags are ignored.
    // Tool calls run in-process through runCliInProcess, which reuses a
    // cached PipelineContext across calls; it falls back to spawning a
    // child CLI whenever in-process execution is unavailable.
    if (opt.mcpMode) {
        auto cache = std::make_shared<CliSessionCache>();
        dc::McpTargetDefaults targetDefaults;
        targetDefaults.image = opt.imageMode;
        targetDefaults.arch = opt.archHint;
        const auto appendImageArg = [&targetDefaults](
                const char* flag, const std::string& value) {
            targetDefaults.imageArgs.push_back(flag);
            targetDefaults.imageArgs.push_back(value);
        };
        if (!opt.sleighPath.empty()) appendImageArg("--sleigh", opt.sleighPath);
        if (!opt.sleighCspecPath.empty())
            appendImageArg("--sleigh-cspec", opt.sleighCspecPath);
        if (!opt.sleighVariant.empty())
            appendImageArg("--sleigh-variant", opt.sleighVariant);
        for (const std::string& plugin : opt.pluginPaths)
            appendImageArg("--plugin", plugin);
        return dc::runMcpServer(
            dc::currentExePath(), argv[0], opt.path, opt.rawBase,
            [cache](const std::vector<std::string>& a) {
                return runCliInProcess(*cache, a);
            }, targetDefaults);
    }

    // --rpc: VS Code extension daemon — newline-delimited JSON on
    // stdin/stdout. Takes over before any pipeline work; the optional
    // positional path becomes the default binary for calls that omit
    // params.elf, and --raw applies to every session.
    if (opt.rpcMode) {
        return runRpcServer(opt);
    }

    return runCliParsed(opt, nullptr);
}
