#pragma once

// Private internals shared by the src/cli/*.cpp translation units (the
// riscv-decomp executable driver split out of the monolithic
// src/main.cpp). Everything here used to live in an anonymous namespace
// inside main.cpp; it is NOT part of libdc's public API in include/dc/.
// `namespace clidetail` (rather than dc::detail) keeps these names out of
// both the dc:: namespace proper and the emit/passes detail namespaces,
// so they cannot collide with symbols in other translation units.

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/dwarf.hpp"
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/firmware_profiles.hpp"
#include "dc/gopcln.hpp"
#include "dc/image.hpp"  // BinaryImage (PluginBridge::init takes it by value)
#include "dc/interp.hpp"
#include "dc/ir.hpp"
#include "dc/mcp.hpp"
#include "dc/passes.hpp"
#include "dc/pdb.hpp"
#include "dc/plugin.hpp"
#include "dc/program_view.hpp"
#include "dc/project.hpp"
#include "dc/retrace.hpp"
#include "dc/resig.hpp"
#include "dc/retypes.hpp"
#include "dc/riscv.hpp"
#include "dc/rust.hpp"
#include "dc/script.hpp"
#include "dc/sig.hpp"
#include "dc/vtable.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dc {
class BinaryImage;  // fwd: image.hpp (runImagePipeline/runReprojBuildImage args)
class ReprojDb;  // fwd: db.hpp (fns below only name the type)
struct Operation;  // fwd: collab.hpp (recordDbOpsToReops arg)
namespace clidetail {

// ---------------------------------------------------------------------------
// Shared small helpers (defined in callgraph.cpp)
// ---------------------------------------------------------------------------

std::string hexAddr(Addr addr);
std::string hexPlain(Addr addr);
bool parseAddress(const std::string& text, Addr& value);
// Parses an --arch operand ("rv32"/"rv64"/"x86"/"x64"/"x86-64"/"arm"/
// "arm64"/"aarch64", case-insensitive) into an ArchId. Returns false on
// unknown names. Defined in imagepipe.cpp.
bool parseArchHint(const std::string& name, ArchId& out);
// Returns true if `path` starts with an ELF64 header (\x7fELF, EI_CLASS=2).
// Defined in imagepipe.cpp.
bool isElf64File(const std::string& path);
struct CliOptions;
// Returns true when --emulate / --gdb should take the generic BinaryImage
// engine path (explicit --image, non-RV32 --raw --arch, or ELF64 input).
// Defined in imagepipe.cpp.
bool shouldUseImageEmuPath(const CliOptions& opt);
std::string trimSpaces(const std::string& s);

// ---------------------------------------------------------------------------
// Call graph / symbol & data resolution (callgraph.cpp)
// ---------------------------------------------------------------------------

void collectCallTargets(const dc::Function& fn, std::vector<Addr>& targets);

// Resolves an absolute address to the data item it denotes: a named object
// (interior addresses report `name+off`) or a discovered string. Used by
// --xrefs (per-function outgoing refs) and --refs (incoming references to a
// target). obj/str identify the owner for --refs matching.
struct DataRef {
    std::string text;
    const dc::ElfSymbol* obj = nullptr;
    const dc::ElfString* str = nullptr;
};

DataRef describeDataRef(const dc::ProgramView& elf, Addr addr);

struct CallGraph {
    std::unordered_map<Addr, std::vector<Addr>> callees;
    std::unordered_map<Addr, std::vector<Addr>> callers;
    std::unordered_map<Addr, const dc::ElfSymbol*> byAddr;
    std::unordered_map<Addr, std::string> labels;
    Addr nextIndirect = 0x80000000;
};

CallGraph buildCallGraph(const dc::ProgramView& elf,
                         const std::vector<const dc::ElfSymbol*>& functions);

// Shared --list-callees/--list-callers/--path/--dot query handling for
// the ELF and --image pipelines (extracted from pipeline.cpp). Answers
// against an already-built graph; returns the process exit code.
struct CliOptions;  // fwd: defined below (also fwd-declared again later)
int runCallGraphQueries(const CliOptions& opt, CallGraph& graph,
                        const dc::ProgramView& view,
                        const std::vector<const dc::ElfSymbol*>& functions);

std::string nodeName(const CallGraph& graph, Addr addr);
void printEdge(const CallGraph& graph, Addr from, Addr to);

const dc::ElfSymbol* resolveFunction(const std::vector<const dc::ElfSymbol*>& functions,
                                     const dc::ProgramView& elf, const std::string& wanted,
                                     int& exitCode);

// ---------------------------------------------------------------------------
// --search PATTERN: multi-kind scan (search.cpp)
// ---------------------------------------------------------------------------
// Pattern syntax — a `prefix:` scheme selects the kind; a spec with no
// colon is the legacy masked hex byte pattern (backward compatible):
//   (bare) / bytes:DE AD ?? EF   masked hex bytes ('?' wildcards a nibble)
//   str:"hello" / str:hello      ASCII/UTF-8 substring over section bytes;
//                                hits print quoted printable context
//   imm:0x1234 / imm:-5 / imm:4660
//                                decoded-insn immediate search: matches
//                                when Insn::imm equals the operand OR the
//                                operand's decimal/0x-hex rendering is a
//                                standalone token in disasmText
//   mn:add / mn:add*             decoded mnemonic: exact insnName match,
//                                '*' suffix = prefix match (add* hits
//                                add/addi/add.uw/...)
//   re:<regex>                   std::regex (ECMAScript) over disasmText
//                                of every decoded insn
// imm:/mn:/re: linearly decode executable sections (SHF_EXECINSTR); on
// decode failure the scan resyncs two bytes later, on success it advances
// insn.length (2 for RVC, 4 otherwise). --search-in SEC restricts any
// kind to one section; for insn kinds that section is decoded regardless
// of its exec flag. Output is capped at 1000 hits + "... N more".

enum class SearchKind : uint8_t { Bytes, Str, Imm, Mn, Re };

struct SearchPattern {
    std::vector<uint8_t> value;  // pattern bits (wildcard nibbles read as 0)
    std::vector<uint8_t> mask;   // per-nibble significance (0xF = exact)
};

struct SearchSpec {
    SearchKind kind = SearchKind::Bytes;
    SearchPattern bytes;    // kind Bytes: masked value/mask nibbles
    std::string text;       // kind Str: substring; kind Mn: mnemonic
    bool mnPrefix = false;  // kind Mn: trailing '*' -> prefix match
    int32_t imm = 0;        // kind Imm: parsed operand
    std::regex re;          // kind Re: compiled pattern
};

bool parseSearchPattern(const std::string& spec, SearchPattern& out,
                        std::string& error);
bool parseSearchSpec(const std::string& spec, SearchSpec& out,
                     std::string& error);
void runSearch(const dc::ElfFile& elf, const SearchSpec& spec,
               const std::optional<std::string>& onlySection);
// --image counterpart. Returns a process-style exit code; byte/string kinds
// do not require an instruction backend, while imm:/mn:/re: do.
int runImageSearch(const dc::BinaryImage& img,
                   const dc::ImageProgramView& view, const SearchSpec& spec,
                   const std::optional<std::string>& onlySection);

struct CliOptions;  // fwd: defined below
// --reproj-search FILE PAT: same SearchSpec kinds over a .reproj
// database's stored segment bytes (standalone; no ELF input).
int runReprojSearch(const CliOptions& opt);

// ---------------------------------------------------------------------------
// IR/CFG/disassembly dumps and list/stats output (output.cpp)
// ---------------------------------------------------------------------------

void dumpIR(const dc::Function& fn);
void dumpCFG(const dc::Function& fn);
void dumpCfgDot(const dc::Function& fn);
void dumpDisasm(const dc::Function& fn);

std::string jsonEscape(const std::string& s);

// Escapes a string for embedding in a DOT quoted label/ID.
std::string dotEscape(const std::string& s);

void printList(const std::vector<const dc::ElfSymbol*>& functions);
void printStats(const std::vector<dc::Function>& built, int failures,
                double elapsedMs, const std::string& languageTag = "",
                const dc::AliasStats* alias = nullptr);
// --entropy report: sliding-window Shannon entropy over the view's
// allocated file-backed sections; prints packed-region candidates
// (heuristics.cpp).
void printEntropyReport(const dc::ProgramView& view);
// --rtti report: dc::scanRtti inventory over a BinaryImage — recovered
// RTTI type names (Itanium + MSVC) plus typeinfo/vtable correlation
// summaries (heuristics.cpp). Used by both pipeline entries: the ELF32
// path wraps the loaded ElfFile via BinaryImage::fromElf.
int printRttiReport(const dc::BinaryImage& img);

// ---------------------------------------------------------------------------
// --sarif FILE: SARIF 2.1.0 export (sarif.cpp)
// ---------------------------------------------------------------------------
// One function the decompile build loop failed on — recorded verbatim
// (name/address/error) by runPipeline/runImagePipeline's build loops.
struct SarifDecompileFailure {
    std::string name;
    dc::Addr addr = 0;
    std::string error;
};

// One real detected condition worth a SARIF result. ruleId selects the
// rule metadata/level; addr anchors the finding in the input image (0 =
// artifact-level). section/sizeBytes/peakEntropy carry the
// high-entropy-region details when the finding came from scanEntropy.
struct SarifFinding {
    std::string ruleId;
    std::string level;  // SARIF level: "error" | "warning" | "note"
    std::string message;
    dc::Addr addr = 0;
    std::string section;
    size_t sizeBytes = 0;
    double peakEntropy = -1.0;
};

// Converts recorded decompile failures into "decompile-failed" findings.
std::vector<SarifFinding> sarifDecompileFindings(
    const std::vector<SarifDecompileFailure>& failures);
// Runs dc::scanEntropy over the view and converts each region into a
// "high-entropy-region" warning finding (same scan --entropy prints).
std::vector<SarifFinding> sarifEntropyFindings(const dc::ProgramView& view);
// Structural / indirect-control-flow findings extracted from lifted IR:
// unresolved-indirect-jump (warning), unresolved-indirect-call (note),
// and syscall-site (note).
std::vector<SarifFinding> sarifFunctionFindings(
    const std::vector<dc::Function>& built);
// Writes the SARIF 2.1.0 log: $schema/version, one run whose
// tool.driver is "riscv-decomp" with rules[] metadata, run.properties
// carrying inventory stats (attempted/decompiled/failure counts — meta
// stats are NOT results), and one result per finding
// (physicalLocation.artifactLocation.uri = artifactPath; the vaddr and
// section travel in result.properties since binary inputs have no line
// mapping). `path` is the output file; `view` feeds the entropy scan.
// Returns a process-style exit code (0 ok / 1 io failure).
int writeSarifReport(const std::string& path, const dc::ProgramView& view,
                     const std::string& artifactPath,
                     const std::vector<SarifDecompileFailure>& failures,
                     size_t functionsAttempted, size_t functionsBuilt);
// Extended overload that also includes structural/indirect-flow findings
// from already-built Function IRs.
int writeSarifReport(const std::string& path, const dc::ProgramView& view,
                     const std::string& artifactPath,
                     const std::vector<SarifDecompileFailure>& failures,
                     size_t functionsAttempted, size_t functionsBuilt,
                     const std::vector<dc::Function>& built);

// ---------------------------------------------------------------------------
// Heuristic symbol naming for stripped binaries (heuristics.cpp)
// ---------------------------------------------------------------------------

const std::unordered_set<std::string>& abiRegSpellings();
bool isGeneratedSymbolName(const std::string& nm);
void applyHeuristicNames(std::vector<const dc::ElfSymbol*>& functions,
                         std::vector<dc::ElfSymbol>& discovered,
                         dc::ElfFile& elf);
void applyMainDetection(const std::vector<const dc::ElfSymbol*>& functions,
                        std::vector<dc::ElfSymbol>& discovered,
                        dc::ElfFile& elf);

// ---------------------------------------------------------------------------
// Language detection / metadata enrichment (heuristics.cpp): Go pclntab
// parsing and Rust fingerprinting, surfaced as a one-line `language:` hint
// and used to seed function names / recovered string tables.
// ---------------------------------------------------------------------------

struct LanguageInfo {
    enum class Kind : uint8_t { Unknown, Go, Rust } kind = Kind::Unknown;
    std::string hint;   // "language: ..." one-liner for stderr/stdout
    std::string tag;    // "go" | "rust" | "unknown" — printStats token
    std::optional<dc::GoPclnTab> go;   // parsed pclntab when kind==Go
    dc::RustFingerprint rust;          // fingerprint when kind==Rust
};

// Detect the source language of an image. Go wins when a valid pclntab is
// found (an authoritative function table); otherwise the Rust fingerprint
// decides. Cheap enough to run unconditionally on every pipeline entry.
LanguageInfo detectLanguage(const dc::ProgramView& view);

// Convert decoded pclntab functions into ElfSymbol-shaped discovered-
// function records (entry=address, size=extent clamped to the containing
// section, info=STB_GLOBAL|STT_FUNC so buildFunction emits a real
// prototype). Names are fully qualified (pkg/path.fn); callers sanitize
// them like every other symbol. Returns the number of records appended.
size_t goPclnFunctions(const dc::GoPclnTab& tab,
                       std::vector<dc::ElfSymbol>& out,
                       const dc::ProgramView& view);

// Go pclntab -> emitter source info (heuristics.cpp): for one built
// Function covered by the table, records the entry file/line as a
// SourceLoc (header `/* fn @ 0xADDR (file.go:line) */` comment) and
// samples lineForPC at the function entry and every basic-block start
// to build sorted FnLineMarks rows — the same shapes .debug_line rows
// produce for DWARF, so the emitter's per-label `/* file:line */`
// comments and EmitDocument::sources file/srcLine work unchanged.
// Only fills map keys that are absent, so DWARF/project metadata keeps
// precedence and repeated calls stay idempotent.
void goPclnLineInfo(const dc::GoPclnTab& tab, const dc::Function& fn,
                    dc::FnSourceLocs& sourceLocs, dc::FnLineMarks& lineMarks);

// When `fp` indicates Rust, recover &str slices and return a ProgramView
// decorator whose strings() table additionally contains them (so the
// decompiler's string machinery — emitProgram's str_<addr> objects and
// xref comments — sees Rust strings like it sees ELF string-table
// entries). Returns nullptr when nothing was recovered.
std::unique_ptr<dc::ProgramView> rustAugmentedView(
    const dc::ProgramView& view, const dc::RustFingerprint& fp);

// ---------------------------------------------------------------------------
// PDB (MSF 7.0) enrichment for --image PE inputs (pdbpipe.cpp): CodeView
// RSDS discovery -> PdbFile load -> function names + canonical
// signatures. Silent no-op for non-PE images and missing PDBs; user
// --rename/--type always keep precedence (applied by the caller after).
// ---------------------------------------------------------------------------

struct PdbImageInfo {
    bool loaded = false;
    std::string path;                    // resolved PDB file (stderr hint)
    size_t publics = 0;
    size_t functions = 0;
    size_t modules = 0;
    size_t types = 0;
    // VA -> identifier-ish function name from publics/procedures.
    std::unordered_map<Addr, std::string> names;
    // VA -> canonical signature from LF_PROCEDURE types.
    std::unordered_map<Addr, dc::PdbSignature> sigs;
    // Retained PdbFile for C13 line-info consumption once the function
    // list is built (peSections already installed by loadPdbForPe;
    // moduleLines/lineForOffset decode lazily). Disengaged for non-PE
    // images and missing PDBs.
    std::optional<dc::PdbFile> pdbFile;
};

// Discovers and parses the PDB for a loaded PE BinaryImage. `pePath` is
// the CLI input path (used for sibling-directory candidates). Returns an
// unloaded PdbImageInfo for non-PE images or when no PDB is found.
PdbImageInfo loadImagePdb(const dc::BinaryImage& img,
                          const std::string& pePath);


// 1-based PE section number -> VA of that section's start in `img`
// (BinaryImage::sections preserves PE section-table order — the same
// order loadImagePdb feeds to PdbFile::setPeSections). nullopt when the
// section number is out of range. Shared by pdbLineInfo's
// section:offset -> VA mapping.
std::optional<dc::Addr> pdbSectionVa(const dc::BinaryImage& img,
                                     uint16_t section);

// PDB C13 line info -> emitter source maps for one built Function
// (pdbpipe.cpp): finds the DBI section contributions overlapping
// [fn.address, fn.address+fn.size), decodes each contributing module's
// line program, and records every line row whose section:offset maps
// inside the function range as FnLineMarks (address-sorted, deduped).
// The first row also seeds FnSourceLocs for the header comment when
// absent — same shapes .debug_line rows / the Go pclntab produce.
// Existing map entries win, so DWARF/project/Go metadata keeps
// precedence and repeated calls stay idempotent.
void pdbLineInfo(const dc::PdbFile& pdb, const dc::BinaryImage& img,
                 const dc::Function& fn,
                 dc::FnSourceLocs& sourceLocs, dc::FnLineMarks& lineMarks);

// Merges PDB TPI Struct/Union/Enum definitions into an existing
// DwarfTypes lattice (via dc::detail::importPdbTypes) without
// overwriting entries already populated from DWARF. No-op when the PDB
// carries no TPI records.
void mergePdbTypes(const dc::PdbFile& pdb, dc::DwarfTypes& out,
                   size_t maxTypes = 4096);

// ---------------------------------------------------------------------------
// CLI options, pipeline context, and session glue
// ---------------------------------------------------------------------------

struct BuiltFunction {
    size_t index = 0;
    std::optional<dc::Function> fn;
    std::string error;
    // Object access widths captured while foldConstDataLoads still had the
    // load addresses (folded loads leave no trace in the final IR).
    dc::ObjectAccessWidths objAccesses;
    // Address immediates collected during the build; merged into dataRefs
    // serially after the worker join (concurrent unordered_map inserts race).
    std::unordered_set<Addr> imms;
};

struct QueueEntry {
    const dc::ElfSymbol* sym;
    int depth;
};

// One --db-* edit operation. `file` is the .reproj path (each op is
// self-contained like --reproj-info); `args` holds the remaining raw
// operand strings in flag order (addresses/numbers still unparsed —
// reproj.cpp validates them so parse errors are runtime errors, not
// usage errors).
enum class DbOpKind : uint8_t {
    Rename,       // --db-rename FILE ADDR NAME
    Comment,      // --db-comment FILE ADDR [KIND] TEXT
    CommentDel,   // --db-comment-del FILE ADDR [KIND]
    MakeCode,     // --db-make-code FILE ADDR LEN
    MakeData,     // --db-make-data FILE ADDR LEN [TYPEID]
    Undefine,     // --db-undefine FILE ADDR LEN
    NewFunction,  // --db-new-function FILE ADDR
    FunctionEnd,  // --db-function-end FILE ADDR END
    Xref,         // --db-xref FILE FROM TO [KIND]
    Type,         // --db-type FILE FUNC SIG
    Asm,          // --db-asm FILE ADDR TEXT  (TEXT = asm insn/block)
    PatchHex,     // --db-patch-hex FILE ADDR HEX
    Undo,         // --db-undo FILE [N]
    Redo,         // --db-redo FILE [N]
};

struct DbOp {
    DbOpKind kind = DbOpKind::Rename;
    std::string file;
    std::vector<std::string> args;
};

// Parsed command-line options (see parseCliArgs). `jobs`/`maxDepth` are
// computed by runCliParsed; everything else comes straight from argv.
struct CliOptions {
    std::string path;
    std::string wanted;
    bool list = false;
    bool listObjects = false;
    bool listStrings = false;
    bool jsonOut = false;
    bool fidOut = false;
    std::optional<std::string> searchPattern;
    std::optional<std::string> searchSection;
    bool all = false;
    bool dumpIr = false;
    bool dumpCfg = false;
    bool dumpCfgDot = false;
    std::string vmArch;
    bool dumpDisasmFlag = false;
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
    // --entropy: print a sliding-window Shannon-entropy report over the
    // image's allocated file-backed sections (packed/encrypted-region
    // detection) instead of decompiling. See printEntropyReport.
    bool entropyReport = false;
    // --rtti: print an RTTI type-name inventory (Itanium typeinfo-name
    // strings + MSVC TypeDescriptor names, plus typeinfo/vtable pointer-
    // graph correlation) instead of decompiling. See printRttiReport.
    bool rttiReport = false;
    // --sarif FILE: after the decompile pipeline runs, write a SARIF
    // 2.1.0 report of detected findings (decompile failures +
    // high-entropy regions) to FILE. Implies whole-program analysis
    // when neither --func nor --all is given (like --xrefs/--refs).
    // See writeSarifReport in sarif.cpp.
    std::string sarifPath;
    // --sarif-in SARIF DB (repeatable): standalone SARIF 2.1.0 ingest —
    // imports address-anchored results from the report into the .reproj
    // database's comments table ("[sarif:ruleId] level: message" rows,
    // re-import replaces prior sarif-tagged comments). Line-only
    // results are skipped with a count. No ELF input; each pair is
    // (report path, .reproj path). See runSarifImport in sarif.cpp.
    std::vector<std::pair<std::string, std::string>> sarifInOps;
    // --sarif-out DB OUT (repeatable): standalone findings-table export —
    // reads every row of the .reproj `findings` table and writes a SARIF
    // 2.1.0 log (one result per row; ruleId/level/message/uri/props
    // round-trip the --sarif-in shape). No ELF input; each pair is
    // (.reproj path, output report path). Composes with --sarif-in in
    // one invocation. See runSarifExport in sarif.cpp.
    std::vector<std::pair<std::string, std::string>> sarifOutOps;
    // --unpack ENTRY: bounded-emulate the code at ENTRY (hex 0x../dec)
    // under the instruction engines and report the stop reason, step
    // count, and captured memory writes. --unpack-dump ADDR:SIZE
    // snapshots that region post-run; --unpack-out FILE writes the dump
    // bytes (otherwise a capped hex dump goes to stderr);
    // --unpack-max-steps N overrides the instruction budget.
    // See runUnpackCli in unpackcli.cpp.
    std::string unpackEntry;
    std::string unpackDump;
    std::string unpackOut;
    std::string unpackMaxSteps;
    std::string jobsArg;
    std::string depthArg;
    bool jobsSet = false;
    bool depthSet = false;
    bool funcSet = false;
    std::string pathFrom;
    std::string pathTo;
    std::string emulateWanted;
    // Full-width emulate args: the ELF32 path truncates to u32 when it
    // primes Emulator::run/reset (RV32 ABI), while the --image engines
    // (Arm64Emu/X64Emu) consume the full 64-bit values per AAPCS64/SysV.
    std::vector<Addr> emuArgs;
    std::vector<std::pair<std::string, std::string>> renames;
    std::vector<std::pair<std::string, std::string>> typeSpecs;
    std::optional<Addr> rawBase;
    // --arch NAME: architecture hint recorded on --image --raw flat
    // binaries (RawImageOptions::arch). Container formats (ELF/PE/
    // Mach-O) carry their own arch metadata and ignore the hint.
    std::optional<ArchId> archHint;
    // --sleigh FILE: path to a .slaspec/.sinc SLEIGH spec (dc/sleigh.hpp).
    // Requires --image; runImagePipeline parses it, builds a SleighBackend,
    // registers it under ArchId::SLEIGH via registerArchBackend(), and
    // forces the image's arch to SLEIGH so backendFor(view.arch())
    // resolves decode/lift/format for the whole run. Specs carry no
    // symbol table — function discovery uses the stripped-binary path
    // (sub_<hex> names, entry seed) unless the input image has symbols.
    std::string sleighPath;
    // --sleigh-cspec FILE: explicit .cspec (XML compiler_spec) pairing
    // for --sleigh, for .ldefs-style names that differ from the spec
    // basename. Empty = auto-discover <stem>.cspec sibling.
    std::string sleighCspecPath;
    // --sleigh-variant VARIANT: select a specific <language> variant
    // when --sleigh names a .ldefs (or a .pspec resolved through a
    // sibling .ldefs). Exact match on the variant attribute; no match
    // is an error listing the available variants. Empty = *.opinion
    // files beside the .ldefs may refine language+compiler selection
    // from the input image's loader keys (ELF/PE/Mach-O), else prefer
    // the "default" variant, else the first language.
    std::string sleighVariant;
    // --plugin FILE (repeatable): paths to versioned C-ABI plugin DLLs
    // (dc/plugin.hpp). Both decompile paths (runPipeline ELF32 and
    // runImagePipeline --image) load each through a PluginBridge: a
    // PluginManager bound to a ScriptContext that wraps a copy of the
    // input image for plugin services only. dc_plugin_init runs with a
    // full dc_host_api table, so host queries, hook subscriptions, and
    // API-v3 arch-backend registration (arch_id 7..15 via
    // register_arch_backend_v2, selectable on --image --raw with
    // --arch-id N) all work; registered IR observer passes run per
    // function just before program emission and the v2 mutation
    // callbacks (add_comment/rename_function/set_type) fold back into
    // the current run — persisted to the .reproj when --db-decompile
    // attaches one, session-only otherwise.
    std::vector<std::string> pluginPaths;
    // --image: treat the positional input as a generic binary image
    // (ELF64/PE/Mach-O/IHex/SRec via BinaryImage) decompiled through
    // ImageProgramView instead of the ELF32-only ElfFile pipeline.
    bool imageMode = false;
    bool xrefsOut = false;
    std::optional<std::string> refsTarget;
    std::string savePath;
    std::string loadPath;
    // --retypes FILE: a .retypes type archive whose typedef/tag names
    // extend the --type SIG vocabulary and whose struct/union types can
    // name parameter member accesses (see callgraph.cpp helpers).
    std::string retypesPath;
    // --retypes-out FILE: write the type vocabulary in effect back out
    // as a canonical .retypes archive — the --retypes archive's factory
    // merged with the DWARF type lattice on ELF inputs (see
    // exportRetypesFile in callgraph.cpp).
    std::string retypesOutPath;
    // --trace FILE: during --emulate, record an execution trace and write
    // it as a .retrace file (dc/retrace.hpp saveTrace). --replay FILE:
    // load a .retrace, re-run the --emulate target to its end state on a
    // fresh emulator, then install the trace ring via replayTrace so
    // rewind()/stepBack()/rewindTo() inspect the loaded history.
    // --rewind N / --rewind-to ADDR are post-replay inspection demos
    // (valid only with --replay). All four require --emulate FUNC.
    std::string tracePath;
    std::string replayPath;
    uint64_t rewindSteps = 0;
    bool rewindSet = false;
    Addr rewindToAddr = 0;
    bool rewindToSet = false;
    // --diff A B: standalone BSim-lite function-similarity report between
    // two inputs (see runDiff in diffcli.cpp). diffMinScore/diffLimit
    // tune BsimMatchOptions / the per-side feature cap.
    std::string diffPathA;
    std::string diffPathB;
    double diffMinScore = 0.5;
    unsigned diffLimit = 256;
    // --diff-json: emit the --diff report as machine-readable JSON on
    // stdout instead of the text table (see runDiff in diffcli.cpp).
    bool diffJson = false;
    // --diff-lsh: generate match candidates through BsimIndex
    // (MinHash/LSH band retrieval) instead of matchFunctions' exhaustive
    // anchor index, then verify each pair with scoreFunctionPair — the
    // same LCS/Dice scoring. Faster on large feature sets; may miss
    // pairs that share no LSH band (identical streams always match).
    bool diffLsh = false;
    // --sig FILE: a FLIRT-style function-signature corpus (binary DCSG or
    // "DCSG 1" text, dc/sig.hpp). Matched names fill synthesized
    // sub_*/entry fallbacks only — symbol/DWARF/--load/--rename names
    // always win. See heuristics.cpp / pipeline.cpp / imagepipe.cpp.
    std::string sigPath;
    // --sig-build FILE: export a signature corpus built from the input's
    // own functions via dc::buildSignatures (sigdb.hpp) over the same
    // candidate set --sig matches against. Covers EVERY discovered
    // function regardless of --func/--all (a corpus is a corpus).
    // Written as hand-editable "DCSG 1" text by default;
    // --sig-build-binary selects the binary "DCSG" v1 writer instead.
    // See runSigBuildExport in heuristics.cpp.
    std::string sigBuildPath;
    bool sigBuildBinary = false;
    // --meta-export FILE: Lumina-style function-metadata DB export
    // (JSON-lines "dc-funcmeta" v1; resig masked patterns + recovered
    // names + addr/size provenance). Runs on the ELF/--image decompile
    // paths over the post-naming function list, and inside --reproj
    // over the database's functions table (analyst renames included).
    // See metadb.cpp.
    std::string metaExportPath;
    // --meta-import FILE: apply a dc-funcmeta DB to this input — resig
    // signature matching with the --sig fallback-only rename rule plus
    // an ambiguity gate (equal-top-score different names at one address
    // are skipped and counted). Works on ELF/--image/--reproj inputs.
    std::string metaImportPath;
    // --reproj FILE: build/refresh the .reproj project database for the
    // loaded image (import + auto-analysis; fingerprint-gated reopen).
    // --reproj-info FILE: standalone .reproj stats dump (no ELF needed).
    std::string reprojPath;
    std::string reprojInfoPath;
    // --reproj-search FILE PAT: standalone .reproj search using the same
    // pattern syntax as --search (search.cpp). --search-range START END
    // optionally restricts hits to [START,END); valid only together with
    // --reproj-search.
    std::string reprojSearchPath;
    std::string reprojSearchPattern;
    std::string searchRangeStart;
    std::string searchRangeEnd;
    bool searchRangeSet = false;
    // --reproj-export DB OUT: standalone patched-binary export — loads
    // the .reproj, applies recorded byte patches onto the retained
    // source image, writes the binary to OUT. No ELF input needed.
    std::string reprojExportDb;
    std::string reprojExportOut;
    // --db-decompile FILE: run the normal ELF decompile pipeline but
    // source analyst overrides (symbol renames, retypes, function
    // extras, comments) from the .reproj database. Requires the ELF
    // positional; composes with --func/--all/--output/etc.
    std::string dbDecompilePath;
    // --db-* interactive .reproj edit ops (self-contained: each carries
    // its own FILE operand, mirroring --reproj-info). Standalone mode —
    // no ELF input. See reproj.cpp / parseCliArgs.
    std::vector<DbOp> dbOps;
    bool mcpMode = false;
    bool rpcMode = false;
    bool listProfiles = false;
    std::string profileName;
    unsigned jobs = 0;
    int maxDepth = -1;
};

// ---- .resig bundles through the --sig path ----
// Defined before PipelineContext because ctx.sigCorpusAny stores one.
// A "DCRS"-magic corpus file loads as dc::ResigBundle and matches via
// dc::matchResig; everything else stays on the DCSG path
// (loadSigCorpusFile/matchSignatures). SigHit is the normalized
// (name, addr, score) row both engines reduce to, so the deferred
// stderr report and the fallback-rename pass are engine-agnostic.
struct SigHit {
    std::string name;      // corpus entry/sig name
    dc::Addr addr = 0;     // matched function entry
    double score = 0;
    // .resig tail-reference confirmation (0/0 for DCSG corpora and
    // bundles without resolved refs).
    size_t tailHits = 0;
    size_t tailTotal = 0;
    // .resig bundle entry index this hit was produced from — indexes
    // MetaImportOutcome::typeSeeds for the "types" payload. ~size_t(0)
    // for DCSG corpora and non-resig match paths.
    size_t entryIndex = static_cast<size_t>(-1);
};
struct SigCorpusAny {
    bool isResig = false;
    dc::SigCorpus dcsg;
    dc::ResigBundle resig;
};

// Everything the decompile pipeline derives once per (path, --raw, --load,
// --rename, --type) combination: the loaded ELF, function discovery, the
// --load project, applied renames (both discovered copies — see the
// renameSymbolAt + local-`discovered` patching below), heuristic names,
// --type overrides, and the lazily merged DWARF/project emission maps.
// The MCP server caches one of these across tool calls; per-call flags
// (--func/--all/dumps/--output/...) never touch it, so renames and type
// overrides always replay exactly like fresh CLI invocations.
//
// Lifetime note: `functions` holds pointers into `elf`'s symbol tables,
// `discovered`, and `fallback`, so a PipelineContext must never move once
// built — always heap-allocate (unique_ptr) and fill in place.
struct PipelineContext {
    std::optional<dc::ElfFile> elf;
    std::vector<const dc::ElfSymbol*> functions;
    std::vector<dc::ElfSymbol> discovered;  // storage for stripped binaries
    dc::ElfSymbol fallback;
    std::optional<dc::ProjectData> project;
    std::vector<std::pair<std::string, std::string>> externalRenames;
    dc::TypeOverrides typeOverrides;
    // --retypes FILE: the parsed archive (when given) plus, per function
    // address, the archive TypeId each --type parameter resolved to
    // (parallel to that SigOverride's params; kInvalidTypeId = builtin).
    // runPipeline turns aggregate-typed entries into StructOverrides
    // after the DWARF/project merge so explicit --type wins.
    std::optional<dc::RetypesArchive> retypes;
    std::unordered_map<Addr, std::vector<dc::TypeId>> retypeParamTypes;
    // DWARF/project emission maps, merged once on first emit-path call.
    bool metaDone = false;
    // Products of the same once-per-context merge (mergeEmissionMetadata),
    // kept on the context so an early --meta-export merge and repeat
    // emit-path calls observe identical values: the DWARF type lattice
    // handed to emitProgram, its presence flag, and the
    // DW_TAG_inlined_subroutine marks.
    dc::DwarfTypes emitTypes;
    bool haveEmitTypes = false;
    dc::FnInlineMarks inlineMarks;
    // Flat .debug_line coverage merge — needs the analyzed function list,
    // so it runs after function discovery rather than inside metaDone.
    bool metaLinesDone = false;
    dc::StructOverrides structOverrides;
    dc::FnRegNames regNames;
    dc::FnFrameSlots frameSlots;
    dc::FnSourceLocs sourceLocs;
    dc::FnLineMarks lineMarks;

    // Lazily-built whole-program call graph for the callees/callers/path/
    // dot queries. Depends only on elf + functions, both fixed for the
    // context's lifetime; the query sites' byAddr inserts are idempotent.
    std::optional<CallGraph> callGraph;

    // LanguageInfo (parsed Go pclntab / Rust fingerprint) computed once in
    // buildContext / runImagePipeline and consumed by runPipeline /
    // reprojBuildCore / imagepipe for the `language:` hint, pclntab
    // function seeding, and Rust string recovery.
    LanguageInfo langInfo;

    // --sig FILE results (heuristics.cpp): corpus + normalized hits
    // computed once in buildContext (skipped when --reproj handles
    // --sig itself) and reported by runPipeline next to the language
    // hint. Empty unless opt.sigPath was given and the corpus loaded.
    std::optional<SigCorpusAny> sigCorpusAny;
    std::vector<SigHit> sigHits;

    // --meta-import FILE results (metadb.cpp): corpus + ambiguity-
    // filtered hits computed once in buildContext (skipped when --reproj
    // handles --meta-import itself, mirroring --sig) and reported by
    // runPipeline next to the sig block. metaCorpus set iff the import
    // ran; metaAmbiguous counts skipped multi-name ties, metaRenamed
    // the applied fallback renames.
    std::string metaImportPath;
    std::optional<SigCorpusAny> metaCorpus;
    std::vector<SigHit> metaHits;
    size_t metaAmbiguous = 0;
    size_t metaRenamed = 0;
    // --meta-import recovered type payloads (serialized functions.proto
    // FunctionExtras blobs, dc::deserializeFunctionExtras format),
    // addr -> blob, for surviving hits only (best hit per address).
    // Applied as fallback-only seeds in the metaDone emission merge —
    // after DWARF/project/--type/--db-decompile so every explicit
    // channel wins. See metadb.cpp.
    std::unordered_map<dc::Addr, std::vector<uint8_t>> metaTypeSeeds;
    size_t metaTypesApplied = 0;

    // DWARF parse shared between buildContext's .debug_names naming pass
    // and runPipeline's emission-metadata merge (populated lazily: only
    // when a .debug_names section exists, or on the first emit-path
    // call). metaDone moves `types` out of it — nothing reads it after.
    std::optional<dc::DwarfInfo> dwarfInfo;

    // Per-function build cache (the buildOne lambda in runPipeline): the
    // buildFunction -> recoverFrame pipeline output plus the per-function
    // imms and pre-fold object-access side tables, keyed by symbol identity
    // (pointers into the ELF symbol tables are stable for the context's
    // lifetime; keying by value would wrongly share IR between same-address
    // aliases whose names/sizes differ). Program-level passes
    // (foldConstCalls, foldPow2DivRem, emission) mutate only the per-call
    // copies handed out — never the cached entry. Expr trees are
    // shared_ptr<const Expr>, so cloning a Function shares them; the mutex
    // covers only the map itself. Only populated when retainBuiltCache is
    // set (persistent MCP sessions); one-shot CLI contexts skip it so --all
    // does not hold a second copy of every function's IR.
    bool retainBuiltCache = false;
    std::unordered_map<const dc::ElfSymbol*, BuiltFunction> builtCache;
    std::mutex builtCacheMu;
};

// ---- --plugin CLI bridge ---------------------------------------------------
// Binds loaded C-ABI plugin DLLs to a ScriptContext so the decompile
// pipelines can serve plugin host queries, v2 mutations, and hook
// events, and can run registered IR observer passes per function.
// The ScriptContext wraps a COPY of the input image purely for plugin
// services — the pipeline's own ElfFile/ImageProgramView is untouched,
// and mutations are folded back explicitly (flushMutations).
//
// Member order matters: `ctx` is declared before `mgr` so the
// PluginManager destructor unloadAll()s plugins — detaching their
// ScriptContext hook subscriptions — while the ScriptContext is still
// alive. Defined/implemented in pipeline.cpp (both pipeline entries
// share it).
struct PluginBridge {
    std::optional<dc::ScriptContext> ctx;
    dc::PluginManager mgr;
    bool active = false;

    // Builds the ScriptContext over `img` (fromImageAnyArch — plugin/
    // SLEIGH arches have no static ArchInfo but still serve queries),
    // binds mgr BEFORE loading so dc_plugin_init sees a live host
    // (queries + hook subscriptions work at init time), loads every DLL
    // in pluginPaths with the same diagnostics the --image loader used,
    // and attaches `dbPath` as the plugin mutation database when
    // non-empty (a second WAL connection alongside --db-decompile's own
    // ReprojDb; fingerprint-gated like attachDb). `img` is taken by
    // value and moved into the context — callers pass a copy when they
    // still need their own image. Returns a process exit code;
    // `active` stays false on failure or an empty pluginPaths.
    int init(BinaryImage img,
             const std::vector<std::string>& pluginPaths,
             const std::string& dbPath);

    // Runs every registered plugin IR pass against one built function
    // (dc_ir_view snapshot taken after the function's built-in pass
    // chain — the ScriptContext::decompile() pass point) and then fires
    // FunctionDecompiled to hook subscribers. Call serially, once per
    // emitted function, before program emission.
    void runFunction(const dc::Function& fn, const dc::ArchInfo& arch);

    // Folds session-level plugin mutations back into the emission
    // inputs after all passes ran: rename_function overrides rewrite
    // fn.name, set_type overrides merge into typeOverrides (plugin
    // values win outright — they are analyst edits, the same
    // precedence class as --db-decompile merges). Call once, after the
    // runFunction loop and before --save/emitProgram.
    void flushMutations(std::vector<dc::Function>& built,
                        dc::TypeOverrides& typeOverrides);

    // Session rename overrides accumulated by plugin rename_function
    // calls (addr -> name), or nullptr when inactive/unbound. The
    // post-plugin --meta-export re-export consumes this so exported
    // record names match what emission produced.
    const std::unordered_map<dc::Addr, std::string>* renameOverrides()
        const;
};

struct CliSessionCache {
    std::string key;
    std::unique_ptr<PipelineContext> ctx;
};

// Argument parsing and help text (main.cpp).
void usage();
bool parseCliArgs(int argc, char** argv, CliOptions& opt, int& exitCode);

// Context construction, the decompile pipeline, and the MCP session glue
// (pipeline.cpp).
int buildContext(const CliOptions& opt, PipelineContext& ctx);
// .reproj project-database modes (reproj.cpp): runReprojBuild runs inside
// runPipeline once the ELF context exists; runReprojInfo is standalone.
int runReprojBuild(const CliOptions& opt, PipelineContext& ctx);
int runReprojInfo(const std::string& path);
// --reproj-export DB OUT (standalone; no ELF). Returns process exit code.
int runReprojExport(const std::string& dbPath, const std::string& outPath);
// --db-* interactive edit batch (standalone; no ELF). Returns process
// exit code.
int runDbEdits(const CliOptions& opt);
// --sarif-in SARIF DB pairs (standalone; no ELF). Returns process exit
// code.
int runSarifImport(const CliOptions& opt);
// --sarif-out DB OUT pairs (standalone; no ELF). Returns process exit
// code.
int runSarifExport(const CliOptions& opt);

// Phase 7 collab op-log bridge (reproj.cpp): appends already-applied
// .reproj edits to the <db>.reops sidecar through a record-only
// SyncEngine (db == nullptr — the ReprojDb mutation already happened,
// so the engine must not re-apply it). Shared by --db-* edits and the
// --rpc daemon's persistDbEdit so daemon/CLI edits become visible to
// re-collab/re-server sync. Best-effort: callers warn on error; the
// db edit itself is never failed by this.
Result<void> recordDbOpsToReops(const std::string& dbPath,
                                const std::vector<dc::Operation>& ops,
                                const std::string& author);

// --db-decompile bridge (dbemit.cpp): opens the .reproj (fingerprint-
// checked against the loaded ELF), applies User-priority symbol renames
// to the ELF symbol tables, and merges db retypes/extras/comments into
// the PipelineContext emission maps. Called from runPipeline.
Result<std::unique_ptr<ReprojDb>> openDbForDecompile(const CliOptions& opt,
                                                   PipelineContext& ctx);
Result<void> applyDbRenames(ReprojDb& db, ElfFile& elf,
                            std::vector<ElfSymbol>& discovered);
Result<void> mergeDbOverrides(ReprojDb& db, PipelineContext& ctx,
                              FnComments& comments);

// --retypes FILE support (callgraph.cpp): load/parse a .retypes archive
// (one-line stderr summary) and build the name vocabulary --type SIG
// tokens resolve against.
struct RetypeVocab {
    const dc::RetypesArchive* archive = nullptr;
    // Whitespace-stripped token -> canonical C spelling for SigOverride
    // strings (typedef alias name, or "struct S"/"union U"/"enum E").
    std::unordered_map<std::string, std::string> spellings;
    // Whitespace-stripped token -> archive TypeId. Typedef names win
    // bare-key collisions with tag names (C's separate namespaces);
    // "structS"-style spellings (typeName minus the space) always reach
    // the tag.
    std::unordered_map<std::string, dc::TypeId> ids;
};
bool loadRetypesFile(const std::string& path, dc::RetypesArchive& out,
                     int& exitCode);
// --retypes-out FILE: merge the --retypes archive's TypeFactory (when
// given) and an optional DWARF type lattice into one factory and write
// canonical .retypes bytes. `dwarfTypes` may be nullptr (non-DWARF
// inputs); pass a DwarfTypes whose tf.count() > 1 to include it.
// Returns a process exit code.
int exportRetypesFile(const std::string& path,
                      const dc::RetypesArchive* archive,
                      const dc::DwarfTypes* dwarfTypes);
void buildRetypeVocab(const dc::RetypesArchive& arch, RetypeVocab& vocab);
// Resolves one --type type token: builtin canonical names first, then
// the archive vocabulary (optional trailing '*'s allowed, e.g. `Foo*`).
// `tid` (optional) receives the archive TypeId of the base name.
bool resolveTypeToken(const std::string& tok, const RetypeVocab* vocab,
                      std::string& canon, dc::TypeId* tid = nullptr);
// Peels typedef/pointer layers off `tid`; when it bottoms out in a
// complete named struct/union, fills `out` with the tag name and member
// names/offsets/bitfields in StructOverride shape (the same structure
// DWARF param metadata produces). Returns false otherwise.
bool retypeStructOverride(const dc::RetypesArchive& arch, dc::TypeId tid,
                          dc::StructOverride& out);

// Byte width of a DWARF-lattice member's declared type when unambiguous;
// 0 means "unknown / arch-dependent" (aggregates, enums, arrays,
// unsized) and becomes the wildcard StructMemberOverride::width the
// DWARF param path also uses. Pointers report the target pointer width.
inline int dwarfTagMemberWidthBytes(const dc::TypeFactory& tf,
                                    dc::TypeId id, uint32_t ptrBits) {
    id = tf.resolve(id);
    if (!tf.valid(id)) return 0;
    const dc::TypeNode& n = tf.type(id);
    switch (n.kind) {
        case dc::TypeKind::Bool: return 1;
        case dc::TypeKind::Int:
            return (n.widthBits % 8 == 0) ? n.widthBits / 8 : 0;
        case dc::TypeKind::Float: return 4;
        case dc::TypeKind::Double: return 8;
        case dc::TypeKind::Ptr:
            return (ptrBits % 8 == 0) ? static_cast<int>(ptrBits / 8) : 0;
        default: return 0;
    }
}

// DWARF-lattice spelling -> StructOverride. Resolves a recovered
// parameter spelling (`struct S *`, `union U *`, bare `S *`) against
// DwarfTypes::byName using the same parsing shape as the emitter's
// dwarfTypeSpelling (trailing '*'s, leading struct/union/enum keyword or
// bare tag). When the spelling denotes a POINTER to a complete named
// struct/union tag, fills `out` with the bare tag name and member
// names/offsets/bitfields in the same shape retypeStructOverride and the
// DWARF param path produce. `ptrBits` is the target pointer width
// (32/64) for member widths. Returns false for by-value aggregate
// spellings (no address to name), enums, forward-declared/empty
// aggregates, and spellings that do not name a known tag — callers keep
// the synthesized S_<reg>/f_* layout in those cases.
inline bool dwarfStructOverrideForSpelling(const dc::DwarfTypes& dt,
                                           const std::string& spelling,
                                           uint32_t ptrBits,
                                           dc::StructOverride& out) {
    out = dc::StructOverride{};
    if (spelling.empty() || dt.byName.empty()) return false;
    std::string s = spelling;
    const auto rtrim = [](std::string& x) {
        while (!x.empty() &&
               (x.back() == ' ' || x.back() == '\t' || x.back() == '\n' ||
                x.back() == '\r'))
            x.pop_back();
    };
    const auto ltrim = [](std::string& x) {
        size_t i = 0;
        while (i < x.size() &&
               (x[i] == ' ' || x[i] == '\t' || x[i] == '\n' || x[i] == '\r'))
            ++i;
        x.erase(0, i);
    };
    rtrim(s);
    // Pointer suffix: `Point *`, `Point*`, `struct U *` count. The
    // register holds an address to the aggregate, so exactly one '*' is
    // required — `S **` is a pointer to a pointer (DWARF's structPointee
    // rejects it the same way) and by-value `S` has no address to name.
    int stars = 0;
    while (!s.empty() && s.back() == '*') {
        s.pop_back();
        ++stars;
        rtrim(s);
    }
    if (stars != 1) return false;
    // Leading `struct `/`union `/`enum ` keyword or a bare tag name.
    std::string name = s;
    bool kwStruct = false, kwUnion = false, kwEnum = false;
    for (const char* kw : {"struct ", "union ", "enum "}) {
        const size_t k = std::char_traits<char>::length(kw);
        if (name.size() > k && name.compare(0, k, kw) == 0) {
            name = name.substr(k);
            kwStruct = kw[0] == 's';
            kwUnion = kw[0] == 'u';
            kwEnum = kw[0] == 'e';
            break;
        }
    }
    ltrim(name);
    rtrim(name);
    if (name.empty() || kwEnum) return false;
    const auto it = dt.byName.find(name);
    if (it == dt.byName.end()) return false;
    const dc::TypeId id = dt.tf.resolve(it->second);
    if (!dt.tf.valid(id)) return false;
    const dc::TypeNode& n = dt.tf.type(id);
    if (n.kind != dc::TypeKind::Struct && n.kind != dc::TypeKind::Union)
        return false;
    // Exact tag: a `struct S` spelling must not borrow a same-named union
    // tag (and vice versa); bare `S` accepts whichever byName recorded.
    if (kwStruct && n.kind != dc::TypeKind::Struct) return false;
    if (kwUnion && n.kind != dc::TypeKind::Union) return false;
    if (n.forwardDeclared || n.name.empty() || n.members.empty())
        return false;
    out.name = n.name;  // emitter sanitizeNames + prints `struct <name>`
    std::unordered_set<std::string> memberNames;
    for (const dc::StructMember& m : n.members) {
        dc::StructMemberOverride mo;
        std::string mn = dc::sanitizeName(m.name);
        const std::string base = mn;
        for (int k = 2; !memberNames.insert(mn).second; ++k)
            mn = base + "_" + std::to_string(k);
        mo.name = mn;
        mo.type = dt.tf.typeName(m.type);
        mo.width = dwarfTagMemberWidthBytes(dt.tf, m.type, ptrBits);
        if (m.bitWidth > 0 && m.bitWidth <= 32 &&
            m.offsetBits != dc::kNoMemberOffset) {
            // Bitfield: absolute bit offset like the DWARF param path's
            // DW_OP_bit_piece offsets; byte offset for container math.
            mo.bitOffset = static_cast<int64_t>(m.offsetBits);
            mo.bitSize = static_cast<int>(m.bitWidth);
            mo.offset = static_cast<int64_t>(m.offsetBits / 8);
        } else {
            // Byte member: needs a byte-aligned explicit offset. Members
            // without one (kNoMemberOffset) have no honest mapping onto
            // observed access offsets — skip them rather than guess.
            if (m.offsetBits == dc::kNoMemberOffset || (m.offsetBits % 8) != 0)
                continue;
            mo.offset = static_cast<int64_t>(m.offsetBits / 8);
        }
        out.members.push_back(std::move(mo));
    }
    return !out.members.empty();
}

// Appends DWARF member layouts to `so.members` in StructOverride shape
// with the same sanitize+dedup the param/local paths apply: `p.x`
// resolves to the first `x` in the emitted struct, so a repeated name at
// a different offset would misname. Shared by the DWARF pointer-local
// merge in imagepipe.cpp/pipeline.cpp so the slot-keyed and register
// paths cannot drift apart. Caller sets `so.name` (and may pre-seed
// `so.members`; dedup still applies to those).
inline void appendDwarfStructMembers(
    dc::StructOverride& so,
    const std::vector<dc::DwarfMember>& members) {
    std::unordered_set<std::string> memberNames;
    for (const auto& existing : so.members) memberNames.insert(existing.name);
    for (const auto& m : members) {
        dc::StructMemberOverride mo;
        std::string mn = dc::sanitizeName(m.name);
        const std::string base = mn;
        for (int k = 2; !memberNames.insert(mn).second; ++k)
            mn = base + "_" + std::to_string(k);
        mo.name = mn;
        mo.offset = m.offset;
        mo.width = m.width;
        mo.type = m.type;
        mo.bitOffset = m.bitOffset;
        mo.bitSize = m.bitSize;
        so.members.push_back(std::move(mo));
    }
}

// SIG grammar parser shared by --type (pipeline.cpp/imagepipe.cpp) and
// --db-decompile retype blobs (dbemit.cpp):
// `void` | TYPE | TYPE(p0,p1,...) | void(...)`. When `vocab` is given,
// TYPE tokens may also name types from a --retypes archive; `paramTypes`
// (optional) then receives the archive TypeId each parameter resolved
// to, parallel to `out.params` (kInvalidTypeId for builtin types).
bool parseSigOverride(const std::string& spec, SigOverride& out,
                      std::string& error, const RetypeVocab* vocab = nullptr,
                      std::vector<dc::TypeId>* paramTypes = nullptr);

// ---------------------------------------------------------------------------
// --sig FILE: FLIRT-style signature-corpus matching (heuristics.cpp).
// loadSigCorpusFile wraps dc::loadSigFile (binary DCSG + text auto-detect)
// with CLI error reporting. Matching runs once per pipeline context; the
// `sig: FILE: N sigs (M for arch X)` summary and per-match
// `sig: name @ 0xADDR score=0.NN` lines are printed LAST on stderr by the
// pipeline entries (same ordering rule as the pdb/language hints) so
// stdout — and the in-process MCP capture — stays byte-identical.
// ---------------------------------------------------------------------------

bool loadSigCorpusFile(const std::string& path, dc::SigCorpus& out,
                       int& exitCode);
// --sig-build FILE: export a signature corpus built from `view`'s own
// functions — the view-driven buildSignatures() overload scans exactly
// the candidate set matchSignatures() uses (functions() +
// discoveredSymbols(), deduped by entry). Callers wrap the view in
// SigCandidateView first when discovery results are CLI-local (the
// --image stripped path). Writes "DCSG 1" text via saveSigTextFile, or
// binary "DCSG" v1 via saveSigFile when opt.sigBuildBinary is set.
// No-op (returns 0) when opt.sigBuildPath is empty. An unwritable path
// or a corpus-build failure returns 1; zero exported signatures is a
// stderr warning, not an error. Returns a process exit code.
int runSigBuildExport(const CliOptions& opt, const dc::ProgramView& view);

// --unpack CLI: bounded emulation of a caller-chosen entry under the
// instruction engines (dc/unpack.hpp). Prints a stderr report; returns
// process-style exit code (0 ok / 1 usage-or-engine failure).
int runUnpackCli(const CliOptions& opt, const dc::ProgramView& view);
// "sig: FILE: N sigs (M for arch X)" — the corpus-load summary line.
std::string sigCorpusSummary(const std::string& path,
                             const dc::SigCorpus& corpus, dc::ArchId arch);
// One "sig: <corpus-name> @ 0x<addr> score=<0..1>" line per match.
std::string formatSigMatchLine(const dc::SigCorpus& corpus,
                               const dc::SigMatch& match);
// Summary + match lines joined by '\n' (no trailing newline).
std::string formatSigMatchReport(const std::string& path,
                                 const dc::SigCorpus& corpus,
                                 const std::vector<dc::SigMatch>& matches,
                                 dc::ArchId arch);
void printSigMatches(const std::string& path, const dc::SigCorpus& corpus,
                     const std::vector<dc::SigMatch>& matches,
                     dc::ArchId arch);
// True for the synthesized fallback spellings ("entry", "sub_<hex>",
// "sub_<dec>") — shared by applySigFunctionNames and the --reproj db
// rename gate.
bool isSigFallbackName(const std::string& name, dc::Addr addr);

// Renames fallback-named functions ("sub_<hex>"/"sub_<dec>"/"entry") to
// their best-scoring corpus name. `functions` is the pipeline's function
// pointer list (symbol-table + discovered + fallback); `discovered` is
// the mutable local storage backing stripped-binary entries and is
// patched in place; `elf` (nullable — the --image path has none) also
// receives renameSymbolAt so ELF symbol-table copies agree. Only the
// first (highest-score) match per address applies, generated-namespace
// names are skipped, and a name already carried by another candidate is
// not reused. Returns the number of renames applied.
size_t applySigFunctionNames(const dc::SigCorpus& corpus,
                             const std::vector<dc::SigMatch>& matches,
                             const std::vector<const dc::ElfSymbol*>& functions,
                             std::vector<dc::ElfSymbol>& discovered,
                             dc::ElfFile* elf);

// .resig variant of the whole --sig FILE path: loadSigCorpusAny sniffs
// the "DCRS" magic (anything else defers to loadSigCorpusFile),
// matchSigCorpusAny dispatches to matchResig/matchSignatures and
// normalizes both into score-sorted SigHit rows, and the
// summary/report/rename helpers print + apply them with the same
// "sig: ..." formats and fallback-only rules as the DCSG path.
bool loadSigCorpusAny(const std::string& path, SigCorpusAny& out,
                      int& exitCode);
dc::Result<std::vector<SigHit>> matchSigCorpusAny(
    const dc::ProgramView& view, const SigCorpusAny& corpus);
// "sig: FILE: N sigs (M for arch X)" — engine-agnostic summary line.
std::string sigCorpusAnySummary(const std::string& path,
                                const SigCorpusAny& corpus,
                                dc::ArchId arch);
// Summary + "sig: name @ 0xADDR score=0.NN" lines joined by '\n'.
std::string formatSigHitReport(const std::string& path,
                               const SigCorpusAny& corpus,
                               const std::vector<SigHit>& hits,
                               dc::ArchId arch);
void printSigMatchesAny(const std::string& path,
                        const SigCorpusAny& corpus,
                        const std::vector<SigHit>& hits, dc::ArchId arch);
// Renames fallback-named functions to their best-scoring hit name —
// applySigFunctionNames' rules applied to normalized hits.
size_t applySigHitNames(const std::vector<SigHit>& hits,
                        const std::vector<const dc::ElfSymbol*>& functions,
                        std::vector<dc::ElfSymbol>& discovered,
                        dc::ElfFile* elf);

// ---------------------------------------------------------------------------
// --meta-export / --meta-import FILE: Lumina-style function-metadata DB
// (metadb.cpp). JSON-lines "dc-funcmeta" v1: one resig masked pattern +
// name + addr/size/arch per line — see metadb.cpp's header comment for
// the format and match semantics.
// ---------------------------------------------------------------------------

// Optional per-function type-payload source for --meta-export: the
// emit-channel override maps holding the fully-merged view
// (mergeEmissionMetadata runs before export on the ELF path, so
// DWARF/project-derived channels ARE included; --db-decompile analyst
// edits ARE included on decompile runs via a second export pass after
// the db merge — inventory early-returns keep the pre-merge view
// because the db is not open on those paths — and session plugin
// set_type mutations ARE included on decompile runs via a third export
// pass after PluginBridge::flushMutations). The --image path passes
// the post-merge maps on the decompile path and nullptr on inventory
// early-return paths (its --type/DWARF merge runs after function
// selection). A nullptr map contributes nothing; functions with no
// type channels simply omit the record's "types" field.
struct MetaExportTypes {
    const dc::TypeOverrides* sig = nullptr;
    const dc::StructOverrides* structs = nullptr;
    const dc::FnRegNames* regNames = nullptr;
    const dc::FnFrameSlots* frameSlots = nullptr;
};

// View-driven export over the pipeline's effective function list
// (post-naming; only non-fallback names are written). No-op when
// opt.metaExportPath is empty. `nameOverrides` (optional, addr -> name)
// supplies post-export-list renames — currently only plugin
// rename_function session overrides, which never touch the symbol
// tables runMetaExport reads. Returns a process exit code.
int runMetaExport(const CliOptions& opt, const dc::ProgramView& view,
                  const std::vector<const dc::ElfSymbol*>& functions,
                  const MetaExportTypes* types = nullptr,
                  const std::unordered_map<dc::Addr, std::string>*
                      nameOverrides = nullptr);
// --reproj export: names from the database's functions/symbols tables
// (analyst renames included), bytes through `view`. Returns a process
// exit code.
int runMetaExportFromDb(ReprojDb& db, const dc::ProgramView& view,
                        const std::string& outPath);
// Load + match one meta DB against `view`: fills `out` with the resig
// corpus and the ambiguity-filtered hits. Returns a process exit code.
struct MetaImportOutcome {
    SigCorpusAny corpus;
    std::vector<SigHit> hits;
    size_t ambiguous = 0;
    // Serialized functions.proto FunctionExtras blobs parallel to
    // corpus.resig.entries (empty vector = the record carried no
    // "types" payload; always empty for DCSG corpora). Consumed via
    // SigHit::entryIndex — see applyMetaTypeSeed/applyMetaTypesToDb.
    std::vector<std::vector<uint8_t>> typeSeeds;
};
int runMetaImportMatch(const std::string& path,
                       const dc::ProgramView& view,
                       MetaImportOutcome& out);

// Fallback-only application of one serialized FunctionExtras blob
// (functions.proto format — MetaImportOutcome::typeSeeds /
// PipelineContext::metaTypeSeeds) into the emission override maps:
// fills only channels and signature fields no explicit source set, so
// --type/DWARF/project/--db-decompile data always wins. Malformed blobs
// are skipped with a stderr warning. Returns true when at least one
// channel/field was adopted.
bool applyMetaTypeSeed(dc::Addr addr, std::span<const uint8_t> blob,
                       dc::TypeOverrides& typeOverrides,
                       dc::StructOverrides& structOverrides,
                       dc::FnRegNames& regNames,
                       dc::FnFrameSlots& frameSlots);

// .reproj --meta-import type seeding: merges each surviving hit's type
// payload fill-if-absent into the function's functions.proto extras
// (an existing fn_type_ retype always keeps the signature channel).
// Returns the number of functions seeded.
size_t applyMetaTypesToDb(ReprojDb& db, const MetaImportOutcome& outcome);
// Equal-top-score different-name groups at one address are dropped and
// counted in `ambiguous`; everything else keeps score order.
std::vector<SigHit> filterAmbiguousMetaHits(const std::vector<SigHit>& hits,
                                            size_t& ambiguous);
// "meta: ..." report — the --sig report shape with meta: labels.
void printMetaMatchReport(const std::string& path,
                          const SigCorpusAny& corpus,
                          const std::vector<SigHit>& hits, size_t ambiguous,
                          size_t renamed, dc::ArchId arch);

// DWARF5 .debug_names -> synthesized-fallback function names
// (heuristics.cpp). `dwarf` is the parseDwarf result for the loaded ELF;
// DwarfInfo::funcNames already maps entry addresses to candidate name
// spellings. Only "entry"/"sub_<hex>"/"sub_<dec>" fallbacks are
// upgraded — symbols, --load project names, and --rename always win.
// No-op when the index is absent or resolves nothing. Returns the
// number of renames applied.
// Chooses the emitted spelling for a .debug_names-named function
// (heuristics.cpp): the most source-like candidate — survives
// sanitizeName unchanged, no Itanium/Rust mangling prefix — else the
// sanitized first usable candidate, "" when all land in the generated
// namespace. Exposed so imagepipe's pre-view enrichment seeding applies
// the same policy as applyDwarfFunctionNames.
std::string pickDwarfFuncName(const std::vector<std::string>& cands);

size_t applyDwarfFunctionNames(const dc::DwarfInfo& dwarf,
                               const std::vector<const dc::ElfSymbol*>& functions,
                               std::vector<dc::ElfSymbol>& discovered,
                               dc::ElfFile* elf);

// RTTI vtable -> synthesized-fallback function names (heuristics.cpp).
// `seeds` is dc::vtableFunctionNames output over a scanRtti inventory —
// "<Class>::vfunc<N>" positional names or demangled _Z method names for
// vtable slot targets. Only "entry"/"sub_<hex>"/"sub_<dec>" fallbacks
// are upgraded; every explicit naming channel wins. Returns the number
// of renames applied.
size_t applyVtableFunctionNames(
    const std::vector<dc::VtableNameSeed>& seeds,
    const std::vector<const dc::ElfSymbol*>& functions,
    std::vector<dc::ElfSymbol>& discovered, dc::ElfFile* elf);

// ProgramView decorator exposing a CLI-local discovered-symbol list
// through discoveredSymbols() — ImageProgramView's is always empty, so
// --image stripped inputs need this for matchSignatures() to see their
// discovery results. Every other query forwards to the inner view;
// `discovered` must outlive the decorator.
class SigCandidateView final : public dc::ProgramView {
public:
    SigCandidateView(const dc::ProgramView& inner,
                     const std::vector<dc::ElfSymbol>& discovered)
        : inner_(inner), discovered_(discovered) {}
    std::optional<std::span<const uint8_t>> view(
        dc::Addr addr, size_t length) const override {
        return inner_.view(addr, length);
    }
    std::optional<uint32_t> readU32(dc::Addr addr) const override {
        return inner_.readU32(addr);
    }
    std::optional<uint16_t> readU16(dc::Addr addr) const override {
        return inner_.readU16(addr);
    }
    bool isExecutableAddress(dc::Addr addr) const override {
        return inner_.isExecutableAddress(addr);
    }
    dc::Addr sectionEnd(dc::Addr addr) const override {
        return inner_.sectionEnd(addr);
    }
    bool isReadOnlyData(dc::Addr addr, size_t length) const override {
        return inner_.isReadOnlyData(addr, length);
    }
    dc::Addr entry() const override { return inner_.entry(); }
    dc::ArchId arch() const override { return inner_.arch(); }
    uint64_t fingerprint() const override { return inner_.fingerprint(); }
    const std::vector<dc::ElfSymbol>& symbols() const override {
        return inner_.symbols();
    }
    std::vector<const dc::ElfSymbol*> functions() const override {
        return inner_.functions();
    }
    const dc::ElfSymbol* functionAt(dc::Addr addr) const override {
        return inner_.functionAt(addr);
    }
    const std::vector<dc::ElfSymbol>& objects() const override {
        return inner_.objects();
    }
    const dc::ElfSymbol* objectAt(dc::Addr addr) const override {
        return inner_.objectAt(addr);
    }
    const std::vector<dc::ElfString>& strings() const override {
        return inner_.strings();
    }
    const dc::ElfString* stringAt(dc::Addr addr) const override {
        return inner_.stringAt(addr);
    }
    const std::vector<dc::ElfExternal>& externals() const override {
        return inner_.externals();
    }
    const dc::ElfExternal* externAt(dc::Addr addr,
                                    int32_t* addend = nullptr) const override {
        return inner_.externAt(addr, addend);
    }
    const dc::ElfExternal* pltExternAt(dc::Addr addr) const override {
        return inner_.pltExternAt(addr);
    }
    const std::vector<dc::ElfSymbol>& discoveredSymbols() const override {
        return discovered_;
    }
    const std::vector<dc::ElfSection>& sections() const override {
        return inner_.sections();
    }

private:
    const dc::ProgramView& inner_;
    const std::vector<dc::ElfSymbol>& discovered_;
};

// --image mode (imagepipe.cpp): standalone ProgramView pipeline for
// non-ELF32 images. Bypasses PipelineContext entirely — ELF32-bound
// features (DWARF, --load/--save, --emulate, --search, call-graph
// queries, --db-decompile) are rejected up front.
int runImagePipeline(const CliOptions& opt,
                     const std::chrono::steady_clock::time_point started);
// .reproj build for an already-loaded BinaryImage + ProgramView pair
// (reproj.cpp); shares runReprojBuild's fingerprint-gated core.
int runReprojBuildImage(const CliOptions& opt, BinaryImage& img,
                        const ProgramView& view,
                        const std::vector<ElfSymbol>* discovered = nullptr);
int runPipeline(const CliOptions& opt, PipelineContext& ctx,
                const std::chrono::steady_clock::time_point started);
int runCliParsed(CliOptions& opt, CliSessionCache* cache);
// --rpc headless daemon (rpc.cpp): newline-delimited {id,method,params}
// JSON on stdin/stdout for the VS Code extension. opt.path (optional
// positional) is the default elf; opt.rawBase applies to every call.
int runRpcServer(const CliOptions& opt);
// --diff A B (diffcli.cpp): standalone BSim function-similarity report.
// Returns a process exit code.
int runDiff(const CliOptions& opt);
dc::Result<dc::CliCaptureResult> runCliInProcess(
        CliSessionCache& cache, const std::vector<std::string>& args);

}  // namespace clidetail
}  // namespace dc
