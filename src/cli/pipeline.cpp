#include "cli_internal.hpp"

#include "dc/db.hpp"  // ReprojDb (std::optional member needs the full type)
#include "dc/ehframe.hpp"  // .eh_frame/.gcc_except_table LSDA landing pads
#include "dc/image.hpp"  // BinaryImage::fromElf (--rtti on the ELF32 path)
#include "dc/rtti.hpp"   // formatRttiMethodReport (--rtti vtable->fn section)
#include "dc/vm_dispatch.hpp"  // --vm <arch> standalone VM dispatcher
#include "dc/vm_sections.hpp"  // container code-section extractors
#include <fstream>
#include <iterator>

namespace dc {
namespace clidetail {

int buildContext(const CliOptions& opt, PipelineContext& ctx) {
    // Persistent context members (see PipelineContext). `functions`
    // pointers reference elf/discovered/fallback - never reseat them.
    auto& elf = ctx.elf;
    auto& functions = ctx.functions;
    auto& discovered = ctx.discovered;
    auto& fallback = ctx.fallback;
    auto& project = ctx.project;
    auto& externalRenames = ctx.externalRenames;
    auto& typeOverrides = ctx.typeOverrides;
    // Context-affecting options.
    const std::string& path = opt.path;
    const std::optional<Addr>& rawBase = opt.rawBase;
    const std::string& loadPath = opt.loadPath;
    const auto& renames = opt.renames;
    const auto& typeSpecs = opt.typeSpecs;
    // elf: ctx member (aliased above)
    dc::Result<dc::ElfFile> elfRes =
        rawBase ? dc::ElfFile::loadRaw(path, *rawBase) : dc::ElfFile::load(path);
    if (!elfRes) {
        std::cerr << "error: " << elfRes.error << "\n";
        return 1;
    }
    elf = std::move(elfRes.value);

    ctx.functions = elf->functions();
    // Language detection once per context: a parseable Go pclntab is the
    // stripped-Go function-discovery source (real names + extents); the
    // Rust fingerprint feeds the `language:` hint and string recovery in
    // runPipeline. ELF32 binaries only reach this path.
    ctx.langInfo = detectLanguage(*elf);
    // discovered: ctx member (aliased above)
    // fallback: ctx member (aliased above)
    if (functions.empty()) {
        // No function symbols (e.g. strip --strip-all): discover functions
        // by traversal from the entry point plus a linear sweep of the
        // unclaimed executable bytes. Fall back to the bare entry point only
        // when discovery finds nothing at all.
        //
        // Go binaries embed an authoritative function table (pclntab)
        // with real names and extents — prefer it over traversal
        // discovery. Its records land in `discovered` so --load/--rename
        // and the heuristic passes treat pclntab names like any other
        // discovered symbol (explicit names always win).
        if (ctx.langInfo.go) {
            goPclnFunctions(*ctx.langInfo.go, discovered, *elf);
        }
        if (discovered.empty()) {
            if (auto disc = dc::discoverFunctions(*elf); disc) {
                discovered = std::move(disc.value);
            }
        }
        if (!discovered.empty()) {
            for (const auto& sym : discovered) {
                functions.push_back(&sym);
                // Let functionAt resolve discovered callees too, so call
                // arity and interprocedural types work on stripped binaries.
                elf->addDiscoveredSymbol(sym);
            }
        } else {
            fallback.name = "entry";
            fallback.value = elf->entry();
            fallback.size = 0;
            functions.push_back(&fallback);
        }
    }

    // --load FILE: read the saved project up front so its symbol names are
    // the baseline --rename then overrides. The DWARF-derived maps are
    // applied at emission time below (skipping parseDwarf entirely).
    // project: ctx member (aliased above)
    if (!loadPath.empty()) {
        auto loaded = dc::loadProject(loadPath);
        if (!loaded) {
            std::cerr << "error: " << loaded.error << "\n";
            return 1;
        }
        project = std::move(loaded.value);
        // Sanity check: the project records the fingerprint of the ELF it
        // was saved from. A mismatch means a different (e.g. renamed or
        // rebuilt) binary is loaded — warn but still apply, since the
        // user may be doing that intentionally. Older project files carry
        // no fingerprint and skip the check.
        if (project->elfFingerprint &&
            *project->elfFingerprint != elf->fingerprint()) {
            std::cerr << "warning: --load: project file was saved from a "
                         "different ELF (fingerprint mismatch); applying "
                         "saved names/metadata anyway\n";
        }
        // External renames apply before function/object symbol names so a
        // saved rename chain replays in the same order it was created.
        for (const auto& [oldName, newName] : project->externalRenames) {
            elf->renameExternal(oldName, newName);
        }
        externalRenames = project->externalRenames;
        for (const auto& [addr, name] : project->symbolNames) {
            elf->renameSymbolAt(addr, name);
        }
        // renameSymbolAt covers elf->discovered_; the local `discovered`
        // vector backs the `functions` pointers for stripped binaries.
        for (auto& sym : discovered) {
            for (const auto& [addr, name] : project->symbolNames) {
                if (sym.value == addr) {
                    sym.name = name;
                    break;
                }
            }
        }
    }

    // --rename OLD=NEW: OLD is a symbol name or numeric address. The ELF
    // tables cover symbolized functions/objects and the discovered_ copies
    // used by functionAt; the local `discovered` vector backs the `functions`
    // pointers for stripped binaries, so it is patched directly too.
    //
    // Every rename is validated before it is applied: the target name must
    // not already belong to a *different* symbol (raw or sanitized — the
    // emitter prints sanitized names), must not be a generated
    // tmp_/local_/register-style name, and must not fan out to multiple
    // distinct symbols (e.g. a function and an external sharing OLD).
    struct RenameHit {
        bool external = false;  // externals have no address; identity is name
        Addr value = 0;          // symbol-table identity (shared copies dedup)
        std::string name;
    };
    const auto collectRenameHits = [&](const std::string& oldName,
                                       bool byAddr, Addr addr) {
        std::vector<RenameHit> hits;
        const auto scan = [&](const std::vector<dc::ElfSymbol>& syms) {
            for (const auto& s : syms) {
                const bool match = byAddr ? s.value == addr : s.name == oldName;
                if (match) hits.push_back({false, s.value, s.name});
            }
        };
        scan(elf->symbols());
        scan(elf->objects());
        scan(elf->discoveredSymbols());
        scan(discovered);
        if (!byAddr) {
            for (const auto& e : elf->externals()) {
                if (e.name == oldName) hits.push_back({true, 0, e.name});
            }
        }
        // The same function can appear in symbols_ and discovered_ (and
        // the local `discovered` copy for stripped binaries); dedup by
        // (address, name) so one symbol counts once while distinct
        // same-address aliases still count as multiple targets.
        std::unordered_set<std::string> seen;
        hits.erase(std::remove_if(hits.begin(), hits.end(),
                                  [&](const RenameHit& h) {
                                      const std::string key =
                                          h.external
                                              ? "x:" + h.name
                                              : "s:" + std::to_string(h.value) +
                                                    ":" + h.name;
                                      return !seen.insert(key).second;
                                  }),
                   hits.end());
        return hits;
    };
    for (const auto& [oldName, newName] : renames) {
        Addr renameAddr = 0;
        const bool oldIsAddr = parseAddress(oldName, renameAddr);
        // Name matches take precedence over address matches, mirroring
        // the renameSymbol-then-renameSymbolAt order below.
        auto hits = collectRenameHits(oldName, false, 0);
        const bool byAddr = hits.empty() && oldIsAddr;
        if (byAddr) hits = collectRenameHits(oldName, true, renameAddr);
        if (hits.empty()) {
            std::cerr << "error: --rename: no symbol matches '" << oldName << "'\n";
            return 2;
        }
        if (hits.size() > 1) {
            std::cerr << "error: --rename: '" << oldName << "' matches multiple "
                         "symbols; rename them by address instead\n";
            return 2;
        }
        const RenameHit& hit = hits.front();
        const std::string sanitized = dc::sanitizeName(newName);
        if (isGeneratedSymbolName(newName) ||
            isGeneratedSymbolName(sanitized)) {
            std::cerr << "error: --rename: target name '" << newName
                      << "' collides with generated names\n";
            return 2;
        }
        // Names that survive this rename: everything the rename will not
        // touch. Name-path renames hit every entry named OLD; address-path
        // renames hit every entry at the address (renameSymbolAt semantics).
        std::unordered_set<std::string> taken;
        const auto addSyms = [&](const std::vector<dc::ElfSymbol>& syms) {
            for (const auto& s : syms) {
                const bool renamedAway =
                    hit.external ? false
                                 : byAddr ? s.value == hit.value
                                          : s.name == oldName;
                if (renamedAway) continue;
                taken.insert(s.name);
                taken.insert(dc::sanitizeName(s.name));
            }
        };
        addSyms(elf->symbols());
        addSyms(elf->objects());
        addSyms(elf->discoveredSymbols());
        addSyms(discovered);
        for (const auto& e : elf->externals()) {
            if (hit.external && e.name == hit.name) continue;
            taken.insert(e.name);
            taken.insert(dc::sanitizeName(e.name));
        }
        if (taken.count(newName) || taken.count(sanitized)) {
            std::cerr << "error: --rename: target name '" << newName
                      << "' is already used by another symbol\n";
            return 2;
        }
        bool renamed = elf->renameSymbol(oldName, newName);
        if (!renamed && oldIsAddr) {
            renamed = elf->renameSymbolAt(renameAddr, newName);
        }
        for (auto& sym : discovered) {
            if (sym.name == oldName || (oldIsAddr && sym.value == renameAddr)) {
                sym.name = newName;
                renamed = true;
            }
        }
        if (!renamed) {
            std::cerr << "error: --rename: no symbol matches '" << oldName << "'\n";
            return 2;
        }
        // Externals persist via ProjectData::externalRenames (they have no
        // address for symbolNames). Record the pre-rename name so chained
        // renames replay correctly on --load.
        if (hit.external) externalRenames.emplace_back(oldName, newName);
    }

    // DWARF5 .debug_names -> synthesized-fallback function names. The
    // accelerator index resolves name spellings to harvested subprogram
    // DIEs (DwarfInfo::funcNames); only sub_*/entry fallbacks are
    // renamed, so symbols, --load project names, and --rename always
    // win — the same precedence --sig and the heuristic passes follow,
    // and it runs before them so real debug names beat corpus/sys_*
    // guesses. The section probe keeps non-DWARF5 images free of the
    // parse; the DwarfInfo is cached on the context so runPipeline's
    // emission merge reuses it instead of re-walking .debug_info.
    // Absent/malformed index: funcNames stays empty and nothing changes.
    if (elf->sectionBytes(".debug_names") ||
        elf->sectionBytes(".debug_names.dwo")) {
        if (!ctx.dwarfInfo) ctx.dwarfInfo = dc::parseDwarf(*elf);
        applyDwarfFunctionNames(*ctx.dwarfInfo, functions, discovered,
                                &*elf);
    }

    // RTTI vtables -> synthesized-fallback function names (dc/vtable.cpp
    // over dc::scanRtti): a decoded vtable slot proves the target
    // implements the class's virtual at that index, so "<Class>::vfunc<N>"
    // (or a demangled _Z method name) is recovered evidence — it joins
    // the DWARF-name tier ahead of corpus/heuristic guesses. Only
    // sub_*/entry fallbacks are renamed; explicit names always win.
    {
        dc::BinaryImage bimg = dc::BinaryImage::fromElf(*elf);
        dc::RttiInventory rttiInv = dc::scanRtti(bimg);
        const auto vtSeeds = dc::vtableFunctionNames(rttiInv);
        if (!vtSeeds.empty())
            applyVtableFunctionNames(vtSeeds, functions, discovered, &*elf);
    }

    // --sig FILE: signature-corpus matching (dc/sig.hpp). Runs after
    // symbols/--load/--rename but BEFORE the heuristic naming passes so
    // corpus names beat sys_*/main guesses while every explicit naming
    // channel still wins (applySigFunctionNames only touches synthesized
    // sub_*/entry fallbacks, and the heuristics below skip non-fallback
    // names). --reproj defers to reprojBuildCore, which applies matches
    // at Sig priority inside the database instead.
    if (!opt.sigPath.empty() && opt.reprojPath.empty()) {
        SigCorpusAny corpus;
        int sigCode = 0;
        if (!loadSigCorpusAny(opt.sigPath, corpus, sigCode)) return sigCode;
        // ElfFile::discoveredSymbols() carries the registered discovery
        // results, so the matcher sees the same candidate set the
        // pipeline decompiles (the bare "entry" fallback is not
        // registered and is simply never a candidate). DCSG corpora go
        // through matchSignatures; .resig bundles through matchResig —
        // both normalize to SigHit rows.
        auto hits = matchSigCorpusAny(*elf, corpus);
        if (!hits) {
            std::cerr << "error: --sig " << opt.sigPath << ": "
                      << hits.error << "\n";
            return 1;
        }
        applySigHitNames(*hits, functions, discovered, &*elf);
        ctx.sigCorpusAny = std::move(corpus);
        ctx.sigHits = std::move(*hits);
    }

    // --meta-import FILE: function-metadata DB (dc-funcmeta JSON lines,
    // metadb.cpp). Same slot and same fallback-only rename rule as
    // --sig; runs after it so --sig names win ties for remaining
    // fallbacks. --reproj defers to reprojBuildCore, which applies
    // matches at Sig priority inside the database (mirroring --sig).
    if (!opt.metaImportPath.empty() && opt.reprojPath.empty()) {
        MetaImportOutcome mo;
        const int metaRc = runMetaImportMatch(opt.metaImportPath, *elf, mo);
        if (metaRc != 0) return metaRc;
        ctx.metaRenamed =
            applySigHitNames(mo.hits, functions, discovered, &*elf);
        ctx.metaImportPath = opt.metaImportPath;
        ctx.metaCorpus = std::move(mo.corpus);
        ctx.metaHits = std::move(mo.hits);
        ctx.metaAmbiguous = mo.ambiguous;
        // Type payloads ride along for the metaDone emission merge —
        // applied there (not here) so DWARF/project/--type/--db-
        // decompile channels are all populated first and keep winning.
        for (const SigHit& h : ctx.metaHits) {
            if (h.entryIndex == static_cast<size_t>(-1) ||
                h.entryIndex >= mo.typeSeeds.size())
                continue;
            const std::vector<uint8_t>& blob = mo.typeSeeds[h.entryIndex];
            if (!blob.empty())
                ctx.metaTypeSeeds.emplace(h.addr, blob);
        }
    }

    // Heuristic `main` naming for stripped _start images: detects the single
    // function whose address _start materializes into a0 before calling
    // __libc_start_main. Runs before the sys_* pass so this more specific
    // naming wins; both run last so symbols, --load project names, and
    // --rename always take precedence.
    applyMainDetection(functions, discovered, *elf);

    // Heuristic naming: upgrade synthesized sub_<hex>/sub_<dec> fallbacks
    // that are exact Linux syscall wrappers to sys_<name>. Runs last so
    // symbols, --load project names, and --rename always take precedence.
    applyHeuristicNames(functions, discovered, *elf);

    // --retypes FILE: parse the type archive once per context. Its
    // typedef/tag names extend the --type SIG vocabulary below; params
    // resolving to named aggregates also seed StructOverrides at
    // emission time (runPipeline metaDone merge).
    if (!opt.retypesPath.empty()) {
        dc::RetypesArchive arch;
        int retypesCode = 0;
        if (!loadRetypesFile(opt.retypesPath, arch, retypesCode))
            return retypesCode;
        ctx.retypes.emplace(std::move(arch));
    }
    RetypeVocab retypeVocab;
    const RetypeVocab* retypeVocabPtr = nullptr;
    if (ctx.retypes) {
        buildRetypeVocab(*ctx.retypes, retypeVocab);
        retypeVocabPtr = &retypeVocab;
    }

    // --type FUNC=SIG: FUNC resolves like --func (name or address); the
    // override is keyed by function address so it also reaches callees the
    // emitter analyzes through CalleeTypes.
    // typeOverrides: ctx member (aliased above)
    for (const auto& [funcName, sigSpec] : typeSpecs) {
        Addr addr = 0;
        if (!parseAddress(funcName, addr)) {
            int code = 0;
            const dc::ElfSymbol* sym =
                resolveFunction(functions, *elf, funcName, code);
            if (!sym) return code;
            addr = sym->value;
        } else if (const dc::ElfSymbol* containing = elf->functionAt(addr)) {
            // Numeric specs may name an interior address; key the override
            // by the containing function's start like name resolution does.
            addr = containing->value;
        }
        dc::SigOverride override;
        std::vector<dc::TypeId> paramTypes;
        std::string sigError;
        if (!parseSigOverride(sigSpec, override, sigError, retypeVocabPtr,
                              &paramTypes)) {
            std::cerr << "error: --type " << funcName << ": " << sigError << "\n";
            return 2;
        }
        typeOverrides[addr] = override;
        // Remember which archive type each parameter named so runPipeline
        // can turn aggregate ones into struct-member overrides.
        if (override.hasParams && !paramTypes.empty())
            ctx.retypeParamTypes[addr] = std::move(paramTypes);
    }
    return 0;
}

// ---- PluginBridge (dc/plugin.hpp CLI wiring) -------------------------------
// See cli_internal.hpp for the design notes. The bridge's ScriptContext
// is a service host only: it wraps a COPY of the input image so plugin
// queries/mutations behave exactly like ScriptContext::open() while the
// pipeline keeps its own ElfFile view. IR passes are driven explicitly
// per built function (runFunction) and session mutations are folded
// back once all passes ran (flushMutations) — the CLI never calls
// ScriptContext::decompile(), so this is the honest equivalent of its
// pass point (end of the built-in chain, before emission).

int PluginBridge::init(BinaryImage img,
                       const std::vector<std::string>& pluginPaths,
                       const std::string& dbPath) {
    if (pluginPaths.empty()) return 0;
    auto c = ScriptContext::fromImageAnyArch(std::move(img),
                                             "cli-plugin-host");
    if (!c) {
        std::cerr << "error: --plugin: " << c.error << "\n";
        return 1;
    }
    ctx.emplace(std::move(*c));
    // Bind BEFORE load: dc_plugin_init's host queries and hook
    // subscriptions need a live ScriptContext (unbound plugins get
    // DC_PLUGIN_ERR_BAD_ARGUMENT / subscribe_hook == 0).
    mgr.bind(&*ctx);
    for (const std::string& path : pluginPaths) {
        auto loadRes = mgr.load(path);
        if (!loadRes) {
            std::cerr << "error: --plugin " << path << ": "
                      << loadRes.error << "\n";
            return 1;
        }
        std::cerr << "plugin: " << path << " loaded (id "
                  << loadRes.value << ", " << mgr.size()
                  << " plugin(s) total)\n";
    }
    if (!dbPath.empty()) {
        // --db-decompile already fingerprint-checked this file; the
        // plugin context opens a second WAL connection so v2 mutations
        // (add_comment/rename_function/set_type) persist like analyst
        // edits. allowImport=false: the db is already populated — a
        // re-import would clear image-derived tables. A failure
        // degrades to session-only mutations, not a failed decompile.
        auto attached = ctx->attachDb(dbPath, false);
        if (!attached) {
            std::cerr << "warning: --plugin: cannot attach '" << dbPath
                      << "' for mutation persistence (" << attached.error
                      << "); v2 mutations stay session-only\n";
        }
    } else {
        std::cerr << "note: --plugin v2 mutations are session-only "
                     "(no .reproj attached; --db-decompile FILE persists "
                     "them, --meta-export FILE records them)\n";
    }
    active = true;
    return 0;
}

void PluginBridge::runFunction(const Function& fn,
                               const ArchInfo& arch) {
    if (!active || !ctx) return;
    dc_ir_view pv{};
    pv.version = DC_IR_VIEW_VERSION;
    pv.arch_id = static_cast<uint32_t>(arch.id);
    pv.func_addr = fn.address;
    pv.func_size = fn.size;
    pv.func_name = fn.name.c_str();
    pv.block_count = fn.blocks.size();
    pv.term_count = fn.blocks.size();
    for (const BasicBlock& b : fn.blocks) pv.stmt_count += b.stmts.size();
    mgr.runPasses(pv);
    // FunctionDecompiled: this function's IR pipeline is complete;
    // program-level emission happens later for the whole batch (the
    // same event ScriptContext::decompile() fires per function).
    ctx->emitEvent(ScriptEvent::FunctionDecompiled, fn.address, fn.name);
}

void PluginBridge::flushMutations(std::vector<Function>& built,
                                  TypeOverrides& typeOverrides) {
    if (!active || !ctx) return;
    const auto& renames = ctx->renameOverrides();
    if (!renames.empty()) {
        for (Function& fn : built) {
            const auto it = renames.find(fn.address);
            if (it != renames.end()) fn.name = it->second;
        }
    }
    const auto& ovs = ctx->typeOverrides();
    if (!ovs.empty()) {
        // Plugin set_type values win outright: they are analyst edits,
        // the same precedence class as the --db-decompile merge (which
        // already ran — and, when a db is attached, recorded the same
        // signature the plugin just persisted there).
        for (const auto& [addr, ov] : ovs) typeOverrides[addr] = ov;
    }
}

const std::unordered_map<Addr, std::string>*
PluginBridge::renameOverrides() const {
    if (!active || !ctx) return nullptr;
    return &ctx->renameOverrides();
}

// Runs the once-per-context emission-metadata merge: --load
// project maps verbatim, or live DWARF -> signature/struct/
// register-name/frame-slot/source/line/inline-mark channels,
// then --retypes struct layouts, --db-decompile analyst edits,
// DWARF-lattice spelling seeding, and --meta-import type seeds
// (fill-if-absent). Factored out of runPipeline so --meta-export
// can run it BEFORE the inventory early-returns and serialize
// the fully-merged type view; the flat .debug_line coverage
// pass (mergeDwarfLineCoverage) stays separate because it needs
// the analyzed function list. `dbDecomp`/`dbComments` are null
// on the early --meta-export call (the db is not open yet, so
// --db-decompile exports keep the pre-merge type view).
// Returns a process exit code (0 = ok).
int mergeEmissionMetadata(PipelineContext& ctx,
                          const ArchInfo& viewArch,
                          dc::ReprojDb* dbDecomp,
                          dc::FnComments* dbComments) {
    if (ctx.metaDone) return 0;
    auto& elf = ctx.elf;
    auto& project = ctx.project;
    auto& typeOverrides = ctx.typeOverrides;
    auto& structOverrides = ctx.structOverrides;
    auto& regNames = ctx.regNames;
    auto& frameSlots = ctx.frameSlots;
    auto& sourceLocs = ctx.sourceLocs;
    auto& lineMarks = ctx.lineMarks;
    auto& emitTypes = ctx.emitTypes;
    auto& haveEmitTypes = ctx.haveEmitTypes;
    auto& inlineMarks = ctx.inlineMarks;

    if (project) {
        // --load: the saved maps are already post-processed (sanitized,
        // deduplicated), so they apply verbatim and parseDwarf is skipped
        // entirely — this is what makes --load work on stripped/-g-less
        // ELFs. Signature overrides merge field-wise so an explicit
        // --type on this run still wins, mirroring the DWARF merge below.
        for (const auto& [addr, ov] : project->typeOverrides) {
            dc::SigOverride& dst = typeOverrides[addr];
            if (!dst.hasRetType && dst.returnsValue) {
                if (ov.hasRetType) {
                    dst.hasRetType = true;
                    dst.retType = ov.retType;
                } else if (!ov.returnsValue) {
                    dst.returnsValue = false;
                }
            }
            if (!dst.hasParams && ov.hasParams) {
                dst.hasParams = true;
                dst.params = ov.params;
            }
            // --type cannot express variadic; only DWARF/project metadata
            // sets it, so apply unconditionally like the DWARF merge does.
            if (ov.variadic) dst.variadic = true;
        }
        structOverrides = project->structOverrides;
        regNames = project->regNames;
        frameSlots = project->frameSlots;
        sourceLocs = project->sourceLocs;
        lineMarks = project->lineMarks;
    } else {
        // Reuse the DwarfInfo buildContext parsed for .debug_names naming
        // when present; parse now otherwise. metaDone runs once per
        // context, so moving `types` out below is safe.
        if (!ctx.dwarfInfo) ctx.dwarfInfo = dc::parseDwarf(*elf);
        dc::DwarfInfo& dwarf = *ctx.dwarfInfo;
        emitTypes = std::move(dwarf.types);
        haveEmitTypes = true;
        // Generated variable-namespace names a DWARF identifier must not
        // collide with: isGeneratedSymbolName (shared with --rename
        // target validation) covers CSE temps, frame-slot pseudo-regs,
        // csr_*, and SSA-split names; abiRegSpellings covers the ABI/FP
        // register spellings. `S_`/`L_` prefixes are struct-tag/label
        // namespaces — no collision.
        for (const auto& [addr, df] : dwarf.funcs) {
            for (size_t i = 0; i < df.params.size() && i < 8; ++i) {
                const dc::DwarfParam& p = df.params[i];
                if (p.structName.empty()) continue;
                dc::StructOverride& so =
                    structOverrides[addr][dc::rv::A0 + static_cast<uint32_t>(i)];
                so.name = p.structName;
                // Dedup member names: `p.x` resolves to the first `x` in the
                // emitted struct, so repeats at other offsets would misname.
                std::unordered_set<std::string> memberNames;
                for (const auto& m : p.structMembers) {
                    dc::StructMemberOverride mo;
                    std::string mn = dc::sanitizeName(m.name);
                    const std::string base = mn;
                    for (int n = 2; !memberNames.insert(mn).second; ++n)
                        mn = base + "_" + std::to_string(n);
                    mo.name = mn;
                    mo.offset = m.offset;
                    mo.width = m.width;
                    mo.type = m.type;
                    mo.bitOffset = m.bitOffset;
                    mo.bitSize = m.bitSize;
                    so.members.push_back(std::move(mo));
                }
            }
            // Parameter names: rename a0..a7 throughout the body. Skip
            // names colliding with ABI register spellings or earlier
            // params (the register name remains the fallback).
            std::unordered_set<std::string> used;
            for (size_t i = 0; i < df.params.size() && i < 8; ++i) {
                const dc::DwarfParam& p = df.params[i];
                if (p.name.empty()) continue;
                const std::string nm = dc::sanitizeName(p.name);
                if (nm.empty() || abiRegSpellings().count(nm) || used.count(nm) ||
                    isGeneratedSymbolName(nm))
                    continue;
                used.insert(nm);
                regNames[addr][dc::rv::A0 + static_cast<uint32_t>(i)] = nm;
            }
        }
        // DWARF local/param home slots: `s0 - N` accesses print the source
        // variable name. Param slots reuse the parameter's effective
        // printed name; other slots must not collide with ABI spellings,
        // renamed params, or earlier slots.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.locals.empty()) continue;
            std::unordered_set<std::string> slotUsed;
            std::unordered_set<std::string> emittedSlots;
            if (const auto nit = regNames.find(addr); nit != regNames.end())
                for (const auto& [r, nm] : nit->second) slotUsed.insert(nm);
            for (const dc::DwarfLocal& lv : df.locals) {
                // Register-resident locals (DW_OP_reg*, whole-function
                // coverage only): rename the register throughout the body.
                // ABI arg registers already carry parameter names, and a
                // register claimed by an earlier local/param is skipped.
                if (lv.reg >= 0 && !lv.isParam) {
                    // Pointer-to-aggregate local living in a register
                    // for the whole function: the pointee layout names
                    // `reg->member` accesses directly — same shape as
                    // the ABI-register param overrides above.
                    const uint32_t lreg = static_cast<uint32_t>(lv.reg);
                    if (!lv.pointeeName.empty() &&
                        !structOverrides[addr].count(lreg)) {
                        dc::StructOverride so;
                        so.name = dc::sanitizeName(lv.pointeeName);
                        appendDwarfStructMembers(so, lv.pointeeMembers);
                        if (!so.members.empty())
                            structOverrides[addr][lreg] = std::move(so);
                    }
                    const std::string nm = dc::sanitizeName(lv.name);
                    if (nm.empty() || abiRegSpellings().count(nm) ||
                        slotUsed.count(nm) || isGeneratedSymbolName(nm))
                        continue;
                    const auto ait = regNames[addr].find(
                        static_cast<uint32_t>(lv.reg));
                    if (ait != regNames[addr].end()) continue;
                    regNames[addr][static_cast<uint32_t>(lv.reg)] = nm;
                    slotUsed.insert(nm);
                    continue;
                }
                dc::FrameSlot fs;
                fs.fbreg = lv.fbreg;
                fs.type = lv.type;
                fs.width = lv.width;
                fs.isParam = lv.isParam;
                if (lv.isParam) {
                    if (lv.paramIndex < 0 || lv.paramIndex >= 8) continue;
                    const uint32_t areg = dc::rv::A0 + lv.paramIndex;
                    const auto nit = regNames[addr].find(areg);
                    fs.name = nit != regNames[addr].end()
                                  ? nit->second
                                  : dc::regName(areg);
                    // Two locals sharing a paramIndex (malformed DWARF)
                    // would emit `type name;` twice. slotUsed cannot be
                    // used here — it is seeded with the param names this
                    // branch legitimately reuses — so dedup against the
                    // names already emitted as frame slots.
                    if (emittedSlots.count(fs.name)) continue;
                } else {
                    const std::string nm = dc::sanitizeName(lv.name);
                    if (nm.empty() || abiRegSpellings().count(nm) ||
                        slotUsed.count(nm) || isGeneratedSymbolName(nm))
                        continue;
                    fs.name = nm;
                }
                if (!lv.structName.empty()) {
                    fs.structName = dc::sanitizeName(lv.structName);
                    fs.structSize = lv.structSize;
                    // Member names must be unique within the emitted struct
                    // declaration; crafted DWARF could repeat one.
                    std::unordered_set<std::string> memberNames;
                    for (const auto& m : lv.structMembers) {
                        dc::StructMemberOverride mo;
                        std::string mn = dc::sanitizeName(m.name);
                        const std::string base = mn;
                        for (int n = 2; !memberNames.insert(mn).second;
                             ++n)
                            mn = base + "_" + std::to_string(n);
                        mo.name = mn;
                        mo.offset = m.offset;
                        mo.width = m.width;
                        mo.type = m.type;
                        mo.bitOffset = m.bitOffset;
                        mo.bitSize = m.bitSize;
                        fs.structMembers.push_back(std::move(mo));
                    }
                }
                slotUsed.insert(fs.name);
                emittedSlots.insert(fs.name);
                // Pointer-to-aggregate local (`struct S *p`): the
                // pointee layout rides a slot-keyed override —
                // recoverStructs resolves which registers provably load
                // this fbreg slot and applies the layout to their
                // `->member` accesses.
                if (!lv.pointeeName.empty()) {
                    const uint32_t skey = dc::dwarfPtrSlotKey(lv.fbreg);
                    if (!structOverrides[addr].count(skey)) {
                        dc::StructOverride so;
                        so.name = dc::sanitizeName(lv.pointeeName);
                        appendDwarfStructMembers(so, lv.pointeeMembers);
                        if (!so.members.empty())
                            structOverrides[addr][skey] = std::move(so);
                    }
                }
                frameSlots[addr].push_back(std::move(fs));
            }
        }
        // DW_AT_decl_file/line -> `/* fn @ 0xADDR (file.c:12) */`.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.srcFile.empty()) continue;
            dc::SourceLoc loc;
            loc.file = df.srcFile;
            loc.line = df.srcLine;
            sourceLocs[addr] = std::move(loc);
        }
        // .debug_line program rows -> per-label `/* file.c:line */` comments.
        for (const auto& [addr, df] : dwarf.funcs) {
            if (df.lines.empty()) continue;
            auto& marks = lineMarks[addr];
            marks.reserve(df.lines.size());
            for (const auto& row : df.lines) {
                dc::LineMark m;
                m.addr = row.addr;
                m.file = row.file;
                m.line = row.line;
                marks.push_back(std::move(m));
            }
        }
        // DW_TAG_inlined_subroutine instances -> per-function InlineMark
        // lists for `/* inlined: name */` region annotations. The owner is
        // the enclosing subprogram's low_pc (DIE hierarchy is authoritative);
        // when that is unavailable or fails a span sanity check, fall back
        // to the function whose [lowPc, highPc) contains a span address.
        {
            // Sorted [lowPc, highPc) windows of bounded functions for the
            // containment fallback (unbounded funcs can't be verified).
            std::vector<std::pair<dc::Addr, dc::Addr>> fnWin;
            fnWin.reserve(dwarf.funcs.size());
            for (const auto& [addr, df] : dwarf.funcs)
                if (df.hasHighPc) fnWin.emplace_back(addr, df.highPc);
            std::sort(fnWin.begin(), fnWin.end());
            const auto siteOverlaps = [](const dc::DwarfFunc& df,
                                         const dc::DwarfInlineSite& s) {
                if (!df.hasHighPc) return true;  // can't disprove
                if (s.hasHighPc && s.lowPc < df.highPc && s.highPc > df.lowPc)
                    return true;
                for (const auto& r : s.ranges)
                    if (r.second > df.lowPc && r.first < df.highPc)
                        return true;
                return false;
            };
            for (const dc::DwarfInlineSite& s : dwarf.inlineSites) {
                dc::Addr owner = 0;
                if (s.callerLowPc && dwarf.funcs.count(s.callerLowPc) &&
                    siteOverlaps(dwarf.funcs.at(s.callerLowPc), s))
                    owner = s.callerLowPc;
                if (!owner) {
                    dc::Addr probe = s.lowPc;
                    if (probe == 0 && !s.ranges.empty())
                        probe = s.ranges.front().first;
                    if (probe != 0) {
                        // Last window with low <= probe (fnWin sorted).
                        size_t lo = 0, hi = fnWin.size();
                        while (lo < hi) {
                            const size_t mid = (lo + hi) / 2;
                            if (fnWin[mid].first <= probe) lo = mid + 1;
                            else hi = mid;
                        }
                        if (lo != 0) {
                            const auto& w = fnWin[lo - 1];
                            if (probe >= w.first && probe < w.second)
                                owner = w.first;
                        }
                    }
                }
                if (!owner) continue;
                dc::InlineMark m;
                m.lowPc = s.lowPc;
                m.highPc = s.hasHighPc ? s.highPc : 0;
                m.ranges = s.ranges;
                m.name = s.name;
                m.retType = s.retType;
                m.callFile = s.callFile;
                m.callLine = s.callLine;
                m.declFile = s.declFile;
                m.declLine = s.declLine;
                inlineMarks[owner].push_back(std::move(m));
            }
        }
        for (const auto& [addr, df] : dwarf.funcs) {
            dc::SigOverride& ov = typeOverrides[addr];
            if (!ov.hasRetType && ov.returnsValue) {
                if (df.hasRetType) {
                    ov.hasRetType = true;
                    ov.retType = df.retType;
                } else if (df.returnsVoid) {
                    ov.returnsValue = false;
                }
            }
            if (df.paramsComplete && !ov.hasParams) {
                ov.hasParams = true;
                ov.params.clear();
                for (const auto& p : df.params) ov.params.push_back(p.type);
            }
            if (df.variadic) ov.variadic = true;
        }
    }
    // --retypes-derived struct overrides: --type parameters that resolved
    // to archive struct/union types name the member accesses the emitter
    // observes (same StructOverride shape DWARF params produce). Applied
    // after DWARF/project metadata so an explicit --type wins, and before
    // --db-decompile so db edits still take precedence.
    if (ctx.retypes && !ctx.retypeParamTypes.empty()) {
        for (const auto& [addr, tids] : ctx.retypeParamTypes) {
            const size_t nargs = std::min<size_t>(tids.size(), 8);
            for (size_t i = 0; i < nargs; ++i) {
                if (tids[i] == dc::kInvalidTypeId) continue;
                dc::StructOverride so;
                if (!retypeStructOverride(*ctx.retypes, tids[i], so))
                    continue;
                structOverrides[addr][dc::rv::A0 + static_cast<uint32_t>(i)] =
                    std::move(so);
            }
        }
    }
    // --db-decompile: db analyst edits merge LAST so they win over
    // DWARF/project/--type data for the functions they cover (explicit
    // analyst actions are the strongest signal). Renames already applied
    // above; this merges retypes, functions.proto extras, and comments.
    if (dbDecomp && dbComments) {
        if (auto r = mergeDbOverrides(*dbDecomp, ctx, *dbComments); !r) {
            std::cerr << "error: " << r.error << "\n";
            return 1;
        }
    }
    // DWARF-lattice spelling seeding: recovered parameter spellings that
    // name a DWARF struct/union tag (`struct Point *`) but whose function
    // has no param/local DIE coverage still recover real member names
    // instead of S_<reg>/f_*. Runs after every explicit struct source
    // (project, DWARF params, --retypes, --db-decompile) and only fills
    // registers that have no override yet, so those always win.
    if (haveEmitTypes) {
        for (const auto& [addr, ov] : typeOverrides) {
            if (!ov.hasParams) continue;
            const size_t nargs = std::min<size_t>(ov.params.size(), 8);
            for (size_t i = 0; i < nargs; ++i) {
                if (ov.params[i].empty()) continue;
                const uint32_t reg =
                    dc::rv::A0 + static_cast<uint32_t>(i);
                if (const auto fit = structOverrides.find(addr);
                    fit != structOverrides.end() && fit->second.count(reg))
                    continue;
                dc::StructOverride so;
                if (!dwarfStructOverrideForSpelling(
                        emitTypes, ov.params[i], viewArch.addrBits, so))
                    continue;
                structOverrides[addr][reg] = std::move(so);
            }
        }
    }
    // --meta-import type seeds LAST: fill-if-absent into every channel
    // above (explicit --type/--load/DWARF/project/--db-decompile/plugin
    // data always wins — same trust model as the fallback renames).
    if (!ctx.metaTypeSeeds.empty()) {
        for (const auto& [addr, blob] : ctx.metaTypeSeeds) {
            if (applyMetaTypeSeed(addr, blob, typeOverrides,
                                  structOverrides, regNames, frameSlots))
                ++ctx.metaTypesApplied;
        }
    }
    ctx.metaDone = true;
    return 0;
}

// Flat .debug_line coverage for functions whose DIE carried no
// clipped line slice (missing high_pc, declaration-only DIEs, or
// symbols with no DIE at all): DwarfInfo::lineRows still maps
// their addresses. Bounded by the decoded Function::size; the
// first row also seeds the header SourceLoc when the DIE had no
// decl_file/line. Functions with no covering line rows fall back
// to .debug_aranges CU attribution (source file, line 0). Existing
// per-function entries win. Runs once per context AFTER analysis
// (needs `built`); skipped entirely on the --load path, which has
// no DIEs.
void mergeDwarfLineCoverage(PipelineContext& ctx,
                            const std::vector<dc::Function>& built) {
    if (ctx.metaLinesDone || ctx.project || !ctx.dwarfInfo) return;
    ctx.metaLinesDone = true;
    dc::DwarfInfo& dwarf = *ctx.dwarfInfo;
    auto& sourceLocs = ctx.sourceLocs;
    auto& lineMarks = ctx.lineMarks;

    for (const dc::Function& fn : built) {
        if (fn.size == 0) continue;
        const auto rows =
            dwarf.linesForRange(fn.address, fn.address + fn.size);
        if (rows.empty()) {
            // .debug_aranges fallback: the function's address still
            // maps to a compile unit even when no line rows (or no
            // harvested subprogram DIE) cover it — attribute the
            // CU's source file at line 0 so the header prints
            // `(file.c)` instead of nothing.
            if (!sourceLocs.count(fn.address)) {
                if (const std::string* cuName =
                        dwarf.cuNameForAddr(fn.address);
                    cuName && !cuName->empty()) {
                    dc::SourceLoc loc;
                    loc.file = *cuName;
                    sourceLocs[fn.address] = std::move(loc);
                }
            }
            continue;
        }
        if (!sourceLocs.count(fn.address)) {
            dc::SourceLoc loc;
            loc.file = rows.front().file;
            loc.line = rows.front().line;
            if (!loc.file.empty()) sourceLocs[fn.address] = loc;
        }
        if (lineMarks.count(fn.address)) continue;
        auto& marks = lineMarks[fn.address];
        marks.reserve(rows.size());
        for (const auto& row : rows) {
            dc::LineMark m;
            m.addr = row.addr;
            m.file = row.file;
            m.line = row.line;
            marks.push_back(std::move(m));
        }
    }
}

int runPipeline(const CliOptions& opt, PipelineContext& ctx,
                       const std::chrono::steady_clock::time_point started) {
    // Cached context (built once per context key by buildContext).
    auto& elf = ctx.elf;
    auto& functions = ctx.functions;
    auto& fallback = ctx.fallback;
    auto& project = ctx.project;
    auto& externalRenames = ctx.externalRenames;
    auto& typeOverrides = ctx.typeOverrides;
    auto& structOverrides = ctx.structOverrides;
    auto& regNames = ctx.regNames;
    auto& frameSlots = ctx.frameSlots;
    auto& sourceLocs = ctx.sourceLocs;
    auto& lineMarks = ctx.lineMarks;
    // DWARF inlined_subroutine marks live on the context now
    // (ctx.inlineMarks — populated by mergeEmissionMetadata so an early
    // --meta-export merge and repeat emit-path calls agree).
    // The program view's architecture descriptor drives every pass and
    // the emitter below; ElfFile inputs resolve to RV32 today, but the
    // plumbing follows ProgramView::arch() so a future non-RV32 view
    // gets the right word width/address masking end-to-end.
    const dc::ArchInfo* viewArchPtr = dc::archById(elf->arch());
    const dc::ArchInfo& viewArch =
        viewArchPtr ? *viewArchPtr : dc::rv32Arch();
    // Per-call options.
    const bool list = opt.list;
    const bool listObjects = opt.listObjects;
    const bool listStrings = opt.listStrings;
    const bool jsonOut = opt.jsonOut;
    const bool fidOut = opt.fidOut;
    const std::optional<std::string>& searchPattern = opt.searchPattern;
    const std::optional<std::string>& searchSection = opt.searchSection;
    const std::string& emulateWanted = opt.emulateWanted;
    const std::vector<Addr>& emuArgs = opt.emuArgs;
    const bool listCallees = opt.listCallees;
    const bool listCallers = opt.listCallers;
    const bool dotOut = opt.dotOut;
    const bool pathQuery = opt.pathQuery;
    const bool transitive = opt.transitive;
    const std::string& pathFrom = opt.pathFrom;
    const std::string& pathTo = opt.pathTo;
    const bool all = opt.all;
    const std::string& wanted = opt.wanted;
    const bool xrefsOut = opt.xrefsOut;
    const std::optional<std::string>& refsTarget = opt.refsTarget;
    const bool withCallees = opt.withCallees;
    const bool dumpIr = opt.dumpIr;
    const bool dumpCfg = opt.dumpCfg;
    const bool dumpDisasmFlag = opt.dumpDisasmFlag;
    const bool structure = opt.structure;
    const bool stats = opt.stats;
    const bool progress = opt.progress;
    const std::string& outputPath = opt.outputPath;
    const std::string& savePath = opt.savePath;
    const unsigned jobs = opt.jobs;
    const int maxDepth = opt.maxDepth;

    // Rust string recovery: when the fingerprint says Rust, fold
    // recovered &str slices into the view's string table so --list-strings
    // and the emitter see them through the same ProgramView path as ELF
    // string-table entries.
    std::unique_ptr<dc::ProgramView> rustView;
    if (ctx.langInfo.kind == LanguageInfo::Kind::Rust) {
        rustView = rustAugmentedView(*elf, ctx.langInfo.rust);
    }
    const dc::ProgramView& stringView = rustView ? *rustView : *elf;

    // --sig-build FILE: export a signature corpus over the same candidate
    // set --sig matches (ElfFile's functions() + registered discovered
    // symbols, deduped by entry inside buildSignatures). Runs before the
    // inventory early-returns so it composes with --list/--json/--func/
    // --all/--reproj alike; --func does NOT narrow the corpus — a corpus
    // covers every discovered function.
    {
        const int sigBuildRc = runSigBuildExport(opt, *elf);
        if (sigBuildRc != 0) return sigBuildRc;
    }

    // --meta-export FILE: function-metadata DB over the post-naming
    // function list (metadb.cpp). --reproj exports from the database's
    // own function names inside reprojBuildCore instead, so guard it
    // out here exactly like the --sig deferral above.
    if (opt.reprojPath.empty()) {
        // Run the once-per-context emission merge NOW so the exported
        // "types" payloads carry the fully-merged view: DWARF-derived
        // signatures/struct layouts/register names/frame slots plus
        // --type/--load/retypes/meta-import channels. With
        // --db-decompile the merge is skipped here (the db is not open
        // yet — it opens below, after the inventory early-returns), so
        // this early pass exports the pre-merge type view; decompile
        // runs then RE-export after the db merge below, overwriting the
        // file with the db-aware view. Inventory early-returns keep the
        // pre-merge export (documented limitation: the db is never
        // opened on those paths). Skipped when the flag is absent so
        // --list/etc. never pay for parseDwarf.
        if (!ctx.metaDone && !opt.metaExportPath.empty() &&
            opt.dbDecompilePath.empty()) {
            const int metaMergeRc =
                mergeEmissionMetadata(ctx, viewArch, nullptr, nullptr);
            if (metaMergeRc != 0) return metaMergeRc;
        }
        MetaExportTypes metaTypes{&ctx.typeOverrides, &ctx.structOverrides,
                                  &ctx.regNames, &ctx.frameSlots};
        const int metaRc = runMetaExport(opt, *elf, functions, &metaTypes);
        if (metaRc != 0) return metaRc;
    }

    if (list) {
        printList(functions);
        return 0;
    }

    if (jsonOut) {
        std::cout << "{\n  \"entry\": \"0x" << std::hex << std::setw(8)
                  << std::setfill('0') << elf->entry() << std::dec
                  << std::setfill(' ') << "\",\n  \"functions\": [\n";
        for (size_t i = 0; i < functions.size(); ++i) {
            const dc::ElfSymbol* sym = functions[i];
            std::cout << "    {\"name\": \"" << jsonEscape(sym->name)
                      << "\", \"addr\": \"0x" << std::hex << std::setw(8)
                      << std::setfill('0') << sym->value << std::dec
                      << std::setfill(' ') << "\", \"size\": " << sym->size
                      << "}" << (i + 1 < functions.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }

    if (fidOut) {
        // FNV-1a over the function's raw bytes — a coarse identifier for
        // spotting known library code across builds (Ghidra FID analog).
        for (const dc::ElfSymbol* sym : functions) {
            uint64_t h = 14695981039346656037ull;
            if (auto bytes = elf->view(sym->value, sym->size); bytes) {
                for (const uint8_t b : *bytes) {
                    h ^= b;
                    h *= 1099511628211ull;
                }
            }
            std::cout << sym->name << " @ 0x" << std::hex << sym->value
                      << std::dec << " (" << sym->size << " bytes) fid=0x"
                      << std::hex << std::setw(16) << std::setfill('0') << h
                      << std::dec << std::setfill(' ') << "\n";
        }
        return 0;
    }

    if (opt.entropyReport) {
        printEntropyReport(*elf);
        return 0;
    }

    if (opt.rttiReport) {
        // dc::scanRtti consumes a BinaryImage; fromElf re-materializes
        // the already-loaded ELF (PT_LOAD segments + symbol tables) so
        // the ELF32 path scans exactly what --image would see.
        dc::BinaryImage bimg = dc::BinaryImage::fromElf(*elf);
        int rc = printRttiReport(bimg);
        // One inventory feeds both the vtable->function decoding section
        // (dc/rtti.cpp formatRttiMethodReport) and the per-function
        // this-type attribution below (attributeThisType needs the IR,
        // so each candidate function is lifted + simplified here —
        // --rtti is an inventory mode, so this extra per-function work
        // only runs under the flag).
        dc::RttiInventory rttiInv = dc::scanRtti(bimg);
        std::string methods = dc::formatRttiMethodReport(rttiInv);
        if (!methods.empty()) std::cout << methods;
        if (!rttiInv.vtables.empty()) {
            std::vector<dc::RttiThisAttribution> attrs;
            for (const dc::ElfSymbol* sym : functions) {
                auto fn = dc::buildFunction(*elf, *sym);
                if (!fn) continue;
                dc::simplifyFunction(*fn, viewArch);
                if (auto a =
                        dc::attributeThisType(*fn, rttiInv, viewArch)) {
                    a->functionName = sym->name;
                    attrs.push_back(std::move(*a));
                }
            }
            std::string tt = dc::formatRttiThisTypeReport(attrs);
            if (!tt.empty()) std::cout << tt;
        }
        return rc;
    }

    if (!opt.unpackEntry.empty()) {
        return runUnpackCli(opt, *elf);
    }

    if (listObjects) {
        std::vector<const dc::ElfSymbol*> objects;
        for (const auto& sym : elf->objects()) objects.push_back(&sym);
        printList(objects);
        return 0;
    }

    if (listStrings) {
        for (const auto& str : stringView.strings()) {
            std::cout << "0x" << std::hex << str.addr << std::dec << "  \"";
            for (const char ch : str.text) {
                switch (ch) {
                    case '\n': std::cout << "\\n"; break;
                    case '\t': std::cout << "\\t"; break;
                    case '\r': std::cout << "\\r"; break;
                    case '"': std::cout << "\\\""; break;
                    case '\\': std::cout << "\\\\"; break;
                    default: std::cout << ch; break;
                }
            }
            std::cout << "\"\n";
        }
        return 0;
    }

    if (searchPattern) {
        SearchSpec spec;
        std::string specError;
        if (!parseSearchSpec(*searchPattern, spec, specError)) {
            std::cerr << "error: --search: " << specError << "\n";
            return 2;
        }
        if (searchSection) {
            bool found = false;
            for (const auto& sec : elf->sections()) {
                if (sec.name == *searchSection) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                std::cerr << "error: --search-in: no such section '"
                          << *searchSection << "'\n";
                return 2;
            }
        }
        runSearch(*elf, spec, searchSection);
        return 0;
    }

    if (!emulateWanted.empty()) {
        Addr entry = 0;
        if (Addr numeric = 0; parseAddress(emulateWanted, numeric)) {
            // Numeric target: any address is runnable, symbol or not.
            entry = numeric;
        } else {
            int code = 0;
            const dc::ElfSymbol* sym =
                resolveFunction(functions, *elf, emulateWanted, code);
            if (!sym) return code;
            entry = sym->value;
        }
        auto emu = dc::Emulator::create(*elf);
        if (!emu) {
            std::cerr << "error: " << emu.error << "\n";
            return 1;
        }
        // emuArgs are full-width Addr on the CLI; the RV32 ABI takes u32.
        std::vector<uint32_t> emuArgs32;
        emuArgs32.reserve(emuArgs.size());
        for (Addr a : emuArgs) emuArgs32.push_back(static_cast<uint32_t>(a));

        // --trace FILE: record the run under startTrace(Full) and save the
        // ring as a .retrace. Emulator::run() cannot be used — reset()
        // clears any active trace — so the step loop is driven manually
        // with the same halt/fault/syscall/budget mapping as run().
        if (!opt.tracePath.empty()) {
            emu->reset(entry, emuArgs32);
            emu->startTrace(dc::TraceMode::Full, 4096);
            dc::Emulator::Result res;
            for (;;) {
                const int rc = emu->step(dc::kStepBudget);
                if (rc != 0) {
                    res.ok = rc == 1;
                    res.faulted = rc == -1;
                    res.syscall = rc == -3;
                    res.a0 = emu->reg(10);
                    res.pc = emu->pc();
                    res.steps = emu->steps();
                    break;
                }
            }
            const auto saved = dc::saveTrace(opt.tracePath, *emu);
            if (!saved) {
                std::cerr << "error: --trace " << opt.tracePath << ": "
                          << saved.error << "\n";
                return 1;
            }
            std::cout << "trace: wrote " << emu->trace().size()
                      << " records to " << opt.tracePath << "\n";
            if (res.ok) {
                std::cout << "a0 = 0x" << std::hex << std::setw(8)
                          << std::setfill('0') << res.a0 << std::dec
                          << std::setfill(' ') << "\n";
                return 0;
            }
            if (res.syscall) {
                std::cerr << "error: emulation stopped at ecall/ebreak "
                          << "at pc=0x" << std::hex << res.pc << std::dec
                          << " after " << res.steps << " steps\n";
                return 1;
            }
            std::cerr << "error: emulation "
                      << (res.faulted ? "faulted" : "exceeded step budget")
                      << " at pc=0x" << std::hex << res.pc << std::dec
                      << " after " << res.steps << " steps\n";
            return 1;
        }

        // --replay FILE: run the target to its end state on this fresh
        // emulator (the live memory must match the trace's final state
        // for rewind()'s write-undo), then loadTrace + replayTrace
        // install the saved ring. Prints a summary and, when asked,
        // demonstrates rewind()/rewindTo() on the loaded history.
        if (!opt.replayPath.empty()) {
            const auto res = emu->run(entry, emuArgs32);
            auto td = dc::loadTrace(opt.replayPath);
            if (!td) {
                std::cerr << "error: --replay " << opt.replayPath << ": "
                          << td.error << "\n";
                return 1;
            }
            const auto rep = dc::replayTrace(*emu, td.value);
            if (!rep) {
                std::cerr << "error: --replay " << opt.replayPath << ": "
                          << rep.error << "\n";
                return 1;
            }
            if (res.ok) {
                std::cout << "a0 = 0x" << std::hex << std::setw(8)
                          << std::setfill('0') << res.a0 << std::dec
                          << std::setfill(' ') << "\n";
            } else {
                std::cerr << "error: emulation "
                          << (res.syscall ? "stopped at ecall/ebreak"
                              : res.faulted ? "faulted"
                                            : "exceeded step budget")
                          << " at pc=0x" << std::hex << res.pc << std::dec
                          << " after " << res.steps << " steps\n";
            }
            const auto& m = td->meta;
            static const char* kModeNames[] = {"PcOnly", "WritesOnly",
                                               "Full"};
            const char* modeName =
                m.traceMode < 3 ? kModeNames[m.traceMode] : "?";
            std::cout << "trace: " << m.recordCount << " records"
                      << ", capacity " << m.capacity
                      << ", mode " << modeName
                      << ", baseSteps " << m.baseSteps
                      << ", entryPc 0x" << std::hex << std::setw(8)
                      << std::setfill('0') << m.entryPc << std::dec
                      << std::setfill(' ')
                      << ", baseState " << (m.hasBaseState ? "yes" : "no")
                      << "\n";
            if (!m.comment.empty())
                std::cout << "trace: comment: " << m.comment << "\n";
            int rc = 0;
            if (opt.rewindSet) {
                const bool ok = emu->rewind(opt.rewindSteps);
                std::cout << "rewind: " << opt.rewindSteps << " -> "
                          << (ok ? "ok" : "failed") << " pc=0x"
                          << std::hex << std::setw(8) << std::setfill('0')
                          << emu->pc() << " steps=" << std::dec
                          << emu->steps() << std::setfill(' ') << "\n";
                if (!ok) rc = 1;
            }
            if (opt.rewindToSet) {
                const bool ok = emu->rewindTo(opt.rewindToAddr);
                std::cout << "rewind-to: 0x" << std::hex << std::setw(8)
                          << std::setfill('0') << opt.rewindToAddr << std::dec
                          << std::setfill(' ') << " -> "
                          << (ok ? "ok" : "failed") << " pc=0x"
                          << std::hex << std::setw(8) << std::setfill('0')
                          << emu->pc() << " steps=" << std::dec
                          << emu->steps() << std::setfill(' ') << "\n";
                if (!ok) rc = 1;
            }
            return rc;
        }

        const auto res = emu->run(entry, emuArgs32);
        if (res.ok) {
            std::cout << "a0 = 0x" << std::hex << std::setw(8) << std::setfill('0')
                      << res.a0 << std::dec << "\n";
            return 0;
        }
        if (res.syscall) {
            std::cerr << "error: emulation stopped at ecall/ebreak "
                      << "at pc=0x" << std::hex << res.pc << std::dec
                      << " after " << res.steps << " steps\n";
            return 1;
        }
        std::cerr << "error: emulation "
                  << (res.faulted ? "faulted" : "exceeded step budget")
                  << " at pc=0x" << std::hex << res.pc << std::dec
                  << " after " << res.steps << " steps\n";
        return 1;
    }

    // Call-graph queries build the edge set once over every discovered
    // function, then answer caller/callee/path/dot questions without
    // emitting C. The graph is a pure function of elf + functions (both
    // fixed per context), so build it once per session instead of per
    // query — each build lifts every function. The query handling is
    // shared with the --image pipeline (runCallGraphQueries).
    if (listCallees || listCallers || pathQuery || dotOut) {
        if (!ctx.callGraph) ctx.callGraph = buildCallGraph(*elf, functions);
        return runCallGraphQueries(opt, *ctx.callGraph, *elf, functions);
    }

    // --reproj FILE: build/refresh the .reproj project database for this
    // image (BinaryImage import + Analyzer pass, fingerprint-gated
    // idempotent reopen). Standalone mode: it replaces the decompile
    // phase, so --func/--all/dump/--output/--save flags are ignored.
    // Inventory/query flags above (--list/--json/--search/--emulate/
    // call-graph) still take precedence when combined.
    if (!opt.reprojPath.empty()) {
        if (!opt.pluginPaths.empty()) {
            std::cerr << "note: --plugin passes/hooks/mutations run during "
                         "decompilation only; --reproj analyzes without "
                         "decompiling, so plugin DLLs are not loaded\n";
        }
        return runReprojBuild(opt, ctx);
    }

    // --db-decompile FILE: the normal ELF pipeline, but analyst overrides
    // (User-priority symbol renames, retypes, functions.proto extras,
    // comments) are sourced from the .reproj database. The db is opened
    // and fingerprint-checked here; renames apply BEFORE function
    // selection so --func resolves db names too. The extras/comment
    // merge happens once inside the ctx.metaDone block below (same
    // once-per-context rule as the DWARF/project merge).
    std::optional<dc::ReprojDb> dbDecomp;
    dc::FnComments dbComments;
    if (!opt.dbDecompilePath.empty()) {
        auto opened = openDbForDecompile(opt, ctx);
        if (!opened) {
            std::cerr << "error: " << opened.error << "\n";
            return 1;
        }
        dbDecomp.emplace(std::move(*opened.value));
        if (auto r = applyDbRenames(*dbDecomp, *elf, ctx.discovered); !r) {
            std::cerr << "error: " << r.error << "\n";
            return 1;
        }
    }

    // --retypes-out FILE: export the type vocabulary in effect back to a
    // .retypes archive. Runs before function selection so inventory-only
    // invocations still export. Sources: the --retypes archive
    // (ctx.retypes) plus the DWARF type lattice — parsed here on demand
    // (only when the flag is given) rather than reusing the metaDone
    // merge's local, which is scoped inside the emit path and absent on
    // --load/stripped runs. --reproj returned earlier: its type store is
    // opaque signature blobs, not a TypeFactory (see exportRetypesFile's
    // gap comment).
    if (!opt.retypesOutPath.empty()) {
        dc::DwarfTypes dwarfTypes;
        {
            dc::DwarfInfo dwarf = dc::parseDwarf(*elf);
            dwarfTypes = std::move(dwarf.types);
        }
        const int rc = exportRetypesFile(
            opt.retypesOutPath,
            ctx.retypes ? &*ctx.retypes : nullptr,
            dwarfTypes.tf.count() > 1 ? &dwarfTypes : nullptr);
        if (rc != 0) return rc;
    }

    std::vector<const dc::ElfSymbol*> selected;
    // --xrefs/--refs are whole-program queries: without an explicit --func
    // they scan every function rather than listing and exiting. --sarif is
    // likewise a whole-program export: its findings cover every function
    // the analysis attempted, so it defaults to --all when --func is absent.
    if (all || ((xrefsOut || refsTarget || !opt.sarifPath.empty()) &&
                wanted.empty())) {
        selected = functions;
    } else if (!wanted.empty()) {
        Addr address = 0;
        const bool numeric = parseAddress(wanted, address);
        for (const auto* sym : functions) {
            if (sym->name == wanted) {
                selected = {sym};
                break;
            }
        }
        if (selected.empty() && numeric) {
            for (const auto* sym : functions) {
                if (sym->value == address) {
                    selected = {sym};
                    break;
                }
            }
            if (selected.empty()) {
                if (const dc::ElfSymbol* sym = elf->functionAt(address)) selected = {sym};
            }
        }
        if (selected.empty()) {
            std::vector<const dc::ElfSymbol*> matches;
            for (const auto* sym : functions) {
                if (sym->name.find(wanted) != std::string::npos) matches.push_back(sym);
            }
            if (matches.size() == 1) selected = matches;
            if (matches.size() > 1) {
                std::cerr << "error: ambiguous function name '" << wanted << "':\n";
                printList(matches);
                return 2;
            }
        }
        if (selected.empty()) {
            std::cerr << "error: no function matches '" << wanted << "'\n";
            return 1;
        }
    } else if (functions.size() == 1) {
        selected = functions;
    } else {
        printList(functions);
        std::cerr << "\n" << functions.size()
                  << " functions found; use --func NAME or --all to decompile.\n";
        return 0;
    }

    // Recursive export expands the initial selection as callees are lifted:
    // build each function once, harvest its direct call targets, and queue any
    // newly discovered callees. Indirect calls cannot be resolved and stay
    // external in the emitted program.
    std::vector<QueueEntry> queue;
    queue.reserve(selected.size());
    for (const dc::ElfSymbol* sym : selected) queue.push_back({sym, 0});
    std::unordered_set<Addr> enqueued;
    for (const QueueEntry& entry : queue) enqueued.insert(entry.sym->value);

    std::vector<dc::Function> built;
    int failures = 0;
    // --sarif: per-function failure records for the SARIF report (only
    // populated when the flag is set — the error strings are already
    // computed for stderr either way).
    std::vector<SarifDecompileFailure> sarifFailures;
    // --xrefs collects data-address immediates at build time: later folds
    // (foldConstDataLoads etc.) erase the address constants they consume.
    std::unordered_map<Addr, std::unordered_set<Addr>> dataRefs;
    // Access widths folded loads had before they became constants; merged
    // into emitProgram's object typing.
    dc::ObjectAccessWidths preFoldAccesses;
    // Per-function build pipeline, served from ctx.builtCache on repeats.
    // The cache stores the post-recoverFrame IR plus the per-function imms
    // and pre-fold object-access side tables; every call gets its own copy
    // because foldConstCalls/emission mutate the Function afterwards. The
    // sequence depends only on elf + the symbol (both fixed per context),
    // so it is identical to what a fresh CLI invocation computes. Safe
    // under the parallel worker pool: the mutex covers only the map.
    dc::CallArityCache buildArityCache;
    // Serial fixed-order whole-program arity facts before the parallel
    // build (same rationale as the image pipeline): cyclic callees are
    // otherwise re-analyzed on every function's prepareCalls scan.
    {
        std::vector<dc::Addr> arityAddrs;
        arityAddrs.reserve(functions.size());
        for (const dc::ElfSymbol* sym : functions)
            if (sym) arityAddrs.push_back(sym->value);
        dc::detail::precomputeProgramArities(arityAddrs, *elf, buildArityCache, viewArch);
    }
    const auto buildOne = [&](const dc::ElfSymbol* sym) -> BuiltFunction {
        BuiltFunction out;
        {
            std::lock_guard<std::mutex> lock(ctx.builtCacheMu);
            const auto it = ctx.builtCache.find(sym);
            if (it != ctx.builtCache.end()) {
                out.fn = it->second.fn;
                out.imms = it->second.imms;
                out.objAccesses = it->second.objAccesses;
                return out;
            }
        }
        auto fn = dc::buildFunction(*elf, *sym);
        if (!fn) {
            out.error = fn.error;
            return out;
        }
        dc::resolveIndirectCallTargets(*fn, *elf, nullptr, viewArch);
        dc::prepareCalls(*fn, *elf, viewArch, &buildArityCache);
        dc::simplifyFunction(*fn, viewArch);
        // Post-simplify rerun: simplification propagates x64 flag
        // definitions into guard conditions (cmp/jcc shapes), making
        // table-dispatch guards parseable that the raw-IR pass above
        // could not. The pass self-gates on remaining indirect calls,
        // so functions without them skip the dataflow entirely.
        dc::resolveIndirectCallTargets(*fn, *elf, nullptr, viewArch);
        // After simplify (lui+addi pairs are folded to absolute
        // addresses) but before foldConstDataLoads erases the load
        // address immediates it consumes.
        dc::collectFunctionImms(*fn, out.imms);
        dc::ObjectAccessWidths ownAccesses;
        dc::foldConstDataLoads(*fn, *elf, &ownAccesses, viewArch);
        dc::recoverFrame(*fn, viewArch);
        dc::sweepDeadFlagWrites(*fn, viewArch);
        if (ctx.retainBuiltCache) {
            std::lock_guard<std::mutex> lock(ctx.builtCacheMu);
            BuiltFunction& slot = ctx.builtCache[sym];
            slot.fn = *fn;
            slot.imms = out.imms;
            slot.objAccesses = ownAccesses;
        }
        out.objAccesses = std::move(ownAccesses);
        out.fn = std::move(*fn);
        return out;
    };
    // Recursive export keeps queue growth sequential; non-recursive selections
    // have a fixed queue and can build functions on a small worker pool. All
    // passes run on per-function IR only, and ElfFile accessors are const.
    const bool parallelBuild = jobs > 1 && !withCallees && queue.size() > 1;
    if (progress && !withCallees) {
        std::cerr << "progress: build_queue=" << queue.size() << "\n";
    }
    if (parallelBuild) {
        std::vector<BuiltFunction> results(queue.size());
        std::atomic<size_t> next{0};
        std::mutex progressMutex;
        const unsigned workers = std::min<unsigned>(jobs, queue.size());
        auto worker = [&]() {
            for (;;) {
                const size_t qi = next.fetch_add(1);
                if (qi >= queue.size()) break;
                const dc::ElfSymbol* sym = queue[qi].sym;
                if (progress) {
                    std::lock_guard<std::mutex> lock(progressMutex);
                    std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                              << " @ " << hexAddr(sym->value) << "\n";
                }
                const auto buildStart = std::chrono::steady_clock::now();
                BuiltFunction out = buildOne(sym);
                if (progress) {
                    const double elapsedMs =
                        std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - buildStart)
                            .count();
                    std::lock_guard<std::mutex> lock(progressMutex);
                    std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                              << " @ " << hexAddr(sym->value)
                              << (out.fn ? " done" : " failed") << " ms="
                              << std::fixed << std::setprecision(1) << elapsedMs
                              << "\n";
                }
                out.index = qi;
                results[qi] = std::move(out);
            }
        };
        std::vector<std::thread> threads;
        threads.reserve(workers);
        for (unsigned i = 0; i < workers; ++i) threads.emplace_back(worker);
        for (auto& thread : threads) thread.join();
        for (auto& result : results) {
            for (const auto& [addr, ai] : result.objAccesses) {
                auto& dst = preFoldAccesses[addr];
                dst.widths.insert(ai.widths.begin(), ai.widths.end());
                dst.loadSignExt.insert(ai.loadSignExt.begin(),
                                       ai.loadSignExt.end());
            }
            if (!result.fn) {
                std::cerr << "error: " << result.error << "\n";
                ++failures;
                if (!opt.sarifPath.empty()) {
                    const dc::ElfSymbol* sym = queue[result.index].sym;
                    sarifFailures.push_back(
                        {sym->name, sym->value, result.error});
                }
                continue;
            }
            dc::Function fn = std::move(*result.fn);
            auto& refImms = dataRefs[fn.address];
            refImms.insert(result.imms.begin(), result.imms.end());
            if (dumpIr) dumpIR(fn);
            if (dumpDisasmFlag) dumpDisasm(fn);
            if (dumpCfg) dumpCFG(fn);
            if (opt.dumpCfgDot) dumpCfgDot(fn);
            built.push_back(std::move(fn));
        }
    } else {
        for (size_t qi = 0; qi < queue.size(); ++qi) {
            const dc::ElfSymbol* sym = queue[qi].sym;
            const int depth = queue[qi].depth;
            if (progress) {
                std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                          << " @ " << hexAddr(sym->value) << "\n";
            }
            const auto buildStart = std::chrono::steady_clock::now();
            BuiltFunction bf = buildOne(sym);
            if (progress) {
                const double elapsedMs =
                    std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - buildStart)
                        .count();
                std::cerr << "progress: [" << (qi + 1) << "] " << sym->name
                          << " @ " << hexAddr(sym->value)
                          << (bf.fn ? " done" : " failed") << " ms="
                          << std::fixed << std::setprecision(1) << elapsedMs
                          << "\n";
            }
            if (!bf.fn) {
                std::cerr << "error: " << bf.error << "\n";
                ++failures;
                if (!opt.sarifPath.empty()) {
                    sarifFailures.push_back({sym->name, sym->value,
                                             bf.error});
                }
                continue;
            }
            dc::Function fn = std::move(*bf.fn);
            // Same side-table merges the parallel path applies post-join.
            {
                auto& refImms = dataRefs[fn.address];
                refImms.insert(bf.imms.begin(), bf.imms.end());
                for (const auto& [addr, ai] : bf.objAccesses) {
                    auto& dst = preFoldAccesses[addr];
                    dst.widths.insert(ai.widths.begin(), ai.widths.end());
                    dst.loadSignExt.insert(ai.loadSignExt.begin(),
                                           ai.loadSignExt.end());
                }
            }
            if (withCallees) {
                const int nextDepth = depth + 1;
                const bool expand = maxDepth < 0 || nextDepth <= maxDepth;
                if (expand) {
                    std::vector<Addr> targets;
                    collectCallTargets(fn, targets);
                    for (Addr target : targets) {
                        if (enqueued.count(target)) continue;
                        const dc::ElfSymbol* callee = elf->functionAt(target);
                        if (!callee || callee->value != target) continue;
                        enqueued.insert(target);
                        queue.push_back({callee, nextDepth});
                    }
                }
            }
            if (dumpIr) dumpIR(fn);
            if (dumpDisasmFlag) dumpDisasm(fn);
            if (dumpCfg) dumpCFG(fn);
            if (opt.dumpCfgDot) dumpCfgDot(fn);
            built.push_back(std::move(fn));
        }
    }

    // --sarif FILE: every attempted function's outcome is known now —
    // write the report before the emit/xrefs/refs paths diverge (it also
    // covers the built.empty() early return: an all-failures run is
    // still a valid report). queue.size() is the final attempted count
    // (--with-callees expansion included).
    if (!opt.sarifPath.empty()) {
        const int sarifRc = writeSarifReport(
            opt.sarifPath, *elf, opt.path, sarifFailures, queue.size(),
            built.size(), built);
        if (sarifRc != 0) return sarifRc;
    }

    if (built.empty()) return 1;
    // --with-callees is an export mode: keep the recovered call graph visible
    // instead of folding calls to the included callees away. --all keeps the
    // usual whole-program folding.
    // Arity templates are needed only while lifting/preparing the queue;
    // release their large IR copies before whole-program transforms and emission.
    buildArityCache.calleeTemplates.clear();

    if (!withCallees || all) dc::foldConstCalls(built, viewArch);
    for (auto& fn : built) {
        dc::foldPow2DivRem(fn, viewArch);
        dc::foldGuardedElseReturn(fn, viewArch);
    }

    if (xrefsOut) {
        const std::unordered_set<Addr> emptyImms;
        for (const auto& fn : built) {
            const auto it = dataRefs.find(fn.address);
            const std::unordered_set<Addr>& imms =
                it != dataRefs.end() ? it->second : emptyImms;
            std::vector<std::string> refs;
            for (const Addr addr : imms) {
                DataRef ref = describeDataRef(*elf, addr);
                if (!ref.text.empty()) refs.push_back(ref.text);
            }
            std::sort(refs.begin(), refs.end());
            refs.erase(std::unique(refs.begin(), refs.end()), refs.end());
            std::cout << fn.name << " @ " << hexAddr(fn.address) << ":";
            if (refs.empty()) {
                std::cout << " (no data refs)\n";
            } else {
                std::cout << "\n";
                for (const auto& r : refs) std::cout << "  " << r << "\n";
            }
        }
        return failures ? 1 : 0;
    }

    if (refsTarget) {
        // Resolve the target: object name, string name (str_<hex>), or an
        // address inside either.
        DataRef target;
        bool haveTarget = false;
        Addr parsed = 0;
        if (parseAddress(*refsTarget, parsed)) {
            target = describeDataRef(*elf, parsed);
            haveTarget = !target.text.empty();
        } else {
            for (const auto& obj : elf->objects()) {
                if (obj.name == *refsTarget) {
                    target = describeDataRef(*elf, obj.value);
                    haveTarget = true;
                    break;
                }
            }
            if (!haveTarget && refsTarget->rfind("str_", 0) == 0) {
                Addr saddr = 0;
                if (parseAddress("0x" + refsTarget->substr(4), saddr) &&
                    elf->stringAt(saddr)) {
                    target = describeDataRef(*elf, saddr);
                    haveTarget = true;
                }
            }
        }
        if (!haveTarget) {
            std::cerr << "error: --refs: no data object or string matches '"
                      << *refsTarget << "'\n";
            return 2;
        }
        const std::unordered_set<Addr> emptyImms;
        std::vector<std::string> hits;
        for (const auto& fn : built) {
            const auto it = dataRefs.find(fn.address);
            const std::unordered_set<Addr>& imms =
                it != dataRefs.end() ? it->second : emptyImms;
            std::vector<std::string> mine;
            for (const Addr addr : imms) {
                DataRef ref = describeDataRef(*elf, addr);
                const bool match =
                    (target.obj && ref.obj == target.obj) ||
                    (target.str && ref.str && ref.str->addr == target.str->addr);
                if (match) mine.push_back(ref.text);
            }
            if (!mine.empty()) {
                std::sort(mine.begin(), mine.end());
                mine.erase(std::unique(mine.begin(), mine.end()), mine.end());
                for (const auto& m : mine)
                    hits.push_back(fn.name + " @ " + hexAddr(fn.address) +
                                   " -> " + m);
            }
        }
        std::cout << "refs to " << target.text << ":";
        if (hits.empty()) {
            std::cout << " (none)\n";
        } else {
            std::cout << "\n";
            for (const auto& h : hits) std::cout << "  " << h << "\n";
        }
        return failures ? 1 : 0;
    }

    // DWARF debug info (-g binaries) supplies authoritative signatures and
    // aggregate layouts. Signatures apply field-wise only where --type did
    // not already set the same field, so explicit overrides always win.
    {
        const int metaMergeRc = mergeEmissionMetadata(
            ctx, viewArch, dbDecomp ? &*dbDecomp : nullptr, &dbComments);
        if (metaMergeRc != 0) return metaMergeRc;
    }
    // ---- --meta-export FILE (decompile path, --db-decompile only): the
    // db is open and mergeEmissionMetadata has folded its analyst
    // channels (fn_type_ retypes, functions.proto extras) into the emit
    // maps — plus applyDbRenames has already rewritten the symbol-table
    // names the export reads. Re-export over the same function list so
    // the file carries the db-aware view, overwriting the early
    // pre-merge export above. Runs before plugins load; the post-plugin
    // re-export below overwrites it again when plugins actually mutated
    // session state.
    // Inventory early-returns never reach here (the db is not opened on
    // those paths), so their pre-merge export stands — .reproj remains
    // the db-aware export for inventory invocations.
    if (opt.reprojPath.empty() && !opt.dbDecompilePath.empty() &&
        !opt.metaExportPath.empty()) {
        MetaExportTypes metaTypes{&ctx.typeOverrides, &ctx.structOverrides,
                                  &ctx.regNames, &ctx.frameSlots};
        const int metaRc = runMetaExport(opt, *elf, functions, &metaTypes);
        if (metaRc != 0) return metaRc;
    }
    mergeDwarfLineCoverage(ctx, built);

    // Go pclntab -> file:line for the emitter: fills the same
    // FnSourceLocs/FnLineMarks shapes DWARF/project metadata produced
    // above (header `/* fn @ 0xADDR (file.go:line) */` comments, per-label
    // `/* file.go:line */` marks, and EmitDocument::sources file/srcLine).
    // Runs after the metadata merge so DWARF/--load entries win, is
    // per-function idempotent (existing keys are skipped), and sits
    // before --save so recovered Go line info persists into projects.
    if (ctx.langInfo.go) {
        for (const dc::Function& fn : built)
            goPclnLineInfo(*ctx.langInfo.go, fn, sourceLocs, lineMarks);
    }

    // ---- --plugin FILE: C-ABI plugin DLLs (dc/plugin.hpp). The bridge
    // wraps a copy of the image in a ScriptContext for plugin services
    // (host queries at init, hook subscriptions, v2 mutations). With
    // --db-decompile the plugin context attaches the same .reproj (a
    // second WAL connection) so add_comment/rename_function/set_type
    // persist like analyst edits; without it rename/set_type stay
    // session-only (still folded into this run's output by
    // flushMutations below) and add_comment honestly reports
    // DC_PLUGIN_ERR_UNSUPPORTED to the plugin. Loaded HERE — after
    // every inventory/query early-return above — so --list/--json/
    // --search/--emulate/call-graph runs never touch plugin DLLs.
    PluginBridge plugins;
    if (!opt.pluginPaths.empty()) {
        const int pluginRc = plugins.init(
            BinaryImage::fromElf(*elf), opt.pluginPaths,
            opt.dbDecompilePath);
        if (pluginRc != 0) return pluginRc;
    }

    // ---- plugin IR observer passes (dc/plugin.hpp): run per function
    // after every built-in transform — the same point
    // ScriptContext::decompile() runs them (end of the pass chain,
    // before emission). Serial by construction (this loop is
    // single-threaded; PluginManager is not internally synchronized).
    // flushMutations then folds session mutations (rename -> fn.name,
    // set_type -> typeOverrides) back so they affect THIS run's
    // emission; db-backed mutations already persisted during the pass.
    if (plugins.active) {
        for (const dc::Function& fn : built) plugins.runFunction(fn, viewArch);
        plugins.flushMutations(built, typeOverrides);
    }

    // ---- --meta-export FILE (post-plugin): every earlier export ran
    // before plugins loaded, so plugin v2 mutations (rename_function,
    // set_type) were missing from the file. flushMutations has now
    // folded them into `built` names and `typeOverrides`; re-export once
    // more — only when a plugin actually mutated session state, since
    // buildResig per function is not free. Plugin add_comment edits are
    // not a funcmeta channel (the format carries no comments) and stay
    // db-only, exactly like every other comment source. With
    // --db-decompile the same edits also persisted through the plugin
    // context's second WAL connection, so a later --reproj export sees
    // them too; without a db this file is their only record. Inventory
    // early-returns never reach this point (plugins load only on the
    // decompile path).
    if (plugins.active && !opt.metaExportPath.empty() &&
        opt.reprojPath.empty()) {
        const auto* pluginRenames = plugins.renameOverrides();
        const bool pluginMutated =
            pluginRenames != nullptr &&
            (!pluginRenames->empty() ||
             (plugins.ctx && !plugins.ctx->typeOverrides().empty()));
        if (pluginMutated) {
            MetaExportTypes metaTypes{&ctx.typeOverrides,
                                      &ctx.structOverrides, &ctx.regNames,
                                      &ctx.frameSlots};
            const int metaRc =
                runMetaExport(opt, *elf, functions, &metaTypes,
                              pluginRenames);
            if (metaRc != 0) return metaRc;
        }
    }

    // --save FILE: serialize the final recovered metadata — post-merge
    // signature/struct/reg-name/frame-slot/source/line maps plus every
    // function and object symbol's current name (which captures --rename
    // and any names a loaded project applied). Derived data (scalar-object
    // typing, pre-fold access widths, discovered strings) is recomputed
    // deterministically on load and intentionally not stored.
    if (!savePath.empty()) {
        dc::ProjectData out;
        out.typeOverrides = typeOverrides;
        out.structOverrides = structOverrides;
        out.regNames = regNames;
        out.frameSlots = frameSlots;
        out.sourceLocs = sourceLocs;
        out.lineMarks = lineMarks;
        // Skip the synthesized "entry" fallback — persisting it would make a
        // later --load rename whatever real symbol sits at that address.
        for (const dc::ElfSymbol* sym : functions) {
            if (sym == &fallback) continue;
            out.symbolNames.emplace_back(sym->value, sym->name);
        }
        for (const auto& obj : elf->objects()) {
            out.symbolNames.emplace_back(obj.value, obj.name);
        }
        // Externals have no address: persist the recorded rename chain so
        // --load can replay it (see ProjectData::externalRenames).
        out.externalRenames = externalRenames;
        out.elfFingerprint = elf->fingerprint();
        if (auto saved = dc::saveProject(savePath, out); !saved.ok) {
            std::cerr << "error: " << saved.error << "\n";
            return 1;
        }
    }

    // .eh_frame/.gcc_except_table -> LSDA call-site tables: C++ throws
    // route through landing pads recorded here; both sections are ALLOC
    // so sectionBytes reaches them. Parsed independently of DWARF.
    dc::EhFrameInfo ehInfo;
    {
        std::span<const uint8_t> ehSec, etSec;
        Addr ehAddr = 0, etAddr = 0;
        for (const auto& s : elf->sections()) {
            if (s.name == ".eh_frame") {
                ehAddr = s.addr;
                if (auto b = elf->sectionBytes(".eh_frame")) ehSec = *b;
            } else if (s.name == ".gcc_except_table") {
                etAddr = s.addr;
                if (auto b = elf->sectionBytes(".gcc_except_table")) etSec = *b;
            }
        }
        ehInfo = dc::parseEhFrameSections(
            ehSec, ehAddr, etSec, etAddr,
            static_cast<uint32_t>(viewArch.addrBits / 8));
    }

    // Vtable devirtualization annotation input for emitProgram: the
    // buildContext RTTI inventory isn't retained on the context, so the
    // pointer-graph scan runs once more here (naming already paid it
    // once; this second scan only feeds `/* vcall: ... */` comments).
    std::vector<dc::VtableInfo> vtInfos;
    if (ctx.elf) {
        dc::BinaryImage bimg = dc::BinaryImage::fromElf(*ctx.elf);
        dc::RttiInventory rttiInv = dc::scanRtti(bimg);
        if (!rttiInv.vtables.empty()) vtInfos = dc::collectVtables(rttiInv);
    }

    std::mutex emitProgressMutex;
    std::function<void(std::string_view)> emitProgress;
    if (progress) {
        emitProgress = [&](std::string_view msg) {
            std::lock_guard<std::mutex> lock(emitProgressMutex);
            std::cerr << "progress: " << msg << "\n";
        };
    }
    dc::AliasStats aliasStats;
    const dc::EmitDocument outputDoc = dc::emitProgram(
        built, stringView, structure, typeOverrides.empty() ? nullptr : &typeOverrides,
        structOverrides.empty() ? nullptr : &structOverrides,
        regNames.empty() ? nullptr : &regNames,
        frameSlots.empty() ? nullptr : &frameSlots,
        sourceLocs.empty() ? nullptr : &sourceLocs,
        lineMarks.empty() ? nullptr : &lineMarks,
        preFoldAccesses.empty() ? nullptr : &preFoldAccesses,
        viewArch, dbComments.empty() ? nullptr : &dbComments,
        ctx.inlineMarks.empty() ? nullptr : &ctx.inlineMarks,
        ctx.langInfo.kind == LanguageInfo::Kind::Rust ? &ctx.langInfo.rust
                                                    : nullptr,
        ctx.haveEmitTypes ? &ctx.emitTypes : nullptr,
        ehInfo.ok ? &ehInfo : nullptr, jobs, &aliasStats,
        vtInfos.empty() ? nullptr : &vtInfos, emitProgress, &buildArityCache);
    const std::string& output = outputDoc.text;
    if (stats) {
        const double elapsedMs = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - started).count();
        printStats(built, failures, elapsedMs, ctx.langInfo.tag, &aliasStats);
    }
    if (outputPath.empty()) {
        std::cout << output;
    } else {
        std::ofstream out(outputPath, std::ios::binary);
        if (!out) {
            std::cerr << "error: cannot write '" << outputPath << "'\n";
            return 1;
        }
        out << output;
        if (!out) {
            std::cerr << "error: failed to write '" << outputPath << "'\n";
            return 1;
        }
    }
    // --sig report + language hint last, on stderr: stdout stays pure C
    // (and --json/--list output stays machine-readable), while the
    // in-process MCP capture — which interleaves cout/cerr — still
    // produces byte-identical text to a spawned CLI run (stdout then
    // stderr). The sig block was computed once in buildContext; only the
    // report is per-call, matching the language hint's cadence.
    if (ctx.sigCorpusAny) {
        printSigMatchesAny(opt.sigPath, *ctx.sigCorpusAny, ctx.sigHits,
                           elf->arch());
    }
    if (ctx.metaCorpus) {
        printMetaMatchReport(ctx.metaImportPath, *ctx.metaCorpus,
                             ctx.metaHits, ctx.metaAmbiguous, ctx.metaRenamed,
                             elf->arch());
        if (ctx.metaTypesApplied)
            std::cerr << "meta: " << ctx.metaTypesApplied
                      << " type seed(s) applied\n";
    }
    std::cerr << ctx.langInfo.hint << "\n";
    return failures == 0 ? 0 : 1;
}

namespace {

// Context identity: everything buildContext reads. File stamps make an
// edited ELF or project file invalidate the cache like a fresh CLI run
// would (the child path re-reads both every call).
static void contextKeyAdd(std::string& key, const std::string& s) {
    key += std::to_string(s.size());
    key += ':';
    key += s;
    key += ';';
}
static void contextKeyStamp(std::string& key, const std::string& path) {
    if (path.empty()) return;
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    const auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) {
        contextKeyAdd(key, "missing:" + path);
        return;
    }
    key += std::to_string(size);
    key += '/';
    key += std::to_string(mtime.time_since_epoch().count());
    key += ';';
}
static std::string contextKey(const CliOptions& opt) {
    std::string key;
    contextKeyAdd(key, opt.path);
    if (opt.rawBase) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "0x%016llx",
                      static_cast<unsigned long long>(*opt.rawBase));
        contextKeyAdd(key, buf);
    }
    contextKeyStamp(key, opt.path);
    contextKeyAdd(key, opt.loadPath);
    contextKeyStamp(key, opt.loadPath);
    contextKeyAdd(key, opt.retypesPath);
    contextKeyStamp(key, opt.retypesPath);
    contextKeyAdd(key, opt.sigPath);
    contextKeyStamp(key, opt.sigPath);
    contextKeyAdd(key, opt.metaImportPath);
    contextKeyStamp(key, opt.metaImportPath);
    for (const auto& [o, n] : opt.renames) {
        contextKeyAdd(key, o);
        contextKeyAdd(key, n);
    }
    for (const auto& [f, s] : opt.typeSpecs) {
        contextKeyAdd(key, f);
        contextKeyAdd(key, s);
    }
    contextKeyAdd(key, opt.dbDecompilePath);
    contextKeyStamp(key, opt.dbDecompilePath);
    return key;
}
// streambuf that merges stdout+stderr writes into one string, in order,
// safe for the parallel build's worker-thread progress output.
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

}  // namespace

// Runs the full CLI in-process: identical argv handling to a spawned child,
// but reuses the cached PipelineContext when the context key matches.
// Returns a failed Result when the caller should fall back to spawning
// (recursive --mcp, dynamic-backend isolation, or any exception — the
// partial capture is discarded and the child path produces the
// authoritative output).
dc::Result<dc::CliCaptureResult> runCliInProcess(
        CliSessionCache& cache, const std::vector<std::string>& args) {
    for (const std::string& a : args) {
        if (a == "--mcp")
            return dc::Result<dc::CliCaptureResult>::failure("recursive --mcp");
        // SLEIGH/plugin arch backends are function-lifetime registrations
        // in the image pipeline, and the backend registry only borrows
        // them. Keep calls using those dynamic backends in an isolated
        // child process instead of letting borrowed backend pointers
        // outlive a call here. Built-in --image architectures remain
        // in-process (they bypass, but do not contaminate, the ELF32
        // PipelineContext cache).
        if (a == "--sleigh" || a == "--plugin")
            return dc::Result<dc::CliCaptureResult>::failure(
                "dynamic arch backends require an isolated child CLI");
    }
    std::vector<std::string> storage;
    storage.reserve(args.size() + 1);
    storage.emplace_back("riscv-decomp");
    for (const std::string& a : args) storage.push_back(a);
    std::vector<char*> argv;
    argv.reserve(storage.size());
    for (std::string& s : storage) argv.push_back(s.data());

    CaptureBuf buf;
    std::cout.flush();
    std::cerr.flush();
    std::streambuf* const oldOut = std::cout.rdbuf(&buf);
    std::streambuf* const oldErr = std::cerr.rdbuf(&buf);
    dc::CliCaptureResult result;
    bool ok = false;
    try {
        CliOptions opt;
        int parseCode = 0;
        if (!parseCliArgs(static_cast<int>(argv.size()), argv.data(), opt,
                          parseCode)) {
            result.exitCode = parseCode;
        } else if (opt.mcpMode) {
            result.exitCode = 0;  // unreachable: --mcp filtered above
        } else {
            result.exitCode = runCliParsed(opt, &cache);
        }
        ok = true;
    } catch (...) {
        ok = false;
    }
    std::cout.rdbuf(oldOut);
    std::cerr.rdbuf(oldErr);
    if (!ok) return dc::Result<dc::CliCaptureResult>::failure("cli invocation failed");
    result.output = buf.text();
    return dc::Result<dc::CliCaptureResult>::success(std::move(result));
}

// Validation + jobs/depth resolution + context caching + pipeline. This is
// the post-parse body of the old main(); `cache == nullptr` forces a fresh
// context (plain CLI invocations).
static bool isKnownContainerFile(const std::string& path) {
    if (path.empty()) return false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    unsigned char hdr[4] = {};
    in.read(reinterpret_cast<char*>(hdr), 4);
    const auto n = in.gcount();
    if (n >= 4 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' &&
        hdr[3] == 'F') {
        return true;  // ELF32 / ELF64
    }
    if (n >= 2 && hdr[0] == 'M' && hdr[1] == 'Z') {
        return true;  // PE / MZ
    }
    if (n >= 4) {
        const uint32_t m =
            (static_cast<uint32_t>(hdr[0]) << 24) |
            (static_cast<uint32_t>(hdr[1]) << 16) |
            (static_cast<uint32_t>(hdr[2]) << 8) |
            static_cast<uint32_t>(hdr[3]);
        if (m == 0xfeedfaceu || m == 0xfeedfacfu ||
            m == 0xcefaedfeu || m == 0xcffaedfeu ||
            m == 0xcafebabeu || m == 0xbebafecau) {
            return true;  // Mach-O / fat
        }
    }
    return false;
}

int runCliParsed(CliOptions& opt, CliSessionCache* cache) {
    if (!opt.vmArch.empty()) {
        std::ifstream ifs(opt.path, std::ios::binary);
        if (!ifs) {
            std::cerr << "error: cannot open '" << opt.path << "'\n";
            return 1;
        }
        const std::vector<uint8_t> bytes(
            (std::istreambuf_iterator<char>(ifs)),
            std::istreambuf_iterator<char>());
        std::string vmTarget = opt.vmArch;
        if (vmTarget == "auto") {
            const std::string_view sniffed =
                dc::vm::detectVmContainer(bytes.data(), bytes.size());
            if (sniffed.empty()) {
                std::cerr << "error: --vm auto could not detect container format for '"
                          << opt.path << "'\n";
                return 2;
            }
            vmTarget = std::string(sniffed);
        }
        const dc::vm::ExtractedCode extracted =
            dc::vm::extractVmCode(vmTarget, bytes.data(), bytes.size());
        const uint8_t* codePtr = extracted.extracted ? extracted.bytes.data() : bytes.data();
        const size_t codeLen = extracted.extracted ? extracted.bytes.size() : bytes.size();
        const dc::Addr codeBase = opt.rawBase.has_value()
                                      ? *opt.rawBase
                                      : (extracted.extracted ? extracted.baseOffset : 0);
        std::string disasm;
        if (!dc::vm::disassembleVm(vmTarget, codePtr, codeLen,
                                   codeBase, disasm)) {
            std::cerr << "error: unknown --vm arch '" << vmTarget
                      << "'; available: auto";
            for (const std::string_view t : dc::vm::listVmTargets()) {
                std::cerr << " " << t;
            }
            std::cerr << "\n";
            return 2;
        }
        dc::Function fn;
        dc::vm::liftVm(vmTarget, codePtr, codeLen, codeBase,
                       vmTarget + "_entry", fn);
        size_t totalStmts = 0;
        for (const auto& bb : fn.blocks) totalStmts += bb.stmts.size();
        std::cout << "; vm=" << vmTarget
                  << " bytes=" << codeLen
                  << " blocks=" << fn.blocks.size()
                  << " stmts=" << totalStmts << "\n";
        if (extracted.extracted) {
            char offBuf[32];
            std::snprintf(offBuf, sizeof(offBuf), "0x%llx",
                          static_cast<unsigned long long>(extracted.baseOffset));
            std::cout << "; section=" << extracted.label
                      << " offset=" << offBuf << "\n";
        }
        std::cout << disasm;
        if (opt.dumpIr) dumpIR(fn);
        return 0;
    }

    if (opt.listProfiles) {
        for (const dc::FirmwareProfile& p : dc::listFirmwareProfiles()) {
            char baseBuf[32];
            std::snprintf(baseBuf, sizeof(baseBuf), "0x%llx",
                          static_cast<unsigned long long>(p.defaultLoadBase));
            std::cout << p.name
                      << "  " << p.endianness
                      << "  " << static_cast<unsigned>(p.pointerBits) << "-bit"
                      << "  base=" << baseBuf
                      << "  " << (p.sleighRequired ? "sleigh" : "native");
            if (p.sleighRequired && !p.sleighSpecHint.empty()) {
                std::cout << " (" << p.sleighSpecHint << ")";
            }
            std::cout << "  " << p.archLabel << "\n";
        }
        return 0;
    }

    if (!opt.profileName.empty()) {
        const dc::FirmwareProfile* prof =
            dc::findFirmwareProfile(opt.profileName);
        if (!prof) {
            std::cerr << "error: unknown firmware profile '" << opt.profileName
                      << "'; available profiles:";
            for (const dc::FirmwareProfile& p : dc::listFirmwareProfiles()) {
                std::cerr << " " << p.name;
            }
            std::cerr << "\n";
            return 2;
        }
        if (!opt.archHint) {
            opt.archHint = prof->archId;
        }
        if (!opt.rawBase && !isKnownContainerFile(opt.path)) {
            opt.rawBase = prof->defaultLoadBase;
        }
        if (!opt.imageMode && prof->archId != dc::ArchId::RV32) {
            opt.imageMode = true;
        }
        if (prof->sleighRequired && opt.sleighPath.empty()) {
            std::cerr << "note: profile '" << prof->name
                      << "' is SLEIGH-backed; pass --sleigh "
                      << (prof->sleighSpecHint.empty()
                              ? std::string_view("<spec>.slaspec")
                              : prof->sleighSpecHint)
                      << " to decode/lift\n";
        }
    }

    // --sarif is a decompile-pipeline export: it cannot combine with the
    // standalone modes that return before any function is built (their
    // dispatch is below), nor with the inventory/emulate early-returns
    // inside runPipeline/runImagePipeline. Checked up front so the flag
    // is never silently ignored.
    if (!opt.sarifPath.empty()) {
        if (!opt.reprojInfoPath.empty() || !opt.reprojExportDb.empty() ||
            !opt.reprojSearchPath.empty() || !opt.dbOps.empty() ||
            !opt.sarifInOps.empty() || !opt.sarifOutOps.empty() ||
            !opt.diffPathA.empty() || !opt.diffPathB.empty() ||
            !opt.reprojPath.empty()) {
            std::cerr << "error: --sarif cannot be combined with "
                         "standalone modes (--reproj*/--db-*/--diff/"
                         "--sarif-in/--sarif-out)\n";
            return 2;
        }
        if (opt.list || opt.listObjects || opt.listStrings || opt.jsonOut ||
            opt.fidOut || opt.entropyReport || opt.rttiReport ||
            !opt.unpackEntry.empty() ||
            opt.searchPattern || opt.searchSection ||
            !opt.emulateWanted.empty()) {
            std::cerr << "error: --sarif requires a decompile run; cannot "
                         "be combined with --list/--json/--fid/--entropy/"
                         "--rtti/--search/--unpack/--emulate\n";
            return 2;
        }
    }

    // --plugin only has an effect on the decompile paths (ELF32 and
    // --image, where PluginBridge loads the DLLs and runs passes/hooks).
    // The standalone modes dispatched below never decompile, so reject
    // the combination instead of silently ignoring the flag. (--reproj
    // is NOT in this list: it returns inside runPipeline/runImagePipeline
    // where an honest "plugins not loaded" note is printed.)
    if (!opt.pluginPaths.empty() &&
        (!opt.sarifInOps.empty() || !opt.sarifOutOps.empty() ||
         !opt.reprojInfoPath.empty() ||
         !opt.reprojExportDb.empty() || !opt.reprojSearchPath.empty() ||
         !opt.dbOps.empty() || !opt.diffPathA.empty() ||
         !opt.diffPathB.empty())) {
        std::cerr << "error: --plugin requires a decompile run (ELF input "
                     "or --image); it has no effect with --sarif-in/"
                     "--sarif-out/--reproj-info/--reproj-export/"
                     "--reproj-search/--db-*/--diff standalone modes\n";
        return 2;
    }

    // --sarif-in SARIF DB / --sarif-out DB OUT are likewise standalone:
    // they ingest a SARIF 2.1.0 report into / export a .reproj database's
    // findings table — no ELF input and no disassembly context needed.
    // They compose with each other (import then export in one call) but
    // not with an ELF input or the other standalone modes. Placed before
    // the other standalone early-returns so a stray combination is a
    // usage error instead of silently ignoring one flag.
    if (!opt.sarifInOps.empty() || !opt.sarifOutOps.empty()) {
        if (!opt.path.empty() || !opt.reprojInfoPath.empty() ||
            !opt.reprojExportDb.empty() || !opt.reprojSearchPath.empty() ||
            !opt.dbDecompilePath.empty() || !opt.reprojPath.empty() ||
            !opt.dbOps.empty() || !opt.diffPathA.empty() ||
            !opt.diffPathB.empty()) {
            std::cerr << "error: --sarif-in/--sarif-out cannot be combined "
                         "with an ELF input or other standalone modes "
                         "(--reproj*/--db-*/--diff/--sarif)\n";
            return 2;
        }
        if (!opt.sarifInOps.empty()) {
            const int rc = runSarifImport(opt);
            if (rc != 0) return rc;
        }
        if (!opt.sarifOutOps.empty()) {
            return runSarifExport(opt);
        }
        return 0;
    }

    // --meta-export/--meta-import only take effect on the decompile /
    // --reproj paths; combined with a standalone mode that returns
    // before either runs, they would be silently ignored — reject.
    if (!opt.metaExportPath.empty() || !opt.metaImportPath.empty()) {
        if (!opt.sarifInOps.empty() || !opt.sarifOutOps.empty() ||
            !opt.reprojInfoPath.empty() || !opt.reprojExportDb.empty() ||
            !opt.reprojSearchPath.empty() || !opt.dbOps.empty() ||
            !opt.diffPathA.empty() || !opt.diffPathB.empty()) {
            std::cerr << "error: --meta-export/--meta-import cannot be "
                         "combined with standalone modes (--sarif-in/"
                         "--sarif-out/--reproj-info/--reproj-export/"
                         "--reproj-search/--db-*/--diff)\n";
            return 2;
        }
    }

    // --reproj-info FILE is a standalone database query: it needs no ELF
    // input, so it bypasses the positional-path requirement entirely.
    if (!opt.reprojInfoPath.empty()) {
        return runReprojInfo(opt.reprojInfoPath);
    }

    // --reproj-export DB OUT is likewise standalone: it reads the .reproj
    // and writes the patched binary; no ELF input needed.
    if (!opt.reprojExportDb.empty()) {
        return runReprojExport(opt.reprojExportDb, opt.reprojExportOut);
    }

    // --reproj-search FILE PAT [--search-range START END] is likewise
    // standalone: it searches the .reproj's stored segment bytes; no ELF
    // input needed. --search-range without it is a usage error.
    if (!opt.reprojSearchPath.empty()) {
        if (!opt.path.empty()) {
            std::cerr << "error: --reproj-search does not take an ELF "
                         "input file\n";
            return 2;
        }
        if (!opt.dbOps.empty()) {
            std::cerr << "error: --reproj-search cannot be combined with "
                         "--db-* edit flags\n";
            return 2;
        }
        return runReprojSearch(opt);
    }
    if (opt.searchRangeSet) {
        std::cerr << "error: --search-range requires --reproj-search\n";
        return 2;
    }

    // --db-decompile needs the ELF pipeline context, so it requires the
    // positional input and cannot be combined with the standalone
    // --reproj build or --db-* edit batches.
    if (!opt.dbDecompilePath.empty()) {
        if (opt.path.empty()) {
            std::cerr << "error: --db-decompile requires an ELF input file\n";
            return 2;
        }
        if (!opt.dbOps.empty()) {
            std::cerr << "error: --db-decompile cannot be combined with "
                         "--db-* edit flags\n";
            return 2;
        }
        if (!opt.reprojPath.empty()) {
            std::cerr << "error: --db-decompile cannot be combined with "
                         "--reproj\n";
            return 2;
        }
    }

    // --db-* interactive edits are likewise standalone: each op carries
    // its own .reproj FILE operand and no disassembly context is needed
    // (item edits are metadata; the next --reproj/analyze refreshes
    // code). An ELF positional alongside them is a usage error.
    if (!opt.dbOps.empty()) {
        if (!opt.path.empty()) {
            std::cerr << "error: --db-* edit flags do not take an ELF "
                         "input file\n";
            return 2;
        }
        return runDbEdits(opt);
    }

    // --diff A B is likewise standalone: both operands are flag
    // arguments (runDiff loads each through the ELF/image paths), so no
    // positional ELF input is needed or allowed.
    if (!opt.diffPathA.empty() || !opt.diffPathB.empty()) {
        if (!opt.path.empty()) {
            std::cerr << "error: --diff does not take an ELF input file\n";
            return 2;
        }
        return runDiff(opt);
    }

    if (opt.path.empty()) {
        usage();
        return 2;
    }

    const auto& renames = opt.renames;
    const std::string& jobsArg = opt.jobsArg;
    const bool jobsSet = opt.jobsSet;
    const bool depthSet = opt.depthSet;
    const std::string& depthArg = opt.depthArg;
    const bool funcSet = opt.funcSet;
    const std::string& wanted = opt.wanted;

    // Two --rename operations producing the same emitted name would
    // collide in the output; reject up front. Compare sanitized forms —
    // that is what the emitter actually prints ("a-b" and "a_b" collide).
    {
        std::unordered_set<std::string> targets;
        for (const auto& [oldName, newName] : renames) {
            (void)oldName;
            if (!targets.insert(dc::sanitizeName(newName)).second) {
                std::cerr << "error: --rename: duplicate target name '"
                          << newName << "'\n";
                return 2;
            }
        }
    }

    // A flag present with an empty separate argument is an error, not the
    // same as the flag being absent ("--jobs ''" must not silently mean
    // auto-detect; "--func ''" must not silently mean "all functions").
    if ((jobsSet && jobsArg.empty()) || (depthSet && depthArg.empty()) ||
        (funcSet && wanted.empty())) {
        std::cerr << "error: flag argument must not be empty\n";
        return 2;
    }

    // --trace/--replay/--rewind/--rewind-to all operate inside the
    // --emulate execution path in runPipeline (the RV32 Emulator is
    // ElfFile-bound, so --image rejects them separately). They need an
    // explicit emulation target: there is no "trace the decompile" mode.
    if (!opt.tracePath.empty() && !opt.replayPath.empty()) {
        std::cerr << "error: --trace cannot be combined with --replay\n";
        return 2;
    }
    if (opt.rewindSet && opt.rewindToSet) {
        std::cerr << "error: --rewind cannot be combined with --rewind-to\n";
        return 2;
    }
    if ((opt.rewindSet || opt.rewindToSet) && opt.replayPath.empty()) {
        std::cerr << "error: --rewind/--rewind-to require --replay\n";
        return 2;
    }
    if ((!opt.tracePath.empty() || !opt.replayPath.empty()) &&
        opt.emulateWanted.empty()) {
        std::cerr << "error: --trace/--replay requires --emulate FUNC\n";
        return 2;
    }

    // Default to hardware concurrency: the parallel build path produces
    // identical output (check_parallel.py) and only engages for multi-function
    // non-recursive queues, so small/single-function runs stay effectively
    // serial. Explicit --jobs N (including 0 = auto, 1 = serial) overrides.
    unsigned jobs = 0;
    if (jobsArg.empty()) {
        const unsigned hw = std::thread::hardware_concurrency();
        jobs = std::min(64u, std::max(1u, hw));
    } else {
        Addr parsedJobs = 0;
        if (!parseAddress(jobsArg, parsedJobs) || parsedJobs > 64) {
            std::cerr << "error: --jobs must be between 0 and 64\n";
            return 2;
        }
        if (parsedJobs == 0) {
            const unsigned hw = std::thread::hardware_concurrency();
            jobs = std::min(64u, std::max(1u, hw));
        } else {
            jobs = static_cast<unsigned>(parsedJobs);
        }
    }

    int maxDepth = -1;
    if (!depthArg.empty()) {
        Addr parsedDepth = 0;
        if (!parseAddress(depthArg, parsedDepth) || parsedDepth > 1024) {
            std::cerr << "error: --depth must be between 0 and 1024\n";
            return 2;
        }
        maxDepth = static_cast<int>(parsedDepth);
    }

    opt.jobs = jobs;
    opt.maxDepth = maxDepth;
    const auto started = std::chrono::steady_clock::now();

    // --sleigh loads a SLEIGH spec backend registered under ArchId::SLEIGH
    // and forces the loaded image's arch to it — that seam only exists on
    // the --image path (ImageProgramView::arch() is image-driven; the
    // ELF32 ElfFile path hardcodes RV32 and has no backend-injection
    // point in cli-owned code). Reject the ELF path up front.
    if (!opt.sleighPath.empty() && !opt.imageMode) {
        std::cerr << "error: --sleigh requires --image (e.g. --image --raw "
                     "0xADDR --sleigh spec.sl binary)\n";
        return 2;
    }

    // --plugin is NOT restricted to --image: both decompile paths bind
    // the DLLs through PluginBridge (passes/hooks/v2 mutations; see
    // runPipeline/runImagePipeline). Plugin arch backends only matter
    // on --image, where --arch-id can select them; on the ELF32 path
    // they register harmlessly (RV32 is hardwired, backendFor is never
    // consulted for it).

    // --image: generic BinaryImage input (ELF64/PE/Mach-O/firmware/raw)
    // through ImageProgramView — bypasses the ElfFile-bound
    // PipelineContext entirely (see imagepipe.cpp for the supported/
    // unsupported flag matrix).
    if (opt.imageMode ||
        (!opt.emulateWanted.empty() && shouldUseImageEmuPath(opt))) {
        return runImagePipeline(opt, started);
    }

    const std::string key = contextKey(opt);
    PipelineContext* ctx = nullptr;
    std::unique_ptr<PipelineContext> owned;
    if (cache && cache->key == key && cache->ctx) {
        ctx = cache->ctx.get();
    } else {
        owned = std::make_unique<PipelineContext>();
        const int rc = buildContext(opt, *owned);
        if (rc != 0) return rc;
        if (cache) {
            cache->ctx = std::move(owned);
            cache->key = key;
            ctx = cache->ctx.get();
            ctx->retainBuiltCache = true;
        } else {
            ctx = owned.get();
        }
    }
    return runPipeline(opt, *ctx, started);
}

}  // namespace clidetail
}  // namespace dc
