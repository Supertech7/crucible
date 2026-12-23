#include "emit_internal.hpp"
#include "dc/perf.hpp"

#include <cstddef>
#include <memory_resource>

namespace dc {
namespace detail {


// Render an FImm constant as a C floating literal. Uses %.*g with
// round-trip precision (FLT_DIG/DBL_DIG); inf/NaN map to builtins.
std::string fpImmText(int64_t bits, uint32_t width) {
    const double d = dc::fp::bitsToDouble(bits, width);
    char buf[64];
    if (std::isnan(d)) {
        // Bit-exact NaN: __builtin_nan*() collapses every payload to the
        // canonical quiet NaN and loses the sign — fmv.x observations and
        // NaN-payload comparisons would change. dc_u32f/dc_u64d preserve
        // the raw bits (helpers are emitted whenever FP code exists).
        if (width == 4) {
            std::snprintf(buf, sizeof(buf), "dc_u32f(0x%08xu)",
                          static_cast<uint32_t>(bits));
        } else {
            std::snprintf(buf, sizeof(buf), "dc_u64d(0x%016llxu)",
                          static_cast<unsigned long long>(
                              static_cast<uint64_t>(bits)));
        }
        return buf;
    }
    if (std::isinf(d)) {
        const char* base = width == 4 ? "__builtin_inff()" : "__builtin_inf()";
        if (d < 0) return "-(" + std::string(base) + ")";
        return base;
    }
    std::snprintf(buf, sizeof(buf), "%.*g", width == 4 ? 9 : 17, d);
    std::string s = buf;
    // %g emits "5"/"-0" for integral values — not a valid floating literal
    // once suffixed. Ensure a decimal point or exponent before the f
    // suffix (or append ".0" for doubles).
    const bool fpForm = s.find_first_of(".eEnN") != std::string::npos;
    if (width == 4) s += fpForm ? "f" : ".0f";
    else if (!fpForm) s += ".0";
    return s;
}


// RISC-V fcvt.w.s/d / fcvt.wu.s/d with round-to-nearest and saturation:
// NaN -> max, +overflow -> max, -overflow -> min (signed) or 0 (unsigned).
std::string fpCvtToIntText(const std::string& arg, bool isUnsigned) {
    if (isUnsigned) {
        return "(isnan(" + arg + ") ? 0xFFFFFFFFu : ((" + arg + ") <= 0.0 ? 0u : ((" +
               arg + ") >= 4294967295.0 ? 0xFFFFFFFFu : (uint32_t)nearbyint(" +
               arg + "))))";
    }
    return "(isnan(" + arg + ") || (" + arg + ") >= 2147483647.0 ? 2147483647 : ((" +
           arg + ") <= -2147483648.0 ? (int32_t)-2147483648 : (int32_t)nearbyint(" +
           arg + ")))";
}


// `return` statement text honoring a folded Terminator::retVal.
// Reconcile a machine-word return value with the function's emitted C
// return type. IR values are bit patterns; once signature recovery commits
// to pointer/scalar domains, each boundary must make the reinterpretation
// explicit or the pseudo-C is ill-formed. Literal zero is already a valid
// null pointer constant and needs no cast.
std::string reconcileReturnText(std::string text, bool srcPtr,
                                const std::string& expectedRetType,
                                const ArchInfo& arch) {
    if (expectedRetType.empty() || expectedRetType == "void") return text;
    const bool dstPtr = isPtrType(expectedRetType);
    if (srcPtr == dstPtr) return text;
    if (srcPtr)
        return "(" + std::string(wordIntType(arch)) + ")(intptr_t)(" +
               text + ")";
    if (dstPtr && text == "0") return text;
    if (dstPtr && !text.empty() && text.front() == '"' &&
        (expectedRetType == "uint8_t *" || expectedRetType == "char *" ||
         expectedRetType == "void *"))
        return text;
    return "(" + expectedRetType + ")(intptr_t)(" + text + ")";
}

// Same boundary for a direct tail call whose callee return type is known.
// Handles both scalar<->pointer and pointer-element-type mismatches.
std::string reconcileCallReturnText(std::string text,
                                    const std::string& calleeRetType,
                                    const std::string& expectedRetType,
                                    const ArchInfo& arch) {
    if (calleeRetType.empty() || expectedRetType.empty() ||
        expectedRetType == "void" || calleeRetType == expectedRetType)
        return text;
    const bool srcPtr = isPtrType(calleeRetType);
    const bool dstPtr = isPtrType(expectedRetType);
    if (srcPtr != dstPtr)
        return reconcileReturnText(std::move(text), srcPtr, expectedRetType, arch);
    if (srcPtr && dstPtr)
        return "(" + expectedRetType + ")(intptr_t)(" + text + ")";
    return text;
}

std::string returnStmt(const Terminator& term, bool returnsValue,
                       const TypeMap* types, const ProgramView* elf,
                       const StructMap* structs,
                       const ScalarObjectMap* scalarObjs,
                       const RegNames* names,
                       const FrameSlots* slots,
                       bool fpReturn, const ArchInfo& arch,
                       const std::string& expectedRetType) {
    if (term.trap)
        return "__builtin_trap();  /* trap: no normal continuation */";
    if (!returnsValue) return "return;";
    ExprPrinter printer(types, elf, structs, scalarObjs, names, slots, arch);
    if (term.retVal) {
        std::string text = printer.print(term.retVal, 0);
        // A discovered string object prints `(intptr_t)(str_X)`; its return
        // type is `uint8_t *`, so spell the cast pointer-typed (no-op for
        // literal/`"..."` text and non-string objects).
        if (elf && term.retVal->kind == Expr::Kind::Imm) {
            const int64_t a = term.retVal->imm;
            if (a >= 0 && elf->stringAt(static_cast<Addr>(a)))
                text = ptrObjRhs(text, "uint8_t *");
        }
        // Return-type recovery can deliberately fall back to the machine word
        // when mutually recursive or mixed exits disagree, while a particular
        // exit still prints a pointer expression. Keep the emitted boundary
        // well-typed with the same explicit bit reinterpretation used for
        // scalar assignments.
        // A double return value carried in the wide xmm container must not
        // print the full container: only the low 64-bit lane is the return
        // bits, and a bare integer text would value-convert instead of
        // bit-reinterpreting. Slice the low lane structurally (navigating
        // the concat trees vector moves build) and reinterpret through the
        // self-contained union pun — no helper dependency.
        if (expectedRetType == "double" && printer.exprWidth(term.retVal) > 64) {
            if (const std::string lo = printer.printWideSlice(term.retVal, 0, 64);
                !lo.empty())
                text = "((union { uint64_t u; double d; }){ (uint64_t)(" + lo +
                       ") }).d";
        }
        text = reconcileReturnText(std::move(text),
                                   printer.exprPrintsPtr(term.retVal),
                                   expectedRetType, arch);
        return "return " + text + ";";
    }
    // FP returns read fa0; integer returns read a0.
    const uint32_t rr = fpReturn ? arch.conv.fpRetReg : arch.conv.retReg;
    std::string text = nameOfReg(rr, names, arch);
    text = reconcileReturnText(std::move(text),
                               isPtrType(typeName(types, rr, arch)),
                               expectedRetType, arch);
    return "return " + text + ";";
}


// True when the block's last statement returns a call result directly
// (`return f(...)`), so the Return terminator must emit nothing.
// A call to a callee proven void cannot appear in value position:
// `return f()` / `a0 = f()` is a constraint violation when f returns void.
// Unknown or indirect callees keep the optimistic value-returning form.
bool callReturnsValue(const ProgramView& elf, CalleeTypes* calleeTypes,
                      const ExprPtr& callee) {
    if (!callee || callee->kind != Expr::Kind::Imm || !calleeTypes) return true;
    const CalleeTypes::Info* info =
        calleeTypes->info(elf, static_cast<Addr>(callee->imm));
    return !info->ok || info->returnsValue;
}


bool returnsViaCall(const BasicBlock& block, const ProgramView& elf,
                    CalleeTypes* calleeTypes) {
    return !block.term.trap && !block.stmts.empty() &&
           block.stmts.back().retResult &&
           callReturnsValue(elf, calleeTypes, block.stmts.back().callee);
}


// True when the expression contains a Load anywhere — i.e. it observes
// memory whose contents intervening stores/calls could change.
bool exprHasLoad(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Load: return true;
        case Expr::Kind::Bin:
            return exprHasLoad(e->lhs) || exprHasLoad(e->rhs);
        case Expr::Kind::Un:
            // CsrRead observes volatile machine state like a Load — a CSR
            // write in the loop header could change the value it reads.
            if (e->unOp == UnOp::CsrRead) return true;
            return exprHasLoad(e->lhs);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return exprHasLoad(e->lhs) || exprHasLoad(e->rhs) ||
                   exprHasLoad(e->selElse);
        // IR v2 kinds (never produced by the RV32 lifter): recurse so a
        // Load nested inside one still counts.
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return exprHasLoad(e->lhs);
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            return exprHasLoad(e->lhs) || exprHasLoad(e->rhs);
        case Expr::Kind::Intrinsic:
            for (const auto& arg : e->args)
                if (exprHasLoad(arg)) return true;
            return false;
        default: return false;
    }
}


std::string paramList(const Signature& sig, const TypeMap* types,
                      const RegNames* names, const ArchInfo& arch) {
    if (sig.params.empty()) return "void";
    std::string out;
    for (size_t i = 0; i < sig.params.size(); ++i) {
        if (i != 0) out += ", ";
        out += typeName(types, sig.params[i], arch) + " " + nameOfReg(sig.params[i], names, arch);
    }
    return out;
}


const SigOverride* findOverride(const TypeOverrides* overrides, Addr addr) {
    if (!overrides) return nullptr;
    const auto it = overrides->find(addr);
    return it == overrides->end() ? nullptr : &it->second;
}


// `rettype name(params)` honoring a --type override; falls back to the
// inferred signature. Override params print as a0, a1, ... matching the
// register names the body references.
std::string signatureText(const Signature& sig, const TypeMap* types,
                          const SigOverride* o, const std::string& name,
                          const Function* fn,
                          const RegNames* names,
                          const ProgramView* elf,
                          CalleeTypes* calleeTypes, const ArchInfo& arch,
                          const DwarfTypes* dwarfTypes) {
    const bool rv = o ? o->returnsValue : sig.returnsValue;
    std::string ret;
    if (o && o->hasRetType) {
        ret = scalarType(dwarfTypeSpelling(dwarfTypes, o->retType));
    } else if (rv) {
        ret = fn ? returnTypeName(*fn, types, true, elf, sig.fpReturn,
                                  calleeTypes, arch)
                 : scalarType(typeName(types, arch.conv.retReg, arch));
    }
    std::string params;
    if (o && o->hasParams) {
        if (o->params.empty()) {
            params = o->variadic ? "..." : "void";
        } else {
            for (size_t i = 0; i < o->params.size(); ++i) {
                if (i != 0) params += ", ";
                params += dwarfTypeSpelling(dwarfTypes, o->params[i]) + " " +
                          nameOfReg(arch.conv.intArgRegAt(static_cast<int>(i)), names, arch);
            }
            if (o->variadic) params += ", ...";
        }
    } else {
        params = paramList(sig, types, names, arch);
        // Variadic recovery appends `...`; an authoritative --type/DWARF
        // parameter list (handled above) suppresses it unless the override
        // itself carries the marker.
        if (sig.variadic || (o && o->variadic))
            params = params == "void" ? "..." : params + ", ...";
    }
    return (rv ? ret + " " : "void ") + name + "(" + params + ")";
}


// Canonical emitted names for function/data symbols. Static binaries can
// contain same-named local symbols from different compilation units; C has
// one ordinary identifier namespace, so colliding sanitized names receive a
// stable address suffix. Aliases at the same address do not count as
// collisions. Function and object symbols are scanned together because they
// share the C identifier namespace.
static bool emittedSymbolNameCollides(const ProgramView& elf,
                                      const std::string& base,
                                      Addr value) {
    const auto scan = [&](const std::vector<ElfSymbol>& syms) {
        for (const auto& other : syms) {
            if (other.value != value && sanitizeName(other.name) == base)
                return true;
        }
        return false;
    };
    return scan(elf.symbols()) || scan(elf.discoveredSymbols()) ||
           scan(elf.objects());
}

static std::string uniqueAddressName(const ProgramView& elf,
                                     const std::string& base,
                                     Addr value) {
    std::string candidate = base + "_" + hexDigits(value);
    // A user symbol may already use the suffix form. Preserve determinism
    // and uniqueness by appending underscores until the candidate is free.
    while (emittedSymbolNameCollides(elf, candidate, value))
        candidate += "_";
    return candidate;
}

static thread_local const FunctionNameIndex* tlsFunctionNameIndex = nullptr;

FunctionNameIndex buildFunctionNameIndex(const ProgramView& elf) {
    FunctionNameIndex index;
    index.elf = &elf;
    const auto add = [&](const std::vector<ElfSymbol>& syms) {
        for (const auto& sym : syms) {
            const auto [it, fresh] = index.names.try_emplace(
                sanitizeName(sym.name), FunctionNameIndex::Entry{sym.value, false});
            if (!fresh && it->second.value != sym.value)
                it->second.multiple = true;
        }
    };
    add(elf.symbols());
    add(elf.discoveredSymbols());
    return index;
}

FunctionNameIndexScope::FunctionNameIndexScope(const FunctionNameIndex* index)
    : prev_(tlsFunctionNameIndex) {
    tlsFunctionNameIndex = index;
}

FunctionNameIndexScope::~FunctionNameIndexScope() {
    tlsFunctionNameIndex = prev_;
}

std::string canonicalFunctionName(const ProgramView& elf, const ElfSymbol& sym) {
    const std::string base = sanitizeName(sym.name);
    if (const FunctionNameIndex* index = tlsFunctionNameIndex;
        index && index->elf == &elf) {
        const auto it = index->names.find(base);
        const bool collides =
            it != index->names.end() &&
            (it->second.multiple || it->second.value != sym.value);
        return collides ? uniqueAddressName(elf, base, sym.value) : base;
    }
    // A function/object name overlap (common for import stubs and their
    // lazy-pointer slots) cannot represent both machine entities under one C
    // identifier. Control flow must keep the function name stable, so the
    // function claims the base name and canonicalObjectName suffixes the data
    // object. Same-named functions at distinct addresses still all receive
    // address-qualified names through the full collision scan.
    const auto scanFns = [&](const std::vector<ElfSymbol>& syms) {
        for (const auto& other : syms)
            if (other.value != sym.value && sanitizeName(other.name) == base)
                return true;
        return false;
    };
    if (!scanFns(elf.symbols()) && !scanFns(elf.discoveredSymbols()))
        return base;
    return uniqueAddressName(elf, base, sym.value);
}

std::string canonicalObjectName(const ProgramView& elf, const ElfSymbol& sym) {
    const std::string base = sanitizeName(sym.name);
    if (!emittedSymbolNameCollides(elf, base, sym.value)) return base;
    return uniqueAddressName(elf, base, sym.value);
}

std::string functionNameAt(const ProgramView& elf, Addr addr) {
    // Only an exact symbol entry may use the function's name. Static
    // binaries contain deliberate fall-through/jump-in edges a few bytes
    // after a sibling implementation's entry; calling the entry name would
    // silently move the target and also impose the wrong prototype.
    if (const ElfSymbol* sym = elf.functionAt(addr);
        sym && sym->value == addr)
        return canonicalFunctionName(elf, *sym);
    return "sub_" + hexDigits(addr);
}


// An Imm naming a data object prints `(intptr_t)(name)` in value position.
// When the destination is pointer-typed the array name is already
// pointer-valued, so spell the cast as `(T *)(name)` — `uint8_t * p =
// (intptr_t)(msg)` would otherwise assign an integer to a pointer.
std::string ptrObjRhs(const std::string& rhs, const std::string& ptrTy) {
    if (ptrTy.empty() || !isPtrType(ptrTy) || rhs.size() < 12 ||
        rhs.rfind("(intptr_t)(", 0) != 0 || rhs.back() != ')')
        return rhs;
    return "(" + ptrTy + ")" + rhs.substr(10);
}


// Keep a scalar/pointer assignment or declaration initializer well-typed.
// IR registers are untyped machine words; when type recovery assigned
// different C domains to the source and destination, the emitted boundary
// needs the same explicit intptr_t reinterpretation used elsewhere. This
// also covers pointer-pointer element-type disagreements produced by
// composite pointer arithmetic (for example uint8_t* = (int64_t*)...).
std::string reconcilePtrScalarRhs(const ExprPtr& value, const std::string& rhs,
                                  ExprPrinter& printer, const TypeMap* types,
                                  uint32_t dst, const ArchInfo& arch) {
    if (!value || value->kind == Expr::Kind::Imm) return rhs;
    const std::string dstTy = typeName(types, dst, arch);
    const bool srcPtr = printer.exprPrintsPtr(value);
    const bool dstPtr = isPtrType(dstTy);
    const bool isBin = value->kind == Expr::Kind::Bin;
    if (srcPtr != dstPtr && (!isBin || dstPtr)) {
        return (srcPtr ? "(" + std::string(wordIntType(arch)) + ")(intptr_t)("
                       : "(" + dstTy + ")(intptr_t)(") +
               rhs + ")";
    }
    if (!srcPtr || !dstPtr) return rhs;
    const std::string srcTy = exprPtrType(value, types, 0, arch);
    bool mismatch = !srcTy.empty() && srcTy != dstTy;
    if (!mismatch && rhs.size() > 2 && rhs.front() == '(') {
        const size_t close = rhs.find(')');
        if (close != std::string::npos && close > 1) {
            const std::string castTy = rhs.substr(1, close - 1);
            mismatch = isPtrType(castTy) && castTy != dstTy;
        }
    }
    if (mismatch)
        return "(" + dstTy + ")(intptr_t)(" + rhs + ")";
    return rhs;
}


// Compile-time address of a pure Imm / Add / Sub expression tree. The IR
// folds these to a single Imm long before emission; this is a safety net
// for shapes that survive un-folded.
bool constAddrOf(const ExprPtr& e, Addr& out, int depth,
                 const ArchInfo& arch) {
    if (!e || depth > 16) return false;
    if (e->kind == Expr::Kind::Imm) {
        if (e->imm < 0 ||
            static_cast<uint64_t>(e->imm) >
                maskAddr(std::numeric_limits<Addr>::max(), arch))
            return false;
        out = static_cast<Addr>(e->imm);
        return true;
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Add || e->binOp == BinOp::Sub)) {
        Addr a = 0, b = 0;
        if (!constAddrOf(e->lhs, a, depth + 1, arch) ||
            !constAddrOf(e->rhs, b, depth + 1, arch)) return false;
        // Address arithmetic wraps at the arch's address width.
        out = maskAddr(e->binOp == BinOp::Add ? a + b : a - b,
                       arch.addrBits);
        return true;
    }
    return false;
}


// An indirect-call callee that loads a function pointer from a slot an
// applied relocation tied to an undefined symbol — `*(T *)(slot)` where
// slot is a GOT entry or relocated pointer word. Only function externs
// qualify: calling a data object's address would not recompile.
const ElfExternal* externCalleeSym(const ProgramView& elf,
                                   const ExprPtr& callee,
                                   const ArchInfo& arch) {
    // The slot load is word-width: 4 bytes on RV32, 8 on 64-bit targets.
    if (!callee || callee->kind != Expr::Kind::Load ||
        callee->width != static_cast<uint32_t>(arch.addrBits / 8))
        return nullptr;
    Addr slot = 0;
    if (!constAddrOf(callee->lhs, slot, 0, arch)) return nullptr;
    int32_t addend = 0;
    const ElfExternal* ext = elf.externAt(slot, &addend);
    // A symbol+offset slot (`name + A`) is not a direct call to `name` —
    // printing `name(args)` would drop the offset. Only exact slots qualify.
    if (addend != 0) return nullptr;
    return ext && ext->function ? ext : nullptr;
}


std::string callText(const ProgramView& elf, const ExprPtr& callee, int argCount,
                     int fpArgCount,
                     const TypeMap* types, CalleeTypes* calleeTypes,
                     const std::vector<ExprPtr>* args,
                     const StructMap* structs,
                     const ScalarObjectMap* scalarObjs,
                     const RegNames* names,
                     const FrameSlots* slots, const ArchInfo& arch) {
    std::string name;
    const std::vector<std::string>* paramTypes = nullptr;
    size_t calleeIntParams = SIZE_MAX;
    size_t calleeFpParams = SIZE_MAX;
    bool calleeVariadic = false;
    ExprPrinter printer(types, &elf, structs, scalarObjs, names, slots, arch);
    if (callee && callee->kind == Expr::Kind::Imm) {
        const Addr addr = static_cast<Addr>(callee->imm);
        // A direct call/jump to a recognized PLT stub prints the undefined
        // symbol's name; the file-scope extern decl covers the prototype.
        if (const ElfExternal* pe = elf.pltExternAt(addr)) {
            name = sanitizeName(pe->name);
        } else {
            name = functionNameAt(elf, addr);
            if (calleeTypes) {
                const CalleeTypes::Info* info = calleeTypes->info(elf, addr);
                paramTypes = &info->params;
                calleeVariadic = info->variadic;
                if (info->ok && !info->variadic) {
                    calleeIntParams = 0;
                    calleeFpParams = 0;
                    for (const auto& kv : info->regTypes) {
                        // Jump-in/continuation prototypes can carry non-ABI
                        // integer registers after the standard argument
                        // sequence; they still occupy emitted C parameters.
                        if (arch.regs.isFp(kv.first))
                            ++calleeFpParams;
                        else
                            ++calleeIntParams;
                    }
                    // Overrides and older cache entries can carry params without
                    // reg-keyed types; use the flat count when no FP params are
                    // present rather than disabling the consistency clamp.
                    if (calleeIntParams == 0 && info->regTypes.empty() &&
                        !info->params.empty())
                        calleeIntParams = info->params.size();
                }
            }
        }
    } else if (const ElfExternal* ext = externCalleeSym(elf, callee, arch)) {
        // GOT/PLT-indirect call through a relocated undefined symbol.
        name = sanitizeName(ext->name);
    } else {
        // Indirect call: spell the function-pointer type with argCount
        // parameters — a bare `()` reads as `(void)` to a C compiler, so
        // `fn(a1)` would not recompile. Param types come from the argument
        // expressions' recovered types (bare pointer registers keep their
        // pointer type); anything uncertain stays the word int type. FP
        // arguments follow the integer sequence as `double` params
        // (fa0..fa7).
        std::string params;
        const int pc = std::clamp(argCount, 0, 8);
        for (int i = 0; i < pc; ++i) {
            if (i != 0) params += ", ";
            std::string pt = wordIntType(arch);
            if (args && i < static_cast<int>(args->size()) && (*args)[i]) {
                const ExprPtr& a = (*args)[i];
                if (a->kind == Expr::Kind::Reg && types) {
                    const std::string t = typeName(types, a->reg, arch);
                    if (isPtrType(t)) pt = t;
                } else if (printer.exprPrintsPtr(a)) {
                    // Composite pointer argument (p + k, ptr - int): the
                    // printed form is pointer-typed, so the synthesized
                    // parameter must accept a pointer — `void *` is the
                    // honest unknown-pointee choice.
                    pt = "void *";
                }
            }
            params += pt;
        }
        const int fpc = std::clamp(fpArgCount, 0, 8);
        for (int i = 0; i < fpc; ++i) {
            params += ", double";
        }
        // The target value is a machine integer in the common case and
        // an object-pointer otherwise; integer→function-pointer and
        // object-pointer→function-pointer conversions both reinterpret
        // the same bits directly on flat targets, so the intptr_t hop
        // is a textual no-op in either chain — except for wide-container
        // operands, where the truncating hop is load-bearing.
        name = "((" + std::string(wordIntType(arch)) + " (*)(" + params +
               "))" +
               (printer.printsPtrConvertible(callee) ? "(" : "(intptr_t)(") +
               printer.print(callee, 0) + "))";
    }
    int count = std::clamp(argCount, 0, 8);
    // The emitted direct callee's prototype is authoritative. prepareCalls
    // can conservatively overestimate a watermark (especially around
    // recursive or loop-carried register uses); passing those extra slots
    // makes otherwise valid pseudo-C fail to compile; missing slots are
    // padded with their ABI registers, which is the machine-level value the
    // callee would observe. Variadic callees and
    // unknown/recursive info intentionally keep the heuristic count.
    if (!calleeVariadic && calleeIntParams != SIZE_MAX)
        count = static_cast<int>(calleeIntParams);
    std::string out;
    for (int i = 0; i < count; ++i) {
        if (i != 0) out += ", ";
        // Propagated argument expressions (SSA reaching defs) print directly;
        // tail calls carry no exprs and fall back to the ABI register names.
        std::string arg = (args && i < static_cast<int>(args->size()) && (*args)[i])
                              ? printer.print((*args)[i], 0)
                              : nameOfReg(arch.conv.intArgRegAt(i), names, arch);
        // Cast arguments whose callee parameter is pointer-typed: the caller
        // side only ever sees a plain 32-bit value here. An Imm naming a
        // data object already prints `(intptr_t)(name)` — recast it as the
        // parameter's pointer type instead of double-wrapping.
        if (paramTypes && i < static_cast<int>(paramTypes->size()) &&
            isPtrType((*paramTypes)[i])) {
            const std::string casted = ptrObjRhs(arg, (*paramTypes)[i]);
            arg = casted != arg ? casted
                                : "(" + (*paramTypes)[i] + ")(" + arg + ")";
        } else if (paramTypes && i < static_cast<int>(paramTypes->size()) &&
                   !(*paramTypes)[i].empty()) {
            // Pointer value into a scalar parameter: `f(p)` where the
            // prototype says `int32_t` is not valid C — reinterpret the
            // 32-bit pattern through intptr_t. The argument prints as a
            // pointer either via its expr or, for ABI-register fallbacks,
            // via the caller-side register type.
            bool argIsPtr = false;
            if (args && i < static_cast<int>(args->size()) && (*args)[i])
                argIsPtr = printer.exprPrintsPtr((*args)[i]);
            else if (types)
                argIsPtr = isPtrType(
                    typeName(types, arch.conv.intArgRegAt(i), arch));
            // String literals are pointer-valued even though the IR leaf is
            // an address immediate; scalar integer parameters need the same
            // explicit intptr_t cast as scalar string assignments.
            if (!arg.empty() && arg.front() == '"') argIsPtr = true;
            if (argIsPtr)
                arg = "(" + (*paramTypes)[i] + ")(intptr_t)(" + arg + ")";
        }
        out += arg;
    }
    // FP arguments: implicit fa0..fa{fpArgCount-1} register reads appended
    // after the integer sequence (the ABI allocates the two classes
    // independently). They print as the declared register names — there are
    // no expression slots for them.
    int fcount = std::clamp(fpArgCount, 0, 8);
    if (!calleeVariadic && calleeFpParams != SIZE_MAX)
        fcount = static_cast<int>(calleeFpParams);
    for (int i = 0; i < fcount; ++i) {
        if (!out.empty()) out += ", ";
        out += nameOfReg(arch.conv.fpArgRegAt(i), names, arch);
    }
    return name + "(" + out + ")";
}


// Tail-position call to `target`: `return f(args)` normally, but a callee
// proven void cannot be returned — emit `f(args); return a0;` instead (the
// post-call a0 is unknowable, matching the clobber model).
std::string retCallText(const ProgramView& elf, CalleeTypes* calleeTypes,
                        Addr target, int argCount, int fpArgCount,
                        const TypeMap* types,
                        const std::vector<ExprPtr>* args,
                        const StructMap* structs,
                        const ScalarObjectMap* scalarObjs,
                        const RegNames* names, const FrameSlots* slots,
                        bool fpReturn, const ArchInfo& arch,
                        const std::string& expectedRetType) {
    const ExprPtr callee = Expr::makeImm(target);
    const std::string call =
        callText(elf, callee, argCount, fpArgCount, types, calleeTypes, args,
                 structs, scalarObjs, names, slots, arch);
    if (callReturnsValue(elf, calleeTypes, callee)) {
        std::string calleeRet;
        if (calleeTypes) {
            if (const std::string* rt = calleeTypes->retType(elf, target))
                calleeRet = *rt;
        }
        return "return " + reconcileCallReturnText(
            call, calleeRet, expectedRetType, arch) + ";";
    }
    const uint32_t rr = fpReturn ? arch.conv.fpRetReg : arch.conv.retReg;
    std::string rv = nameOfReg(rr, names, arch);
    rv = reconcileReturnText(std::move(rv),
                             isPtrType(typeName(types, rr, arch)),
                             expectedRetType, arch);
    return call + "; return " + rv + ";";
}


// Same for a conditional edge: yields the statement following `if (c) ` —
// `return f(...);` or a braced `{ f(...); return a0; }` for void callees.
std::string condCallText(const ProgramView& elf, CalleeTypes* calleeTypes,
                         Addr target, int argCount, int fpArgCount,
                         const TypeMap* types,
                         const StructMap* structs,
                         const ScalarObjectMap* scalarObjs,
                         const RegNames* names, const FrameSlots* slots,
                         bool fpReturn, const ArchInfo& arch,
                         const std::string& expectedRetType) {
    const ExprPtr callee = Expr::makeImm(target);
    const std::string call =
        callText(elf, callee, argCount, fpArgCount, types, calleeTypes,
                 nullptr, structs, scalarObjs, names, slots, arch);
    if (callReturnsValue(elf, calleeTypes, callee)) {
        std::string calleeRet;
        if (calleeTypes) {
            if (const std::string* rt = calleeTypes->retType(elf, target))
                calleeRet = *rt;
        }
        return "return " + reconcileCallReturnText(
            call, calleeRet, expectedRetType, arch) + ";";
    }
    const uint32_t rr = fpReturn ? arch.conv.fpRetReg : arch.conv.retReg;
    std::string rv = nameOfReg(rr, names, arch);
    rv = reconcileReturnText(std::move(rv),
                             isPtrType(typeName(types, rr, arch)),
                             expectedRetType, arch);
    return "{ " + call + "; return " + rv + "; }";
}


// True when any tail-position call edge targets a proven-void callee —
// those emit `f(); return a0;`, so a0 needs a declaration even when no
// other statement touches it.
bool voidTailCallNeedsA0(const Function& fn, const ProgramView& elf,
                         CalleeTypes* calleeTypes) {
    std::unordered_set<Addr> starts;
    for (const auto& b : fn.blocks) starts.insert(b.start);
    for (const auto& b : fn.blocks) {
        if (!b.stmts.empty() && b.stmts.back().retResult &&
            !callReturnsValue(elf, calleeTypes, b.stmts.back().callee))
            return true;
        const Terminator& t = b.term;
        if (t.kind == TermKind::TailCall &&
            !callReturnsValue(elf, calleeTypes, Expr::makeImm(t.target)))
            return true;
        if (t.kind == TermKind::CondJump) {
            for (const Addr edge : {t.target, t.fallthrough}) {
                if (!starts.count(edge) &&
                    !callReturnsValue(elf, calleeTypes, Expr::makeImm(edge)))
                    return true;
            }
        }
    }
    return false;
}


std::string ptrObjAssignRhs(const ExprPtr& value, const std::string& rhs,
                            const TypeMap* types, uint32_t dst,
                            const ArchInfo& arch) {
    if (!value || value->kind != Expr::Kind::Imm) return rhs;
    const std::string dty = typeName(types, dst, arch);
    const std::string out = ptrObjRhs(rhs, dty);
    // A bare integer literal cannot initialize a pointer in C (`T * p =
    // 0x2000` is a constraint violation) — reinterpret it through
    // intptr_t. String literals (`"..."`) and `0` (null pointer constant)
    // are already valid pointer initializers.
    if (out == rhs && isPtrType(dty) && rhs != "0" &&
        (rhs.front() != '"' ||
         (dty != "uint8_t *" && dty != "char *" && dty != "void *")))
        return "(" + dty + ")(intptr_t)(" + rhs + ")";
    // String literals sometimes survive into registers whose type lattice
    // stayed scalar (the value is still used through an explicit intptr_t
    // cast at the byte-load site). A direct integer assignment from char*
    // is invalid C; make the address-valued conversion explicit.
    if (out == rhs && !isPtrType(dty) && !rhs.empty() && rhs.front() == '"')
        return "(" + dty + ")(intptr_t)(" + rhs + ")";
    return out;
}


// `x = p + k` with a scalar destination: the Bin prints a pointer-typed
// byte-arith expression, so cast back through intptr_t to keep the
// assignment valid C. Sub only needs it for `ptr - int` (ptr result);
// `int - ptr` already prints as an intptr_t integer expression.
std::string ptrArithIntDstRhs(const ExprPtr& value, const std::string& rhs,
                              ExprPrinter& printer, const TypeMap* types,
                              uint32_t dst, const ArchInfo& arch) {
    if (!value || value->kind != Expr::Kind::Bin ||
        (value->binOp != BinOp::Add && value->binOp != BinOp::Sub) ||
        isPtrType(typeName(types, dst, arch)) ||
        printer.exprPrintsPtr(value->lhs) == printer.exprPrintsPtr(value->rhs) ||
        (value->binOp == BinOp::Sub && !printer.exprPrintsPtr(value->lhs))) {
        return rhs;
    }
    return "(" + typeName(types, dst, arch) + ")(intptr_t)(" + rhs + ")";
}


// RVA atomic operation names: architectural mnemonic for comments and
// the emitted dc_* helper name. Pseudocode only — the helpers implement
// the single-hart reservation model documented in emitProgram. width is
// the atomic cell width (4 = .w forms, 8 = RV64 .d forms).
const char* atomicOpName(AtomicOp op, uint32_t width) {
    const bool d = width == 8;
    switch (op) {
        case AtomicOp::Lr: return d ? "lr.d" : "lr.w";
        case AtomicOp::Sc: return d ? "sc.d" : "sc.w";
        case AtomicOp::Swap: return d ? "amoswap.d" : "amoswap.w";
        case AtomicOp::Add: return d ? "amoadd.d" : "amoadd.w";
        case AtomicOp::Xor: return d ? "amoxor.d" : "amoxor.w";
        case AtomicOp::And: return d ? "amoand.d" : "amoand.w";
        case AtomicOp::Or: return d ? "amoor.d" : "amoor.w";
        case AtomicOp::Min: return d ? "amomin.d" : "amomin.w";
        case AtomicOp::Max: return d ? "amomax.d" : "amomax.w";
        case AtomicOp::MinU: return d ? "amominu.d" : "amominu.w";
        case AtomicOp::MaxU: return d ? "amomaxu.d" : "amomaxu.w";
    }
    return "amo";
}

const char* atomicHelperName(AtomicOp op, uint32_t width) {
    const bool d = width == 8;
    switch (op) {
        case AtomicOp::Lr: return d ? "dc_lr_d" : "dc_lr_w";
        case AtomicOp::Sc: return d ? "dc_sc_d" : "dc_sc_w";
        case AtomicOp::Swap: return d ? "dc_amo_swapd" : "dc_amo_swapw";
        case AtomicOp::Add: return d ? "dc_amo_addd" : "dc_amo_addw";
        case AtomicOp::Xor: return d ? "dc_amo_xord" : "dc_amo_xorw";
        case AtomicOp::And: return d ? "dc_amo_andd" : "dc_amo_andw";
        case AtomicOp::Or: return d ? "dc_amo_ord" : "dc_amo_orw";
        case AtomicOp::Min: return d ? "dc_amo_mind" : "dc_amo_minw";
        case AtomicOp::Max: return d ? "dc_amo_maxd" : "dc_amo_maxw";
        case AtomicOp::MinU: return d ? "dc_amo_minud" : "dc_amo_minuw";
        case AtomicOp::MaxU: return d ? "dc_amo_maxud" : "dc_amo_maxuw";
    }
    return "dc_amo";
}

// Decode the stable AArch64 opaque-marker numbering from dc/ir.hpp. These
// markers are side-effect preserves, not x86/RISC-V-style ebreak traps:
// printing atomic orderings and memory barriers as "ebreak" both misnamed
// the instruction and made the residual-opacity census meaningless.
const char* a64OpaqueMarkerText(uint32_t num) {
    if (num < kScA64OpaqueBase ||
        num >= kScA64OpaqueBase + kScA64OpaqueLimit * 0x10000u)
        return nullptr;
    switch ((num - kScA64OpaqueBase) >> 16) {
        case kScA64OpInvalid:   return "unsupported aarch64 instruction";
        case kScA64OpSvc:       return "svc";
        case kScA64OpHvc:       return "hvc";
        case kScA64OpSmc:       return "smc";
        case kScA64OpBrk:       return "brk trap";
        case kScA64OpHlt:       return "hlt";
        case kScA64OpDcps:      return "dcps";
        case kScA64OpMsr:       return "aarch64 system-register write";
        case kScA64OpMrs:       return "aarch64 system-register read";
        case kScA64OpDmb:       return "dmb memory barrier";
        case kScA64OpDsb:       return "dsb memory barrier";
        case kScA64OpIsb:       return "isb instruction barrier";
        case kScA64OpClrex:     return "clrex exclusive-monitor clear";
        case kScA64OpDaifSet:   return "daifset interrupt-mask set";
        case kScA64OpDaifClr:   return "daifclr interrupt-mask clear";
        case kScA64OpEret:      return "eret exception return";
        case kScA64OpDrps:      return "drps exception return";
        case kScA64OpExclusive: return "atomic load/store ordering";
        case kScA64OpCas:       return "cas atomic ordering";
        case kScA64OpAtomic:    return "atomic read-modify-write ordering";
        case kScA64OpPstate:    return "aarch64 PSTATE operation";
        case kScA64OpSysMaint:  return "aarch64 system maintenance";
        default:                return "unsupported aarch64 instruction";
    }
}

std::string stmtText(const Stmt& stmt, const ProgramView& elf, const TypeMap* types,
                     CalleeTypes* calleeTypes, const StructMap* structs,
                     const ScalarObjectMap* scalarObjs,
                     const RegNames* names,
                     const FrameSlots* slots, const ArchInfo& arch) {
    ExprPrinter printer(types, &elf, structs, scalarObjs, names, slots, arch);
    switch (stmt.kind) {
        case StmtKind::Assign: {
            // Architectural 128-bit vector registers are represented as a
            // low scalar-FP lane plus a high companion local. Every IR
            // assignment is a full-register write, so split the coerced
            // 128-bit bit container exactly instead of silently dropping
            // bits [127:64] (the historical scalar-C approximation).
            if (stmt.value && printer.vectorSplitReg(stmt.dst)) {
                // dc_vsplit128 evaluates the wide argument exactly once and
                // distributes the lanes bit-identically to the historical
                // braced vtmp block, at a fraction of the print volume.
                const std::string wide = printer.vectorWideText(stmt.value);
                const std::string lo = nameOfReg(stmt.dst, names, arch);
                return "dc_vsplit128(" + wide + ", &" + lo + ", &" +
                       printer.vectorHighName(stmt.dst) + ");";
            }
            // Unsplit 128-bit container destinations (ymm/zmm lane
            // pseudos, extended xmm chunks): foldRedundantMasks legally
            // rewrites `dst = Extract(wide, 0, 128)` into `dst = wide`
            // because the container truncates anyway -- but the generic
            // print cannot represent a >128-bit value and emits the zero
            // placeholder. Slice the container's low 128 bits exactly
            // instead, mirroring the split-lane path's vectorWideText.
            if (stmt.value && printer.vector128Reg(stmt.dst) &&
                !printer.vectorSplitReg(stmt.dst)) {
                const unsigned vw = printer.exprWidth(stmt.value);
                if (vw > 128) {
                    const std::string slice =
                        printer.printWideSlice(stmt.value, 0, 128);
                    if (!slice.empty())
                        return nameOfReg(stmt.dst, names, arch) +
                               " = (unsigned __int128)(" + slice + ");";
                }
            }
            // `x = x + y` / `x = x - y` read better as compound assignment.
            // The rhs prints at top level: assignment RHS is an
            // assignment-expression, so `x += a + b` still parses as
            // `x += (a + b)`.
            if (stmt.value && stmt.value->kind == Expr::Kind::Bin &&
                (stmt.value->binOp == BinOp::Add || stmt.value->binOp == BinOp::Sub) &&
                stmt.value->lhs && stmt.value->lhs->kind == Expr::Kind::Reg &&
                stmt.value->lhs->reg == stmt.dst && stmt.dst != arch.conv.zeroReg) {
                std::string rhsText = printer.print(stmt.value->rhs, 0);
                // `p += q` with a pointer-typed step is invalid C; the
                // machine add is integer arithmetic, so spell any step that
                // is not provably an integer as an intptr_t (ptr += int is
                // valid and faithful). Covers composite pointer expressions
                // like `p += (q + 4)`, not just bare pointer registers.
                // Composite steps need parens: `(intptr_t)a + b` would cast
                // only the first operand and leave `int * ptr`-style mixes.
                // Immediate steps are always integer steps: the literal
                // needs no intptr_t wrap in either C arithmetic domain.
                // (exprPrintsInt deliberately classifies literals as
                // non-word on wide archs for signedness-sensitive
                // composition; that distinction is irrelevant here.)
                const bool stepNonInt =
                    !printer.exprPrintsInt(stmt.value->rhs) &&
                    stmt.value->rhs->kind != Expr::Kind::Imm;
                if (isPtrType(typeName(types, stmt.dst, arch)) && stepNonInt) {
                    rhsText = stmt.value->rhs->kind == Expr::Kind::Reg
                                  ? "(intptr_t)" + rhsText
                                  : "(intptr_t)(" + rhsText + ")";
                } else if (!isPtrType(typeName(types, stmt.dst, arch)) &&
                           stepNonInt) {
                    // Scalar dst += pointer-typed step is invalid C; the
                    // machine add is raw 32-bit arithmetic, so spell the
                    // step through intptr_t (mirrors ptrArithIntDstRhs).
                    rhsText = stmt.value->rhs->kind == Expr::Kind::Reg
                                  ? "(intptr_t)" + rhsText
                                  : "(intptr_t)(" + rhsText + ")";
                }
                return nameOfReg(stmt.dst, names, arch) +
                       (stmt.value->binOp == BinOp::Add ? " += " : " -= ") +
                       rhsText + ";";
            }
            std::vector<std::string> dagDecls;
            // DAG memoization: pure shared subtrees of the RHS print
            // inline at every use, so deeply-shared vector shapes
            // (pcmpistri matrices, byte-permute reassembly) duplicate
            // large trees textually -- one glibc strspn statement
            // printed the same dc_load128 node 256 times in a single
            // 36KB line. Hoist shared pure subtrees into braced locals:
            // substituting a pure node with a single-assignment temp is
            // semantics-exact within one atomic expression tree, and for
            // the same interned Load node it is the more faithful read
            // (one IR load event, one C load).
            if (stmt.value) {
                // Scratch containers live in a pooled arena: this block
                // runs for every assignment and the recount loop below
                // clears/refills the maps per hoisted temp, so general-heap
                // nodes dominated statement printing. The allocator does
                // not affect iteration order.
                std::byte scratchBuf[4096];
                std::pmr::monotonic_buffer_resource scratchArena(
                    scratchBuf, sizeof(scratchBuf));
                std::pmr::unsynchronized_pool_resource scratch(&scratchArena);
                std::pmr::unordered_map<const Expr*, int> useCount(&scratch);
                std::pmr::unordered_map<const Expr*, uint64_t> subSize(&scratch);
                std::pmr::unordered_map<const Expr*, ExprPtr> nodeRef(&scratch);
                std::pmr::unordered_set<const Expr*> visited(&scratch);
                // Nodes under a Select ARM are conditionally evaluated:
                // hoisting one out would evaluate it unconditionally,
                // which is wrong for partial operations (a load or
                // division the guard excluded). Track and exclude them;
                // Select conditions themselves are unconditional.
                std::pmr::unordered_set<const Expr*> condNodes(&scratch);
                // First-visit position of each node. useCount is keyed by
                // pointer, so its iteration order varies between runs;
                // candidates of equal size are ranked by this instead.
                std::pmr::unordered_map<const Expr*, uint32_t> visitOrder(&scratch);
                const std::function<void(const ExprPtr&, bool)> walk =
                    [&](const ExprPtr& e, bool underArm) {
                        if (!e) return;
                        ++useCount[e.get()];
                        nodeRef[e.get()] = e;
                        if (underArm) condNodes.insert(e.get());
                        if (!visited.insert(e.get()).second) return;
                        visitOrder.emplace(e.get(),
                                           static_cast<uint32_t>(visitOrder.size()));
                        const bool arm =
                            underArm || e->kind == Expr::Kind::Select;
                        if (e->kind == Expr::Kind::Select) {
                            walk(e->lhs, underArm);
                            walk(e->rhs, true);
                            walk(e->selElse, true);
                        } else {
                            walk(e->lhs, arm);
                            walk(e->rhs, arm);
                            walk(e->selElse, arm);
                        }
                        for (const auto& a : e->args) walk(a, arm);
                    };
                walk(stmt.value, false);
                const std::function<uint64_t(const Expr*)> sizeOf =
                    [&](const Expr* p) -> uint64_t {
                        const auto it = subSize.find(p);
                        if (it != subSize.end()) return it->second;
                        uint64_t s = 1;
                        const ExprPtr& e = nodeRef[p];
                        if (e) {
                            if (e->lhs) s += sizeOf(e->lhs.get());
                            if (e->rhs) s += sizeOf(e->rhs.get());
                            if (e->selElse) s += sizeOf(e->selElse.get());
                        }
                        subSize[p] = s;
                        return s;
                    };
                const auto hoistable = [&](const Expr* p) {
                    if (!p || p->fpSize) return false;
                    switch (p->kind) {
                        case Expr::Kind::Bin:
                            // Integer binops only -- FP ops produce typed
                            // FP values that a uint64 temp mistypes.
                            return static_cast<int>(p->binOp) <
                                   static_cast<int>(BinOp::FAddS);
                        case Expr::Kind::Extract:
                        case Expr::Kind::ZeroExt:
                        case Expr::Kind::SignExt:
                            // The extraction/extension result is a
                            // zero/sign-resolved bit vector of at most
                            // bits width; <=64 fits the uint64 container.
                            return p->bits > 0 && p->bits <= 64;
                        case Expr::Kind::Load:
                            return !p->signExt && p->width >= 1 &&
                                   p->width <= 16;
                        case Expr::Kind::Select: {
                            // Integer-shaped selects: both arms must be
                            // structurally integer evidence (arithmetic,
                            // comparisons, extractions, constants or
                            // nested selects). Register/pointer-armed
                            // selects are excluded -- substituting a
                            // uint64 temp for a pointer-typed value
                            // would mistype the use sites.
                            const auto intish = [](const ExprPtr& a) {
                                if (!a || a->fpSize) return false;
                                switch (a->kind) {
                                    case Expr::Kind::Bin:
                                        // FP arithmetic arms would make
                                        // the select result FP-typed;
                                        // integer binops only.
                                        return static_cast<int>(a->binOp) <
                                               static_cast<int>(BinOp::FAddS);
                                    case Expr::Kind::Extract:
                                    case Expr::Kind::ZeroExt:
                                    case Expr::Kind::SignExt:
                                    case Expr::Kind::Select:
                                    case Expr::Kind::Imm:
                                        return true;
                                    default:
                                        return false;
                                }
                            };
                            if (!(intish(p->lhs) && intish(p->rhs) &&
                                  intish(p->selElse)))
                                return false;
                            // Nested-FP hole: a nested select can carry
                            // FP arms past the shallow structural check;
                            // exclude anything the printer classifies as
                            // FP-valued outright.
                            return !printer.exprIsFpValued(nodeRef[p]);
                        }
                        default:
                            return false;
                    }
                };
                // Total pure operations (compares, arithmetic,
                // extracts) evaluate unconditionally with identical
                // results -- select-arm nesting does not affect them.
                // Only partial operations (loads may fault, div/rem
                // may trap) are unsafe to hoist out of a select arm.
                std::pmr::unordered_map<const Expr*, bool> partialMemo(&scratch);
                const std::function<bool(const ExprPtr&)> containsPartial =
                    [&](const ExprPtr& e) -> bool {
                        if (!e) return false;
                        const auto it = partialMemo.find(e.get());
                        if (it != partialMemo.end()) return it->second;
                        bool p = e->kind == Expr::Kind::Load;
                        if (!p && e->kind == Expr::Kind::Bin)
                            p = e->binOp == BinOp::Div ||
                                e->binOp == BinOp::DivU ||
                                e->binOp == BinOp::Rem ||
                                e->binOp == BinOp::RemU;
                        // Intrinsics are conservatively partial: division
                        // intrinsics (kIntrinsicDivU128Q/R, DivS128Q/R,
                        // DivNQ/DivNR) trap on a zero divisor exactly like
                        // the binops, and treating every intrinsic as
                        // partial future-proofs against new partial
                        // intrinsics -- the compression cost is negligible
                        // because intrinsics almost never sit inside
                        // conditional shared candidate subtrees.
                        if (!p && e->kind == Expr::Kind::Intrinsic) p = true;
                        if (!p) p = containsPartial(e->lhs) ||
                                    containsPartial(e->rhs) ||
                                    containsPartial(e->selElse);
                        // Intrinsic arguments are n-ary (the args vector,
                        // not lhs/rhs) -- without walking them a division
                        // nested inside intrinsic arguments is invisible.
                        if (!p)
                            for (const auto& a : e->args)
                                if (containsPartial(a)) {
                                    p = true;
                                    break;
                                }
                        partialMemo[e.get()] = p;
                        return p;
                    };
                dagDecls.clear();
                int dagTemps = 0;
                for (;;) {
                    const Expr* best = nullptr;
                    uint64_t bestSize = 0;
                    uint32_t bestOrder = 0;
                    for (const auto& [p, c] : useCount) {
                        if (c < 2 || !hoistable(p)) continue;
                        if (condNodes.count(p) &&
                            containsPartial(nodeRef[p]))
                            continue;
                        if (printer.dagSubst_.count(p)) continue;
                        const uint64_t sz = sizeOf(p);
                        // Bottom-up: the SMALLEST shared subtree first.
                        // Hoisting a composite before the inner node it
                        // shares with other composites duplicates the inner
                        // text across the temps (the load printed once per
                        // byte-extraction temp); hoisting inner-first makes
                        // every composite print small against the temp.
                        if (sz < 3) continue;
                        const uint32_t ord = visitOrder[p];
                        if (!best || sz < bestSize ||
                            (sz == bestSize && ord < bestOrder)) {
                            best = p;
                            bestSize = sz;
                            bestOrder = ord;
                        }
                    }
                    if (!best || dagTemps >= 24) break;
                    const std::string nm = "dcm" + std::to_string(dagTemps++);
                    const std::string ctext =
                        printer.print(nodeRef[best], 0);
                    if (ctext.size() < 24) {
                        // Small shared text reads better inlined twice;
                        // ban the node so the loop cannot pick it again.
                        printer.dagSubst_[best] = std::string();
                        useCount[best] = 0;
                        continue;
                    }
                    const bool wide =
                        best->kind == Expr::Kind::Load && best->width > 8;
                    dagDecls.push_back(std::string(wide ? "unsigned __int128 "
                                                     : "uint64_t ") +
                                    nm + " = " + ctext + ";");
                    printer.dagSubst_[best] = nm;
                    // Re-count with hoisted nodes as leaves: occurrences
                    // captured inside a temp no longer multiply.
                    useCount.clear();
                    visited.clear();
                    const std::function<void(const ExprPtr&)> rewalk =
                        [&](const ExprPtr& e) {
                            if (!e) return;
                            ++useCount[e.get()];
                            if (printer.dagSubst_.count(e.get())) return;
                            if (!visited.insert(e.get()).second) return;
                            rewalk(e->lhs);
                            rewalk(e->rhs);
                            rewalk(e->selElse);
                            for (const auto& a : e->args) rewalk(a);
                        };
                    rewalk(stmt.value);
                }
            }

            std::string rhs;
            // Memoized or not, the rhs print flows through the full
            // post-processing chain below (pointer/string/frame fixups);
            // when memoization fired the printer's dagSubst_ collapses the
            // hoisted nodes to their temp names.
            rhs = printer.print(stmt.value, 0);
            rhs = ptrObjAssignRhs(stmt.value, rhs, types, stmt.dst, arch);
            // String-producing constants can also reach an assignment through
            // a propagated/non-Imm expression. The machine value is an address
            // word, so keep scalar destinations in integer space even when the
            // original IR node was not itself the Imm leaf.
            if (!isPtrType(typeName(types, stmt.dst, arch))) {
                const bool arrayObjectValue =
                    (stmt.value && stmt.value->kind == Expr::Kind::Imm &&
                     printer.immNamesArrayObject(stmt.value->imm)) ||
                    printer.textNamesArrayObject(rhs);
                if ((!rhs.empty() && rhs.front() == '"') || arrayObjectValue)
                    rhs = "(" + typeName(types, stmt.dst, arch) +
                          ")(intptr_t)(" + rhs + ")";
            }
            // `x = p + k` with an integer destination needs an intptr_t
            // round trip — see ptrArithIntDstRhs.
            rhs = ptrArithIntDstRhs(stmt.value, rhs, printer, types, stmt.dst, arch);
            // `x = s0 - k` prints as `x = &slot` — pointer-typed even though
            // the IR shape isn't pointer-candidacy typed; a scalar dst needs
            // the same intptr_t round trip as other pointer->int copies.
            if (!isPtrType(typeName(types, stmt.dst, arch)) && stmt.value &&
                printer.printsFrameSlotAddr(stmt.value)) {
                rhs = "(" + std::string(wordIntType(arch)) +
                      ")(intptr_t)(" + rhs + ")";
            }
            // Pointer<->scalar copies need an explicit cast to keep the C
            // types consistent. Covers any expression whose printed form is
            // pointer-typed (Select of pointers, composite ptr arith), not
            // just bare register copies. Bin values with a scalar dst are
            // already handled by ptrArithIntDstRhs above; the reverse case
            // — a Bin printing integer (ptr+ptr) into a pointer dst — still
            // needs the cast. Imm values are handled by ptrObjAssignRhs.
            rhs = reconcilePtrScalarRhs(stmt.value, rhs, printer, types,
                                        stmt.dst, arch);
            rhs = fpBitcastAssignRhs(stmt.value, rhs, printer,
                                     typeName(types, stmt.dst, arch));
            if (!dagDecls.empty()) {
                // Dead-temp filtering: lane compression fires inside the
                // rhs print AFTER the hoisting analysis ran, and the
                // compressed helper call no longer references the hoisted
                // per-lane extraction nodes — their declarations would
                // print as dead stores (~350KB of pure litter in the large
                // static x64 corpus binary). Drop any temp not textually
                // referenced by the final rhs, transitively: a live outer
                // temp keeps the inner temps its own value references.
                // Declarations are inner-first and references only point
                // backward, so one reverse pass achieves the fixpoint.
                const auto references = [](const std::string& haystack,
                                           const std::string& needle) {
                    size_t pos = 0;
                    while ((pos = haystack.find(needle, pos)) !=
                           std::string::npos) {
                        const size_t end = pos + needle.size();
                        const bool lOk =
                            pos == 0 || (!isalnum(haystack[pos - 1]) &&
                                         haystack[pos - 1] != '_');
                        const bool rOk =
                            end >= haystack.size() ||
                            (!isalnum(haystack[end]) &&
                             haystack[end] != '_');
                        if (lOk && rOk) return true;
                        ++pos;
                    }
                    return false;
                };
                const auto declName = [](const std::string& d) {
                    // Declaration forms: `uint64_t dcmN = ...` and
                    // `unsigned __int128 dcmN = ...` — the name is the
                    // word immediately preceding the first " =".
                    const size_t eq = d.find(" =");
                    if (eq == std::string::npos) return std::string();
                    size_t start = eq;
                    while (start > 0 &&
                           (isalnum(d[start - 1]) || d[start - 1] == '_'))
                        --start;
                    if (start == eq) return std::string();
                    return d.substr(start, eq - start);
                };
                std::unordered_set<std::string> live;
                for (const auto& d : dagDecls) {
                    const std::string nm = declName(d);
                    if (!nm.empty() && references(rhs, nm)) live.insert(nm);
                }
                std::vector<std::string> liveDecls;
                for (auto it = dagDecls.rbegin(); it != dagDecls.rend();
                     ++it) {
                    const std::string nm = declName(*it);
                    if (nm.empty() || !live.count(nm)) continue;
                    liveDecls.push_back(*it);
                    for (const auto& d2 : dagDecls) {
                        const std::string nm2 = declName(d2);
                        if (!nm2.empty() && nm2 != nm && !live.count(nm2) &&
                            references(*it, nm2))
                            live.insert(nm2);
                    }
                }
                std::reverse(liveDecls.begin(), liveDecls.end());
                if (liveDecls.empty())
                    return nameOfReg(stmt.dst, names, arch) + " = " + rhs +
                           ";";
                std::string out = "{ ";
                for (const auto& d : liveDecls) out += d + " ";
                out += nameOfReg(stmt.dst, names, arch) + " = " + rhs +
                       "; }";
                return out;
            }
            return nameOfReg(stmt.dst, names, arch) + " = " + rhs + ";";
        }
        case StmtKind::Store: {
            // RV32A atomic RMW: a helper call performing the atomic
            // read-modify-write (or reservation op). The result register is
            // assigned by the sibling Assign the lifter emits next to this
            // statement, so the call's return value is intentionally unused.
            if (stmt.atomic) {
                const std::string saddr =
                    stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                        ? immText(stmt.addr->imm)
                        : printer.print(stmt.addr, 0);
                const char* cellType =
                    stmt.width == 8 ? "uint64_t" : "uint32_t";
                std::string call =
                    std::string(atomicHelperName(stmt.atomicOp, stmt.width)) +
                    "((" + cellType + " *)" +
                    (printer.printsPtrConvertible(stmt.addr) ? "("
                                                             : "(intptr_t)(") +
                    saddr + ")";
                if (stmt.atomicOp != AtomicOp::Lr)
                    call += ", " + printer.print(stmt.value, 0);
                return call + "); /* " + atomicOpName(stmt.atomicOp, stmt.width) + " */";
            }
            // Per-lane predicated store (x86-64 AVX-512 {k} stores and
            // scatter lanes): lane i writes only when bit i of `mask` is
            // set. There is no single C statement for this, so emit one
            // guarded lane store per element — lane i covers
            // maskElemBytes bytes at addr + i*maskElemBytes and takes
            // value bits [i*maskElemBytes*8, +maskElemBytes*8).
            if (stmt.mask) {
                const uint32_t eb =
                    stmt.maskElemBytes ? stmt.maskElemBytes : stmt.width;
                if (eb == 0 || stmt.width % eb != 0 ||
                    stmt.width / eb > 64 || eb > 8) {
                    return "/* masked store: unsupported lane geometry */ ;";
                }
                const uint64_t lanes = stmt.width / eb;
                const int ebits = static_cast<int>(eb) * 8;
                const std::string saddr =
                    stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                        ? immText(stmt.addr->imm)
                        : printer.print(stmt.addr, 0);
                const std::string mtxt = printer.print(stmt.mask, 0);
                std::string out;
                // Byte arithmetic inside the pointer cast: the intptr_t
                // hop is load-bearing for a pointer-typed base (the byte
                // count must not scale by the pointee) and for a wide
                // container base (truncation), but is a textual no-op
                // for scalar integer bases.
                const bool scalarBase =
                    printer.scalarIntText(stmt.addr, saddr);
                const std::string arithBase =
                    scalarBase ? "(" + saddr + ")" : "(intptr_t)(" + saddr + ")";
                for (uint64_t i = 0; i < lanes; ++i) {
                    if (i != 0) out += "\n";
                    out += "if (((" + mtxt + ") >> " + std::to_string(i) +
                           ") & 1) *(" + loadType(eb, false) + " *)" +
                           "(" + arithBase + " + " +
                           std::to_string(i * static_cast<uint64_t>(eb)) +
                           ") = ";
                    // A multi-lane value is wider than each destination
                    // element, so even lane 0 needs an explicit low slice:
                    // printing the whole wide concat can degrade to the
                    // unshifted opaque concat marker, which is not the same
                    // as truncating the value's low lane. A single-lane
                    // store is already exactly element-width.
                    ExprPtr lane =
                        lanes == 1
                            ? stmt.value
                            : Expr::makeExtract(
                                  stmt.value,
                                  static_cast<int>(i * static_cast<uint64_t>(ebits)),
                                  ebits);
                    out += printer.print(lane, 0) + ";";
                }
                return out;
            }
            const auto integerStoreRhs = [&] {
                const std::string rhs = printer.print(stmt.value, 0);
                // Raw memory stores are integer-typed. A string literal is a
                // pointer value in C but an address word in the machine model;
                // reinterpret it explicitly instead of forming an invalid
                // integer-from-pointer assignment.
                if (!rhs.empty() && rhs.front() == '"')
                    return "(" + loadType(stmt.width, true) +
                           ")(uintptr_t)(" + rhs + ")";
                return rhs;
            };
            // Exact 128-bit vector memory store. Keeping this as one helper
            // preserves the full bit-container value instead of truncating
            // the access to the widest scalar C integer type. The
            // (uintptr_t) address cast is load-bearing only for
            // pointer-typed operands — scalar integers convert implicitly.
            const std::string store128AddrT = printer.print(stmt.addr, 0);
            const std::string store128AddrCast =
                printer.scalarIntText(stmt.addr, store128AddrT)
                    ? std::string()
                    : std::string("(uintptr_t)");
            if (stmt.width == 16) {
                return "dc_store128(" + store128AddrCast + "(" +
                       store128AddrT +
                       "), " + printer.vectorWideText(stmt.value) + ");";
            }
            // Wide vector stores (256/512-bit AVX/RVV): decompose into exact
            // 128-bit chunk stores. Every persistent vector register is at
            // most 128 bits wide, so the wide value only ever exists as a
            // transient concat/bitwise forest the slice printer can navigate
            // per chunk; anything else keeps the honest placeholder rather
            // than truncating through a narrow integer type.
            if (stmt.width == 32 || stmt.width == 64) {
                const std::string addrT = printer.print(stmt.addr, 0);
                const unsigned chunks = stmt.width / 16;
                std::string out = "{ ";
                bool ok = true;
                for (unsigned c = 0; c < chunks && ok; ++c) {
                    const std::string slice = printer.printWideSlice(
                        stmt.value, c * 128, 128);
                    if (slice.empty()) {
                        ok = false;
                        break;
                    }
                    if (c) out += " ";
                    out += "dc_store128(" + store128AddrCast + "(" + addrT + ")";
                    if (c) out += " + " + std::to_string(c * 16);
                    out += ", " + slice + ");";
                }
                if (ok) return out + " }";
                return "/* wide store: value shape not sliceable */ ;";
            }
            // Zicsr CSR write: `csr_<name> = value;`
            if (stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                stmt.addr->unOp == UnOp::CsrAddr) {
                return csrLvalue(csrIndex(stmt.addr)) + " = " +
                       printer.print(stmt.value, 0) + ";";
            }
            // FP store (fsw/fsd): a recovered aggregate field at this
            // offset prints as the member; otherwise a raw
            // float/double dereference — FP stack slots are not promoted
            // to named locals.
            if (stmt.fpSize) {
                const std::string ft = stmt.fpSize == 4 ? "float" : "double";
                if (const std::string sf = printer.structFieldAccess(
                        stmt.addr, stmt.width, false, true, ft.c_str());
                    !sf.empty()) {
                    return sf + " = " + printer.print(stmt.value, 0) + ";";
                }
                const std::string faddr =
                    stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                        ? immText(stmt.addr->imm)
                        : printer.print(stmt.addr, 0);
                return printer.ptrDerefText(ft, stmt.addr, faddr) +
                       " = " + printer.print(stmt.value, 0) + ";";
            }
            // Bitfield read-modify-write store: prints as a bitfield member
            // assignment (`s->f_b3_5 = v & 7;`).
            if (const std::string bf = printer.bitfieldStoreText(stmt);
                !bf.empty())
                return bf;
            if (const std::string sf =
                    printer.structFieldAccess(stmt.addr, stmt.width, true, true);
                !sf.empty()) {
                std::string rhs = printer.print(stmt.value, 0);
                if (!rhs.empty() && rhs.front() == '"') {
                    const std::string ct = printer.structFieldCType(
                        stmt.addr, stmt.width, true, true);
                    if (!ct.empty() && !isPtrType(ct))
                        rhs = "(" + ct + ")(uintptr_t)(" + rhs + ")";
                }
                return sf + " = " + rhs + ";";
            }
            if (const std::string sn = printer.frameSlotName(stmt.addr, stmt.width);
                !sn.empty()) {
                const std::string rhs = printer.print(stmt.value, 0);
                // `p = p` is the parameter's spill into its DWARF home
                // slot — the store is implicit in the naming, drop it.
                if (rhs == sn) return "";
                return sn + " = " + (rhs.empty() || rhs.front() != '"' ? rhs : "(" + loadType(stmt.width, true) + ")(uintptr_t)(" + rhs + ")") + ";";
            }
            if (const std::string mn = printer.frameSlotMemberName(stmt.addr, stmt.width);
                !mn.empty()) {
                return mn + " = " + integerStoreRhs() + ";";
            }
            const bool ptrAddr = stmt.addr && stmt.addr->kind == Expr::Kind::Reg &&
                                 isPtrType(typeName(types, stmt.addr->reg, arch));
            if (ptrAddr &&
                stmt.width == static_cast<uint32_t>(
                                 ptrElemSize(typeName(types, stmt.addr->reg, arch)))) {
                return "*" + printer.print(stmt.addr, 0) + " = " + printer.print(stmt.value, 0) + ";";
            }
            if (!ptrAddr) {
                if (stmt.addr && stmt.addr->kind == Expr::Kind::Imm) {
                    const Addr a = static_cast<Addr>(stmt.addr->imm);
                    if (const ScalarObject* so = printer.scalarObject(a, stmt.width)) {
                        return so->name + " = " + integerStoreRhs() + ";";
                    }
                    if (const std::string oa = printer.objectAddrText(stmt.addr->imm); !oa.empty()) {
                        std::string ct = printer.objectAccessType(stmt.addr->imm, stmt.width);
                        if (ct.empty()) ct = loadType(stmt.width, true);
                        return "*(" + ct + " *)(" + oa + ") = " +
                               integerStoreRhs() + ";";
                    }
                }
                if (const std::string id = printer.indexedDeref(stmt.addr, stmt.width);
                    !id.empty()) {
                    return id + " = " + integerStoreRhs() + ";";
                }
                if (const std::string ba = printer.printByteAddr(stmt.addr); !ba.empty()) {
                    return "*(" + loadType(stmt.width, true) + " *)(" + ba + ") = " +
                           integerStoreRhs() + ";";
                }
            }
            const std::string saddr =
                stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                    ? immText(stmt.addr->imm)
                    : printer.print(stmt.addr, 0);
            // The intptr_t hop survives only where it is load-bearing
            // (wide-container operands) — see printsPtrConvertible.
            return printer.ptrDerefText(loadType(stmt.width, true), stmt.addr,
                                        saddr) +
                   " = " + integerStoreRhs() + ";";
        }
        case StmtKind::Call: {
            const std::string text =
                callText(elf, stmt.callee, stmt.argCount, stmt.fpArgCount,
                         types, calleeTypes, &stmt.args, structs, scalarObjs,
                         names, slots, arch);
            const CalleeTypes::Info* directInfo = nullptr;
            if (stmt.callee && stmt.callee->kind == Expr::Kind::Imm &&
                calleeTypes)
                directInfo = calleeTypes->info(
                    elf, static_cast<Addr>(stmt.callee->imm));
            // Machine integer result registers are typeless bits. When a
            // callee legitimately returns a pointer (for example _itoa_word),
            // the pseudo-C integer local needs the same explicit bit
            // reinterpretation used for pointer-valued scalar copies.
            std::string intResultText = text;
            if (types && directInfo && directInfo->ok &&
                isPtrType(directInfo->retType) &&
                !isPtrType(typeName(types, arch.conv.retReg, arch)))
                intResultText = "(" + std::string(wordIntType(arch)) +
                                ")(intptr_t)(" + text + ")";
            std::string out;
            bool shaped = true;
            if (!callReturnsValue(elf, calleeTypes, stmt.callee)) {
                out = text + ";";
            } else if (stmt.retResult) {
                out = "return " + intResultText + ";";
            } else {
                shaped = false;
                // A callee proven to return float/double leaves its result in
                // fa0, not a0 — emit the assignment to the FP register (or a
                // bare call when the result is dead).
                if (stmt.callee && stmt.callee->kind == Expr::Kind::Imm &&
                    calleeTypes) {
                    const CalleeTypes::Info* ci = directInfo;
                    if (ci->ok && ci->returnsValue &&
                        (ci->retType == "double" || ci->retType == "float")) {
                        out = stmt.fpResultUsed
                                  ? nameOfReg(arch.conv.fpRetReg, names, arch) + " = " + text + ";"
                                  : text + ";";
                        shaped = true;
                    }
                }
                if (!shaped) {
                    out = stmt.resultUsed
                              ? nameOfReg(arch.conv.retReg, names, arch) + " = " + intResultText + ";"
                              : text + ";";
                }
            }
            // Proven indirect-call target set (annotateIndirectCallTargets):
            // display the resolved candidates as a comment — the call itself
            // stays an opaque function-pointer invocation.
            if (!stmt.callTargets.empty()) {
                out += " /* targets: ";
                constexpr size_t kMaxShown = 8;
                const size_t shown =
                    std::min(stmt.callTargets.size(), kMaxShown);
                for (size_t i = 0; i < shown; ++i) {
                    if (i != 0) out += ", ";
                    out += functionNameAt(elf, stmt.callTargets[i]);
                }
                if (stmt.callTargets.size() > shown) {
                    out += ", +" +
                           std::to_string(stmt.callTargets.size() - shown) +
                           " more";
                }
                out += " */";
            }
            // Virtual-dispatch candidate (annotateVtableCalls): the
            // callee register is a vtable-slot load whose vptr resolved
            // to a discovered vtable address point. Proven hits print
            // under `vcall:`; writable-memory candidates print under
            // `vcall?:` — both stay visually distinct from the `targets:`
            // table proofs and from real symbols.
            if (!stmt.vcallTargets.empty()) {
                out += " /* ";
                bool anyProven = false;
                for (const VcallTarget& vt : stmt.vcallTargets)
                    anyProven = anyProven || vt.proven;
                out += anyProven ? "vcall: " : "vcall?: ";
                constexpr size_t kMaxVcallShown = 4;
                const size_t shown =
                    std::min(stmt.vcallTargets.size(), kMaxVcallShown);
                for (size_t i = 0; i < shown; ++i) {
                    if (i != 0) out += ", ";
                    const VcallTarget& vt = stmt.vcallTargets[i];
                    out += vt.name.empty() ? functionNameAt(elf, vt.target)
                                           : sanitizeName(vt.name);
                    if (!vt.proven) out += "?";
                }
                if (stmt.vcallTargets.size() > shown) {
                    out += ", +" +
                           std::to_string(stmt.vcallTargets.size() - shown) +
                           " more";
                }
                out += " */";
            }
            // Conditional call (`if (cond) call ...`): every `out` shape
            // above is a single statement ending in ';', so a bare
            // `if (cond) <stmt>;` guard is valid C for all of them —
            // `return f(...)`, `a0 = f(...)`, and bare `f(...)` alike.
            if (stmt.cond) {
                out = "if (" + printer.print(tidyCond(stmt.cond), 0) +
                      ") " + out;
            }
            return out;
        }
        case StmtKind::Syscall: {
            const char* text = nullptr;
            switch (stmt.syscallNum) {
                case 0: text = "ecall"; break;
                case 1: text = "ebreak"; break;
                case kScMret: text = "mret"; break;
                case kScSret: text = "sret"; break;
                case kScUret: text = "uret"; break;
                case kScWfi: text = "wfi"; break;
                case kScSfenceVma: text = "sfence.vma"; break;
                case kScFenceI: text = "fence.i"; break;
                case kScVector: text = "unsupported vector instruction"; break;
                case kScUnsupported: text = "unsupported instruction"; break;
                case kScX64Xsave: text = "xsave processor-state save (opaque)"; break;
                case kScX64Xsavec: text = "xsavec processor-state save (opaque)"; break;
                default:
                    text = a64OpaqueMarkerText(stmt.syscallNum);
                    if (!text) text = "ebreak";
                    break;
            }
            if (stmt.syscallNum == kScX64Syscall) {
                // Linux x86-64 syscall ABI: nr in rax, args in
                // rdi/rsi/rdx/r10/r8/r9. The result/clobber modeling
                // lives in the lifter's own assignments, so this is a
                // bare helper statement — the argument expressions keep
                // the dataflow demanded and readable. x64 gpr ids:
                // rax=1 rdx=3 rsi=7 rdi=8 r8=9 r9=10 r10=11.
                static const uint32_t kArgIds[] = {1, 8, 7, 3, 11, 9, 10};
                std::string args;
                for (uint32_t i = 0; i < 7; ++i) {
                    if (i) args += ", ";
                    // rax is always the number register. As on AArch64,
                    // slots beyond the proven arity are semantic don't-cares
                    // and print as zero rather than bogus live register uses.
                    const bool live = i == 0 || stmt.syscallArgCount < 0 ||
                                      static_cast<int>(i) <= stmt.syscallArgCount;
                    if (!live) {
                        args += "0";
                        continue;
                    }
                    const std::string operand =
                        nameOfReg(kArgIds[i], names, arch);
                    // Scalar-integer operands cast straight to the word
                    // type — the intptr_t hop is a textual no-op in the
                    // integer→integer conversion chain. Only pointer-typed
                    // operands need it for the pointer→integer half.
                    args += isPtrType(typeName(types, kArgIds[i], arch))
                                ? "(" + std::string(wordIntType(arch)) +
                                      ")(intptr_t)(" + operand + ")"
                                : "(" + std::string(wordIntType(arch)) +
                                      ")(" + operand + ")";
                }
                return "dc_x64_syscall(" + args + ");";
            }
            if (stmt.syscallNum == kScA64Syscall) {
                // Linux AArch64 syscall ABI: nr in x8, args x0..x5.
                // As with x64 the x0 result is modeled by the lifter's own
                // assignment; this helper is the kernel side-effect sink.
                static const uint32_t kArgIds[] = {9, 1, 2, 3, 4, 5, 6};
                std::string args;
                for (uint32_t i = 0; i < 7; ++i) {
                    if (i) args += ", ";
                    // x8 is always the number register. Slots beyond the
                    // proven syscall arity are architectural don't-cares:
                    // print zero rather than manufacturing live uses of
                    // unrelated caller-register garbage.
                    const bool live = i == 0 || stmt.syscallArgCount < 0 ||
                                      static_cast<int>(i) <= stmt.syscallArgCount;
                    if (!live) {
                        args += "0";
                        continue;
                    }
                    const std::string operand =
                        nameOfReg(kArgIds[i], names, arch);
                    // Same intptr_t-hop elision as x64: scalar operands
                    // cast directly; only pointer-typed operands need the
                    // hop for the pointer→integer conversion half.
                    args += isPtrType(typeName(types, kArgIds[i], arch))
                                ? "(" + std::string(wordIntType(arch)) +
                                      ")(intptr_t)(" + operand + ")"
                                : "(" + std::string(wordIntType(arch)) +
                                      ")(" + operand + ")";
                }
                return "dc_a64_syscall(" + args + ");";
            }
            if (stmt.syscallNum == kScRvEbreak) {
                // ebreak is a trap side effect; the trap-flagged terminator
                // prints the explicit __builtin_trap control-flow exit.
                return "/* ebreak */ ;";
            }
            if (stmt.syscallNum == kScRvEcall) {
                // Linux RISC-V syscall ABI: nr in a7, args a0..a5. The a0
                // result is modeled by the lifter's own opaque assignment;
                // this helper is only the kernel side-effect sink. a6 is
                // deliberately absent: it is a function-call ABI register,
                // not a Linux syscall input register.
                static const uint32_t kArgIds[] =
                    {rv::A7, rv::A0, rv::A1, rv::A2, rv::A3, rv::A4, rv::A5};
                std::string args;
                for (uint32_t i = 0; i < 7; ++i) {
                    if (i) args += ", ";
                    // a7 is always the number register. Slots beyond the
                    // proven arity are architectural don't-cares and print
                    // as zero rather than bogus live register uses.
                    const bool live = i == 0 || stmt.syscallArgCount < 0 ||
                                      static_cast<int>(i) <= stmt.syscallArgCount;
                    if (!live) {
                        args += "0";
                        continue;
                    }
                    const std::string operand =
                        nameOfReg(kArgIds[i], names, arch);
                    // Same intptr_t-hop elision as x64/a64: scalar
                    // operands cast directly; only pointer-typed operands
                    // need the hop for the pointer→integer conversion.
                    args += isPtrType(typeName(types, kArgIds[i], arch))
                                ? "(" + std::string(wordIntType(arch)) +
                                      ")(intptr_t)(" + operand + ")"
                                : "(" + std::string(wordIntType(arch)) +
                                      ")(" + operand + ")";
                }
                return "dc_ecall(" + args + ");";
            }
            return std::string("/* ") + text + " */ ;";
        }
    }
    return ";";
}


ArityMemoEntry knownArities(
    const ProgramView& elf, const ExprPtr& callee, int fbInt, int fbFp,
    ArityMemo& cache,
    CallArityCache& shared,
    const ArchInfo& arch) {
    if (!callee || callee->kind != Expr::Kind::Imm)
        return {{fbInt, fbFp}, false};
    const Addr addr = static_cast<Addr>(callee->imm);
    auto cached = cache.find(addr);
    if (cached != cache.end()) {
        // INT32_MIN marks an in-progress recursive query (cyclic call
        // graph): report the caller's fallback rather than recursing.
        // That fallback is valid for this scan, but entry-order dependent
        // and therefore ineligible for cross-scan reuse.
        if (cached->second.arity.first == INT32_MIN) {
            if (dc::perf::enabled()) dc::perf::arityInProgress.fetch_add(1, std::memory_order_relaxed);
            return {{fbInt, fbFp}, true};
        }
        if (dc::perf::enabled()) dc::perf::arityScanHits.fetch_add(1, std::memory_order_relaxed);
        return cached->second;
    }

    // A previously proven entry-order-independent arity is a pure fact
    // about the callee. Install it in this scan's memo so repeated uses
    // preserve the original scan-local reuse behavior.
    {
        std::lock_guard<std::mutex> lock(shared.mu);
        const auto it = shared.deterministicArities.find(addr);
        if (it != shared.deterministicArities.end()) {
            if (dc::perf::enabled()) dc::perf::arityDetHits.fetch_add(1, std::memory_order_relaxed);
            const ArityMemoEntry hit{it->second, false};
            cache.emplace(addr, hit);
            return hit;
        }
    }

    // Until the callee is proven analyzable, the result is the caller's
    // fallback and therefore context-dependent. A successful analysis can
    // clear the taint only when every direct callee it consumed was itself
    // context-independent. Indirect calls are not tainting: they have no
    // direct target whose cross-caller fallback could be memoized, so their
    // heuristic watermark is intrinsic to the fixed IR being analyzed.
    ArityMemoEntry result{{fbInt, fbFp}, true};
    cache[addr] = {{INT32_MIN, INT32_MIN}, true};
    if (const ElfSymbol* sym = elf.functionAt(addr)) {
        if (sym->value == addr) {
            std::shared_ptr<const Function> templ;
            {
                std::lock_guard<std::mutex> lock(shared.mu);
                const auto it = shared.calleeTemplates.find(addr);
                if (it != shared.calleeTemplates.end()) templ = it->second;
            }
            if (!templ) {
                if (auto built = buildFunction(elf, *sym)) {
                    templ = std::make_shared<const Function>(std::move(built.value));
                    std::lock_guard<std::mutex> lock(shared.mu);
                    // A parallel cold miss may have built the same pristine
                    // template; either copy is identical, so keep whichever
                    // was published first.
                    const auto [it, inserted] =
                        shared.calleeTemplates.emplace(addr, templ);
                    if (!inserted) templ = it->second;
                }
            }
            if (templ) {
                PERF_SCOPE(dc::perf::arityCalc);
                if (dc::perf::enabled()) dc::perf::arityComputes.fetch_add(1, std::memory_order_relaxed);
                Function fn = *templ;
                annotateSyscallArgCounts(fn, arch);
                annotateCallArgs(fn, arch);
                // Refine the callee's own call arities before reading its
                // signature: a pass-through callee never writes its argument
                // registers, so annotateCallArgs alone reports arity 0 and
                // analyzeSignature misses params that are only read as call
                // arguments (midustash -> ustash).
                const bool childContextDependent =
                    refineCallArgCounts(fn, elf, cache, shared, arch);
                int ia = 0, fa = 0;
                for (uint32_t r : analyzeSignature(fn, arch).params) {
                    if (arch.conv.isFpArgReg(r)) ++fa; else ++ia;
                }
                result = {{ia, fa}, childContextDependent};
                result.analyzed = true;
            }
        }
    }
    cache[addr] = result;
    if (!result.contextDependent) {
        std::lock_guard<std::mutex> lock(shared.mu);
        // Concurrent workers may publish the same deterministic fact;
        // either value is identical, so first publication wins.
        shared.deterministicArities.emplace(addr, result.arity);
    }
    return result;
}


bool refineCallArgCounts(Function& fn, const ProgramView& elf,
                         ArityMemo& cache,
                         CallArityCache& shared,
                         const ArchInfo& arch) {
    bool contextDependent = false;
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    for (auto& block : fn.blocks) {
        for (auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call) {
                const auto ar = knownArities(elf, stmt.callee, stmt.argCount,
                                             stmt.fpArgCount, cache, shared, arch);
                contextDependent = contextDependent || ar.contextDependent;
                stmt.argCount = ar.arity.first;
                stmt.fpArgCount = ar.arity.second;
                const size_t count = static_cast<size_t>(std::clamp(stmt.argCount, 0, 8));
                if (stmt.args.size() > count) stmt.args.resize(count);
            }
        }
        if ((block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump) &&
            !blockAt.count(block.term.target)) {
            const ExprPtr callee = Expr::makeImm(block.term.target);
            const auto ar = knownArities(elf, callee, block.term.argCount,
                                         block.term.fpArgCount, cache, shared, arch);
            contextDependent = contextDependent || ar.contextDependent;
            block.term.argCount = ar.arity.first;
            block.term.fpArgCount = ar.arity.second;
        }
    }
    return contextDependent;
}

void precomputeProgramArities(const std::vector<Addr>& addrs,
                              const ProgramView& elf,
                              CallArityCache& shared,
                              const ArchInfo& arch) {
    ArityMemo memo;
    {
        // In-progress guard semantics match a recursive scan exactly: the
        // memo is shared across the whole pass, so each callee is analyzed
        // at most once and cyclic edges resolve through the same fallback
        // discipline a single scan would use. Address order makes the pass
        // (and therefore every published value) deterministic.
        std::vector<Addr> sorted = addrs;
        std::sort(sorted.begin(), sorted.end());
        for (Addr a : sorted) {
            if (memo.count(a)) continue;
            const ExprPtr callee = Expr::makeImm(static_cast<int64_t>(a));
            knownArities(elf, callee, 0, 0, memo, shared, arch);
        }
    }
    size_t analyzedCount = 0;
    {
        std::lock_guard<std::mutex> lock(shared.mu);
        for (const auto& [addr, entry] : memo) {
            if (!entry.analyzed) continue;
            ++analyzedCount;
            // Concurrent workers may publish the same deterministic fact;
            // either value is identical, so first publication wins.
            shared.deterministicArities.emplace(addr, entry.arity);
        }
    }
    if (dc::perf::enabled())
        std::fprintf(stderr,
                     "perf: arityPrecompute memo=%zu analyzed=%zu detTotal=%zu\n",
                     memo.size(), analyzedCount,
                     [&] {
                         std::lock_guard<std::mutex> lock(shared.mu);
                         return shared.deterministicArities.size();
                     }());
}


// `(a < b) != 0` is just `a < b`; `(a < b) == 0` is its negation. The lifter
// and propagation produce these forms around branch conditions constantly.
ExprPtr tidyCond(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Bin && (e->binOp == BinOp::Eq || e->binOp == BinOp::Ne) &&
        e->rhs && e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 &&
        e->lhs && e->lhs->kind == Expr::Kind::Bin && isComparison(e->lhs->binOp)) {
        return e->binOp == BinOp::Eq ? negateCond(e->lhs) : e->lhs;
    }
    // In condition position `x != 0` is just `x` and `x == 0` is `!x` —
    // every emitted operand is a 32-bit scalar, so truthiness matches.
    // Opaque is excluded: its `0 /* unknown */` text is clearer under `!= 0`.
    if (e && e->kind == Expr::Kind::Bin && (e->binOp == BinOp::Eq || e->binOp == BinOp::Ne) &&
        e->rhs && e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 &&
        e->lhs && e->lhs->kind != Expr::Kind::Imm && e->lhs->kind != Expr::Kind::Opaque) {
        return e->binOp == BinOp::Ne ? e->lhs : Expr::makeUn(UnOp::LogNot, e->lhs);
    }
    return e;
}


ExprPtr negateCond(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Bin && isComparison(e->binOp)) {
        BinOp inv = e->binOp;
        switch (e->binOp) {
            case BinOp::Eq: inv = BinOp::Ne; break;
            case BinOp::Ne: inv = BinOp::Eq; break;
            case BinOp::Lt: inv = BinOp::Ge; break;
            case BinOp::Ge: inv = BinOp::Lt; break;
            case BinOp::Gt: inv = BinOp::Le; break;
            case BinOp::Le: inv = BinOp::Gt; break;
            case BinOp::LtU: inv = BinOp::GeU; break;
            case BinOp::GeU: inv = BinOp::LtU; break;
            case BinOp::GtU: inv = BinOp::LeU; break;
            case BinOp::LeU: inv = BinOp::GtU; break;
            default: break;
        }
        return Expr::makeBin(inv, e->lhs, e->rhs);
    }
    return Expr::makeUn(UnOp::LogNot, e);
}

}  // namespace detail

using namespace detail;

std::string formatExpr(const ExprPtr& expr, const ArchInfo& arch) {
    ExprPrinter printer(nullptr, nullptr, nullptr, nullptr, nullptr,
                        nullptr, arch);
    return printer.print(expr, 0);
}

std::string formatStmt(const Stmt& stmt, const ArchInfo& arch) {
    ExprPrinter printer(nullptr, nullptr, nullptr, nullptr, nullptr,
                        nullptr, arch);
    switch (stmt.kind) {
        case StmtKind::Assign:
            return regName(stmt.dst, arch) + " = " + printer.print(stmt.value, 0);
        case StmtKind::Store:
            if (stmt.atomic) {
                return std::string(atomicOpName(stmt.atomicOp)) + " " +
                       printer.print(stmt.addr, 0) +
                       (stmt.atomicOp == AtomicOp::Lr
                            ? ""
                            : ", " + printer.print(stmt.value, 0));
            }
            if (stmt.mask) {
                return "masked_store(" + printer.print(stmt.mask, 0) + ", " +
                       std::to_string(stmt.maskElemBytes) + "B, " +
                       printer.print(stmt.addr, 0) + ", " +
                       printer.print(stmt.value, 0) + ")";
            }
            if (stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
                stmt.addr->unOp == UnOp::CsrAddr) {
                return csrLvalue(csrIndex(stmt.addr)) + " = " +
                       printer.print(stmt.value, 0) + ";";
            }
            return "*(" +
                   std::string(stmt.fpSize == 8
                                   ? "double"
                                   : stmt.fpSize == 4
                                         ? "float"
                                         : stmt.width == 8 ? "int64_t" : "int32_t") +
                   " *)(intptr_t)(" + printer.print(stmt.addr, 0) +
                   ") = " + printer.print(stmt.value, 0);
        case StmtKind::Call: {
            std::string out = stmt.cond
                                  ? "if (" + printer.print(stmt.cond, 0) + ") "
                                  : "";
            out += "call " + printer.print(stmt.callee, 0) + "(";
            for (size_t i = 0; i < stmt.args.size(); ++i) {
                if (i != 0) out += ", ";
                out += printer.print(stmt.args[i], 0);
            }
            const int fcount = stmt.fpArgCount >= 0
                ? std::min(stmt.fpArgCount, 8) : 0;
            for (int i = 0; i < fcount; ++i) {
                if (!stmt.args.empty() || i != 0) out += ", ";
                out += regName(arch.conv.fpArgRegAt(i), arch);
            }
            return out + ")";
        }
        case StmtKind::Syscall: {
            switch (stmt.syscallNum) {
                case 0: return "ecall";
                case 1: return "ebreak";
                case kScMret: return "mret";
                case kScSret: return "sret";
                case kScUret: return "uret";
                case kScWfi: return "wfi";
                case kScSfenceVma: return "sfence.vma";
                case kScFenceI: return "fence.i";
                case kScVector: return "unsupported vector instruction";
                case kScUnsupported: return "unsupported instruction";
                case kScX64Xsave: return "xsave processor-state save (opaque)";
                case kScX64Xsavec: return "xsavec processor-state save (opaque)";
                case kScX64Syscall: return "x64_syscall";
                case kScA64Syscall: return "a64_syscall";
                default:
                    if (const char* opaque = a64OpaqueMarkerText(stmt.syscallNum))
                        return opaque;
                    return "ebreak";
            }
        }
    }
    return "?";
}

}  // namespace dc
