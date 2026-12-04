#include "emit_internal.hpp"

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
std::string returnStmt(const Terminator& term, bool returnsValue,
                       const TypeMap* types, const ProgramView* elf,
                       const StructMap* structs,
                       const ScalarObjectMap* scalarObjs,
                       const RegNames* names,
                       const FrameSlots* slots,
                       bool fpReturn, const ArchInfo& arch) {
    if (!returnsValue) return "return;";
    if (term.retVal) {
        std::string text =
            ExprPrinter(types, elf, structs, scalarObjs, names, slots, arch)
                .print(term.retVal, 0);
        // A discovered string object prints `(intptr_t)(str_X)`; its return
        // type is `uint8_t *`, so spell the cast pointer-typed (no-op for
        // literal/`"..."` text and non-string objects).
        if (elf && term.retVal->kind == Expr::Kind::Imm) {
            const int64_t a = term.retVal->imm;
            if (a >= 0 && elf->stringAt(static_cast<Addr>(a)))
                text = ptrObjRhs(text, "uint8_t *");
        }
        return "return " + text + ";";
    }
    // FP returns read fa0; integer returns read a0.
    return "return " +
           nameOfReg(fpReturn ? arch.conv.fpRetReg : arch.conv.retReg,
                    names, arch) + ";";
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
    return !block.stmts.empty() && block.stmts.back().retResult &&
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
                          nameOfReg(arch.conv.intArgRegAt(i), names, arch);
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


std::string functionNameAt(const ProgramView& elf, Addr addr) {
    if (const ElfSymbol* sym = elf.functionAt(addr)) return sanitizeName(sym->name);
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
    ExprPrinter printer(types, &elf, structs, scalarObjs, names, slots, arch);
    if (callee && callee->kind == Expr::Kind::Imm) {
        const Addr addr = static_cast<Addr>(callee->imm);
        // A direct call/jump to a recognized PLT stub prints the undefined
        // symbol's name; the file-scope extern decl covers the prototype.
        if (const ElfExternal* pe = elf.pltExternAt(addr)) {
            name = sanitizeName(pe->name);
        } else {
            name = functionNameAt(elf, addr);
            if (calleeTypes) paramTypes = calleeTypes->get(elf, addr);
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
        name = "((" + std::string(wordIntType(arch)) + " (*)(" + params +
               "))(intptr_t)(" + printer.print(callee, 0) + "))";
    }
    const int count = std::clamp(argCount, 0, 8);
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
            if (argIsPtr)
                arg = "(" + (*paramTypes)[i] + ")(intptr_t)(" + arg + ")";
        }
        out += arg;
    }
    // FP arguments: implicit fa0..fa{fpArgCount-1} register reads appended
    // after the integer sequence (the ABI allocates the two classes
    // independently). They print as the declared register names — there are
    // no expression slots for them.
    const int fcount = std::clamp(fpArgCount, 0, 8);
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
                        bool fpReturn, const ArchInfo& arch) {
    const ExprPtr callee = Expr::makeImm(target);
    const std::string call =
        callText(elf, callee, argCount, fpArgCount, types, calleeTypes, args,
                 structs, scalarObjs, names, slots, arch);
    if (callReturnsValue(elf, calleeTypes, callee)) return "return " + call + ";";
    return call + "; return " +
           nameOfReg(fpReturn ? arch.conv.fpRetReg : arch.conv.retReg,
                    names, arch) + ";";
}


// Same for a conditional edge: yields the statement following `if (c) ` —
// `return f(...);` or a braced `{ f(...); return a0; }` for void callees.
std::string condCallText(const ProgramView& elf, CalleeTypes* calleeTypes,
                         Addr target, int argCount, int fpArgCount,
                         const TypeMap* types,
                         const StructMap* structs,
                         const ScalarObjectMap* scalarObjs,
                         const RegNames* names, const FrameSlots* slots,
                         bool fpReturn, const ArchInfo& arch) {
    const ExprPtr callee = Expr::makeImm(target);
    const std::string call =
        callText(elf, callee, argCount, fpArgCount, types, calleeTypes,
                 nullptr, structs, scalarObjs, names, slots, arch);
    if (callReturnsValue(elf, calleeTypes, callee)) return "return " + call + ";";
    return "{ " + call + "; return " +
           nameOfReg(fpReturn ? arch.conv.fpRetReg : arch.conv.retReg,
                    names, arch) + "; }";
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
        rhs.front() != '"')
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


// RV32A atomic operation names: architectural mnemonic for comments and
// the emitted dc_* helper name. Pseudocode only — the helpers implement
// the single-hart reservation model documented in emitProgram.
const char* atomicOpName(AtomicOp op) {
    switch (op) {
        case AtomicOp::Lr: return "lr.w";
        case AtomicOp::Sc: return "sc.w";
        case AtomicOp::Swap: return "amoswap.w";
        case AtomicOp::Add: return "amoadd.w";
        case AtomicOp::Xor: return "amoxor.w";
        case AtomicOp::And: return "amoand.w";
        case AtomicOp::Or: return "amoor.w";
        case AtomicOp::Min: return "amomin.w";
        case AtomicOp::Max: return "amomax.w";
        case AtomicOp::MinU: return "amominu.w";
        case AtomicOp::MaxU: return "amomaxu.w";
    }
    return "amo";
}

const char* atomicHelperName(AtomicOp op) {
    switch (op) {
        case AtomicOp::Lr: return "dc_lr_w";
        case AtomicOp::Sc: return "dc_sc_w";
        case AtomicOp::Swap: return "dc_amo_swapw";
        case AtomicOp::Add: return "dc_amo_addw";
        case AtomicOp::Xor: return "dc_amo_xorw";
        case AtomicOp::And: return "dc_amo_andw";
        case AtomicOp::Or: return "dc_amo_orw";
        case AtomicOp::Min: return "dc_amo_minw";
        case AtomicOp::Max: return "dc_amo_maxw";
        case AtomicOp::MinU: return "dc_amo_minuw";
        case AtomicOp::MaxU: return "dc_amo_maxuw";
    }
    return "dc_amo";
}

std::string stmtText(const Stmt& stmt, const ProgramView& elf, const TypeMap* types,
                     CalleeTypes* calleeTypes, const StructMap* structs,
                     const ScalarObjectMap* scalarObjs,
                     const RegNames* names,
                     const FrameSlots* slots, const ArchInfo& arch) {
    ExprPrinter printer(types, &elf, structs, scalarObjs, names, slots, arch);
    switch (stmt.kind) {
        case StmtKind::Assign: {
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
                if (isPtrType(typeName(types, stmt.dst, arch)) &&
                    !printer.exprPrintsInt(stmt.value->rhs)) {
                    rhsText = stmt.value->rhs->kind == Expr::Kind::Reg
                                  ? "(intptr_t)" + rhsText
                                  : "(intptr_t)(" + rhsText + ")";
                } else if (!isPtrType(typeName(types, stmt.dst, arch)) &&
                           !printer.exprPrintsInt(stmt.value->rhs)) {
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
            std::string rhs = printer.print(stmt.value, 0);
            rhs = ptrObjAssignRhs(stmt.value, rhs, types, stmt.dst, arch);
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
            if (stmt.value && stmt.value->kind != Expr::Kind::Imm) {
                const bool srcPtr = printer.exprPrintsPtr(stmt.value);
                const bool dstPtr = isPtrType(typeName(types, stmt.dst, arch));
                const bool isBin = stmt.value->kind == Expr::Kind::Bin;
                if (srcPtr != dstPtr && (!isBin || dstPtr)) {
                    rhs = (srcPtr ? "(" + std::string(wordIntType(arch)) +
                                        ")(intptr_t)("
                                  : "(" + typeName(types, stmt.dst, arch) + ")(intptr_t)(") +
                          rhs + ")";
                }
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
                std::string call = std::string(atomicHelperName(stmt.atomicOp)) +
                    "((uint32_t *)(intptr_t)(" + saddr + ")";
                if (stmt.atomicOp != AtomicOp::Lr)
                    call += ", " + printer.print(stmt.value, 0);
                return call + "); /* " + atomicOpName(stmt.atomicOp) + " */";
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
                for (uint64_t i = 0; i < lanes; ++i) {
                    if (i != 0) out += "\n";
                    out += "if (((" + mtxt + ") >> " + std::to_string(i) +
                           ") & 1) *(" + loadType(eb, false) + " *)" +
                           "((intptr_t)(" + saddr + ") + " +
                           std::to_string(i * static_cast<uint64_t>(eb)) +
                           ") = ";
                    ExprPtr lane =
                        (ebits >= 64 || lanes == 1)
                            ? stmt.value
                            : Expr::makeExtract(
                                  stmt.value,
                                  static_cast<int>(i * static_cast<uint64_t>(ebits)),
                                  ebits);
                    out += printer.print(lane, 0) + ";";
                }
                return out;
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
                return "*(" + ft + " *)(intptr_t)(" + printer.print(stmt.addr, 0) +
                       ") = " + printer.print(stmt.value, 0) + ";";
            }
            // Bitfield read-modify-write store: prints as a bitfield member
            // assignment (`s->f_b3_5 = v & 7;`).
            if (const std::string bf = printer.bitfieldStoreText(stmt);
                !bf.empty())
                return bf;
            if (const std::string sf =
                    printer.structFieldAccess(stmt.addr, stmt.width, true, true);
                !sf.empty()) {
                return sf + " = " + printer.print(stmt.value, 0) + ";";
            }
            if (const std::string sn = printer.frameSlotName(stmt.addr, stmt.width);
                !sn.empty()) {
                const std::string rhs = printer.print(stmt.value, 0);
                // `p = p` is the parameter's spill into its DWARF home
                // slot — the store is implicit in the naming, drop it.
                if (rhs == sn) return "";
                return sn + " = " + rhs + ";";
            }
            if (const std::string mn = printer.frameSlotMemberName(stmt.addr, stmt.width);
                !mn.empty()) {
                return mn + " = " + printer.print(stmt.value, 0) + ";";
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
                        return so->name + " = " + printer.print(stmt.value, 0) + ";";
                    }
                    if (const std::string oa = printer.objectAddrText(stmt.addr->imm); !oa.empty()) {
                        std::string ct = printer.objectAccessType(stmt.addr->imm, stmt.width);
                        if (ct.empty()) ct = loadType(stmt.width, true);
                        return "*(" + ct + " *)(" + oa + ") = " +
                               printer.print(stmt.value, 0) + ";";
                    }
                }
                if (const std::string id = printer.indexedDeref(stmt.addr, stmt.width);
                    !id.empty()) {
                    return id + " = " + printer.print(stmt.value, 0) + ";";
                }
                if (const std::string ba = printer.printByteAddr(stmt.addr); !ba.empty()) {
                    return "*(" + loadType(stmt.width, true) + " *)(" + ba + ") = " +
                           printer.print(stmt.value, 0) + ";";
                }
            }
            const std::string saddr =
                stmt.addr && stmt.addr->kind == Expr::Kind::Imm
                    ? immText(stmt.addr->imm)
                    : printer.print(stmt.addr, 0);
            return "*(" + loadType(stmt.width, true) + " *)" +
                   (ptrAddr ? "(" : "(intptr_t)(") + saddr + ") = " +
                   printer.print(stmt.value, 0) + ";";
        }
        case StmtKind::Call: {
            const std::string text =
                callText(elf, stmt.callee, stmt.argCount, stmt.fpArgCount,
                         types, calleeTypes, &stmt.args, structs, scalarObjs,
                         names, slots, arch);
            std::string out;
            bool shaped = true;
            if (!callReturnsValue(elf, calleeTypes, stmt.callee)) {
                out = text + ";";
            } else if (stmt.retResult) {
                out = "return " + text + ";";
            } else {
                shaped = false;
                // A callee proven to return float/double leaves its result in
                // fa0, not a0 — emit the assignment to the FP register (or a
                // bare call when the result is dead).
                if (stmt.callee && stmt.callee->kind == Expr::Kind::Imm &&
                    calleeTypes) {
                    const CalleeTypes::Info* ci = calleeTypes->info(
                        elf, static_cast<Addr>(stmt.callee->imm));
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
                              ? nameOfReg(arch.conv.retReg, names, arch) + " = " + text + ";"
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
                default: text = "ebreak"; break;
            }
            if (stmt.syscallNum <= 1) {
                // The IR models the full integer ABI: a0-a7 are read as
                // arguments and a0 is defined as the result. Emit an
                // explicit helper call so the result assignment is not
                // silently dropped (a bare `/* ecall */;` left a0 stale).
                // ABI registers may be pointer-typed — route every argument
                // and the a0 result through intptr_t so the word-int helper
                // boundary stays valid C.
                std::string args;
                for (uint32_t i = 0; i < 8; ++i) {
                    if (i) args += ", ";
                    args += "(" + std::string(wordIntType(arch)) +
                            ")(intptr_t)(" +
                            nameOfReg(arch.conv.intArgRegAt(i), names, arch) + ")";
                }
                std::string rhs = std::string(stmt.syscallNum == 0
                                                  ? "dc_ecall("
                                                  : "dc_ebreak(") +
                                     args + ")";
                if (types) {
                    const std::string dt = typeName(types, arch.conv.retReg, arch);
                    if (isPtrType(dt))
                        rhs = "(" + dt + ")(intptr_t)(" + rhs + ")";
                }
                return nameOfReg(arch.conv.retReg, names, arch) + " = " + rhs +
                       "; /* " + text + " */";
            }
            return std::string("/* ") + text + " */ ;";
        }
    }
    return ";";
}


std::pair<int, int> knownArities(
    const ProgramView& elf, const ExprPtr& callee, int fbInt, int fbFp,
    std::unordered_map<Addr, std::pair<int, int>>& cache,
    const ArchInfo& arch) {
    if (!callee || callee->kind != Expr::Kind::Imm) return {fbInt, fbFp};
    const Addr addr = static_cast<Addr>(callee->imm);
    auto cached = cache.find(addr);
    if (cached != cache.end()) {
        // INT32_MIN marks an in-progress recursive query (cyclic call
        // graph): report the caller's fallback rather than recursing.
        return cached->second.first == INT32_MIN ? std::pair<int, int>{fbInt, fbFp}
                                                 : cached->second;
    }

    std::pair<int, int> arity{fbInt, fbFp};
    cache[addr] = {INT32_MIN, INT32_MIN};
    if (const ElfSymbol* sym = elf.functionAt(addr)) {
        if (sym->value == addr) {
            if (auto fn = buildFunction(elf, *sym)) {
                annotateCallArgs(*fn);
                // Refine the callee's own call arities before reading its
                // signature: a pass-through callee never writes its argument
                // registers, so annotateCallArgs alone reports arity 0 and
                // analyzeSignature misses params that are only read as call
                // arguments (midustash -> ustash).
                refineCallArgCounts(*fn, elf, cache, arch);
                int ia = 0, fa = 0;
                for (uint32_t r : analyzeSignature(*fn).params) {
                    if (arch.conv.isFpArgReg(r)) ++fa; else ++ia;
                }
                arity = {ia, fa};
            }
        }
    }
    cache[addr] = arity;
    return arity;
}


void refineCallArgCounts(Function& fn, const ProgramView& elf,
                         std::unordered_map<Addr, std::pair<int, int>>& cache,
                         const ArchInfo& arch) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    for (auto& block : fn.blocks) {
        for (auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Call) {
                const auto ar = knownArities(elf, stmt.callee, stmt.argCount,
                                             stmt.fpArgCount, cache, arch);
                stmt.argCount = ar.first;
                stmt.fpArgCount = ar.second;
                const size_t count = static_cast<size_t>(std::clamp(stmt.argCount, 0, 8));
                if (stmt.args.size() > count) stmt.args.resize(count);
            }
        }
        if ((block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump) &&
            !blockAt.count(block.term.target)) {
            const ExprPtr callee = Expr::makeImm(block.term.target);
            const auto ar = knownArities(elf, callee, block.term.argCount,
                                         block.term.fpArgCount, cache, arch);
            block.term.argCount = ar.first;
            block.term.fpArgCount = ar.second;
        }
    }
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
                default: return "ebreak";
            }
        }
    }
    return "?";
}

}  // namespace dc
