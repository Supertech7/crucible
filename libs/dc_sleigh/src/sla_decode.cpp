// dc_sleigh — compiled .sla spec decoder. See include/dc/sla_decode.hpp
// for the format contract and the honest-boundary list. This file ports
// Ghidra's SleighLanguage/SymbolTable decode path (symbol/*, template/*,
// pattern/*, expression/*, Constructor, DecisionNode, PcodeEmit) onto
// the SlaFile tree from dc/sla.hpp.
//
// References (Ghidra master):
//   Framework/SoftwareModeling/.../sleigh/SleighLanguage.java  (decode)
//   .../sleigh/symbol/SymbolTable.java + Symbol.java + *.java (per-kind)
//   .../sleigh/template/{OpTpl,VarnodeTpl,ConstTpl,HandleTpl,
//                        ConstructTpl}.java
//   .../sleigh/pattern/{DisjointPattern,InstructionPattern,
//                       ContextPattern,CombinePattern,PatternBlock}.java
//   .../sleigh/DecisionNode.java, Constructor.java, ParserWalker.java,
//        SleighParserContext.java, SleighInstructionPrototype.java
//   .../sleigh/expression/*.java
//   .../sleigh/{PcodeEmit,PcodeEmitObjects,PcodeEmitPacked}.java
//   Framework/SoftwareModeling/.../pcode/{PcodeOp,Decoder,PackedDecode,
//        SlaFormat}.java

#include "dc/sla_decode.hpp"

#include "dc/ir.hpp"
#include "dc/sleigh.hpp"   // kSleighUnsupportedSyscall

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <unordered_map>
#include <utility>

namespace dc::sleigh {
namespace {

// ---------------------------------------------------------------------------
// Packed element/attribute ids (slaformat.cc — same tables as sla.cpp)
// ---------------------------------------------------------------------------

constexpr uint32_t E_CONST_REAL = 1, E_VARNODE_TPL = 2,
                   E_CONST_SPACEID = 3, E_CONST_HANDLE = 4,
                   E_OP_TPL = 5, E_MASK_WORD = 6, E_PAT_BLOCK = 7,
                   E_PRINT = 8, E_PAIR = 9, E_CONTEXT_PAT = 10,
                   E_NULL = 11, E_OPERAND_EXP = 12, E_OPERAND_SYM = 13,
                   E_OPERAND_SYM_HEAD = 14, E_OPER = 15, E_DECISION = 16,
                   E_OPPRINT = 17, E_INSTRUCT_PAT = 18,
                   E_COMBINE_PAT = 19, E_CONSTRUCTOR = 20,
                   E_CONSTRUCT_TPL = 21, E_SCOPE = 22, E_VARNODE_SYM = 23,
                   E_VARNODE_SYM_HEAD = 24, E_USEROP = 25,
                   E_USEROP_HEAD = 26, E_TOKENFIELD = 27, E_VAR = 28,
                   E_CONTEXTFIELD = 29, E_HANDLE_TPL = 30,
                   E_CONST_RELATIVE = 31, E_CONTEXT_OP = 32,
                   E_VALUE_SYM = 39, E_VALUE_SYM_HEAD = 40,
                   E_CONTEXT_SYM = 41, E_CONTEXT_SYM_HEAD = 42,
                   E_END_SYM = 43, E_END_SYM_HEAD = 44,
                   E_AND_EXP = 47, E_DIV_EXP = 48, E_LSHIFT_EXP = 49,
                   E_MINUS_EXP = 50, E_MULT_EXP = 51, E_NOT_EXP = 52,
                   E_OR_EXP = 53, E_PLUS_EXP = 54, E_RSHIFT_EXP = 55,
                   E_SUB_EXP = 56, E_XOR_EXP = 57, E_INTB = 58,
                   E_END_EXP = 59, E_NEXT2_EXP = 60, E_START_EXP = 61,
                   E_EPSILON_SYM = 62, E_EPSILON_SYM_HEAD = 63,
                   E_NAME_SYM = 64, E_NAME_SYM_HEAD = 65, E_NAMETAB = 66,
                   E_NEXT2_SYM = 67, E_NEXT2_SYM_HEAD = 68,
                   E_START_SYM = 69, E_START_SYM_HEAD = 70,
                   E_SUBTABLE_SYM = 71, E_SUBTABLE_SYM_HEAD = 72,
                   E_VALUEMAP_SYM = 73, E_VALUEMAP_SYM_HEAD = 74,
                   E_VALUETAB = 75, E_VARLIST_SYM = 76,
                   E_VARLIST_SYM_HEAD = 77, E_OR_PAT = 78,
                   E_COMMIT = 79, E_CONST_START = 80, E_CONST_NEXT = 81,
                   E_CONST_NEXT2 = 82, E_CONST_CURSPACE = 83,
                   E_CONST_CURSPACE_SIZE = 84, E_CONST_FLOWREF = 85,
                   E_CONST_FLOWREF_SIZE = 86, E_CONST_FLOWDEST = 87,
                   E_CONST_FLOWDEST_SIZE = 88;

constexpr uint32_t A_VAL = 2, A_ID = 3, A_SPACE = 4, A_S = 5, A_OFF = 6,
                   A_CODE = 7, A_MASK = 8, A_INDEX = 9, A_NONZERO = 10,
                   A_PIECE = 11, A_NAME = 12, A_SCOPE = 13, A_STARTBIT = 14,
                   A_SIZE = 15, A_TABLE = 16, A_CT = 17, A_MINLEN = 18,
                   A_BASE = 19, A_NUMBER = 20, A_CONTEXT = 21, A_PARENT = 22,
                   A_SUBSYM = 23, A_LINE = 24, A_SOURCE = 25, A_LENGTH = 26,
                   A_FIRST = 27, A_PLUS = 28, A_SHIFT = 29, A_ENDBIT = 30,
                   A_SIGNBIT = 31, A_ENDBYTE = 32, A_STARTBYTE = 33,
                   A_BIGENDIAN = 35, A_SCOPESIZE = 45, A_SYMBOLSIZE = 46,
                   A_VARNODE = 47, A_LOW = 48, A_HIGH = 49, A_FLOW = 50,
                   A_I = 52, A_NUMCT = 53, A_SECTION = 54, A_LABELS = 55;

// ---------------------------------------------------------------------------
// Attribute readers (PackedDecode read* semantics over SlaAttr)
// ---------------------------------------------------------------------------

const SlaAttr* attrOf(const SlaElement& el, uint32_t id) { return el.attr(id); }

int64_t attrSint(const SlaElement& el, uint32_t id, int64_t dflt = 0) {
    const SlaAttr* a = attrOf(el, id);
    if (!a) return dflt;
    switch (a->type) {
        case SlaAttrType::SIntPositive:
        case SlaAttrType::SIntNegative: return a->sintValue;
        case SlaAttrType::UInt:
        case SlaAttrType::AddressSpace: return (int64_t)a->uintValue;
        case SlaAttrType::Bool: return a->boolValue ? 1 : 0;
        default: return dflt;
    }
}
uint64_t attrUint(const SlaElement& el, uint32_t id, uint64_t dflt = 0) {
    const SlaAttr* a = attrOf(el, id);
    if (!a) return dflt;
    switch (a->type) {
        case SlaAttrType::UInt:
        case SlaAttrType::AddressSpace: return a->uintValue;
        case SlaAttrType::SIntPositive:
        case SlaAttrType::SIntNegative: return (uint64_t)a->sintValue;
        case SlaAttrType::Bool: return a->boolValue ? 1 : 0;
        default: return dflt;
    }
}
bool attrBool(const SlaElement& el, uint32_t id, bool dflt = false) {
    const SlaAttr* a = attrOf(el, id);
    if (!a) return dflt;
    if (a->type == SlaAttrType::Bool) return a->boolValue;
    return attrSint(el, id, dflt ? 1 : 0) != 0;
}
// readSpace/readUnsignedInteger on TYPECODE_ADDRESSSPACE: the payload
// is the space UNIQUE number (PackedDecode.buildAddrSpaceArray indexes
// AddressSpaces by getUnique(); const space is always unique 0).
// TYPECODE_SPECIALSPACE (PackedDecode.SPECIALSPACE_*): Ghidra maps
// 0->stack space, 1->join (AddressSpace.VARIABLE_SPACE), 4->null space
// ("as if no space attribute"), and REJECTS 2/3 (fspec/iop) with a
// DecoderException. We cannot reject mid-attribute, so each special
// code gets a distinct synthetic unique number (documented, never
// collides with real space uniques which are >= 0): previously every
// special space collapsed to -1 and distinct spaces aliased.
constexpr int64_t kSlaSpaceStackUnique = -1000;
constexpr int64_t kSlaSpaceJoinUnique = -1001;
constexpr int64_t kSlaSpaceFspecUnique = -1002;
constexpr int64_t kSlaSpaceIopUnique = -1003;
int64_t attrSpace(const SlaElement& el, uint32_t id, int64_t dflt = -1) {
    const SlaAttr* a = attrOf(el, id);
    if (!a) return dflt;
    if (a->type == SlaAttrType::AddressSpace) return (int64_t)a->uintValue;
    if (a->type == SlaAttrType::SpecialSpace) {
        switch (a->specialSpace) {
            case kSlaSpecialStack: return kSlaSpaceStackUnique;
            case kSlaSpecialJoin: return kSlaSpaceJoinUnique;
            case kSlaSpecialFspec: return kSlaSpaceFspecUnique;
            case kSlaSpecialIop: return kSlaSpaceIopUnique;
            default: return -1;   // spacebase -> NO_ADDRESS (null)
        }
    }
    return attrSint(el, id, dflt);
}
const SlaAttr* attrStr(const SlaElement& el, uint32_t id) {
    const SlaAttr* a = attrOf(el, id);
    return (a && a->type == SlaAttrType::String) ? a : nullptr;
}
std::string attrString(const SlaElement& el, uint32_t id) {
    if (const SlaAttr* a = attrStr(el, id)) return a->str;
    return {};
}

// ---------------------------------------------------------------------------
// Decode context: accumulates diagnostics, never throws
// ---------------------------------------------------------------------------

struct DecErr {
    std::string msg;
    bool failed() const { return !msg.empty(); }
    void set(const std::string& m) { if (msg.empty()) msg = m; }
};

// ---------------------------------------------------------------------------
// Pattern-expression decode (expression/PatternExpression.decodeExpression)
// ---------------------------------------------------------------------------

SlaPatKind patKindFor(uint32_t id, bool& ok) {
    ok = true;
    switch (id) {
        case E_TOKENFIELD: return SlaPatKind::TokenField;
        case E_CONTEXTFIELD: return SlaPatKind::ContextField;
        case E_INTB: return SlaPatKind::IntB;
        case E_OPERAND_EXP: return SlaPatKind::Operand;
        case E_START_EXP: return SlaPatKind::StartIns;
        case E_END_EXP: return SlaPatKind::EndIns;
        case E_NEXT2_EXP: return SlaPatKind::Next2Ins;
        case E_PLUS_EXP: return SlaPatKind::Plus;
        case E_SUB_EXP: return SlaPatKind::Sub;
        case E_MULT_EXP: return SlaPatKind::Mult;
        case E_LSHIFT_EXP: return SlaPatKind::LShift;
        case E_RSHIFT_EXP: return SlaPatKind::RShift;
        case E_AND_EXP: return SlaPatKind::And;
        case E_OR_EXP: return SlaPatKind::Or;
        case E_XOR_EXP: return SlaPatKind::Xor;
        case E_DIV_EXP: return SlaPatKind::Div;
        case E_MINUS_EXP: return SlaPatKind::Minus;
        case E_NOT_EXP: return SlaPatKind::Not;
        default: ok = false; return SlaPatKind::IntB;
    }
}

// Decode one pattern-expression element (the element itself is the root).
// Returns nullptr + err on unknown element kind.
std::unique_ptr<SlaPatExpr> decodePatExpr(const SlaElement& el, DecErr& err) {
    bool ok = false;
    SlaPatKind k = patKindFor(el.id, ok);
    if (!ok) {
        err.set("unknown pattern-expression element id " +
                std::to_string(el.id) + " (" +
                std::string(slaElementName(el.id)) + ") at packed offset " +
                std::to_string(el.offset));
        return nullptr;
    }
    auto e = std::make_unique<SlaPatExpr>();
    e->kind = k;
    switch (k) {
        case SlaPatKind::IntB:
            e->val = attrSint(el, A_VAL);
            break;
        case SlaPatKind::TokenField:
            e->bigendian = attrBool(el, A_BIGENDIAN);
            e->signbit = attrBool(el, A_SIGNBIT);
            e->bitstart = (int)attrSint(el, A_STARTBIT);
            e->bitend = (int)attrSint(el, A_ENDBIT);
            e->bytestart = (int)attrSint(el, A_STARTBYTE);
            e->byteend = (int)attrSint(el, A_ENDBYTE);
            e->shift = (int)attrSint(el, A_SHIFT);
            break;
        case SlaPatKind::ContextField:
            e->signbit = attrBool(el, A_SIGNBIT);
            e->bitstart = (int)attrSint(el, A_STARTBIT);
            e->bitend = (int)attrSint(el, A_ENDBIT);
            e->bytestart = (int)attrSint(el, A_STARTBYTE);
            e->byteend = (int)attrSint(el, A_ENDBYTE);
            e->shift = (int)attrSint(el, A_SHIFT);
            break;
        case SlaPatKind::Operand:
            e->operandIndex = (int)attrSint(el, A_INDEX);
            e->tableSym = (uint32_t)attrUint(el, A_TABLE);
            e->ctorIndex = (uint32_t)attrUint(el, A_CT);
            break;
        case SlaPatKind::StartIns:
        case SlaPatKind::EndIns:
        case SlaPatKind::Next2Ins:
            break;
        case SlaPatKind::Minus:
        case SlaPatKind::Not: {
            if (el.children.empty()) {
                err.set("unary pattern expression missing operand");
                return nullptr;
            }
            e->unary = decodePatExpr(*el.children[0], err);
            if (!e->unary) return nullptr;
            break;
        }
        default: {  // binary
            if (el.children.size() < 2) {
                err.set("binary pattern expression missing operands");
                return nullptr;
            }
            e->left = decodePatExpr(*el.children[0], err);
            if (!e->left) return nullptr;
            e->right = decodePatExpr(*el.children[1], err);
            if (!e->right) return nullptr;
            break;
        }
    }
    return e;
}

// First child decodable as a pattern expression, or nullptr.
std::unique_ptr<SlaPatExpr> decodePatExprChild(const SlaElement& parent,
                                             size_t index, DecErr& err) {
    if (index >= parent.children.size()) return nullptr;
    bool ok = false;
    patKindFor(parent.children[index]->id, ok);
    if (!ok) return nullptr;
    return decodePatExpr(*parent.children[index], err);
}

// ---------------------------------------------------------------------------
// ConstTpl / HandleTpl / VarnodeTpl / OpTpl / ConstructTpl decode
// ---------------------------------------------------------------------------

// ConstTpl.decode (template/ConstTpl.java): the element id selects the
// type; children are never present (const tpls are leaf elements).
bool decodeConstTpl(const SlaElement& el, SlaConstTpl& out, DecErr& err) {
    switch (el.id) {
        case E_CONST_REAL:
            out.type = SlaConstType::Real;
            out.real = attrUint(el, A_VAL);
            return true;
        case E_CONST_HANDLE:
            out.type = SlaConstType::Handle;
            out.handleIndex = (int32_t)attrSint(el, A_VAL, -1);
            out.select = (int32_t)attrSint(el, A_S, -1);
            if (out.select == kSelOffsetPlus)
                out.real = attrUint(el, A_PLUS);
            return true;
        case E_CONST_RELATIVE:
            out.type = SlaConstType::JRelative;
            out.real = attrUint(el, A_VAL);
            return true;
        case E_CONST_SPACEID:
            out.type = SlaConstType::SpaceId;
            out.spaceUnique = attrSpace(el, A_SPACE);
            return true;
        case E_CONST_START: out.type = SlaConstType::JStart; return true;
        case E_CONST_NEXT: out.type = SlaConstType::JNext; return true;
        case E_CONST_NEXT2: out.type = SlaConstType::JNext2; return true;
        case E_CONST_CURSPACE: out.type = SlaConstType::JCurSpace; return true;
        case E_CONST_CURSPACE_SIZE:
            out.type = SlaConstType::JCurSpaceSize; return true;
        case E_CONST_FLOWREF: out.type = SlaConstType::JFlowRef; return true;
        case E_CONST_FLOWREF_SIZE:
            out.type = SlaConstType::JFlowRefSize; return true;
        case E_CONST_FLOWDEST: out.type = SlaConstType::JFlowDest; return true;
        case E_CONST_FLOWDEST_SIZE:
            out.type = SlaConstType::JFlowDestSize; return true;
        default:
            err.set("bad ConstTpl element " + std::to_string(el.id) +
                    " (" + std::string(slaElementName(el.id)) + ")");
            return false;
    }
}

bool isConstTplElem(uint32_t id) {
    switch (id) {
        case E_CONST_REAL: case E_CONST_HANDLE: case E_CONST_SPACEID:
        case E_CONST_RELATIVE: case E_CONST_START: case E_CONST_NEXT:
        case E_CONST_NEXT2: case E_CONST_CURSPACE:
        case E_CONST_CURSPACE_SIZE: case E_CONST_FLOWREF:
        case E_CONST_FLOWREF_SIZE: case E_CONST_FLOWDEST:
        case E_CONST_FLOWDEST_SIZE: return true;
        default: return false;
    }
}

// Decode the `count` const_tpl children of `parent` starting at index
// `start` into `out` (one SlaConstTpl each).
bool decodeConstTplSeq(const SlaElement& parent, size_t start, size_t count,
                       std::vector<SlaConstTpl>& out, DecErr& err) {
    for (size_t i = 0; i < count; ++i) {
        if (start + i >= parent.children.size() ||
            !isConstTplElem(parent.children[start + i]->id)) {
            err.set("const_tpl sequence truncated/invalid in element " +
                    std::to_string(parent.id));
            return false;
        }
        SlaConstTpl t;
        if (!decodeConstTpl(*parent.children[start + i], t, err))
            return false;
        out.push_back(t);
    }
    return true;
}

// HandleTpl.decode: 7 const_tpl children in fixed order.
bool decodeHandleTpl(const SlaElement& el, SlaHandleTpl& h, DecErr& err) {
    if (el.id != E_HANDLE_TPL || el.children.size() < 7) {
        err.set("handle_tpl element malformed");
        return false;
    }
    std::vector<SlaConstTpl> t;
    if (!decodeConstTplSeq(el, 0, 7, t, err)) return false;
    h.space = t[0]; h.size = t[1]; h.ptrspace = t[2]; h.ptroffset = t[3];
    h.ptrsize = t[4]; h.tempSpace = t[5]; h.tempOffset = t[6];
    return true;
}

// VarnodeTpl.decode: space, offset, size const_tpl children.
bool decodeVarnodeTpl(const SlaElement& el, SlaVarnodeTpl& v, DecErr& err) {
    if (el.id != E_VARNODE_TPL || el.children.size() < 3) {
        err.set("varnode_tpl element malformed");
        return false;
    }
    std::vector<SlaConstTpl> t;
    if (!decodeConstTplSeq(el, 0, 3, t, err)) return false;
    v.space = t[0]; v.offset = t[1]; v.size = t[2];
    return true;
}

// OpTpl.decode: ATTRIB_CODE opcode; optional null output; varnode_tpl
// children = [output] + inputs.
bool decodeOpTpl(const SlaElement& el, SlaOpTpl& op, DecErr& err) {
    if (el.id != E_OP_TPL) {
        err.set("op_tpl expected, got element " + std::to_string(el.id));
        return false;
    }
    op.opcode = (int)attrSint(el, A_CODE, -1);
    size_t i = 0;
    if (i < el.children.size() && el.children[i]->id == E_NULL) {
        op.hasOutput = false;
        ++i;
    } else {
        op.hasOutput = true;
        if (i >= el.children.size() ||
            el.children[i]->id != E_VARNODE_TPL ||
            !decodeVarnodeTpl(*el.children[i], op.output, err)) {
            err.set("op_tpl output varnode_tpl missing/malformed");
            return false;
        }
        ++i;
    }
    for (; i < el.children.size(); ++i) {
        if (el.children[i]->id != E_VARNODE_TPL) {
            err.set("op_tpl input is not a varnode_tpl (element " +
                    std::to_string(el.children[i]->id) + ")");
            return false;
        }
        SlaVarnodeTpl v;
        if (!decodeVarnodeTpl(*el.children[i], v, err)) return false;
        op.inputs.push_back(std::move(v));
    }
    return true;
}

// ConstructTpl.decode: ATTRIB_LABELS/SECTION; optional null/handle_tpl
// result; op_tpl children.
bool decodeConstructTpl(const SlaElement& el, SlaConstructTpl& t, DecErr& err) {
    if (el.id != E_CONSTRUCT_TPL) {
        err.set("construct_tpl expected, got element " + std::to_string(el.id));
        return false;
    }
    t.numLabels = (int)attrSint(el, A_LABELS);
    t.sectionId = (int)attrSint(el, A_SECTION, -1);
    size_t i = 0;
    if (i < el.children.size() && el.children[i]->id == E_NULL) {
        t.hasResult = false;
        ++i;
    } else if (i < el.children.size() &&
               el.children[i]->id == E_HANDLE_TPL) {
        t.hasResult = true;
        if (!decodeHandleTpl(*el.children[i], t.result, err)) return false;
        ++i;
    }
    for (; i < el.children.size(); ++i) {
        SlaOpTpl op;
        if (!decodeOpTpl(*el.children[i], op, err)) return false;
        t.ops.push_back(std::move(op));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Pattern blocks / disjoint patterns / decision trees
// ---------------------------------------------------------------------------

bool decodePatternBlock(const SlaElement& el, SlaPatternBlock& b, DecErr& err) {
    if (el.id != E_PAT_BLOCK) {
        err.set("pat_block expected, got element " + std::to_string(el.id));
        return false;
    }
    b.offset = (int)attrSint(el, A_OFF);
    b.nonzero = (int)attrSint(el, A_NONZERO);
    for (const auto& c : el.children) {
        if (c->id != E_MASK_WORD) {
            err.set("unexpected element " + std::to_string(c->id) +
                    " inside pat_block");
            return false;
        }
        b.mask.push_back((uint32_t)attrUint(*c, A_MASK));
        b.val.push_back((uint32_t)attrUint(*c, A_VAL));
    }
    return true;
}

// DisjointPattern.decodeDisjoint: instruct_pat / context_pat /
// combine_pat (anything else, incl. or_pat, is a diagnostic).
bool decodeDisjointPattern(const SlaElement& el, SlaDisjointPattern& p,
                           DecErr& err) {
    if (el.id == E_INSTRUCT_PAT) {
        p.kind = SlaDisjointPattern::Kind::Instruct;
        if (el.children.empty() ||
            !decodePatternBlock(*el.children[0], p.instr, err)) {
            err.set("instruct_pat missing pat_block");
            return false;
        }
        p.hasInstr = true;
        return true;
    }
    if (el.id == E_CONTEXT_PAT) {
        p.kind = SlaDisjointPattern::Kind::Context;
        if (el.children.empty() ||
            !decodePatternBlock(*el.children[0], p.ctx, err)) {
            err.set("context_pat missing pat_block");
            return false;
        }
        p.hasCtx = true;
        return true;
    }
    if (el.id == E_COMBINE_PAT) {
        p.kind = SlaDisjointPattern::Kind::Combine;
        // CombinePattern.decode: context first, then instruction.
        size_t ci = 0;
        if (ci >= el.children.size() ||
            el.children[ci]->id != E_CONTEXT_PAT ||
            el.children[ci]->children.empty() ||
            !decodePatternBlock(*el.children[ci]->children[0], p.ctx, err)) {
            err.set("combine_pat missing context_pat/pat_block");
            return false;
        }
        p.hasCtx = true;
        ++ci;
        if (ci >= el.children.size() ||
            el.children[ci]->id != E_INSTRUCT_PAT ||
            el.children[ci]->children.empty() ||
            !decodePatternBlock(*el.children[ci]->children[0], p.instr,
                                err)) {
            err.set("combine_pat missing instruct_pat/pat_block");
            return false;
        }
        p.hasInstr = true;
        return true;
    }
    err.set("unexpected disjoint-pattern element " + std::to_string(el.id) +
            " (" + std::string(slaElementName(el.id)) +
            ") in decision pair — or_pat and unknown patterns are not "
            "supported");
    return false;
}

bool decodeDecisionNode(const SlaElement& el, SlaDecisionNode& n,
                        DecErr& err);

bool decodeDecisionNode(const SlaElement& el, SlaDecisionNode& n,
                        DecErr& err) {
    if (el.id != E_DECISION) {
        err.set("decision element expected, got " + std::to_string(el.id));
        return false;
    }
    n.contextDecision = attrBool(el, A_CONTEXT);
    n.startbit = (int)attrSint(el, A_STARTBIT);
    n.bitsize = (int)attrSint(el, A_SIZE);
    for (const auto& c : el.children) {
        if (c->id == E_PAIR) {
            SlaDecisionNode::Pair pr;
            pr.ctorIndex = (int)attrSint(*c, A_ID, -1);
            // The pair's single child is the disjoint pattern.
            const SlaElement* pat = nullptr;
            for (const auto& gc : c->children)
                if (gc->id == E_INSTRUCT_PAT || gc->id == E_CONTEXT_PAT ||
                    gc->id == E_COMBINE_PAT) { pat = gc.get(); break; }
            if (!pat) {
                err.set("decision pair missing pattern element");
                return false;
            }
            pr.pattern = std::make_unique<SlaDisjointPattern>();
            if (!decodeDisjointPattern(*pat, *pr.pattern, err)) return false;
            n.pairs.push_back(std::move(pr));
        } else if (c->id == E_DECISION) {
            auto sub = std::make_unique<SlaDecisionNode>();
            if (!decodeDecisionNode(*c, *sub, err)) return false;
            n.children.push_back(std::move(sub));
        } else {
            err.set("unexpected element " + std::to_string(c->id) +
                    " inside decision node");
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Constructors (Constructor.decode)
// ---------------------------------------------------------------------------

// context_op(32): attrs i/shift/mask + one pattern-expression child.
// commit(79): attrs id/number/mask.
bool decodeContextChange(const SlaElement& el, SlaContextChange& cc,
                         DecErr& err) {
    if (el.id == E_CONTEXT_OP) {
        cc.kind = SlaCtxChangeKind::ContextOp;
        cc.wordIndex = (int)attrSint(el, A_I);
        cc.shift = (int)attrSint(el, A_SHIFT);
        cc.mask = (uint32_t)attrUint(el, A_MASK);
        cc.expr = decodePatExprChild(el, 0, err);
        if (err.failed()) return false;
        if (!cc.expr) {
            err.set("context_op missing pattern expression");
            return false;
        }
        return true;
    }
    if (el.id == E_COMMIT) {
        cc.kind = SlaCtxChangeKind::Commit;
        cc.symId = (uint32_t)attrUint(el, A_ID);
        cc.commitWord = (int)attrSint(el, A_NUMBER);
        cc.commitMask = (uint32_t)attrUint(el, A_MASK);
        return true;
    }
    err.set("context change expected context_op/commit, got " +
            std::to_string(el.id));
    return false;
}

bool decodeConstructor(const SlaElement& el, SlaConstructor& ct, DecErr& err) {
    if (el.id != E_CONSTRUCTOR) {
        err.set("constructor element expected, got " + std::to_string(el.id));
        return false;
    }
    ct.parentSym = (uint32_t)attrUint(el, A_PARENT);
    ct.firstWhitespace = (int)attrSint(el, A_FIRST, -1);
    ct.minLength = (int)attrSint(el, A_LENGTH);
    ct.sourceIndex = (int)attrSint(el, A_SOURCE);
    ct.line = (int)attrSint(el, A_LINE);
    for (const auto& c : el.children) {
        switch (c->id) {
            case E_OPER:
                ct.operands.push_back((uint32_t)attrUint(*c, A_ID));
                break;
            case E_PRINT: {
                SlaPrintPiece p;
                p.isOperand = false;
                p.text = attrString(*c, A_PIECE);
                ct.print.push_back(std::move(p));
                break;
            }
            case E_OPPRINT: {
                SlaPrintPiece p;
                p.isOperand = true;
                p.operand = (int)attrSint(*c, A_ID);
                ct.print.push_back(std::move(p));
                break;
            }
            case E_CONTEXT_OP:
            case E_COMMIT: {
                SlaContextChange cc;
                if (!decodeContextChange(*c, cc, err)) return false;
                ct.ctx.push_back(std::move(cc));
                break;
            }
            case E_CONSTRUCT_TPL: {
                SlaConstructTpl t;
                if (!decodeConstructTpl(*c, t, err)) return false;
                if (t.sectionId < 0) {
                    if (ct.hasTempl) {
                        err.set("duplicate main construct_tpl in constructor");
                        return false;
                    }
                    ct.templ = std::move(t);
                    ct.hasTempl = true;
                } else {
                    for (auto& nv : ct.named)
                        if (nv.first == t.sectionId) {
                            err.set("duplicate named construct_tpl section " +
                                    std::to_string(t.sectionId));
                            return false;
                        }
                    ct.named.emplace_back(t.sectionId, std::move(t));
                }
                break;
            }
            default:
                err.set("unexpected element " + std::to_string(c->id) +
                        " (" + std::string(slaElementName(c->id)) +
                        ") inside constructor");
                return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Symbol content decode (symbol/Symbol.java decode methods)
// ---------------------------------------------------------------------------

// Symbol content decode (symbol/Symbol.java decode methods). Symbol
// contents may reference other symbols by id; headers are decoded first
// so lookups always succeed for well-formed files.

bool decodeSymbolContent(const SlaElement& el, SlaDecSymbol& sym,
                         SlaDecodedSpec& spec, DecErr& err) {
    sym.contentElem = el.id;
    switch (sym.kind) {
        case SlaSymKind::Userop:
            sym.useropIndex = (int32_t)attrSint(el, A_INDEX);
            return true;
        case SlaSymKind::Epsilon:
        case SlaSymKind::Start:
        case SlaSymKind::End:
        case SlaSymKind::Next2:
            return true;   // content is empty; pattern expr is implicit
        case SlaSymKind::Varnode:
            sym.vnSpaceUnique = attrSpace(el, A_SPACE);
            sym.vnOffset = attrUint(el, A_OFF);
            sym.vnSize = attrSint(el, A_SIZE);
            return true;
        case SlaSymKind::Value:
        case SlaSymKind::ValueMap:
        case SlaSymKind::Name:
        case SlaSymKind::VarnodeList:
        case SlaSymKind::Context: {
            // ContextSymbol reads its attrs first, then the patval expr.
            if (sym.kind == SlaSymKind::Context) {
                sym.contextVarnodeSym = (uint32_t)attrUint(el, A_VARNODE);
                sym.lowBit = (int32_t)attrSint(el, A_LOW);
                sym.highBit = (int32_t)attrSint(el, A_HIGH);
                sym.flow = attrBool(el, A_FLOW);
            }
            // First child must be the pattern expression.
            size_t ci = 0;
            for (; ci < el.children.size(); ++ci) {
                bool ok = false;
                patKindFor(el.children[ci]->id, ok);
                if (ok) break;
            }
            if (ci >= el.children.size()) {
                err.set("symbol '" + sym.name + "' (id " +
                        std::to_string(sym.id) + ") missing pattern "
                        "expression");
                return false;
            }
            sym.patExpr = decodePatExpr(*el.children[ci], err);
            if (!sym.patExpr) return false;
            ++ci;
            // Table children.
            for (; ci < el.children.size(); ++ci) {
                const SlaElement& c = *el.children[ci];
                if (sym.kind == SlaSymKind::ValueMap &&
                    c.id == E_VALUETAB) {
                    sym.valueTable.push_back(attrSint(c, A_VAL));
                } else if (sym.kind == SlaSymKind::Name &&
                           c.id == E_NAMETAB) {
                    if (const SlaAttr* a = attrStr(c, A_NAME))
                        sym.nameTable.push_back(a->str);
                    else
                        sym.nameTable.emplace_back();  // null entry
                } else if (sym.kind == SlaSymKind::VarnodeList) {
                    if (c.id == E_VAR) {
                        int64_t vid = attrUint(c, A_ID, (uint64_t)-1);
                        sym.varlist.push_back((int32_t)vid);
                    } else {
                        sym.varlist.push_back(-1);   // '_' gap
                    }
                } else {
                    err.set("unexpected element " + std::to_string(c.id) +
                            " in symbol '" + sym.name + "' content");
                    return false;
                }
            }
            return true;
        }
        case SlaSymKind::Operand: {
            sym.hand = (int32_t)attrSint(el, A_INDEX, -1);
            sym.reloffset = (int32_t)attrSint(el, A_OFF);
            sym.offsetbase = (int32_t)attrSint(el, A_BASE, -1);
            sym.minlen = (int32_t)attrSint(el, A_MINLEN);
            sym.subsym = (uint32_t)attrUint(el, A_SUBSYM);
            sym.codeaddr = attrBool(el, A_CODE);
            // localexp then optional defexp.
            size_t ci = 0;
            for (; ci < el.children.size(); ++ci) {
                bool ok = false;
                patKindFor(el.children[ci]->id, ok);
                if (ok) break;
            }
            if (ci >= el.children.size()) {
                err.set("operand_sym '" + sym.name + "' missing pattern "
                        "expression");
                return false;
            }
            sym.patExpr = decodePatExpr(*el.children[ci], err);
            if (!sym.patExpr) return false;
            ++ci;
            if (ci < el.children.size()) {
                bool ok = false;
                patKindFor(el.children[ci]->id, ok);
                if (!ok) {
                    err.set("operand_sym '" + sym.name +
                            "' has unexpected content element " +
                            std::to_string(el.children[ci]->id));
                    return false;
                }
                sym.defExpr = decodePatExpr(*el.children[ci], err);
                if (!sym.defExpr) return false;
                ++ci;
            }
            if (ci != el.children.size()) {
                err.set("operand_sym '" + sym.name +
                        "' has trailing content elements");
                return false;
            }
            return true;
        }
        case SlaSymKind::Subtable: {
            int32_t numct = (int32_t)attrSint(el, A_NUMCT);
            size_t ci = 0;
            for (int32_t i = 0; i < numct; ++i, ++ci) {
                if (ci >= el.children.size() ||
                    el.children[ci]->id != E_CONSTRUCTOR) {
                    err.set("subtable_sym '" + sym.name +
                            "' constructor " + std::to_string(i) +
                            " missing/malformed");
                    return false;
                }
                SlaConstructor ct;
                if (!decodeConstructor(*el.children[ci], ct, err))
                    return false;
                sym.ctors.push_back(std::move(ct));
            }
            if (ci < el.children.size()) {
                if (el.children[ci]->id != E_DECISION) {
                    err.set("unexpected element " +
                            std::to_string(el.children[ci]->id) +
                            " after constructors in subtable_sym '" +
                            sym.name + "'");
                    return false;
                }
                sym.hasDecision = true;
                if (!decodeDecisionNode(*el.children[ci], sym.decision, err))
                    return false;
            }
            return true;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// decodeSlaSpec driver
// ---------------------------------------------------------------------------

const SlaElement* findChild(const SlaElement& el, uint32_t id) {
    for (const auto& c : el.children)
        if (c->id == id) return c.get();
    return nullptr;
}

// *_sym_head element id -> symbol kind (symbol_table header pass).
bool isSymHead(uint32_t id) {
    switch (id) {
        case E_OPERAND_SYM_HEAD: case E_VARNODE_SYM_HEAD:
        case E_USEROP_HEAD: case E_VALUE_SYM_HEAD:
        case E_CONTEXT_SYM_HEAD: case E_END_SYM_HEAD:
        case E_EPSILON_SYM_HEAD: case E_NAME_SYM_HEAD:
        case E_NEXT2_SYM_HEAD: case E_START_SYM_HEAD:
        case E_SUBTABLE_SYM_HEAD: case E_VALUEMAP_SYM_HEAD:
        case E_VARLIST_SYM_HEAD: return true;
        default: return false;
    }
}
SlaSymKind headKind(uint32_t id) {
    switch (id) {
        case E_OPERAND_SYM_HEAD: return SlaSymKind::Operand;
        case E_VARNODE_SYM_HEAD: return SlaSymKind::Varnode;
        case E_USEROP_HEAD: return SlaSymKind::Userop;
        case E_VALUE_SYM_HEAD: return SlaSymKind::Value;
        case E_CONTEXT_SYM_HEAD: return SlaSymKind::Context;
        case E_END_SYM_HEAD: return SlaSymKind::End;
        case E_EPSILON_SYM_HEAD: return SlaSymKind::Epsilon;
        case E_NAME_SYM_HEAD: return SlaSymKind::Name;
        case E_NEXT2_SYM_HEAD: return SlaSymKind::Next2;
        case E_START_SYM_HEAD: return SlaSymKind::Start;
        case E_SUBTABLE_SYM_HEAD: return SlaSymKind::Subtable;
        case E_VALUEMAP_SYM_HEAD: return SlaSymKind::ValueMap;
        case E_VARLIST_SYM_HEAD: return SlaSymKind::VarnodeList;
        default: return SlaSymKind::Epsilon;
    }
}
// Content (body) element id -> expected symbol kind, for sanity checks.
SlaSymKind bodyKind(uint32_t id) {
    switch (id) {
        case E_OPERAND_SYM: return SlaSymKind::Operand;
        case E_VARNODE_SYM: return SlaSymKind::Varnode;
        case E_USEROP: return SlaSymKind::Userop;
        case E_VALUE_SYM: return SlaSymKind::Value;
        case E_CONTEXT_SYM: return SlaSymKind::Context;
        case E_END_SYM: return SlaSymKind::End;
        case E_EPSILON_SYM: return SlaSymKind::Epsilon;
        case E_NAME_SYM: return SlaSymKind::Name;
        case E_NEXT2_SYM: return SlaSymKind::Next2;
        case E_START_SYM: return SlaSymKind::Start;
        case E_SUBTABLE_SYM: return SlaSymKind::Subtable;
        case E_VALUEMAP_SYM: return SlaSymKind::ValueMap;
        case E_VARLIST_SYM: return SlaSymKind::VarnodeList;
        default: return SlaSymKind::Epsilon;  // sentinel: no match
    }
}

}  // namespace

const SlaDecSymbol* SlaDecodedSpec::symbol(uint32_t id) const {
    auto it = symById.find(id);
    return it == symById.end() ? nullptr : &symbols[it->second];
}
const SlaDecodedSpaceInfo* SlaDecodedSpec::space(int64_t unique) const {
    auto it = spaceByUnique.find(unique);
    return it == spaceByUnique.end() ? nullptr : &spaces[it->second];
}

const char* SlaDecodedSpec::pcodeOpName(int opcode) {
    // PcodeOp.java fixed ordinal -> mnemonic (PCODE_MAX = 75).
    static const char* const kNames[] = {
        "UNIMPLEMENTED", "COPY", "LOAD", "STORE",
        "BRANCH", "CBRANCH", "BRANCHIND",
        "CALL", "CALLIND", "CALLOTHER", "RETURN",
        "INT_EQUAL", "INT_NOTEQUAL", "INT_SLESS", "INT_SLESSEQUAL",
        "INT_LESS", "INT_LESSEQUAL",
        "INT_ZEXT", "INT_SEXT", "INT_ADD", "INT_SUB",
        "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
        "INT_2COMP", "INT_NEGATE", "INT_XOR", "INT_AND", "INT_OR",
        "INT_LEFT", "INT_RIGHT", "INT_SRIGHT",
        "INT_MULT", "INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM",
        "BOOL_NEGATE", "BOOL_XOR", "BOOL_AND", "BOOL_OR",
        "FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_LESS", "FLOAT_LESSEQUAL",
        "(45)",  // PcodeOp 45 is unassigned in PcodeOp.java
        "FLOAT_NAN",
        "FLOAT_ADD", "FLOAT_DIV", "FLOAT_MULT", "FLOAT_SUB",
        "FLOAT_NEG", "FLOAT_ABS", "FLOAT_SQRT",
        "FLOAT_INT2FLOAT", "FLOAT_FLOAT2FLOAT", "FLOAT_TRUNC",
        "FLOAT_CEIL", "FLOAT_FLOOR", "FLOAT_ROUND",
        "MULTIEQUAL", "INDIRECT", "PIECE", "SUBPIECE",
        "CAST", "PTRADD", "PTRSUB", "SEGMENTOP", "CPOOLREF",
        "NEW", "INSERT", "ZPULL", "POPCOUNT", "LZCOUNT", "SPULL",
    };
    if (opcode < 0 || opcode > 74) return nullptr;
    return kNames[opcode];
}

Result<SlaDecodedSpec> decodeSlaSpec(const SlaFile& file) {
    SlaDecodedSpec spec;
    spec.bigEndian = file.bigEndian;
    spec.align = file.align;
    spec.uniqBase = file.uniqBase;
    spec.uniqMask = file.uniqMask;
    spec.numSections = file.numSections;
    spec.specVersion = file.specVersion;
    spec.defaultSpace = file.defaultSpace;

    const SlaElement* sleigh = &file.sleigh;
    const SlaElement* spacesEl = findChild(*sleigh, 34 /*spaces*/);
    const SlaElement* symtabEl = findChild(*sleigh, 38 /*symbol_table*/);
    if (!symtabEl) {
        return Result<SlaDecodedSpec>::failure(
            ".sla has no symbol_table element — nothing to decode");
    }

    // ---- spaces ----
    // Slot 0 is always the implicit const space (SpaceNames.
    // CONSTANT_SPACE_INDEX = 0); ELEM_SPACE_OTHER carries unique 1.
    {
        SlaDecodedSpaceInfo c;
        c.unique = 0; c.name = "const"; c.kind = SlaSpaceKind::Const;
        spec.spaces.push_back(c);
        spec.spaceByUnique[0] = 0;
    }
    if (spacesEl) {
        for (const auto& c : spacesEl->children) {
            SlaDecodedSpaceInfo s;
            s.unique = attrSint(*c, A_INDEX, -1);
            s.indexAttr = s.unique;
            if (const SlaAttr* a = attrStr(*c, A_NAME)) s.name = a->str;
            s.sizeBytes = attrSint(*c, 15 /*size*/, 0);
            s.wordSize = (int)attrSint(*c, 43 /*wordsize*/, 1);
            s.delay = (int)attrSint(*c, 42 /*delay*/, -1);
            if (c->id == 37 /*space*/) {
                s.kind = (s.delay > 0) ? SlaSpaceKind::Ram
                                       : SlaSpaceKind::Register;
            } else if (c->id == 46 /*space_unique*/) {
                s.kind = SlaSpaceKind::Unique;
            } else if (c->id == 45 /*space_other*/) {
                s.kind = SlaSpaceKind::Other;
            } else {
                continue;   // unknown space element: histogram only
            }
            if (s.unique < 0) s.unique = (int64_t)spec.spaces.size();
            spec.spaceByUnique[s.unique] = spec.spaces.size();
            spec.spaces.push_back(std::move(s));
        }
    }

    // ---- symbol table ----
    // Pass 1: scopes + symbol headers (SymbolTable.decode order).
    // Pass 2: content elements (each carries ATTRIB_ID = symbol id).
    struct PendingContent { const SlaElement* el; uint32_t symId; };
    std::vector<PendingContent> contents;
    uint32_t scopeCount = (uint32_t)attrUint(*symtabEl, A_SCOPESIZE, 0);
    uint32_t headerCount = (uint32_t)attrUint(*symtabEl, A_SYMBOLSIZE, 0);

    size_t childIdx = 0;
    // Scopes: exactly ATTRIB_SCOPESIZE ELEM_SCOPE children.
    for (uint32_t i = 0; i < scopeCount &&
                    childIdx < symtabEl->children.size(); ++i, ++childIdx) {
        const SlaElement& c = *symtabEl->children[childIdx];
        if (c.id != E_SCOPE) {
            return Result<SlaDecodedSpec>::failure(
                "symbol_table scope " + std::to_string(i) +
                " is not a scope element (got " + std::to_string(c.id) + ")");
        }
        uint32_t id = (uint32_t)attrUint(c, A_ID);
        uint32_t parent = (uint32_t)attrUint(c, A_PARENT, id);
        spec.scopes.emplace_back(id, parent);
    }
    // Headers: exactly A_SYMBOLSIZE *_SYM_HEAD elements.
    for (uint32_t i = 0; i < headerCount &&
                    childIdx < symtabEl->children.size(); ++i, ++childIdx) {
        const SlaElement& c = *symtabEl->children[childIdx];
        if (!isSymHead(c.id)) {
            return Result<SlaDecodedSpec>::failure(
                "symbol_table header " + std::to_string(i) +
                " is not a *_sym_head element (got " +
                std::to_string(c.id) + ")");
        }
        SlaDecSymbol s;
        s.id = (uint32_t)attrUint(c, A_ID);
        s.scopeId = (uint32_t)attrUint(c, A_SCOPE);
        if (const SlaAttr* a = attrStr(c, A_NAME)) s.name = a->str;
        s.kind = headKind(c.id);
        spec.symById[s.id] = spec.symbols.size();
        spec.symbols.push_back(std::move(s));
    }
    // Contents: the rest of the children.
    for (; childIdx < symtabEl->children.size(); ++childIdx) {
        const SlaElement& c = *symtabEl->children[childIdx];
        uint32_t sid = (uint32_t)attrUint(c, A_ID, 0);
        contents.push_back({&c, sid});
    }

    // Pass 2: decode contents in file order.
    for (const auto& pc : contents) {
        auto it = spec.symById.find(pc.symId);
        if (it == spec.symById.end()) {
            return Result<SlaDecodedSpec>::failure(
                "symbol_table content element (packed id " +
                std::to_string(pc.el->id) + ") references unknown symbol " +
                std::to_string(pc.symId));
        }
        SlaDecSymbol& s = spec.symbols[it->second];
        DecErr err;
        // The content element id must match the header kind's body id
        // (operand_sym head -> operand_sym body, etc.).
        SlaSymKind bk = bodyKind(pc.el->id);
        if (bk != SlaSymKind::Epsilon && bk != s.kind) {
            return Result<SlaDecodedSpec>::failure(
                "symbol '" + s.name + "' (id " + std::to_string(s.id) +
                "): content element " + std::to_string(pc.el->id) +
                " does not match header kind");
        }
        if (!decodeSymbolContent(*pc.el, s, spec, err)) {
            return Result<SlaDecodedSpec>::failure(
                "symbol '" + s.name + "' (id " + std::to_string(s.id) +
                ", " + std::string(slaElementName(pc.el->id)) +
                "): " + err.msg);
        }
        if (s.kind == SlaSymKind::Userop && s.useropIndex >= 0) {
            if ((size_t)s.useropIndex >= spec.useropNames.size())
                spec.useropNames.resize((size_t)s.useropIndex + 1);
            spec.useropNames[(size_t)s.useropIndex] = s.name;
        }
    }

    // Root decision node: global scope's "instruction" subtable
    // (SleighLanguage.decode: symtab.getGlobalScope().findSymbol(
    //  "instruction") as SubtableSymbol -> getDecisionNode()).
    // The global scope is the scope whose ATTRIB_PARENT == its own id.
    uint32_t globalScope = spec.scopes.empty() ? 0 : spec.scopes[0].first;
    for (const auto& sc : spec.scopes)
        if (sc.second == sc.first) { globalScope = sc.first; break; }
    for (const auto& s : spec.symbols) {
        if (s.kind == SlaSymKind::Subtable && s.name == "instruction" &&
            s.scopeId == globalScope) {
            spec.rootSubtable = &s;
            break;
        }
    }
    return Result<SlaDecodedSpec>::success(std::move(spec));
}

// ===========================================================================
// Instruction decode — ports SleighInstructionPrototype.resolve /
// resolveHandles + PcodeEmit.build/dump.
// ===========================================================================
namespace {

// PcodeOp ordinals used as markers during emission (PcodeOp.java).
constexpr int kOpMultiequal = 60;  // MULTIEQUAL = build directive
constexpr int kOpIndirect = 61;    // INDIRECT = delay-slot directive
constexpr int kOpPiece = 62;
constexpr int kOpSubpiece = 63;
constexpr int kOpPtrAdd = 65;      // PTRADD = label placeholder
constexpr int kOpPtrSub = 66;      // PTRSUB = cross-build directive

// ConstTpl.calc_mask (template/ConstTpl.java).
const uint64_t kCalcMask[9] = {
    0, 0xffull, 0xffffull, 0xffffffull, 0xffffffffull,
    0xffffffffffull, 0xffffffffffffull, 0xffffffffffffffull,
    0xffffffffffffffffull,
};

// FixedHandle (sleigh/FixedHandle.java) with spaces as unique numbers.
struct FixedHandle {
    int64_t spaceUnique = -1;    // -1 => invalid (space == null)
    int64_t size = 0;
    bool dyn = false;            // offset_space != null
    int64_t offSpaceUnique = -1;
    uint64_t offOffset = 0;
    int64_t offSize = 0;
    int64_t tempSpaceUnique = -1;
    uint64_t tempOffset = 0;
    bool fixable = true;
    void setInvalid() { spaceUnique = -1; }
    bool isInvalid() const { return spaceUnique < 0; }
};

// ConstructState (sleigh/ConstructState.java).
struct CState {
    const SlaConstructor* ct = nullptr;
    CState* parent = nullptr;
    std::vector<std::unique_ptr<CState>> subs;
    int32_t offset = 0;    // absolute byte offset from insn start
    int32_t length = 0;
    FixedHandle handle;
};

// Mutable decode context: spec + input + derived addresses + context
// words. Mirrors the pieces of SleighParserContext/PcodeEmit the port
// needs.
struct Walk {
    const SlaDecodedSpec& spec;
    const SlaInsnInput& in;
    CState* root = nullptr;

    Addr pc, naddr, n2addr, flowRef, flowDest;
    int64_t curSpaceUnique = -1;
    int64_t constSpaceUnique = 0;
    int64_t uniqSpaceUnique = -1;   // resolved lazily
    std::vector<uint32_t> ctx;      // context words (mutable copy)
    uint64_t uniqueoffset = 0;
    bool bigEndian = false;

    std::vector<std::string> diags;

    // ---- byte/bit readers (SleighParserContext) ----
    // Read `n` (<=8) bytes at absolute stream offset as big-endian int.
    // Bytes past the end of `in.bytes` read as 0 (MemBuffer semantics);
    // offset 0 with an empty buffer is the only hard failure.
    uint64_t insnBytes(Addr off, unsigned n) const {
        uint64_t res = 0;
        for (unsigned i = 0; i < n; ++i) {
            res <<= 8;
            Addr a = off + i;
            if (a < in.bytes.size()) res |= in.bytes[(size_t)a];
        }
        return res;
    }
    // getInstructionBytes(offset,bytestart,size) with offset=state bytes.
    uint32_t insnBytesAt(int64_t stateOff, int64_t byteOff, unsigned n) const {
        return (uint32_t)insnBytes((Addr)(stateOff + byteOff), n);
    }
    // getInstructionBits(nodeByteOff, startbit, size): bit numbering is
    // MSB-first within each byte, relative to node start
    // (SleighParserContext.getInstructionBits).
    uint32_t insnBits(int64_t nodeByteOff, int startbit, int size) const {
        int64_t byteOff = nodeByteOff + startbit / 8;
        int bitOff = startbit % 8;
        int bytesize = (bitOff + size - 1) / 8 + 1;
        uint32_t w = 0;
        for (int i = 0; i < bytesize; ++i) {
            w <<= 8;
            Addr a = (Addr)(byteOff + i);
            if (a < in.bytes.size()) w |= in.bytes[(size_t)a];
        }
        w <<= 8 * (4 - bytesize) + bitOff;
        w >>= (32 - size);
        return w;
    }
    // Context words are 32-bit; byte i of the context stream is the
    // big-endian byte (3 - i%4) of word i/4.
    uint8_t ctxByte(int64_t off) const {
        if (off < 0) return 0;
        size_t wi = (size_t)(off / 4);
        if (wi >= ctx.size()) return 0;
        return (uint8_t)(ctx[wi] >> (24 - 8 * (off % 4)));
    }
    // getContextBytes(bytestart,bytesize): big-endian byte assembly.
    uint32_t ctxBytes(int64_t byteOff, unsigned n) const {
        uint32_t res = 0;
        for (unsigned i = 0; i < n; ++i) {
            res <<= 8;
            res |= ctxByte(byteOff + (int64_t)i);
        }
        return res;
    }
    // getContextBits(startbit,bitsize) on the word array.
    uint32_t ctxBits(int startbit, int bitsize) const {
        int intstart = startbit / 32;
        if (intstart < 0 || (size_t)intstart >= ctx.size()) return 0;
        uint32_t res = ctx[(size_t)intstart];
        int bitOffset = startbit % 32;
        int unusedBits = 32 - bitsize;
        res <<= bitOffset;
        res >>= unusedBits;
        int remaining = bitsize - 32 + bitOffset;
        if (remaining > 0 && (size_t)(intstart + 1) < ctx.size()) {
            uint32_t res2 = ctx[(size_t)intstart + 1];
            res2 >>= (32 - remaining);
            res |= res2;
        }
        return res;
    }
    void setCtxWord(int num, uint32_t val, uint32_t mask) {
        if (num < 0) return;
        if ((size_t)num >= ctx.size()) ctx.resize((size_t)num + 1, 0);
        ctx[(size_t)num] = (ctx[(size_t)num] & ~mask) | (mask & val);
    }
};

// ---- pattern-expression evaluation (expression/*.java getValue) ----

int64_t evalPat(Walk& w, const SlaPatExpr& e, CState* state,
                int depth = 0);

// signExtend/zeroExtend/byteSwap (TokenField.java statics).
int64_t signExtend(int64_t val, int bit) {
    int64_t mask = ~0ll;
    mask <<= bit;
    if (((val >> bit) & 1) != 0) val |= mask; else val &= ~mask;
    return val;
}
int64_t zeroExtend(int64_t val, int bit) {
    int64_t mask = ~0ll;
    mask <<= bit;
    mask <<= 1;
    val &= ~mask;
    return val;
}
int64_t byteSwap64(int64_t val, int size) {
    int64_t res = 0;
    while (size-- > 0) { res = (res << 8) | (val & 0xff); val >>= 8; }
    return res;
}

// TokenField.getInstructionBytes: chunks of 4 bytes BE from the
// instruction stream at state.offset + bytestart..., then byteSwap when
// the field is little-endian.
int64_t tokenFieldBytes(Walk& w, const SlaPatExpr& e, CState* state) {
    int64_t res = 0;
    int size = e.byteend - e.bytestart + 1;
    int bs = e.bytestart;
    int64_t base = state ? state->offset : 0;
    int tmpsize = size;
    while (tmpsize >= 4) {
        uint32_t tmp = w.insnBytesAt(base, bs, 4);
        res = (res << 32) | (tmp & 0xffffffffll);
        bs += 4;
        tmpsize -= 4;
    }
    if (tmpsize > 0) {
        uint32_t tmp = w.insnBytesAt(base, bs, (unsigned)tmpsize);
        res = (res << (8 * tmpsize)) | (tmp & 0xffffffffll);
    }
    if (!e.bigendian) res = byteSwap64(res, size);
    return res;
}

// ContextField.getContextBytes (expr/ContextField.java).
int64_t contextFieldBytes(Walk& w, const SlaPatExpr& e) {
    int64_t res = 0;
    int bs = e.bytestart;
    int size = e.byteend - bs + 1;
    while (size >= 4) {
        uint32_t tmp = w.ctxBytes(bs, 4);
        res = (res << 32) | (tmp & 0xffffffffll);
        bs += 4;
        size = e.byteend - bs + 1;
    }
    if (size > 0) {
        uint32_t tmp = w.ctxBytes(bs, (unsigned)size);
        res = (res << (8 * size)) | (tmp & 0xffffffffll);
    }
    return res;
}

// NOTE: operand_exp (SlaPatKind::Operand) resolution does NOT use a
// downward tree search — Ghidra's ParserWalker.setOutOfBandState walks
// UP the ConstructState parent chain to the state whose constructor
// matches the referenced (table, ctor) pair. See evalPat below.

// The pattern expression a TripleSymbol exposes (getPatternExpression).
const SlaPatExpr* symPatternExpr(const SlaDecSymbol& s) {
    switch (s.kind) {
        case SlaSymKind::Value: case SlaSymKind::ValueMap:
        case SlaSymKind::Name: case SlaSymKind::VarnodeList:
        case SlaSymKind::Context: case SlaSymKind::Operand:
            return s.patExpr.get();
        case SlaSymKind::Start: return nullptr;  // implicit exprs below
        case SlaSymKind::End: return nullptr;
        case SlaSymKind::Next2: return nullptr;
        case SlaSymKind::Epsilon: case SlaSymKind::Varnode:
            return nullptr;  // ConstantValue(0)
        case SlaSymKind::Userop: case SlaSymKind::Subtable:
            return nullptr;
    }
    return nullptr;
}

int64_t evalPat(Walk& w, const SlaPatExpr& e, CState* state,
                int depth) {
    if (depth > 64) return 0;
    switch (e.kind) {
        case SlaPatKind::IntB: return e.val;
        case SlaPatKind::TokenField: {
            int64_t res = tokenFieldBytes(w, e, state);
            res >>= e.shift;
            int width = e.bitend - e.bitstart;
            return e.signbit ? signExtend(res, width) : zeroExtend(res, width);
        }
        case SlaPatKind::ContextField: {
            int64_t res = contextFieldBytes(w, e);
            res >>= e.shift;
            int width = e.bitend - e.bitstart;
            return e.signbit ? signExtend(res, width) : zeroExtend(res, width);
        }
        case SlaPatKind::Operand: {
            // OperandValue.getValue -> ParserWalker.setOutOfBandState
            // (expression/OperandValue.java + ParserWalker.java): the
            // referenced (table, ctorIndex, operandIndex) triple names
            // an operand of a constructor that appears as an ANCESTOR
            // (or self) of the current ConstructState — walk UP the
            // parent chain until pt->ct == ct; Ghidra stops at depth 0
            // and evaluates at offset 0 when not found.
            const SlaDecSymbol* tsym = w.spec.symbol(e.tableSym);
            if (!tsym || tsym->kind != SlaSymKind::Subtable ||
                e.ctorIndex >= tsym->ctors.size()) return 0;
            const SlaConstructor* ct = &tsym->ctors[e.ctorIndex];
            if (e.operandIndex < 0 ||
                e.operandIndex >= (int)ct->operands.size()) return 0;
            uint32_t osymId = ct->operands[e.operandIndex];
            const SlaDecSymbol* osym = w.spec.symbol(osymId);
            const SlaPatExpr* pex = nullptr;
            if (osym && osym->kind == SlaSymKind::Operand)
                pex = osym->defExpr ? osym->defExpr.get()
                                    : symPatternExpr(*osym);
            if (!pex && osym) pex = symPatternExpr(*osym);
            if (!pex) {
                // defSym.getPatternExpression()
                if (osym && osym->subsym) {
                    if (const SlaDecSymbol* ds = w.spec.symbol(osym->subsym))
                        pex = symPatternExpr(*ds);
                }
            }
            if (!pex) return 0;
            // setOutOfBandState: tempstate.offset =
            //   offsetBase < 0 ? pt.offset + sym.reloffset
            //                  : pt.subs[operandIndex].offset
            // tempstate.length = pt.length; ctor = ct.
            CState tmp;
            tmp.ct = const_cast<SlaConstructor*>(ct);
            CState* pt = state ? state : w.root;
            int guard = 0;
            while (pt && pt->ct != ct && guard++ < 512)
                pt = pt->parent;
            if (pt) {
                if (osym && osym->offsetbase < 0) {
                    tmp.offset = pt->offset + osym->reloffset;
                } else if (e.operandIndex < (int)pt->subs.size() &&
                           pt->subs[(size_t)e.operandIndex]) {
                    tmp.offset =
                        pt->subs[(size_t)e.operandIndex]->offset;
                } else {
                    tmp.offset = pt->offset +
                                 (osym ? osym->reloffset : 0);
                }
                tmp.length = pt->length;
            } else {
                tmp.offset = 0;
                tmp.length = 0;
            }
            return evalPat(w, *pex, &tmp, depth + 1);
        }
        case SlaPatKind::StartIns: return (int64_t)w.pc;
        case SlaPatKind::EndIns: return (int64_t)w.naddr;
        case SlaPatKind::Next2Ins: return (int64_t)w.n2addr;
        case SlaPatKind::Plus:
            return evalPat(w, *e.left, state, depth + 1) +
                   evalPat(w, *e.right, state, depth + 1);
        case SlaPatKind::Sub:
            return evalPat(w, *e.left, state, depth + 1) -
                   evalPat(w, *e.right, state, depth + 1);
        case SlaPatKind::Mult:
            return evalPat(w, *e.left, state, depth + 1) *
                   evalPat(w, *e.right, state, depth + 1);
        case SlaPatKind::LShift:
            return evalPat(w, *e.left, state, depth + 1)
                   << (evalPat(w, *e.right, state, depth + 1) & 63);
        case SlaPatKind::RShift:
            return evalPat(w, *e.left, state, depth + 1)
                   >> (evalPat(w, *e.right, state, depth + 1) & 63);
        case SlaPatKind::And:
            return evalPat(w, *e.left, state, depth + 1) &
                   evalPat(w, *e.right, state, depth + 1);
        case SlaPatKind::Or:
            return evalPat(w, *e.left, state, depth + 1) |
                   evalPat(w, *e.right, state, depth + 1);
        case SlaPatKind::Xor:
            return evalPat(w, *e.left, state, depth + 1) ^
                   evalPat(w, *e.right, state, depth + 1);
        case SlaPatKind::Div: {
            int64_t r = evalPat(w, *e.right, state, depth + 1);
            if (r == 0) {
                if (w.diags.size() < 32)
                    w.diags.push_back("pattern expression division by zero");
                return 0;   // Java throws; we degrade to 0 + note
            }
            return evalPat(w, *e.left, state, depth + 1) / r;
        }
        case SlaPatKind::Minus:
            return -evalPat(w, *e.unary, state, depth + 1);
        case SlaPatKind::Not:
            return ~evalPat(w, *e.unary, state, depth + 1);
    }
    return 0;
}

// Implicit pattern expressions for start/end/next2/epsilon/varnode
// symbols (their getPatternExpression).
int64_t symImplicitValue(Walk& w, const SlaDecSymbol& s, CState* state) {
    switch (s.kind) {
        case SlaSymKind::Start: return (int64_t)w.pc;
        case SlaSymKind::End: return (int64_t)w.naddr;
        case SlaSymKind::Next2: return (int64_t)w.n2addr;
        default: return 0;   // epsilon/varnode: ConstantValue(0)
    }
}

// PatternValue for a symbol (patval.getValue).
int64_t symPatternValue(Walk& w, const SlaDecSymbol& s, CState* state) {
    if (s.patExpr) return evalPat(w, *s.patExpr, state);
    return symImplicitValue(w, s, state);
}

// ---- PatternBlock matching (pattern/PatternBlock.isInstructionMatch /
// isContextMatch). mask[i]&data == val[i] per 32-bit word; val is stored
// pre-masked by the encoder (Ghidra compares unmasked).
bool blockInsnMatch(Walk& w, const SlaPatternBlock& b, int32_t stateOff) {
    if (b.nonzero <= 0) return b.nonzero == 0;
    // isInstructionMatch: absolute = state.offset + block.offset + 4i.
    int64_t base = (int64_t)stateOff + b.offset;
    for (size_t i = 0; i < b.mask.size(); ++i) {
        uint32_t data = w.insnBytes(base + 4 * (int64_t)i, 4);
        if ((b.mask[i] & data) != b.val[i]) return false;
    }
    return true;
}
bool blockCtxMatch(Walk& w, const SlaPatternBlock& b) {
    if (b.nonzero <= 0) return b.nonzero == 0;
    int64_t off = b.offset;
    for (size_t i = 0; i < b.mask.size(); ++i) {
        uint32_t data = w.ctxBytes(off + 4 * (int64_t)i, 4);
        if ((b.mask[i] & data) != b.val[i]) return false;
    }
    return true;
}

bool disjointMatch(Walk& w, const SlaDisjointPattern& p, int32_t stateOff,
                   std::vector<std::string>& diags) {
    switch (p.kind) {
        case SlaDisjointPattern::Kind::Instruct:
            return p.hasInstr && blockInsnMatch(w, p.instr, stateOff);
        case SlaDisjointPattern::Kind::Context:
            return p.hasCtx && blockCtxMatch(w, p.ctx);
        case SlaDisjointPattern::Kind::Combine:
            return (!p.hasInstr || blockInsnMatch(w, p.instr, stateOff)) &&
                   (!p.hasCtx || blockCtxMatch(w, p.ctx));
    }
    return false;
}

// ---- ConstTpl fix / fixSpace (template/ConstTpl.java) ----

// Space pointer size in bytes (AddressSpace.getPointerSize()); falls
// back to wordSize/4 — Ghidra stores 8*size bits; we keep sizeBytes.
int64_t spacePtrSize(const SlaDecodedSpec& spec, int64_t unique) {
    if (const SlaDecodedSpaceInfo* s = spec.space(unique)) {
        if (s->sizeBytes > 0) return s->sizeBytes;
        if (s->wordSize > 0) return s->wordSize;
    }
    return 4;
}
// AddressSpace.getAddressableUnitSize() — SleighLanguage builds
// GenericAddressSpace(name, 8*size, wordsize, ...), i.e. the unit size
// is the space's ATTRIB_WORDSIZE (default 1 for byte-addressable).
// NOT the pointer size: a 16-bit space is still byte granular.
int64_t spaceUnitSize(const SlaDecodedSpec& spec, int64_t unique) {
    if (const SlaDecodedSpaceInfo* s = spec.space(unique)) {
        if (s->wordSize > 0) return s->wordSize;
    }
    return 1;
}
uint64_t truncateOffset(const SlaDecodedSpec& spec, int64_t unique,
                        uint64_t off) {
    const SlaDecodedSpaceInfo* s = spec.space(unique);
    if (!s || s->sizeBytes <= 0 || s->sizeBytes >= 8) return off;
    return off & ((1ull << (8 * s->sizeBytes)) - 1);
}

// ConstTpl.fix(walker) -> int64.
int64_t constFix(Walk& w, const SlaConstTpl& c, CState* state,
                 const CState* /*unused*/) {
    switch (c.type) {
        case SlaConstType::Real:
        case SlaConstType::JRelative: return (int64_t)c.real;
        case SlaConstType::JStart: return (int64_t)w.pc;
        case SlaConstType::JNext: return (int64_t)w.naddr;
        case SlaConstType::JNext2: return (int64_t)w.n2addr;
        case SlaConstType::JCurSpace: return w.curSpaceUnique;
        case SlaConstType::JCurSpaceSize:
            return spacePtrSize(w.spec, w.curSpaceUnique);
        case SlaConstType::JFlowRef: return (int64_t)w.flowRef;
        case SlaConstType::JFlowRefSize:
            return spacePtrSize(w.spec, w.curSpaceUnique);
        case SlaConstType::JFlowDest: return (int64_t)w.flowDest;
        case SlaConstType::JFlowDestSize:
            return spacePtrSize(w.spec, w.curSpaceUnique);
        case SlaConstType::SpaceId: return c.spaceUnique;
        case SlaConstType::Handle: {
            // HANDLE select over the referenced operand-state handle
            // (ConstTpl.fix): dyn (offset_space != null) selects the
            // temp_* fields, static selects offset_*/space.
            if (state && c.handleIndex >= 0 &&
                (size_t)c.handleIndex < state->subs.size()) {
                const FixedHandle& h = state->subs[(size_t)c.handleIndex]->handle;
                switch (c.select) {
                    case kSelSpace:
                        return h.dyn ? h.tempSpaceUnique : h.spaceUnique;
                    case kSelOffset:
                        return (int64_t)(h.dyn ? h.tempOffset : h.offOffset);
                    case kSelSize: return h.size;
                    case kSelOffsetPlus: {
                        // If hand.space is NOT const: offset += (real&0xffff).
                        // If const: offset >>= 8*(real>>16).
                        bool spaceIsConst =
                            h.spaceUnique == w.constSpaceUnique;
                        if (!spaceIsConst) {
                            uint64_t base = h.dyn ? h.tempOffset
                                                  : h.offOffset;
                            return (int64_t)(base + (c.real & 0xffff));
                        }
                        uint64_t val = h.dyn ? h.tempOffset : h.offOffset;
                        val >>= 8 * (c.real >> 16);
                        return (int64_t)val;
                    }
                }
            }
            return 0;
        }
    }
    return 0;
}

// ConstTpl.fixSpace(walker) — space portion of a const.
int64_t constFixSpace(Walk& w, const SlaConstTpl& c, CState* state) {
    switch (c.type) {
        case SlaConstType::JCurSpace: return w.curSpaceUnique;
        case SlaConstType::SpaceId: return c.spaceUnique;
        case SlaConstType::JFlowRef: return w.curSpaceUnique;
        case SlaConstType::Handle: {
            if (state && c.handleIndex >= 0 &&
                (size_t)c.handleIndex < state->subs.size()) {
                const FixedHandle& h =
                    state->subs[(size_t)c.handleIndex]->handle;
                if (c.select == kSelSpace)
                    return h.dyn ? h.tempSpaceUnique : h.spaceUnique;
            }
            return -1;
        }
        default: return -1;
    }
}

// ConstTpl.fillinSpace — same space selection as fixSpace but only for
// the const types legal in a space position (J_CURSPACE, HANDLE+V_SPACE,
// SPACEID). Returns -1 when not a space const.
int64_t constFillinSpace(Walk& w, const SlaConstTpl& c, CState* state) {
    return constFixSpace(w, c, state);
}

// ConstTpl.fillinOffset — fills offset_space/offset_offset/offset_size/
// temp_space/temp_offset of `hand`. HANDLE copies the referenced
// handle's offset+temp fields verbatim; anything else is a static
// offset (offset_space = null).
void constFillinOffset(Walk& w, const SlaConstTpl& c, FixedHandle& hand,
                       CState* state, int64_t spaceUnique) {
    if (c.type == SlaConstType::Handle) {
        if (state && c.handleIndex >= 0 &&
            (size_t)c.handleIndex < state->subs.size() &&
            state->subs[(size_t)c.handleIndex]) {
            const FixedHandle& o =
                state->subs[(size_t)c.handleIndex]->handle;
            hand.dyn = o.dyn;
            hand.offSpaceUnique = o.offSpaceUnique;
            hand.offOffset = o.offOffset;
            hand.offSize = o.offSize;
            hand.tempSpaceUnique = o.tempSpaceUnique;
            hand.tempOffset = o.tempOffset;
            return;
        }
        hand.dyn = false;
        hand.offSpaceUnique = -1;
        hand.offOffset = 0;
        hand.offSize = 0;
        hand.tempSpaceUnique = -1;
        hand.tempOffset = 0;
        return;
    }
    hand.dyn = false;
    hand.offSpaceUnique = -1;   // offset_space = null
    int64_t off = constFix(w, c, state, state);
    hand.offOffset = truncateOffset(w.spec, spaceUnique, (uint64_t)off);
    hand.offSize = 0;
    hand.tempSpaceUnique = -1;
    hand.tempOffset = 0;
}

// HandleTpl.fix(FixedHandle, walker).
bool handleFix(Walk& w, const SlaHandleTpl& ht, FixedHandle& hand,
                CState* state, std::vector<std::string>& diags) {
    if (ht.ptrspace.type == SlaConstType::Real) {
        // Unstarred export: space + size + ptroffset (fillin*).
        hand.spaceUnique = constFillinSpace(w, ht.space, state);
        if (hand.spaceUnique < 0) { hand.setInvalid(); return false; }
        hand.size = (int64_t)constFix(w, ht.size, state, state);
        constFillinOffset(w, ht.ptroffset, hand, state, hand.spaceUnique);
        return true;
    }
    // Starred (pointer) export: space.fixSpace + size.fix +
    // ptroffset.fix + ptrspace.fixSpace (+ ptrsize/temp when non-const).
    hand.spaceUnique = constFixSpace(w, ht.space, state);
    if (hand.spaceUnique < 0) { hand.setInvalid(); return false; }
    hand.size = (int64_t)constFix(w, ht.size, state, state);
    hand.offOffset = (uint64_t)constFix(w, ht.ptroffset, state, state);
    int64_t ptrSp = constFixSpace(w, ht.ptrspace, state);
    if (ptrSp < 0) {
        // Ghidra ConstTpl.fixSpace THROWS for non-space const types
        // (anything but J_CURSPACE/SPACEID/J_FLOWREF/HANDLE+V_SPACE).
        // Degrade to a static offset but record the anomaly.
        diags.push_back("handle_tpl ptrspace is not a space const — "
                        "treated as static offset");
        hand.dyn = false;
        hand.offSpaceUnique = -1;
        hand.offSize = 0;
        hand.tempSpaceUnique = -1;
        hand.tempOffset = 0;
    } else if (ptrSp == w.constSpaceUnique) {
        // Pointer space turned out constant: static offset scaled by
        // the addressable unit size.
        hand.dyn = false;
        hand.offSpaceUnique = -1;
        hand.offOffset *= (uint64_t)spaceUnitSize(w.spec, hand.spaceUnique);
        hand.offOffset = truncateOffset(w.spec, hand.spaceUnique,
                                        (uint64_t)hand.offOffset);
        hand.offSize = 0;
        hand.tempSpaceUnique = -1;
        hand.tempOffset = 0;
    } else {
        hand.dyn = true;
        hand.offSpaceUnique = ptrSp;
        hand.offSize = (int64_t)constFix(w, ht.ptrsize, state, state);
        hand.tempSpaceUnique = constFixSpace(w, ht.tempSpace, state);
        hand.tempOffset = (uint64_t)constFix(w, ht.tempOffset, state, state);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Resolve pass (SleighInstructionPrototype.resolve)
// ---------------------------------------------------------------------------

// getOffset(i): i<0 -> state offset; else end (offset+length) of sibling i.
int64_t stateOffset(Walk& w, CState* state, int i) {
    if (i < 0) return state->offset;
    if ((size_t)i < state->subs.size() && state->subs[i])
        return state->subs[i]->offset + state->subs[i]->length;
    return state->offset;
}

const SlaDecSymbol* operandSym(const SlaDecodedSpec& spec,
                            const SlaConstructor& ct, int oper) {
    if (oper < 0 || oper >= (int)ct.operands.size()) return nullptr;
    return spec.symbol(ct.operands[(size_t)oper]);
}

// DecisionNode.resolve (sleigh/DecisionNode.java).
const SlaConstructor* resolveDecision(Walk& w, const SlaDecSymbol& subtable,
                                      const SlaDecisionNode& node,
                                      CState* state,
                                      std::vector<std::string>& diags) {
    if (node.bitsize == 0) {
        // Terminal: first matching disjoint pattern wins.
        for (const auto& pr : node.pairs) {
            if (pr.ctorIndex < 0 ||
                (size_t)pr.ctorIndex >= subtable.ctors.size()) continue;
            if (pr.pattern &&
                disjointMatch(w, *pr.pattern, state->offset, diags))
                return &subtable.ctors[(size_t)pr.ctorIndex];
        }
        diags.push_back("unable to resolve constructor in subtable '" +
                        subtable.name + "' at offset " +
                        std::to_string(state->offset));
        return nullptr;
    }
    uint32_t val;
    if (node.contextDecision) {
        val = w.ctxBits(node.startbit, node.bitsize);
    } else {
        val = w.insnBits(state->offset, node.startbit, node.bitsize);
    }
    if ((size_t)val >= node.children.size()) {
        diags.push_back("decision node value " + std::to_string(val) +
                        " out of range (" + std::to_string(node.children.size()) +
                        " children) in subtable '" + subtable.name + "'");
        return nullptr;
    }
    return resolveDecision(w, subtable, *node.children[val], state, diags);
}

// applyContext: ContextOp evaluates + writes a context word; Commit is
// recorded but has no effect on the current instruction's decode
// (flow commits apply to successor instructions).
void applyContext(Walk& w, const SlaConstructor& ct, CState* state) {
    for (const auto& cc : ct.ctx) {
        if (cc.kind == SlaCtxChangeKind::ContextOp && cc.expr) {
            int val = (int)evalPat(w, *cc.expr, state);
            val <<= cc.shift;
            w.setCtxWord(cc.wordIndex, (uint32_t)val, cc.mask);
        }
        // Commit: decoded structurally; no intra-instruction effect.
    }
}

// Recursive equivalent of the ParserWalker tree walk in
// SleighInstructionPrototype.resolve.
void resolveNode(Walk& w, const SlaDecodedSpec& spec, CState* state,
                 std::vector<std::string>& diags) {
    const SlaConstructor* ct = state->ct;
    if (!ct) return;
    const size_t numoper = ct->operands.size();
    // Ensure substate slots exist (they were allocated during descent).
    while (state->subs.size() < numoper)
        state->subs.push_back(std::make_unique<CState>());
    for (size_t oper = 0; oper < numoper; ++oper) {
        const SlaDecSymbol* sym = operandSym(spec, *ct, (int)oper);
        CState* child = state->subs[oper].get();
        child->parent = state;
        int64_t off = stateOffset(w, state, sym ? sym->offsetbase : -1);
        if (sym) off += sym->reloffset;
        child->offset = (int32_t)off;
        const SlaDecSymbol* triple =
            (sym && sym->subsym) ? spec.symbol(sym->subsym) : nullptr;
        if (triple && triple->kind == SlaSymKind::Subtable) {
            if (triple->hasDecision) {
                const SlaConstructor* subct =
                    resolveDecision(w, *triple, triple->decision, child,
                                    diags);
                if (subct) {
                    child->ct = subct;
                    applyContext(w, *subct, child);
                    resolveNode(w, spec, child, diags);
                    continue;
                }
                // fallthrough: unresolved -> placeholder
                diags.push_back("subtable '" + triple->name +
                                "' failed to resolve at offset " +
                                std::to_string(child->offset));
            } else {
                diags.push_back("subtable '" + triple->name +
                                "' has no decision tree");
            }
        }
        // Non-subtable / unresolved: placeholder with min length.
        child->length = sym ? sym->minlen : 0;
    }
    // calcCurrentLength: state length = max(minLength+offset,
    // children end) - offset.
    int64_t minLength = ct->minLength + state->offset;
    for (const auto& sub : state->subs)
        if (sub)
            minLength = std::max<int64_t>(minLength,
                                          sub->offset + sub->length);
    state->length = (int32_t)(minLength - state->offset);
}

// ---------------------------------------------------------------------------
// resolveHandles pass (SleighInstructionPrototype.resolveHandles)
// ---------------------------------------------------------------------------

void fillSymbolHandle(Walk& w, const SlaDecSymbol& triple, CState* child,
                      const SlaDecSymbol* operandSymForAlias,
                      std::vector<std::string>& diags);

void resolveHandlesNode(Walk& w, const SlaDecodedSpec& spec, CState* state,
                        std::vector<std::string>& diags) {
    const SlaConstructor* ct = state->ct;
    if (!ct) return;
    const size_t numoper = ct->operands.size();
    for (size_t oper = 0; oper < numoper; ++oper) {
        CState* child = state->subs[oper].get();
        if (!child) continue;
        const SlaDecSymbol* sym = operandSym(spec, *ct, (int)oper);
        const SlaDecSymbol* triple =
            (sym && sym->subsym) ? spec.symbol(sym->subsym) : nullptr;
        if (triple && triple->kind == SlaSymKind::Subtable) {
            // Descend: the substate has its own constructor + operands.
            resolveHandlesNode(w, spec, child, diags);
            continue;
        }
        if (triple) {
            fillSymbolHandle(w, *triple, child, sym, diags);
        } else if (sym && sym->defExpr) {
            int64_t res = evalPat(w, *sym->defExpr, child);
            child->handle.spaceUnique = w.constSpaceUnique;
            child->handle.dyn = false;
            child->handle.offOffset = (uint64_t)res;
            child->handle.size = 0;
        }
        // else: no defining symbol/expression -> handle stays invalid
    }
    // Constructor template result -> this state's handle
    // (resolveHandles: templ.getResult().fix(walker.getParentHandle())
    // where the walker is still positioned at this state).
    if (ct->hasTempl) {
        if (ct->templ.hasResult) {
            handleFix(w, ct->templ.result, state->handle, state, diags);
        } else {
            state->handle.setInvalid();
        }
    }
}

// getFixedHandle for each TripleSymbol kind.
void fillSymbolHandle(Walk& w, const SlaDecSymbol& triple, CState* child,
                      const SlaDecSymbol* operandSymForAlias,
                      std::vector<std::string>& diags) {
    FixedHandle& h = child->handle;
    switch (triple.kind) {
        case SlaSymKind::Varnode:
            h.spaceUnique = triple.vnSpaceUnique;
            h.dyn = false;
            h.offOffset = triple.vnOffset;
            h.size = triple.vnSize;
            return;
        case SlaSymKind::Value:
        case SlaSymKind::Name:
        case SlaSymKind::Context:
            // ValueSymbol.getFixedHandle: const space, offset = raw
            // pattern value, size 0. NameSymbol and ContextSymbol do
            // NOT override it — their tables/bits only affect print
            // and context bookkeeping, not the handle.
            h.spaceUnique = w.constSpaceUnique;
            h.dyn = false;
            h.offOffset = (uint64_t)symPatternValue(w, triple, child);
            h.size = 0;
            return;
        case SlaSymKind::ValueMap: {
            // ValueMapSymbol.getFixedHandle: the pattern value selects
            // an index into valueTable; the handle offset is the
            // SELECTED entry, not the raw pattern value.
            int64_t ind = symPatternValue(w, triple, child);
            int64_t val = 0;
            if (ind >= 0 && (size_t)ind < triple.valueTable.size()) {
                val = triple.valueTable[(size_t)ind];
            } else {
                diags.push_back("valuemap_sym '" + triple.name +
                                "' pattern value " + std::to_string(ind) +
                                " has no table entry");
            }
            h.spaceUnique = w.constSpaceUnique;
            h.dyn = false;
            h.offOffset = (uint64_t)val;
            h.size = 0;
            return;
        }
        case SlaSymKind::VarnodeList: {
            // VarnodeListSymbol.getFixedHandle: pattern value selects a
            // varnode_sym from varlist; the handle is that symbol's
            // fixed varnode (space/offset/size), dyn = false.
            int64_t ind = symPatternValue(w, triple, child);
            int32_t vsymId = -1;
            if (ind >= 0 && (size_t)ind < triple.varlist.size())
                vsymId = triple.varlist[(size_t)ind];
            const SlaDecSymbol* vs =
                (vsymId >= 0) ? w.spec.symbol((uint32_t)vsymId) : nullptr;
            if (vs && vs->kind == SlaSymKind::Varnode) {
                h.spaceUnique = vs->vnSpaceUnique;
                h.dyn = false;
                h.offOffset = vs->vnOffset;
                h.size = vs->vnSize;
            } else {
                h.setInvalid();
                diags.push_back("varlist_sym '" + triple.name +
                                "' pattern value " + std::to_string(ind) +
                                " has no varnode entry");
            }
            return;
        }
        case SlaSymKind::Start:
        case SlaSymKind::End:
        case SlaSymKind::Next2: {
            h.spaceUnique = w.curSpaceUnique;
            h.dyn = false;
            h.offOffset = (uint64_t)symImplicitValue(w, triple, child);
            h.size = spacePtrSize(w.spec, w.curSpaceUnique);
            return;
        }
        case SlaSymKind::Epsilon:
            h.spaceUnique = w.constSpaceUnique;
            h.dyn = false;
            h.offOffset = 0;
            h.size = 0;
            return;
        case SlaSymKind::Operand: {
            // OperandSymbol.getFixedHandle: copy the handle of operand
            // `hand` of the current constructor (sibling operand). The
            // packed operand's parent state is `child->parent`.
            CState* parent = child->parent;
            int hand = triple.hand;
            if (parent && hand >= 0 && (size_t)hand < parent->subs.size() &&
                parent->subs[(size_t)hand]) {
                h = parent->subs[(size_t)hand]->handle;
            } else {
                h.setInvalid();
                diags.push_back("operand_sym '" + triple.name +
                                "' alias target out of range");
            }
            return;
        }
        case SlaSymKind::Userop:
            h.setInvalid();
            diags.push_back("userop '" + triple.name +
                            "' has no resolvable value");
            return;
        case SlaSymKind::Subtable:
            h.setInvalid();   // handled by descent, never here
            return;
    }
}

// ---------------------------------------------------------------------------
// P-code emission (PcodeEmit.build/dump + OpTplWalker order)
// ---------------------------------------------------------------------------

struct Emit {
    Walk& w;
    const SlaDecodedSpec& spec;
    SlaDecodedInsn& out;
    std::vector<int64_t> labelOps;    // label index -> emitting op index
    std::vector<std::tuple<int, int64_t, int>> labelRefs;  // (opIdx,labelIdx,sizeBytes)
    int labelbase = 0;
    int labelcount = 0;

    Emit(Walk& ww, const SlaDecodedSpec& s, SlaDecodedInsn& o)
        : w(ww), spec(s), out(o) {}

    // VarnodeTpl.isDynamic: offset is HANDLE and the referenced
    // operand-state handle is dynamic.
    bool isDynamic(const SlaVarnodeTpl& vn, CState* state) const {
        if (vn.offset.type != SlaConstType::Handle || !state) return false;
        int hi = vn.offset.handleIndex;
        if (hi < 0 || (size_t)hi >= state->subs.size() || !state->subs[hi])
            return false;
        return state->subs[(size_t)hi]->handle.dyn;
    }
    bool isRelative(const SlaVarnodeTpl& vn) const {
        return vn.offset.type == SlaConstType::JRelative;
    }

    // generateLocation: resolve a varnode template to a concrete
    // SlaVarNode (space unique + offset + size).
    SlaVarNode genLocation(const SlaVarnodeTpl& vn, CState* state) {
        SlaVarNode r;
        r.spaceUnique = constFixSpace(w, vn.space, state);
        int64_t sz = constFix(w, vn.size, state, state);
        r.size = (int32_t)sz;
        uint64_t off = (uint64_t)constFix(w, vn.offset, state, state);
        if (r.spaceUnique == w.constSpaceUnique) {
            r.offset = off & kCalcMask[sz > 8 ? 8 : (sz < 0 ? 0 : sz)];
        } else if (w.uniqSpaceUnique >= 0 &&
                   r.spaceUnique == w.uniqSpaceUnique) {
            r.offset = off | w.uniqueoffset;
        } else {
            r.offset = truncateOffset(spec, r.spaceUnique, off);
        }
        return r;
    }

    // generatePointer for a dynamic varnode (PcodeEmit.generatePointer):
    // the pointer varnode is (hand.offset_space, hand.offset_offset,
    // hand.offset_size); returns hand.space — the space pointed INTO.
    // V_OFFSET_PLUS is NOT folded in here: PcodeEmit emits a separate
    // INT_ADD into a unique-space runtime temp (generatePointerAdd)
    // and uses that temp as the pointer — see emitPointerAdd.
    int64_t genPointer(const SlaVarnodeTpl& vn, CState* state,
                       SlaVarNode& ptr) {
        int hi = vn.offset.handleIndex;
        const FixedHandle& h = state->subs[(size_t)hi]->handle;
        // PcodeEmit uses hand.offset_size verbatim (calc_mask[size]);
        // negative sizes are clamped to 0 like genLocation's guard.
        int64_t psz = h.offSize < 0 ? 0 : h.offSize;
        ptr.size = (int32_t)psz;
        uint64_t off = h.offOffset;
        int64_t sp = h.offSpaceUnique;
        if (sp == w.constSpaceUnique || sp < 0) {
            ptr.spaceUnique = w.constSpaceUnique;
            ptr.offset = off & kCalcMask[psz > 8 ? 8 : (psz < 0 ? 0 : psz)];
        } else if (sp == w.uniqSpaceUnique && w.uniqSpaceUnique >= 0) {
            ptr.spaceUnique = sp;
            ptr.offset = off | w.uniqueoffset;
        } else {
            ptr.spaceUnique = sp;
            ptr.offset = truncateOffset(spec, sp, off);
        }
        return h.spaceUnique;   // space pointed into
    }

    // PcodeEmit.generatePointerAdd: pointer += (real & 0xffff), computed
    // as INT_ADD into a unique-space runtime temp varnode; returns the
    // adjusted pointer varnode. offsetPlus == 0 -> no-op (returns ptr).
    // The temp uses a reserved unique-space offset (Ghidra uses
    // UniqueLayout.RUNTIME_BITRANGE_EA — a fixed runtime slot that is
    // never a template varnode).
    static constexpr uint64_t kPtrAddTempOffset = 0x0000FFFF0000ull;
    SlaVarNode emitPointerAdd(const SlaVarnodeTpl& vn,
                              const SlaVarNode& ptr) {
        uint64_t plus = vn.offset.real & 0xffff;
        if (plus == 0) return ptr;
        SlaVarNode addend;
        addend.spaceUnique = w.constSpaceUnique;
        addend.offset = plus;
        addend.size = ptr.size;
        SlaVarNode sum;
        sum.spaceUnique = (w.uniqSpaceUnique >= 0)
                              ? w.uniqSpaceUnique : kSlaSpaceJoinUnique;
        sum.offset = kPtrAddTempOffset;
        sum.size = ptr.size;
        emitOp(19 /*INT_ADD*/, true, sum, {ptr, addend});
        return sum;
    }

    size_t emitOp(int opcode, bool hasOut, const SlaVarNode& outv,
                  const std::vector<SlaVarNode>& inv) {
        SlaResolvedOp op;
        op.opcode = opcode;
        op.hasOutput = hasOut;
        op.out = outv;
        op.in = inv;
        out.ops.push_back(std::move(op));
        return out.ops.size() - 1;
    }

    // dump(OpTpl): resolve inputs (expanding dynamic varnodes to LOAD),
    // then the op itself (expanding dynamic outputs to STORE).
    void dumpOp(const SlaOpTpl& opt, CState* state) {
        std::vector<SlaVarNode> incache(opt.inputs.size());
        bool anyDyn = false;
        for (size_t i = 0; i < opt.inputs.size(); ++i) {
            const SlaVarnodeTpl& vn = opt.inputs[i];
            if (isDynamic(vn, state)) {
                anyDyn = true;
                SlaVarNode dest = genLocation(vn, state);   // temp storage
                SlaVarNode ptr;
                int64_t pointedSpace = genPointer(vn, state, ptr);
                // V_OFFSET_PLUS: adjusted pointer computed first
                // (PcodeEmit.generatePointerAdd), then LOAD uses it.
                if (vn.offset.select == kSelOffsetPlus)
                    ptr = emitPointerAdd(vn, ptr);
                // LOAD(spaceid=pointedSpace, ptr) -> dest
                SlaVarNode spaceid;
                spaceid.spaceUnique = w.constSpaceUnique;
                spaceid.offset = (uint64_t)pointedSpace;
                spaceid.size = 4;
                emitOp(2 /*LOAD*/, true, dest, {spaceid, ptr});
                incache[i] = dest;
            } else {
                incache[i] = genLocation(vn, state);
            }
        }
        // isRelative on input0: label reference patch (recorded, patched
        // in resolveRelatives).
        bool relRef = false;
        int64_t labelIdx = 0;
        int relSize = 0;
        if (!opt.inputs.empty() && isRelative(opt.inputs[0])) {
            relRef = true;
            incache[0].offset += (uint64_t)labelbase;
            labelIdx = (int64_t)incache[0].offset;
            relSize = incache[0].size;
        }
        size_t mainIdx = out.ops.size();
        if (opt.hasOutput) {
            SlaVarNode outv;
            if (isDynamic(opt.output, state)) {
                outv = genLocation(opt.output, state);
                emitOp(opt.opcode, true, outv, incache);
                SlaVarNode ptr;
                int64_t pointedSpace = genPointer(opt.output, state, ptr);
                // V_OFFSET_PLUS: pointer adjusted via INT_ADD temp
                // AFTER the main op, BEFORE the STORE (PcodeEmit.dump).
                if (opt.output.offset.select == kSelOffsetPlus)
                    ptr = emitPointerAdd(opt.output, ptr);
                SlaVarNode spaceid;
                spaceid.spaceUnique = w.constSpaceUnique;
                spaceid.offset = (uint64_t)pointedSpace;
                spaceid.size = 4;
                emitOp(3 /*STORE*/, false, {}, {spaceid, ptr, outv});
            } else {
                outv = genLocation(opt.output, state);
                emitOp(opt.opcode, true, outv, incache);
            }
        } else {
            emitOp(opt.opcode, false, {}, incache);
        }
        if (relRef) {
            labelRefs.emplace_back((int)mainIdx, labelIdx, relSize);
        }
        (void)anyDyn;
    }

    void setLabel(const SlaOpTpl& opt) {
        // PTRADD placeholder: labeldef[labelIndex] = numOps (the NEXT op
        // index, i.e. ops.size() before the following dump).
        int64_t idx = (int64_t)opt.inputs[0].offset.real + labelbase;
        if (idx < 0) idx = 0;
        if ((size_t)idx >= labelOps.size())
            labelOps.resize((size_t)idx + 1, -1);
        labelOps[(size_t)idx] = (int64_t)out.ops.size();
    }

    // appendBuild: MULTIEQUAL operand index -> subtable operand's ctor.
    void appendBuild(const SlaOpTpl& bld, CState* state,
                     int secnum) {
        int64_t index = (int64_t)bld.inputs[0].offset.real;
        const SlaConstructor* ct = state->ct;
        if (!ct || index < 0 || index >= (int64_t)ct->operands.size())
            return;
        const SlaDecSymbol* osym = spec.symbol(ct->operands[(size_t)index]);
        const SlaDecSymbol* tsym =
            (osym && osym->subsym) ? spec.symbol(osym->subsym) : nullptr;
        if (!tsym || tsym->kind != SlaSymKind::Subtable) return;
        if ((size_t)index >= state->subs.size() || !state->subs[index] ||
            !state->subs[index]->ct) return;
        CState* sub = state->subs[(size_t)index].get();
        if (secnum >= 0) {
            const SlaConstructTpl* t = nullptr;
            for (auto& nv : sub->ct->named)
                if (nv.first == secnum) { t = &nv.second; break; }
            if (t) {
                build(*t, sub, secnum);
            } else {
                // PcodeEmit.appendBuild: missing named section falls
                // back to buildEmpty (recurse into subtable operands).
                buildEmpty(sub->ct, sub, secnum);
            }
        } else {
            if (sub->ct->hasTempl) {
                build(sub->ct->templ, sub, -1);
            } else {
                out.diagnostics.push_back(
                    "operand subtable '" + tsym->name +
                    "' ctor has no main construct_tpl — MULTIEQUAL "
                    "emitted nothing");
            }
        }
    }

    // PcodeEmit.buildEmpty: for each operand that resolves to a
    // subtable ctor, emit its named section (or recurse when absent).
    void buildEmpty(const SlaConstructor* ct, CState* state, int secnum) {
        if (!ct) return;
        for (size_t i = 0; i < ct->operands.size(); ++i) {
            const SlaDecSymbol* osym = spec.symbol(ct->operands[i]);
            const SlaDecSymbol* tsym =
                (osym && osym->subsym) ? spec.symbol(osym->subsym)
                                       : nullptr;
            if (!tsym || tsym->kind != SlaSymKind::Subtable) continue;
            if (i >= state->subs.size() || !state->subs[i] ||
                !state->subs[i]->ct) continue;
            CState* sub = state->subs[i].get();
            const SlaConstructTpl* t = nullptr;
            for (auto& nv : sub->ct->named)
                if (nv.first == secnum) { t = &nv.second; break; }
            if (t) build(*t, sub, secnum);
            else buildEmpty(sub->ct, sub, secnum);
        }
    }

    void build(const SlaConstructTpl& t, CState* state, int secnum) {
        int oldbase = labelbase;
        labelbase = labelcount;
        labelcount += t.numLabels;
        for (const auto& op : t.ops) {
            switch (op.opcode) {
                case kOpMultiequal:
                    appendBuild(op, state, secnum);
                    break;
                case kOpIndirect:
                    out.diagnostics.push_back(
                        "INDIRECT (delay-slot) p-code directive is not "
                        "supported — op skipped");
                    break;
                case kOpPtrAdd:
                    if (!op.inputs.empty()) setLabel(op);
                    break;
                case kOpPtrSub:
                    out.diagnostics.push_back(
                        "PTRSUB (cross-build) p-code directive is not "
                        "supported — op skipped");
                    break;
                default:
                    dumpOp(op, state);
                    break;
            }
        }
        labelbase = oldbase;
    }

    // resolveRelatives (PcodeEmitObjects): patch label references.
    void resolveRelatives() {
        for (auto& [opIdx, labelIdx, sizeBytes] : labelRefs) {
            if (labelIdx < 0 || (size_t)labelIdx >= labelOps.size() ||
                labelOps[(size_t)labelIdx] < 0) {
                out.diagnostics.push_back(
                    "p-code label reference to undefined label");
                continue;
            }
            int64_t res = labelOps[(size_t)labelIdx] - opIdx;
            uint64_t mask = ~0ull;
            if (sizeBytes < 8)
                mask = (sizeBytes <= 0) ? 0
                                        : ((1ull << (sizeBytes * 8)) - 1);
            if (opIdx >= 0 && (size_t)opIdx < out.ops.size() &&
                !out.ops[(size_t)opIdx].in.empty())
                out.ops[(size_t)opIdx].in[0].offset =
                    (uint64_t)res & mask;
        }
    }
};

// Defined in the format section below (same anonymous namespace).
std::string renderPrint(Walk& w, const SlaConstructor& ct, CState* state,
                        int depth);
std::string printSymbolValue(Walk& w, const SlaDecSymbol& s, CState* state,
                             int depth);

}  // namespace

Result<SlaDecodedInsn> decodeSlaInstruction(const SlaDecodedSpec& spec,
                                            const SlaInsnInput& in) {
    SlaDecodedInsn out;
    if (!spec.rootSubtable) {
        return Result<SlaDecodedInsn>::failure(
            ".sla spec has no 'instruction' subtable in global scope");
    }
    Walk w{spec, in};
    w.pc = in.pc;
    w.curSpaceUnique = in.curSpaceUnique;
    w.ctx = in.contextWords;
    w.bigEndian = spec.bigEndian;
    w.uniqueoffset = (uint64_t)((in.pc & (Addr)spec.uniqMask) << 8);
    // const space is unique 0; unique space = first Unique-kind space.
    w.uniqSpaceUnique = -1;
    for (const auto& s : spec.spaces)
        if (s.kind == SlaSpaceKind::Unique) { w.uniqSpaceUnique = s.unique; break; }
    // Default curSpace: caller override, else defaultSpace name match,
    // else first Ram/Register space.
    if (w.curSpaceUnique < 0) {
        for (const auto& s : spec.spaces) {
            if (!spec.defaultSpace.empty() && s.name == spec.defaultSpace) {
                w.curSpaceUnique = s.unique; break;
            }
        }
        if (w.curSpaceUnique < 0) {
            for (const auto& s : spec.spaces)
                if (s.kind == SlaSpaceKind::Ram ||
                    s.kind == SlaSpaceKind::Register) {
                    w.curSpaceUnique = s.unique; break;
                }
        }
        if (w.curSpaceUnique < 0) w.curSpaceUnique = w.constSpaceUnique;
    }

    CState rootStore;
    CState* root = &rootStore;
    w.root = root;
    root->offset = 0;

    // resolve(): root decision tree.
    const SlaConstructor* ct = nullptr;
    if (spec.rootSubtable->hasDecision) {
        ct = resolveDecision(w, *spec.rootSubtable, spec.rootSubtable->decision,
                             root, out.diagnostics);
    } else {
        out.diagnostics.push_back("'instruction' subtable has no "
                                  "decision tree");
    }
    if (!ct) {
        return Result<SlaDecodedInsn>::failure(
            "no constructor resolved for instruction bytes at pc=0x" +
            std::to_string(in.pc) +
            (out.diagnostics.empty() ? ""
                                     : " (" + out.diagnostics.back() + ")"));
    }
    root->ct = ct;
    applyContext(w, *ct, root);
    root->subs.resize(ct->operands.size());
    for (auto& s : root->subs) s = std::make_unique<CState>();
    resolveNode(w, spec, root, out.diagnostics);
    out.length = (uint32_t)std::max<int32_t>(root->length, 0);

    // Post-resolve addresses (naddr needs the final length).
    w.naddr = in.next1 ? in.next1 : (Addr)(in.pc + out.length);
    w.n2addr = in.next2 ? in.next2 : (Addr)(w.naddr + out.length);
    w.flowRef = in.flowRef ? in.flowRef : w.naddr;
    w.flowDest = in.flowDest ? in.flowDest : in.pc;

    // resolveHandles pass.
    resolveHandlesNode(w, spec, root, out.diagnostics);

    // resolveFinalFallthrough only fires under p-code overrides, which
    // .sla files do not carry — skipped (PcodeEmit.resolveFinalFallthrough).

    // Emit p-code: ONLY the root constructor's main template is built;
    // operand templates are inlined at MULTIEQUAL(60) positions by
    // appendBuild (SIP.getPcode -> emit.build(root templ)).
    Emit em(w, spec, out);
    em.labelOps.reserve(64);
    if (ct->hasTempl) em.build(ct->templ, root, -1);
    else
        out.diagnostics.push_back(
            "mnemonic constructor has no main construct_tpl");
    em.resolveRelatives();
    out.rootSymbol = spec.rootSubtable;
    out.ctor = ct;
    // ctorPath: chain of constructors from root to leaves (document order
    // of first resolution — we record the mnemonic ctor plus operand
    // subtable ctors encountered).
    out.ctorPath.push_back(ct);
    // Collect operand infos for the mnemonic constructor and render the
    // mnemonic while the resolved ConstructState tree is still alive.
    out.mnemonic = renderPrint(w, *ct, root, 0);
    out.operands.reserve(ct->operands.size());
    for (size_t i = 0; i < ct->operands.size(); ++i) {
        SlaInsnOperandInfo oi;
        if (const SlaDecSymbol* os = spec.symbol(ct->operands[i])) {
            oi.name = os->name;
            if (i < root->subs.size() && root->subs[i])
                oi.text = printSymbolValue(
                    w, *os, root->subs[i].get(), 0);
            if (os->subsym) {
                if (const SlaDecSymbol* ts = spec.symbol(os->subsym)) {
                    oi.isSubtable = ts->kind == SlaSymKind::Subtable;
                    if (root->subs[i] && root->subs[i]->ct)
                        out.ctorPath.push_back(root->subs[i]->ct);
                }
            }
        }
        out.operands.push_back(std::move(oi));
    }
    return Result<SlaDecodedInsn>::success(std::move(out));
}

// ---------------------------------------------------------------------------
// formatSlaInsn — Constructor.print pieces
// ---------------------------------------------------------------------------

namespace {

// ---------------------------------------------------------------------------
// .pspec default_symbols / default_memory_blocks view (v10)
// ---------------------------------------------------------------------------
//
// Resolved once per SlaDecodedSpec (lazily, same discipline as
// slaRegFileFor: the pspec must be attached before the first
// decode/format/lift use). Address attributes resolve as:
//   "[<space>:]<hex>"  -> the .sla space with that NAME
//   "<hex>" (bare)     -> the spec's data space (pspec <data_space>,
//                         else defaultSpace, else first ram/register —
//                         the same rule LiftCtx::dataSpaceUnique uses)
// "next"/unparseable/unknown-space entries are dropped.

// The "ordinary data space" unique number, -1 when the spec declares
// none. Shared by the view builder and LiftCtx::dataSpaceUnique.
int64_t slaDefaultDataSpaceUnique(const SlaDecodedSpec& spec) {
    int64_t u = -1;
    // .pspec <data_space> (v9) is Ghidra's defaultDataSpace — the
    // authoritative "ordinary data space"; it wins over the .sla
    // default space.
    if (spec.hasPspec && spec.pspec.hasDataSpace)
        for (const auto& s : spec.spaces)
            if (s.name == spec.pspec.dataSpace) { u = s.unique; break; }
    if (u < 0 && !spec.defaultSpace.empty())
        for (const auto& s : spec.spaces)
            if (s.name == spec.defaultSpace) { u = s.unique; break; }
    if (u < 0)
        for (const auto& s : spec.spaces)
            if (s.kind == SlaSpaceKind::Ram ||
                s.kind == SlaSpaceKind::Register) { u = s.unique; break; }
    return u;
}

int64_t slaPspecSpaceUnique(const SlaDecodedSpec& spec,
                            const std::string& name) {
    if (name.empty()) return slaDefaultDataSpaceUnique(spec);
    for (const auto& s : spec.spaces)
        if (s.name == name) return s.unique;
    return -1;
}

struct SlaPspecView {
    // (spaceUnique, offset) -> symbol. std::map: lookups are rare
    // (only fixed-address operands) and the table is small.
    std::map<std::pair<int64_t, uint64_t>, SlaPspecSymbolEnt> syms;
    // All resolved blocks, document order preserved per space; the
    // containment scan is over a handful of entries.
    std::vector<SlaPspecBlockEnt> blocks;
};

SlaPspecView* slaPspecViewFor(const SlaDecodedSpec* s) {
    static std::mutex mu;
    {
        std::lock_guard<std::mutex> lock(mu);
        if (s->pspecViewCache)
            return static_cast<SlaPspecView*>(s->pspecViewCache.get());
    }
    // Build outside the lock (read-only on spec), then publish into
    // the spec-owned cache; racing builders produce identical content
    // (same pattern as slaRegFileFor).
    auto v = std::make_unique<SlaPspecView>();
    if (s->hasPspec) {
        for (const auto& sym : s->pspec.defaultSymbols) {
            const SleighPspecAddress a =
                parseSleighPspecAddress(sym.address);
            if (!a.ok || sym.name.empty()) continue;
            const int64_t u =
                slaPspecSpaceUnique(*s, a.space);
            if (u < 0) continue;
            SlaPspecSymbolEnt e;
            e.spaceUnique = u;
            e.offset = a.offset;
            parseSleighPspecNumber(sym.size, e.size);
            e.name = sym.name;
            e.entry = sym.entry;
            e.type = sym.type;
            // First pspec entry wins on duplicate (space,offset).
            v->syms.emplace(std::make_pair(u, a.offset), std::move(e));
        }
        for (const auto& b : s->pspec.memoryBlocks) {
            const SleighPspecAddress a =
                parseSleighPspecAddress(b.startAddress);
            uint64_t len = 0;
            if (!a.ok || b.name.empty() ||
                !parseSleighPspecNumber(b.length, len) || len == 0)
                continue;
            const int64_t u = slaPspecSpaceUnique(*s, a.space);
            if (u < 0) continue;
            SlaPspecBlockEnt e;
            e.spaceUnique = u;
            e.start = a.offset;
            e.length = len;
            e.name = b.name;
            e.initialized = b.initialized;
            e.mode = b.mode;
            e.overlay = b.overlay;
            v->blocks.push_back(std::move(e));
        }
    }
    {
        std::lock_guard<std::mutex> lock(mu);
        if (!s->pspecViewCache)
            s->pspecViewCache = std::shared_ptr<void>(std::move(v));
        return static_cast<SlaPspecView*>(s->pspecViewCache.get());
    }
}

// " /* NAME */" (exact symbol) or " /* in NAME */" (containing memory
// block) suffix for an operand whose resolved handle is a FIXED
// non-const-space address; "" otherwise. The handle — not the printed
// digits — decides: const-space handles are immediates and never
// annotate, which is what keeps "LDA #0x2a" clean while "STA 0x105"
// picks up its block.
std::string pspecOperandSuffix(Walk& w, const CState* state) {
    if (!state || !w.spec.hasPspec) return {};
    const FixedHandle& h = state->handle;
    if (h.isInvalid() || h.dyn) return {};
    const int64_t su = h.spaceUnique;
    if (su < 0 || su == w.constSpaceUnique) return {};
    const SlaDecodedSpaceInfo* si = w.spec.space(su);
    if (!si || si->kind == SlaSpaceKind::Const ||
        si->kind == SlaSpaceKind::Unique)
        return {};
    SlaPspecView* v = slaPspecViewFor(&w.spec);
    if (!v) return {};
    const uint64_t off = h.offOffset;
    const auto it = v->syms.find(std::make_pair(su, off));
    if (it != v->syms.end() && !it->second.name.empty())
        return " /* " + it->second.name + " */";
    for (const auto& b : v->blocks)
        if (b.spaceUnique == su && off >= b.start &&
            off - b.start < b.length)
            return " /* in " + b.name + " */";
    return {};
}

// Render one operand symbol's value (TripleSymbol.print approximations).
std::string printSymbolValue(Walk& w, const SlaDecSymbol& s, CState* state,
                             int depth);

std::string hexU(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  (unsigned long long)v);
    return buf;
}

std::string printSymbolValue(Walk& w, const SlaDecSymbol& s, CState* state,
                             int depth) {
    if (depth > 8) return "...";
    switch (s.kind) {
        case SlaSymKind::Varnode: return s.name;
        case SlaSymKind::Value: case SlaSymKind::Context: {
            int64_t v = symPatternValue(w, s, state);
            // pspec suffix: only fires for fixed non-const-space
            // handles (real addresses); const-space immediates skip.
            const std::string suf = pspecOperandSuffix(w, state);
            if (v < 0)
                return "-0x" + hexU((uint64_t)(-v)).substr(2) + suf;
            return hexU((uint64_t)v) + suf;
        }
        case SlaSymKind::ValueMap: {
            // ValueMapSymbol.print: hex of the SELECTED table entry.
            int64_t ind = symPatternValue(w, s, state);
            const std::string suf = pspecOperandSuffix(w, state);
            if (ind >= 0 && (size_t)ind < s.valueTable.size()) {
                int64_t v = s.valueTable[(size_t)ind];
                if (v < 0)
                    return "-0x" + hexU((uint64_t)(-v)).substr(2) + suf;
                return hexU((uint64_t)v) + suf;
            }
            return "?";
        }
        case SlaSymKind::Name: {
            // NameSymbol.print: the selected name-table STRING itself
            // (this is how register names reach the mnemonic).
            int64_t ind = symPatternValue(w, s, state);
            if (ind >= 0 && (size_t)ind < s.nameTable.size() &&
                !s.nameTable[(size_t)ind].empty())
                return s.nameTable[(size_t)ind];
            return "?";
        }
        case SlaSymKind::VarnodeList: {
            // VarnodeListSymbol.print: the selected varnode_sym's name.
            int64_t ind = symPatternValue(w, s, state);
            if (ind >= 0 && (size_t)ind < s.varlist.size()) {
                int32_t vsymId = s.varlist[(size_t)ind];
                if (vsymId >= 0) {
                    if (const SlaDecSymbol* vs =
                            w.spec.symbol((uint32_t)vsymId))
                        return vs->name;
                }
            }
            return "?";
        }
        case SlaSymKind::Start: case SlaSymKind::End:
        case SlaSymKind::Next2: {
            // Start/End/Next2 handles live in curSpace (the data space)
            // — the classic absolute-address operand kind, so the pspec
            // symbol/block suffix applies here most often.
            const std::string suf = pspecOperandSuffix(w, state);
            return hexU((uint64_t)symImplicitValue(w, s, state)) + suf;
        }
        case SlaSymKind::Epsilon: return "0";
        case SlaSymKind::Operand: {
            // OperandSymbol.print (symbol/OperandSymbol.java): the
            // caller has already descended to this operand's substate
            // (equivalent to pushOperand(hand) — `state` IS that
            // substate). Then:
            //   * subsym is a SubtableSymbol -> print the constructor
            //     resolved at this substate (walker.getConstructor());
            //   * other defining triple -> triple.print(walker) at the
            //     operand substate;
            //   * no triple -> defexp.getValue(walker) rendered as hex.
            const SlaDecSymbol* triple =
                s.subsym ? w.spec.symbol(s.subsym) : nullptr;
            if (triple && triple->kind == SlaSymKind::Subtable) {
                if (state && state->ct) {
                    std::string text =
                        renderPrint(w, *state->ct, state, depth + 1);
                    // The subtable's leaf operands print const-space
                    // values, so they never self-annotate; the
                    // operand's semantic address is the resolved
                    // ctor's RESULT handle (state->handle). When that
                    // is a fixed non-const-space address, append the
                    // pspec symbol/block suffix to the rendered text
                    // ("STA 0x100 /* in STACK */"). Guard against
                    // empty renders and leaves that already annotated.
                    if (!text.empty() && text.find("/*") == std::string::npos)
                        text += pspecOperandSuffix(w, state);
                    return text;
                }
                return triple->name;
            }
            if (triple)
                return printSymbolValue(w, *triple, state, depth + 1);
            CState evalState;
            evalState.offset = state ? state->offset : 0;
            evalState.length = state ? state->length : 0;
            if (state) evalState.handle = state->handle;
            CState* evalAt = state ? state : &evalState;
            if (s.defExpr) {
                int64_t v = evalPat(w, *s.defExpr, evalAt);
                return v < 0 ? "-0x" + hexU((uint64_t)(-v)).substr(2)
                             : hexU((uint64_t)v);
            }
            if (s.patExpr && s.patExpr->kind != SlaPatKind::Operand) {
                int64_t v = evalPat(w, *s.patExpr, evalAt);
                return v < 0 ? "-0x" + hexU((uint64_t)(-v)).substr(2)
                             : hexU((uint64_t)v);
            }
            return s.name;
        }
        case SlaSymKind::Userop: return s.name;
        case SlaSymKind::Subtable: return s.name;
    }
    return s.name;
}

// Render the mnemonic constructor's print pieces. Operand i refers to
// ct->operands[i]; its resolved substate supplies the value context.
std::string renderPrint(Walk& w, const SlaConstructor& ct, CState* state,
                        int depth = 0) {
    if (depth > 8) return "";
    std::string res;
    for (const auto& p : ct.print) {
        if (!p.isOperand) { res += p.text; continue; }
        int oi = p.operand;
        if (oi < 0 || oi >= (int)ct.operands.size()) continue;
        const SlaDecSymbol* os = w.spec.symbol(ct.operands[(size_t)oi]);
        if (!os) continue;
        // OperandSymbol.print: pushOperand(hand) then print the
        // defining symbol/expression at the operand's own offset.
        CState* sub = (state && (size_t)oi < state->subs.size())
                          ? state->subs[(size_t)oi].get()
                          : nullptr;
        CState evalState;
        evalState.offset = sub ? sub->offset : (state ? state->offset : 0);
        evalState.length = sub ? sub->length : 0;
        if (sub) evalState.handle = sub->handle;
        res += printSymbolValue(w, *os, sub ? sub : &evalState, depth + 1);
    }
    return res;
}

}  // namespace

std::string formatSlaInsn(const SlaDecodedSpec& spec,
                          const SlaDecodedInsn& insn) {
    // decodeSlaInstruction renders the mnemonic while the resolved
    // ConstructState tree is alive; externally-constructed
    // SlaDecodedInsn values fall back to a stateless re-render.
    if (!insn.mnemonic.empty()) return insn.mnemonic;
    if (!insn.ctor) return "?";
    SlaInsnInput dummy;
    dummy.bytes = {};
    dummy.pc = 0;
    Walk w{spec, dummy};
    w.curSpaceUnique = 0;
    w.ctx = {};
    return renderPrint(w, *insn.ctor, nullptr);
}

// ---------------------------------------------------------------------------
// .pspec program-model queries (v10)
// ---------------------------------------------------------------------------

const SlaPspecSymbolEnt* slaPspecSymbolAt(const SlaDecodedSpec& spec,
                                        int64_t spaceUnique,
                                        uint64_t offset) {
    if (!spec.hasPspec) return nullptr;
    SlaPspecView* v = slaPspecViewFor(&spec);
    if (!v) return nullptr;
    const auto it =
        v->syms.find(std::make_pair(spaceUnique, offset));
    return it == v->syms.end() ? nullptr : &it->second;
}

const SlaPspecBlockEnt* slaPspecBlockAt(const SlaDecodedSpec& spec,
                                      int64_t spaceUnique,
                                      uint64_t offset) {
    if (!spec.hasPspec) return nullptr;
    SlaPspecView* v = slaPspecViewFor(&spec);
    if (!v) return nullptr;
    // First containing block in pspec document order.
    for (const auto& b : v->blocks)
        if (b.spaceUnique == spaceUnique && offset >= b.start &&
            offset - b.start < b.length)
            return &b;
    return nullptr;
}

// ===========================================================================
// Lift: resolved p-code -> dc IR
// ===========================================================================
namespace {

// ---------------------------------------------------------------------------
// Per-spec architectural register file (.sla varnode -> IR reg + name)
// ---------------------------------------------------------------------------
//
// The packed symbol table carries a VarnodeSymbol for every architectural
// register (and context register: pc/flags live in the same register-kind
// spaces — verified on riscv/6502/z80 .sla files). Each such symbol fixes
// a (space unique, offset, size) triple plus a printable name. We assign
// every named register varnode a stable IR id up front — kSlaRegIdBase +
// declaration order — so ArchInfo::regs (built by slaArchInfo) and the
// lift agree on ids AND names: regName() prints "a0"/"ra"/"A"/"PC"
// instead of the old tmpN_512 pseudo-spelling (the 0xA000 ids decode
// through regName's >=0x2000 SSA-split branch when they are absent from
// arch.regs).
//
// Lookup order in varExpr: exact (space,offset,size) match, then a
// size-agnostic (space,offset) match (sub-register views like z80 AF vs
// F/A, or a p-code varnode whose access width differs from the symbol's
// declared size), then a fresh id appended after the named block.
struct SlaRegFile {
    std::mutex mu;
    std::unordered_map<uint64_t, uint32_t> byTriple;
    std::unordered_map<uint64_t, uint32_t> bySpaceOff;
    std::unordered_map<uint32_t, std::string> names;
    uint32_t next = kSlaRegIdBase;
};

// Hash keys: full varnode triple and the size-agnostic (space,offset)
// pair. Same mixing style as the old LiftCtx::key.
inline uint64_t slaTripleKey(int64_t space, uint64_t off, int32_t size) {
    uint64_t h = (uint64_t)space * 0x9e3779b97f4a7c15ull;
    h ^= off + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
    h ^= (uint64_t)(uint32_t)size * 0xbf58476d1ce4e5b9ull;
    return h;
}
inline uint64_t slaSpaceOffKey(int64_t space, uint64_t off) {
    uint64_t h = (uint64_t)space * 0x9e3779b97f4a7c15ull;
    h ^= off + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
    return h;
}

// A register name is usable in emitted C-ish output only when it is a
// plain identifier (Ghidra register names always are; guard anyway so a
// hostile/odd symbol name degrades to the tmpN spelling, not bad code).
inline bool slaNameUsable(const std::string& n) {
    if (n.empty()) return false;
    const auto idok = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_';
    };
    if (!(std::isalpha((unsigned char)n[0]) || n[0] == '_')) return false;
    for (char c : n)
        if (!idok(c)) return false;
    return true;
}

// spec -> its register file, cached on the spec itself (see
// pspecViewCache/regFileCache in SlaDecodedSpec). The spec must
// outlive the backend (same contract as SlaBackend); the file is
// built once under a global mutex, then mutated under the file's own
// mutex.
inline SlaRegFile* slaRegFileFor(const SlaDecodedSpec* s) {
    static std::mutex mu;
    {
        std::lock_guard<std::mutex> lock(mu);
        if (s->regFileCache)
            return static_cast<SlaRegFile*>(s->regFileCache.get());
    }
    // Build outside the global lock (symbol scan is read-only on spec),
    // then publish. Two racing builders produce identical content; the
    // loser's file is simply discarded.
    auto f = std::make_unique<SlaRegFile>();
    // .pspec <register rename> (v9): Ghidra's RegisterBuilder.
    // renameRegister gives the register a new program-model display
    // name; the .sla varnode symbol keeps its name and IR id. Applied
    // here so regName()/ArchInfo print the pspec spelling. A rename
    // that is not a plain identifier is ignored (it would leak into
    // emitted C as a bad token).
    std::unordered_map<std::string, std::string> pspecRename;
    if (s->hasPspec)
        for (const auto& r : s->pspec.registers)
            if (!r.rename.empty()) pspecRename[r.name] = r.rename;
    for (const auto& sym : s->symbols) {
        if (sym.kind != SlaSymKind::Varnode || !slaNameUsable(sym.name) ||
            sym.vnSize <= 0)
            continue;
        const SlaDecodedSpaceInfo* si = s->space(sym.vnSpaceUnique);
        if (!si || si->kind != SlaSpaceKind::Register) continue;
        const uint64_t kt = slaTripleKey(sym.vnSpaceUnique, sym.vnOffset,
                                         (int32_t)sym.vnSize);
        if (f->byTriple.count(kt)) continue;   // duplicate decl: first wins
        const uint32_t id = f->next++;
        f->byTriple[kt] = id;
        f->bySpaceOff.try_emplace(
            slaSpaceOffKey(sym.vnSpaceUnique, sym.vnOffset), id);
        std::string nm = sym.name;
        if (const auto it = pspecRename.find(nm); it != pspecRename.end() &&
            slaNameUsable(it->second))
            nm = it->second;
        f->names[id] = std::move(nm);
    }
    {
        std::lock_guard<std::mutex> lock(mu);
        if (!s->regFileCache)
            s->regFileCache = std::shared_ptr<void>(std::move(f));
        return static_cast<SlaRegFile*>(s->regFileCache.get());
    }
}

struct LiftCtx {
    const SlaDecodedSpec& spec;
    const SlaDecodedInsn& insn;
    Addr pc;
    uint32_t insnLen;
    LiftedInsn out;
    std::vector<std::string> diags;
    bool failed = false;

    // varnode -> IR operand registry. Architectural (non-unique) varnode
    // ids are allocated from a PERSISTENT per-spec registry so the same
    // space+offset+size maps to the same IR reg across instructions;
    // unique-space temporaries get fresh ids per instruction.
    std::unordered_map<uint64_t, uint32_t> tempIds;
    uint32_t nextTemp = 0;

    // Persistent per-spec register file (named architectural varnodes
    // first, then first-use unnamed ids). See slaRegFileFor above.
    SlaRegFile* regFile = nullptr;

    // ---- LOAD/STORE address-space qualification ----
    // Ghidra p-code LOAD/STORE take a leading const-space varnode whose
    // offset is the target AddressSpace unique number (PackedDecode.
    // buildAddrSpaceArray indexes spaces by getUnique()). The IR models
    // a single flat address space, so accesses in ordinary data space
    // (kind Ram, or the spec's resolved default space) lift silently;
    // every other space — const, register, other, unique, the packed
    // special spaces (stack/join/fspec/iop), or a unique missing from
    // the space table — is recorded as a NON-FATAL diagnostic naming
    // the space. -2 = not yet resolved.
    int64_t dataSpaceUniqueCached = -2;

    int64_t dataSpaceUnique() {
        if (dataSpaceUniqueCached != -2) return dataSpaceUniqueCached;
        // Shared resolution (also used by the pspec symbol/block view):
        // pspec <data_space> > spec.defaultSpace > first ram/register.
        const int64_t u = slaDefaultDataSpaceUnique(spec);
        dataSpaceUniqueCached = (u >= 0) ? u : 0;   // else const space
        return dataSpaceUniqueCached;
    }

    static const char* spaceKindLabel(SlaSpaceKind k) {
        switch (k) {
            case SlaSpaceKind::Const: return "const";
            case SlaSpaceKind::Other: return "other";
            case SlaSpaceKind::Ram: return "ram";
            case SlaSpaceKind::Register: return "register";
            case SlaSpaceKind::Unique: return "unique";
        }
        return "?";
    }

    static const char* specialSpaceLabel(int64_t u) {
        switch (u) {
            case kSlaSpaceStackUnique: return "stack";
            case kSlaSpaceJoinUnique: return "join";
            case kSlaSpaceFspecUnique: return "fspec";
            case kSlaSpaceIopUnique: return "iop";
            default: return nullptr;
        }
    }

    // Validate op.in[0] (the space-id varnode) of a LOAD/STORE.
    void checkMemSpace(const SlaResolvedOp& op, const char* opname) {
        if (op.in.empty()) return;
        const SlaVarNode& id = op.in[0];
        if (id.spaceUnique != 0) {
            diag(std::string(opname) +
                 " space id is not a const-space varnode (dynamic "
                 "space qualifier)");
            return;
        }
        uint64_t mask = ~0ull;
        if (id.size > 0 && id.size < 8) mask = (1ull << (id.size * 8)) - 1;
        int64_t sid = (int64_t)(id.offset & mask);
        if (sid == dataSpaceUnique()) return;
        const SlaDecodedSpaceInfo* si = spec.space(sid);
        if (si && si->kind == SlaSpaceKind::Ram) return;
        std::string desc;
        if (si) {
            desc = "'" + si->name + "' (unique " + std::to_string(sid) +
                   ", " + spaceKindLabel(si->kind) + ")";
        } else {
            const char* sp = specialSpaceLabel(sid);
            desc = "unique " + std::to_string(sid) +
                   (sp ? std::string(" (") + sp + ")"
                       : " (not in space table)");
        }
        diag(std::string(opname) + " address space " + desc +
             " — IR has a single flat address space");
    }

    static uint64_t key(const SlaVarNode& v) {
        // space(16) | offset(40) | size(8) packed — offsets can exceed
        // 40 bits in theory; use a string-free hash combine instead.
        uint64_t h = (uint64_t)(int64_t)v.spaceUnique * 0x9e3779b97f4a7c15ull;
        h ^= v.offset + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
        h ^= (uint64_t)(uint32_t)v.size * 0xbf58476d1ce4e5b9ull;
        return h;
    }

    bool isConst(const SlaVarNode& v) const {
        return v.spaceUnique == 0;
    }
    bool isUnique(const SlaVarNode& v) const {
        for (const auto& s : spec.spaces)
            if (s.unique == v.spaceUnique && s.kind == SlaSpaceKind::Unique)
                return true;
        return false;
    }

    ExprPtr varExpr(const SlaVarNode& v, uint32_t widthHint) {
        auto immOf = [&v]() {
            uint64_t val = v.offset;
            if (v.size > 0 && v.size < 8)
                val &= ((1ull << (v.size * 8)) - 1);
            return Expr::makeImm((int64_t)val);
        };
        if (isConst(v)) return immOf();
        // Non-const, non-register spaces (ram/other) only ever carry
        // compile-time-fixed offsets — they denote absolute addresses
        // (code targets, memory operands), not storage. Dynamic values
        // live in unique space (temps) or register space.
        if (const SlaDecodedSpaceInfo* si = spec.space(v.spaceUnique)) {
            if (si->kind == SlaSpaceKind::Ram ||
                si->kind == SlaSpaceKind::Other)
                return immOf();
        }
        uint32_t id;
        uint64_t k = key(v);
        if (isUnique(v)) {
            auto it = tempIds.find(k);
            if (it == tempIds.end()) {
                id = kSlaTempRegBase + nextTemp++;
                tempIds[k] = id;
            } else id = it->second;
        } else {
            if (!regFile) regFile = slaRegFileFor(&spec);
            std::lock_guard<std::mutex> lock(regFile->mu);
            const uint64_t kt =
                slaTripleKey(v.spaceUnique, v.offset, v.size);
            auto it = regFile->byTriple.find(kt);
            if (it != regFile->byTriple.end()) {
                id = it->second;
            } else {
                // Size-agnostic fallback: same space+offset under a
                // different access width still names the same register
                // (e.g. a 4-byte view of an 8-byte register symbol).
                const uint64_t ko =
                    slaSpaceOffKey(v.spaceUnique, v.offset);
                auto it2 = regFile->bySpaceOff.find(ko);
                if (it2 != regFile->bySpaceOff.end()) {
                    id = it2->second;
                } else {
                    id = regFile->next++;
                    regFile->byTriple[kt] = id;
                    // Claim the (space,offset) slot too so later
                    // width-variants of this unnamed varnode share the id.
                    regFile->bySpaceOff.try_emplace(ko, id);
                }
            }
        }
        (void)widthHint;
        return Expr::makeReg(id);
    }

    // operand width in bytes for extension ops: dst size preferred.
    uint32_t widthOf(const SlaVarNode& v) const {
        return v.size > 0 ? (uint32_t)v.size : 4;
    }

    void diag(const std::string& m) {
        if (diags.size() < 32) diags.push_back(m);
    }
};

ExprPtr liftExpr(LiftCtx& cx, int opcode,
                 const std::vector<SlaVarNode>& in, uint32_t dstSize);

// Binary int ops shared by many p-code ops.
ExprPtr binOp(LiftCtx& cx, BinOp op, const SlaVarNode& a,
              const SlaVarNode& b) {
    return Expr::makeBin(op, cx.varExpr(a, 0), cx.varExpr(b, 0));
}
ExprPtr unOp(LiftCtx& cx, UnOp op, const SlaVarNode& a) {
    const uint32_t countBits =
        isCountUnOp(op) ? static_cast<uint32_t>(a.size) * 8 : 0;
    return Expr::makeUn(op, cx.varExpr(a, 0), countBits);
}
ExprPtr cmpOp(LiftCtx& cx, BinOp op, const SlaVarNode& a,
              const SlaVarNode& b) {
    return Expr::makeBin(op, cx.varExpr(a, 0), cx.varExpr(b, 0));
}

ExprPtr liftExpr(LiftCtx& cx, int opcode,
                 const std::vector<SlaVarNode>& in, uint32_t dstSize) {
    auto need = [&](size_t n) {
        if (in.size() < n) {
            cx.diag("p-code op " + std::string(cx.spec.pcodeOpName(opcode) ?
                                              cx.spec.pcodeOpName(opcode)
                                              : "?") +
                    " arity " + std::to_string(in.size()) + " < " +
                    std::to_string(n));
            cx.failed = true;
            return false;
        }
        return true;
    };
    switch (opcode) {
        case 1:   // COPY
            if (!need(1)) return nullptr;
            return cx.varExpr(in[0], dstSize);
        case 11: case 12:   // INT_EQUAL / INT_NOTEQUAL
            if (!need(2)) return nullptr;
            return cmpOp(cx, opcode == 11 ? BinOp::Eq : BinOp::Ne,
                         in[0], in[1]);
        case 13: case 14:   // INT_SLESS / INT_SLESSEQUAL (signed)
            if (!need(2)) return nullptr;
            return cmpOp(cx, opcode == 13 ? BinOp::Lt : BinOp::Le,
                         in[0], in[1]);
        case 15: case 16:   // INT_LESS / INT_LESSEQUAL (unsigned)
            if (!need(2)) return nullptr;
            return cmpOp(cx, opcode == 15 ? BinOp::LtU : BinOp::LeU,
                         in[0], in[1]);
        case 17:   // INT_ZEXT
            if (!need(1)) return nullptr;
            return Expr::makeZeroExt(cx.varExpr(in[0], dstSize),
                                     dstSize * 8);
        case 18:   // INT_SEXT
            if (!need(1)) return nullptr;
            return Expr::makeSignExt(cx.varExpr(in[0], dstSize),
                                     dstSize * 8);
        case 19: case 20: case 32:   // INT_ADD/SUB/MULT
            if (!need(2)) return nullptr;
            return binOp(cx, opcode == 19 ? BinOp::Add
                            : opcode == 20 ? BinOp::Sub : BinOp::Mul,
                         in[0], in[1]);
        case 21: case 22: case 23:   // INT_CARRY/SCARRY/SBORROW
            if (!need(2)) return nullptr;
            return Expr::makeFlag(opcode == 21 ? FlagOp::CarryAdd
                             : opcode == 22 ? FlagOp::OverflowAdd
                                            : FlagOp::OverflowSub,
                                 cx.varExpr(in[0], 0),
                                 cx.varExpr(in[1], 0));
        case 24:   // INT_2COMP
            if (!need(1)) return nullptr;
            return unOp(cx, UnOp::Neg, in[0]);
        case 25:   // INT_NEGATE (bitwise ~)
            if (!need(1)) return nullptr;
            return unOp(cx, UnOp::BitNot, in[0]);
        case 26: case 27: case 28:   // INT_XOR/AND/OR
            if (!need(2)) return nullptr;
            return binOp(cx, opcode == 26 ? BinOp::Xor
                            : opcode == 27 ? BinOp::And : BinOp::Or,
                         in[0], in[1]);
        case 29: case 30: case 31:   // INT_LEFT/RIGHT/SRIGHT
            if (!need(2)) return nullptr;
            return binOp(cx, opcode == 29 ? BinOp::Shl
                            : opcode == 30 ? BinOp::Shr : BinOp::Sar,
                         in[0], in[1]);
        case 33: case 34:   // INT_DIV/INT_SDIV
            if (!need(2)) return nullptr;
            return binOp(cx, opcode == 33 ? BinOp::DivU : BinOp::Div,
                         in[0], in[1]);
        case 35: case 36:   // INT_REM/INT_SREM
            if (!need(2)) return nullptr;
            return binOp(cx, opcode == 35 ? BinOp::RemU : BinOp::Rem,
                         in[0], in[1]);
        case 37: case 38: case 39: case 40:   // BOOL_NEGATE/XOR/AND/OR
            if (!need(opcode == 37 ? 1 : 2)) return nullptr;
            if (opcode == 37) return unOp(cx, UnOp::LogNot, in[0]);
            return binOp(cx, opcode == 38 ? BinOp::Xor
                            : opcode == 39 ? BinOp::And : BinOp::Or,
                         in[0], in[1]);
        case 62: {   // PIECE(hi, lo) -> Concat(hi, lo)
            if (!need(2)) return nullptr;
            return Expr::makeConcat(cx.varExpr(in[0], dstSize),
                                    cx.varExpr(in[1], dstSize));
        }
        case 63: {   // SUBPIECE(v, n): n = low bytes to drop (Imm)
            if (!need(2)) return nullptr;
            if (in[1].spaceUnique != 0) {
                cx.diag("SUBPIECE offset is not constant");
                cx.failed = true;
                return nullptr;
            }
            uint32_t loBit = (uint32_t)(in[1].offset * 8);
            uint32_t width = dstSize * 8;
            return Expr::makeExtract(cx.varExpr(in[0], dstSize), loBit,
                                     width);
        }
        case 72:   // POPCOUNT
            if (!need(1)) return nullptr;
            return unOp(cx, UnOp::CPop, in[0]);
        case 73:   // LZCOUNT
            if (!need(1)) return nullptr;
            return unOp(cx, UnOp::Clz, in[0]);
        // FLOAT_* ops: the S/D (single/double) variant is selected by
        // the operand varnode size (4 vs 8 bytes), matching Ghidra's
        // float-size-tagged varnodes.
        case 41: case 42: case 43: case 44: {   // FLOAT compares
            if (!need(2)) return nullptr;
            bool isD = in[0].size == 8 || in[1].size == 8;
            BinOp op = BinOp::FEqS;
            if (opcode == 41) op = isD ? BinOp::FEqD : BinOp::FEqS;
            else if (opcode == 42) {
                // FLOAT_NOTEQUAL -> Or(FLt(a,b), FLt(b,a))
                BinOp lt = isD ? BinOp::FLtD : BinOp::FLtS;
                return Expr::makeBin(BinOp::Or,
                                     binOp(cx, lt, in[0], in[1]),
                                     binOp(cx, lt, in[1], in[0]));
            } else if (opcode == 43) op = isD ? BinOp::FLtD : BinOp::FLtS;
            else op = isD ? BinOp::FLeD : BinOp::FLeS;
            return cmpOp(cx, op, in[0], in[1]);
        }
        case 46: {   // FLOAT_NAN(x): TRUE iff x IS NaN — UNARY
                     // (OpCode.CPUI_FLOAT_NAN "Return TRUE if op1 is
                     // NaN"; pcodecompile emits nan(x) with one arg).
                     // The earlier binary "neither is NaN" reading was
                     // wrong. NaN bits in RISC-V fclass: 0x300.
            if (!need(1)) return nullptr;
            UnOp fc = in[0].size == 8 ? UnOp::FClassD : UnOp::FClassS;
            ExprPtr cls = Expr::makeUn(fc, cx.varExpr(in[0], dstSize));
            ExprPtr masked = Expr::makeBin(
                BinOp::And, std::move(cls), Expr::makeImm(0x300));
            return Expr::makeBin(BinOp::Ne, std::move(masked),
                                 Expr::makeImm(0));
        }
        case 47: case 48: case 49: case 50: {   // FLOAT_ADD/DIV/MULT/SUB
            if (!need(2)) return nullptr;
            bool isD = in[0].size == 8 || in[1].size == 8;
            BinOp op = BinOp::FAddS;
            if (opcode == 47) op = isD ? BinOp::FAddD : BinOp::FAddS;
            else if (opcode == 48) op = isD ? BinOp::FDivD : BinOp::FDivS;
            else if (opcode == 49) op = isD ? BinOp::FMulD : BinOp::FMulS;
            else op = isD ? BinOp::FSubD : BinOp::FSubS;
            return binOp(cx, op, in[0], in[1]);
        }
        case 51: {   // FLOAT_NEG: xor sign bit (width from output)
            if (!need(1)) return nullptr;
            uint64_t sign = dstSize >= 8 ? (1ull << 63)
                                         : (1ull << 31);
            return Expr::makeBin(BinOp::Xor, cx.varExpr(in[0], dstSize),
                                 Expr::makeImm((int64_t)sign));
        }
        case 52: {   // FLOAT_ABS: and ~sign (width from output)
            if (!need(1)) return nullptr;
            uint64_t mask = dstSize >= 8 ? ~(1ull << 63)
                                         : ~(1ull << 31);
            return Expr::makeBin(BinOp::And, cx.varExpr(in[0], dstSize),
                                 Expr::makeImm((int64_t)mask));
        }
        case 53:   // FLOAT_SQRT
            if (!need(1)) return nullptr;
            return unOp(cx, in[0].size == 8 ? UnOp::FSqrtD : UnOp::FSqrtS,
                        in[0]);
        case 54:   // FLOAT_INT2FLOAT: int -> float; output size decides
            if (!need(1)) return nullptr;
            return unOp(cx, dstSize >= 8 ? UnOp::FCvtDW : UnOp::FCvtSW,
                        in[0]);
        case 55: {   // FLOAT_FLOAT2FLOAT
            if (!need(1)) return nullptr;
            uint32_t srcW = in[0].size;
            if (srcW == 4 && dstSize == 8)
                return unOp(cx, UnOp::FCvtDS, in[0]);
            if (srcW == 8 && dstSize == 4)
                return unOp(cx, UnOp::FCvtSD, in[0]);
            return cx.varExpr(in[0], dstSize);   // same width: copy
        }
        case 56:   // FLOAT_TRUNC: float -> int32 (round toward zero)
            if (!need(1)) return nullptr;
            return unOp(cx, in[0].size == 8 ? UnOp::FCvtWD : UnOp::FCvtWS,
                        in[0]);
        case 57: case 58: case 59:   // FLOAT_CEIL/FLOOR/ROUND
            cx.diag(std::string("unsupported p-code op ") +
                    cx.spec.pcodeOpName(opcode) +
                    " (no rounding-mode IR op)");
            cx.failed = true;
            return nullptr;
        case 64: {   // CAST: type-only cast (PcodeOp "Cast from one
                     // type to another"). The IR is typeless, so the
                     // bit-level meaning is "the input varnode's value
                     // reinterpreted at the output varnode's width".
                     // Wide->narrow truncates (Extract low bits);
                     // narrow->wide zero-extends — a plain copy would
                     // leak stale high bits through the size-agnostic
                     // register ids (a reg written at 8 bytes keeps
                     // those bits when later read through a 4-byte
                     // varnode of the same space+offset). Equal widths
                     // are a plain copy. (CAST is not emitted by
                     // .slaspec syntax; it appears only via internal
                     // templates.)
            if (!need(1)) return nullptr;
            ExprPtr v = cx.varExpr(in[0], dstSize);
            uint32_t inBits = in[0].size > 0
                                  ? (uint32_t)in[0].size * 8 : 0;
            uint32_t outBits = dstSize * 8;
            if (outBits != 0 && inBits > outBits)
                return Expr::makeExtract(std::move(v), 0,
                                         (int)outBits);
            if (outBits != 0 && inBits != 0 && inBits < outBits)
                return Expr::makeZeroExt(std::move(v), (int)outBits);
            return v;
        }
        case 67: {   // SEGMENTOP(spaceid, segment, offset-ptr): Ghidra's
                     // PrintC::opSegmentOp renders the op as just input
                     // 2 — the offset pointer; the segment selector has
                     // no meaning in the flat IR address space. Lift as
                     // the offset pointer (non-fatal diagnostic naming
                     // the space/segment when they are constant).
            if (!need(3)) return nullptr;
            std::string m = "SEGMENTOP segment qualifier has no IR "
                            "representation — lifted as the offset "
                            "pointer";
            if (in[0].spaceUnique == 0) {
                uint64_t mask = ~0ull;
                if (in[0].size > 0 && in[0].size < 8)
                    mask = (1ull << (in[0].size * 8)) - 1;
                int64_t sid = (int64_t)(in[0].offset & mask);
                const SlaDecodedSpaceInfo* si = cx.spec.space(sid);
                m += " (space ";
                m += si ? "'" + si->name + "'" : std::to_string(sid);
                if (in[1].spaceUnique == 0)
                    m += ", segment " + std::to_string(in[1].offset);
                m += ")";
            }
            cx.diag(std::move(m));
            return cx.varExpr(in[2], dstSize);
        }
        case 68:   // CPOOLREF: constant-pool reference emitted only by
                   // class-file (JVM-style) specs; resolution needs the
                   // CPoolRecord database the .sla container does not
                   // carry. Honest failure — never fabricate a pool
                   // entry.
            cx.diag("CPOOLREF needs the class-file constant-pool "
                    "database (CPoolRecord) — not present in a .sla "
                    "spec");
            cx.failed = true;
            return nullptr;
        case 69:   // NEW: allocation marker (PcodeOp bookkeeping for
                   // 'new'-style allocation tracking); the IR has no
                   // allocation op.
            cx.diag("NEW is an allocation marker with no IR "
                    "representation");
            cx.failed = true;
            return nullptr;
        case 60: case 61: case 65: case 66:
            // MULTIEQUAL / INDIRECT / PTRADD / PTRSUB are emission-time
            // directives consumed by Emit::build; reaching the lifter
            // means one leaked through — report it precisely instead of
            // a generic "unsupported op".
            cx.diag(std::string("p-code emission directive ") +
                    cx.spec.pcodeOpName(opcode) +
                    " reached the IR lifter (consumed at emit time)");
            cx.failed = true;
            return nullptr;
        case 70: {   // INSERT(container, value, bitPos, bitSize):
                     // out = (container & ~mask) | ((value & lsbMask)
                     //                            << bitPos), verified
                     // against Ghidra bitfield.cc setInsertInputs +
                     // expression.cc InsertExpression::getRangeMask.
                     // in[2]/in[3] are const varnodes whose OFFSET
                     // carries the bit position / bit count.
            if (!need(4)) return nullptr;
            if (in[2].spaceUnique != 0 || in[3].spaceUnique != 0) {
                cx.diag("INSERT bit position/size is not constant");
                cx.failed = true;
                return nullptr;
            }
            const uint32_t lo = (uint32_t)in[2].offset;
            const uint32_t sz = (uint32_t)in[3].offset;
            uint32_t total = dstSize * 8;
            if (total == 0 && in[0].size > 0)
                total = (uint32_t)in[0].size * 8;
            if (sz == 0 || total == 0 || total > 0xffff ||
                lo > total || sz > total - lo) {
                cx.diag("INSERT bit geometry out of range");
                cx.failed = true;
                return nullptr;
            }
            ExprPtr cont = cx.varExpr(in[0], dstSize);
            ExprPtr val = cx.varExpr(in[1], dstSize);
            // Inserted field: low `sz` bits of the value.
            ExprPtr ins =
                Expr::makeExtract(std::move(val), 0, (int)sz);
            const uint32_t hiLo = lo + sz;
            ExprPtr mid;
            if (total - hiLo != 0) {
                mid = Expr::makeConcat(
                    Expr::makeExtract(cont, (int)hiLo,
                                      (int)(total - hiLo)),
                    std::move(ins), total - hiLo, sz);
            } else {
                mid = std::move(ins);
            }
            if (lo != 0) {
                return Expr::makeConcat(
                    std::move(mid),
                    Expr::makeExtract(cont, 0, (int)lo),
                    total - lo, lo);
            }
            return mid;
        }
        case 71: case 74: {   // ZPULL / SPULL(container, bitPos, bitSize)
                     // Bit-field pull: extract `bitSize` bits at
                     // `bitPos` from the container. in[1]/in[2] are
                     // const varnodes whose OFFSET carries pos/size
                     // (bitfield.cc applyRecord: newConstant(4,pos),
                     // newConstant(4,numBits)). ZPULL zero-extends the
                     // field to the output width; SPULL is the SIGNED
                     // variant (bitfield.cc:1464 picks SPULL iff the
                     // bitfield type is TYPE_INT).
            if (!need(3)) return nullptr;
            if (in[1].spaceUnique != 0 || in[2].spaceUnique != 0) {
                cx.diag(std::string(cx.spec.pcodeOpName(opcode)) +
                        " bit position/size is not constant");
                cx.failed = true;
                return nullptr;
            }
            const uint32_t lo = (uint32_t)in[1].offset;
            const uint32_t sz = (uint32_t)in[2].offset;
            const uint32_t dstBits = dstSize * 8;
            const uint32_t contBits =
                in[0].size > 0 ? (uint32_t)in[0].size * 8 : 0;
            if (sz == 0 || dstBits == 0 || dstBits > 0xffff ||
                lo > contBits || sz > contBits - lo) {
                cx.diag(std::string(cx.spec.pcodeOpName(opcode)) +
                        " bit geometry out of range");
                cx.failed = true;
                return nullptr;
            }
            ExprPtr field = Expr::makeExtract(cx.varExpr(in[0], dstSize),
                                             (int)lo, (int)sz);
            if (dstBits > sz) {
                return opcode == 71
                           ? Expr::makeZeroExt(std::move(field),
                                               (int)dstBits)
                           : Expr::makeSignExt(std::move(field),
                                               (int)dstBits);
            }
            if (dstBits < sz)
                return Expr::makeExtract(std::move(field), 0,
                                         (int)dstBits);
            return field;
        }
        default:
            cx.diag(std::string("unsupported p-code op ") +
                    (cx.spec.pcodeOpName(opcode)
                         ? cx.spec.pcodeOpName(opcode)
                         : std::to_string(opcode)));
            cx.failed = true;
            return nullptr;
    }
}

// ---------------------------------------------------------------------------
// .pspec <programcounter> resolution (v9)
// ---------------------------------------------------------------------------
//
// Ghidra resolves the attribute against program-model registers —
// post-rename names, with aliases accepted (SleighLanguage.
// setProgramCounter -> RegisterBuilder.getRegister, and the
// register_data pass runs in document order, so Ghidra is
// order-sensitive). Our symbol names are the pre-rename .sla names,
// so we accept either spelling, order-insensitively:
//   1. exact .sla varnode-sym name == programcounter attribute
//   2. attribute == a pspec register's `rename` -> that register's name
//   3. attribute == a pspec register's `alias`  -> that register's name
// Returns the register-space varnode triple (size-agnostic match is
// applied by the caller: sub-register views like PCL/PCH share the
// program counter's storage).
bool slaPspecPcVarnode(const SlaDecodedSpec& spec, SlaVarNode* out,
                       std::string* nameOut) {
    if (!spec.hasPspec || !spec.pspec.hasProgramCounter) return false;
    const std::string& pc = spec.pspec.programCounter;
    std::string want = pc;
    for (const auto& r : spec.pspec.registers) {
        if (r.rename == pc || r.alias == pc) { want = r.name; break; }
    }
    for (const auto& sym : spec.symbols) {
        if (sym.kind != SlaSymKind::Varnode || sym.name != want ||
            sym.vnSize <= 0)
            continue;
        const SlaDecodedSpaceInfo* si = spec.space(sym.vnSpaceUnique);
        if (!si || si->kind != SlaSpaceKind::Register) continue;
        if (out) {
            out->spaceUnique = sym.vnSpaceUnique;
            out->offset = sym.vnOffset;
            out->size = (int32_t)sym.vnSize;
        }
        if (nameOut) *nameOut = sym.name;
        return true;
    }
    return false;
}

}  // namespace

SlaLiftResult liftSlaPcode(const SlaDecodedSpec& spec,
                          const SlaDecodedInsn& insn,
                          Addr pc, uint32_t insnLen) {
    SlaLiftResult res;
    LiftCtx cx{spec, insn, pc, insnLen};

    // Architectural varnode reg ids come from the persistent per-spec
    // registry inside LiftCtx (stable across instructions); unique-space
    // temporaries are per-instruction.
    // .pspec <programcounter> (v9): p-code writes to the PC varnode are
    // control-flow the flat IR cannot express (Ghidra tracks them via
    // the TYPE_PC register flag for flow analysis). Surface each as a
    // non-fatal diagnostic naming the register instead of silently
    // emitting a dead-looking assignment. Match is size-agnostic on
    // space+offset so sub-register views (PCL/PCH of a 16-bit PC)
    // count too.
    SlaVarNode pcVn;
    std::string pcName;
    const bool hasPc = slaPspecPcVarnode(spec, &pcVn, &pcName);
    for (const auto& op : insn.ops) {
        if (op.opcode == 60 || op.opcode == 61 || op.opcode == 65 ||
            op.opcode == 66) continue;   // markers consumed at emit
        if (hasPc && op.hasOutput &&
            op.out.spaceUnique == pcVn.spaceUnique &&
            op.out.offset == pcVn.offset) {
            cx.diag("p-code write to program-counter register '" +
                    pcName + "' (pspec <programcounter>) — direct PC "
                    "writes are control flow the IR does not model");
        }
        uint32_t dstSize = op.hasOutput ? (uint32_t)std::max<int32_t>(op.out.size, 1) : 0;
        switch (op.opcode) {
            case 4: {   // BRANCH
                if (op.in.empty()) { cx.failed = true; break; }
                const SlaVarNode& t = op.in[0];
                if (t.spaceUnique == 0) {
                    // const-space target: absolute address unless it was
                    // a relative label (offset already patched to an
                    // op-index delta — those are diagnostics below via
                    // a flag we cannot distinguish; treat small deltas
                    // as labels -> diagnostic).
                    cx.diag("BRANCH to const-space target (p-code "
                            "label-relative or absolute const) is not "
                            "liftable to an address");
                    cx.failed = true;
                } else {
                    ExprPtr tgt = cx.varExpr(t, 0);
                    if (tgt->kind == Expr::Kind::Imm) {
                        cx.out.term.kind = TermKind::Jump;
                        cx.out.term.target = (Addr)tgt->imm;
                    } else {
                        cx.out.term.kind = TermKind::IndirectJump;
                        cx.out.term.targetExpr = std::move(tgt);
                    }
                }
                cx.out.term.insnAddr = pc;
                break;
            }
            case 5: {   // CBRANCH(cond, target)
                if (op.in.size() < 2) { cx.failed = true; break; }
                ExprPtr cond = cx.varExpr(op.in[1], 0);
                const SlaVarNode& t = op.in[0];
                if (t.spaceUnique == 0) {
                    cx.diag("CBRANCH to const-space target is not "
                            "liftable");
                    cx.failed = true;
                } else {
                    ExprPtr tgt = cx.varExpr(t, 0);
                    if (tgt->kind == Expr::Kind::Imm) {
                        cx.out.term.kind = TermKind::CondJump;
                        cx.out.term.cond = std::move(cond);
                        cx.out.term.target = (Addr)tgt->imm;
                        cx.out.term.fallthrough = pc + insnLen;
                    } else {
                        // Conditional indirect: `if (cond) goto *tgt`
                        // else fall through — carried on IndirectJump
                        // with cond/fallthrough set.
                        cx.out.term.kind = TermKind::IndirectJump;
                        cx.out.term.cond = std::move(cond);
                        cx.out.term.targetExpr = std::move(tgt);
                        cx.out.term.fallthrough = pc + insnLen;
                    }
                }
                cx.out.term.insnAddr = pc;
                break;
            }
            case 6: {   // BRANCHIND
                if (op.in.empty()) { cx.failed = true; break; }
                cx.out.term.kind = TermKind::IndirectJump;
                cx.out.term.targetExpr = cx.varExpr(op.in[0], 0);
                cx.out.term.insnAddr = pc;
                break;
            }
            case 7: case 8: {   // CALL / CALLIND
                if (op.in.empty()) { cx.failed = true; break; }
                ExprPtr callee = cx.varExpr(op.in[0], 0);
                std::vector<ExprPtr> args;
                for (size_t i = 1; i < op.in.size(); ++i)
                    args.push_back(cx.varExpr(op.in[i], 0));
                Stmt s = Stmt::makeCall(std::move(callee), std::move(args));
                s.insnAddr = pc;
                cx.out.stmts.push_back(std::move(s));
                break;
            }
            case 9: {   // CALLOTHER: in[0] = const varnode whose offset
                        // is the userop index (PcodeCompile.
                        // createUserOpNoOut). The IR has no userop
                        // concept — honest diagnostic naming the op.
                std::string msg = "CALLOTHER (userop call) not "
                                  "supported";
                if (!op.in.empty() && op.in[0].spaceUnique == 0) {
                    int64_t uidx = (int64_t)op.in[0].offset;
                    if (uidx >= 0 &&
                        (size_t)uidx < spec.useropNames.size() &&
                        !spec.useropNames[(size_t)uidx].empty())
                        msg += ": '" + spec.useropNames[(size_t)uidx] +
                               "'";
                    else
                        msg += " (userop index " +
                               std::to_string(uidx) + ")";
                }
                cx.diag(msg);
                cx.failed = true;
                break;
            }
            case 10: {   // RETURN
                // Sleigh `return [expr]` means "return to address
                // expr" (ret/rts/iret idiom) — the input varnode is a
                // code address, not a return value. There is no
                // return-value channel in p-code; emit a plain exit.
                cx.out.term.kind = TermKind::Return;
                cx.out.term.insnAddr = pc;
                break;
            }
            case 2: {   // LOAD: in[0]=spaceid const, in[1]=addr
                if (op.in.size() < 2) { cx.failed = true; break; }
                // Space qualifier: resolved against the spec's space
                // table; ordinary data space lifts silently, anything
                // else is a named non-fatal diagnostic.
                cx.checkMemSpace(op, "LOAD");
                uint32_t width = dstSize ? dstSize : 4;
                ExprPtr addr = cx.varExpr(op.in[1], 0);
                ExprPtr ld = Expr::makeLoad(std::move(addr), width, false,
                                            0);
                ExprPtr dst = cx.varExpr(op.out, width);
                // dst is a Reg expr; extract id.
                uint32_t did = 0;
                if (dst->kind == Expr::Kind::Reg) did = dst->reg;
                Stmt asg = Stmt::makeAssign(did, std::move(ld));
                asg.insnAddr = pc;
                cx.out.stmts.push_back(std::move(asg));
                break;
            }
            case 3: {   // STORE: in[0]=spaceid, in[1]=addr, in[2]=val
                if (op.in.size() < 3) { cx.failed = true; break; }
                // Same space qualification as LOAD (previously STORE
                // carried no space check at all).
                cx.checkMemSpace(op, "STORE");
                ExprPtr addr = cx.varExpr(op.in[1], 0);
                ExprPtr val = cx.varExpr(op.in[2], 0);
                uint32_t width = op.in[2].size > 0 ? (uint32_t)op.in[2].size
                                                : (dstSize ? dstSize : 4);
                Stmt s = Stmt::makeStore(std::move(addr), std::move(val),
                                         width);
                s.insnAddr = pc;
                cx.out.stmts.push_back(std::move(s));
                break;
            }
            default: {
                ExprPtr e = liftExpr(cx, op.opcode, op.in, dstSize);
                if (cx.failed) break;
                if (!e) break;
                // p-code truncates every result to op.out.size bytes;
                // our Exprs are 64-bit, so mask integer outputs to
                // their width (float-producing ops 46..59 keep raw
                // bit patterns and are excluded).
                const uint32_t outBits = dstSize * 8;
                bool widthGuaranteed =
                    (e->kind == Expr::Kind::Extract && e->loBit == 0 &&
                     e->bits == outBits) ||
                    ((e->kind == Expr::Kind::ZeroExt ||
                      e->kind == Expr::Kind::SignExt) &&
                     e->bits == outBits);
                if (op.hasOutput && dstSize > 0 && dstSize < 8 &&
                    !(op.opcode >= 46 && op.opcode <= 59) &&
                    !widthGuaranteed) {
                    uint64_t m = (1ull << outBits) - 1;
                    e = Expr::makeBin(BinOp::And, std::move(e),
                                      Expr::makeImm((int64_t)m));
                }
                if (op.hasOutput) {
                    ExprPtr dst = cx.varExpr(op.out, dstSize);
                    uint32_t did = 0;
                    if (dst->kind == Expr::Kind::Reg) did = dst->reg;
                    Stmt s = Stmt::makeAssign(did, std::move(e));
                    s.insnAddr = pc;
                    cx.out.stmts.push_back(std::move(s));
                } else {
                    // value op with no output: drop (shouldn't happen)
                }
                break;
            }
        }
        if (cx.failed) break;
    }
    res.insn = std::move(cx.out);
    res.diagnostics = std::move(cx.diags);
    res.ok = !cx.failed;
    return res;
}

// ---------------------------------------------------------------------------
// ArchInfo + backend
// ---------------------------------------------------------------------------

ArchInfo slaArchInfo(const SlaDecodedSpec& spec) {
    ArchInfo a;
    a.id = ArchId::SLEIGH;
    a.name = "sleigh-sla";
    // addrBits: derive from space sizes — 64 when any space is 8
    // bytes, else 32/16.
    int64_t maxSpace = 0;
    for (const auto& s : spec.spaces)
        if (s.sizeBytes > maxSpace) maxSpace = s.sizeBytes;
    a.addrBits = (uint8_t)(maxSpace >= 8 ? 64 : (maxSpace >= 4 ? 32 : 16));
    // Endianness is not part of ArchInfo; the backend contract doesn't
    // need it for lift.
    (void)spec.bigEndian;
    // Architectural register file: every named register-space
    // VarnodeSymbol gets a RegisterInfo (id = kSlaRegIdBase + symbol
    // order — the SAME ids liftSlaPcode's registry assigns, since both
    // go through slaRegFileFor). isFp stays false: .sla varnodes carry
    // no type info, matching the .slaspec backend's convention. This is
    // what makes regName() print "a0"/"ra"/"A"/"PC" instead of the
    // tmpN_512 pseudo-spelling for the 0xA000+ ids.
    //
    // conv stays EMPTY: a compiled .sla carries no calling-convention
    // data (that lives in the separate .cspec, which --sleigh-cspec
    // only supports for .slaspec text specs). With no retReg/argRegs,
    // the IR's implicit ABI reads at Return/tail-call edges model
    // nothing — register writes that are never read still DCE away
    // (e.g. a leaf `mv a0,a1; ret` can still emit an empty body). That
    // is an ABI-coverage gap, not a naming gap.
    if (SlaRegFile* rf = slaRegFileFor(&spec)) {
        std::vector<std::pair<uint32_t, std::string>> sorted(
            rf->names.begin(), rf->names.end());
        std::sort(sorted.begin(), sorted.end(),
                  [](const auto& x, const auto& y) { return x.first < y.first; });
        a.regs.entries.reserve(sorted.size());
        for (const auto& [id, nm] : sorted)
            a.regs.entries.push_back({id, nm, false});
    }
    return a;
}

namespace {

uint32_t loadLe32(std::span<const uint8_t> bytes) {
    uint32_t v = 0;
    const size_t n = bytes.size() < 4 ? bytes.size() : 4;
    for (size_t i = 0; i < n; ++i)
        v |= (uint32_t)bytes[i] << (8 * i);
    return v;
}

LiftedInsn opaqueInsn() {
    LiftedInsn out;
    out.stmts.push_back(Stmt::makeSyscall(kSleighUnsupportedSyscall));
    out.term.kind = TermKind::Fall;
    return out;
}

}  // namespace

Result<DecodedInsn> SlaBackend::decode(std::span<const uint8_t> bytes,
                                       Addr pc) const {
    SlaInsnInput in;
    in.bytes = bytes;
    in.pc = pc;
    auto r = decodeSlaInstruction(*spec_, in);
    if (!r.ok) {
        return Result<DecodedInsn>::failure(
            "sleigh-sla: " + r.error);
    }
    DecodedInsn out;
    out.insn.pc = pc;
    out.insn.length = r.value.length ? r.value.length : 1;
    const size_t consumed =
        std::min<size_t>(bytes.size(), (size_t)out.insn.length);
    out.insn.word = loadLe32(bytes.first(consumed));
    out.insn.id = InsnId::Invalid;
    out.bytes.assign(bytes.begin(), bytes.begin() + (std::ptrdiff_t)consumed);
    remember(pc, out);
    return Result<DecodedInsn>::success(std::move(out));
}

std::string SlaBackend::formatInsn(
    const Insn& insn, const InsnSymResolver*) const {
    const CacheEntry* e = find(insn);
    if (!e) return "?";
    DecodedInsn d;
    d.insn = insn;
    d.bytes = e->bytes;
    return formatDecoded(d, nullptr);
}

std::string SlaBackend::formatDecoded(
    const DecodedInsn& decoded, const InsnSymResolver*) const {
    SlaInsnInput in;
    in.bytes = decoded.bytes;
    in.pc = decoded.insn.pc;
    auto r = decodeSlaInstruction(*spec_, in);
    if (!r.ok) return "?";
    return r.value.mnemonic;
}

LiftedInsn SlaBackend::lift(const Insn& insn) const {
    const CacheEntry* e = find(insn);
    if (!e) return opaqueInsn();
    DecodedInsn d;
    d.insn = insn;
    d.bytes = e->bytes;
    return liftDecoded(d);
}

Result<LiftedInsn> SlaBackend::liftDecodedResult(
    const DecodedInsn& decoded) const {
    SlaInsnInput in;
    in.bytes = decoded.bytes;
    in.pc = decoded.insn.pc;
    auto r = decodeSlaInstruction(*spec_, in);
    if (!r.ok) {
        return Result<LiftedInsn>::failure("sleigh-sla decode: " + r.error);
    }
    SlaLiftResult lr = liftSlaPcode(*spec_, r.value, decoded.insn.pc,
                                  decoded.insn.length);
    if (!lr.ok) {
        std::string m = "sleigh-sla lift failed";
        if (!lr.diagnostics.empty()) m += ": " + lr.diagnostics.front();
        return Result<LiftedInsn>::failure(m);
    }
    return Result<LiftedInsn>::success(std::move(lr.insn));
}

LiftedInsn SlaBackend::liftDecoded(const DecodedInsn& decoded) const {
    auto r = liftDecodedResult(decoded);
    if (r.ok) return std::move(r.value);
    return opaqueInsn();
}

void SlaBackend::remember(Addr pc, const DecodedInsn& d) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    if (cache_.size() >= (size_t{1} << 16)) cache_.clear();
    cache_[pc] = CacheEntry{d.bytes};
}

const SlaBackend::CacheEntry* SlaBackend::find(const Insn& insn) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    const auto it = cache_.find(insn.pc);
    if (it == cache_.end()) return nullptr;
    const CacheEntry& e = it->second;
    if (e.bytes.size() != insn.length ||
        loadLe32(std::span<const uint8_t>(e.bytes)) != insn.word)
        return nullptr;
    return &e;
}

std::unique_ptr<IArchBackend> makeSlaBackend(const SlaDecodedSpec& spec) {
    return std::make_unique<SlaBackend>(spec);
}

}  // namespace dc::sleigh
