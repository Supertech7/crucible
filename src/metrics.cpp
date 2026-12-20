#include "dc/metrics.hpp"

#include "dc/rpcproto.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <unordered_set>

namespace dc {

namespace {

std::string hexAddr64(Addr addr) {
    char buf[20];
    const auto res = std::to_chars(buf, buf + sizeof(buf), addr, 16);
    return std::string("0x") + std::string(buf, res.ptr);
}

size_t countLoadsInExpr(const ExprPtr& root) {
    if (!root) return 0;
    size_t count = 0;
    std::vector<const Expr*> stack;
    std::unordered_set<const Expr*> visited;
    stack.push_back(root.get());
    while (!stack.empty()) {
        const Expr* e = stack.back();
        stack.pop_back();
        if (!e || !visited.insert(e).second) continue;
        if (e->kind == Expr::Kind::Load) ++count;
        if (e->lhs) stack.push_back(e->lhs.get());
        if (e->rhs) stack.push_back(e->rhs.get());
        if (e->selElse) stack.push_back(e->selElse.get());
        for (const ExprPtr& arg : e->args) {
            if (arg) stack.push_back(arg.get());
        }
    }
    return count;
}

}  // namespace

FunctionMetrics computeFunctionMetrics(const Function& fn) {
    FunctionMetrics m;
    m.name = fn.name;
    m.address = fn.address;
    m.size = fn.size;
    m.blocks = fn.blocks.size();
    m.hasIndirectJump = fn.hasIndirectJump;

    for (const BasicBlock& bb : fn.blocks) {
        m.edges += bb.succ.size();
        m.stmts += bb.stmts.size();

        for (const Stmt& stmt : bb.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    m.loads += countLoadsInExpr(stmt.value);
                    break;
                case StmtKind::Store:
                    ++m.stores;
                    m.loads += countLoadsInExpr(stmt.addr);
                    m.loads += countLoadsInExpr(stmt.value);
                    break;
                case StmtKind::Call:
                    if (stmt.callee && stmt.callee->kind != Expr::Kind::Imm) {
                        ++m.indirectCalls;
                    } else {
                        ++m.directCalls;
                    }
                    m.loads += countLoadsInExpr(stmt.callee);
                    for (const ExprPtr& arg : stmt.args) {
                        m.loads += countLoadsInExpr(arg);
                    }
                    if (stmt.cond) m.loads += countLoadsInExpr(stmt.cond);
                    break;
                case StmtKind::Syscall:
                    ++m.syscalls;
                    break;
            }
        }

        const Terminator& term = bb.term;
        switch (term.kind) {
            case TermKind::TailCall:
                ++m.tailCalls;
                break;
            case TermKind::IndirectJump:
                if (term.isSwitch) {
                    ++m.switches;
                } else {
                    ++m.unresolvedIndirectJumps;
                    m.hasIndirectJump = true;
                }
                if (term.targetExpr) m.loads += countLoadsInExpr(term.targetExpr);
                break;
            case TermKind::Return:
                ++m.returns;
                if (term.retVal) m.loads += countLoadsInExpr(term.retVal);
                break;
            case TermKind::CondJump:
                if (term.cond) m.loads += countLoadsInExpr(term.cond);
                break;
            case TermKind::Fall:
            case TermKind::Jump:
                break;
        }
    }

    if (m.blocks == 0) {
        m.cyclomatic = 0;
    } else {
        const ptrdiff_t raw = static_cast<ptrdiff_t>(m.edges) -
                              static_cast<ptrdiff_t>(m.blocks) + 2;
        m.cyclomatic = static_cast<size_t>(std::max<ptrdiff_t>(1, raw));
    }

    return m;
}

std::string formatFunctionMetricsJson(const std::vector<FunctionMetrics>& metrics) {
    Json arr = Json::arrayV();
    for (const FunctionMetrics& m : metrics) {
        Json obj = Json::objectV();
        obj.set("name", Json::stringV(m.name));
        obj.set("address", Json::stringV(hexAddr64(m.address)));
        obj.set("size", Json::numberV(static_cast<double>(m.size)));
        obj.set("blocks", Json::numberV(static_cast<double>(m.blocks)));
        obj.set("edges", Json::numberV(static_cast<double>(m.edges)));
        obj.set("stmts", Json::numberV(static_cast<double>(m.stmts)));
        obj.set("cyclomatic", Json::numberV(static_cast<double>(m.cyclomatic)));
        obj.set("directCalls", Json::numberV(static_cast<double>(m.directCalls)));
        obj.set("indirectCalls", Json::numberV(static_cast<double>(m.indirectCalls)));
        obj.set("tailCalls", Json::numberV(static_cast<double>(m.tailCalls)));
        obj.set("switches", Json::numberV(static_cast<double>(m.switches)));
        obj.set("unresolvedIndirectJumps",
                Json::numberV(static_cast<double>(m.unresolvedIndirectJumps)));
        obj.set("syscalls", Json::numberV(static_cast<double>(m.syscalls)));
        obj.set("loads", Json::numberV(static_cast<double>(m.loads)));
        obj.set("stores", Json::numberV(static_cast<double>(m.stores)));
        obj.set("returns", Json::numberV(static_cast<double>(m.returns)));
        obj.set("hasIndirectJump", Json::booleanV(m.hasIndirectJump));
        arr.arr.push_back(std::move(obj));
    }
    return jsonDump(arr);
}

}  // namespace dc
