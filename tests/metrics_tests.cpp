// Unit tests for dc::computeFunctionMetrics and dc::formatFunctionMetricsJson.

#include "dc/metrics.hpp"
#include "dc/rpcproto.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

int gFailures = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        ++gFailures;
    }
}

void testEmptyFunction() {
    dc::Function fn;
    fn.name = "empty";
    fn.address = 0x1000;
    fn.size = 0;

    const dc::FunctionMetrics m = dc::computeFunctionMetrics(fn);
    check(m.name == "empty", "empty name");
    check(m.address == 0x1000, "empty address");
    check(m.blocks == 0, "empty blocks");
    check(m.edges == 0, "empty edges");
    check(m.cyclomatic == 0, "empty cyclomatic");
}

void testSingleBlockReturn() {
    dc::Function fn;
    fn.name = "leaf";
    fn.address = 0x2000;
    fn.size = 12;

    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x2000;
    b0.end = 0x200c;

    dc::Stmt s;
    s.kind = dc::StmtKind::Assign;
    s.dst = dc::rv::A0;
    s.value = dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A1), 4, false);
    b0.stmts.push_back(std::move(s));

    dc::Stmt st;
    st.kind = dc::StmtKind::Store;
    st.addr = dc::Expr::makeReg(dc::rv::A2);
    st.value = dc::Expr::makeImm(42);
    b0.stmts.push_back(std::move(st));

    b0.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(std::move(b0));

    const dc::FunctionMetrics m = dc::computeFunctionMetrics(fn);
    check(m.blocks == 1, "leaf blocks == 1");
    check(m.edges == 0, "leaf edges == 0");
    check(m.cyclomatic == 1, "leaf cyclomatic == 1");
    check(m.stmts == 2, "leaf stmts == 2");
    check(m.loads == 1, "leaf loads == 1");
    check(m.stores == 1, "leaf stores == 1");
    check(m.returns == 1, "leaf returns == 1");
}

void testBranchAndIndirects() {
    dc::Function fn;
    fn.name = "dispatch";
    fn.address = 0x3000;
    fn.size = 64;

    // Diamond + switch + indirect call + syscall + unresolved indirect jump
    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x3000;
    b0.end = 0x3010;
    b0.succ = {1, 2};
    b0.term.kind = dc::TermKind::CondJump;
    b0.term.cond = dc::Expr::makeReg(dc::rv::A0);

    dc::Stmt dcCall;
    dcCall.kind = dc::StmtKind::Call;
    dcCall.callee = dc::Expr::makeImm(0x4000);
    b0.stmts.push_back(std::move(dcCall));

    dc::Stmt icCall;
    icCall.kind = dc::StmtKind::Call;
    icCall.callee = dc::Expr::makeReg(dc::rv::T0);
    b0.stmts.push_back(std::move(icCall));

    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x3010;
    b1.end = 0x3020;
    b1.succ = {3};
    b1.term.kind = dc::TermKind::IndirectJump;
    b1.term.isSwitch = true;

    dc::Stmt sc;
    sc.kind = dc::StmtKind::Syscall;
    b1.stmts.push_back(std::move(sc));

    dc::BasicBlock b2;
    b2.id = 2;
    b2.start = 0x3020;
    b2.end = 0x3030;
    b2.succ = {3};
    b2.term.kind = dc::TermKind::IndirectJump;
    b2.term.isSwitch = false;
    b2.term.targetExpr = dc::Expr::makeReg(dc::rv::T1);

    dc::BasicBlock b3;
    b3.id = 3;
    b3.start = 0x3030;
    b3.end = 0x3040;
    b3.term.kind = dc::TermKind::TailCall;

    fn.blocks = {std::move(b0), std::move(b1), std::move(b2), std::move(b3)};

    const dc::FunctionMetrics m = dc::computeFunctionMetrics(fn);
    // 4 blocks, 4 edges -> E - N + 2 = 2
    check(m.blocks == 4, "dispatch blocks == 4");
    check(m.edges == 4, "dispatch edges == 4");
    check(m.cyclomatic == 2, "dispatch cyclomatic == 2");
    check(m.directCalls == 1, "dispatch directCalls == 1");
    check(m.indirectCalls == 1, "dispatch indirectCalls == 1");
    check(m.switches == 1, "dispatch switches == 1");
    check(m.unresolvedIndirectJumps == 1, "dispatch unresolvedIndirectJumps == 1");
    check(m.syscalls == 1, "dispatch syscalls == 1");
    check(m.tailCalls == 1, "dispatch tailCalls == 1");
    check(m.hasIndirectJump, "dispatch hasIndirectJump");

    const std::string json = dc::formatFunctionMetricsJson({m});
    dc::Json parsed;
    check(dc::JsonParser::parse(json, parsed), "metrics JSON parses cleanly");
    check(parsed.type == dc::Json::Type::Arr && parsed.arr.size() == 1,
          "metrics JSON is 1-element array");
    const auto& obj = parsed.arr[0];
    check(obj.find("cyclomatic") != nullptr, "metrics JSON has cyclomatic");
    const dc::Json* nameV = obj.find("name");
    const dc::Json* addrV = obj.find("address");
    check(nameV && nameV->str == "dispatch", "metrics JSON name matches");
    check(addrV && addrV->str == "0x3000", "metrics JSON address matches");
}

}  // namespace

int main() {
    testEmptyFunction();
    testSingleBlockReturn();
    testBranchAndIndirects();
    if (gFailures != 0) {
        std::cerr << gFailures << " metrics test(s) failed\n";
        return 1;
    }
    std::cout << "metrics_tests: all passed\n";
    return 0;
}
