#!/usr/bin/env python3
"""Smoke test for the --mcp JSON-RPC 2.0 stdio server.

Pipes initialize / notifications/initialized / ping / tools/list /
tools/call sequences through `riscv-decomp --mcp <elf>` and validates the
JSON responses, including a session-scoped rename applied to a later
tools/call.
"""

import argparse
import json
import subprocess
import sys


def fail(msg):
    print("check_mcp: FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    proc = subprocess.Popen(
        [args.decomp, "--mcp", args.elf],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )

    def send(obj):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def send_raw(line):
        proc.stdin.write(line + "\n")
        proc.stdin.flush()

    def read_resp():
        line = proc.stdout.readline()
        if not line:
            fail("server closed stdout")
        try:
            return json.loads(line)
        except json.JSONDecodeError as e:
            fail("non-JSON response: %r (%s)" % (line, e))

    def rpc(i, method, params=None):
        msg = {"jsonrpc": "2.0", "id": i, "method": method}
        if params is not None:
            msg["params"] = params
        send(msg)
        return read_resp()

    init = rpc(1, "initialize", {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "check_mcp", "version": "0"},
    })
    if init.get("jsonrpc") != "2.0" or init.get("id") != 1:
        fail("bad initialize envelope: %r" % init)
    result = init.get("result", {})
    if result.get("serverInfo", {}).get("name") != "riscv-decomp":
        fail("unexpected serverInfo: %r" % result)
    if "tools" not in result.get("capabilities", {}):
        fail("missing tools capability: %r" % result)

    # Notification: must produce no response. ping afterwards proves the
    # server is still alive and did not emit a stray frame.
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    pong = rpc(2, "ping")
    if pong.get("result") != {}:
        fail("bad ping result: %r" % pong)

    tools = rpc(3, "tools/list")["result"]["tools"]
    names = {t.get("name") for t in tools}
    for want in ("decompile", "list_functions", "list_strings", "xrefs",
                 "refs", "callees", "callers", "call_path", "rename",
                 "type_override", "load_project", "save_project"):
        if want not in names:
            fail("missing tool %r in tools/list" % want)
    for t in tools:
        if "inputSchema" not in t:
            fail("tool %r lacks inputSchema" % t.get("name"))

    lf = rpc(4, "tools/call", {
        "name": "list_functions", "arguments": {}})["result"]
    text = lf["content"][0]["text"]
    if "add" not in text or "main" not in text:
        fail("list_functions output missing expected symbols")

    dc = rpc(5, "tools/call", {
        "name": "decompile",
        "arguments": {"function": "add"}})["result"]
    if "isError" in dc:
        fail("decompile(add) returned isError: %r" % dc)
    if "return a0 + a1" not in dc["content"][0]["text"]:
        fail("decompile(add) output unexpected")

    cg = rpc(6, "tools/call", {
        "name": "callees",
        "arguments": {"function": "main"}})["result"]
    if "add" not in cg["content"][0]["text"]:
        fail("callees(main) did not report add edge")

    # Session-scoped rename: applies to subsequent calls.
    rn = rpc(7, "tools/call", {
        "name": "rename",
        "arguments": {"old": "add", "new": "myadd"}})["result"]
    if rn["content"][0]["type"] != "text":
        fail("rename result malformed")
    dc2 = rpc(8, "tools/call", {
        "name": "decompile",
        "arguments": {"function": "myadd"}})["result"]
    if "myadd" not in dc2["content"][0]["text"]:
        fail("rename did not propagate to later decompile")

    # Persistent-session checks. The in-process runner must produce
    # byte-identical output to a fresh CLI invocation, and session
    # overrides must propagate then clear without state leaking between
    # calls.
    def cli_run(extra):
        p = subprocess.run([args.decomp, args.elf] + extra,
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    # Two different functions back-to-back: no state leaks between calls.
    for fn, expect in (("sum_to", "for ("), ("max", "return a0 < a1")):
        r = rpc(20, "tools/call", {
            "name": "decompile",
            "arguments": {"function": fn}})["result"]
        if "isError" in r:
            fail("decompile(%s) isError: %r" % (fn, r))
        text = r["content"][0]["text"]
        code, cli_text = cli_run(["--rename", "add=myadd", "--func", fn])
        if code != 0:
            fail("CLI --func %s exited %d" % (fn, code))
        if text != cli_text:
            fail("in-process decompile(%s) differs from CLI output" % fn)
        if expect not in text:
            fail("decompile(%s) missing %r" % (fn, expect))

    # Session rename (already recorded: add -> myadd) must match the
    # equivalent fresh CLI invocation exactly.
    r = rpc(21, "tools/call", {
        "name": "decompile",
        "arguments": {"function": "myadd"}})["result"]
    code, cli_text = cli_run(["--rename", "add=myadd", "--func", "myadd"])
    if r["content"][0]["text"] != cli_text:
        fail("renamed decompile differs from CLI output")

    # type_override applies to subsequent in-process calls like --type.
    rpc(22, "tools/call", {
        "name": "type_override",
        "arguments": {"function": "sum_to",
                      "signature": "uint32_t(int32_t)"}})
    r = rpc(23, "tools/call", {
        "name": "decompile",
        "arguments": {"function": "sum_to"}})["result"]
    code, cli_text = cli_run(
        ["--rename", "add=myadd",
         "--type", "sum_to=uint32_t(int32_t)", "--func", "sum_to"])
    if r["content"][0]["text"] != cli_text:
        fail("type_override decompile differs from CLI output")
    if "uint32_t sum_to" not in r["content"][0]["text"]:
        fail("type_override did not reach emitted signature")

    # clear_overrides must fully revert session state: the original name
    # resolves again and the override is gone.
    rpc(24, "tools/call", {"name": "clear_overrides", "arguments": {}})
    r = rpc(25, "tools/call", {
        "name": "decompile",
        "arguments": {"function": "add"}})["result"]
    if "isError" in r or "myadd" in r["content"][0]["text"]:
        fail("clear_overrides left stale session state: %r" % r)
    code, cli_text = cli_run(["--func", "add"])
    if r["content"][0]["text"] != cli_text:
        fail("post-clear decompile differs from CLI output")

    # Unknown tool -> JSON-RPC error.
    err = rpc(9, "tools/call", {"name": "bogus", "arguments": {}})
    if "error" not in err or err["error"].get("code") != -32602:
        fail("unknown tool did not produce -32602: %r" % err)

    # Regression: integer ids >2^53 must round-trip exactly.
    big = rpc(9007199254740993, "ping")
    if big.get("id") != 9007199254740993:
        fail("big integer id lost precision: %r" % big)

    # Regression: batch / scalar / non-finite-number frames get proper
    # JSON-RPC errors instead of silence or invalid-JSON output.
    send_raw('[{"jsonrpc":"2.0","id":1,"method":"ping"}]')
    r = read_resp()
    if r.get("error", {}).get("code") != -32600:
        fail("batch request did not produce -32600: %r" % r)
    send_raw("42")
    r = read_resp()
    if r.get("error", {}).get("code") != -32600:
        fail("scalar request did not produce -32600: %r" % r)
    send_raw('{"jsonrpc":"2.0","id":1e999,"method":"ping"}')
    r = read_resp()
    if r.get("error", {}).get("code") != -32700:
        fail("non-finite number did not produce -32700: %r" % r)

    # Regression: deeply nested arguments are rejected, not a crash.
    send_raw('{"jsonrpc":"2.0","id":11,"method":"ping","params":'
             + "[" * 600 + "1" + "]" * 600 + "}")
    r = read_resp()
    if r.get("error", {}).get("code") != -32700:
        fail("deep nesting did not produce -32700: %r" % r)
    pong = rpc(12, "ping")
    if pong.get("result") != {}:
        fail("server unhealthy after malformed frames: %r" % pong)

    # Regression: '-'-leading positional args are rejected (option
    # injection into the child CLI).
    r = rpc(13, "tools/call", {
        "name": "list_functions",
        "arguments": {"path": "--all"}})
    if r.get("error", {}).get("code") != -32602:
        fail("flag-injection path not rejected: %r" % r)
    r = rpc(14, "tools/call", {
        "name": "emulate",
        "arguments": {"function": "main", "args": ["-1"]}})
    if r.get("error", {}).get("code") != -32602:
        fail("flag-like emulate arg not rejected: %r" % r)

    proc.stdin.close()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        fail("server did not exit on stdin EOF")
    print("check_mcp: ok")


if __name__ == "__main__":
    main()
