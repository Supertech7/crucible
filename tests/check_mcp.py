#!/usr/bin/env python3
"""Smoke test for the --mcp JSON-RPC 2.0 stdio server.

Pipes initialize / notifications/initialized / ping / tools/list /
tools/call sequences through `riscv-decomp --mcp <elf>` and validates the
JSON responses, including a session-scoped rename applied to a later
tools/call.
"""

import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


def fail(msg):
    print("check_mcp: FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    ap.add_argument("--rv64elf", required=True)
    ap.add_argument("--plugin", required=True)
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
                 "type_override", "load_project", "save_project",
                 "meta_export", "meta_import", "collab_conflicts",
                 "debug_step", "debug_step_over", "debug_step_out",
                 "debug_continue", "debug_threads", "debug_stack",
                 "debug_stop"):
        if want not in names:
            fail("missing tool %r in tools/list" % want)
    for t in tools:
        if "inputSchema" not in t:
            fail("tool %r lacks inputSchema" % t.get("name"))

    # Multi-architecture target schema: image-capable tools advertise
    # per-call image/arch selection, while the ELF32-bound query/project
    # tools deliberately do not. debug_start is special: its persistent
    # --rpc engine already loads through the image machinery, so it takes
    # an architecture hint without an image boolean.
    by_name = {t.get("name"): t for t in tools}
    image_tools = {
        "decompile", "list_functions", "list_objects", "list_strings",
        "fid", "callees", "callers", "call_path", "emulate", "disasm",
        "get_cfg", "entropy", "unpack", "call_graph", "reproj",
        "sig_match", "sig_build", "meta_export", "meta_import",
    }
    for name in sorted(image_tools):
        props = by_name[name]["inputSchema"].get("properties", {})
        if props.get("image", {}).get("type") != "boolean":
            fail("%s lacks boolean image target property" % name)
        if props.get("arch", {}).get("type") != "string":
            fail("%s lacks string arch target property" % name)
    for name in ("xrefs", "refs", "search", "db_decompile",
                 "load_project", "save_project"):
        props = by_name[name]["inputSchema"].get("properties", {})
        if "image" in props or "arch" in props:
            fail("ELF32-bound tool %s advertises image/arch" % name)
    dbg_props = by_name["debug_start"]["inputSchema"].get("properties", {})
    if "arch" not in dbg_props or "image" in dbg_props:
        fail("debug_start target schema unexpected: %r" % dbg_props)

    # Legacy mode remains honest for ELF64 input, while image:true reaches
    # the generic image pipeline. An explicit arch is accepted in image
    # mode, rejected as a protocol error without it, and an unknown value
    # is surfaced as a tool error rather than silently selecting RV32.
    lf64 = rpc(300, "tools/call", {
        "name": "list_functions",
        "arguments": {"path": args.rv64elf}})["result"]
    if "isError" not in lf64 or "only 32-bit ELF" not in \
            lf64["content"][0]["text"]:
        fail("legacy ELF64 control did not fail cleanly: %r" % lf64)
    for reqid, extra in ((301, {"image": True}),
                         (302, {"image": True, "arch": "rv64"})):
        arguments = {"path": args.rv64elf}
        arguments.update(extra)
        r = rpc(reqid, "tools/call", {
            "name": "list_functions", "arguments": arguments})["result"]
        if "isError" in r:
            fail("image-mode list_functions failed: %r" % r)
        text = r["content"][0]["text"]
        if "add" not in text or "caller" not in text:
            fail("image-mode list_functions missing rv64 symbols: %r" % r)
    r = rpc(303, "tools/call", {
        "name": "list_functions",
        "arguments": {"path": args.rv64elf, "arch": "rv64"}})
    if r.get("error", {}).get("code") != -32602 or \
            "requires" not in r["error"].get("message", ""):
        fail("arch without image not rejected as -32602: %r" % r)
    r = rpc(304, "tools/call", {
        "name": "list_functions",
        "arguments": {"path": args.rv64elf, "image": True,
                      "arch": "notanarch"}})["result"]
    if "isError" not in r or "--arch must be one of" not in \
            r["content"][0]["text"]:
        fail("invalid arch did not fail honestly: %r" % r)

    # Cover the headline decompile path too, not just inventory: the RV64
    # ELF64 fixture emits a typed 64-bit function body through image:true.
    r = rpc(308, "tools/call", {
        "name": "decompile",
        "arguments": {"path": args.rv64elf, "image": True,
                      "function": "add"}})["result"]
    text = r["content"][0]["text"] if "content" in r else ""
    if "isError" in r or "int64_t add(int64_t a1, int64_t a2)" not in text \
            or "return a1 + a2" not in text:
        fail("image-mode decompile(add) failed: %r" % r)

    # debug_start forwards arch to its persistent --rpc engine. The rv64
    # ELF64 fixture both opens under the rv64 emulation backend and
    # reports the forwarded architecture in the session summary.
    ds64 = rpc(305, "tools/call", {
        "name": "debug_start",
        "arguments": {"path": args.rv64elf, "function": "add",
                      "arch": "rv64"}})["result"]
    if "isError" in ds64 or not re.search(
            r"arch:\s+rv64", ds64["content"][0]["text"]):
        fail("debug_start rv64/arch failed: %r" % ds64)
    m = re.search(r"debug session (\S+) open",
                  ds64["content"][0]["text"])
    if not m:
        fail("debug_start rv64 did not report a session id: %r" % ds64)
    rpc(306, "tools/call", {
        "name": "debug_stop", "arguments": {"session": m.group(1)}})
    r = rpc(307, "tools/call", {
        "name": "debug_start",
        "arguments": {"path": args.rv64elf, "function": "add",
                      "arch": "notanarch"}})["result"]
    if "isError" not in r or "unknown arch" not in \
            r["content"][0]["text"]:
        fail("debug_start invalid arch not honest: %r" % r)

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

    # ---- gui_* tools against a fake re-gui bridge (Phase 7) ----
    # A minimal Python implementation of the GuiBridge wire protocol
    # (newline JSON {"id","op","args"} -> {"id","ok","result"|"error"})
    # on 127.0.0.1. Exercises the MCP-side client: connect/status/
    # disconnect lifecycle, op forwarding + result formatting, auto-
    # reconnect state, and the clean error paths (no live GUI needed).
    class FakeGuiBridge:
        OPS = {
            "ping": lambda a: {"pong": True, "protocol": "gui-bridge/1"},
            "status": lambda a: {
                "protocol": "gui-bridge/1", "image": "fake.elf",
                "hasImage": True, "entryPoint": "0x1000",
                "functionCount": 2, "stringCount": 1,
                "objectCount": 0, "analysisReady": True,
                "analysisRunning": False, "mutableSymbols": True},
            "functions": lambda a: [
                {"addr": "0x1000", "name": "main", "size": 64},
                {"addr": "0x1040", "name": "add", "size": 16}],
            "strings": lambda a: [{"addr": "0x2000", "text": "hello"}],
            "objects": lambda a: [],
            "entropy": lambda a: [],
            "decompile": lambda a: {
                "address": "0x1000", "name": "main",
                "text": "int main() { return 0; }\n"},
            "disasm": lambda a: {"address": "0x1000", "lines": [
                {"addr": "0x1000", "bytes": "00 00", "text": "ret"}]},
            "cfg": lambda a: {"name": "main", "entry": "0x1000",
                              "ok": True, "error": "",
                              "blocks": [{"start": "0x1000",
                                          "end": "0x1010",
                                          "insnCount": 2,
                                          "external": False,
                                          "term": "ret"}],
                              "edges": []},
            "xrefs": lambda a: {"address": "0x1000", "name": "main",
                                "rows": []},
            "read_bytes": lambda a: {"address": "0x1000", "size": 4,
                                     "hex": "00000000"},
            "rename": lambda a: {"address": "0x1040",
                                 "name": a.get("name", "?"),
                                 "mutableSymbols": True},
            "type_override": lambda a: {
                "address": "0x1040", "name": "add",
                "signature": a.get("signature", ""),
                "hasOverride": bool(a.get("signature"))},
            "signature": lambda a: {
                "address": "0x1040", "name": "add",
                "signature": "uint32_t(uint32_t)",
                "hasOverride": True},
            "add_comment": lambda a: {
                "address": a.get("address", "0x0"),
                "kind": a.get("kind", "eol"),
                "text": a.get("text", "")},
            "comments": lambda a: {
                "comments": [{"id": 1, "addr": "0x1000", "kind": "eol",
                              "text": "bridge note"}],
                "count": 1, "truncated": False},
            "findings": lambda a: (_ for _ in ()).throw(
                RuntimeError("no such file")),
            "search": lambda a: {
                "pattern": a.get("pattern", ""),
                "hits": [{"kind": "function", "addr": "0x1040",
                          "name": "add", "text": ""}],
                "count": 1, "truncated": False},
        }

        def __init__(self):
            self._srv = socket.socket()
            self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._srv.bind(("127.0.0.1", 0))
            self._srv.listen(8)
            self.port = self._srv.getsockname()[1]
            self._stop = False
            self._thread = threading.Thread(target=self._accept_loop,
                                            daemon=True)
            self._thread.start()

        def close(self):
            self._stop = True
            try:
                self._srv.close()
            except OSError:
                pass

        def _accept_loop(self):
            while not self._stop:
                try:
                    conn, _ = self._srv.accept()
                except OSError:
                    return
                threading.Thread(target=self._serve, args=(conn,),
                                 daemon=True).start()

        def _serve(self, conn):
            try:
                f = conn.makefile("rw", encoding="utf-8", newline="\n")
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        req = json.loads(line)
                        rid = req.get("id")
                        op = req.get("op")
                        args = req.get("args") or {}
                        if op == "ping":
                            resp = {"id": rid, "ok": True,
                                    "result": self.OPS["ping"](args)}
                        elif op in self.OPS:
                            try:
                                resp = {"id": rid, "ok": True,
                                        "result": self.OPS[op](args)}
                            except Exception as e:
                                resp = {"id": rid, "ok": False,
                                        "error": str(e)}
                        else:
                            resp = {"id": rid, "ok": False,
                                    "error": "unknown op: %s" % op}
                    except Exception:
                        resp = {"id": None, "ok": False,
                                "error": "parse error"}
                    f.write(json.dumps(resp) + "\n")
                    f.flush()
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    bridge = FakeGuiBridge()
    try:
        def gui_call(i, tool, arguments=None):
            return rpc(i, "tools/call", {
                "name": tool, "arguments": arguments or {}})["result"]

        def gui_text(r):
            return r["content"][0]["text"]

        # Unconnected: clean isError text, not a protocol failure.
        r = gui_call(30, "gui_functions")
        if "isError" not in r or "not connected" not in gui_text(r):
            fail("gui_functions unconnected did not fail cleanly: %r" % r)

        # Connect (the fake bridge answers ping), then inventory.
        r = gui_call(31, "gui_connect", {"port": bridge.port})
        if "isError" in r or "connected" not in gui_text(r):
            fail("gui_connect failed: %r" % r)
        r = gui_call(32, "gui_status")
        if "isError" in r or "hasImage" not in gui_text(r):
            fail("gui_status failed: %r" % r)
        r = gui_call(33, "gui_functions")
        if "isError" in r or "main" not in gui_text(r) or \
                "0x1000" not in gui_text(r):
            fail("gui_functions output unexpected: %r" % r)

        # Op forwarding + result formatting.
        r = gui_call(34, "gui_decompile", {"function": "main"})
        if "isError" in r or "int main" not in gui_text(r):
            fail("gui_decompile failed: %r" % r)
        r = gui_call(35, "gui_rename",
                     {"address": "0x1040", "name": "zz_renamed"})
        if "isError" in r or "zz_renamed" not in gui_text(r):
            fail("gui_rename failed: %r" % r)
        r = gui_call(36, "gui_type_override",
                     {"function": "add",
                      "signature": "uint32_t(uint32_t)"})
        if "isError" in r:
            fail("gui_type_override failed: %r" % r)
        r = gui_call(37, "gui_signature", {"function": "add"})
        if "isError" in r or "uint32_t" not in gui_text(r):
            fail("gui_signature failed: %r" % r)
        r = gui_call(38, "gui_add_comment",
                     {"address": "0x1000", "text": "bridge note"})
        if "isError" in r:
            fail("gui_add_comment failed: %r" % r)
        r = gui_call(39, "gui_comments", {"address": "0x1000"})
        if "isError" in r or "bridge note" not in gui_text(r):
            fail("gui_comments failed: %r" % r)
        r = gui_call(40, "gui_search",
                     {"pattern": "add", "in": "functions"})
        if "isError" in r or "hit" not in gui_text(r):
            fail("gui_search failed: %r" % r)
        r = gui_call(41, "gui_cfg", {"function": "main"})
        if "isError" in r or "blocks" not in gui_text(r):
            fail("gui_cfg failed: %r" % r)

        # Bridge-level op failure -> isError tool result.
        r = gui_call(42, "gui_findings", {"db": "Z:/no/such.reproj"})
        if "isError" not in r:
            fail("gui_findings bad db did not produce isError: %r" % r)

        # Disconnect, then a dead-port connect must fail cleanly.
        r = gui_call(43, "gui_disconnect")
        if "isError" in r:
            fail("gui_disconnect failed: %r" % r)
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()
        r = gui_call(44, "gui_connect", {"port": dead_port})
        if "isError" not in r:
            fail("gui_connect to dead port did not produce isError: %r"
                 % r)
        r = gui_call(45, "gui_status")
        if "isError" in r or "not connected" not in gui_text(r):
            fail("gui_status after disconnect unexpected: %r" % r)
    finally:
        bridge.close()

    # ---- debug_* live emulation (rv32 fixture) ----
    # debug_start spawns a private `<exe> --rpc` child; debug_step_over/
    # debug_step_out forward to the daemon's emuStepOver/emuStepOut
    # verbs. The fixture's `add` is a leaf (add + ret), so step_over
    # degrades to one instruction and step_out uses the ra
    # link-register heuristic to run to the halt sentinel — mirroring
    # tests/check_rpc.py's emuStepOver/emuStepOut expectations.
    ds = rpc(50, "tools/call", {
        "name": "debug_start",
        "arguments": {"function": "add", "args": ["2", "3"]}})["result"]
    if "isError" in ds:
        fail("debug_start isError: %r" % ds)
    m = re.search(r"debug session (\S+) open", ds["content"][0]["text"])
    if not m:
        fail("debug_start did not report a session id: %r" % ds)
    sid = m.group(1)

    def dbg(i, tool, arguments=None):
        return rpc(i, "tools/call", {
            "name": tool,
            "arguments": dict({"session": sid}, **(arguments or {})),
        })["result"]

    # Leaf step-over: one instruction, still running.
    r = dbg(51, "debug_step_over")
    t = r["content"][0]["text"]
    if "isError" in r or "rc=0" not in t or "steps=1" not in t:
        fail("debug_step_over unexpected: %r" % r)
    # Step-out at top level (ra == halt sentinel): runs the remaining
    # ret and lands on the sentinel pc.
    r = dbg(52, "debug_step_out")
    t = r["content"][0]["text"]
    if "isError" in r or "rc=0" not in t or \
            "pc=0x000000007fff0000" not in t:
        fail("debug_step_out unexpected: %r" % r)
    # Session state stays consistent: a register read sees the same pc.
    r = dbg(53, "debug_read_reg", {"reg": "pc"})
    if "isError" in r or "0x7fff0000" not in r["content"][0]["text"]:
        fail("debug_read_reg(pc) after step_out unexpected: %r" % r)
    # Plain debug_step still works on the same session.
    r = dbg(54, "debug_step")
    if "isError" in r:
        fail("debug_step after step_out isError: %r" % r)
    r = dbg(55, "debug_stop")
    if "isError" in r or "stopped" not in r["content"][0]["text"]:
        fail("debug_stop unexpected: %r" % r)

    # ---- meta_export / meta_import (dc-funcmeta DB) ----
    # meta_export runs --meta-export FILE --list: the DB lands on disk
    # and the tool result carries the stderr summary + inventory.
    # meta_import runs --meta-import FILE with a decompile selector so
    # the "meta:" match report (stderr, merged into the result text)
    # is emitted; names are already real on this fixture so the report
    # shows matches with 0 renamed — the fallback-only rule.
    with tempfile.TemporaryDirectory() as td:
        meta_db = Path(td) / "meta.json"
        r = rpc(60, "tools/call", {
            "name": "meta_export",
            "arguments": {"file": str(meta_db)}})["result"]
        if "isError" in r:
            fail("meta_export isError: %r" % r)
        if not meta_db.exists():
            fail("meta_export wrote no file")
        rows = [json.loads(l) for l in
                meta_db.read_text().splitlines() if l.strip()]
        if not rows or rows[0].get("format") != "dc-funcmeta" \
                or rows[0].get("version") != 1:
            fail("meta_export: bad dc-funcmeta header: %r" % rows[:1])
        if "add" not in {row.get("name") for row in rows[1:]}:
            fail("meta_export: 'add' missing from DB")
        if "meta-export:" not in r["content"][0]["text"]:
            fail("meta_export: no summary in result: %r" % r)

        r = rpc(61, "tools/call", {
            "name": "meta_import",
            "arguments": {"file": str(meta_db),
                          "function": "add"}})["result"]
        if "isError" in r:
            fail("meta_import isError: %r" % r)
        text = r["content"][0]["text"]
        if "meta:" not in text or "matched" not in text:
            fail("meta_import: no match report in result: %r" % r)
        if "return a0 + a1" not in text:
            fail("meta_import: decompile output missing: %r" % r)

        # Missing DB -> clean isError, not a protocol failure.
        r = rpc(62, "tools/call", {
            "name": "meta_import",
            "arguments": {"file": str(Path(td) / "nope.json"),
                          "function": "add"}})["result"]
        if "isError" not in r:
            fail("meta_import missing file did not produce isError: %r"
                 % r)

        # ---- collab_conflicts (.reops op-log sidecar) ----
        # Two renameFunction ops on the same conflict key (addr 0x1000):
        # bob's higher lamport wins, alice's is marked conflicted.
        reops = Path(td) / "shared.reops"
        reops.write_text("\n".join([
            json.dumps({"v": 1, "opId": "op-aaa", "author": "alice",
                        "lamport": 3, "kind": "renameFunction",
                        "addr": "0x1000", "str": "old_name",
                        "conflicted": True}),
            json.dumps({"v": 1, "opId": "op-bbb", "author": "bob",
                        "lamport": 7, "kind": "renameFunction",
                        "addr": "0x1000", "str": "new_name"}),
        ]) + "\n")
        r = rpc(63, "tools/call", {
            "name": "collab_conflicts",
            "arguments": {"file": str(reops)}})["result"]
        if "isError" in r:
            fail("collab_conflicts isError: %r" % r)
        text = r["content"][0]["text"]
        if "conflicted" not in text or "alice" not in text \
                or "bob" not in text or "renameFunction" not in text:
            fail("collab_conflicts output unexpected: %r" % r)

        # .reproj operand derives the sibling .reops sidecar path.
        (Path(td) / "proj.reops").write_text(
            (Path(td) / "shared.reops").read_text())
        r = rpc(64, "tools/call", {
            "name": "collab_conflicts",
            "arguments": {"file": str(Path(td) / "proj.reproj")}
        })["result"]
        if "isError" in r or "1 conflicted" not in \
                r["content"][0]["text"]:
            fail("collab_conflicts .reproj->sidecar failed: %r" % r)

        # Missing op log -> clean isError.
        r = rpc(65, "tools/call", {
            "name": "collab_conflicts",
            "arguments": {"file": str(Path(td) / "none.reops")}
        })["result"]
        if "isError" not in r:
            fail("collab_conflicts missing file not isError: %r" % r)

    # debug_threads on an emulation session: honest count=1.
    ds = rpc(66, "tools/call", {
        "name": "debug_start",
        "arguments": {"function": "add"}})["result"]
    if "isError" in ds:
        fail("debug_start(2) isError: %r" % ds)
    m = re.search(r"debug session (\S+) open", ds["content"][0]["text"])
    sid2 = m.group(1)
    r = rpc(67, "tools/call", {
        "name": "debug_threads",
        "arguments": {"session": sid2}})["result"]
    if "isError" in r or "count=1" not in r["content"][0]["text"]:
        fail("debug_threads unexpected: %r" % r)
    # debug_stack is native-only: emulation sessions get a capability
    # isError naming emuOpenNative.
    r = rpc(68, "tools/call", {
        "name": "debug_stack",
        "arguments": {"session": sid2}})["result"]
    if "isError" not in r or "native" not in r["content"][0]["text"]:
        fail("debug_stack on emu session not capability-honest: %r" % r)
    rpc(69, "tools/call", {
        "name": "debug_stop", "arguments": {"session": sid2}})

    proc.stdin.close()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        fail("server did not exit on stdin EOF")

    # Startup target-mode propagation needs servers launched with different
    # global flags, so exercise it in short-lived secondary sessions.
    def run_extra_server(server_args, exercise):
        env = os.environ.copy()
        # The sample plugin clamps its declared API through this test hook
        # in the plugin unit tests. Never let a caller's environment
        # accidentally disable the v3 arch-backend registration here.
        env.pop("DC_TEST_PLUGIN_API_VERSION", None)
        extra = subprocess.Popen(
            [args.decomp, "--mcp"] + server_args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            text=True,
        )

        def esend(obj):
            extra.stdin.write(json.dumps(obj) + "\n")
            extra.stdin.flush()

        def eread():
            line = extra.stdout.readline()
            if not line:
                fail("secondary server closed stdout")
            try:
                return json.loads(line)
            except json.JSONDecodeError as e:
                fail("secondary server non-JSON response: %r (%s)" %
                     (line, e))

        def erpc(i, method, params=None):
            msg = {"jsonrpc": "2.0", "id": i, "method": method}
            if params is not None:
                msg["params"] = params
            esend(msg)
            return eread()

        def ecall(i, name, arguments):
            return erpc(i, "tools/call", {
                "name": name, "arguments": arguments})

        exercise(ecall)
        extra.stdin.close()
        try:
            extra.wait(timeout=30)
        except subprocess.TimeoutExpired:
            extra.kill()
            fail("secondary server did not exit on stdin EOF")
        if extra.returncode != 0:
            fail("secondary server exited %d" % extra.returncode)

    def check_startup_image(call):
        # --image at server startup becomes the default target mode.
        r = call(1, "list_functions", {"path": args.rv64elf})["result"]
        if "isError" in r or "caller" not in r["content"][0]["text"]:
            fail("startup --image default did not reach image pipeline: %r" % r)
        # ...and an explicit per-call false overrides it back to legacy.
        r = call(2, "list_functions", {
            "path": args.rv64elf, "image": False})["result"]
        if "isError" not in r or "only 32-bit ELF" not in \
                r["content"][0]["text"]:
            fail("image:false did not override startup --image: %r" % r)
        # ELF32-bound tools remain usable on ELF32 input despite the
        # image-mode server default; they do not silently inherit --image.
        r = call(3, "xrefs", {"path": args.elf})["result"]
        if "isError" in r or "add @" not in r["content"][0]["text"]:
            fail("xrefs did not stay on the ELF32 pipeline: %r" % r)
        r = call(4, "xrefs", {"path": args.elf, "image": True})
        if r.get("error", {}).get("code") != -32602 or \
                "does not support" not in r["error"].get("message", ""):
            fail("explicit image on xrefs not rejected: %r" % r)

    run_extra_server(["--image"], check_startup_image)

    # Raw input is where arch is semantically load-bearing. This byte pair
    # is `addiw a0,a1,0; ret`: RV64-only opcode 0x1b followed by a shared
    # ret. As default RV32 raw input the first word is not decodable and
    # discovery starts at the ret; with --arch rv64 the whole 8-byte
    # function is recovered.
    with tempfile.TemporaryDirectory() as td:
        raw64 = Path(td) / "rv64-addiw.bin"
        addiw_a0_a1_0 = (11 << 15) | (10 << 7) | 0x1B
        raw64.write_bytes(struct.pack("<II", addiw_a0_a1_0, 0x00008067))

        def check_raw_explicit_arch(call):
            r = call(1, "list_functions", {"path": str(raw64)})["result"]
            if "isError" in r or "sub_10004" not in \
                    r["content"][0]["text"]:
                fail("raw default-rv32 control unexpected: %r" % r)
            r = call(2, "list_functions", {
                "path": str(raw64), "arch": "rv64"})["result"]
            text = r["content"][0]["text"] if "content" in r else ""
            if "isError" in r or "0x00010000" not in text or \
                    "0x00000008" not in text or "sub_10000" not in text:
                fail("explicit raw arch did not reach image pipeline: %r" % r)

        run_extra_server(
            ["--image", "--raw", "0x10000"], check_raw_explicit_arch)

        def check_raw_startup_arch(call):
            r = call(1, "list_functions", {"path": str(raw64)})["result"]
            text = r["content"][0]["text"] if "content" in r else ""
            if "isError" in r or "0x00010000" not in text or \
                    "0x00000008" not in text or "sub_10000" not in text:
                fail("startup --arch was not propagated: %r" % r)

        run_extra_server(
            ["--image", "--raw", "0x10000", "--arch", "rv64"],
            check_raw_startup_arch)

        # Backend-selection startup flags ride image-mode calls too. This
        # MIPS `jr ra; nop` blob is meaningless to the built-in raw RV32
        # default, while --arch sleigh is only usable when the server
        # startup --sleigh spec is propagated into the tool invocation.
        mips32 = Path(td) / "mips32be.bin"
        mips32.write_bytes(struct.pack(">II", 0x03E00008, 0x00000000))
        spec = Path(__file__).resolve().parent.parent / \
            "libs/dc_sleigh/specs/mips32/mips32be.slaspec"
        if not spec.exists():
            fail("missing MIPS SLEIGH spec fixture: %s" % spec)

        def check_sleigh_startup(call):
            r = call(1, "list_functions", {"path": str(mips32)})["result"]
            text = r["content"][0]["text"] if "content" in r else ""
            if "isError" in r or "sub_10000" not in text:
                fail("startup --sleigh was not propagated: %r" % r)
            # An explicit per-call arch is a real override: it must not
            # inherit the startup SLEIGH spec and be forced back to MIPS.
            r = call(2, "list_functions", {
                "path": str(raw64), "arch": "rv64"})["result"]
            text = r["content"][0]["text"] if "content" in r else ""
            if "isError" in r or "0x00000008" not in text or \
                    "sub_10000" not in text:
                fail("explicit arch did not override startup --sleigh: %r" % r)

        run_extra_server(
            ["--image", "--raw", "0x10000", "--arch", "sleigh",
             "--sleigh", str(spec)],
            check_sleigh_startup)

        # Startup --plugin/--arch-id propagation covers the numeric plugin
        # backend path. The bytes are toy-ISA `li r2,7; ret` (one 32-bit
        # little-endian word per instruction; see tests/plugin_sample.cpp).
        toy = Path(td) / "toy-isa.bin"
        toy.write_bytes(bytes([0x01, 0x01, 0x07, 0x00,
                               0x05, 0x00, 0x00, 0x00]))

        def check_plugin_startup(call):
            r = call(1, "list_functions", {"path": str(toy)})["result"]
            text = r["content"][0]["text"] if "content" in r else ""
            if "isError" in r or "0x00001000" not in text or \
                    "0x00000008" not in text or "sub_1000" not in text:
                fail("startup --plugin/--arch-id list failed: %r" % r)
            r = call(2, "decompile", {
                "path": str(toy), "function": "sub_1000"})["result"]
            text = r["content"][0]["text"] if "content" in r else ""
            if "isError" in r or "return 7" not in text:
                fail("startup --plugin/--arch-id decompile failed: %r" % r)

        run_extra_server(
            ["--image", "--raw", "0x1000", "--plugin", args.plugin,
             "--arch-id", "7"],
            check_plugin_startup)

    print("check_mcp: ok")


if __name__ == "__main__":
    main()
