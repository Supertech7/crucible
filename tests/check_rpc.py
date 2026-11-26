#!/usr/bin/env python3
"""Smoke test for the --rpc headless daemon (VS Code extension transport).

Spawns `riscv-decomp --rpc`, speaks newline-delimited JSON
({"id","method","params"} -> {"id","result"|"error"}), and verifies:
inventory, decompile, disasm, callers/callees, emulate, session rename +
setType (with and without a .reproj dbFile), malformed-line and
unknown-method error frames, and that stdout carries only protocol frames.
"""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile


def fail(msg):
    print("check_rpc: FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    proc = subprocess.Popen(
        [args.decomp, "--rpc"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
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
            fail("daemon closed stdout")
        try:
            return json.loads(line)
        except json.JSONDecodeError as e:
            fail("non-JSON response: %r (%s)" % (line, e))

    def rpc(i, method, params=None):
        msg = {"id": i, "method": method}
        if params is not None:
            msg["params"] = params
        send(msg)
        return read_resp()

    def ok(i, method, params=None):
        r = rpc(i, method, params)
        if "error" in r:
            fail("%s -> unexpected error: %r" % (method, r["error"]))
        if r.get("id") != i:
            fail("%s -> id mismatch: %r" % (method, r))
        return r["result"]

    elf = args.elf

    # ping (mock parity; not part of the documented method set).
    if ok(1, "ping") != {"pong": True}:
        fail("ping result unexpected")

    # inventory -> {"entry","functions":[{name,addr,size}]}
    inv = ok(2, "inventory", {"elf": elf})
    if not isinstance(inv, dict) or "functions" not in inv or "entry" not in inv:
        fail("inventory result shape wrong: %r" % (inv,))
    names = [f.get("name") for f in inv["functions"]]
    for want in ("add", "main"):
        if want not in names:
            fail("inventory missing function %r (got %r)" % (want, names))

    # decompile -> pseudo-C text containing the add body.
    dc = ok(3, "decompile", {"elf": elf, "func": "add"})
    if not isinstance(dc, str) or "a0 + a1" not in dc:
        fail("decompile(add) result unexpected: %r" % (dc,))

    # disasm -> DISASM block plus pseudo-C (extension extractDisasm input).
    dsm = ok(4, "disasm", {"elf": elf, "func": "add"})
    if not isinstance(dsm, str) or "DISASM " not in dsm:
        fail("disasm(add) result unexpected: %r" % (dsm,))

    # callers/callees -> text edge lists (main calls add in the fixture).
    callers = ok(5, "callers", {"elf": elf, "func": "add"})
    callees = ok(6, "callees", {"elf": elf, "func": "main"})
    if not isinstance(callers, str) or "main" not in callers:
        fail("callers(add) unexpected: %r" % (callers,))
    if not isinstance(callees, str) or "add" not in callees:
        fail("callees(main) unexpected: %r" % (callees,))

    # xrefs -> text (may legitimately report no data refs).
    xr = ok(7, "xrefs", {"elf": elf, "func": "add"})
    if not isinstance(xr, str):
        fail("xrefs result not text: %r" % (xr,))

    # emulate -> "a0 = 0x..." (add(2,3) == 5).
    em = ok(8, "emulate", {"elf": elf, "func": "add", "args": ["2", "3"]})
    if not isinstance(em, str) or "0x00000005" not in em:
        fail("emulate(add 2 3) unexpected: %r" % (em,))

    # rename without a db -> clean error frame, but the session edit
    # still applies to later decompiles.
    r = rpc(9, "rename", {"elf": elf, "old": "add", "new": "myadd"})
    if "error" not in r or "reproj" not in r["error"].get("message", ""):
        fail("rename without dbFile did not error cleanly: %r" % (r,))
    dc2 = ok(10, "decompile", {"elf": elf, "func": "myadd"})
    if "myadd" not in dc2:
        fail("session rename did not propagate to decompile: %r" % (dc2,))

    # Malformed JSON -> error frame, daemon survives.
    send_raw("{not json")
    bad = read_resp()
    if "error" not in bad:
        fail("malformed line did not produce error frame: %r" % (bad,))
    pong = ok(11, "ping")
    if pong != {"pong": True}:
        fail("daemon did not survive malformed input")

    # Unknown method -> error frame.
    r = rpc(12, "bogus", {"elf": elf})
    if "error" not in r or "unknown method" not in r["error"].get("message", ""):
        fail("unknown method did not error: %r" % (r,))

    # Missing elf and missing func -> error frames.
    r = rpc(13, "decompile", {"func": "add"})
    if "error" not in r:
        fail("decompile without elf did not error: %r" % (r,))
    r = rpc(14, "decompile", {"elf": elf})
    if "error" not in r:
        fail("decompile without func did not error: %r" % (r,))

    # rename + setType persisted into a .reproj database.
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "sample.reproj")
        b = subprocess.run([args.decomp, args.elf, "--reproj", db],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if b.returncode != 0:
            fail("--reproj fixture build failed: %s" % b.stderr.decode())

        r = rpc(15, "rename",
                {"elf": elf, "old": "max", "new": "mymax", "dbFile": db})
        if "error" in r:
            fail("rename with dbFile errored: %r" % (r["error"],))
        res = r.get("result", {})
        if res.get("db") is not True:
            fail("rename did not report db persistence: %r" % (res,))

        r = rpc(16, "setType",
                {"elf": elf, "func": "tail", "sig": "int32_t(int32_t)",
                 "dbFile": db})
        if "error" in r:
            fail("setType with dbFile errored: %r" % (r["error"],))

        # Verify the rename landed in the sqlite db (functions/symbols).
        con = sqlite3.connect(db)
        try:
            names = set()
            for table in ("functions", "symbols"):
                try:
                    for (nm,) in con.execute(
                            "SELECT name FROM %s" % table):
                        names.add(nm)
                except sqlite3.OperationalError:
                    pass
        finally:
            con.close()
        if "mymax" not in names:
            fail("rename not persisted to .reproj (names: %r)" % (names,))

        # Session rename also affects later decompiles.
        dc3 = ok(17, "decompile", {"elf": elf, "func": "mymax"})
        if "mymax" not in dc3:
            fail("db rename did not propagate to decompile")

    proc.stdin.close()
    proc.wait(timeout=30)
    err = proc.stderr.read()
    # stdout must have carried only JSON frames — verified implicitly by
    # every read_resp() succeeding. Diagnostics belong on stderr.
    if proc.returncode != 0:
        fail("daemon exited with %d (stderr: %s)"
             % (proc.returncode, err[-2000:]))
    print("check_rpc: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
