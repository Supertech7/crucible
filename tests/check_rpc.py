#!/usr/bin/env python3
"""Smoke test for the --rpc headless daemon (VS Code extension transport).

Spawns `riscv-decomp --rpc`, speaks newline-delimited JSON
({"id","method","params"} -> {"id","result"|"error"}), and verifies:
inventory, decompile, disasm, callers/callees, emulate, session rename +
setType (with and without a .reproj dbFile), the read-only query
methods (search/objects/strings/fid/refs/path/dot), emulate
trace/replay, saveProject/loadProject, malformed-line and
unknown-method error frames, and that stdout carries only protocol
frames.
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

    # lookup/locate -> structured navigation records (goto-definition).
    # Runs before the session renames below, so "add" still resolves.
    inv_by_name = {f["name"]: f for f in inv["functions"]}
    lk = ok(40, "lookup", {"elf": elf, "name": "add"})
    if not isinstance(lk, dict):
        fail("lookup result not an object: %r" % (lk,))
    if lk.get("name") != "add" or lk.get("addr") != inv_by_name["add"]["addr"] \
            or lk.get("size") != inv_by_name["add"]["size"]:
        fail("lookup(add) mismatch vs inventory: %r" % (lk,))
    # Numeric operand resolves to the containing function.
    lk2 = ok(41, "lookup", {"elf": elf, "name": inv_by_name["add"]["addr"]})
    if not isinstance(lk2, dict) or lk2.get("name") != "add":
        fail("lookup(addr) did not resolve to add: %r" % (lk2,))
    # locate -> containing function + offset for an interior address.
    add_addr = int(inv_by_name["add"]["addr"], 16)
    add_size = inv_by_name["add"]["size"]
    interior = add_addr + min(4, max(1, add_size - 1))
    lc = ok(42, "locate", {"elf": elf, "addr": "0x%08x" % interior})
    if not isinstance(lc, dict) or lc.get("name") != "add":
        fail("locate(interior) wrong function: %r" % (lc,))
    if lc.get("addr") != inv_by_name["add"]["addr"]:
        fail("locate addr is not the function entry: %r" % (lc,))
    if lc.get("offset") != interior - add_addr:
        fail("locate offset wrong: %r (want %d)" % (lc, interior - add_addr))
    # Error frames: missing params, unresolvable name, bad/uncovered addr.
    r = rpc(43, "lookup", {"elf": elf})
    if "error" not in r or "name" not in r["error"].get("message", ""):
        fail("lookup without name did not error: %r" % (r,))
    r = rpc(44, "lookup", {"elf": elf, "name": "no_such_fn_xyz"})
    if "error" not in r:
        fail("lookup bogus name did not error: %r" % (r,))
    r = rpc(45, "locate", {"elf": elf})
    if "error" not in r or "addr" not in r["error"].get("message", ""):
        fail("locate without addr did not error: %r" % (r,))
    r = rpc(46, "locate", {"elf": elf, "addr": "not_an_addr"})
    if "error" not in r:
        fail("locate bad addr did not error: %r" % (r,))
    r = rpc(47, "locate", {"elf": elf, "addr": "0xffffffff"})
    if "error" not in r:
        fail("locate uncovered addr did not error: %r" % (r,))

    # saveProject/loadProject: --save project file + session --load
    # overlay. This block runs BEFORE the session renames below on
    # purpose: a project saved now records the ORIGINAL symbol names, so
    # the later --rename add=myadd still resolves its OLD operand. A
    # project saved after the renames would already carry "myadd" and the
    # rename's OLD="add" lookup would fail on every subsequent call.
    with tempfile.TemporaryDirectory() as td:
        proj = os.path.join(td, "sample.proj")
        sp = ok(90, "saveProject",
                {"elf": elf, "file": proj, "func": "add"})
        if not isinstance(sp, dict) or sp.get("ok") is not True:
            fail("saveProject result unexpected: %r" % (sp,))
        if not os.path.exists(proj):
            fail("saveProject did not write %s" % proj)

        lp = ok(91, "loadProject", {"elf": elf, "path": proj})
        if not isinstance(lp, dict) or lp.get("loaded") is not True:
            fail("loadProject result unexpected: %r" % (lp,))
        # The loaded project replays on later calls; decompile still works.
        dcP = ok(92, "decompile", {"elf": elf, "func": "add"})
        if "add" not in dcP:
            fail("decompile after loadProject unexpected: %r" % (dcP[:200],))

        # A bogus project path must error on THIS call and leave the
        # session usable (the failed loadPath is rolled back).
        r = rpc(93, "loadProject",
                {"elf": elf, "path": os.path.join(td, "missing.proj")})
        if "error" not in r:
            fail("loadProject with missing file did not error: %r" % (r,))
        pong = ok(94, "ping")
        if pong != {"pong": True}:
            fail("daemon did not survive bad loadProject")
        # The good project is still the session overlay; clear it.
        lp2 = ok(95, "loadProject", {"elf": elf, "path": proj})
        if not isinstance(lp2, dict) or lp2.get("loaded") is not True:
            fail("loadProject reload result unexpected: %r" % (lp2,))
        lp3 = ok(96, "loadProject", {"elf": elf, "path": ""})
        if not isinstance(lp3, dict) or lp3.get("loaded") is not False:
            fail("loadProject clear result unexpected: %r" % (lp3,))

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

    # --- read-only query methods -------------------------------------
    # (session renames so far: add->myadd, max->mymax)

    # objects/strings/fid -> text inventories.
    objs = ok(18, "objects", {"elf": elf})
    if not isinstance(objs, str):
        fail("objects result not text: %r" % (objs,))
    strs = ok(19, "strings", {"elf": elf})
    if not isinstance(strs, str) or not strs.strip():
        fail("strings result empty: %r" % (strs,))
    fids = ok(20, "fid", {"elf": elf})
    if not isinstance(fids, str) or "fid=0x" not in fids:
        fail("fid result unexpected: %r" % (fids,))

    # search str: spec over section bytes -> quoted hit context.
    sr = ok(21, "search", {"elf": elf, "pattern": 'str:"Decompile me!"'})
    if not isinstance(sr, str) or "Decompile" not in sr:
        fail("search(str:) result unexpected: %r" % (sr,))
    # --search-in restricts to one section; a bogus section errors.
    sr2 = ok(22, "search",
             {"elf": elf, "pattern": 'str:"Decompile me!"',
              "section": ".rodata"})
    if not isinstance(sr2, str):
        fail("search --search-in result not text: %r" % (sr2,))
    r = rpc(23, "search", {"elf": elf, "pattern": "str:x",
                           "section": "no_such_section"})
    if "error" not in r:
        fail("search with bogus section did not error: %r" % (r,))
    r = rpc(24, "search", {"elf": elf})
    if "error" not in r or "pattern" not in r["error"].get("message", ""):
        fail("search without pattern did not error: %r" % (r,))

    # refs -> "refs to <target>:" text (fixture objects may have no
    # incoming refs, which still prints the header).
    objname = None
    for line in objs.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] != "":
            objname = parts[2]
            break
    if objname is not None:
        rf = ok(25, "refs", {"elf": elf, "target": objname})
        if not isinstance(rf, str) or not rf.startswith("refs to "):
            fail("refs(%s) result unexpected: %r" % (objname, rf))
    r = rpc(26, "refs", {"elf": elf})
    if "error" not in r or "target" not in r["error"].get("message", ""):
        fail("refs without target did not error: %r" % (r,))

    # path -> "a -> b -> c" call path (main calls add, renamed myadd).
    p = ok(27, "path", {"elf": elf, "from": "main", "to": "myadd"})
    if not isinstance(p, str) or "main" not in p or "myadd" not in p:
        fail("path(main,myadd) result unexpected: %r" % (p,))
    r = rpc(28, "path", {"elf": elf, "from": "main"})
    if "error" not in r:
        fail("path without to did not error: %r" % (r,))

    # dot -> Graphviz digraph text.
    d = ok(29, "dot", {"elf": elf})
    if not isinstance(d, str) or "digraph calls" not in d:
        fail("dot result unexpected: %r" % (d[:200],))

    # callers/callees param extensions: transitive + all.
    cal = ok(30, "callees", {"elf": elf, "func": "main",
                             "transitive": True})
    if not isinstance(cal, str):
        fail("callees(transitive) result not text: %r" % (cal,))
    calall = ok(31, "callees", {"elf": elf, "all": True})
    if not isinstance(calall, str):
        fail("callees(all) result not text: %r" % (calall,))
    r = rpc(32, "callees", {"elf": elf})
    if "error" not in r:
        fail("callees without func/all did not error: %r" % (r,))

    # decompile param extensions: dumpDisasm + selector validation.
    dd = ok(33, "decompile", {"elf": elf, "func": "myadd",
                              "dumpDisasm": True})
    if not isinstance(dd, str) or "DISASM" not in dd:
        fail("decompile(dumpDisasm) result unexpected: %r" % (dd[:200],))
    r = rpc(34, "decompile", {"elf": elf})
    if "error" not in r:
        fail("decompile without func/all did not error: %r" % (r,))

    # emulate trace/replay (.retrace round-trip) + save/loadProject.
    with tempfile.TemporaryDirectory() as td:
        trace = os.path.join(td, "run.retrace")
        em = ok(35, "emulate",
                {"elf": elf, "func": "myadd", "args": ["2", "3"],
                 "trace": trace})
        if not isinstance(em, str) or "trace: wrote" not in em:
            fail("emulate(trace) result unexpected: %r" % (em,))
        if not os.path.exists(trace):
            fail("emulate(trace) did not write %s" % trace)
        rp = ok(36, "emulate",
                {"elf": elf, "func": "myadd", "args": ["2", "3"],
                 "replay": trace, "rewind": 1})
        if not isinstance(rp, str) or "rewind:" not in rp:
            fail("emulate(replay+rewind) result unexpected: %r" % (rp,))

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
