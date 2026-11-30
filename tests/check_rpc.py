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


last_req = None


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
            err = proc.stderr.read() if proc.poll() is not None else ""
            fail("daemon closed stdout after %r (rc=%s, stderr tail: %s)"
                 % (last_req, proc.poll(), err[-1500:]))
        try:
            return json.loads(line)
        except json.JSONDecodeError as e:
            fail("non-JSON response: %r (%s)" % (line, e))

    def rpc(i, method, params=None):
        global last_req
        last_req = (i, method)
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

    # --- emu* live emulation sessions --------------------------------
    # One session per elf; engines: RV32 Emulator (this fixture),
    # Arm64Emu/X64Emu when the sibling image fixtures are present.

    # Session methods before emuOpen -> clean error frames.
    r = rpc(50, "emuStep", {"elf": elf})
    if "error" not in r or "emuOpen" not in r["error"].get("message", ""):
        fail("emuStep without session did not error: %r" % (r,))
    r = rpc(51, "emuOpen", {"elf": elf, "func": "no_such_fn_xyz"})
    if "error" not in r:
        fail("emuOpen bogus func did not error: %r" % (r,))

    # RV32: open on `add` (session renames don't affect the file's
    # symtab), args a0=2 a1=3.
    op = ok(52, "emuOpen", {"elf": elf, "func": "add",
                            "args": ["2", "3"]})
    if not isinstance(op, dict) or op.get("arch") != "rv32":
        fail("emuOpen(arch) unexpected: %r" % (op,))
    for k in ("entry", "pc", "session"):
        if k not in op:
            fail("emuOpen missing %r: %r" % (k, op))
    if not isinstance(op.get("regions"), list) or not op["regions"]:
        fail("emuOpen regions empty: %r" % (op,))
    entry_addr = int(op["entry"], 16)

    # emuStep: one instruction, still running.
    st = ok(53, "emuStep", {"elf": elf})
    if st.get("stop") != "running" or st.get("rc") != 0 \
            or st.get("steps") != 1:
        fail("emuStep(1) unexpected: %r" % (st,))
    # add is 2 instructions (add + ret); the halt sentinel is detected
    # on the step AFTER the ret executes, so steps==2 still reports
    # "running" here and emuRun below observes the halt.
    st = ok(54, "emuStep", {"elf": elf, "n": 1})
    if st.get("steps") != 2 or st.get("rc") != 0:
        fail("emuStep(1)#2 unexpected: %r" % (st,))

    # emuRun to halt: add returns 5 in a0.
    rn = ok(55, "emuRun", {"elf": elf})
    if rn.get("halted") is not True or rn.get("stop") != "halt" \
            or rn.get("ret") != "0x00000005":
        fail("emuRun(add 2 3) unexpected: %r" % (rn,))

    # emuRegs: ABI names + pc; a0 holds the return value.
    rg = ok(56, "emuRegs", {"elf": elf})
    if rg.get("arch") != "rv32" or "a0" not in rg.get("regs", {}) \
            or "pc" not in rg["regs"] or "ra" not in rg["regs"]:
        fail("emuRegs shape unexpected: %r" % (rg,))
    if rg["regs"]["a0"] != "0x00000005":
        fail("emuRegs a0 wrong: %r" % (rg["regs"].get("a0"),))

    # emuMemRead at the entry: nonzero instruction bytes, exact length.
    mr = ok(57, "emuMemRead", {"elf": elf, "addr": op["entry"], "len": 4})
    if mr.get("len") != 4 or len(mr.get("data", "")) != 8:
        fail("emuMemRead shape unexpected: %r" % (mr,))
    # emuMemWrite into the stack (writable), read back LE.
    sp = int(rg["regs"]["sp"], 16)
    mw = ok(58, "emuMemWrite",
            {"elf": elf, "addr": "0x%08x" % (sp - 16),
             "value": "0xdeadbeef", "size": 4})
    if mw.get("ok") is not True or mw.get("written") != 4:
        fail("emuMemWrite unexpected: %r" % (mw,))
    mr2 = ok(59, "emuMemRead",
             {"elf": elf, "addr": "0x%08x" % (sp - 16), "len": 4})
    if mr2.get("data") != "efbeadde":
        fail("emuMemWrite/readback wrong: %r" % (mr2,))
    # hex `data` form of emuMemWrite.
    mw2 = ok(60, "emuMemWrite",
             {"elf": elf, "addr": "0x%08x" % (sp - 16),
              "data": "01020304"})
    if mw2.get("ok") is not True:
        fail("emuMemWrite(data) unexpected: %r" % (mw2,))
    mr3 = ok(61, "emuMemRead",
             {"elf": elf, "addr": "0x%08x" % (sp - 16), "len": 4})
    if mr3.get("data") != "01020304":
        fail("emuMemWrite(data) readback wrong: %r" % (mr3,))

    # emuDisasm: address-scoped decode at the entry — `add` is
    # add+ret, and the sweep decodes whatever bytes follow.
    ds = ok(611, "emuDisasm",
            {"elf": elf, "addr": op["entry"], "count": 4})
    if ds.get("arch") != "rv32" or not isinstance(ds.get("insns"), list) \
            or not ds["insns"]:
        fail("emuDisasm shape unexpected: %r" % (ds,))
    first = ds["insns"][0]
    if first.get("addr") != op["entry"] or "text" not in first \
            or "bytes" not in first:
        fail("emuDisasm first insn unexpected: %r" % (first,))
    if ds.get("count") != len(ds["insns"]):
        fail("emuDisasm count mismatch: %r" % (ds,))
    # Unmapped sweep start -> empty insns + stoppedAt, not an error.
    ds2 = ok(612, "emuDisasm",
             {"elf": elf, "addr": "0xdeadbeef", "count": 4})
    if ds2.get("insns") != [] or "stoppedAt" not in ds2:
        fail("emuDisasm unmapped unexpected: %r" % (ds2,))
    r = rpc(613, "emuDisasm", {"elf": elf})
    if "error" not in r or "params.addr" not in r["error"].get("message", ""):
        fail("emuDisasm missing addr did not error: %r" % (r,))

    # Error frames: unmapped read, bad hex, session ops after close.
    r = rpc(62, "emuMemRead", {"elf": elf, "addr": "0xdeadbeef", "len": 4})
    if "error" not in r:
        fail("emuMemRead unmapped did not error: %r" % (r,))
    r = rpc(63, "emuMemWrite",
            {"elf": elf, "addr": "0x%08x" % (sp - 16), "data": "xyz"})
    if "error" not in r:
        fail("emuMemWrite bad hex did not error: %r" % (r,))

    # emuReset re-primes at the open entry with fresh args; a0 back to 2.
    rs = ok(64, "emuReset", {"elf": elf})
    if rs.get("entry") != op["entry"] or rs.get("pc") != op["entry"]:
        fail("emuReset unexpected: %r" % (rs,))
    rg2 = ok(65, "emuRegs", {"elf": elf})
    if rg2["regs"].get("a0") != "0x00000002" \
            or rg2["regs"].get("a1") != "0x00000003":
        fail("emuReset did not restore args: %r" % (rg2["regs"],))
    # emuRun again still returns 5 (memory writes didn't disturb code).
    rn2 = ok(66, "emuRun", {"elf": elf, "maxSteps": 1000})
    if rn2.get("ret") != "0x00000005":
        fail("emuRun after reset unexpected: %r" % (rn2,))

    # emuStepOver/emuStepOut on rv32. `add` is a leaf (add + ret), so
    # stepOver degrades to a single instruction; stepOut uses the
    # ra link-register heuristic — at top level ra == kEmuHalt, so it
    # runs the rest of the function and stops with pc on the sentinel.
    rs2 = ok(681, "emuReset", {"elf": elf})
    if rs2.get("entry") != op["entry"]:
        fail("emuReset#2 unexpected: %r" % (rs2,))
    so = ok(682, "emuStepOver", {"elf": elf})
    if so.get("rc") != 0 or so.get("steps") != 1:
        fail("emuStepOver(leaf) unexpected: %r" % (so,))
    so2 = ok(683, "emuStepOut", {"elf": elf})
    if so2.get("rc") != 0 or so2.get("pc") != "0x000000007fff0000":
        fail("emuStepOut(top-level) unexpected: %r" % (so2,))

    cl = ok(67, "emuClose", {"elf": elf})
    if cl.get("closed") is not True:
        fail("emuClose unexpected: %r" % (cl,))
    r = rpc(68, "emuStep", {"elf": elf})
    if "error" not in r or "emuOpen" not in r["error"].get("message", ""):
        fail("emuStep after emuClose did not error: %r" % (r,))

    # --- 64-bit engines (sibling image fixtures, when present) --------
    fixture_dir = os.path.dirname(os.path.abspath(args.elf))
    a64_elf = os.path.join(fixture_dir, "aarch64.elf64")
    x64_elf = os.path.join(fixture_dir, "x86_64.elf64")
    if os.path.exists(a64_elf):
        # aarch64 `add`: x0 = x0 + x1 -> 40 + 2 = 42, ret -> halt.
        op = ok(70, "emuOpen",
                {"elf": a64_elf, "func": "add", "args": ["40", "2"]})
        if op.get("arch") != "aarch64":
            fail("emuOpen aarch64 arch wrong: %r" % (op,))
        rn = ok(71, "emuRun", {"elf": a64_elf})
        if rn.get("halted") is not True \
                or rn.get("ret") != "0x000000000000002a":
            fail("emuRun aarch64 add unexpected: %r" % (rn,))
        rg = ok(72, "emuRegs", {"elf": a64_elf})
        regs = rg.get("regs", {})
        for want in ("x0", "x30", "sp", "pc", "pstate"):
            if want not in regs:
                fail("emuRegs aarch64 missing %s: %r" % (want, rg))
        if regs.get("x0") != "0x000000000000002a":
            fail("emuRegs aarch64 x0 wrong: %r" % (regs.get("x0"),))
        ok(73, "emuClose", {"elf": a64_elf})
    if os.path.exists(x64_elf):
        # x86-64 `add`: rax = rdi + rsi -> 0x1111 + 0x2222 = 0x3333.
        op = ok(74, "emuOpen",
                {"elf": x64_elf, "func": "add",
                 "args": ["0x1111", "0x2222"]})
        if op.get("arch") != "x86-64":
            fail("emuOpen x64 arch wrong: %r" % (op,))
        rn = ok(75, "emuRun", {"elf": x64_elf})
        if rn.get("halted") is not True \
                or rn.get("ret") != "0x0000000000003333":
            fail("emuRun x64 add unexpected: %r" % (rn,))
        rg = ok(76, "emuRegs", {"elf": x64_elf})
        regs = rg.get("regs", {})
        for want in ("rax", "rip", "eflags", "rsp", "rdi", "rsi"):
            if want not in regs:
                fail("emuRegs x64 missing %s: %r" % (want, rg))
        if regs.get("rax") != "0x0000000000003333":
            fail("emuRegs x64 rax wrong: %r" % (regs.get("rax"),))
        ok(77, "emuClose", {"elf": x64_elf})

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
