#!/usr/bin/env python3
"""Process-level integration mutation fuzzing for riscv-decomp.

This deliberately complements tests/fuzz/fuzz_driver.cpp. The in-process
driver fuzzes library parsers and bounded consumers; this script mutates
structured binary/database seeds and launches the real riscv-decomp
executable so coverage reaches implementation layers that live on the CLI
side:

  * the real newline-delimited --rpc dispatcher and session edit methods;
  * end-to-end ElfFile DWARF consumption through CLI inventory/type paths;
  * fingerprint-compatible --db-decompile and --reproj-export behavior.

Malformed inputs are expected to fail. A fuzz failure means the child
crashes, times out, violates RPC framing, or terminates with an abnormal
process status. On failure the mutant and child output are copied to the
artifact directory for direct reproduction.
"""

import argparse
import json
import os
import random
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


EDGE_U64 = [
    0,
    1,
    2,
    3,
    4,
    7,
    8,
    15,
    16,
    31,
    32,
    63,
    64,
    127,
    128,
    255,
    256,
    4096,
    0x7FFFFFFF,
    0x80000000,
    0xFFFFFFFF,
    0x100000000,
    0x7FFFFFFFFFFFFFFF,
    0x8000000000000000,
    0xFFFFFFFFFFFFFFFF,
]


def edge_i64(rng):
    v = rng.choice(EDGE_U64)
    # SQLite INTEGER is signed. Interpreting high-bit edge values as signed
    # also gives the image reconstruction paths hostile negative ranges.
    return v - (1 << 64) if v & (1 << 63) else v


def rand_bytes(rng, n):
    return bytes(rng.randrange(256) for _ in range(n))


def rand_text(rng, limit=48):
    alphabets = [
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
        " \t\\'\"()[]{}+-*/%<>=&|!?,;:.@#$",
        "\x00\x01\x1f\x7f",
    ]
    n = rng.randrange(0, limit + 1)
    chars = []
    for _ in range(n):
        if rng.randrange(12) == 0:
            # Valid non-surrogate Unicode; UTF-8 decoder/emitter edge.
            chars.append(chr(rng.choice([0x80, 0xFF, 0x100, 0x20AC, 0x1F600])))
        else:
            chars.append(rng.choice(rng.choice(alphabets)))
    return "".join(chars)


def mutate_blob(blob, rng, max_len=1024):
    data = bytearray(blob[:max_len])
    if not data:
        data.extend(rand_bytes(rng, 1 + rng.randrange(16)))
    for _ in range(1 + rng.randrange(4)):
        op = rng.randrange(7)
        pos = rng.randrange(len(data))
        if op == 0:
            data[pos] ^= 1 << rng.randrange(8)
        elif op == 1:
            data[pos] = (data[pos] + rng.choice([-128, -16, -1, 1, 16, 127])) & 0xFF
        elif op == 2:
            data[pos] = rng.choice([0, 1, 0x7F, 0x80, 0xFE, 0xFF])
        elif op == 3 and len(data) < max_len:
            data[pos:pos] = rand_bytes(rng, 1 + rng.randrange(12))
        elif op == 4 and len(data) > 1:
            end = min(len(data), pos + 1 + rng.randrange(8))
            del data[pos:end]
        elif op == 5:
            width = min(len(data) - pos, rng.choice([1, 2, 4, 8]))
            data[pos:pos + width] = b"\x00" * width
        else:
            width = min(len(data) - pos, rng.choice([1, 2, 4, 8]))
            data[pos:pos + width] = rand_bytes(rng, width)
    return bytes(data[:max_len])


class SectionSpan:
    __slots__ = ("index", "name", "offset", "size", "shoff")

    def __init__(self, index, name, offset, size, shoff):
        self.index = index
        self.name = name
        self.offset = offset
        self.size = size
        self.shoff = shoff


def elf32_section_spans(data):
    """Return in-file section byte spans for a little-endian ELF32."""
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        return [], None
    try:
        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_shentsize = struct.unpack_from("<H", data, 46)[0]
        e_shnum = struct.unpack_from("<H", data, 48)[0]
        e_shstrndx = struct.unpack_from("<H", data, 50)[0]
    except struct.error:
        return [], None
    if e_shentsize < 40 or e_shnum > 256 or e_shstrndx >= e_shnum:
        return [], None
    if e_shoff > len(data) or e_shnum * e_shentsize > len(data) - e_shoff:
        return [], None

    def shdr(i):
        return struct.unpack_from("<10I", data, e_shoff + i * e_shentsize)

    try:
        shstr = shdr(e_shstrndx)
        names_off, names_size = shstr[4], shstr[5]
        if names_off > len(data) or names_size > len(data) - names_off:
            return [], (e_shoff, e_shentsize, e_shnum)

        def secname(nameoff):
            p = names_off + nameoff
            if p >= names_off + names_size:
                return ""
            end = data.find(b"\0", p, names_off + names_size)
            if end < 0:
                return ""
            return data[p:end].decode("ascii", "replace")

        out = []
        for i in range(e_shnum):
            sh = shdr(i)
            off, size = sh[4], sh[5]
            if size and off <= len(data) and size <= len(data) - off:
                out.append(SectionSpan(i, secname(sh[0]), off, size, e_shoff))
        return out, (e_shoff, e_shentsize, e_shnum)
    except (struct.error, OverflowError):
        return [], None


def mutate_span_in_place(data, start, size, rng):
    if size <= 0 or start >= len(data):
        return
    end = min(len(data), start + size)
    if end <= start:
        return
    pos = rng.randrange(start, end)
    op = rng.randrange(7)
    if op == 0:
        data[pos] ^= 1 << rng.randrange(8)
    elif op == 1:
        data[pos] = (data[pos] + rng.choice([-128, -16, -1, 1, 16, 127])) & 0xFF
    elif op == 2:
        data[pos] = rng.choice([0, 1, 0x7F, 0x80, 0xFE, 0xFF])
    elif op == 3:
        width = min(end - pos, rng.choice([1, 2, 4, 8]))
        data[pos:pos + width] = b"\x00" * width
    elif op == 4:
        width = min(end - pos, rng.choice([1, 2, 4, 8]))
        data[pos:pos + width] = b"\xff" * width
    elif op == 5:
        width = min(end - pos, rng.choice([1, 2, 4, 8]))
        data[pos:pos + width] = rand_bytes(rng, width)
    else:
        width = min(end - pos, rng.choice([2, 4, 8, 16]))
        src = rng.randrange(start, end - width + 1) if end - start >= width else pos
        data[pos:pos + width] = data[src:src + width]


def mutate_elf_bytes(seed, rng, prefer_debug=False):
    """Structure-aware ELF mutation preserving the ELF identity/header.

    Most edits land inside section payloads. For DWARF lanes, debug section
    payloads are weighted heavily so valid ELF structure carries mutations
    into the real ElfFile -> parseDwarf -> inventory/decompile chain rather
    than merely testing the ELF header parser.
    """
    data = bytearray(seed)
    sections, shinfo = elf32_section_spans(data)
    weighted = []
    for sec in sections:
        weight = 1
        if sec.name in (".text", "__text"):
            weight = 2
        if prefer_debug and sec.name.startswith(".debug"):
            weight = 8
        if sec.name in (".symtab", ".strtab", ".shstrtab"):
            weight = max(weight, 2)
        weighted.extend([sec] * weight)

    for _ in range(1 + rng.randrange(4)):
        if weighted and rng.random() < 0.82:
            sec = rng.choice(weighted)
            mutate_span_in_place(data, sec.offset, sec.size, rng)
        elif shinfo and rng.random() < 0.20:
            shoff, shentsize, shnum = shinfo
            mutate_span_in_place(data, shoff, shentsize * shnum, rng)
        elif len(data) > 64:
            # Rare unstructured payload mutation; never touch e_ident/header.
            mutate_span_in_place(data, 64, len(data) - 64, rng)

    r = rng.random()
    if r < 0.04 and len(data) > 128:
        del data[len(data) - rng.randrange(1, 65):]
    elif r < 0.11:
        data.extend(rand_bytes(rng, rng.randrange(1, 33)))
    return bytes(data)


class CaseFailure(Exception):
    def __init__(self, message, artifacts):
        super().__init__(message)
        self.artifacts = artifacts


def timed_run(cmd, timeout, stdin_bytes=None, cwd=None):
    try:
        proc = subprocess.run(
            [str(x) for x in cmd],
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
            timeout=timeout,
            check=False,
        )
        return proc, None
    except subprocess.TimeoutExpired as exc:
        return None, exc


def abnormal_status(rc):
    # Normal CLI rejections are 1/2. Negative POSIX statuses and Windows
    # exception codes are always defects for this harness.
    return rc is None or rc < 0 or rc > 16


def check_process(proc, timeout_exc, context, artifacts, expect_zero=False):
    if timeout_exc is not None:
        artifacts["timeout.stdout"] = timeout_exc.stdout or b""
        artifacts["timeout.stderr"] = timeout_exc.stderr or b""
        raise CaseFailure(f"{context}: process timed out", artifacts)
    artifacts["stdout.bin"] = proc.stdout or b""
    artifacts["stderr.bin"] = proc.stderr or b""
    if expect_zero and proc.returncode != 0:
        raise CaseFailure(f"{context}: expected rc=0, got {proc.returncode}", artifacts)
    if abnormal_status(proc.returncode):
        raise CaseFailure(f"{context}: abnormal process rc={proc.returncode}", artifacts)
    return proc


def write_artifacts(root, iteration, lane, artifacts):
    outdir = Path(root) / f"iter{iteration:05d}-{lane}"
    outdir.mkdir(parents=True, exist_ok=True)
    for name, value in artifacts.items():
        safe = name.replace("/", "_").replace("\\", "_")
        dest = outdir / safe
        if isinstance(value, (bytes, bytearray)):
            dest.write_bytes(bytes(value))
        elif value is not None and Path(value).exists():
            shutil.copyfile(value, dest)
    return outdir


def argv_text(rng, limit=24):
    # NUL is meaningful inside JSON payloads and SQLite text, but it cannot
    # be represented in an operating-system argv string. Keep process-level
    # operands launchable while retaining every other hostile character.
    return rand_text(rng, limit).replace("\x00", "_")


def scalar_or_text(rng):
    return rng.choice([
        True,
        False,
        None,
        0,
        1,
        -1,
        4096,
        0xFFFFFFFFFFFFFFFF,
        1.5,
        rand_text(rng, 24),
    ])


def rpc_batch_payload(rng, workdir):
    func_names = ["add", "main", "sum_to", "0x1000", "4096", rand_text(rng, 16)]
    func = rng.choices(func_names, weights=[55, 8, 5, 8, 5, 19], k=1)[0]
    project_path = workdir / "fuzz-rpc.dcproj"
    trace_path = workdir / "fuzz-rpc.retrace"
    args_good = ["2", "3"]

    candidates = [
        ("decompile", {"func": func}),
        ("decompile", {"func": func, "noStructure": rng.choice([True, False, 1, "yes"])}),
        ("disasm", {"func": func}),
        ("xrefs", {"func": func}),
        ("callers", {"func": func}),
        ("callees", {"func": func}),
        ("lookup", {"name": rng.choice(["add", "main", rand_text(rng, 12)])}),
        ("locate", {"addr": rng.choice(["0x1000", "4096", hex(rng.choice(EDGE_U64)), rand_text(rng, 8)])}),
        ("search", {"pattern": rng.choice(["mn:addi", "mn:jal", "imm:0", "re:.*", rand_text(rng, 10)])}),
        ("objects", {}),
        ("strings", {}),
        ("fid", {}),
        ("dot", {}),
        ("refs", {"target": rng.choice(["add", "main", "0x1000", rand_text(rng, 8)])}),
        ("path", {"from": rng.choice(["add", "main"]), "to": rng.choice(["main", "add", "sum_to"])}),
        ("emulate", {"func": "add", "args": args_good}),
        ("emulate", {"func": func, "args": [scalar_or_text(rng) for _ in range(rng.randrange(0, 5))]}),
        ("emulate", {"func": "add", "args": args_good, "trace": str(trace_path)}),
        ("emulate", {"func": "add", "args": args_good, "replay": str(trace_path)}),
    ]

    requests = []
    def add(method, params=None):
        req = {"jsonrpc": "2.0", "id": len(requests) + 1, "method": method}
        if params is not None:
            req["params"] = params
        requests.append(req)

    add("inventory", {})
    for method, params in rng.sample(candidates, k=min(8, len(candidates))):
        add(method, params)

    # Live-emulation session verbs. check_rpc.py validates their exact
    # happy-path semantics; mutation fuzzing here drives the same real
    # dispatcher/backend methods under a mutated image and with occasional
    # edge-valued parameters. Most operands stay valid so a successful
    # emuOpen reaches backend state, memory, breakpoint, watchpoint,
    # rewinding-metadata and disassembly paths instead of only validation.
    if rng.random() < 0.8:
        add("emuOpen", {"func": "add", "args": args_good})
        add("emuStep", {"n": rng.choices([1, 2, 8, 0, 10000001], weights=[60, 20, 10, 5, 5], k=1)[0]})
        add("emuRegs", {})
        add("emuMemRead", {
            "addr": rng.choice(["0x1000", "0x1038", hex(rng.choice(EDGE_U64))]),
            "len": rng.choices([1, 4, 16, 64, 0, 1048577], weights=[20, 45, 20, 5, 5, 5], k=1)[0],
        })
        add("emuMemWrite", rng.choice([
            {"addr": "0x1000", "data": "deadbeef"},
            {"addr": "0x1000", "value": rng.choice([0, 1, 0xdeadbeef]), "size": rng.choice([1, 4, 8, 9])},
            {"addr": hex(rng.choice(EDGE_U64)), "data": rand_bytes(rng, 1 + rng.randrange(16)).hex()},
        ]))
        add("emuRegWrite", {"reg": rng.choice(["a0", "sp", "pc", rand_text(rng, 8)]), "value": rng.choice(["2", "0x1000", str(rng.choice(EDGE_U64))])})
        add("emuSetPc", {"addr": rng.choice(["0x1000", "0x1038", hex(rng.choice(EDGE_U64))])})
        add("emuBreak", {"addr": rng.choice(["0x1000", "0x1004", hex(rng.choice(EDGE_U64))])})
        add("emuBreaks", {})
        add("emuUnbreak", {})
        add("emuWatch", {"addr": "0x1000", "size": rng.choice([1, 4, 16, 17]), "kind": rng.choice(["write", "read", "readwrite", rand_text(rng, 6)])})
        add("emuUnwatch", {})
        add("emuDisasm", {"addr": "0x1000", "count": rng.choices([1, 4, 16, 0, 4097], weights=[25, 45, 15, 5, 10], k=1)[0]})
        add("emuThreads", {})
        add("emuStack", {})
        add("emuRun", {"maxSteps": rng.choice([1, 4, 16, 0])})
        add("emuReset", {})
        add("emuClose", {})

    # A few malformed frames interrogate the dispatcher's validation paths;
    # they must produce JSON-RPC errors, not process failure or protocol loss.
    malformed_kind = rng.randrange(4)
    if malformed_kind == 0:
        add("definitely_not_a_real_method", {"x": scalar_or_text(rng)})
    elif malformed_kind == 1:
        add("decompile", scalar_or_text(rng))
    elif malformed_kind == 2:
        add("rename", {"target": scalar_or_text(rng), "newName": scalar_or_text(rng)})
    else:
        add("setType", {"target": scalar_or_text(rng), "signature": scalar_or_text(rng)})

    # Session-state methods run against a fingerprint-compatible .reproj
    # copied per iteration. save/loadProject also exercises real filesystem
    # side effects in the daemon rather than the library-only stub model.
    add("saveProject", {"file": str(project_path), "func": rng.choice(["add", func])})
    add("loadProject", {"path": str(project_path)})
    add("setType", {"func": "add", "sig": rng.choice([
        "int32_t(int32_t,int32_t)",
        "uint32_t(uint32_t)",
        "uint64_t()",
        "not a valid signature",
        rand_text(rng, 20),
    ])})
    add("rename", {"old": "add", "new": "fuzz_add"})
    add("ping", {})

    return ("\n".join(json.dumps(r, separators=(",", ":")) for r in requests) + "\n").encode("utf-8"), requests


def run_rpc_iteration(decomp, seed, base_db, workdir, rng, timeout):
    elf_path = workdir / "rpc-mutant.elf"
    db_path = workdir / "rpc-session.reproj"
    elf_bytes = mutate_elf_bytes(seed, rng, prefer_debug=False)
    elf_path.write_bytes(elf_bytes)
    shutil.copyfile(base_db, db_path)
    payload, requests = rpc_batch_payload(rng, workdir)

    artifacts = {
        "mutant.elf": elf_bytes,
        "payload.jsonl": payload,
        "session.reproj": db_path,
    }
    proc, timeout_exc = timed_run(
        [decomp, "--rpc", elf_path, "--reproj", db_path],
        timeout * 2,
        stdin_bytes=payload,
    )
    proc = check_process(proc, timeout_exc, "rpc batch", artifacts, expect_zero=True)

    lines = (proc.stdout or b"").splitlines()
    frames = []
    try:
        frames = [json.loads(line) for line in lines if line.strip()]
    except Exception as exc:
        raise CaseFailure(f"rpc batch: non-JSON stdout frame: {exc}", artifacts)
    if len(frames) != len(requests):
        raise CaseFailure(
            f"rpc batch: {len(frames)} response frames for {len(requests)} requests",
            artifacts,
        )
    for i, frame in enumerate(frames):
        if not isinstance(frame, dict) or frame.get("id") != i + 1:
            raise CaseFailure(f"rpc batch: bad response frame at index {i}", artifacts)
    return len(frames)


def sql_optional_scalar(con, query):
    try:
        row = con.execute(query).fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None


def mutate_db_rows(path, rng):
    """Mutate semantically important rows in a fingerprint-compatible db."""
    con = sqlite3.connect(str(path))
    try:
        con.isolation_level = None
        con.execute("BEGIN")
        actions = [
            "proto", "function_numbers", "symbol_text", "comment",
            "segment_numbers", "segment_bytes", "patch", "source_image",
            "xref", "item_numbers", "section_numbers", "meta_text",
        ]
        for action in rng.sample(actions, k=3 + rng.randrange(4)):
            try:
                if action == "proto":
                    rows = con.execute("SELECT addr, proto FROM functions LIMIT 8").fetchall()
                    if rows:
                        addr, proto = rng.choice(rows)
                        con.execute(
                            "UPDATE functions SET proto=? WHERE addr=?",
                            (mutate_blob(proto or b"\0", rng, 512), addr),
                        )
                        if rng.random() < 0.35:
                            con.execute(
                                "UPDATE functions SET name=? WHERE addr=?",
                                (rand_text(rng, 40), addr),
                            )
                elif action == "function_numbers":
                    con.execute(
                        "UPDATE functions SET endAddr=?, frameSize=?, flags=? "
                        "WHERE addr=(SELECT addr FROM functions LIMIT 1)",
                        (edge_i64(rng), edge_i64(rng), edge_i64(rng)),
                    )
                elif action == "symbol_text":
                    rowid = sql_optional_scalar(con, "SELECT rowid FROM symbols LIMIT 1")
                    if rowid is not None:
                        con.execute(
                            "UPDATE symbols SET name=?, demangled=?, size=? WHERE rowid=?",
                            (rand_text(rng, 48), rand_text(rng, 48), edge_i64(rng), rowid),
                        )
                elif action == "comment":
                    con.execute(
                        "INSERT INTO comments(addr,kind,text) VALUES(?,?,?)",
                        (edge_i64(rng), rng.randrange(-4, 8), rand_text(rng, 96)),
                    )
                elif action == "segment_numbers":
                    rowid = sql_optional_scalar(con, "SELECT rowid FROM segments LIMIT 1")
                    if rowid is not None:
                        con.execute(
                            "UPDATE segments SET vaddr=?, memsz=?, filesz=?, perms=?, space=? WHERE rowid=?",
                            (edge_i64(rng), edge_i64(rng), edge_i64(rng), edge_i64(rng), edge_i64(rng), rowid),
                        )
                elif action == "segment_bytes":
                    row = con.execute("SELECT segment_id, data FROM segment_bytes LIMIT 1").fetchone()
                    if row:
                        con.execute(
                            "UPDATE segment_bytes SET data=? WHERE segment_id=?",
                            (mutate_blob(row[1], rng, 512), row[0]),
                        )
                elif action == "patch":
                    blob = rand_bytes(rng, 1 + rng.randrange(32))
                    con.execute(
                        "INSERT INTO byte_patches(addr,len,bytes,orig) VALUES(?,?,?,?)",
                        (edge_i64(rng), edge_i64(rng), blob, mutate_blob(blob, rng, 64)),
                    )
                elif action == "source_image":
                    row = con.execute("SELECT data FROM source_image WHERE id=1").fetchone()
                    fmt = rng.choice(["elf32", "raw", "ihex", "srec", rand_text(rng, 12)])
                    data = mutate_blob(row[0] if row else b"", rng, 2048)
                    con.execute(
                        "INSERT OR REPLACE INTO source_image(id,format,data) VALUES(1,?,?)",
                        (fmt, data),
                    )
                elif action == "xref":
                    con.execute(
                        "INSERT OR REPLACE INTO xrefs(from_addr,to_addr,kind) VALUES(?,?,?)",
                        (edge_i64(rng), edge_i64(rng), edge_i64(rng)),
                    )
                elif action == "item_numbers":
                    rowid = sql_optional_scalar(con, "SELECT rowid FROM items LIMIT 1")
                    if rowid is not None:
                        con.execute(
                            "UPDATE items SET length=?, kind=?, typeId=?, count=? WHERE rowid=?",
                            (edge_i64(rng), edge_i64(rng), edge_i64(rng), edge_i64(rng), rowid),
                        )
                elif action == "section_numbers":
                    rowid = sql_optional_scalar(con, "SELECT rowid FROM sections LIMIT 1")
                    if rowid is not None:
                        con.execute(
                            "UPDATE sections SET addr=?, size=?, fileBacked=?, fileOffset=? WHERE rowid=?",
                            (edge_i64(rng), edge_i64(rng), rng.randrange(0, 2), edge_i64(rng), rowid),
                        )
                elif action == "meta_text":
                    key = rng.choice(["arch", "image_base", "source_format", "fuzz_meta"])
                    con.execute(
                        "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)",
                        (key, rand_text(rng, 32)),
                    )
            except sqlite3.Error:
                # UNIQUE/type/check collisions are valid dead ends for an
                # individual action; the remaining actions still diversify
                # the fingerprint-compatible database.
                pass
        con.execute("COMMIT")
    except sqlite3.Error:
        try:
            con.execute("ROLLBACK")
        except sqlite3.Error:
            pass
    finally:
        con.close()


def prepare_base_db(decomp, elf, workdir, timeout):
    # Pick a real function address through the same JSON inventory surface a
    # user of --db-type would use, then create analyst rows that make
    # --db-decompile reach rename/retype/comment/proto application.
    proc, timeout_exc = timed_run([decomp, "--json", elf], timeout)
    if timeout_exc is not None or proc is None or proc.returncode != 0:
        raise RuntimeError("could not inventory --elf seed for reproj fuzz setup")
    inv = json.loads(proc.stdout.decode("utf-8", "replace"))
    funcs = inv.get("functions") or []
    if not funcs:
        raise RuntimeError("--elf seed has no inventory functions")
    preferred = next((f for f in funcs if f.get("name") == "add"), funcs[0])
    addr = preferred["addr"]

    db = workdir / "base.reproj"
    proc, timeout_exc = timed_run([decomp, elf, "--reproj", db], timeout)
    if timeout_exc is not None or proc is None or proc.returncode != 0 or not db.exists():
        raise RuntimeError("could not create base .reproj for integration fuzzing")
    proc, timeout_exc = timed_run(
        [decomp, "--db-type", db, addr, "uint32_t(uint32_t)", "--db-comment", db, addr, "fuzz db probe"],
        timeout,
    )
    if timeout_exc is not None or proc is None or proc.returncode != 0:
        raise RuntimeError("could not seed base .reproj analyst rows")
    return db, addr


def run_db_iteration(decomp, base_db, base_addr, workdir, rng, timeout):
    db_path = workdir / "db-mutant.reproj"
    export_path = workdir / "db-export.bin"
    shutil.copyfile(base_db, db_path)
    mutate_db_rows(db_path, rng)

    op = rng.randrange(6)
    addr = rng.choice([base_addr, base_addr, "0x1000", hex(rng.choice(EDGE_U64)), argv_text(rng, 8)])
    if op <= 2:
        cmd = [decomp, "--db-decompile", db_path, "--func", addr]
    elif op == 3:
        cmd = [decomp, "--db-decompile", db_path, "--all"]
    elif op == 4:
        cmd = [decomp, "--db-decompile", db_path, "--func", addr, "--no-structure"]
    else:
        cmd = [decomp, "--reproj-export", db_path, export_path]

    artifacts = {"mutant.reproj": db_path, "argv.txt": ("\n".join(str(x) for x in cmd)).encode()}
    proc, timeout_exc = timed_run(cmd, timeout * 2)
    check_process(proc, timeout_exc, "reproj cli", artifacts)
    return op


def run_dwarf_iteration(decomp, dwarf_seeds, workdir, rng, timeout):
    seed_path, func_hint = rng.choice(dwarf_seeds)
    seed = seed_path.read_bytes()
    mutant = mutate_elf_bytes(seed, rng, prefer_debug=True)
    elf_path = workdir / "dwarf-mutant.elf"
    out_types = workdir / "dwarf-out.retypes"
    elf_path.write_bytes(mutant)

    op = rng.randrange(5)
    func = rng.choice([func_hint, func_hint, "main", "add", "0x1000", argv_text(rng, 8)])
    if op <= 1:
        cmd = [decomp, "--func", func, elf_path]
    elif op == 2:
        cmd = [decomp, "--all", elf_path]
    elif op == 3:
        cmd = [decomp, "--retypes-out", out_types, elf_path]
    else:
        cmd = [decomp, "--list", elf_path]

    artifacts = {"mutant-dwarf.elf": mutant, "argv.txt": ("\n".join(str(x) for x in cmd)).encode()}
    proc, timeout_exc = timed_run(cmd, timeout * 2)
    check_process(proc, timeout_exc, "dwarf cli", artifacts)
    return op


def positive_int(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return value


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--decompiler", required=True, help="path to riscv-decomp executable")
    ap.add_argument("--elf", required=True, help="small valid ELF seed (sample.elf)")
    ap.add_argument("--iterations", type=positive_int, default=12)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=15.0, help="per-process timeout in seconds")
    ap.add_argument("--artifact-dir", default=None)
    ap.add_argument("--workdir", default=None, help="keep work directory for debugging")
    ap.add_argument("--dwarf-elf", action="append", default=[], help="additional DWARF ELF seed")
    args = ap.parse_args(argv)

    decomp = Path(args.decompiler)
    elf_seed_path = Path(args.elf)
    if not decomp.exists():
        print(f"fuzz integration setup error: decompiler not found: {decomp}", file=sys.stderr)
        return 2
    if not elf_seed_path.exists():
        print(f"fuzz integration setup error: ELF seed not found: {elf_seed_path}", file=sys.stderr)
        return 2
    elf_seed = elf_seed_path.read_bytes()

    script_dir = Path(__file__).resolve().parent
    corpus = script_dir / "corpus"
    dwarf_seeds = []
    for rel, func in [
        ("dwarf_types.elf", "sum_to"),
        ("dwarf_names.elf", "dwmain"),
    ]:
        p = corpus / rel
        if p.exists():
            dwarf_seeds.append((p, func))
    for text in args.dwarf_elf:
        p = Path(text)
        if p.exists():
            dwarf_seeds.append((p, "main"))
    if not dwarf_seeds:
        dwarf_seeds.append((elf_seed_path, "add"))

    rng = random.Random(args.seed)
    if args.artifact_dir:
        artifact_root = Path(args.artifact_dir)
    else:
        artifact_root = Path.cwd() / "fuzz-integration-artifacts"

    def run_in(workdir):
        base_db, base_addr = prepare_base_db(decomp, elf_seed_path, workdir, args.timeout)
        counts = {"rpc": 0, "reproj": 0, "dwarf": 0}
        for it in range(args.iterations):
            lane = ("rpc", "reproj", "dwarf")[it % 3]
            try:
                if lane == "rpc":
                    frames = run_rpc_iteration(decomp, elf_seed, base_db, workdir, rng, args.timeout)
                    counts[lane] += frames
                elif lane == "reproj":
                    run_db_iteration(decomp, base_db, base_addr, workdir, rng, args.timeout)
                    counts[lane] += 1
                else:
                    run_dwarf_iteration(decomp, dwarf_seeds, workdir, rng, args.timeout)
                    counts[lane] += 1
            except CaseFailure as exc:
                dest = write_artifacts(artifact_root, it, lane, exc.artifacts)
                print(f"fuzz integration failure: {exc}", file=sys.stderr)
                print(f"artifacts: {dest}", file=sys.stderr)
                return 1
            if args.iterations <= 20 or (it + 1) % 10 == 0:
                print(f"iter {it + 1}/{args.iterations}: {lane} ok")
        print(
            f"fuzz integration ok: iterations={args.iterations} "
            f"rpc_frames={counts['rpc']} reproj_cases={counts['reproj']} dwarf_cases={counts['dwarf']}"
        )
        return 0

    if args.workdir:
        workdir = Path(args.workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        return run_in(workdir)
    with tempfile.TemporaryDirectory(prefix="dc-fuzz-int-") as td:
        return run_in(Path(td))


if __name__ == "__main__":
    sys.exit(main())
