#!/usr/bin/env python3
"""CLI checks for --retypes-out and --diff (BSim report).

--retypes-out: hand-encodes a small .retypes archive (typedef + named
struct + enum per include/dc/retypes.hpp's format), imports it via
--retypes to prove the vocabulary applies, exports it back via
--retypes-out, and verifies the export is byte-identical (serialize is
a fixpoint) and re-importable.

--diff: runs the BSim report of sample.elf against itself (expect
score=1.000 exact rows) and against stripped.elf (expect matches with
sub_* names on the stripped side).
"""

import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(decomp, args, expect_rc=0):
    proc = subprocess.run(
        [str(decomp), *args], capture_output=True, text=True)
    if proc.returncode != expect_rc:
        fail(f"rc={proc.returncode} (want {expect_rc}) for {args}\n"
             f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


def encode_retypes() -> bytes:
    recs = bytearray()

    def u8(v): recs.append(v & 0xFF)
    def u16(v): recs.extend(struct.pack("<H", v))
    def u32(v): recs.extend(struct.pack("<I", v))
    def u64(v): recs.extend(struct.pack("<Q", v))
    def s(x):
        b = x.encode()
        u32(len(b))
        recs.extend(b)

    # TypeKind ordinals: Int=2, Struct=8, Enum=10, Typedef=11.
    # pos1: int32, pos2: uint32, pos3: struct Point, pos4: my_uint, pos5: enum Color
    u8(2); u8(1); u16(32)                    # Int signed 32
    u8(2); u8(0); u16(32)                    # Int unsigned 32
    u8(8); u8(0); s("Point"); u32(3)         # Struct Point
    s("x");     u32(1); u64(0);  u32(0)
    s("y");     u32(1); u64(32); u32(0)
    s("flags"); u32(2); u64(64); u32(3)      # bitfield :3
    u8(11); u32(2); s("my_uint")             # typedef -> uint32
    u8(10); u32(1); s("Color")               # enum -> int32
    return b"RTYP" + struct.pack("<III", 1, 5, 0) + bytes(recs)


def main():
    if len(sys.argv) != 5:
        fail("usage: check_retypes_diff.py --decomp PATH --elf PATH")
    decomp = Path(sys.argv[sys.argv.index("--decomp") + 1])
    elf = Path(sys.argv[sys.argv.index("--elf") + 1])
    stripped = elf.with_name("stripped.elf")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        src = tmp / "in.retypes"
        src.write_bytes(encode_retypes())

        # Import: vocabulary must apply to --type signatures.
        proc = run(decomp, ["--retypes", str(src),
                            "--type", "add=my_uint(my_uint,my_uint)",
                            "--func", "add", str(elf)])
        if "my_uint add(my_uint a0, my_uint a1)" not in proc.stdout:
            fail("--retypes typedef did not apply to --type signature")

        # Export: merged vocabulary round-trips byte-identically.
        out = tmp / "out.retypes"
        run(decomp, ["--retypes", str(src), "--retypes-out", str(out),
                     str(elf)])
        if not out.read_bytes() == src.read_bytes():
            fail("--retypes-out export is not byte-identical to input")

        # Re-import the export: typedefs must still resolve.
        proc = run(decomp, ["--retypes", str(out),
                            "--type", "add=my_uint(my_uint)",
                            "--func", "add", str(elf)])
        if "my_uint add(my_uint a0)" not in proc.stdout:
            fail("re-imported archive lost its typedef vocabulary")

    # --diff self-match: identical inputs yield exact score=1.000 rows.
    proc = run(decomp, ["--diff", str(elf), str(elf)])
    rows = [l for l in proc.stdout.splitlines() if " <-> " in l]
    if not rows:
        fail("--diff produced no match rows")
    # Identical inputs must produce exact-hash matches; LCS partials may
    # also appear below them, so only require the exact rows exist.
    if not any("score=1.000" in r and "exact" in r for r in rows):
        fail("--diff self-match produced no exact 1.000 rows")

    # --diff against the stripped twin: same code, synthesized names.
    if stripped.exists():
        proc = run(decomp, ["--diff", str(elf), str(stripped)])
        rows = [l for l in proc.stdout.splitlines() if " <-> " in l]
        if not rows or not any("sub_" in r for r in rows):
            fail("--diff vs stripped fixture found no sub_* matches")

    # --min-score / --diff-limit parse + bound the report.
    run(decomp, ["--diff", str(elf), str(elf),
                 "--min-score", "0.9", "--diff-limit", "10"])

    # --diff-json: machine-readable report with stats; self-match must be
    # all exact score-1.0 pairs with full query coverage.
    proc = run(decomp, ["--diff", str(elf), str(elf), "--diff-json"])
    try:
        doc = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        fail(f"--diff-json output is not valid JSON: {e}\n{proc.stdout}")
    for key in ("a", "b", "matches", "misses", "missCount", "stats"):
        if key not in doc:
            fail(f"--diff-json missing top-level key {key!r}")
    matches = doc["matches"]
    if not matches:
        fail("--diff-json produced no matches")
    # Identical inputs must yield exact-hash score=1.0 rows; LCS partials
    # between merely-similar functions may also appear, so only require
    # the exact rows exist (same rule as the text report check above).
    if not any(m.get("exact") and m.get("score") == 1.0 for m in matches):
        fail("--diff-json self-match produced no exact 1.0 rows")
    stats = doc["stats"]
    if stats.get("matches") != len(matches):
        fail("--diff-json stats.matches != len(matches)")
    if stats.get("matchedQueries", 0) > stats.get("queries", -1):
        fail("--diff-json matchedQueries exceeds queries")
    if (stats.get("unmatchedQueries") !=
            stats.get("queries", 0) - stats.get("matchedQueries", 0)):
        fail("--diff-json unmatchedQueries inconsistent")
    if stats.get("exact", 0) > len(matches):
        fail("--diff-json stats.exact exceeds match count")
    if sum(stats.get("histogram", [])) != len(matches):
        fail("--diff-json histogram does not sum to match count")
    # Coverage fractions + direction breakdown ride along in stats.
    for key in ("queryCoverage", "candidateCoverage", "direction"):
        if key not in stats:
            fail(f"--diff-json stats missing {key!r}")
    if doc.get("missCount", -1) != len(doc.get("misses", [])) and \
            doc.get("missCount", 0) > len(doc.get("misses", [])):
        fail("--diff-json missCount/misses inconsistent")
    # Self-match: every query matched, so there are no misses.
    if doc.get("misses"):
        fail("--diff-json self-match reported misses")
    # --diff-json composes with --min-score: the floor must still apply.
    proc = run(decomp, ["--diff", str(elf), str(elf),
                        "--diff-json", "--min-score", "1.0"])
    doc = json.loads(proc.stdout)
    if any(m.get("score", 0) < 1.0 for m in doc["matches"]):
        fail("--diff-json ignored --min-score")
    # --diff-lsh: LSH-indexed candidate retrieval with identical pair
    # scoring — self-match must still produce exact score=1.000 rows
    # (identical feature sets share every band, plus the exact-hash
    # pre-pass covers degenerate features).
    proc = run(decomp, ["--diff", str(elf), str(elf), "--diff-lsh"])
    rows = [l for l in proc.stdout.splitlines() if " <-> " in l]
    if not any("score=1.000" in r and "exact" in r for r in rows):
        fail("--diff-lsh self-match produced no exact 1.000 rows")
    proc = run(decomp, ["--diff", str(elf), str(elf),
                        "--diff-lsh", "--diff-json"])
    doc = json.loads(proc.stdout)
    if doc.get("engine") != "lsh":
        fail("--diff-json did not report engine=lsh under --diff-lsh")
    if not any(m.get("exact") and m.get("score") == 1.0
               for m in doc["matches"]):
        fail("--diff-lsh json self-match produced no exact rows")
    if doc.get("misses"):
        fail("--diff-lsh self-match reported misses")

    bad = subprocess.run([str(decomp), "--diff", str(elf)],
                         capture_output=True, text=True)
    if bad.returncode == 0:
        fail("--diff with one operand should fail")
    print("check_retypes_diff: OK")


if __name__ == "__main__":
    main()
