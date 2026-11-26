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
    bad = subprocess.run([str(decomp), "--diff", str(elf)],
                         capture_output=True, text=True)
    if bad.returncode == 0:
        fail("--diff with one operand should fail")
    print("check_retypes_diff: OK")


if __name__ == "__main__":
    main()
