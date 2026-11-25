#!/usr/bin/env python3
"""End-to-end check for --reproj/--reproj-info (.reproj project database).

Verifies that --reproj builds a project database (import + auto-analysis)
with nonzero function/item/xref counts, that --reproj-info dumps its
metadata and per-table row counts without needing an ELF, that a second
--reproj run is an idempotent fingerprint-gated no-op, and that pointing
--reproj at a database built from a DIFFERENT image fails cleanly instead
of overwriting analyst work.
"""

import argparse
import os
import subprocess
import sys
import tempfile


def run(decomp: str, *args: str):
    return subprocess.run(
        [decomp, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--raw", required=True,
                        help="raw.bin fixture (different image for the "
                             "fingerprint-mismatch case)")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as td:
        reproj = os.path.join(td, "sample.reproj")

        # 1. Fresh build: import + analysis, summary on stdout.
        b1 = run(args.decomp, args.elf, "--reproj", reproj)
        check(b1.returncode == 0,
              f"--reproj build failed: {b1.stderr.decode()}")
        out1 = b1.stdout.decode()
        check("reproj:" in out1, "build summary missing 'reproj:' header")
        check("functions_written=" in out1,
              "build summary missing analysis counters")
        check("xrefs=" in out1, "build summary missing xref count")
        check("tables:" in out1, "build summary missing table counts")
        check(b"functions: 0" not in b1.stdout,
              "no functions were analyzed")

        # 2. --reproj-info: standalone (no ELF positional), metadata +
        #    per-table counts.
        i1 = run(args.decomp, "--reproj-info", reproj)
        check(i1.returncode == 0,
              f"--reproj-info failed: {i1.stderr.decode()}")
        info1 = i1.stdout.decode()
        for needle in ("image_sha256", "schema_version", "tables:",
                       "functions:", "items:", "symbols:", "xrefs:"):
            check(needle in info1,
                  f"--reproj-info output missing '{needle}'")

        # 3. Idempotent reopen: matching fingerprint -> skip re-import and
        #    analysis, exit 0, database contents unchanged.
        b2 = run(args.decomp, args.elf, "--reproj", reproj)
        check(b2.returncode == 0,
              f"second --reproj failed: {b2.stderr.decode()}")
        check(b"skipping re-import" in b2.stderr + b2.stdout,
              "second --reproj did not report the fingerprint skip")
        check(b"nothing to do" in b2.stderr + b2.stdout,
              "second --reproj did not skip analysis")
        i2 = run(args.decomp, "--reproj-info", reproj)
        check(i2.returncode == 0, "--reproj-info after rebuild failed")
        check(i2.stdout == i1.stdout,
              "--reproj-info output changed across an idempotent rebuild")

        # 4. Fingerprint mismatch: the same .reproj pointed at a different
        #    image (the flat raw.bin) must fail cleanly, not overwrite.
        m = run(args.decomp, "--raw", "0x1000", "--reproj", reproj,
                args.raw)
        check(m.returncode != 0,
              "fingerprint-mismatched --reproj was accepted")
        check(b"different image" in m.stderr,
              "mismatch error does not mention the image difference")

        # 5. --reproj-info on a missing file fails cleanly.
        missing = run(args.decomp, "--reproj-info",
                      os.path.join(td, "nope.reproj"))
        check(missing.returncode != 0,
              "--reproj-info on a missing file was accepted")

        # 5b. --reproj-search FILE PAT: the --search pattern syntax over
        #     the database's stored segment bytes (no ELF input).
        s1 = run(args.decomp, "--reproj-search", reproj,
                 "33 05 b5 00")
        check(s1.returncode == 0,
              f"--reproj-search bytes failed: {s1.stderr.decode()}")
        check(b"0x00001000: 33 05 b5 00" in s1.stdout and b"[db]" in s1.stdout,
              "--reproj-search bytes missed the .text hit:\n"
              + s1.stdout.decode())
        s2 = run(args.decomp, "--reproj-search", reproj, "mn:add")
        check(s2.returncode == 0 and b"0x00001000: add a0, a0, a1" in s2.stdout,
              "--reproj-search mn:add missed the add hit:\n"
              + s2.stdout.decode())
        check(b"addi" not in s2.stdout,
              "--reproj-search mn:add (exact) matched addi")
        s3 = run(args.decomp, "--reproj-search", reproj,
                 "str:Decompile")
        check(s3.returncode == 0 and b"0x00002020" in s3.stdout,
              "--reproj-search str: missed the .rodata string")
        s4 = run(args.decomp, "--reproj-search", reproj, "imm:2")
        check(s4.returncode == 0 and b"0x00001040: addi a0, zero, 2" in s4.stdout,
              "--reproj-search imm:2 missed the addi hit:\n"
              + s4.stdout.decode())
        s5 = run(args.decomp, "--reproj-search", reproj,
                 r"re:lw \w+, \d+\(sp\)")
        check(s5.returncode == 0 and b"0x0000104c: lw ra, 12(sp)" in s5.stdout,
              "--reproj-search re: missed the lw(sp) hit")
        # --search-range restricts hits to [START, END).
        s6 = run(args.decomp, "--reproj-search", reproj, "mn:add",
                 "--search-range", "0x1000", "0x1010")
        check(s6.returncode == 0 and b"0x00001000" in s6.stdout
              and b"0x00001024" not in s6.stdout,
              "--search-range did not restrict --reproj-search hits")
        s7 = run(args.decomp, "--reproj-search", reproj, "mn:add",
                 "--search-range", "0x2000", "0x2100")
        check(s7.returncode == 0 and not s7.stdout.strip(),
              "--search-range over .rodata produced insn hits")
        # Error paths: missing db, bad pattern, ELF positional rejected,
        # --search-range without --reproj-search.
        bads1 = run(args.decomp, "--reproj-search",
                    os.path.join(td, "nope.reproj"), "mn:add")
        check(bads1.returncode != 0,
              "--reproj-search on a missing file was accepted")
        bads2 = run(args.decomp, "--reproj-search", reproj, "re:[")
        check(bads2.returncode == 2, "--reproj-search accepted a bad regex")
        bads3 = run(args.decomp, args.elf, "--reproj-search", reproj,
                    "mn:add")
        check(bads3.returncode != 0,
              "--reproj-search accepted an ELF positional input")
        bads4 = run(args.decomp, "--search-range", "0x1000", "0x2000")
        check(bads4.returncode != 0,
              "--search-range without --reproj-search was accepted")

        # 6. Interactive edits (--db-*): comment+xref in ONE invocation
        #    commit as a single "interactive edits" transaction; --db-undo
        #    reverts both, --db-redo reapplies them.
        import json
        j = run(args.decomp, "--json", args.elf)
        check(j.returncode == 0, f"--json failed: {j.stderr.decode()}")
        funcs = json.loads(j.stdout.decode())["functions"]
        check(funcs, "--json listed no functions")
        faddr = funcs[0]["addr"]

        def table_rows(info_text: str, table: str) -> int:
            for line in info_text.splitlines():
                line = line.strip()
                if line.startswith(table + ":"):
                    return int(line.split(":", 1)[1].strip())
            return -1

        base_comments = table_rows(info1, "comments")
        base_xrefs = table_rows(info1, "xrefs")
        check(base_comments >= 0 and base_xrefs >= 0,
              "could not parse baseline table counts")

        e1 = run(args.decomp, "--db-comment", reproj, faddr,
                 "db edit check", "--db-xref", reproj, faddr,
                 "0x2000", "call")
        check(e1.returncode == 0,
              f"--db-comment/--db-xref failed: {e1.stderr.decode()}")
        check(b"db: comment" in e1.stdout and b"db: xref" in e1.stdout,
              "edit ops did not confirm on stdout")
        i_mid = run(args.decomp, "--reproj-info", reproj)
        check(i_mid.returncode == 0, "--reproj-info after edits failed")
        mid_text = i_mid.stdout.decode()
        check(table_rows(mid_text, "comments") == base_comments + 1,
              "comment row count did not increase by 1")
        check(table_rows(mid_text, "xrefs") == base_xrefs + 1,
              "xref row count did not increase by 1")

        u1 = run(args.decomp, "--db-undo", reproj)
        check(u1.returncode == 0, f"--db-undo failed: {u1.stderr.decode()}")
        check(b"undo 'interactive edits'" in u1.stdout,
              "--db-undo did not report the 'interactive edits' tx")
        i_back = run(args.decomp, "--reproj-info", reproj)
        check(i_back.returncode == 0, "--reproj-info after undo failed")
        back_text = i_back.stdout.decode()
        check(table_rows(back_text, "comments") == base_comments,
              "undo did not revert the comment")
        check(table_rows(back_text, "xrefs") == base_xrefs,
              "undo did not revert the xref (ops were not one tx)")

        r1 = run(args.decomp, "--db-redo", reproj)
        check(r1.returncode == 0, f"--db-redo failed: {r1.stderr.decode()}")
        check(b"redo 'interactive edits'" in r1.stdout,
              "--db-redo did not report the 'interactive edits' tx")
        i_redo = run(args.decomp, "--reproj-info", reproj)
        check(table_rows(i_redo.stdout.decode(), "comments") ==
              base_comments + 1, "redo did not reapply the comment")

        # Remaining ops smoke-test (each its own undo step).
        e2 = run(args.decomp, "--db-rename", reproj, faddr, "db_renamed")
        check(e2.returncode == 0 and b"db: renamed" in e2.stdout,
              f"--db-rename failed: {e2.stderr.decode()}")
        e3 = run(args.decomp, "--db-make-code", reproj, faddr, "4")
        check(e3.returncode == 0 and b"db: code item" in e3.stdout,
              f"--db-make-code failed: {e3.stderr.decode()}")
        e4 = run(args.decomp, "--db-undefine", reproj, faddr, "4")
        check(e4.returncode == 0 and b"db: unexplored item" in e4.stdout,
              f"--db-undefine failed: {e4.stderr.decode()}")
        e5 = run(args.decomp, "--db-type", reproj, faddr,
                 "uint32_t(uint32_t)")
        check(e5.returncode == 0 and b"db: type" in e5.stdout,
              f"--db-type failed: {e5.stderr.decode()}")
        e6 = run(args.decomp, "--db-comment-del", reproj, faddr)
        check(e6.returncode == 0, f"--db-comment-del failed: "
                                 f"{e6.stderr.decode()}")
        i_end = run(args.decomp, "--reproj-info", reproj)
        check(table_rows(i_end.stdout.decode(), "comments") ==
              base_comments, "--db-comment-del left the comment behind")

        # Error paths: missing file, bad address, ELF positional rejected.
        bad1 = run(args.decomp, "--db-rename",
                   os.path.join(td, "nope.reproj"), "0x1000", "x")
        check(bad1.returncode != 0, "--db-rename on missing file accepted")
        bad2 = run(args.decomp, "--db-comment", reproj, "notanaddr", "t")
        check(bad2.returncode != 0, "--db-comment with bad addr accepted")
        bad3 = run(args.decomp, args.elf, "--db-rename", reproj,
                   "0x1000", "x")
        check(bad3.returncode != 0,
              "--db-* accepted an ELF positional input")

        # 7. --db-decompile FILE: analyst edits flow into the emitted
        #    pseudocode. Baseline first (no db), then rename + retype +
        #    comment, then assert all three appear and the output differs.
        dbase = run(args.decomp, "--func", faddr, args.elf)
        check(dbase.returncode == 0,
              f"baseline --func decompile failed: {dbase.stderr.decode()}")
        base_out = dbase.stdout.decode()
        check("db_decompile_fn" not in base_out,
              "baseline output unexpectedly contains the db rename")

        e7 = run(args.decomp, "--db-rename", reproj, faddr,
                 "db_decompile_fn",
                 "--db-type", reproj, faddr, "uint32_t(uint32_t)",
                 "--db-comment", reproj, faddr, "decompile bridge check")
        check(e7.returncode == 0,
              f"--db-decompile setup edits failed: {e7.stderr.decode()}")

        d1 = run(args.decomp, args.elf, "--db-decompile", reproj,
                 "--func", faddr)
        check(d1.returncode == 0,
              f"--db-decompile --func failed: {d1.stderr.decode()}")
        out1 = d1.stdout.decode()
        check("db_decompile_fn" in out1,
              "--db-decompile did not apply the db rename")
        check("uint32_t db_decompile_fn(" in out1,
              "--db-decompile did not apply the db retype")
        check("decompile bridge check" in out1,
              "--db-decompile did not emit the db comment")
        check(out1 != base_out,
              "--db-decompile output identical to non-db decompile")

        # --all path picks up the same overrides.
        d2 = run(args.decomp, args.elf, "--db-decompile", reproj, "--all")
        check(d2.returncode == 0 and b"db_decompile_fn" in d2.stdout,
              "--db-decompile --all missed the db rename")

        # Error paths: missing ELF positional, fingerprint mismatch.
        bad4 = run(args.decomp, "--db-decompile", reproj)
        check(bad4.returncode != 0,
              "--db-decompile without an ELF input was accepted")
        bad5 = run(args.decomp, "--raw", "0x1000", "--db-decompile",
                   reproj, args.raw)
        check(bad5.returncode != 0 and b"different image" in bad5.stderr,
              "--db-decompile accepted a fingerprint-mismatched db")

        # 8. --db-asm / --db-patch-hex: in-place byte edits. Assembled or
        #    raw-hex bytes are patched into the stored image and the
        #    covering functions are dirty-marked for the next
        #    analyze(). Done last: the patch intentionally corrupts the
        #    function's first insn.
        a1 = run(args.decomp, "--db-asm", reproj, faddr, "nop")
        check(a1.returncode == 0 and b"db: asm" in a1.stdout,
              f"--db-asm failed: {a1.stderr.decode()}")
        check(b"dirty-marked" in a1.stdout,
              "--db-asm did not report dirty-marked functions")
        a2 = run(args.decomp, "--db-asm", reproj, faddr,
                 "addi ra, ra, 0; lw a0, 4(sp)")
        check(a2.returncode == 0 and b"db: asm" in a2.stdout,
              f"multi-insn --db-asm failed: {a2.stderr.decode()}")
        p1 = run(args.decomp, "--db-patch-hex", reproj, faddr, "9301")
        check(p1.returncode == 0 and b"db: patch-hex" in p1.stdout,
              f"--db-patch-hex failed: {p1.stderr.decode()}")
        p2 = run(args.decomp, "--db-patch-hex", reproj, faddr, "93 01 00")
        check(p2.returncode == 0 and b"db: patch-hex" in p2.stdout,
              f"spaced --db-patch-hex failed: {p2.stderr.decode()}")
        bad6 = run(args.decomp, "--db-asm", reproj, faddr, "frob a0")
        check(bad6.returncode != 0, "--db-asm accepted a bad mnemonic")
        bad7 = run(args.decomp, "--db-patch-hex", reproj, faddr, "zz")
        check(bad7.returncode != 0, "--db-patch-hex accepted bad hex")
        bad8 = run(args.decomp, "--db-patch-hex", reproj, faddr, "0")
        check(bad8.returncode != 0,
              "--db-patch-hex accepted an odd-length hex string")

    print("reproj: build/info/idempotent/mismatch/edit/decompile/asm "
          "checks OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
