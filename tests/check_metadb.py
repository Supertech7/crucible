#!/usr/bin/env python3
"""CLI checks for --meta-export / --meta-import (dc-funcmeta DB).

Exports a JSON-lines function-metadata database from sample.elf,
re-imports it against stripped.elf (same code, synthesized sub_<hex>
names): identical bytes self-match at score 1.0 and recovered names
land on the fallbacks — the same guarantees check_sigresig.py asserts
for .resig bundles through --sig. Also covers the --reproj export
variant, the equal-score ambiguity gate, and clean error paths.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd, expect_rc=0):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != expect_rc:
        fail(f"rc={proc.returncode} (want {expect_rc}) for {cmd}\n"
             f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


def main():
    if len(sys.argv) != 5:
        fail("usage: check_metadb.py --decomp PATH --elf PATH")
    decomp = Path(sys.argv[sys.argv.index("--decomp") + 1])
    elf = Path(sys.argv[sys.argv.index("--elf") + 1])
    stripped = elf.with_name("stripped.elf")
    if not stripped.exists():
        fail(f"stripped fixture missing: {stripped}")

    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "meta.json"

        # ---- export over the post-naming function list ----
        proc = run([str(decomp), "--meta-export", str(db), "--list",
                    str(elf)])
        if not db.exists():
            fail("--meta-export wrote no file\n"
                 f"stderr:\n{proc.stderr}")
        if "meta-export:" not in proc.stderr:
            fail("no meta-export summary on stderr\n"
                 f"stderr:\n{proc.stderr}")
        lines = [json.loads(l) for l in db.read_text().splitlines()
                 if l.strip()]
        if not lines or lines[0].get("format") != "dc-funcmeta" \
                or lines[0].get("version") != 1:
            fail("bad dc-funcmeta header\n" + repr(lines[:1]))
        names = {r.get("name") for r in lines[1:]}
        for want in ("add", "sum_to", "main"):
            if want not in names:
                fail(f"export missing function '{want}'\n"
                     f"names sample: {sorted(names)[:10]}")
        row = next(r for r in lines[1:] if r["name"] == "sum_to")
        for field in ("addr", "size", "arch", "crc", "pat", "mask"):
            if field not in row:
                fail(f"sum_to row missing field '{field}': {row}")
        if row["addr"] != "0x1018":
            fail(f"sum_to addr provenance wrong: {row['addr']}")
        if len(row["pat"]) != len(row["mask"]) or not row["pat"]:
            fail(f"sum_to pattern/mask malformed: {row}")

        # ---- import: self-match on the stripped twin ----
        proc = run([str(decomp), "--meta-import", str(db), "--func",
                    "0x1018", str(stripped)])
        if "score=1.00" not in proc.stderr:
            fail("no score=1.00 self-match on stderr\n"
                 f"stderr:\n{proc.stderr}")
        if "meta:" not in proc.stderr:
            fail("no meta: report on stderr\n"
                 f"stderr:\n{proc.stderr}")
        if "sum_to(" not in proc.stdout:
            fail("matched name 'sum_to' did not reach the emitted C\n"
                 f"stdout:\n{proc.stdout[:2000]}")

        # ---- ambiguity gate: duplicate the sum_to entry under a
        # different name -> equal top score, two names -> skipped ----
        dup = dict(row)
        dup["name"] = "sum_to_dup"
        amb = Path(td) / "meta_amb.json"
        amb.write_text("\n".join(
            l for l in db.read_text().splitlines() if l.strip())
            + "\n" + json.dumps(dup) + "\n")
        proc = run([str(decomp), "--meta-import", str(amb), "--func",
                    "0x1018", str(stripped)])
        if "1 ambiguous skipped" not in proc.stderr:
            fail("ambiguous duplicate not counted\n"
                 f"stderr:\n{proc.stderr}")
        if "sum_to(" in proc.stdout or "sum_to_dup(" in proc.stdout:
            fail("ambiguous match was not skipped\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "sub_1018" not in proc.stdout:
            fail("fallback name lost on ambiguous skip\n"
                 f"stdout:\n{proc.stdout[:2000]}")

        # ---- --reproj variant: export from the analyzed database,
        # then import into a fresh stripped .reproj ----
        reproj = Path(td) / "img.reproj"
        db2 = Path(td) / "meta2.json"
        proc = run([str(decomp), "--reproj", str(reproj),
                    "--meta-export", str(db2), str(elf)])
        if not db2.exists():
            fail("--reproj --meta-export wrote no file\n"
                 f"stderr:\n{proc.stderr}")
        names2 = {json.loads(l).get("name")
                  for l in db2.read_text().splitlines()[1:] if l.strip()}
        if "sum_to" not in names2:
            fail("reproj export missing 'sum_to'\n"
                 f"stderr:\n{proc.stderr}")

        reproj2 = Path(td) / "stripped.reproj"
        proc = run([str(decomp), "--reproj", str(reproj2),
                    "--meta-import", str(db), str(stripped)])
        summary = [l for l in proc.stderr.splitlines()
                   if l.startswith("meta:") and "entries" in l]
        if not summary or " 0 renamed" in summary[0]:
            fail("no meta renames reported on --reproj import\n"
                 f"stderr:\n{proc.stderr}")

        # ---- error paths ----
        bad = run([str(decomp), "--meta-import",
                   str(Path(td) / "nope.json"), "--func", "0x1018",
                   str(stripped)], expect_rc=1)
        if "error:" not in bad.stderr:
            fail("missing meta DB printed no error\n"
                 f"stderr:\n{bad.stderr}")
        junk = Path(td) / "junk.json"
        junk.write_text('{"format":"dc-funcmeta","version":1}\n'
                        '{"name":"x","pat":"zz","mask":"ff","crc":0,'
                        '"arch":0}\n')
        bad = run([str(decomp), "--meta-import", str(junk), "--func",
                   "0x1018", str(stripped)], expect_rc=1)
        if "error:" not in bad.stderr:
            fail("malformed meta DB printed no error\n"
                 f"stderr:\n{bad.stderr}")
        bad = run([str(decomp), "--meta-bogus", "x", str(elf)],
                  expect_rc=2)
        if "unknown option" not in bad.stderr:
            fail("unknown --meta-* flag not rejected\n"
                 f"stderr:\n{bad.stderr}")

    print("check_metadb: OK")


if __name__ == "__main__":
    main()
