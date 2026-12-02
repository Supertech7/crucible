#!/usr/bin/env python3
"""dc-funcmeta DWARF coverage for --meta-export "types" payloads.

Fixture: sample.elf + synthesized .debug_info (tests/
make_dwarf_types_elf.py) describing sum_to @ 0x1018 as
int32_t(int32_t alpha, int32_t beta). Before the merge-order fix the
ELF export ran before the lazy DWARF merge, so DWARF-derived channels
never reached the DB; now the export carries them.

Checks:
  * DWARF fixture export: sum_to row carries a "types" payload.
  * Control (plain sample.elf, no DWARF): sum_to row has no "types".
  * Round-trip: importing the DWARF DB into stripped.elf seeds the
    signature AND the DWARF parameter names (fallback-only, same trust
    model as --type-derived seeds).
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


def rows_of(db):
    return [json.loads(l) for l in db.read_text().splitlines()
            if l.strip()]


def row_named(rows, name):
    for r in rows[1:]:
        if isinstance(r, dict) and r.get("name") == name:
            return r
    return None


def main():
    args = sys.argv[1:]
    def opt(name):
        return Path(args[args.index(name) + 1])
    decomp = opt("--decomp")
    dwarf_elf = opt("--elf")
    plain_elf = opt("--plain")
    stripped = opt("--stripped")

    with tempfile.TemporaryDirectory() as td:
        # ---- export over the DWARF-carrying fixture ----
        db = Path(td) / "meta_dwarf.json"
        proc = run([str(decomp), "--meta-export", str(db), "--list",
                    str(dwarf_elf)])
        if not db.exists():
            fail("--meta-export wrote no file\n"
                 f"stderr:\n{proc.stderr}")
        rows = rows_of(db)
        row = row_named(rows, "sum_to")
        if row is None:
            fail("sum_to missing from DWARF-fixture export")
        if not isinstance(row.get("types"), str) or not row["types"]:
            fail("DWARF-derived types missing from sum_to export row: "
                 f"{row}")
        int(row["types"], 16)  # sanity: decodable hex payload

        # ---- control: same function, no DWARF -> no types payload ----
        db_plain = Path(td) / "meta_plain.json"
        run([str(decomp), "--meta-export", str(db_plain), "--list",
             str(plain_elf)])
        prow = row_named(rows_of(db_plain), "sum_to")
        if prow is None:
            fail("sum_to missing from plain export")
        if "types" in prow:
            fail("control export gained a types payload without DWARF: "
                 f"{prow}")

        # ---- round-trip into the stripped twin ----
        proc = run([str(decomp), "--meta-import", str(db), "--func",
                    "0x1018", str(stripped)])
        if "sum_to(" not in proc.stdout:
            fail("matched name 'sum_to' did not reach emitted C\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "alpha" not in proc.stdout or "beta" not in proc.stdout:
            fail("DWARF parameter names did not reach emitted C\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "int32_t sum_to(int32_t alpha, int32_t beta)" \
                not in proc.stdout:
            fail("DWARF-derived signature did not reach emitted C\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "type seed(s) applied" not in proc.stderr:
            fail("no type-seed report on stderr\n"
                 f"stderr:\n{proc.stderr}")

    print("check_metadb_dwarf: OK")


if __name__ == "__main__":
    main()
