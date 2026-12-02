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
    args = sys.argv[1:]
    plugin = None
    if "--plugin" in args:
        i = args.index("--plugin")
        plugin = args[i + 1]
        del args[i:i + 2]
    if len(args) != 4:
        fail("usage: check_metadb.py --decomp PATH --elf PATH "
             "[--plugin DLL]")
    decomp = Path(args[args.index("--decomp") + 1])
    elf = Path(args[args.index("--elf") + 1])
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

        # ---- "types" payload: export carries recovered type channels,
        # import applies them as fallback-only seeds ----
        typed = Path(td) / "meta_typed.json"
        proc = run([str(decomp), "--meta-export", str(typed),
                    "--type", "sum_to=int32_t(int32_t,int32_t)",
                    "--list", str(elf)])
        trows = [json.loads(l) for l in typed.read_text().splitlines()
                 if l.strip()]
        trow = next(r for r in trows[1:]
                    if isinstance(r, dict) and r.get("name") == "sum_to")
        if not isinstance(trow.get("types"), str) or not trow["types"]:
            fail("typed export: sum_to row lacks a 'types' payload\n"
                 f"row: {trow}")
        int(trow["types"], 16)  # sanity: decodable hex payload
        for r in trows[1:]:
            if isinstance(r, dict) and r.get("name") != "sum_to" \
                    and "types" in r:
                fail(f"untyped function {r.get('name')} gained 'types'")

        # Round-trip: the seeded signature reaches the emitted C on the
        # stripped twin (inferred form has a single parameter).
        proc = run([str(decomp), "--meta-import", str(typed), "--func",
                    "0x1018", str(stripped)])
        if "int32_t sum_to(int32_t a0, int32_t a1)" not in proc.stdout:
            fail("type seed did not reach emitted signature\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "type seed(s) applied" not in proc.stderr:
            fail("no type-seed report on stderr\n"
                 f"stderr:\n{proc.stderr}")

        # Fallback precedence: an explicit --type on the target wins
        # over the imported seed (same trust model as names).
        proc = run([str(decomp), "--meta-import", str(typed),
                    "--type", "0x1018=uint32_t(uint32_t)", "--func",
                    "0x1018", str(stripped)])
        if "uint32_t sum_to(uint32_t a0)" not in proc.stdout:
            fail("explicit --type did not win over meta type seed\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "int32_t a1" in proc.stdout:
            fail("meta seed overrode explicit --type params\n"
                 f"stdout:\n{proc.stdout[:2000]}")

        # Old-format records (no "types" key) still parse and match —
        # names land, signatures stay inferred.
        oldfmt = Path(td) / "meta_oldfmt.json"
        oldfmt.write_text("\n".join(
            json.dumps({k: v for k, v in json.loads(l).items()
                        if k != "types"})
            for l in typed.read_text().splitlines() if l.strip()) + "\n")
        proc = run([str(decomp), "--meta-import", str(oldfmt), "--func",
                    "0x1018", str(stripped)])
        if "sum_to(" not in proc.stdout:
            fail("old-format DB lost the name match\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        if "int32_t a1" in proc.stdout:
            fail("old-format record unexpectedly carried type info\n"
                 f"stdout:\n{proc.stdout[:2000]}")

        # Malformed "types" payload -> hard load error.
        badt = Path(td) / "meta_badt.json"
        brows = [json.loads(l) for l in typed.read_text().splitlines()
                 if l.strip()]
        for r in brows:
            if isinstance(r, dict) and r.get("name") == "sum_to":
                r["types"] = "zz"
        badt.write_text("\n".join(json.dumps(r) for r in brows) + "\n")
        bad = run([str(decomp), "--meta-import", str(badt), "--func",
                   "0x1018", str(stripped)], expect_rc=1)
        if "error:" not in bad.stderr:
            fail("malformed types payload printed no error\n"
                 f"stderr:\n{bad.stderr}")

        # .reproj path: seeds land in functions.proto extras (visible
        # through --db-decompile) and re-export through --meta-export.
        reproj3 = Path(td) / "typed.reproj"
        proc = run([str(decomp), "--reproj", str(reproj3),
                    "--meta-import", str(typed), str(stripped)])
        if "type seed(s) applied" not in proc.stderr:
            fail("no type seeds reported on --reproj import\n"
                 f"stderr:\n{proc.stderr}")
        proc = run([str(decomp), "--db-decompile", str(reproj3),
                    "--func", "0x1018", str(stripped)])
        if "int32_t sum_to(int32_t a0, int32_t a1)" not in proc.stdout:
            fail("db-seeded types missing from --db-decompile output\n"
                 f"stdout:\n{proc.stdout[:2000]}")
        typed2 = Path(td) / "meta_typed2.json"
        proc = run([str(decomp), "--reproj", str(reproj3),
                    "--meta-export", str(typed2), str(stripped)])
        t2 = [json.loads(l) for l in typed2.read_text().splitlines()
              if l.strip()]
        t2row = next((r for r in t2[1:]
                      if isinstance(r, dict)
                      and r.get("name") == "sum_to"), None)
        if not t2row or not t2row.get("types"):
            fail("reproj re-export lost the types payload\n"
                 f"stderr:\n{proc.stderr}")

        # ---- --db-decompile + --meta-export: on decompile runs the db
        # is open before the export pass, so the "types" payloads carry
        # the db's analyst channels (the fn_type_ retype seed imported
        # into reproj3 above) instead of the pre-merge view. The export
        # must also see the db-applied renames (sum_to, not sub_1018).
        dbexp = Path(td) / "meta_dbdecomp.json"
        proc = run([str(decomp), "--db-decompile", str(reproj3),
                    "--meta-export", str(dbexp), "--func", "0x1018",
                    str(stripped)])
        if not dbexp.exists():
            fail("--db-decompile --meta-export wrote no file\n"
                 f"stderr:\n{proc.stderr}")
        erows = [json.loads(l) for l in dbexp.read_text().splitlines()
                 if l.strip()]
        erow = next((r for r in erows[1:]
                     if isinstance(r, dict)
                     and r.get("name") == "sum_to"), None)
        if erow is None:
            fail("db-decompile export missing db-renamed 'sum_to' row\n"
                 f"stderr:\n{proc.stderr}")
        if not isinstance(erow.get("types"), str) or not erow["types"]:
            fail("db-decompile export lost the db type channels\n"
                 f"row: {erow}")
        int(erow["types"], 16)  # sanity: decodable hex payload

        # Round-trip: the db-sourced seed reproduces the retyped
        # signature on a fresh stripped import.
        proc = run([str(decomp), "--meta-import", str(dbexp), "--func",
                    "0x1018", str(stripped)])
        if "int32_t sum_to(int32_t a0, int32_t a1)" not in proc.stdout:
            fail("db-decompile export did not round-trip the db "
                 "signature\n"
                 f"stdout:\n{proc.stdout[:2000]}")

        # Inventory early-return keeps the pre-db export: the file is
        # still written even though the db is never opened on --list.
        dbinv = Path(td) / "meta_dbdecomp_list.json"
        proc = run([str(decomp), "--db-decompile", str(reproj3),
                    "--meta-export", str(dbinv), "--list",
                    str(stripped)])
        if not dbinv.exists():
            fail("--list --db-decompile --meta-export wrote no file\n"
                 f"stderr:\n{proc.stderr}")

        # ---- --plugin + --meta-export: the sample plugin's v2 mutation
        # pass renames complex functions ("_cx" suffix) and sets a
        # signature override. Plugins only run on the decompile path, so
        # this uses --func (not --list); the post-plugin re-export must
        # carry the rename in the record's name field and the set_type
        # signature in its "types" payload, and --meta-import must
        # round-trip both onto the stripped twin.
        if plugin:
            pdb_ = Path(td) / "meta_plugin.json"
            proc = run([str(decomp), "--plugin", plugin,
                        "--meta-export", str(pdb_), "--func", "0x1018",
                        str(elf)])
            if not pdb_.exists():
                fail("--plugin --meta-export wrote no file\n"
                     f"stderr:\n{proc.stderr}")
            prows = [json.loads(l) for l in pdb_.read_text().splitlines()
                     if l.strip()]
            prow = next((r for r in prows[1:]
                         if isinstance(r, dict)
                         and r.get("addr") == "0x1018"), None)
            if prow is None:
                fail("plugin export missing the 0x1018 row\n"
                     f"stderr:\n{proc.stderr}")
            if prow.get("name") != "sum_to_cx":
                fail("plugin rename_function did not reach the export "
                     f"(name={prow.get('name')!r})")
            if not isinstance(prow.get("types"), str) or not prow["types"]:
                fail("plugin set_type did not reach the export "
                     f"'types' payload: {prow}")
            int(prow["types"], 16)  # sanity: decodable hex payload
            # Round-trip: pattern match on the stripped twin recovers
            # the plugin name AND the plugin signature.
            proc = run([str(decomp), "--meta-import", str(pdb_),
                        "--func", "0x1018", str(stripped)])
            if "int32_t sum_to_cx(int32_t a0, int32_t a1)" \
                    not in proc.stdout:
                fail("plugin mutations did not round-trip through "
                     "--meta-import\n"
                     f"stdout:\n{proc.stdout[:2000]}\n"
                     f"stderr:\n{proc.stderr[:2000]}")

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
