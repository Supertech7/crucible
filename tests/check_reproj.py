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

        # 7b. --sarif-in / --sarif-out: findings-table round-trip.
        #     Import a fixture SARIF report into the .reproj, export the
        #     findings table back out, and verify every addressed
        #     finding survives with ruleId/level/message/address intact.
        #     Runs after the --db-* sections because --sarif-in also
        #     writes display comments, which would skew their baselines.
        import json as _json
        sarif_in = os.path.join(td, "in.sarif")
        with open(sarif_in, "w") as fh:
            _json.dump({
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "fixture", "rules": []}},
                    "results": [
                        {  # addressed, inside .text, extra props + fp
                            "ruleId": "custom-rule", "level": "error",
                            "message": {"text": "first finding"},
                            "locations": [{"physicalLocation": {
                                "artifactLocation": {"uri": "sample.elf"},
                                "address": {"address": "0x1040"}}}],
                            "properties": {
                                "address": "0x1040", "section": ".text",
                                "fingerprints": {"fp": "abc123"}},
                            "partialFingerprints": {"primary": "v1:xyz"},
                        },
                        {  # addressed but outside every function extent
                            "ruleId": "note-rule", "level": "note",
                            "message": {"text": "second finding"},
                            "properties": {"address": "0xdead0000"},
                        },
                        {  # no address at all: import skips, counted
                            "ruleId": "line-only", "level": "warning",
                            "message": {"text": "line-only result"},
                            "locations": [{"physicalLocation": {
                                "artifactLocation": {"uri": "src.c"},
                                "region": {"startLine": 7}}}],
                        },
                    ],
                }],
            }, fh)
        imp = run(args.decomp, "--sarif-in", sarif_in, reproj)
        check(imp.returncode == 0,
              f"--sarif-in failed: {imp.stderr.decode()}")
        check(b"2 finding(s)" in imp.stderr and
              b"1 result(s) skipped" in imp.stderr,
              "--sarif-in counts wrong: " + imp.stderr.decode())

        sarif_out = os.path.join(td, "out.sarif")
        exp = run(args.decomp, "--sarif-out", reproj, sarif_out)
        check(exp.returncode == 0,
              f"--sarif-out failed: {exp.stderr.decode()}")
        check(b"2 findings" in exp.stderr,
              "--sarif-out summary missing finding count")
        with open(sarif_out) as fh:
            doc = _json.load(fh)
        check(doc.get("version") == "2.1.0" and doc.get("runs"),
              "exported SARIF missing version/runs")
        erun = doc["runs"][0]
        check(erun["tool"]["driver"]["name"] == "riscv-decomp",
              "exported SARIF driver name wrong")
        results = erun.get("results", [])
        check(len(results) == 2,
              f"expected 2 exported results, got {len(results)}")
        by_rule = {r.get("ruleId"): r for r in results}
        check(set(by_rule) == {"custom-rule", "note-rule"},
              f"exported ruleIds wrong: {sorted(by_rule)}")
        r1 = by_rule["custom-rule"]
        check(r1["level"] == "error" and
              r1["message"]["text"] == "first finding",
              "custom-rule level/message did not round-trip")
        check(r1["properties"]["address"] == "0x1040" and
              r1["properties"]["section"] == ".text",
              "custom-rule properties did not round-trip")
        check(r1.get("partialFingerprints", {}).get("primary") ==
              "v1:xyz" and
              r1.get("fingerprints", {}).get("fp") == "abc123",
              "fingerprints did not return to top-level SARIF keys")
        locs = r1.get("locations", [])
        check(locs and locs[0]["physicalLocation"]
              ["artifactLocation"]["uri"] == "sample.elf" and
              locs[0]["physicalLocation"]["address"]["address"] ==
              "0x1040",
              "custom-rule location did not round-trip")
        check(r1["properties"].get("function"),
              "0x1040 should resolve to a containing function")
        r2 = by_rule["note-rule"]
        check(r2["level"] == "note" and
              r2["properties"]["address"] == "0xdead0000" and
              "function" not in r2["properties"],
              "uncovered-address finding did not export honestly")

        # Second round-trip: re-import the export, export again —
        # ruleId/level/message/address must be stable.
        imp2 = run(args.decomp, "--sarif-in", sarif_out, reproj)
        check(imp2.returncode == 0,
              f"re-import of export failed: {imp2.stderr.decode()}")
        sarif_out2 = os.path.join(td, "out2.sarif")
        exp2 = run(args.decomp, "--sarif-out", reproj, sarif_out2)
        check(exp2.returncode == 0,
              f"second --sarif-out failed: {exp2.stderr.decode()}")
        with open(sarif_out2) as fh:
            doc2 = _json.load(fh)
        res2 = doc2["runs"][0].get("results", [])
        check(len(res2) == 2,
              f"second export result count changed: {len(res2)}")
        for r in res2:
            orig = by_rule.get(r.get("ruleId"))
            check(orig is not None and
                  r["level"] == orig["level"] and
                  r["message"]["text"] == orig["message"]["text"] and
                  r["properties"].get("address") ==
                  orig["properties"].get("address"),
                  f"round-trip drifted for {r.get('ruleId')}")

        # Error paths: missing db, ELF positional rejected, bad combo.
        bads5 = run(args.decomp, "--sarif-out",
                    os.path.join(td, "nope.reproj"),
                    os.path.join(td, "x.sarif"))
        check(bads5.returncode != 0,
              "--sarif-out on a missing db was accepted")
        bads6 = run(args.decomp, args.elf, "--sarif-out", reproj,
                    os.path.join(td, "x.sarif"))
        check(bads6.returncode != 0,
              "--sarif-out accepted an ELF positional input")

        # 8. --plugin FILE on the decompile path: PluginBridge binds the
        #    DLL to a ScriptContext so IR observer passes, hook
        #    subscriptions, and v2 mutations run like ScriptContext::
        #    decompile(). dc_test_plugin.dll is built into the same
        #    output dir as the binary; skip when absent.
        plug = None
        for cand in ("dc_test_plugin.dll", "dc_test_plugin.so",
                     "libdc_test_plugin.so"):
            p = os.path.join(os.path.dirname(os.path.abspath(args.decomp)),
                             cand)
            if os.path.exists(p):
                plug = p
                break
        if plug:
            saved_api = os.environ.pop("DC_TEST_PLUGIN_API_VERSION", None)
            try:
                # a) Plain ELF decompile: the v2 mutation pass renames
                #    complex functions (>= 3 blocks -> "_cx"); sum_to
                #    qualifies, add does not. Session-only: stderr notes
                #    no .reproj is attached.
                pj = run(args.decomp, "--json", args.elf)
                check(pj.returncode == 0,
                      f"--json for plugin checks failed: "
                      f"{pj.stderr.decode()}")
                pfuncs = json.loads(pj.stdout.decode())["functions"]
                sum_addr = next((f["addr"] for f in pfuncs
                                 if f["name"] == "sum_to"), None)
                check(sum_addr is not None, "sum_to not in --json output")

                pa = run(args.decomp, args.elf, "--plugin", plug,
                         "--func", "sum_to")
                check(pa.returncode == 0,
                      f"--plugin decompile failed: {pa.stderr.decode()}")
                check(b"plugin:" in pa.stderr and b"loaded" in pa.stderr,
                      "--plugin DLL was not reported as loaded")
                check(b"session-only" in pa.stderr,
                      "missing session-only mutation note on stderr")
                check(b"sum_to_cx" in pa.stdout,
                      "plugin rename_function was not folded into output")

                pb = run(args.decomp, args.elf, "--plugin", plug,
                         "--func", "add")
                check(pb.returncode == 0,
                      f"--plugin --func add failed: {pb.stderr.decode()}")
                check(b"add_cx" not in pb.stdout,
                      "plugin renamed a below-threshold function")

                # b) Inventory runs must not load plugin DLLs at all.
                pc = run(args.decomp, args.elf, "--list", "--plugin", plug)
                check(pc.returncode == 0,
                      f"--list --plugin failed: {pc.stderr.decode()}")
                check(b"plugin:" not in pc.stderr,
                      "--list unexpectedly loaded the plugin DLL")

                # c) --reproj analyzes without decompiling: plugins are
                #    skipped with an honest note, not an error.
                pd = run(args.decomp, args.elf, "--reproj",
                         os.path.join(td, "plug.reproj"),
                         "--plugin", plug)
                check(pd.returncode == 0,
                      f"--reproj --plugin failed: {pd.stderr.decode()}")
                check(b"not loaded" in pd.stderr,
                      "--reproj --plugin missing the not-loaded note")

                # d) Standalone modes reject --plugin instead of
                #    silently ignoring it.
                pe = run(args.decomp, "--reproj-info", reproj,
                         "--plugin", plug)
                check(pe.returncode == 2,
                      "--reproj-info accepted --plugin silently")

                # e) --db-decompile: the plugin context attaches the
                #    same .reproj (second WAL connection), so v2
                #    add_comment/rename_function persist like analyst
                #    edits. The comment is NOT in this run's output
                #    (the db merge ran before the pass) but IS in the
                #    db afterwards — verify via --reproj-info and a
                #    follow-up --db-decompile.
                # Fresh baseline: sections 6-7 already mutated the db.
                pinfo0 = run(args.decomp, "--reproj-info", reproj)
                check(pinfo0.returncode == 0,
                      "--reproj-info pre-plugin failed")
                comments_before = table_rows(pinfo0.stdout.decode(),
                                             "comments")
                check(comments_before >= 0,
                      "could not parse pre-plugin comment count")

                pf = run(args.decomp, args.elf, "--db-decompile", reproj,
                         "--plugin", plug, "--func", sum_addr)
                check(pf.returncode == 0,
                      f"--db-decompile --plugin failed: "
                      f"{pf.stderr.decode()}")
                check(b"cannot attach" not in pf.stderr,
                      "plugin context failed to attach the .reproj")
                # The db may already carry an analyst rename for this
                # function (earlier sections), so the plugin's "_cx"
                # suffix lands on whatever name is current.
                check(b"_cx" in pf.stdout,
                      "plugin rename missing under --db-decompile")

                pi = run(args.decomp, "--reproj-info", reproj)
                check(pi.returncode == 0, "--reproj-info post-plugin failed")
                check(table_rows(pi.stdout.decode(), "comments") >
                      comments_before,
                      "plugin add_comment did not persist to the .reproj")

                # Follow-up decompile (no plugin): the persisted comment
                # and rename must surface through the normal db merge.
                pg = run(args.decomp, args.elf, "--db-decompile", reproj,
                         "--func", sum_addr)
                check(pg.returncode == 0,
                      f"follow-up --db-decompile failed: "
                      f"{pg.stderr.decode()}")
                check(b"suspicious" in pg.stdout,
                      "persisted plugin comment missing from decompile")
                check(b"_cx" in pg.stdout,
                      "persisted plugin rename missing from decompile")
            finally:
                if saved_api is not None:
                    os.environ["DC_TEST_PLUGIN_API_VERSION"] = saved_api

        # 9. --db-asm / --db-patch-hex: in-place byte edits. Assembled or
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

    print("reproj: build/info/idempotent/mismatch/edit/decompile/plugin/"
          "asm checks OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
