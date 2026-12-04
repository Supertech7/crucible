#!/usr/bin/env python3
"""Corpus runner for dc_ir_difftest (tests/ir_difftest.cpp).

Runs `dc_ir_difftest <elf> --cases N` over every RV32 fixture ELF in a
corpus directory (by default every *.elf next to the dc_ir_difftest
binary — i.e. the CMake binary dir, which the make_* fixture tests
populate), parses the per-file summary line, and reports coverage:

    elf                functions  supported  unsupported  cases  failures  status

Status is one of:
  PASS    diff ran clean (rc 0, no failures, >=1 supported function)
  SKIP    no in-fragment functions to exercise (0 supported) — coverage
          gap, not a failure; fixtures with no discoverable functions
          land here (stripped ELFs are handled: when a fixture carries
          no STT_FUNC symbols dc_ir_difftest falls back to the project's
          own function discovery — entry traversal + linear sweep — and
          reports a stderr "function discovery found N" line)
  FAIL    divergence / lift failure / tool error — exits nonzero

Exit code: 0 when every ELF passes or skips, 1 on any FAIL/ERROR.

Manual use:
  check_ir_difftest_corpus.py --decomp build-rel/dc_ir_difftest.exe \
      [--dir build-rel] [--elf path/to.elf ...] [--cases 100] \
      [--seed 0x1234] [--timeout 300] [--max-seconds 1800]
"""

import argparse
import glob
import os
import re
import subprocess
import sys
import time

# ir_difftest: %d functions (%d lift-fail, %d unsupported, %d supported,
# %d with memory), %d cases compared, %d skipped (unevaluable), %d
# skipped (foreign target), %d skipped (budget), %d both-fault,
# %d failures (seed 0x%x)
SUMMARY_RE = re.compile(
    r"ir_difftest:\s+(\d+)\s+functions\s+\("
    r"(\d+)\s+lift-fail,\s+(\d+)\s+unsupported,\s+(\d+)\s+supported,\s+"
    r"(\d+)\s+with memory\),\s+(\d+)\s+cases compared,.*?"
    r"(\d+)\s+failures\s+\(seed"
)


def find_default_decomp() -> str:
    """Locate dc_ir_difftest next to this script's repo (build-rel/)."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    for name in ("dc_ir_difftest.exe", "dc_ir_difftest"):
        cand = os.path.join(root, "build-rel", name)
        if os.path.isfile(cand):
            return cand
    return "dc_ir_difftest"  # fall back to PATH


def run_one(decomp: str, elf: str, cases: int, seed, timeout: float):
    """Run dc_ir_difftest on one ELF. Returns a result dict."""
    cmd = [decomp, elf, "--cases", str(cases)]
    if seed is not None:
        cmd += ["--seed", hex(seed) if isinstance(seed, int) else str(seed)]
    res = {
        "elf": elf,
        "rc": None,
        "functions": None,
        "lift_fail": None,
        "unsupported": None,
        "supported": None,
        "with_mem": None,
        "cases": None,
        "failures": None,
        "status": "ERROR",
        "detail": "",
    }
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        res["detail"] = f"timeout after {timeout:.0f}s"
        return res
    res["rc"] = p.returncode
    out = p.stdout + p.stderr
    m = SUMMARY_RE.search(out)
    if m:
        (res["functions"], res["lift_fail"], res["unsupported"],
         res["supported"], res["with_mem"], res["cases"],
         res["failures"]) = (int(g) for g in m.groups())
    else:
        tail = "\n".join(out.strip().splitlines()[-5:])
        res["detail"] = f"no summary line (rc={p.returncode})\n{tail}"
        return res

    if p.returncode == 0 and res["failures"] == 0 and res["lift_fail"] == 0:
        res["status"] = "PASS" if res["supported"] > 0 else "SKIP"
    else:
        res["status"] = "FAIL"
        res["detail"] = (f"rc={p.returncode} failures={res['failures']} "
                         f"lift-fail={res['lift_fail']}")
    return res


def fmt_res(r) -> str:
    if r["functions"] is None:
        return (f"{os.path.basename(r['elf']):<22} {'-':>9} {'-':>9} "
                f"{'-':>11} {'-':>5} {'-':>8}  {r['status']}  {r['detail']}")
    return (f"{os.path.basename(r['elf']):<22} {r['functions']:>9} "
            f"{r['supported']:>9} {r['unsupported']:>11} {r['cases']:>5} "
            f"{r['failures']:>8}  {r['status']}"
            + (f"  {r['detail']}" if r["detail"] else ""))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--decomp", default=None,
                    help="path to dc_ir_difftest (default: build-rel/ next "
                         "to this script, else PATH)")
    ap.add_argument("--dir", dest="corpus_dir", default=None,
                    help="corpus directory to glob *.elf (default: dir of "
                         "--decomp)")
    ap.add_argument("--elf", action="append", default=[],
                    help="run only this ELF (repeatable); overrides --dir")
    ap.add_argument("--cases", type=int, default=100,
                    help="case budget per function per ELF (default 100)")
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=None,
                    help="RNG seed (default: tool's own)")
    ap.add_argument("--timeout", type=float, default=300.0,
                    help="per-ELF timeout in seconds (default 300)")
    ap.add_argument("--max-seconds", type=float, default=1800.0,
                    help="total runtime guard; remaining ELFs are reported "
                         "NOT-RUN once exceeded (default 1800)")
    args = ap.parse_args()

    decomp = args.decomp or find_default_decomp()
    if not os.path.isfile(decomp) and not any(
            os.path.isfile(os.path.join(d, decomp))
            for d in os.environ.get("PATH", "").split(os.pathsep)):
        print(f"check_ir_difftest_corpus: dc_ir_difftest not found: {decomp}",
              file=sys.stderr)
        return 2

    if args.elf:
        elfs = [os.path.abspath(e) for e in args.elf]
    else:
        corpus_dir = os.path.abspath(
            args.corpus_dir or os.path.dirname(os.path.abspath(decomp)))
        elfs = sorted(glob.glob(os.path.join(corpus_dir, "*.elf")))
        if not elfs:
            print(f"check_ir_difftest_corpus: no *.elf under {corpus_dir}",
                  file=sys.stderr)
            return 2

    print(f"dc_ir_difftest corpus: {len(elfs)} ELF(s), "
          f"--cases {args.cases}")
    print(f"{'elf':<22} {'funcs':>9} {'supp':>9} {'unsupp':>11} "
          f"{'cases':>5} {'fail':>8}  status")

    results = []
    start = time.monotonic()
    for elf in elfs:
        if time.monotonic() - start > args.max_seconds:
            results.append({"elf": elf, "status": "NOT-RUN",
                            "detail": "max-seconds budget exhausted",
                            "functions": None})
            continue
        t0 = time.monotonic()
        r = run_one(decomp, elf, args.cases, args.seed, args.timeout)
        r["seconds"] = time.monotonic() - t0
        results.append(r)
        print(fmt_res(r), flush=True)

    n_pass = sum(1 for r in results if r["status"] == "PASS")
    n_skip = sum(1 for r in results if r["status"] == "SKIP")
    n_fail = sum(1 for r in results
                 if r["status"] in ("FAIL", "ERROR", "NOT-RUN"))
    print(f"\nsummary: {n_pass} pass, {n_skip} skip, {n_fail} fail/error "
          f"({time.monotonic() - start:.1f}s total)")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
