#!/usr/bin/env python3
r"""MSVC compiler-warning budget ratchet.

Parses a Ninja/MSBuild log for MSVC-format warnings

    <file>(<line>): warning Cnnnn: ...

and compares per-warning-code totals against the baseline in
tests/warning_budget.json. The budget is a ratchet: the build fails if
any warning code exceeds its recorded count or a new code appears, and
the script reports (but does not require) reductions so the baseline
can be tightened with --update.

Usage:
    python tools/check_warnings.py build-log.txt            # check
    python tools/check_warnings.py build-log.txt --update   # re-baseline

Producing a log (clean build required -- incremental builds only re-emit
warnings for recompiled objects):

    cmd.exe /c "call F:\VSBuildTools\VC\Auxiliary\Build\vcvars64.bat >nul \
        && cmake --build build-msvc --clean-first > build-warnings.log 2>&1"

CI does this in the windows-msvc-release job; see .github/workflows/ci.yml.
"""

import json
import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASELINE = REPO / "tests" / "warning_budget.json"

# cl.exe emits "C:\path\file.cpp(123): warning C4996: ..." (and the
# <file>(line) variant with full-path or relative spellings). Ninja
# prefixes nothing; MSBuild may prepend the project in some configs but
# the parenthesised-line anchor is stable.
WARN_RE = re.compile(r"^(?P<file>[^()]+)\((?P<line>\d+)\)\s*:\s*warning\s+"
                     r"(?P<code>C\d{4})\s*:", re.IGNORECASE)

# Noise that is not a compiler warning but matches loosely: linker and
# lib-tool warnings use LNKnnnn without the C prefix so they never match
# WARN_RE; this guard is for CRT header noise pulled in via /showIncludes.
def parse_warnings(log_text):
    counts = Counter()
    files = {}
    for line in log_text.splitlines():
        m = WARN_RE.match(line.strip())
        if not m:
            continue
        code = m.group("code").upper()
        counts[code] += 1
        files.setdefault(code, set()).add(m.group("file").strip())
    return counts, files


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    log_path = Path(argv[1])
    if not log_path.is_file():
        print(f"error: no such build log: {log_path}")
        return 2
    counts, files = parse_warnings(log_path.read_text(encoding="utf-8",
                                                      errors="replace"))
    total = sum(counts.values())
    if "--update" in argv:
        baseline = {code: counts[code] for code in sorted(counts)}
        doc = {
            "_comment": [
                "MSVC warning budget ratchet baseline. Regenerate on a",
                "known-clean tree with: python tools/check_warnings.py",
                "<clean-build-log> --update. Counts are compiler-version",
                "sensitive: this baseline was captured with MSVC 14.52",
                "(VSBuildTools); GitHub windows-2022 runners may differ",
                "slightly -- if a green CI run fails the budget only on",
                "small count deltas, recalibrate once against the CI log",
                "rather than weakening the ratchet.",
            ],
            "warning_counts": baseline,
        }
        BASELINE.write_text(json.dumps(doc, indent=2) + "\n",
                            encoding="utf-8")
        print(f"baseline updated: {total} warnings across "
              f"{len(baseline)} codes -> {BASELINE}")
        return 0

    if not BASELINE.is_file():
        print(f"error: no baseline at {BASELINE}; run with --update on a "
              "known-clean tree")
        return 2
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))[
        "warning_counts"]

    failures = []
    reductions = []
    for code in sorted(set(baseline) | set(counts)):
        have = counts.get(code, 0)
        allowed = baseline.get(code, 0)
        if code not in baseline:
            failures.append(f"  {code}: {have} occurrences (new warning "
                            f"code, not in baseline)")
        elif have > allowed:
            failures.append(f"  {code}: {have} occurrences (budget "
                            f"{allowed}, +{have - allowed})")
        elif have < allowed:
            reductions.append(f"  {code}: {have} < {allowed} "
                              f"(-{allowed - have})")

    print(f"warning budget: {total} warnings, "
          f"{len(counts)} distinct codes")
    if reductions:
        print("reductions since baseline (consider --update):")
        print("\n".join(reductions))
    if failures:
        print("BUDGET EXCEEDED:")
        print("\n".join(failures))
        for code in {f.split(':')[0].strip() for f in failures}:
            sample = sorted(files.get(code, ()))[:5]
            for f in sample:
                print(f"    {code} in {f}")
        return 1
    print("within budget")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
