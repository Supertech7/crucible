#!/usr/bin/env python3
"""CLI checks for --sig FILE with a .resig (DCRS) corpus.

Builds a masked byte-pattern bundle from sample.elf via re-siggen,
feeds it back through --sig against stripped.elf: identical code means
self-matches score 1.0 and the corpus's real symbol names land on the
sub_<hex> fallbacks — the same guarantees check_sigbuild.py asserts
for the DCSG token engine.
"""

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
    if len(sys.argv) != 7:
        fail("usage: check_sigresig.py --decomp PATH --siggen PATH "
             "--elf PATH")
    decomp = Path(sys.argv[sys.argv.index("--decomp") + 1])
    siggen = Path(sys.argv[sys.argv.index("--siggen") + 1])
    elf = Path(sys.argv[sys.argv.index("--elf") + 1])
    stripped = elf.with_name("stripped.elf")
    if not stripped.exists():
        fail(f"stripped fixture missing: {stripped}")

    with tempfile.TemporaryDirectory() as td:
        corpus = Path(td) / "corpus.resig"
        proc = run([str(siggen), "--out", str(corpus), str(elf)])
        if not corpus.exists() or corpus.read_bytes()[:4] != b"DCRS":
            fail("re-siggen did not produce a DCRS bundle\n"
                 f"stderr:\n{proc.stderr}")
        if "entries" not in proc.stderr:
            fail("re-siggen printed no entry count\n"
                 f"stderr:\n{proc.stderr}")

        # Self-match: corpus built from sample.elf; stripped.elf is the
        # same code with synthesized sub_<hex> names, so identical bytes
        # score 1.0 and the corpus names replace the fallbacks.
        proc = run([str(decomp), "--sig", str(corpus), "--func", "0x1018",
                    str(stripped)])
        if "sig: sum_to @ 0x00001018 score=1.00" not in proc.stderr:
            fail("resig self-match did not report "
                 "sum_to @ 0x1018 score=1.00\n"
                 f"stderr:\n{proc.stderr}")
        if "sum_to(" not in proc.stdout:
            fail("matched name 'sum_to' did not reach the emitted C\n"
                 f"stdout:\n{proc.stdout[:2000]}")

        # Corpus summary must name the bundle and count entries.
        if " sigs (" not in proc.stderr.splitlines()[-1] and \
           " sigs (" not in proc.stderr:
            fail("no corpus summary line on stderr\n"
                 f"stderr:\n{proc.stderr}")

        # A missing corpus file is a clean error, not a crash.
        bad = run([str(decomp), "--sig", str(Path(td) / "nope.resig"),
                   "--func", "0x1018", str(stripped)], expect_rc=1)
        if "error:" not in bad.stderr:
            fail("missing corpus printed no error\n"
                 f"stderr:\n{bad.stderr}")

    print("check_sigresig: OK")


if __name__ == "__main__":
    main()
