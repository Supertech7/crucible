#!/usr/bin/env python3
"""End-to-end --trace/--replay CLI checks for riscv-decomp.

Covers:
  * argument validation: --trace/--replay/--rewind without --emulate
    exits 2; --trace + --replay together exits 2; --rewind without
    --replay exits 2;
  * --emulate FUNC --trace FILE writes a .retrace file whose magic is
    "DCRTRACE" and which --replay can load;
  * --emulate FUNC --replay FILE prints the trace summary
    (records/capacity/baseSteps/entryPc) and --rewind N / --rewind-to
    ADDR demonstrate rewind() on the imported ring.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def run(decomp, args, expect_rc=0):
    proc = subprocess.run([decomp] + args,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          timeout=60)
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    if proc.returncode != expect_rc:
        fail("exit %d (want %d) for %r\nstdout=%r\nstderr=%r"
             % (proc.returncode, expect_rc, args, out, err))
    return out, err


def expect_error(decomp, args, needle):
    proc = subprocess.run([decomp] + args,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          timeout=30)
    err = proc.stderr.decode("utf-8", "replace")
    if proc.returncode == 0:
        fail("expected nonzero exit for %r, got 0 (stderr=%r)"
             % (args, err))
    if needle not in err:
        fail("expected %r in stderr for %r, got %r" % (needle, args, err))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    ns = ap.parse_args()

    elf = ns.elf

    # --- argument validation ---
    expect_error(ns.decomp, ["--trace", "x.retrace", elf],
                 "--trace/--replay requires --emulate")
    expect_error(ns.decomp, ["--replay", "x.retrace", elf],
                 "--trace/--replay requires --emulate")
    expect_error(ns.decomp, ["--rewind", "3", elf],
                 "--rewind/--rewind-to require --replay")
    expect_error(ns.decomp,
                 ["--emulate", "sum_to", "10", elf,
                  "--trace", "a.retrace", "--replay", "b.retrace"],
                 "--trace cannot be combined with --replay")
    expect_error(ns.decomp, ["--emulate", "sum_to", "10", elf,
                             "--replay", "missing.retrace", "--rewind", "1",
                             "--rewind-to", "0x1000"],
                 "--rewind cannot be combined with --rewind-to")
    expect_error(ns.decomp, ["--emulate", "sum_to", "10", elf,
                             "--replay", "missing.retrace"],
                 "--replay missing.retrace")

    with tempfile.TemporaryDirectory() as td:
        trace_path = os.path.join(td, "run.retrace")

        # --- --trace writes a .retrace ---
        out, err = run(ns.decomp,
                       ["--emulate", "sum_to", "10", elf,
                        "--trace", trace_path])
        if "a0 = 0x00000037" not in out:
            fail("emulate sum_to 10 did not return 55: %r" % out)
        m = re.search(r"trace: wrote (\d+) records to ", out)
        if not m:
            fail("no 'trace: wrote N records' line in %r" % out)
        nrecords = int(m.group(1))
        if nrecords <= 3:
            fail("expected >3 trace records for sum_to 10, got %d" % nrecords)
        if not os.path.isfile(trace_path):
            fail("--trace did not create %s" % trace_path)
        with open(trace_path, "rb") as f:
            head = f.read(8)
        if head != b"DCRTRACE":
            fail("bad .retrace magic: %r" % head)

        # --- --replay loads it, prints summary, rewinds ---
        out, err = run(ns.decomp,
                       ["--emulate", "sum_to", "10", elf,
                        "--replay", trace_path, "--rewind", "3"])
        if "a0 = 0x00000037" not in out:
            fail("replay run did not reproduce a0=55: %r" % out)
        m = re.search(
            r"trace: (\d+) records, capacity (\d+), mode (\w+), "
            r"baseSteps (\d+), entryPc 0x([0-9a-f]+), baseState (\w+)",
            out)
        if not m:
            fail("no trace summary line in %r" % out)
        if int(m.group(1)) != nrecords:
            fail("replay record count %s != traced %d"
                 % (m.group(1), nrecords))
        if m.group(3) != "Full":
            fail("expected mode Full, got %s" % m.group(3))
        if m.group(6) != "yes":
            fail("expected baseState yes, got %s" % m.group(6))
        m = re.search(r"rewind: 3 -> ok pc=0x([0-9a-f]+) steps=(\d+)", out)
        if not m:
            fail("no successful 'rewind: 3 -> ok' line in %r" % out)
        steps_after_rewind = int(m.group(2))

        # --- --rewind-to a pc inside the run ---
        # The traced pcs live in .text; pick the entry pc from the summary
        # and rewind-to it (always the trace base -> rewind-to-base path).
        entry_pc = m_entry = re.search(r"entryPc 0x([0-9a-f]+)", out)
        if not entry_pc:
            fail("no entryPc in summary: %r" % out)
        out2, err2 = run(ns.decomp,
                         ["--emulate", "sum_to", "10", elf,
                          "--replay", trace_path,
                          "--rewind-to", "0x" + entry_pc.group(1)])
        if "rewind-to: 0x%s -> ok" % entry_pc.group(1) not in out2:
            fail("rewind-to entry pc failed: %r" % out2)

        # --- rewind beyond retained history fails cleanly ---
        proc = subprocess.run(
            [ns.decomp, "--emulate", "sum_to", "10", elf,
             "--replay", trace_path, "--rewind", str(nrecords + 100)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        out3 = proc.stdout.decode("utf-8", "replace")
        if proc.returncode == 0 or "-> failed" not in out3:
            fail("oversized --rewind should fail: rc=%d out=%r"
                 % (proc.returncode, out3))

    print("check_trace: all checks passed")


if __name__ == "__main__":
    main()
