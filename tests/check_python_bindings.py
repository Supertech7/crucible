#!/usr/bin/env python3
"""Smoke-test the optional nanobind `dc` Python module.

The test intentionally stays on the database-free scripting surface: image
open, architecture/function queries, decompilation, rename/type edits, and
hook dispatch. Database undo/xref behavior is covered by the C++
dc_script_tests target; keeping this smoke small makes it suitable for the
optional CI binding build as well as local `build-py` trees.
"""

import argparse
import gc
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--module-dir", required=True,
                    help="directory containing the built dc extension module")
    ap.add_argument("--elf", required=True, help="sample.elf fixture path")
    args = ap.parse_args()

    sys.path.insert(0, args.module_dir)
    import dc  # noqa: E402  (path is intentionally test-supplied)

    ctx = dc.ScriptContext.open(args.elf)
    assert ctx.arch() == dc.ArchId.RV32, ctx.arch()
    assert ctx.entry() != 0

    fns = ctx.functions()
    by_name = {f.name: f for f in fns}
    assert "add" in by_name, sorted(by_name)[:16]
    add = by_name["add"]

    src = ctx.decompile("add")
    assert "int32_t add(" in src, src
    assert "return a0 + a1;" in src, src

    events = []
    hook = ctx.register_hook(
        dc.ScriptEvent.FUNCTION_RENAMED,
        lambda ev, addr, detail: events.append((ev, addr, detail)))
    ctx.rename(add.addr, "py_add_smoke")
    assert ctx.find_function("py_add_smoke").addr == add.addr
    assert events == [(dc.ScriptEvent.FUNCTION_RENAMED, add.addr,
                       "py_add_smoke")], events
    ctx.unregister_hook(hook)

    ctx.set_type("py_add_smoke", "int(int,int)")

    hits = ctx.search("str:Hidden")
    assert len(hits) == 1, [(hex(h.addr), h.bytes) for h in hits]
    assert hits[0].bytes.startswith("48 69 64 64 65 6e"), hits[0].bytes

    # Keep nanobind's shutdown leak checker quiet and, more importantly,
    # prove that wrapper destruction does not raise or deadlock.
    del hits, add, by_name, fns, src, events, hook, ctx
    gc.collect()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
