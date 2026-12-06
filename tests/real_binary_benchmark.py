#!/usr/bin/env python3
"""Real-binary validation benchmark for riscv-decomp.

Compiles the C corpus in tests/corpus/ for x86-64, AArch64, RV64 and RV32
(inside WSL — cross toolchains live there), decompiles every produced ELF
with the Windows riscv-decomp.exe, syntax-checks the emitted pseudo-C, runs
the original binaries (native or qemu-user) as recorded ground truth, and
writes report.json + report.md into the workdir.

Exit codes:
  0  — ran cleanly; quality metrics are in the report
  77 — prerequisites missing (ctest skip)
  1+ — hard failures (decompiler crash / timeout / load failure), capped at 100

Robustness is a gate (crashes fail the test); decompilation quality is a
measurement (tracked in the report, not the exit code).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

TIER_A_PROGRAMS = [
    "ctrl_flow", "switch_tables", "structs", "bitfields", "fp_math",
    "varargs", "recursion", "pointers", "strings", "widths",
    "bitops", "calls",
]
TIER_B_PROGRAMS = ["hello_static", "algo_static", "math_static"]

# arch -> (compile template in the WSL script, needs --image, qemu binary)
ARCHES = {
    "x64":   {"image": True,  "qemu": None},
    "aarch64": {"image": True,  "qemu": "qemu-aarch64"},
    "rv64":  {"image": True,  "qemu": "qemu-riscv64"},
    "rv32":  {"image": False, "qemu": "qemu-riscv32"},
}
OPT_LEVELS = {"x64": ["O0", "O2"], "aarch64": ["O0", "O2"],
              "rv64": ["O0", "O2"], "rv32": ["O2"]}
TIER_B_ARCHES = ["x64", "aarch64", "rv64"]

DECOMPILE_TIMEOUT_S = {"A": 180, "B": 360}


def win_to_wsl(path: str) -> str:
    p = path.replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        p = "/mnt/" + p[0].lower() + p[2:]
    return p


def run(cmd, timeout=None, cwd=None):
    return subprocess.run(cmd, timeout=timeout, cwd=cwd,
                          capture_output=True, text=True, errors="replace")


def wsl_available() -> bool:
    try:
        r = run(["wsl.exe", "-e", "bash", "-lc", "true"], timeout=60)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def wsl_toolchains() -> dict:
    """Probe which compilers/runners exist inside WSL."""
    probe = (
        "for t in gcc aarch64-linux-gnu-gcc riscv64-linux-gnu-gcc clang "
        "qemu-aarch64 qemu-riscv64 qemu-riscv32 ld.lld; do "
        "command -v $t >/dev/null && echo HAVE_$t; done"
    )
    try:
        r = run(["wsl.exe", "-e", "bash", "-lc", probe], timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    have = set()
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("HAVE_"):
            have.add(line[5:])
    return have


def arch_compile_ok(arch: str, have: set) -> bool:
    if arch == "x64":
        return "gcc" in have
    if arch == "aarch64":
        return "aarch64-linux-gnu-gcc" in have
    if arch == "rv64":
        return "riscv64-linux-gnu-gcc" in have
    if arch == "rv32":
        return "clang" in have and "ld.lld" in have
    return False


def emit_build_script(workdir_wsl: str, corpus_wsl: str, arches: list) -> str:
    """Render the in-WSL compile script; returns its WSL path."""
    lines = [
        "#!/bin/bash",
        "set -u",
        f'BIN="{workdir_wsl}/bin"',
        'mkdir -p "$BIN"',
        "compile() {  # $1=srcbase $2=arch $3=opt $4=tier",
        "  local src",
        f'  src="{corpus_wsl}/$1.c"',
        '  local out="$BIN/$1_$2_$3"',
        '  if [ -x "$out" ]; then echo "COMPILE_OK $1 $2 $3 (cached)"; return; fi',
        '  local flags="-ffreestanding -nostdlib -static -fno-stack-protector"',
        '  if [ "$4" = "B" ]; then flags="-static"; fi',
        '  case "$2" in',
        '    x64)     gcc      -$3 $flags -no-pie "$src" -o "$out" 2>"$out.cerr" ;;',
        '    aarch64) aarch64-linux-gnu-gcc -$3 $flags "$src" -o "$out" 2>"$out.cerr" ;;',
        '    rv64)    riscv64-linux-gnu-gcc -$3 $flags "$src" -o "$out" 2>"$out.cerr" ;;',
        '    rv32)    clang --target=riscv32-unknown-linux-gnu -march=rv32imafdc -mabi=ilp32d '
        '-fuse-ld=lld -$3 $flags "$src" -o "$out" 2>"$out.cerr" ;;',
        "  esac",
        '  if [ $? -eq 0 ] && [ -x "$out" ]; then echo "COMPILE_OK $1 $2 $3"; '
        '  else echo "COMPILE_FAIL $1 $2 $3"; fi',
        "}",
    ]
    for prog in TIER_A_PROGRAMS:
        for arch in arches:
            for opt in OPT_LEVELS[arch]:
                lines.append(f'compile {prog} {arch} {opt} A')
    for prog in TIER_B_PROGRAMS:
        for arch in TIER_B_ARCHES:
            if arch in arches:
                lines.append(f'compile {prog} {arch} O2 B')
    script = "\n".join(lines) + "\n"
    return script


def emit_verify_script(workdir_wsl: str, have: set) -> str:
    """In-WSL: syntax-check emitted pseudo-C + execute originals (truth)."""
    runners = []
    for arch, meta in ARCHES.items():
        q = meta["qemu"]
        if q is None:
            runners.append(f'runfor_x64() {{ timeout 10 "$1"; }}')
        elif q in have:
            runners.append(f'runfor_{arch}() {{ timeout 10 {q} "$1"; }}')
    lines = [
        "#!/bin/bash",
        "set -u",
        f'BIN="{workdir_wsl}/bin"',
        'hexhash() { sha256sum "$1" | cut -c1-16; }',
    ] + runners + [
        "for out in \"$BIN\"/*_*_O*; do",
        '  [ -x "$out" ] || continue',
        '  base=$(basename "$out")',
        '  pa=${base%_O*}; arch=${pa##*_}',
        '  cfile="$out.c"',
        '  if [ -f "$cfile" ]; then',
        '    if gcc -fsyntax-only -w "$cfile" 2>"$out.serr"; then echo "SYNTAX_OK $base";',
        '    else echo "SYNTAX_FAIL $base"; head -2 "$out.serr" | tr "\\n" " " | sed "s/^/SYNTAX_ERR $base /"; echo; fi',
        '  fi',
        '  if declare -F runfor_$arch >/dev/null; then',
        '    stdout=$(runfor_$arch "$out" 2>/dev/null); rc=$?',
        '    h=$(printf "%s" "$stdout" | sha256sum | cut -c1-16)',
        '    echo "TRUTH $base rc=$rc hash=$h"',
        '  fi',
        "done",
    ]
    return "\n".join(lines) + "\n"


def parse_stats(stderr: str) -> dict:
    m = re.search(r"^stats: (.*)$", stderr, re.MULTILINE)
    if not m:
        return {}
    out = {}
    for kv in m.group(1).split():
        if "=" in kv:
            k, v = kv.split("=", 1)
            try:
                out[k] = int(v)
            except ValueError:
                try:
                    out[k] = float(v)
                except ValueError:
                    out[k] = v
    return out


def output_text(data) -> str:
    """subprocess timeout output is bytes even when text=True on some Python versions."""
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode(errors="replace")
    return data


def parse_progress(stderr: str) -> dict:
    """Summarize --progress lines, especially started-but-unfinished functions."""
    entries = {}
    build_queue = None
    last_start = None
    emit_phase = None
    last_emit = None
    line_re = re.compile(
        r"^progress: \[(\d+)\] (.*?) @ (0x[0-9a-fA-F]+)"
        r"(?: (done|failed) ms=([0-9.]+))?$"
    )
    for line in stderr.splitlines():
        if line.startswith("progress: build_queue="):
            try:
                build_queue = int(line.rsplit("=", 1)[1])
            except ValueError:
                pass
            continue
        if line.startswith("progress: emit phase "):
            emit_phase = line[len("progress: emit phase "):]
            continue
        if line.startswith("progress: emit "):
            last_emit = line[len("progress: emit "):]
            continue
        m = line_re.match(line)
        if not m:
            continue
        idx = int(m.group(1))
        status = m.group(4) or "started"
        ent = entries.setdefault(idx, {
            "name": m.group(2), "addr": m.group(3), "status": "started",
        })
        ent["status"] = status
        if status == "started":
            last_start = ent["name"]
        if m.group(5) is not None:
            try:
                ent["ms"] = float(m.group(5))
            except ValueError:
                pass

    incomplete = [e for e in entries.values() if e["status"] == "started"]
    completed = [e for e in entries.values() if e["status"] in ("done", "failed")]
    slowest = max((e for e in completed if "ms" in e),
                  key=lambda e: e["ms"], default=None)
    return {
        "build_queue": build_queue,
        "started": len(entries),
        "completed": len(completed),
        "incomplete": incomplete,
        "last_start": last_start,
        "slowest": slowest,
        "emit_phase": emit_phase,
        "last_emit": last_emit,
    }


def non_progress_tail(stderr: str, count: int = 3) -> str:
    lines = [line for line in stderr.splitlines()
             if not line.startswith("progress: ")]
    return "\n".join(lines[-count:])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--corpus", default=str(Path(__file__).parent / "corpus"))
    args = ap.parse_args()

    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    bindir = workdir / "bin"

    if not wsl_available():
        print("benchmark: WSL unavailable — skipping", file=sys.stderr)
        return 77
    have = wsl_toolchains()
    arches = [a for a in ARCHES if arch_compile_ok(a, have)]
    if not arches:
        print("benchmark: no usable cross toolchains in WSL — skipping",
              file=sys.stderr)
        return 77
    print(f"benchmark: arches={arches} runners="
          f"{sorted(t for t in have if t.startswith('qemu'))}")

    # --- Phase 1: compile corpus inside WSL -------------------------------
    script = emit_build_script(win_to_wsl(str(workdir)), win_to_wsl(args.corpus),
                               arches)
    build_script = workdir / "build_corpus.sh"
    build_script.write_text(script, newline="\n")
    r = run(["wsl.exe", "-e", "bash", win_to_wsl(str(build_script))],
            timeout=1800)
    compile_results = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] in ("COMPILE_OK", "COMPILE_FAIL"):
            compile_results[(parts[1], parts[2], parts[3])] = parts[0] == "COMPILE_OK"
    n_ok = sum(1 for v in compile_results.values() if v)
    print(f"benchmark: compiled {n_ok}/{len(compile_results)} corpus binaries")

    # --- Phase 2: decompile every produced ELF ----------------------------
    rows = []
    hard_failures = 0
    binaries = sorted(bindir.glob("*_*_O*"))
    binaries = [b for b in binaries if b.suffix not in (".c", ".cerr", ".serr")
                and os.access(b, os.X_OK)]
    for elf in binaries:
        base = elf.name  # prog_arch_opt (prog may itself contain '_')
        parts = base.split("_")
        opt = parts[-1]
        arch = parts[-2]
        prog = "_".join(parts[:-2])
        tier = "B" if prog in TIER_B_PROGRAMS else "A"
        out_c = str(elf) + ".c"
        cmd = [args.decomp, str(elf)]
        if ARCHES[arch]["image"]:
            cmd.append("--image")
        cmd += ["--all", "--stats", "--progress", "--output", out_c]
        row = {"program": prog, "arch": arch, "opt": opt, "tier": tier,
               "size_bytes": elf.stat().st_size}
        t0 = time.monotonic()
        stderr = ""
        try:
            res = run(cmd, timeout=DECOMPILE_TIMEOUT_S[tier])
            row["exit_code"] = res.returncode
            stderr = res.stderr
            stats = parse_stats(stderr)
        except subprocess.TimeoutExpired as exc:
            row["exit_code"] = "timeout"
            stderr = output_text(exc.stderr)
            stats = parse_stats(stderr)
        row["stderr_tail"] = non_progress_tail(stderr)
        progress = parse_progress(stderr)
        if progress["build_queue"] is not None:
            row["progress_queue"] = progress["build_queue"]
        if progress["started"]:
            row["progress_started"] = progress["started"]
            row["progress_completed"] = progress["completed"]
            if progress["last_start"]:
                row["progress_last_start"] = progress["last_start"]
            if progress["incomplete"]:
                names = [e["name"] for e in progress["incomplete"][:4]]
                row["progress_incomplete"] = ", ".join(names)
                if len(progress["incomplete"]) > 4:
                    row["progress_incomplete"] += (
                        f", +{len(progress['incomplete']) - 4} more")
            if progress["slowest"]:
                row["progress_slowest_fn"] = progress["slowest"]["name"]
                row["progress_slowest_ms"] = round(progress["slowest"]["ms"], 1)
        if progress["emit_phase"]:
            row["emit_phase"] = progress["emit_phase"]
        if progress["last_emit"]:
            row["last_emit"] = progress["last_emit"]
        row["wall_ms"] = round((time.monotonic() - t0) * 1000)
        for key in ("functions", "blocks", "statements", "failures",
                    "switches", "indirect_calls", "elapsed_ms"):
            if key in stats:
                row[key] = stats[key]
        # Robustness gate: timeout, or nonzero exit without a stats line
        # (crash/no output). A nonzero exit WITH stats means the run
        # finished with per-function failures — quality, not robustness.
        if row["exit_code"] == "timeout" or (row["exit_code"] != 0 and not stats):
            hard_failures += 1
            row["hard_failure"] = True
        rows.append(row)
        mark = "FAIL" if row.get("hard_failure") else "ok"
        print(f"  [{mark}] {base}: exit={row['exit_code']} "
              f"fns={row.get('functions')} failures={row.get('failures')} "
              f"wall={row['wall_ms']}ms")
        if row.get("hard_failure") and row.get("progress_incomplete"):
            print(f"       inflight: {row['progress_incomplete']}")

    # --- Phase 3: syntax-check emitted C + record execution truth ---------
    vscript = emit_verify_script(win_to_wsl(str(workdir)), have)
    verify_script = workdir / "verify_corpus.sh"
    verify_script.write_text(vscript, newline="\n")
    vr = run(["wsl.exe", "-e", "bash", win_to_wsl(str(verify_script))],
             timeout=1800)
    for line in vr.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        base = parts[1] if parts[0] != "SYNTAX_ERR" else parts[1]
        row = next((x for x in rows
                    if f"{x['program']}_{x['arch']}_{x['opt']}" == base), None)
        if row is None:
            continue
        if parts[0] == "SYNTAX_OK":
            row["syntax_ok"] = True
        elif parts[0] == "SYNTAX_FAIL":
            row["syntax_ok"] = False
        elif parts[0] == "SYNTAX_ERR" and not row.get("syntax_ok"):
            row.setdefault("syntax_err", " ".join(parts[2:])[:160])
        elif parts[0] == "TRUTH":
            for kv in parts[2:]:
                if kv.startswith("rc="):
                    row["truth_rc"] = kv[3:]
                elif kv.startswith("hash="):
                    row["truth_hash"] = kv[5:]

    # --- Report ------------------------------------------------------------
    def agg(key):
        vals = [r[key] for r in rows if key in r]
        return sum(vals) if vals else 0

    summary = {
        "binaries": len(rows),
        "compiled_ok": n_ok,
        "compile_total": len(compile_results),
        "hard_failures": hard_failures,
        "functions": agg("functions"),
        "decompile_failures": agg("failures"),
        "syntax_ok": sum(1 for r in rows if r.get("syntax_ok") is True),
        "syntax_checked": sum(1 for r in rows if "syntax_ok" in r),
        "truth_recorded": sum(1 for r in rows if "truth_hash" in r),
        "wall_ms_total": agg("wall_ms"),
    }
    report = {"decompiler": args.decomp, "arches": arches,
              "summary": summary, "rows": rows}
    (workdir / "report.json").write_text(json.dumps(report, indent=1))

    md = ["# Real-binary validation benchmark", ""]
    md.append(f"- binaries decompiled: **{summary['binaries']}** "
              f"({summary['compiled_ok']}/{summary['compile_total']} compiled)")
    md.append(f"- functions: **{summary['functions']}**, "
              f"decompiler-reported failures: **{summary['decompile_failures']}**")
    md.append(f"- hard failures (crash/timeout/nonzero exit): "
              f"**{hard_failures}**")
    if summary["syntax_checked"]:
        md.append(f"- pseudo-C syntax-clean: **{summary['syntax_ok']}/"
                  f"{summary['syntax_checked']}**")
    md.append(f"- ground-truth executions recorded: "
              f"**{summary['truth_recorded']}**")
    md.append(f"- total decompile wall time: {summary['wall_ms_total']} ms")
    md.append("")
    md.append("| binary | tier | size | exit | wall ms | fns | stmts | "
              "failures | syntax | truth rc |")
    md.append("|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        base = f"{r['program']}_{r['arch']}_{r['opt']}"
        syn = {True: "ok", False: "FAIL"}.get(r.get("syntax_ok"), "-")
        md.append(f"| {base} | {r['tier']} | {r['size_bytes']} | "
                  f"{r['exit_code']} | {r['wall_ms']} | {r.get('functions','-')} "
                  f"| {r.get('statements','-')} | {r.get('failures','-')} "
                  f"| {syn} | {r.get('truth_rc','-')} |")

    hard_rows = [r for r in rows if r.get("hard_failure")]
    if hard_rows:
        md.append("")
        md.append("## Hard-failure diagnostics")
        md.append("")
        for r in hard_rows:
            base = f"{r['program']}_{r['arch']}_{r['opt']}"
            bits = [f"- `{base}` exit `{r['exit_code']}`"]
            if "progress_started" in r:
                total = r.get("progress_queue", "?")
                bits.append(
                    f"build progress `{r.get('progress_completed', 0)}/"
                    f"{r.get('progress_started', 0)}` completions "
                    f"(queue `{total}`)")
            if r.get("progress_incomplete"):
                bits.append(f"inflight `{r['progress_incomplete']}`")
            elif r.get("progress_slowest_fn"):
                bits.append(f"slowest `{r['progress_slowest_fn']}` "
                            f"`{r.get('progress_slowest_ms')} ms`")
            if r.get("emit_phase"):
                bits.append(f"emit phase `{r['emit_phase']}`")
            if r.get("last_emit"):
                bits.append(f"last emit `{r['last_emit'][:120]}`")
            tail = r.get("stderr_tail", "").replace("\n", " / ").strip()
            if tail:
                bits.append(f"stderr tail: {tail[:220]}")
            md.append("; ".join(bits))
    (workdir / "report.md").write_text("\n".join(md) + "\n")

    print(f"benchmark: {summary['binaries']} binaries, "
          f"{summary['functions']} functions, "
          f"{summary['decompile_failures']} decompile failures, "
          f"{hard_failures} hard failures; report at {workdir}/report.md")
    return min(hard_failures, 100)


if __name__ == "__main__":
    sys.exit(main())
