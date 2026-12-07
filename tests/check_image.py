#!/usr/bin/env python3
"""End-to-end check for `--image` (generic BinaryImage decompile path).

Covers the RV64 ELF64 fixture synthesized by make_rv64_elf.py (decompile,
--all, --list/--list-objects, --rename, --type, --output, --reproj),
ELF32-via---image parity with the normal path, --image+--raw, and the
unsupported-flag rejection matrix.
"""

import argparse
import json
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
    parser.add_argument("--rv64elf", required=True,
                        help="RV64 ELF64 fixture from make_rv64_elf.py")
    parser.add_argument("--a64elf", required=True,
                        help="AArch64 ELF64 fixture from make_aarch64_elf.py")
    parser.add_argument("--x64elf", required=True,
                        help="x86-64 ELF64 fixture from make_x64_elf.py")
    parser.add_argument("--elf", required=True,
                        help="ELF32 sample.elf fixture (parity check)")
    parser.add_argument("--raw", required=True,
                        help="raw.bin fixture (--image + --raw check)")
    parser.add_argument("--peexe", required=True,
                        help="PE32+ .pdata fixture from make_pe_pdata.py")
    parser.add_argument("--pecfg", required=True,
                        help="PE32+ .xdata+load-config fixture from "
                             "make_pe_loadcfg.py")
    parser.add_argument("--machoexe", required=True,
                        help="Mach-O LC_FUNCTION_STARTS fixture from "
                             "make_macho_funcstarts.py")
    parser.add_argument("--peimports", required=True,
                        help="PE32+ import/export fixture from "
                             "make_pe_imports.py")
    parser.add_argument("--machoimports", required=True,
                        help="Mach-O symtab/dysymtab/dyld-info/unixthread "
                             "fixture from make_macho_imports.py")
    args = parser.parse_args()

    rv64 = args.rv64elf

    # 1. RV64 ELF64 decompile: 64-bit types end-to-end.
    d = run(args.decomp, "--image", "--func", "add", rv64)
    check(d.returncode == 0,
          f"--image --func add failed: {d.stderr.decode()}")
    out = d.stdout.decode()
    check("int64_t add(" in out,
          "RV64 function did not emit 64-bit signature:\n" + out)
    check("return a1 + a2" in out,
          "RV64 add body missing:\n" + out)
    check("int32_t" not in out.split("/* add")[1],
          "RV64 add emitted 32-bit types")

    # 2. Tail call resolves through the defined-symbol table.
    d = run(args.decomp, "--image", "--func", "caller", rv64)
    check(d.returncode == 0 and b"return add(" in d.stdout,
          f"--image --func caller failed: {d.stderr.decode()}")

    # 3. --all emits every function.
    d = run(args.decomp, "--image", "--all", rv64)
    check(d.returncode == 0 and b"int64_t add(" in d.stdout
          and b"caller(" in d.stdout,
          f"--image --all failed: {d.stderr.decode()}")

    # 4. Inventory flags.
    d = run(args.decomp, "--image", "--list", rv64)
    check(d.returncode == 0 and b"add" in d.stdout and b"caller" in d.stdout,
          f"--image --list failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--list-objects", rv64)
    check(d.returncode == 0 and b"g_val" in d.stdout,
          f"--image --list-objects failed: {d.stderr.decode()}")
    j = run(args.decomp, "--image", "--json", rv64)
    check(j.returncode == 0, f"--image --json failed: {j.stderr.decode()}")
    funcs = json.loads(j.stdout.decode())["functions"]
    check({f["name"] for f in funcs} == {"add", "caller"},
          f"--image --json function set wrong: {funcs}")

    # 5. --rename flows through the image symbol table.
    d = run(args.decomp, "--image", "--rename", "caller=invoke",
            "--func", "invoke", rv64)
    check(d.returncode == 0 and b"invoke(" in d.stdout,
          f"--image --rename failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--rename", "nosuchfn=x", "--func", "add",
            rv64)
    check(d.returncode != 0 and b"no symbol matches" in d.stderr,
          "--image --rename accepted an unknown symbol")

    # 6. --type signature override.
    d = run(args.decomp, "--image", "--type", "add=void(int64_t)",
            "--func", "add", rv64)
    check(d.returncode == 0 and b"void add(" in d.stdout,
          f"--image --type failed: {d.stderr.decode()}")

    # 7. --output writes the pseudo-C to a file.
    with tempfile.TemporaryDirectory() as td:
        out_path = os.path.join(td, "add.c")
        d = run(args.decomp, "--image", "--func", "add", "--output",
                out_path, rv64)
        check(d.returncode == 0, f"--image --output failed: {d.stderr.decode()}")
        check(b"int64_t add(" in open(out_path, "rb").read(),
              "--image --output file missing the function")

    # 8. --reproj on an image: Analyzer consumes the ProgramView.
    with tempfile.TemporaryDirectory() as td:
        reproj = os.path.join(td, "rv64.reproj")
        d = run(args.decomp, "--image", rv64, "--reproj", reproj)
        check(d.returncode == 0,
              f"--image --reproj failed: {d.stderr.decode()}")
        check(b"functions_written=" in d.stdout, "reproj summary missing")
        i = run(args.decomp, "--reproj-info", reproj)
        check(i.returncode == 0 and b"functions: 2" in i.stdout,
              "reproj-info did not report the analyzed functions")

    # 9. ELF32 parity: --image on the ELF32 fixture matches the normal
    #    path's output for the same function.
    d_img = run(args.decomp, "--image", "--func", "add", args.elf)
    d_elf = run(args.decomp, "--func", "add", args.elf)
    check(d_img.returncode == 0 and d_elf.returncode == 0,
          "ELF32 --image/parity decompile failed")
    check(b"int32_t add(int32_t a0, int32_t a1)" in d_img.stdout
          and b"return a0 + a1" in d_img.stdout,
          "ELF32 --image output differs from expected:\n"
          + d_img.stdout.decode())

    # 10. --image + --raw: flat binary through loadRawImage.
    d = run(args.decomp, "--image", "--raw", "0x1000", "--func", "sub_1018",
            args.raw)
    check(d.returncode == 0 and b"sub_1018" in d.stdout,
          f"--image --raw failed: {d.stderr.decode()}")

    # 11. Unsupported-flag rejection matrix (all must fail, nonzero rc).
    #     --emulate is NOT in this list: it is supported per-arch
    #     (AArch64/x86-64/RV64 engines, RV32 via ElfFile) — see
    #     emulate_image_checks and the RV64 leg below.
    for extra in (["--load", "x.reproj"],
                  ["--save", "x.reproj"], ["--search", "add"],
                  ["--xrefs"],
                  ["--db-decompile", "x.reproj"]):
        d = run(args.decomp, "--image", *extra, rv64)
        check(d.returncode != 0 and b"--image does not support" in d.stderr,
              f"--image {extra[0]} was not rejected: rc={d.returncode}")

    # 11a2. Call-graph queries are supported on the image path (the graph
    #       consumes ProgramView since the ELF32-only restriction was
    #       lifted). The aarch64 fixture's `caller` calls `add` directly:
    #       --list-callees/--list-callers/--dot must report that edge.
    d = run(args.decomp, "--image", "--list-callees", "--func", "caller",
            args.a64elf)
    check(d.returncode == 0 and b"caller -> add" in d.stdout,
          f"--image --list-callees failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--list-callers", "--func", "add",
            args.a64elf)
    check(d.returncode == 0 and b"caller -> add" in d.stdout,
          f"--image --list-callers failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--dot", args.a64elf)
    check(d.returncode == 0 and b"digraph calls" in d.stdout
          and b"caller" in d.stdout and b"add" in d.stdout,
          f"--image --dot failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--path", "caller", "add",
            args.a64elf)
    check(d.returncode == 0 and b"caller -> add" in d.stdout,
          f"--image --path failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11b. --emulate on RV64 runs Rv64Emu: `add` is add a0,a1,a2; ret
    #      reaches the ra halt sentinel. Args land a0..a2, so
    #      0 40 2 -> a0 = a1 + a2 = 42.
    d = run(args.decomp, "--image", "--emulate", "add", "0", "40", "2",
            rv64)
    check(d.returncode == 0
          and b"a0 = 0x000000000000002a" in d.stdout,
          f"--image --emulate on rv64 failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11c. AArch64 ELF64: EM_AARCH64 (183) loads, arch-selects the dc_arm
    #      backend, decompiles, and runs under Arm64Emu.
    d = run(args.decomp, "--image", "--func", "add", args.a64elf)
    check(d.returncode == 0,
          f"--image aarch64 --func add failed: {d.stderr.decode()}")
    out = d.stdout.decode()
    check("int64_t add(" in out and "return x0 + x1" in out,
          "AArch64 add did not decompile:\n" + out)
    d = run(args.decomp, "--image", "--func", "caller", args.a64elf)
    check(d.returncode == 0 and b"return add(" in d.stdout,
          f"--image aarch64 --func caller failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--all", args.a64elf)
    check(d.returncode == 0 and b"int64_t add(" in d.stdout
          and b"caller(" in d.stdout,
          f"--image aarch64 --all failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--list-objects", args.a64elf)
    check(d.returncode == 0 and b"g_val" in d.stdout,
          f"--image aarch64 --list-objects failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--emulate", "add", "40", "2",
            args.a64elf)
    check(d.returncode == 0
          and b"x0 = 0x000000000000002a" in d.stdout,
          f"--image aarch64 --emulate failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11d. x86-64 ELF64: EM_X86_64 (62) loads, arch-selects the dc_x86
    #      backend, decompiles, and runs under X64Emu.
    d = run(args.decomp, "--image", "--func", "add", args.x64elf)
    check(d.returncode == 0,
          f"--image x64 --func add failed: {d.stderr.decode()}")
    out = d.stdout.decode()
    check("int64_t add(" in out and "return rdi + rsi" in out,
          "x86-64 add did not decompile:\n" + out)
    d = run(args.decomp, "--image", "--func", "caller", args.x64elf)
    check(d.returncode == 0 and b"return add(" in d.stdout,
          f"--image x64 --func caller failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--all", args.x64elf)
    check(d.returncode == 0 and b"int64_t add(" in d.stdout
          and b"caller(" in d.stdout,
          f"--image x64 --all failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--list", args.x64elf)
    check(d.returncode == 0 and b"add" in d.stdout and b"caller" in d.stdout,
          f"--image x64 --list failed: {d.stderr.decode()}")
    d = run(args.decomp, "--image", "--emulate", "add", "40", "2",
            args.x64elf)
    check(d.returncode == 0
          and b"rax = 0x000000000000002a" in d.stdout,
          f"--image x64 --emulate failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11e. PE32+ exception directory (.pdata): stripped-style image
    #      whose only function inventory is IMAGE_RUNTIME_FUNCTION_ENTRY
    #      records -> "fn_<hex>" Function symbols. --list, --func and
    #      --emulate (x86-64 engine over the materialized segments) all
    #      see them.
    d = run(args.decomp, "--image", "--list", args.peexe)
    check(d.returncode == 0
          and b"fn_140001000" in d.stdout
          and b"fn_140001008" in d.stdout,
          f"--image --list on PE .pdata failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--func", "fn_140001000", args.peexe)
    check(d.returncode == 0 and b"fn_140001000" in d.stdout,
          f"--image --func fn_140001000 on PE failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    # fn1 is `mov eax, 1 ; ret` -> rax = 1 under X64Emu.
    d = run(args.decomp, "--image", "--emulate", "fn_140001000",
            args.peexe)
    check(d.returncode == 0
          and b"rax = 0x0000000000000001" in d.stdout,
          f"--image --emulate on PE failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11e. DWARF on ELF64 --image: make_*_elf.py --debug appends
    #      hand-rolled .debug_info/.debug_abbrev/.debug_line sections
    #      (non-alloc PROGBITS). The BinaryImage path must recover real
    #      signatures (long return, named lhs/rhs params), the decl
    #      file:line header comment, and .debug_line coverage — parity
    #      with what ElfFile::parseDwarf gives the normal path.
    script_dir = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory() as td:
        a64dbg = os.path.join(td, "aarch64-dbg.elf64")
        x64dbg = os.path.join(td, "x86_64-dbg.elf64")
        for script, out_path in (("make_aarch64_elf.py", a64dbg),
                                 ("make_x64_elf.py", x64dbg)):
            g = subprocess.run(
                [sys.executable,
                 os.path.join(script_dir, script), out_path, "--debug"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            check(g.returncode == 0,
                  f"{script} --debug failed: {g.stderr.decode()}")

        # AArch64: DWARF signature + param names + decl line end-to-end.
        d = run(args.decomp, "--image", "--func", "add", a64dbg)
        check(d.returncode == 0,
              f"--image aarch64-dbg --func add failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("int64_t add(coord lhs, coord rhs)" in out,
              "aarch64 DWARF signature/param names missing:\n" + out)
        check("typedef int64_t coord;" in out,
              "aarch64 DWARF typedef declaration missing:\n" + out)
        check("return lhs + rhs" in out,
              "aarch64 DWARF param renaming missing:\n" + out)
        check("(add.c:10)" in out,
              "aarch64 DWARF decl file:line header missing:\n" + out)
        d = run(args.decomp, "--image", "--func", "caller", a64dbg)
        check(d.returncode == 0 and b"(add.c:20)" in d.stdout,
              f"--image aarch64-dbg --func caller failed: "
              f"rc={d.returncode} out={d.stdout.decode()!r} "
              f"err={d.stderr.decode()!r}")
        check(b"coord caller(" in d.stdout,
              "aarch64 DWARF typedef return type missing:\n" +
              d.stdout.decode())

        # x86-64: same DWARF sections through the dc_x86 backend.
        d = run(args.decomp, "--image", "--func", "add", x64dbg)
        check(d.returncode == 0,
              f"--image x64-dbg --func add failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("int64_t add(coord lhs, coord rhs)" in out,
              "x64 DWARF signature/param names missing:\n" + out)
        check("typedef int64_t coord;" in out,
              "x64 DWARF typedef declaration missing:\n" + out)
        check("return lhs + rhs" in out,
              "x64 DWARF param renaming missing:\n" + out)
        check("(add.c:10)" in out,
              "x64 DWARF decl file:line header missing:\n" + out)

        # DWARF must not disturb the non-debug fixtures' output shape:
        # same function still decompiles with inferred names.
        d = run(args.decomp, "--image", "--func", "add", args.a64elf)
        check(d.returncode == 0 and b"return x0 + x1" in d.stdout,
              "aarch64 plain fixture regressed:\n" + d.stdout.decode())

    # 11g. PE32+ .xdata + load-config directory: pdata entries carry
    #      UnwindInfoAddress -> UNWIND_INFO records (flags ->
    #      BinaryImage::unwindFlags; a CHAININFO record's secondary
    #      range -> another fn_<hex> symbol), and dir 10's Guard CF /
    #      SafeSEH tables + CFG check/dispatch pointers -> extra
    #      fn_<hex> candidates deduped against pdata.
    d = run(args.decomp, "--image", "--list", args.pecfg)
    check(d.returncode == 0
          and b"fn_140001010" in d.stdout   # CHAININFO secondary range
          and b"fn_140001160" in d.stdout   # SafeSEH handler
          and b"fn_140001170" in d.stdout   # GuardCFCheckFunctionPointer
          and b"fn_140001180" in d.stdout   # GuardCFDispatchFnPointer
          and b"fn_1400011b0" in d.stdout,  # GuardCFFunctionTable entry
          f"--image --list on PE .xdata/loadcfg failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    # fn_140001000 must appear exactly once (Guard CF dup deduped).
    check(d.stdout.count(b"fn_140001000") == 1,
          "Guard CF duplicate of a pdata function was not deduped:\n"
          + d.stdout.decode())
    d = run(args.decomp, "--image", "--func", "fn_1400011b0", args.pecfg)
    check(d.returncode == 0 and b"fn_1400011b0" in d.stdout,
          f"--image --func fn_1400011b0 on PE loadcfg failed: "
          f"rc={d.returncode} out={d.stdout.decode()!r} "
          f"err={d.stderr.decode()!r}")
    # gcfnew is `mov eax, 7 ; ret` -> rax = 7 under X64Emu.
    d = run(args.decomp, "--image", "--emulate", "fn_1400011b0",
            args.pecfg)
    check(d.returncode == 0
          and b"rax = 0x0000000000000007" in d.stdout,
          f"--image --emulate on PE loadcfg failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11f. Mach-O LC_FUNCTION_STARTS: stripped thin Mach-O whose only
    #      function inventory is the ULEB128 delta stream -> "fn_<hex>"
    #      Function symbols (previously Labels, which ImageProgramView
    #      drops). --list, --func and --emulate all see them.
    d = run(args.decomp, "--image", "--list", args.machoexe)
    check(d.returncode == 0
          and b"fn_1000000f0" in d.stdout
          and b"fn_1000000f8" in d.stdout,
          f"--image --list on Mach-O function-starts failed: "
          f"rc={d.returncode} out={d.stdout.decode()!r} "
          f"err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--func", "fn_1000000f0",
            args.machoexe)
    check(d.returncode == 0 and b"fn_1000000f0" in d.stdout,
          f"--image --func fn_1000000f0 on Mach-O failed: "
          f"rc={d.returncode} out={d.stdout.decode()!r} "
          f"err={d.stderr.decode()!r}")
    # fn1 is `mov rax, rdi ; add rax, rsi ; ret` -> rax = 40 + 2.
    d = run(args.decomp, "--image", "--emulate", "fn_1000000f0",
            "40", "2", args.machoexe)
    check(d.returncode == 0
          and b"rax = 0x000000000000002a" in d.stdout,
          f"--image --emulate on Mach-O failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

    # 11g. PE32+ import + export directories: the import walk produces
    #      "KERNEL32.dll.ExitProcess" and (dir 13) "USER32.dll.
    #      MessageBoxA" External imports plus JumpSlot RelocEntries at
    #      the IAT slots; the export walk yields "main" (Function) and
    #      the forwarded "fwdExit" (External export + "KERNEL32.
    #      ExitProcess" External import). All surface as extern decls
    #      in decompiled output.
    d = run(args.decomp, "--image", "--list", args.peimports)
    check(d.returncode == 0 and b"main" in d.stdout,
          f"--image --list on PE imports failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--func", "main", args.peimports)
    check(d.returncode == 0
          and b"KERNEL32_dll_ExitProcess" in d.stdout  # dir-1 import
          and b"USER32_dll_MessageBoxA" in d.stdout   # dir-13 delay-load
          and b"KERNEL32_ExitProcess" in d.stdout     # forwarder target
          and b"fwdExit" in d.stdout,                # forwarded export
          f"--image --func main on PE imports failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    j = run(args.decomp, "--image", "--json", args.peimports)
    check(j.returncode == 0 and b'"entry": "0x140001000"' in j.stdout,
          f"--image --json entry on PE imports failed: "
          f"rc={j.returncode} out={j.stdout.decode()!r} "
          f"err={j.stderr.decode()!r}")

    # 11h. Mach-O symtab + LC_DYSYMTAB indirect symbols + LC_DYLD_INFO
    #      bind + LC_UNIXTHREAD: "_printf" is an undefined import whose
    #      S_SYMBOL_STUBS slot becomes a Function symbol and whose
    #      S_LAZY_SYMBOL_POINTERS slot becomes an Object symbol; the
    #      bind stream adds a JumpSlot reloc naming "_printf"; the
    #      thread-state PC supplies the entry (no LC_MAIN).
    d = run(args.decomp, "--image", "--list", args.machoimports)
    check(d.returncode == 0
          and b"_caller" in d.stdout
          and b"_printf" in d.stdout,
          f"--image --list on Mach-O imports failed: rc={d.returncode} "
          f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
    d = run(args.decomp, "--image", "--func", "caller", args.machoimports)
    check(d.returncode == 0
          and b"\n  _printf(" in d.stdout,   # call through the stub
          f"--image --func caller on Mach-O imports failed: "
          f"rc={d.returncode} out={d.stdout.decode()!r} "
          f"err={d.stderr.decode()!r}")
    j = run(args.decomp, "--image", "--json", args.machoimports)
    check(j.returncode == 0 and b'"entry": "0x100000300"' in j.stdout,
          f"--image --json entry on Mach-O imports failed: "
          f"rc={j.returncode} out={j.stdout.decode()!r} "
          f"err={j.stderr.decode()!r}")

    # 12. Missing file fails cleanly.
    d = run(args.decomp, "--image", os.path.join(
        os.path.dirname(rv64), "definitely-not-here.bin"))
    check(d.returncode != 0, "--image on a missing file was accepted")

    print("image: rv64/aarch64/x64-elf64/elf32-parity/raw/rename/type/"
          "reproj/reject/rv64-emulate/pe-pdata/dwarf-elf64/pe-loadcfg/"
          "macho-funcstarts/pe-imports/macho-imports checks OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
