#!/usr/bin/env python3
"""End-to-end check for `--image --emulate` on AArch64/x86-64 inputs.

Writes tiny flat raw blobs (hand-encoded instructions — no cross
assembler needed) and drives them through the Arm64Emu/X64Emu engines
via `riscv-decomp --image --raw ADDR --arch NAME --emulate TARGET ARGS`.
Also covers the RV32-via-ElfFile leg (--image --raw without --arch),
the RV64 engine leg, and the halt/fault/syscall error paths.
"""

import argparse
import os
import struct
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


def w32(path: str, words) -> None:
    with open(path, "wb") as f:
        for w in words:
            f.write(struct.pack("<I", w))


def wbytes(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--raw", required=True,
                        help="raw.bin RV32 fixture (--image --raw leg)")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as td:
        # AArch64 blob @0x10000: add x0, x0, x1 ; ret
        #   add (shifted register) 64-bit: sf=1 op=0 S=0 01011 shift=00
        #   Rm=1 imm6=0 Rn=0 Rd=0 -> 0x8B010000 ; ret = 0xD65F03C0
        a64 = os.path.join(td, "a64.bin")
        w32(a64, [0x8B010000, 0xD65F03C0])

        # AArch64 svc blob @0x10000: svc #0 -> engine stop class -3.
        a64svc = os.path.join(td, "a64svc.bin")
        w32(a64svc, [0xD4000001])

        # AArch64 decode-failure blob: 0xffffffff is unallocated -> fault.
        a64bad = os.path.join(td, "a64bad.bin")
        w32(a64bad, [0xFFFFFFFF])

        # x86-64 blob @0x10000: mov rax, rdi ; add rax, rsi ; ret
        x64 = os.path.join(td, "x64.bin")
        wbytes(x64, bytes([
            0x48, 0x89, 0xF8,        # mov rax, rdi
            0x48, 0x01, 0xF0,        # add rax, rsi
            0xC3,                    # ret
        ]))

        # x86-64 syscall blob: 0f 05 -> engine stop class -3.
        x64sc = os.path.join(td, "x64sc.bin")
        wbytes(x64sc, bytes([0x0F, 0x05]))

        # 1. AArch64 happy path: x0 = arg0 + arg1, halt via ret -> x30
        #    (reset primes x30 = halt sentinel).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--arch", "aarch64", "--emulate", "0x10000", "40", "2", a64)
        check(d.returncode == 0 and b"x0 = 0x000000000000002a" in d.stdout,
              f"aarch64 emulate failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

        # 2. x86-64 happy path: rax = rdi + rsi = 0x1111 + 0x2222.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--arch", "x64", "--emulate", "0x10000",
                "0x1111", "0x2222", x64)
        check(d.returncode == 0 and b"rax = 0x0000000000003333" in d.stdout,
              f"x64 emulate failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

        # 3. AArch64 svc -> system/exception stop naming the pc.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--arch", "arm64", "--emulate", "0x10000", a64svc)
        check(d.returncode != 0 and b"system/exception" in d.stderr
              and b"pc=0x10000" in d.stderr,
              f"aarch64 svc not reported cleanly: rc={d.returncode} "
              f"err={d.stderr.decode()!r}")

        # 4. x86-64 syscall -> same stop class.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--arch", "x86-64", "--emulate", "0x10000", x64sc)
        check(d.returncode != 0 and b"system/exception" in d.stderr
              and b"pc=0x10000" in d.stderr,
              f"x64 syscall not reported cleanly: rc={d.returncode} "
              f"err={d.stderr.decode()!r}")

        # 5. AArch64 undecodable word -> memory/decode fault.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--arch", "aarch64", "--emulate", "0x10000", a64bad)
        check(d.returncode != 0 and b"faulted" in d.stderr,
              f"aarch64 bad insn not faulted: rc={d.returncode} "
              f"err={d.stderr.decode()!r}")

        # 6. Unmapped entry -> fetch fault on both engines.
        for blob, arch in ((a64, "aarch64"), (x64, "x64")):
            d = run(args.decomp, "--image", "--raw", "0x10000",
                    "--arch", arch, "--emulate", "0xdeadbeef", blob)
            check(d.returncode != 0 and b"faulted" in d.stderr,
                  f"{arch} unmapped fetch not faulted: "
                  f"rc={d.returncode} err={d.stderr.decode()!r}")

        # RV64 blob @0x1000: add a0, a1, a2 ; ret
        #   add (OP, funct7=0, f3=0, rd=10, rs1=11, rs2=12) = 0x00C58533
        #   ret = jalr x0, 0(ra) = 0x00008067
        rv64 = os.path.join(td, "rv64.bin")
        w32(rv64, [0x00C58533, 0x00008067])

        # RV64 ecall blob: 0x00000073 -> engine stop class -3.
        rv64ec = os.path.join(td, "rv64ec.bin")
        w32(rv64ec, [0x00000073])

        # 6b. RV64 legs: happy path (a0 = a1 + a2 = 40 + 2 = 42) and
        #     ecall -> system/exception stop.
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--arch", "rv64", "--emulate", "0x1000", "1", "40", "2",
                rv64)
        check(d.returncode == 0
              and b"a0 = 0x000000000000002a" in d.stdout,
              f"rv64 emulate failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--arch", "rv64", "--emulate", "0x1000", rv64ec)
        check(d.returncode != 0 and b"system/exception" in d.stderr
              and b"pc=0x1000" in d.stderr,
              f"rv64 ecall not reported cleanly: rc={d.returncode} "
              f"err={d.stderr.decode()!r}")

        # 6c. RV64 --trace/--replay/--rewind: the Rv64Emu delta trace
        #     serializes through the section-5 .retrace payload.
        rv64trace = os.path.join(td, "rv64.retrace")
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--arch", "rv64", "--emulate", "0x1000", "1", "40", "2",
                rv64, "--trace", rv64trace)
        check(d.returncode == 0
              and b"trace: wrote" in d.stdout
              and b"a0 = 0x000000000000002a" in d.stdout,
              f"rv64 --trace failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
        check(os.path.isfile(rv64trace), "rv64 --trace wrote no file")
        with open(rv64trace, "rb") as f:
            check(f.read(8) == b"DCRTRACE", "rv64 .retrace bad magic")
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--arch", "rv64", "--emulate", "0x1000", "1", "40", "2",
                rv64, "--replay", rv64trace, "--rewind", "1")
        check(d.returncode == 0
              and b"rewind: 1 -> ok" in d.stdout,
              f"rv64 --replay/--rewind failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--arch", "rv64", "--emulate", "0x1000", "1", "40", "2",
                rv64, "--replay", rv64trace,
                "--rewind-to", "0x1000")
        check(d.returncode == 0
              and b"rewind-to: 0x0000000000001000 -> ok" in d.stdout,
              f"rv64 --rewind-to failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

        # 7. RV32 leg: --image --raw defaults to arch rv32 and reuses
        #    the ELF32 Emulator (raw.bin .text at 0x1000; sum_to(10)=55).
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--emulate", "0x1018", "10", args.raw)
        check(d.returncode == 0 and b"a0 = 0x00000037" in d.stdout,
              f"rv32 --image --raw emulate failed: rc={d.returncode} "
              f"out={d.stdout.decode()!r} err={d.stderr.decode()!r}")

        # 8. Bogus --arch name -> usage error.
        d = run(args.decomp, "--image", "--raw", "0x1000",
                "--arch", "mips", "--emulate", "0x1000", rv64)
        check(d.returncode == 2 and b"--arch" in d.stderr,
              f"bad --arch accepted: rc={d.returncode} "
              f"err={d.stderr.decode()!r}")

    print("emulate_image: aarch64/x64/rv64(+retrace)/rv32 emulate + "
          "stop-class checks OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
