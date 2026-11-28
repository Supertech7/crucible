#!/usr/bin/env python3
"""End-to-end --gdb --image CLI checks for the 64-bit GDB stubs.

Sibling of check_gdb.py (which covers the RV32 ELF32 path). Here the
stub is fed the synthesized ELF64 fixtures via `--image` — arch
detection comes from e_machine (EM_AARCH64 / EM_X86_64), and the
GdbEmu adapters (src/gdbemu_adapters.cpp) supply the register layouts:

  AArch64 — org.gnu.gdb.aarch64, 34 regs: x0..x30, sp, pc, pstate
            (268-byte g blob -> 536 hex chars; pc = reg 32 -> "p20",
            pstate = reg 33 -> "p21").
  x86-64  — amd64 gdb layout, 56 regs: rax rbx rcx rdx rsi rdi rbp
            rsp r8..r15, rip, eflags, cs..gs, st0..7 + fctrl block,
            xmm0..15, mxcsr (532-byte g blob -> 1064 hex chars;
            rip = reg 16 -> "p10", eflags = reg 17 -> "p11").
  RV64    — org.gnu.gdb.riscv.cpu LP64 set, 33 regs: zero ra sp gp tp
            t0 t1 t2 s0 s1 a0..a7 s2..s11 t3..t6 pc, all 64-bit
            (264-byte g blob -> 528 hex chars; pc = reg 32 -> "p20",
            a0 = reg 10 -> "pA").

All fixtures enter at `caller` (a tail `b add` / `jmp add` / `jal x0`),
so the breakpoint leg decodes the entry instruction's branch target and
sets Z0 there — the first pc reached after the resume-pc step-over.
"""

import argparse
import re
import socket
import struct
import subprocess
import sys


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def frame(payload: bytes) -> bytes:
    return b"$" + payload + b"#%02x" % (sum(payload) & 0xFF)


def read_packet(sock, timeout=10.0):
    """Read one $...#cs reply, skipping ACK/NAK/noise bytes."""
    sock.settimeout(timeout)
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("EOF waiting for packet start")
        if chunk == b"$":
            break
    body = b""
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("EOF inside packet")
        if chunk == b"#":
            cks = sock.recv(2)
            if len(cks) != 2:
                raise RuntimeError("EOF inside checksum")
            break
        body += chunk
    return body


def reg_hex(pkt_reply: bytes) -> int:
    """Decode a p<pkt> reply (LE target bytes) to an int."""
    return int.from_bytes(bytes.fromhex(pkt_reply.decode()), "little")


# ---- per-arch fixtures ----------------------------------------------------
# Each leg: launch args, g-blob hex length, pc register packet, the
# registers exercised by p/P round-trips, entry-insn branch decoding,
# and the memory-read size covering the entry instruction.


def a64_branch_target(entry: int, insn_hex: str) -> int:
    """Decode an A64 `b imm26` (opcode 0x14) target; else entry+4."""
    insn = int.from_bytes(bytes.fromhex(insn_hex), "little")
    if (insn & 0xFC000000) != 0x14000000:
        return entry + 4
    imm = insn & 0x3FFFFFF
    if imm & (1 << 25):
        imm -= 1 << 26
    return entry + (imm << 2)


def x64_branch_target(entry: int, insn_hex: str) -> int:
    """Decode an x86-64 `jmp rel32` (0xE9) target; else entry+1."""
    raw = bytes.fromhex(insn_hex)
    if len(raw) < 5 or raw[0] != 0xE9:
        return entry + 1
    rel = struct.unpack("<i", raw[1:5])[0]
    return entry + 5 + rel


def rv64_branch_target(entry: int, insn_hex: str) -> int:
    """Decode an RV64 `jal` (opcode 0x6f) target; else entry+4."""
    raw = bytes.fromhex(insn_hex)
    if len(raw) < 4:
        return entry + 4
    w = int.from_bytes(raw[:4], "little")
    if (w & 0x7F) != 0x6F:
        return entry + 4
    # JAL imm[20|10:1|11|19:12] = inst[31|30:21|20|19:12], <<1.
    imm = (((w >> 31) & 1) << 20) | (((w >> 12) & 0xFF) << 12) | \
          (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3FF) << 1)
    if imm & (1 << 20):
        imm -= 1 << 21
    return entry + imm


ARCHES = {
    "aarch64": {
        # x0 (idx 0), pstate (idx 33); pc = idx 32 -> "p20".
        "blob_hex": 536,
        "pc_pkt": "p20",
        "pc_write_pkt": "P20",
        "mem_len": 4,
        "branch": a64_branch_target,
        # `add` @ target is a single 4-byte insn; the bp lands on `ret`.
        "lead_len": 4,
        # (read_pkt, write_pkt, width_bytes, test value)
        "regs": [
            ("p0", "P0", 8, 0x1122334455667788),   # x0
            ("p21", "P21", 4, 0xF0000000),         # pstate NZCV
        ],
    },
    "x64": {
        # rax (idx 0), eflags (idx 17); rip = idx 16 -> "p10".
        "blob_hex": 1064,
        "pc_pkt": "p10",
        "pc_write_pkt": "P10",
        "mem_len": 6,
        "branch": x64_branch_target,
        # `mov rax, rdi` @ target is 3 bytes; the bp lands on
        # `add rax, rsi`.
        "lead_len": 3,
        "regs": [
            ("p0", "P0", 8, 0x1122334455667788),   # rax
            ("p11", "P11", 4, 0x00000041),         # eflags CF|ZF
        ],
    },
    "rv64": {
        # a0 (idx 10 -> "pA"), s0/fp (idx 8 -> "p8"); pc = idx 32 -> "p20".
        "blob_hex": 528,
        "pc_pkt": "p20",
        "pc_write_pkt": "P20",
        "mem_len": 4,
        "branch": rv64_branch_target,
        # `add a0, a1, a2` @ target is a single 4-byte insn; the bp
        # lands on `ret`.
        "lead_len": 4,
        "marker": "riscv",
        "regs": [
            ("pA", "PA", 8, 0x1122334455667788),   # a0
            ("p8", "P8", 8, 0x8877665544332211),   # s0/fp
        ],
    },
}


def run_leg(decomp: str, elf: str, name: str, cfg) -> None:
    """One live --gdb --image session for a single ELF64 fixture."""
    proc = subprocess.Popen(
        [decomp, "--gdb", "0", "--image", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        line = proc.stderr.readline().decode("utf-8", "replace").strip()
        m = re.fullmatch(r"gdb: listening on 127\.0\.0\.1:(\d+)", line)
        if not m:
            fail("[%s] unexpected first stderr line: %r" % (name, line))
        port = int(m.group(1))

        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        try:
            def xchg(payload: bytes) -> bytes:
                sock.sendall(frame(payload))
                return read_packet(sock)

            # Handshake: bare '?' -> T05 stop reply.
            sock.sendall(b"?")
            reply = read_packet(sock)
            if not reply.startswith(b"T05"):
                fail("[%s] expected T05 stop reply, got %r" % (name, reply))

            # Entry pc — capture BEFORE any stepping: vCont;s below
            # executes the entry branch, after which pc is the target.
            reply = xchg(cfg["pc_pkt"].encode())
            entry_pc = reg_hex(reply)

            # exec-file annex must report the input ELF path.
            reply = xchg(b"qXfer:exec-file:read:exec-file:0,fff")
            want = elf.encode("utf-8")
            if not (reply.startswith(b"l") and reply[1:] == want):
                fail("[%s] expected exec-file annex %r, got %r"
                     % (name, want, reply))

            # Threads annex: single thread id="1".
            reply = xchg(b"qXfer:threads:read::0,fff")
            if reply != b'l<threads><thread id="1"/></threads>':
                fail("[%s] expected threads annex, got %r" % (name, reply))

            # qOffsets: emulator maps at link-time addresses.
            reply = xchg(b"qOffsets")
            if reply != b"Text=0;Data=0;Bss=0":
                fail("[%s] expected zero qOffsets, got %r" % (name, reply))

            # vCont capability + ASLR no-op + single-step stop.
            reply = xchg(b"vCont?")
            if reply != b"vCont;c;C;s;S;t;r":
                fail("[%s] expected vCont list, got %r" % (name, reply))
            reply = xchg(b"QDisableRandomization")
            if reply != b"OK":
                fail("[%s] expected OK to QDisableRandomization, got %r"
                     % (name, reply))
            reply = xchg(b"vCont;s")
            if not reply.startswith(b"T05"):
                fail("[%s] expected vCont step stop, got %r" % (name, reply))
            # The step executed the entry branch; pc should now sit at
            # its target (cross-checked against the decode below).
            reply = xchg(cfg["pc_pkt"].encode())
            stepped_pc = reg_hex(reply)

            # Memory-map annex.
            reply = xchg(b"qXfer:memory-map:read:memory-map:0,fff")
            if not (reply.startswith(b"l<?xml") and
                    b"<memory-map>" in reply and
                    b'type="ram"' in reply and b"start=\"0x" in reply):
                fail("[%s] expected memory-map annex, got %r"
                     % (name, reply))

            # qRcmd monitor passthrough is RV32-only: 'freg 0' must
            # return the hex-encoded "RV32-only" error on 64-bit stubs.
            reply = xchg(b"qRcmd," + b"667265672030")
            try:
                mon = bytes.fromhex(reply.decode())
            except ValueError:
                mon = b""
            if b"RV32-only" not in mon:
                fail("[%s] expected RV32-only monitor error, got %r"
                     % (name, reply))

            # Target description XML names the arch + a known reg.
            reply = xchg(b"qXfer:features:read::0,fff")
            if not (reply[:1] in (b"l", b"m") and len(reply) > 1):
                fail("[%s] expected features annex, got %r" % (name, reply))
            # qXfer payloads are raw text (only `}`-escaped), not hex.
            xml = reply[1:].decode("utf-8", "replace") \
                if reply[:1] in (b"l", b"m") else ""
            # The reply may be chunked ('m' continuation); a single
            # chunk at offset 0 suffices for the arch marker.
            marker = cfg.get("marker") or \
                ("aarch64" if name == "aarch64" else "i386")
            if marker not in xml:
                fail("[%s] expected %r in target XML, got %r"
                     % (name, marker, reply[:120]))

            # g: whole-register blob — arch-sized.
            reply = xchg(b"g")
            if len(reply) != cfg["blob_hex"]:
                fail("[%s] expected g blob %d hex chars, got %d"
                     % (name, cfg["blob_hex"], len(reply)))

            # p/P round-trips on arch-appropriate registers.
            for rd_pkt, wr_pkt, width, val in cfg["regs"]:
                le = val.to_bytes(width, "little").hex().encode()
                reply = xchg(wr_pkt.encode() + b"=" + le)
                if reply != b"OK":
                    fail("[%s] expected OK to %s=%s, got %r"
                         % (name, wr_pkt, le.decode(), reply))
                reply = xchg(rd_pkt.encode())
                if reply != le:
                    fail("[%s] expected %s readback %s, got %r"
                         % (name, rd_pkt, le.decode(), reply))
                # Restore zero so later checks see a clean regfile.
                reply = xchg(wr_pkt.encode() + b"=" +
                             (b"00" * width))
                if reply != b"OK":
                    fail("[%s] expected OK clearing %s, got %r"
                         % (name, wr_pkt, reply))

            # Read the entry instruction bytes at the captured entry pc.
            mem_len = cfg["mem_len"]
            reply = xchg(b"m%x,%d" % (entry_pc, mem_len))
            if len(reply) != mem_len * 2:
                fail("[%s] expected %d-byte insn read, got %r"
                     % (name, mem_len, reply))
            target_pc = cfg["branch"](entry_pc, reply.decode())
            # The vCont;s step must have landed exactly on the decoded
            # branch target — proves both the insn fetch and the
            # emulator's branch execution.
            if stepped_pc != target_pc:
                fail("[%s] step landed at %#x, expected branch target "
                     "%#x" % (name, stepped_pc, target_pc))
            # The bp goes one instruction PAST the stepped pc: a bp at
            # the resume pc itself is always stepped over once (gdb's
            # step-over-breakpoint behavior), so it must sit at a pc
            # reached after >=1 more step.
            bp_addr = target_pc + cfg["lead_len"]

            # Z0 one insn past the stepped pc, continue -> breakpoint
            # stop at that pc.
            reply = xchg(b"Z0%x,1" % bp_addr)
            if reply != b"OK":
                fail("[%s] expected OK to Z0, got %r" % (name, reply))
            reply = xchg(b"c")
            if not reply.startswith(b"T05"):
                fail("[%s] expected breakpoint stop, got %r"
                     % (name, reply))
            reply = xchg(cfg["pc_pkt"].encode())
            if reg_hex(reply) != bp_addr:
                fail("[%s] expected stop pc %#x, got %r"
                     % (name, bp_addr, reply))
            reply = xchg(b"z0%x,1" % bp_addr)
            if reply != b"OK":
                fail("[%s] expected OK to z0, got %r" % (name, reply))
            reply = xchg(b"c")
            if reply != b"W00" and not reply.startswith(b"T05"):
                fail("[%s] expected W00/syscall stop after bp removal, "
                     "got %r" % (name, reply))

            # A argv packet + auxv annex, sent AFTER the target exited:
            # on x86-64 applyArgv moves rsp to the argv block (SysV
            # _start convention), which would clobber the fixture's
            # [rsp]=haltPc return address if sent earlier — the
            # post-exit position still exercises the packet handler and
            # the annex without perturbing the run above.
            reply = xchg(b"A4,0,70726f67")  # argv[0] = "prog"
            if reply != b"OK":
                fail("[%s] expected OK to 'A', got %r" % (name, reply))
            reply = xchg(b"qXfer:auxv:read::0,fff")
            if not (reply[:1] in (b"l", b"m") and len(reply) > 1):
                fail("[%s] expected auxv annex payload, got %r"
                     % (name, reply))

            # Framed 'k' -> OK, clean exit.
            reply = xchg(b"k")
            if reply != b"OK":
                fail("[%s] expected OK to 'k', got %r" % (name, reply))
        finally:
            sock.close()

        rc = proc.wait(timeout=15)
        if rc != 0:
            err = proc.stderr.read().decode("utf-8", "replace")
            fail("[%s] gdb session exit code %d (stderr=%r)"
                 % (name, rc, err))
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    print("check_gdb_image[%s]: all checks passed" % name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--a64elf", required=True)
    ap.add_argument("--x64elf", required=True)
    ap.add_argument("--rv64elf", required=True)
    ns = ap.parse_args()

    run_leg(ns.decomp, ns.a64elf, "aarch64", ARCHES["aarch64"])
    run_leg(ns.decomp, ns.x64elf, "x64", ARCHES["x64"])
    run_leg(ns.decomp, ns.rv64elf, "rv64", ARCHES["rv64"])
    print("check_gdb_image: all checks passed")


if __name__ == "__main__":
    main()
