#!/usr/bin/env python3
"""End-to-end --gdb CLI checks for riscv-decomp.

Covers:
  * argument validation: missing/invalid --gdb port exits 2 before any
    ELF load;
  * a live session: `riscv-decomp --gdb 0 --func main <elf>` prints
    "gdb: listening on 127.0.0.1:PORT" on stderr, accepts one TCP
    client, answers a bare '?' with a T05 stop reply, answers a framed
    'k' with OK, exits 0 when the client detaches, and serves the input
    ELF path over qXfer:exec-file:read.
"""

import argparse
import re
import socket
import subprocess
import sys
import time


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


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


def frame(payload: bytes) -> bytes:
    return b"$" + payload + b"#%02x" % (sum(payload) & 0xFF)


def read_packet(sock, timeout=10.0):
    """Read one $...#cs reply, skipping ACK/NAK/noise bytes."""
    sock.settimeout(timeout)
    # skip ACK/NAK/noise until '$'
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("EOF waiting for packet start")
        if chunk == b"$":
            break
    # collect until '#' + 2 hex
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    ns = ap.parse_args()

    # --- argument validation (no ELF needed; fails before loading) ---
    expect_error(ns.decomp, ["--gdb"], "requires a port")
    expect_error(ns.decomp, ["--gdb", "abc", ns.elf],
                 "requires a port")
    expect_error(ns.decomp, ["--gdb", "99999", ns.elf],
                 "requires a port")
    expect_error(ns.decomp, ["--gdb", "0", "--mcp"],
                 "cannot be combined with --mcp")

    # --- live session on an ephemeral port ---
    proc = subprocess.Popen(
        [ns.decomp, "--gdb", "0", "--func", "main", ns.elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # First stderr line must announce the bound port.
        line = proc.stderr.readline().decode("utf-8", "replace").strip()
        m = re.fullmatch(r"gdb: listening on 127\.0\.0\.1:(\d+)", line)
        if not m:
            fail("unexpected first stderr line: %r" % line)
        port = int(m.group(1))
        if not (0 < port <= 65535):
            fail("bad ephemeral port %d" % port)

        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        try:
            # Bare '?' escape -> stop reply.
            sock.sendall(b"?")
            reply = read_packet(sock)
            if not reply.startswith(b"T05"):
                fail("expected T05 stop reply, got %r" % reply)

            # qXfer:exec-file:read must report the input ELF path
            # (wired via serve()'s third arg in runGdbCli). One chunk
            # suffices: 'l' + payload on the last/only chunk.
            sock.sendall(frame(b"qXfer:exec-file:read:exec-file:0,fff"))
            reply = read_packet(sock)
            want = ns.elf.encode("utf-8")
            if not (reply.startswith(b"l") and reply[1:] == want):
                fail("expected exec-file annex to return %r, got %r"
                     % (want, reply))

            # qXfer:threads:read uses an EMPTY object name per spec.
            sock.sendall(frame(b"qXfer:threads:read::0,fff"))
            reply = read_packet(sock)
            if reply != b'l<threads><thread id="1"/></threads>':
                fail("expected threads annex reply, got %r" % reply)

            # qOffsets reports relocation deltas; the emulator maps the
            # ELF at link-time addresses, so all offsets are zero.
            sock.sendall(frame(b"qOffsets"))
            reply = read_packet(sock)
            if reply != b"Text=0;Data=0;Bss=0":
                fail("expected zero qOffsets, got %r" % reply)

            # vCont capability query + ASLR-disable no-op.
            sock.sendall(frame(b"vCont?"))
            reply = read_packet(sock)
            if reply != b"vCont;c;C;s;S;t;r":
                fail("expected vCont action list, got %r" % reply)
            sock.sendall(frame(b"QDisableRandomization"))
            reply = read_packet(sock)
            if reply != b"OK":
                fail("expected OK to QDisableRandomization, got %r" % reply)

            # vCont single-step still yields an ordinary stop reply.
            sock.sendall(frame(b"vCont;s"))
            reply = read_packet(sock)
            if not reply.startswith(b"T05"):
                fail("expected vCont step stop reply, got %r" % reply)

            # An `A` argv packet lays out argc/argv/envp/auxv on the
            # stack; qXfer:auxv:read then serves the raw auxv pairs
            # ('l' + binary payload, possibly '}'-escaped).
            sock.sendall(frame(b"A4,0,70726f67"))  # argv[0] = "prog"
            reply = read_packet(sock)
            if reply != b"OK":
                fail("expected OK to 'A' packet, got %r" % reply)
            sock.sendall(frame(b"qXfer:auxv:read::0,fff"))
            reply = read_packet(sock)
            if not (reply[:1] in (b"l", b"m") and len(reply) > 1):
                fail("expected auxv annex payload, got %r" % reply)

            # qXfer:memory-map:read reports the emulator regions.
            sock.sendall(frame(b"qXfer:memory-map:read:memory-map:0,fff"))
            reply = read_packet(sock)
            if not (reply.startswith(b"l<?xml") and
                    b"<memory-map>" in reply and
                    b'type="ram"' in reply and b"start=\"0x" in reply):
                fail("expected memory-map annex reply, got %r" % reply)

            # qRcmd monitor passthrough: 'freg 0' -> 16 hex zeros.
            sock.sendall(frame(b"qRcmd," + b"667265672030"))
            reply = read_packet(sock)
            if reply != b"30" * 16 + b"0a":
                fail("expected freg reply, got %r" % reply)

            # Z0 software breakpoint one instruction past the entry pc:
            # a bp AT the resume pc is always stepped over once (gdb's
            # step-over-breakpoint behavior), so the bp must sit at a
            # pc reached after >=1 step. RV32C insns have low halfword
            # bits [1:0] == 0b11 (2 bytes); everything else is 4 bytes.
            sock.sendall(frame(b"p20"))
            reply = read_packet(sock)
            if len(reply) != 8:
                fail("expected pc read reply, got %r" % reply)
            # 'p' returns the register's bytes in target (LE) order —
            # decode the hex as a little-endian byte string.
            entry_pc = int.from_bytes(bytes.fromhex(reply.decode()),
                                      "little")
            sock.sendall(frame(b"m%x,2" % entry_pc))
            reply = read_packet(sock)
            if len(reply) != 4:
                fail("expected insn halfword read, got %r" % reply)
            # 'm' returns bytes in address order; decode the halfword
            # little-endian so bits [1:0] are the insn's low bits.
            # RV32: bits[1:0]==0b11 means a 32-bit insn (4 bytes);
            # 00/01/10 are RVC compressed insns (2 bytes).
            hw = int.from_bytes(bytes.fromhex(reply.decode()), "little")
            next_pc = entry_pc + (4 if (hw & 3) == 3 else 2)
            sock.sendall(frame(b"Z0%x,1" % next_pc))
            reply = read_packet(sock)
            if reply != b"OK":
                fail("expected OK to Z0, got %r" % reply)
            sock.sendall(frame(b"c"))
            reply = read_packet(sock)
            if not reply.startswith(b"T05"):
                fail("expected breakpoint stop reply, got %r" % reply)
            # The stop pc should be the breakpoint address.
            sock.sendall(frame(b"p20"))
            reply = read_packet(sock)
            stop_pc = int.from_bytes(bytes.fromhex(reply.decode()),
                                     "little") \
                if len(reply) == 8 else -1
            if stop_pc != next_pc:
                fail("expected stop at bp pc %#x, got %r"
                     % (next_pc, reply))
            sock.sendall(frame(b"z0%x,1" % next_pc))
            reply = read_packet(sock)
            if reply != b"OK":
                fail("expected OK to z0, got %r" % reply)
            sock.sendall(frame(b"c"))
            reply = read_packet(sock)
            if reply != b"W00" and not reply.startswith(b"T05"):
                fail("expected W00/syscall stop after bp removal, got %r"
                     % reply)

            # Framed 'k' -> OK, then serve() exits and the process ends.
            sock.sendall(frame(b"k"))
            reply = read_packet(sock)
            if reply != b"OK":
                fail("expected OK to 'k', got %r" % reply)
        finally:
            sock.close()

        rc = proc.wait(timeout=15)
        if rc != 0:
            err = proc.stderr.read().decode("utf-8", "replace")
            fail("gdb session exit code %d (stderr=%r)" % (rc, err))
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    print("check_gdb: all checks passed")


if __name__ == "__main__":
    main()
