#!/usr/bin/env python3
"""Regression check: malformed symbol bytes must not invalidate JSON frames.

The fixture patch reproduces the process-fuzz artifact shape where the ELF
symbol `loopcont` became `loopcon\\xf4`. Binary formats do not promise UTF-8
symbol strings, but RPC/MCP stdout is a JSON transport: every frame must be
strictly decodable UTF-8 and parseable JSON. The serializers preserve valid
UTF-8 and replace malformed byte sequences with U+FFFD.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def fail(msg):
    print("check_json_utf8: FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def decode_frames(data, label):
    frames = []
    for lineno, raw in enumerate(data.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            fail(f"{label} frame {lineno} is not valid UTF-8: {exc}")
        try:
            frames.append(json.loads(text))
        except json.JSONDecodeError as exc:
            fail(f"{label} frame {lineno} is not valid JSON: {exc}")
    return frames


def json_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from json_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from json_strings(item)


def run_checked(cmd, payload, label):
    try:
        proc = subprocess.run(
            cmd,
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        fail(f"{label} process timed out")
    if proc.returncode != 0:
        fail(
            f"{label} exited with {proc.returncode}: "
            + proc.stderr.decode("utf-8", "replace")[:1000]
        )
    return decode_frames(proc.stdout, label)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    seed = Path(args.elf).read_bytes()
    needle = b"loopcont\0"
    pos = seed.find(needle)
    if pos < 0 or seed.find(needle, pos + 1) >= 0:
        fail("fixture does not contain exactly one loopcont symbol string")
    mutant = bytearray(seed)
    mutant[pos + len(b"loopcont") - 1] = 0xF4

    with tempfile.TemporaryDirectory(prefix="dc-json-utf8-") as td:
        elf = Path(td) / "invalid-symbol.elf"
        elf.write_bytes(mutant)

        rpc_payload = (
            b'{"id":1,"method":"inventory","params":{}}\n'
            b'{"id":2,"method":"search","params":{"pattern":"re:.*"}}\n'
        )
        rpc_frames = run_checked(
            [args.decomp, "--rpc", str(elf)], rpc_payload, "rpc"
        )
        if [frame.get("id") for frame in rpc_frames] != [1, 2]:
            fail(f"rpc response ids unexpected: {rpc_frames!r}")
        rpc_text = "\n".join(
            s for frame in rpc_frames for s in json_strings(frame)
        )
        if "\ufffd" not in rpc_text:
            fail("rpc output did not expose malformed symbol bytes as U+FFFD")

        mcp_messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "check_json_utf8", "version": "0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "list_functions", "arguments": {}},
            },
        ]
        mcp_payload = (
            "\n".join(json.dumps(msg, separators=(",", ":")) for msg in mcp_messages)
            + "\n"
        ).encode("utf-8")
        mcp_frames = run_checked(
            [args.decomp, "--mcp", str(elf)], mcp_payload, "mcp"
        )
        if [frame.get("id") for frame in mcp_frames] != [1, 2]:
            fail(f"mcp response ids unexpected: {mcp_frames!r}")
        mcp_text = "\n".join(
            s for frame in mcp_frames for s in json_strings(frame)
        )
        if "\ufffd" not in mcp_text:
            fail("mcp output did not expose malformed symbol bytes as U+FFFD")

    print("json utf8: rpc/mcp frames valid; malformed symbol replaced")


if __name__ == "__main__":
    main()
