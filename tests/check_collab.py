#!/usr/bin/env python3
"""End-to-end check for the re-collab CLI (apps/re-collab).

Verifies the collaboration op-log front-end against two .reproj project
databases:

  1. `edit` submits rename/type/comment ops into a db AND its .reops
     sidecar.
  2. `export` writes the recorded log as a .reops delta; `import` merges
     it into a second db (LWW conflict resolution included).
  3. Two analysts editing the SAME conflict key converge to one live op
     on both sides after a full mesh of exports/imports.
  4. `serve` + `sync` exercise the re-server TCP transport: a client
     catches up from the server and pushes its local ops.

When --decomp/--elf are also given (the collab_daemon_cli test), a
final section drives the riscv-decomp side of the story: an --rpc
daemon rename/setType and --db-* CLI edits against .reproj databases
must land in the .reops sidecar (re-collab info/export/import).

No ELF fixture is needed for sections 1-7: comment/rename/make-data ops
apply cleanly to freshly created (empty) .reproj databases.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile


def run(re_collab: str, *args: str):
    return subprocess.run(
        [re_collab, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def must(re_collab: str, *args: str) -> str:
    d = run(re_collab, *args)
    check(d.returncode == 0,
          f"re-collab {' '.join(args)} failed ({d.returncode}):\n"
          f"{d.stdout}\n{d.stderr}")
    return d.stdout


def read_ops(path: str):
    """Parse a .reops JSON-lines file into a list of op dicts."""
    ops = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                ops.append(json.loads(line))
    return ops


def live_key(op: dict):
    """Conflict-relevant identity: kind + addr/target (approximation of
    conflictKeyOf — sufficient for comparing convergence in this test)."""
    return (op.get("kind"), op.get("addr"), op.get("target", ""))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--re-collab", required=True)
    parser.add_argument("--decomp", default=None,
                        help="riscv-decomp binary (enables daemon/CLI "
                             "op-log checks)")
    parser.add_argument("--elf", default=None,
                        help="fixture ELF for the --rpc daemon checks")
    args = parser.parse_args()
    rc = args.re_collab

    with tempfile.TemporaryDirectory() as td:
        a_db = os.path.join(td, "alice.reproj")
        b_db = os.path.join(td, "bob.reproj")
        shared = os.path.join(td, "shared.reops")

        # -- 1. Alice records ops on her project -------------------------
        must(rc, "edit", a_db, "--kind", "comment", "--addr", "0x1000",
             "--text", "entry point", "--author", "alice")
        must(rc, "edit", a_db, "--kind", "rename", "--addr", "0x1000",
             "--name", "entry", "--author", "alice")
        must(rc, "edit", a_db, "--kind", "make-data", "--addr", "0x2000",
             "--len", "16", "--author", "alice")
        must(rc, "edit", a_db, "--kind", "comment", "--addr", "0x1000",
             "--text", "alice v2", "--author", "alice")
        # Bob does the same on his own project, plus a CONFLICTING comment
        # on the same (addr, kind) key and a non-conflicting one elsewhere.
        must(rc, "edit", b_db, "--kind", "comment", "--addr", "0x1000",
             "--text", "bob says hi", "--author", "bob")
        must(rc, "edit", b_db, "--kind", "rename", "--addr", "0x2000",
             "--name", "data_blob", "--author", "bob")

        # -- 2. info reports the recorded logs ---------------------------
        info_a = must(rc, "info", a_db)
        check("ops:        4" in info_a, f"alice log != 4 ops:\n{info_a}")
        info_b = must(rc, "info", b_db)
        check("ops:        2" in info_b, f"bob log != 2 ops:\n{info_b}")

        # -- 3. export / import -------------------------------------------
        out_a = must(rc, "export", a_db, shared)
        check("exported 4 op(s)" in out_a, f"bad export output: {out_a}")
        ops_a = read_ops(shared)
        check(len(ops_a) == 4, f"shared.reops has {len(ops_a)} ops")

        imp = must(rc, "import", b_db, shared)
        check("imported 4 op(s)" in imp, f"bad import output: {imp}")
        # Bob's 2 + Alice's 4 = 6 recorded ops (no dedup overlap).
        info_b2 = must(rc, "info", b_db)
        check("ops:        6" in info_b2,
              f"bob log != 6 ops after import:\n{info_b2}")

        # Bob exports his merged log back; Alice imports it.
        shared2 = os.path.join(td, "shared2.reops")
        must(rc, "export", b_db, shared2)
        ops_b = read_ops(shared2)
        check(len(ops_b) == 6, f"bob export has {len(ops_b)} ops")
        must(rc, "import", a_db, shared2)
        info_a2 = must(rc, "info", a_db)
        check("ops:        6" in info_a2,
              f"alice log != 6 ops after re-import:\n{info_a2}")

        # -- 4. Convergence: identical live-op sets on both sides ---------
        # Re-export both logs and compare the LIVE (non-conflicted) ops.
        ea, eb = os.path.join(td, "a.reops"), os.path.join(td, "b.reops")
        must(rc, "export", a_db, ea)
        must(rc, "export", b_db, eb)

        def live_ops(path):
            return sorted(
                (json.dumps({k: v for k, v in op.items()
                             if k not in ("seq", "ts", "lamport")},
                            sort_keys=True)
                 for op in read_ops(path) if not op.get("conflicted")),
            )

        la, lb = live_ops(ea), live_ops(eb)
        check(la == lb,
              "live op sets diverged after mesh:\n"
              f"alice-only: {sorted(set(la) - set(lb))}\n"
              f"bob-only:   {sorted(set(lb) - set(la))}")

        # The conflicting comment key (0x1000, comment kind=eol) must have
        # exactly ONE live op across both logs, and it must be Alice's —
        # her second comment op has the higher lamport (submitted later).
        live_comments = [
            op for op in read_ops(ea)
            if op.get("kind") == "comment" and op.get("addr") == "0x1000"
            and not op.get("conflicted")]
        check(len(live_comments) == 1,
              f"expected 1 live comment @0x1000, got {live_comments}")
        check(live_comments[0].get("str") == "alice v2",
              f"LWW winner is not alice v2: {live_comments[0]}")

        # -- 5. serve + sync over TCP -------------------------------------
        srv_db = os.path.join(td, "server.reproj")
        cli_db = os.path.join(td, "client.reproj")
        # Seed the server project with one op.
        must(rc, "edit", srv_db, "--kind", "comment", "--addr", "0x3000",
             "--text", "from server", "--author", "server")
        # Seed the client project with one local op.
        must(rc, "edit", cli_db, "--kind", "comment", "--addr", "0x4000",
             "--text", "from client", "--author", "client")

        proc = subprocess.Popen(
            [rc, "serve", srv_db, "--host", "127.0.0.1", "--port", "0"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # Wait for the "listening on HOST:PORT" line.
            line = ""
            deadline = 100  # 100 * 50ms = 5s
            for _ in range(deadline):
                ch = proc.stdout.read(1)
                if not ch:
                    break
                line += ch
                if "\n" in line:
                    break
            m = re.search(r"listening on 127\.0\.0\.1:(\d+)", line)
            check(m is not None,
                  f"server did not report a port; got: {line!r}")
            port = m.group(1)

            sync_out = must(rc, "sync", cli_db, "--host", "127.0.0.1",
                            "--port", port, "--author", "client")
            check("pushed 1 local op(s)" in sync_out,
                  f"sync push report missing:\n{sync_out}")
            check("synced" in sync_out, f"sync summary missing:\n{sync_out}")
            # The server mirrors its op log to the .reops sidecar on a
            # ~200ms tick; give it one beat before we kill the process
            # (terminate() on Windows cannot run the shutdown save).
            import time
            time.sleep(0.6)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        # Client caught up: its log now holds its own op + the server's.
        info_c = must(rc, "info", cli_db)
        check("ops:        2" in info_c,
              f"client log != 2 ops after sync:\n{info_c}")

        # And the server db reflects the client's pushed op.
        info_s = must(rc, "info", srv_db)
        check("ops:        2" in info_s,
              f"server log != 2 ops after sync:\n{info_s}")

        # -- 6. --since delta export --------------------------------------
        mseq = re.search(r"maxSeq:\s+(\d+)", info_b2)
        check(mseq is not None, f"maxSeq missing:\n{info_b2}")
        delta = os.path.join(td, "delta.reops")
        out_d = must(rc, "export", b_db, delta, "--since", mseq.group(1))
        check("exported 0 op(s)" in out_d,
              f"--since maxSeq should export 0 ops: {out_d}")
        check(read_ops(delta) == [], "--since maxSeq wrote ops")
        # And a real delta: every exported op must have seq > since, and
        # the delta must be a subset of the full log's opIds. (Seqs are
        # per-engine and can have gaps after merges — compare by opId.)
        must(rc, "export", b_db, delta, "--since", "4")
        dops = read_ops(delta)
        check(dops, "--since 4 exported nothing")
        check(all(int(op["seq"]) > 4 for op in dops),
              f"delta contains seq <= 4: {dops}")
        full_ids = {op["opId"] for op in read_ops(eb)}
        check(all(op["opId"] in full_ids for op in dops),
              "delta contains ops not in the full log")

        # -- 7. error paths ------------------------------------------------
        bad = run(rc, "edit", os.path.join(td, "x.reproj"),
                  "--kind", "bogus", "--addr", "0x1")
        check(bad.returncode != 0, "bogus --kind accepted")
        bad = run(rc, "edit", os.path.join(td, "x.reproj"),
                  "--kind", "comment", "--text", "no addr")
        check(bad.returncode != 0, "missing --addr accepted")
        bad = run(rc, "import", b_db, os.path.join(td, "nonexistent.reops"))
        check(bad.returncode != 0, "missing .reops file accepted")

    # -- 8. daemon/CLI db edits land in the .reops op-log ----------------
    # --rpc rename/setType and --db-* edits bypass ReprojDb's op-log
    # unless mirrored; verify they show up for re-collab info/export/
    # import. Requires --decomp (+ --elf for the daemon's symbol lookups).
    if args.decomp:
        with tempfile.TemporaryDirectory() as td:
            elf = args.elf

            # --rpc daemon: rename + setType persisted via params.dbFile.
            rpc_db = os.path.join(td, "daemon.reproj")
            if elf:
                b = subprocess.run(
                    [args.decomp, elf, "--reproj", rpc_db],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True)
                check(b.returncode == 0,
                      "--reproj fixture build failed: " + b.stderr)

                proc = subprocess.Popen(
                    [args.decomp, "--rpc"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True)

                def rpc(i, method, params):
                    proc.stdin.write(json.dumps(
                        {"id": i, "method": method, "params": params})
                        + "\n")
                    proc.stdin.flush()
                    line = proc.stdout.readline()
                    check(line, "daemon closed stdout")
                    return json.loads(line)

                try:
                    r = rpc(1, "rename", {"elf": elf, "old": "max",
                                          "new": "rpcmax",
                                          "dbFile": rpc_db})
                    check("error" not in r and r.get("result", {})
                          .get("db") is True,
                          f"rpc rename failed: {r}")
                    r = rpc(2, "setType", {"elf": elf, "func": "tail",
                                           "sig": "int32_t(int32_t)",
                                           "dbFile": rpc_db})
                    check("error" not in r and r.get("result", {})
                          .get("db") is True,
                          f"rpc setType failed: {r}")
                finally:
                    proc.stdin.close()
                    proc.wait(timeout=30)

                info_d = must(rc, "info", rpc_db)
                check("ops:        2" in info_d,
                      f"daemon db log != 2 ops:\n{info_d}")

                # export/import carry the daemon-recorded ops.
                d_ops_path = os.path.join(td, "daemon.reops")
                must(rc, "export", rpc_db, d_ops_path)
                kinds = {op.get("kind") for op in read_ops(d_ops_path)}
                check({"renameFunction", "setType"} <= kinds,
                      f"daemon ops missing from export: {kinds}")

                peer_db = os.path.join(td, "peer.reproj")
                b = subprocess.run(
                    [args.decomp, elf, "--reproj", peer_db],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True)
                check(b.returncode == 0,
                      "--reproj peer build failed: " + b.stderr)
                imp = must(rc, "import", peer_db, d_ops_path)
                check("imported 2 op(s)" in imp,
                      f"daemon delta not imported: {imp}")
                info_p = must(rc, "info", peer_db)
                check("ops:        2" in info_p,
                      f"peer log != 2 ops after import:\n{info_p}")

            # CLI --db-* edits (no daemon): seed a db, then rename +
            # comment in one batched invocation.
            cli_db = os.path.join(td, "cli.reproj")
            must(rc, "edit", cli_db, "--kind", "comment", "--addr",
                 "0x1000", "--text", "seed", "--author", "cli")
            b = subprocess.run(
                [args.decomp, "--db-rename", cli_db, "0x1000",
                 "cli_renamed", "--db-comment", cli_db, "0x1000",
                 "cli note"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            check(b.returncode == 0,
                  f"--db-* edits failed ({b.returncode}):\n"
                  f"{b.stdout}\n{b.stderr}")
            info_c = must(rc, "info", cli_db)
            check("ops:        3" in info_c,
                  f"cli db log != 3 ops:\n{info_c}")
            c_ops_path = os.path.join(td, "cli.reops")
            must(rc, "export", cli_db, c_ops_path)
            cops = read_ops(c_ops_path)
            cli_ops = [op for op in cops
                       if op.get("author") == "riscv-decomp"]
            check(len(cli_ops) == 2,
                  f"expected 2 riscv-decomp ops, got {cli_ops}")
            check({op.get("kind") for op in cli_ops} ==
                  {"renameFunction", "comment"},
                  f"unexpected cli op kinds: {cli_ops}")

    print("collab cli: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
