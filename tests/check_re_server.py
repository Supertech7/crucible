#!/usr/bin/env python3
"""End-to-end check for the re-server daemon (apps/re-server).

Drives the standalone binary against re-collab clients:

  1. `re-server PROJECT.reproj` starts, loads the project's .reops
     sidecar, and prints a machine-readable "listening on HOST:PORT"
     line.
  2. Two analysts (alice/bob .reproj files) submit ops locally with
     `re-collab edit`, then `re-collab sync` pushes them through
     re-server; both converge to the same live op set (deterministic
     LWW conflict resolution on a shared conflict key).
  3. Restart persistence: after the daemon is killed and restarted on
     the same .reproj, the op log survives via the .reops sidecar and
     a fresh client still catches up.
  4. A non-loopback bind prints the plaintext-TCP warning.
  5. TLS (--tls; Schannel on Windows, OpenSSL elsewhere): flag/cert
     validation, a real TLS handshake + op-log sync via
     `re-collab sync --tls`, rejection of a plaintext client, and an
     independent Python-ssl client check. Skipped with a printed
     reason when openssl is unavailable for in-test cert generation.

Requires --re-server and --re-collab.
"""

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def run(*args):
    return subprocess.run(
        list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True)


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def must(*args) -> str:
    d = run(*args)
    check(d.returncode == 0,
          f"{' '.join(args)} failed ({d.returncode}):\n"
          f"{d.stdout}\n{d.stderr}")
    return d.stdout


def read_ops(path: str):
    ops = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                ops.append(json.loads(line))
    return ops


def live_ops(path: str):
    """Live (non-conflicted) ops as canonical JSON, sorted."""
    return sorted(
        json.dumps({k: v for k, v in op.items()
                    if k not in ("seq", "ts", "lamport")},
                   sort_keys=True)
        for op in read_ops(path) if not op.get("conflicted"))


def wait_line(proc, pattern: str, timeout_s: float = 10.0) -> str:
    """Reads stdout char-by-char until `pattern` matches a line."""
    deadline = time.time() + timeout_s
    line = ""
    while time.time() < deadline:
        ch = proc.stdout.read(1)
        if not ch:
            break
        line += ch
        if "\n" in line:
            if re.search(pattern, line):
                return line
            line = ""
    check(False, f"re-server did not print '{pattern}'; got: {line!r}")
    return ""


def start_server(re_server: str, db: str, *extra) -> subprocess.Popen:
    proc = subprocess.Popen(
        [re_server, db, "--host", "127.0.0.1", "--port", "0",
         "--save-ms", "100", *extra],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = wait_line(proc, r"listening on 127\.0\.0\.1:\d+")
    port = re.search(r"listening on 127\.0\.0\.1:(\d+)", line).group(1)
    return proc, port


def stop_server(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--re-server", required=True)
    parser.add_argument("--re-collab", required=True)
    parser.add_argument("--stress", type=int, default=0, metavar="N",
                        help="after the functional checks, run N "
                             "edit+sync stress iterations against a "
                             "fresh server (TLS when openssl is "
                             "available, plaintext otherwise)")
    parser.add_argument("--stress-timeout", type=float, default=30.0,
                        metavar="S", help="per-sync timeout in seconds "
                                          "for --stress (default 30)")
    args = parser.parse_args()
    srv, rc = args.re_server, args.re_collab

    with tempfile.TemporaryDirectory() as td:
        srv_db = os.path.join(td, "project.reproj")
        a_db = os.path.join(td, "alice.reproj")
        b_db = os.path.join(td, "bob.reproj")

        # -- 1. Seed the hosted project with one op (creates the .reops
        #       sidecar the daemon will load at startup).
        must(rc, "edit", srv_db, "--kind", "comment", "--addr", "0x1000",
             "--text", "server seed", "--author", "server")

        # -- 2. Start re-server; two analysts edit their own projects.
        proc, port = start_server(srv, srv_db)
        try:
            must(rc, "edit", a_db, "--kind", "comment", "--addr", "0x2000",
                 "--text", "alice note", "--author", "alice")
            must(rc, "edit", a_db, "--kind", "comment", "--addr", "0x3000",
                 "--text", "conflict alice", "--author", "alice")
            must(rc, "edit", b_db, "--kind", "comment", "--addr", "0x3000",
                 "--text", "conflict bob", "--author", "bob")
            must(rc, "edit", b_db, "--kind", "rename", "--addr", "0x4000",
                 "--name", "bob_fn", "--author", "bob")

            out_a = must(rc, "sync", a_db, "--host", "127.0.0.1",
                         "--port", port, "--author", "alice")
            check("pushed 2 local op(s)" in out_a,
                  f"alice sync push report missing:\n{out_a}")
            out_b = must(rc, "sync", b_db, "--host", "127.0.0.1",
                         "--port", port, "--author", "bob")
            check("pushed 2 local op(s)" in out_b,
                  f"bob sync push report missing:\n{out_b}")

            # The hosted project should now hold the seed + 4 client ops.
            # The daemon mirrors its log to the .reops sidecar on a poll
            # tick, so poll `info` briefly for the save to land.
            info_s = ""
            for _ in range(60):  # ~6s at 100ms
                info_s = must(rc, "info", srv_db)
                if "ops:        5" in info_s:
                    break
                time.sleep(0.1)
            check("ops:        5" in info_s,
                  f"server log != 5 ops after sync:\n{info_s}")

            # -- 3. Deterministic convergence: alice and bob exported
            #       live-op sets must be identical (same LWW winner on
            #       the 0x3000 comment conflict key).
            ea, eb = os.path.join(td, "a.reops"), os.path.join(td, "b.reops")
            # Clients only know what they pulled at sync time; sync again
            # so each catches the other's ops broadcast/pushed earlier.
            must(rc, "sync", a_db, "--host", "127.0.0.1", "--port", port,
                 "--author", "alice")
            must(rc, "sync", b_db, "--host", "127.0.0.1", "--port", port,
                 "--author", "bob")
            must(rc, "export", a_db, ea)
            must(rc, "export", b_db, eb)
            la, lb = live_ops(ea), live_ops(eb)
            check(la == lb,
                  "live op sets diverged after re-server sync:\n"
                  f"alice-only: {sorted(set(la) - set(lb))}\n"
                  f"bob-only:   {sorted(set(lb) - set(la))}")
            live_conf = [op for op in read_ops(ea)
                         if op.get("kind") == "comment"
                         and op.get("addr") == "0x3000"
                         and not op.get("conflicted")]
            check(len(live_conf) == 1,
                  f"expected 1 live comment @0x3000, got {live_conf}")

            # -- 4. Sidecar persistence while running: give the daemon a
            #       beat to mirror the log, then verify the .reops file
            #       on disk (restart persistence below relies on it).
            time.sleep(0.8)
        finally:
            stop_server(proc)

        sidecar = srv_db[:-len(".reproj")] + ".reops" \
            if srv_db.endswith(".reproj") else srv_db + ".reops"
        check(os.path.exists(sidecar),
              f"server .reops sidecar missing: {sidecar}")
        check(len(read_ops(sidecar)) == 5,
              f"sidecar does not hold 5 ops: {read_ops(sidecar)}")

        # -- 5. Restart persistence: a fresh daemon on the same .reproj
        #       must serve the recorded log to a new client.
        c_db = os.path.join(td, "carol.reproj")
        proc2, port2 = start_server(srv, srv_db)
        try:
            out_c = must(rc, "sync", c_db, "--host", "127.0.0.1",
                         "--port", port2, "--author", "carol")
            check("synced" in out_c, f"carol sync failed:\n{out_c}")
            info_c = must(rc, "info", c_db)
            check("ops:        5" in info_c,
                  f"carol log != 5 ops after restart:\n{info_c}")
        finally:
            stop_server(proc2)

        # -- 6. Non-loopback bind warns about plaintext TCP. The warning
        #       is printed to stderr before the socket binds. Poll the
        #       stderr file for the warning instead of a fixed sleep —
        #       process startup under -j8 load can exceed 0.5s.
        warn_err_path = os.path.join(td, "warn.err")
        with open(warn_err_path, "w") as warn_err_f:
            warn_proc = subprocess.Popen(
                [srv, srv_db, "--host", "0.0.0.0", "--port", "0"],
                stdout=subprocess.DEVNULL, stderr=warn_err_f)
            err = ""
            deadline = time.time() + 10.0
            while time.time() < deadline:
                try:
                    with open(warn_err_path, "r") as ef:
                        err = ef.read()
                except OSError:
                    pass
                if "PLAINTEXT" in err or "plaintext" in err.lower():
                    break
                if warn_proc.poll() is not None:
                    break
                time.sleep(0.05)
            stop_server(warn_proc)
        check("PLAINTEXT" in err or "plaintext" in err.lower(),
              f"non-loopback bind printed no TLS warning:\n{err}")

        # -- 7. TLS flag validation (no cert needed).
        bad = run(srv, srv_db, "--tls")
        check(bad.returncode != 0 and "--tls-cert" in bad.stderr,
              f"--tls without --tls-cert did not fail loudly:\n"
              f"{bad.stdout}\n{bad.stderr}")
        bad = run(srv, srv_db, "--tls-cert", "x.pfx")
        check(bad.returncode != 0 and "require --tls" in bad.stderr,
              f"--tls-cert without --tls did not fail loudly:\n"
              f"{bad.stdout}\n{bad.stderr}")
        bad = run(srv, srv_db, "--tls", "--tls-cert",
                  os.path.join(td, "missing.pfx"))
        check(bad.returncode != 0,
              f"--tls with missing PFX did not fail:\n"
              f"{bad.stdout}\n{bad.stderr}")

        # -- 8. TLS end-to-end (needs openssl to mint a self-signed PFX).
        #       The TLS backend is Schannel on Windows and OpenSSL on
        #       other platforms when the build found it (tls.cpp fails
        #       loudly otherwise). Probe the binary first: a build with
        #       no TLS backend reports "no TLS backend" from
        #       TlsServer::load — skip the handshake checks there rather
        #       than fail, since flag validation above still ran.
        openssl = shutil.which("openssl")
        probe = run(srv, srv_db, "--tls", "--tls-cert",
                    os.path.join(td, "missing.pfx"))
        no_backend = (probe.returncode != 0 and
                      "no TLS backend" in probe.stderr)
        if not openssl or no_backend:
            print("note: TLS handshake checks skipped "
                  f"({'openssl' if openssl else 'openssl CLI'}, "
                  f"{'no TLS backend in build' if no_backend else ''})"
                  " — flag validation above still ran")
        else:
            cert = os.path.join(td, "cert.pem")
            key = os.path.join(td, "key.pem")
            pfx = os.path.join(td, "server.pfx")
            r = run(openssl, "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-keyout", key, "-out", cert,
                    "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-addext", "extendedKeyUsage=serverAuth")
            check(r.returncode == 0,
                  f"openssl req failed:\n{r.stdout}\n{r.stderr}")
            r = run(openssl, "pkcs12", "-export", "-out", pfx,
                    "-inkey", key, "-in", cert, "-passout", "pass:")
            check(r.returncode == 0,
                  f"openssl pkcs12 failed:\n{r.stdout}\n{r.stderr}")

            tls_db = os.path.join(td, "tls_project.reproj")
            must(rc, "edit", tls_db, "--kind", "comment",
                 "--addr", "0x6000", "--text", "tls seed",
                 "--author", "server")
            proc3, port3 = start_server(
                srv, tls_db, "--tls", "--tls-cert", pfx)
            try:
                # 8a. Independent check: a raw Python TLS client speaks
                #     the collab protocol (proves real TLS on the wire,
                #     not just our own client agreeing with itself).
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection(
                        ("127.0.0.1", int(port3)), timeout=10) as raw:
                    with ctx.wrap_socket(raw,
                                         server_hostname="localhost") \
                            as tls_sock:
                        tls_sock.sendall(
                            b'{"op":"hello","author":"pytest",'
                            b'"since":0}\n')
                        welcome = tls_sock.recv(65536)
                check(b'"op":"welcome"' in welcome,
                      f"TLS hello got no welcome frame: {welcome!r}")

                # 8b. Plaintext client must NOT work against the TLS
                #     listener (fails loudly, no downgrade).
                plain_db = os.path.join(td, "plain_client.reproj")
                d = run(rc, "sync", plain_db, "--host", "127.0.0.1",
                        "--port", port3, "--author", "mallory")
                check(d.returncode != 0,
                      "plaintext sync unexpectedly succeeded against "
                      "TLS server")

                # 8c. re-collab sync --tls --tls-insecure: full op-log
                #     sync through the TLS client relay (Schannel or
                #     OpenSSL, whichever the build selected).
                d_db = os.path.join(td, "dave.reproj")
                must(rc, "edit", d_db, "--kind", "comment",
                     "--addr", "0x7000", "--text", "dave over tls",
                     "--author", "dave")
                out_d = must(rc, "sync", d_db, "--host", "127.0.0.1",
                             "--port", port3, "--author", "dave",
                             "--tls", "--tls-insecure")
                check("synced" in out_d,
                      f"TLS sync failed:\n{out_d}")
                info_d = must(rc, "info", d_db)
                check("ops:        2" in info_d,
                      f"TLS client log != 2 ops:\n{info_d}")
            finally:
                stop_server(proc3)

        # -- 9. Optional stress phase: N sequential edit+sync rounds
        #       against a fresh server — TLS when openssl can mint a
        #       cert (same as section 8), plaintext otherwise. Each sync
        #       gets --stress-timeout seconds; timeouts/errors fail.
        if args.stress > 0:
            s_srv_db = os.path.join(td, "stress.reproj")
            s_cli_db = os.path.join(td, "stress_client.reproj")
            must(rc, "edit", s_srv_db, "--kind", "comment",
                 "--addr", "0x1000", "--text", "stress seed",
                 "--author", "server")
            must(rc, "edit", s_cli_db, "--kind", "comment",
                 "--addr", "0x2000", "--text", "stress init",
                 "--author", "dave")

            stress_tls = False
            s_cert = None
            openssl = shutil.which("openssl")
            if openssl:
                cert = os.path.join(td, "stress_cert.pem")
                key = os.path.join(td, "stress_key.pem")
                r = run(openssl, "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-keyout", key, "-out", cert,
                        "-days", "1", "-subj", "/CN=localhost",
                        "-addext",
                        "subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-addext", "extendedKeyUsage=serverAuth")
                if r.returncode == 0:
                    # PKCS#12 bundle works on every TLS backend
                    # (Schannel on Windows, OpenSSL elsewhere).
                    pfx = os.path.join(td, "stress.pfx")
                    r2 = run(openssl, "pkcs12", "-export", "-out", pfx,
                             "-inkey", key, "-in", cert,
                             "-passout", "pass:")
                    if r2.returncode == 0:
                        s_cert = pfx
                        stress_tls = True
            srv_extra = (["--tls", "--tls-cert", s_cert]
                         if stress_tls else [])
            proc4, port4 = start_server(srv, s_srv_db, *srv_extra)
            try:
                sync_fail = 0
                for i in range(args.stress):
                    must(rc, "edit", s_cli_db, "--kind", "comment",
                         "--addr", hex(0x2000 + i),
                         "--text", f"iter{i}", "--author", "dave")
                    cmd = [rc, "sync", s_cli_db, "--host", "127.0.0.1",
                           "--port", port4, "--author", "dave"]
                    if stress_tls:
                        cmd += ["--tls", "--tls-insecure"]
                    try:
                        d = subprocess.run(
                            cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            timeout=args.stress_timeout)
                        ok = (d.returncode == 0 and
                              "synced" in d.stdout)
                    except subprocess.TimeoutExpired:
                        ok = False
                    if not ok:
                        sync_fail += 1
                        sys.stderr.write(
                            f"stress iter {i + 1}: sync failed\n")
                check(sync_fail == 0,
                      f"stress: {sync_fail}/{args.stress} syncs failed")
                print(f"stress: {args.stress}/{args.stress} syncs clean "
                      f"({'tls' if stress_tls else 'plaintext'})")
            finally:
                stop_server(proc4)

    print("re-server cli: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
