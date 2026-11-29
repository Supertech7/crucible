# re-server

Standalone collaboration sync daemon for `.reproj` project files
(Phase 7). It hosts one project database and serves the op-log sync
protocol implemented by `dc::CollabServer`
(`include/dc/collab_server.hpp`, `src/collab_server.cpp`) to any number
of TCP clients.

## Run

```
re-server PROJECT.reproj [--host H] [--port P] [--author ID]
        [--max-clients N] [--save-ms N]
        [--tls --tls-cert FILE.pfx [--tls-cert-password PW]]
```

| flag | default | meaning |
| --- | --- | --- |
| `--host` | `127.0.0.1` | bind address (IPv4 dotted-quad only; `0.0.0.0` = all interfaces) |
| `--port` | `0` | TCP port; `0` picks an ephemeral port, printed on the `re-server listening on HOST:PORT` line |
| `--author` | `re-server` | server identity recorded in op logs / welcome frames |
| `--max-clients` | `32` | simultaneous client cap |
| `--save-ms` | `500` | `.reops` sidecar save poll interval (also saved once on shutdown) |
| `--tls` | off | serve TLS via Windows Schannel (`tls.cpp`) instead of plaintext TCP; requires `--tls-cert` |
| `--tls-cert` | — | PKCS#12 (`.pfx`) bundle with the server certificate **and** its private key |
| `--tls-cert-password` | none | password for the PFX |

Stop with Ctrl+C / SIGINT / SIGTERM.

## Protocol & wire compatibility

Line-delimited JSON, one object per `\n`-terminated line (max 1 MiB per
line). Client frames: `hello` (author + since watermark), `pull`,
`push`, `ops`, `ping`. Server replies: `welcome` (with `opsSince(since)`
delta), `ops` (pull response + broadcasts to other clients), `ack`,
`pong`, `error`.

`re-server` is wire-compatible with:

- `re-collab serve` / `re-collab sync` (`apps/re-collab`) — the CLI
  client used by `tests/check_collab.py` and `tests/check_re_server.py`.
- `dc::CollabClient` in libdc — the same class a future re-gui sync
  panel will use.

Ops are merged through `SyncEngine::merge/submit`, so conflict
resolution is the same deterministic LWW used by `.reops` file sync —
no divergent semantics between transports.

## Persistence

- Project data: the hosted `PROJECT.reproj` SQLite db (client-pushed
  ops are applied to it).
- Op log: `PROJECT.reops` JSON-lines sidecar. The daemon loads it at
  startup (pre-server history is served to new clients) and rewrites it
  whenever the merged log grows, plus once on shutdown. Restarting the
  daemon on the same `.reproj` preserves the full log.

## TLS

`--tls` enables TLS on the public listener using **Windows Schannel**
(`apps/re-server/tls.cpp`) — zero new dependencies (no OpenSSL/mbedTLS;
`secur32`+`crypt32` are OS libraries). The public `--host`/`--port`
socket terminates TLS and pipes plaintext to an inner `CollabServer`
bound to `127.0.0.1` on an ephemeral port, so the op-log protocol
inside TLS is byte-identical to plaintext mode.

- **Cert**: `--tls-cert FILE.pfx` must be a PKCS#12 bundle containing
  cert + private key. Generate a self-signed dev cert with openssl:
  ```
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem \
      -out cert.pem -days 365 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      -addext "extendedKeyUsage=serverAuth"
  openssl pkcs12 -export -out server.pfx -inkey key.pem -in cert.pem \
      -passout pass:
  ```
- **Clients**: `re-collab sync --tls` runs a loopback Schannel relay so
  the plaintext-only `dc::CollabClient` can reach the TLS port.
  Server-cert validation uses the Windows trusted-root store by
  default; `--tls-insecure` skips validation (still fully encrypted —
  for self-signed dev certs only).
- **Limitations**: Windows-only (other platforms fail loudly, never
  downgrade); TLS 1.2/1.3 via Schannel; no client-cert auth; plaintext
  remains the default.

Without `--tls`, the transport is **plaintext TCP**: the default bind
is loopback-only and a non-loopback bind prints a loud `WARNING: ...
PLAINTEXT TCP` banner. For remote plaintext use, keep `re-server` on
`127.0.0.1` behind a TLS-terminating proxy or SSH tunnel.

## Not in this slice

- Conflict-resolution UI (ops carry `conflicted` flags; surfacing them
  in re-gui is a separate item).
- Private-Lumina-style function-metadata lookup server.
- Authentication / multi-project hosting (one `.reproj` per process).
