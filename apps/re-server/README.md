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
```

| flag | default | meaning |
| --- | --- | --- |
| `--host` | `127.0.0.1` | bind address (IPv4 dotted-quad only; `0.0.0.0` = all interfaces) |
| `--port` | `0` | TCP port; `0` picks an ephemeral port, printed on the `re-server listening on HOST:PORT` line |
| `--author` | `re-server` | server identity recorded in op logs / welcome frames |
| `--max-clients` | `32` | simultaneous client cap |
| `--save-ms` | `500` | `.reops` sidecar save poll interval (also saved once on shutdown) |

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

## TLS status — deferred

The transport is **plaintext TCP**. libdc has no TLS/SSL infrastructure
(no OpenSSL/schannel/mbedTLS anywhere in the tree), so this slice does
not add a TLS dependency. Until TLS lands:

- The default bind is loopback-only.
- Binding a non-loopback address prints a loud `WARNING: ... PLAINTEXT
  TCP` banner to stderr.
- For remote use, terminate TLS in a fronting proxy (e.g. stunnel,
  nginx stream, or an SSH tunnel) and keep `re-server` on
  `127.0.0.1`.

Follow-up: add `CollabServerOptions::tlsCert/tlsKey` (or a schannel
backend on Windows) wrapping the per-client socket before the reader
thread starts; the protocol layer is transport-agnostic line I/O.

## Not in this slice

- Conflict-resolution UI (ops carry `conflicted` flags; surfacing them
  in re-gui is a separate item).
- Private-Lumina-style function-metadata lookup server.
- Authentication / multi-project hosting (one `.reproj` per process).
