# RISC-V Decompiler — VS Code Extension

Client over the [`riscv-decomp`](../README.md) CLI/daemon. Decompiles
binaries to pseudo-C without modifying the decompiler itself — primarily
RV32IMC/RVC ELF, plus whatever `--image` formats/arches the daemon loads
(ELF64 RV64/x86-64/AArch64, PE, Mach-O, raw).

## Architecture

All operations go through a single `Backend` (extension.js) with a pluggable
transport:

1. **`riscv-decomp --rpc` daemon (preferred).** On first use the extension
   probes `riscv-decomp --help` for a `--rpc` flag; if present it spawns one
   persistent `riscv-decomp --rpc` process per workspace and speaks
   newline-delimited JSON on stdio:

   ```
   -> {"id":1,"method":"decompile","params":{"elf":"...","func":"main"}}
   <- {"id":1,"result":"..."}            // or {"id":1,"error":{"message":"..."}}
   ```

   Requests are correlated by `id`, every request times out
   (`riscvDecomp.rpcTimeoutMs`, default 5 s), daemon exits reject pending
   requests and trigger a respawn (max 3 consecutive failures, then permanent
   CLI fallback). Methods: `inventory`, `decompile`, `disasm`, `xrefs`,
   `callers`, `callees`, `emulate`, `rename`, `setType`, `ping`, the
   read-only queries `search`, `objects`, `strings`, `fid`, `refs`,
   `path`, `dot`, `loadProject`, `saveProject`, the navigation pair
   `lookup`/`locate`, and the live
   emulation session methods `emuOpen`/`emuStep`/`emuRun`/`emuRegs`/
   `emuMemRead`/`emuMemWrite`/`emuReset`/`emuClose` (daemon-only — they
   have no CLI fallback). Text methods may
   return a string or `{"text": "..."}`; `inventory` returns
   `{"entry","functions":[...]}`.

2. **Per-invocation CLI (fallback).** If `--rpc` is absent from `--help`, the
   spawn fails, or the daemon dies repeatedly, the same methods map onto the
   classic flags: `--json`, `--func`/`--with-callees`, `--dump-disasm`,
   `--xrefs`, `--list-callers`, `--list-callees`, `--emulate`.

## Features

- **Functions tree view** — every `*.elf` in the workspace, inventoried via
  `riscv-decomp --json` (name, address, size).
- **Decompile** (`F5` / `Ctrl+F5`) — pseudo-C in a side webview panel with C
  syntax highlighting. Known function names are clickable and navigate to
  that function's decompilation; hovering one shows a cached decompile
  preview tooltip (`riscvDecomp.hoverPreview`, default on).
- **Disassemble** — `DISASM` block per function (asm highlighting); the CLI
  fallback extracts the disassembly section from `--dump-disasm` output.
- **Xrefs** — callers (`--list-callers`), callees (`--list-callees`) and data
  references (`--xrefs`) in one panel; function names are clickable.
- **Synchronized views** — Decompile/Disassembly/Xrefs are singleton panels
  per kind; `RISC-V Decomp: Refresh Open Decompiler Views` re-fetches all
  open panels for the last selected function.
- **Decompile Symbol at Cursor** — resolves the word/selection under the
  editor cursor (exact match, then unique substring) to a function.
- **Go to Definition** (`riscvDecomp.gotoDefinition`, and
  Ctrl/Cmd+click on a function name inside a decompile panel) — resolves
  the symbol through the daemon's `lookup` method to `{name, addr, size}`
  plus DWARF/project `file`/`line` when available: opens the source
  location when present, otherwise decompiles the target function. On
  the CLI transport `lookup`/`locate` are resolved client-side from
  `--json` inventory output (no source locations).
- **Rename Symbol at Cursor** — same symbol resolution, then prompts for
  the new name only and applies the standard rename override (workspace
  state + daemon `rename` + optional `.reproj` push).
- **Decompile with Callees** — `--with-callees` expansion.
- **Rename / Type Override** — workspace overrides passed as `--rename` /
  `--type` on every invocation, persisted per-workspace. If
  `riscvDecomp.dbFile` points to a `.reproj` database, edits are also pushed
  via `--db-rename` / `--db-type` (best-effort; failures are logged, never
  block the override). The rpc daemon `rename`/`setType` methods are tried
  first when available; `riscvDecomp.dbFile` is forwarded as `params.dbFile`
  so the daemon persists the edit into the database itself, and the
  separate CLI db push is skipped when the daemon reports success.
- **Emulate** — `--emulate FUNC a0 a1 ...`; results accumulate (newest
  first, last 20 runs) in a dedicated Emulate panel.
- **Emulate Live Session** (`riscvDecomp.emulateLive`) — opens a live
  `emu*` session on the `--rpc` daemon (`emuOpen`, arch auto-detected:
  rv32 / aarch64 / x86-64) at a picked function or the image entry, then
  shows a control panel: Step N / Run (maxSteps), Reset, Close, a live
  register dump driven by `emuRegs` (per-arch register names come from
  the daemon), and a memory read/write box (`emuMemRead`/`emuMemWrite`).
  Daemon-only — the CLI fallback has no `emu*` methods, so the command
  reports an error when the daemon is unavailable.
- **Show Call Hierarchy** (`riscvDecomp.callHierarchy`) — transitive
  callers + callees of the picked function in one panel, via the
  `callers`/`callees` rpc methods with `transitive: true` (works on the
  CLI fallback too via `--transitive`).
- **Copy Pseudo-C** — copies the most recent decompilation to the clipboard.
- **Status bar** — a transport indicator shows whether calls go through the
  `--rpc` daemon or the CLI fallback (click opens the output log), a function
  counter shows the total discovered functions across all ELFs (click
  refreshes), and when
  `riscvDecomp.dbFile` is set a collab item shows the `.reops` op-log summary
  (`re-collab info`: op/live/conflicted counts, warning icon on conflicts).
- **Show Collaboration Op-Log Info** (`riscvDecomp.collabInfo`) — prints the
  full `re-collab info` report for the configured `.reproj` to the output
  channel. `re-collab` is located via `riscvDecomp.collabExecutable` or next
  to the resolved `riscv-decomp` binary.
- **Show Collaboration Ops** (`riscvDecomp.collabOps`) — renders the
  `.reops` JSON-lines sidecar (same `<db>.reops` path convention as
  `SyncEngine::sidecarPathFor`) as a table: seq, kind, address, payload,
  author, and live/conflicted state (conflicted ops are struck through).
  The panel re-renders in place whenever the collab status refreshes, so
  edits and syncs stay visible without stealing focus.
- **Export / Import / Sync Collaboration Ops** (`riscvDecomp.collabExport`,
  `collabImport`, `collabSync`) — thin wrappers over `re-collab export`,
  `import` and `sync` (re-server push/pull with LWW conflict resolution).
  Export offers a save dialog plus an optional `--since N` catch-up seq;
  sync prompts for host/port. All refresh the status-bar op counts.

## Commands

All commands live under the **RISC-V Decomp** category. Tree items expose
Decompile / Decompile+Callees / Disassemble / Xrefs / Rename / Set Type /
Emulate / Emulate Live Session / Show Call Hierarchy / Decompile-at-item
in the context menu; the editor context menu has
Decompile Symbol at Cursor, Go to Definition, Rename Symbol at Cursor,
Disassemble and Xrefs.

## Setup

1. Build the decompiler (`.\build.ps1` or the `build-msvc` Ninja build), or put
   `riscv-decomp` on `PATH`.
2. Open this folder (`vscode/`) as a workspace — or any workspace containing
   `.elf` files.
3. If auto-detection fails, set `riscvDecomp.executable` in settings to the
   absolute path of `riscv-decomp.exe`.

## Self-test (no VS Code, no real daemon)

```
cd vscode
node selftest.js
```

`selftest.js` runs `extension.js` under plain Node (the `vscode` module is
optional at load time) and exercises `DaemonClient`/`Backend` against
`mock_rpc.js`, which emulates both `--rpc` (JSON-lines) and the CLI flags.
Covers: spawn, request/response correlation, 5 s-class timeouts, RPC errors,
daemon death → respawn → CLI fallback, and the pure CLI path.

## Manual test steps

1. `node --check extension.js && node selftest.js` — all tests pass.
2. In VS Code: open a workspace with an `.elf`, run
   `RISC-V Decomp: Refresh Functions`. Check the Output channel
   "RISC-V Decomp" for `rpc daemon started` (when `--rpc` exists) or
   `no --rpc flag; using CLI fallback`.
3. `F5`/`Ctrl+F5` or the tree context menu → Decompile; click a highlighted
   function name inside the panel to navigate.
4. Disassemble / Xrefs from the same context menu; `Refresh Open Decompiler
   Views` re-syncs open panels.
5. Put the cursor on a function name in any editor and run
   `Decompile Symbol at Cursor`.
6. Rename / Set Type on a tree item; verify the next decompile reflects the
   override. With `riscvDecomp.dbFile` set to a `.reproj`, check
   `sqlite3 db '.tables'`/re-decompile to confirm the edit landed.

## Notes

- Overrides are stored in VS Code workspace state (not the `.dcproj` project
  format); use `--save`/`--load` on the CLI for portable project files.
- `.elf` files inside `node_modules`/`.git` are ignored.
- DAP debug integration is not yet wired; the decompiler exposes
  `--emulate`/`--replay`/`--rewind` for function-level execution and a
  `--gdb PORT` Remote Serial Protocol stub (RV32, AArch64, x86-64) for
  external debugger clients — neither is surfaced as a VS Code debug
  session yet.
