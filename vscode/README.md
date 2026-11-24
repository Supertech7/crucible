# RISC-V Decompiler — VS Code Extension

Thin client over the [`riscv-decomp`](../README.md) CLI. Decompiles RV32IMC/RVC
ELF binaries to pseudo-C without modifying the decompiler itself.

## Features

- **Functions tree view** — every `*.elf` in the workspace, inventoried via
  `riscv-decomp --json` (name, address, size).
- **Decompile** — pseudo-C in a side webview panel with C syntax highlighting.
  Works on tree items (context menu) or via quick-pick from the command palette.
- **Decompile with Callees** — `--with-callees` expansion.
- **Rename / Type Override** — `--rename OLD=NEW` and `--type FUNC=SIG`
  overrides, persisted per-workspace and applied to every later invocation.
- **Emulate** — `--emulate FUNC a0 a1 ...` with results in a notification.
- **Copy Pseudo-C** — copies the most recent decompilation to the clipboard.

## Setup

1. Build the decompiler (`.\build.ps1` or the `build-msvc` Ninja build), or put
   `riscv-decomp` on `PATH`.
2. Open this folder (`vscode/`) as a workspace — or any workspace containing
   `.elf` files.
3. If auto-detection fails, set `riscvDecomp.executable` in settings to the
   absolute path of `riscv-decomp.exe`.

## Commands

All commands live under the **RISC-V Decomp** category and on the Functions
tree item context menu. `RISC-V Decomp: Refresh Functions` rescans the
workspace for `.elf` files and re-inventories them.

## Notes

- The extension shells out to the CLI per operation — no in-process linking,
  so it always reflects the current binary.
- Overrides are stored in VS Code workspace state (not the `.dcproj` project
  format); use `--save`/`--load` on the CLI for portable project files.
- `.elf` files inside `node_modules`/`.git` are ignored.
