# re-gui — Qt 6 desktop shell (Phase 4 scaffold)

Native Qt 6 Widgets front-end for the decompiler engine (`libdc`). Per
`Features/BUILD_PLAN.md` §Phase 4 this is the primary interactive UI; it
consumes the engine in-process through `dc::ProgramView` /
`dc::buildFunction` / `dc::emitFunction` — it never shells out to the CLI.

## Status of this scaffold

| Piece | State |
|---|---|
| `WorkspaceController` | Real — loads ELF (`dc::ElfFile::load`) with `dc::BinaryImage::load` + `dc::ImageProgramView` fallback (ELF64/PE/Mach-O/firmware/raw), lists functions/strings, linear-decodes a function through `IArchBackend`, and decompiles one function through the same pass pipeline the CLI uses (`buildFunction` → `resolveIndirectCallTargets` → `prepareCalls` → `simplifyFunction` → `foldConstDataLoads` → `recoverFrame` → `emitFunction`). |
| Decompile view | Real rendering of `dc::EmitDocument::text` with a hand-rolled `QSyntaxHighlighter` (`CHeaderHighlighter`). No token-span reuse yet. |
| Linear disassembly view | Real but minimal: address/bytes/mnemonic table for the selected function via `IArchBackend::decode`/`formatDecoded`. No virtualized viewport, no xrefs/comments. |
| Function list dock | Real data (symbols + discovered functions), click → decompile + disasm. |
| Strings dock | Real data (`ProgramView::strings()`), read-only table. |
| Menus/layout | File→Open/Exit, dockable panels, geometry persistence via QSettings. No undo, no renaming, no CFG/hex/XREF views, no worker-thread cancellation (decompile is synchronous on the GUI thread — fine for small functions, must move to a worker before Phase-4 exit gate). |

## Building

Qt 6 is **not vendored**. Install Qt 6.5+ (6.8 LTS recommended) with the
Widgets module for your toolchain (e.g. `C:\Qt\6.8.3\msvc2022_64`), then:

```sh
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DDC_GUI=ON
ninja -C build-msvc re-gui
build-msvc/re-gui.exe path/to/binary.elf
```

Without `-DDC_GUI=ON` (the default) or without Qt installed, the top-level
build is completely unaffected — the subdirectory is skipped and `ctest`
results are unchanged. The GUI target adds **no ctest entries** yet; the
planned `QTest` smoke suite (open/navigate/rename/retype per the Phase-4
exit gate) lands with the first real view work.

## Architecture notes for follow-up agents

- `WorkspaceController` is the pub/sub seam described in BUILD_PLAN:
  views query it and later subscribe to its signals
  (`imageLoaded`/`imageLoadFailed` today; `CursorChanged`,
  `FunctionDecompiled`, etc. to be added). Keep engine calls on it, not in
  widgets.
- `EmitDocument` already carries `spans`/`sources` token annotations —
  `CHeaderHighlighter` re-lexes instead of consuming them; upgrading to
  span-driven highlighting is a clean later improvement.
- Decompilation is synchronous. The exit gate (<2 s open on 20 MB,
  <100 ms re-render) requires the planned background worker pool with
  cancellation tokens — do not parallelize by spawning threads inside
  views; route through the controller.
