# re-gui — Qt 6 desktop shell

Native Qt 6 Widgets front-end for the decompiler engine (`libdc`). Per
`Features/BUILD_PLAN.md` §Phase 4 this is the primary interactive UI; it
consumes the engine in-process through `dc::ProgramView` /
`dc::buildFunction` / `dc::emitFunction` — it never shells out to the CLI.

## Status

| Piece | State |
|---|---|
| `WorkspaceController` | Real — loads ELF (`dc::ElfFile::load`) with `dc::BinaryImage::load` + `dc::ImageProgramView` fallback (ELF64/PE/Mach-O/firmware/raw, ET_REL objects), lists functions/strings, linear-decodes via `IArchBackend`, and decompiles through the same pass pipeline the CLI uses. All heavyweight queries run async on a `QThreadPool` (max 4) with generation-tagged supersede-on-new-request delivery; a background `dc::Analyzer` fills the xref database. |
| Decompile view | Real rendering of `dc::EmitDocument::text` with a hand-rolled `QSyntaxHighlighter` (`CHeaderHighlighter`), find bar (Ctrl+F), goto-definition (Ctrl+click), and "Find References". No token-span reuse yet. |
| Linear disassembly view | Address/bytes/mnemonic table via `IArchBackend::decode`/`formatDecoded`; block-extent windows from the CFG dock. |
| Hex dump | Real — paged byte reads through `WorkspaceController::requestBytes`. |
| CFG view | Real — `cfgForFunction()` graph render + Graphviz PNG/DOT export. |
| Xrefs dock | Real — caller/callee rows from the auto-analysis database. |
| Function list dock | Real data (symbols + discovered functions), click → decompile + disasm; rename (F2) and signature-override context actions. |
| Strings dock | Real data (`ProgramView::strings()`), filter + jump. |
| Compare dock | Real — paired decompile of two functions in the same image, side-by-side or unified line diff. |
| Entropy dock | Real — `dc::scanEntropy` packed/encrypted-region table (mean/peak bits-per-byte, section, exec flag); row jump to hex/disasm. |
| Signatures dock | Real — `.resig` bundle (`DCRS`) and DCSG corpus (binary/text) matching via `WorkspaceController::requestSigMatch`; score/function/signature/engine rows with jump-to-function. |
| Diff dock | Real — cross-image BSim matching: loads a second image in its own `WorkspaceController`, extracts `FuncFeature`s via `requestBsimFeatures`, runs `dc::matchFunctions`, and double-click decompiles the pair into the Compare dock. |
| Findings dock | Real — SARIF findings re-parsed from `[sarif:<rule>] <level>: <msg>` comments in a `.reproj` database (`WorkspaceController::sarifFindings`; written by the CLI's `--sarif-in` import). Auto-loads a sibling `<image>.reproj`/`<base>.reproj` on image open; View → Load Findings Database… picks any other file. Double-click jumps to the finding's address. |
| Menus/layout | File→Open/Exit, Edit→Rename/Signature/Find, Decompile→option toggles + Export All, View→CFG export/Compare; dockable panels, geometry persistence via QSettings. |

## Building

Qt 6 is **not vendored**. Install Qt 6.5+ (6.8 LTS recommended) with the
Widgets module for your toolchain (e.g. `C:\Qt\6.8.3\msvc2022_64`), then:

```sh
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DDC_GUI=ON
ninja -C build-msvc re-gui
build-msvc/re-gui.exe path/to/binary.elf
```

The repo's `tools/build_gui.bat` wraps the same flow against
`build-gui/`. Without `-DDC_GUI=ON` (the default) or without Qt
installed, the top-level build is completely unaffected — the
subdirectory is skipped and `ctest` results are unchanged.

`--selftest-gui` drives the prompt-less hooks (`renameFunctionAt`,
`compareFunctions`, `setSignatureAt`, `setDecompileOptions`,
`matchSignatureCorpus`, `diffOpenCompareImage`/`diffExtractFeatures`/
`diffRunMatch`, `exportAllDecompilation`, `loadFindingsDatabase`) headlessly.

## Architecture notes for follow-up agents

- `WorkspaceController` is the pub/sub seam: views query it and
  subscribe to its signals. Keep engine calls on it, not in widgets.
  New query kinds follow the `request*()` pattern — snapshot inputs on
  the GUI thread, run under `queryLock_` read holds on `queryPool_`,
  deliver via queued `QMetaObject::invokeMethod` with generation +
  latest-request checks.
- `EmitDocument` already carries `spans`/`sources` token annotations —
  `CHeaderHighlighter` re-lexes instead of consuming them; upgrading to
  span-driven highlighting is a clean later improvement.
- Cross-image features: `BsimFeatureSet.addrs[i]` pairs with
  `features[i]` (`dc::FuncFeature` carries no address). The Diff dock's
  compare image gets its own `WorkspaceController` — never share one
  controller across two images.
