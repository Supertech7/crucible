# bindings/python — `dc` nanobind module

First-slice Python binding over `dc::ScriptContext`
(`include/dc/script.hpp` / `src/script.cpp`), the stable C++ facade a
scripting/plugin layer wraps. **Not built by default** — it is gated
behind the CMake option `DC_BUILD_PYTHON` (appended block at the end of
the root `CMakeLists.txt`).

## Building

```sh
cmake -S . -B build-py -D DC_BUILD_PYTHON=ON
cmake --build build-py
```

Requirements (checked at configure time; the option silently no-ops
without them):

* Python 3 with development headers (`find_package(Python3 COMPONENTS
  Interpreter Development.Module)`),
* nanobind — either a pip/`python -m nanobind`-installed copy found via
  `find_package(nanobind)`, or fetched automatically with CMake
  `FetchContent` (needs network at configure time).

The module target is `dc_python` but its OUTPUT_NAME is `dc`, so the
produced extension imports as `import dc`. It links `dc`, `dc_x86`, and
`dc_arm` so X64/AArch64 images self-register their `IArchBackend`, the
same trick `src/cli/imagepipe.cpp` uses.

## Usage sketch

```python
import dc

ctx = dc.ScriptContext.open("firmware.elf")   # or open_raw(path, 0x8000)
ctx.attach_db("project.reproj")               # optional .reproj database
ctx.analyze()

for fn in ctx.functions():
    print(hex(fn.addr), fn.name)

src = ctx.decompile("main")        # -> C text
ctx.rename(0x1000, "my_func")
ctx.set_type("my_func", "int(int,int)")
ctx.xrefs(0x1000)                  # needs attach_db + analyze
```

`dc::Result<T>` failures raise `RuntimeError` with the engine's error
string.

## Plugin hooks (intended wiring)

`ScriptContext::registerHook` / `register_hook` is the minimal
in-process event channel for now:

* `FUNCTION_DECOMPILED` — fires after `decompile()` finishes (detail =
  function name, or `"error: ..."` on failure).
* `FUNCTION_RENAMED` — after `rename()` commits (detail = new name).
* `ANALYSIS_FINISHED` — after `analyze()` completes (detail = a
  `key=value` report summary).
* `TYPE_CHANGED` — after `setType()` commits (detail = signature).

Hooks fire **synchronously on the calling thread**; exceptions thrown by
a callback are swallowed so a buggy plugin cannot take down the host.
The Python wrapper acquires the GIL defensively (`gil_scoped_acquire`)
so callbacks also work if a future host thread calls into the context
without holding it.

A real plugin VM (Lua, or a sandboxed Python plugin host) would replace
this direct-`std::function` channel with its own dispatch: the C++ side
already isolates *what* events exist (`dc::ScriptEvent`) from *who*
listens, so the binding layer only needs to marshal `(event, addr,
detail)` tuples — no engine changes required.

## Known limitations (first slice)

* `search()` implements masked-hex bytes and `str:` substring only —
  the CLI's `imm:`/`mn:`/`re:` kinds (which decode instructions through
  `ElfFile`-bound helpers) are not exposed yet.
* `setType()` parses the `--type` grammar locally; `--retypes` archive
  type vocabulary resolution remains a CLI/db-side concern (the raw spec
  is still persisted via `ReprojDb::retype`).
* `decompile()` runs the single-function pass chain; the program-level
  `foldConstCalls` pass is skipped (matches `--func` behavior closely
  enough for the slice).
* No DWARF/PDB enrichment, no `--load`/`--save` project files, no
  emulator — same reduced-feature surface as `--image` mode.

## Validation

When the module is enabled, CTest registers `python_bindings_smoke`
(`tests/check_python_bindings.py`). The smoke covers module import, image
open, architecture/function queries, decompilation, rename/type edits,
masked-string search, hook dispatch, and wrapper destruction. The GitHub
`python-bindings` matrix builds the `dc_python` target and runs that smoke
on Windows and Linux without making the default decompiler build depend on
Python development files or nanobind availability.
