// nanobind bindings for dc::ScriptContext — the `dc` Python module.
//
// This is the first language binding over the Phase-7 scripting facade
// (include/dc/script.hpp). It is built ONLY when DC_BUILD_PYTHON=ON and
// Python3 + nanobind are available; the default build never touches it.
//
// Wiring notes (see bindings/python/README.md):
//   * ScriptContext is pimpl-backed and movable; Python holds it by
//     unique_ptr inside the bound class — never move it across the
//     boundary.
//   * dc::Result<T> failures are translated to Python exceptions
//     (RuntimeError with the dc error string).
//   * register_hook accepts any Python callable. The ScriptHook fires
//     synchronously on the thread performing the engine operation; that
//     thread holds the GIL (nanobind calls are not GIL-released here),
//     and the wrapper additionally acquires it defensively for host
//     threads that might call in without it.
//   * The module links dc_x86 + dc_arm so X64/AARCH64 images resolve
//     their IArchBackend via self-registration, same trick as the CLI.

#include <nanobind/nanobind.h>
#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "dc/script.hpp"

namespace nb = nanobind;

namespace {

// dc::Result<T> -> T, raising RuntimeError on failure.
template <typename T>
T unwrap(dc::Result<T>&& r) {
    if (!r) throw std::runtime_error(r.error);
    return std::move(r.value);
}
void unwrap(dc::Result<void>&& r) {
    if (!r) throw std::runtime_error(r.error);
}

}  // namespace

NB_MODULE(dc, m) {
    m.doc() = "decompiler scripting facade (dc::ScriptContext)";

    // dc::ArchId is returned by ScriptContext::arch(); bind it so the
    // getter is usable from Python.
    nb::enum_<dc::ArchId>(m, "ArchId")
        .value("RV32", dc::ArchId::RV32)
        .value("RV64", dc::ArchId::RV64)
        .value("X86", dc::ArchId::X86)
        .value("X64", dc::ArchId::X64)
        .value("ARM", dc::ArchId::ARM)
        .value("AARCH64", dc::ArchId::AARCH64)
        .value("SLEIGH", dc::ArchId::SLEIGH);

    nb::enum_<dc::ScriptEvent>(m, "ScriptEvent")
        .value("FUNCTION_DECOMPILED", dc::ScriptEvent::FunctionDecompiled)
        .value("FUNCTION_RENAMED", dc::ScriptEvent::FunctionRenamed)
        .value("ANALYSIS_FINISHED", dc::ScriptEvent::AnalysisFinished)
        .value("TYPE_CHANGED", dc::ScriptEvent::TypeChanged);

    nb::class_<dc::ScriptFunctionInfo>(m, "FunctionInfo")
        .def_ro("addr", &dc::ScriptFunctionInfo::addr)
        .def_ro("name", &dc::ScriptFunctionInfo::name)
        .def_ro("size", &dc::ScriptFunctionInfo::size);

    nb::class_<dc::ScriptSearchHit>(m, "SearchHit")
        .def_ro("addr", &dc::ScriptSearchHit::addr)
        .def_ro("bytes", &dc::ScriptSearchHit::bytes);

    nb::class_<dc::ScriptXref>(m, "Xref")
        .def_ro("from", &dc::ScriptXref::from)
        .def_ro("to", &dc::ScriptXref::to)
        // `from` is a Python keyword — reachable via getattr() but not
        // attribute syntax; provide keyword-safe aliases.
        .def_prop_ro("src", [](const dc::ScriptXref& x) { return x.from; })
        .def_prop_ro("dst", [](const dc::ScriptXref& x) { return x.to; })
        .def_ro("kind", &dc::ScriptXref::kind)
        .def_ro("outgoing", &dc::ScriptXref::outgoing);

    nb::class_<dc::ScriptContext>(m, "ScriptContext")
        .def_static("open", [](const std::string& path) {
            return unwrap(dc::ScriptContext::open(path));
        }, nb::arg("path"),
           "Load an image (ELF/PE/Mach-O/IHex/SRec/raw-sniffed).")
        .def_static("open_raw", [](const std::string& path, uint64_t base) {
            dc::ScriptOpenOptions opts;
            opts.rawBase = static_cast<dc::Addr>(base);
            return unwrap(dc::ScriptContext::open(path, opts));
        }, nb::arg("path"), nb::arg("base"),
           "Load a flat binary at `base`.")
        .def_static("open_reproj", [](const std::string& path) {
            return unwrap(dc::ScriptContext::openReproj(path));
        }, nb::arg("path"),
           "Open a .reproj database without an image (db queries only).")

        .def("arch", &dc::ScriptContext::arch)
        .def("entry", &dc::ScriptContext::entry)
        .def("label", &dc::ScriptContext::label)

        // ---- database ----
        .def("has_db", &dc::ScriptContext::hasDb)
        .def("attach_db", [](dc::ScriptContext& self, const std::string& path) {
            unwrap(self.attachDb(path));
        }, nb::arg("path"),
           "Open/create a .reproj and import the image (fingerprint-gated).")
        .def("analyze", [](dc::ScriptContext& self, unsigned jobs) {
            unwrap(self.analyze(jobs));
        }, nb::arg("jobs") = 0,
           "Run auto-analysis into the attached database.")
        .def("close_db", [](dc::ScriptContext& self) {
            unwrap(self.closeDb());
        })

        // ---- queries ----
        .def("functions", &dc::ScriptContext::functions,
             "Defined functions sorted by address.")
        .def("function_at", [](dc::ScriptContext& self, uint64_t addr) {
            return unwrap(self.functionAt(static_cast<dc::Addr>(addr)));
        }, nb::arg("addr"))
        .def("find_function", [](dc::ScriptContext& self,
                                 const std::string& name_or_addr) {
            return unwrap(self.findFunction(name_or_addr));
        }, nb::arg("name_or_addr"),
           "Resolve by name, 0x-hex/decimal address, or unique substring.")
        .def("search", &dc::ScriptContext::search, nb::arg("pattern"),
             "'DE AD ?? EF' masked bytes or 'str:<substring>'.")
        .def("xrefs", [](dc::ScriptContext& self, uint64_t addr) {
            return unwrap(self.xrefs(static_cast<dc::Addr>(addr)));
        }, nb::arg("addr"),
           "Xref edges touching addr (requires attach_db + analyze).")

        // ---- decompile / edits ----
        .def("decompile", [](dc::ScriptContext& self,
                             const std::string& name_or_addr) {
            return unwrap(self.decompile(name_or_addr));
        }, nb::arg("name_or_addr"),
             "Decompile one function to C text.")
        .def("rename", [](dc::ScriptContext& self, uint64_t addr,
                          const std::string& name) {
            unwrap(self.rename(static_cast<dc::Addr>(addr), name));
        }, nb::arg("addr"), nb::arg("name"))
        .def("set_type", [](dc::ScriptContext& self,
                            const std::string& func, const std::string& sig) {
            unwrap(self.setType(func, sig));
        }, nb::arg("func"), nb::arg("sig"),
           "Signature override, e.g. 'int(int,int)' or 'void(...)'.")
        .def("comment", [](dc::ScriptContext& self, uint64_t addr,
                           const std::string& text) {
            unwrap(self.comment(static_cast<dc::Addr>(addr), text));
        }, nb::arg("addr"), nb::arg("text"))
        .def("make_code", [](dc::ScriptContext& self, uint64_t addr,
                             uint32_t len) {
            unwrap(self.makeCode(static_cast<dc::Addr>(addr), len));
        }, nb::arg("addr"), nb::arg("len"))
        .def("make_data", [](dc::ScriptContext& self, uint64_t addr,
                             uint32_t len, int32_t type_id, uint32_t count) {
            unwrap(self.makeData(static_cast<dc::Addr>(addr), len,
                                 type_id, count));
        }, nb::arg("addr"), nb::arg("len"), nb::arg("type_id") = -1,
           nb::arg("count") = 0)
        .def("undefine", [](dc::ScriptContext& self, uint64_t addr,
                            uint32_t len) {
            unwrap(self.undefine(static_cast<dc::Addr>(addr), len));
        }, nb::arg("addr"), nb::arg("len"))
        .def("create_function", [](dc::ScriptContext& self, uint64_t addr) {
            unwrap(self.createFunction(static_cast<dc::Addr>(addr)));
        }, nb::arg("addr"))
        .def("set_function_end", [](dc::ScriptContext& self, uint64_t addr,
                                    uint64_t end) {
            unwrap(self.setFunctionEnd(static_cast<dc::Addr>(addr),
                                       static_cast<dc::Addr>(end)));
        }, nb::arg("addr"), nb::arg("end"))
        .def("patch_bytes", [](dc::ScriptContext& self, uint64_t addr,
                               const std::string& hex) {
            // Hex string -> bytes ("de ad be ef" or "deadbeef").
            std::vector<uint8_t> bytes;
            uint32_t nib = 0;
            bool have = false;
            for (char c : hex) {
                int v;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                else continue;
                if (!have) { nib = static_cast<uint32_t>(v); have = true; }
                else {
                    bytes.push_back(static_cast<uint8_t>((nib << 4) | v));
                    have = false;
                }
            }
            if (have) throw std::runtime_error("patch_bytes: odd hex length");
            return unwrap(self.patchBytes(static_cast<dc::Addr>(addr),
                                          std::span<const uint8_t>(bytes)));
        }, nb::arg("addr"), nb::arg("hex"))
        .def("undo", [](dc::ScriptContext& self) {
            return unwrap(self.undo());
        })
        .def("redo", [](dc::ScriptContext& self) {
            return unwrap(self.redo());
        })

        // ---- plugin hooks ----
        .def("register_hook",
             [](dc::ScriptContext& self, dc::ScriptEvent ev, nb::callable cb) {
                 return self.registerHook(ev,
                     [cb = std::move(cb)](dc::ScriptEvent e, dc::Addr a,
                                          const std::string& d) mutable {
                         nb::gil_scoped_acquire gil;
                         cb(e, a, d);
                     });
             }, nb::arg("event"), nb::arg("callback"),
             "Register a Python callable for engine events; returns a "
             "hook id for unregister_hook.")
        .def("unregister_hook", &dc::ScriptContext::unregisterHook,
             nb::arg("hook_id"));
}
