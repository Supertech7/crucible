#pragma once

// Unified header-only dispatcher over Crucible's standalone VM bytecode
// slices (eBPF, WebAssembly, EVM, JVM, Dalvik DEX, Lua 5.4).
// All functions are `inline` so multiple TUs can include this header cleanly.

#include "dc/dalvik.hpp"
#include "dc/ebpf.hpp"
#include "dc/ebpf_helpers.hpp"
#include "dc/evm.hpp"
#include "dc/ir.hpp"
#include "dc/jvm.hpp"
#include "dc/lua_vm.hpp"
#include "dc/wasm.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace dc {
namespace vm {

// Returns the canonical names of all supported standalone VM targets.
inline std::vector<std::string_view> listVmTargets() {
    return {"ebpf", "wasm", "evm", "jvm", "dalvik", "luavm"};
}

namespace detail {

inline std::string fmtAddr(Addr addr) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%04llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

}  // namespace detail

// Disassembles a raw VM bytecode buffer into human-readable lines in `out`.
// Returns false if `arch` is not a recognized VM target.
inline bool disassembleVm(std::string_view arch, const uint8_t* bytes,
                          size_t len, Addr baseAddr, std::string& out) {
    out.clear();
    if (!bytes && len != 0) return false;

    if (arch == "ebpf") {
        size_t pos = 0;
        while (pos < len) {
            const ebpf::Insn insn = ebpf::decodeEbpf(bytes + pos, len - pos);
            if (!insn.valid || insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   ebpf::formatInsn(insn) + "\n";
            pos += insn.length;
        }
        return true;
    }
    if (arch == "wasm") {
        size_t pos = 0;
        while (pos < len) {
            const wasm::Insn insn = wasm::decodeWasm(bytes + pos, len - pos);
            if (!insn.valid || insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   wasm::formatInsn(insn) + "\n";
            pos += insn.length;
        }
        return true;
    }
    if (arch == "evm") {
        size_t pos = 0;
        while (pos < len) {
            const evm::Insn insn = evm::decodeEvm(bytes + pos, len - pos);
            if (!insn.valid || insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   evm::formatInsn(insn) + "\n";
            pos += insn.length;
        }
        return true;
    }
    if (arch == "jvm") {
        size_t pos = 0;
        while (pos < len) {
            const jvm::Insn insn = jvm::decodeJvm(bytes + pos, len - pos);
            if (!insn.valid || insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   jvm::formatInsn(insn) + "\n";
            pos += insn.length;
        }
        return true;
    }
    if (arch == "dalvik") {
        size_t pos = 0;
        while (pos + 2 <= len) {
            const dalvik::Insn insn = dalvik::decodeDalvik(bytes + pos, len - pos);
            if (insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   dalvik::formatInsn(insn) + "\n";
            pos += insn.length;
        }
        return true;
    }
    if (arch == "luavm") {
        size_t pos = 0;
        while (pos + 4 <= len) {
            const luavm::Insn insn = luavm::decodeLua54(bytes + pos, len - pos);
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   luavm::formatInsn(insn) + "\n";
            pos += 4;
        }
        return true;
    }
    return false;
}

// Lifts a raw VM bytecode buffer into a Crucible `dc::Function`.
// Returns false if `arch` is not a recognized VM target.
inline bool liftVm(std::string_view arch, const uint8_t* bytes, size_t len,
                   Addr baseAddr, const std::string& name, Function& out) {
    if (arch == "ebpf") {
        out = ebpf::liftEbpf(bytes, len, baseAddr, name);
        return true;
    }
    if (arch == "wasm") {
        out = wasm::liftWasm(bytes, len, baseAddr, name);
        return true;
    }
    if (arch == "evm") {
        out = evm::liftEvm(bytes, len, baseAddr, name);
        return true;
    }
    if (arch == "jvm") {
        out = jvm::liftJvm(bytes, len, baseAddr, name);
        return true;
    }
    if (arch == "dalvik") {
        out = dalvik::liftDalvik(bytes, len, baseAddr, name);
        return true;
    }
    if (arch == "luavm") {
        out = luavm::liftLua54(bytes, len, baseAddr, name);
        return true;
    }
    return false;
}

}  // namespace vm
}  // namespace dc
