#pragma once

// Unified header-only dispatcher over Crucible's standalone VM bytecode
// slices (eBPF, WebAssembly, EVM, JVM, Dalvik DEX, Lua 5.4).
// All functions are `inline` so multiple TUs can include this header cleanly.

#include "dc/cil.hpp"
#include "dc/dalvik.hpp"
#include "dc/ebpf.hpp"
#include "dc/ebpf_helpers.hpp"
#include "dc/evm.hpp"
#include "dc/ir.hpp"
#include "dc/jvm.hpp"
#include "dc/lua_vm.hpp"
#include "dc/pyc.hpp"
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
    return {"ebpf", "wasm", "evm", "jvm", "dalvik", "luavm", "cil", "pyc"};
}

// Sniffs container / bytecode magic bytes and returns the matching VM target
// name, or an empty string_view when unrecognized.
inline std::string_view detectVmContainer(const uint8_t* bytes, size_t len) {
    if (!bytes || len < 4) return {};
    // WebAssembly binary module: \0asm
    if (bytes[0] == 0x00 && bytes[1] == 'a' &&
        bytes[2] == 's' && bytes[3] == 'm') {
        return "wasm";
    }
    // Dalvik DEX container: dex\n
    if (bytes[0] == 'd' && bytes[1] == 'e' &&
        bytes[2] == 'x' && bytes[3] == '\n') {
        return "dalvik";
    }
    // Java .class vs Mach-O fat binary (both start with CA FE BA BE).
    // Class files carry big-endian major version in bytes 6..7 in [45, 70];
    // Mach-O fat carries nfat_arch in bytes 4..7 (small count, bytes 6..7 < 45).
    if (len >= 8 &&
        bytes[0] == 0xCA && bytes[1] == 0xFE &&
        bytes[2] == 0xBA && bytes[3] == 0xBE) {
        const uint16_t major = static_cast<uint16_t>(
            (static_cast<uint16_t>(bytes[6]) << 8) | bytes[7]);
        if (major >= 45 && major <= 70) return "jvm";
        return {};
    }
    // CPython 3.11 / 3.12 / 3.13 / 3.14 .pyc magic headers.
    if (bytes[2] == 0x0D && bytes[3] == 0x0A) {
        if ((bytes[1] == 0x0D &&
             (bytes[0] == 0xA7 || bytes[0] == 0xCB || bytes[0] == 0xF3)) ||
            (bytes[1] == 0x0E && bytes[0] == 0x2B)) {
            return "pyc";
        }
    }
    // ELF32 / ELF64 with e_machine == EM_BPF (247).
    if (len >= 20 &&
        bytes[0] == 0x7F && bytes[1] == 'E' &&
        bytes[2] == 'L' && bytes[3] == 'F') {
        const uint8_t eiData = bytes[5];
        uint16_t eMachine = 0;
        if (eiData == 1) {  // ELFDATA2LSB
            eMachine = static_cast<uint16_t>(
                bytes[18] | (static_cast<uint16_t>(bytes[19]) << 8));
        } else if (eiData == 2) {  // ELFDATA2MSB
            eMachine = static_cast<uint16_t>(
                (static_cast<uint16_t>(bytes[18]) << 8) | bytes[19]);
        }
        if (eMachine == 247) return "ebpf";
    }
    return {};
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
    if (arch == "cil") {
        size_t pos = 0;
        while (pos < len) {
            const cil::Insn insn = cil::decodeCil(bytes + pos, len - pos);
            if (!insn.valid || insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   cil::formatInsn(insn) + "\n";
            pos += insn.length;
        }
        return true;
    }
    if (arch == "pyc") {
        size_t pos = 0;
        while (pos + 2 <= len) {
            const pyc::Insn insn = pyc::decodePyc(bytes + pos, len - pos);
            if (!insn.valid || insn.length == 0) break;
            out += detail::fmtAddr(baseAddr + pos) + ": " +
                   pyc::formatInsn(insn) + "\n";
            pos += insn.length;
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
    if (arch == "cil") {
        out = cil::liftCil(bytes, len, baseAddr, name);
        return true;
    }
    if (arch == "pyc") {
        out = pyc::liftPyc(bytes, len, baseAddr, name);
        return true;
    }
    return false;
}

}  // namespace vm
}  // namespace dc
