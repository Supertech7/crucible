# Embedded Firmware ISA Profiles

Crucible provides a built-in catalog of common embedded and bare-metal ISA
profiles (`include/dc/firmware_profiles.hpp`, `src/firmware_profiles.cpp`) with
canonical load-base hints, alignment, endianness, pointer width, backend status
(native Tier-1 vs. SLEIGH Tier-2), and CLI invocation hints.

> **Important:** `--arch` is only honored together with `--image --raw ADDR`.
> Omitting `--image` falls back to the legacy RV32IMC/RVC ELF32/raw path.

## Profile catalog

| Profile | ISA Label | Endian | Bits | Default Load Base | Align | Backend | Notes |
|---|---|---|---:|---|---:|---|---|
| `rv32` | RISC-V RV32IMC/RVC | little | 32 | `0x80000000` | 2 | Native (`--arch rv32`) | Supports 2-byte compressed (RVC) instructions |
| `rv64` | RISC-V RV64IMAC/RVC | little | 64 | `0x80000000` | 2 | Native (`--arch rv64`) | Requires `--image` |
| `x64` | x86-64 (AMD64) | little | 64 | `0x00400000` | 1 | Native (`--arch x64`) | Variable-length instructions |
| `aarch64` | AArch64 (ARMv8-A) | little | 64 | `0x40000000` | 4 | Native (`--arch arm64`) | Alias `aarch64` also accepted by CLI |
| `cortex-m` | ARM Cortex-M (ARMv7-M / Thumb-2) | little | 32 | `0x08000000` | 2 | SLEIGH (`--sleigh`) | Thumb/ARMv7-M only; typical STM32 flash base |
| `arm32` | ARM32 (ARMv7-A LE) | little | 32 | `0x00008000` | 4 | SLEIGH (`--sleigh`) | 32-bit ARM little-endian |
| `mips32` | MIPS32 (BE) | big | 32 | `0x80000000` | 4 | SLEIGH (`--sleigh`) | Big-endian MIPS32 kseg0 base |
| `mips32el` | MIPS32EL (LE) | little | 32 | `0x80000000` | 4 | SLEIGH (`--sleigh`) | Little-endian MIPS32 kseg0 base |
| `ppc32` | PowerPC 32-bit (BE) | big | 32 | `0xFFF00000` | 4 | SLEIGH (`--sleigh`) | Big-endian boot ROM base |

## Raw firmware examples (native backends)

```powershell
# RV32 bare-metal firmware blob
crucible --image --raw 0x80000000 --arch rv32 firmware.bin

# RV64 bare-metal firmware blob
crucible --image --raw 0x80000000 --arch rv64 firmware.bin

# x86-64 flat blob
crucible --image --raw 0x00400000 --arch x64 firmware.bin

# AArch64 flat blob
crucible --image --raw 0x40000000 --arch arm64 firmware.bin
```

## SLEIGH `.slaspec` examples (Tier-2 targets)

Crucible's `--sleigh` loader accepts `.slaspec` / `.sinc` source files (not
compiled `.sla` binaries); the spec defines endianness and address size and
forces the image arch to `sleigh`. Provide a sibling `<stem>.cspec` for calling
conventions or pass `--sleigh-cspec FILE`.

```powershell
# ARM Cortex-M (Thumb/ARMv7-M)
crucible --image --raw 0x08000000 --sleigh cortex_m.slaspec firmware.bin

# ARM32 (ARMv7-A LE)
crucible --image --raw 0x00008000 --sleigh arm32_le.slaspec firmware.bin

# MIPS32 big-endian / little-endian
crucible --image --raw 0x80000000 --sleigh mips32_be.slaspec firmware.bin
crucible --image --raw 0x80000000 --sleigh mips32_le.slaspec firmware.bin

# PowerPC 32-bit big-endian
crucible --image --raw 0xfff00000 --sleigh ppc32_be.slaspec rom.bin
```

For `.ldefs`-style multi-variant specs, add `--sleigh-variant VARIANT` and
optionally `--sleigh-cspec FILE`. See `USER_MANUAL.md` §3 for full flag details.
