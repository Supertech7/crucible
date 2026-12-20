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
| `xtensa` | Xtensa (ESP32/ESP8266 LE) | little | 32 | `0x400D0000` | 1 | SLEIGH (`--sleigh`) | ESP32 flash IROM base |
| `mips64` | MIPS64 (BE) | big | 64 | `0xFFFFFFFF80000000` | 4 | SLEIGH (`--sleigh`) | Big-endian 64-bit MIPS base |
| `mips64el` | MIPS64EL (LE) | little | 64 | `0xFFFFFFFF80000000` | 4 | SLEIGH (`--sleigh`) | Little-endian 64-bit MIPS base |
| `ppc64` | PowerPC 64-bit (BE) | big | 64 | `0x0000000010000000` | 4 | SLEIGH (`--sleigh`) | Big-endian 64-bit PowerPC base |
| `ppc64le` | PowerPC 64-bit (LE) | little | 64 | `0x0000000010000000` | 4 | SLEIGH (`--sleigh`) | Little-endian 64-bit PowerPC base |
| `m68k` | Motorola 68000 / ColdFire (BE) | big | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Reset vector at 0x0 |
| `avr` | AVR 8-bit Harvard (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Harvard flash base at 0x0 |
| `msp430` | TI MSP430 (LE) | little | 32 | `0x0000C000` | 2 | SLEIGH (`--sleigh`) | 16-bit ultra-low-power MCU |
| `8051` | Intel 8051 / MCS-51 (BE) | big | 32 | `0x00000000` | 1 | SLEIGH (`--sleigh`) | Variable-length MCS-51 MCU |
| `sh4` | SuperH SH-4 (LE) | little | 32 | `0x8C000000` | 2 | SLEIGH (`--sleigh`) | Fixed 2-byte instructions |
| `tricore` | Infineon TriCore (LE) | little | 32 | `0x80000000` | 2 | SLEIGH (`--sleigh`) | Automotive ECU PFLASH base |
| `loongarch64` | LoongArch64 (LE) | little | 64 | `0x000000001C000000` | 4 | SLEIGH (`--sleigh`) | 64-bit LoongArch boot base |
| `sparc64` | SPARC64 / SPARCv9 (BE) | big | 64 | `0x0000000000100000` | 4 | SLEIGH (`--sleigh`) | 64-bit SPARCv9 |
| `arc` | Synopsys ARC 32-bit (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | ARCompact encoding |
| `v850` | Renesas V850 (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Automotive MCU, reset at 0x0 |
| `rx` | Renesas RX (LE) | little | 32 | `0xFFF80000` | 1 | SLEIGH (`--sleigh`) | Variable-length Renesas RX |
| `blackfin` | Analog Devices Blackfin (LE) | little | 32 | `0xFFA00000` | 2 | SLEIGH (`--sleigh`) | DSP/MCU L1 instruction SRAM |
| `s390x` | IBM Z s390x (BE) | big | 64 | `0x0000000001000000` | 2 | SLEIGH (`--sleigh`) | 64-bit IBM Z Linux |
| `6502` | MOS 6502 (LE) | little | 32 | `0x00008000` | 1 | SLEIGH (`--sleigh`) | Retro/embedded 6502 ROM |
| `z80` | Zilog Z80 (LE) | little | 32 | `0x00000000` | 1 | SLEIGH (`--sleigh`) | Retro/embedded Z80 |
| `pic32` | Microchip PIC32 (LE) | little | 32 | `0x9D000000` | 4 | SLEIGH (`--sleigh`) | MIPS-based PIC32 flash base |
| `rl78` | Renesas RL78 (LE) | little | 32 | `0x00000000` | 1 | SLEIGH (`--sleigh`) | 16-bit Renesas RL78 MCU |
| `sh2` | SuperH SH-2 (BE) | big | 32 | `0x06000000` | 2 | SLEIGH (`--sleigh`) | Big-endian SuperH SH-2 |
| `pic18` | Microchip PIC18 (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | 8-bit Harvard MCU |
| `h8` | Renesas/Hitachi H8/300 & H8S (BE) | big | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Big-endian H8/300 & H8S |
| `hexagon` | Qualcomm Hexagon DSP (LE) | little | 32 | `0x00000000` | 4 | SLEIGH (`--sleigh`) | Qualcomm Hexagon VLIW DSP |
| `alpha` | DEC Alpha 64-bit RISC (LE) | little | 64 | `0x0000000120000000` | 4 | SLEIGH (`--sleigh`) | Legacy 64-bit RISC |
| `hppa` | HP PA-RISC (BE) | big | 32 | `0x00000000` | 4 | SLEIGH (`--sleigh`) | Legacy HP PA-RISC |
| `ia64` | Intel Itanium EPIC 64-bit (LE) | little | 64 | `0x4000000000000000` | 16 | SLEIGH (`--sleigh`) | 16-byte instruction bundles |
| `sparc32` | SPARC V8 32-bit (BE) | big | 32 | `0x00010000` | 4 | SLEIGH (`--sleigh`) | Legacy SPARC V8 |
| `vax` | DEC VAX (LE) | little | 32 | `0x00000000` | 1 | SLEIGH (`--sleigh`) | Legacy DEC VAX CISC |
| `sm83` | Game Boy SM83 (LE) | little | 32 | `0x00000100` | 1 | SLEIGH (`--sleigh`) | Game Boy CPU, entry at 0x100 |
| `65816` | WDC 65C816 (LE) | little | 32 | `0x00008000` | 1 | SLEIGH (`--sleigh`) | SNES / Apple IIgs LoROM |
| `r5900` | MIPS R5900 PS2 Emotion Engine (LE) | little | 64 | `0x00100000` | 4 | SLEIGH (`--sleigh`) | PS2 Emotion Engine |
| `arm7tdmi` | ARM7TDMI / ARMv4T GBA (LE) | little | 32 | `0x08000000` | 2 | SLEIGH (`--sleigh`) | Game Boy Advance ROM |
| `cr16` | NS CompactRISC 16-bit (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | CompactRISC 16-bit MCU |
| `tms320c6x` | TI TMS320C6000 VLIW DSP (LE) | little | 32 | `0x00800000` | 4 | SLEIGH (`--sleigh`) | TI C6000 L2 SRAM base |
| `68hc11` | Motorola 68HC11 (BE) | big | 32 | `0x0000E000` | 1 | SLEIGH (`--sleigh`) | Motorola 68HC11 MCU |
| `6809` | Motorola 6809 (BE) | big | 32 | `0x0000C000` | 1 | SLEIGH (`--sleigh`) | Motorola 6809 8-bit CPU |
| `pic16` | Microchip PIC16 (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Microchip PIC16 8-bit MCU |
| `cris` | Axis CRIS 32-bit (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Axis CRIS embedded RISC |
| `nios2` | Altera/Intel Nios II (LE) | little | 32 | `0x00000000` | 4 | SLEIGH (`--sleigh`) | FPGA soft-core |
| `microblaze` | Xilinx MicroBlaze (BE) | big | 32 | `0x00000000` | 4 | SLEIGH (`--sleigh`) | FPGA soft-core |
| `or1k` | OpenRISC 1000 (BE) | big | 32 | `0x00000100` | 4 | SLEIGH (`--sleigh`) | OpenRISC 1000 |
| `kvx` | Kalray MPPA VLIW (LE) | little | 64 | `0x0000000000010000` | 4 | SLEIGH (`--sleigh`) | 64-bit VLIW |
| `pdp11` | DEC PDP-11 16-bit (LE) | little | 32 | `0x00001000` | 2 | SLEIGH (`--sleigh`) | DEC PDP-11 minicomputer |
| `m32r` | Renesas M32R 32-bit (BE) | big | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Renesas M32R embedded RISC |
| `mn10300` | Panasonic MN10300 / AM33 (LE) | little | 32 | `0x00000000` | 1 | SLEIGH (`--sleigh`) | MN10300/AM33 MCU |
| `st10` | STMicroelectronics ST10 / C166 (LE) | little | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | 16-bit automotive MCU |
| `hc12` | Freescale 68HC12 / HCS12 (BE) | big | 32 | `0x00008000` | 1 | SLEIGH (`--sleigh`) | 68HC12/HCS12 16-bit MCU |
| `z8000` | Zilog Z8000 16-bit (BE) | big | 32 | `0x00000000` | 2 | SLEIGH (`--sleigh`) | Zilog Z8000 16-bit CPU |
| `propeller` | Parallax Propeller COG/HUB (LE) | little | 32 | `0x00000000` | 4 | SLEIGH (`--sleigh`) | Multicore MCU |
| `sbf` | Solana SBF (eBPF fork, LE) | little | 64 | `0x00000000` | 8 | SLEIGH (`--sleigh`) | Sealevel Bytecode Format (BPF) |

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

# Xtensa (ESP32/ESP8266), MIPS64, PowerPC 64, M68k, AVR
crucible --image --raw 0x400d0000 --sleigh xtensa_le.slaspec esp32.bin
crucible --image --raw 0xffffffff80000000 --sleigh mips64_be.slaspec firmware.bin
crucible --image --raw 0xffffffff80000000 --sleigh mips64_le.slaspec firmware.bin
crucible --image --raw 0x10000000 --sleigh ppc64_be.slaspec firmware.bin
crucible --image --raw 0x10000000 --sleigh ppc64_le.slaspec firmware.bin
crucible --image --raw 0x0 --sleigh m68k_be.slaspec rom.bin
crucible --image --raw 0x0 --sleigh avr_le.slaspec flash.bin

# MSP430, 8051, SH-4, TriCore, LoongArch64, SPARC64
crucible --image --raw 0xc000 --sleigh msp430_le.slaspec mcu.bin
crucible --image --raw 0x0 --sleigh 8051_be.slaspec rom.bin
crucible --image --raw 0x8c000000 --sleigh sh4_le.slaspec firmware.bin
crucible --image --raw 0x80000000 --sleigh tricore_le.slaspec ecu.bin
crucible --image --raw 0x1c000000 --sleigh loongarch64_le.slaspec firmware.bin
crucible --image --raw 0x100000 --sleigh sparc64_be.slaspec firmware.bin

# ARC, V850, RX, Blackfin, s390x, 6502, Z80, PIC32
crucible --image --raw 0x0 --sleigh arc_le.slaspec firmware.bin
crucible --image --raw 0x0 --sleigh v850_le.slaspec ecu.bin
crucible --image --raw 0xfff80000 --sleigh rx_le.slaspec mcu.bin
crucible --image --raw 0xffa00000 --sleigh blackfin_le.slaspec dsp.bin
crucible --image --raw 0x1000000 --sleigh s390x_be.slaspec firmware.bin
crucible --image --raw 0x8000 --sleigh 6502_le.slaspec rom.bin
crucible --image --raw 0x0 --sleigh z80_le.slaspec rom.bin
crucible --image --raw 0x9d000000 --sleigh pic32_le.slaspec firmware.bin
```

For `.ldefs`-style multi-variant specs, add `--sleigh-variant VARIANT` and
optionally `--sleigh-cspec FILE`. See `USER_MANUAL.md` §3 for full flag details.
