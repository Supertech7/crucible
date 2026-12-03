# MIPS32 SLEIGH spec (dc_sleigh text-subset)

Hand-written `.slaspec`/`.sinc` for the `dc_sleigh` **text-spec subset**
(`libs/dc_sleigh`). It is NOT a Ghidra `.sla` — it uses only the grammar
documented in `libs/dc_sleigh/include/dc/sleigh.hpp`.

## Files

| File | Role |
|---|---|
| `mips32_core.sinc` | All tokens, patterns, constructors, spaces, registers, `attach variables`. Endian-independent. |
| `mips32be.slaspec` | `define endian = big` + `.include "mips32_core.sinc"` |
| `mips32le.slaspec` | `define endian = little` + same include |
| `mips32be.cspec` / `mips32le.cspec` | o32-ish calling convention (auto-discovered by basename, or `--sleigh-cspec`) |
| `mips.ldefs` | Two-language `.ldefs` (BE `default`, LE `littleendian`) for `--sleigh mips.ldefs [--sleigh-variant ...]` |

Both endiannesses are supported — the grammar handles either equally;
BE is the traditional firmware choice and is the `.ldefs` `default`
variant, LE covers router/embedded-Linux images (`--sleigh-variant
littleendian`).

## Usage

```
riscv-decomp --image --raw 0x10000 --sleigh mips32be.slaspec firmware.bin
riscv-decomp --image --raw 0x10000 --sleigh mips.ldefs --sleigh-variant littleendian fw.bin
riscv-decomp --image --raw 0x10000 --sleigh mips32be.slaspec --dump-disasm fw.bin
```

## Instruction coverage

**Fully lifted (real IR):**
`nop` `sll` `srl` `sra` `add` `addu` `sub` `subu` `and` `or` `xor`
`slt` `sltu` `mfhi` `mthi` `mflo` `mtlo` `mult` `multu` `div` `divu`
`jr`(generic) `jalr` `addi` `addiu` `slti` `sltiu` `andi` `ori`
`xori` `lui` `lb` `lbu` `lh` `lhu` `lw` `sb` `sh` `sw` `j` `jal`

**Decode + operands, lift fails loudly (opaque unsupported marker):**
`beq` `bne` `blez` `bgtz` `bltz` `bgez` — pc-relative targets cannot be
named in this IR subset (no `pc`/`inst_start` varnode, `CBRANCH`
requires a constant target). Their constructors deliberately emit a
non-constant-target `CBRANCH`, which the lifter rejects with a
diagnostic instead of guessing an edge.

**Decode-only, no constructor (same loud marker at lift):**
`sync` `syscall` `break`

**Not covered — fail to decode entirely:**
MIPS16/micromips, all FP/COP1/COP2/CP0 (`add.s`, `mfc0`, ...),
`lwl`/`lwr`/`swl`/`swr`, `ll`/`sc`, `madd`/`maddu`/`msub`/`msubu`,
`movn`/`movz`, `seb`/`seh`, `wsbh`/`rotr`/`rotrv`, `sllv`/`srlv`/`srav`
(variable shifts — easy follow-up), `mult`/`div`-family `SPECIAL2`
(`mul`, `mulh`, `clz`, ...), branch-likely (`beql`...), `bltzal`/
`bgezal`, and every other encoding. Nonzero values in architecturally
reserved fields (e.g. `rs` in `sll`, `sa` in `add`, `rt` in `blez`)
also fail to decode rather than mis-decode.

## Documented approximations

* **No delay slots** — the instruction after a branch/jump/return is
  treated as ordinary fall-through.
* **`mult`/`multu` write only `lo`** — `hi` needs a 64-bit
  product-high the IR lacks. `div`/`divu` write both (`lo`=quotient,
  `hi`=remainder).
* **`jalr`/`jal` cannot write the link register** — `pc+8` is not
  expressible; `jalr` emits an indirect `CALL` + fall-through.
* **`j`/`jal` targets** are emitted as `index << 2` expressions —
  exact only for images below 256 MiB (the `{PC+4}[31:28]` region
  merge is inexpressible).
* **`addi` ≡ `addiu`, `addu` ≡ `add`, `subu` ≡ `sub`** — the IR models
  no overflow traps.
* **Sign-extended immediates** are computed as `(imm << 16) >> 16`
  (arithmetic), because the IR `SignExt` node cannot recover a 16-bit
  source width from an `Imm` operand; constant folding usually reduces
  this to the literal.
* **`sb`/`sh`** store the low byte/half of `rt` via a narrow local so
  `STORE` picks the right width.

## Registers

`zero at v0 v1 a0..a3 t0..t9 s0..s7 k0 k1 gp sp fp ra` ($0..$31, ABI
names) plus `hi`/`lo`. `rs`/`rt`/`rd` operand fields are bound to the
GPR table via `attach variables`. The `.cspec` declares the o32-ish
ABI: args `a0..a3`, return `v0`/`v1`, stack pointer `sp`, link `ra`,
callee-saved `s0..s7 fp gp sp`.
