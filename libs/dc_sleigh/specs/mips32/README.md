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
`nop` `sll` `srl` `sra` `sllv` `srlv` `srav` `rotr` `rotrv`
`add` `addu` `sub` `subu` `and` `or` `xor` `nor` `slt` `sltu`
`movz` `movn` `mfhi` `mthi` `mflo` `mtlo` `mult` `multu` `div` `divu`
`mul` `clz` `clo` (SPECIAL2) `jr`(generic) `jalr` `seb` `seh` `wsbh`
`ext` `ins` (SPECIAL3) `addi` `addiu` `slti` `sltiu` `andi` `ori`
`xori` `lui` `lb` `lbu` `lh` `lhu` `lw` `sb` `sh` `sw` `j` `jal`
`beq` `bne` `blez` `bgtz` `bltz` `bgez`
`beql` `bnel` `blezl` `bgtzl` `bltzl` `bgezl` (branch-likely)
COP1 single-precision (`fmt=16`): `add.s` `sub.s` `mul.s` `div.s`
`sqrt.s` `abs.s` `mov.s` `neg.s` `lwc1` `swc1` `mfc1` `mtc1`
`c.f.s` `c.un.s` `c.eq.s` `c.ueq.s` `c.olt.s` `c.ult.s` `c.ole.s`
`c.ule.s` `c.sf.s` `c.ngle.s` `c.seq.s` `c.ngl.s` `c.lt.s` `c.nge.s`
`c.le.s` `c.ngt.s` `bc1t` `bc1f` `bc1tl` `bc1fl`

**Decode-only, no constructor (same loud marker at lift):**
`sync` `syscall` `break` `teq` `tge` `tgeu` `tlt` `tltu` `tne`
`teqi` `tgei` `tgeiu` `tlti` `tltiu` `synci` `rdhwr`

**Not covered — fail to decode entirely:**
MIPS16/micromips, all COP1 non-`.s` encodings (double `.d`, word
`.w`, 64-bit `.l`, paired-single `.ps`, COP1X, `cvt`/`round`/`trunc`/
`rint`/`movf`/`movt`/`rsqrt`/`madd`/`msub` FP forms, `bc1any*`),
all COP2/CP0 (`mfc0`, `add.d`, ...),
`lwl`/`lwr`/`swl`/`swr`, `ll`/`sc`, `madd`/`maddu`/`msub`/`msubu`
(needs a 64-bit HI:LO accumulate the p-code subset cannot express),
the REGIMM link variants
(`bltzal` `bgezal` `bltzall` `bgezall` — their `ra` write happens only
on the taken path, inexpressible per-insn), MIPS32r6 forms
(`bitswap`, DSP `ext`/`ins` variants, `movci`/`seleqz`/`selez`), and
every other encoding. Nonzero values in architecturally
reserved fields (e.g. `rs` in `sll`, `sa` in `add`, `rt` in `blez`,
`rt` in `clz`/`clo`, `sa` in `mul`, `rs` in `seb`/`seh`/`wsbh`/`rdhwr`,
`sa` in the variable-shift forms) also fail to decode rather than
mis-decode.

## Documented approximations

* **Delay slots — modeled (v11).** `define delay_slot = 4` enables the
  backend merge: the instruction after a control-flow insn executes
  before the transfer, so its effects are folded into the branch's
  `LiftedInsn` and conditional terminators skip it on the not-taken
  edge. Branch-likely forms (`delay likely` pattern item) annul the
  delay slot when not taken — each delay write becomes a `Select` on
  the branch condition. Remaining honest gaps:
  * a delay slot that **writes a register the branch's own
    condition/target reads** keeps the old fallthrough approximation
    (the merge is skipped — issue-time reads cannot be re-ordered);
  * a delay slot that is **itself a control transfer** (branch/jump/
    return) overrides the branch's transfer on `always` slots — its
    terminator replaces the branch's (the delay insn's own delay slot
    is not recursively modeled); on `likely` slots or with a pending
    call it is not merged;
  * a **jump into a delay-slot address** sees it as ordinary code
    (its effects were absorbed into the predecessor's lift);
  * branch-likely delay slots containing **stores/calls/unsupported
    insns** cannot be annulled — the not-taken edge still skips the
    delay insn, but the taken path lacks its effects.
* **Conditional branches** (`beq` `bne` `blez` `bgtz` `bltz` `bgez`)
  lift to real `CondJump` edges: the `pc` pseudo-varnode supplies
  `Imm(insnAddr)`, so `(PC+4) + sext16(imm)<<2` folds to a constant
  target. `jal`/`jalr` also model the `ra = pc+8`/`rd = pc+8` link
  write.
* **`mult`/`multu` write only `lo`** — `hi` needs a 64-bit
  product-high the IR lacks. `div`/`divu` write both (`lo`=quotient,
  `hi`=remainder).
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
* **`lb`/`lh` (and `seb`/`seh`) sign-extend via the shift idiom**
  `(x << (32-N)) >>s (32-N)`. `INT_SEXT` cannot be used: every
  varnode read is a 32-bit reg expr, so the extension source width
  would be lost (pre-v12 `lb`/`lh` silently behaved like `lbu`/`lhu`
  — fixed). Same reason `clo` is spelled `LZCOUNT(~x)`.
* **`movz`/`movn`** are spelled `rd + (rs-rd) * (rt==0 / rt!=0)` —
  exact mod 2^32 (the p-code subset has no select op).
* **`sllv`/`srlv`/`srav`/`rotrv`** mask the register shift amount
  with `& 31` (MIPS uses the low five bits).
* **`mul`** writes only `rd` (low 32 product bits); `hi`/`lo` are
  architecturally UNPREDICTABLE after `MUL`, so leaving them
  untouched is a valid choice.
* **`ext`/`ins`** compute bit positions from the immediate `msb`/`lsb`
  fields; encodings with `pos+size > 32` (`ext`) or `msb < lsb`
  (`ins`) are architecturally RESERVED but still decode — the emitted
  shift counts go out of range (documented gap, never hit by valid
  code).
* **`sync`** now accepts any `stype` (sa field) value — all variants
  are barriers and stay decode-only.
* **FP registers are raw bit patterns.** The dc-sleigh subset has no
  typed varnodes, so `f0..f31` (space `cop1`) are ordinary 32-bit
  registers holding IEEE-754 single-precision BITS. Every `FLOAT_*`
  operand is wrapped in `FMV_WX` (bits -> float value, the
  dc-sleigh extension op -> IR `FMvWX`) and every result in `FMV_XW`
  (`FMvXW`). `lwc1`/`swc1`/`mfc1`/`mtc1`/`mov.s` are plain 32-bit
  accesses — already bit-exact. Emitted code therefore shows
  `dc_u32f`/`dc_f2u32` reinterpret helpers around every FP op.
* **FP condition codes.** `fcc0..fcc7` (space `fcsr`) are 32-bit flag
  registers written by `c.cond.*` (the `cc` field value selects the
  flag through `attach variables`) and tested by `bc1t`/`bc1f`/
  `bc1tl`/`bc1fl` (`bc1f` negates via `BOOL_NEGATE`). The 16
  conditions map onto ordered IR compares + `FLOAT_NAN`; the
  signaling spellings (`c.sf`, `c.seq`, `c.ngl`, `c.lt`, `c.le`,
  `c.nge`, `c.ngt`, `c.ngle`) produce the same VALUE — the
  invalid-operation flag they would raise is not modeled.

## Registers

`zero at v0 v1 a0..a3 t0..t9 s0..s7 k0 k1 gp sp fp ra` ($0..$31, ABI
names) plus `hi`/`lo`, the COP1 file `f0..f31` (space `cop1`), and
the condition flags `fcc0..fcc7` (space `fcsr`). `rs`/`rt`/`rd`
operand fields are bound to the GPR table, `fs`/`ft`/`fd` to the FP
table, and `cc` to the FCC table via `attach variables`. The `.cspec`
declares the o32-ish
ABI: args `a0..a3`, return `v0`/`v1`, stack pointer `sp`, link `ra`,
callee-saved `s0..s7 fp gp sp`.
