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
COP1 (`fmt=16` single / `fmt=17` double): `add` `sub` `mul` `div`
`sqrt` `abs` `mov` `neg` `.s`/`.d`, `lwc1` `ldc1` `swc1` `sdc1`,
`mfc1` `mtc1` `dmfc1` `dmtc1` `mfhc1` `mthc1`, `cvt.d.s` `cvt.s.d`,
`c.f` `c.un` `c.eq` `c.ueq` `c.olt` `c.ult` `c.ole` `c.ule` `c.sf`
`c.ngle` `c.seq` `c.ngl` `c.lt` `c.nge` `c.le` `c.ngt` `.s`/`.d`,
`bc1t` `bc1f` `bc1tl` `bc1fl` `bc1any2t` `bc1any2f` `bc1any4t`
`bc1any4f`
`round.w` `trunc.w` `cvt.w` `.s`/`.d` (funct `0x0C`/`0x0D`/`0x24`),
`fmin` `fmax` `.s`/`.d` (MIPS32r6, funct `0x1C`/`0x1E`),
`class` `.s`/`.d` (r6, funct `0x1B`), `maddf`/`msubf` `.s`/`.d`
(r6, funct `0x18`/`0x19`, fused single-rounding),
`movf`/`movt` `.s`/`.d` (fmovc, funct `0x11`), `movz`/`movn` `.s`/`.d`
(GPR-conditional, funct `0x12`/`0x13`),
`sel`/`seleqz`/`selnez` `.s`/`.d` (r6, funct `0x10`/`0x14`/`0x17` —
bit0-of-FPR-pattern selects via `SELECT`),
`ceil.w`/`floor.w` `.s`/`.d` (funct `0x0E`/`0x0F`),
`rint.s` (r6, funct `0x1A` on fmt=16) and `rint.d` (fmt=17 —
`FLOAT_RINT` -> `FRoundD`),
`cmp.*.s` (r6, fmt=20 — 22 IEEE-754-2008 predicates -> all-0s/all-1s
mask) and `cmp.*.d` (fmt=21 — same predicates; the 64-bit mask's low
word is exact via the `FMV_WX` view, the high word is a documented
approximation), `cvt.s.w`/`cvt.d.w` (fmt=20, funct `0x20`/`0x21`)
COP1X fused multiply-add: `madd` `msub` `nmadd` `nmsub` `.s`/`.d`;
indexed FP load/store `lwxc1` `ldxc1` `swxc1` `sdxc1` `luxc1` `suxc1`;
`prefx` (prefetch hint — nop-equivalent)

**Decode-only, no constructor (same loud marker at lift):**
`sync` `syscall` `break` `teq` `tge` `tgeu` `tlt` `tltu` `tne`
`teqi` `tgei` `tgeiu` `tlti` `tltiu` `synci` `rdhwr`
`cfc1` `ctc1` (COP1 control-register move subops), and
every other COP1/COP1X encoding via the `cop1.unsupported` /
`cop1x.unsupported` catch-alls: every `.l` int64 form
(`trunc`/`round`/`ceil`/`floor`/`cvt` `.l`),
`cvt.s.l`/`cvt.d.l`/`cvt.l.*` (64-bit int forms), `frecip*`/`frsqrt*`
estimates, paired-single `.ps`/`.w`/`.l` fmts and `alnv.ps`, and
reserved fields.

**Not covered — fail to decode entirely:**
MIPS16/micromips, all COP2/CP0 (`mfc0`, ...),
`lwl`/`lwr`/`swl`/`swr`, `ll`/`sc`, `madd`/`maddu`/`msub`/`msubu`
(needs a 64-bit HI:LO accumulate the p-code subset cannot express),
the REGIMM link variants
(`bltzal` `bgezal` `bltzall` `bgezall` — their `ra` write happens only
on the taken path, inexpressible per-insn), MIPS32r6 forms
(`bitswap`, DSP `ext`/`ins` variants, integer `movci`/`seleqz`/`selez`
— the FP `sel.*`/`seleqz.*`/`selnez.*` selects ARE covered above), and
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
* **FP registers are double-valued (the `fp` space model).**
  `f0..f31` (space `fp`, 8 bytes each) hold DOUBLE-VALUED expressions —
  the same model the PPC spec uses for `fr0..fr31`. Single-precision
  values are stored widened to double:
  * `.s` (fmt=16) ops narrow both operands through
    `FLOAT2FLOAT(frx, 4)` (-> single-precision `*S` IR ops, one
    rounding) and store the result widened — exact hardware `.s`
    semantics. `.d` (fmt=17) ops use the double operands directly
    (`*D` IR ops).
  * `lwc1` is the fused FP-load form `FLOAT2FLOAT(LOAD(ea))` (4-byte
    single load widened to double); `swc1` stores
    `FLOAT2FLOAT(ft, 4)` (narrow to single, 4-byte store);
    `ldc1`/`sdc1` are plain 64-bit `LOAD`/`STORE` of the double value.
  * `abs`/`neg` use the `FLOAT_SGNJX`/`FLOAT_SGNJN` copysign extensions
    (exact on NaN payloads and +-0); `sqrt`/`mov`/arith map to the
    matching `FSqrt*`/copy/`FAdd*`-family IR ops.
  * `mfc1`/`mtc1` move raw 32-bit FPR fields in hardware; the model's
    FPRs are float-VALUED so they go through the FP<->int bit views:
    `mfc1` = `FMV_XW(FLOAT2FLOAT(fs,4))` (single-precision encoding of
    the value), `mtc1` = `FLOAT2FLOAT(FLOAT2FLOAT(FMV_WX(rt),4),8)`
    (GPR bits -> single -> widened double). Exact for the
    single-precision data path; a `.d` value moved through `mfc1`/
    `mtc1` is an approximation — the 64-bit `dmfc1`/`dmtc1`/
    `mfhc1`/`mthc1` forms below move the real bit pattern exactly.
  * `dmfc1`/`dmtc1` move the full 64-bit FPR pattern to/from a GPR
    PAIR (`rt` = low word, `rt+1` = high word — the `regpair rt1 rt 1`
    pattern item binds the second GPR). They go through the
    `FMV_XD`/`FMV_DX` raw bit-reinterpret pair: `dmfc1` extracts the
    two 32-bit halves with `SUBPIECE(FMV_XD(fs),0/4)`, `dmtc1`
    reassembles with `PIECE(rt1, rt)` -> `FMV_DX`. `mfhc1`/`mthc1`
    move only the HIGH word: `mfhc1` = `SUBPIECE(FMV_XD(fs),4)`,
    `mthc1` preserves the low word through a local and writes
    `FMV_DX(PIECE(rt, lo))`. Exact bit-pattern moves — no numeric
    conversion anywhere.
  * `cvt.d.s` is the identity on widened-single data; `cvt.s.d`
    narrows via `FLOAT2FLOAT(fs,4)`.
  * `round.w`/`cvt.w` `.s`/`.d` (funct `0x0C`/`0x24`) and `trunc.w`
    `.s`/`.d` (funct `0x0D`) write a 32-bit integer BIT PATTERN into
    the FPR — modeled like `mtc1`: `int32 -> FMV_WX -> FLOAT2FLOAT`
    widen, so `mfc1` round-trips the bits and `.s` arithmetic sees the
    same single bit pattern hardware would. The integer comes from
    `TRUNC` -> IR `FCvtWS`/`FCvtWD`, which the emitter implements as
    `nearbyint` (round-half-EVEN, saturating) — exactly the MIPS FCSR
    RM=nearest-even default (FCSR/RM is not modeled). `round.w`/`cvt.w`
    use that result directly; `trunc.w` (round toward ZERO) applies an
    exact overshoot correction: `n = nearest(x)`, `t = n - sign(n)`
    when `n` is farther from zero than `x` (the `n - x` difference is
    computed in FP and is exact by Sterbenz for every `|n| >= 1`).
    `ceil.w`/`floor.w` `.s`/`.d` (funct `0x0E`/`0x0F`) reuse the
    toward-zero `TRUNC` result plus a guarded `+1`/`-1` adjustment
    (`ceil = t + (t < x)`, `floor = t - (x < t)`, skipped at the
    int32 limits so Inf/NaN saturate like hardware).  `cvt.s.w`/
    `cvt.d.w` (fmt=20, funct `0x20`/`0x21`) read the GPR as an int32
    bit pattern via the same `FMV_WX` view.  `rint.s` (r6, funct
    `0x1A`) computes round-to-nearest-integral in the FP domain as a
    magnitude-guarded `TRUNC` roundtrip (`|x| >= 2^23` is already
    integral) plus a `FLOAT_SGNJ` sign restore for `-0`; `rint.d`
    (fmt=17) uses the `FLOAT_RINT` extension -> `FRoundD` directly.
    The `.l`
    int64 forms and `cvt.*.l` stay decode-only (no 64-bit int<->FP
    path).
  * `fmin`/`fmax` `.s`/`.d` (MIPS32r6, funct `0x1C`/`0x1E`) map to the
    IR `FMin*`/`FMax*` helpers via the dc-sleigh `FLOAT_MIN`/`FLOAT_MAX`
    extensions — IEEE 754-2008 minNum/maxNum semantics match (non-NaN
    operand wins, `min(-0,+0) = -0`); the only divergence is the
    both-NaN case (hardware returns the fs NaN payload, IR yields the
    canonical NaN — documented approximation). funct `0x1C`/`0x1E`
    are also the R5900-EE-only `recip2`/`rsqrt1` encodings; this spec
    decodes them as r6 min/max (documented choice).
  * `class` `.s`/`.d` (r6, funct `0x1B`) map to the IR `FClassS`/`FClassD`
    classification bitmask via the dc-sleigh `FLOAT_CLASS` extension.
    The IR mask layout is IDENTICAL to the MIPS FCLASS mask (both use
    the RISC-V fclass encoding: bit0=-inf … bit7=+inf, bit8=sNaN,
    bit9=qNaN — sNaN/qNaN ARE distinguished), so it is stored verbatim
    like `mtc1` (`FMV_WX` widen) and `mfc1` sees the raw bit pattern.
  * `maddf`/`msubf` `.s`/`.d` (r6, funct `0x18`/`0x19`) are the FUSED
    forms — `fd = fs*ft ± fd` rounded ONCE — and map to the IR `Fma`
    node via `FLOAT_FMA` (unlike the unfused r2 `madd.*` above).
  * FP conditional moves `movf`/`movt`/`movz`/`movn` `.s`/`.d` and the
    r6 selects `sel`/`seleqz`/`selnez` `.s`/`.d` lift to the IR
    `SELECT` node (C ternary).  `movf`/`movt` test the `fccN` flag;
    `movz`/`movn` test the GPR; `sel.*` tests BIT 0 of the raw FPR
    bit pattern via `FMV_XW(...) & 1` (hardware SEL.fmt semantics —
    NOT the sign bit), `seleqz`/`selnez` select `fs`-or-`+0.0` on the
    same bit0 test of `ft`.  `sel.d`/`seleqz.d`/`selnez.d` take the
    condition from the single-precision view of the FPR (no 64-bit
    FMV path) — exact for `.s` data, documented approximation for
    `.d` data.  `cmp.*.s` (r6, fmt=20) writes an all-0s/all-1s 32-bit
    mask via `cond4 XOR (less/equal/unordered)`; the mask is a bit
    pattern stored through the `FMV_WX` int->float-bits view (the
    all-ones mask becomes an f32 NaN widened to double — `mfc1`
    recovers the low word; same NaN-payload caveat as `class.s`).
    `cmp.*.d` (fmt=21) applies the same predicates to the raw double
    operands and stores the mask through the identical `FMV_WX`
    idiom: the LOW 32 bits are exact for every covered consumer
    (`mfc1`'s single-precision view and the `sel.*` bit0 test both
    read only the low word), while the architected all-ones HIGH
    word is approximated by the widened-single NaN pattern —
    observable through `sdc1`/`dmfc1`/`mfhc1` (all now lifted — the
    high-word approximation remains).
  * Indexed FP load/store `lwxc1`/`ldxc1`/`swxc1`/`sdxc1` (COP1X
    funct `0x00`/`0x01`/`0x08`/`0x09`) use `EA = GPR[rs] + GPR[rt]`;
    loads mirror `lwc1`/`ldc1`, stores mirror `swc1`/`sdc1`.
    `luxc1`/`suxc1` (unaligned forms, funct `0x05`/`0x0D`) are
    modeled as the aligned-equivalent word load/store (the IR has
    no unaligned-access node — documented approximation);
    `prefx` (funct `0x0F`) is a prefetch hint lifted as a nop.
    `alnv.ps` stays decode-only (paired-single).
* **FP condition codes.** `fcc0..fcc7` (space `fcsr`) are 32-bit flag
  registers written by `c.cond.*` (the `cc` field value selects the
  flag through `attach variables`) and tested by `bc1t`/`bc1f`/
  `bc1tl`/`bc1fl` (`bc1f` negates via `BOOL_NEGATE`) and the MIPS-3D
  `bc1any2t/f`/`bc1any4t/f` pair/quad tests (fixed-`cc` patterns OR the
  concrete `fccN` registers; misaligned `cc` fields fail to decode).
  `.s` and `.d` conditions share bodies — the double-valued compare is
  exact for both (a widened single orders identically to its single
  source). The 16 conditions map onto ordered IR compares +
  `FLOAT_NAN`; the signaling spellings (`c.sf`, `c.seq`, `c.ngl`,
  `c.lt`, `c.le`, `c.nge`, `c.ngt`, `c.ngle`) produce the same VALUE —
  the invalid-operation flag they would raise is not modeled.
* **Multiply-add** (`madd`/`msub`/`nmadd`/`nmsub` fd,fr,fs,ft, COP1X)
  is modeled UNFUSED, matching MIPS32r2: the product `fs*ft` is first
  rounded to the operand precision, then combined with the addend
  `fr` under a second rounding (`FLOAT_MULT` then `FLOAT_ADD`/`SUB`;
  `nmadd` negates the product via `FLOAT_SGNJN`, `nmsub` subtracts the
  product from `fr`). The IR `Fma` node / dc-sleigh `FLOAT_FMA` is
  deliberately NOT used here — its single rounding models the
  MIPS32r6/R6 `maddf.*`/`msubf.*` fused form (which DO use it, above),
  not r2 `madd.*`. `fd` is a pure destination;
  `fr` is the addend (four distinct registers). `.s` forms stage the
  product in a 4-byte local so both ops select single precision;
  `.d` forms use the 8-byte operands directly. The COP1-space
  funct=0x1C..0x1F `madd.*` "D,S,T" forms (MIPS32r2-EE) and the
  `.ps`/`.e` COP1X variants remain decode-only.

## Registers

`zero at v0 v1 a0..a3 t0..t9 s0..s7 k0 k1 gp sp fp ra` ($0..$31, ABI
names) plus `hi`/`lo`, the COP1 file `f0..f31` (space `fp`, 8-byte
double-valued), and the condition flags `fcc0..fcc7` (space `fcsr`).
`rs`/`rt`/`rd` operand fields are bound to the GPR table,
`fs`/`ft`/`fd`/`fr` to the FP table, and `cc` to the FCC table via
`attach variables`. The `.cspec`
declares the o32-ish
ABI: args `a0..a3`, return `v0`/`v1`, stack pointer `sp`, link `ra`,
callee-saved `s0..s7 fp gp sp`.
