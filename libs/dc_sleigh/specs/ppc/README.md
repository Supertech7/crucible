# PowerPC 32 SLEIGH spec (dc_sleigh text-subset)

Hand-written `.slaspec`/`.sinc` for the `dc_sleigh` **text-spec subset**
(`libs/dc_sleigh`). It is NOT a Ghidra `.sla` — it uses only the grammar
documented in `libs/dc_sleigh/include/dc/sleigh.hpp`.

## Files

| File | Role |
|---|---|
| `ppc32_core.sinc` | All tokens, patterns, constructors, spaces, registers, `attach variables`. Endian-independent. |
| `ppc32be.slaspec` | `define endian = big` + `.include "ppc32_core.sinc"` |
| `ppc32le.slaspec` | `define endian = little` + same include |
| `ppc32be.cspec` / `ppc32le.cspec` | SysV-ish ppc32 calling convention (auto-discovered by basename, or `--sleigh-cspec`) |
| `ppc.ldefs` | Two-language `.ldefs` (BE `default`, LE `littleendian`) for `--sleigh ppc.ldefs [--sleigh-variant ...]` |

Both endiannesses are supported — the grammar handles either equally;
BE is the traditional PPC choice and is the `.ldefs` `default` variant,
LE covers the rare little-endian PPC targets (`--sleigh-variant
littleendian`).

## Usage

```
riscv-decomp --image --raw 0x10000 --sleigh ppc32be.slaspec firmware.bin
riscv-decomp --image --raw 0x10000 --sleigh ppc.ldefs --sleigh-variant littleendian fw.bin
riscv-decomp --image --raw 0x10000 --sleigh ppc32be.slaspec --dump-disasm fw.bin
```

## Instruction coverage

**Fully lifted (real IR):**
`addi` `addis` `addic` `addic.` `subfic` `mulli` `lwz` `lwzu` `lbz`
`lbzu` `lhz` `lhzu` `lha` `lhau` `stw` `stwu` `stb` `stbu` `sth`
`sthu` `ori` `oris.` `xori` `xoris.` `andi.` `andis.` `add` `subf`
`and` `or` `xor` `nand` `slw` `srw` `sraw` `extsb` `extsh` `divw`
`divwu` `mullw` `mflr` `mfctr` `mtlr` `mtctr` `ba` `bla` `blr` `blrl`
`bctr` `bctrl` `nop`

**Decode + operands, lift fails loudly (opaque unsupported marker):**
`b` `bl` `bc` `bcl` — pc-relative targets cannot be named in this IR
subset (no `pc`/`inst_start` varnode, `CBRANCH` requires a constant
target, and the BO/BI condition of `bc` is not expressible). They have
NO constructor, so lift produces the loud unsupported marker instead of
guessing an edge. Same for the conditional `bclr`/`bcctr` family
(`bdnzlr`, `bgelr`, `bsoctr`, ...) and `isync`.

**Decode-only, no constructor (same loud marker at lift):**
`rlwinm`/`rlwinm.` (rotate-mask needs arbitrary MB..ME bit patterns),
`mfspr`/`mtspr` to SPRs other than lr/ctr, `mulhw`/`mulhwu` (64-bit
product-high), `tw`, `sync`/`lwsync`/`eieio` (memory barriers),
`cntlzw`, `sc` (syscall), `cmpw`/`cmplw`/`cmpwi`/`cmplwi` (write only
condition registers, which the IR does not model).

**Not covered — fail to decode entirely:**
all FP (`lfs`/`lfd`/`stfs`/`stfd`/`fcmpu`/...), `lmw`/`stm`,
`lwarx`/`stwcx.`/`lwarx`, `rlwimi`/`rlwnm`, `isel`, `extsw` and other
ppc64-only forms, 64-bit `cmp`/`cmpl` (L=1), `dcbf`/`dcbst`/`dcbt`/
`icbi`/`tlbie` and every other cache/TLB op, `mftb`/`mttb`, `mfsrin`/
`mtsrin`, `mfsr`/`mtsr`, `mtmsr`/`mfmsr`, `mtcrf`/`mfcr`/`mtxer`/`mfxer`
/`mttb`, paired-single/VMX/VSX AltiVec encodings, SPE, and every other
encoding. Nonzero values in architecturally reserved fields also fail
to decode rather than mis-decode.

## Documented approximations

* **No delay slots** — PPC has none; nothing to model.
* **`b`/`bl` (AA=0) and all `bc`/`bcl`** are decode-only: pc-relative
  targets and the BO/BI condition cannot be expressed (see above).
  `ba`/`bla` (AA=1) DO lift: target = `li << 2`, exact only while the
  absolute target's bit25 of the 26-bit sign-extended value is clear
  (images below 32 MiB); larger/negative targets are approximated as
  unsigned `li<<2`.
* **`blr`/`bctr` return/jump through `lr`/`ctr`** which the spec never
  writes (`blrl`/`bctrl` do not model the `lr = pc+4` link update —
  `pc` is inexpressible); they emit `RETURN`/indirect `BRANCH`/`CALL`
  markers respectively.
* **Record (".") forms** (`addic.` `oris.` `xoris.` `andi.` `andis.`
  `rlwinm.` and the `Rc=1` bit on X-form ops) set CR0 in hardware; the
  IR has no condition registers so the CR0 update is dropped — the
  data result is still correct.
* **`mulhw`/`mulhwu`** are decode-only (need 64-bit product-high).
* **`cmpw`/`cmplw`/`cmpwi`/`cmplwi`** are decode-only (write only CR
  fields).
* **Load/store with RA=0** treats `r0` as a normal register; the
  architecture's "RA=0 means literal 0" absolute-addressing rule is
  not modeled.
* **`mulli`/`mullw`/`divw`/`divwu`** model only the low 32 bits of the
  result, matching the 32-bit GPRs.
* **Register shifts** (`slw`/`srw`/`sraw`) mask the count with `&31`.

## Registers

`r0 sp rtoc a0..a7 r11 r12 sda r14..r31` ($0..$31 by index; r1=sp,
r2=rtoc, r3-r10=args/returns, r13=sda, r14-r31 callee-saved) plus `lr`
and `ctr`. `rs`/`rt`/`ra`/`rb` operand fields are bound to the GPR
table via `attach variables`. The `.cspec` declares the SysV-ish ppc32
ABI: args `a0..a7`, returns `a0`/`a1`, stack pointer `sp`, link `lr`,
callee-saved `sp rtoc sda r14..r31`.
