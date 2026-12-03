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
`divwu` `mullw` `mflr` `mfctr` `mtlr` `mtctr` `ba` `bla` `b` `bl`
`bc` `bcl` `blr` `blrl` `bctr` `bctrl` `nop`

**Decode + operands, lift fails loudly (opaque unsupported marker):**
conditional `bclr`/`bcctr` forms (`bdnzlr`, `bgelr`, `bsoctr`, ...) and
`isync` — the IR has no conditional-indirect terminator, so
`if (cond) goto lr/ctr` cannot be expressed (a computed Select target
would lose the fall-through CFG edge).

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
* **`b`/`bl`/`bc`/`bcl` (AA=0)** lift to real edges: the `pc`
  pseudo-varnode supplies `Imm(insnAddr)`, so `CIA + sext16(BD||00)`
  folds to a constant `Jump`/`CondJump` target. `bc`/`bcl` decode the
  full BO/BI condition (CTR decrement + CR-bit test) against the
  `ctr`/`cr` registers — but `cr` is never written by any covered
  constructor (`cmpw`/`cmpwi` stay decode-only), so CR-tested
  conditions keep both CFG edges with an unknown (constant-0)
  predicate. `bcl`/`bcla` write `lr = pc+4` unconditionally per the
  ISA, then degrade to a conditional branch (the IR has no
  conditional-call form).
* **`ba`/`bla` (AA=1)** lift as absolute targets via `li << 2`;
  exact only while the image's absolute targets keep bit25 of the
  26-bit sign-extended LI<<2 value clear (below 32 MiB — larger
  or negative targets would need the sign extension we cannot
  name, so they are approximated as unsigned index<<2).
* **`bl`/`bla`/`bcl`/`bcla` write `lr = pc+4`** — modeled. `blrl`/
  `bctrl` do NOT model the link write: the branch target is the OLD
  `lr` value, which a read-modify-write on `lr` would clobber before
  `CALLIND` reads it, so they stay indirect calls through the stale
  register.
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
