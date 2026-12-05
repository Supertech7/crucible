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
`sthu` `ori` `oris.` `xori` `xoris.` `andi.` `andis.` `add` `add.`
`subf` `subf.` `and` `and.` `or` `or.` `xor` `xor.` `nand` `nand.`
`slw` `slw.` `srw` `srw.` `sraw` `sraw.` `extsb` `extsb.` `extsh`
`extsh.` `divw` `divw.` `divwu` `divwu.` `mullw` `mullw.` `mflr`
`mfctr` `mtlr` `mtctr` `ba` `bla` `b` `bl` `bc` `bcl` `blr` `blrl`
`bctr` `bctrl` `nop` `cmpw` `cmplw` `cmpwi` `cmplwi`
`crand` `crandc` `creqv` `crnand` `crnor` `cror` `crorc` `crxor`
(single-bit CR ops) `mfcr` `mtcrf` `mfxer` `mtxer` `mcrf` `mcrxr`
`rlwinm` `rlwinm.` `rlwimi` `rlwimi.` `rlwnm` `rlwnm.` (rotate+mask
insert/select; `.` forms write CR0)
`mulhw` `mulhwu` (product-high via the
`INT_MULH`/`INT_MULHU` extensions — see approximations), `mulhw.`
`mulhwu.` `cntlzw` `cntlzw.` (the record forms also write CR0),
`lwbrx` `stwbrx` `lhbrx` `lwbrx.` `lhbrx.` (byte-reversed
indexed word/halfword accesses via `INT_REV8`/shift-mask idioms)
`isel` (integer select — `rt = CR[crb] ? ra : rb` via the IR
`Select` node), `mftb` (timebase read into the opaque `tbl`/`tbu`
registers; other TBR values yield 0 — architecturally undefined),
`mcrxrx` (XER[0:3] -> CR field copy, no clear — unlike `mcrxr`),
cache/TLB maintenance `dcbf` `dcbst` `dcbi` `dcbt` `dcbtst` `dcba`
`icbi` `icbt` `ici` `iccci` `icbtls` `tlbie` `tlbiel` (nop-equivalent:
no architectural data effect — the `prefx` convention)
(the `.`-suffixed record forms also write CR0 — see approximations)
FP: `lfs` `lfsu` `lfd` `lfdu` `stfs` `stfsu` `stfd` `stfdu`
(single+double D-form loads/stores), `lfsx` `lfsux` `lfdx` `lfdux`
`stfsx` `stfsux` `stfdx` `stfdux` (indexed X-form loads/stores,
EA = rA + rB), `fadds` `fsubs` `fdivs` `fmuls` `fsqrts` (primary-59
single A-form), `fadd` `fsub` `fdiv` `fmul` `fsqrt` (primary-63 double
A-form), `fmadds` `fmsubs` `fnmadds` `fnmsubs` `fmadd` `fmsub`
`fnmadd` `fnmsub` (fused multiply-add, single+double — true single-
rounding FMA via the IR `Fma` node), `fsel` (floating-point select —
`frt = (0 <= fra) ? frc : frb`, ordered compare so a NaN selector
takes `frb` and `-0` counts as `>= 0`, exactly the hardware rule),
`fmr` `fneg` `fabs` `frsp`
(primary-63 X-form moves — width-generic on the full FPR),
`frin` `friz` `frip` `frim` (round-to-integral — FP-domain via the
`FLOAT_RINT*` extensions; `frin` assumes the FPSCR RN default,
round-to-nearest-ties-to-even),
`fcmpu` `fcmpo` (full-FPR compares writing CR fields), `fcfid`
`fcfidu` (FPR->FPR: raw int64 bits -> double, signed/unsigned),
`fcfids` `fcfidus` (same -> single precision, ISA 2.06+ —
double-rounding approximation, see approximations),
`fctiw` `fctiwz` `fctid`
`fctidz` (FPR->FPR integer conversions — see approximations),
`stfiwx` (FPR low word -> memory, indexed EA = rA + rB),
`mtfsfi` `mtfsfi.` `mtfsf` `mtfsf.` `mtfsfW`/`mtfsfL`/`mtfsfLW`
(+`.` forms — all l/w combinations of the FPSCR field write)
`mtfsb0`
`mtfsb0.` `mtfsb1` `mtfsb1.` `mcrfs` `mffs` `mffs.` (FPSCR moves
against the opaque `fpscr` register — `.` forms also write CR1 <-
FPSCR[0:3]; `mffs`/`mffs.` place FPSCR into the FPR's low word via
the `FMV_DX` raw bit reinterpret — high word is 0, an approximation
of the architecturally-undefined upper half)

**Decode-only, no constructor (same loud marker at lift):**
conditional `bclrl`/`bcctrl` forms are LIFTED (conditional calls via
`CCALLIND`); `isync` stays decode-only — `if (cond) { lr = pc+4;
goto lr/ctr }` cannot be expressed (a computed Select target would
lose the fall-through CFG edge) and it is a memory barrier anyway;
`mfspr`/`mtspr` to SPRs other than
lr/ctr/xer, `tw` + the opcode-3 trap-immediate family
(`twi`/`twgti`/`tlwi`/`twle*`/... — conditional traps; the IR has no
trap/exception statement kind),
`sync`/`lwsync`/`eieio`/`tlbsync`/`mbar` (memory/TLB barriers),
`dcbz` (zero-fills an implementation-defined-size cache block —
not a nop, and the IR has no cache-line memset),
`lwarx`/`stwcx.` (load-reserve/store-conditional: the IR has
`AtomicOp::Lr`/`Sc` but the spec grammar has no p-code spelling for
an atomic access, and `stwcx.`'s CR0 write reflects the reservation
result — backend-blocked), `lmw`/`stmw` (register-range block moves —
the rt..r31 range is data-dependent and this spec subset has no
loop/varnode-table construct to enumerate it — spec-blocked),
`sc` (syscall),
`fres`/`frsqrtes`/`fre`/`frsqrte` (hardware-
defined estimates with implementation-dependent accuracy — no exact
semantics exist to model),
TLB search/read/write ops (`tlbsx`/`tlbwe`/`tlbre` — `tlbsx` writes a
GPR result the nop model cannot express),
and other opcode-19/31 XL-form encodings not listed above.

**Not covered — fail to decode entirely:**
FP record (`.`) forms (CR1 <- FPSCR[0:3] reflects per-operation
exception flags the opaque `fpscr` never receives; lifting only the
data op would leave CR1 stale and silently mis-decode conditions on
it, so these stay decode-only), `mcrfs`'s architected
clearing of copied FPSCR exception bits, `rlwimi`/`rlwnm` and
`isel` ARE covered, `extsw` and other
ppc64-only forms, 64-bit `cmp`/`cmpl` (L=1), `mfsr`/`mtsr`/`mfsrin`/
`mtsrin`/`mtmsr`/`mfmsr`/`mfdcr`/`mtdcr` (privileged register moves —
expressible via opaque registers like `tbl`/`tbu` but deferred:
~zero user-code presence), `mttb`/`mtspr` to TBRs (timebase writes —
the `mftb` read side is covered),
paired-single/VMX/VSX AltiVec encodings, SPE, and every other
encoding. Nonzero values in architecturally reserved fields also fail
to decode rather than mis-decode.

## Documented approximations

* **No delay slots** — PPC has none; nothing to model.
* **`b`/`bl`/`bc`/`bcl` (AA=0)** lift to real edges: the `pc`
  pseudo-varnode supplies `Imm(insnAddr)`, so `CIA + sext16(BD||00)`
  folds to a constant `Jump`/`CondJump` target. `bc`/`bcl` decode the
  full BO/BI condition (CTR decrement + CR-bit test) against the
  `ctr`/`cr` registers. `cmpw`/`cmplw`/`cmpwi`/`cmplwi` write the
  LT/GT/EQ bits of CR field `crfd` (signed for `cmp*`, unsigned for
  `cmpl*`) and every record (`.`) form writes CR0 as a signed compare
  of its result against 0, so `bc`/`bclr`/`bcctr` conditions on those
  fields are real data-dependent expressions. The SO bit is XER[SO]
  in hardware; `xer` bit 0 models it and is produced by `addic`/
  `addic.` (sticky signed overflow via the IR `overflow_add` flag)
  and `mtxer` — with no producer it stays an opaque input, so
  SO-tested conditions keep both CFG edges rather than folding to a
  possibly-wrong constant. `bcl`/`bcla` write `lr = pc+4`
  unconditionally per the ISA, then degrade to a conditional branch
  (the IR has no conditional-call form).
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
* **CR-logical ops** (`crand` `crandc` `creqv` `crnand` `crnor`
  `cror` `crorc` `crxor`) operate on single CR bits (operand =
  `4*field+bitpos`, bitpos 0=LT 1=GT 2=EQ 3=SO) and have no
  XER/SO side effects — modeled as exact single-bit RMW on `cr`.
* **`mfcr`/`mtcrf`** move the whole `cr` to/from a GPR; `mtcrf`'s FXM
  field mask is an immediate so the selected-field inserts fold to
  constants. Only the 32 modeled `cr` bits exist — the architecture
  has no other CR state, so this is exact.
* **`mfxer`/`mtxer`** move the modeled `xer` to/from a GPR;
  `xer` bit i models XER[i]: bit 0 = SO, bit 1 = OV, bit 2 = CA.
  XER[CA] has no producer among covered instructions (the `addc`/
  `subfc`/`adde`/`subfe`/`negc` family is not covered) and stays an
  opaque input; the rest of XER (byte count, reserved) is not
  modeled.
* **`mcrf crfD,crfS`** (op 19, XO=0) copies CR field crfS to crfD —
  exact 4-bit field move; both selectors are immediates so it folds
  to a constant mask/insert on `cr`.
* **`mcrxr crfD`** (op 31, XO=512) copies XER[0:3] ({SO,OV,CA,res})
  into CR field crfD — positionally LT<-SO, GT<-OV, EQ<-CA,
  SO<-reserved — then clears XER[0:3].  `xer` bits 0-2 supply the
  source; bit 3 is the architecturally-reserved XER[3].
* **`addic`/`addic.`** set XER[SO] sticky (`SO |= signed overflow`)
  and XER[OV] (`OV = signed overflow`, overwrite) via the IR
  `overflow_add` flag node; XER[CA] is not modeled.
* **Record (".") forms** (`addic.` `oris.` `xoris.` `andi.` `andis.`
  `rlwinm.` and the `Rc=1` bit on X-form ops) set CR0 in hardware.
  The LT/GT/EQ bits are modeled exactly (signed compare of the result
  against 0); the SO bit is `xer` bit 0 after any XER update the
  instruction performs (only `addic.` produces one among covered
  record forms).
* **`rlwinm`/`rlwinm.`/`rlwimi`/`rlwimi.`/`rlwnm`/`rlwnm.`** are
  exact: rotate via `(x<<n)|(x>>((32-n)&31))` (immediate `sh` for the
  `i` forms, register `rb & 31` for `rlwnm`) and mask via
  `rotl32((1<<len)-1, 31-ME)` with `len=(ME-MB+1)&31` — the mask terms
  fold to constants; `rlwimi` ORs the masked rotate into the
  unmasked bits of `ra` (`(rot & mask) | (ra & ~mask)`).
* **`mulhw`/`mulhwu`** lift via the `INT_MULH`/`INT_MULHU`
  extensions to the IR `MulH`/`MulHU` BinOps (high 32 bits of the
  64-bit product, signed/unsigned — the IR defines them on
  int32-normalized operands producing `wrap32((a*b)>>32)`, exactly
  the PPC result).  Their `.` record forms (`mulhw.`/`mulhwu.`),
  `cntlzw.`/`lwbrx.`/`lhbrx.`, and every other covered `Rc=1` X-form
  write CR0 = signed-compare(result, 0) with the same SO=xer-bit-0
  treatment as the rest of the record family.
* **`isel`** is exact: `rt = SELECT(CR[crb], ra, rb)` — the 5-bit
  `crb` field uses the same CR-bit numbering as `bc`'s BI.
* **`lfiwax`/`lfiwzx`** place the sign/zero-extended 64-bit pattern
  of the loaded word into the FPR via `FMV_DX` (the same raw-bits
  reinterpret `mffs` uses) — exact as raw bits; like every raw-bits
  FPR resident, only bit-level consumers (`stfiwx`, `SUBPIECE`,
  `fcfid`) see the architected pattern.
* **`mftb`** reads the opaque `tbl`/`tbu` registers (TBR 268/269);
  other TBR values yield 0 — architecturally undefined.  Timebase
  writes (`mttb`/`mtspr` to TBRs) stay decode-only.
* **Cache/TLB maintenance ops** (`dcbf` `dcbst` `dcbi` `dcbt`
  `dcbtst` `dcba` `icbi` `icbt` `ici` `iccci` `icbtls` `tlbie`
  `tlbiel`) lift as nops — they have no architectural effect on the
  memory/register state the IR models (the `prefx` convention).
  `dcbz` is the exception: it zero-fills a cache block of
  implementation-defined size, so it stays decode-only.
* **Load/store with RA=0** treats `r0` as a normal register; the
  architecture's "RA=0 means literal 0" absolute-addressing rule is
  not modeled.
* **`mulli`/`mullw`/`divw`/`divwu`** model only the low 32 bits of the
  result, matching the 32-bit GPRs.
* **Register shifts** (`slw`/`srw`/`sraw`) mask the count with `&31`.
* **FP model** — `fr0`..`fr31` are 8-byte varnodes in a dedicated
  `fp` register space holding double-VALUED expressions, matching the
  hardware FPR format in which single-precision values are stored
  widened to double.  This is exact for every covered instruction:
  `lfs`/`lfsu` lift as a 4-byte `*(float *)` load widened to double,
  `stfs`/`stfsu` as a narrowing `*(float *)` store, the primary-59
  `.s` ops convert operands through single precision (`(float)` casts +
  `sqrtf`/`copysignf`-class helpers) and store the single-rounded
  result back as a double, primary-63 `.d` ops are native double
  arithmetic, `frsp` rounds to single, `fneg`/`fabs` are `copysign`
  on the double (NaN payloads and +-0 preserved), and `fcmpu`/`fcmpo`
  compare the full 64-bit FPR — a plain double compare.  Indexed
  forms (`lfsx`/`lfdx`/`stfsx`/`stfdx` + `u` update variants) compute
  EA = rA + rB and share the D-form value model.  The `fmadd` family
  lifts to the IR's ternary `Fma` node (`fma`/`fmaf` in C output) —
  a true fused single-rounding multiply-add, not mul+add; the `.s`
  forms round operands through single exactly like the other `.s`
  A-form ops.  `fcfid` is exact: the source FPR's raw 64-bit pattern
  is a signed integer and the constructor reassembles
  `hi*2^32 + u32(lo)` in double arithmetic so the single final add
  performs the hardware's one round-to-nearest.  The
  `fctiw`/`fctid`/`fctiwz`/`fctidz` conversions store the integer
  VALUE widened to double (hardware places raw int bits in the FPR —
  only uncovered consumers like `stfiwx` or an `fcfid`
  round-trip could observe the difference), use the IR's
  round-toward-zero `FCvtWD` so the `z` forms are exact while the
  plain forms approximate FPSCR RN, and saturate at the int32 range.
  `fcfid`/`fcfidu` are exact in the same reassembly style
  (signed/unsigned int64 -> double, one round-to-nearest);
  `fcfids`/`fcfidus` reuse that double result then narrow through
  single precision — the double rounding can differ from the
  hardware's direct int->single conversion by 1 ulp in rare cases
  (documented approximation).
  `stfiwx` stores the FPR's low 32 bits as an integer word at EA =
  rA + rB (the same raw-bits `SUBPIECE` view `fcfid` uses — for the
  offset-0 low word the slice-identity rule elides the `Extract`, so
  the C output shows masked terms on the double register rather than
  `__dc_extract`; `fcfid`'s high word does spell `__dc_extract`).
  FPSCR exception state is NOT
  modeled: the rounding mode is assumed round-to-nearest (the C
  default), and exception flags/summary bits (`VX`/`ZX`/`XX`/...) plus
  the record (`.`) forms' CR1 writes are uncovered — those encodings
  fail to decode rather than mis-decode.  The `fpscr` register
  itself IS modeled as an opaque 32-bit value: `mtfsfi`/
  `mtfsf`/`mtfsb0`/`mtfsb1`/`mcrfs` (and their `.` record variants,
  which write CR1 <- FPSCR[0:3]) move whole fields/bits exactly, but
  no FP op updates its exception flags, the RN field is never
  consulted, `mtfsf` covers all l/w combinations (l=1 copies all
  eight fields ignoring FLM; w=1 reads the FPR's high word via
  `SUBPIECE`), and `mcrfs`'s
  architected clearing of copied exception bits is not modeled.

## Registers

`r0 sp rtoc a0..a7 r11 r12 sda r14..r31` ($0..$31 by index; r1=sp,
r2=rtoc, r3-r10=args/returns, r13=sda, r14-r31 callee-saved) plus `lr`,
`ctr`, `cr` (32-bit condition register), and `xer` (bits 0-2 stand in
for XER[SO]/[OV]/[CA]; `addic`/`addic.` set SO sticky and OV on
signed overflow, `mtxer` writes all bits from a GPR, `mcrxr`
copies XER[0:3] into a CR field then clears them, `mcrxrx` copies
without clearing, and `mftb` reads the opaque `tbl`/`tbu` timebase
registers), and `fpscr`
(opaque 32-bit FPSCR model — see approximations). `fr0`..`fr31` are
the 64-bit floating-point registers in the `fp` register space —
double-valued (single-precision values are held widened, per the ISA
FPR format). `rs`/`rt`/`ra`/`rb` operand fields are
bound to the GPR
table via `attach variables`. The `.cspec` declares the SysV-ish ppc32
ABI: args `a0..a7`, returns `a0`/`a1`, stack pointer `sp`, link `lr`,
callee-saved `sp rtoc sda r14..r31`.
