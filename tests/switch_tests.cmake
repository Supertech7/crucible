# E2E tests for switch/jump-table recovery (owned by the switch workstream).
# Included from CMakeLists.txt inside the Python3 block; DC_FIXTURE is in scope.

add_test(NAME decompile_switchfn COMMAND $<TARGET_FILE:riscv-decomp> --func switchfn ${DC_FIXTURE})
set_tests_properties(decompile_switchfn PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\)"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_switchfn_case0 COMMAND $<TARGET_FILE:riscv-decomp> --func switchfn ${DC_FIXTURE})
set_tests_properties(decompile_switchfn_case0 PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 0:"
    FAIL_REGULAR_EXPRESSION "L_1266")

add_test(NAME decompile_switchfn_case3 COMMAND $<TARGET_FILE:riscv-decomp> --func switchfn ${DC_FIXTURE})
set_tests_properties(decompile_switchfn_case3 PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 3:"
    FAIL_REGULAR_EXPRESSION "L_127e")

add_test(NAME decompile_switchfn_default COMMAND $<TARGET_FILE:riscv-decomp> --func switchfn ${DC_FIXTURE})
set_tests_properties(decompile_switchfn_default PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "default:"
    FAIL_REGULAR_EXPRESSION "L_1286")

# The jump-table bounds check is subsumed by the switch's default arm: no
# redundant `if (a0 >=u N) goto` guard may be emitted ahead of the switch.
add_test(NAME decompile_switchfn_noguard COMMAND $<TARGET_FILE:riscv-decomp> --func switchfn ${DC_FIXTURE})
set_tests_properties(decompile_switchfn_noguard PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\)"
    FAIL_REGULAR_EXPRESSION ">=u")

add_test(NAME decompile_switchfn_flat COMMAND $<TARGET_FILE:riscv-decomp> --no-structure --func switchfn ${DC_FIXTURE})
set_tests_properties(decompile_switchfn_flat PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\)")

# A computed (non-table) indirect jump must NOT be turned into a switch.
# computed: tableless affine dispatch `jr base + (a0 & 1) * 8`. The bounded
# index (mask 1 -> two targets, both block leaders) recovers as a switch on
# the mask expression; the two-target switch then folds to a CondJump whose
# bare-return arms collapse to the source ternary.
add_test(NAME decompile_indirect COMMAND $<TARGET_FILE:riscv-decomp> --func computed ${DC_FIXTURE})
set_tests_properties(decompile_indirect PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "return a0 & 1 [?] 222 : 111"
    FAIL_REGULAR_EXPRESSION "switch \\(|goto \\*")

# swjoin: every case body ends in a jump to a shared join block that continues
# with `return a0`. Jump-to-shared-return folding turns each arm into a direct
# `return K` — even cleaner than break arms.
add_test(NAME decompile_swjoin COMMAND $<TARGET_FILE:riscv-decomp> --func swjoin ${DC_FIXTURE})
set_tests_properties(decompile_swjoin PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 0:"
)

add_test(NAME decompile_swjoin_break COMMAND $<TARGET_FILE:riscv-decomp> --func swjoin ${DC_FIXTURE})
set_tests_properties(decompile_swjoin_break PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "return 10"
    FAIL_REGULAR_EXPRESSION "break\;")

add_test(NAME decompile_swjoin_noarm COMMAND $<TARGET_FILE:riscv-decomp> --func swjoin ${DC_FIXTURE})
set_tests_properties(decompile_swjoin_noarm PROPERTIES
    FIXTURES_REQUIRED sample_elf
    FAIL_REGULAR_EXPRESSION "case 0: goto")

# swif: case 0's body was a three-block if/else diamond reconverging at the
# shared join. Path-sensitive folding now proves `a0 < 6` always true under
# case 0 (a0 == 0), so the arm collapses to its taken branch.
add_test(NAME decompile_swif COMMAND $<TARGET_FILE:riscv-decomp> --func swif ${DC_FIXTURE})
set_tests_properties(decompile_swif PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*return 2"
    FAIL_REGULAR_EXPRESSION "if \\(a0 < 6\\);case 0: goto"
)

add_test(NAME decompile_swif_break COMMAND $<TARGET_FILE:riscv-decomp> --func swif ${DC_FIXTURE})
set_tests_properties(decompile_swif_break PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "return 7"
    FAIL_REGULAR_EXPRESSION "break\;")

# swoff: the table index is `a0 - 5`; recovery should switch on `a0` and keep
# the original case labels 5..8 instead of normalized labels 0..3.
add_test(NAME decompile_swoff COMMAND $<TARGET_FILE:riscv-decomp> --func swoff ${DC_FIXTURE})
set_tests_properties(decompile_swoff PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 5:.*case 8:"
    FAIL_REGULAR_EXPRESSION "a0 - 5;case 0:"
)

add_test(NAME decompile_swoff_default COMMAND $<TARGET_FILE:riscv-decomp> --func swoff ${DC_FIXTURE})
set_tests_properties(decompile_swoff_default PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swsparse: jump-table slots 2 and 5 alias the default arm, so the recovered
# case values are the sparse set {0,1,3,4,6,7} — real labels, not 0..7 — and
# the widened enum recovery names them.
add_test(NAME decompile_swsparse COMMAND $<TARGET_FILE:riscv-decomp> --func swsparse ${DC_FIXTURE})
set_tests_properties(decompile_swsparse PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case E_swsparse_0_3:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_swsparse_enum COMMAND $<TARGET_FILE:riscv-decomp> --func swsparse ${DC_FIXTURE})
set_tests_properties(decompile_swsparse_enum PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "E_swsparse_0_3 = 3.*E_swsparse_0_7,")

# swbig: the table index is `a0 - 300`; labels 300..305 sit outside the old
# [0,255] enum window but inside the widened span, so they still recover.
add_test(NAME decompile_swbig COMMAND $<TARGET_FILE:riscv-decomp> --func swbig ${DC_FIXTURE})
set_tests_properties(decompile_swbig PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case E_swbig_0_300:.*case E_swbig_0_305:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_swbig_enum COMMAND $<TARGET_FILE:riscv-decomp> --func swbig ${DC_FIXTURE})
set_tests_properties(decompile_swbig_enum PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "E_swbig_0_300 = 300")

# swfall: case 2 falls through into default and default falls through into
# the shared join — TermKind::Fall bodies inline without `break`.
add_test(NAME decompile_swfall COMMAND $<TARGET_FILE:riscv-decomp> --func swfall ${DC_FIXTURE})
set_tests_properties(decompile_swfall PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 2:.*a0 \\+= 4.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swnest: a nested jump-table switch inside an outer case body. The inner
# dispatch must also recover (as a second switch), not degrade to goto *.
add_test(NAME decompile_swnest COMMAND $<TARGET_FILE:riscv-decomp> --func swnest ${DC_FIXTURE})
set_tests_properties(decompile_swnest PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*switch \\(a1\\).*case 0:.*return 21"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swshare: multi-block case bodies whose exits forward through a shared tail
# (`r += 10`) to the join must still inline instead of degrading to goto arms.
add_test(NAME decompile_swshare COMMAND $<TARGET_FILE:riscv-decomp> --func swshare ${DC_FIXTURE})
set_tests_properties(decompile_swshare PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 2:.*default:.*return 109"
    FAIL_REGULAR_EXPRESSION "case 2: goto|default: goto|goto \\*")

# swcmp: sparse compare chain (li+beq per case, no jump table). Four cases
# with widely scattered values recover as a switch with bare integer labels —
# the span is far beyond the enum window, so `case 300:`-style ints print.
add_test(NAME decompile_swcmp COMMAND $<TARGET_FILE:riscv-decomp> --func swcmp ${DC_FIXTURE})
set_tests_properties(decompile_swcmp PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 3:.*case 100:.*case 700:.*case -40:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*|if \\(a0 == 3\\)")

add_test(NAME decompile_swcmp_flat COMMAND $<TARGET_FILE:riscv-decomp> --no-structure --func swcmp ${DC_FIXTURE})
set_tests_properties(decompile_swcmp_flat PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 700: goto L_"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swcmpdense: five dense cases (10..14) in a compare chain — qualifies for
# enum recovery, so labels print as E_swcmpdense_0_<value> enumerators.
add_test(NAME decompile_swcmpdense COMMAND $<TARGET_FILE:riscv-decomp> --func swcmpdense ${DC_FIXTURE})
set_tests_properties(decompile_swcmpdense PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case E_swcmpdense_0_10:.*case E_swcmpdense_0_14:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_swcmpdense_enum COMMAND $<TARGET_FILE:riscv-decomp> --func swcmpdense ${DC_FIXTURE})
set_tests_properties(decompile_swcmpdense_enum PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "E_swcmpdense_0_10 = 10.*E_swcmpdense_0_14,")

# swcmpno: four cases (dense enough) but the second compare block contains a
# store — a side effect mid-dispatch — so the chain must stay an if-chain.
add_test(NAME decompile_swcmpno COMMAND $<TARGET_FILE:riscv-decomp> --func swcmpno ${DC_FIXTURE})
set_tests_properties(decompile_swcmpno PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "return 210"
    FAIL_REGULAR_EXPRESSION "switch \\(|goto \\*")

# swgrange: two signed guards (`a <s 5`, `a >=s 9`) prove the range [5,8]
# jointly — neither is a parseSwitchBound shape alone. Recovery must switch
# on the original value with real labels 5..8 and collapse both guards.
add_test(NAME decompile_swgrange COMMAND $<TARGET_FILE:riscv-decomp> --func swgrange ${DC_FIXTURE})
set_tests_properties(decompile_swgrange PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 5:.*case 8:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_swgrange_flat COMMAND $<TARGET_FILE:riscv-decomp> --no-structure --func swgrange ${DC_FIXTURE})
set_tests_properties(decompile_swgrange_flat PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 5: goto")

# swgrangeu: the same two-guard shape under unsigned compares (bltu/bgeu).
add_test(NAME decompile_swgrangeu COMMAND $<TARGET_FILE:riscv-decomp> --func swgrangeu ${DC_FIXTURE})
set_tests_properties(decompile_swgrangeu PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 5:.*case 8:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swpic: PIC/offset jump table — entries are offsets relative to an auipc
# anchor; recovery must add the anchor back to get absolute targets.
add_test(NAME decompile_swpic COMMAND $<TARGET_FILE:riscv-decomp> --func swpic ${DC_FIXTURE})
set_tests_properties(decompile_swpic PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 0:.*case 3:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swmask: `a & 7` is mask-bounded, so the eight-slot table needs no range
# proof. The redundant bounds check is NOT collapsed — it is a real guard
# feeding the default arm — and the recovered switch dispatches on `a0 & 7`.
add_test(NAME decompile_swmask COMMAND $<TARGET_FILE:riscv-decomp> --func swmask ${DC_FIXTURE})
set_tests_properties(decompile_swmask PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0 & 7\\).*case E_swmask_0_7:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swmask guard: the bounds check structures as a negated `if` wrapping the
# whole switch (inverted-guard structuring — `if (c) goto join` over a
# region that flows into join becomes `if (!c) { region } join`) instead of
# a forward `goto` ahead of the dispatch. The shared return tail keeps its
# label; the guard comparison must be the negated `<` form.
add_test(NAME decompile_swmask_guard COMMAND $<TARGET_FILE:riscv-decomp> --func swmask ${DC_FIXTURE})
set_tests_properties(decompile_swmask_guard PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "a0\\) < \\(uint32_t\\)\\(8\\)\\)\\) \\{\n    switch \\(a0 & 7\\)")

# swdup: table slots 2 and 3 alias the same case body. Adjacent
# duplicates emit as grouped labels — `case 2: case 3:` on consecutive
# lines — with the body inlined exactly once and no goto arm at all.
add_test(NAME decompile_swdup COMMAND $<TARGET_FILE:riscv-decomp> --func swdup ${DC_FIXTURE})
set_tests_properties(decompile_swdup PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 2:\n    case 3:"
    FAIL_REGULAR_EXPRESSION "goto \\*|case 2: goto|case 3: goto")

add_test(NAME decompile_swdup_body COMMAND $<TARGET_FILE:riscv-decomp> --func swdup ${DC_FIXTURE})
set_tests_properties(decompile_swdup_body PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 3:\n      return a0 \\+ 103"
    FAIL_REGULAR_EXPRESSION "goto \\*")

# swdupna: NON-adjacent duplicate — slots 1 and 3 alias a tiny shared
# body with case 2's body between them, so labels cannot group. The
# transactional duplication probe re-emits the small goto-free body
# under `case 3:` (identical statements, same join) instead of a goto.
add_test(NAME decompile_swdupna COMMAND $<TARGET_FILE:riscv-decomp> --func swdupna ${DC_FIXTURE})
set_tests_properties(decompile_swdupna PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 3:\n      return a0 \\+ 102"
    FAIL_REGULAR_EXPRESSION "goto \\*|case 3: goto")

# swdupnb: near-miss — slots 1 and 3 alias a shared multi-block body
# whose exits land on TWO distinct side-effect tails (F1/F2). Any copy
# would need `goto`s, so the probe vetoes and case 3 stays a `goto` arm
# onto the representative's retrofitted label.
add_test(NAME decompile_swdupnb COMMAND $<TARGET_FILE:riscv-decomp> --func swdupnb ${DC_FIXTURE})
set_tests_properties(decompile_swdupnb PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 3: goto L_"
    FAIL_REGULAR_EXPRESSION "goto \\*|case 1: goto")

# swdupm: slots 1 and 2 alias a shared multi-block body whose exits land
# on TWO distinct non-join blocks (F1/F2, both with outside predecessors
# and side effects so they survive tail folding). Adjacent duplicates
# group into `case 1: case 2:`; the body still inlines once inside the
# grouped arm and F1/F2 are emitted once after the switch.
add_test(NAME decompile_swdupm COMMAND $<TARGET_FILE:riscv-decomp> --func swdupm ${DC_FIXTURE})
set_tests_properties(decompile_swdupm PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 1:\n    case 2:"
    FAIL_REGULAR_EXPRESSION "goto \\*|case 1: goto|case 2: goto")

# swcone: case 1's exit is a shared conditional diamond (also reached
# from default, so it sits outside the body's private region) whose
# every path reaches the join — the bounded exit-cone proof inlines the
# whole diamond inside the arm. default reaches the same diamond through
# a `goto` onto the label retrofitted inside case 1's arm.
add_test(NAME decompile_swcone COMMAND $<TARGET_FILE:riscv-decomp> --func swcone ${DC_FIXTURE})
set_tests_properties(decompile_swcone PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 1:.*a0 \\+= 1;.*if \\(\\*sp >= 0\\).*a0 \\+= 10;.*a0 -= 1;.*break;.*default:.*goto L_1d48")

# swconem: the same diamond's else arm escapes into the default arm
# instead of reaching the join, so the all-paths proof fails — the
# shared diamond stays outside the switch and bodies exit through `goto`
# onto its retrofitted label. Each arm still inlines its private prefix.
add_test(NAME decompile_swconem COMMAND $<TARGET_FILE:riscv-decomp> --func swconem ${DC_FIXTURE})
set_tests_properties(decompile_swconem PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 1:.*a0 \\+= 1;.*goto L_1ddc.*default:.*a0 = -1;.*goto L_1ddc"
    FAIL_REGULAR_EXPRESSION "case [0-9]: goto|default: goto")

# swft: inter-case fallthrough through a MULTI-block private region —
# case 1's two blocks exit only into case 2's entry, so the arm emits
# both adds with no break/goto; C fallthrough into `case 2:` is exact.
add_test(NAME decompile_swft COMMAND $<TARGET_FILE:riscv-decomp> --func swft ${DC_FIXTURE})
set_tests_properties(decompile_swft PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 1:.*a0 \\+= 2;.*a0 \\+= 3;\n    case 2:"
    FAIL_REGULAR_EXPRESSION "goto \\*|case 1: goto")

# swftm: near-miss — same body, but its exit lands on default (non-adjacent:
# case 2's label intervenes), so the arm inlines its blocks then emits a
# `goto` onto the label retrofitted inside the default arm instead of
# falling through.
add_test(NAME decompile_swftm COMMAND $<TARGET_FILE:riscv-decomp> --func swftm ${DC_FIXTURE})
set_tests_properties(decompile_swftm PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 1:.*a0 \\+= 2;.*a0 \\+= 3;.*goto L_1ed4.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*|case 1: goto")

# swchain6: FIVE signed guard blocks jointly prove the index range [3,5] —
# beyond the old fixed 4-link guard-chain cap. The bounds are pairwise
# non-redundant and the outermost guard carries the essential lower
# bound, so any truncation leaves the index unbounded below: recovery
# exercises the adaptive deep-chain walk and all five guards must
# collapse into the dispatch.
add_test(NAME decompile_swchain6 COMMAND $<TARGET_FILE:riscv-decomp> --func swchain6 ${DC_FIXTURE})
set_tests_properties(decompile_swchain6 PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 3:.*case 4:.*case 5:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_swchain6_flat COMMAND $<TARGET_FILE:riscv-decomp> --no-structure --func swchain6 ${DC_FIXTURE})
set_tests_properties(decompile_swchain6_flat PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 3: goto")

# swchain6n: near-miss twin — guard g1 bounds a1 instead of a0, so the
# five-link chain collects but its DNF proof fails. Recovery must refuse:
# no switch, the computed goto survives.
add_test(NAME decompile_swchain6n COMMAND $<TARGET_FILE:riscv-decomp> --func swchain6n ${DC_FIXTURE})
set_tests_properties(decompile_swchain6n PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "swchain6n"
    FAIL_REGULAR_EXPRESSION "switch \\(")

# swmid: NON-LEADER table target. Case 1's table slot points into the
# MIDDLE of the case-0 block (case 0 falls through into case 1's body
# with no terminator between), so the raw CFG has no leader at the case-1
# entry. Recovery must split the host block at the instruction boundary
# before admitting the arm. The split is semantics-critical: entering at
# the mid-block address skips case 0's `r += 1`, so case 1 must yield
# a0 + 102 — NOT the a0 + 103 the fall-through path computes.
add_test(NAME decompile_swmid COMMAND $<TARGET_FILE:riscv-decomp> --func swmid ${DC_FIXTURE})
set_tests_properties(decompile_swmid PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "switch \\(a0\\).*case 0:.*case 1:.*case 2:.*default:"
    FAIL_REGULAR_EXPRESSION "goto \\*")

add_test(NAME decompile_swmid_midcase COMMAND $<TARGET_FILE:riscv-decomp> --func swmid ${DC_FIXTURE})
set_tests_properties(decompile_swmid_midcase PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "case 1:.*return a0 \\+ 102"
    FAIL_REGULAR_EXPRESSION "case 1:.*return a0 \\+ 103")

# swmidn: near-miss twin — identical layout including the mid-block table
# target, but the bounds check constrains a1 instead of a0. No attempt can
# prove the index range, so recovery must refuse: the computed goto
# survives and no gratuitous block split may appear either.
add_test(NAME decompile_swmidn COMMAND $<TARGET_FILE:riscv-decomp> --func swmidn ${DC_FIXTURE})
set_tests_properties(decompile_swmidn PROPERTIES
    FIXTURES_REQUIRED sample_elf
    PASS_REGULAR_EXPRESSION "goto \\*"
    FAIL_REGULAR_EXPRESSION "switch \\(")
