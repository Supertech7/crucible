# Raw-binary (--raw) tests: raw.bin is the fixture's .text extracted to a
# flat blob, loaded at base 0x1000 so addresses match the ELF fixture.

set(DC_RAW "${CMAKE_CURRENT_BINARY_DIR}/raw.bin")

add_test(NAME make_raw
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_raw.py"
            "${DC_FIXTURE}" "${DC_RAW}")
set_tests_properties(make_raw PROPERTIES
    FIXTURES_SETUP raw_bin
    FIXTURES_REQUIRED sample_elf)

# Function discovery on a symbol-less flat image synthesizes sub_<hex>
# names at the same addresses as the ELF fixture.
add_test(NAME raw_list
    COMMAND $<TARGET_FILE:riscv-decomp> --raw 0x1000 --list "${DC_RAW}")
set_tests_properties(raw_list PROPERTIES
    FIXTURES_REQUIRED raw_bin
    PASS_REGULAR_EXPRESSION "0x00001000.*sub_1000.*0x00001018.*sub_1018"
)

# --emulate runs raw images too: the fabricated section becomes the
# emulator's code region; sum_to(10) == 55.
add_test(NAME raw_emulate
    COMMAND $<TARGET_FILE:riscv-decomp> --raw 0x1000 --emulate 0x1018 10 "${DC_RAW}")
set_tests_properties(raw_emulate PROPERTIES
    FIXTURES_REQUIRED raw_bin
    PASS_REGULAR_EXPRESSION "a0 = 0x00000037")

# A discovered function decompiles under its synthesized name.
add_test(NAME raw_decompile
    COMMAND $<TARGET_FILE:riscv-decomp> --raw 0x1000 --func sub_1018 "${DC_RAW}")
set_tests_properties(raw_decompile PROPERTIES
    FIXTURES_REQUIRED raw_bin
    PASS_REGULAR_EXPRESSION "sub_1018"
    FAIL_REGULAR_EXPRESSION "error")

# Deep self-referential load chains must stay within the expression-depth
# budget instead of exhausting the printer stack (MSVC hits the 1 MiB stack
# reserve at roughly 20 chained loads without the budget/hardening).
add_test(NAME raw_deep_chain
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_deep_chain.py"
            --decomp $<TARGET_FILE:riscv-decomp>)
set_tests_properties(raw_deep_chain PROPERTIES
    PASS_REGULAR_EXPRESSION "deep-chain regression checks passed"
    TIMEOUT 30)

# A chain of 600 conditional-return blocks: the structurer recurses once per
# block, and without its nesting cap MSVC exhausts the 1 MiB stack reserve at
# roughly 300 blocks.
add_test(NAME raw_branch_chain
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_branch_chain.py"
            --decomp $<TARGET_FILE:riscv-decomp>)
set_tests_properties(raw_branch_chain PROPERTIES
    PASS_REGULAR_EXPRESSION "branch-chain regression checks passed"
    TIMEOUT 60)

# One 80,000-instruction block: per-block passes must stay linear in the
# statement count. The same-register assignment merge used to erase from the
# middle of the block per merge, which took minutes at this size; linear
# passes finish in a few seconds.
add_test(NAME raw_long_block
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_deep_chain.py"
            --decomp $<TARGET_FILE:riscv-decomp> --count 80000)
set_tests_properties(raw_long_block PROPERTIES
    PASS_REGULAR_EXPRESSION "deep-chain regression checks passed"
    TIMEOUT 60)
