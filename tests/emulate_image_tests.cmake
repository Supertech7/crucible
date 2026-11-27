# --image --emulate e2e tests (AArch64/x86-64 engines + RV32 leg).
# check_emulate_image.py synthesizes its own raw fixtures in a temp
# dir; only the RV32 parity leg borrows ${DC_RAW} (raw_bin fixture).

add_test(NAME emulate_image_checks
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_emulate_image.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --raw "${DC_RAW}")
set_tests_properties(emulate_image_checks PROPERTIES
    FIXTURES_REQUIRED raw_bin)
