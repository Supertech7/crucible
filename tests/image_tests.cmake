# --image generic-image CLI tests: the RV64/AArch64/x86-64 ELF64 fixtures
# are synthesized by make_*_elf.py (hand-assembled, no cross toolchain
# needed); the ELF32 parity leg reuses ${DC_FIXTURE}/${DC_RAW} from the
# sample_elf / raw_bin fixtures. Included inside the Python3_FOUND block.

set(DC_RV64_ELF "${CMAKE_CURRENT_BINARY_DIR}/rv64.elf64")
set(DC_A64_ELF "${CMAKE_CURRENT_BINARY_DIR}/aarch64.elf64")
set(DC_X64_ELF "${CMAKE_CURRENT_BINARY_DIR}/x86_64.elf64")

add_test(NAME make_rv64_elf
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_rv64_elf.py"
            "${DC_RV64_ELF}")
set_tests_properties(make_rv64_elf PROPERTIES
    FIXTURES_SETUP rv64_elf)

add_test(NAME make_aarch64_elf
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_aarch64_elf.py"
            "${DC_A64_ELF}")
set_tests_properties(make_aarch64_elf PROPERTIES
    FIXTURES_SETUP aarch64_elf)

add_test(NAME make_x64_elf
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_x64_elf.py"
            "${DC_X64_ELF}")
set_tests_properties(make_x64_elf PROPERTIES
    FIXTURES_SETUP x64_elf)

add_test(NAME image_checks
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_image.py"
            --decomp $<TARGET_FILE:riscv-decomp>
            --rv64elf "${DC_RV64_ELF}"
            --a64elf "${DC_A64_ELF}"
            --x64elf "${DC_X64_ELF}"
            --elf "${DC_FIXTURE}"
            --raw "${DC_RAW}")
set_tests_properties(image_checks PROPERTIES
    FIXTURES_REQUIRED sample_elf raw_bin rv64_elf aarch64_elf x64_elf)
