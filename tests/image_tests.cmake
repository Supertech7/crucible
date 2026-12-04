# --image generic-image CLI tests: the RV64/AArch64/x86-64 ELF64, PE32+
# (.pdata), and Mach-O (LC_FUNCTION_STARTS) fixtures are synthesized by
# make_* scripts (hand-assembled, no cross toolchain needed); the ELF32
# parity leg reuses ${DC_FIXTURE}/${DC_RAW} from the sample_elf /
# raw_bin fixtures. Included inside the Python3_FOUND block.

set(DC_RV64_ELF "${CMAKE_CURRENT_BINARY_DIR}/rv64.elf64")
# Extended RV64 fixture (same generator, second output): the difftest
# function corpus consumed by tests/ir_difftest_rv64.cpp.
set(DC_RV64_DIFFTEST_ELF "${CMAKE_CURRENT_BINARY_DIR}/rv64_difftest.elf64")
set(DC_A64_ELF "${CMAKE_CURRENT_BINARY_DIR}/aarch64.elf64")
# AArch64 IR-vs-emulator difftest fixture (own generator): the integer
# function corpus consumed by tests/ir_difftest_arm64.cpp.
set(DC_A64_DIFFTEST_ELF "${CMAKE_CURRENT_BINARY_DIR}/aarch64_difftest.elf64")
set(DC_X64_ELF "${CMAKE_CURRENT_BINARY_DIR}/x86_64.elf64")
# x86-64 IR-vs-emulator difftest fixture (own generator): the integer
# function corpus consumed by tests/ir_difftest_x64.cpp.
set(DC_X64_DIFFTEST_ELF "${CMAKE_CURRENT_BINARY_DIR}/x64_difftest.elf64")
set(DC_PE_EXE "${CMAKE_CURRENT_BINARY_DIR}/pe_pdata.exe")
set(DC_PE_CFG "${CMAKE_CURRENT_BINARY_DIR}/pe_loadcfg.exe")
set(DC_MACHO_EXE "${CMAKE_CURRENT_BINARY_DIR}/macho_funcstarts.macho")
set(DC_PE_IMP "${CMAKE_CURRENT_BINARY_DIR}/pe_imports.exe")
set(DC_MACHO_IMP "${CMAKE_CURRENT_BINARY_DIR}/macho_imports.macho")

add_test(NAME make_rv64_elf
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_rv64_elf.py"
            "${DC_RV64_ELF}" "${DC_RV64_DIFFTEST_ELF}")
set_tests_properties(make_rv64_elf PROPERTIES
    FIXTURES_SETUP rv64_elf)

add_test(NAME make_aarch64_elf
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_aarch64_elf.py"
            "${DC_A64_ELF}")
set_tests_properties(make_aarch64_elf PROPERTIES
    FIXTURES_SETUP aarch64_elf)

add_test(NAME make_aarch64_difftest
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_aarch64_difftest.py"
            "${DC_A64_DIFFTEST_ELF}")
set_tests_properties(make_aarch64_difftest PROPERTIES
    FIXTURES_SETUP aarch64_difftest)

add_test(NAME make_x64_elf
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_x64_elf.py"
            "${DC_X64_ELF}")
set_tests_properties(make_x64_elf PROPERTIES
    FIXTURES_SETUP x64_elf)

add_test(NAME make_x64_difftest
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_x64_difftest.py"
            "${DC_X64_DIFFTEST_ELF}")
set_tests_properties(make_x64_difftest PROPERTIES
    FIXTURES_SETUP x64_difftest_elf)

add_test(NAME make_pe_pdata
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_pe_pdata.py"
            "${DC_PE_EXE}")
set_tests_properties(make_pe_pdata PROPERTIES
    FIXTURES_SETUP pe_pdata)

add_test(NAME make_pe_loadcfg
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_pe_loadcfg.py"
            "${DC_PE_CFG}")
set_tests_properties(make_pe_loadcfg PROPERTIES
    FIXTURES_SETUP pe_loadcfg)

add_test(NAME make_macho_funcstarts
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_macho_funcstarts.py"
            "${DC_MACHO_EXE}")
set_tests_properties(make_macho_funcstarts PROPERTIES
    FIXTURES_SETUP macho_funcstarts)

add_test(NAME make_pe_imports
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_pe_imports.py"
            "${DC_PE_IMP}")
set_tests_properties(make_pe_imports PROPERTIES
    FIXTURES_SETUP pe_imports)

add_test(NAME make_macho_imports
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_macho_imports.py"
            "${DC_MACHO_IMP}")
set_tests_properties(make_macho_imports PROPERTIES
    FIXTURES_SETUP macho_imports)

add_test(NAME image_checks
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_image.py"
            --decomp $<TARGET_FILE:riscv-decomp>
            --rv64elf "${DC_RV64_ELF}"
            --a64elf "${DC_A64_ELF}"
            --x64elf "${DC_X64_ELF}"
            --elf "${DC_FIXTURE}"
            --raw "${DC_RAW}"
            --peexe "${DC_PE_EXE}"
            --pecfg "${DC_PE_CFG}"
            --machoexe "${DC_MACHO_EXE}"
            --peimports "${DC_PE_IMP}"
            --machoimports "${DC_MACHO_IMP}")
set_tests_properties(image_checks PROPERTIES
    FIXTURES_REQUIRED "sample_elf;raw_bin;rv64_elf;aarch64_elf;x64_elf;pe_pdata;pe_loadcfg;macho_funcstarts;pe_imports;macho_imports")

# --gdb --image live RSP checks for the 64-bit stubs: the same packet
# battery as gdb_cli (handshake/annexes/vCont/g-blob/p-P round-trips/
# Z0 breakpoint) against the AArch64, x86-64, and RV64 ELF64 fixtures,
# whose arch is auto-detected from e_machine/ELFCLASS.
add_test(NAME gdb_image_cli
    COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_gdb_image.py"
            --decomp $<TARGET_FILE:riscv-decomp>
            --a64elf "${DC_A64_ELF}"
            --x64elf "${DC_X64_ELF}"
            --rv64elf "${DC_RV64_ELF}")
set_tests_properties(gdb_image_cli PROPERTIES
    FIXTURES_REQUIRED "aarch64_elf;x64_elf;rv64_elf" TIMEOUT 90)
