# E2E tests for --reproj/--reproj-info (.reproj project database CLI).
# Included OPTIONAL from the top-level CMakeLists inside the Python3 block;
# ${DC_FIXTURE} and ${DC_RAW} (raw_tests.cmake) are in scope.

set(DC_REPROJ_CHECK "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_reproj.py")

if(DEFINED DC_RAW)
    add_test(NAME reproj_cli COMMAND ${Python3_EXECUTABLE} ${DC_REPROJ_CHECK}
        --decomp $<TARGET_FILE:riscv-decomp>
        --elf ${DC_FIXTURE}
        --raw "${DC_RAW}")
    set_tests_properties(reproj_cli PROPERTIES
        FIXTURES_REQUIRED "sample_elf;raw_bin")
endif()
