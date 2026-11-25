# --search byte-pattern tests: exercises exact/wildcard patterns, section
# filtering, malformed-pattern rejection, and --raw support. The raw blob
# is the fixture's .text extracted by make_raw.py at base 0x1000.

set(DC_SEARCH_RAW "${CMAKE_CURRENT_BINARY_DIR}/search_raw.bin")

add_test(NAME make_search_raw
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_raw.py"
            "${DC_FIXTURE}" "${DC_SEARCH_RAW}")
set_tests_properties(make_search_raw PROPERTIES
    FIXTURES_SETUP search_raw_bin
    FIXTURES_REQUIRED sample_elf)

add_test(NAME search_patterns
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_search.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --elf ${DC_FIXTURE}
            --raw ${DC_SEARCH_RAW})
set_tests_properties(search_patterns PROPERTIES
    FIXTURES_REQUIRED search_raw_bin)

# --reproj-search FILE PAT: the same pattern syntax over a .reproj
# database's stored segment bytes, plus --search-range filtering.
add_test(NAME search_db
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_search_db.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --elf ${DC_FIXTURE})
set_tests_properties(search_db PROPERTIES
    FIXTURES_REQUIRED sample_elf)
