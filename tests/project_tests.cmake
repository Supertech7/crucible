# E2E tests for --save/--load project files (project-workstream).
# Included OPTIONAL from the top-level CMakeLists inside the Python3 block;
# ${DC_FIXTURE} is in scope, ${DC_STRIPPED} when stripped_tests.cmake ran.

set(DC_PROJECT_CHECK "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_project.py")

# Fixture with undefined externals (ext_fn/ext_obj) for the external-rename
# persistence checks.
set(DC_EXTERN "${CMAKE_CURRENT_BINARY_DIR}/extern.elf")
add_test(NAME make_extern
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_extern.py"
            "${DC_EXTERN}")
set_tests_properties(make_extern PROPERTIES FIXTURES_SETUP extern_elf)

set(DC_PROJECT_ARGS
    COMMAND ${Python3_EXECUTABLE} ${DC_PROJECT_CHECK}
        --decomp $<TARGET_FILE:riscv-decomp>
        --elf ${DC_FIXTURE}
        --extern "${DC_EXTERN}")

if(DEFINED DC_STRIPPED)
    list(APPEND DC_PROJECT_ARGS --stripped "${DC_STRIPPED}")
endif()

add_test(NAME project_save_load ${DC_PROJECT_ARGS})
set(DC_PROJECT_FIXTURES sample_elf extern_elf)
if(DEFINED DC_STRIPPED)
    list(APPEND DC_PROJECT_FIXTURES stripped_elf)
endif()
set_tests_properties(project_save_load PROPERTIES
    FIXTURES_REQUIRED "${DC_PROJECT_FIXTURES}")
