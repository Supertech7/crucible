# bindings/python — nanobind `dc` module (included from the root
# CMakeLists.txt Phase-7 block only when DC_BUILD_PYTHON=ON).
#
# Expects the parent scope to have already found Python3/Python and
# nanobind (installed via find_package(nanobind) or FetchContent) and set
# DC_NB_OK. Kept in its own directory so CMAKE_IMPORT_LIBRARY_NAME can
# be overridden locally without affecting the rest of the build.

if(NOT DC_NB_OK)
    return()
endif()

# nanobind_add_module writes an import library next to the .pyd named
# after the module base ("dc") — that would collide with libdc's own
# dc.lib in the build root. Rename it; the .pyd itself still gets
# OUTPUT_NAME "dc" so `import dc` works. The module also lands in a
# python/ subdirectory for good measure.
set(CMAKE_IMPORT_LIBRARY_NAME "dcpython_implib")
nanobind_add_module(dc_python ${CMAKE_CURRENT_SOURCE_DIR}/bindings.cpp)
set_target_properties(dc_python PROPERTIES
    OUTPUT_NAME "dc"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/python")

# Static archives linked into a shared module need PIC objects on ELF
# platforms (ld: relocation R_X86_64_TPOFF32 can not be used when making
# a shared object). Target properties apply at generate time, so setting
# them here covers archives declared earlier in the root file; Windows
# ignores PIC entirely. nanobind-static is already PIC by construction.
if(NOT WIN32)
    foreach(dc_lib dc dc_x86 dc_arm dc_arch dc_zydis dc_sqlite)
        if(TARGET ${dc_lib})
            set_target_properties(${dc_lib} PROPERTIES
                POSITION_INDEPENDENT_CODE ON)
        endif()
    endforeach()
endif()

# dc_x86/dc_arm are linked so X64/AARCH64 images resolve their
# IArchBackend via static-init self-registration (same pattern as the
# riscv-decomp CLI link line).
target_link_libraries(dc_python PRIVATE dc dc_x86 dc_arm)
target_include_directories(dc_python PRIVATE
    ${CMAKE_SOURCE_DIR}/include)

# The extension lives in python/, while the build-wide dc_z3_runtime
# staging target covers only executables in the flat build root. Stage
# libz3 beside the module itself so importing the target-only build does
# not depend on PATH or on building every executable.
if(WIN32)
    add_custom_command(TARGET dc_python POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/third_party/z3/lib/libz3.dll"
            "$<TARGET_FILE_DIR:dc_python>")
endif()
