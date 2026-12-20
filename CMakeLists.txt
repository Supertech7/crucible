cmake_minimum_required(VERSION 3.25)
project(riscv_decomp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(dc
    src/ir.cpp
    src/arch.cpp
    src/archive.cpp
    src/coff.cpp
    src/elf.cpp
    src/elf64.cpp
    src/firmware.cpp
    src/firmware_profiles.cpp
    src/image.cpp
    src/pe.cpp
    src/macho.cpp
    src/riscv.cpp
    src/riscv_asm.cpp
    src/cfg.cpp
    src/metrics.cpp
    src/passes.cpp
    src/passes/detail_ssa.cpp
    src/passes/detail_facts.cpp
    src/passes/detail_recovery.cpp
    src/passes/detail_cse.cpp
    src/passes/detail_eval.cpp
    src/passes/detail_misc.cpp
    src/passes/arith.cpp
    src/passes/simplify.cpp
    src/passes/frame.cpp
    src/passes/switch.cpp
    src/passes/type_inference.cpp
    src/passes/rust_types.cpp
    src/passes/ssa_versions.cpp
    src/passes/emit_prep.cpp
    src/passes/cse.cpp
    src/passes/calls.cpp
    src/passes/constseq.cpp
    src/passes/unflatten.cpp
    src/passes/mbam.cpp
    src/passes/opaque_predicates.cpp
    src/passes/deobf_cfg.cpp
    src/passes/callconsts.cpp
    src/passes/retconsts.cpp
    src/passes/alias.cpp
    src/emit.cpp
    src/emit/emit_types.cpp
    src/emit/emit_recover.cpp
    src/emit/emit_bitfield.cpp
    src/emit/emit_structs.cpp
    src/emit/emit_print.cpp
    src/emit/emit_emit.cpp
    src/emit/emit_doc.cpp
    src/dwarf.cpp
    src/ehframe.cpp
    src/pdb.cpp
    src/ssa.cpp
    src/ir_path_emu.cpp
    src/interp.cpp
    src/string_deobf.cpp
    src/project.cpp
    src/mcp.cpp
    src/db.cpp
    src/disasm.cpp
    src/demangle.cpp
    src/typefactory.cpp
    src/cheader.cpp
    src/gopcln.cpp
    src/rust.cpp
    src/rtti.cpp
    src/vtable.cpp
    src/retypes.cpp
    src/sig.cpp
    src/search.cpp
    src/entropy.cpp
    src/resig.cpp
    src/gdbrsp.cpp
    src/gdbtcp.cpp
    src/win32_debugger.cpp
    src/ptrace_debugger.cpp
    src/smt.cpp
    src/smt_expr.cpp
)
option(DC_USE_PCH "Enable precompiled headers for core dc library" OFF)
if(DC_USE_PCH)
    target_precompile_headers(dc PRIVATE
        <memory>
        <string>
        <vector>
        <unordered_map>
        <unordered_set>
        <cstdint>
    )
endif()

target_include_directories(dc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite)

# Vendored SQLite 3.51.1 amalgamation (public domain) backing the .reproj
# program database (dc_db, BUILD_PLAN Phase 1 WS2). Compiled as C; extension
# loading and FTS/RTREE are omitted — the DB layer uses plain tables only.
enable_language(C)
add_library(dc_sqlite STATIC third_party/sqlite/sqlite3.c)
target_compile_definitions(dc_sqlite PRIVATE
    SQLITE_THREADSAFE=1
    SQLITE_OMIT_LOAD_EXTENSION)
target_include_directories(dc_sqlite PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite)
target_link_libraries(dc PRIVATE dc_sqlite)

# Vendored Z3 5.4.1 (MIT, prebuilt binaries — see third_party/z3/README.md
# for provenance and the VERSION pin). The binary artifacts themselves are
# NOT stored in git (they dominated the repository pack); configure
# downloads them from the pinned upstream release when missing and
# SHA256-verifies the extracted bits against the artifacts that were
# originally vendored. Artifacts already present are trusted as-is, so
# offline reconfigures and deliberate local z3 swaps keep working.
set(DC_Z3_LIBDIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/lib")
if(WIN32)
    set(DC_Z3_ASSET "z3-5.4.1-x64-win")
    set(DC_Z3_ARTIFACTS libz3.dll libz3.lib)
    set(DC_Z3_SHA256_libz3_dll "6b1ff40d6b87076eefc21c215e394ebe38d0af05ed0d8d42f4c606a608bafd3d")
    set(DC_Z3_SHA256_libz3_lib "c2f077d4983c1745f59f8b57d73df6258394ff054e00d3df09e758780cc51cd7")
else()
    set(DC_Z3_ASSET "z3-5.4.1-x64-glibc-2.39")
    set(DC_Z3_ARTIFACTS libz3.so)
    # Pin is the upstream artifact, not the formerly vendored .so: the
    # vendored copy was this same build with the symbol table stripped.
    set(DC_Z3_SHA256_libz3_so "139a7a93c9a1cb7171ba500cc63efc505f08df412eb039b093ac2a27313085e3")
endif()
set(DC_Z3_MISSING "")
foreach(dc_z3_a IN LISTS DC_Z3_ARTIFACTS)
    if(NOT EXISTS "${DC_Z3_LIBDIR}/${dc_z3_a}")
        list(APPEND DC_Z3_MISSING "${dc_z3_a}")
    endif()
endforeach()
if(DC_Z3_MISSING)
    set(DC_Z3_DLDIR "${CMAKE_BINARY_DIR}/_z3fetch")
    set(DC_Z3_ZIP "${DC_Z3_DLDIR}/${DC_Z3_ASSET}.zip")
    file(REMOVE_RECURSE "${DC_Z3_DLDIR}")
    file(MAKE_DIRECTORY "${DC_Z3_DLDIR}")
    message(STATUS "Fetching libz3 (${DC_Z3_MISSING}) from pinned release ${DC_Z3_ASSET}")
    file(DOWNLOAD
        "https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/${DC_Z3_ASSET}.zip"
        "${DC_Z3_ZIP}" STATUS dc_z3_st TIMEOUT 600 SHOW_PROGRESS)
    list(GET dc_z3_st 0 dc_z3_rc)
    list(GET dc_z3_st 1 dc_z3_msg)
    if(NOT dc_z3_rc EQUAL 0)
        file(REMOVE_RECURSE "${DC_Z3_DLDIR}")
        message(FATAL_ERROR
            "libz3 download failed: ${dc_z3_msg}. Manually download "
            "https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/${DC_Z3_ASSET}.zip "
            "and copy bin/libz3.* into third_party/z3/lib/")
    endif()
    foreach(dc_z3_a IN LISTS DC_Z3_MISSING)
        execute_process(
            COMMAND ${CMAKE_COMMAND} -E tar xf "${DC_Z3_ZIP}" -- "${DC_Z3_ASSET}/bin/${dc_z3_a}"
            WORKING_DIRECTORY "${DC_Z3_DLDIR}"
            RESULT_VARIABLE dc_z3_tar_rc)
        if(dc_z3_tar_rc)
            message(FATAL_ERROR "extracting ${dc_z3_a} from the z3 release zip failed")
        endif()
        file(COPY "${DC_Z3_DLDIR}/${DC_Z3_ASSET}/bin/${dc_z3_a}" DESTINATION "${DC_Z3_LIBDIR}")
        string(REPLACE "." "_" dc_z3_key "${dc_z3_a}")
        file(SHA256 "${DC_Z3_LIBDIR}/${dc_z3_a}" dc_z3_got)
        if(NOT dc_z3_got STREQUAL DC_Z3_SHA256_${dc_z3_key})
            file(REMOVE "${DC_Z3_LIBDIR}/${dc_z3_a}")
            message(FATAL_ERROR
                "${dc_z3_a} hash mismatch: got ${dc_z3_got}, expected ${DC_Z3_SHA256_${dc_z3_key}}")
        endif()
    endforeach()
    file(REMOVE_RECURSE "${DC_Z3_DLDIR}")
endif()

# Always-on: the dc/smt.hpp wrapper
# is part of the dc library surface for solver-backed path analysis.
# Windows links the import lib + a build-wide target copies libz3.dll
# next to the exes; Linux links libz3.so and propagates an rpath to it.
add_library(z3 SHARED IMPORTED)
if(WIN32)
    set_target_properties(z3 PROPERTIES
        IMPORTED_IMPLIB "${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/lib/libz3.lib"
        IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/lib/libz3.dll")
else()
    set_target_properties(z3 PROPERTIES
        IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/lib/libz3.so"
        # Every exe links dc -> z3 transitively and gets a DT_NEEDED on
        # libz3.so even if it never calls the solver; give all consumers
        # an rpath to the vendored lib so nothing needs installing.
        INTERFACE_LINK_OPTIONS "LINKER:-rpath,${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/lib")
endif()
set_target_properties(z3 PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/include")
# PUBLIC (not PRIVATE): include/dc/smt.hpp is a public dc header that
# includes <z3.h>, so consumers need z3's include dir and link line too.
target_link_libraries(dc PUBLIC z3)
if(WIN32)
    # libz3 is an IMPORTED SHARED lib; CMake does not stage the dll, and
    # every exe links dc transitively. All targets output flat into the
    # build dir, so one copy covers them (same trick as the MinGW
    # runtime dll copies below).
    add_custom_target(dc_z3_runtime ALL
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/third_party/z3/lib/libz3.dll"
            "${CMAKE_BINARY_DIR}")
    add_dependencies(dc_z3_runtime z3)
endif()

# Phase-2 architecture backend abstraction (BUILD_PLAN WS1): the
# IArchBackend interface plus the RV32 adapter under libs/dc_arch/.
# Pure addition — no pipeline code consumes it yet (Phase-2c/d does the
# rewiring). Links dc for decodeInsn/liftInsn/disasmText/assembleBlock.
add_library(dc_arch STATIC
    libs/dc_arch/src/rv32_backend.cpp
    libs/dc_arch/src/rv64_backend.cpp
    libs/dc_arch/src/rv64_decode.cpp
    libs/dc_arch/src/rv64_lift.cpp
    libs/dc_arch/src/rv64_asm.cpp)
target_include_directories(dc_arch PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_arch/include)
target_link_libraries(dc_arch PUBLIC dc)

# cfg.cpp dispatches decode/lift/formatInsn through IArchBackend
# (backendFor(view.arch())), so dc consumes dc_arch — while dc_arch's
# RV32 adapter delegates back into dc's riscv.cpp/riscv_asm.cpp. The two
# static libs are mutually dependent; CMake repeats them on consumer
# link lines as needed (dc -> dc_arch -> dc resolves for exe/test links).
target_link_libraries(dc PRIVATE dc_arch)

# src/gdbtcp.cpp: Winsock2 for the GDB RSP TCP transport on Windows.
if(WIN32)
    target_link_libraries(dc PRIVATE ws2_32)
endif()

# x86-64 backend (Phase 2): Zydis decoder/formatter (vendored
# single-file amalgamation, MIT — see third_party/zydis/LICENSE) plus
# the dc_x86 IArchBackend adapter under libs/dc_x86/. Zydis.c is plain
# C (the amalgamation also supports C++, but C keeps its warnings and
# compile time down). dc_x86 links dc_arch for the backend interface
# and dc for ArchInfo/IR; it self-registers with backendFor() via
# registerArchBackend — dc_arch cannot reference dc_x86 symbols (that
# would be a static-lib cycle), see libs/dc_x86/src/x64_backend.cpp.
add_library(dc_zydis STATIC third_party/zydis/Zydis.c)
target_include_directories(dc_zydis PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zydis)
# Without ZYDIS_STATIC_BUILD the amalgamation marks every API
# __declspec(dllimport) and the definitions fail to compile; PUBLIC so
# dc_x86 sources see the same non-dllimport declarations.
target_compile_definitions(dc_zydis PUBLIC ZYDIS_STATIC_BUILD)

add_library(dc_x86 STATIC
    libs/dc_x86/src/x64_decode.cpp
    libs/dc_x86/src/x64_lift.cpp
    libs/dc_x86/src/x64_backend.cpp)
target_link_libraries(dc_x86 PUBLIC dc_arch dc_zydis)

# AArch64 backend: hand-rolled A64 decoder/disassembler + IR lifter +
# IArchBackend adapter under libs/dc_arm (no external decoder library).
# Self-registers with backendFor() via registerArchBackend, same pattern
# as dc_x86.
add_library(dc_arm STATIC
    libs/dc_arm/src/arm64_decode.cpp
    libs/dc_arm/src/arm64_lift.cpp
    libs/dc_arm/src/arm64_backend.cpp)
target_include_directories(dc_arm PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_arm/include)
target_link_libraries(dc_arm PUBLIC dc_arch)

if(MSVC)
    target_compile_options(dc PRIVATE /W4)
    target_compile_options(dc_arch PRIVATE /W4)
    target_compile_options(dc_x86 PRIVATE /W4)
    target_compile_options(dc_arm PRIVATE /W4)
else()
    target_compile_options(dc PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(dc_arch PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(dc_x86 PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(dc_arm PRIVATE -Wall -Wextra -Wpedantic)
    # libs/dc_arm's arm64_asm.hpp spells the bounded sscanf as sscanf_s
    # (MSVC name); its only call site uses %u conversions exclusively,
    # so plain sscanf is a drop-in on POSIX hosts. PUBLIC so test exes
    # that include the header get the same alias.
    target_compile_definitions(dc_arm PUBLIC sscanf_s=sscanf)
endif()

add_executable(riscv-decomp
    src/main.cpp
    src/cli/argparse.cpp
    src/cli/callgraph.cpp
    src/cli/search.cpp
    src/cli/heuristics.cpp
    src/cli/output.cpp
    src/cli/pipeline.cpp
    src/cli/imagepipe.cpp
    src/cli/reproj.cpp
    src/cli/dbemit.cpp
    src/cli/pdbpipe.cpp
    src/cli/unpackcli.cpp
    src/cli/sarif.cpp
    src/cli/metadb.cpp
)
# dc_x86 is linked so --image can decompile x86-64 BinaryImages and
# dc_arm for AArch64 Mach-O/PE images: each backend self-registers with
# backendFor() from a static initializer (imagepipe.cpp touches the
# backend singletons to force the static-lib objects to be pulled).
# dc_arm_emu/dc_x64_emu/dc_rv64_emu provide the Arm64Emu/X64Emu/Rv64Emu
# execution engines behind --image --emulate/--gdb (defined later in this
# file; CMake resolves target names at generate time).
target_link_libraries(riscv-decomp PRIVATE dc dc_x86 dc_arm dc_arm_emu
                                        dc_x64_emu dc_rv64_emu dc_gdbemu
                                        dc_unpack dc_sleigh)

if(MINGW)
    # Keep the tools self-contained when built with the MinGW toolchain.
    target_link_options(riscv-decomp PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET riscv-decomp POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:riscv-decomp>")
endif()

# Emit the Crucible-branded CLI binary alongside the legacy riscv-decomp
# executable so both names stay available without breaking existing scripts,
# MCP configs, ctest suites, or DebugDock.
add_custom_command(TARGET riscv-decomp POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:riscv-decomp>"
        "$<TARGET_FILE_DIR:riscv-decomp>/crucible${CMAKE_EXECUTABLE_SUFFIX}"
    COMMENT "Creating crucible CLI binary alias alongside riscv-decomp")

enable_testing()

add_executable(dc_tests tests/tests.cpp tests/stripped_tests.cpp tests/switch_tests.cpp tests/db_tests.cpp)
target_link_libraries(dc_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_tests>")
endif()
add_test(NAME dc_tests COMMAND dc_tests)

# Standalone DWARF parser tests (pre-DWARF5 line/info headers, .debug_loc,
# malformed-input hardening). Separate executable: the shared dc_tests
# harness is owned by another workstream.
add_executable(dc_dwarf_tests tests/dwarf_tests.cpp)
target_link_libraries(dc_dwarf_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_dwarf_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_dwarf_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_dwarf_tests>")
endif()
add_test(NAME dc_dwarf_tests COMMAND dc_dwarf_tests)

# .eh_frame/.gcc_except_table landing-pad parser tests (synthetic CIE/FDE
# + LSDA call-site fixtures, malformed-input hardening, emit annotation).
# Separate executable like dc_dwarf_tests — the shared harness is owned
# elsewhere.
add_executable(dc_ehframe_tests tests/ehframe_tests.cpp)
target_link_libraries(dc_ehframe_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_ehframe_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_ehframe_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ehframe_tests>")
endif()
add_test(NAME dc_ehframe_tests COMMAND dc_ehframe_tests)

# Emulation-backed and constant-arg string deobfuscation tests
# (dc/string_deobf.hpp). Standalone in-memory ProgramView — no fixtures needed.
add_executable(dc_string_deobf_tests tests/string_deobf_tests.cpp)
target_link_libraries(dc_string_deobf_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_string_deobf_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_string_deobf_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_string_deobf_tests>")
endif()
add_test(NAME dc_string_deobf_tests COMMAND dc_string_deobf_tests)

# IArchBackend tests (Phase 2 WS1): RV32 adapter decode/format/lift/
# assemble round-trips and the backendFor() registry. Separate executable
# like dc_dwarf_tests — the shared dc_tests harness is owned elsewhere.
add_executable(dc_arch_tests tests/arch_backend_tests.cpp)
target_link_libraries(dc_arch_tests PRIVATE dc_arch)
if(MINGW)
    target_link_options(dc_arch_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_arch_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_arch_tests>")
endif()
add_test(NAME dc_arch_tests COMMAND dc_arch_tests)

# PtraceDebuggerBackend runtime test (src/ptrace_debugger.cpp): needs a
# real ptrace(2)-capable Linux kernel, so the whole block is Linux-only.
# The fixture is built -O0 -fno-omit-frame-pointer so `call foo` sites
# and the rbp frame chain survive; the smoke binary finds the callsites
# itself (E8 rel32 scan), so no objdump/nm fixture plumbing is needed.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(dc_ptrace_target tests/ptrace_target.c)
    target_compile_options(dc_ptrace_target PRIVATE
        -O0 -g -fno-omit-frame-pointer)
    # Second-stage image for the smoke test's exec-follow phase:
    # ptrace_target "exec" mode execl()s this; the backend must
    # reload symbols/loadBias on PTRACE_EVENT_EXEC.
    add_executable(dc_ptrace_exec_helper tests/ptrace_exec_helper.c)
    target_compile_options(dc_ptrace_exec_helper PRIVATE
        -O0 -g -fno-omit-frame-pointer)
    add_executable(dc_ptrace_smoke tests/ptrace_smoke.cpp)
    target_link_libraries(dc_ptrace_smoke PRIVATE dc)
    if(MINGW)
        target_link_options(dc_ptrace_smoke PRIVATE
            -static-libgcc -static-libstdc++)
    endif()
    add_test(NAME dc_ptrace_smoke
        COMMAND dc_ptrace_smoke $<TARGET_FILE:dc_ptrace_target>)
endif()

# Auto-analysis engine tests (dc_disasm slice 1): needs the sample.elf
# fixture, so it is a separate executable gated on FIXTURES_REQUIRED.
add_executable(dc_disasm_tests tests/disasm_tests.cpp)
target_link_libraries(dc_disasm_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_disasm_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_disasm_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_disasm_tests>")
endif()

# ProgramView/ImageProgramView parity tests (Phase-2 prerequisite): the
# format-agnostic view must reproduce ElfFile pipeline results on the
# sample.elf fixture — same gating as dc_disasm_tests.
add_executable(dc_program_view_tests tests/program_view_tests.cpp)
target_link_libraries(dc_program_view_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_program_view_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_program_view_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_program_view_tests>")
endif()

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    set(DC_FIXTURE "${CMAKE_CURRENT_BINARY_DIR}/sample.elf")
    add_test(NAME make_fixture
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/make_fixture.py ${DC_FIXTURE})
    set_tests_properties(make_fixture PROPERTIES FIXTURES_SETUP sample_elf)

    add_test(NAME dc_disasm_tests COMMAND dc_disasm_tests ${DC_FIXTURE})
    set_tests_properties(dc_disasm_tests PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    add_test(NAME dc_program_view_tests COMMAND dc_program_view_tests ${DC_FIXTURE})
    set_tests_properties(dc_program_view_tests PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    add_test(NAME decompile_add COMMAND $<TARGET_FILE:riscv-decomp> --func add ${DC_FIXTURE})
    set_tests_properties(decompile_add PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 \\+ a1")

    add_test(NAME decompile_max COMMAND $<TARGET_FILE:riscv-decomp> --func max ${DC_FIXTURE})
    set_tests_properties(decompile_max PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return a0 < a1 \\? a1 : a0")

    add_test(NAME decompile_sum_to COMMAND $<TARGET_FILE:riscv-decomp> --func sum_to ${DC_FIXTURE})
    set_tests_properties(decompile_sum_to PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "for \\(int32_t t1 = 1\\; a0 >= t1\\; t1 \\+= 1\\)")

    add_test(NAME decompile_sum_to_flat COMMAND $<TARGET_FILE:riscv-decomp> --no-structure --func sum_to ${DC_FIXTURE})
    set_tests_properties(decompile_sum_to_flat PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "goto")

    add_test(NAME decompile_main COMMAND $<TARGET_FILE:riscv-decomp> --func main ${DC_FIXTURE})
    set_tests_properties(decompile_main PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "add\\("
        FAIL_REGULAR_EXPRESSION "[^u]intptr_t")

    # Recursive export: --with-callees emits main plus its direct callee add.
    # Export mode keeps the call visible (no whole-program call folding).
    add_test(NAME decompile_recursive_main COMMAND $<TARGET_FILE:riscv-decomp> --func main --with-callees ${DC_FIXTURE})
    set_tests_properties(decompile_recursive_main PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return add\\(2, 3\\).*int32_t add\\(int32_t a0, int32_t a1\\) \\{.*return a0 \\+ a1"
        FAIL_REGULAR_EXPRESSION "return 5"
)

    # Tail-call expansion: tail's `jal x0, add` must pull add into the export.
    add_test(NAME decompile_recursive_tail COMMAND $<TARGET_FILE:riscv-decomp> --func tail --with-callees ${DC_FIXTURE})
    set_tests_properties(decompile_recursive_tail PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return add\\(5, 7\\).*int32_t add\\(int32_t a0, int32_t a1\\) \\{"
)

    # Constant-call folding is skipped in export mode, so callmax keeps the
    # max(4, 9) call even though max's body is also emitted.
    add_test(NAME decompile_recursive_callmax COMMAND $<TARGET_FILE:riscv-decomp> --func callmax --with-callees ${DC_FIXTURE})
    set_tests_properties(decompile_recursive_callmax PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return max\\(4, 9\\).*int32_t max\\(int32_t a0, int32_t a1\\) \\{"
        FAIL_REGULAR_EXPRESSION "return 9"
)

    add_test(NAME decompile_recursive_output COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_recursive.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(decompile_recursive_output PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # Call-graph queries exercise direct calls and tail-call edges without
    # emitting pseudo-C.
    add_test(NAME callgraph_queries COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_callgraph.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(callgraph_queries PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --stats reports IR sizes on stderr without polluting pseudo-C stdout.
    add_test(NAME stats_report COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_stats.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(stats_report PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --entropy prints a packed/encrypted-region report instead of pseudo-C.
    add_test(NAME entropy_report COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_entropy.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(entropy_report PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --rtti prints the RTTI type-name inventory (Itanium + MSVC) instead
    # of pseudo-C. Own synthetic fixtures (no sample_elf needed): a flat
    # blob for --image --raw and a minimal ELF32 ET_REL for the ELF path.
    set(DC_RTTI_RAW "${CMAKE_CURRENT_BINARY_DIR}/rtti_raw.bin")
    set(DC_RTTI_ELF "${CMAKE_CURRENT_BINARY_DIR}/rtti.elf32")
    add_test(NAME make_rtti_fixture
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/make_rtti_fixture.py
                "${DC_RTTI_RAW}" "${DC_RTTI_ELF}")
    set_tests_properties(make_rtti_fixture PROPERTIES
        FIXTURES_SETUP rtti_fixture)
    add_test(NAME rtti_report COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_rtti.py --decomp $<TARGET_FILE:riscv-decomp> --raw "${DC_RTTI_RAW}" --elf "${DC_RTTI_ELF}")
    set_tests_properties(rtti_report PROPERTIES
        FIXTURES_REQUIRED rtti_fixture)

    # RTTI vtable -> Class::vfuncN fallback naming e2e: the stripped
    # variant of the rtti fixture (symtab nulled) discovers sub_<hex>
    # functions; the vtable slot targets must be renamed to the
    # positional class names by dc/vtable.cpp + applyVtableFunctionNames.
    set(DC_VTABLE_ELF "${CMAKE_CURRENT_BINARY_DIR}/vtable.elf32")
    add_test(NAME make_vtable_fixture
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/make_vtable_elf.py
                "${DC_VTABLE_ELF}")
    set_tests_properties(make_vtable_fixture PROPERTIES
        FIXTURES_SETUP vtable_fixture)
    add_test(NAME vtable_names COMMAND ${Python3_EXECUTABLE} -c [=[
import subprocess, sys
decomp, elf = sys.argv[1:3]
r = subprocess.run([decomp, '--list', elf], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
rows = {l.split()[2]: l.split()[0] for l in r.stdout.splitlines()}
assert rows.get('A::vfunc0') == '0x00001000', r.stdout
assert rows.get('A::vfunc1') == '0x00001008', r.stdout
assert 'sub_1000' not in rows and 'sub_1008' not in rows, r.stdout
# --func resolves the recovered name and emits it sanitized.
body = subprocess.run([decomp, '--func', 'A::vfunc0', elf],
                      capture_output=True, text=True)
assert body.returncode == 0, body.stderr
assert 'A__vfunc0' in body.stdout, body.stdout
print('vtable names: --list shows A::vfunc0/A::vfunc1; --func ok')
]=] "$<TARGET_FILE:riscv-decomp>" "${DC_VTABLE_ELF}")
    set_tests_properties(vtable_names PROPERTIES
        FIXTURES_REQUIRED vtable_fixture)

    # --unpack runs bounded emulation at a fixture function entry and
    # reports stop reason/steps/writes on stderr (0x1018 = sum_to).
    add_test(NAME unpack_report COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_unpack.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE} --entry 0x1018)
    set_tests_properties(unpack_report PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --progress reports per-function build order on stderr only.
    add_test(NAME progress_report COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_progress.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(progress_report PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --jobs must preserve deterministic --all output order/content.
    add_test(NAME parallel_all COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_parallel.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(parallel_all PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --depth bounds recursive export: 0 keeps only the selected function.
    add_test(NAME depth_export COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_depth.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(depth_export PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    # --mcp JSON-RPC 2.0 stdio server: initialize/tools-list/tools-call,
    # including multi-architecture --image/--arch target selection against
    # the hand-assembled RV64 ELF64 fixture.
    add_test(NAME mcp_server COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_mcp.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE} --rv64elf ${CMAKE_CURRENT_BINARY_DIR}/rv64.elf64 --plugin $<TARGET_FILE:dc_test_plugin>)
    set_tests_properties(mcp_server PROPERTIES
        FIXTURES_REQUIRED "sample_elf;rv64_elf")

    # Non-UTF-8 bytes are legal in binary-format symbol strings but not in
    # JSON transport text. Patch the fixture in-memory and require strict
    # UTF-8/JSON decoding of both RPC and MCP frames (regression for the
    # process-fuzz artifact where response framing broke on loopcon\xf4).
    add_test(NAME json_protocol_utf8 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_json_utf8.py --decomp $<TARGET_FILE:riscv-decomp> --elf ${DC_FIXTURE})
    set_tests_properties(json_protocol_utf8 PROPERTIES
        FIXTURES_REQUIRED sample_elf)

    add_test(NAME decompile_locals COMMAND $<TARGET_FILE:riscv-decomp> --func locals ${DC_FIXTURE})
    set_tests_properties(decompile_locals PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return tmp_0 \\* tmp_1"
        FAIL_REGULAR_EXPRESSION "[^u]intptr_t")

    # keepslot's s0 save slot forwards to the entry value, so the spill
    # dance collapses; the post-restore read keeps `s0` live.
    add_test(NAME decompile_keepslot COMMAND $<TARGET_FILE:riscv-decomp> --func keepslot ${DC_FIXTURE})
    set_tests_properties(decompile_keepslot PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return s0 \\+ 1"
        FAIL_REGULAR_EXPRESSION "local_8")

    # byteframe's sb has no surviving reader (the lbu was forwarded to 65),
    # but the frame store itself must remain: stack bytes are observable.
    add_test(NAME decompile_byteframe COMMAND $<TARGET_FILE:riscv-decomp> --func byteframe ${DC_FIXTURE})
    set_tests_properties(decompile_byteframe PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "sp -= 16.*sp\\[8\\] = 65")

    add_test(NAME decompile_rvc COMMAND $<TARGET_FILE:riscv-decomp> --func rvc ${DC_FIXTURE})
    set_tests_properties(decompile_rvc PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return a0 < 10 \\?"
        FAIL_REGULAR_EXPRESSION "[^u]intptr_t")

    add_test(NAME decompile_rvc2 COMMAND $<TARGET_FILE:riscv-decomp> --func rvc2 ${DC_FIXTURE})
    set_tests_properties(decompile_rvc2 PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return add\\(7, 7\\)"
        FAIL_REGULAR_EXPRESSION "sp = sp")

    add_test(NAME decompile_rvbranch COMMAND $<TARGET_FILE:riscv-decomp> --func rvbranch ${DC_FIXTURE})
    set_tests_properties(decompile_rvbranch PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return !a0 \\? 1 : 2")

    add_test(NAME decompile_wrap COMMAND $<TARGET_FILE:riscv-decomp> --func wrap ${DC_FIXTURE})
    set_tests_properties(decompile_wrap PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "2147483647|0x7fffffff")

    add_test(NAME decompile_divzero COMMAND $<TARGET_FILE:riscv-decomp> --func divzero ${DC_FIXTURE})
    set_tests_properties(decompile_divzero PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return -1\;")

    add_test(NAME decompile_mulhigh COMMAND $<TARGET_FILE:riscv-decomp> --func mulhigh ${DC_FIXTURE})
    set_tests_properties(decompile_mulhigh PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int64_t")

    add_test(NAME decompile_mulhu COMMAND $<TARGET_FILE:riscv-decomp> --func mulhu ${DC_FIXTURE})
    set_tests_properties(decompile_mulhu PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint64_t")

    add_test(NAME decompile_mulhsu COMMAND $<TARGET_FILE:riscv-decomp> --func mulhsu ${DC_FIXTURE})
    set_tests_properties(decompile_mulhsu PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int64_t.*uint64_t")

    # Nested loops: inner for-loop inside an outer one, with the inner
    # preheader init folded into the inner for-header.
    add_test(NAME decompile_nestloop COMMAND $<TARGET_FILE:riscv-decomp> --func nestloop ${DC_FIXTURE})
    set_tests_properties(decompile_nestloop PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "for \\(int32_t t1 = 0\\; t1 < a0\\; t1 \\+= 1\\).*for \\(int32_t t2 = 0\\; t2 < t1\\; t2 \\+= 1\\).*t0 \\+= t2.*return t0"
        FAIL_REGULAR_EXPRESSION "while|goto"
)

    # Aggregate recovery: mixed-width constant-offset fields through one
    # base print as packed-struct member accesses, not byte arithmetic.
    add_test(NAME decompile_structfn COMMAND $<TARGET_FILE:riscv-decomp> --func structfn ${DC_FIXTURE})
    set_tests_properties(decompile_structfn PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "struct __attribute__\\(\\(packed\\)\\) S_a0.*int32_t f_0.*int8_t f_4.*int16_t f_6.*\\(struct S_a0 \\*\\)\\(a0\\)\\)->f_0 = a1.*\\)->f_4 = a1.*->f_6 \\+ a1"
        FAIL_REGULAR_EXPRESSION "char \*\\)a0 \\+ 6"
)

    # Symbolic multi-block inlining: callmaxv's `return max(a, b)` merges
    # max's two-arm diamond into a select under --all.
    add_test(NAME decompile_callmaxv COMMAND $<TARGET_FILE:riscv-decomp> --all ${DC_FIXTURE})
    set_tests_properties(decompile_callmaxv PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "callmaxv\\(int32_t a0, int32_t a1\\) \\{[^}]*return a0 >= a1 \\? a0 : a1"
        FAIL_REGULAR_EXPRESSION "callmaxv\\(int32_t a0, int32_t a1\\) \\{[^}]*max\\(")

    # Interprocedural argument types: ustash's srl recovers uint32_t for its
    # first param; wrapustash passes a0 straight through, so the callee's
    # param type must flow back and its own a0 print uint32_t.
    add_test(NAME decompile_wrapustash COMMAND $<TARGET_FILE:riscv-decomp> --func wrapustash ${DC_FIXTURE})
    set_tests_properties(decompile_wrapustash PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "wrapustash\\(uint32_t a0, int32_t \\* a1\\).*ustash\\(a0,"
        FAIL_REGULAR_EXPRESSION "wrapustash\\(int32_t a0"
)

    add_test(NAME decompile_ustash COMMAND $<TARGET_FILE:riscv-decomp> --func ustash ${DC_FIXTURE})
    set_tests_properties(decompile_ustash PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "ustash\\(uint32_t a0, int32_t \\* a1\\).*return a0\\;"
)

    # Tail-call argument feedback: tailustash ends in `jal x0, ustash`, so its
    # a0 is only read implicitly as the tail call's first argument — the
    # callee's uint32_t param must flow back through the TailCall terminator.
    add_test(NAME decompile_tailustash COMMAND $<TARGET_FILE:riscv-decomp> --func tailustash ${DC_FIXTURE})
    set_tests_properties(decompile_tailustash PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "tailustash\\(uint32_t a0, int32_t \\* a1\\).*return ustash\\(a0,"
        FAIL_REGULAR_EXPRESSION "tailustash\\(int32_t a0"
)

    # Multi-hop argument feedback: midustash passes a0 to ustash (one hop);
    # deepustash tail-calls midustash, so its a0 only recovers uint32_t when
    # the callee cache feeds midustash its own argument feedback. This also
    # pins the knownArity fix: pass-through callees that never write their
    # argument registers must still report their true arity.
    add_test(NAME decompile_midustash COMMAND $<TARGET_FILE:riscv-decomp> --func midustash ${DC_FIXTURE})
    set_tests_properties(decompile_midustash PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "midustash\\(uint32_t a0, int32_t \\* a1\\).*return ustash\\(a0,"
        FAIL_REGULAR_EXPRESSION "midustash\\(int32_t a0"
)

    add_test(NAME decompile_deepustash COMMAND $<TARGET_FILE:riscv-decomp> --func deepustash ${DC_FIXTURE})
    set_tests_properties(decompile_deepustash PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "deepustash\\(uint32_t a0, int32_t \\* a1\\).*return midustash\\(a0,"
        FAIL_REGULAR_EXPRESSION "deepustash\\(void\\)|deepustash\\(int32_t a0"
)

    add_test(NAME decompile_strref COMMAND $<TARGET_FILE:riscv-decomp> --func strref ${DC_FIXTURE})
    set_tests_properties(decompile_strref PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "char str_3040\\[15\\] = \"Hidden string!\".*uint8_t \\* strref\\(void\\).*return .*str_3040")

    # gvar is a 4-byte STT_OBJECT accessed only as int32_t: it collapses to
    # a scalar global and references print the bare name.
    add_test(NAME decompile_gstore COMMAND $<TARGET_FILE:riscv-decomp> --func gstore ${DC_FIXTURE})
    set_tests_properties(decompile_gstore PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t gvar = 42;.*gvar = a0\;"
)

    add_test(NAME decompile_gload COMMAND $<TARGET_FILE:riscv-decomp> --func gload ${DC_FIXTURE})
    set_tests_properties(decompile_gload PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return 42\;")

    # cpbyte's `q = p` copy survives in a successor block, so pointer
    # candidacy must flow backward through it: a0 recovers as uint8_t *.
    add_test(NAME decompile_cpbyte COMMAND $<TARGET_FILE:riscv-decomp> --func cpbyte ${DC_FIXTURE})
    set_tests_properties(decompile_cpbyte PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "cpbyte\\(uint8_t \\* a0, int32_t a1\\).*uint8_t \\* t0 = a0\\;.*return !a1 \\? t0\\[1\\] : \\*t0\\;"
)

    # cpadd has the same copy shape but feeds arithmetic: no pointer leak.
    add_test(NAME decompile_cpadd COMMAND $<TARGET_FILE:riscv-decomp> --func cpadd ${DC_FIXTURE})
    set_tests_properties(decompile_cpadd PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "cpadd\\(int32_t a0, int32_t a1\\).*int32_t t0 = a0\\;"
)

    # zmem's induction pointer lives in a1 and self-increments inside a
    # loop whose header is the entry block: the back-edge SSA phi must
    # keep `a1 += 1` alive, and self-arith + byte accesses recover
    # uint8_t *.
    add_test(NAME decompile_zmem COMMAND $<TARGET_FILE:riscv-decomp> --func zmem ${DC_FIXTURE})
    set_tests_properties(decompile_zmem PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "zmem\\(uint8_t \\* a1\\).*a1 \\+= 1\\;"
)

    # retp is zmem's shape with the pointer in a0 and returned: the
    # implicit `return a0` read is pointer-compatible, so the signature
    # recovers `uint8_t *` on both the parameter and the return type.
    add_test(NAME decompile_retp COMMAND $<TARGET_FILE:riscv-decomp> --func retp ${DC_FIXTURE})
    set_tests_properties(decompile_retp PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint8_t \\* retp\\(uint8_t \\* a0\\).*a0 \\+= 1\\;.*return a0\\;"
)

    # zpend's `end` register is never dereferenced — only compared — so it
    # recovers as a pointer purely through the derived-def (`a2 = a0 + a1`)
    # and anchored-comparison rules, inheriting a0's byte element width.
    # The complex `return t2 + a1` keeps the return type int32_t even
    # though a0 is pointer-typed.
    add_test(NAME decompile_zpend COMMAND $<TARGET_FILE:riscv-decomp> --func zpend ${DC_FIXTURE})
    set_tests_properties(decompile_zpend PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t zpend\\(uint8_t \\* a0, int32_t a1\\).*uint8_t \\* a2 = a0 \\+ a1.*a0 != a2.*return t2 \\+ a1\\;"
)

    add_test(NAME decompile_tail COMMAND $<TARGET_FILE:riscv-decomp> --func tail ${DC_FIXTURE})
    set_tests_properties(decompile_tail PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return add\\(5, 7\\)\;")

    add_test(NAME decompile_ifelse COMMAND $<TARGET_FILE:riscv-decomp> --func ifelse ${DC_FIXTURE})
    set_tests_properties(decompile_ifelse PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return a0 < a1 \\? a1 - a0")

    add_test(NAME decompile_nested COMMAND $<TARGET_FILE:riscv-decomp> --func nested ${DC_FIXTURE})
    set_tests_properties(decompile_nested PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return a0 < a1 \\? \\(a0 >= a2 \\? 2 : 1\\) : 3\\;")

    add_test(NAME decompile_loopbreak COMMAND $<TARGET_FILE:riscv-decomp> --func loopbreak ${DC_FIXTURE})
    set_tests_properties(decompile_loopbreak PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "for \\(\; a0 > 0\; a0 -= 1\\)")

    # loopexit's guarded do-while rotates to a plain while: the else's
    # `return 0` equals `return t0` under the guard env (t0 = 0), so
    # foldGuardedElseReturn retargets the else edge and emitGuardedWhile
    # absorbs the matching guard.
    # loopexit: deobfuscateControlFlow's trampoline collapse reduces the
    # latch to a self-edge, so the structurer emits the faithful do-while
    # form (matching the source) instead of a rotated while.
    add_test(NAME decompile_loopexit COMMAND $<TARGET_FILE:riscv-decomp> --func loopexit ${DC_FIXTURE})
    set_tests_properties(decompile_loopexit PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "while \\(a0 > 0\\)\\;.*return t0\\;"
)

    add_test(NAME decompile_loopcont COMMAND $<TARGET_FILE:riscv-decomp> --func loopcont ${DC_FIXTURE})
    set_tests_properties(decompile_loopcont PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "continue\;")

    # forcont: an inner loop edge targets the *enclosing* for-loop's latch.
    # deobfuscateControlFlow now folds the latch trampoline early enough
    # that the structurer sees a plain inner-loop exit and emits `break`
    # (semantically identical to the old `goto L_cont_<header>` — both
    # land on the outer step). The goto form was verified correct but is
    # no longer produced; the L_cont_ machinery remains for cases break
    # cannot express. No goto to the raw latch block may appear.
    add_test(NAME decompile_forcont COMMAND $<TARGET_FILE:riscv-decomp> --func forcont ${DC_FIXTURE})
    set_tests_properties(decompile_forcont PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "if \\(t2 == 1\\) break\\;"
        FAIL_REGULAR_EXPRESSION "goto")

    add_test(NAME decompile_idioms COMMAND $<TARGET_FILE:riscv-decomp> --func idioms ${DC_FIXTURE})
    set_tests_properties(decompile_idioms PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return \\(a0 << 1\\) \\+ 4"
        FAIL_REGULAR_EXPRESSION "a0 \\+ a0;0 - a0;a0 \\^ -1;a0 % 1;\\* -1;\\| -1")

    # guard: && / || guard diamonds collapse into merged conditions.
    add_test(NAME decompile_guard COMMAND $<TARGET_FILE:riscv-decomp> --func guard ${DC_FIXTURE})
    set_tests_properties(decompile_guard PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "\|\|"
        FAIL_REGULAR_EXPRESSION "goto L_")

    # sdiv's signed div/rem by 8 print as `/` and `%`: foldPow2DivRem
    # re-materializes the makeBin fixup expansion into Div/Rem nodes.
    add_test(NAME decompile_sdiv COMMAND $<TARGET_FILE:riscv-decomp> --func sdiv ${DC_FIXTURE})
    set_tests_properties(decompile_sdiv PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return a0 / 8 \\+ a0 % 8\\;")

    # absld: both the word load and the byte load from read-only .rodata
    # fold to the file bytes — the whole body collapses to a constant.
    add_test(NAME decompile_absld COMMAND $<TARGET_FILE:riscv-decomp> --func absld ${DC_FIXTURE})
    set_tests_properties(decompile_absld PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return 0x1278"
        FAIL_REGULAR_EXPRESSION "intptr_t..0x200")
    add_test(NAME decompile_absld_offset COMMAND $<TARGET_FILE:riscv-decomp> --func absld ${DC_FIXTURE})
    set_tests_properties(decompile_absld_offset PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "0x1278"
        FAIL_REGULAR_EXPRESSION "&rodata")

    # iarr: uniform aligned word accesses at offsets 0/4/8 recover the
    # 12-byte STT_OBJECT as `int32_t iarr[3]`; arrset's store prints scaled
    # element arithmetic (`iarr + 1`), arrsum's folded loads still count
    # toward the element type via the pre-fold width capture.
    add_test(NAME decompile_typed_array COMMAND $<TARGET_FILE:riscv-decomp> --func arrset ${DC_FIXTURE})
    set_tests_properties(decompile_typed_array PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t iarr\\[3\\] = \\{10, 20, 30\\}.*\\*\\(int32_t \\*\\)\\(iarr \\+ 1\\) = a0"
        FAIL_REGULAR_EXPRESSION "uint8_t iarr"
)
    add_test(NAME decompile_typed_array_loads COMMAND $<TARGET_FILE:riscv-decomp> --func arrsum ${DC_FIXTURE})
    set_tests_properties(decompile_typed_array_loads PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t iarr\\[3\\]"
        FAIL_REGULAR_EXPRESSION "uint8_t iarr")

    # uarr: lhu/sh accesses at halfword offsets recover the 16-byte
    # STT_OBJECT as `uint16_t uarr[8]` — all surviving loads are
    # zero-extending (the folded 0x8001 element proves it). uarrset's
    # store-only view stays conservatively signed in --func mode.
    add_test(NAME decompile_unsigned_array COMMAND $<TARGET_FILE:riscv-decomp> --func uarrsum ${DC_FIXTURE})
    set_tests_properties(decompile_unsigned_array PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint16_t uarr\\[8\\]"
        FAIL_REGULAR_EXPRESSION "\\bint16_t uarr")
    add_test(NAME decompile_unsigned_array_store COMMAND $<TARGET_FILE:riscv-decomp> --func uarrset ${DC_FIXTURE})
    set_tests_properties(decompile_unsigned_array_store PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uarr \\+ 1")
    add_test(NAME decompile_ipcall COMMAND $<TARGET_FILE:riscv-decomp> --func ipcall ${DC_FIXTURE})
    set_tests_properties(decompile_ipcall PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return max\\(a0, 7\\)"
        FAIL_REGULAR_EXPRESSION "\\(\\*\\)")

    # tabone calls through a function-pointer table whose every slot is
    # `add`: the mask-bounded index proves the singleton target set, so the
    # jalr folds to a direct `add(...)` call — no function-pointer cast.
    add_test(NAME decompile_tabone COMMAND $<TARGET_FILE:riscv-decomp> --func tabone ${DC_FIXTURE})
    set_tests_properties(decompile_tabone PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return add\\(a0, a1\\)"
        FAIL_REGULAR_EXPRESSION "\\(\\(int32_t")

    # tabcall's four-slot table proves a multi-target set: the emitted call
    # stays indirect (function-pointer cast), but --list-callees (checked in
    # check_callgraph.py) reports real edges to add/max/sum_to/main.
    add_test(NAME decompile_tabcall COMMAND $<TARGET_FILE:riscv-decomp> --func tabcall ${DC_FIXTURE})
    set_tests_properties(decompile_tabcall PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "\\(\\(int32_t \\(\\*\\)"
        FAIL_REGULAR_EXPRESSION "return add\\(")

    # aliasst: a store through a different address expression must kill a
    # potentially-aliased mem fact — `return *a0` may observe gvar's store.
    add_test(NAME decompile_aliasst COMMAND $<TARGET_FILE:riscv-decomp> --func aliasst ${DC_FIXTURE})
    set_tests_properties(decompile_aliasst PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return \\*a0")
    # wstep: `t1 = a0 + 4` on an int32_t* is a 4-BYTE offset in the machine;
    # the emitted form must spell byte arithmetic, not C element scaling.
    add_test(NAME decompile_wstep COMMAND $<TARGET_FILE:riscv-decomp> --func wstep ${DC_FIXTURE})
    set_tests_properties(decompile_wstep PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "intptr_t\\)a0 \\+ 4"
        FAIL_REGULAR_EXPRESSION "\\* \\*\\)|a0 \\+ \\(intptr_t\\)4")

    # msgld reads a printable STT_OBJECT: contents emit as a C string
    # literal; the byte load itself folds to 'D' (0x44 = 68).
    add_test(NAME decompile_msgld_string COMMAND $<TARGET_FILE:riscv-decomp> --func msgld ${DC_FIXTURE})
    set_tests_properties(decompile_msgld_string PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "char msg\\[14\\] = \"Decompile me!\"")
    add_test(NAME decompile_msgld_ref COMMAND $<TARGET_FILE:riscv-decomp> --func msgld ${DC_FIXTURE})
    set_tests_properties(decompile_msgld_ref PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return 68"
        FAIL_REGULAR_EXPRESSION "&msg")

    # callu32 returns retu32's uint32_t result directly: interprocedural
    # return-type propagation must type the caller's a0 (and return) u32.
    add_test(NAME decompile_callu32 COMMAND $<TARGET_FILE:riscv-decomp> --func callu32 ${DC_FIXTURE})
    set_tests_properties(decompile_callu32 PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint32_t callu32.uint32_t a0"
        FAIL_REGULAR_EXPRESSION "\\bint32_t callu32")

    add_test(NAME decompile_idioms_not COMMAND $<TARGET_FILE:riscv-decomp> --func idioms ${DC_FIXTURE})
    set_tests_properties(decompile_idioms_not PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return \\(a0 << 1\\) \\+ 4"
        FAIL_REGULAR_EXPRESSION "a0 - -5")

    add_test(NAME decompile_deadcall COMMAND $<TARGET_FILE:riscv-decomp> --func deadcall ${DC_FIXTURE})
    set_tests_properties(decompile_deadcall PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "add\\(a0, 5\\)\;"
        FAIL_REGULAR_EXPRESSION "a0 = add\\(")

    add_test(NAME decompile_poke COMMAND $<TARGET_FILE:riscv-decomp> --func poke ${DC_FIXTURE})
    set_tests_properties(decompile_poke PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "void poke\\(int32_t \\* a1, int32_t a2\\)"
        FAIL_REGULAR_EXPRESSION "return a0")

    # The trailing `return;` in a void function is redundant and stripped;
    # only the store remains.
    add_test(NAME decompile_poke_ret COMMAND $<TARGET_FILE:riscv-decomp> --func poke ${DC_FIXTURE})
    set_tests_properties(decompile_poke_ret PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "\\*a1 = a2"
        FAIL_REGULAR_EXPRESSION "\n  return")

    # Memory-store DCE: the first store in deadstore is fully overwritten
    # before any read/call/address change and must disappear (its 111 value
    # setup included); the surviving store keeps the 222 value.
    add_test(NAME decompile_deadstore COMMAND $<TARGET_FILE:riscv-decomp> --func deadstore ${DC_FIXTURE})
    set_tests_properties(decompile_deadstore PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 \\+ 222"
        FAIL_REGULAR_EXPRESSION "111")

    # Guards: an intervening load (livestore) or call (callstore) observes
    # the first store, so BOTH stores must survive in each function.
    add_test(NAME decompile_livestore COMMAND $<TARGET_FILE:riscv-decomp> --func livestore ${DC_FIXTURE})
    set_tests_properties(decompile_livestore PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 \\+ 111")

    add_test(NAME decompile_livestore_second COMMAND $<TARGET_FILE:riscv-decomp> --func livestore ${DC_FIXTURE})
    set_tests_properties(decompile_livestore_second PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 \\+ 222")

    add_test(NAME decompile_callstore COMMAND $<TARGET_FILE:riscv-decomp> --func callstore ${DC_FIXTURE})
    set_tests_properties(decompile_callstore PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a2 \\+ 111")

    add_test(NAME decompile_callstore_second COMMAND $<TARGET_FILE:riscv-decomp> --func callstore ${DC_FIXTURE})
    set_tests_properties(decompile_callstore_second PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a2 \\+ 222")

    # Cross-block forwarding: xblock stores through a0 in the entry block and
    # loads the same address in a dominated successor; the load must be
    # replaced by the stored value (a1 + 1) across the CFG edge.
    add_test(NAME decompile_xblock COMMAND $<TARGET_FILE:riscv-decomp> --func xblock ${DC_FIXTURE})
    set_tests_properties(decompile_xblock PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return a1 <= 0 \\? 0 : a1 \\+ 1\;")

    add_test(NAME decompile_xblock_store COMMAND $<TARGET_FILE:riscv-decomp> --func xblock ${DC_FIXTURE})
    set_tests_properties(decompile_xblock_store PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "\\*a0 = a1 \\+ 1\;")

    # Type recovery: narrow loads recover int8_t/uint8_t locals and a byte
    # pointer parameter for the all-width-1 address register.
    add_test(NAME decompile_narrow COMMAND $<TARGET_FILE:riscv-decomp> --func narrow ${DC_FIXTURE})
    set_tests_properties(decompile_narrow PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint8_t \\* a1")

    add_test(NAME decompile_narrow_i8 COMMAND $<TARGET_FILE:riscv-decomp> --func narrow ${DC_FIXTURE})
    set_tests_properties(decompile_narrow_i8 PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "\\*\\(int8_t \\*\\)\\(a1\\)")

    add_test(NAME decompile_narrow_u8 COMMAND $<TARGET_FILE:riscv-decomp> --func narrow ${DC_FIXTURE})
    set_tests_properties(decompile_narrow_u8 PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "return .*\\*a1")

    # Unsigned-only definition recovers uint32_t parameter/return.
    add_test(NAME decompile_udiv COMMAND $<TARGET_FILE:riscv-decomp> --func udiv ${DC_FIXTURE})
    set_tests_properties(decompile_udiv PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint32_t udiv\\(uint32_t a0, uint32_t a1\\)")

    # Pointer-offset addressing: parr's a1 is only ever a load/store base
    # (with constant and scaled-index offsets), so it recovers int32_t *.
    # Element-aligned word accesses print as indexing (`a1[1]`,
    # `a1[a0 & 7]`); parrb's all-byte accesses recover uint8_t * and its
    # odd byte offset prints as `a1[1]`.
    add_test(NAME decompile_parr COMMAND $<TARGET_FILE:riscv-decomp> --func parr ${DC_FIXTURE})
    set_tests_properties(decompile_parr PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t \\* a1")

    add_test(NAME decompile_parr_elem COMMAND $<TARGET_FILE:riscv-decomp> --func parr ${DC_FIXTURE})
    set_tests_properties(decompile_parr_elem PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a1\\[1\\]"
        FAIL_REGULAR_EXPRESSION "\\(char \\*\\)a1")

    add_test(NAME decompile_parr_index COMMAND $<TARGET_FILE:riscv-decomp> --func parr ${DC_FIXTURE})
    set_tests_properties(decompile_parr_index PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a1\\[a0 & 7\\] =")

    add_test(NAME decompile_parrb COMMAND $<TARGET_FILE:riscv-decomp> --func parrb ${DC_FIXTURE})
    set_tests_properties(decompile_parrb PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a1\\[1\\]"
        FAIL_REGULAR_EXPRESSION "\\(char \\*\\)a1")

    # Constant-call folding needs --all so the callee (max) is in the
    # selected set; callmax's body must collapse to `return 9`.
    add_test(NAME decompile_callmax COMMAND $<TARGET_FILE:riscv-decomp> --all ${DC_FIXTURE})
    set_tests_properties(decompile_callmax PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "callmax\\(void\\) \\{[^}]*return 9"
        FAIL_REGULAR_EXPRESSION "callmax\\(void\\) \\{[^}]*max\\(")

    # Loop-callee folding: callsum's `return sum_to(4)` collapses to
    # `return 10` through the bounded path exploration in evalLeafCall.
    add_test(NAME decompile_callsum COMMAND $<TARGET_FILE:riscv-decomp> --all ${DC_FIXTURE})
    set_tests_properties(decompile_callsum PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "callsum\\(void\\) \\{[^}]*return 10"
        FAIL_REGULAR_EXPRESSION "callsum\\(void\\) \\{[^}]*sum_to\\(")

    # Dead pure-call elimination: under --all, deadcall's unused-result call
    # to the pure leaf `add` is erased (all callee-written registers are
    # unobservable), leaving only the live computation.
    add_test(NAME decompile_deadcall_all COMMAND $<TARGET_FILE:riscv-decomp> --all ${DC_FIXTURE})
    set_tests_properties(decompile_deadcall_all PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "deadcall\\(int32_t a0\\) \\{[^}]*return a0 \\+ 1"
        FAIL_REGULAR_EXPRESSION "deadcall\\(int32_t a0\\) \\{[^}]*add\\(")

    # Offset forwarding: fldx's word store covers the halfword load at p+2
    # and the byte load at p+3, so both narrow loads fold to byte-range
    # extracts of the stored value instead of remaining Load nodes.
    add_test(NAME decompile_fldx COMMAND $<TARGET_FILE:riscv-decomp> --func fldx ${DC_FIXTURE})
    set_tests_properties(decompile_fldx PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a1 >> 16"
        FAIL_REGULAR_EXPRESSION "0x10000")

    add_test(NAME decompile_fldx_byte COMMAND $<TARGET_FILE:riscv-decomp> --func fldx ${DC_FIXTURE})
    set_tests_properties(decompile_fldx_byte PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a1\\) >> 24")

    # Fact concatenation: catb's two adjacent byte stores tile the halfword
    # load, folding through mask merges to a single a1 & 0xffff. a1 is used
    # only in unsigned contexts (srl + byte stores), so it recovers uint32_t.
    add_test(NAME decompile_catb COMMAND $<TARGET_FILE:riscv-decomp> --func catb ${DC_FIXTURE})
    set_tests_properties(decompile_catb PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint32_t a1.*return a1 & 0xffff"
)

    add_test(NAME list_functions COMMAND $<TARGET_FILE:riscv-decomp> --list ${DC_FIXTURE})
    set_tests_properties(list_functions PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "sum_to")

    add_test(NAME json_inventory COMMAND $<TARGET_FILE:riscv-decomp> --json ${DC_FIXTURE})
    set_tests_properties(json_inventory PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "\"entry\": \"0x00001038\".*\"name\": \"sum_to\", \"addr\": \"0x00001018\", \"size\": 32"
)

    add_test(NAME fid_hash COMMAND $<TARGET_FILE:riscv-decomp> --fid ${DC_FIXTURE})
    set_tests_properties(fid_hash PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "add @ 0x1000 .8 bytes. fid=0x159a5ba5bbe7ccc7.*sum_to @ 0x1018 .32 bytes. fid=0x4dd6652f8877e48a"
)

    add_test(NAME list_strings COMMAND $<TARGET_FILE:riscv-decomp> --list-strings ${DC_FIXTURE})
    set_tests_properties(list_strings PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "0x3040  \"Hidden string!\"")

    add_test(NAME xrefs_strref COMMAND $<TARGET_FILE:riscv-decomp>
        --xrefs --func strref ${DC_FIXTURE})
    set_tests_properties(xrefs_strref PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "strref @ 0x0000160e:.*str_3040 @ 0x00003040"
)

    add_test(NAME xrefs_msgld COMMAND $<TARGET_FILE:riscv-decomp>
        --xrefs --func msgld ${DC_FIXTURE})
    set_tests_properties(xrefs_msgld PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "msgld @ 0x00001492:.*msg @ 0x00003020"
)

    add_test(NAME xrefs_empty COMMAND $<TARGET_FILE:riscv-decomp>
        --xrefs --func add ${DC_FIXTURE})
    set_tests_properties(xrefs_empty PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "add @ 0x00001000: .no data refs.")

    add_test(NAME refs_msg COMMAND $<TARGET_FILE:riscv-decomp>
        --refs msg ${DC_FIXTURE})
    set_tests_properties(refs_msg PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "refs to msg @ 0x00003020:.*msgld @ 0x00001492 -> msg @ 0x00003020"
)

    add_test(NAME refs_string COMMAND $<TARGET_FILE:riscv-decomp>
        --refs str_3040 ${DC_FIXTURE})
    set_tests_properties(refs_string PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "refs to str_3040 @ 0x00003040:.*strref @ 0x0000160e -> str_3040 @ 0x00003040"
)

    add_test(NAME refs_missing COMMAND $<TARGET_FILE:riscv-decomp>
        --refs bogus ${DC_FIXTURE})
    set_tests_properties(refs_missing PROPERTIES
        FIXTURES_REQUIRED sample_elf
        WILL_FAIL TRUE)

    add_test(NAME dot_callgraph COMMAND $<TARGET_FILE:riscv-decomp> --dot ${DC_FIXTURE})
    set_tests_properties(dot_callgraph PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "digraph calls.*\"n1078\" -> \"n1000\".*indirect")

    add_test(NAME emulate_sum_to COMMAND $<TARGET_FILE:riscv-decomp>
        --emulate sum_to 10 ${DC_FIXTURE})
    set_tests_properties(emulate_sum_to PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 = 0x00000037")

    add_test(NAME emulate_multi_arg COMMAND $<TARGET_FILE:riscv-decomp>
        --emulate add 40 2 ${DC_FIXTURE})
    set_tests_properties(emulate_multi_arg PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 = 0x0000002a")

    add_test(NAME emulate_fault COMMAND $<TARGET_FILE:riscv-decomp>
        --emulate 0xdeadbeef ${DC_FIXTURE})
    set_tests_properties(emulate_fault PROPERTIES
        FIXTURES_REQUIRED sample_elf
        WILL_FAIL TRUE)

    # zpend's derived-pointer loop sums n bytes from p and returns s + n:
    # "Decom" = 488 + 5 = 493 = 0x1ed over the msg string at 0x3020.
    add_test(NAME emulate_zpend COMMAND $<TARGET_FILE:riscv-decomp>
        --emulate zpend 0x3020 5 ${DC_FIXTURE})
    set_tests_properties(emulate_zpend PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "a0 = 0x000001ed")

    add_test(NAME rename_func COMMAND $<TARGET_FILE:riscv-decomp>
        --rename sum_to=mysum --func callsum ${DC_FIXTURE})
    set_tests_properties(rename_func PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t mysum.*return mysum.4."
)

    add_test(NAME rename_addr COMMAND $<TARGET_FILE:riscv-decomp>
        --rename 0x1018=mysum --func mysum ${DC_FIXTURE})
    set_tests_properties(rename_addr PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "int32_t mysum")

    add_test(NAME rename_missing COMMAND $<TARGET_FILE:riscv-decomp>
        --rename bogus=x --func add ${DC_FIXTURE})
    set_tests_properties(rename_missing PROPERTIES
        FIXTURES_REQUIRED sample_elf
        WILL_FAIL TRUE)

    add_test(NAME type_rettype COMMAND $<TARGET_FILE:riscv-decomp>
        --type sum_to=uint32_t --func sum_to ${DC_FIXTURE})
    set_tests_properties(type_rettype PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint32_t sum_to.int32_t a0.")

    add_test(NAME type_cascade COMMAND $<TARGET_FILE:riscv-decomp>
        --type sum_to=uint32_t --func callsum ${DC_FIXTURE})
    set_tests_properties(type_cascade PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint32_t callsum.void..*uint32_t sum_to"
)

    add_test(NAME type_params COMMAND $<TARGET_FILE:riscv-decomp>
        --type "add=uint32_t(int32_t,uint32_t)" --func add ${DC_FIXTURE})
    set_tests_properties(type_params PROPERTIES
        FIXTURES_REQUIRED sample_elf
        PASS_REGULAR_EXPRESSION "uint32_t add.int32_t a0, uint32_t a1.")

    add_test(NAME type_bad COMMAND $<TARGET_FILE:riscv-decomp>
        --type add=bogus --func add ${DC_FIXTURE})
    set_tests_properties(type_bad PROPERTIES
        FIXTURES_REQUIRED sample_elf
        WILL_FAIL TRUE)

    # Differential test: an independent RV32IM interpreter executes the fixture
    # and compares against the recompiled decompiler output (return values and
    # stack memory). Requires gcc/g++; skipped when unavailable.
    if(NOT MSVC)
        get_filename_component(DC_TOOLCHAIN_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
        find_program(DC_DIFF_CC NAMES gcc PATHS "${DC_TOOLCHAIN_BIN}" NO_DEFAULT_PATH)
        find_program(DC_DIFF_CXX NAMES g++ PATHS "${DC_TOOLCHAIN_BIN}" NO_DEFAULT_PATH)
        if(NOT DC_DIFF_CC)
            find_program(DC_DIFF_CC NAMES gcc)
        endif()
        if(NOT DC_DIFF_CXX)
            find_program(DC_DIFF_CXX NAMES g++)
        endif()
        if(DC_DIFF_CC AND DC_DIFF_CXX)
            add_test(NAME differential
                COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_differential.py
                    --decomp $<TARGET_FILE:riscv-decomp>
                    --elf ${DC_FIXTURE}
                    --cc ${DC_DIFF_CC}
                    --cxx ${DC_DIFF_CXX}
                    --workdir ${CMAKE_CURRENT_BINARY_DIR}/difftest)
            set_tests_properties(differential PROPERTIES
                FIXTURES_REQUIRED sample_elf
                SKIP_RETURN_CODE 77
                TIMEOUT 600)
        endif()
    endif()

    # Per-feature e2e test fragments (each workstream owns its own file).
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/stripped_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/switch_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/raw_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/search_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/project_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/reproj_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/image_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/emulate_image_tests.cmake OPTIONAL)
    include(${CMAKE_CURRENT_SOURCE_DIR}/tests/realbench_tests.cmake OPTIONAL)

    # Translation-validation pilot (tests/ir_difftest.cpp): for every
    # fixture function whose raw lifted IR stays inside the supported
    # fragment (Assign + integer exprs + Jump/CondJump/Return/Fall — no
    # loads/stores/calls/FP/indirect jumps), interpret the IR on random
    # and edge-biased inputs and compare the full x0..x31 register file
    # against dc::Emulator running the original machine code. Catches
    # lift bugs (operand order, op selection, extension, branch
    # condition, destination register); functions outside the fragment
    # are counted as coverage gaps, not failures.
    add_executable(dc_ir_difftest tests/ir_difftest.cpp)
    target_link_libraries(dc_ir_difftest PRIVATE dc)
    if(MINGW)
        target_link_options(dc_ir_difftest PRIVATE -static-libgcc -static-libstdc++)
        get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
        add_custom_command(TARGET dc_ir_difftest POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_difftest>")
    endif()
    add_test(NAME ir_difftest COMMAND dc_ir_difftest ${DC_FIXTURE} --cases 300)
    set_tests_properties(ir_difftest PROPERTIES
        FIXTURES_REQUIRED sample_elf
        TIMEOUT 600)

    # Corpus mode: run the same lifted-IR-vs-emulator diff over every
    # *.elf fixture in the binary dir (sample/stripped/extern/names/
    # dwarf_types + any others the make_* tests produced), not just
    # sample.elf — different fixtures exercise different IR shapes.
    # FIXTURES_REQUIRED pulls in every fixture that generates a corpus
    # ELF so a full `ctest` run populates it; ELFs absent at run time
    # (e.g. manual fixtures not built this run) are simply not globbed.
    # tests/check_ir_difftest_corpus.py exits nonzero on any divergence
    # or lift failure; ELFs with no in-fragment functions report SKIP.
    add_test(NAME ir_difftest_corpus
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_ir_difftest_corpus.py
            --decomp $<TARGET_FILE:dc_ir_difftest>
            --dir ${CMAKE_CURRENT_BINARY_DIR}
            --cases 100)
    set_tests_properties(ir_difftest_corpus PROPERTIES
        FIXTURES_REQUIRED "sample_elf;stripped_elf;extern_elf;names_stripped_elf;names_elf;dwarf_types_elf"
        TIMEOUT 1800)

    # RV64 sibling of ir_difftest (tests/ir_difftest_rv64.cpp): the same
    # lifted-IR-vs-machine-code differential over an RV64 ELF64 fixture —
    # lift via buildFunction on an ImageProgramView (ElfFile is ELF32-only),
    # interpret the supported IR fragment with a local 64-bit evaluator,
    # and compare the full x0..x31 file against dc::Rv64Emu stepped
    # directly. Uses the rv64_difftest.elf64 fixture — the extended
    # second output of tests/make_rv64_elf.py (image_tests.cmake,
    # rv64_elf fixture).
    add_executable(dc_ir_difftest_rv64 tests/ir_difftest_rv64.cpp)
    target_link_libraries(dc_ir_difftest_rv64 PRIVATE dc_rv64_emu)
    if(MINGW)
        target_link_options(dc_ir_difftest_rv64 PRIVATE -static-libgcc -static-libstdc++)
        get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
        add_custom_command(TARGET dc_ir_difftest_rv64 POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_difftest_rv64>")
    endif()
    add_test(NAME ir_difftest_rv64 COMMAND dc_ir_difftest_rv64 ${DC_RV64_DIFFTEST_ELF} --cases 300)
    set_tests_properties(ir_difftest_rv64 PROPERTIES
        FIXTURES_REQUIRED rv64_elf
        TIMEOUT 600)

    # x86-64 sibling of ir_difftest_rv64 (tests/ir_difftest_x64.cpp):
    # lifted-IR-vs-X64Emu differential over an x86-64 ELF64 fixture —
    # same harness shape (buildFunction on an ImageProgramView, local
    # 64-bit evaluator over the integer IR fragment incl. Flag/Extract/
    # Concat nodes and Call/Return through the emulated stack), machine
    # side stepped via dc::X64Emu. Fixture is the x64_difftest.elf64
    # output of tests/make_x64_difftest.py (x64_difftest_elf fixture).
    add_executable(dc_ir_difftest_x64 tests/ir_difftest_x64.cpp)
    target_link_libraries(dc_ir_difftest_x64 PRIVATE dc_x64_emu)
    if(MINGW)
        target_link_options(dc_ir_difftest_x64 PRIVATE -static-libgcc -static-libstdc++)
        get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
        add_custom_command(TARGET dc_ir_difftest_x64 POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_difftest_x64>")
    endif()
    add_test(NAME ir_difftest_x64 COMMAND dc_ir_difftest_x64 ${DC_X64_DIFFTEST_ELF} --cases 300)
    set_tests_properties(ir_difftest_x64 PROPERTIES
        FIXTURES_REQUIRED x64_difftest_elf
        TIMEOUT 600)

    # AArch64 sibling of ir_difftest_rv64 (tests/ir_difftest_arm64.cpp):
    # lifted-IR-vs-Arm64Emu differential over an AArch64 ELF64 fixture —
    # same harness shape (buildFunction on an ImageProgramView, local
    # 64-bit evaluator over the integer IR fragment incl. Extract/
    # Concat/ZeroExt/SignExt nodes and Call/Return through the AAPCS64
    # x30 link register), machine side stepped via dc::Arm64Emu.
    # Fixture is the aarch64_difftest.elf64 output of
    # tests/make_aarch64_difftest.py (aarch64_difftest fixture).
    add_executable(dc_ir_difftest_arm64 tests/ir_difftest_arm64.cpp)
    target_link_libraries(dc_ir_difftest_arm64 PRIVATE dc_arm_emu)
    if(MINGW)
        target_link_options(dc_ir_difftest_arm64 PRIVATE -static-libgcc -static-libstdc++)
        get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
        add_custom_command(TARGET dc_ir_difftest_arm64 POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_difftest_arm64>")
    endif()
    add_test(NAME ir_difftest_arm64 COMMAND dc_ir_difftest_arm64 ${DC_A64_DIFFTEST_ELF} --cases 300)
    set_tests_properties(ir_difftest_arm64 PROPERTIES
        FIXTURES_REQUIRED aarch64_difftest
        TIMEOUT 600)
endif()

# RV64 end-to-end CFG-build tests: hand-built BinaryImage (arch=RV64)
# through ImageProgramView -> buildFunction/discoverFunctions via the
# IArchBackend dispatch, plus the unsupported-arch failure path.
# No fixture required.
add_executable(dc_rv64_cfg_tests tests/rv64_cfg_tests.cpp)
target_link_libraries(dc_rv64_cfg_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_rv64_cfg_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_rv64_cfg_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_rv64_cfg_tests>")
endif()
add_test(NAME dc_rv64_cfg_tests COMMAND dc_rv64_cfg_tests)

# Symbol demangler tests (dc_lang demanglers): Itanium/MSVC/Rust coverage,
# passthrough and hostile-input cases. Self-contained block appended at the
# end of the test section to minimize merge friction.
add_executable(dc_demangle_tests tests/demangle_tests.cpp)
target_link_libraries(dc_demangle_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_demangle_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_demangle_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_demangle_tests>")
endif()
add_test(NAME dc_demangle_tests COMMAND dc_demangle_tests)

# PDB (MSF 7.0) parser tests (dc_lang item): synthetic MSF/PDB container,
# DBI modules/contributions, symbol records, TPI type records and
# malformed-input hardening. Self-contained block appended at the end of
# the test section to minimize merge friction.
add_executable(dc_pdb_tests tests/pdb_tests.cpp)
target_link_libraries(dc_pdb_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_pdb_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_pdb_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_pdb_tests>")
endif()
add_test(NAME dc_pdb_tests COMMAND dc_pdb_tests)

# IR path-emulator tests (dc_lang IrPathEmulator): guard-bounded table
# indices, non-contiguous env-merged case sets, two-level tables, PIC
# offset tables, and all-or-nothing reject cases. Self-contained block
# appended at the end of the test section to minimize merge friction.
add_executable(dc_ir_path_emu_tests tests/ir_path_emu_tests.cpp)
target_link_libraries(dc_ir_path_emu_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_ir_path_emu_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_ir_path_emu_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_path_emu_tests>")
endif()
add_test(NAME dc_ir_path_emu_tests COMMAND dc_ir_path_emu_tests)

# IR-path switch consumption tests (recoverIrPathSwitches in src/emit.cpp):
# resolveIndirectTargets Jump sites emitted as switch/case through
# emitFunction — env-merged non-contiguous sets, PIC offset tables, and the
# two-level / non-leader / unproven reject paths. Self-contained block
# appended at the end of the test section to minimize merge friction.
add_executable(dc_ir_path_switch_tests tests/ir_path_switch_tests.cpp)
target_link_libraries(dc_ir_path_switch_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_ir_path_switch_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_ir_path_switch_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_path_switch_tests>")
endif()
add_test(NAME dc_ir_path_switch_tests COMMAND dc_ir_path_switch_tests)

# IR expression-folder and pass unit tests: evalBin/evalFpBin edge cases
# (RV32M div/rem semantics, shift ranges, high multiplies, clmul, FP NaN
# canonicalization), makeBin fold identities with isPure negative
# controls, Expr::intern hash-consing, and simplifyFunction checks on
# hand-built Functions. Self-contained block appended at the end of the
# test section to minimize merge friction.
add_executable(dc_ir_fold_tests tests/ir_fold_tests.cpp)
target_link_libraries(dc_ir_fold_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_ir_fold_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_ir_fold_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_ir_fold_tests>")
endif()
add_test(NAME dc_ir_fold_tests COMMAND dc_ir_fold_tests)

# ELF relocation-application and CFG/function-discovery unit tests:
# in-memory ELF32 builder exercising R_RISCV_32/64/RELATIVE/JUMP_SLOT/
# 32_PCREL plus COPY/TLS skip and extern recording, and hand-built RV32
# BinaryImage cases for jump-table discovery (absolute + PIC offset) and
# the mid-instruction call-target guard. Self-contained, no fixture.
add_executable(dc_elf_cfg_unit_tests tests/elf_cfg_unit_tests.cpp)
target_link_libraries(dc_elf_cfg_unit_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_elf_cfg_unit_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_elf_cfg_unit_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_elf_cfg_unit_tests>")
endif()
add_test(NAME dc_elf_cfg_unit_tests COMMAND dc_elf_cfg_unit_tests)

# Indirect-call target annotation tests (annotateIndirectCallTargets in
# src/emit/emit_recover.cpp): Call-site resolveIndirectTargets results
# carried on Stmt::callTargets and rendered as /* targets: ... */.
add_executable(dc_icall_resolve_tests tests/icall_resolve_tests.cpp)
target_link_libraries(dc_icall_resolve_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_icall_resolve_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_icall_resolve_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_icall_resolve_tests>")
endif()
add_test(NAME dc_icall_resolve_tests COMMAND dc_icall_resolve_tests)

# Disjoint proven-range switch recovery tests (src/passes/switch.cpp
# Attempt B DNF guard bounds -> sparse case labels).
add_executable(dc_switch_ranges_tests tests/switch_ranges_tests.cpp)
target_link_libraries(dc_switch_ranges_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_switch_ranges_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_switch_ranges_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_switch_ranges_tests>")
endif()
add_test(NAME dc_switch_ranges_tests COMMAND dc_switch_ranges_tests)

# Static archive (.a / .lib) parser tests (Phase 1 loader coverage):
# synthetic in-code archives — normal members, "//" long names, BSD
# "#1/" names, symbol tables, thin archives, and malformed inputs.
# Self-contained block appended at the end of the test section to
# minimize merge friction.
add_executable(dc_archive_tests tests/archive_tests.cpp)
target_link_libraries(dc_archive_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_archive_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_archive_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_archive_tests>")
endif()
add_test(NAME dc_archive_tests COMMAND dc_archive_tests)

# RV64 assembler tests (dc_arch): field-exact decode round-trips for the
# RV64I/M/A(.w)/C/Zicsr/Zba/Zbb/Zbs/Zicond coverage, li expansion cases,
# shamt/imm12 boundaries, register aliases, pc-relative operands, and
# error paths. Self-contained block appended at EOF to minimize merge
# friction.
add_executable(dc_rv64_asm_tests tests/rv64_asm_tests.cpp)
target_link_libraries(dc_rv64_asm_tests PRIVATE dc_arch)
if(MINGW)
    target_link_options(dc_rv64_asm_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_rv64_asm_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_rv64_asm_tests>")
endif()
add_test(NAME dc_rv64_asm_tests COMMAND dc_rv64_asm_tests)

# x86-64 backend tests (dc_x86): Zydis decode/format round-trips on
# hand-encoded bytes, lift smoke over the supported subset, unsupported
# -encoding rejection, and the backendFor() self-registration. Links
# dc_x86 (which pulls dc_arch + dc + dc_zydis transitively). Self-
# contained block appended at EOF to minimize merge friction.
add_executable(dc_x86_tests tests/x64_backend_tests.cpp)
target_link_libraries(dc_x86_tests PRIVATE dc_x86)
if(MINGW)
    target_link_options(dc_x86_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_x86_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_x86_tests>")
endif()
add_test(NAME dc_x86_tests COMMAND dc_x86_tests)

# TypeFactory tests (Phase 3 WS1): algebraic type interning, layout,
# member/bitfield lookup, typedef resolution, and C-spelling names.
# Self-contained block appended at EOF to minimize merge friction.
add_executable(dc_typefactory_tests tests/typefactory_tests.cpp)
target_link_libraries(dc_typefactory_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_typefactory_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_typefactory_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_typefactory_tests>")
endif()
add_test(NAME dc_typefactory_tests COMMAND dc_typefactory_tests)

# Go pclntab recovery tests (Phase 3 WS5): synthetic pcHeader/functab/
# _func/pctab fixtures for Go 1.2-1.24 formats + malformed hardening.
# Self-contained block appended at EOF to minimize merge friction.
add_executable(dc_gopcln_tests tests/gopcln_tests.cpp)
target_link_libraries(dc_gopcln_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_gopcln_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_gopcln_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_gopcln_tests>")
endif()
add_test(NAME dc_gopcln_tests COMMAND dc_gopcln_tests)

# C11 header parser tests (Phase 3 WS1): parseCHeader over the C11
# declaration subset — scalars, tags, typedefs, bitfields, fn ptrs,
# errors and caps. Self-contained block appended at EOF.
add_executable(dc_cheader_tests tests/cheader_tests.cpp)
target_link_libraries(dc_cheader_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_cheader_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_cheader_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_cheader_tests>")
endif()
add_test(NAME dc_cheader_tests COMMAND dc_cheader_tests)

# AArch64 backend tests (dc_arm): hand-encoded A64 decode/format
# round-trips, lift smoke, unsupported-encoding rejection, and the
# backendFor() self-registration. Links dc_arm (which pulls dc_arch +
# dc transitively). Self-contained block appended at EOF.
add_executable(dc_arm_tests tests/arm64_backend_tests.cpp)
target_link_libraries(dc_arm_tests PRIVATE dc_arm)
if(MINGW)
    target_link_options(dc_arm_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_arm_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_arm_tests>")
endif()
add_test(NAME dc_arm_tests COMMAND dc_arm_tests)

# Rust metadata recovery tests (Phase 3 WS5): synthetic fingerprint
# fixtures (.comment/embedded rustc version strings, panic/stdlib
# evidence, rust_* symbols), &str {ptr,len} slice recovery over
# crafted rodata + pointer tables (64/32-bit shapes, UTF-8 validation,
# dedup, caps), malformed-input hardening, and the enum-layout table.
# Self-contained block appended at EOF to minimize merge friction.
add_executable(dc_rust_tests tests/rust_tests.cpp)
target_link_libraries(dc_rust_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_rust_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_rust_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_rust_tests>")
endif()
add_test(NAME dc_rust_tests COMMAND dc_rust_tests)

# RulePool rewrite-engine tests (Phase 3): priority ordering, bottom-up
# fixpoint, fuel-bounded termination, and the migrated mul_shift_add /
# sar_div_pow2 fold rules with negative cases. Self-contained block
# appended at EOF to minimize merge friction.
add_executable(dc_rulepool_tests tests/rulepool_tests.cpp)
target_link_libraries(dc_rulepool_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_rulepool_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_rulepool_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_rulepool_tests>")
endif()
add_test(NAME dc_rulepool_tests COMMAND dc_rulepool_tests)

# TraceDAG bad-edge selection tests: irreducible-CFG fixtures built
# in-memory — structured remainder + minimal gotos vs flat goto soup,
# plus a reducible-CFG no-regression pin. Self-contained block appended
# at EOF to minimize merge friction.
add_executable(dc_badedge_tests tests/badedge_tests.cpp)
target_link_libraries(dc_badedge_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_badedge_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_badedge_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_badedge_tests>")
endif()
add_test(NAME dc_badedge_tests COMMAND dc_badedge_tests)

# Language-detection / metadata-enrichment pipeline tests (Phase 3 WS5
# wiring): dc::clidetail::detectLanguage() Go-vs-Rust-vs-unknown
# precedence, the pclntab -> discovered-symbol conversion
# (goPclnFunctions), and the Rust-augmented string view
# (rustAugmentedView). Compiles the clidetail sources under test
# (heuristics.cpp + its callgraph.cpp/output.cpp helper deps) directly
# into the test exe. Self-contained block appended at EOF.
add_executable(dc_lang_tests tests/lang_tests.cpp
    src/cli/heuristics.cpp src/cli/callgraph.cpp src/cli/output.cpp)
target_include_directories(dc_lang_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/cli)
target_link_libraries(dc_lang_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_lang_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_lang_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_lang_tests>")
endif()
add_test(NAME dc_lang_tests COMMAND dc_lang_tests)

# .retypes archive tests (Phase 3): serialize/parse round-trips over
# nested/recursive/bitfield/fn-ptr type DAGs, canonical byte-stability,
# retypesFromCHeader, malformed-input hardening. Self-contained block.
add_executable(dc_retypes_tests tests/retypes_tests.cpp)
target_link_libraries(dc_retypes_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_retypes_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_retypes_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_retypes_tests>")
endif()
add_test(NAME dc_retypes_tests COMMAND dc_retypes_tests)

# Function-signature recognition tests (Phase 6 WS1 first slice):
# normalized insn tokens per arch, export -> corpus -> match over a
# StubView with hand-encoded RV32, mutation tolerance, binary+text
# corpus round-trips and malformed-input hardening, option caps.
# Links dc (src/sig.cpp) + dc_arch (rv32Backend). Self-contained block
# appended at EOF to minimize merge friction.
add_executable(dc_sig_tests tests/sig_tests.cpp)
target_link_libraries(dc_sig_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_sig_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_sig_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_sig_tests>")
endif()
add_test(NAME dc_sig_tests COMMAND dc_sig_tests)

# --retypes CLI integration tests: archive -> --type vocabulary
# (resolveTypeToken/buildRetypeVocab), parseSigOverride param TypeIds,
# retypeStructOverride member mapping, and loadRetypesFile I/O.
# Compiles the clidetail sources under test (callgraph.cpp + its
# output.cpp printList dep) directly — self-contained EOF block.
add_executable(dc_retypes_cli_tests tests/retypes_cli_tests.cpp
    src/cli/callgraph.cpp src/cli/output.cpp)
target_include_directories(dc_retypes_cli_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/cli)
target_link_libraries(dc_retypes_cli_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_retypes_cli_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_retypes_cli_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_retypes_cli_tests>")
endif()
add_test(NAME dc_retypes_cli_tests COMMAND dc_retypes_cli_tests)

# Emulator debugger-stepping tests (Phase 5 groundwork): InsnInfo
# call/ret decode, Emulator::reset/step/stepOver, register/CSR/freg
# accessors, wide readMem/writeMem, bounded memory access log, and
# watchpoint hits over a synthetic ELF32 built in-test. Self-contained
# block appended at EOF to minimize merge friction.
add_executable(dc_interp_debug_tests tests/interp_debug_tests.cpp)
target_link_libraries(dc_interp_debug_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_interp_debug_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_interp_debug_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_interp_debug_tests>")
endif()
add_test(NAME dc_interp_debug_tests COMMAND dc_interp_debug_tests)

# EmitDocument::sources tests (Phase 3 DWARF leftover): per-statement
# source-location mapping — insnAddr provenance, FnLineMarks file:line
# resolution, structured + flat paths, emitProgram merge, no-DWARF path.
# Self-contained block appended at EOF to minimize merge friction.
add_executable(dc_emit_lines_tests tests/emit_lines_tests.cpp)
target_link_libraries(dc_emit_lines_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_emit_lines_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_emit_lines_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_emit_lines_tests>")
endif()
add_test(NAME dc_emit_lines_tests COMMAND dc_emit_lines_tests)

# GDB RSP server tests (Phase 5): $...#csum framing, ACK/NAK, RLE and
# `}` unescape, command subset (handshake/regs/mem/breakpoints/
# watchpoints/continue/kill/detach), and the in-memory GdbPipe
# transport over a synthetic ELF32 built in-test. Self-contained block
# appended at EOF to minimize merge friction.
add_executable(dc_gdbrsp_tests tests/gdbrsp_tests.cpp)
target_link_libraries(dc_gdbrsp_tests PRIVATE dc dc_gdbemu)
if(MINGW)
    target_link_options(dc_gdbrsp_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_gdbrsp_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_gdbrsp_tests>")
endif()
add_test(NAME dc_gdbrsp_tests COMMAND dc_gdbrsp_tests)

# IDebuggerBackend tests: EmuDebuggerBackend::open over a synthetic
# ELF32 fixture — the unified debugger-session contract (step/run,
# breakpoints, watchpoints, regs, memory, rewind, capability queries).
add_executable(dc_debugger_tests tests/debugger_backend_tests.cpp)
target_link_libraries(dc_debugger_tests PRIVATE dc dc_gdbemu)
if(MINGW)
    target_link_options(dc_debugger_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_debugger_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_debugger_tests>")
endif()
add_test(NAME dc_debugger_tests COMMAND dc_debugger_tests)

# Win32DebuggerBackend tests (native Win32 Debug API backend):
# capability honesty, open() failure paths, and a real launch +
# attach + int3-breakpoint + TF-single-step session against a child
# process (the test binary re-launches itself in --win32-dbg-child
# mode, which waits on the parent handle so it cannot be orphaned).
add_executable(dc_win32_debugger_tests tests/win32_debugger_tests.cpp)
target_link_libraries(dc_win32_debugger_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_win32_debugger_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_win32_debugger_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_win32_debugger_tests>")
endif()
add_test(NAME dc_win32_debugger_tests COMMAND dc_win32_debugger_tests)

# GDB TCP transport tests: GdbTcpListener/GdbTcpConn over a real
# loopback socket (ephemeral port), bidirectional byte fidelity, EOF
# propagation, and a full RSP session (serve() in a thread, framed
# packets from the client) over the same synthetic ELF32 fixture as
# gdbrsp_tests. Self-contained block appended at EOF.
add_executable(dc_gdbtcp_tests tests/gdbtcp_tests.cpp)
target_link_libraries(dc_gdbtcp_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_gdbtcp_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_gdbtcp_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_gdbtcp_tests>")
endif()
add_test(NAME dc_gdbtcp_tests COMMAND dc_gdbtcp_tests)

# --gdb CLI tests (Python): argument-validation errors exit 2 before any
# ELF load, and an end-to-end session spawns `riscv-decomp --gdb 0`,
# reads the ephemeral port from stderr, speaks raw RSP ('?' stop reply,
# 'k' kill) over a real loopback socket, and expects a clean exit.
# Requires the sample_elf fixture like the other decompile tests.
if(Python3_Interpreter_FOUND)
    add_test(NAME gdb_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_gdb.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf "${DC_FIXTURE}")
    set_tests_properties(gdb_cli PROPERTIES
        FIXTURES_REQUIRED sample_elf TIMEOUT 60)
endif()

# Binary-similarity (BSim-lite) tests (Phase 6 WS2 first slice):
# feature extraction from lifted Function IR (normalized disasm tokens,
# call targets, string refs), exact-hash pre-pass, anchor-seeded LCS
# scoring, MatchDirection classification, ordering invariance, cross-arch
# rejection, minTokens/anchorLen/maxResults caps, empty inputs.
# src/bsim.cpp now lives in libdc (promoted at EOF for the CLI --diff
# consumer); this target links it transitively. Self-contained block.
add_executable(dc_bsim_tests tests/bsim_tests.cpp)
target_link_libraries(dc_bsim_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_bsim_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_bsim_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_bsim_tests>")
endif()
add_test(NAME dc_bsim_tests COMMAND dc_bsim_tests)

# ---- Phase 4 GUI (apps/re-gui): optional Qt 6 desktop shell ----
# Self-contained block appended at EOF to minimize merge friction.
# OFF by default; when enabled the subdirectory locates Qt 6 QUIETly and
# skips itself cleanly when Qt is not installed, so neither the default
# build nor ctest is affected. See apps/re-gui/README.md for setup.
option(DC_GUI "Build the Qt 6 desktop GUI (apps/re-gui)" OFF)
if(DC_GUI)
    add_subdirectory(apps/re-gui)
endif()

# ===========================================================================
# Phase 7 first slice: scripting/plugin foundation
# ===========================================================================
# dc::ScriptContext (include/dc/script.hpp + src/script.cpp) is a thin
# engine-facing facade: it owns a BinaryImage + ImageProgramView, an
# optional ReprojDb, and an Analyzer, and delegates every operation to
# the same dc_* APIs the CLI uses. No script VM or new dependency is
# added to the default build — src/script.cpp compiles into libdc and
# the C++ test below is the verification. The nanobind `dc` module in
# bindings/python/ is OFF unless DC_BUILD_PYTHON is set.
#
# Self-contained block appended at EOF to minimize merge friction.
target_sources(dc PRIVATE src/script.cpp)

# ScriptContext tests: open/functions/decompile/rename/setType/search/
# attachDb+analyze+xrefs/undo/openReproj/hook-channel coverage over the
# shared sample.elf fixture (same gating as dc_disasm_tests).
add_executable(dc_script_tests tests/script_tests.cpp)
target_link_libraries(dc_script_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_script_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_script_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_script_tests>")
endif()
if(Python3_Interpreter_FOUND)
    add_test(NAME dc_script_tests COMMAND dc_script_tests ${DC_FIXTURE})
    set_tests_properties(dc_script_tests PROPERTIES
        FIXTURES_REQUIRED sample_elf)
endif()

# Python bindings (nanobind): OFF by default. When enabled, requires
# Python3 dev files plus nanobind — either an installed copy
# (find_package(nanobind), e.g. `python -m nanobind --cmake_dir`) or a
# FetchContent fetch (needs network at configure time). If either is
# missing the option degrades to a STATUS message, never a hard error.
option(DC_BUILD_PYTHON
    "Build the nanobind 'dc' Python module (bindings/python)" OFF)
if(DC_BUILD_PYTHON)
    # nanobind's nanobind-config.cmake consumes Python::Module from the
    # new-style `Python` package (find_package(Python ...)), which is a
    # different target namespace than Python3::Module — find both.
    find_package(Python3 COMPONENTS Interpreter Development.Module QUIET)
    find_package(Python  COMPONENTS Interpreter Development.Module QUIET)
    find_package(nanobind CONFIG QUIET)
    set(DC_NB_OK FALSE)
    if(NOT Python3_FOUND)
        message(STATUS
            "DC_BUILD_PYTHON: Python3 dev files not found; "
            "python bindings disabled")
    elseif(nanobind_FOUND)
        set(DC_NB_OK TRUE)
    else()
        # nanobind ships no library target — FetchContent brings in its
        # CMake package which defines nanobind_add_module().
        include(FetchContent)
        FetchContent_Declare(nanobind
            GIT_REPOSITORY https://github.com/wjakob/nanobind.git
            GIT_TAG v2.2.0)
        FetchContent_MakeAvailable(nanobind)
        if(COMMAND nanobind_add_module)
            set(DC_NB_OK TRUE)
        else()
            message(STATUS
                "DC_BUILD_PYTHON: nanobind unavailable; "
                "python bindings disabled")
        endif()
    endif()
    if(DC_NB_OK)
        # Separate directory scope: bindings/python/CMakeLists.txt
        # overrides CMAKE_IMPORT_LIBRARY_NAME locally (the default
        # "<module>.lib" import lib would collide with libdc's dc.lib)
        # and sets OUTPUT_NAME dc so the extension imports as `dc`.
        add_subdirectory(bindings/python)
        if(Python3_Interpreter_FOUND)
            add_test(NAME python_bindings_smoke
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_python_bindings.py
                    --module-dir ${CMAKE_BINARY_DIR}/python
                    --elf ${DC_FIXTURE})
            set_tests_properties(python_bindings_smoke PROPERTIES
                FIXTURES_REQUIRED sample_elf)
        endif()
    endif()
endif()

# Emulator execution-trace + rewind tests (Phase 5 time-travel
# groundwork): TraceRecord contents per TraceMode, bounded ring
# wraparound, rewind()/stepBack() restoring regs/fregs/pc/steps and
# undoing memory writes, rewind-to-base, PcOnly limitations, and
# re-recording after rewind — over a synthetic ELF32 loop built in-test.
# Self-contained block appended at EOF to minimize merge friction.
add_executable(dc_interp_trace_tests tests/interp_trace_tests.cpp)
target_link_libraries(dc_interp_trace_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_interp_trace_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_interp_trace_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_interp_trace_tests>")
endif()
add_test(NAME dc_interp_trace_tests COMMAND dc_interp_trace_tests)

# ===========================================================================
# CLI consumers of engine features: --retypes-out export + --diff (BSim)
# ===========================================================================
# src/bsim.cpp is promoted from the dc_bsim_tests-local compile into libdc
# so the riscv-decomp --diff flag (src/cli/diffcli.cpp) and future consumers
# link the engine. dc_bsim_tests above keeps passing — it resolves the same
# symbols through libdc now.
target_sources(dc PRIVATE src/bsim.cpp)
target_sources(dc PRIVATE src/bsim_index.cpp)

# --diff A B: BSim-lite binary-similarity report (feature extraction over
# buildFunction-lifted IR + matchFunctions). Self-contained EOF block.
target_sources(riscv-decomp PRIVATE src/cli/diffcli.cpp)

# ---------------------------------------------------------------------------
# Fuzz harness (BUILD_PLAN §411: "parser crashes are P0 defects").
# Standalone mutation fuzzer over the untrusted-input parsers
# (BinaryImage/ELF/PE/Mach-O sniffing, DWARF, PDB, ar, pclntab, C-header,
# RSP dispatch, .reproj). Manual/CI tool — NOT part of the default test
# suite; a short smoke run is registered as dc_fuzz_smoke.
# ---------------------------------------------------------------------------
add_executable(dc_fuzz tests/fuzz/fuzz_driver.cpp)
target_link_libraries(dc_fuzz PRIVATE dc)
if(MSVC)
    target_compile_options(dc_fuzz PRIVATE /W3 /utf-8)
endif()
add_test(NAME dc_fuzz_smoke
    COMMAND dc_fuzz --iterations 200 --seed 1 --max-len 65536)
set_tests_properties(dc_fuzz_smoke PROPERTIES TIMEOUT 600)

# The in-process decompile watchdog (FUZZ_DECOMP_TIMEOUT_MS, default
# 5000 ms) fires on real hangs only. Two legitimate-slow cases exist:
#  - the Z3 switch-bound prover (src/passes/switch.cpp Attempt D) can
#    spend up to ~7 s of bounded solver time on one hostile function —
#    observed ~6-13 s wall in Release on a seed-1 corpus mutant;
#  - unoptimized (-O0/Debug/empty CMAKE_BUILD_TYPE) builds decompile
#    ~3-4x slower still — the same mutant needs ~38 s there.
# Give every config a 30 s watchdog (still catches true infinite loops
# quickly enough for a smoke test); non-Release gets 120 s plus a
# larger ctest TIMEOUT since the whole 200-mutant run is ~2x slower.
set_tests_properties(dc_fuzz_smoke PROPERTIES
    ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=30000")
if(NOT CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    set_tests_properties(dc_fuzz_smoke PROPERTIES
        ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=120000"
        TIMEOUT 900)
endif()

# Batch-isolated smoke campaign for CI: several short child processes with
# separate working directories, so one crashing mutant cannot take down the
# whole run and the wrapper can preserve the exact repro artifact. The long
# in-process corpus smokes below remain available for local campaigns.
if(Python3_Interpreter_FOUND)
    add_test(NAME dc_fuzz_batches
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_fuzz_batches.py
                --fuzz $<TARGET_FILE:dc_fuzz>
                --batches 4 --iterations 100 --seed 7 --max-len 65536
                --corpus-dir ${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/corpus)
    set_tests_properties(dc_fuzz_batches PROPERTIES
        TIMEOUT 600
        ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=30000")
    if(NOT CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
        set_tests_properties(dc_fuzz_batches PROPERTIES
            TIMEOUT 1200
            ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=120000")
    endif()

    # Process-level complement to dc_fuzz: mutate structured ELF/.reproj
    # seeds and launch the real riscv-decomp executable so the CLI-side RPC
    # dispatcher, .reproj import/export/decompile paths, and end-to-end
    # DWARF consumers are covered. Keep this deterministic smoke small —
    # twelve iterations are four RPC batches plus four database and four
    # DWARF cases (only a few seconds in a Release build).
    add_test(NAME dc_fuzz_integration_smoke
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/fuzz_integration.py
                --decompiler $<TARGET_FILE:riscv-decomp>
                --elf ${DC_FIXTURE}
                --iterations 12 --seed 1 --timeout 10
                --artifact-dir ${CMAKE_CURRENT_BINARY_DIR}/fuzz-integration-artifacts)
    set_tests_properties(dc_fuzz_integration_smoke PROPERTIES
        FIXTURES_REQUIRED sample_elf
        TIMEOUT 240)
    if(NOT CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
        set_tests_properties(dc_fuzz_integration_smoke PROPERTIES TIMEOUT 600)
    endif()
endif()

# --retypes-out round-trip + --diff BSim report CLI checks. Hand-encodes a
# .retypes archive in-test (no fixture file needed), verifies export ->
# re-import fidelity and self/stripped diff matches. Needs both the
# sample.elf and stripped.elf fixtures.
if(Python3_Interpreter_FOUND)
    add_test(NAME retypes_diff_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_retypes_diff.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf ${DC_FIXTURE})
    set_tests_properties(retypes_diff_cli PROPERTIES
        FIXTURES_REQUIRED "sample_elf;stripped_elf" TIMEOUT 60)
endif()

# ===========================================================================
# Signature corpus BUILDER (sigdb): buildSignatures over ProgramView +
# mergeCorpora dedup/name-conflict resolution + text/binary emission.
# Composes over sig.hpp's exportSignatureRange (added for the explicit
# extent hint). Self-contained EOF block appended to minimize merge
# friction; --sig-build FILE / --sig-build-binary are wired in
# src/cli (heuristics.cpp runSigBuildExport, called from pipeline.cpp
# and imagepipe.cpp).
# ===========================================================================
target_sources(dc PRIVATE src/sigdb.cpp)

add_executable(dc_sigdb_tests tests/sigdb_tests.cpp)
target_link_libraries(dc_sigdb_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_sigdb_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_sigdb_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_sigdb_tests>")
endif()
add_test(NAME dc_sigdb_tests COMMAND dc_sigdb_tests)

# .resig masked byte-pattern signature tests (Phase 6 WS1 second slice):
# CRC-16/CCITT-FALSE vectors, buildResigEntry/buildResig over a stub
# RV32 view (terminator + pointer masking, kept-byte floor), codec
# round-trip + malformed-input rejection, and matchResig scoring.
# Self-contained block appended at EOF-adjacent position to minimize
# merge friction; links dc + dc_arch like dc_sigdb_tests.
add_executable(dc_resig_tests tests/resig_tests.cpp)
target_link_libraries(dc_resig_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_resig_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_resig_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_resig_tests>")
endif()
add_test(NAME dc_resig_tests COMMAND dc_resig_tests)

# Bitfield recovery tests (emit_bitfield.cpp): single-store insert
# idioms plus register-chained multi-store RMW sequences — pending-range
# simulation, veto paths, member-store emission.
add_executable(dc_bitfield_tests tests/bitfield_tests.cpp)
target_link_libraries(dc_bitfield_tests PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_bitfield_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_bitfield_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_bitfield_tests>")
endif()
add_test(NAME dc_bitfield_tests COMMAND dc_bitfield_tests)

# Z3/SMT wrapper tests (include/dc/smt.hpp over vendored third_party/z3):
# sat/unsat round-trips on bitvector constraint shapes a decompiler
# analysis would emit — mask bounds, jump-table index proofs, model
# reads. Links dc, which carries the z3 imported target privately.
add_executable(dc_smt_tests tests/smt_tests.cpp)
target_link_libraries(dc_smt_tests PRIVATE dc)
add_test(NAME dc_smt_tests COMMAND dc_smt_tests)

# re-siggen (Phase 6 WS1): standalone .resig bundle builder over .a/.lib
# archives and .o/ELF objects — ArchiveFile member staging + ElfFile/
# BinaryImage loading + buildResig/saveResigFile. Links the arch
# backend libs so backendFor() resolves RV32/RV64/X64/AARCH64.
add_executable(re-siggen tools/re-siggen.cpp)
target_link_libraries(re-siggen PRIVATE dc dc_arch dc_x86 dc_arm)
if(MINGW)
    target_link_options(re-siggen PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET re-siggen POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:re-siggen>")
endif()

if(Python3_Interpreter_FOUND)
    # re-siggen end-to-end: builds a .a containing a hand-crafted ELF32
    # ET_REL EM_RISCV object in-test (no fixture file), asserts a DCRS
    # bundle comes out, and that a text input fails cleanly.
    add_test(NAME siggen_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_siggen.py
                --siggen $<TARGET_FILE:re-siggen>
                --workdir ${CMAKE_CURRENT_BINARY_DIR}/siggen_check)
    set_tests_properties(siggen_cli PROPERTIES TIMEOUT 60)

    # re-siggen COFF path: synthesizes an AMD64 .obj + SysV ar wrapper
    # in-test, asserts a DCRS bundle with the expected function names,
    # plus bare-.obj input and bad-machine rejection.
    add_test(NAME sigcoff_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_sigcoff.py
                --siggen $<TARGET_FILE:re-siggen>
                --workdir ${CMAKE_CURRENT_BINARY_DIR}/sigcoff_check)
    set_tests_properties(sigcoff_cli PROPERTIES TIMEOUT 60)
endif()

# PDB -> --image line-info tests (Phase 3): pdbSectionVa section-number
# mapping and pdbLineInfo()'s contribution->module->C13-row ->
# FnSourceLocs/FnLineMarks fill over the shared synthetic MSF/PDB
# fixture (tests/pdb_fixture.hpp, also used by dc_pdb_tests). Compiles
# the clidetail sources under test (pdbpipe.cpp + its
# heuristics/callgraph/output helper deps, same recipe as dc_lang_tests)
# directly into this executable. Self-contained EOF block.
add_executable(dc_pdbpipe_tests tests/pdbpipe_tests.cpp
    src/cli/pdbpipe.cpp src/cli/heuristics.cpp src/cli/callgraph.cpp
    src/cli/output.cpp)
target_include_directories(dc_pdbpipe_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/cli
    ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_link_libraries(dc_pdbpipe_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_pdbpipe_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_pdbpipe_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_pdbpipe_tests>")
endif()
add_test(NAME dc_pdbpipe_tests COMMAND dc_pdbpipe_tests)

# ===========================================================================
# --rpc headless daemon (VS Code extension transport): newline-delimited
# JSON {id,method,params} -> {id,result|error} on stdio. Self-contained EOF
# block; src/cli/rpc.cpp is part of the riscv-decomp executable.
# ===========================================================================
target_sources(riscv-decomp PRIVATE src/cli/rpc.cpp)

if(Python3_Interpreter_FOUND)
    add_test(NAME rpc_daemon
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_rpc.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf ${DC_FIXTURE})
    set_tests_properties(rpc_daemon PROPERTIES
        FIXTURES_REQUIRED sample_elf TIMEOUT 120)

    # --sig-build FILE / --sig-build-binary CLI checks: export a corpus
    # from sample.elf (text + binary), verify headers/entries, feed it
    # back via --sig against stripped.elf (self-match -> score=1.00 and
    # real names on sub_* fallbacks), and check the unwritable-path
    # error. Needs both the sample.elf and stripped.elf fixtures.
    add_test(NAME sigbuild_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_sigbuild.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf ${DC_FIXTURE})
    set_tests_properties(sigbuild_cli PROPERTIES
        FIXTURES_REQUIRED "sample_elf;stripped_elf" TIMEOUT 60)

    # --sig FILE with a .resig (DCRS) corpus: re-siggen builds the
    # bundle from sample.elf, then the decompiler self-matches it
    # against stripped.elf — same score=1.00 + fallback-rename
    # guarantees as sigbuild_cli, for the masked byte-pattern engine.
    add_test(NAME sigresig_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_sigresig.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --siggen $<TARGET_FILE:re-siggen>
                --elf ${DC_FIXTURE})
    set_tests_properties(sigresig_cli PROPERTIES
        FIXTURES_REQUIRED "sample_elf;stripped_elf" TIMEOUT 60)
endif()

# ===========================================================================
# .retrace trace-file serialization (Phase 5 time-travel trace store,
# compact-binary slice): saveTrace/loadTrace/replayTrace over
# Emulator::startTrace TraceRecord rings + Sim base snapshot, FNV-1a
# integrity, fuzz-hardened parser. Self-contained EOF block; src/retrace.cpp
# joins libdc here. TODO(parent): --trace FILE / --replay FILE CLI flags.
# ===========================================================================
target_sources(dc PRIVATE src/retrace.cpp)

add_executable(dc_retrace_tests tests/retrace_tests.cpp)
# dc_gdbemu adds the Arm64Emu/X64Emu .retrace round-trip coverage
# (src/retrace64.cpp); it PUBLIC-links dc_arm_emu/dc_x64_emu.
target_link_libraries(dc_retrace_tests PRIVATE dc dc_gdbemu)
if(MINGW)
    target_link_options(dc_retrace_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_retrace_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_retrace_tests>")
endif()
add_test(NAME dc_retrace_tests COMMAND dc_retrace_tests)

# ===========================================================================
# Phase 7 collaboration foundation: per-item op-log sync engine
# (include/dc/collab.hpp + src/collab.cpp). Transport-agnostic
# Operation/OpLog/SyncEngine with deterministic LWW conflict resolution
# and .reops JSON-lines sidecar sync next to the .reproj (socket/HTTP
# transport deferred to the re-server slice). src/collab.cpp joins libdc
# here; the test below is a standalone executable. Self-contained EOF
# block appended to minimize merge friction.
# ===========================================================================
target_sources(dc PRIVATE src/collab.cpp)

add_executable(dc_collab_tests tests/collab_tests.cpp)
target_link_libraries(dc_collab_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_collab_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_collab_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_collab_tests>")
endif()
add_test(NAME dc_collab_tests COMMAND dc_collab_tests)

# ===========================================================================
# re-server: collaboration op-log TCP transport (include/dc/
# collab_server.hpp + src/collab_server.cpp). Line-delimited JSON protocol
# over SyncEngine: CollabServer owns a ReprojDb+SyncEngine and serves
# hello/pull/push/ops/ping to bounded per-client threads; CollabClient
# auto-merges broadcast ops. Plain TCP by default; --tls (apps/re-server/
# tls.cpp: Schannel on Windows, OpenSSL elsewhere when found) fronts the
# same protocol with TLS.
# src/collab_server.cpp joins libdc here; the test is a standalone exe
# doing in-process client/server sync over 127.0.0.1 ephemeral ports.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
target_sources(dc PRIVATE src/collab_server.cpp)

add_executable(dc_collab_server_tests tests/collab_server_tests.cpp)
target_link_libraries(dc_collab_server_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_collab_server_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_collab_server_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_collab_server_tests>")
endif()
add_test(NAME dc_collab_server_tests COMMAND dc_collab_server_tests)

# ===========================================================================
# --trace/--replay .retrace CLI checks (tests/check_trace.py): argument
# validation, --emulate + --trace writing a loadable DCRTRACE file, and
# --replay printing the trace summary plus --rewind/--rewind-to
# demonstrations on the imported ring. Requires the sample_elf fixture.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
if(Python3_Interpreter_FOUND)
    add_test(NAME trace_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_trace.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf "${DC_FIXTURE}")
    set_tests_properties(trace_cli PROPERTIES
        FIXTURES_REQUIRED sample_elf TIMEOUT 120)
endif()


# ===========================================================================
# Optional sanitizer build for the fuzz harness (dc_fuzz). OFF by default so
# the normal build is untouched; enable in a dedicated build dir:
#   cmake -B build-fuzz -G Ninja -DDC_FUZZ_SANITIZE=ON <other options>
# Instruments libdc + dc_fuzz with ASan/UBSan (GCC/Clang) or /fsanitize=address
# (MSVC — no UBSan equivalent). Parsers live in libdc, so instrumenting only
# dc_fuzz would miss in-library UB; this option covers both.
# ===========================================================================
option(DC_FUZZ_SANITIZE "Build dc_fuzz + libdc with ASan/UBSan" OFF)
if(DC_FUZZ_SANITIZE)
    if(MSVC)
        target_compile_options(dc PRIVATE /fsanitize=address)
        target_link_options(dc PRIVATE /fsanitize=address)
        target_compile_options(dc_fuzz PRIVATE /fsanitize=address)
        target_link_options(dc_fuzz PRIVATE /fsanitize=address)
    else()
        target_compile_options(dc PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_link_options(dc PRIVATE -fsanitize=address,undefined)
        target_compile_options(dc_fuzz PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_link_options(dc_fuzz PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# ===========================================================================
# TLS backend detection for re-server/re-collab --tls (apps/re-server/
# tls.cpp). Windows uses Schannel (zero deps: secur32/ws2_32/crypt32);
# on other platforms OpenSSL is used when found — otherwise tls.cpp
# compiles its loud-failure stubs and --tls errors out at runtime.
# Optional by design: a missing OpenSSL never breaks the build.
# ===========================================================================
if(NOT WIN32)
    find_package(OpenSSL QUIET)
endif()

# ===========================================================================
# re-collab: standalone CLI front-end for the Phase 7 collaboration op-log
# engine (include/dc/collab.hpp) and re-server transport
# (include/dc/collab_server.hpp). Subcommands: edit/export/import/info
# (.reproj <-> .reops sidecar sync through SyncEngine) plus serve/sync
# (CollabServer/CollabClient over TCP). Links libdc only; own main() so
# src/main.cpp and the shared riscv-decomp target stay untouched.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
add_executable(re-collab apps/re-collab/main.cpp apps/re-server/tls.cpp)
target_link_libraries(re-collab PRIVATE dc)
if(WIN32)
    # tls.cpp: Windows Schannel (secur32) + Winsock for --tls/--tls-insecure.
    target_link_libraries(re-collab PRIVATE secur32 ws2_32 crypt32)
elseif(OpenSSL_FOUND)
    # tls.cpp: OpenSSL backend (RE_TLS_OPENSSL selects it in the source).
    target_compile_definitions(re-collab PRIVATE RE_TLS_OPENSSL=1)
    target_link_libraries(re-collab PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
if(MINGW)
    target_link_options(re-collab PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET re-collab POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:re-collab>")
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME collab_cli_check
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_collab.py
            --re-collab $<TARGET_FILE:re-collab>)
endif()

# ===========================================================================
# DWARF5 .debug_names function-naming e2e: a stripped fixture ELF gains
# .debug_info/.debug_abbrev/.debug_str/.debug_names sections (synthesized by
# tests/make_names_elf.py) naming one discovered function; the pipeline's
# fallback-only rename must turn sub_1038 into "dwmain". Self-contained EOF
# block appended to minimize merge friction.
# ===========================================================================
if(Python3_Interpreter_FOUND)
    set(DC_NAMES_STRIPPED "${CMAKE_CURRENT_BINARY_DIR}/names_stripped.elf")
    set(DC_NAMES_ELF "${CMAKE_CURRENT_BINARY_DIR}/names_dwmain.elf")

    add_test(NAME make_names_stripped
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_stripped.py"
            "${DC_FIXTURE}" "${DC_NAMES_STRIPPED}")
    set_tests_properties(make_names_stripped PROPERTIES
        FIXTURES_REQUIRED sample_elf
        FIXTURES_SETUP names_stripped_elf)

    # main() @ 0x1038 in the fixture; the synthesized DWARF CU describes a
    # subprogram DIE there named "dwmain".
    add_test(NAME make_names_elf
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_names_elf.py"
            "${DC_NAMES_STRIPPED}" "${DC_NAMES_ELF}" 0x1038 dwmain 0x20)
    set_tests_properties(make_names_elf PROPERTIES
        FIXTURES_REQUIRED names_stripped_elf
        FIXTURES_SETUP names_elf)

    # The index resolves the name for the synthesized fallback: --list
    # shows dwmain at 0x1038 where the stripped control shows sub_1038.
    add_test(NAME names_list
        COMMAND ${Python3_EXECUTABLE} -c [=[
import subprocess, sys
decomp, elf = sys.argv[1:3]
r = subprocess.run([decomp, '--list', elf], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
rows = {l.split()[2]: l.split()[0] for l in r.stdout.splitlines()}
assert rows.get('dwmain') == '0x00001038', r.stdout
assert 'sub_1038' not in rows, r.stdout
print('debug_names: --list names sub_1038 -> dwmain')
]=] "$<TARGET_FILE:riscv-decomp>" "${DC_NAMES_ELF}")
    set_tests_properties(names_list PROPERTIES
        FIXTURES_REQUIRED names_elf)

    # --func resolves the DWARF name end-to-end; the stripped control
    # (same ELF minus the debug sections) keeps the sub_<hex> fallback.
    add_test(NAME names_func
        COMMAND ${Python3_EXECUTABLE} -c [=[
import subprocess, sys
decomp, elf, stripped = sys.argv[1:4]
def out(*args):
    r = subprocess.run([decomp, *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout
body = out('--func', 'dwmain', elf)
assert 'dwmain @ 0x1038' in body, body
ctl = out('--list', stripped)
assert any(l.split()[2] == 'sub_1038' for l in ctl.splitlines()), ctl
print('debug_names: --func dwmain ok; control stays sub_1038')
]=] "$<TARGET_FILE:riscv-decomp>" "${DC_NAMES_ELF}" "${DC_NAMES_STRIPPED}")
    set_tests_properties(names_func PROPERTIES
        FIXTURES_REQUIRED "names_elf;names_stripped_elf")
endif()

# ===========================================================================
# rpcproto: JSON-lines RPC wire format extracted from src/cli/rpc.cpp into
# libdc (include/dc/rpcproto.hpp + src/rpcproto.cpp) so the dc_fuzz harness
# can exercise the --rpc parser/dispatch frame path. src/cli/rpc.cpp keeps
# the method implementations and links against these primitives.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
target_sources(dc PRIVATE src/rpcproto.cpp)

# ===========================================================================
# Collab op-log coverage for daemon/CLI db edits (Phase 7 follow-up):
# check_collab.py gains optional --decomp/--elf args that drive an --rpc
# rename/setType and --db-* CLI edits into .reproj databases and verify the
# .reops sidecar picks them up (re-collab info/export/import). Runs the
# same script as collab_cli_check plus the daemon/CLI section; requires
# the sample_elf fixture, riscv-decomp, and re-collab.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
if(Python3_Interpreter_FOUND)
    add_test(NAME collab_daemon_cli
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_collab.py
            --re-collab $<TARGET_FILE:re-collab>
            --decomp $<TARGET_FILE:riscv-decomp>
            --elf ${DC_FIXTURE})
    set_tests_properties(collab_daemon_cli PROPERTIES
        FIXTURES_REQUIRED sample_elf TIMEOUT 180)
endif()

# ===========================================================================
# dc_fuzz coverage extension: multi-arch decode/format/lift target.
# tests/fuzz/fuzz_driver.cpp now streams mutant bytes through the
# IArchBackend decode -> formatDecoded -> liftDecoded pipeline for all
# four backends (RV32/RV64 via dc_arch, x86-64 via dc_x86, AArch64 via
# dc_arm) plus ELF/PE/Mach-O/DWARF-aware mutators and a .retypes
# serialize->parse round-trip. dc_fuzz previously linked only `dc`,
# which does not pull in dc_x86/dc_arm objects, so the x64/arm64
# backends would be unavailable symbols. Self-contained EOF block
# appended to minimize merge friction; no existing lines modified.
# ===========================================================================
target_link_libraries(dc_fuzz PRIVATE dc_x86 dc_arm)

# ===========================================================================
# Sanitizer coverage for the dc_fuzz decode target: the existing
# DC_FUZZ_SANITIZE block instruments only `dc` + `dc_fuzz`, but the new
# decode/format/lift path executes inside dc_arch/dc_x86/dc_arm objects,
# which would escape instrumentation. Instrument those backend libs too
# when the option is enabled (no-op otherwise). Self-contained EOF block.
# ===========================================================================
if(DC_FUZZ_SANITIZE)
    if(MSVC)
        target_compile_options(dc_arch PRIVATE /fsanitize=address)
        target_compile_options(dc_x86 PRIVATE /fsanitize=address)
        target_compile_options(dc_arm PRIVATE /fsanitize=address)
        target_link_options(dc_x86 PRIVATE /fsanitize=address)
        target_link_options(dc_arm PRIVATE /fsanitize=address)
    else()
        target_compile_options(dc_arch PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_compile_options(dc_x86 PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_compile_options(dc_arm PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_link_options(dc_x86 PRIVATE -fsanitize=address,undefined)
        target_link_options(dc_arm PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# ===========================================================================
# dc_fuzz deeper smoke: the stock dc_fuzz_smoke runs only 200 iterations
# over the built-in synthetic seeds (~5 s). This companion test runs the
# same harness over the on-disk corpus (tests/fuzz/corpus: real/sample
# ELFs, .reproj, plus the hand-crafted PE-import/Mach-O/DWARF seeds) for
# 1200 iterations at a bounded mutant size — measured ~80 s on a dev
# box, inside the 120 s timeout. Append-only; the original smoke test
# is untouched.
# ===========================================================================
add_test(NAME dc_fuzz_smoke_corpus
    COMMAND dc_fuzz --iterations 1200 --seed 7 --max-len 65536
            --corpus-dir ${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/corpus)
set_tests_properties(dc_fuzz_smoke_corpus PROPERTIES TIMEOUT 600)
# Same watchdog rationale as dc_fuzz_smoke above: bounded-but-slow
# decompiles (Z3 switch prover ~7 s worst case; ~4x slower unoptimized).
set_tests_properties(dc_fuzz_smoke_corpus PROPERTIES
    ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=30000")
if(NOT CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    # WSL-verified: Debug needs ~700s for the 1200-mutant corpus run —
    # the flat 600s ceiling times out even solo. 1200s matches the
    # ~2x headroom dc_fuzz_smoke_corpus_deep gets in non-Release.
    set_tests_properties(dc_fuzz_smoke_corpus PROPERTIES TIMEOUT 1200)
    set_tests_properties(dc_fuzz_smoke_corpus PROPERTIES
        ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=120000")
endif()

# ===========================================================================
# dc_fuzz coverage extension round 2: tests/fuzz/fuzz_driver.cpp now also
# streams mutants through the .sig signature-corpus loaders + sigdb
# build/match/merge paths, the dc::script ScriptContext facade (bounded
# decompile, attachDb fingerprint gate, sampled openReproj), deeper
# PDB/Go-pclntab/archive member-table queries, an 11-section DWARF
# partition (loclists/addr/loc/strOffsets/rnglists/debug_names slots),
# and structure-aware mutators for ar member headers, .sig records,
# Go pcHeader words, ELF section headers, SQLite .reproj header fields,
# and DWARF unit lengths. Corpus grew to 43 seeds (valid GNU/thin ar
# archives, text+binary .sig corpora, a fully-parsing Go 1.20 pclntab).
# Measured 20-119 s for 500-1200 corpus iterations on a dev box (very
# wide AV/IO jitter; image-loading mutants pay extra sig/script
# passes), so this deeper pass runs 500 iterations with a different
# seed — a different mutant stream over the same corpus, comfortably
# inside the 120 s timeout. Append-only EOF block; existing tests
# untouched.
# ===========================================================================
add_test(NAME dc_fuzz_smoke_corpus_deep
    COMMAND dc_fuzz --iterations 500 --seed 11 --max-len 65536
            --corpus-dir ${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/corpus)
set_tests_properties(dc_fuzz_smoke_corpus_deep PROPERTIES TIMEOUT 600)
if(NOT CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    set_tests_properties(dc_fuzz_smoke_corpus_deep PROPERTIES TIMEOUT 900)
endif()
set_tests_properties(dc_fuzz_smoke_corpus_deep PROPERTIES
    ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=30000")
if(NOT CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    set_tests_properties(dc_fuzz_smoke_corpus_deep PROPERTIES
        ENVIRONMENT "FUZZ_DECOMP_TIMEOUT_MS=120000")
endif()

# ===========================================================================
# RV32 execution differential test (Features/SLEIGH_DECISION.md oracle):
# tests/rv32_exec_difftest.py generates random RV32IMC programs, runs them
# under BOTH Unicorn Engine (UC_ARCH_RISCV/UC_MODE_RISCV32 — the external
# semantic oracle) and the libdc interpreter via the tests/rv32_emu_run
# helper (src/interp.cpp stepInsn over a flat memory image), then compares
# outcome class, pc, the GPR file, and an FNV-1a memory hash. The Python
# side exits 77 when the unicorn module or the helper binary is missing, so
# the test skips cleanly on machines without the oracle. Self-contained EOF
# block appended to minimize merge friction.
# ===========================================================================
add_executable(dc_rv32_emu_run tests/rv32_emu_run.cpp)
target_link_libraries(dc_rv32_emu_run PRIVATE dc)
if(MINGW)
    target_link_options(dc_rv32_emu_run PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_rv32_emu_run POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_rv32_emu_run>")
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME rv32_exec_difftest
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/rv32_exec_difftest.py
            --emu $<TARGET_FILE:dc_rv32_emu_run>
            --cases 300 --seed 12648430)
    set_tests_properties(rv32_exec_difftest PROPERTIES
        SKIP_RETURN_CODE 77 TIMEOUT 300)
endif()

# ===========================================================================
# AArch64 execution engine (Arm64Emu): decode -> arm64::liftInsn ->
# interpret. Lives in its own library because `dc` cannot depend on
# dc_arm (dc_arm -> dc_arch -> dc). Links dc_arm transitively for
# decodeInsn/liftInsn plus dc::fp helpers via dc.
# ===========================================================================
add_library(dc_arm_emu STATIC src/arm64_interp.cpp)
target_include_directories(dc_arm_emu PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_arm/include)
target_link_libraries(dc_arm_emu PUBLIC dc_arm)

add_executable(dc_arm_interp_tests tests/arm64_interp_tests.cpp)
target_link_libraries(dc_arm_interp_tests PRIVATE dc_arm_emu)
if(MINGW)
    target_link_options(dc_arm_interp_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_arm_interp_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_arm_interp_tests>")
endif()
add_test(NAME dc_arm_interp_tests COMMAND dc_arm_interp_tests)

# ===========================================================================
# x86-64 execution engine (X64Emu): decode -> x64Backend().liftDecoded ->
# interpret. Lives in its own library because `dc` cannot depend on
# dc_x86 (dc_x86 -> dc_arch -> dc). Links dc_x86 for the backend and dc
# for the fp helpers.
# ===========================================================================
add_library(dc_x64_emu STATIC src/x64_interp.cpp)
target_include_directories(dc_x64_emu PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(dc_x64_emu PUBLIC dc_x86)

add_executable(dc_x64_interp_tests tests/x64_interp_tests.cpp)
target_link_libraries(dc_x64_interp_tests PRIVATE dc_x64_emu)
if(MINGW)
    target_link_options(dc_x64_interp_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_x64_interp_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_x64_interp_tests>")
endif()
add_test(NAME dc_x64_interp_tests COMMAND dc_x64_interp_tests)

# ===========================================================================
# AArch64 execution differential test: tests/arm64_exec_difftest.py generates
# random A64 programs restricted to the subset both engines implement
# identically (integer ALU, branches, GPR load/store, movz/movk/movn,
# adr, csel, mul/div, exclusive-free), runs them under BOTH Unicorn Engine
# (UC_ARCH_ARM64/UC_MODE_ARM — the external semantic oracle) and the
# Arm64Emu interpreter via the tests/arm64_emu_run helper, then compares
# outcome class, pc, the x0..x30+sp register file, NZCV flags, and an
# FNV-1a memory hash. The Python side exits 77 when the unicorn module or
# the helper binary is missing, so the test skips cleanly on machines
# without the oracle. Self-contained EOF block appended to minimize merge
# friction.
# ===========================================================================
add_executable(dc_arm_emu_run tests/arm64_emu_run.cpp)
target_link_libraries(dc_arm_emu_run PRIVATE dc_arm_emu)
if(MINGW)
    target_link_options(dc_arm_emu_run PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_arm_emu_run POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_arm_emu_run>")
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME arm64_exec_difftest
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/arm64_exec_difftest.py
            --emu $<TARGET_FILE:dc_arm_emu_run>
            --cases 300 --seed 12648431)
    set_tests_properties(arm64_exec_difftest PROPERTIES
        SKIP_RETURN_CODE 77 TIMEOUT 300)
endif()

# ===========================================================================
# dist packaging: tools/build_dist.py assembles dist/ (cli + gui + docs)
# from the configured build tree(s). Run `ninja dist` or
# `cmake --build build-msvc --target dist`. The GUI payload comes from a
# sibling build-gui dir (Qt deployment already applied there); override with
# --gui-build if it lives elsewhere.
# ===========================================================================
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_custom_target(dist
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tools/build_dist.py
                --cli-build ${CMAKE_BINARY_DIR}
        COMMENT "Assembling dist/ package")
endif()

# ===========================================================================
# RV64 execution differential test: tests/rv64_exec_difftest.py generates
# random RV64IMAC programs (Zba/Zbb/Zbs/Zicond, FP, Zicsr and
# privileged SYSTEM forms excluded — Unicorn RISCV64 lacks the first four
# groups, verified empirically), runs them under BOTH Unicorn Engine
# (UC_ARCH_RISCV/UC_MODE_RISCV64 — the external semantic oracle) and an
# RV64 interpreter inside tests/rv64_emu_run.cpp (fetch ->
# dc::rv64Backend().decode -> liftDecoded -> interpret raw IR v2 over a
# flat memory image; libdc ships no RV64 execution engine — src/interp.cpp
# stepInsn is RV32-only), then compares outcome class, pc, the 64-bit GPR
# file, and an FNV-1a memory hash. The Python side exits 77 when the
# unicorn module or the helper binary is missing, so the test skips
# cleanly on machines without the oracle. Self-contained EOF block
# appended to minimize merge friction.
# ===========================================================================
add_executable(dc_rv64_emu_run tests/rv64_emu_run.cpp)
target_link_libraries(dc_rv64_emu_run PRIVATE dc dc_arch)
if(MINGW)
    target_link_options(dc_rv64_emu_run PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_rv64_emu_run POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_rv64_emu_run>")
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME rv64_exec_difftest
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/rv64_exec_difftest.py
            --emu $<TARGET_FILE:dc_rv64_emu_run>
            --cases 300 --seed 12648433)
    set_tests_properties(rv64_exec_difftest PROPERTIES
        SKIP_RETURN_CODE 77 TIMEOUT 300)
endif()

# ===========================================================================
# x86-64 execution differential test: tests/x64_exec_difftest.py generates
# random x86-64 programs restricted to the subset both engines implement
# identically (integer mov/ALU/shift/rotate/bit-op, push/pop, near
# call/ret/jmp/jcc/loop/jrcxz, cmov/setcc, xchg, inc/dec/neg/not,
# bit-scan, bswap, xadd/cmpxchg, bt*, shld/shrd, movzx/movsx/movsxd, lea,
# movbe/crc32, cbw-family, a small SSE2 subset), runs them under BOTH
# Unicorn Engine (UC_ARCH_X86/UC_MODE_64 — the external semantic oracle)
# and the X64Emu interpreter via the tests/x64_emu_run helper, then
# compares outcome class, pc, the rax..r15 GPR file, the six modeled
# EFLAGS bits (mask 0xCC5), and an FNV-1a memory hash. The Python side
# exits 77 when the unicorn module or the helper binary is missing, so
# the test skips cleanly on machines without the oracle. Self-contained
# EOF block appended to minimize merge friction.
# ===========================================================================
add_executable(dc_x64_emu_run tests/x64_emu_run.cpp)
target_link_libraries(dc_x64_emu_run PRIVATE dc_x64_emu)
if(MINGW)
    target_link_options(dc_x64_emu_run PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_x64_emu_run POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_x64_emu_run>")
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME x64_exec_difftest
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/x64_exec_difftest.py
            --emu $<TARGET_FILE:dc_x64_emu_run>
            --cases 300 --seed 12648432)
    set_tests_properties(x64_exec_difftest PROPERTIES
        SKIP_RETURN_CODE 77 TIMEOUT 300)
endif()

# ===========================================================================
# GDB RSP adapters for the 64-bit engines (Arm64GdbEmu/X64GdbEmu): wrap
# dc::Arm64Emu/dc::X64Emu behind the GdbEmu interface so GdbRspServer
# can debug them. src/debugger_backend.cpp adds the IDebuggerBackend
# implementation (EmuDebuggerBackend) over the same adapters plus the
# open() image-load dispatch the --rpc emu* sessions route through.
# Lives in its own library because dc cannot link
# dc_arm_emu/dc_x64_emu (they reach back into dc through dc_arch/dc_x86 —
# a static-lib cycle). Links both emu libs PUBLIC so consumers get the
# transitive dc_arm/dc_x86/dc_arch/dc chain.
# ===========================================================================
add_library(dc_gdbemu STATIC src/gdbemu_adapters.cpp src/debugger_backend.cpp)
target_include_directories(dc_gdbemu PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(dc_gdbemu PUBLIC dc_arm_emu dc_x64_emu dc_rv64_emu)

# ===========================================================================
# dc_fuzz coverage extension round 3: tests/fuzz/fuzz_driver.cpp now also
# steps mutant bytes through the Arm64Emu/X64Emu execution engines
# (decode -> lift -> exec, bounded) and drives the Arm64GdbEmu/X64GdbEmu
# adapters + GdbRspServer with a bounded RSP packet sweep, plus ELF64
# multi-arch (EM_X86_64/EM_AARCH64) image->exec-segment emu runs and
# EVEX masked-store/scatter instruction blobs. Those symbols live in
# dc_arm_emu/dc_x64_emu/dc_gdbemu, which dc_fuzz did not previously
# link. Self-contained EOF block; existing lines untouched. NOTE: keep
# this block LAST — it depends on dc_gdbemu defined above.
# ===========================================================================
target_link_libraries(dc_fuzz PRIVATE dc_gdbemu)

# dc_fuzz sanitizer coverage round 3: the new emu/adapter objects execute
# inside dc_arm_emu/dc_x64_emu/dc_gdbemu; instrument them too when
# DC_FUZZ_SANITIZE is on (dc_arm/dc_x86/dc_arch are already covered by
# the round-1 block). No-op otherwise. Self-contained EOF block.
# ===========================================================================
if(DC_FUZZ_SANITIZE)
    if(MSVC)
        target_compile_options(dc_arm_emu PRIVATE /fsanitize=address)
        target_compile_options(dc_x64_emu PRIVATE /fsanitize=address)
        target_compile_options(dc_gdbemu PRIVATE /fsanitize=address)
        target_link_options(dc_arm_emu PRIVATE /fsanitize=address)
        target_link_options(dc_x64_emu PRIVATE /fsanitize=address)
        target_link_options(dc_gdbemu PRIVATE /fsanitize=address)
    else()
        target_compile_options(dc_arm_emu PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_compile_options(dc_x64_emu PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_compile_options(dc_gdbemu PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -g)
        target_link_options(dc_arm_emu PRIVATE -fsanitize=address,undefined)
        target_link_options(dc_x64_emu PRIVATE -fsanitize=address,undefined)
        target_link_options(dc_gdbemu PRIVATE -fsanitize=address,undefined)
    endif()
endif()

# ===========================================================================
# .retrace import/export for the 64-bit engines (Arm64Emu/X64Emu):
# src/retrace64.cpp converts the engines' delta undo traces to/from the
# arch-generic section-5 payload in src/retrace.cpp (lib dc) and installs
# them via Arm64Emu/X64Emu::importTrace. Lives in dc_gdbemu for the same
# static-lib-cycle reason as gdbemu_adapters.cpp. Self-contained EOF
# block; existing lines untouched.
# ===========================================================================
target_sources(dc_gdbemu PRIVATE src/retrace64.cpp)

# ===========================================================================
# RV64 execution engine (Rv64Emu): fetch -> rv64Backend().decode ->
# liftDecoded -> interpret (src/riscv64_interp.cpp). Own library for the
# same static-lib-cycle reason as dc_arm_emu/dc_x64_emu: it consumes the
# dc_arch rv64 backend, which reaches back into dc. Its semantic core is
# shared with the tests/rv64_emu_run.cpp difftest oracle (which keeps its
# own copy on purpose). dc_gdbemu PUBLIC-links it above so Rv64GdbEmu and
# the --image/--gdb CLI consumers get the transitive dc_arch/dc chain.
# Self-contained EOF block; existing lines untouched.
# ===========================================================================
add_library(dc_rv64_emu STATIC src/riscv64_interp.cpp)
target_include_directories(dc_rv64_emu PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_arch/include)
target_link_libraries(dc_rv64_emu PUBLIC dc_arch)

# ===========================================================================
# Bounded-emulation unpacking (src/unpack.cpp, include/dc/unpack.hpp):
# maps a ProgramView's SHF_ALLOC sections into Rv64Emu/X64Emu/Arm64Emu (or
# dc::Emulator for RV32 ElfFile views) and single-steps a caller-chosen
# entry under a hard budget, harvesting memory-write intervals or a
# post-run region dump. Own library for the same static-lib-cycle reason
# as dc_gdbemu: it instantiates all three emu engines, which reach back
# into dc through dc_arch/dc_x86/dc_arm. Self-contained EOF block.
# ===========================================================================
add_library(dc_unpack STATIC src/unpack.cpp)
target_include_directories(dc_unpack PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_arch/include)
target_link_libraries(dc_unpack PUBLIC dc_arm_emu dc_x64_emu dc_rv64_emu)

add_executable(dc_unpack_tests tests/unpack_tests.cpp)
target_link_libraries(dc_unpack_tests PRIVATE dc_unpack)
if(MINGW)
    target_link_options(dc_unpack_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_unpack_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_unpack_tests>")
endif()
add_test(NAME dc_unpack_tests COMMAND dc_unpack_tests)

# ===========================================================================
# dc_sleigh — SLEIGH-to-IR bridge v1 (Phase 7): .slaspec subset parser +
# constructor-style pattern matcher + IArchBackend impl in
# libs/dc_sleigh/. Specs are dynamic (per-file), so SleighBackend is NOT
# statically registered — consumers instantiate via makeSleighBackend().
# Self-contained EOF block; existing lines untouched.
# ===========================================================================
add_library(dc_sleigh STATIC
    libs/dc_sleigh/src/sleigh.cpp
    libs/dc_sleigh/src/sleigh_backend.cpp
    libs/dc_sleigh/src/sla.cpp
    libs/dc_sleigh/src/sla_decode.cpp
    libs/dc_sleigh/third_party/miniz/miniz.c
    libs/dc_sleigh/third_party/miniz/miniz_tinfl.c
    libs/dc_sleigh/third_party/miniz/miniz_tdef.c)
target_include_directories(dc_sleigh PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_sleigh/include
    ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_sleigh/third_party/miniz)
# .sla v4 payloads are zlib streams; miniz provides inflate (and deflate
# for tests). ZIP archive APIs are unused — keep them out.
target_compile_definitions(dc_sleigh PUBLIC MINIZ_NO_ARCHIVE_APIS)
target_link_libraries(dc_sleigh PUBLIC dc_arch)

add_executable(dc_sleigh_tests tests/sleigh_tests.cpp)
target_link_libraries(dc_sleigh_tests PRIVATE dc_sleigh dc)
if(MINGW)
    target_link_options(dc_sleigh_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_sleigh_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_sleigh_tests>")
endif()
add_test(NAME dc_sleigh_tests COMMAND dc_sleigh_tests)

# MIPS32 .slaspec/.sinc end-to-end: hand-assembled binaries through
# `riscv-decomp --image --raw --sleigh` (BE + LE + .ldefs variants,
# disasm/decompile, loud-failure paths). Self-contained fixture
# generation inside the script (no make_* target needed).
if(Python3_EXECUTABLE)
    add_test(NAME mips32_sleigh
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_mips_sleigh.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --specdir ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_sleigh/specs/mips32)
endif()

# PowerPC32 .slaspec/.sinc end-to-end: same harness shape as mips32 —
# hand-assembled binaries through `riscv-decomp --image --raw --sleigh`
# (BE + LE + .ldefs variants, disasm/decompile, loud-failure paths).
if(Python3_EXECUTABLE)
    add_test(NAME ppc32_sleigh
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_ppc_sleigh.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --specdir ${CMAKE_CURRENT_SOURCE_DIR}/libs/dc_sleigh/specs/ppc)
endif()

# ===========================================================================
# Phase 7 plugin SDK v1: versioned C-ABI plugin interface
# ===========================================================================
# dc/plugin.hpp defines a pure-C ABI (descriptor + init/deinit + host
# callback table); src/plugin.cpp is the LoadLibrary-based PluginManager
# compiled into libdc. ScriptContext::loadPlugin() is the entry point;
# plugin IR passes run inside decompile()'s pass chain and hook
# subscribers ride the ScriptEvent channel. Custom arch backends are
# ABI-declared but rejected (DC_PLUGIN_ERR_UNSUPPORTED) until the
# IArchBackend C bridge lands — see plugin.hpp notes.
#
# dc_test_plugin is the sample DLL the tests load; it deliberately links
# NOTHING but the ABI header's include dir, proving the boundary is pure C.
# Self-contained block appended at EOF to minimize merge friction.
target_sources(dc PRIVATE src/plugin.cpp)

add_library(dc_test_plugin SHARED tests/plugin_sample.cpp)
target_include_directories(dc_test_plugin PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(MSVC)
    target_compile_options(dc_test_plugin PRIVATE /W4)
else()
    target_compile_options(dc_test_plugin PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(MINGW)
    target_link_options(dc_test_plugin PRIVATE -static-libgcc -static-libstdc++)
endif()

add_executable(dc_plugin_tests tests/plugin_tests.cpp)
target_link_libraries(dc_plugin_tests PRIVATE dc)
if(MSVC)
    target_compile_options(dc_plugin_tests PRIVATE /W4)
else()
    target_compile_options(dc_plugin_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(MINGW)
    target_link_options(dc_plugin_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_plugin_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_plugin_tests>")
endif()
if(Python3_Interpreter_FOUND)
    add_test(NAME dc_plugin_tests
        COMMAND dc_plugin_tests ${DC_FIXTURE} $<TARGET_FILE:dc_test_plugin>)
    set_tests_properties(dc_plugin_tests PROPERTIES
        FIXTURES_REQUIRED sample_elf)
endif()

# ===========================================================================
# re-headless — CI/CD batch runner (Phase 7): manifest-driven parallel
# decompilation via spawned riscv-decomp.exe processes. Self-contained
# (Win32 process API only, no dc link). Windows-only for now.
# ===========================================================================
if(WIN32)
    add_executable(re-headless src/cli/headless.cpp)
    if(MINGW)
        target_link_options(re-headless PRIVATE -static-libgcc -static-libstdc++)
        get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
        add_custom_command(TARGET re-headless POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:re-headless>")
    endif()
endif()

# ===========================================================================
# re-server: standalone collaboration sync daemon (Phase 7). Serves the
# dc::CollabServer line-delimited JSON op-log protocol over TCP for a
# hosted .reproj project; op log persists to the <project>.reops sidecar.
# Plaintext TCP by default (loopback bind + loud warning off-loopback);
# --tls serves TLS via apps/re-server/tls.cpp (Schannel on Windows,
# OpenSSL when found elsewhere) piping to an inner loopback
# CollabServer.
# Wire-compatible with `re-collab serve/sync` and dc::CollabClient.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
add_executable(re-server apps/re-server/main.cpp apps/re-server/tls.cpp)
target_link_libraries(re-server PRIVATE dc)
if(WIN32)
    # tls.cpp: Windows Schannel (secur32) + Winsock for --tls.
    target_link_libraries(re-server PRIVATE secur32 ws2_32 crypt32)
elseif(OpenSSL_FOUND)
    # tls.cpp: OpenSSL backend (RE_TLS_OPENSSL selects it in the source).
    target_compile_definitions(re-server PRIVATE RE_TLS_OPENSSL=1)
    target_link_libraries(re-server PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
if(MINGW)
    target_link_options(re-server PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET re-server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:re-server>")
endif()
if(MSVC)
    target_compile_options(re-server PRIVATE /W4)
else()
    target_compile_options(re-server PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(Python3_Interpreter_FOUND)
    add_test(NAME re_server_cli
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_re_server.py
            --re-server $<TARGET_FILE:re-server>
            --re-collab $<TARGET_FILE:re-collab>)
    set_tests_properties(re_server_cli PROPERTIES TIMEOUT 120)
endif()

# ===========================================================================
# --meta-export/--meta-import (dc-funcmeta JSON-lines DB, src/cli/metadb.cpp):
# export learned function names+resig patterns from sample.elf, re-import
# against stripped.elf (score=1.00 self-match, fallback renames), the
# equal-score ambiguity gate, the --reproj export/import variants, and
# error paths. Needs the sample.elf + stripped.elf fixtures.
# Self-contained EOF block appended to minimize merge friction.
# ===========================================================================
if(Python3_Interpreter_FOUND)
    add_test(NAME metadb_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_metadb.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf ${DC_FIXTURE})
    set_tests_properties(metadb_cli PROPERTIES
        FIXTURES_REQUIRED "sample_elf;stripped_elf" TIMEOUT 120)

    # Plugin session mutations in funcmeta exports: the dc_test_plugin
    # sample's v2 pass renames complex functions ("_cx") and sets a
    # signature override; a decompile-run --meta-export must carry the
    # rename in the record name and the set_type signature in "types",
    # and --meta-import must round-trip both onto stripped.elf.
    add_test(NAME metadb_plugin_cli
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_metadb.py
                --decomp $<TARGET_FILE:riscv-decomp>
                --elf ${DC_FIXTURE}
                --plugin $<TARGET_FILE:dc_test_plugin>)
    set_tests_properties(metadb_plugin_cli PROPERTIES
        FIXTURES_REQUIRED "sample_elf;stripped_elf" TIMEOUT 180)

    # DWARF-derived type channels in funcmeta exports: sample.elf gains a
    # synthesized .debug_info describing sum_to as int32_t(int32_t alpha,
    # int32_t beta); the export's "types" payload must carry them and a
    # stripped-twin import must reproduce the signature + param names.
    set(DC_DWARF_TYPES_ELF "${CMAKE_CURRENT_BINARY_DIR}/dwarf_types.elf")
    add_test(NAME make_dwarf_types_elf
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/make_dwarf_types_elf.py
            ${DC_FIXTURE} ${DC_DWARF_TYPES_ELF} 0x1018 sum_to 0x20)
    set_tests_properties(make_dwarf_types_elf PROPERTIES
        FIXTURES_REQUIRED sample_elf
        FIXTURES_SETUP dwarf_types_elf)

    add_test(NAME metadb_dwarf_cli
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_metadb_dwarf.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --elf ${DC_DWARF_TYPES_ELF}
            --plain ${DC_FIXTURE}
            --stripped ${CMAKE_CURRENT_BINARY_DIR}/stripped.elf)
    set_tests_properties(metadb_dwarf_cli PROPERTIES
        FIXTURES_REQUIRED "dwarf_types_elf;stripped_elf" TIMEOUT 120)
endif()

# Alias-lite points-to must-analysis unit tests (src/passes/alias.cpp):
# hand-built Functions exercising sp-frame slot tracking, arg-pointer
# propagation, meet intersection at joins, escape on call, and the
# non-convergence bail. Self-contained block appended at the end of the
# test section to minimize merge friction.
add_executable(dc_alias_tests tests/alias_tests.cpp)
target_link_libraries(dc_alias_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_alias_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_alias_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_alias_tests>")
endif()
add_test(NAME dc_alias_tests COMMAND dc_alias_tests)

# Embedded firmware ISA profile catalog tests (include/dc/firmware_profiles.hpp).
add_executable(dc_firmware_profiles_tests tests/firmware_profiles_tests.cpp)
target_link_libraries(dc_firmware_profiles_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_firmware_profiles_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_firmware_profiles_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_firmware_profiles_tests>")
endif()
add_test(NAME dc_firmware_profiles_tests COMMAND dc_firmware_profiles_tests)

# Per-function IR / CFG complexity metrics tests (include/dc/metrics.hpp).
add_executable(dc_metrics_tests tests/metrics_tests.cpp)
target_link_libraries(dc_metrics_tests PRIVATE dc)
if(MINGW)
    target_link_options(dc_metrics_tests PRIVATE -static-libgcc -static-libstdc++)
    get_filename_component(DC_MINGW_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_custom_command(TARGET dc_metrics_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DC_MINGW_BIN}/libwinpthread-1.dll" "$<TARGET_FILE_DIR:dc_metrics_tests>")
endif()
add_test(NAME dc_metrics_tests COMMAND dc_metrics_tests)
