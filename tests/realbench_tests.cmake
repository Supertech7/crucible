# Real-binary validation benchmark (tests/real_binary_benchmark.py):
# cross-compiles the tests/corpus C programs for x86-64/AArch64/RV64/RV32
# inside WSL, decompiles every produced ELF, syntax-checks the emitted
# pseudo-C, records qemu/native ground-truth executions, and writes
# report.json/report.md into the build dir. Robustness (decompiler
# crashes/timeouts/nonzero exits) is the gate; decompile quality is the
# measurement in the report. Skips (77) when WSL or the cross toolchains
# are absent.
if(WIN32)
    add_test(NAME real_binary_benchmark
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/real_binary_benchmark.py
            --decomp $<TARGET_FILE:riscv-decomp>
            --workdir ${CMAKE_CURRENT_BINARY_DIR}/realbench)
    set_tests_properties(real_binary_benchmark PROPERTIES
        SKIP_RETURN_CODE 77
        TIMEOUT 3600
        LABELS benchmark)
endif()
