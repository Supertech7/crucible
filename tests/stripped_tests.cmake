# E2E tests for stripped-binary function discovery (stripped-traversal
# workstream). Included OPTIONAL from the top-level CMakeLists inside the
# Python3 block; ${DC_FIXTURE} (generated sample.elf) is in scope.

set(DC_STRIPPED "${CMAKE_CURRENT_BINARY_DIR}/stripped.elf")

# Fixture: null out symtab/strtab section headers of the generated ELF.
add_test(NAME make_stripped
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_stripped.py"
            "${DC_FIXTURE}" "${DC_STRIPPED}")
set_tests_properties(make_stripped PROPERTIES
    FIXTURES_REQUIRED sample_elf
    FIXTURES_SETUP stripped_elf)

# (a) --list discovers every function, sub_<hex> names, and extents that
# exactly match the symbolized layout (no overlaps, no gaps).
add_test(NAME stripped_list
    COMMAND ${Python3_EXECUTABLE} -c [=[
import subprocess, sys
decomp, sym_elf, str_elf = sys.argv[1:4]
def run(*args):
    r = subprocess.run([decomp, *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout
def parse(out):
    rows = []
    for line in out.splitlines():
        addr, size, name = line.split()
        rows.append((int(addr, 16), int(size, 16), name))
    return rows
sym = parse(run('--list', sym_elf))
stripped = parse(run('--list', str_elf))
assert len(stripped) == len(sym), stripped
assert [(a, s) for a, s, _ in stripped] == [(a, s) for a, s, _ in sym], \
    'discovered extents differ from the symbolized layout'
for a, s, n in stripped:
    assert n == 'sub_%x' % a, (a, n)
print('stripped --list: %d sub_ functions, extents match symbolized layout' % len(stripped))
]=] "$<TARGET_FILE:riscv-decomp>" "${DC_FIXTURE}" "${DC_STRIPPED}")
set_tests_properties(stripped_list PROPERTIES FIXTURES_REQUIRED stripped_elf)

# (b) --all output equals the symbolized --all output modulo function names
# (normalize add -> sub_1000 etc., then compare byte for byte).
add_test(NAME stripped_all_matches_symbolized
    COMMAND ${Python3_EXECUTABLE} -c [=[
import difflib, re, subprocess, sys
decomp, sym_elf, str_elf = sys.argv[1:4]
def run(*args):
    r = subprocess.run([decomp, *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout
names = {}
for line in run('--list', sym_elf).splitlines():
    addr, size, name = line.split()
    names[name] = 'sub_%x' % int(addr, 16)
# STT_OBJECT data symbols only exist in the symbolized ELF: canonicalize
# `&name` / `(char *)&name + off` accesses and the emitted data definitions
# (`uint8_t name[] = {...}` or `char name[] = "..."`) back to the raw-address
# form the stripped output uses.
objects = []
for line in run('--list-objects', sym_elf).splitlines():
    addr, size, name = line.split()
    objects.append((name, int(addr, 16), int(size, 16)))
sym_out = run('--all', sym_elf)
str_out = run('--all', str_elf)
for name in sorted(names, key=len, reverse=True):
    sym_out = re.sub(r'\b%s\b' % re.escape(name), names[name], sym_out)
    # Recovered switch-enum tags embed the function name
    # (`E_<fn>_<n>_<value>`); canonicalize the prefix identically.
    sym_out = re.sub(r'\bE_%s_' % re.escape(name),
                     'E_%s_' % names[name], sym_out)
for name, addr, size in sorted(objects, key=lambda t: -len(t[0])):
    sym_out = re.sub(
        r'\*\((\w+) \*\)\(\(char \*\)&%s \+ (0x[0-9a-f]+|\d+)\)' % re.escape(name),
        lambda m: '*(%s *)(intptr_t)(0x%x)' % (m.group(1), addr + int(m.group(2), 0)),
        sym_out)
    sym_out = re.sub(
        r'\*\((\w+) \*\)\(&%s\)' % re.escape(name),
        lambda m: '*(%s *)(intptr_t)(0x%x)' % (m.group(1), addr),
        sym_out)
    sym_out = re.sub(r'(?m)^(?:uint8_t|char) %s\[.*\n' % re.escape(name), '', sym_out)
    # Typed-array objects (`int32_t name[N] = {...};`): aligned accesses
    # print `name + k` element arithmetic; canonicalize back to raw bytes.
    tam = re.search(r'(?m)^u?int(16|32)_t %s\[(\d+)\]' % re.escape(name), sym_out)
    if tam:
        elemw = 2 if tam.group(1) == '16' else 4
        sym_out = re.sub(
            r'(?m)^u?int(?:16|32)_t %s\[\d+\][^\n]*\n' % re.escape(name), '', sym_out)
        sym_out = re.sub(
            r'\*\((\w+) \*\)\(%s \+ (\d+)\)' % re.escape(name),
            lambda m: '*(%s *)(intptr_t)(0x%x)' % (
                m.group(1), addr + int(m.group(2)) * elemw),
            sym_out)
        sym_out = re.sub(
            r'\*\((\w+) \*\)\(%s\)' % re.escape(name),
            lambda m: '*(%s *)(intptr_t)(0x%x)' % (m.group(1), addr),
            sym_out)
        sym_out = re.sub(
            r'\(intptr_t\)\(%s(?: \+ (\d+))?\)' % re.escape(name),
            lambda m: '(intptr_t)(0x%x)' % (
                addr + (int(m.group(1)) * elemw if m.group(1) else 0)),
            sym_out)
        # Cast types differ legitimately: stores into unsigned-declared
        # arrays print the element type symbolized-side but the signed
        # width-derived type stripped-side (no symbol -> no decl type).
        # Canonicalize every element address's deref cast on both sides.
        for i in range(int(tam.group(2))):
            ea = addr + i * elemw
            pat = r'\*\(u?int(?:8|16|32)_t \*\)\(intptr_t\)\(0x%x\)' % ea
            rep = '*(int%d_t *)(intptr_t)(0x%x)' % (elemw * 8, ea)
            sym_out = re.sub(pat, rep, sym_out)
            str_out = re.sub(pat, rep, str_out)
    # Scalar-collapsed objects (`int32_t name = v;`): the stripped ELF has no
    # symbol, so references print as raw `*(type *)(intptr_t)(0xADDR)` derefs.
    scalar_ty = {1: 'int8_t', 2: 'int16_t', 4: 'int32_t'}.get(size)
    if scalar_ty:
        decl = re.compile(
            r'(?m)^(u?int(?:8|16|32)_t) %s(?: = [^\n]*)?;\n' % re.escape(name))
        m = decl.search(sym_out)
        if m:
            sym_out = decl.sub('', sym_out)
            sym_out = re.sub(
                r'\b%s\b' % re.escape(name),
                '*(%s *)(intptr_t)(0x%x)' % (m.group(1), addr), sym_out)
# Defined-string globals (`char str_<hexaddr>[]`) are emitted from section
# bytes alone: the stripped ELF discovers strings inside what the symbolized
# ELF covers with named objects (e.g. msg -> str_2020), so canonicalize the
# generated definitions away on both sides like the object definitions above.
sym_out = re.sub(r'(?m)^char str_[0-9a-f]+\[.*\n', '', sym_out)
str_out = re.sub(r'(?m)^char str_[0-9a-f]+\[.*\n', '', str_out)
if sym_out != str_out:
    sys.stderr.write(''.join(difflib.unified_diff(
        sym_out.splitlines(True), str_out.splitlines(True),
        'symbolized-normalized', 'stripped')))
    sys.exit('stripped --all drifts from symbolized output')
print('stripped --all identical to symbolized modulo function names')
]=] "$<TARGET_FILE:riscv-decomp>" "${DC_FIXTURE}" "${DC_STRIPPED}")
set_tests_properties(stripped_all_matches_symbolized PROPERTIES
    FIXTURES_REQUIRED stripped_elf)

# (c) --func 0x1000 on the stripped ELF decompiles add's body (a0 + a1).
add_test(NAME stripped_func_addr
    COMMAND $<TARGET_FILE:riscv-decomp> --func 0x1000 "${DC_STRIPPED}")
set_tests_properties(stripped_func_addr PROPERTIES
    FIXTURES_REQUIRED stripped_elf
    PASS_REGULAR_EXPRESSION "a0 \\+ a1"
    FAIL_REGULAR_EXPRESSION "intptr_t;error")

# --func also accepts decimal addresses.
add_test(NAME stripped_func_decimal
    COMMAND $<TARGET_FILE:riscv-decomp> --func 4096 "${DC_STRIPPED}")
set_tests_properties(stripped_func_decimal PROPERTIES
    FIXTURES_REQUIRED stripped_elf
    PASS_REGULAR_EXPRESSION "a0 \\+ a1"
    FAIL_REGULAR_EXPRESSION "intptr_t;error")

# --func by synthesized name: tail's body tail-calls add via sub_1000.
add_test(NAME stripped_func_name
    COMMAND $<TARGET_FILE:riscv-decomp> --func sub_1078 "${DC_STRIPPED}")
set_tests_properties(stripped_func_name PROPERTIES
    FIXTURES_REQUIRED stripped_elf
    PASS_REGULAR_EXPRESSION "return sub_1000\\(5, 7\\)\;"
    FAIL_REGULAR_EXPRESSION "intptr_t;error")

# --all reaches the LAST function in .text (poke @ 0x1242): the sweep must
# cover the whole section, not stop after the entry's call graph. The old
# single-entry fallback (name 'entry') must be gone.
add_test(NAME stripped_all_bodies
    COMMAND $<TARGET_FILE:riscv-decomp> --all "${DC_STRIPPED}")
set_tests_properties(stripped_all_bodies PROPERTIES
    FIXTURES_REQUIRED stripped_elf
    PASS_REGULAR_EXPRESSION "void sub_1242\\(int32_t \\* a1, int32_t a2\\)"
    # Legitimate output uses intptr_t casts (frame slots, indirect jumps),
    # so only the stale 'entry' fallback name and error text are rejected.
    FAIL_REGULAR_EXPRESSION "error;entry")

# --rename works on synthesized sub_<hex> names: the emitted prototype and
# any self-references use the new name while callees stay sub_<hex>.
add_test(NAME stripped_rename
    COMMAND $<TARGET_FILE:riscv-decomp> --rename sub_1078=tail_fn --func tail_fn "${DC_STRIPPED}")
set_tests_properties(stripped_rename PROPERTIES
    FIXTURES_REQUIRED stripped_elf
    PASS_REGULAR_EXPRESSION "int32_t tail_fn\\(void\\)"
    FAIL_REGULAR_EXPRESSION "sub_1078")

# Program-scope struct dedup: structfn/structshare/structshare2 recover the
# same aggregate layout through a0/a1/a2 — --all must emit ONE file-scope
# `struct S_a0` declaration (column 0) shared by all three bodies, with no
# S_a1/S_a2 declarations left behind.
add_test(NAME decompile_structshare_all
    COMMAND ${Python3_EXECUTABLE} -c [=[
import subprocess, sys
out = subprocess.run([sys.argv[1], '--all', sys.argv[2]],
                     capture_output=True, text=True)
assert out.returncode == 0, out.stderr
text = out.stdout
# File-scope decls start at column 0; block-scope decls are indented.
assert text.count('\nstruct __attribute__((packed)) S_a0 {') == 1, \
    'expected exactly one shared file-scope S_a0 declaration'
assert 'struct __attribute__((packed)) S_a1 {' not in text
assert 'struct __attribute__((packed)) S_a2 {' not in text
# All three accessors reference the canonical tag through their base reg.
assert '(struct S_a0 *)(a0)' in text
assert '(struct S_a0 *)(a1)' in text
assert '(struct S_a0 *)(a2)' in text
print('structshare --all: one shared file-scope struct S_a0')
]=] "$<TARGET_FILE:riscv-decomp>" "${DC_FIXTURE}")
set_tests_properties(decompile_structshare_all PROPERTIES
    FIXTURES_REQUIRED sample_elf)
