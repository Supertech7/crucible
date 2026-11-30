/* ptrace_target — fixture for dc_ptrace_smoke (tests/ptrace_smoke.cpp).
 *
 * Shape is deliberate:
 *   - non-static `main`/`foo`/`g` symbols so the smoke test can find
 *     them through PtraceDebuggerBackend::symbols() (ELF symtab);
 *   - TWO `call foo` sites in main so the stepOver (callsite 1) and
 *     foo-entry/stepOut (callsite 2) phases each get a live call;
 *   - writes to global `g` so the DR0-DR3 hardware watchpoint has a
 *     real target;
 *   - compiled -O0 -fno-omit-frame-pointer (see CMakeLists) so the
 *     calls survive and the frame-pointer stackTrace walk has frames.
 */
int g;

int foo(int x) { return x + 1; }

int main(void) {
    int r = foo(41);
    g = r;
    int r2 = foo(r);
    g = r2 + 1;
    return g & 0xff;
}
