/* ptrace_exec_helper — second-stage image for dc_ptrace_smoke's exec
 * phase (tests/ptrace_smoke.cpp runExec).
 *
 * ptrace_target's "exec" mode execl()s this binary; the backend must
 * see PTRACE_EVENT_EXEC and reload symbols + load bias for THIS
 * image. The distinctive non-static symbols let the smoke test prove
 * the reload happened (target symbols like `foo` must be GONE,
 * `exec_helper_marker`/`g_helper` must be present). Compiled
 * -O0 -g -fno-omit-frame-pointer like the target (see CMakeLists).
 */
int g_helper;

int exec_helper_marker(void) { return 0x5A5A; }

int main(void) {
    g_helper = exec_helper_marker();
    return g_helper & 0xff;
}
