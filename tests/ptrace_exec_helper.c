/* ptrace_exec_helper — second-stage image for dc_ptrace_smoke's exec
 * phase (tests/ptrace_smoke.cpp runExec) and fork+exec phase
 * (runForkExec).
 *
 * ptrace_target's "exec" mode execl()s this binary; the backend must
 * see PTRACE_EVENT_EXEC and reload symbols + load bias for THIS
 * image. The distinctive non-static symbols let the smoke test prove
 * the reload happened (target symbols like `foo` must be GONE,
 * `exec_helper_marker`/`g_helper` must be present). Compiled
 * -O0 -g -fno-omit-frame-pointer like the target (see CMakeLists).
 *
 * argv[1] == "hold" parks forever after touching the marker globals:
 * used by the fork+exec phase, where the child must stay alive (and
 * stopped under the group halt) while the smoke test inspects its
 * per-process symbol state via procImage(). The plain "exec" phase
 * passes no argument and still exits immediately.
 */
#include <string.h>
#include <unistd.h>

int g_helper;

int exec_helper_marker(void) { return 0x5A5A; }

int main(int argc, char** argv) {
    g_helper = exec_helper_marker();
    if (argc > 1 && strcmp(argv[1], "hold") == 0) {
        for (;;) pause();
    }
    return g_helper & 0xff;
}
