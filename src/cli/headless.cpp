// headless.cpp — `re-headless`: batch/CI runner for the decompiler.
//
// BUILD_PLAN Phase 7: drive a corpus of inputs through riscv-decomp.exe
// from a manifest file — no GUI deps, deterministic exit codes, bounded
// memory, parallel --jobs.
//
// Design decision (spawn-per-job, NOT in-process libdc calls):
//   The in-process entry point dc::clidetail::runCliInProcess
//   (src/cli/pipeline.cpp) redirects std::cout/std::cerr through a
//   process-global streambuf swap, so it cannot run two invocations
//   concurrently. Making it thread-safe would require touching shared
//   files owned by other lanes. Spawning riscv-decomp.exe per job gives
//   real process isolation for free: a crashed/hung/OOM job kills only
//   itself, memory is bounded by --jobs x (one decompiler process), and
//   each child's stdout/stderr can be redirected to per-job files with
//   plain Win32 handles. This is the v1 shape; an in-process fast path
//   can be added later behind the same Job interface.
//
// This TU intentionally does NOT include cli_internal.hpp and links no
// dc libraries: it only orchestrates child processes, so the CMake
// target needs no target_link_libraries at all.
//
// Manifest format (UTF-8/ASCII text, one job per line, TAB-separated):
//
//   # comment lines and blank lines are ignored.
//   <input><TAB><output>[<TAB><extra args>]
//
//   input    Path to the binary to decompile. May be:
//            - a literal file path,
//            - a glob pattern ('*' = any chars except separators,
//              '?' = one char, '**' as a full path segment = any depth),
//            - a directory path (expanded recursively as <dir>/**).
//            Relative paths resolve against the manifest file's
//            directory. A single glob/dir spec may expand to at most
//            kMaxExpandPerSpec files; the whole manifest to
//            kMaxTotalJobs.
//   output   Where the job's stdout goes:
//            - a file path: the child's captured stdout is written
//              there atomically (temp file + rename on success only;
//              parent directories are created). '{name}' / '{stem}'
//              placeholders are replaced by the input's filename /
//              filename-minus-extension — REQUIRED when a glob expands
//              to more than one input.
//            - '-' : stdout is captured and re-printed on OUR stdout
//              after all jobs finish, in manifest order (deterministic
//              even under --jobs > 1; see memory note below).
//            - empty: defaults to '<input>.c' next to the input.
//   args     Optional extra whitespace-separated riscv-decomp argv
//            tokens appended after the input path (e.g. "--func add",
//            "--all", "--image --raw 0x8000"). No quoting/escaping —
//            paths with spaces belong in the input/output columns.
//            Do NOT pass --output here; the output column owns stdout
//            redirection.
//
// Exit codes (process-level, deterministic):
//   0  every job succeeded (child exit code 0)
//   1  at least one job failed (nonzero child exit, spawn failure,
//      timeout, or unwritable output)
//   2  usage error / unreadable manifest / zero jobs
// Per-job results are reported sorted by manifest order, so --jobs
// never changes the report. Progress lines (with --verbose) may appear
// in completion order on stderr — diagnostics only.
//
// Memory bound: at most --jobs child processes exist at once; each job's
// stdout/stderr go to temp files, never pipes, so a chatty child cannot
// deadlock the runner. Only '-' stdout jobs are buffered in memory
// (bounded by their decompiled size); use file outputs for huge
// corpora.

#ifndef _WIN32
#error "re-headless currently requires Windows (Win32 process API)"
#endif

#ifndef NOMINMAX
#define NOMINMAX  // keep std::min/std::max usable alongside windows.h
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

// Expansion caps (bounded corpus sizes; raise deliberately, not by
// accident).
constexpr size_t kMaxExpandPerSpec = 8192;
constexpr size_t kMaxTotalJobs = 32768;
// Per-job stderr retained for failure reports (tail bytes).
constexpr size_t kStderrTailBytes = 256 * 1024;

struct Options {
    fs::path manifest;
    unsigned jobs = 0;          // 0 = auto (hardware_concurrency, cap 32)
    double timeoutSec = 0.0;    // 0 = no timeout
    fs::path decomp;            // empty = sibling riscv-decomp.exe
    fs::path logDir;            // empty = discard per-job stderr on success
    bool listOnly = false;      // print expanded jobs, run nothing
    bool verbose = false;
};

struct JobSpec {
    std::string input;          // raw manifest field
    std::string output;         // raw manifest field (may be empty/'-'/template)
    std::vector<std::string> args;
    int lineNo = 0;
};

struct Job {
    size_t index = 0;           // manifest order (deterministic report order)
    std::string input;          // concrete expanded path (as spelled)
    fs::path output;            // resolved output path, or empty for "-"
    bool toStdout = false;      // output == "-"
    std::vector<std::string> args;
    int lineNo = 0;
    // results
    enum class Status : uint8_t { Pending, Ok, Failed } status = Status::Pending;
    int exitCode = -1;
    std::string error;          // spawn/timeout/IO failure description
    double elapsedMs = 0.0;
    std::string stderrTail;     // last kStderrTailBytes of child stderr
    std::string stdoutText;     // only for toStdout jobs
};

std::string trim(const std::string& s) {
    const size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    const size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::vector<std::string> splitWs(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok) out.push_back(tok);
    return out;
}

void usage() {
    std::cout
        << "usage: re-headless [options] <manifest>\n"
        << "  manifest lines: <input><TAB><output>[<TAB>extra args>]\n"
        << "    # comments and blank lines ignored; paths resolve\n"
        << "    relative to the manifest directory. input may be a\n"
        << "    glob (* ? **) or directory (recursive, bounded).\n"
        << "    output: file path ('{name}'/'{stem}' placeholders),\n"
        << "    '-' for captured stdout, or empty = '<input>.c'.\n"
        << "  --jobs N        parallel child processes (0/auto = hw, cap 32)\n"
        << "  --timeout SEC   per-job wall-clock limit (0 = none)\n"
        << "  --decomp PATH   riscv-decomp.exe (default: sibling of this exe)\n"
        << "  --log-dir DIR   keep each job's stderr as DIR/jobNNNN.log\n"
        << "  --list          print expanded jobs and exit (no execution)\n"
        << "  --verbose       per-job progress lines on stderr\n"
        << "  -h, --help      this help\n"
        << "exit: 0 all jobs ok, 1 any job failed, 2 usage/manifest error\n";
}

// ---------------------------------------------------------------------------
// Glob expansion
// ---------------------------------------------------------------------------

// '*' -> [^/\\]*   '?' -> [^/\\]   '**' segment -> .* (any depth)
// Returns regex matching a '/'-normalized relative-or-absolute path.
std::string globToRegex(const std::string& pat) {
    std::string re;
    const std::string p = pat;
    for (size_t i = 0; i < p.size();) {
        if (p[i] == '*' && i + 1 < p.size() && p[i + 1] == '*') {
            // '**' possibly surrounded by slashes: "/**/" or trailing "/**"
            bool leadSlash = (i > 0 && p[i - 1] == '/');
            size_t j = i + 2;
            bool trailSlash = (j < p.size() && p[j] == '/');
            if (trailSlash) ++j;
            re += ".*";
            // If pattern continues after "**/", the "anything/" part is
            // covered by ".*"; if "**" is the whole tail, fine too.
            (void)leadSlash;
            i = j;
        } else if (p[i] == '*') {
            re += "[^/\\\\]*";
            ++i;
        } else if (p[i] == '?') {
            re += "[^/\\\\]";
            ++i;
        } else {
            const char c = p[i];
            if (c == '.' || c == '+' || c == '(' || c == ')' || c ==
                '|' || c == '^' || c == '$' || c == '[' || c == ']' ||
                c == '{' || c == '}' || c == '\\')
                re += '\\';
            re += c;
            ++i;
        }
    }
    return re;
}

std::string normalizeSlashes(std::string s) {
    for (char& c : s)
        if (c == '\\') c = '/';
    return s;
}

// Recursively collect regular files under `root` (root itself included
// when it is a file), appending paths. `depth` bounds recursion for
// '**' patterns; `maxFiles` caps total enumeration work so a huge tree
// cannot stall expansion (callers match afterwards).
void collectFiles(const fs::path& root, int depth, size_t maxFiles,
                  std::vector<fs::path>& out, std::string& err) {
    std::error_code ec;
    if (fs::is_regular_file(root, ec)) {
        out.push_back(root);
        return;
    }
    if (!fs::is_directory(root, ec)) {
        err = "not a file or directory: " + root.string();
        return;
    }
    if (depth <= 0 || out.size() >= maxFiles) return;
    for (const auto& de : fs::directory_iterator(root, ec)) {
        if (ec) { err = de.path().string(); return; }
        if (out.size() >= maxFiles) return;
        if (fs::is_directory(de.path(), ec)) {
            collectFiles(de.path(), depth - 1, maxFiles, out, err);
            if (!err.empty()) return;
        } else if (fs::is_regular_file(de.path(), ec)) {
            out.push_back(de.path());
        }
    }
}

// Expand one manifest `input` field into concrete file paths.
// Returns false with `err` set on hard errors; an empty result with no
// error means "matched nothing" (reported by caller as a failed job so
// the manifest still runs deterministically).
std::vector<std::string> expandInput(const std::string& raw,
                                     const fs::path& baseDir,
                                     std::string& err) {
    err.clear();
    fs::path p(raw);
    if (p.is_relative()) p = baseDir / p;

    const bool hasGlob = raw.find_first_of("*?") != std::string::npos;
    std::error_code ec;
    if (!hasGlob && fs::is_directory(p, ec)) {
        // Directory spec: recursive expansion, bounded.
        std::vector<fs::path> files;
        std::string cerr;
        collectFiles(p, 32, kMaxExpandPerSpec + 1, files, cerr);
        if (!cerr.empty()) { err = cerr; return {}; }
        if (files.size() > kMaxExpandPerSpec) {
            err = "directory expansion exceeds " +
                  std::to_string(kMaxExpandPerSpec) + " files: " + raw;
            return {};
        }
        std::sort(files.begin(), files.end());
        std::vector<std::string> out;
        for (auto& f : files) out.push_back(f.string());
        return out;
    }

    if (!hasGlob) {
        // Literal path (existence checked later per-job; keep the raw
        // spelling so error messages match the manifest).
        return {p.string()};
    }

    // Glob: `p` is already absolute (baseDir-joined above). Split the
    // '/'-normalized pattern into segments; the enumeration root is the
    // longest leading run of non-wildcard segments.
    const std::string norm = normalizeSlashes(p.generic_string());
    std::vector<std::string> segs;
    {
        std::string cur;
        for (char c : norm) {
            if (c == '/') { segs.push_back(cur); cur.clear(); }
            else cur += c;
        }
        segs.push_back(cur);
    }
    // Windows absolute paths start "F:/..." -> segs[0] == "F:". A UNC
    // "//server" collapses to an empty first segment; both are handled
    // by treating segs[0] as static when it has no wildcard.
    size_t firstWild = 0;
    while (firstWild < segs.size() &&
           segs[firstWild].find_first_of("*?") == std::string::npos)
        ++firstWild;
    if (firstWild == 0) {
        err = "glob pattern has no static root: " + raw;
        return {};
    }
    // Join the static leading segments back into a root path. segs[0]
    // is "F:" for drive paths or "" for '/'-rooted paths — neither gets
    // a leading '/' prepended.
    std::string prefix;
    for (size_t i = 0; i < firstWild; ++i) {
        if (i == 0) {
            prefix = segs[i];  // "F:" (drive) or "" ('/'-rooted)
        } else {
            prefix += "/" + segs[i];
        }
    }
    if (!prefix.empty() && prefix.back() == ':') prefix += '/';
    fs::path root(prefix.empty() ? "." : prefix);
    if (root.is_relative()) root = fs::absolute(root, ec);

    // Enumerate under root (bounded), then regex-match full normalized
    // candidate paths against the full normalized pattern.
    std::vector<fs::path> files;
    std::string cerr;
    // Cap enumeration generously above the match cap so a pattern like
    // "dir/**/*.elf" over a big tree still finds its matches, but a
    // runaway tree cannot hang expansion forever.
    collectFiles(root, 32, kMaxExpandPerSpec * 16, files, cerr);
    if (!cerr.empty()) { err = cerr; return {}; }

    const std::regex re(globToRegex(norm));
    std::vector<std::string> out;
    for (auto& f : files) {
        std::string cand = normalizeSlashes(f.generic_string());
        if (cand.rfind("./", 0) == 0) cand.erase(0, 2);
        // fs may return "F:/..." while norm has the same form; also try
        // matching with any leading "./" stripped from both sides.
        if (std::regex_match(cand, re)) out.push_back(cand);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    if (out.size() > kMaxExpandPerSpec) {
        err = "glob expansion exceeds " +
              std::to_string(kMaxExpandPerSpec) + " files: " + raw;
        return {};
    }
    return out;
}

// '{name}' -> filename with extension; '{stem}' -> filename minus the
// last extension. Other text is copied verbatim.
std::string substPlaceholders(const std::string& templ,
                              const std::string& inputPath) {
    const fs::path in(inputPath);
    const std::string name = in.filename().string();
    std::string stem = name;
    const size_t dot = stem.find_last_of('.');
    if (dot != std::string::npos && dot != 0) stem.resize(dot);
    std::string out = templ;
    size_t pos = 0;
    while ((pos = out.find("{name}", pos)) != std::string::npos) {
        out.replace(pos, 6, name);
        pos += name.size();
    }
    pos = 0;
    while ((pos = out.find("{stem}", pos)) != std::string::npos) {
        out.replace(pos, 6, stem);
        pos += stem.size();
    }
    return out;
}

// Parse the manifest into job specs (pre-expansion).
bool parseManifest(const fs::path& manifestPath, const fs::path& baseDir,
                   std::vector<JobSpec>& specs, std::string& err) {
    std::ifstream in(manifestPath, std::ios::binary);
    if (!in) { err = "cannot open manifest: " + manifestPath.string(); return false; }
    std::string line;
    int lineNo = 0;
    while (std::getline(in, line)) {
        ++lineNo;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        // Split on TAB only (args may contain spaces).
        std::vector<std::string> fields;
        size_t start = 0;
        for (;;) {
            const size_t tab = line.find('\t', start);
            if (tab == std::string::npos) {
                fields.push_back(line.substr(start));
                break;
            }
            fields.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        while (fields.size() < 3) fields.emplace_back();
        JobSpec spec;
        spec.input = trim(fields[0]);
        spec.output = trim(fields[1]);
        spec.args = splitWs(fields[2]);
        spec.lineNo = lineNo;
        if (spec.input.empty()) {
            err = "manifest line " + std::to_string(lineNo) +
                  ": empty input field";
            return false;
        }
        specs.push_back(std::move(spec));
    }
    (void)baseDir;
    return true;
}

// Expand specs into concrete jobs. `problems` collects per-spec errors
// that become failed jobs (deterministic — they sort with the rest).
std::vector<Job> expandJobs(const std::vector<JobSpec>& specs,
                            const fs::path& baseDir) {
    std::vector<Job> jobs;
    for (const auto& spec : specs) {
        std::string err;
        auto inputs = expandInput(spec.input, baseDir, err);
        if (!err.empty()) {
            // Hard expansion error -> single failed job carrying the spec.
            Job j;
            j.index = jobs.size();
            j.input = spec.input;
            j.output = fs::path();
            j.toStdout = spec.output == "-";
            j.args = spec.args;
            j.lineNo = spec.lineNo;
            j.status = Job::Status::Failed;
            j.error = err;
            jobs.push_back(std::move(j));
            continue;
        }
        if (inputs.empty()) {
            Job j;
            j.index = jobs.size();
            j.input = spec.input;
            j.lineNo = spec.lineNo;
            j.args = spec.args;
            j.status = Job::Status::Failed;
            j.error = "input matched no files";
            jobs.push_back(std::move(j));
            continue;
        }
        const bool multi = inputs.size() > 1;
        if (multi && !spec.output.empty() && spec.output != "-" &&
            spec.output.find("{name}") == std::string::npos &&
            spec.output.find("{stem}") == std::string::npos &&
            spec.output.back() != '/' && spec.output.back() != '\\') {
            Job j;
            j.index = jobs.size();
            j.input = spec.input;
            j.lineNo = spec.lineNo;
            j.args = spec.args;
            j.status = Job::Status::Failed;
            j.error = "glob/dir input expanded to " +
                      std::to_string(inputs.size()) +
                      " files but output '" + spec.output +
                      "' has no {name}/{stem} placeholder";
            jobs.push_back(std::move(j));
            continue;
        }
        for (const auto& in : inputs) {
            Job j;
            j.index = jobs.size();
            j.input = in;
            j.lineNo = spec.lineNo;
            j.args = spec.args;
            if (spec.output.empty()) {
                j.output = fs::path(in + ".c");
                j.toStdout = false;
            } else if (spec.output == "-") {
                j.toStdout = true;
            } else {
                std::string templ = spec.output;
                // A trailing-slash output is a directory: derive
                // <dir>/<stem>.c.
                if (!templ.empty() &&
                    (templ.back() == '/' || templ.back() == '\\')) {
                    templ += "{stem}.c";
                }
                std::string resolved = substPlaceholders(templ, in);
                fs::path rp(resolved);
                if (rp.is_relative()) rp = baseDir / rp;
                j.output = rp;
                j.toStdout = false;
            }
            jobs.push_back(std::move(j));
            if (jobs.size() > kMaxTotalJobs) break;
        }
        if (jobs.size() > kMaxTotalJobs) break;
    }
    return jobs;
}

// ---------------------------------------------------------------------------
// Child process execution (Win32)
// ---------------------------------------------------------------------------

std::string quoteArg(const std::string& s) {
    // CommandLineToArgvW rules: wrap in quotes; backslashes only special
    // before a quote or at end.
    if (s.find_first_of(" \t\"") == std::string::npos) return s;
    std::string out = "\"";
    size_t bs = 0;
    for (char c : s) {
        if (c == '\\') { ++bs; continue; }
        if (c == '"') {
            out.append(bs * 2 + 1, '\\');
            out += '"';
            bs = 0;
            continue;
        }
        out.append(bs, '\\');
        bs = 0;
        out += c;
    }
    out.append(bs * 2, '\\');
    out += '"';
    return out;
}

// Read the tail of a file into a string (bounded).
std::string readTail(const fs::path& p, size_t maxBytes) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in) return "";
    const std::streamoff size = in.tellg();
    std::streamoff start = 0;
    if (maxBytes != static_cast<size_t>(-1) &&
        size > static_cast<std::streamoff>(maxBytes))
        start = size - static_cast<std::streamoff>(maxBytes);
    in.seekg(start);
    std::string data(static_cast<size_t>(size - start), '\0');
    in.read(data.data(), static_cast<std::streamsize>(data.size()));
    return data;
}

struct RunResult {
    bool spawned = false;
    int exitCode = -1;
    bool timedOut = false;
    std::string spawnError;
};

// Run `decomp` with argv = {decomp, args..., input}; child stdout ->
// outFile, stderr -> errFile. Waits up to timeoutMs (0 = forever).
RunResult runChild(const fs::path& decomp, const Job& job,
                   const fs::path& outTmp, const fs::path& errTmp,
                   double timeoutMs) {
    RunResult res;

    std::string cmd = quoteArg(decomp.string());
    for (const auto& a : job.args) {
        cmd += ' ';
        cmd += quoteArg(a);
    }
    cmd += ' ';
    cmd += quoteArg(job.input);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = nullptr;

    // Share mode must permit read/write/delete: CreateProcess inherits
    // ALL inheritable handles, so a sibling job spawned in the window
    // before we CloseHandle() below can hold a copy of these temp-file
    // handles inside its own child process. With share mode 0 that
    // would block this job's later rename/copy with ERROR_SHARING_VIOLATION.
    constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE |
                                FILE_SHARE_DELETE;

    HANDLE hOut = CreateFileW(outTmp.wstring().c_str(), GENERIC_WRITE,
                              kShareAll, &sa, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut == INVALID_HANDLE_VALUE) {
        res.spawnError = "cannot create stdout temp: " + outTmp.string();
        return res;
    }
    HANDLE hErr = CreateFileW(errTmp.wstring().c_str(), GENERIC_WRITE,
                              kShareAll, &sa, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hErr == INVALID_HANDLE_VALUE) {
        CloseHandle(hOut);
        res.spawnError = "cannot create stderr temp: " + errTmp.string();
        return res;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);  // may be NULL; fine
    si.hStdOutput = hOut;
    si.hStdError = hErr;
    PROCESS_INFORMATION pi{};

    // CreateProcessW requires a writable command line.
    std::vector<wchar_t> cmdline(cmd.size() * 2 + 16, L'\0');
    {
        // Convert UTF-8-ish command line to wide. The manifest is
        // expected ASCII/UTF-8; MultiByteToWideChar handles both.
        int n = MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(),
                                    static_cast<int>(cmd.size()), nullptr, 0);
        if (n <= 0) n = static_cast<int>(cmd.size()) + 1;
        cmdline.assign(n + 1, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(),
                            static_cast<int>(cmd.size()),
                            cmdline.data(), n);
    }

    const BOOL ok = CreateProcessW(
        nullptr, cmdline.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr,
        &si, &pi);
    CloseHandle(hOut);
    CloseHandle(hErr);
    if (!ok) {
        res.spawnError = "CreateProcess failed (error " +
                         std::to_string(GetLastError()) + "): " + cmd;
        return res;
    }
    res.spawned = true;

    const double clampedMs = timeoutMs > 4294967000.0 ? 4294967000.0 : timeoutMs;
    const DWORD waitMs = clampedMs > 0.0
                             ? static_cast<DWORD>(clampedMs + 0.5)
                             : INFINITE;
    const DWORD wr = WaitForSingleObject(pi.hProcess, waitMs);
    if (wr == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        res.timedOut = true;
    } else {
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        res.exitCode = static_cast<int>(code);
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return res;
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

int runBatch(const Options& opt) {
    std::error_code ec;
    fs::path manifest = opt.manifest;
    if (manifest.is_relative()) manifest = fs::absolute(manifest, ec);
    if (ec || !fs::is_regular_file(manifest, ec)) {
        std::cerr << "error: cannot read manifest '" << opt.manifest.string()
                  << "'\n";
        return 2;
    }
    const fs::path baseDir = manifest.parent_path();

    // Locate the decompiler binary.
    fs::path decomp = opt.decomp;
    if (decomp.empty()) {
        wchar_t self[MAX_PATH * 2]{};
        const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH * 2);
        if (n == 0 || n >= MAX_PATH * 2) {
            std::cerr << "error: cannot locate own executable; pass --decomp\n";
            return 2;
        }
        decomp = fs::path(self).parent_path() / "riscv-decomp.exe";
    }
    if (!fs::is_regular_file(decomp, ec)) {
        std::cerr << "error: decompiler not found: " << decomp.string()
                  << " (use --decomp PATH)\n";
        return 2;
    }

    std::vector<JobSpec> specs;
    std::string perr;
    if (!parseManifest(manifest, baseDir, specs, perr)) {
        std::cerr << "error: " << perr << "\n";
        return 2;
    }
    if (specs.empty()) {
        std::cerr << "error: manifest contains no jobs: "
                  << opt.manifest.string() << "\n";
        return 2;
    }

    std::vector<Job> jobs = expandJobs(specs, baseDir);
    if (jobs.empty()) {
        std::cerr << "error: manifest expanded to zero jobs\n";
        return 2;
    }

    if (opt.listOnly) {
        for (const auto& j : jobs) {
            std::cout << j.index << '\t' << j.input << '\t'
                      << (j.toStdout ? std::string("-") : j.output.string())
                      << '\t';
            for (const auto& a : j.args) std::cout << a << ' ';
            std::cout << '\n';
        }
        return 0;
    }

    // Temp dir for child stdout/stderr captures.
    const fs::path tmpRoot = fs::temp_directory_path(ec) /
                             ("re-headless-" + std::to_string(GetCurrentProcessId()));
    fs::create_directories(tmpRoot, ec);
    if (ec) {
        std::cerr << "error: cannot create temp dir " << tmpRoot.string()
                  << "\n";
        return 2;
    }

    unsigned workers = opt.jobs;
    if (workers == 0) {
        unsigned hw = std::thread::hardware_concurrency();
        workers = std::min(32u, std::max(1u, hw));
    }
    workers = std::max(1u, std::min(workers, static_cast<unsigned>(jobs.size())));

    if (opt.verbose) {
        char tb[32];
        std::snprintf(tb, sizeof(tb), "%g", opt.timeoutSec);
        std::cerr << "re-headless: " << jobs.size() << " jobs, " << workers
                  << " workers, decomp=" << decomp.string()
                  << (opt.timeoutSec > 0
                          ? std::string(", timeout=") + tb + "s"
                          : "")
                  << "\n";
    }

    std::atomic<size_t> next{0};
    std::mutex ioMu;  // guards progress lines and stdout-buffer appends
    const auto t0 = std::chrono::steady_clock::now();

    auto worker = [&]() {
        for (;;) {
            const size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= jobs.size()) return;
            Job& j = jobs[i];
            if (j.status == Job::Status::Failed) {
                // Expansion-time failure: nothing to spawn.
                continue;
            }
            const fs::path outTmp = tmpRoot /
                ("job" + std::to_string(i) + ".stdout.tmp");
            const fs::path errTmp = tmpRoot /
                ("job" + std::to_string(i) + ".stderr.tmp");
            const auto jt0 = std::chrono::steady_clock::now();
            RunResult rr = runChild(decomp, j, outTmp, errTmp,
                                    opt.timeoutSec * 1000.0);
            j.elapsedMs = std::chrono::duration<double, std::milli>(
                              std::chrono::steady_clock::now() - jt0)
                              .count();
            j.stderrTail = readTail(errTmp, kStderrTailBytes);

            if (opt.verbose) {
                std::lock_guard<std::mutex> lk(ioMu);
                std::cerr << "[job " << i << "] "
                          << (rr.spawned
                                  ? (rr.timedOut ? "TIMEOUT"
                                                 : "exit " +
                                                       std::to_string(rr.exitCode))
                                  : "SPAWN-FAIL")
                          << " " << j.input << " ("
                          << static_cast<long long>(j.elapsedMs) << " ms)\n";
            }

            if (!rr.spawned) {
                j.status = Job::Status::Failed;
                j.error = rr.spawnError;
            } else if (rr.timedOut) {
                j.status = Job::Status::Failed;
                j.exitCode = -1;
                char tb[32];
                std::snprintf(tb, sizeof(tb), "%g", opt.timeoutSec);
                j.error = std::string("timeout after ") + tb + "s";
            } else if (rr.exitCode != 0) {
                j.status = Job::Status::Failed;
                j.exitCode = rr.exitCode;
                j.error = "child exit code " + std::to_string(rr.exitCode);
            } else {
                // Success: publish output atomically.
                if (j.toStdout) {
                    j.stdoutText = readTail(outTmp, static_cast<size_t>(-1));
                    j.status = Job::Status::Ok;
                } else {
                    std::error_code mec;
                    if (j.output.has_parent_path())
                        fs::create_directories(j.output.parent_path(), mec);
                    if (mec) {
                        j.status = Job::Status::Failed;
                        j.error = "cannot create output dir: " +
                                  j.output.parent_path().string();
                    } else {
                        fs::rename(outTmp, j.output, mec);
                        if (mec) {
                            // Cross-volume or existing target: copy.
                            std::error_code cec;
                            fs::copy_file(outTmp, j.output,
                                          fs::copy_options::overwrite_existing,
                                          cec);
                            if (cec) {
                                j.status = Job::Status::Failed;
                                j.error = "cannot write output: " +
                                          j.output.string();
                            } else {
                                fs::remove(outTmp, cec);
                                j.status = Job::Status::Ok;
                            }
                        } else {
                            j.status = Job::Status::Ok;
                        }
                    }
                }
            }

            // Optional per-job stderr preservation.
            if (!opt.logDir.empty()) {
                std::error_code lec;
                fs::create_directories(opt.logDir, lec);
                if (!lec) {
                    const fs::path log = opt.logDir /
                        ("job" + std::to_string(i) + ".log");
                    std::error_code dec;
                    fs::copy_file(errTmp, log,
                                  fs::copy_options::overwrite_existing, dec);
                }
            }
            // Local error_code: the outer `ec` is shared across workers.
            std::error_code rmEc;
            fs::remove(outTmp, rmEc);
            fs::remove(errTmp, rmEc);
        }
    };

    {
        std::vector<std::thread> pool;
        pool.reserve(workers);
        for (unsigned w = 0; w < workers; ++w) pool.emplace_back(worker);
        for (auto& t : pool) t.join();
    }

    const double totalMs = std::chrono::duration<double, std::milli>(
                               std::chrono::steady_clock::now() - t0)
                               .count();

    // Sorted-by-index report (jobs vector is already in manifest order;
    // results were written in place).
    size_t ok = 0, failed = 0;
    for (const auto& j : jobs) {
        if (j.status == Job::Status::Ok) ++ok; else ++failed;
    }

    // Buffered '-' stdout, printed in manifest order for determinism.
    for (const auto& j : jobs) {
        if (j.status == Job::Status::Ok && j.toStdout && !j.stdoutText.empty())
            std::cout << j.stdoutText;
    }

    std::cout << "re-headless: " << jobs.size() << " jobs, " << ok << " ok, "
              << failed << " failed, " << workers << " workers, "
              << static_cast<long long>(totalMs) << " ms total\n";
    if (failed) {
        std::cout << "re-headless: failures (manifest order):\n";
        for (const auto& j : jobs) {
            if (j.status != Job::Status::Failed) continue;
            std::cout << "  [" << j.index << "] line " << j.lineNo << ": "
                      << j.input << " -> "
                      << (j.toStdout ? std::string("-") : j.output.string())
                      << ": " << (j.error.empty() ? "failed" : j.error)
                      << "\n";
            if (!j.stderrTail.empty()) {
                // Indent the tail for readability.
                std::istringstream ess(j.stderrTail);
                std::string ln;
                while (std::getline(ess, ln))
                    std::cout << "      | " << ln << "\n";
            }
        }
    }

    // Cleanup temp dir.
    fs::remove_all(tmpRoot, ec);

    return failed ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    Options opt;
    std::vector<std::string> positional;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto needVal = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "error: " << name << " requires a value\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else if (a == "--jobs") {
            const std::string v = needVal("--jobs");
            char* end = nullptr;
            const long n = std::strtol(v.c_str(), &end, 10);
            if (!end || *end || n < 0 || n > 256) {
                std::cerr << "error: --jobs must be 0..256\n";
                return 2;
            }
            opt.jobs = static_cast<unsigned>(n);
        } else if (a.rfind("--jobs=", 0) == 0) {
            const std::string v = a.substr(7);
            char* end = nullptr;
            const long n = std::strtol(v.c_str(), &end, 10);
            if (!end || *end || n < 0 || n > 256) {
                std::cerr << "error: --jobs must be 0..256\n";
                return 2;
            }
            opt.jobs = static_cast<unsigned>(n);
        } else if (a == "--timeout") {
            const std::string v = needVal("--timeout");
            char* end = nullptr;
            opt.timeoutSec = std::strtod(v.c_str(), &end);
            if (!end || *end || opt.timeoutSec < 0) {
                std::cerr << "error: --timeout requires seconds >= 0\n";
                return 2;
            }
        } else if (a.rfind("--timeout=", 0) == 0) {
            const std::string v = a.substr(10);
            char* end = nullptr;
            opt.timeoutSec = std::strtod(v.c_str(), &end);
            if (!end || *end || opt.timeoutSec < 0) {
                std::cerr << "error: --timeout requires seconds >= 0\n";
                return 2;
            }
        } else if (a == "--decomp") {
            opt.decomp = needVal("--decomp");
        } else if (a.rfind("--decomp=", 0) == 0) {
            opt.decomp = a.substr(9);
        } else if (a == "--log-dir") {
            opt.logDir = needVal("--log-dir");
        } else if (a.rfind("--log-dir=", 0) == 0) {
            opt.logDir = a.substr(10);
        } else if (a == "--list") {
            opt.listOnly = true;
        } else if (a == "--verbose" || a == "-v") {
            opt.verbose = true;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "error: unknown option '" << a << "'\n";
            return 2;
        } else {
            positional.push_back(a);
        }
    }
    if (positional.size() != 1) {
        usage();
        return 2;
    }
    opt.manifest = positional[0];
    return runBatch(opt);
}
