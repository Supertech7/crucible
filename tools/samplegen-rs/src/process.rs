use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct ProcessLimits {
    pub timeout: Duration,
    pub capture_limit: usize,
    pub drain_grace: Duration,
}

impl ProcessLimits {
    pub fn new(timeout_secs: u64) -> Self {
        Self {
            timeout: Duration::from_secs(timeout_secs.max(1)),
            capture_limit: 1024 * 1024,
            drain_grace: Duration::from_secs(2),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CapturedOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub duration_ms: u128,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub capture_incomplete: bool,
}

enum PipeResult {
    Stdout(Vec<u8>, bool),
    Stderr(Vec<u8>, bool),
}

pub fn run_command(command: &mut Command, limits: ProcessLimits) -> Result<CapturedOutput, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let program = command.get_program().to_string_lossy().to_string();
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot spawn {program}: {e}"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx, rx) = mpsc::channel();
    if let Some(pipe) = stdout_pipe {
        let tx = tx.clone();
        thread::spawn(move || {
            let result = read_capped(pipe, limits.capture_limit);
            let _ = tx.send(PipeResult::Stdout(result.0, result.1));
        });
    }
    if let Some(pipe) = stderr_pipe {
        let tx = tx.clone();
        thread::spawn(move || {
            let result = read_capped(pipe, limits.capture_limit);
            let _ = tx.send(PipeResult::Stderr(result.0, result.1));
        });
    }
    drop(tx);

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= limits.timeout {
                    timed_out = true;
                    terminate_process_tree(&mut child);
                    match child.wait() {
                        Ok(status) => break status,
                        Err(e) => {
                            return Err(format!("cannot wait for timed-out process {program}: {e}"))
                        }
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(format!("cannot wait for {program}: {e}")),
        }
    };
    let duration_ms = start.elapsed().as_millis();

    let mut stdout = None;
    let mut stderr = None;
    let drain_deadline = Instant::now() + limits.drain_grace;
    while (stdout.is_none() || stderr.is_none()) && Instant::now() < drain_deadline {
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(PipeResult::Stdout(data, truncated)) => stdout = Some((data, truncated)),
            Ok(PipeResult::Stderr(data, truncated)) => stderr = Some((data, truncated)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let capture_incomplete = stdout.is_none() || stderr.is_none();
    let (stdout, stdout_truncated) = stdout.unwrap_or_default();
    let (stderr, stderr_truncated) = stderr.unwrap_or_default();
    Ok(CapturedOutput {
        success: status.success() && !timed_out,
        code: status.code(),
        stdout,
        stderr,
        timed_out,
        duration_ms,
        stdout_truncated,
        stderr_truncated,
        capture_incomplete,
    })
}

fn terminate_process_tree(child: &mut Child) {
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let taskkill = system_root.join("System32").join("taskkill.exe");
        if taskkill.is_file() {
            let pid = child.id().to_string();
            let _ = Command::new(taskkill)
                .args(["/PID", pid.as_str(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill();
}

fn read_capped(mut pipe: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut total_read = 0usize;
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                total_read = total_read.saturating_add(read);
                if out.len() < limit {
                    let keep = (limit - out.len()).min(read);
                    out.extend_from_slice(&buffer[..keep]);
                }
            }
            Err(_) => break,
        }
    }
    let truncated = total_read > limit;
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_command_enforces_timeout() {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd.exe");
            command.args(["/c", "ping", "-n", "30", "127.0.0.1"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "sleep 30"]);
            command
        };
        let output = run_command(&mut command, ProcessLimits::new(1)).unwrap();
        assert!(output.timed_out);
        assert!(!output.success);
        assert!(output.duration_ms < 10_000);
    }

    #[test]
    fn read_capped_retains_prefix_and_reports_truncation() {
        let input = vec![7u8; 32];
        let (out, truncated) = read_capped(input.as_slice(), 10);
        assert_eq!(out.len(), 10);
        assert!(truncated);
    }
}
