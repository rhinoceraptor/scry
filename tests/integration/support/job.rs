//! Local processes that run in the background, for remote tests that signal or
//! kill a run partway through.

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// A local process whose stdout and stderr go to the same file. If this is
/// dropped before the process finishes, the process is killed.
pub struct Job {
    child: Child,
    log: PathBuf,
}

/// The result of a job that has finished.
#[derive(Debug)]
pub struct Finished {
    pub status: ExitStatus,
    /// Everything written to stdout and stderr, in the order it was written.
    pub output: String,
}

impl Finished {
    #[track_caller]
    pub fn assert_success(&self) {
        assert!(
            self.status.success(),
            "the job failed ({}):\n{}",
            self.status,
            self.output
        );
    }

    #[track_caller]
    pub fn assert_failure(&self) {
        assert!(
            !self.status.success(),
            "the job should have failed, but exited 0:\n{}",
            self.output
        );
    }

    #[track_caller]
    pub fn assert_says(&self, text: &str) {
        assert!(
            self.output.contains(text),
            "the output doesn't say {text:?}:\n{}",
            self.output
        );
    }

    #[track_caller]
    pub fn assert_lacks(&self, text: &str) {
        assert!(
            !self.output.contains(text),
            "the output says {text:?}, but shouldn't:\n{}",
            self.output
        );
    }
}

impl Job {
    /// Starts a command in the background with its stdin closed.
    pub fn start(mut command: Command) -> Job {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let log = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "job-{}-{}.log",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let file = File::create(&log).expect("a job's log file");
        let child = command
            .stdin(Stdio::null())
            .stdout(file.try_clone().expect("a second handle on the log"))
            .stderr(file)
            .spawn()
            .unwrap_or_else(|e| panic!("starting {command:?}: {e}"));
        Job { child, log }
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Sends a signal, such as `libc::SIGINT`, to the job.
    pub fn signal(&self, signal: libc::c_int) {
        send_signal(self.id(), signal);
    }

    /// Returns the process ID of the job's child called `name`, such as its
    /// ssh.
    pub fn child(&self, name: &str) -> u32 {
        let pgrep = assert_cmd::Command::new("pgrep")
            .args(["-P", &self.id().to_string(), "-x", name])
            .unwrap();
        String::from_utf8_lossy(&pgrep.stdout)
            .lines()
            .next()
            .and_then(|pid| pid.parse().ok())
            .unwrap_or_else(|| panic!("the job has no child called {name}"))
    }

    /// Returns what the job has written so far.
    pub fn output(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Waits until the output of the job contains `text`, such as "Attached".
    #[track_caller]
    pub fn wait_for(&self, text: &str) {
        let timeout = Duration::from_secs(60);
        let deadline = Instant::now() + timeout;
        while !self.output().contains(text) {
            assert!(
                Instant::now() < deadline,
                "the job didn't say {text:?} within {timeout:?}:\n{}",
                self.output()
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Waits for the job to exit, killing it if it takes longer than 90s.
    #[track_caller]
    pub fn finish(mut self) -> Finished {
        let status = wait_with_timeout(&mut self.child, Duration::from_secs(90))
            .unwrap_or_else(|| panic!("the job didn't finish within 90s:\n{}", self.output()));
        Finished {
            status,
            output: self.output(),
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = fs::remove_file(&self.log);
    }
}

/// Sends a signal to a local process.
pub fn send_signal(pid: u32, signal: libc::c_int) {
    let pid = libc::pid_t::try_from(pid).expect("a process ID");
    // SAFETY: kill(2) takes no pointers, so it has no memory-safety
    // preconditions.
    let result = unsafe { libc::kill(pid, signal) };
    assert_eq!(
        result,
        0,
        "kill({pid}, {signal}): {}",
        std::io::Error::last_os_error()
    );
}

/// Waits for a child, and kills it if it takes longer than `timeout`. Returns
/// `None` if it had to be killed.
pub fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("waiting for a child") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Runs a command in a separate terminal, using `script`. Types each of
/// `typed` after `delay`, and returns everything that the terminal showed. If
/// the command runs longer than `timeout`, it is killed.
pub fn run_in_terminal(
    command: &[String],
    typed: &[u8],
    delay: Duration,
    timeout: Duration,
) -> Finished {
    let line: Vec<String> = command.iter().map(|arg| super::quote(arg)).collect();
    let log = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("terminal-{}.log", std::process::id()));
    let file = File::create(&log).expect("a log file");
    let mut child = Command::new("script")
        .args(["-qefc", &line.join(" "), "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(file.try_clone().expect("a second handle on the log"))
        .stderr(file)
        .spawn()
        .expect("script runs");
    thread::sleep(delay);
    let mut stdin = child.stdin.take().expect("script's stdin");
    // The command may already have exited, for example if it failed early.
    let _ = stdin.write_all(typed);
    drop(stdin);
    let status = wait_with_timeout(&mut child, timeout);
    let output = fs::read_to_string(&log).unwrap_or_default();
    let _ = fs::remove_file(&log);
    let status =
        status.unwrap_or_else(|| panic!("the command didn't finish within {timeout:?}:\n{output}"));
    Finished { status, output }
}
