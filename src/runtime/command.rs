//! Runs the command given with `-c CMD`. The command is held until the probes
//! are attached, so the trace includes it from its first instruction.

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// How long to wait after SIGTERM, before SIGKILL, for a command that is still
/// running when the run stops.
const TERM_GRACE: Duration = Duration::from_secs(1);

/// A command that has been forked, but waits to `exec` until
/// [`HeldCommand::release`].
///
/// A plain command, such as `dd if=/dev/zero count=5`, is run directly, so the
/// traced process is the program itself. A command that uses shell syntax,
/// such as `make; make install`, is run by `sh -c`, and the traced process is
/// then that shell. Even for a single command, dash forks, so the programs it
/// starts are its children and aren't traced.
pub struct HeldCommand {
    text: String,
    child: Child,
    // Writing a byte here lets the child continue. If this is dropped without
    // a write, the child reads end of file and exits without running the
    // command.
    go: Option<std::fs::File>,
    exited: Option<ExitStatus>,
}

impl HeldCommand {
    pub fn spawn(text: &str) -> Result<HeldCommand> {
        let (read, write) = pipe().context("making a pipe for the command failed")?;
        let (read_fd, write_fd) = (read.as_raw_fd(), write.as_raw_fd());
        let parent = std::process::id() as libc::pid_t;
        // The shell waits for a line on fd 3 and then becomes the command
        // through exec, so the process ID that we trace stays the same. The
        // wait can't be in pre_exec, because spawn() itself waits until the
        // child has called exec.
        const WAIT: &str = "read go <&3 || exit 127; exec 3<&-;";
        let mut command = Command::new("/bin/sh");
        match plain_words(text) {
            Some(words) => command
                .arg("-c")
                .arg(format!(r#"{WAIT} exec "$@""#))
                .arg("sh")
                .args(words),
            None => command
                .arg("-c")
                .arg(format!(r#"{WAIT} exec /bin/sh -c "$1""#))
                .arg("sh")
                .arg(text),
        };
        // SAFETY: the closure only makes async-signal-safe system calls.
        unsafe {
            command.pre_exec(move || {
                // dup2 onto the same descriptor would leave close-on-exec set.
                let moved = if read_fd == 3 {
                    libc::fcntl(3, libc::F_SETFD, 0)
                } else {
                    libc::dup2(read_fd, 3)
                };
                if moved < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Our copy of the write end would keep the pipe open.
                libc::close(write_fd);
                // The run blocks its stop signals, but the command shouldn't.
                let mut none: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut none);
                libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
                // If scry dies without stopping the command, for example
                // because it is killed, the kernel kills the command too,
                // rather than leaving it running untraced. This is tied to the
                // thread that forks, which holds the command for the whole
                // run. If scry died before this call, the command exits below.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::raise(libc::SIGKILL);
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .with_context(|| format!("starting `{text}` failed"))?;
        drop(read);
        Ok(HeldCommand {
            text: text.to_string(),
            child,
            go: Some(write.into()),
            exited: None,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Lets the command start.
    pub fn release(&mut self) -> Result<()> {
        if let Some(mut go) = self.go.take() {
            std::io::Write::write_all(&mut go, b"go\n").context("starting the command failed")?;
        }
        Ok(())
    }

    /// Returns how the command ended, or `None` if it is still running.
    pub fn exited(&mut self) -> Option<ExitStatus> {
        if self.exited.is_none() {
            self.exited = self.child.try_wait().ok().flatten();
        }
        self.exited
    }
}

impl Drop for HeldCommand {
    // A command that was never released is killed before it starts. One that
    // is still running gets SIGTERM and then SIGKILL.
    fn drop(&mut self) {
        let released = self.go.take().is_none();
        if self.exited().is_some() {
            return;
        }
        if !released {
            let _ = self.child.kill();
        } else {
            // SAFETY: the child is ours and not yet reaped, so its pid
            // can't have been reused.
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + TERM_GRACE;
            while Instant::now() < deadline {
                if self.exited().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// Splits an exit status into an exit code and a signal name. Exactly one of
/// them is set.
pub fn describe(status: ExitStatus) -> (Option<i32>, Option<String>) {
    match (status.code(), status.signal()) {
        (Some(code), _) => (Some(code), None),
        (None, Some(signal)) => (None, Some(super::signals::name(signal))),
        (None, None) => (None, None),
    }
}

/// Splits a command into words if it has no shell syntax: no quotes,
/// variables, globs, redirections or separators, and no assignment such as
/// `X=1 cmd`. Returns `None` if it has any of those, or no words.
fn plain_words(text: &str) -> Option<Vec<&str>> {
    let special = |c: char| "\\'\"`$&|;<>()*?[]{}~#!".contains(c) || c.is_control() && c != '\t';
    if text.chars().any(special) {
        return None;
    }
    let words: Vec<&str> = text.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
    match words.first() {
        Some(first) if !first.contains('=') => Some(words),
        _ => None,
    }
}

fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: pipe2 writes two descriptors into the array.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    use std::os::fd::FromRawFd;
    // SAFETY: both descriptors are new and ours.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn runs_plain_commands_without_a_shell() {
        assert_eq!(
            plain_words("  dd if=/dev/zero\tcount=5 "),
            Some(vec!["dd", "if=/dev/zero", "count=5"])
        );
        assert_eq!(plain_words("LANG=C sort"), None);
        assert_eq!(
            plain_words("cat /etc/hostname -n"),
            Some(vec!["cat", "/etc/hostname", "-n"])
        );
        assert_eq!(plain_words("sleep 1; true"), None);
        assert_eq!(plain_words("echo $HOME"), None);
        assert_eq!(plain_words("ls *.rs"), None);
        assert_eq!(plain_words("echo 'a b'"), None);
        assert_eq!(plain_words("  "), None);
    }

    #[test]
    fn the_traced_process_becomes_the_command() {
        let mut command = HeldCommand::spawn("sleep 0.2").unwrap();
        command.release().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let comm = std::fs::read_to_string(format!("/proc/{}/comm", command.pid())).unwrap();
        assert_eq!(comm.trim(), "sleep");
    }

    #[test]
    fn holds_the_command_until_released() {
        let dir = std::env::temp_dir().join(format!("scry-held-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let mut held = HeldCommand::spawn(&format!("echo ran > {}", dir.display())).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!dir.exists(), "the command ran before it was released");
        assert_eq!(held.exited(), None);
        held.release().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while held.exited().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(describe(held.exited().unwrap()), (Some(0), None));
        let mut text = String::new();
        std::fs::File::open(&dir)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "ran\n");
        std::fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn a_command_never_released_doesnt_run() {
        let held = HeldCommand::spawn("exit 3").unwrap();
        let pid = held.pid();
        drop(held);
        // Reaped by drop: the pid is gone.
        // SAFETY: signal 0 only checks that the process exists.
        assert_ne!(unsafe { libc::kill(pid as i32, 0) }, 0);
    }

    #[test]
    fn stops_a_command_that_outlives_the_run() {
        let mut held = HeldCommand::spawn("sleep 30").unwrap();
        held.release().unwrap();
        let started = Instant::now();
        drop(held);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn describes_how_a_command_ended() {
        let mut held = HeldCommand::spawn("kill -KILL $$").unwrap();
        held.release().unwrap();
        let status = held.child.wait().unwrap();
        assert_eq!(describe(status), (None, Some("SIGKILL".to_string())));
    }
}
