//! Answers sudo's password prompt on a host.
//!
//! If `sudo -n` doesn't work on a host, the bootstrap runs under
//! `sudo -S -p PROMPT`. sudo then reads the password from the stdin of the SSH
//! session, and writes [`PROMPT`] to its stderr when it wants one. We watch
//! the stderr of the session for the prompt, ask for the password on this
//! terminal, and write it to sudo's stdin. sudo reads one byte at a time up to
//! the newline, so it doesn't read anything that comes after the password.
//!
//! This only happens until the bootstrap says that it is ready, which it does
//! as root, after sudo is done. The binary is only sent after that, so sudo
//! can't read any part of it as a password. We also stop answering at that
//! point, so nothing that prints the prompt later gets the password.
//!
//! The password is only kept in memory until it has been written, and that
//! memory is then cleared. It is never stored, logged or put on a command
//! line.

use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::process::ChildStdin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::output::escape_text;

/// The prompt that we tell sudo to print with `-p` when it wants the password.
/// It is passed to the remote shell in single quotes, and sudo expands `%`, so
/// it must not contain either. Classic sudo prints it unchanged. sudo-rs
/// prints it inside its own prompt, as `[sudo: PROMPT] Password: `.
pub const PROMPT: &str = "[scry: sudo password]";

/// How long text without a newline can wait on stderr before we assume that it
/// is a question we can't answer, such as for a one-time code.
pub const QUESTION_WAIT: Duration = Duration::from_secs(3);

/// The longest password accepted. Any further characters are ignored.
const MAX_PASSWORD: usize = 1024;

/// Answers sudo's prompts until the bootstrap is ready. It is used on the
/// thread that reads the stderr of the session.
pub struct Answerer {
    shared: Arc<Shared>,
    target: String,
    /// The process group of the local ssh, which is ended if asking for the
    /// password fails.
    group: i32,
    /// Whether the last thing we did was answer a prompt. We end the prompt's
    /// line ourselves, so if sudo then does so too, the resulting blank line
    /// is dropped.
    answered: bool,
}

/// The local side's handle for an [`Answerer`].
#[derive(Clone)]
pub struct Handle {
    shared: Arc<Shared>,
}

struct Shared {
    /// A copy of the bootstrap's stdin, which is closed once the bootstrap is
    /// ready.
    stdin: Mutex<Option<File>>,
    /// Why we stopped the bootstrap, if we did.
    failure: Mutex<Option<Failure>>,
}

/// Why asking for a password stopped the bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The user pressed Ctrl-C at the prompt.
    Cancelled,
    Other(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Cancelled => write!(f, "cancelled at the sudo password prompt"),
            Failure::Other(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for Failure {}

/// Prepares to answer sudo's prompts. `group` is the process group of the
/// local ssh, and `stdin` is its input.
pub fn answerer(stdin: &ChildStdin, group: u32, target: &str) -> io::Result<(Answerer, Handle)> {
    let copy = File::from(stdin.as_fd().try_clone_to_owned()?);
    let shared = Arc::new(Shared {
        stdin: Mutex::new(Some(copy)),
        failure: Mutex::new(None),
    });
    let answerer = Answerer {
        shared: Arc::clone(&shared),
        target: target.to_string(),
        group: group as i32,
        answered: false,
    };
    Ok((answerer, Handle { shared }))
}

impl Handle {
    /// Stops answering prompts, because the bootstrap is ready or has failed.
    /// This closes our copy of its stdin, so that its input ends when the
    /// other copy is closed.
    pub fn finish(&self) {
        lock(&self.shared.stdin).take();
    }

    /// Why the bootstrap was stopped, if we stopped it because of a question.
    pub fn failure(&self) -> Option<Failure> {
        lock(&self.shared.failure).clone()
    }
}

impl Answerer {
    /// Whether to drop `line`, a whole line from stderr. This is the case for
    /// a blank line directly after an answer. sudo-rs ends the line of the
    /// prompt after reading the password and classic sudo doesn't, so we
    /// always end it ourselves.
    pub fn drop_line(&mut self, line: &[u8]) -> bool {
        std::mem::take(&mut self.answered) && matches!(line, b"\n" | b"\r\n")
    }

    /// Whether prompts are still being answered.
    pub fn active(&self) -> bool {
        lock(&self.shared.stdin).is_some()
    }

    /// Checks `text`, which is what stderr has after its last newline, and
    /// answers it if it is sudo's prompt. Returns whether the text was handled
    /// and should be dropped.
    ///
    /// `waited` means that the text has been there for [`QUESTION_WAIT`]. If
    /// it isn't sudo's prompt, it is then taken to be a question that we can't
    /// answer, and the bootstrap is stopped.
    pub fn look(&mut self, text: &[u8], waited: bool) -> bool {
        let mut stdin = lock(&self.shared.stdin);
        let Some(input) = stdin.as_mut() else {
            return false;
        };
        if contains(text, PROMPT.as_bytes()) {
            let prompt = format!("[scry] sudo password for {}: ", escape_text(&self.target));
            let failure = match ask(&prompt) {
                Ok(Some(password)) => match write_line(input, password.as_bytes()) {
                    Ok(()) => {
                        self.answered = true;
                        return true;
                    }
                    Err(err) => {
                        Failure::Other(format!("sending the password to sudo failed: {err}"))
                    }
                },
                Ok(None) => Failure::Cancelled,
                Err(err) => Failure::Other(format!("asking for the sudo password failed: {err}")),
            };
            drop(stdin);
            self.stop(failure);
            return true;
        }
        if waited {
            let question = escape_text(String::from_utf8_lossy(text).trim());
            drop(stdin);
            self.stop(Failure::Other(format!(
                "the host asked {question:?} while starting sudo; scry can only answer sudo's password prompt"
            )));
            return true;
        }
        false
    }

    // Records the reason, then ends the local ssh, which also ends the remote
    // side.
    fn stop(&mut self, failure: Failure) {
        *lock(&self.shared.failure) = Some(failure);
        lock(&self.shared.stdin).take();
        // SAFETY: kill takes no pointers. The group is our ssh's, made for it.
        unsafe { libc::kill(-self.group, libc::SIGTERM) };
    }
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|window| window == part)
}

fn write_line(input: &mut File, line: &[u8]) -> io::Result<()> {
    input.write_all(line)?;
    input.write_all(b"\n")?;
    input.flush()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether this process has a terminal on which it can ask for a password.
pub fn can_ask() -> bool {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

/// A password, cleared from memory when dropped.
pub struct Secret {
    bytes: Box<[u8; MAX_PASSWORD]>,
    len: usize,
}

impl Secret {
    fn new() -> Secret {
        Secret {
            bytes: Box::new([0; MAX_PASSWORD]),
            len: 0,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    // Handles one typed byte. Returns whether the line is finished.
    fn key(&mut self, byte: u8) -> bool {
        match byte {
            b'\n' | b'\r' => return true,
            // Backspace and delete.
            0x08 | 0x7f => self.len = self.len.saturating_sub(1),
            // Ctrl-U clears the line.
            0x15 => self.len = 0,
            _ if self.len < MAX_PASSWORD => {
                self.bytes[self.len] = byte;
                self.len += 1;
            }
            _ => {}
        }
        false
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        for byte in self.bytes.iter_mut() {
            // SAFETY: the pointer comes from a live reference. Volatile, so
            // the compiler keeps the writes to memory about to be freed.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Asks for a password on the terminal without echoing it. Returns `None` if
/// the user cancels with Ctrl-C, or with Ctrl-D on an empty line.
///
/// The terminal is in raw mode during this, so Ctrl-C arrives as a byte that
/// we can handle at once. A signal could end scry with echo still turned off.
pub fn ask(prompt: &str) -> io::Result<Option<Secret>> {
    let mut tty = File::options().read(true).write(true).open("/dev/tty")?;
    let raw = Raw::new(&tty)?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut secret = Secret::new();
    let answer = loop {
        let mut byte = [0u8];
        if io::Read::read(&mut tty, &mut byte)? == 0 {
            break None;
        }
        match byte[0] {
            0x03 => break None,
            0x04 if secret.len == 0 => break None,
            byte if secret.key(byte) => break Some(()),
            _ => {}
        }
    };
    drop(raw);
    tty.write_all(b"\n")?;
    Ok(answer.map(|()| secret))
}

// Puts the terminal in a mode without echo, line editing or signal keys, and
// restores it when dropped.
struct Raw {
    fd: i32,
    saved: libc::termios,
}

impl Raw {
    fn new(tty: &File) -> io::Result<Raw> {
        let fd = tty.as_raw_fd();
        // SAFETY: termios is plain data, filled in by tcgetattr.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open, and the pointer is to a termios.
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = saved;
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // Drain rather than flush, so a password typed ahead isn't lost.
        // SAFETY: as above.
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Raw { fd, saved })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        // SAFETY: the fd outlives this guard, and saved came from tcgetattr.
        unsafe { libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.saved) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_survives_the_remote_shell_and_sudo() {
        assert!(!PROMPT.contains(['\'', '\\', '%', '\n']));
        // The prompt as printed by classic sudo and by sudo-rs.
        assert!(contains(PROMPT.as_bytes(), PROMPT.as_bytes()));
        let wrapped = format!("[sudo: {PROMPT}] Password: ");
        assert!(contains(wrapped.as_bytes(), PROMPT.as_bytes()));
        assert!(!contains(b"Password: ", PROMPT.as_bytes()));
    }

    #[test]
    fn edits_a_typed_line() {
        let mut secret = Secret::new();
        for &byte in b"pass\x7f\x7fxx" {
            assert!(!secret.key(byte));
        }
        assert_eq!(secret.as_bytes(), b"paxx");
        assert!(!secret.key(0x15));
        assert_eq!(secret.as_bytes(), b"");
        for &byte in b"hunter2" {
            secret.key(byte);
        }
        assert!(secret.key(b'\r'));
        assert_eq!(secret.as_bytes(), b"hunter2");
    }

    #[test]
    fn ignores_typing_past_the_limit() {
        let mut secret = Secret::new();
        for _ in 0..MAX_PASSWORD + 10 {
            secret.key(b'a');
        }
        assert_eq!(secret.as_bytes().len(), MAX_PASSWORD);
    }

    #[test]
    fn answers_only_until_finished() {
        let mut child = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let (mut answerer, handle) = answerer(&stdin, child.id(), "web1").unwrap();
        assert!(answerer.active());
        // This isn't the prompt, but it hasn't been waiting for long yet.
        assert!(!answerer.look(b"Last login: today", false));
        answerer.answered = true;
        assert!(!answerer.drop_line(b"Sorry, try again.\n"));
        answerer.answered = true;
        assert!(answerer.drop_line(b"\n"));
        assert!(!answerer.drop_line(b"\n"));
        handle.finish();
        assert!(!answerer.active());
        // After `finish`, not even the prompt is answered.
        assert!(!answerer.look(PROMPT.as_bytes(), true));
        assert_eq!(handle.failure(), None);
        drop(stdin);
        child.wait().unwrap();
    }
}
