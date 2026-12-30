//! Waits for a stop signal or a timeout, whichever comes first.
//!
//! We block SIGINT, SIGTERM and SIGHUP and collect them with `sigtimedwait`
//! instead of installing a handler. None of our code runs in signal context,
//! so we don't need to worry about async-signal safety. Signal masks are per
//! thread, so this must be set up on the thread that waits, before it starts
//! any threads that shouldn't receive these signals.

use std::io::{self, IsTerminal};
use std::mem::MaybeUninit;
use std::ptr;
use std::time::{Duration, Instant};

const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Keeps the stop signals blocked on this thread, and restores the previous
/// mask when dropped. Any signal that is still pending then has its default
/// action, so a second Ctrl-C while results are being read stops the process.
pub struct StopSignals {
    set: libc::sigset_t,
    previous: libc::sigset_t,
}

impl StopSignals {
    pub fn block() -> io::Result<StopSignals> {
        // SAFETY: sigemptyset and sigaddset initialize `set`, and
        // pthread_sigmask writes `previous` before we read it.
        unsafe {
            let mut set = MaybeUninit::<libc::sigset_t>::uninit();
            check(libc::sigemptyset(set.as_mut_ptr()))?;
            for signal in STOP_SIGNALS {
                check(libc::sigaddset(set.as_mut_ptr(), signal))?;
            }
            let set = set.assume_init();
            let mut previous = MaybeUninit::<libc::sigset_t>::uninit();
            let err = libc::pthread_sigmask(libc::SIG_BLOCK, &set, previous.as_mut_ptr());
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err));
            }
            Ok(StopSignals {
                set,
                previous: previous.assume_init(),
            })
        }
    }

    /// Waits up to `timeout` for a stop signal. Returns the signal, or `None`
    /// if the time ran out.
    pub fn wait(&self, timeout: Duration) -> io::Result<Option<libc::c_int>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            // `as _` rather than naming the field types: musl is changing
            // `time_t` to 64 bits, and the libc crate deprecates the name
            // there. Waits are at most an hour, so the value fits either way.
            // SAFETY: timespec is plain integers, so all zeroes is valid.
            let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
            ts.tv_sec = remaining.as_secs() as _;
            ts.tv_nsec = remaining.subsec_nanos() as _;
            // SAFETY: `self.set` is initialized, `ts` lives across the call,
            // and a null siginfo pointer is allowed.
            let signal = unsafe { libc::sigtimedwait(&self.set, ptr::null_mut(), &ts) };
            if signal > 0 {
                return Ok(Some(signal));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => return Ok(None),
                // Another signal interrupted the call. Wait for the rest of
                // the time.
                Some(libc::EINTR) => continue,
                _ => return Err(err),
            }
        }
    }
}

impl Drop for StopSignals {
    fn drop(&mut self) {
        // SAFETY: `self.previous` was filled in by pthread_sigmask.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, ptr::null_mut());
        }
    }
}

/// Starts a new line after the `^C` that a terminal echoes for Ctrl-C, so that
/// the results don't begin on the same line. Only a terminal echoes it, and
/// only for SIGINT, so nothing is written to a pipe or a file, or for other
/// signals.
///
/// This writes to the file descriptor directly, without taking the stream's
/// lock. In a remote run it is called from another thread while the main
/// thread holds that lock to print. Taking the lock here would deadlock, which
/// would lose the Ctrl-C and stop the pings.
pub fn end_echoed_line(signal: libc::c_int) {
    if signal != libc::SIGINT {
        return;
    }
    let fd = if io::stderr().is_terminal() {
        libc::STDERR_FILENO
    } else if io::stdout().is_terminal() {
        libc::STDOUT_FILENO
    } else {
        return;
    };
    // SAFETY: one byte from a static, to a descriptor that stays open.
    unsafe { libc::write(fd, b"\n".as_ptr().cast(), 1) };
}

/// A thread that other threads can send signals to, identified by its kernel
/// thread ID. (We can't use `pthread_t`, because in musl it is a pointer,
/// which can't be moved to another thread.)
#[derive(Debug, Clone, Copy)]
pub struct Thread {
    process: libc::pid_t,
    thread: libc::c_long,
}

impl Thread {
    pub fn current() -> Thread {
        // SAFETY: these syscalls take no pointers.
        unsafe {
            Thread {
                process: libc::getpid(),
                thread: libc::syscall(libc::SYS_gettid),
            }
        }
    }

    /// Sends `signal` to the thread. If the thread doesn't block it, the
    /// signal has its default action for the whole process.
    pub fn signal(self, signal: libc::c_int) -> io::Result<()> {
        // SAFETY: no pointers. tgkill checks that the thread still belongs
        // to the process, so a reused thread ID can't be hit by mistake.
        let result = unsafe { libc::syscall(libc::SYS_tgkill, self.process, self.thread, signal) };
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Returns the name of the signal, such as `SIGINT`.
pub fn name(signal: libc::c_int) -> String {
    crate::names::signal(signal as u64).unwrap_or_else(|| "an unexpected signal".to_string())
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    #[test]
    fn times_out_without_a_signal() {
        let signals = StopSignals::block().unwrap();
        let started = Instant::now();
        assert_eq!(signals.wait(Duration::from_millis(50)).unwrap(), None);
        assert!(started.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn returns_a_signal_sent_to_this_thread() {
        let signals = StopSignals::block().unwrap();
        // The waiting thread is alive until the sender is joined, and the
        // signal is blocked there, so it waits for sigtimedwait instead of
        // killing the test process.
        let this_thread = Thread::current();
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            this_thread.signal(libc::SIGTERM).unwrap();
        });
        let started = Instant::now();
        let signal = signals.wait(Duration::from_secs(10)).unwrap();
        sender.join().unwrap();
        assert_eq!(signal, Some(libc::SIGTERM));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(name(libc::SIGTERM), "SIGTERM");
    }
}
