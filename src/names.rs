//! The names of error numbers, for `strerror()`, and of signals, for
//! `signal_name()`. The numbers are the same on x86_64 and aarch64.

/// The largest error number the kernel returns as a negative value
/// (`MAX_ERRNO`).
const MAX_ERRNO: u64 = 4095;

/// Returns the meaning of an error number. `value` can also be negative, which
/// is how kernel functions and system calls return errors.
pub fn error(value: u64) -> Option<&'static str> {
    // If the value was a C `int`, the high half of the register may be zero.
    let from_int = i64::from(value as u32 as i32);
    let number = if value.wrapping_neg() <= MAX_ERRNO {
        value.wrapping_neg()
    } else if value <= u64::from(u32::MAX) && from_int < 0 {
        from_int.unsigned_abs()
    } else {
        value
    };
    let internal = KERNEL_ERRORS.iter().find(|(n, _)| *n == number);
    if let Some((_, text)) = internal {
        return Some(text);
    }
    let text = *ERRORS.get(usize::try_from(number).ok()?)?;
    (!text.is_empty()).then_some(text)
}

/// Returns the name of a signal, such as `SIGINT`.
pub fn signal(signal: u64) -> Option<String> {
    let number = usize::try_from(signal).ok()?;
    match number {
        1..=31 => Some(SIGNALS[number - 1].to_string()),
        // These are the numbers seen by programs. libc reserves 32 and 33 for
        // itself.
        34 => Some("SIGRTMIN".to_string()),
        35..=64 => Some(format!("SIGRTMIN+{}", number - 34)),
        _ => None,
    }
}

#[rustfmt::skip]
const SIGNALS: [&str; 31] = [
    /*  1 */ "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP",
    /*  6 */ "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1",
    /* 11 */ "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM",
    /* 16 */ "SIGSTKFLT", "SIGCHLD", "SIGCONT", "SIGSTOP", "SIGTSTP",
    /* 21 */ "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ",
    /* 26 */ "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR",
    /* 31 */ "SIGSYS",
];

// Errors that are only used inside the kernel. Probes can still see functions
// return them.
const KERNEL_ERRORS: [(u64, &str); 8] = [
    (512, "Interrupted, to be restarted (ERESTARTSYS)"),
    (513, "Interrupted, to be restarted (ERESTARTNOINTR)"),
    (514, "Interrupted, to be restarted (ERESTARTNOHAND)"),
    (515, "No ioctl command (ENOIOCTLCMD)"),
    (516, "Interrupted, to be restarted (ERESTART_RESTARTBLOCK)"),
    (517, "Driver requests probe retry (EPROBE_DEFER)"),
    (524, "Operation is not supported (ENOTSUPP)"),
    (529, "Queued, to complete later (EIOCBQUEUED)"),
];

// Indexed by number. 41 and 58 aren't used.
#[rustfmt::skip]
const ERRORS: [&str; 134] = [
    /*   0 */ "Success",
    /*   1 */ "Operation not permitted",
    /*   2 */ "No such file or directory",
    /*   3 */ "No such process",
    /*   4 */ "Interrupted system call",
    /*   5 */ "Input/output error",
    /*   6 */ "No such device or address",
    /*   7 */ "Argument list too long",
    /*   8 */ "Exec format error",
    /*   9 */ "Bad file descriptor",
    /*  10 */ "No child processes",
    /*  11 */ "Resource temporarily unavailable",
    /*  12 */ "Cannot allocate memory",
    /*  13 */ "Permission denied",
    /*  14 */ "Bad address",
    /*  15 */ "Block device required",
    /*  16 */ "Device or resource busy",
    /*  17 */ "File exists",
    /*  18 */ "Invalid cross-device link",
    /*  19 */ "No such device",
    /*  20 */ "Not a directory",
    /*  21 */ "Is a directory",
    /*  22 */ "Invalid argument",
    /*  23 */ "Too many open files in system",
    /*  24 */ "Too many open files",
    /*  25 */ "Inappropriate ioctl for device",
    /*  26 */ "Text file busy",
    /*  27 */ "File too large",
    /*  28 */ "No space left on device",
    /*  29 */ "Illegal seek",
    /*  30 */ "Read-only file system",
    /*  31 */ "Too many links",
    /*  32 */ "Broken pipe",
    /*  33 */ "Numerical argument out of domain",
    /*  34 */ "Numerical result out of range",
    /*  35 */ "Resource deadlock avoided",
    /*  36 */ "File name too long",
    /*  37 */ "No locks available",
    /*  38 */ "Function not implemented",
    /*  39 */ "Directory not empty",
    /*  40 */ "Too many levels of symbolic links",
    /*  41 */ "",
    /*  42 */ "No message of desired type",
    /*  43 */ "Identifier removed",
    /*  44 */ "Channel number out of range",
    /*  45 */ "Level 2 not synchronized",
    /*  46 */ "Level 3 halted",
    /*  47 */ "Level 3 reset",
    /*  48 */ "Link number out of range",
    /*  49 */ "Protocol driver not attached",
    /*  50 */ "No CSI structure available",
    /*  51 */ "Level 2 halted",
    /*  52 */ "Invalid exchange",
    /*  53 */ "Invalid request descriptor",
    /*  54 */ "Exchange full",
    /*  55 */ "No anode",
    /*  56 */ "Invalid request code",
    /*  57 */ "Invalid slot",
    /*  58 */ "",
    /*  59 */ "Bad font file format",
    /*  60 */ "Device not a stream",
    /*  61 */ "No data available",
    /*  62 */ "Timer expired",
    /*  63 */ "Out of streams resources",
    /*  64 */ "Machine is not on the network",
    /*  65 */ "Package not installed",
    /*  66 */ "Object is remote",
    /*  67 */ "Link has been severed",
    /*  68 */ "Advertise error",
    /*  69 */ "Srmount error",
    /*  70 */ "Communication error on send",
    /*  71 */ "Protocol error",
    /*  72 */ "Multihop attempted",
    /*  73 */ "RFS specific error",
    /*  74 */ "Bad message",
    /*  75 */ "Value too large for defined data type",
    /*  76 */ "Name not unique on network",
    /*  77 */ "File descriptor in bad state",
    /*  78 */ "Remote address changed",
    /*  79 */ "Can not access a needed shared library",
    /*  80 */ "Accessing a corrupted shared library",
    /*  81 */ ".lib section in a.out corrupted",
    /*  82 */ "Attempting to link in too many shared libraries",
    /*  83 */ "Cannot exec a shared library directly",
    /*  84 */ "Invalid or incomplete multibyte or wide character",
    /*  85 */ "Interrupted system call should be restarted",
    /*  86 */ "Streams pipe error",
    /*  87 */ "Too many users",
    /*  88 */ "Socket operation on non-socket",
    /*  89 */ "Destination address required",
    /*  90 */ "Message too long",
    /*  91 */ "Protocol wrong type for socket",
    /*  92 */ "Protocol not available",
    /*  93 */ "Protocol not supported",
    /*  94 */ "Socket type not supported",
    /*  95 */ "Operation not supported",
    /*  96 */ "Protocol family not supported",
    /*  97 */ "Address family not supported by protocol",
    /*  98 */ "Address already in use",
    /*  99 */ "Cannot assign requested address",
    /* 100 */ "Network is down",
    /* 101 */ "Network is unreachable",
    /* 102 */ "Network dropped connection on reset",
    /* 103 */ "Software caused connection abort",
    /* 104 */ "Connection reset by peer",
    /* 105 */ "No buffer space available",
    /* 106 */ "Transport endpoint is already connected",
    /* 107 */ "Transport endpoint is not connected",
    /* 108 */ "Cannot send after transport endpoint shutdown",
    /* 109 */ "Too many references: cannot splice",
    /* 110 */ "Connection timed out",
    /* 111 */ "Connection refused",
    /* 112 */ "Host is down",
    /* 113 */ "No route to host",
    /* 114 */ "Operation already in progress",
    /* 115 */ "Operation now in progress",
    /* 116 */ "Stale file handle",
    /* 117 */ "Structure needs cleaning",
    /* 118 */ "Not a XENIX named type file",
    /* 119 */ "No XENIX semaphores available",
    /* 120 */ "Is a named type file",
    /* 121 */ "Remote I/O error",
    /* 122 */ "Disk quota exceeded",
    /* 123 */ "No medium found",
    /* 124 */ "Wrong medium type",
    /* 125 */ "Operation canceled",
    /* 126 */ "Required key not available",
    /* 127 */ "Key has expired",
    /* 128 */ "Key has been revoked",
    /* 129 */ "Key was rejected by service",
    /* 130 */ "Owner died",
    /* 131 */ "State not recoverable",
    /* 132 */ "Operation not possible due to RF-kill",
    /* 133 */ "Memory page has hardware error",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_errors() {
        assert_eq!(error(0), Some("Success"));
        for no_such_file in [2, -2i64 as u64, u64::from(-2i32 as u32)] {
            assert_eq!(error(no_such_file), Some("No such file or directory"));
        }
        // Compare the numbers in the table with libc's.
        for (number, text) in [
            (libc::EDEADLK, "Resource deadlock avoided"),
            (libc::ENOTSOCK, "Socket operation on non-socket"),
            (libc::ECONNREFUSED, "Connection refused"),
            (libc::EHWPOISON, "Memory page has hardware error"),
        ] {
            assert_eq!(error(number as u64), Some(text));
        }
        assert!(error(-512i64 as u64).unwrap().contains("ERESTARTSYS"));
        for unknown in [41, 58, 134, 4000, -4000i64 as u64, u64::MAX >> 1, 1 << 63] {
            assert_eq!(error(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn names_signals() {
        let name = |n: libc::c_int| signal(n as u64);
        for (number, text) in [
            (libc::SIGHUP, "SIGHUP"),
            (libc::SIGTERM, "SIGTERM"),
            (libc::SIGCHLD, "SIGCHLD"),
            (libc::SIGWINCH, "SIGWINCH"),
            (libc::SIGSYS, "SIGSYS"),
            (34, "SIGRTMIN"),
            (64, "SIGRTMIN+30"),
        ] {
            assert_eq!(name(number).as_deref(), Some(text));
        }
        for unknown in [0, 32, 33, 65, u64::MAX] {
            assert_eq!(signal(unknown), None);
        }
    }
}
