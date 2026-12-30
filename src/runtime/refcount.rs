//! Attaches uprobes with a reference counter, for USDT probes guarded by a
//! semaphore.
//!
//! The program only prepares the arguments of a guarded probe while a `u16`
//! semaphore in its data is above zero. We give the kernel the offset of the
//! semaphore in the file. As long as the uprobe exists, the kernel then keeps
//! the semaphore raised in every process that maps the file, including
//! processes that start later. When the uprobe is removed, the kernel lowers
//! it again. We never write to a process ourselves.
//!
//! aya only passes the offset when it uses a multi-uprobe, which needs Linux
//! 6.6. So we open these uprobes here with `perf_event_open`, and attach the
//! program with an ioctl. The uprobe is removed when the returned descriptor
//! is closed or the process exits.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// The position in `config` of the reference counter's offset
/// (`PERF_UPROBE_REF_CTR_OFFSET_SHIFT`).
const REF_CTR_OFFSET_SHIFT: u32 = 32;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;
// _IO('$', 0) and _IOW('$', 8, u32): the same on x86_64 and aarch64.
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

/// The start of `struct perf_event_attr`, padded with zeros to 128 bytes. The
/// kernel accepts a larger structure than the one it knows if the rest is
/// zero.
#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    // For uprobes: a pointer to the file's path, then the probe's offset.
    config1: u64,
    config2: u64,
    rest: [u64; 7],
}

/// Attaches `program`, a loaded uprobe program, at `offset` in `binary` for
/// every process. The semaphore at `semaphore` in the file stays raised while
/// the returned descriptor is open.
pub fn attach(
    program: BorrowedFd<'_>,
    binary: &str,
    offset: u64,
    semaphore: u64,
) -> io::Result<OwnedFd> {
    let path = CString::new(binary).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let semaphore = u32::try_from(semaphore)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "semaphore offset past 4 GiB"))?;
    let attr = PerfEventAttr {
        kind: uprobe_type()?,
        size: std::mem::size_of::<PerfEventAttr>() as u32,
        config: u64::from(semaphore) << REF_CTR_OFFSET_SHIFT,
        config1: path.as_ptr() as u64,
        config2: offset,
        ..Default::default()
    };
    // pid -1 and CPU 0: every process (uprobes fire on any CPU).
    // SAFETY: attr is a valid perf_event_attr that outlives the call, and
    // path stays alive until it returns.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            -1 as libc::pid_t,
            0 as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just gave us this descriptor.
    let event = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    // SAFETY: both ioctls take the event's descriptor and an integer.
    unsafe {
        if libc::ioctl(
            event.as_raw_fd(),
            PERF_EVENT_IOC_SET_BPF as _,
            program.as_raw_fd(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(event.as_raw_fd(), PERF_EVENT_IOC_ENABLE as _, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(event)
}

/// Returns the perf event type of uprobes, which the kernel picks at boot.
fn uprobe_type() -> io::Result<u32> {
    let path = "/sys/bus/event_source/devices/uprobe/type";
    let text = std::fs::read_to_string(path)?;
    text.trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{path} isn't a number")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lays_out_perf_event_attr_like_the_kernel() {
        assert_eq!(std::mem::size_of::<PerfEventAttr>(), 128);
        assert_eq!(std::mem::offset_of!(PerfEventAttr, config1), 56);
        assert_eq!(std::mem::offset_of!(PerfEventAttr, config2), 64);
    }
}
