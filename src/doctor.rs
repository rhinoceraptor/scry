//! `scry doctor`: checks whether this host can be traced, and what might get
//! in the way.
//!
//! Two of the checks do something in the kernel. The `bpf` check creates two
//! tiny maps and closes them at once. The `syscall-entry` check briefly
//! attaches a probe to `sys_enter_openat`, filtered to one of our own threads.

use std::fs;
use std::io;
use std::mem::size_of_val;

use crate::protocol::{CheckStatus, DoctorCheck};
use crate::remote::preflight::kernel_version;
use crate::types::target::{TRACEFS_EVENTS, describe};

/// The oldest kernel we support. 5.8 added the ring buffer, `CAP_BPF` and
/// `CAP_PERFMON`.
const MIN_KERNEL: (u32, u32) = (5, 8);

/// Runs every check, in a fixed order.
pub fn diagnose() -> Vec<DoctorCheck> {
    let release = kernel_release();
    let version = kernel_version(&release);
    vec![
        kernel(&release, version),
        architecture(),
        privileges(),
        tracefs(),
        btf(),
        trampolines(std::env::consts::ARCH, version),
        lockdown(),
        memlock(version),
        bpf(),
        syscall_entry(),
    ]
}

fn check(name: &str, status: CheckStatus, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status,
        detail: detail.into(),
    }
}

/// The release of the running kernel, as shown by `uname -r`, or an empty
/// string if it isn't known.
pub fn kernel_release() -> String {
    // SAFETY: uname fills in the struct, which is plain arrays.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return String::new();
    }
    let bytes: Vec<u8> = uts
        .release
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn kernel(release: &str, version: Option<(u32, u32)>) -> DoctorCheck {
    match version {
        Some(v) if v < MIN_KERNEL => check(
            "kernel",
            CheckStatus::Problem,
            format!(
                "{release} is older than {}.{}, the oldest supported",
                MIN_KERNEL.0, MIN_KERNEL.1
            ),
        ),
        Some(v) if v < (5, 10) => check(
            "kernel",
            CheckStatus::Warning,
            format!(
                "{release}: counts can come out too high after delete(), since kernels before 5.10 \
                 may reuse per-CPU map elements without zeroing them"
            ),
        ),
        Some(_) => check("kernel", CheckStatus::Ok, release),
        None => check(
            "kernel",
            CheckStatus::Warning,
            format!("can't read the version from {release:?}"),
        ),
    }
}

fn architecture() -> DoctorCheck {
    let arch = std::env::consts::ARCH;
    match arch {
        "x86_64" | "aarch64" => check("architecture", CheckStatus::Ok, arch),
        _ => check(
            "architecture",
            CheckStatus::Problem,
            format!("{arch} isn't supported"),
        ),
    }
}

const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

fn privileges() -> DoctorCheck {
    // SAFETY: geteuid can't fail and takes no pointers.
    if unsafe { libc::geteuid() } == 0 {
        return check("privileges", CheckStatus::Ok, "running as root");
    }
    let caps = effective_capabilities().unwrap_or(0);
    let has = |cap: u32| caps & (1 << cap) != 0;
    if has(CAP_BPF) && has(CAP_PERFMON) {
        check(
            "privileges",
            CheckStatus::Ok,
            "not root, but has CAP_BPF and CAP_PERFMON",
        )
    } else if has(CAP_SYS_ADMIN) {
        check(
            "privileges",
            CheckStatus::Ok,
            "not root, but has CAP_SYS_ADMIN",
        )
    } else {
        check(
            "privileges",
            CheckStatus::Problem,
            "not root and without CAP_BPF and CAP_PERFMON; run with sudo",
        )
    }
}

// The effective capabilities of this process, from `/proc/self/status`.
fn effective_capabilities() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(line.trim(), 16).ok()
}

fn tracefs() -> DoctorCheck {
    let mut first_error = None;
    for dir in TRACEFS_EVENTS {
        match fs::read_dir(dir) {
            Ok(_) => return check("tracefs", CheckStatus::Ok, dir),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                first_error.get_or_insert_with(|| describe(dir.as_ref(), &err));
            }
        }
    }
    let why = first_error.unwrap_or_else(|| "tracefs isn't mounted".to_string());
    check(
        "tracefs",
        CheckStatus::Problem,
        format!("{why}; tracepoints can't be found or attached"),
    )
}

fn btf() -> DoctorCheck {
    if fs::metadata("/sys/kernel/btf/vmlinux").is_ok() {
        check("btf", CheckStatus::Ok, "/sys/kernel/btf/vmlinux")
    } else {
        check(
            "btf",
            CheckStatus::Warning,
            "no /sys/kernel/btf/vmlinux: tracepoints work, and kprobes attach but can't read arguments; fentry and fexit won't work",
        )
    }
}

// Whether fentry and fexit work. They need BPF trampolines, which were added
// in 5.5 on x86_64 and 6.0 on arm64. This only looks at the kernel version,
// rather than loading a program to find out.
fn trampolines(arch: &str, version: Option<(u32, u32)>) -> DoctorCheck {
    let since = match arch {
        "x86_64" => (5, 5),
        "aarch64" => (6, 0),
        _ => (u32::MAX, 0),
    };
    match version {
        Some(v) if v >= since => check(
            "fentry",
            CheckStatus::Ok,
            "fentry and fexit probes are available",
        ),
        Some(_) if since.0 == u32::MAX => check(
            "fentry",
            CheckStatus::Warning,
            format!("fentry and fexit aren't supported on {arch}; use kprobe and kretprobe"),
        ),
        Some(_) => check(
            "fentry",
            CheckStatus::Warning,
            format!(
                "fentry and fexit need Linux {}.{} or later on {arch}; use kprobe and kretprobe",
                since.0, since.1
            ),
        ),
        None => check(
            "fentry",
            CheckStatus::Warning,
            "can't tell from the kernel version whether fentry and fexit work",
        ),
    }
}

fn lockdown() -> DoctorCheck {
    let Ok(text) = fs::read_to_string("/sys/kernel/security/lockdown") else {
        return check("lockdown", CheckStatus::Ok, "not enabled in this kernel");
    };
    // The file lists all the modes, with the current one in brackets.
    let mode = text
        .split_whitespace()
        .find_map(|word| word.strip_prefix('[')?.strip_suffix(']'))
        .unwrap_or("unknown");
    match mode {
        "confidentiality" => check(
            "lockdown",
            CheckStatus::Problem,
            "confidentiality mode forbids reading tracefs and kernel memory from BPF",
        ),
        mode => check("lockdown", CheckStatus::Ok, mode),
    }
}

fn memlock(version: Option<(u32, u32)>) -> DoctorCheck {
    if version.is_some_and(|v| v >= (5, 11)) {
        return check(
            "memlock",
            CheckStatus::Ok,
            "not used for BPF memory since 5.11",
        );
    }
    // SAFETY: getrlimit fills in the struct.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        return check("memlock", CheckStatus::Warning, "can't read RLIMIT_MEMLOCK");
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return check("memlock", CheckStatus::Ok, "RLIMIT_MEMLOCK is unlimited");
    }
    check(
        "memlock",
        CheckStatus::Ok,
        format!(
            "RLIMIT_MEMLOCK is {}; this kernel charges BPF memory to it, and each run raises it by what it needs",
            crate::runtime::format_bytes(limit.rlim_cur as u64)
        ),
    )
}

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_RINGBUF: u32 = 27;

fn bpf() -> DoctorCheck {
    if let Err(err) = create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 1) {
        let hint = if err.kind() == io::ErrorKind::PermissionDenied {
            " (needs root, or CAP_BPF)"
        } else {
            ""
        };
        return check(
            "bpf",
            CheckStatus::Problem,
            format!("creating a BPF map failed: {err}{hint}"),
        );
    }
    // SAFETY: sysconf takes no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u32;
    if let Err(err) = create_map(BPF_MAP_TYPE_RINGBUF, 0, 0, page) {
        return check(
            "bpf",
            CheckStatus::Problem,
            format!("creating a ring buffer failed: {err}; printf and exit() need one"),
        );
    }
    check(
        "bpf",
        CheckStatus::Ok,
        "created and closed a test map and ring buffer",
    )
}

fn syscall_entry() -> DoctorCheck {
    let name = "syscall-entry";
    match crate::runtime::syscall_entry::test() {
        Ok(None) => check(name, CheckStatus::Ok, "only one CPU to test"),
        Ok(Some(cpus)) if cpus.complete() => check(
            name,
            CheckStatus::Ok,
            format!(
                "a test probe on syscall entry tracepoints ran on all {} CPUs",
                cpus.tested.len()
            ),
        ),
        Ok(Some(cpus)) => check(name, CheckStatus::Warning, cpus.describe()),
        Err(err) => check(
            name,
            CheckStatus::Warning,
            format!("couldn't test whether syscall entry tracepoints run on every CPU: {err:#}"),
        ),
    }
}

// Creates a map with bpf(2) and closes it at once.
fn create_map(map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> io::Result<()> {
    // The start of `union bpf_attr` for BPF_MAP_CREATE. The rest must be zero.
    let mut attr = [0u32; 32];
    attr[..4].copy_from_slice(&[map_type, key_size, value_size, max_entries]);
    // SAFETY: the pointer and size describe `attr`, which outlives the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            attr.as_ptr(),
            size_of_val(&attr),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the fd was just returned to us and is closed once.
    unsafe { libc::close(fd as libc::c_int) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_kernels() {
        assert_eq!(kernel("5.4.0", Some((5, 4))).status, CheckStatus::Problem);
        assert_eq!(kernel("5.8.0", Some((5, 8))).status, CheckStatus::Warning);
        assert_eq!(kernel("6.12.48", Some((6, 12))).status, CheckStatus::Ok);
    }

    #[test]
    fn knows_where_trampolines_work() {
        assert_eq!(trampolines("x86_64", Some((5, 10))).status, CheckStatus::Ok);
        assert_eq!(
            trampolines("aarch64", Some((5, 10))).status,
            CheckStatus::Warning
        );
        assert_eq!(trampolines("aarch64", Some((6, 1))).status, CheckStatus::Ok);
    }

    #[test]
    fn runs_every_check() {
        let names: Vec<_> = diagnose().into_iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "kernel",
                "architecture",
                "privileges",
                "tracefs",
                "btf",
                "fentry",
                "lockdown",
                "memlock",
                "bpf",
                "syscall-entry"
            ]
        );
    }
}
