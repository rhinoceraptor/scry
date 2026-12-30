//! Raises `RLIMIT_MEMLOCK` to make room for a run's maps and programs, on
//! kernels that charge BPF memory to it.
//!
//! Kernels before 5.11 count every BPF map and program as locked memory of the
//! user, and check it against the `RLIMIT_MEMLOCK` of the process that loads
//! them. Distributions often set that limit to 64 KiB or 8 MiB, which is too
//! little for a run with keyed maps.
//!
//! When loading fails with EPERM because of this, aya 0.16 raises the limit to
//! unlimited and tries again. Loading would therefore work without this
//! module, but raising the limit first by the amount that this run needs
//! usually keeps it bounded. We can't read how much memory the user has
//! already locked, so this may not be enough, in which case aya's fallback
//! still applies. The maps themselves are limited by `--max-map-memory` either
//! way.

use std::io;

/// Room for programs and the kernel's own overhead, in addition to the maps.
const MARGIN: u64 = 16 << 20;

/// Raises `RLIMIT_MEMLOCK` by `map_memory` and a margin, if this kernel
/// charges BPF memory to it and the limit isn't already unlimited.
pub fn make_room(map_memory: u64) {
    if !charges_memlock() {
        return;
    }
    let Ok(original) = get() else {
        return;
    };
    if original.rlim_cur != libc::RLIM_INFINITY {
        raise(original, map_memory.saturating_add(MARGIN));
    }
}

/// Whether this kernel charges BPF memory to `RLIMIT_MEMLOCK`. Kernels do so
/// before 5.11, which replaced this with memory cgroup accounting.
fn charges_memlock() -> bool {
    let release = crate::approval::this_target().kernel;
    crate::remote::preflight::kernel_version(&release).is_some_and(|v| v < (5, 11))
}

fn get() -> io::Result<libc::rlimit> {
    // SAFETY: getrlimit fills in the struct.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit)
}

fn set(limit: libc::rlimit) -> bool {
    // SAFETY: setrlimit only reads the struct.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) == 0 }
}

// Raises the soft limit to `extra` above the original. If needed, this also
// raises the hard limit, which takes CAP_SYS_RESOURCE. Without that
// capability, the soft limit is raised as far as the hard limit allows. If
// this fails, the limit is unchanged and aya's fallback applies.
fn raise(original: libc::rlimit, extra: u64) {
    let wanted = original.rlim_cur.saturating_add(extra);
    let hard = if original.rlim_max == libc::RLIM_INFINITY {
        libc::RLIM_INFINITY
    } else {
        original.rlim_max.max(wanted)
    };
    if !set(libc::rlimit {
        rlim_cur: wanted,
        rlim_max: hard,
    }) {
        set(libc::rlimit {
            rlim_cur: wanted.min(original.rlim_max),
            rlim_max: original.rlim_max,
        });
    }
}
