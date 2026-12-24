//! Room under `RLIMIT_MEMLOCK` for a run's maps and programs, on kernels
//! that charge BPF memory to it.
//!
//! Before 5.11 the kernel charges every BPF map and program to the user's
//! locked memory, checked against the loading process's `RLIMIT_MEMLOCK`.
//! Distributions often set that to 64 KiB or 8 MiB, too little for a run
//! with keyed maps. aya 0.16 handles an EPERM there by raising the limit to
//! unlimited and retrying, so loading works either way; raising it first by
//! what this run needs keeps it bounded in the usual case. The user's
//! existing locked memory can't be read, so if this isn't enough, aya's
//! fallback still applies. The maps themselves stay bounded by
//! `--max-map-memory`.

use std::io;

/// Room for programs and the kernel's own overhead, on top of the maps.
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

/// Whether this kernel charges BPF memory to `RLIMIT_MEMLOCK`: before 5.11,
/// when memory cgroup accounting replaced it.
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

// Raises the soft limit to `extra` above the original, and the hard limit
// with it if needed, which takes CAP_SYS_RESOURCE. Without that, the soft
// limit goes as high as the hard limit allows. A failure leaves the limit
// as it was, for aya's fallback.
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
