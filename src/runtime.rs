//! Loads generated programs into the kernel, attaches them and reads their
//! results back. For now this is only the Milestone 0 count program.

use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::Ebpf;
use aya::maps::PerCpuArray;
use aya::programs::TracePoint;

use crate::codegen::count_object;
use crate::elf::build_object;

/// The longest a single run may last. Every run is bounded, so this is a hard
/// cap rather than a default.
pub const MAX_DURATION: Duration = Duration::from_secs(60);

/// Counts how many times the tracepoint `category:name` fires during
/// `duration`, using the program from [`count_object`].
///
/// The program detaches when this returns or the process exits, because the
/// tracepoint link is tied to a file descriptor. Needs root, or `CAP_BPF` and
/// `CAP_PERFMON`.
pub fn count_tracepoint(category: &str, name: &str, duration: Duration) -> Result<u64> {
    anyhow::ensure!(
        duration <= MAX_DURATION,
        "duration {duration:?} is over the limit of {MAX_DURATION:?}",
    );

    let object = count_object();
    let program = &object.programs[0];
    let elf = build_object(&object).context("building the ELF object failed")?;
    let mut ebpf = Ebpf::load(&elf).context("loading the ELF object failed")?;

    let tracepoint: &mut TracePoint = ebpf
        .program_mut(&program.name)
        .with_context(|| format!("program {:?} is missing from the object", program.name))?
        .try_into()?;
    tracepoint
        .load()
        .with_context(|| format!("the kernel rejected program {:?}", program.name))?;
    tracepoint
        .attach(category, name)
        .with_context(|| format!("attaching to tracepoint {category}:{name} failed"))?;

    thread::sleep(duration);

    let counts: PerCpuArray<_, u64> = ebpf
        .map("counts")
        .context("map \"counts\" is missing from the object")?
        .try_into()?;
    let per_cpu = counts.get(&0, 0).context("reading map \"counts\" failed")?;
    Ok(per_cpu.iter().sum())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_durations_over_the_limit() {
        let err = count_tracepoint("raw_syscalls", "sys_enter", MAX_DURATION * 2).unwrap_err();
        assert!(err.to_string().contains("over the limit"), "{err}");
    }

    // Needs root (or CAP_BPF and CAP_PERFMON). Run it in a VM with:
    // cargo test -- --ignored counts_syscalls_in_the_kernel
    #[test]
    #[ignore]
    fn counts_syscalls_in_the_kernel() {
        let count = count_tracepoint("raw_syscalls", "sys_enter", Duration::from_secs(1)).unwrap();
        assert!(count > 0, "no syscalls were counted");
    }
}
