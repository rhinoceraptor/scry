//! Loads generated programs into the kernel, attaches them and reads their
//! results back.

use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use aya::Ebpf;
use aya::maps::PerCpuArray;
use aya::programs::TracePoint;

use crate::codegen::count_object;
use crate::codegen::lower::Compiled;
use crate::elf::build_object;
use crate::types::AttachPoint;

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

/// Loads every program in `compiled` and attaches it to its probes. The
/// programs stay attached until the returned [`Ebpf`] is dropped or the
/// process exits.
///
/// If the verifier rejects a program, the error includes its full log.
pub fn load(compiled: &Compiled) -> Result<Ebpf> {
    let elf = build_object(&compiled.object).context("building the ELF object failed")?;
    let mut ebpf = Ebpf::load(&elf).context("loading the ELF object failed")?;
    for program in &compiled.object.programs {
        let tracepoint: &mut TracePoint = ebpf
            .program_mut(&program.name)
            .with_context(|| format!("program {:?} is missing from the object", program.name))?
            .try_into()?;
        tracepoint
            .load()
            .with_context(|| format!("the kernel rejected program {:?}", program.name))?;
        for attach in &program.attach {
            let AttachPoint::Tracepoint { category, name, .. } = attach;
            tracepoint
                .attach(category, name)
                .with_context(|| format!("attaching to tracepoint {category}:{name} failed"))?;
        }
    }
    Ok(ebpf)
}

#[cfg(test)]
mod tests {
    use aya::maps::PerCpuHashMap;
    use aya::util::nr_cpus;

    use super::*;
    use crate::codegen::lower::{DEFAULT_MAP_ENTRIES, compile};
    use crate::syntax::parser::parse;
    use crate::syntax::span::Source;
    use crate::types::check;
    use crate::types::target::LocalTarget;

    fn compile_script(text: &str) -> Compiled {
        let source = Source::new("-e", text).unwrap();
        let result = parse(&source)
            .and_then(|script| check(&source, &script, &LocalTarget))
            .and_then(|checked| compile(&checked.script, DEFAULT_MAP_ENTRIES));
        result.unwrap_or_else(|d| panic!("{}", d.render(&source)))
    }

    // Runs `compiled` for a moment while making syscalls of our own.
    fn run_briefly(compiled: &Compiled) -> Ebpf {
        let ebpf = load(compiled).unwrap_or_else(|err| panic!("{err:#}"));
        for _ in 0..1000 {
            let _ = std::fs::metadata("/");
        }
        thread::sleep(Duration::from_millis(200));
        ebpf
    }

    fn hash_total<const N: usize>(ebpf: &Ebpf, map: &str) -> (usize, u64) {
        let map: PerCpuHashMap<_, [u8; N], u64> = ebpf.map(map).unwrap().try_into().unwrap();
        let entries: Vec<_> = map.iter().map(Result::unwrap).collect();
        let total = entries.iter().flat_map(|(_, values)| values.iter()).sum();
        (entries.len(), total)
    }

    fn array_total(ebpf: &Ebpf, map: &str, index: u32) -> u64 {
        let map: PerCpuArray<_, u64> = ebpf.map(map).unwrap().try_into().unwrap();
        map.get(&index, 0).unwrap().iter().sum()
    }

    fn assert_no_errors(ebpf: &Ebpf, compiled: &Compiled) {
        for index in 0..compiled.maps.len() {
            assert_eq!(array_total(ebpf, "errors", index as u32), 0, "map {index}");
        }
    }

    // Needs root. Run it in a VM with `just vm-test`.
    #[test]
    #[ignore]
    fn counts_syscalls_by_comm() {
        let compiled =
            compile_script("tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }");
        let ebpf = run_briefly(&compiled);
        let own_comm = std::fs::read_to_string("/proc/thread-self/comm").unwrap();
        let mut expected = [0; 16];
        expected[..own_comm.trim_end().len()].copy_from_slice(own_comm.trim_end().as_bytes());

        let map: PerCpuHashMap<_, [u8; 16], u64> = ebpf.map("m0").unwrap().try_into().unwrap();
        let mut ours = 0;
        for entry in map.iter() {
            let (comm, values) = entry.unwrap();
            assert_eq!(values.len(), nr_cpus().unwrap().get() as usize);
            if comm == expected {
                ours += values.iter().sum::<u64>();
            }
        }
        assert!(ours >= 1000, "counted {ours} of our own syscalls");
        assert_no_errors(&ebpf, &compiled);
    }

    // Needs root. Every operator, builtin and key shape, and two blocks
    // sharing a map, so the verifier sees all the code we can generate.
    #[test]
    #[ignore]
    fn every_construct_passes_the_verifier() {
        let compiled = compile_script(
            "tracepoint:raw_syscalls:sys_enter
             /(pid + 1) * 2 - 3 / 1 % 7 > 0 && !(tid == 0) || ~pid << 1 >> 1 & 3 | 4 ^ 5 != -1/
             {
                 @by_comm[comm] = count();
                 @by_all[pid, comm, tid] = count();
                 @total = count();
                 @odd[pid / 0, pid % 0, 0x123456789abc, tid <= pid, tid >= 1, -tid < 1] = count();
             }
             tracepoint:sched:sched_switch { @by_comm[comm] = count(); }",
        );
        let ebpf = run_briefly(&compiled);
        assert!(hash_total::<16>(&ebpf, "m0").1 > 0);
        assert!(hash_total::<32>(&ebpf, "m1").1 > 0);
        assert!(array_total(&ebpf, "m2", 0) > 0);
        assert!(hash_total::<48>(&ebpf, "m3").1 > 0);
        assert_no_errors(&ebpf, &compiled);
    }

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
