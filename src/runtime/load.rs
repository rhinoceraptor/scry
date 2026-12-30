//! Loads the programs of a compiled script and attaches them to their probes.

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};

use anyhow::{Context, Result, bail};
use aya::Ebpf;
use aya::programs::perf_event::{PerfEventConfig, PerfEventScope, SamplePolicy, SoftwareEvent};
use aya::programs::uprobe::{UProbeAttachLocation, UProbeScope};
use aya::programs::{Program as AyaProgram, ProgramError};

use super::trampoline::{self, AttachType};
use super::verifier::VerifierRejected;
use super::{programs, refcount, write_u64};
use crate::codegen::Program;
use crate::codegen::lower::Compiled;
use crate::elf::build_object;
use crate::types::events::EventKind;
use crate::types::target::{KERNEL, LocalTarget, Target};
use crate::types::{AttachPoint, FunctionProbe, ProfileRate};

/// Loaded programs. They stay attached until this is dropped or the process
/// exits.
pub struct Loaded {
    pub ebpf: Ebpf,
    /// Descriptors for what we attached without aya. For a USDT probe with a
    /// semaphore, closing the descriptor removes the uprobe and lowers the
    /// semaphore. The others are the links of trampolines on module functions
    /// and BPF programs.
    pub links: Vec<OwnedFd>,
    /// The iterators, in script order. Reading one to its end runs its program
    /// for each object.
    pub iterators: Vec<File>,
}

/// Loads every program in `compiled` and attaches it to its probes.
///
/// If the verifier rejects a program, the error is a [`VerifierRejected`].
pub fn load(compiled: &Compiled, start_ns: u64) -> Result<Loaded> {
    // Refuse anything that codegen should never emit, such as a helper that
    // isn't on the allowlist, before the kernel sees it.
    crate::codegen::validate::object(&compiled.object)?;
    let elf = build_object(&compiled.object).context("building the ELF object failed")?;
    let mut ebpf = Ebpf::load(&elf).context("loading the ELF object failed")?;
    // Write this before attaching anything, so that `elapsed` always finds it
    // set.
    if let Some(start) = compiled.start {
        write_u64(&mut ebpf, compiled, start, start_ns)
            .context("setting the run's start time failed")?;
    }
    let mut kernel_btf = None;
    let mut links = Vec::new();
    let mut iterators = Vec::new();
    for program in &compiled.object.programs {
        if let Some(target) = outside_kernel(program)? {
            links.push(attach_outside_kernel(compiled, &ebpf, program, target)?);
            continue;
        }
        let loaded = ebpf
            .program_mut(&program.name)
            .with_context(|| format!("program {:?} is missing from the object", program.name))?;
        load_program(program, loaded, &mut kernel_btf)?;
        for probe in &program.attach {
            match attach(program, loaded, probe)? {
                Attached::ByAya => {}
                Attached::Link(link) => links.push(link),
                Attached::Iterator(iterator) => iterators.push(iterator),
            }
        }
    }
    Ok(Loaded {
        ebpf,
        links,
        iterators,
    })
}

// What a program is loaded for, if that isn't described by the kernel's own
// BTF: a function or tracepoint in a module, or a function in another BPF
// program. aya can't load these.
struct OutsideKernel {
    attach_type: AttachType,
    // The module's BTF, or the BPF program.
    target: OwnedFd,
    // The type ID in the BTF of the module or program.
    btf_id: u32,
}

// Returns what `program` traces if it is outside the kernel itself, or `None`
// if aya can load the program.
fn outside_kernel(program: &Program) -> Result<Option<OutsideKernel>> {
    let (attach_type, module, name) = match program.attach.as_slice() {
        [
            AttachPoint::Function {
                function,
                probe,
                module: Some(module),
                ..
            },
        ] => {
            let attach_type = match probe {
                FunctionProbe::Fentry => AttachType::Fentry,
                FunctionProbe::Fexit => AttachType::Fexit,
                FunctionProbe::Kprobe | FunctionProbe::Kretprobe => return Ok(None),
            };
            (attach_type, module, function)
        }
        [
            AttachPoint::RawTracepoint {
                name,
                module: Some(module),
                ..
            },
        ] => (AttachType::RawTracepoint, module, name),
        [
            AttachPoint::BpfProgram {
                program: id,
                type_id,
                ret,
                ..
            },
        ] => {
            let target = programs::open(*id)
                .with_context(|| format!("BPF program {id} can't be opened; it may be gone"))?;
            return Ok(Some(OutsideKernel {
                attach_type: if *ret {
                    AttachType::Fexit
                } else {
                    AttachType::Fentry
                },
                target,
                btf_id: *type_id,
            }));
        }
        _ => return Ok(None),
    };
    let btf = LocalTarget.module_btf(module).map_err(anyhow::Error::msg)?;
    let btf_id = match attach_type {
        AttachType::RawTracepoint => btf.raw_tracepoint_id(name),
        AttachType::Fentry | AttachType::Fexit => btf.function_id(name),
    }
    .with_context(|| format!("module `{module}`'s BTF doesn't describe `{name}`"))?;
    Ok(Some(OutsideKernel {
        attach_type,
        target: trampoline::module_btf(module)?,
        btf_id,
    }))
}

// Loads `program` and attaches it to `on`, without aya. Returns the link that
// keeps it attached.
fn attach_outside_kernel(
    compiled: &Compiled,
    ebpf: &Ebpf,
    program: &Program,
    on: OutsideKernel,
) -> Result<OwnedFd> {
    let map_fd = |index: usize| {
        let name = &compiled.object.maps[index].name;
        trampoline::map_fd(
            ebpf.map(name)
                .with_context(|| format!("map {name:?} is missing from the object"))?,
        )
    };
    let attached = trampoline::attach(
        program,
        on.attach_type,
        on.target.as_fd(),
        on.btf_id,
        &map_fd,
    )
    .with_context(|| format!("attaching to {} failed", program.attach[0].name()))?;
    attached.map_err(|refused| {
        VerifierRejected::new(program, refused.error.to_string(), refused.log).into()
    })
}

// Returns the name of the one function, tracepoint or iterator that a program
// is loaded for, if the kernel's BTF is needed to load it.
fn loaded_for(program: &Program) -> Option<&str> {
    match program.attach.as_slice() {
        [
            AttachPoint::Function {
                function, probe, ..
            },
        ] if probe.one_function_per_program() => Some(function),
        [AttachPoint::RawTracepoint { name, .. }] => Some(name),
        [AttachPoint::Iter { iterator, .. }] => Some(iterator.name()),
        _ => None,
    }
}

// Has the kernel load `program`, which is `loaded` in aya. The kernel's BTF is
// read into `kernel_btf` by the first program that needs it.
fn load_program(
    program: &Program,
    loaded: &mut AyaProgram,
    kernel_btf: &mut Option<aya::Btf>,
) -> Result<()> {
    let result = if let Some(name) = loaded_for(program) {
        if kernel_btf.is_none() {
            *kernel_btf = Some(aya::Btf::from_sys_fs().context("reading the kernel's BTF failed")?);
        }
        let btf = kernel_btf.as_ref().expect("read above");
        match loaded {
            AyaProgram::FEntry(p) => p.load(name, btf),
            AyaProgram::FExit(p) => p.load(name, btf),
            AyaProgram::BtfTracePoint(p) => p.load(name, btf),
            AyaProgram::Iter(p) => p.load(name, btf),
            other => return Err(unexpected_type(program, other)),
        }
    } else {
        match loaded {
            AyaProgram::TracePoint(p) => p.load(),
            AyaProgram::KProbe(p) => p.load(),
            AyaProgram::UProbe(p) => p.load(),
            AyaProgram::PerfEvent(p) => p.load(),
            other => return Err(unexpected_type(program, other)),
        }
    };
    match result {
        Ok(()) => Ok(()),
        Err(ProgramError::LoadError {
            io_error,
            verifier_log,
        }) => Err(
            VerifierRejected::new(program, io_error.to_string(), verifier_log.to_string()).into(),
        ),
        // ENOTSUPP (524): this kernel or architecture has no trampolines.
        Err(ProgramError::SyscallError(err))
            if loaded_for(program).is_some() && err.io_error.raw_os_error() == Some(524) =>
        {
            bail!(
                "this kernel can't attach fentry and fexit probes to {} (arm64 needs Linux 6.0 or later); use kprobe and kretprobe instead",
                program.attach[0].name()
            );
        }
        Err(err) => Err(err).with_context(|| format!("loading program {:?} failed", program.name)),
    }
}

fn unexpected_type(program: &Program, loaded: &AyaProgram) -> anyhow::Error {
    anyhow::anyhow!(
        "program {:?} has an unexpected type {:?}",
        program.name,
        loaded.prog_type()
    )
}

// What keeps a program attached to a probe.
enum Attached {
    // aya's own handle to the program.
    ByAya,
    // A descriptor that we have to keep open.
    Link(OwnedFd),
    // An iterator, which only runs when it is read.
    Iterator(File),
}

// Attaches `program`, which is `loaded` in aya, to one of its probes.
fn attach(program: &Program, loaded: &mut AyaProgram, probe: &AttachPoint) -> Result<Attached> {
    let failed = || format!("attaching to {} failed", probe.name());
    match (loaded, probe) {
        (
            AyaProgram::UProbe(p),
            AttachPoint::Usdt {
                binary,
                offset,
                semaphore: Some(semaphore),
                ..
            },
        ) => {
            let fd = p.fd().with_context(failed)?;
            let link = refcount::attach(fd.as_fd(), binary, *offset, *semaphore)
                .map_err(|err| match err.raw_os_error() {
                    // The kernel also returns this if the probe is
                    // already attached with a different semaphore.
                    Some(libc::EINVAL) => {
                        anyhow::anyhow!("the kernel refused to raise the probe's semaphore: {err}")
                    }
                    _ => err.into(),
                })
                .with_context(failed)?;
            return Ok(Attached::Link(link));
        }
        (AyaProgram::Iter(p), AttachPoint::Iter { .. }) => {
            let link = p.attach().with_context(failed)?;
            let link = p.take_link(link).with_context(failed)?;
            return Ok(Attached::Iterator(link.into_file().with_context(failed)?));
        }
        (AyaProgram::TracePoint(p), AttachPoint::Tracepoint { category, name, .. }) => {
            p.attach(category, name).with_context(failed)?;
        }
        (
            AyaProgram::KProbe(p),
            AttachPoint::Function {
                function,
                into,
                named_module,
                ..
            },
        ) => {
            let attached = attach_kprobe(p, function, *into, named_module.as_deref());
            match attached {
                // The kernel decodes the function to check the offset.
                Err(err) if *into != 0 && os_error(&err) == Some(libc::EILSEQ) => {
                    bail!("{}: no instruction starts there", failed())
                }
                attached => attached.with_context(failed)?,
            }
        }
        (
            AyaProgram::UProbe(p),
            AttachPoint::User { binary, offset, .. } | AttachPoint::Usdt { binary, offset, .. },
        ) => {
            // Use the offset found by the checker, so that we attach
            // to exactly what `check` showed.
            let at = UProbeAttachLocation::AbsoluteOffset(*offset);
            p.attach([at], binary, UProbeScope::AllProcesses)
                .with_context(failed)?;
        }
        (AyaProgram::PerfEvent(p), AttachPoint::Profile { rate, .. }) => {
            let policy = match *rate {
                ProfileRate::Hz(hz) => SamplePolicy::Frequency(hz),
                ProfileRate::Period(nanos) => SamplePolicy::Period(nanos),
            };
            let clock = PerfEventConfig::Software(SoftwareEvent::CpuClock);
            attach_on_every_cpu(p, clock, policy, probe)?;
        }
        (
            AyaProgram::PerfEvent(p),
            AttachPoint::Event {
                kind,
                event,
                period,
                ..
            },
        ) => {
            let config = PerfEventConfig::Pmu {
                pmu_type: kind.perf_type(),
                config: event.id,
            };
            attach_on_every_cpu(p, config, SamplePolicy::Period(*period), probe)?;
        }
        (AyaProgram::FEntry(p), AttachPoint::Function { .. }) => {
            p.attach().with_context(failed)?;
        }
        (AyaProgram::FExit(p), AttachPoint::Function { .. }) => {
            p.attach().with_context(failed)?;
        }
        (AyaProgram::BtfTracePoint(p), AttachPoint::RawTracepoint { .. }) => {
            p.attach().with_context(failed)?;
        }
        _ => bail!(
            "program {:?} can't attach to {}",
            program.name,
            probe.name()
        ),
    }
    Ok(Attached::ByAya)
}

// Attaches a kprobe or kretprobe `into` bytes into `function`. `named_module`
// is the module given in the script, if any.
fn attach_kprobe(
    program: &mut aya::programs::KProbe,
    function: &str,
    into: u64,
    named_module: Option<&str>,
) -> Result<(), ProgramError> {
    let Some(module) = named_module.filter(|module| *module != KERNEL) else {
        return program.attach(function, into).map(|_| ());
    };
    // The kernel accepts `MODULE:FUNCTION`, except that some versions since
    // 6.6 look for a function with that whole string as its name. For those,
    // use the plain name. They refuse a plain name that several functions
    // share, so this can't attach to the wrong one.
    let attached = match program.attach(format!("{module}:{function}"), into) {
        Err(err) if os_error(&err) == Some(libc::ENOENT) => program.attach(function, into),
        result => result,
    };
    attached.map(|_| ())
}

// Opens a perf event for every process on each online CPU, and attaches
// `program` to it.
fn attach_on_every_cpu(
    program: &mut aya::programs::PerfEvent,
    config: PerfEventConfig,
    policy: SamplePolicy,
    attach: &AttachPoint,
) -> Result<()> {
    let cpus = aya::util::online_cpus()
        .map_err(|(path, err)| anyhow::anyhow!("can't read {path}: {err}"))?;
    for cpu in cpus {
        let scope = PerfEventScope::AllProcessesOneCpu { cpu };
        let Err(err) = program.attach(config, scope, policy, false) else {
            continue;
        };
        let failed = format!("attaching to {} on CPU {cpu} failed", attach.name());
        // The kernel returns these for an event that nothing on this machine
        // can count.
        let missing = [libc::ENOENT, libc::ENODEV, libc::EOPNOTSUPP];
        if let AttachPoint::Event { kind, event, .. } = attach
            && os_error(&err).is_some_and(|errno| missing.contains(&errno))
        {
            let why = match kind {
                EventKind::Hardware => {
                    "this machine can't count it; most virtual machines have no hardware counters"
                }
                EventKind::Software => "this kernel doesn't count it",
            };
            bail!("{failed}: no `{}` event ({err}): {why}", event.name);
        }
        return Err(err).context(failed);
    }
    Ok(())
}

// Returns the errno of an error, if it came from a system call.
fn os_error(err: &(dyn std::error::Error + 'static)) -> Option<i32> {
    std::iter::successors(Some(err), |err| err.source())
        .find_map(|err| err.downcast_ref::<std::io::Error>())?
        .raw_os_error()
}
