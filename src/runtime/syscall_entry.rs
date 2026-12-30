//! Checks whether this kernel runs programs on syscall entry tracepoints on
//! every CPU.
//!
//! Some stable kernels have a backport of "tracing: perf: Fix stale head for
//! perf syscall tracing": Ubuntu's 7.0 since 7.0.0-38, and 7.1.6 and later. It
//! affects the `sys_enter_*` tracepoints of system calls that take user
//! pointers. On every CPU except the one on which the tracepoint's perf event
//! was opened, the kernel returns early without running BPF programs.
//!
//! Events on the other CPUs are then lost without any indication. To detect
//! this, we attach a probe to `syscalls:sys_enter_openat` that records the
//! CPUs it runs on, while one of our threads calls `openat` on each CPU that
//! it may use.

use std::sync::mpsc;

use anyhow::{Context, Result, anyhow};

use super::{load, maps, take_map};
use crate::protocol::Value;
use crate::syntax::parser::parse;
use crate::syntax::span::Source;
use crate::types::target::LocalTarget;

/// The stable code of the warning about lost syscall entry events.
pub const WARNING_CODE: &str = "syscall-entry-cpus";

/// The result of the test: the CPUs that this process may run on, and the ones
/// where the probe ran.
pub struct EntryCpus {
    pub tested: Vec<usize>,
    pub fired: Vec<usize>,
}

impl EntryCpus {
    /// Whether the probe ran on every CPU that was tested.
    pub fn complete(&self) -> bool {
        self.tested.iter().all(|cpu| self.fired.contains(cpu))
    }

    /// Returns the warning, for `doctor` or for a script that attaches to
    /// syscall entry tracepoints.
    pub fn describe(&self) -> String {
        format!(
            "this kernel ran a test probe on syscall entry tracepoints on CPU {} only, of CPUs {}: \
             `syscalls:sys_enter_*` probes of system calls that take user pointers (openat, read, execve, ...) \
             miss events on the other CPUs. It is a kernel bug in some 7.0 and 7.1 stable kernels. \
             `raw_syscalls:sys_enter`, kprobes and `sys_exit_*` tracepoints aren't affected",
            list(&self.fired),
            list(&self.tested)
        )
    }
}

fn list(cpus: &[usize]) -> String {
    if cpus.is_empty() {
        return "none".to_string();
    }
    cpus.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Runs the test. Returns `None` if this process may only run on one CPU,
/// because there is nothing to compare then.
pub fn test() -> Result<Option<EntryCpus>> {
    let cpus = allowed_cpus()?;
    if cpus.len() < 2 {
        return Ok(None);
    }
    // A separate thread makes the calls and is pinned to each CPU in turn, so
    // that the CPU affinity of this thread doesn't change.
    let (tid_tx, tid_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<bool>();
    let worker = {
        let cpus = cpus.clone();
        std::thread::Builder::new()
            .name("scry-cpus".to_string())
            .spawn(move || -> Result<()> {
                // SAFETY: gettid takes no arguments.
                let _ = tid_tx.send(unsafe { libc::gettid() });
                if !go_rx.recv().unwrap_or(false) {
                    return Ok(());
                }
                for &cpu in &cpus {
                    pin_to(cpu)?;
                    open_missing();
                }
                Ok(())
            })
            .context("starting a thread failed")?
    };
    let tid = tid_rx
        .recv()
        .map_err(|_| anyhow!("the test thread stopped"))?;
    let loaded = compile_probe(tid).and_then(|compiled| {
        let loaded = load(&compiled, 0)?;
        Ok((compiled, loaded))
    });
    let _ = go_tx.send(loaded.is_ok());
    let ran = worker
        .join()
        .map_err(|_| anyhow!("the test thread panicked"))?;
    let (compiled, loaded) = loaded?;
    ran?;
    let mut ebpf = loaded.ebpf;
    let info = &compiled.maps[0];
    let map = take_map(&mut ebpf, &compiled, info.map.0)?;
    let mut fired = Vec::new();
    for &cpu in &cpus {
        let key = maps::encode_key(info, &[Value::Uint(cpu as u64)]);
        let entry = maps::lookup(info, &map, &key, &super::shown::Shown::default())?;
        if !matches!(entry, maps::Entry::Missing) {
            fired.push(cpu);
        }
    }
    Ok(Some(EntryCpus {
        tested: cpus,
        fired,
    }))
}

// Compiles the probe, which records the CPUs on which our thread calls
// `openat`.
fn compile_probe(tid: i32) -> Result<crate::codegen::lower::Compiled> {
    let text = format!("tracepoint:syscalls:sys_enter_openat /tid == {tid}/ {{ @[cpu] = 1; }}");
    let source = Source::new("-e", &text).map_err(|_| anyhow!("the test probe is too long"))?;
    parse(&source)
        .and_then(|script| crate::types::check(&source, &script, &LocalTarget))
        .and_then(|checked| {
            crate::codegen::lower::compile(
                &checked.script,
                &crate::codegen::lower::Options::new(4096),
            )
        })
        .map_err(|d| anyhow!("{}", d.message))
}

// Returns the CPUs that this thread may run on.
fn allowed_cpus() -> Result<Vec<usize>> {
    // SAFETY: a zeroed cpu_set_t is an empty set, and sched_getaffinity
    // writes at most its size.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    if unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) } != 0 {
        return Err(std::io::Error::last_os_error()).context("reading this thread's CPUs failed");
    }
    Ok((0..libc::CPU_SETSIZE as usize)
        // SAFETY: the index is within the set.
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect())
}

// Moves this thread to `cpu`. The kernel has moved it by the time this
// returns.
fn pin_to(cpu: usize) -> Result<()> {
    // SAFETY: as above; CPU_SET stays within the set for cpu < CPU_SETSIZE.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut set) };
    if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("moving the test thread to CPU {cpu} failed"));
    }
    Ok(())
}

// Calls openat on a path that doesn't exist. This makes the system call
// directly, because open() in a libc may use another one.
fn open_missing() {
    let path = c"/scry-syscall-entry-test/missing";
    // SAFETY: the path is a valid C string.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        // SAFETY: we just opened it.
        unsafe { libc::close(fd as i32) };
    }
}
