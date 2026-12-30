//! Loads a compiled script, attaches it, waits, and reads the results back.
//!
//! The runtime never prints. It reports what happened as
//! [`protocol::Message`]s, so the same code works for a local terminal and for
//! a remote agent.

pub mod command;
mod maps;
mod memlock;
pub mod programs;
mod raw;
mod refcount;
mod shown;
pub mod signals;
pub(crate) mod stacks;
pub mod syscall_entry;
mod trampoline;
use crate::codegen::lower::PairCounter;
use crate::protocol::PairStats;

use crate::types::events::EventKind;
use crate::types::{Builtin, FunctionProbe, TypedExprKind};
use std::fmt;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};
use trampoline::AttachType;

use anyhow::{Context, Result, bail, ensure};
use aya::Ebpf;
use aya::maps::{Map, MapData, RingBuf};
use aya::programs::perf_event::{PerfEventConfig, PerfEventScope, SamplePolicy, SoftwareEvent};
use aya::programs::{Program as AyaProgram, ProgramError};
use aya::util::nr_cpus;

use crate::codegen::Program;
use crate::codegen::lower::{
    CLEAR_ZERO, Compiled, CompiledFormat, RECORD_CLEAR, RECORD_EXIT, RECORD_HEADER_SIZE,
    RECORD_NORMALIZE, RECORD_PRINT, RECORD_PRINT_OPEN, RECORD_PRINTA, RECORD_PRINTF,
};
use crate::elf::build_object;
use crate::protocol::{self, Aggregate, Limits, MapMeta, MapSnapshot, Message, StopReason, Value};
use crate::syntax::span::Span;
use crate::types::{AttachPoint, Keep, Stat, Type, TypedExpr, TypedStmt, evaluate, evaluate_str};
use signals::StopSignals;

/// The most memory that a run's maps may use, in bytes, unless the user raises
/// it.
pub const DEFAULT_MAX_MAP_MEMORY: u64 = 64 << 20;

/// How many `printf` events a run prints before it stops, unless the user
/// gives another limit.
pub const DEFAULT_MAX_EVENTS: u64 = 10_000;
/// Runs with at least this many probes say that they are detaching them.
const DETACH_NOTICE_PROBES: usize = crate::codegen::lower::STOP_FLAG_PROBES;

/// After the programs are told that the run has stopped, we wait this long for
/// any that are already running to finish. They take microseconds.
const STOP_GRACE: Duration = Duration::from_millis(20);

/// The most probes that a script may attach to, unless `--max-probes` raises
/// it.
pub const DEFAULT_MAX_PROBES: u32 = 100;

/// How often the ring buffer is read. The kernel side doesn't wake us for each
/// event, so output can appear this much later than the event.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How often a run with user stacks looks for processes that it hasn't seen
/// and reads their memory maps, so that it can name their frames after they
/// exit.
const PROCESS_SCAN_INTERVAL: Duration = Duration::from_secs(1);

/// How long to wait for a signal when nothing else is due.
const IDLE_WAIT: Duration = Duration::from_secs(3600);

/// Runs `compiled` until it is time to stop, then reports the contents of each
/// map. A run stops when `limits.duration` has passed (if it is set), when the
/// script calls `exit()`, at the event limit, or on a signal (SIGINT, SIGTERM
/// or SIGHUP).
///
/// The probes are detached before the maps are read, so the results are a
/// consistent snapshot. The probes are also detached if this returns early or
/// the process dies, because the kernel ties them to our file descriptors.
pub fn run(compiled: &Compiled, limits: &Limits, emit: &mut dyn FnMut(Message)) -> Result<()> {
    run_command(compiled, limits, None, emit)
}

/// Like [`run`], but for a command started with `-c`. The command starts
/// running after `BEGIN`, and the run stops when it exits.
pub fn run_command(
    compiled: &Compiled,
    limits: &Limits,
    mut command: Option<&mut command::HeldCommand>,
    emit: &mut dyn FnMut(Message),
) -> Result<()> {
    ensure!(
        limits.duration != Some(Duration::ZERO),
        "the time limit can't be zero"
    );
    let cpus = nr_cpus().map_err(|(path, err)| anyhow::anyhow!("can't read {path}: {err}"))?;
    let estimated_map_memory = check_map_memory(compiled, limits, cpus.get())?;

    // Block the stop signals before loading. From here on, we handle a Ctrl-C
    // ourselves, and it can't kill the process halfway through.
    let signals = StopSignals::block().context("blocking signals failed")?;

    // Some kernels lose syscall entry events on all CPUs but one. Test for
    // this before attaching any of the script's probes.
    if attaches_syscall_entry(compiled)
        && let Ok(Some(cpus)) = syscall_entry::test()
        && !cpus.complete()
    {
        emit(Message::Warning {
            code: syscall_entry::WARNING_CODE.to_string(),
            message: cpus.describe(),
        });
    }

    // The time when the run started, as returned by `bpf_ktime_get_ns`, for
    // `elapsed`.
    let start_ns = monotonic_ns();
    memlock::make_room(estimated_map_memory);
    let Loaded {
        mut ebpf,
        uprobes,
        iterators,
    } = load(compiled, start_ns)?;
    let mut maps = Vec::new();
    for map in &compiled.maps {
        maps.push(take_map(&mut ebpf, compiled, map.map.0)?);
    }
    let errors = take_map(&mut ebpf, compiled, compiled.errors.0)?;
    let mut pair_maps = Vec::new();
    for pair in &compiled.pairs {
        pair_maps.push(take_map(&mut ebpf, compiled, pair.map.0)?);
    }
    let stacks = match compiled.stacks {
        Some(map) => Some(stacks::Stacks::new(
            take_map(&mut ebpf, compiled, map.0)?,
            compiled.build_ids,
        )),
        None => None,
    };
    let mut ring = match compiled.ring {
        Some(ring) => Some(RingBuf::try_from(take_map(&mut ebpf, compiled, ring.0)?)?),
        None => None,
    };

    emit(Message::Started {
        version: protocol::VERSION.to_string(),
        probes: compiled
            .object
            .programs
            .iter()
            .flat_map(|p| &p.attach)
            .map(describe_probe)
            .collect(),
        maps: map_metas(compiled),
        formats: compiled.formats.iter().map(|f| f.text.clone()).collect(),
        limits: limits.clone(),
        estimated_map_memory,
        excluded: compiled.excluded.clone(),
        only: compiled.only,
    });
    #[cfg(test)]
    let _attached = tests::Attached::new();

    let mut session = Session {
        compiled,
        limits,
        cpus: cpus.get() as usize,
        maps,
        errors,
        stacks,
        printed: 0,
        malformed: 0,
        cut_loops: 0,
        start_ns,
        pair_maps,
        shown: shown::Shown::new(compiled.time_formats.clone(), compiled.enums.clone()),
        divisors: vec![1; compiled.maps.len()],
        truncated: vec![0; compiled.maps.len()],
    };
    let started = Instant::now();
    let deadline = limits.duration.map(|d| started + d);
    // If nothing is attached and there are no intervals and no time limit,
    // nothing can happen after BEGIN and the iterators.
    let idle = compiled.object.programs.len() == iterators.len()
        && compiled.intervals.is_empty()
        && deadline.is_none();
    // When each `interval` block is next due.
    let mut next_runs: Vec<Instant> = compiled
        .intervals
        .iter()
        .map(|interval| started + interval.period)
        .collect();
    // When to look again for processes with user stacks, to read their memory
    // maps before they exit.
    let mut next_process_scan = started + PROCESS_SCAN_INTERVAL;
    let mut begin = session.run_userspace(&compiled.begin, emit)?;
    if begin.is_none() {
        begin = session.run_iterators(iterators, &mut ring, &signals, deadline, emit)?;
    }
    if begin.is_none()
        && let Some(command) = &mut command
    {
        command.release()?;
    }
    let reason = match begin {
        Some(reason) => reason,
        None if idle && command.is_none() => StopReason::NothingToTrace,
        None => 'run: loop {
            let now = Instant::now();
            let mut wait = IDLE_WAIT;
            if let Some(deadline) = deadline {
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    break StopReason::TimeLimit;
                }
                wait = remaining;
            }
            if ring.is_some() || command.is_some() {
                wait = wait.min(POLL_INTERVAL);
            }
            if session.watches_processes() {
                wait = wait.min(next_process_scan.saturating_duration_since(now));
            }
            if let Some(next) = next_runs.iter().min() {
                wait = wait.min(next.saturating_duration_since(now));
            }
            if let Some(signal) = signals.wait(wait).context("waiting for signals failed")? {
                signals::end_echoed_line(signal);
                break StopReason::Signal {
                    name: signals::name(signal),
                };
            }
            if let Some(ring) = &mut ring
                && let Some(reason) = {
                    // Return in time for the next signal check or the
                    // deadline.
                    let until = Instant::now() + POLL_INTERVAL;
                    let until = deadline.map_or(until, |deadline| deadline.min(until));
                    session.drain(ring, Some(until), emit)?
                }
            {
                break reason;
            }
            if let Some(status) = command.as_mut().and_then(|c| c.exited()) {
                let (code, signal) = command::describe(status);
                break StopReason::CommandExited { code, signal };
            }
            if session.watches_processes() && Instant::now() >= next_process_scan {
                session.remember_processes();
                next_process_scan = Instant::now() + PROCESS_SCAN_INTERVAL;
            }
            // Run the intervals that are due, in script order. If we were busy
            // and missed some runs, skip them rather than running them back to
            // back.
            let now = Instant::now();
            for (interval, next) in compiled.intervals.iter().zip(&mut next_runs) {
                if *next > now {
                    continue;
                }
                while *next <= now {
                    *next += interval.period;
                }
                if let Some(reason) = session.run_userspace(&interval.stmts, emit)? {
                    break 'run reason;
                }
            }
        },
    };
    let elapsed = started.elapsed();

    // Detach and unload the programs. `session` keeps the maps. The kernel
    // detaches tracepoints one at a time and takes about 50ms for each. With
    // many probes, we therefore tell the programs to stop, and only detach
    // them once the results have been printed.
    let probes = compiled
        .object
        .programs
        .iter()
        .map(|p| p.attach.len())
        .sum::<usize>();
    let mut attached = Some((uprobes, ebpf));
    match compiled.stopped {
        Some(stopped) => {
            let (_, ebpf) = attached.as_mut().expect("attached above");
            let name = &compiled.object.maps[stopped.0].name;
            let map = ebpf
                .map_mut(name)
                .with_context(|| format!("map {name:?} is missing from the object"))?;
            aya::maps::Array::<_, u64>::try_from(map)?
                .set(0, &1, 0)
                .context("telling the programs the run stopped failed")?;
            std::thread::sleep(STOP_GRACE);
        }
        None => detach(&mut attached, probes, emit),
    }

    // Print what was sent before the probes were detached, unless the script
    // had already asked to stop.
    if let (
        StopReason::TimeLimit
        | StopReason::Signal { .. }
        | StopReason::CommandExited { .. }
        | StopReason::NothingToTrace,
        Some(ring),
    ) = (&reason, &mut ring)
    {
        session.drain(ring, None, emit)?;
    }

    // `END` runs to its end or to an `exit()`. There is nothing left for that
    // `exit()` to stop.
    session.run_userspace(&compiled.end, emit)?;

    // Print every map that has something in it. This skips maps that `END`
    // cleared or that no probe ever updated.
    for index in 0..compiled.maps.len() {
        let mut snapshot = session.snapshot(index)?;
        // `self->x` variables hold the state of threads rather than results.
        // If one was full, its failed updates are still reported.
        if crate::syntax::ast::is_thread_map(&compiled.maps[index].info.name) {
            snapshot.entries.clear();
        }
        // A map with no key always has its one entry, so a count or sum of
        // zero there means that nothing was recorded. In a map with keys,
        // zeros are results, for example after `zero()`.
        let keyless = compiled.maps[index].info.key.is_empty();
        let empty = snapshot.entries.iter().all(|e| {
            keyless
                && matches!(
                    e.value,
                    Aggregate::Count(0)
                        | Aggregate::Sum(Value::Int(0) | Value::Uint(0))
                        | Aggregate::Value(Value::Int(0) | Value::Uint(0))
                )
        });
        if !empty || snapshot.failed_updates > 0 || snapshot.evicted {
            emit(Message::Map(snapshot));
        }
    }

    for pair in 0..compiled.pairs.len() {
        let stats = session.pair_stats(pair, true)?;
        if stats.open + stats.restarted + stats.unmatched + stats.dropped + stats.too_deep > 0 {
            emit(Message::Pair(stats));
        }
    }

    let errors = compiled.errors_layout();
    let lost_events = session.read_errors(errors.lost_events())? + session.malformed;
    let cut_loops = session.read_errors(errors.cut_loops())? + session.cut_loops;
    detach(&mut attached, probes, emit);
    emit(Message::Finished {
        reason,
        elapsed,
        lost_events,
        dropped_events: 0,
        cut_loops,
    });
    Ok(())
}

// Detaches and unloads the programs, unless that has already been done. If
// there are many probes, this tells the user why there is a wait.
fn detach(
    attached: &mut Option<(Vec<std::os::fd::OwnedFd>, Ebpf)>,
    probes: usize,
    emit: &mut dyn FnMut(Message),
) {
    if let Some((uprobes, ebpf)) = attached.take() {
        if probes >= DETACH_NOTICE_PROBES {
            emit(Message::Detaching {
                probes: probes as u32,
            });
        }
        drop(uprobes);
        drop(ebpf);
    }
}

// The state of a run once its programs are loaded: the maps, and how many
// events were printed and lost.
struct Session<'a> {
    compiled: &'a Compiled,
    limits: &'a Limits,
    cpus: usize,
    maps: Vec<Map>,
    errors: Map,
    // Names the frames of stacks, if any of the script's maps have them.
    stacks: Option<stacks::Stacks>,
    printed: u64,
    // Records that are too short for their format, which would be a bug. They
    // are reported as lost, and the run continues.
    malformed: u64,
    // How many loops in userspace blocks reached their limit on passes.
    cut_loops: u64,
    // The time when the run started, as returned by `bpf_ktime_get_ns`.
    start_ns: u64,
    // The maps of open pair starts, in the order of `Compiled::pairs`.
    pair_maps: Vec<Map>,
    // Shows user names, addresses and times as text.
    shown: shown::Shown,
    // The number that `normalize()` divides each map's values by, or 1.
    divisors: Vec<u64>,
    // How many keys `trunc()` removed from each map. The count of keys stored
    // by probes doesn't include these removals.
    truncated: Vec<i64>,
}

// What to do after a statement in a userspace block.
enum Flow {
    Next,
    // Leave the innermost loop.
    Break,
    // Continue with the next pass of the innermost loop.
    Continue,
    // Leave the block.
    Return,
    Stop(StopReason),
}

// Returns the kernel's three load averages (`avenrun`) in its own fixed-point
// format, with FSHIFT (11) fraction bits. sysinfo returns them with
// SI_LOAD_SHIFT (16) bits, so they are shifted back. Reading them this way
// needs no symbol addresses or access to kernel memory.
fn avenrun() -> Result<[u64; 3]> {
    // SAFETY: sysinfo writes into our suitably sized buffer. Zeroing also
    // initializes reserved bytes beyond the fields written by the kernel.
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    // SAFETY: info is writable for the whole call.
    if unsafe { libc::sysinfo(&mut info) } != 0 {
        return Err(std::io::Error::last_os_error()).context("reading avenrun with sysinfo");
    }
    Ok(info.loads.map(|value| value >> 5))
}

impl Session<'_> {
    // Runs the statements of a `BEGIN`, `END` or `interval` block. If one of
    // them stops the run, returns the reason.
    fn run_userspace(
        &mut self,
        stmts: &[TypedStmt],
        emit: &mut dyn FnMut(Message),
    ) -> Result<Option<StopReason>> {
        // The time, the load averages and `len(@map)` come from outside the
        // block. Read their current values once, before running it.
        let mut filled;
        let mut stmts = stmts;
        let mut uses_time = false;
        let mut uses_loads = false;
        let mut lengths: Vec<(usize, u64)> = Vec::new();
        crate::types::visit_exprs(stmts, None, &mut |e| match e.kind {
            TypedExprKind::Builtin(Builtin::Nsecs | Builtin::Elapsed) => uses_time = true,
            TypedExprKind::Avenrun(_) => uses_loads = true,
            TypedExprKind::MapLen { map } => lengths.push((map.0, 0)),
            _ => {}
        });
        if uses_time || uses_loads || !lengths.is_empty() {
            let loads = uses_loads.then(avenrun).transpose()?;
            for (map, len) in &mut lengths {
                *len = self.snapshot(*map)?.entries.len() as u64;
            }
            let now = monotonic_ns();
            filled = stmts.to_vec();
            crate::types::map_exprs(&mut filled, &mut |e| match e.kind {
                TypedExprKind::Avenrun(i) => {
                    e.kind = TypedExprKind::Int(loads.expect("avenrun snapshot")[i])
                }
                TypedExprKind::Builtin(Builtin::Nsecs) => e.kind = TypedExprKind::Int(now),
                TypedExprKind::Builtin(Builtin::Elapsed) => {
                    e.kind = TypedExprKind::Int(now.saturating_sub(self.start_ns))
                }
                TypedExprKind::MapLen { map } => {
                    let len = lengths
                        .iter()
                        .find(|(m, _)| *m == map.0)
                        .map_or(0, |(_, l)| *l);
                    e.kind = TypedExprKind::Int(len);
                }
                _ => {}
            });
            stmts = &filled;
        }
        // Scratch variables, by id.
        let mut vars: Vec<Value> = Vec::new();
        Ok(match self.run_stmts(stmts, &mut vars, emit)? {
            Flow::Stop(reason) => Some(reason),
            Flow::Next | Flow::Break | Flow::Continue | Flow::Return => None,
        })
    }

    // Runs each iterator's program for all of its objects. If something stops
    // the run, returns the reason.
    fn run_iterators(
        &mut self,
        iterators: Vec<std::fs::File>,
        ring: &mut Option<RingBuf<MapData>>,
        signals: &StopSignals,
        deadline: Option<Instant>,
        emit: &mut dyn FnMut(Message),
    ) -> Result<Option<StopReason>> {
        use std::io::Read;
        // The programs write one byte per object, so the size of a read limits
        // how many objects the kernel goes through before we read the ring
        // buffer. If there is a ring buffer, read one byte at a time, because
        // even one object may send thousands of records.
        let mut objects = [0; 64];
        let at_once = if ring.is_some() { 1 } else { objects.len() };
        for mut iterator in iterators {
            loop {
                let done = match iterator.read(&mut objects[..at_once]) {
                    Ok(read) => read == 0,
                    // The kernel paused the iteration, or a signal arrived.
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        false
                    }
                    Err(err) => return Err(err).context("reading an iterator failed"),
                };
                if let Some(ring) = ring {
                    // Other probes may be filling the ring buffer too.
                    let until = Instant::now() + POLL_INTERVAL;
                    let until = deadline.map_or(until, |deadline| deadline.min(until));
                    if let Some(reason) = self.drain(ring, Some(until), emit)? {
                        return Ok(Some(reason));
                    }
                }
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return Ok(Some(StopReason::TimeLimit));
                }
                let signal = signals
                    .wait(Duration::ZERO)
                    .context("waiting for signals failed")?;
                if let Some(signal) = signal {
                    signals::end_echoed_line(signal);
                    return Ok(Some(StopReason::Signal {
                        name: signals::name(signal),
                    }));
                }
                if done {
                    break;
                }
            }
        }
        Ok(None)
    }

    // Runs the statements of a userspace block, until an `exit()`, a `break`
    // or a limit.
    fn run_stmts(
        &mut self,
        stmts: &[TypedStmt],
        vars: &mut Vec<Value>,
        emit: &mut dyn FnMut(Message),
    ) -> Result<Flow> {
        let set = |vars: &mut Vec<Value>, var: usize, value: Value| {
            if vars.len() <= var {
                vars.resize(var + 1, Value::Uint(0));
            }
            vars[var] = value;
        };
        for stmt in stmts {
            match stmt {
                TypedStmt::If {
                    cond,
                    then,
                    otherwise,
                    ..
                } => {
                    let cond = self.read_maps(cond, vars)?;
                    let side = if evaluate(&cond, vars) != 0 {
                        then
                    } else {
                        otherwise
                    };
                    match self.run_stmts(side, vars, emit)? {
                        Flow::Next => {}
                        flow => return Ok(flow),
                    }
                }
                TypedStmt::Break { .. } => return Ok(Flow::Break),
                TypedStmt::Continue { .. } => return Ok(Flow::Continue),
                TypedStmt::Return { .. } => return Ok(Flow::Return),
                TypedStmt::Pass { body, .. } => match self.run_stmts(body, vars, emit)? {
                    Flow::Next | Flow::Continue => {}
                    flow => return Ok(flow),
                },
                TypedStmt::Loop {
                    counter: None,
                    body,
                    ..
                } => match self.run_stmts(body, vars, emit)? {
                    Flow::Next | Flow::Break => {}
                    flow => return Ok(flow),
                },
                TypedStmt::Loop {
                    counter: Some(counter),
                    body,
                    ..
                } => {
                    // This works like the loops in the kernel: the bounds are
                    // evaluated once, the number of passes is limited, and a
                    // loop that reaches the limit is counted.
                    let start = self.read_maps(&counter.start, vars)?;
                    let start = evaluate(&start, vars);
                    let end = self.read_maps(&counter.end, vars)?;
                    let end = evaluate(&end, vars);
                    let value = |n: u64| match counter.signed {
                        true => Value::Int(n as i64),
                        false => Value::Uint(n),
                    };
                    set(vars, counter.end_var, value(end));
                    let mut i = start;
                    let mut passes = 0;
                    loop {
                        let done = match counter.signed {
                            true => i as i64 >= end as i64,
                            false => i >= end,
                        };
                        if done {
                            break;
                        }
                        if passes == counter.max_passes {
                            self.cut_loops += 1;
                            break;
                        }
                        set(vars, counter.var, value(i));
                        match self.run_stmts(body, vars, emit)? {
                            Flow::Next | Flow::Continue => {}
                            Flow::Break => break,
                            flow => return Ok(flow),
                        }
                        i = i.wrapping_add(1);
                        passes += 1;
                    }
                }
                TypedStmt::MapLoop {
                    map,
                    keys,
                    value,
                    body,
                    ..
                } => {
                    // Go through the current entries, in the order that
                    // `print()` shows them. Like other reads of the map, this
                    // ignores `normalize()`.
                    let mut entries = self.entries(map.0)?;
                    entries.sort_by(|a, b| {
                        (a.value.magnitude().cmp(&b.value.magnitude()))
                            .then_with(|| a.key.cmp(&b.key))
                    });
                    for entry in entries {
                        let number = match entry.value {
                            // The checker made this variable a tuple, in the
                            // order of `Stat`.
                            Aggregate::Stats {
                                count,
                                average,
                                total,
                            } => Value::Tuple(vec![Value::Uint(count), average, total]),
                            other => match other.number() {
                                Some(number) => number,
                                None => continue,
                            },
                        };
                        for (&var, part) in keys.iter().zip(entry.key) {
                            set(vars, var, part);
                        }
                        set(vars, *value, number);
                        match self.run_stmts(body, vars, emit)? {
                            Flow::Next | Flow::Continue => {}
                            Flow::Break => break,
                            flow => return Ok(flow),
                        }
                    }
                }
                TypedStmt::Let { var, value, .. } => {
                    let value = self.read_maps(value, vars)?;
                    let value = evaluate_value(&value, vars, &self.shown);
                    set(vars, *var, value);
                }
                TypedStmt::Printf { format, args, .. } => {
                    let mut values = Vec::new();
                    for arg in args {
                        let arg = self.read_maps(arg, vars)?;
                        values.push(evaluate_value(&arg, vars, &self.shown));
                    }
                    let args = values;
                    if let Some(reason) = self.printf(*format as u32, args, emit) {
                        return Ok(Flow::Stop(reason));
                    }
                }
                TypedStmt::PairStart { .. } | TypedStmt::PairEnd { .. } => {
                    unreachable!("pairs are only in kernel probes")
                }
                TypedStmt::PrintOpen { pair, .. } => {
                    let now = monotonic_ns();
                    let name = &self.compiled.pairs[*pair].info.name;
                    let entries = self
                        .open_pairs(*pair)?
                        .into_iter()
                        .map(|(key, start)| crate::protocol::MapEntry {
                            key,
                            value: Aggregate::Age(now.saturating_sub(start)),
                        })
                        .collect();
                    emit(Message::Map(MapSnapshot {
                        name: format!("open({name})"),
                        entries,
                        // These are reported in the pair's own counts below.
                        failed_updates: 0,
                        evicted: false,
                        divided_by: None,
                    }));
                    // Also report what the pair couldn't match so far.
                    let stats = self.pair_stats(*pair, false)?;
                    if stats.restarted + stats.unmatched + stats.dropped + stats.too_deep > 0 {
                        emit(Message::Pair(stats));
                    }
                    self.printed += 1;
                    if self.printed >= self.limits.max_events {
                        return Ok(Flow::Stop(StopReason::EventLimit));
                    }
                }
                TypedStmt::Print { map, top, .. } => {
                    let mut snapshot = self.snapshot(map.0)?;
                    if let Some(top) = top {
                        // Put the largest first, with ties in key order, as
                        // when printing.
                        snapshot
                            .entries
                            .sort_by_key(|e| std::cmp::Reverse(e.value.magnitude()));
                        snapshot.entries.truncate(*top as usize);
                    }
                    emit(Message::Map(snapshot));
                    // Count a print toward the event limit, like a printf.
                    // Otherwise an interval that prints a map could produce
                    // unlimited output.
                    self.printed += 1;
                    if self.printed >= self.limits.max_events {
                        return Ok(Flow::Stop(StopReason::EventLimit));
                    }
                }
                TypedStmt::Clear { map, keep, .. } => self.clear(map.0, *keep)?,
                TypedStmt::Normalize { map, by, .. } => self.divisors[map.0] = *by,
                TypedStmt::Printa {
                    map,
                    format,
                    value_at,
                    ..
                } => {
                    let mut snapshot = self.snapshot(map.0)?;
                    // Put the largest last, with ties in key order, like
                    // `print()`.
                    snapshot.entries.sort_by(|a, b| {
                        (a.value.magnitude().cmp(&b.value.magnitude()))
                            .then_with(|| a.key.cmp(&b.key))
                    });
                    for entry in snapshot.entries {
                        let mut args = entry.key;
                        let Some(value) = entry.value.number() else {
                            continue;
                        };
                        args.insert((*value_at).min(args.len()), value);
                        emit(Message::Printf {
                            format: *format as u32,
                            args,
                        });
                    }
                    // Like `print()`, this counts as one event however many
                    // lines it prints.
                    self.printed += 1;
                    if self.printed >= self.limits.max_events {
                        return Ok(Flow::Stop(StopReason::EventLimit));
                    }
                }
                TypedStmt::Exit { .. } => return Ok(Flow::Stop(StopReason::Exit)),
                TypedStmt::Update { .. } | TypedStmt::Delete { .. } => {
                    unreachable!("the type checker keeps map updates out of userspace")
                }
            }
        }
        Ok(Flow::Next)
    }

    // Returns `expr` with each map read and `has_key()` in it replaced by the
    // map's current value. Keys are evaluated first, so they can contain map
    // reads too.
    fn read_maps(&self, expr: &TypedExpr, vars: &[Value]) -> Result<TypedExpr> {
        let mut expr = expr.clone();
        self.fill_reads(&mut expr, vars)?;
        Ok(expr)
    }

    fn fill_reads(&self, expr: &mut TypedExpr, vars: &[Value]) -> Result<()> {
        for child in crate::types::children_mut(expr) {
            self.fill_reads(child, vars)?;
        }
        let (TypedExprKind::MapRead { map, keys }
        | TypedExprKind::HasKey { map, keys }
        | TypedExprKind::MapStat { map, keys, .. }) = &expr.kind
        else {
            return Ok(());
        };
        let keys: Vec<Value> = keys
            .iter()
            .map(|key| evaluate_value(key, vars, &self.shown))
            .collect();
        let compiled = &self.compiled.maps[map.0];
        let key = maps::encode_key(compiled, &keys);
        let found = maps::lookup(compiled, &self.maps[map.0], &key, &self.shown)
            .with_context(|| format!("reading {} failed", compiled.info.display_name()))?;
        let found = match expr.kind {
            TypedExprKind::HasKey { .. } => Some(Value::Uint(u64::from(found.is_some()))),
            TypedExprKind::MapStat { stat, .. } => match found.flatten() {
                Some(Aggregate::Stats {
                    count,
                    average,
                    total,
                }) => Some(match stat {
                    Stat::Count => Value::Uint(count),
                    Stat::Avg => average,
                    Stat::Total => total,
                }),
                _ => None,
            },
            _ => found.flatten().and_then(Aggregate::number),
        };
        // If the key isn't there or has nothing in it yet, the result is 0 or
        // an empty string.
        expr.kind = written_value(found, expr.ty, expr.span);
        Ok(())
    }

    // Reports a `printf`, and stops the run once enough events have been
    // printed.
    fn printf(
        &mut self,
        format: u32,
        args: Vec<Value>,
        emit: &mut dyn FnMut(Message),
    ) -> Option<StopReason> {
        let report = self.compiled.formats[format as usize].report.clone();
        emit(match report {
            Some(report) => Message::Report {
                report,
                format,
                args,
            },
            None => Message::Printf { format, args },
        });
        self.printed += 1;
        (self.printed >= self.limits.max_events).then_some(StopReason::EventLimit)
    }

    // Reads the records in the ring buffer, until it is empty or, if `until`
    // is given, until that time. Probes that fire often enough can fill the
    // buffer as fast as it is read, and the run still has to check its time
    // limit and signals. If a record stops the run, returns the reason.
    fn drain(
        &mut self,
        ring: &mut RingBuf<MapData>,
        until: Option<Instant>,
        emit: &mut dyn FnMut(Message),
    ) -> Result<Option<StopReason>> {
        let mut read = 0u64;
        loop {
            // Check this before taking a record, because taking one consumes
            // it.
            if read.is_multiple_of(256) && until.is_some_and(|until| Instant::now() >= until) {
                return Ok(None);
            }
            let Some(record) = ring.next() else {
                break;
            };
            read += 1;
            let action = match decode_record(&self.compiled.formats, &record, &self.shown) {
                Some(Record::Printf { format, args }) => {
                    if let Some(reason) = self.printf(format, args, emit) {
                        return Ok(Some(reason));
                    }
                    continue;
                }
                Some(Record::Exit) => return Ok(Some(StopReason::Exit)),
                Some(Record::Action(action)) => action,
                None => {
                    self.malformed += 1;
                    continue;
                }
            };
            // Do the `print()` or `clear()` of a probe in the same way as in a
            // userspace block. The index comes from the kernel, so check it.
            let known = match &action {
                TypedStmt::Print { map, .. }
                | TypedStmt::Clear { map, .. }
                | TypedStmt::Normalize { map, .. } => map.0 < self.compiled.maps.len(),
                TypedStmt::PrintOpen { pair, .. } => *pair < self.compiled.pairs.len(),
                TypedStmt::Printa {
                    map,
                    format,
                    value_at,
                    ..
                } => {
                    // The format must be one that was made for this map.
                    map.0 < self.compiled.maps.len()
                        && self.compiled.formats.get(*format).is_some_and(|f| {
                            let key = self.compiled.maps[map.0].key.fields.len();
                            f.args.fields.len() == key + 1 && *value_at <= key
                        })
                }
                _ => false,
            };
            if !known {
                self.malformed += 1;
                continue;
            }
            if let Flow::Stop(reason) = self.run_stmts(&[action], &mut Vec::new(), emit)? {
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }

    // Returns every entry of a map, merged across CPUs.
    fn entries(&self, index: usize) -> Result<Vec<protocol::MapEntry>> {
        let compiled_map = &self.compiled.maps[index];
        let namer = self
            .stacks
            .as_ref()
            .map(|stacks| move |key, frames, image| stacks.name(key, frames, image));
        maps::read_map(
            compiled_map,
            &self.maps[index],
            namer.as_ref().map(|n| n as maps::StackNamer),
            &self.shown,
        )
        .with_context(|| format!("reading {} failed", compiled_map.info.display_name()))
    }

    fn snapshot(&self, index: usize) -> Result<MapSnapshot> {
        let name = self.compiled.maps[index].info.display_name();
        let entries = self.entries(index)?;
        let by = self.divisors[index];
        let evicted = self.evicted(index)?;
        let entries = if by > 1 {
            entries
                .into_iter()
                .map(|mut e| {
                    e.value = e.value.divided_by(by);
                    e
                })
                .collect()
        } else {
            entries
        };
        Ok(MapSnapshot {
            entries,
            failed_updates: self
                .read_errors(self.compiled.errors_layout().failed_updates(index))?,
            evicted,
            name,
            divided_by: (by > 1).then_some(by),
        })
    }

    // Whether the kernel evicted entries from a map to make room for others.
    //
    // The kernel doesn't report evictions. It also evicts in batches, so a map
    // that lost entries isn't necessarily full. We compare the number of keys
    // stored by probes with the number of keys still in the map. If two CPUs
    // add the same key at once, it is counted twice, so this can also return
    // true when nothing was evicted.
    fn evicted(&self, index: usize) -> Result<bool> {
        let compiled = &self.compiled.maps[index];
        let Some(stored) = compiled.stored else {
            return Ok(false);
        };
        // Read this count before the keys, so that a key added by a probe in
        // the meantime doesn't look evicted.
        let stored = maps::read_balance(&self.errors, stored)?;
        let left = maps::read_keys(compiled, &self.maps[index])?.len() as i64;
        Ok(stored - self.truncated[index] > left)
    }

    // Whether any map has user stacks in its keys. If so, the memory maps of
    // their processes should be read while they are running.
    fn watches_processes(&self) -> bool {
        self.stacks.is_some()
            && self.compiled.maps.iter().any(|m| {
                m.key
                    .fields
                    .iter()
                    .any(|(t, _)| matches!(t, Type::Stack { user: true, .. }))
            })
    }

    // Reads the memory maps of the processes whose user stacks are in the
    // maps, so that their frames can be named even if they exit before the run
    // ends. Failures are ignored, because they only mean that a stack shows
    // addresses.
    fn remember_processes(&self) {
        let Some(stacks) = &self.stacks else { return };
        for (compiled_map, map) in self.compiled.maps.iter().zip(&self.maps) {
            let offsets: Vec<usize> = compiled_map
                .key
                .fields
                .iter()
                .filter(|(t, _)| matches!(t, Type::Stack { user: true, .. }))
                .map(|(_, off)| *off as usize + 8)
                .collect();
            if offsets.is_empty() {
                continue;
            }
            let Ok(keys) = maps::read_keys(compiled_map, map) else {
                continue;
            };
            for key in keys {
                for &off in &offsets {
                    let word = u64::from_le_bytes(key[off..off + 8].try_into().unwrap());
                    stacks.remember(stacks::Image::from_word(word));
                }
            }
        }
    }

    // Removes, zeroes or truncates the entries of a map, depending on `keep`:
    // `clear()`, `zero()` or `trunc()`. Only a full clear resets the map's
    // count of failed updates, because only that makes room for every key.
    fn clear(&mut self, index: usize, keep: Keep) -> Result<()> {
        let compiled = &self.compiled.maps[index];
        let map = &mut self.maps[index];
        match keep {
            Keep::Nothing => {
                maps::clear_map(compiled, map, self.cpus)?;
                self.truncated[index] = 0;
                if let Some(stored) = compiled.stored {
                    maps::zero_counter(&mut self.errors, stored, self.cpus)?;
                }
                let failed = self.compiled.errors_layout().failed_updates(index);
                maps::zero_counter(&mut self.errors, failed, self.cpus)
            }
            Keep::Keys => maps::zero_map(compiled, map, self.cpus),
            Keep::Largest(n) => {
                self.truncated[index] += maps::trunc_map(compiled, map, n as usize)? as i64;
                Ok(())
            }
        }
    }

    // Returns the sum of one counter in the errors map across CPUs.
    fn read_errors(&self, index: u32) -> Result<u64> {
        maps::read_counter(&self.errors, index)
    }

    // Returns the open starts of a pair, each with its key and start time.
    fn open_pairs(&self, pair: usize) -> Result<Vec<(Vec<Value>, u64)>> {
        let compiled = &self.compiled.pairs[pair];
        let words = compiled.map_value_size() as usize / 8;
        let entries = raw::entries(&self.pair_maps[pair], compiled.key.size as usize, words)
            .with_context(|| format!("reading pair {} failed", compiled.info.name))?;
        let record = compiled.value.size as usize / 8;
        let mut open = Vec::new();
        for (key, value) in entries {
            let key = maps::decode_key(&compiled.key, &key, None, &self.shown);
            if compiled.info.nested {
                // The value has the depth, then each open start.
                let depth = value[0].min(u64::from(crate::types::MAX_NESTING)) as usize;
                for level in 0..depth {
                    open.push((key.clone(), value[1 + level * record]));
                }
            } else {
                open.push((key, value[0]));
            }
        }
        Ok(open)
    }

    // Returns a pair's counts: the starts that are still open, and what
    // couldn't be matched.
    fn pair_stats(&self, pair: usize, stopped: bool) -> Result<PairStats> {
        let counter = |c| self.read_errors(self.compiled.errors_layout().pair(pair, c));
        Ok(PairStats {
            name: self.compiled.pairs[pair].info.name.clone(),
            stopped,
            open: self.open_pairs(pair)?.len() as u64,
            restarted: counter(PairCounter::Restarted)?,
            unmatched: counter(PairCounter::Unmatched)?,
            dropped: counter(PairCounter::Dropped)?,
            too_deep: counter(PairCounter::TooDeep)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // One exists at a time.
enum Record {
    Printf {
        format: u32,
        args: Vec<Value>,
    },
    Exit,
    /// A `print()` or `clear()` in a probe, which userspace carries out.
    Action(TypedStmt),
}

// Decodes a record written by the code from `codegen::lower`. It has a `u32`
// kind and a `u32` format index, followed by the arguments.
fn decode_record(formats: &[CompiledFormat], bytes: &[u8], shown: &shown::Shown) -> Option<Record> {
    let header = RECORD_HEADER_SIZE as usize;
    let word = |at: usize| Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    match word(0)? {
        RECORD_PRINTF => {
            let format = word(4)?;
            let layout = &formats.get(format as usize)?.args;
            let args = bytes.get(header..header + layout.size as usize)?;
            Some(Record::Printf {
                format,
                args: maps::decode_key(layout, args, None, shown),
            })
        }
        RECORD_EXIT => Some(Record::Exit),
        RECORD_PRINT => {
            let top = u64::from_ne_bytes(bytes.get(header..header + 8)?.try_into().ok()?);
            Some(Record::Action(TypedStmt::Print {
                map: crate::types::MapId(word(4)? as usize),
                top: (top > 0).then_some(top),
                span: Span::new(0, 0),
            }))
        }
        RECORD_CLEAR => {
            let how = u64::from_ne_bytes(bytes.get(header..header + 8)?.try_into().ok()?);
            let keep = match how {
                0 => Keep::Nothing,
                CLEAR_ZERO => Keep::Keys,
                n => Keep::Largest(n),
            };
            Some(Record::Action(TypedStmt::Clear {
                map: crate::types::MapId(word(4)? as usize),
                keep,
                span: Span::new(0, 0),
            }))
        }
        RECORD_NORMALIZE => {
            let map = crate::types::MapId(word(4)? as usize);
            let by = u64::from_ne_bytes(bytes.get(header..header + 8)?.try_into().ok()?);
            (by > 0).then_some(Record::Action(TypedStmt::Normalize {
                map,
                by,
                span: Span::new(0, 0),
            }))
        }
        RECORD_PRINTA => {
            let map = crate::types::MapId(word(4)? as usize);
            let which = u64::from_ne_bytes(bytes.get(header..header + 8)?.try_into().ok()?);
            Some(Record::Action(TypedStmt::Printa {
                map,
                format: (which & 0xffff_ffff) as usize,
                value_at: (which >> 32) as usize,
                span: Span::new(0, 0),
            }))
        }
        RECORD_PRINT_OPEN => Some(Record::Action(TypedStmt::PrintOpen {
            pair: word(4)? as usize,
            span: Span::new(0, 0),
        })),
        _ => None,
    }
}

/// Estimates how much memory the maps of `compiled` need on `cpus` possible
/// CPUs. Returns an error if that is over the limit.
pub fn check_map_memory(
    compiled: &Compiled,
    limits: &Limits,
    cpus: u32,
) -> Result<u64, MapMemoryLimit> {
    let estimated = compiled.object.estimated_memory(cpus);
    if estimated > limits.max_map_memory {
        return Err(MapMemoryLimit {
            estimated,
            limits: limits.clone(),
            cpus,
        });
    }
    Ok(estimated)
}

/// Returns the description of the script's maps for `check` and
/// [`Message::Started`].
pub fn map_metas(compiled: &Compiled) -> Vec<MapMeta> {
    compiled
        .maps
        .iter()
        .map(|m| {
            let def = compiled.map_def(m);
            MapMeta {
                name: m.info.display_name(),
                key_types: m.info.key.iter().map(|ty| ty.name()).collect(),
                value: m.info.value.name(),
                kind: def.kind.name().to_string(),
                max_entries: def.max_entries,
                declared: m.info.declared.is_some(),
            }
        })
        .collect()
}

/// Loaded programs. They stay attached until this is dropped or the process
/// exits.
pub struct Loaded {
    pub ebpf: Ebpf,
    /// Descriptors for what we attached without aya. For a USDT probe with a
    /// semaphore, closing the descriptor removes the uprobe and lowers the
    /// semaphore. The others are the links of trampolines on module functions.
    pub uprobes: Vec<std::os::fd::OwnedFd>,
    /// The iterators, in script order. Reading one to its end runs its program
    /// for each object.
    pub iterators: Vec<std::fs::File>,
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
        let name = &compiled.object.maps[start.0].name;
        let map = ebpf
            .map_mut(name)
            .with_context(|| format!("map {name:?} is missing from the object"))?;
        aya::maps::Array::<_, u64>::try_from(map)?
            .set(0, &start_ns, 0)
            .context("setting the run's start time failed")?;
    }
    // aya needs the kernel's BTF to load trampolines. Read it once.
    let mut kernel_btf = None;
    let mut uprobes = Vec::new();
    let mut iterators = Vec::new();
    for program in &compiled.object.programs {
        // aya can't load a trampoline on a module function or a BPF program,
        // or a raw tracepoint in a module. These need the module's BTF or a
        // descriptor of the program.
        let on = if let Some((attach_type, module, name)) = in_module(program) {
            use crate::types::target::{LocalTarget, Target};
            let btf = LocalTarget.module_btf(module).map_err(anyhow::Error::msg)?;
            let btf_id = match attach_type {
                AttachType::RawTracepoint => btf.raw_tracepoint_id(name),
                AttachType::Fentry | AttachType::Fexit => btf.function_id(name),
            }
            .with_context(|| format!("module `{module}`'s BTF doesn't describe `{name}`"))?;
            Some((attach_type, trampoline::module_btf(module)?, btf_id))
        } else if let [
            AttachPoint::BpfProgram {
                program: id,
                type_id,
                ret,
                ..
            },
        ] = program.attach.as_slice()
        {
            let attach_type = if *ret {
                AttachType::Fexit
            } else {
                AttachType::Fentry
            };
            let target = programs::open(*id)
                .with_context(|| format!("BPF program {id} can't be opened; it may be gone"))?;
            Some((attach_type, target, *type_id))
        } else {
            None
        };
        if let Some((attach_type, target, btf_id)) = on {
            let map_fd = |index: usize| {
                let name = &compiled.object.maps[index].name;
                trampoline::map_fd(
                    ebpf.map(name)
                        .with_context(|| format!("map {name:?} is missing from the object"))?,
                )
            };
            match trampoline::attach(program, attach_type, target.as_fd(), btf_id, &map_fd)
                .with_context(|| format!("attaching to {} failed", program.attach[0].name()))?
            {
                Ok(link) => uprobes.push(link),
                Err(refused) => {
                    return Err(VerifierRejected {
                        program: program.name.clone(),
                        span: failing_span(program, &refused.log),
                        error: refused.error.to_string(),
                        log: refused.log,
                    }
                    .into());
                }
            }
            continue;
        }
        // A trampoline is loaded for the one function that it attaches to, and
        // the program of a raw tracepoint for its tracepoint.
        let function = match program.attach.as_slice() {
            [
                AttachPoint::Function {
                    function, probe, ..
                },
            ] if probe.one_function_per_program() => {
                if kernel_btf.is_none() {
                    kernel_btf =
                        Some(aya::Btf::from_sys_fs().context("reading the kernel's BTF failed")?);
                }
                Some(function.as_str())
            }
            [AttachPoint::RawTracepoint { name, .. }] => {
                if kernel_btf.is_none() {
                    kernel_btf =
                        Some(aya::Btf::from_sys_fs().context("reading the kernel's BTF failed")?);
                }
                Some(name.as_str())
            }
            [AttachPoint::Iter { iterator, .. }] => {
                if kernel_btf.is_none() {
                    kernel_btf =
                        Some(aya::Btf::from_sys_fs().context("reading the kernel's BTF failed")?);
                }
                Some(iterator.name())
            }
            _ => None,
        };
        let loaded = ebpf
            .program_mut(&program.name)
            .with_context(|| format!("program {:?} is missing from the object", program.name))?;
        let result = match loaded {
            AyaProgram::TracePoint(p) => p.load(),
            AyaProgram::KProbe(p) => p.load(),
            AyaProgram::UProbe(p) => p.load(),
            AyaProgram::PerfEvent(p) => p.load(),
            AyaProgram::FEntry(p) => p.load(
                function.expect("one function"),
                kernel_btf.as_ref().expect("read above"),
            ),
            AyaProgram::FExit(p) => p.load(
                function.expect("one function"),
                kernel_btf.as_ref().expect("read above"),
            ),
            AyaProgram::BtfTracePoint(p) => p.load(
                function.expect("one tracepoint"),
                kernel_btf.as_ref().expect("read above"),
            ),
            AyaProgram::Iter(p) => p.load(
                function.expect("one iterator"),
                kernel_btf.as_ref().expect("read above"),
            ),
            other => bail!(
                "program {:?} has an unexpected type {:?}",
                program.name,
                other.prog_type()
            ),
        };
        match result {
            Ok(()) => {}
            Err(ProgramError::LoadError {
                io_error,
                verifier_log,
            }) => {
                let log = verifier_log.to_string();
                return Err(VerifierRejected {
                    program: program.name.clone(),
                    span: failing_span(program, &log),
                    error: io_error.to_string(),
                    log,
                }
                .into());
            }
            // ENOTSUPP (524): this kernel or architecture has no trampolines.
            Err(ProgramError::SyscallError(err))
                if function.is_some() && err.io_error.raw_os_error() == Some(524) =>
            {
                bail!(
                    "this kernel can't attach fentry and fexit probes to {} (arm64 needs Linux 6.0 or later); use kprobe and kretprobe instead",
                    program.attach[0].name()
                );
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("loading program {:?} failed", program.name));
            }
        }
        for attach in &program.attach {
            let failed = || format!("attaching to {} failed", attach.name());
            match (&mut *loaded, attach) {
                (
                    AyaProgram::UProbe(p),
                    AttachPoint::Usdt {
                        binary,
                        offset,
                        semaphore: Some(semaphore),
                        ..
                    },
                ) => {
                    use std::os::fd::AsFd;
                    let fd = p.fd().with_context(failed)?;
                    let uprobe = refcount::attach(fd.as_fd(), binary, *offset, *semaphore)
                        .map_err(|err| match err.raw_os_error() {
                            // The kernel also returns this if the probe is
                            // already attached with a different semaphore.
                            Some(libc::EINVAL) => anyhow::anyhow!(
                                "the kernel refused to raise the probe's semaphore: {err}"
                            ),
                            _ => err.into(),
                        })
                        .with_context(failed)?;
                    uprobes.push(uprobe);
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
                    let qualified = named_module
                        .as_ref()
                        .filter(|module| *module != crate::types::target::KERNEL)
                        .map(|module| format!("{module}:{function}"));
                    // The kernel accepts `MODULE:FUNCTION`, except that some
                    // versions since 6.6 look for a function with that whole
                    // string as its name. For those, use the plain name. They
                    // refuse a plain name that several functions share, so
                    // this can't attach to the wrong one.
                    let attached = match qualified {
                        Some(name) => match p.attach(name, *into) {
                            Err(err) if os_error(&err) == Some(libc::ENOENT) => {
                                p.attach(function, *into)
                            }
                            result => result,
                        },
                        None => p.attach(function, *into),
                    };
                    match attached {
                        // The kernel decodes the function to check the offset.
                        Err(err) if *into != 0 && os_error(&err) == Some(libc::EILSEQ) => {
                            bail!("{}: no instruction starts there", failed())
                        }
                        attached => attached.with_context(failed)?,
                    };
                }
                (
                    AyaProgram::UProbe(p),
                    AttachPoint::User { binary, offset, .. }
                    | AttachPoint::Usdt { binary, offset, .. },
                ) => {
                    // Use the offset found by the checker, so that we attach
                    // to exactly what `check` showed.
                    let at = aya::programs::uprobe::UProbeAttachLocation::AbsoluteOffset(*offset);
                    p.attach(
                        [at],
                        binary,
                        aya::programs::uprobe::UProbeScope::AllProcesses,
                    )
                    .with_context(failed)?;
                }
                (AyaProgram::PerfEvent(p), AttachPoint::Profile { rate, .. }) => {
                    let policy = match *rate {
                        crate::types::ProfileRate::Hz(hz) => SamplePolicy::Frequency(hz),
                        crate::types::ProfileRate::Period(nanos) => SamplePolicy::Period(nanos),
                    };
                    let clock = PerfEventConfig::Software(SoftwareEvent::CpuClock);
                    attach_on_every_cpu(p, clock, policy, attach)?;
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
                    let policy = SamplePolicy::Period(*period);
                    attach_on_every_cpu(p, config, policy, attach)?;
                }
                (AyaProgram::FEntry(p), AttachPoint::Function { .. }) => {
                    p.attach().with_context(failed)?;
                }
                (AyaProgram::BtfTracePoint(p), AttachPoint::RawTracepoint { .. }) => {
                    p.attach().with_context(failed)?;
                }
                (AyaProgram::Iter(p), AttachPoint::Iter { .. }) => {
                    let link = p.attach().with_context(failed)?;
                    let link = p.take_link(link).with_context(failed)?;
                    iterators.push(link.into_file().with_context(failed)?);
                }
                (AyaProgram::FExit(p), AttachPoint::Function { .. }) => {
                    p.attach().with_context(failed)?;
                }
                _ => bail!(
                    "program {:?} can't attach to {}",
                    program.name,
                    attach.name()
                ),
            }
        }
    }
    Ok(Loaded {
        ebpf,
        uprobes,
        iterators,
    })
}

// If `program` has to be loaded with the BTF of a module or with another BPF
// program, returns how it attaches, the module, and the name of what it traces
// there.
fn in_module(program: &Program) -> Option<(AttachType, &str, &str)> {
    match program.attach.as_slice() {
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
                FunctionProbe::Kprobe | FunctionProbe::Kretprobe => return None,
            };
            Some((attach_type, module, function))
        }
        [
            AttachPoint::RawTracepoint {
                name,
                module: Some(module),
                ..
            },
        ] => Some((AttachType::RawTracepoint, module, name)),
        _ => None,
    }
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

/// The maps would need more kernel memory than the limit allows.
#[derive(Debug)]
pub struct MapMemoryLimit {
    pub estimated: u64,
    pub limits: Limits,
    pub cpus: u32,
}

impl fmt::Display for MapMemoryLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the maps would need about {} of kernel memory on {} CPUs, over the limit of {}\n\
             lower --map-entries (now {}) or the sizes the script declares, or raise --max-map-memory if the host can spare it",
            format_bytes(self.estimated),
            self.cpus,
            format_bytes(self.limits.max_map_memory),
            self.limits.map_entries,
        )
    }
}

impl std::error::Error for MapMemoryLimit {}

/// The kernel's verifier refused a program. That is a bug in our code
/// generation rather than in the script. If the log says which instruction it
/// was, `span` points at the part of the script that the instruction came
/// from.
#[derive(Debug)]
pub struct VerifierRejected {
    pub program: String,
    pub span: Option<Span>,
    /// The error from the `bpf()` syscall.
    pub error: String,
    /// The verifier's full log.
    pub log: String,
}

impl VerifierRejected {
    /// Whether the verifier gave up, rather than finding a fault. It follows
    /// every path through a program, and gives up when there are too many,
    /// which can also happen for a correct script. Loops are the most common
    /// cause. Linux 5.17 and later say "is too complex", and earlier versions
    /// "BPF program is too large".
    pub fn too_complex(&self) -> bool {
        ["is too complex", "BPF program is too large"]
            .iter()
            .any(|limit| self.log.contains(limit))
    }

    /// Whether the verifier refused `path()` in this function. The kernel only
    /// allows `bpf_d_path` in trampolines on a few functions. Its list of them
    /// can't be read, and differs between versions.
    pub fn path_not_allowed(&self) -> bool {
        self.log.contains("helper call is not allowed in probe")
    }
}

impl fmt::Display for VerifierRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.too_complex() {
            return write!(
                f,
                "the kernel's verifier gave up on program {:?} ({}): it has too many paths for it to follow\n\
                 loops multiply them, each pass of a loop counting again, so a shorter loop or a simpler body may help\n\
                 the verifier's log:\n{}",
                self.program,
                self.error,
                self.log.trim_end()
            );
        }
        if self.path_not_allowed() {
            return write!(
                f,
                "the kernel doesn't allow `path()` in the function this block traces\n\
                 it does in filp_close, dentry_open, vfs_getattr, vfs_truncate and vfs_fallocate, \
                 and on most kernels in security_file_open, security_file_permission and security_inode_getattr"
            );
        }
        write!(
            f,
            "the kernel's verifier rejected program {:?} ({})\n\
             this is a bug in scry; please report it with this log:\n{}",
            self.program,
            self.error,
            self.log.trim_end()
        )
    }
}

impl std::error::Error for VerifierRejected {}

// The verifier prints each instruction that it checks as `N: (opcode) ...`,
// where N is the slot. It stopped at the last one that it printed.
fn failing_span(program: &Program, log: &str) -> Option<Span> {
    let slot: usize = log
        .lines()
        .filter_map(|line| line.split_once(": (")?.0.trim().parse().ok())
        .next_back()?;
    let mut start = 0;
    for (insn, span) in program.linked() {
        if (start..start + insn.slots()).contains(&slot) {
            return Some(*span);
        }
        start += insn.slots();
    }
    None
}

// Whether the script attaches to a `syscalls:sys_enter_*` tracepoint that
// reads user memory, which is the kind whose events are lost on the kernels
// described in `syscall_entry`. The format of such an event has a field for
// the memory it read, such as `__data_loc char[] __filename_val`. If a format
// can't be read, this assumes that it has one.
fn attaches_syscall_entry(compiled: &Compiled) -> bool {
    use crate::types::target::{LocalTarget, Lookup, Target};
    compiled
        .object
        .programs
        .iter()
        .flat_map(|p| &p.attach)
        .any(|a| match a {
            AttachPoint::Tracepoint { category, name, .. }
                if category == "syscalls" && name.starts_with("sys_enter_") =>
            {
                match LocalTarget.tracepoint(category, name) {
                    Lookup::Found(format) => reads_user_memory(&format),
                    Lookup::Missing | Lookup::Unknown(_) => true,
                }
            }
            _ => false,
        })
}

// Whether the format of a syscall event has a field for user memory that it
// read.
fn reads_user_memory(format: &str) -> bool {
    format.lines().any(|line| {
        line.trim_start().starts_with("field:__data_loc")
            && line
                .split(';')
                .next()
                .is_some_and(|field| field.trim_end().ends_with("_val"))
    })
}

fn take_map(ebpf: &mut Ebpf, compiled: &Compiled, index: usize) -> Result<Map> {
    let name = &compiled.object.maps[index].name;
    ebpf.take_map(name)
        .with_context(|| format!("map {name:?} is missing from the object"))
}

// Returns the result of a map read as an expression of type `ty`, for the
// statement to evaluate. If the key isn't there or has nothing in it yet, the
// result is 0, an empty string, or a tuple of those.
fn written_value(found: Option<Value>, ty: Type, span: Span) -> TypedExprKind {
    match (found, ty) {
        (Some(Value::Int(n)), _) => TypedExprKind::Int(n as u64),
        (Some(Value::Uint(n)), _) => TypedExprKind::Int(n),
        (Some(Value::Str(bytes)), _) => TypedExprKind::Str(bytes),
        (found, Type::Tuple(elements)) => {
            let mut items = match found {
                Some(Value::Tuple(items)) => items,
                _ => Vec::new(),
            }
            .into_iter();
            TypedExprKind::Tuple(
                elements
                    .iter()
                    .map(|&ty| TypedExpr {
                        kind: written_value(items.next(), ty, span),
                        ty,
                        span,
                    })
                    .collect(),
            )
        }
        (_, Type::Str { .. }) => TypedExprKind::Str(Vec::new()),
        _ => TypedExprKind::Int(0),
    }
}

// Evaluates an expression in userspace, giving the same kind of value that it
// would have in an event.
fn evaluate_value(expr: &TypedExpr, vars: &[Value], shown: &shown::Shown) -> Value {
    // This is part of a key, in a loop through a map. The runtime has already
    // converted it to what is shown, such as the frames of a stack.
    if let TypedExprKind::Var(var) = expr.kind
        && !matches!(expr.ty, Type::Int { .. } | Type::Str { .. })
    {
        return vars[var].clone();
    }
    match expr.ty {
        Type::Formatted(how) => shown.show(how, evaluate(expr, vars)),
        Type::Joined | Type::Bytes { .. } | Type::Prefix { .. } => {
            unreachable!(
                "the type checker keeps join(), buf() and ntop() of arrays out of userspace"
            )
        }
        Type::Str { .. } => Value::Str(evaluate_str(expr, vars).to_vec()),
        Type::Int { signed: true } => Value::Int(evaluate(expr, vars) as i64),
        Type::Int { signed: false } => Value::Uint(evaluate(expr, vars)),
        Type::UserSymbol | Type::Stack { .. } => unreachable!("symbols and stacks require a probe"),
        Type::Tuple(_) => match &expr.kind {
            TypedExprKind::Tuple(items) => Value::Tuple(
                items
                    .iter()
                    .map(|item| evaluate_value(item, vars, shown))
                    .collect(),
            ),
            other => unreachable!("{other:?} isn't a tuple the runtime can evaluate"),
        },
    }
}

// Returns the errno of an error, if it came from a system call.
fn os_error(err: &(dyn std::error::Error + 'static)) -> Option<i32> {
    std::iter::successors(Some(err), |err| err.source())
        .find_map(|err| err.downcast_ref::<std::io::Error>())?
        .raw_os_error()
}

fn describe_probe(attach: &AttachPoint) -> String {
    attach.name()
}

/// Formats a byte count for people, such as `64 MiB` or `1.5 KiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    // Round to one decimal first, so that 447.99 shows as 448 rather than
    // 448.0.
    let rounded = format!("{value:.1}");
    format!("{} {}", rounded.trim_end_matches(".0"), UNITS[unit])
}

/// Returns `CLOCK_MONOTONIC` in nanoseconds, which is the clock read by
/// `bpf_ktime_get_ns`.
fn monotonic_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the timespec we pass.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::codegen::insn::{AluOp, Insn, Operand, Reg};
    use crate::codegen::lower::{DEFAULT_MAP_ENTRIES, Options, compile};
    use crate::protocol::Process;
    use crate::syntax::parser::parse;
    use crate::syntax::span::Source;
    use crate::types::check;
    use crate::types::target::{EveryTracepoint, LocalTarget, Lookup, Target};

    #[test]
    fn finds_the_failing_instruction_in_a_verifier_log() {
        let mov = Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R0,
            src: Operand::Imm(0),
        };
        let program = Program {
            name: "p0".to_string(),
            insns: vec![
                mov,
                Insn::LoadImm64 {
                    dst: Reg::R1,
                    imm: 1 << 40,
                },
                mov,
                Insn::Exit,
            ],
            spans: vec![
                Span::new(0, 1),
                Span::new(2, 3),
                Span::new(4, 5),
                Span::new(6, 7),
            ],
            attach: Vec::new(),
            callbacks: Vec::new(),
        };
        let log = "0: R1=ctx() R10=fp0\n\
                   0: (b7) r0 = 0                ; R0_w=0\n\
                   1: (18) r1 = 0x10000000000\n\
                   3: (b7) r0 = 0\n\
                   R0 invalid mem access 'scalar'\n\
                   processed 4 insns\n";
        assert_eq!(failing_span(&program, log), Some(Span::new(4, 5)));
        // Slot 2 is the second half of the 64-bit load.
        assert_eq!(
            failing_span(&program, "2: (00) ???\n"),
            Some(Span::new(2, 3))
        );
        assert_eq!(failing_span(&program, "invalid argument\n"), None);
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(512), "512 bytes");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(64 << 20), "64 MiB");
        assert_eq!(format_bytes(458_740), "448 KiB");
    }

    fn compile_with(text: &str, target: &dyn Target, map_entries: u32) -> Compiled {
        let source = Source::new("-e", text).unwrap();
        let result = parse(&source)
            .and_then(|script| check(&source, &script, target))
            .and_then(|checked| compile(&checked.script, &Options::new(map_entries)));
        result.unwrap_or_else(|d| panic!("{}", d.render(&source)))
    }

    fn limits(duration: Duration) -> Limits {
        Limits {
            duration: Some(duration),
            map_entries: DEFAULT_MAP_ENTRIES,
            max_map_memory: DEFAULT_MAX_MAP_MEMORY,
            max_events: DEFAULT_MAX_EVENTS,
            max_probes: DEFAULT_MAX_PROBES,
        }
    }

    #[test]
    fn refuses_to_run_over_the_memory_limit() {
        let compiled = compile_with(
            "tracepoint:a:b { @[comm] = count(); }",
            &EveryTracepoint,
            DEFAULT_MAP_ENTRIES,
        );
        let estimate = compiled.object.estimated_memory(4);
        let fits = Limits {
            max_map_memory: estimate,
            ..limits(Duration::from_secs(1))
        };
        assert_eq!(check_map_memory(&compiled, &fits, 4).unwrap(), estimate);
        let too_small = Limits {
            max_map_memory: 1024,
            ..limits(Duration::from_secs(1))
        };
        let err = check_map_memory(&compiled, &too_small, 4).unwrap_err();
        assert!(
            err.to_string()
                .contains("on 4 CPUs, over the limit of 1 KiB"),
            "{err}"
        );
    }

    #[test]
    fn refuses_a_zero_time_limit() {
        let compiled = compile_with(
            "tracepoint:a:b { @ = count(); }",
            &EveryTracepoint,
            DEFAULT_MAP_ENTRIES,
        );
        let err = run(&compiled, &limits(Duration::ZERO), &mut |_| {
            panic!("nothing should run")
        })
        .unwrap_err();
        assert!(err.to_string().contains("time limit"), "{err}");
    }

    // Whether the probes of a run are attached. This is set from `Started`
    // until the run returns. Root tests run one at a time, so one flag is
    // enough.
    static ATTACHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub(super) struct Attached;

    impl Attached {
        pub(super) fn new() -> Attached {
            ATTACHED.store(true, std::sync::atomic::Ordering::SeqCst);
            Attached
        }
    }

    impl Drop for Attached {
        fn drop(&mut self) {
            ATTACHED.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    // Waits until the probes of a run are attached, so that a workload started
    // alongside the run doesn't finish before then. A fixed delay isn't
    // enough, because loading takes much longer on some kernels and on the
    // emulated arm64 VM.
    fn wait_for_attach() {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !ATTACHED.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the run never attached");
            thread::sleep(Duration::from_millis(1));
        }
    }

    // Runs `compiled` for a moment while a thread named "syscaller" makes
    // system calls, and returns every message.
    fn run_briefly(compiled: &Compiled) -> Vec<Message> {
        run_briefly_with(compiled, &limits(Duration::from_millis(400)))
    }

    // Runs `compiled` with these limits while a thread named "syscaller" makes
    // system calls for 300ms.
    fn run_briefly_with(compiled: &Compiled, limits: &Limits) -> Vec<Message> {
        let worker = thread::Builder::new()
            .name("syscaller".to_string())
            .spawn(|| {
                wait_for_attach();
                let deadline = Instant::now() + Duration::from_millis(300);
                while Instant::now() < deadline {
                    let _ = std::fs::metadata("/");
                }
            })
            .unwrap();
        let mut messages = Vec::new();
        let result = run(compiled, limits, &mut |m| messages.push(m));
        worker.join().unwrap();
        result.unwrap_or_else(|err| panic!("{err:#}"));
        messages
    }

    fn finished(messages: &[Message]) -> (&StopReason, Duration, u64) {
        match messages.last() {
            Some(Message::Finished {
                reason,
                elapsed,
                lost_events,
                ..
            }) => (reason, *elapsed, *lost_events),
            other => panic!("the last message should be Finished: {other:?}"),
        }
    }

    fn printfs(messages: &[Message]) -> Vec<&[Value]> {
        messages
            .iter()
            .filter_map(|m| match m {
                Message::Printf { args, .. } => Some(&args[..]),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn decodes_records() {
        let compiled = compile_with(
            r#"tracepoint:a:b { printf("%d %s", -5, comm); exit(); }"#,
            &EveryTracepoint,
            DEFAULT_MAP_ENTRIES,
        );
        let events = &compiled.formats;
        let decode_record =
            |events, bytes: &[u8]| decode_record(events, bytes, &shown::Shown::default());
        let mut record = vec![0; 32];
        record[0..4].copy_from_slice(&RECORD_PRINTF.to_ne_bytes());
        record[8..16].copy_from_slice(&(-5i64).to_ne_bytes());
        record[16..20].copy_from_slice(b"bash");
        assert_eq!(
            decode_record(events, &record),
            Some(Record::Printf {
                format: 0,
                args: vec![Value::Int(-5), Value::Str(b"bash".to_vec())],
            })
        );
        // Records that are too short for their format, or have an unknown
        // format or kind.
        assert_eq!(decode_record(events, &record[..24]), None);
        record[4] = 7;
        assert_eq!(decode_record(events, &record), None);
        let exit = RECORD_EXIT.to_ne_bytes();
        assert_eq!(
            decode_record(events, &[&exit[..], &[0; 4]].concat()),
            Some(Record::Exit)
        );
        assert_eq!(decode_record(events, &[9, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(decode_record(events, &[1, 0]), None);
        // print(@m, 5) of map 2, then clear(@m) and print(open(p)).
        let mut print = vec![0; 16];
        print[0..4].copy_from_slice(&RECORD_PRINT.to_ne_bytes());
        print[4..8].copy_from_slice(&2u32.to_ne_bytes());
        print[8..16].copy_from_slice(&5u64.to_ne_bytes());
        let span = crate::syntax::span::Span::new(0, 0);
        let map = crate::types::MapId(2);
        assert_eq!(
            decode_record(events, &print),
            Some(Record::Action(TypedStmt::Print {
                map,
                top: Some(5),
                span
            }))
        );
        assert_eq!(decode_record(events, &print[..12]), None);
        print[8..16].copy_from_slice(&0u64.to_ne_bytes());
        assert_eq!(
            decode_record(events, &print),
            Some(Record::Action(TypedStmt::Print {
                map,
                top: None,
                span
            }))
        );
        print[0..4].copy_from_slice(&RECORD_CLEAR.to_ne_bytes());
        assert_eq!(decode_record(events, &print[..8]), None);
        for (how, keep) in [
            (0, Keep::Nothing),
            (CLEAR_ZERO, Keep::Keys),
            (7, Keep::Largest(7)),
        ] {
            print[8..16].copy_from_slice(&how.to_ne_bytes());
            assert_eq!(
                decode_record(events, &print),
                Some(Record::Action(TypedStmt::Clear { map, keep, span }))
            );
        }
        print[0..4].copy_from_slice(&RECORD_NORMALIZE.to_ne_bytes());
        print[8..16].copy_from_slice(&1024u64.to_ne_bytes());
        assert_eq!(
            decode_record(events, &print),
            Some(Record::Action(TypedStmt::Normalize {
                map,
                by: 1024,
                span
            }))
        );
        // The kernel never sends a division by 0, so this is malformed.
        print[8..16].copy_from_slice(&0u64.to_ne_bytes());
        assert_eq!(decode_record(events, &print), None);
        print[0..4].copy_from_slice(&RECORD_PRINTA.to_ne_bytes());
        print[8..16].copy_from_slice(&((1u64 << 32) | 3).to_ne_bytes());
        assert_eq!(
            decode_record(events, &print),
            Some(Record::Action(TypedStmt::Printa {
                map,
                format: 3,
                value_at: 1,
                span
            }))
        );
        print[0..4].copy_from_slice(&RECORD_PRINT_OPEN.to_ne_bytes());
        assert_eq!(
            decode_record(events, &print[..8]),
            Some(Record::Action(TypedStmt::PrintOpen { pair: 2, span }))
        );
    }

    // Needs root. Every system call made by our own process sends an event.
    #[test]
    #[ignore]
    fn sends_printf_events_to_userspace() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ printf("%d %s\n", pid, comm); }}"#
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        let events = printfs(&messages);
        assert!(events.len() > 100, "only {} events", events.len());
        let syscaller = Value::Str(b"syscaller".to_vec());
        assert!(
            events.iter().all(|args| args[0] == Value::Uint(pid.into())),
            "{events:?}"
        );
        assert!(events.iter().any(|args| args[1] == syscaller), "{events:?}");
        // This doesn't check for lost events, because the syscaller makes far
        // more calls than a 256 KiB ring buffer can hold when it is read every
        // 100ms.
    }

    // Needs root. `exit()` ends a run long before its time limit.
    #[test]
    #[ignore]
    fn exit_stops_the_run() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ @n = count(); exit(); printf("unreachable"); }}"#
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly_with(&compiled, &limits(Duration::from_secs(20)));
        let (reason, elapsed, _) = finished(&messages);
        assert_eq!(*reason, StopReason::Exit);
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(printfs(&messages).is_empty(), "code after exit() ran");
        assert!(snapshots(&messages)[0].entries[0].value.magnitude() > 0);
    }

    // Needs root. `exit()` and an unrolled loop work inside a loop whose
    // bounds aren't constants, which is a `bpf_loop` callback since 5.17.
    #[test]
    #[ignore]
    fn exit_stops_a_loop() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek}/ {{
                    for $i in 0..args.args[2] {{
                        for $j in 0..3 {{ @inner[$j] = count(); }}
                        if ($i == 7) {{ printf("%d\n", $i); exit(); }}
                    }}
                    @after = count();
                }}"#,
                lseek = libc::SYS_lseek,
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            unsafe { libc::syscall(libc::SYS_lseek, -1i64, 0u64, 30u64) };
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_secs(20)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let (reason, _, _) = finished(&messages);
        assert_eq!(*reason, StopReason::Exit);
        assert_eq!(printfs(&messages), [[Value::Int(7)].as_slice()]);
        let maps = snapshots(&messages);
        let inner = maps.iter().find(|m| m.name == "@inner").unwrap();
        assert_eq!(inner.entries.len(), 3);
        assert!(inner.entries.iter().all(|e| e.value.magnitude() == 8));
        let after = maps.iter().find(|m| m.name == "@after");
        assert!(
            after.is_none_or(|m| m.entries.is_empty()),
            "code after exit() ran"
        );
    }

    // Needs root. The run stops after printing exactly `max_events`.
    #[test]
    #[ignore]
    fn stops_at_the_event_limit() {
        let compiled = compile_with(
            r#"tracepoint:raw_syscalls:sys_enter { printf("%d\n", tid); }"#,
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let limits = Limits {
            max_events: 5,
            ..limits(Duration::from_secs(20))
        };
        let messages = run_briefly_with(&compiled, &limits);
        assert_eq!(*finished(&messages).0, StopReason::EventLimit);
        assert_eq!(printfs(&messages).len(), 5);
    }

    // Needs root. BEGIN runs before any event is printed, and END after the
    // probes are detached. A map that END clears isn't printed at the end.
    #[test]
    #[ignore]
    fn runs_begin_and_end_in_userspace() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"BEGIN {{ printf("start %d %u\n", 1 + 2, 18446744073709551615); }}
                   tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ @n = count(); @m[tid] = count(); }}
                   END {{ print(@n); clear(@m); printf("end\n"); }}"#
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        let kinds: Vec<String> = messages
            .iter()
            .map(|m| match m {
                Message::Warning { code, .. } => format!("warning {code}"),
                Message::Started { .. } => "started".to_string(),
                Message::Detaching { .. } => "detaching".to_string(),
                Message::Printf { format, .. } => format!("printf {format}"),
                Message::Report { format, .. } => format!("report {format}"),
                Message::Map(snapshot) => format!("map {}", snapshot.name),
                Message::Pair(stats) => format!("pair {}", stats.name),
                Message::Finished { .. } => "finished".to_string(),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "started", "printf 0", "map @n", "printf 1", "map @n", "finished"
            ]
        );
        assert_eq!(
            printfs(&messages)[0],
            [Value::Int(3), Value::Uint(u64::MAX)]
        );
        assert!(snapshots(&messages)[0].entries[0].value.magnitude() > 0);
    }

    // Needs root. With many probes, the programs are told that the run has
    // stopped, and the results are printed before the probes are detached.
    #[test]
    #[ignore]
    fn prints_results_before_detaching_many_probes() {
        let pid = std::process::id();
        let probes: Vec<String> = [
            "read", "write", "openat", "close", "lseek", "mmap", "munmap", "brk", "ioctl",
            "pread64", "pwrite64", "readv", "writev", "dup", "dup3", "getpid", "getppid", "getuid",
            "geteuid", "getgid", "getegid", "gettid",
        ]
        .iter()
        .map(|name| format!("tracepoint:syscalls:sys_enter_{name}"))
        .collect();
        let compiled = compile_with(
            &format!(
                "{} /pid == {pid}/ {{ @n[probe] = count(); }} END {{ printf(\"end\\n\"); }}",
                probes.join(", ")
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        assert!(compiled.stopped.is_some());
        let messages = run_briefly(&compiled);
        let kinds: Vec<&str> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Printf { .. } => Some("printf"),
                Message::Map(_) => Some("map"),
                Message::Detaching { .. } => Some("detaching"),
                Message::Finished { .. } => Some("finished"),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, ["printf", "map", "detaching", "finished"]);
        assert!(!snapshots(&messages)[0].entries.is_empty());
    }

    // Needs root. A script with only BEGIN and `exit()` attaches nothing and
    // ends at once.
    #[test]
    #[ignore]
    fn exits_from_begin() {
        let compiled = compile_with(
            r#"BEGIN { printf("hi\n"); exit(); }"#,
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_secs(20)), &mut |m| {
            messages.push(m)
        })
        .unwrap();
        let (reason, elapsed, _) = finished(&messages);
        assert_eq!(*reason, StopReason::Exit);
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        assert_eq!(printfs(&messages).len(), 1);
    }

    // Needs root. Reads the integer and string arguments of a system call,
    // when this process opens a path that doesn't exist.
    #[test]
    #[ignore]
    fn reads_syscall_arguments() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "tracepoint:syscalls:sys_enter_openat /pid == {pid}/ {{ @[args.dfd, str(args.filename), str(args.filename, 9)] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        // Call openat directly, because musl's open() uses the open system
        // call.
        let opener = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..50 {
                let path = c"/scry-test/missing";
                // Pass AT_FDCWD zero-extended, as callers in glibc do. Only
                // the low 32 bits of an `int` argument should count.
                let fd = unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD as u32 as u64,
                        path.as_ptr(),
                        libc::O_RDONLY,
                    )
                };
                assert_eq!(fd, -1, "the path shouldn't exist");
                thread::sleep(Duration::from_millis(5));
            }
        });
        let messages = run_briefly(&compiled);
        opener.join().unwrap();
        let keys: Vec<&Vec<Value>> = snapshots(&messages)[0]
            .entries
            .iter()
            .map(|e| &e.key)
            .collect();
        let expected = vec![
            Value::Int(-100), // AT_FDCWD
            Value::Str(b"/scry-test/missing".to_vec()),
            // Nine bytes including the NUL.
            Value::Str(b"/scry-test/missing"[..8].to_vec()),
        ];
        assert!(keys.contains(&&expected), "{keys:?}");
    }

    // Recognizes the syscall events that read user memory from their formats.
    #[test]
    fn finds_syscall_events_that_read_user_memory() {
        let openat = "\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;
\tfield:__data_loc char[] __filename_val;\toffset:48;\tsize:4;\tsigned:0;";
        assert!(reads_user_memory(openat));
        let close = "\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;
\tfield:unsigned int fd;\toffset:16;\tsize:8;\tsigned:0;";
        assert!(!reads_user_memory(close));
    }

    // Needs root. Computes with scratch variables, and copies string variables
    // into keys and `printf` records.
    #[test]
    #[ignore]
    fn uses_scratch_variables_in_the_kernel() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "tracepoint:syscalls:sys_enter_openat /pid == {pid}/ {{
                     $dfd = args.dfd; $dfd *= 3; $dfd -= args.dfd;
                     $path = str(args.filename); $copy = $path;
                     $path = str(args.filename, 9);
                     @[$dfd, $copy, $path] = count();
                     printf(\"%d %s %s\\n\", $dfd, $path, $copy);
                 }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let opener = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..50 {
                let path = c"/scry-test/missing";
                unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        libc::O_RDONLY,
                    )
                };
                thread::sleep(Duration::from_millis(5));
            }
        });
        let messages = run_briefly(&compiled);
        opener.join().unwrap();
        let path = Value::Str(b"/scry-test/missing".to_vec());
        let short = Value::Str(b"/scry-test/missing"[..8].to_vec());
        let keys: Vec<&Vec<Value>> = snapshots(&messages)[0]
            .entries
            .iter()
            .map(|e| &e.key)
            .collect();
        // There is only one key, because no bytes of the longer string were
        // left after the shorter one.
        let expected = vec![Value::Int(-200), path.clone(), short.clone()];
        let ours: Vec<_> = keys.iter().filter(|k| k[1] == path).collect();
        assert_eq!(ours, [&&expected], "{keys:?}");
        assert!(
            printfs(&messages).contains(&&[Value::Int(-200), short, path][..]),
            "{messages:?}"
        );
    }

    // Needs root. Counts our system calls by number. The entry for getppid is
    // deleted each time, so it never shows.
    #[test]
    #[ignore]
    fn deletes_map_entries_in_the_kernel() {
        let pid = std::process::id();
        let getppid = libc::SYS_getppid;
        let compiled = compile_with(
            &format!(
                "tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{
                     @[args.id] = count();
                     delete(@[{getppid}]);
                 }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let caller = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..50 {
                unsafe { libc::getppid() };
                thread::sleep(Duration::from_millis(5));
            }
        });
        let messages = run_briefly(&compiled);
        caller.join().unwrap();
        let keys: Vec<&Vec<Value>> = snapshots(&messages)[0]
            .entries
            .iter()
            .map(|e| &e.key)
            .collect();
        assert!(keys.len() > 1, "{keys:?}");
        assert!(!keys.contains(&&vec![Value::Int(getppid)]), "{keys:?}");
    }

    // Needs root. Runs `interval` blocks on their timers while the probes are
    // attached, until one of them calls `exit()`.
    #[test]
    #[ignore]
    fn runs_interval_blocks() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "interval:ms:100 {{ $tick = 1; printf(\"%d\\n\", $tick); }}
                 interval:ms:450 {{ print(@n); exit(); }}
                 tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ @n = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly_with(&compiled, &limits(Duration::from_secs(5)));
        let (reason, elapsed, _) = finished(&messages);
        assert_eq!(*reason, StopReason::Exit);
        assert!(
            Duration::from_millis(440) <= elapsed && elapsed < Duration::from_millis(1000),
            "{elapsed:?}"
        );
        // The ticks are at 100, 200, 300 and 400ms. Allow one fewer on a slow
        // host.
        let ticks = printfs(&messages).len();
        assert!((3..=4).contains(&ticks), "{messages:?}");
        // `@n` is printed once by the interval and once at the end.
        let prints = snapshots(&messages)
            .iter()
            .filter(|s| s.name == "@n")
            .count();
        assert_eq!(prints, 2, "{messages:?}");
    }

    // Needs root. `block_rq_issue` copies the whole of its `char rwbs[8]`,
    // including whatever was in the trace buffer after the NUL. If those bytes
    // got into the key, one kind of request would show up as several entries
    // that print the same. The test is skipped if the tracepoint is missing.
    #[test]
    #[ignore]
    fn ignores_bytes_after_the_nul_in_char_arrays() {
        if !std::path::Path::new("/sys/kernel/tracing/events/block/block_rq_issue").exists() {
            eprintln!("skipped: no block:block_rq_issue");
            return;
        }
        let compiled = compile_with(
            // In the per-CPU trace buffer, sched_switch's `next_comm` overlaps
            // the bytes after `rwbs`. Attaching to it leaves the names of
            // processes there.
            "tracepoint:block:block_rq_issue { @[args.rwbs] = count(); }
             tracepoint:sched:sched_switch { @switches = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let writer = thread::spawn(|| {
            wait_for_attach();
            // /tmp may be a tmpfs, so write to a directory that is on disk.
            let path = "/var/tmp/scry-block-test";
            for _ in 0..5 {
                let status = std::process::Command::new("dd")
                    .args(["if=/dev/zero", &format!("of={path}"), "bs=64k", "count=8"])
                    .args(["oflag=direct,sync", "status=none"])
                    .status();
                if status.is_err() {
                    break;
                }
            }
            let _ = std::fs::remove_file(path);
        });
        let messages = run_briefly(&compiled);
        writer.join().unwrap();
        let keys: Vec<&Vec<Value>> = snapshots(&messages)
            .first()
            .map(|s| s.entries.iter().map(|e| &e.key).collect())
            .unwrap_or_default();
        assert!(!keys.is_empty(), "no block requests seen: {messages:?}");
        let mut unique = keys.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), keys.len(), "{keys:?}");
    }

    // The scripts in examples/. They are built into the test binary so that
    // the root tests can load them in a VM that has no copy of the source.
    const EXAMPLES: [(&str, &str); 25] = [
        (
            "bash-commands",
            include_str!("../examples/bash-commands.scry"),
        ),
        ("block-io", include_str!("../examples/block-io.scry")),
        (
            "block-latency",
            include_str!("../examples/block-latency.scry"),
        ),
        (
            "context-switches",
            include_str!("../examples/context-switches.scry"),
        ),
        ("cpu-stacks", include_str!("../examples/cpu-stacks.scry")),
        ("execs", include_str!("../examples/execs.scry")),
        (
            "failed-opens",
            include_str!("../examples/failed-opens.scry"),
        ),
        ("files-read", include_str!("../examples/files-read.scry")),
        (
            "malloc-sizes",
            include_str!("../examples/malloc-sizes.scry"),
        ),
        ("open-calls", include_str!("../examples/open-calls.scry")),
        (
            "open-processes",
            include_str!("../examples/open-processes.scry"),
        ),
        ("opens", include_str!("../examples/opens.scry")),
        ("path-opened", include_str!("../examples/path-opened.scry")),
        (
            "process-lifecycle",
            include_str!("../examples/process-lifecycle.scry"),
        ),
        (
            "read-latency",
            include_str!("../examples/read-latency.scry"),
        ),
        ("read-pairs", include_str!("../examples/read-pairs.scry")),
        ("read-sizes", include_str!("../examples/read-sizes.scry")),
        ("signals", include_str!("../examples/signals.scry")),
        (
            "syscalls-by-process",
            include_str!("../examples/syscalls-by-process.scry"),
        ),
        (
            "syscalls-per-second",
            include_str!("../examples/syscalls-per-second.scry"),
        ),
        ("tcp-sends", include_str!("../examples/tcp-sends.scry")),
        ("tcp-states", include_str!("../examples/tcp-states.scry")),
        ("variables", include_str!("../examples/variables.scry")),
        ("vfs-calls", include_str!("../examples/vfs-calls.scry")),
        ("write-stats", include_str!("../examples/write-stats.scry")),
    ];

    macro_rules! tools {
        ($($name:literal),* $(,)?) => {
            &[$(($name, include_str!(concat!("../examples/tools/", $name, ".scry")))),*]
        };
    }

    const TOOLS: &[(&str, &str)] = tools![
        "bashreadline",
        "biolatency",
        "biolatency-kp",
        "biosnoop",
        "biostacks",
        "bitesize",
        "capable",
        "cpuwalk",
        "dcsnoop",
        "execsnoop",
        "gethostlatency",
        "killsnoop",
        "loads",
        "mdflush",
        "naptime",
        "oomkill",
        "opensnoop",
        "pidpersec",
        "runqlat",
        "runqlen",
        "setuids",
        "ssllatency",
        "sslsnoop",
        "statsnoop",
        "swapin",
        "syncsnoop",
        "syscount",
        "tcpaccept",
        "tcpconnect",
        "tcpdrop",
        "tcplife",
        "tcpretrans",
        "tcpsynbl",
        "threadsnoop",
        "undump",
        "vfscount",
        "vfsstat",
        "writeback",
        "xfsdist",
        "zfsdist",
    ];

    #[test]
    fn lists_and_parses_every_example() {
        check_examples("examples", &EXAMPLES);
        check_examples("examples/tools", TOOLS);
    }

    fn check_examples(dir: &str, examples: &[(&str, &str)]) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter_map(|name| name.strip_suffix(".scry").map(str::to_string))
            .collect();
        on_disk.sort();
        let listed: Vec<&str> = examples.iter().map(|(name, _)| *name).collect();
        assert_eq!(on_disk, listed, "update EXAMPLES or TOOLS");
        for &(name, text) in examples {
            let source = Source::new(name, text).unwrap();
            if let Err(d) = parse(&source) {
                panic!("{}", d.render(&source));
            }
        }
    }

    #[test]
    #[ignore]
    fn tool_examples_attach() {
        let functions = LocalTarget.kernel_functions().unwrap();
        let mut failures = Vec::new();
        for &(name, text) in TOOLS {
            let required: &[&str] = match name {
                "xfsdist" => &[
                    "xfs_file_read_iter",
                    "xfs_file_write_iter",
                    "xfs_file_open",
                    "xfs_file_fsync",
                ],
                "zfsdist" => &["zpl_iter_read", "zpl_iter_write", "zpl_open", "zpl_fsync"],
                "swapin" => &["swap_read_folio"],
                "mdflush" => &["md_flush_request"],
                _ => &[],
            };
            if let Some(missing) = required
                .iter()
                .find(|&&f| !functions.iter().any(|n| n == f))
            {
                eprintln!("skipping {name}, no {missing}");
                continue;
            }
            if name == "tcpdrop"
                && let Lookup::Found(format) = LocalTarget.tracepoint("skb", "kfree_skb")
                && !format.contains(" reason;")
            {
                eprintln!("skipping tcpdrop, kfree_skb lacks a drop reason");
                continue;
            }
            let libs: &[&str] = match name {
                "ssllatency" | "sslsnoop" => &["libssl.so.3", "libcrypto.so.3"],
                "threadsnoop" | "gethostlatency" => &["libc.so.6"],
                "bashreadline" => &["bash"],
                _ => &[],
            };
            if let Some(lib) = libs
                .iter()
                .find(|l| crate::symbols::find_binary(l).is_err())
            {
                eprintln!("skipping {name}, missing {lib}");
                continue;
            }
            let source = Source::new(name, text).unwrap();
            let result = parse(&source)
                .and_then(|script| check(&source, &script, &LocalTarget))
                .and_then(|checked| {
                    // Expanding `vfs_*` in this VM needs a higher limit than
                    // the default.
                    crate::types::check_probe_limit(&checked.script, 256)?;
                    compile(&checked.script, &Options::new(128))
                })
                .map_err(|d| d.render(&source))
                .and_then(|compiled| {
                    let cpus = nr_cpus().unwrap().get();
                    check_map_memory(&compiled, &limits(Duration::from_secs(1)), cpus)
                        .map_err(|e| e.to_string())?;
                    load(&compiled, monotonic_ns()).map_err(|e| format!("{e:#}"))
                });
            if let Err(err) = result {
                failures.push(format!("{name} {err}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    // The tracepoints of the local kernel, either with `bpf_loop` or as if the
    // kernel didn't have it. This way, the verifier of a single kernel checks
    // loops lowered in both ways.
    struct Kernel {
        bpf_loop: bool,
    }

    impl Target for Kernel {
        fn tracepoint(&self, category: &str, name: &str) -> Lookup {
            LocalTarget.tracepoint(category, name)
        }

        fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
            LocalTarget.tracepoints()
        }

        fn btf(&self) -> Result<&crate::btf::Btf, String> {
            LocalTarget.btf()
        }

        fn kernel_functions(&self) -> Result<Vec<String>, String> {
            LocalTarget.kernel_functions()
        }

        fn function_module(&self, function: &str) -> Option<String> {
            LocalTarget.function_module(function)
        }

        fn module_btf(&self, module: &str) -> Result<&crate::btf::Btf, String> {
            LocalTarget.module_btf(module)
        }

        fn has_bpf_loop(&self) -> bool {
            self.bpf_loop && LocalTarget.has_bpf_loop()
        }

        fn has_for_each_map_elem(&self) -> bool {
            LocalTarget.has_for_each_map_elem()
        }
    }

    // Needs root. Loads generated scripts, from the same generator as
    // codegen's property test. They attach to `openat`, and to `vfs_read` with
    // kprobes, fentry and fexit that read its structs. This has the kernel's
    // verifier check the branches, loops, callbacks and struct reads, which
    // `codegen::validate` can't.
    //
    // The verifier can give up on a script with too many paths. scry explains
    // this to the user when it happens, so the test counts such scripts
    // instead of failing. `SCRY_GENERATED_SCRIPTS` sets how many scripts to
    // try.
    #[test]
    #[ignore]
    fn generated_scripts_pass_the_verifier() {
        use proptest::prelude::*;
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        use crate::codegen::strategies::{KERNEL, script};

        let cases: usize = std::env::var("SCRY_GENERATED_SCRIPTS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(200);
        let strategy = (script(&KERNEL), any::<bool>());
        let mut runner = TestRunner::deterministic();
        let (mut loaded, mut refused, mut too_complex, mut callbacks) = (0, 0, 0, 0);
        let mut by_probe = vec![0; KERNEL.probes.len()];
        let mut failures = Vec::new();
        for _ in 0..cases {
            let (text, bpf_loop) = strategy.new_tree(&mut runner).unwrap().current();
            let source = Source::new("-e", text.as_str()).unwrap();
            let compiled = parse(&source)
                .and_then(|script| check(&source, &script, &Kernel { bpf_loop }))
                .and_then(|checked| compile(&checked.script, &Options::new(128)));
            let Ok(compiled) = compiled else {
                refused += 1;
                continue;
            };
            match load(&compiled, monotonic_ns()) {
                Ok(_) => {
                    loaded += 1;
                    for (probe, count) in KERNEL.probes.iter().zip(&mut by_probe) {
                        let block = format!("{} ", probe.attach);
                        if text.lines().any(|line| line.starts_with(&block)) {
                            *count += 1;
                        }
                    }
                    if compiled
                        .object
                        .programs
                        .iter()
                        .any(|p| !p.callbacks.is_empty())
                    {
                        callbacks += 1;
                    }
                }
                Err(err) => match err.downcast_ref::<VerifierRejected>() {
                    Some(rejected) if rejected.too_complex() => {
                        too_complex += 1;
                    }
                    Some(rejected) => {
                        let lines: Vec<&str> = rejected.log.lines().collect();
                        let tail = lines[lines.len().saturating_sub(15)..].join("\n");
                        failures.push(format!("{text}\n{}: {tail}", rejected.error));
                    }
                    None => failures.push(format!("{text}\n{err:#}")),
                },
            }
        }
        eprintln!(
            "{loaded} of {cases} generated scripts loaded, {callbacks} with callbacks; \
             {refused} refused with a diagnostic, {too_complex} too complex for the verifier"
        );
        for (probe, count) in KERNEL.probes.iter().zip(&by_probe) {
            eprintln!("{count:5} with a block on {}", probe.attach);
        }
        assert!(failures.is_empty(), "{}", failures.join("\n\n"));
        assert!(loaded > cases / 2, "too few scripts loaded to mean much");
        assert!(
            by_probe.iter().all(|&count| count > 0),
            "some probes never loaded"
        );
    }

    // Needs root. The kernel's arithmetic gives the same results as
    // `types::evaluate`, which is used for `BEGIN` and `END` blocks in
    // userspace. Each script calculates the same generated expressions twice:
    // in `BEGIN` from constants, and in a probe from the arguments of a system
    // call, which codegen can't fold into constants. `SCRY_ARITHMETIC_SCRIPTS`
    // sets how many scripts to try.
    #[test]
    #[ignore]
    fn kernel_arithmetic_matches_userspace() {
        use proptest::prelude::*;
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        use crate::codegen::strategies::{ARITHMETIC_VARS, arithmetic, arithmetic_input};

        // A system call number that isn't used. The call fails with ENOSYS,
        // but `raw_syscalls:sys_enter` still sees its arguments.
        const CALL: i64 = 4040;
        const EXPRESSIONS: usize = 16;
        let scripts: usize = std::env::var("SCRY_ARITHMETIC_SCRIPTS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(25);
        let pid = std::process::id();
        let strategy = (
            prop::collection::vec(arithmetic(), EXPRESSIONS),
            std::array::from_fn::<_, { ARITHMETIC_VARS.len() }, _>(|_| arithmetic_input()),
        );
        let mut runner = TestRunner::deterministic();
        let (mut compared, mut refused) = (0, Vec::new());
        let mut failures = Vec::new();
        for _ in 0..scripts {
            let (expressions, inputs) = strategy.new_tree(&mut runner).unwrap().current();
            let set = |value: &dyn Fn(usize) -> String| {
                let sets: Vec<String> = ARITHMETIC_VARS
                    .iter()
                    .enumerate()
                    .map(|(i, (var, cast))| format!("{var} = {cast}{};", value(i)))
                    .collect();
                sets.join(" ")
            };
            // Print each value with the side it is from (0 for userspace and 1
            // for the kernel) and the index of its expression.
            let print = |side: u8| {
                let prints: Vec<String> = expressions
                    .iter()
                    .enumerate()
                    .map(|(i, e)| format!("printf(\"%d %d %d\\n\", {side}, {i}, {e});"))
                    .collect();
                prints.join(" ")
            };
            let text = format!(
                "BEGIN {{ {} {} }}\n\
                 tracepoint:raw_syscalls:sys_enter /args.id == {CALL} && pid == {pid}/ {{ {} {} exit(); }}",
                set(&|i| inputs[i].to_string()),
                print(0),
                set(&|i| format!("args.args[{i}]")),
                print(1),
            );
            let source = Source::new("-e", text.as_str()).unwrap();
            let compiled = match parse(&source)
                .and_then(|script| check(&source, &script, &LocalTarget))
                .and_then(|checked| compile(&checked.script, &Options::new(128)))
            {
                Ok(compiled) => compiled,
                Err(diagnostic) => {
                    refused.push(diagnostic.message);
                    continue;
                }
            };
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let worker = {
                let done = std::sync::Arc::clone(&done);
                thread::spawn(move || {
                    wait_for_attach();
                    while !done.load(std::sync::atomic::Ordering::SeqCst) {
                        let [a, b, c, d] = inputs;
                        // SAFETY: the call doesn't exist, so it does nothing.
                        unsafe { libc::syscall(CALL, a, b, c, d, 0u64, 0u64) };
                        thread::sleep(Duration::from_millis(1));
                    }
                })
            };
            let mut messages = Vec::new();
            let result = run(&compiled, &limits(Duration::from_secs(10)), &mut |m| {
                messages.push(m)
            });
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            worker.join().unwrap();
            result.unwrap_or_else(|err| panic!("{err:#}"));
            assert!(
                matches!(finished(&messages).0, StopReason::Exit),
                "the probe never ran: {:?}",
                finished(&messages)
            );
            // Keep the first value printed for each side and expression,
            // because the probe may run again before `exit()` stops it.
            let mut values = std::collections::HashMap::new();
            for args in printfs(&messages) {
                let [Value::Int(side), Value::Int(i), value] = args else {
                    panic!("{args:?}");
                };
                values.entry((*side, *i)).or_insert(value);
            }
            for (i, expression) in expressions.iter().enumerate() {
                let user = values.get(&(0, i as i64));
                let kernel = values.get(&(1, i as i64));
                compared += 1;
                if user.is_none() || user != kernel {
                    failures.push(format!(
                        "{expression}\n  with {inputs:?}: userspace {user:?}, kernel {kernel:?}"
                    ));
                }
            }
        }
        eprintln!(
            "{compared} expressions compared from {} scripts; {} scripts refused",
            scripts - refused.len(),
            refused.len()
        );
        for message in &refused {
            eprintln!("  refused: {message}");
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(refused.len() < scripts / 4, "too many scripts refused");
    }

    // Needs root. Struct reads in every kind of kernel function probe match
    // what the test knows from userspace: the IDs and name of the reading
    // thread, and the inode, mode, size, flags and name of the file. Array
    // indexes include `$z`, which is 0 but not a constant, so the generated
    // code has to check them when the probe runs. Some of them are past the
    // end of the array.
    #[test]
    #[ignore]
    fn struct_reads_match_userspace() {
        use std::io::{Read, Seek};
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        const COUNT: usize = 333;
        let pid = std::process::id();
        let name = format!("scry-struct-{pid}");
        let path = std::env::temp_dir().join(&name);
        std::fs::write(&path, [7u8; 1000]).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        // SAFETY: the file descriptor is open.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        // SAFETY: getppid can't fail.
        let ppid = unsafe { libc::getppid() };

        // This thread reads the file, once the probes are attached.
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tid_sender, tid) = std::sync::mpsc::channel();
        let reader = {
            let done = std::sync::Arc::clone(&done);
            let mut file = file;
            thread::Builder::new()
                .name("scry-rd".to_string())
                .spawn(move || {
                    // SAFETY: gettid can't fail.
                    tid_sender
                        .send(unsafe { libc::syscall(libc::SYS_gettid) })
                        .unwrap();
                    wait_for_attach();
                    let mut buf = [0u8; COUNT];
                    while !done.load(std::sync::atomic::Ordering::SeqCst) {
                        file.rewind().unwrap();
                        file.read_exact(&mut buf).unwrap();
                        thread::sleep(Duration::from_millis(1));
                    }
                })
                .unwrap()
        };
        let tid = tid.recv().unwrap();

        // What a check should print. Strings are compared as bytes, and
        // integers as numbers regardless of their sign.
        enum Expect {
            Int(i128),
            Str(Vec<u8>),
        }
        // The name of a check, the expression that it prints, and the expected
        // value.
        type Check = (String, String, Expect);
        let comm = b"scry-rd";
        let mut comm_bytes = comm.to_vec();
        comm_bytes.resize(16, 0);
        let mut task: Vec<Check> = vec![
            (
                "tgid".into(),
                "curtask->tgid".into(),
                Expect::Int(pid.into()),
            ),
            ("pid".into(), "curtask->pid".into(), Expect::Int(tid.into())),
            ("ppid".into(), "ppid".into(), Expect::Int(ppid.into())),
            (
                "parent".into(),
                "curtask->real_parent->tgid".into(),
                Expect::Int(ppid.into()),
            ),
            (
                "comm".into(),
                "curtask->comm".into(),
                Expect::Str(comm.to_vec()),
            ),
        ];
        // Reading past the end of `comm` gives 0, however far past it is.
        for k in [0u64, 3, 6, 7, 15, 16, 17, 100, 1 << 32, u64::MAX] {
            let byte = usize::try_from(k).ok().and_then(|k| comm_bytes.get(k));
            task.push((
                format!("comm[{k}]"),
                format!("curtask->comm[$z + {k}]"),
                Expect::Int(byte.copied().unwrap_or(0).into()),
            ));
        }
        let dentry = "args.file->f_path.dentry";
        let mut file_checks: Vec<Check> = vec![
            (
                "count".into(),
                "args.count".into(),
                Expect::Int(COUNT as i128),
            ),
            (
                "ino".into(),
                "args.file->f_inode->i_ino".into(),
                Expect::Int(metadata.ino().into()),
            ),
            (
                "cast".into(),
                "((struct file *)(u64)args.file)->f_inode->i_ino".into(),
                Expect::Int(metadata.ino().into()),
            ),
            (
                "mode".into(),
                "args.file->f_inode->i_mode".into(),
                Expect::Int(metadata.mode().into()),
            ),
            (
                "size".into(),
                "args.file->f_inode->i_size".into(),
                Expect::Int(1000),
            ),
            (
                "flags".into(),
                "args.file->f_flags".into(),
                Expect::Int(flags.into()),
            ),
            // FMODE_READ, because the file was opened for reading.
            (
                "read".into(),
                "args.file->f_mode & 1".into(),
                Expect::Int(1),
            ),
            (
                "name".into(),
                format!("str({dentry}->d_name.name)"),
                Expect::Str(name.clone().into_bytes()),
            ),
            (
                "len".into(),
                format!("{dentry}->d_name.len"),
                Expect::Int(name.len() as i128),
            ),
        ];
        // Index a pointer, as in C, up to the NUL at the end of the name.
        for (k, byte) in name.bytes().chain([0]).enumerate() {
            file_checks.push((
                format!("name[{k}]"),
                format!("{dentry}->d_name.name[$z + {k}]"),
                Expect::Int(byte.into()),
            ));
        }
        let retval = (
            "retval".to_string(),
            "retval".to_string(),
            Expect::Int(COUNT as i128),
        );
        let probes: [(&str, Vec<&Check>); 4] = [
            ("kprobe", task.iter().chain(&file_checks).collect()),
            ("fentry", task.iter().chain(&file_checks).collect()),
            (
                "fexit",
                task.iter().chain(&file_checks).chain([&retval]).collect(),
            ),
            ("kretprobe", task.iter().chain([&retval]).collect()),
        ];
        let mut text = String::new();
        for (kind, checks) in &probes {
            text.push_str(&format!(
                "{kind}:vfs_read /pid == {pid} && comm == \"scry-rd\"/ {{ $z = (curtask->tgid != {pid}); "
            ));
            for (check, expr, expect) in checks {
                let format = match expect {
                    Expect::Int(_) => "%d",
                    Expect::Str(_) => "%s",
                };
                text.push_str(&format!(
                    "printf(\"%s %s {format}\\n\", \"{kind}\", \"{check}\", {expr}); "
                ));
            }
            text.push_str("}\n");
        }
        let compiled = compile_with(&text, &LocalTarget, DEFAULT_MAP_ENTRIES);

        let mut messages = Vec::new();
        let result = run(&compiled, &limits(Duration::from_millis(500)), &mut |m| {
            messages.push(m)
        });
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        reader.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        result.unwrap_or_else(|err| panic!("{err:#}"));

        // The first value printed by each probe for each check.
        let mut printed = std::collections::HashMap::new();
        for args in printfs(&messages) {
            let [Value::Str(kind), Value::Str(check), value] = args else {
                panic!("{args:?}");
            };
            printed
                .entry((kind.clone(), check.clone()))
                .or_insert(value);
        }
        let mut failures = Vec::new();
        for (kind, checks) in &probes {
            for (check, expr, expect) in checks {
                let value = printed.get(&(kind.as_bytes().to_vec(), check.as_bytes().to_vec()));
                let matches = match (expect, value) {
                    (Expect::Int(n), Some(Value::Int(v))) => i128::from(*v) == *n,
                    (Expect::Int(n), Some(Value::Uint(v))) => i128::from(*v) == *n,
                    (Expect::Str(s), Some(Value::Str(v))) => v == s,
                    _ => false,
                };
                if !matches {
                    let expected = match expect {
                        Expect::Int(n) => n.to_string(),
                        Expect::Str(s) => String::from_utf8_lossy(s).into_owned(),
                    };
                    failures.push(format!("{kind}: {expr} gave {value:?}, not {expected}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    // Needs root. Every event is either printed or reported as lost, even when
    // there are far more of them than the ring buffer can hold. A thread makes
    // system calls that each print a large record, and `count()`, which can't
    // lose events, counts them in the kernel too. The calls either end before
    // the run does, or are still being made when the time limit stops it. In
    // that case, there are still events in the ring buffer when the probes are
    // detached.
    #[test]
    #[ignore]
    fn reports_every_event_it_loses() {
        const CALLS: u64 = 1_000_000;
        for (calls, duration) in [
            (Some(CALLS), Duration::from_secs(5)),
            (None, Duration::from_millis(500)),
        ] {
            let pid = std::process::id();
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (tid_sender, tid) = std::sync::mpsc::channel();
            let caller = {
                let done = std::sync::Arc::clone(&done);
                thread::spawn(move || {
                    // SAFETY: gettid can't fail.
                    tid_sender
                        .send(unsafe { libc::syscall(libc::SYS_gettid) })
                        .unwrap();
                    wait_for_attach();
                    let mut made = 0;
                    while calls.is_none_or(|calls| made < calls)
                        && !done.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        // SAFETY: getppid can't fail.
                        unsafe { libc::getppid() };
                        made += 1;
                    }
                    made
                })
            };
            let tid = tid.recv().unwrap();
            let compiled = compile_with(
                &format!(
                    "tracepoint:syscalls:sys_enter_getppid /pid == {pid} && tid == {tid}/ {{
                        @fired = count();
                        printf(\"%s %s %s %s\\n\", comm, comm, comm, comm);
                    }}"
                ),
                &LocalTarget,
                DEFAULT_MAP_ENTRIES,
            );
            let limits = Limits {
                max_events: u64::MAX,
                ..limits(duration)
            };
            // There can be millions of events, so count them rather than keep
            // them.
            let (mut messages, mut printed) = (Vec::new(), 0u64);
            let result = run(&compiled, &limits, &mut |m| match m {
                Message::Printf { .. } => printed += 1,
                other => messages.push(other),
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            let made = caller.join().unwrap();
            result.unwrap_or_else(|err| panic!("{err:#}"));

            // The run still stops at its time limit, however fast the events
            // arrive.
            let (reason, elapsed, lost) = finished(&messages);
            assert_eq!(*reason, StopReason::TimeLimit);
            assert!(
                elapsed < duration + Duration::from_secs(1),
                "ran for {elapsed:?}"
            );
            let fired = snapshots(&messages)
                .into_iter()
                .find(|m| m.name == "@fired")
                .map(|m| m.entries[0].value.magnitude())
                .unwrap_or(0);
            eprintln!(
                "{made} calls in {elapsed:?}: {fired} counted, {printed} printed, {lost} reported lost"
            );
            if calls.is_some() {
                assert_eq!(fired, i128::from(made), "the probe missed calls");
            }
            assert!(lost > 0, "nothing was lost, so this tested nothing");
            assert_eq!(
                i128::from(printed + lost),
                fired,
                "{} events were neither printed nor reported lost",
                fired - i128::from(printed + lost)
            );
        }
    }

    // Needs root. The kernel never charges more for a map (`memlock:` in its
    // fdinfo) than our estimate, which is what `--max-map-memory` is checked
    // against. This covers every kind of map that scry makes, with small and
    // large keys and values, and few and many entries.
    #[test]
    #[ignore]
    fn estimates_at_least_the_map_memory_the_kernel_charges() {
        let text = r#"
            let @lru = lruhash(5000);
            let @lru_count = percpulruhash(5000);
            let @lru_small = lruhash(3);
            kprobe:vfs_read {
                @lru[tid] = comm;
                @lru_small[tid] = nsecs;
                @lru_count[tid, comm] = hist(args.count);
                @count[comm] = count();
                @sum[pid, tid] = sum(args.count);
                @avg = avg(args.count);
                @hist[str(args.file->f_path.dentry->d_name.name)] = hist(args.count);
                @lhist = lhist(args.count, 0, 1000, 10);
                @max[cpu] = max(args.count);
                @value[tid] = args.count;
                @text[tid] = comm;
                @stacks[kstack] = count();
                self->start = nsecs;
                printf("%d\n", pid);
            }
            pair read[tid] = kprobe:vfs_write -> kretprobe:vfs_write
            read:end { @write_ns = hist(read.ns); }
        "#;
        let cpus = nr_cpus().unwrap().get() as u32;
        let mut failures = Vec::new();
        for entries in [128, DEFAULT_MAP_ENTRIES, 65536] {
            let compiled = compile_with(text, &LocalTarget, entries);
            let loaded = load(&compiled, monotonic_ns()).unwrap_or_else(|err| panic!("{err:#}"));
            for map in &compiled.object.maps {
                let fd = trampoline::map_fd(loaded.ebpf.map(&map.name).unwrap()).unwrap();
                let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
                let charged: u64 = info
                    .lines()
                    .find_map(|line| line.strip_prefix("memlock:"))
                    .and_then(|n| n.trim().parse().ok())
                    .unwrap_or_else(|| panic!("no memlock in {info}"));
                let estimated = map.estimated_memory(cpus);
                eprintln!(
                    "{entries:>6} entries, {:>12} {:?} key {} value {} x {}: estimated {estimated}, charged {charged}",
                    map.name, map.kind, map.key_size, map.value_size, map.max_entries
                );
                if estimated < charged {
                    failures.push(format!(
                        "{} ({:?}, {entries} entries): estimated {estimated}, charged {charged}",
                        map.name, map.kind
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    // Needs root. Codegen counts each instruction that a jump spans at the
    // most slots the kernel may grow it to after verifying. This test uses
    // statements with many of the instructions that grow: map lookups, other
    // helpers, and division by a register. For each, it finds the longest jump
    // over a block with a predicate that codegen allows, and loads it. The
    // kernel refuses the program if any instruction grew by more than was
    // counted.
    #[test]
    #[ignore]
    fn the_longest_jumps_codegen_allows_still_load() {
        let script = |statement: &str, repeats: usize| {
            format!(
                "tracepoint:syscalls:sys_enter_openat /pid == 1/ {{ $x = 1; {} }}",
                statement.repeat(repeats)
            )
        };
        let compiles = |text: &str| {
            let source = Source::new("-e", text).unwrap();
            parse(&source)
                .and_then(|script| check(&source, &script, &LocalTarget))
                .and_then(|checked| compile(&checked.script, &Options::new(128)))
        };
        for statement in [
            "@v = 1; ",
            "@m[$x] = nsecs; ",
            "$x = $x / (pid | 1); ",
            "$x = $x % (tid | 1) + cpu; ",
        ] {
            // The most repeats that compile are between `fits` and `too_many`.
            let (mut fits, mut too_many) = (1, 1);
            while compiles(&script(statement, too_many)).is_ok() {
                fits = too_many;
                too_many *= 2;
            }
            while too_many - fits > 1 {
                let middle = (fits + too_many) / 2;
                if compiles(&script(statement, middle)).is_ok() {
                    fits = middle;
                } else {
                    too_many = middle;
                }
            }
            let err = compiles(&script(statement, too_many)).unwrap_err();
            assert_eq!(err.code, crate::syntax::diagnostic::Code::ProgramTooLarge);
            let compiled = compiles(&script(statement, fits)).unwrap();
            let slots: usize = compiled.object.programs[0]
                .insns
                .iter()
                .map(Insn::slots)
                .sum();
            eprintln!("{statement:?}: {fits} repeats, {slots} slots");
            if let Err(err) = load(&compiled, monotonic_ns()) {
                let log = match err.downcast_ref::<VerifierRejected>() {
                    Some(rejected) => rejected
                        .log
                        .lines()
                        .rev()
                        .take(5)
                        .collect::<Vec<_>>()
                        .join("\n"),
                    None => format!("{err:#}"),
                };
                panic!("{statement:?} repeated {fits} times: {log}");
            }
        }
    }

    // Needs root. Loads and runs every example briefly.
    #[test]
    #[ignore]
    fn every_example_runs() {
        for (name, text) in EXAMPLES {
            let compiled = compile_with(text, &LocalTarget, DEFAULT_MAP_ENTRIES);
            let mut messages = Vec::new();
            run(&compiled, &limits(Duration::from_millis(300)), &mut |m| {
                messages.push(m)
            })
            .unwrap_or_else(|err| panic!("{name}: {err:#}"));
            let (reason, _, _) = finished(&messages);
            assert_eq!(*reason, StopReason::TimeLimit, "{name}");
        }
    }

    // Needs root. Compares every kind of string in the kernel: literals,
    // variables, strings read with `str()`, `comm` and `char[16]` arguments.
    #[test]
    #[ignore]
    fn compares_strings_in_the_kernel() {
        let path = "/scry-test/missing";
        let compiled = compile_with(
            &format!(
                r#"tracepoint:syscalls:sys_enter_openat /comm == "scry-opener"/ {{
                     $p = str(args.filename);
                     @[$p == "{path}", str(args.filename) == "{path}",
                       str(args.filename, 8) == "{path}", $p == "/scry-test/missin",
                       $p != "{path}2", $p == str(args.filename), comm == $p,
                       "ab" == "ab", "ab" == "abc"] = count();
                     printf("%s %s\n", "literal", $p);
                 }}
                 tracepoint:sched:sched_switch /args.prev_comm == "scry-opener"/ {{
                     @switched = count();
                 }}"#
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let opener = thread::Builder::new()
            .name("scry-opener".to_string())
            .spawn(move || {
                wait_for_attach();
                for _ in 0..50 {
                    let path = c"/scry-test/missing";
                    unsafe {
                        libc::syscall(
                            libc::SYS_openat,
                            libc::AT_FDCWD,
                            path.as_ptr(),
                            libc::O_RDONLY,
                        )
                    };
                    thread::sleep(Duration::from_millis(5));
                }
            })
            .unwrap();
        let messages = run_briefly(&compiled);
        opener.join().unwrap();
        let snapshot = |name: &str| {
            *snapshots(&messages)
                .iter()
                .find(|s| s.name == name)
                .unwrap()
        };
        let keys: Vec<&Vec<Value>> = snapshot("@").entries.iter().map(|e| &e.key).collect();
        let expected: Vec<Value> = [1, 1, 0, 0, 1, 1, 0, 1, 0].map(Value::Int).to_vec();
        // A page that hasn't been faulted in yet reads as "", so allow that
        // key too.
        assert!(keys.contains(&&expected), "{keys:?}");
        assert!(
            printfs(&messages)
                .contains(&&[Value::Str(b"literal".to_vec()), Value::Str(path.into())][..]),
            "{messages:?}"
        );
        let Aggregate::Count(switched) = snapshot("@switched").entries[0].value else {
            panic!()
        };
        assert!(switched > 10, "{switched}");
    }

    // Needs root. Without a time limit, a run with nothing to wait for stops
    // after BEGIN, and a run with an interval continues until `exit()`.
    #[test]
    #[ignore]
    fn runs_without_a_time_limit() {
        let unlimited = Limits {
            duration: None,
            ..limits(Duration::from_secs(1))
        };
        let run_messages = |text: &str| {
            let compiled = compile_with(text, &LocalTarget, DEFAULT_MAP_ENTRIES);
            let mut messages = Vec::new();
            run(&compiled, &unlimited, &mut |m| messages.push(m)).unwrap();
            messages
        };
        let messages = run_messages("BEGIN { printf(\"hi\\n\"); }");
        assert_eq!(*finished(&messages).0, StopReason::NothingToTrace);
        assert_eq!(printfs(&messages).len(), 1);

        let messages = run_messages(
            "tracepoint:raw_syscalls:sys_enter { @n = count(); } interval:ms:200 { exit(); }",
        );
        let (reason, elapsed, _) = finished(&messages);
        assert_eq!(*reason, StopReason::Exit);
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }

    // Needs root. Reads `char[16]` and `int` arguments. When a thread is
    // switched out, `prev_comm` and `prev_pid` describe the current thread.
    #[test]
    #[ignore]
    fn reads_char_array_arguments() {
        let compiled = compile_with(
            "tracepoint:sched:sched_switch /args.prev_pid == tid/ { @[args.prev_comm, comm, args.prev_pid - tid] = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        let entries = &snapshots(&messages)[0].entries;
        assert!(!entries.is_empty());
        for entry in entries {
            assert_eq!(entry.key[0], entry.key[1], "{entry:?}");
            assert_eq!(entry.key[2], Value::Int(0), "{entry:?}");
        }
    }

    // Needs root. Reads a `const char *` in kernel memory. There may be no
    // IPIs during the run, so this only checks the strings it does read.
    #[test]
    #[ignore]
    fn reads_kernel_string_arguments() {
        if !matches!(LocalTarget.tracepoint("ipi", "ipi_entry"), Lookup::Found(_)) {
            eprintln!("skipped: this kernel has no ipi:ipi_entry tracepoint");
            return;
        }
        let compiled = compile_with(
            "tracepoint:ipi:ipi_entry { @[str(args.reason)] = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        for snapshot in snapshots(&messages) {
            for entry in &snapshot.entries {
                let [Value::Str(reason)] = &entry.key[..] else {
                    panic!("{entry:?}")
                };
                assert!(reason.ends_with(b"interrupts"), "{entry:?}");
            }
        }
    }

    // Needs root. Aggregates values from our own system calls. The exact
    // values vary, but they must agree with each other.
    #[test]
    #[ignore]
    fn aggregates_values_in_the_kernel() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{
                     @count = count(); @ones = sum(1); @sum = sum(args.id);
                     @min = min(args.id); @max = max(args.id); @neg = min(-args.id);
                     @avg = avg(args.id); @umax = max(tid - tid); @by_tid[tid] = max(args.id);
                     @stats = stats(args.id);
                 }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        let value = |name: &str| -> Aggregate {
            let snapshot = snapshots(&messages)
                .into_iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("no {name} in {messages:?}"));
            snapshot.entries[0].value.clone()
        };
        let Aggregate::Count(count) = value("@count") else {
            panic!()
        };
        assert!(count > 100, "{count}");
        assert_eq!(value("@ones"), Aggregate::Sum(Value::Int(count as i64)));
        let (Aggregate::Min(Value::Int(min)), Aggregate::Max(Value::Int(max))) =
            (value("@min"), value("@max"))
        else {
            panic!()
        };
        assert!(0 <= min && min < max && max < 1000, "{min} {max}");
        assert_eq!(value("@neg"), Aggregate::Min(Value::Int(-max)));
        let Aggregate::Avg {
            average: Value::Int(avg),
            count: avg_count,
        } = value("@avg")
        else {
            panic!()
        };
        assert!(min <= avg && avg <= max, "{min} {avg} {max}");
        let Aggregate::Stats {
            count: stats_count,
            average: Value::Int(stats_avg),
            total: Value::Int(total),
        } = value("@stats")
        else {
            panic!()
        };
        assert!(stats_count > 100 && min <= stats_avg && stats_avg <= max);
        assert_eq!(total / stats_count as i64, stats_avg);
        assert_eq!(avg_count, count);
        let Aggregate::Sum(Value::Int(sum)) = value("@sum") else {
            panic!()
        };
        assert_eq!(sum / count as i64, avg);
        assert_eq!(value("@umax"), Aggregate::Max(Value::Uint(0)));
        assert!(matches!(value("@by_tid"), Aggregate::Max(Value::Int(n)) if n <= max));
    }

    // Needs root. For constants, the kernel picks the same histogram bucket as
    // `hist_bucket`. A histogram of system call numbers counts every call.
    #[test]
    #[ignore]
    fn buckets_histograms_in_the_kernel() {
        let pid = std::process::id();
        let values: [(&str, u64, bool); 9] = [
            ("0", 0, true),
            ("1", 1, true),
            ("3", 3, true),
            ("4", 4, true),
            ("1023", 1023, true),
            ("1024", 1024, true),
            ("-5", -5i64 as u64, true),
            ("18446744073709551615", u64::MAX, false),
            ("9223372036854775807", i64::MAX as u64, true),
        ];
        let mut script = format!(
            "tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ @n = count(); @ids = hist(args.id); @by_tid[tid] = hist(args.id); "
        );
        for (i, (text, _, _)) in values.iter().enumerate() {
            script.push_str(&format!("@h{i} = hist({text}); "));
        }
        script.push('}');
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let messages = run_briefly(&compiled);
        let value = |name: &str| -> Aggregate {
            let snapshot = snapshots(&messages)
                .into_iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("no {name} in {messages:?}"));
            snapshot.entries[0].value.clone()
        };
        let Aggregate::Count(count) = value("@n") else {
            panic!()
        };
        for (i, (text, n, signed)) in values.iter().enumerate() {
            let expected = protocol::Bucket {
                index: crate::codegen::lower::hist_bucket(*n, *signed),
                count,
            };
            assert_eq!(
                value(&format!("@h{i}")),
                Aggregate::Hist(vec![expected]),
                "{text}"
            );
        }
        // The histograms of all our threads together count every call.
        for name in ["@ids", "@by_tid"] {
            let snapshot = snapshots(&messages)
                .into_iter()
                .find(|s| s.name == name)
                .unwrap();
            let total: u64 = snapshot
                .entries
                .iter()
                .flat_map(|e| match &e.value {
                    Aggregate::Hist(buckets) => buckets.iter().map(|b| b.count),
                    other => panic!("{other:?}"),
                })
                .sum();
            assert_eq!(total, count, "{name}");
        }
    }

    fn snapshots(messages: &[Message]) -> Vec<&MapSnapshot> {
        messages
            .iter()
            .filter_map(|m| match m {
                Message::Map(snapshot) => Some(snapshot),
                _ => None,
            })
            .collect()
    }

    // Needs root. A kprobe reads the arguments of a kernel function, and a
    // kretprobe its return value. A thread reads 777 bytes at a time from
    // /dev/zero, so vfs_read is called with a count of 777 and returns 777.
    #[test]
    #[ignore]
    fn reads_kernel_function_arguments() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "kprobe:vfs_read /pid == {pid} && args.count == 777/ {{ @calls[args.file != 0] = count(); }}
                 kretprobe:vfs_read /pid == {pid} && retval == 777/ {{ @returns = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let worker = {
            let reads = std::sync::Arc::clone(&reads);
            thread::spawn(move || {
                use std::io::Read;
                let mut zero = std::fs::File::open("/dev/zero").unwrap();
                let mut buf = [0u8; 777];
                // Start once the probes are attached, and stop before the run
                // does.
                wait_for_attach();
                let deadline = Instant::now() + Duration::from_millis(200);
                while Instant::now() < deadline {
                    zero.read_exact(&mut buf).unwrap();
                    reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
        };
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let reads = reads.load(std::sync::atomic::Ordering::Relaxed);
        assert!(reads > 100, "only {reads} reads");
        let maps = snapshots(&messages);
        let value = |name: &str| {
            let map = maps
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{messages:?}"));
            assert_eq!(map.entries.len(), 1, "{map:?}");
            (&map.entries[0].key, map.entries[0].value.magnitude())
        };
        // Every read was counted, with a non-null file pointer.
        let (key, calls) = value("@calls");
        assert_eq!(key, &[Value::Int(1)]);
        assert_eq!(calls, i128::from(reads));
        assert_eq!(value("@returns").1, i128::from(reads));
    }

    // Needs root. A struct cast reads the same member as the typed path does,
    // and integer casts mask or extend their value.
    #[test]
    #[ignore]
    fn casts_in_the_kernel() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "kprobe:vfs_read /pid == {pid}/ {{
                    @[((struct file *)(u64)args.file)->f_inode->i_ino == args.file->f_inode->i_ino,
                      (s8)(pid * 0 + 255), (u16)(pid * 0 + 0x12345)] = count();
                }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            let _ = std::fs::read("/proc/self/stat");
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let keys: Vec<_> = maps[0].entries.iter().map(|e| e.key.clone()).collect();
        assert!(!keys.is_empty(), "{messages:?}");
        assert!(
            keys.iter()
                .all(|k| k == &[Value::Int(1), Value::Int(-1), Value::Uint(0x2345)]),
            "{keys:?}"
        );
    }

    // Needs root. Values assigned to maps are shared between CPUs, and can be
    // read by a later probe and then deleted. This is how a script measures
    // latency by hand.
    #[test]
    #[ignore]
    fn keeps_values_in_maps() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "tracepoint:syscalls:sys_enter_getppid /pid == {pid}/ {{ @start[tid] = nsecs; @last = tid; @calls[tid] = @calls[tid] + 1; }}
                 tracepoint:syscalls:sys_exit_getppid /pid == {pid} && @start[tid] != 0/ {{
                     @ok[nsecs - @start[tid] < 1000000000] = count();
                     delete(@start[tid]);
                 }}
                 tracepoint:syscalls:sys_exit_getppid /@calls[tid] != 0/ {{ @exits = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let tid = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
            // SAFETY: gettid has no preconditions.
            unsafe { libc::gettid() }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        let tid = tid.join().unwrap() as u64;
        let maps = snapshots(&messages);
        let entries = |name: &str| -> Vec<(Vec<Value>, Aggregate)> {
            maps.iter()
                .find(|m| m.name == name)
                .map(|m| {
                    m.entries
                        .iter()
                        .map(|e| (e.key.clone(), e.value.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(entries("@ok"), [(vec![Value::Int(1)], Aggregate::Count(3))]);
        // This map is read in a predicate, in a block that needs no scratch
        // otherwise.
        assert_eq!(entries("@exits"), [(vec![], Aggregate::Count(3))]);
        // Every start was deleted, so the map is empty and not printed.
        assert_eq!(entries("@start"), []);
        assert_eq!(
            entries("@last"),
            [(vec![], Aggregate::Value(Value::Uint(tid)))]
        );
        assert_eq!(
            entries("@calls"),
            [(vec![Value::Uint(tid)], Aggregate::Value(Value::Int(3)))]
        );
    }

    // Needs root. The identity builtins match what this process knows about
    // itself, and the time builtins agree with each other.
    #[test]
    #[ignore]
    fn reads_time_and_identity_builtins() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "tracepoint:syscalls:sys_enter_getppid /pid == {pid}/ {{
                    @ids[uid, gid, ppid, curtask->tgid] = count();
                    @checks[cgroup != 0, elapsed > 0, elapsed < 60000000000, nsecs > elapsed] = count();
                }}
                kprobe:vfs_read /pid == {pid}/ {{ @funcs[func] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
            let _ = std::fs::read("/proc/self/stat");
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let keys = |name: &str| -> Vec<Vec<Value>> {
            maps.iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{messages:?}"))
                .entries
                .iter()
                .map(|e| e.key.clone())
                .collect()
        };
        // SAFETY: these have no preconditions.
        let (uid, gid, ppid) = unsafe { (libc::getuid(), libc::getgid(), libc::getppid()) };
        assert_eq!(
            keys("@ids"),
            [vec![
                Value::Uint(uid.into()),
                Value::Uint(gid.into()),
                Value::Int(ppid.into()),
                Value::Int(pid.into()),
            ]]
        );
        assert_eq!(keys("@checks"), [vec![Value::Int(1); 4]]);
        assert_eq!(keys("@funcs"), [vec![Value::Str(b"vfs_read".to_vec())]]);
    }

    // Needs root. A `profile` probe fires on every CPU, and `cpu` gives the
    // number of the CPU that it is on.
    #[test]
    #[ignore]
    fn samples_every_cpu() {
        let compiled = compile_with(
            "profile:hz:100 { @samples = count(); @cpus[cpu] = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(500)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        let maps = snapshots(&messages);
        let cpus = aya::util::online_cpus().unwrap();
        let map = |name: &str| {
            maps.iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{messages:?}"))
        };
        // There should be about 50 for each CPU. Allow for a slow start.
        let samples = map("@samples").entries[0].value.magnitude();
        assert!(
            samples >= 10 * cpus.len() as i128,
            "{samples} samples on {} CPUs",
            cpus.len()
        );
        let seen: Vec<u64> = map("@cpus")
            .entries
            .iter()
            .map(|e| match e.key[..] {
                [Value::Uint(cpu)] => cpu,
                ref other => panic!("{other:?}"),
            })
            .collect();
        assert!(
            seen.iter().all(|cpu| cpus.contains(&(*cpu as u32))),
            "{seen:?}"
        );
        assert_eq!(seen.len(), cpus.len(), "{seen:?}");
    }

    // Needs root. Stacks are recorded in the kernel and their frames are named
    // here. This checks the kernel stack of a read, and the user stack of a
    // uprobe in this test binary.
    #[test]
    #[ignore]
    fn names_stack_frames() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let compiled = compile_with(
            &format!(
                "kprobe:vfs_read /pid == {pid} && args.count == 333/ {{ @k[kstack] = count(); }}
                 uprobe:{exe}:scry_uprobe_target /pid == {pid}/ {{ @u[ustack] = count(); }}
                 pair nested call[tid] = uprobe:{exe}:scry_uprobe_target /pid == {pid}/
                     with {{ caller = ustack }} -> uretprobe:{exe}:scry_uprobe_target
                 call:end {{ @kept[call.caller] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            use std::io::Read;
            let target: extern "C" fn(u64, *const u8) -> u64 =
                std::hint::black_box(scry_uprobe_target);
            let mut zero = std::fs::File::open("/dev/zero").unwrap();
            let mut buf = [0u8; 333];
            wait_for_attach();
            for _ in 0..20 {
                zero.read_exact(&mut buf).unwrap();
                target(1, c"x".as_ptr().cast());
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        // Returns the stacks in a map, after checking that every call was
        // counted. Once the compiler has unrolled the loop, the uprobe target
        // can be called from several places in it.
        let stacks = |name: &str| -> Vec<Vec<String>> {
            let map = maps
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{messages:?}"));
            let total: i128 = map.entries.iter().map(|e| e.value.magnitude()).sum();
            assert_eq!(total, 20, "{map:?}");
            map.entries
                .iter()
                .map(|e| match &e.key[..] {
                    [Value::Stack { frames, lost: None }] => frames.clone(),
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        for kernel in stacks("@k") {
            assert!(kernel[0].starts_with("vfs_read+"), "{kernel:?}");
            assert!(kernel.iter().any(|f| f.contains("sys_read")), "{kernel:?}");
        }
        for user in stacks("@u").into_iter().chain(stacks("@kept")) {
            assert!(user[0].starts_with("scry_uprobe_target+0x0 ("), "{user:?}");
            assert!(user[0].ends_with(&format!("({exe})")), "{user:?}");
        }
    }

    // This isn't a test by itself. `names_stacks_of_processes_that_exit` runs
    // it in a child process, where it calls the uprobe target and then stays
    // alive for a little longer than the interval between scans for processes.
    #[test]
    #[ignore]
    fn exiting_process_helper() {
        if std::env::var_os("SCRY_EXITING_CHILD").is_none() {
            return;
        }
        let target: extern "C" fn(u64, *const u8) -> u64 = std::hint::black_box(scry_uprobe_target);
        target(7, c"child".as_ptr().cast());
        thread::sleep(PROCESS_SCAN_INTERVAL + Duration::from_millis(500));
    }

    // Needs root. If a process exits before the run ends, the frames of its
    // user stacks are still named, from the memory map that was read while it
    // was running.
    #[test]
    #[ignore]
    fn names_stacks_of_processes_that_exit() {
        let exe = std::env::current_exe().unwrap();
        let path = exe.to_str().unwrap();
        let compiled = compile_with(
            &format!(
                "uprobe:{path}:scry_uprobe_target /args.arg0 == 7/ {{ @[ustack] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let child = thread::spawn(move || {
            wait_for_attach();
            let status = std::process::Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "runtime::tests::exiting_process_helper",
                ])
                .env("SCRY_EXITING_CHILD", "1")
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        });
        let mut messages = Vec::new();
        let run_for = PROCESS_SCAN_INTERVAL * 3;
        run(&compiled, &limits(run_for), &mut |m| messages.push(m))
            .unwrap_or_else(|err| panic!("{err:#}"));
        child.join().unwrap();
        let maps = snapshots(&messages);
        let [Value::Stack { frames, lost: None }] = &maps[0].entries[0].key[..] else {
            panic!("{messages:?}")
        };
        assert!(
            frames[0].starts_with("scry_uprobe_target+0x0 ("),
            "{frames:?}"
        );
    }

    // A USDT probe `scry:test` in this test binary, in the form written by
    // `sys/sdt.h`: a nop at the location of the probe, and a note with its
    // address and arguments. The third argument is in memory, at the address
    // in a register.
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn scry_usdt_site(a: u64, b: i32, c: &i64) {
        // SAFETY: a nop, and data in a note section that isn't loaded.
        unsafe {
            std::arch::asm!(
                "990: nop",
                ".pushsection .note.stapsdt,\"\",@note",
                ".balign 4",
                ".4byte 992f-991f, 994f-993f, 3",
                "991: .asciz \"stapsdt\"",
                "992: .balign 4",
                "993: .8byte 990b",
                ".8byte 0",
                ".8byte 0",
                ".asciz \"scry\"",
                ".asciz \"test\"",
                ".asciz \"8@{a} -4@{b:e} -8@({c})\"",
                "994: .balign 4",
                ".popsection",
                a = in(reg) a,
                b = in(reg) b,
                c = in(reg) c,
                options(att_syntax, nostack, readonly, preserves_flags),
            );
        }
    }

    // The same probe on aarch64, where `sys/sdt.h` writes operands as `x0`,
    // `w1` and `[x2]`.
    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    fn scry_usdt_site(a: u64, b: i32, c: &i64) {
        // SAFETY: a nop, and data in a note section that isn't loaded.
        unsafe {
            std::arch::asm!(
                "990: nop",
                ".pushsection .note.stapsdt,\"\",%note",
                ".balign 4",
                ".4byte 992f-991f, 994f-993f, 3",
                "991: .asciz \"stapsdt\"",
                "992: .balign 4",
                "993: .8byte 990b",
                ".8byte 0",
                ".8byte 0",
                ".asciz \"scry\"",
                ".asciz \"test\"",
                ".asciz \"8@{a} -4@{b:w} -8@[{c}]\"",
                "994: .balign 4",
                ".popsection",
                a = in(reg) a,
                b = in(reg) b,
                c = in(reg) c,
                options(nostack, readonly, preserves_flags),
            );
        }
    }

    // Needs root. The arguments of a USDT probe are read from the places given
    // in its note, which are registers and memory.
    #[test]
    #[ignore]
    fn reads_usdt_arguments() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let compiled = compile_with(
            &format!(
                "usdt:{exe}:scry:test /pid == {pid}/ {{ @[args.arg0, args.arg1, args.arg2] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            let value = std::hint::black_box(-1234i64);
            for _ in 0..10 {
                scry_usdt_site(std::hint::black_box(5), std::hint::black_box(-3), &value);
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let entries: Vec<_> = maps[0]
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.magnitude()))
            .collect();
        assert_eq!(
            entries,
            [(vec![Value::Uint(5), Value::Int(-3), Value::Int(-1234)], 10)]
        );
    }

    // A variable that a USDT probe refers to relative to `%rip`, as compilers
    // do for a static variable.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(no_mangle)]
    #[used]
    static SCRY_USDT_VARIABLE: [i64; 2] = [77, -2];

    // A USDT probe `scry:operands`. One argument is in a variable, which is
    // found through the file's symbols, and one is at an indexed address.
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn scry_usdt_operands(array: &[i32; 4], index: u64) {
        // SAFETY: a nop, and data in a note section that isn't loaded.
        unsafe {
            std::arch::asm!(
                "990: nop",
                ".pushsection .note.stapsdt,\"\",@note",
                ".balign 4",
                ".4byte 992f-991f, 994f-993f, 3",
                "991: .asciz \"stapsdt\"",
                "992: .balign 4",
                "993: .8byte 990b",
                ".8byte 0",
                ".8byte 0",
                ".asciz \"scry\"",
                ".asciz \"operands\"",
                ".asciz \"-8@{v}(%rip) -4@8+{v}(%rip) -4@4({base},{index},4)\"",
                "994: .balign 4",
                ".popsection",
                v = sym SCRY_USDT_VARIABLE,
                base = in(reg) array,
                index = in(reg) index,
                options(att_syntax, nostack, readonly, preserves_flags),
            );
        }
    }

    // Needs root. Reads USDT arguments from a variable relative to `%rip`, and
    // from `disp(%base,%index,scale)`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore]
    fn reads_usdt_variables_and_indexed_arguments() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let compiled = compile_with(
            &format!(
                "usdt:{exe}:scry:operands /pid == {pid}/ {{ @[args.arg0, args.arg1, args.arg2] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            let array = std::hint::black_box([10, 20, 30, -40]);
            for _ in 0..10 {
                scry_usdt_operands(&array, std::hint::black_box(2));
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let entries: Vec<_> = maps[0]
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.magnitude()))
            .collect();
        assert_eq!(
            entries,
            [(vec![Value::Int(77), Value::Int(-2), Value::Int(-40)], 10)]
        );
    }

    // The semaphore of a USDT probe `scry:guarded`, in the form written by
    // `sys/sdt.h`: a u16 in `.probes`, whose address is in the note. The
    // program checks it before it reaches the probe.
    #[unsafe(link_section = ".probes")]
    #[used]
    static SCRY_SEMAPHORE: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    // The way that `sys/sdt.h` writes a register in a note: `%rdi` on x86_64,
    // `x0` on aarch64. Rust's x86 asm uses Intel syntax, which leaves out the
    // `%`.
    #[cfg(target_arch = "x86_64")]
    macro_rules! usdt_register {
        () => {
            "%"
        };
    }
    #[cfg(target_arch = "aarch64")]
    macro_rules! usdt_register {
        () => {
            ""
        };
    }

    #[inline(never)]
    fn scry_guarded_site(a: u64) {
        // SAFETY: a nop, and data in a note section that isn't loaded.
        unsafe {
            std::arch::asm!(
                "990: nop",
                ".pushsection .note.stapsdt,\"\",%note",
                ".balign 4",
                ".4byte 992f-991f, 994f-993f, 3",
                "991: .asciz \"stapsdt\"",
                "992: .balign 4",
                "993: .8byte 990b",
                ".8byte 0",
                ".8byte {semaphore}",
                ".asciz \"scry\"",
                ".asciz \"guarded\"",
                concat!(".asciz \"8@", usdt_register!(), "{a}\""),
                "994: .balign 4",
                ".popsection",
                a = in(reg) a,
                semaphore = sym SCRY_SEMAPHORE,
                options(nostack, readonly, preserves_flags),
            );
        }
    }

    // Needs root. While a guarded USDT probe is attached, the kernel keeps its
    // semaphore raised, so the program reaches the probe. The kernel lowers it
    // again when the probe is detached.
    #[test]
    #[ignore]
    fn raises_usdt_semaphores() {
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let compiled = compile_with(
            &format!("usdt:{exe}:scry:guarded /pid == {pid}/ {{ @[args.arg0] = count(); }}"),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        assert_eq!(SCRY_SEMAPHORE.load(Ordering::Relaxed), 0);
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let fired = std::sync::Arc::new(AtomicU32::new(0));
        let worker = thread::spawn({
            let (stop, fired) = (stop.clone(), fired.clone());
            move || {
                while !stop.load(Ordering::Relaxed) {
                    if SCRY_SEMAPHORE.load(Ordering::Relaxed) > 0 {
                        scry_guarded_site(std::hint::black_box(7));
                        fired.fetch_add(1, Ordering::Relaxed);
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        assert_eq!(
            SCRY_SEMAPHORE.load(Ordering::Relaxed),
            0,
            "lowered on detach"
        );
        let fired = fired.load(Ordering::Relaxed);
        assert!(fired > 10, "the semaphore was raised for {fired} calls");
        let maps = snapshots(&messages);
        let entries: Vec<_> = maps[0]
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.magnitude()))
            .collect();
        // Calls made after the probe is detached and before the semaphore is
        // lowered aren't counted.
        let [(key, count)] = &entries[..] else {
            panic!("{entries:?}")
        };
        assert_eq!(key, &[Value::Uint(7)]);
        assert!(
            *count > 10 && *count <= i128::from(fired),
            "{count} of {fired}"
        );
    }

    // The function in this test binary that the uprobe tests trace.
    #[inline(never)]
    #[unsafe(no_mangle)]
    extern "C" fn scry_uprobe_target(n: u64, name: *const u8) -> u64 {
        std::hint::black_box(name);
        std::hint::black_box(n) * 2
    }

    // Needs root. A uprobe reads a function's arguments, including strings in
    // user memory, and a uretprobe its return value.
    #[test]
    #[ignore]
    fn traces_user_functions() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let compiled = compile_with(
            &format!(
                "uprobe:{exe}:scry_uprobe_target /pid == {pid}/ {{ @calls[args.arg0, str(args.arg1)] = count(); }}
                 uretprobe:{exe}:scry_uprobe_* /pid == {pid}/ {{ @returns[retval] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            let target: extern "C" fn(u64, *const u8) -> u64 =
                std::hint::black_box(scry_uprobe_target);
            wait_for_attach();
            for _ in 0..30 {
                assert_eq!(target(21, c"hello uprobe".as_ptr().cast()), 42);
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let entry = |name: &str| {
            let map = maps
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{messages:?}"));
            assert_eq!(map.entries.len(), 1, "{map:?}");
            (map.entries[0].key.clone(), map.entries[0].value.magnitude())
        };
        assert_eq!(
            entry("@calls"),
            (
                vec![Value::Uint(21), Value::Str(b"hello uprobe".to_vec())],
                30
            )
        );
        assert_eq!(entry("@returns"), (vec![Value::Int(42)], 30));
    }

    // Needs root. Probes inside a function work at the start of every
    // instruction: the program continues to run correctly, and its registers
    // can be read. The kernel itself refuses a kprobe at any other address.
    #[test]
    #[ignore]
    fn traces_inside_functions() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let table = crate::symbols::SymbolTable::read(&exe).unwrap();
        let function = table.function("scry_uprobe_target").unwrap();
        let data = std::fs::read(&exe).unwrap();
        let starts: Vec<u64> = (1..function.size)
            .filter(|at| crate::instructions::check(&data, &table, function.address + at).is_ok())
            .collect();
        assert!(!starts.is_empty(), "{function:?}");
        let mut probes: Vec<String> = starts
            .iter()
            .map(|at| format!("uprobe:{}:scry_uprobe_target+{at}", exe.display()))
            .collect();
        probes.push(format!("uprobe:{}:{:#x}", exe.display(), function.address));
        let script = format!(
            "{} /pid == {pid}/ {{ @[probe, reg(\"{}\") != 0] = count(); }}",
            probes.join(", "),
            if cfg!(target_arch = "x86_64") {
                "rip"
            } else {
                "pc"
            },
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let worker = thread::spawn(|| {
            let target: extern "C" fn(u64, *const u8) -> u64 =
                std::hint::black_box(scry_uprobe_target);
            wait_for_attach();
            for _ in 0..30 {
                assert_eq!(target(21, c"hello uprobe".as_ptr().cast()), 42);
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let at_entry = maps[0]
            .entries
            .iter()
            .find(|e| matches!(&e.key[0], Value::Str(name) if name.windows(3).any(|w| w == b":0x")))
            .unwrap_or_else(|| panic!("{maps:?}"));
        assert_eq!(at_entry.value.magnitude(), 30);
        assert!(maps[0].entries.len() > 1, "inside it too: {maps:?}");
        assert!(maps[0].entries.iter().all(|e| e.key[1] == Value::Int(1)));

        // Try every offset in the first bytes of a kernel function. The kernel
        // accepts the ones at the start of an instruction and refuses the
        // others.
        let mut refused = 0;
        let mut taken = 0;
        for at in 0..12 {
            let script = format!("kprobe:vfs_read+{at} /pid == 1/ {{ @ = count(); }}");
            let source = crate::syntax::span::Source::new("-e", &script).unwrap();
            let parsed = crate::syntax::parser::parse(&source).unwrap();
            // On arm64, the checker refuses these before that.
            let Ok(checked) = crate::types::check(&source, &parsed, &LocalTarget) else {
                refused += 1;
                continue;
            };
            assert!(checked.warnings.is_empty(), "{:?}", checked.warnings);
            let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
            match load(&compiled, 0) {
                Ok(_) => taken += 1,
                Err(err) => {
                    let text = format!("{err:#}");
                    assert!(text.contains("no instruction starts there"), "{text}");
                    refused += 1;
                }
            }
        }
        assert!(taken > 1 && refused > 2, "{taken} taken, {refused} refused");
    }

    #[unsafe(no_mangle)]
    static SCRY_USER_VARIABLE: [u8; 12] = *b"in the file\0";

    // Needs root. Finds the addresses of this program's symbols, wherever it
    // was loaded, and reads memory through them.
    #[test]
    #[ignore]
    fn finds_user_addresses() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let script = format!(
            r#"uprobe:{}:scry_uprobe_target /pid == {pid}/ {{
                @[uaddr("scry_uprobe_target"), str(uaddr("SCRY_USER_VARIABLE")),
                  usym(uaddr("scry_uprobe_target"))] = count();
            }}"#,
            exe.display()
        );
        let source = Source::new("-e", &script).unwrap();
        let checked = parse(&source)
            .and_then(|script| {
                crate::types::check_with_params(&source, &script, &LocalTarget, &[], Some(pid))
            })
            .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)));
        let compiled = checked.unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let worker = thread::spawn(|| {
            std::hint::black_box(&SCRY_USER_VARIABLE);
            let target: extern "C" fn(u64, *const u8) -> u64 =
                std::hint::black_box(scry_uprobe_target);
            wait_for_attach();
            target(1, c"x".as_ptr().cast());
        });
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        let key = &snapshots(&messages)[0].entries[0].key;
        let address = scry_uprobe_target as *const () as u64;
        assert_eq!(
            key[..2],
            [Value::Uint(address), Value::Str(b"in the file".to_vec())]
        );
        let Value::Str(symbol) = &key[2] else {
            panic!("{key:?}")
        };
        assert!(symbol.starts_with(b"scry_uprobe_target+0x0 ("), "{key:?}");
    }

    #[test]
    #[ignore]
    fn reads_bounded_prefixes_and_user_fields() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let script = format!(
            r#"
            uprobe:{}:scry_uprobe_target /pid == {pid}/ {{
                @prefix[buf(args.arg1, (s64)args.arg0, 5)] = count();
                printf("%r", buf(args.arg1, (s64)args.arg0, 5));
            }}
            tracepoint:syscalls:sys_enter_nanosleep /pid == {pid}/ {{
                printf("%d %d", user_field(args.rqtp, "__kernel_timespec", "tv_sec"),
                    user_field(args.rqtp, "__kernel_timespec", "tv_nsec"));
            }}"#,
            exe.display()
        );
        let compiled = compile_with(&script, &LocalTarget, 128);
        let worker = thread::spawn(|| {
            wait_for_attach();
            let target =
                std::hint::black_box(scry_uprobe_target as extern "C" fn(u64, *const u8) -> u64);
            for n in [99, 3, 2, 0, u64::MAX] {
                target(n, b"ab\0cd!".as_ptr());
            }
            let request = libc::timespec {
                tv_sec: 0,
                tv_nsec: 1234567,
            };
            // SAFETY: the native timespec is readable, no remainder requested.
            unsafe {
                libc::syscall(
                    libc::SYS_nanosleep,
                    &request,
                    std::ptr::null_mut::<libc::timespec>(),
                )
            };
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|e| panic!("{e:#}"));
        worker.join().unwrap();
        let events = printfs(&messages);
        for n in [5, 3, 2, 0] {
            let key = [Value::Bytes(b"ab\0cd"[..n].to_vec())];
            assert!(events.contains(&key.as_slice()), "{events:?}");
            let entry = snapshots(&messages)[0]
                .entries
                .iter()
                .find(|e| e.key == key)
                .unwrap();
            assert_eq!(entry.value.magnitude(), if n == 0 { 2 } else { 1 });
        }
        assert!(
            events.contains(&&[Value::Int(0), Value::Int(1234567)][..]),
            "{events:?}"
        );
    }

    // Needs root. `buf()` keeps every byte, including NULs, and `ntop()` shows
    // addresses from arrays of 4 and 16 bytes. The arrays come from the fields
    // of a tracepoint, and from a kernel struct read through BTF. The
    // connections go to ports on this machine that nothing listens on.
    #[test]
    #[ignore]
    fn shows_bytes_and_addresses() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let script = format!(
            "uprobe:{exe}:scry_uprobe_target {{ @buf[buf(args.arg1, 8)] = count(); }}
             tracepoint:sock:inet_sock_set_state /args.newstate == 2/ {{
                 @v4[ntop(args.daddr)] = count(); @v6[ntop(args.daddr_v6)] = count();
                 @prefix[buf(args.daddr, args.newstate, 4)] = count();
             }}
             kprobe:tcp_connect {{ @btf[ntop(args.sk->__sk_common.skc_v6_daddr)] = count(); }}"
        );
        let source = Source::new("-e", &script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(pid),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let worker = thread::spawn(|| {
            wait_for_attach();
            let target: extern "C" fn(u64, *const u8) -> u64 =
                std::hint::black_box(scry_uprobe_target);
            target(1, b"ab\0cd\x01\xff!".as_ptr());
            // Nothing listens on port 1, so each attempt is refused.
            for address in ["127.0.0.1:1", "[::1]:1"] {
                let _ = std::net::TcpStream::connect(address);
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let keys = |name: &str| {
            let map = maps
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("no {name} in {messages:?}"));
            let mut keys: Vec<Value> = map.entries.iter().map(|e| e.key[0].clone()).collect();
            keys.sort();
            keys
        };
        let text = |s: &str| Value::Str(s.as_bytes().to_vec());
        assert_eq!(keys("@buf"), [Value::Bytes(b"ab\0cd\x01\xff!".to_vec())]);
        assert!(keys("@prefix").contains(&Value::Bytes(vec![127, 0])));
        // The IPv4 field of an IPv6 socket is all zeros.
        assert_eq!(keys("@v4"), [text("0.0.0.0"), text("127.0.0.1")]);
        // The IPv6 field of an IPv4 socket has its address mapped into IPv6.
        assert_eq!(keys("@v6"), [text("::1"), text("::ffff:127.0.0.1")]);
        assert_eq!(keys("@btf").len(), 2, "{:?}", keys("@btf"));
        assert!(keys("@btf").contains(&text("::1")));
    }

    // Needs root. fentry reads the arguments, and fexit the arguments and the
    // return value.
    #[test]
    #[ignore]
    fn reads_trampoline_arguments() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                "fentry:vfs_read /pid == {pid} && args.count == 777/ {{ @calls[args.file != 0] = count(); }}
                 fexit:vfs_read /pid == {pid} && args.count == 777/ {{ @returns[retval] = count(); }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        // Loading a trampoline parses the kernel's BTF, which can take longer
        // than any fixed delay on a slow (emulated) machine. So keep reading
        // until the run is over.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker = thread::spawn({
            let stop = stop.clone();
            move || {
                use std::io::Read;
                let mut zero = std::fs::File::open("/dev/zero").unwrap();
                let mut buf = [0u8; 777];
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    zero.read_exact(&mut buf).unwrap();
                    thread::sleep(Duration::from_millis(1));
                }
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let entry = |name: &str| {
            let map = maps
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{messages:?}"));
            assert_eq!(map.entries.len(), 1, "{map:?}");
            (map.entries[0].key.clone(), map.entries[0].value.magnitude())
        };
        let (calls, returns) = (entry("@calls"), entry("@returns"));
        assert_eq!(calls.0, [Value::Int(1)]);
        assert_eq!(returns.0, [Value::Int(777)]);
        assert!(calls.1 > 10 && returns.1 > 10, "{calls:?} {returns:?}");
    }

    // Needs root. Members of kernel structs are read through pointers, at
    // offsets from BTF. A thread reads a file, and the `struct file` passed to
    // vfs_read gives its name (through the dentry) and inode number.
    #[test]
    #[ignore]
    fn reads_kernel_struct_members() {
        use std::os::unix::fs::{FileExt, MetadataExt};
        let pid = std::process::id();
        let name = format!("scry-struct-test-{pid}");
        let path = std::env::temp_dir().join(&name);
        std::fs::write(&path, b"hello").unwrap();
        let ino = std::fs::metadata(&path).unwrap().ino();
        let compiled = compile_with(
            &format!(
                "kprobe:vfs_read /pid == {pid}/ {{
                    @[str(args.file->f_path.dentry->d_name.name), args.file->f_inode->i_ino,
                      args.file.f_path.dentry.d_name.len] = count();
                }}"
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let reader = {
            let path = path.clone();
            thread::spawn(move || {
                let file = std::fs::File::open(&path).unwrap();
                let mut buf = [0u8; 5];
                wait_for_attach();
                for _ in 0..50 {
                    file.read_exact_at(&mut buf, 0).unwrap();
                }
            })
        };
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        reader.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        let maps = snapshots(&messages);
        let want = [
            Value::Str(name.clone().into_bytes()),
            Value::Uint(ino),
            Value::Uint(name.len() as u64),
        ];
        let entry = maps[0]
            .entries
            .iter()
            .find(|e| e.key == want)
            .unwrap_or_else(|| panic!("no entry for {want:?} in {:?}", maps[0].entries));
        assert!(entry.value.magnitude() >= 50, "{entry:?}");
    }

    // Needs root. Array indexes can be calculated when the probe runs, for an
    // array in a tracepoint, a BTF array and a BTF pointer. An index past the
    // end of an array gives 0.
    #[test]
    #[ignore]
    fn indexes_with_values_known_at_run_time() {
        use std::os::unix::fs::FileExt;
        let pid = std::process::id();
        let name = format!("scry-index-test-{pid}");
        let path = std::env::temp_dir().join(&name);
        std::fs::write(&path, [0u8; 64]).unwrap();
        let compiled = compile_with(
            &format!(
                "tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek}/ {{
                    @tp[args.args[2], args.args[args.args[2]]] = count();
                }}
                kprobe:vfs_read /pid == {pid}/ {{
                    $i = args.count;
                    @k[$i, curtask->comm[$i], args.file->f_path.dentry->d_name.name[$i - 1]] = count();
                }}",
                lseek = libc::SYS_lseek,
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = {
            let path = path.clone();
            thread::Builder::new()
                .name("scry-index".to_string())
                .spawn(move || {
                    let file = std::fs::File::open(&path).unwrap();
                    let mut buf = [0u8; 40];
                    wait_for_attach();
                    for _ in 0..20 {
                        // `lseek(-1, 12345, whence)` fails, but the tracepoint
                        // still sees its arguments, and the script uses
                        // `whence` as the index.
                        for whence in [1u64, 2, 9, u64::MAX] {
                            unsafe { libc::syscall(libc::SYS_lseek, -1i64, 12345u64, whence) };
                        }
                        file.read_exact_at(&mut buf[..3], 0).unwrap();
                        file.read_exact_at(&mut buf[..40], 0).unwrap();
                    }
                })
                .unwrap()
        };
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        let maps = snapshots(&messages);
        let keys = |map: &str| -> Vec<Vec<Value>> {
            let snapshot = maps.iter().find(|m| m.name == map).unwrap();
            snapshot.entries.iter().map(|e| e.key.clone()).collect()
        };
        let tp = keys("@tp");
        for (whence, value) in [(1, 12345), (2, 2), (9, 0), (u64::MAX, 0)] {
            assert!(
                tp.contains(&vec![Value::Uint(whence), Value::Uint(value)]),
                "no entry for whence {whence} in {tp:?}"
            );
        }
        let k = keys("@k");
        // `char` is signed on some architectures and unsigned on others.
        let byte = |value: &Value, want: u8| {
            matches!(value, Value::Int(n) if *n == i64::from(want))
                || matches!(value, Value::Uint(n) if *n == u64::from(want))
        };
        // comm[3] of "scry-index" is 'y', and the third byte of the name is
        // 'r'. comm has 16 bytes, so comm[40] is past its end.
        assert!(
            k.iter().any(|key| key[0] == Value::Uint(3)
                && byte(&key[1], b'y')
                && key[2] == Value::Uint(u64::from(name.as_bytes()[2]))),
            "{k:?}"
        );
        assert!(
            k.iter()
                .any(|key| key[0] == Value::Uint(40) && byte(&key[1], 0)),
            "{k:?}"
        );
    }

    #[test]
    #[ignore]
    fn keeps_tuples_in_maps_and_variables() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek}/ {{
                    $n = args.args[2];
                    $t = ($n, comm);
                    $t = ($t.0 + 1, $t.1);
                    $s = ($t.1, $t.0);
                    @last[$n] = $t;
                    @pair = ("short", -1);
                    @pair = ("a longer string", -2);
                    @copy[$n] = @last[$n];
                    @elem[$n] = @last[$n].0 + @copy[$n].0;
                    @name[@last[$n].1] = count();
                    printf("%s %s %d\n", $t, $s, $s.1);
                }}
                END {{
                    $e = @last[7];
                    printf("%s %d %s\n", $e, $e.0, @pair.0);
                    $m = @last[999];
                    printf("%s\n", $m);
                }}"#,
                lseek = libc::SYS_lseek,
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            for whence in [7u64, 8] {
                unsafe { libc::syscall(libc::SYS_lseek, -1i64, 0u64, whence) };
            }
            std::fs::read("/proc/thread-self/comm").unwrap()
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        let mut comm = worker.join().unwrap();
        comm.pop();
        let tuple = |n: i64, s: &[u8]| Value::Tuple(vec![Value::Int(n), Value::Str(s.to_vec())]);
        let swapped = |n: i64| Value::Tuple(vec![Value::Str(comm.clone()), Value::Int(n)]);
        assert_eq!(
            printfs(&messages),
            [
                vec![tuple(8, &comm), swapped(8), Value::Int(8)],
                vec![tuple(9, &comm), swapped(9), Value::Int(9)],
                vec![
                    tuple(8, &comm),
                    Value::Int(8),
                    Value::Str(b"a longer string".to_vec())
                ],
                vec![tuple(0, b"")],
            ]
        );
        let maps = snapshots(&messages);
        let entries = |map: &str| -> Vec<(Vec<Value>, Aggregate)> {
            let snapshot = maps.iter().find(|m| m.name == map).unwrap();
            let mut entries: Vec<_> = snapshot
                .entries
                .iter()
                .map(|e| (e.key.clone(), e.value.clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        };
        // `@last` is read with a signed key in END, so its key is signed.
        for (map, key) in [
            ("@last", Value::Int as fn(i64) -> Value),
            ("@copy", |n| Value::Uint(n as u64)),
        ] {
            assert_eq!(
                entries(map),
                [
                    (vec![key(7)], Aggregate::Value(tuple(8, &comm))),
                    (vec![key(8)], Aggregate::Value(tuple(9, &comm))),
                ]
            );
        }
        assert_eq!(
            entries("@pair"),
            [(
                vec![],
                Aggregate::Value(Value::Tuple(vec![
                    Value::Str(b"a longer string".to_vec()),
                    Value::Int(-2)
                ]))
            )]
        );
        assert_eq!(
            entries("@elem"),
            [
                (vec![Value::Uint(7)], Aggregate::Value(Value::Int(16))),
                (vec![Value::Uint(8)], Aggregate::Value(Value::Int(18))),
            ]
        );
        assert_eq!(
            entries("@name"),
            [(vec![Value::Str(comm.clone())], Aggregate::Count(2))]
        );
    }

    // Needs root. Runs these kinds of loops:
    //
    // - loops in the kernel bounded by the argument of a system call, with
    //   `break` and `continue`, one of which reaches its limit on passes
    // - unrolled loops with `break` and `continue`
    // - loops in a userspace block
    #[test]
    #[ignore = "needs root"]
    fn runs_loops_in_the_kernel() {
        let pid = std::process::id();
        // These use `bpf_loop` since 5.17. Before that, the verifier follows
        // every pass.
        let callback = LocalTarget.has_bpf_loop();
        let most = if callback { 10_000 } else { 100 };
        let long = if callback {
            "for $k in 0..1000 { @long = count(); }"
        } else {
            ""
        };
        let compiled = compile_with(
            &format!(
                r#"BEGIN {{
                    for $i in 0..nsecs {{ if ($i == 1) {{ continue; }} if ($i == 3) {{ break; }} printf("%d\n", $i); }}
                    for $j in 0..nsecs {{ }}
                    if (nsecs > 0) {{ return; }}
                    printf("never\n");
                }}
                tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek} && args.args[2] == 5/ {{
                    {long}
                }}
                tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek}/ {{
                    $n = args.args[2];
                    for $i in 0..$n {{
                        @passes[$n] = count();
                        if ($i < 6) {{ @arg[$n, $i] = sum(args.args[$i]); }}
                        if ($i == 3 && $n < 100) {{ break; }}
                    }}
                    for $j in 0..6 {{
                        if (args.args[$j] == 12345) {{ @found[$n] = max($j); break; }}
                    }}
                    for $i in 0..$n {{
                        if ($i % 2 == 1) {{ continue; }}
                        @even[$n] = count();
                    }}
                    for $j in 0..6 {{
                        if ($j < 4) {{ continue; }}
                        @tail[$n] = count();
                    }}
                }}
                tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek}/ {{
                    $n = args.args[2];
                    for $j in 0..3 {{ if ($j == $n) {{ return; }} }}
                    @unrolled_on[$n] = count();
                    for $j in 0..5 {{
                        if ($j + 3 < $n) {{ continue; }}
                        @first[$n] = max($j);
                        break;
                    }}
                    for $i in 0..$n {{
                        if ($i == 3) {{ return; }}
                        @returning[$n] = count();
                    }}
                    @loop_on[$n] = count();
                }}"#,
                lseek = libc::SYS_lseek,
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            for whence in [2u64, 5, 50_000] {
                unsafe { libc::syscall(libc::SYS_lseek, -1i64, 12345u64, whence) };
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        assert_eq!(
            printfs(&messages),
            [[Value::Int(0)].as_slice(), [Value::Int(2)].as_slice()]
        );
        let maps = snapshots(&messages);
        let entries = |map: &str| -> Vec<(Vec<Value>, i128)> {
            let snapshot = maps.iter().find(|m| m.name == map).unwrap();
            snapshot
                .entries
                .iter()
                .map(|e| (e.key.clone(), e.value.magnitude()))
                .collect()
        };
        // 2 passes, 4 passes up to the `break`, and the most passes allowed.
        let mut passes = entries("@passes");
        passes.sort();
        assert_eq!(
            passes,
            [
                (vec![Value::Uint(2)], 2),
                (vec![Value::Uint(5)], 4),
                (vec![Value::Uint(50_000)], most),
            ]
        );
        if callback {
            assert_eq!(entries("@long"), [(vec![], 1000)]);
        }
        // The `continue` skips the `break` until `$j` is 2.
        assert_eq!(entries("@first"), [(vec![Value::Uint(5)], 2)]);
        let args = entries("@arg");
        assert!(
            args.contains(&(vec![Value::Uint(5), Value::Int(1)], 12345)),
            "{args:?}"
        );
        assert!(
            args.contains(&(vec![Value::Uint(5), Value::Int(2)], 5)),
            "{args:?}"
        );
        assert_eq!(args.len(), 2 + 4 + 6, "{args:?}");
        let found = entries("@found");
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found.iter().all(|(_, j)| *j == 1), "{found:?}");
        // `continue` in a loop that isn't unrolled, and in one that is.
        let mut even = entries("@even");
        even.sort();
        assert_eq!(
            even,
            [
                (vec![Value::Uint(2)], 1),
                (vec![Value::Uint(5)], 3),
                (vec![Value::Uint(50_000)], most / 2),
            ]
        );
        let tail = entries("@tail");
        assert_eq!(tail.len(), 3, "{tail:?}");
        assert!(tail.iter().all(|(_, n)| *n == 2), "{tail:?}");
        // `return` from an unrolled loop, and from one that isn't.
        let keys = |map: &str| {
            let mut keys: Vec<_> = entries(map).into_iter().map(|(k, _)| k).collect();
            keys.sort();
            keys
        };
        let n = |n: u64| vec![Value::Uint(n)];
        assert_eq!(keys("@unrolled_on"), [n(5), n(50_000)]);
        assert_eq!(keys("@returning"), [n(5), n(50_000)]);
        // Each pass of the loop in `@loop_on`'s block returns before reaching
        // it.
        assert!(
            maps.iter()
                .find(|m| m.name == "@loop_on")
                .is_none_or(|m| m.entries.is_empty())
        );
        // Two loops to 50000 in the kernel, and one to `nsecs` in BEGIN.
        let cut = messages.iter().find_map(|m| match m {
            Message::Finished { cut_loops, .. } => Some(*cut_loops),
            _ => None,
        });
        assert_eq!(cut, Some(3));
    }

    // Needs root. Reads the names and IDs of the parent, the thread group
    // leader and the thread itself, the CPU count, and values that come from
    // helpers, all during a system call made by one of the test's threads.
    #[test]
    #[ignore = "needs root"]
    fn reads_task_builtins_and_helpers() {
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {lseek}/ {{
                    printf("%s %s %d %d %d %d %d %d\n", pcomm, leader_comm, leader_tid, tid,
                        ncpus, numaid, jiffies, rand);
                }}"#,
                lseek = libc::SYS_lseek,
            ),
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..2 {
                unsafe { libc::syscall(libc::SYS_lseek, -1i64, 0u64, 0u64) };
            }
            unsafe { libc::gettid() as u64 }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        let worker_tid = worker.join().unwrap();
        let comm = |pid: u32| {
            let mut comm = std::fs::read(format!("/proc/{pid}/comm")).unwrap();
            comm.pop();
            Value::Str(comm)
        };
        let parent = std::os::unix::process::parent_id();
        let printed = printfs(&messages);
        assert_eq!(printed.len(), 2, "{printed:?}");
        let int = |v: &Value| match v {
            Value::Int(n) => *n as u64,
            Value::Uint(n) => *n,
            other => panic!("{other:?}"),
        };
        let cpus = aya::util::nr_cpus().unwrap().get() as u64;
        for line in &printed {
            assert_eq!(line[0], comm(parent));
            assert_eq!(line[1], comm(pid));
            assert_eq!(int(&line[2]), u64::from(pid));
            assert_eq!(int(&line[3]), worker_tid);
            assert_eq!(int(&line[4]), cpus);
            assert!(int(&line[5]) < 1024, "{line:?}");
            assert!(int(&line[6]) > 0, "{line:?}");
            assert!(int(&line[7]) <= u64::from(u32::MAX), "{line:?}");
        }
        assert_ne!(printed[0][7], printed[1][7], "rand gave the same twice");
    }

    // Needs root. Run it in a VM with `just vm-test`.
    #[test]
    #[ignore]
    fn counts_syscalls_by_comm() {
        let compiled = compile_with(
            "tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        assert!(
            matches!(&messages[0], Message::Started { probes, .. }
                if probes == &["tracepoint:raw_syscalls:sys_enter"]),
            "{messages:?}"
        );
        assert!(matches!(
            messages.last(),
            Some(Message::Finished {
                reason: StopReason::TimeLimit,
                ..
            })
        ));

        let [snapshot] = snapshots(&messages)[..] else {
            panic!("{messages:?}");
        };
        assert_eq!(snapshot.failed_updates, 0);
        let ours = snapshot
            .entries
            .iter()
            .find(|e| e.key == [Value::Str(b"syscaller".to_vec())])
            .map_or(0, |e| e.value.magnitude());
        assert!(ours >= 1000, "counted {ours} syscalls from our own thread");
    }

    // Needs root. Probes do nothing in excluded processes. The syscaller
    // thread is counted only when its process isn't excluded.
    #[test]
    #[ignore]
    fn leaves_out_excluded_processes() {
        let script = "tracepoint:raw_syscalls:sys_enter { @[pid] = count(); }";
        let source = Source::new("-e", script).unwrap();
        let checked = check(&source, &parse(&source).unwrap(), &LocalTarget).unwrap();
        let ours = std::process::id();
        let count_ours = |exclude: &[Process]| {
            let compiled = compile(
                &checked.script,
                &Options {
                    exclude,
                    ..Options::new(DEFAULT_MAP_ENTRIES)
                },
            )
            .unwrap();
            let messages = run_briefly(&compiled);
            // An empty map isn't sent, which is fine because it counted
            // nothing.
            snapshots(&messages)
                .iter()
                .flat_map(|snapshot| &snapshot.entries)
                .find(|e| e.key == [Value::Uint(ours as u64)])
                .map_or(0, |e| e.value.magnitude())
        };
        assert!(count_ours(&[]) >= 1000);
        let others = [1, 2, 3].map(|pid| Process {
            pid,
            name: Vec::new(),
        });
        let mut exclude = others.to_vec();
        exclude.push(Process {
            pid: ours,
            name: b"tests".to_vec(),
        });
        assert_eq!(count_ours(&exclude), 0);
    }

    // Needs root. A pair measures the time between two probes matched by a
    // key. It keeps values from the start, runs every handler, and counts what
    // it can't match.
    #[test]
    #[ignore]
    fn matches_pairs_in_the_kernel() {
        let script = "
            pair gp[tid] = tracepoint:syscalls:sys_enter_getppid with { who = pid, twice = tid * 2, task = curtask, name = comm }
                -> tracepoint:syscalls:sys_exit_getppid
            gp:end { @ok[gp.ns > 0, gp.ns < 1000000000, gp.who == pid, gp.twice == tid * 2, gp.task->pid == tid, gp.name == comm] = count(); }
            gp:end { @names[gp.name] = count(); }
            gp:end /gp.ns > 0/ { @handlers = count(); }
            pair lonely[tid] = tracepoint:syscalls:sys_enter_getpgid -> tracepoint:syscalls:sys_exit_getppid
            pair hang[tid, comm] = tracepoint:syscalls:sys_enter_getppid -> tracepoint:syscalls:sys_enter_getpgid
            pair never[tid] = tracepoint:syscalls:sys_enter_getppid /pid == 0/ -> tracepoint:syscalls:sys_exit_getppid
            END { print(open(hang)); }";
        let source = Source::new("-e", script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let ours = std::process::id();
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(ours),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let entries = |name: &str| -> Vec<(Vec<Value>, Aggregate)> {
            maps.iter()
                .find(|m| m.name == name)
                .map(|m| {
                    m.entries
                        .iter()
                        .map(|e| (e.key.clone(), e.value.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            entries("@ok"),
            [(vec![Value::Int(1); 6], Aggregate::Count(3))]
        );
        assert_eq!(entries("@handlers"), [(vec![], Aggregate::Count(3))]);
        // The three calls came from the worker thread, so there is one kept
        // name.
        let names = entries("@names");
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(
            matches!(&names[0].0[..], [Value::Str(s)] if !s.is_empty()),
            "{names:?}"
        );
        assert_eq!(names[0].1, Aggregate::Count(3));
        // `print(open(hang))` also reports how often hang has restarted so
        // far.
        assert!(
            messages.iter().any(|m| matches!(m, Message::Pair(s)
                if s.name == "hang" && !s.stopped && s.restarted == 2)),
            "{messages:?}"
        );
        // The one start that is still open, with how long ago it was.
        let open = entries("open(hang)");
        assert_eq!(open.len(), 1, "{open:?}");
        assert!(
            matches!(&open[0].0[..], [Value::Uint(_), Value::Str(_)]),
            "{open:?}"
        );
        assert!(
            matches!(open[0].1, Aggregate::Age(ns) if ns > 0 && ns < 10_000_000_000),
            "{open:?}"
        );
        let stats: Vec<&PairStats> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Pair(stats) if stats.stopped => Some(stats),
                _ => None,
            })
            .collect();
        let stats_of = |name: &str| stats.iter().find(|s| s.name == name).copied().cloned();
        // gp matched every start, so it reports nothing.
        assert_eq!(stats_of("gp"), None, "{stats:?}");
        assert_eq!(
            stats_of("lonely"),
            Some(PairStats {
                name: "lonely".to_string(),
                stopped: true,
                open: 0,
                restarted: 0,
                unmatched: 3,
                dropped: 0,
                too_deep: 0,
            })
        );
        // The predicate of its start was never true, so no start was recorded.
        assert!(
            matches!(
                stats_of("never"),
                Some(PairStats {
                    open: 0,
                    unmatched: 3,
                    ..
                })
            ),
            "{stats:?}"
        );
        assert_eq!(
            stats_of("hang"),
            Some(PairStats {
                name: "hang".to_string(),
                stopped: true,
                open: 1,
                restarted: 2,
                unmatched: 0,
                dropped: 0,
                too_deep: 0,
            })
        );
    }

    // Needs root. Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK. On
    // those, a run raises a low limit by the amount it needs, so aya doesn't
    // have to raise it to unlimited.
    #[test]
    #[ignore]
    fn loads_under_a_low_memlock_limit() {
        // SAFETY: getrlimit fills in the struct; setrlimit reads it.
        let mut original: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut original) },
            0
        );
        let low = libc::rlimit {
            rlim_cur: 64 << 10,
            rlim_max: original.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &low) }, 0);
        let compiled = compile_with(
            "tracepoint:raw_syscalls:sys_enter { @[comm] = count(); @t[tid] = sum(1); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let mut messages = Vec::new();
        let result = run(&compiled, &limits(Duration::from_millis(100)), &mut |m| {
            messages.push(m)
        });
        let mut after: libc::rlimit = unsafe { std::mem::zeroed() };
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut after) };
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &original) },
            0
        );
        result.unwrap_or_else(|err| panic!("{err:#}"));
        let release = crate::approval::this_target().kernel;
        if crate::remote::preflight::kernel_version(&release).is_some_and(|v| v < (5, 11)) {
            // The limit was raised, but not to unlimited.
            assert!(after.rlim_cur > low.rlim_cur, "{}", after.rlim_cur);
            assert_ne!(after.rlim_cur, libc::RLIM_INFINITY);
        } else {
            assert_eq!(after.rlim_cur, low.rlim_cur);
        }
    }

    // Needs root. `if`/`else` and `?:` work in the kernel and in userspace.
    #[test]
    #[ignore]
    fn branches_in_the_kernel() {
        let script = r#"
            BEGIN { $a = 3; if ($a > 2) { printf("big\n"); } else { printf("small\n"); } }
            tracepoint:syscalls:sys_enter_getppid {
                if (pid == 0) { $x = 0; @wrong = count(); } else if (tid > 0) { $x = 1; } else { $x = 2; }
                @x[$x] = count();
                @cond[pid > 0 ? 10 : 20, (pid == 0 ? "zero" : comm) == comm] = count();
                $s = pid == 0 ? "a" : "bb";
                @s[$s] = count();
                if (pid != 0) { if (tid != 0) { @nested = count(); } }
                if (pid == 0) { exit(); }
            }"#;
        let source = Source::new("-e", script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(std::process::id()),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let printed: Vec<&str> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Printf { format, .. } => {
                    Some(compiled.formats[*format as usize].text.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(printed, ["big\n"]);
        let maps = snapshots(&messages);
        let entries = |name: &str| -> Vec<(Vec<Value>, Aggregate)> {
            maps.iter()
                .find(|m| m.name == name)
                .map(|m| {
                    m.entries
                        .iter()
                        .map(|e| (e.key.clone(), e.value.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(entries("@wrong"), []);
        assert_eq!(entries("@x"), [(vec![Value::Int(1)], Aggregate::Count(3))]);
        assert_eq!(
            entries("@cond"),
            [(vec![Value::Int(10), Value::Int(1)], Aggregate::Count(3))]
        );
        assert_eq!(
            entries("@s"),
            [(vec![Value::Str(b"bb".to_vec())], Aggregate::Count(3))]
        );
        assert_eq!(entries("@nested"), [(vec![], Aggregate::Count(3))]);
    }

    // Needs root. With `-c`, the command waits until the probes are attached,
    // is the only process traced, and ends the run with its exit status.
    #[test]
    #[ignore]
    fn traces_a_command_from_its_start() {
        let script = "tracepoint:sched:sched_process_exec { @execs[comm] = count(); }
                      tracepoint:raw_syscalls:sys_enter { @pids[pid] = count(); }";
        let source = Source::new("-e", script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let mut command = command::HeldCommand::spawn("/bin/true; exit 3").unwrap();
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(command.pid()),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let mut messages = Vec::new();
        run_command(
            &compiled,
            &limits(Duration::from_secs(10)),
            Some(&mut command),
            &mut |m| messages.push(m),
        )
        .unwrap_or_else(|err| panic!("{err:#}"));
        let (reason, elapsed, _) = finished(&messages);
        assert_eq!(
            reason,
            &StopReason::CommandExited {
                code: Some(3),
                signal: None
            }
        );
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        let maps = snapshots(&messages);
        let execs = maps.iter().find(|m| m.name == "@execs").expect("@execs");
        let names: Vec<_> = execs.entries.iter().map(|e| e.key.clone()).collect();
        // The waiting shell becomes `sh -c CMD`. `true` runs in a child
        // process, which isn't traced.
        assert_eq!(names, [vec![Value::Str(b"sh".to_vec())]]);
        let pids = maps.iter().find(|m| m.name == "@pids").expect("@pids");
        assert_eq!(pids.entries.len(), 1, "{pids:?}");
        assert_eq!(pids.entries[0].key, [Value::Uint(command.pid().into())]);
    }

    // Needs root. `join()` reads an argv array of up to 16 strings, and cuts
    // each to 63 bytes and a NUL.
    #[test]
    #[ignore]
    fn joins_arguments_in_the_kernel() {
        let pid = std::process::id();
        let script = format!(
            r#"tracepoint:syscalls:sys_enter_execve /pid != {pid} && ppid == {pid}/ {{ printf("%s\n", join(args.argv)); }}"#
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let long = "x".repeat(70);
        let mut args = vec!["a".to_string(), "bb".to_string(), long];
        args.extend((0..17).map(|_| "z".to_string()));
        let child_args = args.clone();
        let worker = thread::spawn(move || {
            wait_for_attach();
            std::process::Command::new("/bin/echo")
                .args(&child_args)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
        });
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        let printed: Vec<&Vec<Value>> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Printf { args, .. } => Some(args),
                _ => None,
            })
            .collect();
        let mut expected = vec![
            "/bin/echo".to_string(),
            "a".into(),
            "bb".into(),
            "x".repeat(63),
        ];
        expected.extend((0..12).map(|_| "z".to_string()));
        assert_eq!(
            printed,
            [&vec![Value::Str(expected.join(" ").into_bytes())]]
        );
    }

    #[test]
    #[ignore]
    fn names_addresses_and_syscalls_and_samples_loads() {
        let address = scry_uprobe_target as *const () as usize;
        let pid = std::process::id();
        let compiled = compile_with(
            &format!(
                r#"
            interval:ms:20 {{ printf("%d %d %d", kglobal("avenrun", 0), kglobal("avenrun", 1), kglobal("avenrun", 2)); }}
            tracepoint:raw_syscalls:sys_enter /pid == {pid} && args.id == {id}/ {{
                printf("%s %s", syscall(args.id), usym({address}));
            }}"#,
                id = libc::SYS_getppid
            ),
            &LocalTarget,
            128,
        );
        let worker = thread::spawn(|| {
            wait_for_attach();
            // SAFETY: getppid has no preconditions.
            unsafe { libc::getppid() };
        });
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        let events = printfs(&messages);
        assert!(
            events
                .iter()
                .filter(|args| matches!(args, [Value::Uint(_), Value::Uint(_), Value::Uint(_)]))
                .count()
                >= 2,
            "{events:?}"
        );
        assert!(events.iter().any(|args| matches!(args, [Value::Str(name), Value::Str(symbol)] if name == b"getppid" && symbol.starts_with(b"scry_uprobe_target+0x0 "))), "{events:?}");
    }

    // Needs root. `username`, `ntop()` and `strftime()` are sent to userspace
    // as integers and shown as text, in both maps and `printf`.
    #[test]
    #[ignore]
    fn shows_formatted_values() {
        let pid = std::process::id();
        let script = format!(
            r#"BEGIN {{ printf("%s\n", strftime("%Y", nsecs)); }}
               tracepoint:syscalls:sys_enter_getppid /pid == {pid}/ {{
                   @[username, ntop(0x0100007f)] = count();
                   printf("%s %s %s\n", username, ntop(0xff0302010a), strftime("%Y", nsecs));
               }}"#
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let worker = thread::spawn(|| {
            wait_for_attach();
            // SAFETY: getppid has no preconditions.
            unsafe { libc::getppid() };
        });
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i128;
        let year = crate::timefmt::format("%Y", &crate::timefmt::Moment::local(now).unwrap());
        let year = Value::Str(year.into_bytes());
        let printed: Vec<&Vec<Value>> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Printf { args, .. } => Some(args),
                _ => None,
            })
            .collect();
        let root = Value::Str(b"root".to_vec());
        assert_eq!(
            printed,
            [
                &vec![year.clone()],
                &vec![root.clone(), Value::Str(b"10.1.2.3".to_vec()), year]
            ]
        );
        let map = snapshots(&messages)
            .into_iter()
            .find(|m| m.name == "@")
            .expect("@");
        let entries: Vec<_> = map
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        assert_eq!(
            entries,
            [(
                vec![root, Value::Str(b"127.0.0.1".to_vec())],
                Aggregate::Count(1)
            )]
        );
    }

    // Needs root. `strncmp()` only compares the given number of bytes, whether
    // that ends within a word, spans words, or is past the end of the shorter
    // string.
    #[test]
    #[ignore]
    fn compares_string_prefixes_in_the_kernel() {
        let pid = std::process::id();
        let script = format!(
            r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && comm == "syscaller"/ {{
                $a = comm; $b = "syscallers";
                @[strncmp(comm, "sysc", 4), strncmp(comm, "sysx", 4), strncmp(comm, "syscallerXYZ", 9),
                  strncmp(comm, "syscallerXYZ", 10), strncmp(comm, "syscaller", 16), strncmp($a, $b, 9),
                  strncmp($a, $b, 10)] = count();
            }}"#
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let messages = run_briefly(&compiled);
        let map = snapshots(&messages)
            .into_iter()
            .find(|m| m.name == "@")
            .expect("@");
        let keys: Vec<_> = map.entries.iter().map(|e| e.key.clone()).collect();
        let expected: Vec<Value> = [0, 1, 0, 1, 0, 0, 1].into_iter().map(Value::Int).collect();
        assert_eq!(keys, [expected]);
    }

    // Needs root. A string variable keeps its value when it is assigned to
    // itself, and after being assigned strings of different lengths.
    #[test]
    #[ignore]
    fn keeps_string_variables_whole_in_the_kernel() {
        let pid = std::process::id();
        let script = format!(
            r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && comm == "syscaller"/ {{
                $s = "ab"; $s = $s == "ab" ? "yes" : "no";
                $shorter = "x"; if (pid == {pid}) {{ $shorter = comm; }} else {{ $shorter = "y"; }}
                $longer = comm; if (pid == {pid}) {{ $longer = "z"; }}
                $left = "x"; for $i in 0..3 {{ if ($i == 1) {{ $left = comm; }} if (cpu >= 0) {{ if ($i == 1) {{ break; }} }} $left = "y"; }}
                @[$s, $shorter, $longer, $left] = count();
                @byte[(u8)curtask->comm[comm == "syscaller"]] = count();
            }}"#
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let messages = run_briefly(&compiled);
        let keys = |name: &str| -> Vec<Vec<Value>> {
            snapshots(&messages)
                .into_iter()
                .filter(|m| m.name == name)
                .flat_map(|m| m.entries.iter().map(|e| e.key.clone()))
                .collect()
        };
        let expected =
            ["yes", "syscaller", "z", "syscaller"].map(|s| Value::Str(s.as_bytes().to_vec()));
        assert_eq!(keys("@"), [expected.to_vec()]);
        assert_eq!(keys("@byte"), [[Value::Uint(b'y'.into())]]);
    }

    // Needs root. The string functions give the same results in the kernel as
    // Rust's do here. The cases are matches within words and across them, at
    // the start and at the very end, near misses, and a needle longer than the
    // haystack.
    #[test]
    #[ignore]
    fn string_functions_match_userspace() {
        let pid = std::process::id();
        let long = "abcdefgh".repeat(7) + "abcdefg!";
        let cases = [
            ("", ""),
            ("", "a"),
            ("a", ""),
            ("a", "a"),
            ("a", "ab"),
            ("abc", "bc"),
            ("aab", "ab"),
            ("1234567", "7"),
            ("12345678", "8"),
            ("12345678", "123456789"),
            ("123456789", "89"),
            ("123456789", "9"),
            ("xxabcdefgh", "abcdefgh"),
            ("abcdefghabcdefghi", "abcdefghi"),
            ("abcdefgxabcdefgh", "abcdefgh"),
            ("abcdefghijklmnopq", "hijklmnop"),
            ("abcdefghijklmnopq", "hijklmnox"),
            (&long, "gabcdefg!"),
            (&long, "habcdefghabcdefgh"),
            (&long, "habcdefghabcdefg!"),
            (&long, "defgx"),
            ("caf\u{e9} \u{7f}", "\u{e9} "),
        ];
        let body: Vec<String> = cases
            .iter()
            .enumerate()
            .map(|(i, (a, b))| {
                format!(
                    r#"$a = "{a}"; $b = "{b}";
                    @i[{i}, strlen($a), strstr($a, $b), strcontains($a, $b), strstr($a, "{b}"),
                       strcontains($a, "{b}"), strlen(str_concat($a, $b))] = count();
                    @s[{i}, str_concat($a, $b)] = count();"#
                )
            })
            .collect();
        let mut ints = Vec::new();
        let mut strings = Vec::new();
        // Put only a few in each script, because of the limit on how far a
        // jump can go.
        for body in body.chunks(3) {
            let script = format!(
                r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && comm == "syscaller"/ {{ {} }}"#,
                body.join("\n")
            );
            let messages = run_briefly(&compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES));
            for map in snapshots(&messages) {
                let keys = map.entries.iter().map(|e| e.key.clone());
                match map.name.as_str() {
                    "@i" => ints.extend(keys),
                    _ => strings.extend(keys),
                }
            }
        }
        let index = |key: &Vec<Value>| match key[0] {
            Value::Int(i) => i,
            _ => panic!("{key:?}"),
        };
        ints.sort_by_key(index);
        strings.sort_by_key(index);
        assert_eq!((ints.len(), strings.len()), (cases.len(), cases.len()));
        for (i, (a, b)) in cases.iter().enumerate() {
            let found = Value::Int(a.find(b).map_or(-1, |at| at as i64));
            let contains = Value::Int(a.contains(b).into());
            assert_eq!(
                ints[i],
                [
                    Value::Int(i as i64),
                    Value::Uint(a.len() as u64),
                    found.clone(),
                    contains.clone(),
                    found,
                    contains,
                    Value::Uint((a.len() + b.len()) as u64),
                ],
                "{a:?} {b:?}"
            );
            assert_eq!(
                strings[i][1],
                Value::Str(format!("{a}{b}").into_bytes()),
                "{a:?} {b:?}"
            );
        }
    }

    // Needs root. The largest string functions allowed by the checker still
    // load, including in a loop's callback and nested in each other.
    // `memcmp()` compares user memory, kernel memory and strings.
    #[test]
    #[ignore]
    fn string_functions_load_at_their_limits() {
        let pid = std::process::id();
        for expr in [
            "strcontains(str(args.filename, 256), str(args.filename, 64))",
            "strstr(str(args.filename, 64), str(args.filename, 256))",
            "strstr(str(args.filename, 256), \"0123456789012345678901234567890123456789012345678901234567890123\")",
            "strlen(str_concat(str(args.filename, 128), str(args.filename, 128)))",
            "strstr(str_concat(str(args.filename), str_concat(comm, \"x\")), str_concat(comm, comm))",
            "memcmp(args.filename, args.filename, 256)",
        ] {
            let mut script = format!(
                "tracepoint:syscalls:sys_enter_openat {{ if ({expr} > 5) {{ @a = count(); }} }}"
            );
            // Without `bpf_loop`, the verifier would follow all of this code
            // again for each pass, which is too much for it.
            if LocalTarget.has_bpf_loop() {
                script += &format!(
                    " tracepoint:syscalls:sys_enter_openat {{ for $i in 0..args.dfd {{ if ({expr} > $i) {{ @b = count(); }} }} }}"
                );
            }
            load(&compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES), 0)
                .unwrap_or_else(|err| panic!("{expr}: {err:#}"));
        }
        let script = format!(
            r#"tracepoint:raw_syscalls:sys_enter /pid == {pid} && comm == "syscaller"/ {{
                @[memcmp(comm, "syscaller", 10), memcmp(comm, "syscallex", 8), memcmp(comm, "syscallex", 9),
                  memcmp(curtask->comm, comm, 10), memcmp(kaddr("linux_banner"), kptr(kaddr("linux_banner")), 100),
                  memcmp(kptr(kaddr("linux_banner") + 1), kaddr("linux_banner"), 100), memcmp(buf(curtask->comm, 9), "syscaller", 9)] = count();
            }}"#
        );
        let messages = run_briefly(&compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES));
        let keys: Vec<_> = snapshots(&messages)[0]
            .entries
            .iter()
            .map(|e| e.key.clone())
            .collect();
        assert_eq!(keys, [[0, 0, 1, 0, 0, 1, 0].map(Value::Int)]);
    }

    // Needs root. `path()` works for a pointer to a `struct path` and for one
    // inside a file, for paths of different lengths, and for one that doesn't
    // fit. In a function where the kernel doesn't allow it, the error says so.
    #[test]
    #[ignore]
    fn names_paths_in_the_kernel() {
        use std::os::unix::fs::MetadataExt;
        let pid = std::process::id();
        let script = format!(
            "fentry:security_inode_getattr /pid == {pid} && comm == \"paths\"/ {{ @stat[path(args.path)] = count(); }}
             fexit:security_file_open /pid == {pid} && comm == \"paths\"/ {{
                 @open[path(args.file->f_path, 64)] = count();
                 @short[path(args.file->f_path, 8)] = count();
             }}"
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let long = dir.join(format!("scry-{pid}-{}", "x".repeat(80)));
        let short = dir.join(format!("scry-{pid}"));
        let files = [long.clone(), short.clone()];
        let opened = files.clone();
        let worker = thread::Builder::new()
            .name("paths".to_string())
            .spawn(move || {
                wait_for_attach();
                for _ in 0..3 {
                    for path in &opened {
                        let file = std::fs::File::create(path).unwrap();
                        file.metadata().unwrap().ino();
                    }
                }
            })
            .unwrap();
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        for path in &files {
            std::fs::remove_file(path).unwrap();
        }
        let keys = |name: &str| -> Vec<String> {
            let mut keys: Vec<String> = snapshots(&messages)
                .into_iter()
                .filter(|m| m.name == name)
                .flat_map(|m| &m.entries)
                .map(|e| match &e.key[..] {
                    [Value::Str(path)] => String::from_utf8(path.clone()).unwrap(),
                    other => panic!("{other:?}"),
                })
                .collect();
            keys.sort();
            keys
        };
        let mut both = files.map(|f| f.to_str().unwrap().to_string()).to_vec();
        both.sort();
        assert_eq!(keys("@stat"), both);
        assert_eq!(keys("@open"), ["", short.to_str().unwrap()]);
        assert_eq!(keys("@short"), [""]);

        let refused = compile_with(
            "fentry:vfs_read { @[path(args.file->f_path)] = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let err = load(&refused, 0).err().expect("not allowed in vfs_read");
        let rejected = err.downcast_ref::<VerifierRejected>().unwrap();
        assert!(rejected.path_not_allowed(), "{}", rejected.log);
        assert!(!err.to_string().contains("bug in scry"), "{err}");
    }

    // Needs root. `socket_cookie()` gives the same cookies that the process
    // gets for its own sockets, for a function's argument, through a
    // `struct socket`, and for a returned socket. That includes sockets whose
    // cookie scry asked for first. A failed accept returns a null socket,
    // which has no cookie.
    #[test]
    #[ignore]
    fn reads_socket_cookies() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd;
        if !crate::types::target::Target::has_socket_cookie(&LocalTarget) {
            return;
        }
        let cookie = |stream: &TcpStream| -> u64 {
            let mut cookie = 0u64;
            let mut len = size_of::<u64>() as libc::socklen_t;
            // SAFETY: the kernel writes at most `len` bytes to `cookie`.
            let result = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_COOKIE,
                    (&raw mut cookie).cast(),
                    &mut len,
                )
            };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
            cookie
        };
        let pid = std::process::id();
        let mine = format!("pid == {pid} && comm == \"cookies\"");
        let script = format!(
            "fentry:tcp_sendmsg /{mine}/ {{ @sent[socket_cookie(args.sk)] = count(); }}
             fentry:inet_sendmsg /{mine}/ {{ @through[socket_cookie(args.sock->sk)] = count(); }}
             fexit:inet_csk_accept /{mine}/ {{ @accepted[socket_cookie(retval)] = count(); }}"
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let worker = thread::Builder::new()
            .name("cookies".to_string())
            .spawn(move || {
                wait_for_attach();
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let (server, _) = listener.accept().unwrap();
                listener.set_nonblocking(true).unwrap();
                listener.accept().unwrap_err();
                // Until now, only scry has asked for the cookies.
                client.write_all(b"one").unwrap();
                let cookies = (cookie(&client), cookie(&server));
                client.write_all(b"two").unwrap();
                cookies
            })
            .unwrap();
        let messages = run_briefly(&compiled);
        let (client, server) = worker.join().unwrap();
        assert_ne!(client, server);
        let counts = |name: &str| -> Vec<(u64, Aggregate)> {
            let mut counts: Vec<_> = snapshots(&messages)
                .into_iter()
                .filter(|m| m.name == name)
                .flat_map(|m| &m.entries)
                .map(|e| match &e.key[..] {
                    [Value::Uint(cookie)] => (*cookie, e.value.clone()),
                    other => panic!("{other:?}"),
                })
                .collect();
            counts.sort_by_key(|(cookie, _)| *cookie);
            counts
        };
        assert_eq!(counts("@sent"), [(client, Aggregate::Count(2))]);
        assert_eq!(counts("@through"), [(client, Aggregate::Count(2))]);
        assert_eq!(
            counts("@accepted"),
            [(0, Aggregate::Count(1)), (server, Aggregate::Count(1))]
        );
    }

    // Needs root. `self->x` keeps a value for each thread from one probe to
    // the next, and isn't printed with the results.
    #[test]
    #[ignore]
    fn keeps_thread_variables() {
        let pid = std::process::id();
        let script = format!(
            "tracepoint:syscalls:sys_enter_getppid /pid == {pid}/ {{ self->start = nsecs; self->left = 1; }}
             tracepoint:syscalls:sys_exit_getppid /pid == {pid} && self->start/ {{
                 @ok[nsecs >= self->start, has_key(self->start)] = count();
                 delete(self->start);
             }}
             tracepoint:syscalls:sys_exit_getppid /pid == {pid} && self->start == 0/ {{ @missing = count(); }}"
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
        });
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let names: Vec<&str> = maps.iter().map(|m| m.name.as_str()).collect();
        // The two exit probes run in no particular order. `@missing` may
        // therefore count the calls whose start had already been deleted by
        // the other one.
        assert!(names.iter().all(|n| !n.starts_with("self->")), "{names:?}");
        let ok = maps.iter().find(|m| m.name == "@ok").expect("@ok");
        assert_eq!(ok.entries.len(), 1, "{ok:?}");
        assert_eq!(ok.entries[0].key, [Value::Int(1), Value::Uint(1)]);
        assert_eq!(ok.entries[0].value, Aggregate::Count(3));
    }

    // Needs root. Reads a `__data_loc` string, whose position is given in the
    // record.
    #[test]
    #[ignore]
    fn reads_dynamic_strings_in_the_kernel() {
        let pid = std::process::id();
        let script = format!(
            "tracepoint:sched:sched_process_exec /ppid == {pid}/ {{ @[args.filename, comm] = count(); }}"
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..2 {
                std::process::Command::new("/bin/true").status().unwrap();
            }
        });
        let messages = run_briefly(&compiled);
        worker.join().unwrap();
        let map = snapshots(&messages)
            .into_iter()
            .find(|m| m.name == "@")
            .expect("@");
        let entries: Vec<_> = map
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        assert_eq!(
            entries,
            [(
                vec![
                    Value::Str(b"/bin/true".to_vec()),
                    Value::Str(b"true".to_vec())
                ],
                Aggregate::Count(2)
            )]
        );
    }

    // Needs root. `lhist()` picks the right bucket for signed and unsigned
    // values below, inside and above its range.
    #[test]
    #[ignore]
    fn buckets_linear_histograms_in_the_kernel() {
        let pid = std::process::id();
        // Each value, its `lhist()`, and the bucket it belongs in.
        let cases: [(&str, &str, u32); 9] = [
            ("5", "0, 100, 10", 1),
            ("10", "0, 100, 10", 2),
            ("99", "0, 100, 10", 10),
            ("100", "0, 100, 10", 11),
            ("-1", "0, 100, 10", 0),
            ("(u64)-1", "0, 100, 10", 11),
            ("-7", "-10, 10, 5", 1),
            ("24", "0, 25, 10", 3),
            ("5000000000", "0, 10000000000, 3000000000", 2),
        ];
        let mut script =
            format!("tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ @n = count(); ");
        for (i, (value, limits, _)) in cases.iter().enumerate() {
            script.push_str(&format!("@l{i} = lhist({value}, {limits}); "));
        }
        script.push('}');
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let messages = run_briefly(&compiled);
        let value = |name: &str| -> Aggregate {
            let snapshot = snapshots(&messages)
                .into_iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("no {name} in {messages:?}"));
            snapshot.entries[0].value.clone()
        };
        let Aggregate::Count(count) = value("@n") else {
            panic!()
        };
        for (i, (text, limits, index)) in cases.iter().enumerate() {
            let Aggregate::Lhist { buckets, .. } = value(&format!("@l{i}")) else {
                panic!("@l{i}")
            };
            assert_eq!(
                buckets,
                [protocol::Bucket {
                    index: *index,
                    count
                }],
                "lhist({text}, {limits})"
            );
        }
    }

    // Needs root. A string in a key takes as much space as its longest use.
    // Here a 16-byte variable goes into a key part of 40 bytes, and a lookup
    // with a shorter literal still finds its entry.
    #[test]
    #[ignore]
    fn widens_string_keys_in_the_kernel() {
        let script = r#"
            tracepoint:syscalls:sys_enter_getppid {
                $c = comm;
                @k[$c] = count();
                @k["a string longer than sixteen bytes"] = count();
                @found[has_key(@k[$c]), has_key(@k["a string longer than sixteen bytes"]), has_key(@k["x"])] = count();
            }"#;
        let source = Source::new("-e", script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(std::process::id()),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
            std::fs::read_to_string("/proc/thread-self/comm").unwrap()
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        let comm = worker.join().unwrap();
        let maps = snapshots(&messages);
        let map = |name: &str| {
            let map = maps.iter().find(|m| m.name == name).expect(name);
            let mut entries: Vec<_> = map
                .entries
                .iter()
                .map(|e| (e.key.clone(), e.value.clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        };
        let mut expected = vec![
            (
                vec![Value::Str(comm.trim().as_bytes().to_vec())],
                Aggregate::Count(3),
            ),
            (
                vec![Value::Str(b"a string longer than sixteen bytes".to_vec())],
                Aggregate::Count(3),
            ),
        ];
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(map("@k"), expected);
        assert_eq!(
            map("@found"),
            [(
                vec![Value::Uint(1), Value::Uint(1), Value::Uint(0)],
                Aggregate::Count(3)
            )]
        );
    }

    // Needs root. `has_key()` looks in a map in the kernel, and `len()` counts
    // keys in userspace.
    #[test]
    #[ignore]
    fn looks_up_map_keys() {
        let script = r#"
            tracepoint:syscalls:sys_enter_getppid { @seen[tid] = count(); }
            tracepoint:syscalls:sys_exit_getppid { @has[has_key(@seen[tid]), has_key(@seen[0])] = count(); }
            tracepoint:syscalls:sys_enter_getppid { @top[1] = count(); @top[2] = count(); @top[2] = count(); }
            tracepoint:syscalls:sys_exit_getppid { @top[3] = count(); @top[3] = count(); @top[3] = count(); }
            END { printf("%d %d\n", len(@seen), len(@has)); print(@top, 2); clear(@top); }"#;
        let source = Source::new("-e", script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(std::process::id()),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let worker = thread::spawn(|| {
            wait_for_attach();
            for _ in 0..3 {
                // SAFETY: getppid has no preconditions.
                unsafe { libc::getppid() };
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let has = maps.iter().find(|m| m.name == "@has").expect("@has");
        assert_eq!(has.entries.len(), 1, "{has:?}");
        assert_eq!(has.entries[0].key, [Value::Uint(1), Value::Uint(0)]);
        assert_eq!(has.entries[0].value, Aggregate::Count(3));
        let printed: Vec<&Vec<Value>> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Printf { args, .. } => Some(args),
                _ => None,
            })
            .collect();
        assert_eq!(printed, [&vec![Value::Uint(1), Value::Uint(1)]]);
        // `print(@top, 2)` leaves out the smallest entry.
        let top = maps.iter().find(|m| m.name == "@top").expect("@top");
        let entries: Vec<_> = top
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        assert_eq!(
            entries,
            [
                (vec![Value::Int(3)], Aggregate::Count(9)),
                (vec![Value::Int(2)], Aggregate::Count(6)),
            ]
        );
    }

    // Needs root. A nested pair can have several open starts for one key, and
    // each end matches the latest one.
    #[test]
    #[ignore]
    fn nests_pairs_in_the_kernel() {
        let script = "
            tracepoint:syscalls:sys_exit_getppid { @calls = @calls + 1; }
            pair nested deep[tid] = tracepoint:syscalls:sys_enter_getppid with { n = @calls }
                -> tracepoint:syscalls:sys_enter_getpgid
            deep:end { @order[deep.n] = count(); @ok[deep.ns > 0] = count(); }
            pair nested open[tid] = tracepoint:syscalls:sys_enter_getuid -> tracepoint:syscalls:sys_enter_getgid
            END { print(open(open)); }";
        let source = Source::new("-e", script).unwrap();
        let checked = parse(&source)
            .and_then(|s| check(&source, &s, &LocalTarget))
            .unwrap_or_else(|d| panic!("{}", d.render(&source)));
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(std::process::id()),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let worker = thread::spawn(|| {
            wait_for_attach();
            // SAFETY: these calls have no preconditions.
            unsafe {
                for _ in 0..10 {
                    libc::getppid();
                }
                for _ in 0..9 {
                    libc::getpgid(0);
                }
                for _ in 0..3 {
                    libc::getuid();
                }
            }
        });
        let mut messages = Vec::new();
        run(&compiled, &limits(Duration::from_millis(400)), &mut |m| {
            messages.push(m)
        })
        .unwrap_or_else(|err| panic!("{err:#}"));
        worker.join().unwrap();
        let maps = snapshots(&messages);
        let entries = |name: &str| -> Vec<(Vec<Value>, Aggregate)> {
            let mut found: Vec<_> = maps
                .iter()
                .find(|m| m.name == name)
                .map(|m| {
                    m.entries
                        .iter()
                        .map(|e| (e.key.clone(), e.value.clone()))
                        .collect()
                })
                .unwrap_or_default();
            found.sort_by(|a: &(Vec<Value>, Aggregate), b| a.0.cmp(&b.0));
            found
        };
        // The first 8 starts were recorded, when `@calls` was 0 to 7, and each
        // was matched once. The 9th and 10th were nested too deeply.
        let order: Vec<(Vec<Value>, Aggregate)> = (0..8)
            .map(|n| (vec![Value::Int(n)], Aggregate::Count(1)))
            .collect();
        assert_eq!(entries("@order"), order);
        assert_eq!(entries("@ok"), [(vec![Value::Int(1)], Aggregate::Count(8))]);
        // One key has three open starts, and each is listed.
        let open = entries("open(open)");
        assert_eq!(open.len(), 3, "{open:?}");
        let stats: Vec<&PairStats> = messages
            .iter()
            .filter_map(|m| match m {
                Message::Pair(stats) if stats.stopped => Some(stats),
                _ => None,
            })
            .collect();
        let deep = stats
            .iter()
            .find(|s| s.name == "deep")
            .expect("deep reports");
        assert_eq!(
            (deep.too_deep, deep.unmatched, deep.open),
            (2, 1, 0),
            "{deep:?}"
        );
        let open = stats
            .iter()
            .find(|s| s.name == "open")
            .expect("open reports");
        assert_eq!(open.open, 3, "{open:?}");
    }

    // Needs root. `-p` only traces the given process.
    #[test]
    #[ignore]
    fn traces_only_one_process() {
        let script = "tracepoint:raw_syscalls:sys_enter { @[pid] = count(); }";
        let source = Source::new("-e", script).unwrap();
        let checked = check(&source, &parse(&source).unwrap(), &LocalTarget).unwrap();
        let ours = std::process::id();
        let compiled = compile(
            &checked.script,
            &Options {
                only: Some(ours),
                ..Options::new(DEFAULT_MAP_ENTRIES)
            },
        )
        .unwrap();
        let messages = run_briefly(&compiled);
        let keys: Vec<_> = snapshots(&messages)
            .iter()
            .flat_map(|snapshot| &snapshot.entries)
            .map(|e| e.key.clone())
            .collect();
        assert_eq!(keys, [vec![Value::Uint(ours.into())]]);
    }

    // Needs root. Process IDs are compared in a PID namespace, as when scry
    // runs in a container. This uses the root namespace, for which the lookup
    // also works, and a made-up one that no process is in.
    #[test]
    #[ignore]
    fn compares_process_ids_in_a_namespace() {
        use crate::codegen::lower::PidNamespace;
        use std::os::unix::fs::MetadataExt;
        let script = "tracepoint:raw_syscalls:sys_enter { @[pid] = count(); }";
        let source = Source::new("-e", script).unwrap();
        let checked = check(&source, &parse(&source).unwrap(), &LocalTarget).unwrap();
        let ns = std::fs::metadata("/proc/self/ns/pid").unwrap();
        let root = PidNamespace {
            dev: ns.dev(),
            ino: ns.ino(),
        };
        let elsewhere = PidNamespace {
            dev: ns.dev(),
            ino: 1,
        };
        let ours = std::process::id();
        let us = Process {
            pid: ours,
            name: b"tests".to_vec(),
        };
        let pids = |exclude: &[Process], only: Option<u32>, namespace| -> Vec<u64> {
            let compiled = compile(
                &checked.script,
                &Options {
                    exclude,
                    only,
                    namespace: Some(namespace),
                    ..Options::new(DEFAULT_MAP_ENTRIES)
                },
            )
            .unwrap();
            snapshots(&run_briefly(&compiled))
                .iter()
                .flat_map(|snapshot| &snapshot.entries)
                .map(|e| match e.key[..] {
                    [Value::Uint(pid)] => pid,
                    ref other => panic!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(pids(&[], Some(ours), root), [ours as u64]);
        assert!(!pids(std::slice::from_ref(&us), None, root).contains(&(ours as u64)));
        // For processes outside the namespace, `only` matches nothing and
        // `exclude` leaves nothing out.
        assert!(pids(&[], Some(ours), elsewhere).is_empty());
        assert!(pids(std::slice::from_ref(&us), None, elsewhere).contains(&(ours as u64)));
    }

    // Needs root. Covers every operator, builtin and shape of key, and two
    // blocks that share a map, so that the verifier sees every kind of code
    // that we generate.
    #[test]
    #[ignore]
    fn every_construct_passes_the_verifier() {
        let compiled = compile_with(
            "tracepoint:raw_syscalls:sys_enter
             /(pid + 1) * 2 - 3 / 1 % 7 > 0 && !(tid == 0) || ~pid << 1 >> 1 & 3 | 4 ^ 5 != -1/
             {
                 @by_comm[comm] = count();
                 @by_all[pid, comm, tid] = count();
                 @total = count();
                 @odd[pid / 0, pid % 0, 0x123456789abc, tid <= pid, tid >= 1, -tid < 1] = count();
             }
             tracepoint:sched:sched_switch { @by_comm[comm] = count(); }",
            &LocalTarget,
            DEFAULT_MAP_ENTRIES,
        );
        let messages = run_briefly(&compiled);
        let snapshots = snapshots(&messages);
        assert_eq!(snapshots.len(), 4);
        for snapshot in snapshots {
            let total: i128 = snapshot.entries.iter().map(|e| e.value.magnitude()).sum();
            assert!(total > 0, "{} counted nothing", snapshot.name);
            assert_eq!(snapshot.failed_updates, 0, "{}", snapshot.name);
        }
    }

    // Needs root. Calculates integer expressions in the kernel, as map keys,
    // and compares them with the same arithmetic in Rust. This covers signed
    // comparisons, shifts and the emulated signed division.
    #[test]
    #[ignore]
    fn computes_integers_in_the_kernel() {
        let pid = std::process::id();
        let all_ones = "~(pid ^ pid)"; // u64::MAX, typed unsigned
        let cases: Vec<(String, Value)> = [
            ("-7 / 2", Value::Int(-3)),
            ("-7 % 2", Value::Int(-1)),
            ("7 / -2", Value::Int(-3)),
            ("7 % -2", Value::Int(1)),
            ("-7 / -2", Value::Int(3)),
            ("-7 % -2", Value::Int(-1)),
            ("-7 / 0", Value::Int(0)),
            ("-7 % 0", Value::Int(-7)),
            ("(-9223372036854775807 - 1) / -1", Value::Int(i64::MIN)),
            ("-8 >> 1", Value::Int(-4)),
            ("1 << 65", Value::Int(2)),
            ("-1 >> 65", Value::Int(-1)),
            ("-1 < 1", Value::Int(1)),
            ("-1 >= 0", Value::Int(0)),
            ("pid > -1", Value::Int(1)),
            ("-pid", Value::Int(-i64::from(pid))),
            (&format!("{all_ones} > pid"), Value::Int(1)),
            (&format!("{all_ones} >> 63"), Value::Uint(1)),
            (
                &format!("{all_ones} / pid"),
                Value::Uint(u64::MAX / u64::from(pid)),
            ),
            (
                &format!("{all_ones} % pid"),
                Value::Uint(u64::MAX % u64::from(pid)),
            ),
            (&format!("{all_ones} / 2"), Value::Int(0)), // signed wins: -1 / 2
            ("18446744073709551615", Value::Uint(u64::MAX)),
        ]
        .into_iter()
        .map(|(expr, value)| (expr.to_string(), value))
        .collect();
        // Keys hold at most 16 integers, so spread the cases over maps.
        let statements: Vec<String> = cases
            .chunks(16)
            .enumerate()
            .map(|(i, chunk)| {
                let keys: Vec<&str> = chunk.iter().map(|(e, _)| e.as_str()).collect();
                format!("@m{i}[{}] = count();", keys.join(", "))
            })
            .collect();
        let script = format!(
            "tracepoint:raw_syscalls:sys_enter /pid == {pid}/ {{ {} }}",
            statements.join(" ")
        );
        let compiled = compile_with(&script, &LocalTarget, DEFAULT_MAP_ENTRIES);
        let messages = run_briefly(&compiled);
        let mut got = Vec::new();
        for snapshot in snapshots(&messages) {
            let [entry] = &snapshot.entries[..] else {
                panic!("{} should have one entry: {snapshot:?}", snapshot.name);
            };
            got.extend(entry.key.iter().cloned());
        }
        for ((expr, expected), got) in cases.iter().zip(&got) {
            assert_eq!(got, expected, "{expr}");
        }
        assert_eq!(got.len(), cases.len());
    }

    // Needs root. A map with one entry is full at once. The rest of the events
    // must be counted as failed updates rather than disappear.
    #[test]
    #[ignore]
    fn counts_updates_that_fail_because_the_map_is_full() {
        let compiled = compile_with(
            "tracepoint:raw_syscalls:sys_enter { @[tid] = count(); }",
            &LocalTarget,
            1,
        );
        let messages = run_briefly(&compiled);
        let [snapshot] = snapshots(&messages)[..] else {
            panic!("{messages:?}");
        };
        assert_eq!(snapshot.entries.len(), 1);
        assert!(snapshot.failed_updates > 0, "{snapshot:?}");
    }
}
