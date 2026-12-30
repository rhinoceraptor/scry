//! Loads a compiled script, attaches it, waits, and reads the results back.
//!
//! The runtime never prints. It reports what happened as
//! [`protocol::Message`]s, so the same code works for a local terminal and for
//! a remote agent.

pub mod command;
mod load;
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
mod verifier;
use crate::codegen::insn::MapId;
use crate::codegen::lower::PairCounter;
use crate::protocol::PairStats;

use crate::types::{Builtin, TypedExprKind};
use std::fmt;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use aya::Ebpf;
use aya::maps::{Map, MapData, RingBuf};
use aya::util::nr_cpus;

use crate::codegen::lower::{
    CLEAR_ZERO, Compiled, CompiledFormat, RECORD_CLEAR, RECORD_EXIT, RECORD_HEADER_SIZE,
    RECORD_NORMALIZE, RECORD_PRINT, RECORD_PRINT_OPEN, RECORD_PRINTA, RECORD_PRINTF,
};
use crate::format::format_bytes;
use crate::protocol::{self, Aggregate, Limits, MapMeta, MapSnapshot, Message, StopReason, Value};
use crate::syntax::span::Span;
use crate::types::{AttachPoint, Keep, Stat, Type, TypedExpr, TypedStmt, evaluate, evaluate_str};
pub use load::{Loaded, load};
use maps::Entry;
use signals::StopSignals;
pub use verifier::VerifierRejected;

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
    command: Option<&mut command::HeldCommand>,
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
        links,
        iterators,
    } = load(compiled, start_ns)?;
    let session = Session::new(compiled, limits, cpus.get() as usize, &mut ebpf, start_ns)?;
    let ring = match compiled.ring {
        Some(ring) => Some(RingBuf::try_from(take_map(&mut ebpf, compiled, ring.0)?)?),
        None => None,
    };
    let mut attached = Attached {
        ebpf,
        links,
        probes: compiled
            .object
            .programs
            .iter()
            .map(|p| p.attach.len())
            .sum(),
    };

    emit(Message::Started {
        version: protocol::VERSION.to_string(),
        probes: compiled
            .object
            .programs
            .iter()
            .flat_map(|p| &p.attach)
            .map(AttachPoint::name)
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

    let started = Instant::now();
    let mut run = Run {
        session,
        ring,
        signals: &signals,
        started,
        deadline: limits.duration.map(|d| started + d),
    };
    let reason = run.trace(iterators, command, emit)?;
    let elapsed = started.elapsed();
    let Run {
        mut session, ring, ..
    } = run;

    // The kernel detaches tracepoints one at a time and takes about 50ms for
    // each. With many probes, we therefore tell the programs to stop, and only
    // detach them once the results have been printed.
    let still_attached = match compiled.stopped {
        Some(stopped) => {
            write_u64(&mut attached.ebpf, compiled, stopped, 1)
                .context("telling the programs the run stopped failed")?;
            std::thread::sleep(STOP_GRACE);
            Some(attached)
        }
        None => {
            attached.detach(emit);
            None
        }
    };

    // Print what was sent before the probes were detached, unless the script
    // had already asked to stop.
    if let (
        StopReason::TimeLimit
        | StopReason::Signal { .. }
        | StopReason::CommandExited { .. }
        | StopReason::NothingToTrace,
        Some(mut ring),
    ) = (&reason, ring)
    {
        session.drain(&mut ring, None, emit)?;
    }

    // `END` runs to its end or to an `exit()`. There is nothing left for that
    // `exit()` to stop.
    session.run_userspace(&compiled.end, emit)?;
    session.report_maps(emit)?;
    session.report_pairs(emit)?;

    let errors = compiled.errors_layout();
    let lost_events = session.read_errors(errors.lost_events())? + session.malformed;
    let cut_loops = session.read_errors(errors.cut_loops())? + session.cut_loops;
    if let Some(attached) = still_attached {
        attached.detach(emit);
    }
    emit(Message::Finished {
        reason,
        elapsed,
        lost_events,
        dropped_events: 0,
        cut_loops,
    });
    Ok(())
}

// The programs of a run, which stay attached until this is dropped. The maps
// are kept by `Session`.
struct Attached {
    ebpf: Ebpf,
    links: Vec<OwnedFd>,
    // How many probes the programs are attached to.
    probes: usize,
}

impl Attached {
    // Detaches and unloads the programs. If there are many probes, this tells
    // the user why there is a wait.
    fn detach(self, emit: &mut dyn FnMut(Message)) {
        if self.probes >= DETACH_NOTICE_PROBES {
            emit(Message::Detaching {
                probes: self.probes as u32,
            });
        }
        drop(self.links);
        drop(self.ebpf);
    }
}

// A run while its probes are attached.
struct Run<'a> {
    session: Session<'a>,
    ring: Option<RingBuf<MapData>>,
    signals: &'a StopSignals,
    started: Instant,
    deadline: Option<Instant>,
}

impl Run<'_> {
    // Runs `BEGIN` and the iterators, releases the command, and then waits
    // until something stops the run. Returns the reason.
    fn trace(
        &mut self,
        iterators: Vec<File>,
        mut command: Option<&mut command::HeldCommand>,
        emit: &mut dyn FnMut(Message),
    ) -> Result<StopReason> {
        let compiled = self.session.compiled;
        // If nothing is attached and there are no intervals and no time limit,
        // nothing can happen after BEGIN and the iterators.
        let idle = compiled.object.programs.len() == iterators.len()
            && compiled.intervals.is_empty()
            && self.deadline.is_none();
        if let Some(reason) = self.session.run_userspace(&compiled.begin, emit)? {
            return Ok(reason);
        }
        if let Some(reason) = self.run_iterators(iterators, emit)? {
            return Ok(reason);
        }
        if let Some(command) = &mut command {
            command.release()?;
        } else if idle {
            return Ok(StopReason::NothingToTrace);
        }
        self.wait(command, emit)
    }

    // Runs each iterator's program for all of its objects. If something stops
    // the run, returns the reason.
    fn run_iterators(
        &mut self,
        iterators: Vec<File>,
        emit: &mut dyn FnMut(Message),
    ) -> Result<Option<StopReason>> {
        use std::io::Read;
        // The programs write one byte per object, so the size of a read limits
        // how many objects the kernel goes through before we read the ring
        // buffer. If there is a ring buffer, read one byte at a time, because
        // even one object may send thousands of records.
        let mut objects = [0; 64];
        let at_once = if self.ring.is_some() {
            1
        } else {
            objects.len()
        };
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
                // Other probes may be filling the ring buffer too.
                if let Some(reason) = self.drain_briefly(emit)? {
                    return Ok(Some(reason));
                }
                if self
                    .deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
                {
                    return Ok(Some(StopReason::TimeLimit));
                }
                if let Some(reason) = self.wait_for_signal(Duration::ZERO)? {
                    return Ok(Some(reason));
                }
                if done {
                    break;
                }
            }
        }
        Ok(None)
    }

    // Prints events and runs the `interval` blocks until something stops the
    // run. Returns the reason.
    fn wait(
        &mut self,
        mut command: Option<&mut command::HeldCommand>,
        emit: &mut dyn FnMut(Message),
    ) -> Result<StopReason> {
        let intervals = &self.session.compiled.intervals;
        // When each `interval` block is next due.
        let mut next_runs: Vec<Instant> = intervals
            .iter()
            .map(|interval| self.started + interval.period)
            .collect();
        // When to look again for processes with user stacks, to read their
        // memory maps before they exit.
        let mut next_process_scan = self.started + PROCESS_SCAN_INTERVAL;
        loop {
            let now = Instant::now();
            let mut wait = IDLE_WAIT;
            if let Some(deadline) = self.deadline {
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    return Ok(StopReason::TimeLimit);
                }
                wait = remaining;
            }
            if self.ring.is_some() || command.is_some() {
                wait = wait.min(POLL_INTERVAL);
            }
            if self.session.watches_processes() {
                wait = wait.min(next_process_scan.saturating_duration_since(now));
            }
            if let Some(next) = next_runs.iter().min() {
                wait = wait.min(next.saturating_duration_since(now));
            }
            if let Some(reason) = self.wait_for_signal(wait)? {
                return Ok(reason);
            }
            if let Some(reason) = self.drain_briefly(emit)? {
                return Ok(reason);
            }
            if let Some(status) = command.as_mut().and_then(|c| c.exited()) {
                let (code, signal) = command::describe(status);
                return Ok(StopReason::CommandExited { code, signal });
            }
            if self.session.watches_processes() && Instant::now() >= next_process_scan {
                self.session.remember_processes();
                next_process_scan = Instant::now() + PROCESS_SCAN_INTERVAL;
            }
            // Run the intervals that are due, in script order. If we were busy
            // and missed some runs, skip them rather than running them back to
            // back.
            let now = Instant::now();
            for (interval, next) in intervals.iter().zip(&mut next_runs) {
                if *next > now {
                    continue;
                }
                while *next <= now {
                    *next += interval.period;
                }
                if let Some(reason) = self.session.run_userspace(&interval.stmts, emit)? {
                    return Ok(reason);
                }
            }
        }
    }

    // Waits up to `timeout` for a signal that stops the run.
    fn wait_for_signal(&self, timeout: Duration) -> Result<Option<StopReason>> {
        let signal = self
            .signals
            .wait(timeout)
            .context("waiting for signals failed")?;
        Ok(signal.map(|signal| {
            signals::end_echoed_line(signal);
            StopReason::Signal {
                name: signals::name(signal),
            }
        }))
    }

    // Reads the records in the ring buffer, if there is one, but returns in
    // time for the next signal check or the deadline. If a record stops the
    // run, returns the reason.
    fn drain_briefly(&mut self, emit: &mut dyn FnMut(Message)) -> Result<Option<StopReason>> {
        let Some(ring) = &mut self.ring else {
            return Ok(None);
        };
        let until = Instant::now() + POLL_INTERVAL;
        let until = self.deadline.map_or(until, |deadline| deadline.min(until));
        self.session.drain(ring, Some(until), emit)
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

impl<'a> Session<'a> {
    // Takes the maps of the loaded programs out of `ebpf`.
    fn new(
        compiled: &'a Compiled,
        limits: &'a Limits,
        cpus: usize,
        ebpf: &mut Ebpf,
        start_ns: u64,
    ) -> Result<Session<'a>> {
        let mut maps = Vec::new();
        for map in &compiled.maps {
            maps.push(take_map(ebpf, compiled, map.map.0)?);
        }
        let mut pair_maps = Vec::new();
        for pair in &compiled.pairs {
            pair_maps.push(take_map(ebpf, compiled, pair.map.0)?);
        }
        let stacks = match compiled.stacks {
            Some(map) => Some(stacks::Stacks::new(
                take_map(ebpf, compiled, map.0)?,
                compiled.build_ids,
            )),
            None => None,
        };
        Ok(Session {
            compiled,
            limits,
            cpus,
            maps,
            errors: take_map(ebpf, compiled, compiled.errors.0)?,
            stacks,
            printed: 0,
            malformed: 0,
            cut_loops: 0,
            start_ns,
            pair_maps,
            shown: shown::Shown::new(compiled.time_formats.clone(), compiled.enums.clone()),
            divisors: vec![1; compiled.maps.len()],
            truncated: vec![0; compiled.maps.len()],
        })
    }

    // Prints every map that has something in it. This skips maps that `END`
    // cleared or that no probe ever updated.
    fn report_maps(&self, emit: &mut dyn FnMut(Message)) -> Result<()> {
        let compiled = self.compiled;
        for index in 0..compiled.maps.len() {
            let mut snapshot = self.snapshot(index)?;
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
        Ok(())
    }

    // Prints the counts of each pair that has any.
    fn report_pairs(&self, emit: &mut dyn FnMut(Message)) -> Result<()> {
        for pair in 0..self.compiled.pairs.len() {
            let stats = self.pair_stats(pair, true)?;
            if stats.open + stats.restarted + stats.unmatched + stats.dropped + stats.too_deep > 0 {
                emit(Message::Pair(stats));
            }
        }
        Ok(())
    }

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
        let value = match (&expr.kind, found) {
            (TypedExprKind::HasKey { .. }, found) => {
                Some(Value::Uint(u64::from(!matches!(found, Entry::Missing))))
            }
            (
                TypedExprKind::MapStat { stat, .. },
                Entry::Value(Aggregate::Stats {
                    count,
                    average,
                    total,
                }),
            ) => Some(match stat {
                Stat::Count => Value::Uint(count),
                Stat::Avg => average,
                Stat::Total => total,
            }),
            (TypedExprKind::MapRead { .. }, Entry::Value(value)) => value.number(),
            _ => None,
        };
        // If the key isn't there or has nothing in it yet, the result is 0 or
        // an empty string.
        expr.kind = written_value(value, expr.ty, expr.span);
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
        let map = &self.maps[index];
        match keep {
            Keep::Nothing => {
                maps::clear_map(compiled, map)?;
                self.truncated[index] = 0;
                if let Some(stored) = compiled.stored {
                    maps::zero_counter(&mut self.errors, stored, self.cpus)?;
                }
                let failed = self.compiled.errors_layout().failed_updates(index);
                maps::zero_counter(&mut self.errors, failed, self.cpus)
            }
            Keep::Keys => maps::zero_map(compiled, map),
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

// Writes `value` to a map with one `u64`.
fn write_u64(ebpf: &mut Ebpf, compiled: &Compiled, map: MapId, value: u64) -> Result<()> {
    let name = &compiled.object.maps[map.0].name;
    let map = ebpf
        .map_mut(name)
        .with_context(|| format!("map {name:?} is missing from the object"))?;
    aya::maps::Array::<_, u64>::try_from(map)?.set(0, &value, 0)?;
    Ok(())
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
mod tests;
