//! Runs a [`Request`] on this machine and reports what happens as [`Reply`]s.
//!
//! A local run and an agent on a remote host both use [`execute`], so both
//! compile the script for the machine being traced and behave the same. The
//! only difference is what happens to the replies: they are either printed
//! here, or sent back over SSH as frames.

use crate::approval::{self, PlanIdentity};
use crate::codegen::lower::{Compiled, MAX_EXCLUDED, Options, PidNamespace, compile};
use crate::protocol::{Action, CheckStatus, PairMeta, Plan, Process, Reply, Request};
use crate::runtime::{self, MapMemoryLimit, VerifierRejected, map_metas};
use crate::syntax::ast::Script;
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::macros::{MacroUse, explain};
use crate::syntax::parser::parse;
use crate::syntax::span::{Source, SourceTooLarge};
use crate::types::target::LocalTarget;
use crate::types::{self, AttachPoint};
use crate::{doctor, probes};

/// Runs `request` and passes the replies to `emit` as they come. The last
/// reply is always [`Reply::Done`] or [`Reply::Failed`].
pub fn execute(request: &Request, emit: &mut dyn FnMut(Reply)) {
    let last = match execute_inner(request, emit) {
        Ok(()) => Reply::Done,
        Err(Failure {
            code,
            message,
            diagnosed,
        }) => Reply::Failed {
            code,
            message,
            diagnosed,
        },
    };
    emit(last);
}

struct Failure {
    code: String,
    message: String,
    diagnosed: bool,
}

impl Failure {
    fn new(code: &str, message: impl Into<String>) -> Failure {
        Failure {
            code: code.to_string(),
            message: message.into(),
            diagnosed: false,
        }
    }
}

fn execute_inner(request: &Request, emit: &mut dyn FnMut(Reply)) -> Result<(), Failure> {
    if request.action == Action::Doctor {
        let checks = doctor::diagnose();
        let problems = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Problem)
            .count();
        emit(Reply::Doctor(checks));
        if problems > 0 {
            // The report already explains what is wrong.
            return Err(Failure {
                diagnosed: true,
                ..Failure::new("doctor-problems", format!("{problems} problems found"))
            });
        }
        return Ok(());
    }
    if let Action::Probes { pattern, args } = &request.action {
        let probes = probes::search(pattern.as_deref(), *args)
            .map_err(|why| Failure::new("tracefs-unreadable", why))?;
        emit(Reply::Probes(probes));
        return Ok(());
    }
    let too_large = |err: SourceTooLarge| Failure::new("script-too-large", err.to_string());
    let mut source =
        Source::new(request.source_name.clone(), request.script.clone()).map_err(too_large)?;
    for import in &request.imports {
        source
            .add_file(import.name.clone(), import.text.clone())
            .map_err(too_large)?;
    }
    // Start the command now, but hold it before it runs. Its process ID can
    // then be compiled into the programs as the one to trace.
    let mut command = match (&request.action, &request.command) {
        (Action::Run, Some(text)) => Some(
            runtime::command::HeldCommand::spawn(text)
                .map_err(|err| Failure::new("command-failed", format!("{err:#}")))?,
        ),
        _ => None,
    };
    let (compiled, uses) = prepare(
        &source,
        request,
        request.pid.or(command.as_ref().map(|c| c.pid())),
        emit,
    )?;
    match request.action {
        Action::Probes { .. } | Action::Doctor => unreachable!("handled above"),
        Action::Check => {
            emit(Reply::Plan(plan(&compiled, request)?));
            Ok(())
        }
        Action::Run => run(&compiled, request, command.as_mut(), &mut |reply| {
            emit(match reply {
                Reply::Diagnostic(d) => Reply::Diagnostic(explain(&uses, &source, d)),
                reply => reply,
            });
        }),
    }
}

// Parses, checks and compiles the script, and reports any warnings. A script
// error is reported as a diagnostic, followed by the failure. `pid` is the
// only process to trace, from `-p` or `-c`.
//
// This runs on a thread whose stack is large enough for the deepest script
// that the parser allows. Its replies are passed on once it is done.
fn prepare(
    source: &Source,
    request: &Request,
    pid: Option<u32>,
    emit: &mut dyn FnMut(Reply),
) -> Result<(Compiled, Vec<MacroUse>), Failure> {
    let mut replies = Vec::new();
    let result = crate::syntax::on_script_stack(|| {
        let script = parse(source).map_err(|d| script_error(d, &mut |r| replies.push(r)))?;
        // Errors in the code of a macro also say where the macro was used.
        let mut emit = |reply| {
            replies.push(match reply {
                Reply::Diagnostic(d) => Reply::Diagnostic(explain(&script.uses, source, d)),
                reply => reply,
            });
        };
        let compiled = prepare_here(source, &script, request, pid, &mut emit)?;
        Ok((compiled, script.uses))
    })
    .map_err(|err| {
        Failure::new(
            "error",
            format!("can't start a thread to compile on: {err}"),
        )
    });
    for reply in replies {
        emit(reply);
    }
    result?
}

fn prepare_here(
    source: &Source,
    script: &Script,
    request: &Request,
    pid: Option<u32>,
    emit: &mut dyn FnMut(Reply),
) -> Result<Compiled, Failure> {
    let (params, limits) = (&request.params, &request.limits);
    let filtered = request.command.is_some();
    // This isn't the process of the command, because that hasn't started its
    // program yet.
    let running = request.pid;
    let mut checked = types::check_with_params(source, script, &LocalTarget, params, running)
        .map_err(|d| script_error(d, emit))?;
    // `check` doesn't start the command, so there is no process ID yet.
    let command = filtered.then(|| pid.unwrap_or(0));
    types::fill_cpid(&mut checked.script, command).map_err(|d| script_error(d, emit))?;
    for warning in &checked.warnings {
        emit(Reply::Diagnostic(warning.clone()));
    }
    if pid.is_none() && !filtered {
        for warning in types::busy_probe_warnings(&checked.script) {
            emit(Reply::Diagnostic(warning));
        }
    }
    types::check_probe_limit(&checked.script, limits.max_probes)
        .map_err(|d| script_error(d, emit))?;
    let exclude = if request.include_self {
        Vec::new()
    } else {
        own_processes()
    };
    let options = Options {
        map_entries: limits.map_entries,
        exclude: &exclude,
        only: pid,
        namespace: pid_namespace(),
        build_ids: request.build_ids,
    };
    compile(&checked.script, &options).map_err(|d| script_error(d, emit))
}

/// The inode of the root PID namespace (`PROC_PID_INIT_INO`).
const ROOT_PID_NAMESPACE: u64 = 0xEFFF_FFFC;

/// Returns this process's PID namespace if it isn't the root one, such as in a
/// container. The process IDs used for `-p`, `-c` and leaving out scry itself
/// then differ from the ones that probes see, so the probes have to look them
/// up in this namespace.
fn pid_namespace() -> Option<PidNamespace> {
    use std::os::unix::fs::MetadataExt;
    let ns = std::fs::metadata("/proc/self/ns/pid").ok()?;
    (ns.ino() != ROOT_PID_NAMESPACE).then(|| PidNamespace {
        dev: ns.dev(),
        ino: ns.ino(),
    })
}

fn script_error(diagnostic: Diagnostic, emit: &mut dyn FnMut(Reply)) -> Failure {
    let failure = Failure {
        diagnosed: true,
        ..Failure::new(diagnostic.code.as_str(), diagnostic.message.clone())
    };
    emit(Reply::Diagnostic(diagnostic));
    failure
}

fn run(
    compiled: &Compiled,
    request: &Request,
    command: Option<&mut runtime::command::HeldCommand>,
    emit: &mut dyn FnMut(Reply),
) -> Result<(), Failure> {
    if let Some(approved) = &request.approved {
        let probes = probe_names(compiled);
        let hash = plan_hash(request, &probes, &approval::this_target());
        if !approval::matches(approved, &hash) {
            // Don't show the hash of this run, so that the user runs a new
            // check instead of pasting it.
            return Err(Failure::new(
                "plan-changed",
                format!(
                    "this run doesn't match the approved plan {}: the script, limits, probes or host changed since it was checked; run `scry check` with the same arguments to see the plan now",
                    approved.trim()
                ),
            ));
        }
    }
    let result = runtime::run_command(compiled, &request.limits, command, &mut |message| {
        emit(Reply::Message(message))
    });
    let Err(err) = result else {
        return Ok(());
    };
    // Point at the part of the script that the verifier rejected, then show
    // the full log.
    if let Some(rejected) = err.downcast_ref::<VerifierRejected>() {
        if let Some(span) = rejected.span {
            let message = if rejected.too_complex() {
                "the kernel's verifier gave up here, with too many paths to follow"
            } else if rejected.path_not_allowed() {
                "the kernel doesn't allow `path()` in this function"
            } else {
                "the kernel's verifier rejected the code generated for this"
            };
            emit(Reply::Diagnostic(Diagnostic::new(
                Code::VerifierRejected,
                span,
                message,
            )));
        }
        return Err(Failure::new(
            Code::VerifierRejected.as_str(),
            rejected.to_string(),
        ));
    }
    if err.downcast_ref::<MapMemoryLimit>().is_some() {
        return Err(Failure::new("map-memory-limit", err.to_string()));
    }
    Err(Failure::new("error", format!("{err:#}")))
}

fn plan(compiled: &Compiled, request: &Request) -> Result<Plan, Failure> {
    let cpus = aya::util::nr_cpus()
        .map_err(|(path, err)| Failure::new("error", format!("can't read {path}: {err}")))?
        .get() as u32;
    let probes = probe_names(compiled);
    let target = approval::this_target();
    Ok(Plan {
        params: request.params.clone(),
        pid: request.pid,
        hash: plan_hash(request, &probes, &target),
        target,
        probes,
        intervals: compiled.intervals.iter().map(|i| i.period).collect(),
        maps: map_metas(compiled),
        pairs: compiled
            .pairs
            .iter()
            .map(|p| PairMeta {
                name: p.info.name.clone(),
                nested: p.info.nested,
                key_types: p.info.key.iter().map(|ty| ty.name()).collect(),
                keeps: p.info.captures.clone(),
                handlers: p.info.handlers as u32,
                start: p.info.start.clone(),
                end: p.info.end.clone(),
            })
            .collect(),
        limits: request.limits.clone(),
        estimated_map_memory: compiled.object.estimated_memory(cpus),
        cpus,
    })
}

// Returns the name of each probe that the run attaches to, such as
// `tracepoint:CATEGORY:NAME`.
fn probe_names(compiled: &Compiled) -> Vec<String> {
    compiled
        .object
        .programs
        .iter()
        .flat_map(|p| &p.attach)
        .map(AttachPoint::name)
        .collect()
}

fn plan_hash(request: &Request, probes: &[String], target: &crate::protocol::TargetInfo) -> String {
    PlanIdentity {
        script: &request.script,
        imports: &request.imports,
        params: &request.params,
        pid: request.pid,
        command: request.command.as_deref(),
        limits: &request.limits,
        include_self: request.include_self,
        probes,
        target,
    }
    .hash()
}

/// Returns this process and, if it was started over SSH, the processes between
/// it and the SSH session: `sudo`, a shell, and the `sshd` processes of the
/// session. Otherwise, the network traffic of the run's own output would show
/// up in its traces. If no ancestor is an `sshd`, this is only this process.
fn own_processes() -> Vec<Process> {
    ancestry(std::process::id(), &read_process)
}

// Goes through the ancestors of `pid`, using `lookup` to get the name and
// parent of a process. This stops before a process whose parent is init,
// because that is a daemon, such as the sshd listener for all logins, which
// shouldn't be left out of the trace.
fn ancestry(pid: u32, lookup: &dyn Fn(u32) -> Option<(Vec<u8>, u32)>) -> Vec<Process> {
    let Some((name, mut parent)) = lookup(pid) else {
        return Vec::new();
    };
    let mut chain = vec![Process { pid, name }];
    while parent > 1 && chain.len() < MAX_EXCLUDED {
        let Some((name, grandparent)) = lookup(parent) else {
            break;
        };
        if grandparent <= 1 {
            break;
        }
        chain.push(Process { pid: parent, name });
        parent = grandparent;
    }
    match chain.iter().rposition(|p| p.name.starts_with(b"sshd")) {
        Some(last_sshd) => chain.truncate(last_sshd + 1),
        None => chain.truncate(1),
    }
    chain
}

// Reads the name and parent of a process from /proc/PID/stat.
fn read_process(pid: u32) -> Option<(Vec<u8>, u32)> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    // The format is "PID (NAME) STATE PPID ...", and NAME can contain
    // anything, even ")".
    let open = stat.iter().position(|&b| b == b'(')?;
    let close = stat.iter().rposition(|&b| b == b')')?;
    let name = stat.get(open + 1..close)?.to_vec();
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    let parent = rest.split_whitespace().nth(1)?.parse().ok()?;
    Some((name, parent))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Limits;

    fn request(action: Action, approved: Option<&str>) -> Request {
        Request {
            action,
            source_name: "-e".to_string(),
            script: "BEGIN { printf(\"hi\\n\"); exit(); }".to_string(),
            imports: Vec::new(),
            params: Vec::new(),
            pid: None,
            command: None,
            limits: Limits {
                duration: None,
                map_entries: 16,
                max_map_memory: 64 << 20,
                max_events: 10,
                max_probes: 100,
            },
            include_self: false,
            build_ids: false,
            approved: approved.map(str::to_string),
        }
    }

    fn replies(request: &Request) -> Vec<Reply> {
        let mut replies = Vec::new();
        execute(request, &mut |reply| replies.push(reply));
        replies
    }

    #[test]
    fn refuses_a_run_that_differs_from_the_approved_plan() {
        // This is refused before anything is loaded, so it doesn't need root.
        let replies = replies(&request(Action::Run, Some("0123456789abcdef")));
        let [Reply::Failed { code, message, .. }] = &replies[..] else {
            panic!("{replies:?}")
        };
        assert_eq!(code, "plan-changed");
        assert!(message.contains("0123456789abcdef"), "{message}");
    }

    #[test]
    fn check_gives_the_plan_hash() {
        // The nix build sandbox has no /sys, so CPUs can't be counted there.
        if !std::path::Path::new("/sys/devices/system/cpu/possible").exists() {
            return;
        }
        let replies = replies(&request(Action::Check, None));
        let [Reply::Plan(plan), Reply::Done] = &replies[..] else {
            panic!("{replies:?}")
        };
        let target = approval::this_target();
        assert_eq!(plan.target, target);
        let expected = plan_hash(&request(Action::Run, None), &[], &target);
        assert_eq!(
            plan.hash, expected,
            "a run with the same arguments hashes the same"
        );
    }

    fn lookup(table: &[(u32, &str, u32)]) -> impl Fn(u32) -> Option<(Vec<u8>, u32)> {
        let table: Vec<_> = table
            .iter()
            .map(|&(p, n, pp)| (p, n.as_bytes().to_vec(), pp))
            .collect();
        move |pid| {
            table
                .iter()
                .find(|t| t.0 == pid)
                .map(|t| (t.1.clone(), t.2))
        }
    }

    fn pids(chain: Vec<Process>) -> Vec<u32> {
        chain.into_iter().map(|p| p.pid).collect()
    }

    #[test]
    fn leaves_out_the_ssh_session_but_not_the_listener() {
        let table = lookup(&[
            (50, "scry", 40),
            (40, "sudo", 30),
            (30, "sshd-session", 20),
            (20, "sshd-session", 10),
            (10, "sshd", 1),
        ]);
        assert_eq!(pids(ancestry(50, &table)), [50, 40, 30, 20]);
    }

    #[test]
    fn leaves_out_only_itself_without_ssh() {
        let table = lookup(&[(50, "scry", 40), (40, "zsh", 30), (30, "tmux: server", 1)]);
        assert_eq!(pids(ancestry(50, &table)), [50]);
        assert_eq!(pids(ancestry(50, &lookup(&[(50, "scry", 1)]))), [50]);
    }

    #[test]
    fn reads_this_process() {
        let (name, parent) = read_process(std::process::id()).unwrap();
        assert!(!name.is_empty() && parent > 0);
        assert_eq!(own_processes()[0].pid, std::process::id());
    }
}
