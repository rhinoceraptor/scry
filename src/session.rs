//! Runs a [`Request`] on this machine and reports what happens as
//! [`Reply`]s.
//!
//! A local run and an agent on a remote host both go through [`execute`], so
//! they compile against the machine being traced and behave the same. Only
//! what happens to the replies differs: printed here, or framed and sent
//! back over SSH.

use crate::codegen::lower::{Compiled, compile};
use crate::protocol::{Action, MapMeta, Plan, Reply, Request};
use crate::runtime::{self, MapMemoryLimit, VerifierRejected};
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::parser::parse;
use crate::syntax::span::Source;
use crate::types::target::LocalTarget;
use crate::types::{self, AttachPoint};

/// Runs `request` and reports each step to `emit`. The last reply is always
/// [`Reply::Done`] or [`Reply::Failed`].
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
    let source = Source::new(request.source_name.clone(), request.script.clone())
        .map_err(|err| Failure::new("script-too-large", err.to_string()))?;
    let compiled = prepare(&source, request.limits.map_entries, emit)?;
    match request.action {
        Action::Check => {
            emit(Reply::Plan(plan(&compiled, request)?));
            Ok(())
        }
        Action::Run => run(&compiled, request, emit),
    }
}

// Parses, checks and compiles, reporting warnings. A script error is
// reported as a diagnostic, then as the failure.
fn prepare(
    source: &Source,
    map_entries: u32,
    emit: &mut dyn FnMut(Reply),
) -> Result<Compiled, Failure> {
    let script = parse(source).map_err(|d| script_error(d, emit))?;
    let checked = types::check(source, &script, &LocalTarget).map_err(|d| script_error(d, emit))?;
    for warning in &checked.warnings {
        emit(Reply::Diagnostic(warning.clone()));
    }
    compile(&checked.script, map_entries).map_err(|d| script_error(d, emit))
}

fn script_error(diagnostic: Diagnostic, emit: &mut dyn FnMut(Reply)) -> Failure {
    let failure = Failure {
        diagnosed: true,
        ..Failure::new(diagnostic.code.as_str(), diagnostic.message.clone())
    };
    emit(Reply::Diagnostic(diagnostic));
    failure
}

fn run(compiled: &Compiled, request: &Request, emit: &mut dyn FnMut(Reply)) -> Result<(), Failure> {
    let result = runtime::run(compiled, &request.limits, &mut |message| {
        emit(Reply::Message(message))
    });
    let Err(err) = result else {
        return Ok(());
    };
    // Point a verifier rejection at the script, then give the full log.
    if let Some(rejected) = err.downcast_ref::<VerifierRejected>() {
        if let Some(span) = rejected.span {
            emit(Reply::Diagnostic(Diagnostic::new(
                Code::VerifierRejected,
                span,
                "the kernel's verifier rejected the code generated for this",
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
    Ok(Plan {
        probes: compiled
            .object
            .programs
            .iter()
            .flat_map(|p| &p.attach)
            .map(|attach| {
                let AttachPoint::Tracepoint { category, name, .. } = attach;
                format!("tracepoint:{category}:{name}")
            })
            .collect(),
        intervals: compiled.intervals.iter().map(|i| i.period).collect(),
        maps: compiled
            .maps
            .iter()
            .map(|m| MapMeta {
                name: m.info.display_name(),
                key_types: m.info.key.iter().map(|ty| ty.name()).collect(),
                value: m.info.value.name(),
            })
            .collect(),
        limits: request.limits.clone(),
        estimated_map_memory: compiled.object.estimated_memory(cpus),
        cpus,
    })
}
