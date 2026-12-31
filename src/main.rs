use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use std::io::Write;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};

use scry::codegen::lower::DEFAULT_MAP_ENTRIES;
use scry::input::{ScriptInput, read_script};
use scry::output::hosts::{self, HostWriter};
use scry::output::{Format, Output, escape_text};
use scry::protocol::{Action, Import, Limits, Message, Reply, Request, StopReason};
use scry::remote::binaries::Binaries;
use scry::remote::many::{self, Event};
use scry::remote::ssh::parse_destination;
use scry::runlog::{self, Outcome, RunLog, RunStart};
use scry::runtime::{DEFAULT_MAX_EVENTS, DEFAULT_MAX_PROBES};
use scry::syntax::on_script_stack;
use scry::syntax::span::Source;
use scry::{imports, remote, session};

/// A bpftrace-like tracer for Linux, in one static binary.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a script until it is stopped, then print its maps
    Run(RunArgs),
    /// Check a script and show what it would trace. Loads and attaches nothing
    Check(CommonArgs),
    /// List the probes a host has, such as `scry probes 'syscalls:*open*'`
    Probes(ProbesArgs),
    /// Sample every CPU's stacks until stopped, then draw them as a flame
    /// graph
    Flamegraph(FlamegraphArgs),
    /// Check whether a host can be traced: kernel, privileges, tracefs, BTF.
    /// Attaches one test probe for a moment, which traces only itself
    Doctor(DoctorArgs),
    /// Serve one request from stdin as the agent of a remote run
    #[command(hide = true)]
    Agent {
        /// Delete this file, which must be this binary, once started
        #[arg(long, value_name = "PATH")]
        remove: Option<PathBuf>,
    },
}

#[derive(Args)]
struct CommonArgs {
    #[command(flatten)]
    script: ScriptArgs,
    #[command(flatten)]
    limits: LimitArgs,
    /// Print one JSON object per line instead of text
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    target: TargetArgs,
}

/// What to trace, and where.
#[derive(Args)]
struct TargetArgs {
    /// Trace scry's own processes too: itself and, over SSH, the session
    /// that started it. They are left out by default, so the run doesn't
    /// trace its own output
    #[arg(long)]
    include_self: bool,
    /// Record user stacks by build ID and file offset, so the stacks of
    /// processes that exit within a second still get names. Takes four
    /// times the memory for stacks and a lookup for every frame
    #[arg(long)]
    build_ids: bool,
    /// Trace only this process: kernel probes return at once for any other.
    /// Its ID as the traced host's initial PID namespace sees it
    #[arg(short = 'p', long = "pid", value_name = "PID",
          value_parser = clap::value_parser!(u32).range(1..=4_194_304))]
    pid: Option<u32>,
    /// Start this command with `sh -c`, trace only it, and stop when it
    /// exits. It is held until the probes are attached, and gets SIGTERM if
    /// the run stops first. On this machine only, not with --host
    #[arg(
        short = 'c',
        long = "command",
        value_name = "CMD",
        conflicts_with = "pid"
    )]
    command: Option<String>,
    #[command(flatten)]
    remote: RemoteArgs,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Refuse to run unless the plan still has this hash, from an earlier
    /// `scry check` with the same arguments: the same script, limits,
    /// probes and host. This catches accidental changes; anyone can copy a
    /// hash, so it doesn't prove that a person approved
    #[arg(long, value_name = "HASH")]
    approved: Option<String>,
    /// Print maps of counts and sums as folded stacks, one line per key,
    /// for flame graph tools. Everything else goes to stderr
    #[arg(long, conflicts_with = "json")]
    folded: bool,
}

#[derive(Args)]
struct FlamegraphArgs {
    /// How many times a second to sample each CPU
    #[arg(long, value_name = "N", default_value_t = 99,
          value_parser = clap::value_parser!(u32).range(1..=i64::from(scry::flamegraph::MAX_HZ)))]
    hz: u32,
    /// Where to write it, or - for stdout. Without it, flamegraph.svg, or
    /// stdout with --folded
    #[arg(short = 'o', long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Write folded stacks, as `scry run --folded` does, instead of an SVG
    #[arg(long)]
    folded: bool,
    #[command(flatten)]
    limits: LimitArgs,
    #[command(flatten)]
    target: TargetArgs,
}

#[derive(Args)]
struct ProbesArgs {
    /// What to list: CATEGORY:NAME with * and ? wildcards, such as
    /// 'syscalls:sys_enter_open*', or a word to find anywhere. Kernel
    /// functions too, as kprobes; 'kprobe:vfs_*' (or kretprobe:, fentry:,
    /// fexit:) lists only them, and 'tracepoint:...' only tracepoints.
    /// 'uprobe:BINARY:PATTERN' lists a program's or library's functions,
    /// and 'usdt:BINARY' its USDT probes. All without one
    pattern: Option<String>,
    /// Show each probe's arguments and their types
    #[arg(short = 'v', long = "args")]
    args: bool,
    /// Print one JSON object per line instead of text
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    remote: RemoteArgs,
}

#[derive(Args)]
struct DoctorArgs {
    /// Print one JSON object per line instead of text
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    remote: RemoteArgs,
}

/// Where to run. Without these, the script runs on this machine.
#[derive(Args)]
struct RemoteArgs {
    /// Run on this host over SSH, such as ssh://user@web1. A port can follow,
    /// and a name from ~/.ssh/config works too. Give it again for each
    /// further host to run on all of them at once, with each one's output
    /// marked. Limits such as --max-events are for each host
    #[arg(long, value_name = "ssh://USER@HOST", value_parser = parse_destination)]
    host: Vec<String>,
    /// Reach the host with this shell command instead of `ssh`, such as
    /// 'gcloud compute ssh web1 --'. The remote command is added at the end
    #[arg(long, value_name = "COMMAND")]
    ssh_command: Option<String>,
    /// Start the remote agent from a file in a private temp directory,
    /// deleted once it starts, instead of from memory. For hosts whose
    /// security tools flag programs run from memory
    #[arg(long)]
    temp_file: bool,
    /// Send this scry to hosts of its architecture, instead of a copy of the
    /// one you are running. The path is on this machine. Needed for a host of
    /// another architecture, and must be a static build of the same version
    #[arg(long, value_name = "PATH")]
    remote_scry_binary: Option<PathBuf>,
    /// Run the script through an agent started by this shell command, such
    /// as `sudo scry agent`. For testing the agent protocol
    #[arg(long, value_name = "COMMAND", hide = true,
          conflicts_with_all = ["host", "ssh_command"])]
    agent_command: Option<String>,
}

impl RemoteArgs {
    // How to reach `host`, one of `self.host`, or the one `ssh_command`
    // names.
    fn options(&self, host: Option<&str>) -> remote::Options {
        remote::Options {
            host: host.map(str::to_string),
            ssh_command: self.ssh_command.clone(),
            force_temp_file: self.temp_file,
        }
    }
}

/// Where to read the script from. With neither -e nor a file, it is read from
/// stdin.
#[derive(Args)]
struct ScriptArgs {
    /// The script itself
    #[arg(short = 'e', value_name = "SCRIPT")]
    expr: Option<String>,
    /// A file holding the script (or - for stdin) unless -e gives it, then
    /// the script's arguments: $1 and on, and after --, --NAME=VALUE options
    #[arg(value_name = "FILE] [ARGS")]
    args: Vec<String>,
}

// The defaults are strings so `--help` shows them the way users type them. A
// test checks that they match the library's defaults.
#[derive(Args)]
struct LimitArgs {
    /// Stop after this long, such as 30s, 5m or 1h. With no time limit, a
    /// run stops on Ctrl-C, exit() or --max-events
    #[arg(long, value_name = "TIME", value_parser = parse_duration)]
    duration: Option<Duration>,
    /// How many keys each map can hold. Memory for them is reserved up front
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAP_ENTRIES,
          value_parser = clap::value_parser!(u32).range(1..=1 << 24))]
    map_entries: u32,
    /// Refuse to run if the maps would need more kernel memory than this,
    /// such as 64M or 1G
    #[arg(long, value_name = "SIZE", default_value = "64M", value_parser = parse_size)]
    max_map_memory: u64,
    /// Stop after this many printf events and map prints
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_EVENTS,
          value_parser = clap::value_parser!(u64).range(1..))]
    max_events: u64,
    /// Refuse a script that attaches to more probes than this, as a
    /// wildcard easily can
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_PROBES,
          value_parser = clap::value_parser!(u32).range(1..=100_000))]
    max_probes: u32,
}

impl LimitArgs {
    // The limits when there's no script to apply them to.
    fn default_limits() -> Limits {
        Limits {
            duration: None,
            map_entries: DEFAULT_MAP_ENTRIES,
            max_map_memory: 64 << 20,
            max_events: DEFAULT_MAX_EVENTS,
            max_probes: DEFAULT_MAX_PROBES,
        }
    }

    fn limits(&self) -> Limits {
        Limits {
            duration: self.duration,
            map_entries: self.map_entries,
            max_map_memory: self.max_map_memory,
            max_events: self.max_events,
            max_probes: self.max_probes,
        }
    }
}

impl ScriptArgs {
    fn input(&self) -> ScriptInput<'_> {
        match (&self.expr, self.args.first()) {
            (Some(text), _) => ScriptInput::Inline(text),
            (None, Some(path)) => ScriptInput::File(Path::new(path)),
            (None, None) => ScriptInput::Default,
        }
    }

    // The script's arguments: everything after the file, or everything
    // with -e.
    fn params(&self) -> Vec<String> {
        let skip = usize::from(self.expr.is_none());
        self.args.iter().skip(skip).cloned().collect()
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (invocation, format) = match &cli.command {
        Command::Run(args) => (
            Invocation {
                approved: args.approved.clone(),
                ..Invocation::script(Action::Run, &args.common)
            },
            if args.folded {
                Format::Folded
            } else {
                format(args.common.json)
            },
        ),
        Command::Check(args) => (Invocation::script(Action::Check, args), format(args.json)),
        Command::Probes(args) => (
            Invocation {
                action: Action::Probes {
                    pattern: args.pattern.clone(),
                    args: args.args,
                },
                script: None,
                limits: LimitArgs::default_limits(),
                include_self: false,
                build_ids: false,
                pid: None,
                command: None,
                approved: None,
                remote: &args.remote,
            },
            format(args.json),
        ),
        Command::Doctor(args) => (
            Invocation {
                action: Action::Doctor,
                script: None,
                limits: LimitArgs::default_limits(),
                include_self: false,
                build_ids: false,
                pid: None,
                command: None,
                approved: None,
                remote: &args.remote,
            },
            format(args.json),
        ),
        Command::Agent { remove } => return agent(remove.as_deref()),
        Command::Flamegraph(args) => return flamegraph(args),
    };
    let (mut stdout, mut stderr) = (io::stdout().lock(), io::stderr().lock());
    match execute(&invocation, format, &mut stdout, &mut stderr) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            // If even the error can't be written, there's nowhere left to
            // report it.
            let _ =
                Output::new(format, &mut stdout, &mut stderr).error("error", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn format(json: bool) -> Format {
    if json { Format::Json } else { Format::Human }
}

fn flamegraph(args: &FlamegraphArgs) -> ExitCode {
    let path = match (&args.output, args.folded) {
        (Some(path), _) => path.clone(),
        (None, false) => PathBuf::from("flamegraph.svg"),
        (None, true) => PathBuf::from("-"),
    };
    let path = (path != Path::new("-")).then_some(path);
    let existed = path.as_ref().is_some_and(|path| path.exists());
    let result = draw_flamegraph(args, path.as_deref());
    // Keep the graph of the hosts that didn't fail.
    let keep = match &result {
        Ok(true) => true,
        Ok(false) => (path.as_ref()).is_some_and(|p| p.metadata().is_ok_and(|m| m.len() > 0)),
        Err(_) => false,
    };
    if !keep
        && !existed
        && let Some(path) = &path
    {
        let _ = std::fs::remove_file(path);
    }
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            let mut status = io::stderr().lock();
            let _ = Output::new(Format::Human, &mut io::sink(), &mut status)
                .error("error", &format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

// Runs the flame graph script and draws the result to `path`, or to stdout if
// it is `None`. The file is opened before the run, so that a path that can't
// be written fails right away. It is only truncated once there is something to
// write.
fn draw_flamegraph(args: &FlamegraphArgs, path: Option<&Path>) -> Result<bool> {
    let file = match path {
        Some(path) => Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .with_context(|| format!("can't write {}", path.display()))?,
        ),
        None => None,
    };
    let script = ScriptArgs {
        expr: Some(scry::flamegraph::script(args.hz)),
        args: Vec::new(),
    };
    let invocation = Invocation::traced(Action::Run, &script, &args.limits, &args.target);
    let mut folded = Vec::new();
    let mut status = io::stderr().lock();
    let succeeded = execute(&invocation, Format::Folded, &mut folded, &mut status)?;
    // With several hosts, draw the ones that worked.
    if !succeeded && (args.target.remote.host.len() < 2 || folded.is_empty()) {
        return Ok(false);
    }
    let folded = String::from_utf8_lossy(&folded);
    let mut out: Box<dyn Write> = match file {
        Some(file) => {
            file.set_len(0)?;
            Box::new(io::BufWriter::new(file))
        }
        None => Box::new(io::stdout().lock()),
    };
    let place = path.map_or("stdout".to_string(), |path| path.display().to_string());
    let mut sink = io::sink();
    let mut status = Output::new(Format::Human, &mut sink, &mut status);
    if args.folded {
        out.write_all(folded.as_bytes())?;
        out.flush()?;
        if folded.is_empty() {
            status.notice("no samples were recorded")?;
        }
        return Ok(succeeded);
    }
    let Some(drawn) = scry::flamegraph::svg(&folded, &subtitle(args), &mut out)? else {
        bail!("no samples were recorded, so there is no flame graph to draw");
    };
    out.flush()?;
    status.notice(&format!(
        "wrote {}: {} samples in {} stacks",
        escape_text(&place),
        drawn.samples,
        drawn.stacks
    ))?;
    Ok(succeeded)
}

// What a flame graph sampled, such as `99 Hz, process 412, on web1`.
fn subtitle(args: &FlamegraphArgs) -> String {
    let target = &args.target;
    let mut parts = vec![format!("{} Hz", args.hz)];
    if let Some(pid) = target.pid {
        parts.push(format!("process {pid}"));
    }
    if let Some(command) = &target.command {
        parts.push(format!("command {command}"));
    }
    if !target.remote.host.is_empty() {
        parts.push(format!("on {}", target.remote.host.join(", ")));
    }
    parts.join(", ")
}

// Serves a request on stdin and stdout. Problems with the conversation
// itself go to stderr, which the local side shows.
fn agent(remove: Option<&std::path::Path>) -> ExitCode {
    let started = remote::agent::start(remove);
    if let Err(err) = &started {
        eprintln!("scry agent: {err:#}");
        return ExitCode::FAILURE;
    }
    match remote::agent::serve(io::stdin(), io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("scry agent: {err:#}");
            ExitCode::FAILURE
        }
    }
}

// The command to run, as given on the command line.
struct Invocation<'a> {
    action: Action,
    script: Option<&'a ScriptArgs>,
    limits: Limits,
    include_self: bool,
    build_ids: bool,
    pid: Option<u32>,
    command: Option<String>,
    approved: Option<String>,
    remote: &'a RemoteArgs,
}

impl Invocation<'_> {
    fn script(action: Action, args: &CommonArgs) -> Invocation<'_> {
        Invocation::traced(action, &args.script, &args.limits, &args.target)
    }

    fn traced<'a>(
        action: Action,
        script: &'a ScriptArgs,
        limits: &LimitArgs,
        target: &'a TargetArgs,
    ) -> Invocation<'a> {
        let args = target;
        Invocation {
            action,
            script: Some(script),
            limits: limits.limits(),
            include_self: args.include_self,
            build_ids: args.build_ids,
            pid: args.pid,
            command: args.command.clone(),
            approved: None,
            remote: &args.remote,
        }
    }
}

// Runs the request here or through agents, and writes the replies in `format`.
// Returns whether it succeeded. With several hosts, that means on all of them.
fn execute(
    invocation: &Invocation,
    format: Format,
    out: &mut dyn Write,
    status: &mut dyn Write,
) -> Result<bool> {
    let mut output = Output::new(format, out, status);
    let source = match invocation.script {
        Some(script) => {
            let mut source = read_script(script.input())?;
            let path = script.input().path();
            let loaded = on_script_stack(|| imports::load(&mut source, path))
                .context("can't start a thread to read the script on")?;
            if let Err(diagnostic) = loaded {
                output.diagnostic(&source, &diagnostic)?;
                return Ok(false);
            }
            source
        }
        None => Source::new("-", "").expect("an empty script fits"),
    };
    let action = invocation.action.clone();
    let request = Request {
        action: action.clone(),
        source_name: source.name().to_string(),
        script: source.text().to_string(),
        imports: source
            .files()
            .skip(1)
            .map(|(name, text)| Import {
                name: name.to_string(),
                text: text.to_string(),
            })
            .collect(),
        params: invocation
            .script
            .map(ScriptArgs::params)
            .unwrap_or_default(),
        limits: invocation.limits.clone(),
        include_self: invocation.include_self,
        build_ids: invocation.build_ids,
        pid: invocation.pid,
        command: invocation.command.clone(),
        approved: invocation.approved.clone(),
    };
    let remote = invocation.remote;
    let is_remote =
        !remote.host.is_empty() || remote.ssh_command.is_some() || remote.agent_command.is_some();
    ensure!(
        !(is_remote && request.command.is_some()),
        "`-c` runs a command on this machine only; on a traced host, start it there and trace it with `-p PID`"
    );
    if remote.host.len() > 1 {
        check_hosts(&remote.host, &request)?;
        return execute_on_hosts(&request, &source, remote, format, out, status);
    }
    let host = remote.host.first().map(String::as_str);
    let mut presenter = Presenter::new(output, &source);
    let log = match action {
        Action::Run => start_log(&request, host, remote, &mut presenter.output)?,
        _ => None,
    };
    let result = deliver(&request, host, remote, &mut presenter);
    presenter.finish_log(log, &result)?;
    result?;
    if let Some(err) = presenter.output_error {
        return Err(anyhow::Error::new(err).context("writing the results failed"));
    }
    Ok(presenter.succeeded)
}

// Refuses options that only make sense for a single host.
fn check_hosts(hosts: &[String], request: &Request) -> Result<()> {
    if let Some((_, host)) = (hosts.iter().enumerate()).find(|(i, host)| hosts[..*i].contains(host))
    {
        bail!("--host {} is given twice", escape_text(host));
    }
    ensure!(
        request.approved.is_none(),
        "--approved takes the hash of a plan for one host, so it can't be used with several"
    );
    ensure!(
        request.pid.is_none(),
        "`-p` names a process on one host, so it can't be used with several"
    );
    Ok(())
}

// Runs the request on every host at once. If a host fails, this reports it and
// continues with the others.
fn execute_on_hosts(
    request: &Request,
    source: &Source,
    remote: &RemoteArgs,
    format: Format,
    out: &mut dyn Write,
    status: &mut dyn Write,
) -> Result<bool> {
    let mut binaries = Binaries::new(remote.remote_scry_binary.as_deref())?;
    let labels = hosts::labels(&remote.host);
    let (out, status) = (RefCell::new(out), RefCell::new(status));
    // JSON and folded lines include the name of the host themselves.
    let mut writers: Vec<_> = labels
        .iter()
        .map(|label| {
            let label = |labeled: bool| labeled.then(|| label.clone());
            (
                HostWriter::new(&out, label(format == Format::Human)),
                HostWriter::new(&status, label(format != Format::Json)),
            )
        })
        .collect();
    let mut runs = Vec::new();
    for (host, (out, status)) in remote.host.iter().zip(&mut writers) {
        let mut output = Output::new(format, out, status).for_host(host);
        let log = match request.action {
            Action::Run => start_log(request, Some(host), remote, &mut output)?,
            _ => None,
        };
        runs.push((Presenter::new(output, source), log));
    }
    let targets: Vec<many::Host> = (remote.host.iter().zip(labels))
        .map(|(host, label)| many::Host {
            options: remote.options(Some(host)),
            label,
        })
        .collect();
    many::call(&targets, &mut binaries, request, &mut |index, event| {
        let (presenter, log) = &mut runs[index];
        match event {
            Event::Connected { target, notices } => {
                presenter.write(|output| connected(output, &request.action, &target, &notices));
            }
            Event::Reply(reply) => presenter.reply(*reply),
            Event::Ended(result) => {
                let logged = presenter.finish_log(log.take(), &result);
                presenter.write(|output| {
                    logged?;
                    if let Err(err) = result {
                        output.error("error", &format!("{err:#}"))?;
                    }
                    output.finish()
                });
            }
        }
    })?;
    let mut failed = Vec::new();
    for ((presenter, _), host) in runs.into_iter().zip(&remote.host) {
        if let Some(err) = presenter.output_error {
            return Err(anyhow::Error::new(err).context("writing the results failed"));
        }
        if !presenter.succeeded {
            failed.push(escape_text(host));
        }
    }
    if !failed.is_empty() {
        let (mut out, mut status) = (HostWriter::new(&out, None), HostWriter::new(&status, None));
        Output::new(format, &mut out, &mut status).notice(&format!(
            "failed on {} of {} hosts: {}",
            failed.len(),
            remote.host.len(),
            failed.join(", ")
        ))?;
    }
    Ok(failed.is_empty())
}

// Records the start of a run in the run log. If the log can't be written, this
// shows a notice and the run continues.
fn start_log(
    request: &Request,
    host: Option<&str>,
    remote: &RemoteArgs,
    output: &mut Output,
) -> Result<Option<RunLog>> {
    let Some(path) = runlog::default_path() else {
        output.notice("not logging this run: neither XDG_STATE_HOME nor HOME is set")?;
        return Ok(None);
    };
    let host = match (host, &remote.ssh_command, &remote.agent_command) {
        (Some(host), _, _) => host.to_string(),
        (None, Some(command), _) => format!("ssh command: {command}"),
        (None, None, Some(command)) => format!("agent command: {command}"),
        (None, None, None) => "local".to_string(),
    };
    let start = RunStart {
        host: &host,
        source_name: &request.source_name,
        script: &request.script,
        imports: &request.imports,
        limits: &request.limits,
        params: &request.params,
        pid: request.pid,
        command: request.command.as_deref(),
        include_self: request.include_self,
        approved: request.approved.as_deref(),
    };
    match RunLog::start(&path, &start) {
        Ok(log) => Ok(Some(log)),
        Err(err) => {
            output.notice(&format!(
                "not logging this run: can't write {}: {err}",
                path.display()
            ))?;
            Ok(None)
        }
    }
}

// Runs the request through an agent, on a remote host over SSH, or in this
// process.
fn deliver(
    request: &Request,
    host: Option<&str>,
    remote: &RemoteArgs,
    presenter: &mut Presenter,
) -> Result<()> {
    if let Some(command) = &remote.agent_command {
        let mut shell = std::process::Command::new("/bin/sh");
        shell.arg("-c").arg(command);
        remote::agent::call(shell, None, request, &mut |reply| presenter.reply(reply))?;
    } else if host.is_some() || remote.ssh_command.is_some() {
        let mut binaries = Binaries::new(remote.remote_scry_binary.as_deref())?;
        let connection = remote::connect(&remote.options(host), &mut binaries)?;
        connected(
            &mut presenter.output,
            &request.action,
            &connection.target,
            &connection.notices,
        )?;
        remote::agent::call(
            connection.command,
            Some(connection.bootstrap),
            request,
            &mut |reply| presenter.reply(reply),
        )?;
    } else {
        session::execute(request, &mut |reply| presenter.reply(reply));
    }
    Ok(())
}

// Tells the user that an agent is about to be started on a host, and what it
// will do there.
fn connected(
    output: &mut Output,
    action: &Action,
    target: &str,
    notices: &[String],
) -> io::Result<()> {
    let target = escape_text(target);
    let started = match action {
        Action::Run => format!("running on {target}"),
        Action::Check => format!(
            "checking on {target}: a copy of scry is sent there to compile against its kernel, but nothing is loaded or attached"
        ),
        Action::Probes { .. } => format!(
            "searching on {target}: a copy of scry is sent there to read its probes, but nothing is loaded or attached"
        ),
        Action::Doctor => format!(
            "checking {target}: a copy of scry is sent there to look, and attaches one test probe for a moment, which traces only itself"
        ),
    };
    output.notice(&started)?;
    notices.iter().try_for_each(|notice| output.notice(notice))
}

// Turns replies into output, using the local copy of the script.
struct Presenter<'a> {
    output: Output<'a>,
    source: &'a Source,
    succeeded: bool,
    // The first error from writing output. Nothing more is written after it,
    // but the run continues, so that the probes are detached in the normal
    // way.
    output_error: Option<io::Error>,
    // For the run log: why the run stopped, or the code and message of its
    // failure.
    stop: Option<StopReason>,
    failure: Option<(String, String)>,
}

impl<'a> Presenter<'a> {
    fn new(output: Output<'a>, source: &'a Source) -> Presenter<'a> {
        Presenter {
            output,
            source,
            succeeded: false,
            output_error: None,
            stop: None,
            failure: None,
        }
    }

    // Writes some output, unless an earlier write has failed.
    fn write(&mut self, write: impl FnOnce(&mut Output<'a>) -> io::Result<()>) {
        if self.output_error.is_none() {
            self.output_error = write(&mut self.output).err();
        }
    }

    // Records the end of a run in the run log, if its start was recorded.
    fn finish_log(&mut self, log: Option<RunLog>, result: &Result<()>) -> io::Result<()> {
        let Some(log) = log else {
            return Ok(());
        };
        let outcome = match (result, self.failure.take(), self.stop.take()) {
            (Err(err), _, _) => Outcome::Error(format!("{err:#}")),
            (Ok(()), Some((code, message)), _) => Outcome::Failed { code, message },
            (Ok(()), None, Some(reason)) => Outcome::Finished(reason),
            (Ok(()), None, None) => Outcome::Error("the run ended without saying why".to_string()),
        };
        match log.finish(&outcome) {
            Ok(()) => Ok(()),
            Err(err) => self
                .output
                .notice(&format!("couldn't finish the run log entry: {err}")),
        }
    }

    fn reply(&mut self, reply: Reply) {
        match &reply {
            Reply::Message(Message::Finished { reason, .. }) => self.stop = Some(reason.clone()),
            Reply::Failed { code, message, .. } => {
                self.failure = Some((code.clone(), message.clone()));
            }
            _ => {}
        }
        if self.output_error.is_some() {
            return;
        }
        let result = match reply {
            Reply::Diagnostic(diagnostic) => self
                .output
                .diagnostic(self.source, &diagnostic.fit_to(self.source)),
            Reply::Plan(plan) => self.output.check_report(self.source.name(), &plan),
            Reply::Probes(probes) => self.output.probes(&probes),
            Reply::Doctor(checks) => self.output.doctor(&checks),
            Reply::Message(message) => self.output.message(&message),
            Reply::Failed {
                code,
                message,
                diagnosed,
            } => {
                if diagnosed {
                    Ok(())
                } else {
                    self.output.error(&code, &message)
                }
            }
            Reply::Done => {
                self.succeeded = true;
                Ok(())
            }
        };
        if let Err(err) = result {
            self.output_error = Some(err);
        }
    }
}

/// Parses a time such as `500ms`, `30s`, `5m` or `1h`. A bare number is
/// seconds.
fn parse_duration(text: &str) -> Result<Duration, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?} isn't a time such as 30s, 5m or 1h"))?;
    let duration = match unit {
        "ms" => Duration::from_millis(number),
        "" | "s" => Duration::from_secs(number),
        "m" => Duration::from_secs(number.saturating_mul(60)),
        "h" => Duration::from_secs(number.saturating_mul(3600)),
        _ => return Err(format!("unknown time unit {unit:?}: use ms, s, m or h")),
    };
    if duration.is_zero() {
        return Err("the time limit can't be zero".to_string());
    }
    Ok(duration)
}

/// Parses a size such as `64M`, `1G` or `512K` (powers of 1024, with an
/// optional `B` or `iB`). A bare number is bytes.
fn parse_size(text: &str) -> Result<u64, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?} isn't a size such as 64M or 1G"))?;
    let shift = match unit.trim_end_matches("iB").trim_end_matches('B') {
        "" => 0,
        "K" | "k" => 10,
        "M" | "m" => 20,
        "G" | "g" => 30,
        _ => return Err(format!("unknown size unit {unit:?}: use K, M or G")),
    };
    number
        .checked_mul(1 << shift)
        .ok_or_else(|| format!("{text:?} is too large"))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use scry::runtime::DEFAULT_MAX_MAP_MEMORY;

    use super::*;

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("45"), Ok(Duration::from_secs(45)));
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_duration("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("48h"), Ok(Duration::from_secs(48 * 3600)));
        assert!(parse_duration("0s").unwrap_err().contains("zero"));
        assert!(
            parse_duration("1d")
                .unwrap_err()
                .contains("unknown time unit")
        );
        assert!(parse_duration("s").is_err());
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("4096"), Ok(4096));
        assert_eq!(parse_size("512K"), Ok(512 << 10));
        assert_eq!(parse_size("64M"), Ok(64 << 20));
        assert_eq!(parse_size("64MiB"), Ok(64 << 20));
        assert_eq!(parse_size("1GB"), Ok(1 << 30));
        assert!(parse_size("1T").is_err());
        assert!(parse_size("99999999999999999999G").is_err());
    }

    #[test]
    fn defaults_match_the_library() {
        let cli = Cli::try_parse_from(["scry", "check", "-e", "x"]).unwrap();
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.limits.duration, None);
        assert_eq!(args.limits.max_map_memory, DEFAULT_MAX_MAP_MEMORY);
        assert_eq!(args.limits.map_entries, DEFAULT_MAP_ENTRIES);
        assert_eq!(args.limits.max_events, DEFAULT_MAX_EVENTS);
    }

    #[test]
    fn refuses_what_several_hosts_cant_share() {
        let refusal = |args: &[&str]| {
            let args = [&["scry", "run", "-e", "BEGIN { exit(); }"], args].concat();
            let Command::Run(args) = Cli::try_parse_from(args).unwrap().command else {
                unreachable!()
            };
            let invocation = Invocation {
                approved: args.approved.clone(),
                ..Invocation::script(Action::Run, &args.common)
            };
            let (mut out, mut status) = (Vec::new(), Vec::new());
            let result = execute(&invocation, Format::Human, &mut out, &mut status);
            result.unwrap_err().to_string()
        };
        let twice = refusal(&["--host", "a", "--host", "b", "--host", "ssh://a"]);
        assert_eq!(twice, "--host a is given twice");
        let hosts = ["--host", "a", "--host", "b"];
        let approved = refusal(&[&hosts[..], &["--approved", "0123"]].concat());
        assert!(approved.contains("one host"), "{approved}");
        let pid = refusal(&[&hosts[..], &["-p", "1"]].concat());
        assert!(pid.contains("one host"), "{pid}");
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    mod props {
        use proptest::prelude::*;
        use scry::output::format_duration;

        use super::*;

        proptest! {
            #[test]
            fn parses_times_in_each_unit(n in 1u64..1 << 40, unit in prop::sample::select(vec!["", "ms", "s", "m", "h"])) {
                let expected = match unit {
                    "ms" => Duration::from_millis(n),
                    "m" => Duration::from_secs(n * 60),
                    "h" => Duration::from_secs(n * 3600),
                    _ => Duration::from_secs(n),
                };
                prop_assert_eq!(parse_duration(&format!("{n}{unit}")), Ok(expected));
            }

            // A duration as shown to the user adds up to the original: `1h30m`
            // is `1h` and `30m`, and each of those parses.
            #[test]
            fn shows_times_that_parse_back(millis in 1u64..1 << 40) {
                let duration = Duration::from_millis(millis);
                let shown = format_duration(duration);
                let mut total = Duration::ZERO;
                let mut rest = shown.as_str();
                while !rest.is_empty() {
                    let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap();
                    let unit_len = rest[digits..].find(|c: char| c.is_ascii_digit()).unwrap_or(rest.len() - digits);
                    let (part, next) = rest.split_at(digits + unit_len);
                    total += parse_duration(part).unwrap();
                    rest = next;
                }
                prop_assert_eq!(total, duration, "{}", shown);
            }

            #[test]
            fn parses_sizes_or_says_too_large(n in any::<u64>(), unit in prop::sample::select(vec!["", "K", "k", "M", "MiB", "G", "GB"])) {
                let shift = match unit.chars().next() {
                    Some('K' | 'k') => 10,
                    Some('M') => 20,
                    Some('G') => 30,
                    _ => 0,
                };
                let parsed = parse_size(&format!("{n}{unit}"));
                match n.checked_mul(1 << shift) {
                    Some(bytes) => prop_assert_eq!(parsed, Ok(bytes)),
                    None => prop_assert!(parsed.unwrap_err().contains("too large")),
                }
            }

            #[test]
            fn refuses_odd_text_without_panicking(text in any::<String>()) {
                let _ = parse_duration(&text);
                let _ = parse_size(&text);
            }
        }
    }
}
