use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use creeprs::codegen::lower::{Compiled, DEFAULT_MAP_ENTRIES, compile};
use creeprs::input::{ScriptInput, read_script};
use creeprs::output::{CheckReport, Format, Output};
use creeprs::protocol::{Limits, MapMeta};
use creeprs::runtime::{self, DEFAULT_MAX_EVENTS, MAX_DURATION, MapMemoryLimit, VerifierRejected};
use creeprs::syntax::diagnostic::{Code, ScriptError};
use creeprs::syntax::parser::parse;
use creeprs::syntax::span::Source;
use creeprs::types::target::LocalTarget;
use creeprs::types::{self, AttachPoint};

/// A bpftrace-like tracer for Linux, in one static binary.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a script until its time limit or Ctrl-C, then print its maps
    Run(CommonArgs),
    /// Check a script and show what it would trace. Loads and attaches nothing
    Check(CommonArgs),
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
}

/// Where to read the script from. With neither -e nor a file, it is read from
/// stdin.
#[derive(Args)]
struct ScriptArgs {
    /// The script itself
    #[arg(short = 'e', value_name = "SCRIPT", conflicts_with = "file")]
    expr: Option<String>,
    /// A file holding the script, or - for stdin
    file: Option<PathBuf>,
}

// The defaults are strings so `--help` shows them the way users type them. A
// test checks that they match the library's defaults.
#[derive(Args)]
struct LimitArgs {
    /// Stop after this long, such as 30s, 5m or 1h (at most 24h)
    #[arg(long, value_name = "TIME", default_value = "30s", value_parser = parse_duration)]
    duration: Duration,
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
}

impl LimitArgs {
    fn limits(&self) -> Limits {
        Limits {
            duration: self.duration,
            map_entries: self.map_entries,
            max_map_memory: self.max_map_memory,
            max_events: self.max_events,
        }
    }
}

impl ScriptArgs {
    fn input(&self) -> ScriptInput<'_> {
        match (&self.expr, &self.file) {
            (Some(text), _) => ScriptInput::Inline(text),
            (None, Some(path)) => ScriptInput::File(path),
            (None, None) => ScriptInput::Default,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (Command::Run(args) | Command::Check(args)) = &cli.command;
    let format = if args.json {
        Format::Json
    } else {
        Format::Human
    };
    let (mut stdout, mut stderr) = (io::stdout().lock(), io::stderr().lock());
    let mut output = Output::new(format, &mut stdout, &mut stderr);

    let result = match &cli.command {
        Command::Run(args) => run(args, &mut output),
        Command::Check(args) => check(args, &mut output),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // If even the error can't be written, there's nowhere left to
            // report it.
            let _ = report_error(&mut output, &err);
            ExitCode::FAILURE
        }
    }
}

// Reads, parses, checks and compiles the script, reporting any warnings.
fn prepare(args: &CommonArgs, output: &mut Output) -> Result<(Source, Compiled)> {
    let source = read_script(args.script.input())?;
    let script_error = |diagnostic| ScriptError {
        source: source.clone(),
        diagnostic,
    };
    let script = parse(&source).map_err(script_error)?;
    let checked = types::check(&source, &script, &LocalTarget).map_err(script_error)?;
    for warning in &checked.warnings {
        output.diagnostic(&source, warning)?;
    }
    let compiled = compile(&checked.script, args.limits.map_entries).map_err(script_error)?;
    Ok((source, compiled))
}

fn run(args: &CommonArgs, output: &mut Output) -> Result<()> {
    let (source, compiled) = prepare(args, output)?;
    // Keep running even if output fails (say, stdout was closed), so the
    // probes are detached and the run ends the normal way. Report the first
    // failure afterwards.
    let mut output_error = None;
    let result = runtime::run(&compiled, &args.limits.limits(), &mut |message| {
        if output_error.is_none()
            && let Err(err) = output.message(&message)
        {
            output_error = Some(err);
        }
    });
    if let Err(err) = result {
        // Point a verifier rejection at the script, then show the full log.
        if let Some(rejected) = err.downcast_ref::<VerifierRejected>()
            && let Some(span) = rejected.span
        {
            let diagnostic = creeprs::syntax::diagnostic::Diagnostic::new(
                Code::VerifierRejected,
                span,
                "the kernel's verifier rejected the code generated for this",
            );
            output.diagnostic(&source, &diagnostic)?;
        }
        return Err(err);
    }
    match output_error {
        Some(err) => Err(anyhow::Error::new(err).context("writing the results failed")),
        None => Ok(()),
    }
}

fn check(args: &CommonArgs, output: &mut Output) -> Result<()> {
    let (source, compiled) = prepare(args, output)?;
    let cpus = aya::util::nr_cpus()
        .map_err(|(path, err)| anyhow::anyhow!("can't read {path}: {err}"))?
        .get();
    let probes = compiled
        .object
        .programs
        .iter()
        .flat_map(|p| &p.attach)
        .map(|attach| {
            let AttachPoint::Tracepoint { category, name, .. } = attach;
            format!("tracepoint:{category}:{name}")
        })
        .collect();
    let intervals = compiled.intervals.iter().map(|i| i.period).collect();
    let maps = compiled
        .maps
        .iter()
        .map(|m| MapMeta {
            name: m.info.display_name(),
            key_types: m.info.key.iter().map(|ty| ty.name()).collect(),
            value: m.info.value.name(),
        })
        .collect();
    output.check_report(&CheckReport {
        source: source.name(),
        probes,
        intervals,
        maps,
        limits: args.limits.limits(),
        estimated_map_memory: compiled.object.estimated_memory(cpus),
        cpus,
    })?;
    Ok(())
}

fn report_error(output: &mut Output, err: &anyhow::Error) -> io::Result<()> {
    if let Some(ScriptError { source, diagnostic }) = err.downcast_ref() {
        return output.diagnostic(source, diagnostic);
    }
    if let Some(rejected) = err.downcast_ref::<VerifierRejected>() {
        return output.error(Code::VerifierRejected.as_str(), &rejected.to_string());
    }
    if err.downcast_ref::<MapMemoryLimit>().is_some() {
        return output.error("map-memory-limit", &err.to_string());
    }
    output.error("error", &format!("{err:#}"))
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
    if duration > MAX_DURATION {
        return Err(
            "the time limit can be at most 24h; split longer investigations into several runs"
                .to_string(),
        );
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
    use creeprs::runtime::{DEFAULT_DURATION, DEFAULT_MAX_MAP_MEMORY};

    use super::*;

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("45"), Ok(Duration::from_secs(45)));
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_duration("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("24h"), Ok(MAX_DURATION));
        assert!(parse_duration("25h").unwrap_err().contains("at most 24h"));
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
        let cli = Cli::try_parse_from(["creeprs", "check", "-e", "x"]).unwrap();
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.limits.duration, DEFAULT_DURATION);
        assert_eq!(args.limits.max_map_memory, DEFAULT_MAX_MAP_MEMORY);
        assert_eq!(args.limits.map_entries, DEFAULT_MAP_ENTRIES);
        assert_eq!(args.limits.max_events, DEFAULT_MAX_EVENTS);
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
