use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use creeprs::input::{ScriptInput, read_script};
use creeprs::runtime::{MAX_DURATION, count_tracepoint};
use creeprs::syntax::diagnostic::ScriptError;
use creeprs::syntax::parser::parse;

/// How long `count-syscalls` runs when no duration is given.
const DEFAULT_SECONDS: u64 = 5;

/// A bpftrace-like tracer for Linux, in one static binary.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Parse a script and show what it would trace. Loads and attaches nothing
    Check(ScriptArgs),
    /// Milestone 0 demo: count raw_syscalls:sys_enter events (needs root)
    CountSyscalls {
        /// How long to count for
        #[arg(
            default_value_t = DEFAULT_SECONDS,
            value_parser = clap::value_parser!(u64).range(1..=MAX_DURATION.as_secs()),
        )]
        seconds: u64,
    },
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
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // A script error renders itself, starting with "error[code]".
            match err.downcast_ref::<ScriptError>() {
                Some(script_error) => eprintln!("{script_error}"),
                None => eprintln!("error: {err:#}"),
            }
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Check(args) => check(&args),
        Command::CountSyscalls { seconds } => {
            let duration = Duration::from_secs(seconds);
            let count = count_tracepoint("raw_syscalls", "sys_enter", duration)?;
            println!("raw_syscalls:sys_enter fired {count} times in {seconds}s");
            Ok(())
        }
    }
}

fn check(args: &ScriptArgs) -> Result<()> {
    let source = read_script(args.input())?;
    let script = match parse(&source) {
        Ok(script) => script,
        Err(diagnostic) => return Err(ScriptError { source, diagnostic }.into()),
    };

    println!("script {:?} parsed", source.name());
    println!("probes:");
    for block in &script.probes {
        for probe in &block.probes {
            // Probes only contain ASCII letters, digits and a few symbols, so
            // they are safe to print as they are.
            println!("  {}", probe.parts.join(":"));
        }
    }
    println!("not checked yet: probe names, types, map memory and limits");
    println!("nothing was loaded or attached");
    Ok(())
}
