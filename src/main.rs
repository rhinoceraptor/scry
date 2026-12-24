use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use creeprs::input::{ScriptInput, read_script};
use creeprs::runtime::{MAX_DURATION, count_tracepoint};
use creeprs::syntax::diagnostic::ScriptError;
use creeprs::syntax::parser::parse;
use creeprs::types::target::LocalTarget;
use creeprs::types::{self, AttachPoint};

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
    /// Check a script and show what it would trace. Loads and attaches nothing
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
    let script_error = |diagnostic| ScriptError {
        source: source.clone(),
        diagnostic,
    };
    let script = parse(&source).map_err(script_error)?;
    let checked = types::check(&source, &script, &LocalTarget).map_err(script_error)?;
    for warning in &checked.warnings {
        eprint!("{}", warning.render(&source));
    }

    println!("script {:?} is valid", source.name());
    println!("probes:");
    for block in &checked.script.blocks {
        for attach in &block.attach {
            let AttachPoint::Tracepoint { category, name, .. } = attach;
            println!("  tracepoint:{category}:{name}");
        }
    }
    if !checked.script.maps.is_empty() {
        println!("maps:");
        for map in &checked.script.maps {
            let key: Vec<_> = map.key.iter().map(|ty| ty.name()).collect();
            let key = if key.is_empty() {
                String::new()
            } else {
                format!("[{}]", key.join(", "))
            };
            println!("  {}{key} = count()", map.display_name());
        }
    }
    println!("not checked yet: map memory and limits");
    println!("nothing was loaded or attached");
    Ok(())
}
