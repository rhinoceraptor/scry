use std::time::Duration;

use anyhow::{Context, Result, bail};

use creeprs::runtime::{MAX_DURATION, count_tracepoint};

/// How long `count-syscalls` runs when no duration is given.
const DEFAULT_SECONDS: u64 = 5;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("count-syscalls") => {}
        _ => bail!("usage: creeprs count-syscalls [SECONDS]"),
    }
    let seconds = match args.next() {
        Some(arg) => arg
            .parse()
            .with_context(|| format!("{arg:?} is not a whole number of seconds"))?,
        None => DEFAULT_SECONDS,
    };
    if seconds > MAX_DURATION.as_secs() {
        bail!(
            "{seconds} seconds is over the limit of {}",
            MAX_DURATION.as_secs()
        );
    }

    let count = count_tracepoint("raw_syscalls", "sys_enter", Duration::from_secs(seconds))?;
    println!("raw_syscalls:sys_enter fired {count} times in {seconds}s");
    Ok(())
}
