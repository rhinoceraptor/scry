//! Checks that scry leaves nothing behind if it is killed with SIGKILL at a
//! random moment, while it is loading, attaching, running or detaching. The
//! other tests only kill it at a few fixed points.

use std::time::Duration;

use crate::support::{VM_BIN, quote, setup};

/// Runs scry on the VM as root with `args`, and kills it after `delay`, or
/// lets it finish if there is no delay. Returns how long it ran, in
/// milliseconds.
fn run_and_kill(ctx: &crate::support::Ctx, args: &[&str], delay: Option<Duration>) -> u64 {
    let run: Vec<String> = std::iter::once(VM_BIN)
        .chain(["run"])
        .chain(args.iter().copied())
        .map(quote)
        .collect();
    let kill = match delay {
        Some(delay) => format!("sleep {:.3}; kill -9 $pid;", delay.as_secs_f64()),
        None => String::new(),
    };
    let code = format!(
        "start=$(date +%s%N); {} > /dev/null 2>&1 & pid=$!; {kill} wait $pid; \
         echo $(( ($(date +%s%N) - start) / 1000000 ))",
        run.join(" ")
    );
    let out = ctx.vm.out(&format!("sudo sh -c {}", quote(&code)));
    out.trim()
        .parse()
        .unwrap_or_else(|_| panic!("not a time: {out:?}"))
}

// Generates delays from a seed with xorshift64, so that a failure can be
// reproduced.
struct Delays(u64);

impl Delays {
    fn next(&mut self, most: u64) -> Duration {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        Duration::from_millis(self.0 % (most + 1))
    }
}

#[test]
#[ignore = "needs a test VM"]
fn killed_at_any_moment_leaves_nothing_behind() {
    let ctx = setup();
    let kills: usize = std::env::var("SCRY_KILLS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(8);
    let seed: u64 = std::env::var("SCRY_KILL_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0x5c7_2026);
    let mut delays = Delays(seed);
    // Each of these loads and attaches in a different way. Some take long
    // enough to attach and detach that a kill often happens during that time.
    let scenarios: Vec<(&str, Vec<&str>)> = vec![
        (
            "many kprobes",
            vec![
                "-e",
                "kprobe:vfs_* { @[func] = count(); }",
                "--max-probes",
                "1000",
            ],
        ),
        (
            "many tracepoints",
            vec![
                "-e",
                "tracepoint:syscalls:sys_enter_* { @[probe] = count(); }",
                "--max-probes",
                "1000",
            ],
        ),
        (
            "fentry and fexit",
            vec![
                "-e",
                "fentry:vfs_read, fentry:vfs_write { @ = count(); } fexit:vfs_read { @r = hist(retval); }",
            ],
        ),
        (
            "uprobes",
            vec![
                "-e",
                "uprobe:/bin/bash:readline { @ = count(); } uretprobe:/bin/bash:readline { @r = count(); }",
            ],
        ),
        (
            "events, pairs and stacks",
            vec![
                "-e",
                r#"kprobe:vfs_read { printf("%s\n", comm); @[kstack] = count(); }
                   pair read[tid] = kprobe:vfs_write -> kretprobe:vfs_write
                   read:end { @ns = hist(read.ns); }"#,
            ],
        ),
        (
            "a command",
            vec![
                "-e",
                "tracepoint:raw_syscalls:sys_enter { @ = count(); }",
                "-c",
                "sleep 31.7",
            ],
        ),
    ];
    for (name, args) in scenarios {
        let mut args = args;
        args.extend(["--duration", "1s"]);
        // How long a whole run takes, from start to the end of detaching.
        let whole = run_and_kill(&ctx, &args, None);
        for _ in 0..kills {
            let delay = delays.next(whole + whole / 10);
            run_and_kill(&ctx, &args, Some(delay));
            let mut left = ctx.vm.settle(Duration::from_secs(10));
            let command = ctx.vm.out("pgrep -a -f 'sleep 31[.]7' || true");
            left.extend(command.lines().map(str::to_owned));
            if !left.is_empty() {
                ctx.vm.sh("sudo pkill -9 -f 'sleep 31[.]7'");
                panic!(
                    "{name}: killed after {delay:?} of a {whole}ms run (seed {seed:#x}), \
                     scry left behind:\n{}",
                    left.join("\n")
                );
            }
        }
        eprintln!("{name}: a whole run takes {whole}ms; killed {kills} times, nothing left");
    }
}
