//! Tests of the commands and limits, run on the VM: `check`, `--approved`,
//! `probes`, `doctor`, errors, every way that a run can stop, leaving out
//! scry's own processes, and escaping.

use predicates::prelude::*;
use predicates::str::contains;
use regex::Regex;
use serde_json::{Value, json};

use crate::support::{Ctx, Trace, VM_BIN, json_lines, setup};

const QUIET: &str = "tracepoint:sched:sched_process_exit /pid == 1/ { @ = count(); }";

/// Returns the codes of the warnings from `check`.
fn warning_codes(ctx: &Ctx, args: &[&str]) -> Vec<String> {
    let mut command = vec!["check", "--json"];
    command.extend(args);
    let output = ctx.on(command).output().unwrap();
    json_lines(&output.stdout)
        .iter()
        .filter(|m| m["type"] == "warning")
        .map(|m| m["code"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// Runs `scry run --json` on the VM in a separate PID namespace, as in a
/// container.
fn in_namespace(ctx: &Ctx, args: &[&str]) -> Trace {
    let mut command = vec![
        "sudo",
        "unshare",
        "--pid",
        "--fork",
        "--mount-proc",
        VM_BIN,
        "run",
        "--json",
    ];
    command.extend(args);
    Trace::from(ctx.vm.command(command).output().unwrap())
}

/// Returns the `name` of each process that a run left out.
fn excluded(run: &Trace) -> Vec<&str> {
    run.started()["excluded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect()
}

#[test]
#[ignore = "needs a test VM"]
fn results_come_before_detaching_many_probes() {
    let ctx = setup();
    // Detaching takes the kernel about 50ms for each probe. With 20 probes or
    // more, the programs are told to stop, and the results are printed first.
    let names = [
        "read", "write", "openat", "close", "lseek", "mmap", "munmap", "brk", "ioctl", "pread64",
        "pwrite64", "readv", "writev", "dup", "dup3", "getpid", "getppid", "getuid", "geteuid",
        "getgid", "getegid", "gettid",
    ];
    let probes: Vec<String> = names
        .iter()
        .map(|n| format!("tracepoint:syscalls:sys_enter_{n}"))
        .collect();
    let script = format!("{} {{ @n[probe] = count(); }}", probes.join(", "));
    let run = ctx
        .trace(&script)
        .command("dd if=/dev/zero of=/dev/null bs=1 count=10 status=none")
        .run();
    run.assert_ok();
    let kinds: Vec<&str> = run
        .messages
        .iter()
        .filter_map(|m| m["type"].as_str())
        .filter(|t| ["map", "detaching", "finished"].contains(t))
        .collect();
    assert_eq!(
        kinds,
        ["map", "detaching", "finished"],
        "the order of the messages"
    );
    let reads = run
        .entries("@n")
        .iter()
        .find(|e| e["key"] == json!(["tracepoint:syscalls:sys_enter_read"]))
        .and_then(|e| e["count"].as_u64())
        .unwrap();
    assert!(reads >= 11, "dd's reads, and its libraries': {reads}");
}

#[test]
#[ignore = "needs a test VM"]
fn check_shows_the_plan_and_loads_nothing() {
    let ctx = setup();
    let script = "tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }";
    let plan = ctx.check_json(["-e", script]);
    assert_eq!(plan["loaded"], false, "loaded");
    assert_eq!(
        plan["probes"],
        json!(["tracepoint:syscalls:sys_enter_openat"])
    );
    assert_eq!(
        plan["target"]["arch"],
        ctx.vm.arch.as_str(),
        "the target's architecture"
    );
    let hash = plan["hash"].as_str().unwrap();
    assert!(
        Regex::new("^[0-9a-f]{16}$").unwrap().is_match(hash),
        "the plan hash: {hash}"
    );
    assert!(
        plan["estimated_map_memory"].as_u64().unwrap() > 0,
        "estimated map memory"
    );
    ctx.on(["check", "-e", script])
        .assert()
        .success()
        .stdout(contains("nothing was loaded or attached"));
}

#[test]
#[ignore = "needs a test VM"]
fn check_lists_pairs() {
    let ctx = setup();
    let plan = ctx.check_json([
        "-e",
        "pair r[tid] = kprobe:vfs_read with { n = args.count } -> kretprobe:vfs_read
        r:end { @[r.n] = count(); }",
    ]);
    let names: Vec<&Value> = plan["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| &p["name"])
        .collect();
    assert_eq!(names, [&json!("r")], "pair names");
}

#[test]
#[ignore = "needs a test VM"]
fn approved_runs_only_the_plan_checked() {
    let ctx = setup();
    let plan = ctx.check_json(["--duration", "1s", "-e", QUIET]);
    let hash = plan["hash"].as_str().unwrap();
    let approved = ctx
        .trace(QUIET)
        .flags(["--duration", "1s", "--approved", hash])
        .run();
    approved.assert_ok();
    assert_eq!(approved.finished()["reason"], "time_limit");
    let changed = ctx
        .trace(QUIET)
        .flags([
            "--duration",
            "1s",
            "--map-entries",
            "100",
            "--approved",
            hash,
        ])
        .run();
    assert_eq!(changed.refused()["code"], "plan-changed");
    let other = ctx
        .trace(&format!("{QUIET} "))
        .flags(["--duration", "1s", "--approved", hash])
        .run();
    assert_eq!(other.refused()["code"], "plan-changed");
}

#[test]
#[ignore = "needs a test VM"]
fn syntax_errors_point_at_the_script() {
    let ctx = setup();
    let script = "BEGIN { @x = 1 + ; }";
    let error = ctx.trace(script).run().refused().clone();
    assert_eq!(
        [&error["code"], &error["line"], &error["column"]],
        [&json!("unexpected-token"), &json!(1), &json!(18)],
        "the error: {error}"
    );
    ctx.on(["run", "-e", script])
        .assert()
        .failure()
        .stderr(contains("expected an expression"));
}

#[test]
#[ignore = "needs a test VM"]
fn unknown_probes_are_refused() {
    let ctx = setup();
    for script in [
        "tracepoint:nope:nope { @ = count(); }",
        "kprobe:no_such_function_here { @ = count(); }",
        "uprobe:libc:no_such_function { @ = count(); }",
    ] {
        assert_eq!(
            ctx.trace(script).run().refused()["code"],
            "probe-not-found",
            "{script}"
        );
    }
}

#[test]
#[ignore = "needs a test VM"]
fn probe_limit() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:syscalls:sys_enter_* { @ = count(); }")
        .flags(["--max-probes", "3"])
        .run();
    assert_eq!(run.refused()["code"], "too-many-probes");
}

#[test]
#[ignore = "needs a test VM"]
fn map_memory_limit() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }")
        .flags(["--max-map-memory", "4K"])
        .run();
    assert_eq!(run.refused()["code"], "map-memory-limit");
}

#[test]
#[ignore = "needs a test VM"]
fn a_full_map_counts_failed_updates() {
    let ctx = setup();
    let run = ctx
        .trace("tracepoint:syscalls:sys_enter_read { @[args.count, nsecs] = count(); }")
        .command("dd if=/dev/zero of=/dev/null bs=1 count=50 status=none")
        .flags(["--map-entries", "8"])
        .run();
    run.assert_ok();
    let map = run.last_map("@");
    assert!(
        map["entries"].as_array().unwrap().len() <= 8,
        "at most 8 entries"
    );
    assert!(
        map["failed_updates"].as_u64().unwrap() > 0,
        "failed updates are counted"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn event_limit() {
    let ctx = setup();
    let run = ctx
        .trace(r#"tracepoint:syscalls:sys_enter_read { printf("read\n"); }"#)
        .command("dd if=/dev/zero of=/dev/null bs=1 count=100 status=none")
        .flags(["--max-events", "5"])
        .run();
    run.assert_ok();
    assert_eq!(run.finished()["reason"], "event_limit");
    assert_eq!(run.printed.len(), 5, "events printed");
}

#[test]
#[ignore = "needs a test VM"]
fn time_limit() {
    let ctx = setup();
    let run = ctx.trace(QUIET).flags(["--duration", "1s"]).run();
    run.assert_ok();
    assert_eq!(run.finished()["reason"], "time_limit");
    let elapsed = run.finished()["elapsed_ms"].as_u64().unwrap();
    assert!(
        (1000..1500).contains(&elapsed),
        "stopped after 1s, not {elapsed}ms"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn nothing_to_trace() {
    let ctx = setup();
    let run = ctx.trace(r#"BEGIN { printf("hi\n"); }"#).run();
    run.assert_ok();
    assert_eq!(run.finished()["reason"], "nothing_to_trace");
    assert_eq!(run.printed, ["hi\n"]);
}

#[test]
#[ignore = "needs a test VM"]
fn c_reports_the_commands_exit() {
    let ctx = setup();
    let how = |run: &Trace| {
        let finished = run.finished();
        json!([
            finished["reason"],
            finished["exit_code"],
            finished["signal"]
        ])
    };
    let exited = ctx.trace(QUIET).command("sh -c 'exit 7'").run();
    exited.assert_ok();
    assert_eq!(how(&exited), json!(["command_exited", 7, null]));
    let killed = ctx.trace(QUIET).command("kill -KILL $$").run();
    assert_eq!(how(&killed), json!(["command_exited", null, "SIGKILL"]));
    let missing = ctx.trace(QUIET).command("/no/such/program").run();
    assert_eq!(
        missing.finished()["exit_code"],
        127,
        "a missing program's status"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn c_stops_a_command_that_outlives_the_run() {
    let ctx = setup();
    let run = ctx
        .trace(QUIET)
        .command("sleep 37.5")
        .flags(["--duration", "500ms"])
        .run();
    run.assert_ok();
    assert_eq!(run.finished()["reason"], "time_limit");
    let left = ctx.vm.sh("pgrep -f 'sleep 37.5'");
    assert_eq!(
        String::from_utf8_lossy(&left.stdout),
        "",
        "a sleep left running"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn p_traces_one_process() {
    let ctx = setup();
    let pid = ctx.vm.out("sleep 30 > /dev/null 2>&1 & echo $!");
    let pid = pid.trim();
    ctx.vm.will_undo(&format!("kill {pid} 2>/dev/null"));
    let run = ctx
        .trace("tracepoint:raw_syscalls:sys_enter { @[pid] = count(); }")
        .flags(["-p", pid, "--duration", "500ms"])
        .run();
    run.assert_ok();
    let pids: Vec<u64> = run
        .map("@")
        .unwrap_or_default()
        .iter()
        .map(|e| e["key"][0].as_u64().unwrap())
        .collect();
    let pid: u64 = pid.parse().unwrap();
    assert!(
        pids.iter().all(|&p| p == pid),
        "only {pid} is traced: {pids:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn c_and_p_together_are_refused() {
    let ctx = setup();
    ctx.on(["run", "-c", "true", "-p", "1", "-e", QUIET])
        .assert()
        .failure()
        .stderr(contains("cannot be used with"));
}

#[test]
#[ignore = "needs a test VM"]
fn leaves_its_own_processes_out() {
    let ctx = setup();
    let run = ctx.trace(QUIET).flags(["--duration", "200ms"]).run();
    let names = excluded(&run);
    assert!(
        names.contains(&"scry") && names.contains(&"sudo"),
        "scry and sudo are left out: {names:?}"
    );
    let all = ctx
        .trace(QUIET)
        .flags(["--duration", "200ms", "--include-self"])
        .run();
    assert_eq!(
        excluded(&all),
        Vec::<&str>::new(),
        "left out with --include-self"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn c_and_self_exclusion_in_a_pid_namespace() {
    let ctx = setup();
    // In a container, scry's process IDs aren't the ones that probes see, so
    // they are looked up in its namespace.
    let run = in_namespace(
        &ctx,
        &[
            "-c",
            "dd if=/dev/zero of=/dev/null bs=777 count=5 status=none",
            "-e",
            "tracepoint:syscalls:sys_enter_read /args.count == 777/ { @n = count(); }",
        ],
    );
    run.assert_ok();
    assert_eq!(run.value("@n")["count"], 5, "dd's reads");
    // `cpid` and `pid(curr_ns)` are IDs in the namespace, and `pid` isn't.
    let run = in_namespace(
        &ctx,
        &[
            "-c",
            "dd if=/dev/zero of=/dev/null bs=777 count=5 status=none",
            "-e",
            "tracepoint:syscalls:sys_enter_read /args.count == 777/ {
                @ns[pid(curr_ns) == cpid, tid(curr_ns) == cpid, pid == cpid] = count();
            }",
        ],
    );
    run.assert_ok();
    let ns = run.value("@ns");
    assert_eq!(ns["key"], serde_json::json!([1, 1, 0]), "{ns}");
    assert_eq!(ns["count"], 5, "{ns}");
    let run = in_namespace(
        &ctx,
        &[
            "--duration",
            "300ms",
            "-e",
            "tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }",
        ],
    );
    run.assert_ok();
    let names = run.string_keys("@");
    assert!(
        !names.contains(&"scry"),
        "scry is left out: {}",
        names.join(", ")
    );
}

#[test]
#[ignore = "needs a test VM"]
fn warns_about_busy_probes() {
    let ctx = setup();
    let busy = warning_codes(
        &ctx,
        &["-e", "tracepoint:sched:sched_switch { @[comm] = count(); }"],
    );
    assert!(
        busy.iter().any(|c| c == "busy-probe"),
        "a busy-probe warning: {busy:?}"
    );
    let with_pid = warning_codes(
        &ctx,
        &[
            "-p",
            "1",
            "-e",
            "tracepoint:sched:sched_switch { @[comm] = count(); }",
        ],
    );
    assert!(with_pid.is_empty(), "warnings with -p: {with_pid:?}");
    let filtered = warning_codes(
        &ctx,
        &[
            "-e",
            "tracepoint:sched:sched_switch /pid == 1/ { @[comm] = count(); }",
        ],
    );
    assert!(
        filtered.is_empty(),
        "warnings with a predicate: {filtered:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn probes_lists_and_describes_probes() {
    let ctx = setup();
    let lists = |args: &[&str], text: &str| {
        let mut command = vec!["probes"];
        command.extend(args);
        ctx.on(command).assert().success().stdout(contains(text));
    };
    lists(
        &["syscalls:sys_enter_open*"],
        "tracepoint:syscalls:sys_enter_openat",
    );
    lists(
        &["-v", "tracepoint:syscalls:sys_enter_openat"],
        "args.filename",
    );
    lists(&["kprobe:vfs_rea*"], "kprobe:vfs_read");
    lists(&["-v", "fexit:vfs_read"], "retval");
    lists(&["uprobe:libc:mallo*"], "malloc");
    // libc.so is a linker script rather than an ELF file, so it isn't listed.
    ctx.on(["probes", "uprobe:/usr/lib/*-linux-gnu/libc.so*:mallo*"])
        .assert()
        .success()
        .stdout(contains("-linux-gnu/libc.so.6:malloc").and(contains("libc.so:").not()));
}

#[test]
#[ignore = "needs a test VM"]
fn doctor_finds_the_vm_ready() {
    let ctx = setup();
    ctx.on(["doctor"]).assert().success();
    let output = ctx.on(["doctor", "--json"]).unwrap();
    // The kernel of the VMs is pinned to a version that runs syscall entry
    // probes on every CPU. This fails if a VM has a different kernel.
    let entry = json_lines(&output.stdout)
        .into_iter()
        .find(|c| c["name"] == "syscall-entry")
        .expect("a syscall-entry check");
    assert_eq!(
        entry["status"], "ok",
        "the syscall-entry check: {}",
        entry["detail"]
    );
}

#[test]
#[ignore = "needs a test VM"]
fn traced_text_is_escaped() {
    let ctx = setup();
    let script = r#"tracepoint:syscalls:sys_enter_openat { @[str(args.filename)] = count(); printf("%s\n", str(args.filename)); }"#;
    // The name of this file contains an escape sequence. Opening it fails, but
    // the name is still traced. The `exec` makes cat replace the traced shell.
    let command = r#"exec cat "$(printf '/tmp/x\033[31my')""#;
    ctx.on(["run", "-c", command, "-e", script])
        .assert()
        .success()
        .stdout(contains("\x1b").not().and(contains(r"/tmp/x\x1b[31my")));
    let run = ctx.trace(script).command(command).run();
    let names = run.string_keys("@");
    assert!(
        names.contains(&"/tmp/x\x1b[31my"),
        "JSON keeps the name as it is, in its own field: {names:?}"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn imports_files_and_covers_them_in_the_plan() {
    let ctx = setup();
    ctx.vm.will_undo("sudo rm -rf /var/lib/scry-import");
    ctx.vm.out(
        r#"sudo mkdir -p /var/lib/scry-import/lib && cd /var/lib/scry-import &&
           echo 'import "lib/reads.scry"; reads /ours()/ { @[comm] = count(); }' | sudo tee main.scry &&
           echo 'probeset reads = tracepoint:syscalls:sys_enter_read
                 macro ours() { args.count == 777 }' | sudo tee lib/reads.scry"#,
    );
    let main = "/var/lib/scry-import/main.scry";
    let command = crate::support::dd(4);
    let run = |hash: &str| {
        let args = ["run", "--json", "--approved", hash, "-c", &command, main];
        json_lines(&ctx.on(args).output().unwrap().stdout)
    };
    let hash = |ctx: &Ctx| {
        let plan = ctx.check_json(["-c", &command, main]);
        plan["hash"].as_str().unwrap().to_owned()
    };
    let approved = hash(&ctx);
    let lines = run(&approved);
    assert!(
        lines.iter().any(|l| l["entries"][0]["count"] == 4),
        "{lines:?}"
    );

    // Changing only the imported file also changes the plan.
    ctx.vm
        .out("echo '// changed' | sudo tee -a /var/lib/scry-import/lib/reads.scry");
    let lines = run(&approved);
    assert!(
        lines.iter().any(|l| l["code"] == "plan-changed"),
        "{lines:?}"
    );

    // An error in the imported file includes the name of the file.
    ctx.vm
        .out("echo 'k:vfs_read { nope(); }' | sudo tee -a /var/lib/scry-import/lib/reads.scry");
    let lines = run(&approved);
    let error = &lines[0];
    assert_eq!(error["source"], "/var/lib/scry-import/lib/reads.scry");
    assert_eq!(error["line"], 4, "{error}");
}
