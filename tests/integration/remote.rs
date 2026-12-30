//! Tests of remote mode, with scry on this machine and the VM as the remote
//! host over SSH, as a user would run it. They cover the ways to deliver the
//! agent, privileges, the run log, and every way that a run can end: Ctrl-C,
//! kill -9, a lost or quiet connection, and a killed agent.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use assert_cmd::assert::OutputAssertExt;
use predicates::prelude::*;
use predicates::str::contains;
use regex::Regex;

use crate::support::{
    Ctx, Finished, Job, Trace, json_lines, quote, run_in_terminal, send_signal, setup, skip,
};

const SCRIPT: &str = "tracepoint:sched:sched_switch { @[comm] = count(); }";

const SUDO_USER: &str = "scrypw";
const SUDO_PASSWORD: &str = "scry-test-password";

/// Skips the test if scry can't run on the host. It sends itself there, so the
/// architectures must be the same.
macro_rules! require_same_arch {
    ($ctx:expr) => {
        if !$ctx.same_arch {
            skip!(
                "this machine is {} and the VM {}: runs over SSH need one architecture",
                std::env::consts::ARCH,
                $ctx.vm.arch
            );
        }
    };
}

/// Starts a run over SSH in the background, using `ssh` as the SSH command,
/// and waits until its probes are attached.
fn start_run(ctx: &Ctx, ssh: &str, args: &[&str]) -> Job {
    let mut command = ctx.local();
    command.arg("run").args(ctx.ssh_args(ssh)).args(args);
    let job = Job::start(command);
    job.wait_for("Attached");
    job
}

/// Returns the public key that Lima logs in with.
fn lima_key() -> String {
    let home = std::env::var_os("HOME").expect("HOME is set");
    let path = Path::new(&home).join(".lima/_config/user.pub");
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .trim()
        .to_owned()
}

/// Returns `--ssh-command` and `--host` arguments to log in as `user`. Lima's
/// ControlPath doesn't include the user, so without ControlPath=none this
/// would reuse the master connection of the Lima user.
fn ssh_args_as(ctx: &Ctx, user: &str) -> [String; 4] {
    [
        "--ssh-command".into(),
        format!("ssh -F {} -o ControlPath=none", ctx.vm.ssh_config.display()),
        "--host".into(),
        format!("{user}@{}", ctx.vm.host),
    ]
}

/// Returns the path of an ssh config in which the VM has two names, `one` and
/// `two`, and `gone` refuses connections. This is how runs on several hosts
/// are tested, because only one VM runs at a time.
fn two_names(ctx: &Ctx) -> String {
    let lima = fs::read_to_string(&ctx.vm.ssh_config).expect("Lima's ssh config");
    let names = lima.replace(&format!("Host {}\n", ctx.vm.host), "Host one two gone\n");
    assert_ne!(names, lima, "the config names {}", ctx.vm.host);
    let path = ctx.state_home.join("two-names.config");
    // ssh uses the first value it finds for each option.
    let gone = "Host gone\n  Port 1\n  ControlPath none\n";
    fs::write(&path, format!("{gone}{names}")).unwrap();
    format!("ssh -F {}", path.display())
}

/// Adds a user who logs in with the Lima key, but needs a password for sudo.
fn add_sudo_user(ctx: &Ctx) {
    let vm = &ctx.vm;
    vm.will_undo(&format!(
        "pkill -KILL -u {SUDO_USER}; userdel -f -r {SUDO_USER}; rm -f /etc/sudoers.d/scry-test"
    ));
    vm.out(&format!(
        "sudo useradd -m -s /bin/sh {SUDO_USER} && echo {SUDO_USER}:{SUDO_PASSWORD} | sudo chpasswd"
    ));
    vm.out(&format!(
        "echo '{SUDO_USER} ALL=(ALL) ALL' | sudo tee /etc/sudoers.d/scry-test > /dev/null"
    ));
    let ssh_dir = format!("/home/{SUDO_USER}/.ssh");
    vm.out(&format!(
        "sudo install -d -m 700 -o {SUDO_USER} {ssh_dir} && echo {} | sudo tee {ssh_dir}/authorized_keys > /dev/null && sudo chown {SUDO_USER} {ssh_dir}/authorized_keys",
        quote(&lima_key())
    ));
}

/// Runs a script as the sudo user in a separate terminal, and types `typed`
/// after a few seconds, when sudo should be asking for the password.
fn run_typing(ctx: &Ctx, typed: &str) -> Finished {
    run_typing_with(ctx, &ssh_args_as(ctx, SUDO_USER), typed)
}

fn run_typing_with(ctx: &Ctx, ssh_args: &[String], typed: &str) -> Finished {
    let mut command = vec![
        ctx.bin.display().to_string(),
        "run".into(),
        "--duration".into(),
        "1s".into(),
    ];
    command.extend_from_slice(ssh_args);
    command.extend(["-e".into(), SCRIPT.into()]);
    run_in_terminal(
        &command,
        typed.as_bytes(),
        Duration::from_secs(5),
        Duration::from_secs(90),
    )
}

/// Runs a script over SSH where the bootstrap isn't allowed to make the system
/// call `block`.
fn run_blocking(ctx: &Ctx, block: &str) {
    let wrapper = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration/blocking-ssh.sh");
    let ssh = format!(
        "sh {} -F {}",
        wrapper.display(),
        ctx.vm.ssh_config.display()
    );
    let mut command = ctx.local();
    command
        .env("SCRY_TEST_BLOCK", block)
        .args(["run", "--ssh-command", &ssh, "--host", &ctx.vm.host])
        .args(["--duration", "1s", "-e", SCRIPT]);
    assert_cmd::Command::from_std(command)
        .assert()
        .success()
        .stderr(
            contains("running from memory failed ([Errno 1] Operation not permitted")
                .and(contains("Stopped after 1.0s")),
        );
}

#[test]
#[ignore = "needs a test VM"]
fn runs_from_memory() {
    let ctx = setup();
    require_same_arch!(ctx);
    let job = start_run(&ctx, "ssh", &["--duration", "4s", "-e", SCRIPT]);
    let exe = ctx.vm.out("sudo readlink /proc/$(pgrep -o -x scry)/exe");
    let result = job.finish();
    result.assert_success();
    assert!(
        Regex::new("^/memfd:scry").unwrap().is_match(&exe),
        "the agent's executable: {exe}"
    );
    result.assert_says("Stopped after 4.0s");
    result.assert_lacks("runs from a file");
}

#[test]
#[ignore = "needs a test VM"]
fn flamegraph_over_ssh() {
    let ctx = setup();
    require_same_arch!(ctx);
    // This is a process to sample, which exits by itself shortly after the
    // run.
    ctx.vm
        .sh("nohup timeout 5 sh -c 'while :; do :; done' > /dev/null 2>&1 &");
    let path = ctx.state_home.join("remote-flamegraph.svg");
    ctx.remote("flamegraph")
        .args(["--duration", "2s", "-o"])
        .arg(&path)
        .assert()
        .success()
        .stderr(contains("running on").and(contains("wrote ")));
    let svg = fs::read_to_string(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(svg.contains(r#"<g data-name="sh""#), "{svg}");
}

#[test]
#[ignore = "needs a test VM"]
fn temp_file() {
    let ctx = setup();
    require_same_arch!(ctx);
    ctx.remote("run")
        .args(["--duration", "1s", "--temp-file", "-e", SCRIPT])
        .assert()
        .success()
        .stderr(contains("runs from a file in").and(contains("Stopped after 1.0s")));
}

#[test]
#[ignore = "needs a test VM"]
fn without_python() {
    let ctx = setup();
    require_same_arch!(ctx);
    let python = ctx.vm.out("readlink -f /usr/bin/python3");
    let python = python.trim();
    ctx.vm.will_undo(&format!("umount {python}"));
    ctx.vm
        .out(&format!("sudo mount --bind /bin/false {python}"));
    let output = ctx
        .remote("run")
        .args(["--duration", "1s", "-e", SCRIPT])
        .output()
        .unwrap();
    ctx.vm.undo();
    output.assert().success().stderr(
        contains("Python 3.8 or later, needed to run from memory, isn't on the host")
            .and(contains("Stopped after 1.0s")),
    );
}

#[test]
#[ignore = "needs a test VM"]
fn seccomp_blocks_memfd_create() {
    let ctx = setup();
    require_same_arch!(ctx);
    run_blocking(&ctx, "memfd_create");
}

#[test]
#[ignore = "needs a test VM"]
fn seccomp_blocks_execveat() {
    let ctx = setup();
    require_same_arch!(ctx);
    run_blocking(&ctx, "execveat");
}

#[test]
#[ignore = "needs a test VM"]
fn memfd_noexec_2() {
    let ctx = setup();
    require_same_arch!(ctx);
    let was = ctx.vm.sh("cat /proc/sys/vm/memfd_noexec");
    if !was.status.success() {
        skip!("the kernel has no vm.memfd_noexec");
    }
    let was = String::from_utf8_lossy(&was.stdout).trim().to_owned();
    ctx.vm
        .will_undo(&format!("sysctl -qw vm.memfd_noexec={was}"));
    ctx.vm.out("sudo sysctl -qw vm.memfd_noexec=2");
    let output = ctx
        .remote("run")
        .args(["--duration", "1s", "-e", SCRIPT])
        .output()
        .unwrap();
    ctx.vm.undo();
    output.assert().success().stderr(
        contains("vm.memfd_noexec = 2 on the host forbids running from memory")
            .and(contains("Stopped after 1.0s")),
    );
    assert_eq!(
        ctx.vm.out("cat /proc/sys/vm/memfd_noexec").trim(),
        was,
        "vm.memfd_noexec afterwards"
    );
}

#[test]
#[ignore = "needs a test VM"]
fn as_root_without_sudo() {
    let ctx = setup();
    require_same_arch!(ctx);
    // Let root log in with the Lima key during this test.
    let vm = &ctx.vm;
    vm.out("sudo install -d -m 700 /root/.ssh");
    if vm
        .sh("sudo test -e /root/.ssh/authorized_keys")
        .status
        .success()
    {
        vm.out("sudo cp -p /root/.ssh/authorized_keys /root/.ssh/authorized_keys.scry-test");
        vm.will_undo("mv /root/.ssh/authorized_keys.scry-test /root/.ssh/authorized_keys");
    } else {
        vm.will_undo("rm -f /root/.ssh/authorized_keys");
    }
    vm.out(&format!(
        "echo {} | sudo tee /root/.ssh/authorized_keys > /dev/null",
        quote(&lima_key())
    ));
    let mut command = ctx.local();
    command
        .arg("run")
        .args(ssh_args_as(&ctx, "root"))
        .args(["--duration", "1s", "-e", SCRIPT]);
    let output = assert_cmd::Command::from_std(command).output().unwrap();
    vm.undo();
    // Without sudo, it isn't one of the processes that are left out.
    output
        .assert()
        .success()
        .stderr(contains("Stopped after 1.0s").and(contains("sudo (").not()));
}

#[test]
#[ignore = "needs a test VM"]
fn asks_for_the_sudo_password() {
    let ctx = setup();
    require_same_arch!(ctx);
    add_sudo_user(&ctx);
    let result = run_typing(&ctx, &format!("{SUDO_PASSWORD}\n"));
    ctx.vm.undo();
    result.assert_success();
    result.assert_says(&format!("sudo password for {SUDO_USER}@"));
    result.assert_says("Stopped after 1.0s");
    result.assert_lacks(SUDO_PASSWORD);
}

#[test]
#[ignore = "needs a test VM"]
fn refuses_a_wrong_sudo_password() {
    let ctx = setup();
    require_same_arch!(ctx);
    add_sudo_user(&ctx);
    let result = run_typing(&ctx, "wrong\nwrong\nwrong\n");
    ctx.vm.undo();
    result.assert_failure();
    result.assert_says("sudo password for");
    result.assert_lacks("Attached");
}

#[test]
#[ignore = "needs a test VM"]
fn wont_ask_for_a_sudo_password_without_a_terminal() {
    let ctx = setup();
    require_same_arch!(ctx);
    add_sudo_user(&ctx);
    let mut command = std::process::Command::new("setsid");
    command
        .arg("-w")
        .arg(&ctx.bin)
        .env("XDG_STATE_HOME", &ctx.state_home)
        .arg("run")
        .args(ssh_args_as(&ctx, SUDO_USER))
        .args(["--duration", "1s", "-e", SCRIPT]);
    let output = assert_cmd::Command::from_std(command).output().unwrap();
    ctx.vm.undo();
    output
        .assert()
        .failure()
        .stderr(contains("no terminal to ask for it on"));
}

#[test]
#[ignore = "needs a test VM"]
fn check_over_ssh_loads_nothing() {
    let ctx = setup();
    require_same_arch!(ctx);
    ctx.remote("check")
        .args(["-e", SCRIPT])
        .assert()
        .success()
        .stdout(contains("nothing was loaded or attached").and(contains(ctx.vm.host.as_str())));
}

#[test]
#[ignore = "needs a test VM"]
fn doctor_and_probes_over_ssh() {
    let ctx = setup();
    require_same_arch!(ctx);
    ctx.remote("doctor").assert().success();
    ctx.remote("probes")
        .args(["-v", "tracepoint:syscalls:sys_enter_openat"])
        .assert()
        .success()
        .stdout(contains("args.filename"));
}

#[test]
#[ignore = "needs a test VM"]
fn json_and_approved_over_ssh() {
    let ctx = setup();
    require_same_arch!(ctx);
    let script = r#"BEGIN { printf("hello %s\n", str($1)); } tracepoint:sched:sched_process_exit /pid == 1/ { @ = count(); }"#;
    let check = ctx
        .remote("check")
        .args(["--json", "--duration", "1s", "-e", script, "there"])
        .unwrap();
    let plan = json_lines(&check.stdout)
        .into_iter()
        .find(|m| m["type"] == "check")
        .expect("a check message");
    assert_eq!(
        plan["target"]["hostname"],
        ctx.vm.host.as_str(),
        "the plan's host"
    );
    let hash = plan["hash"].as_str().unwrap();
    let run = |duration: &str| {
        let output = ctx
            .remote("run")
            .args([
                "--json",
                "--duration",
                duration,
                "--approved",
                hash,
                "-e",
                script,
                "there",
            ])
            .output()
            .unwrap();
        Trace::from(output)
    };
    let approved = run("1s");
    approved.assert_ok();
    assert_eq!(approved.printed, ["hello there\n"]);
    assert_eq!(approved.finished()["reason"], "time_limit");
    let changed = run("2s");
    assert_eq!(changed.refused()["code"], "plan-changed");
}

#[test]
#[ignore = "needs a test VM"]
fn the_run_log() {
    let ctx = setup();
    require_same_arch!(ctx);
    let log: PathBuf = ctx.state_home.join("scry/runs.jsonl");
    let _ = fs::remove_file(&log);
    ctx.remote("run")
        .args(["--duration", "1s", "-e", SCRIPT])
        .assert()
        .success();
    let lines = json_lines(&fs::read(&log).unwrap());
    let events: Vec<&str> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
    assert_eq!(events, ["start", "end"], "the log's events");
    assert_eq!(lines[0]["host"], ctx.vm.host.as_str(), "the logged host");
    assert_eq!(lines[0]["script"], SCRIPT, "the logged script");
    assert_eq!(lines[1]["outcome"], "finished", "the logged outcome");
    let mode = fs::metadata(&log).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the log's permissions: {mode:o}");
}

#[test]
#[ignore = "needs a test VM"]
fn c_is_refused_over_ssh() {
    let ctx = setup();
    ctx.remote("run")
        .args(["-c", "true", "-e", SCRIPT])
        .assert()
        .failure()
        .stderr(contains("start it there and trace it with `-p PID`"));
}

#[test]
#[ignore = "needs a test VM"]
fn refuses_another_architecture() {
    let ctx = setup();
    if ctx.same_arch {
        skip!("the VM has this machine's architecture");
    }
    ctx.remote("check")
        .args(["-e", SCRIPT])
        .assert()
        .failure()
        .stderr(contains("only the same architecture is supported"));
}

#[test]
#[ignore = "needs a test VM"]
fn ctrl_c() {
    let ctx = setup();
    require_same_arch!(ctx);
    let job = start_run(&ctx, "ssh", &["-e", SCRIPT]);
    job.signal(libc::SIGINT);
    let result = job.finish();
    result.assert_success();
    result.assert_says("(Ctrl-C)");
}

#[test]
#[ignore = "needs a test VM"]
fn ctrl_c_in_a_terminal() {
    let ctx = setup();
    require_same_arch!(ctx);
    // Here Ctrl-C is typed in a terminal, unlike the signal above. If stderr
    // is a terminal, scry writes a newline after the echoed ^C. That once took
    // a lock held by the printing thread, so the request to stop and the pings
    // were never sent.
    let mut command = vec![ctx.bin.display().to_string(), "run".into()];
    command.extend(ctx.ssh_args("ssh"));
    command.extend(["-e".into(), SCRIPT.into()]);
    let result = run_in_terminal(
        &command,
        b"\x03",
        Duration::from_secs(5),
        Duration::from_secs(25),
    );
    result.assert_success();
    result.assert_says("Stopping the remote run");
    result.assert_says("(Ctrl-C)");
}

#[test]
#[ignore = "needs a test VM"]
fn kill_9_of_the_local_side() {
    let ctx = setup();
    require_same_arch!(ctx);
    let job = start_run(&ctx, "ssh", &["-e", SCRIPT]);
    job.signal(libc::SIGKILL);
    // What matters is that the VM is clean afterwards, which the fixture
    // checks.
    job.finish();
}

#[test]
#[ignore = "needs a test VM"]
fn ssh_killed() {
    let ctx = setup();
    require_same_arch!(ctx);
    let job = start_run(&ctx, "ssh", &["-e", SCRIPT]);
    send_signal(job.child("ssh"), libc::SIGKILL);
    let result = job.finish();
    result.assert_failure();
    result.assert_says("the agent exited before it finished");
}

#[test]
#[ignore = "needs a test VM"]
fn a_quiet_link() {
    let ctx = setup();
    require_same_arch!(ctx);
    // The connection goes quiet without closing, as when a laptop sleeps. The
    // ssh process of this run has a separate connection, so stopping it
    // doesn't affect any other.
    let job = start_run(&ctx, "ssh -o ControlMaster=no", &["-e", SCRIPT]);
    let ssh = job.child("ssh");
    send_signal(ssh, libc::SIGSTOP);
    // The agent stops after 30s without receiving anything.
    thread::sleep(Duration::from_secs(40));
    let left = ctx.vm.leftovers();
    send_signal(ssh, libc::SIGCONT);
    let result = job.finish();
    assert!(
        left.is_empty(),
        "left on the VM while the link was quiet:\n{}",
        left.join("\n")
    );
    result.assert_says("nothing heard from the local side for 30s");
    result.assert_says("the connection to this machine was lost");
}

#[test]
#[ignore = "needs a test VM"]
fn agent_killed() {
    let ctx = setup();
    require_same_arch!(ctx);
    let job = start_run(&ctx, "ssh", &["-e", SCRIPT]);
    ctx.vm.out("sudo pkill -9 -x scry");
    let result = job.finish();
    result.assert_failure();
    result.assert_says("the agent exited before it finished");
}

#[test]
#[ignore = "needs a test VM"]
fn sends_imported_files_with_the_script() {
    let ctx = setup();
    require_same_arch!(ctx);
    let dir = ctx.state_home.join("imports");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("main.scry"),
        "import \"lib.scry\";\nBEGIN { hello(\"main\"); exit(); }",
    )
    .unwrap();
    fs::write(
        dir.join("lib.scry"),
        "macro hello(who) { printf(\"hello %s\\n\", who); }\nBEGIN { hello(\"lib\"); }",
    )
    .unwrap();
    let main = dir.join("main.scry");
    let output = ctx.remote("run").arg("--json").arg(&main).output().unwrap();
    let lines = json_lines(&output.stdout);
    let printed: Vec<&str> = lines
        .iter()
        .filter(|l| l["type"] == "printf")
        .map(|l| l["text"].as_str().unwrap())
        .collect();
    assert_eq!(printed, ["hello lib\n", "hello main\n"], "{output:?}");
}

#[test]
#[ignore = "needs a test VM"]
fn several_hosts_at_once() {
    let ctx = setup();
    require_same_arch!(ctx);
    let log: PathBuf = ctx.state_home.join("scry/runs.jsonl");
    let _ = fs::remove_file(&log);
    let output = ctx
        .local()
        .args(["run", "--json", "--duration", "2s", "--ssh-command"])
        .arg(two_names(&ctx))
        .args(["--host", "ssh://one", "--host", "ssh://two", "-e", SCRIPT])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let lines = json_lines(&output.stdout);
    for host in ["one", "two"] {
        let of_host = lines.iter().filter(|l| l["host"] == host);
        let types: Vec<&str> = of_host.map(|l| l["type"].as_str().unwrap()).collect();
        // The warning is about sched_switch, which fires very often.
        let expected = ["notice", "warning", "started", "map", "finished"];
        assert_eq!(types, expected, "{host}");
    }
    assert!(lines.iter().all(|l| l["host"].is_string()), "{lines:?}");
    // The two ran at the same time, because both started before either
    // finished.
    let at = |kind: &str| lines.iter().position(|l| l["type"] == kind).unwrap();
    let started = lines.iter().rposition(|l| l["type"] == "started").unwrap();
    assert!(started < at("finished"), "{lines:?}");
    // The run log has a start and an end for each host.
    let log = json_lines(&fs::read(&log).unwrap());
    for host in ["one", "two"] {
        let start = log.iter().find(|l| l["host"] == host).unwrap();
        let ends = |l: &&serde_json::Value| l["id"] == start["id"] && l["event"] == "end";
        assert_eq!(log.iter().find(ends).unwrap()["outcome"], "finished");
    }
}

#[test]
#[ignore = "needs a test VM"]
fn a_failed_host_leaves_the_others_running() {
    let ctx = setup();
    require_same_arch!(ctx);
    let mut command = ctx.local();
    command
        .args(["run", "--duration", "1s", "--ssh-command"])
        .arg(two_names(&ctx))
        .args(["--host", "gone", "--host", "one", "-e", SCRIPT]);
    command
        .assert()
        .failure()
        .stdout(contains("one  | @[").and(contains("gone").not()))
        .stderr(
            contains("gone | error: checking gone failed")
                .and(contains("one  | Stopped after 1.0s"))
                .and(contains("notice: failed on 1 of 2 hosts: gone")),
        );
}

#[test]
#[ignore = "needs a test VM"]
fn draws_the_hosts_that_worked() {
    let ctx = setup();
    require_same_arch!(ctx);
    // This is a process to sample, which exits by itself shortly after the
    // run.
    ctx.vm
        .sh("nohup timeout 8 sh -c 'while :; do :; done' > /dev/null 2>&1 &");
    let mut command = ctx.local();
    command
        .args(["flamegraph", "--folded", "--duration", "2s"])
        .arg("--ssh-command")
        .arg(two_names(&ctx))
        .args(["--host", "one", "--host", "two", "--host", "gone"]);
    command
        .assert()
        .failure()
        .stdout(predicates::str::is_match("(?m)^one;.* [0-9]+$").unwrap())
        .stdout(predicates::str::is_match("(?m)^two;.* [0-9]+$").unwrap())
        .stderr(contains("failed on 1 of 3 hosts: gone"));
}

#[test]
#[ignore = "needs a test VM"]
fn ctrl_c_stops_every_host() {
    let ctx = setup();
    require_same_arch!(ctx);
    let mut command = ctx.local();
    command
        .args(["run", "--ssh-command", &two_names(&ctx)])
        .args(["--host", "one", "--host", "two", "-e", SCRIPT]);
    let job = Job::start(command);
    job.wait_for("one | Attached");
    job.wait_for("two | Attached");
    job.signal(libc::SIGINT);
    let result = job.finish();
    result.assert_success();
    result.assert_says("Stopping the remote runs");
    let stopped = Regex::new(r"(one|two) \| Stopped after .* \(Ctrl-C\)").unwrap();
    assert_eq!(stopped.find_iter(&result.output).count(), 2);
}

#[test]
#[ignore = "needs a test VM"]
fn asks_for_each_hosts_sudo_password() {
    let ctx = setup();
    require_same_arch!(ctx);
    add_sudo_user(&ctx);
    let ssh = format!("{} -o ControlPath=none", two_names(&ctx));
    let user_at = |name: &str| format!("{SUDO_USER}@{name}");
    let args = [
        "--ssh-command".into(),
        ssh,
        "--host".into(),
        user_at("one"),
        "--host".into(),
        user_at("two"),
    ];
    let both = run_typing_with(&ctx, &args, &format!("{SUDO_PASSWORD}\n{SUDO_PASSWORD}\n"));
    let cancelled = run_typing_with(&ctx, &args, "\x03");
    ctx.vm.undo();
    both.assert_success();
    for name in ["one", "two"] {
        both.assert_says(&format!("sudo password for {}: ", user_at(name)));
        both.assert_says(&format!("{} | Stopped after 1.0s", user_at(name)));
    }
    both.assert_lacks(SUDO_PASSWORD);
    // Ctrl-C at the first prompt cancels the run on every host.
    cancelled.assert_failure();
    cancelled.assert_says("failed on 2 of 2 hosts");
    cancelled.assert_lacks(&format!("sudo password for {}", user_at("two")));
    cancelled.assert_lacks("Attached");
}
