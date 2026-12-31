//! What all tests share: the VM, the binaries, and a fixture that runs the
//! tests one at a time and checks after each one that scry left nothing
//! behind.

mod job;
mod lima;
mod trace;

use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use assert_cmd::Command;
use object::Object;
use serde_json::Value;

pub use job::{Finished, Job, run_in_terminal, send_signal};
pub use lima::{Vm, quote};
pub use trace::Trace;

/// The path of scry on the VM.
pub const VM_BIN: &str = "/tmp/scry";

/// The directory where scry on the VM writes its coverage profiles when the
/// tests are run under `cargo llvm-cov` (`just itest-coverage`), which
/// collects them.
const VM_PROFILES: &str = "/var/tmp/scry-coverage";

/// Skips the rest of a test for the given reason, such as a kernel that lacks
/// a feature. This writes directly to stderr, so that the test harness doesn't
/// capture it.
macro_rules! skip {
    ($($reason:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "skipped: {}", format_args!($($reason)*));
        return;
    }};
}
pub(crate) use skip;

/// Returns a workload that reads 777 bytes from /dev/zero `n` times. The
/// unusual size makes the reads easy to recognize.
pub fn dd(n: u32) -> String {
    format!("dd if=/dev/zero of=/dev/null bs=777 count={n} status=none")
}

/// What all tests share.
#[derive(Debug)]
pub struct Ctx {
    pub vm: Vm,
    /// The path of the static scry for this machine, for runs over SSH. It
    /// can also find the build for the VM, if that is another one.
    pub bin: PathBuf,
    /// Whether the VM has this machine's architecture.
    pub same_arch: bool,
    /// The `XDG_STATE_HOME` for local runs, which keeps them out of the user's
    /// own run log.
    pub state_home: PathBuf,
    /// Whether scry was built to collect coverage. If so, it should write its
    /// profiles to `VM_PROFILES` on the VM.
    coverage: bool,
}

static CTX: LazyLock<Ctx> = LazyLock::new(Ctx::new);
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Starts a test. The tests share the VM, so this waits for any other test to
/// finish. The VM is checked when the fixture is dropped.
pub fn setup() -> Fixture {
    let lock = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let ctx = &*CTX;
    if ctx.coverage {
        ctx.profile_on_vm();
    }
    Fixture { ctx, _lock: lock }
}

/// A running test. When this is dropped, it undoes the changes that the test
/// made to the VM, and fails the test if scry left anything behind there.
pub struct Fixture {
    ctx: &'static Ctx,
    _lock: MutexGuard<'static, ()>,
}

impl Deref for Fixture {
    type Target = Ctx;

    fn deref(&self) -> &Ctx {
        self.ctx
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let wait = Duration::from_secs(10);
        if thread::panicking() {
            // Clean up the VM for the next test, but don't panic again.
            let _ = self.vm.try_undo();
            self.vm.settle(wait);
            return;
        }
        self.vm.undo();
        let left = self.vm.settle(wait);
        assert!(
            left.is_empty(),
            "left behind on the VM:\n{}",
            left.join("\n")
        );
    }
}

impl Ctx {
    /// Finds the VM named by `SCRY_VM` (`ubuntu-26` by default), copies scry
    /// to it, and checks that it is clean.
    fn new() -> Ctx {
        let name = std::env::var("SCRY_VM").unwrap_or_else(|_| "ubuntu-26".into());
        let vm = Vm::find(&name);
        let bin = assert_cmd::cargo::cargo_bin!("scry").to_owned();
        assert_static(&bin);
        let same_arch = vm.arch == std::env::consts::ARCH;
        let vm_bin = if same_arch {
            bin.clone()
        } else {
            let Some(path) = std::env::var_os("SCRY_VM_BIN") else {
                panic!(
                    "{} is {}: set SCRY_VM_BIN to a static scry for it, or use `just itest`",
                    vm.lima, vm.arch
                );
            };
            PathBuf::from(path)
        };
        assert_static(&vm_bin);
        let bin = if same_arch {
            bin
        } else {
            install_builds(&bin, &vm_bin, &vm.arch)
        };
        vm.copy(&vm_bin, VM_BIN);
        vm.undo();
        let before = vm.settle(Duration::ZERO);
        assert!(
            before.is_empty(),
            "scry is already running on {}:\n{}",
            vm.lima,
            before.join("\n")
        );
        let state_home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("state");
        fs::create_dir_all(&state_home).expect("a state directory");
        // cargo llvm-cov sets this for the tests, and scry inherits it when it
        // runs on this machine.
        let coverage = std::env::var_os("LLVM_PROFILE_FILE").is_some();
        if coverage {
            assert!(
                same_arch,
                "coverage needs scry on the VM to be the instrumented build, so the VM must be {}",
                std::env::consts::ARCH
            );
            vm.out(&format!(
                "sudo rm -rf {VM_PROFILES} && sudo install -d -m 755 {VM_PROFILES}"
            ));
        }
        eprintln!("testing on {} ({})", vm.lima, vm.arch);
        Ctx {
            vm,
            bin,
            same_arch,
            state_home,
            coverage,
        }
    }

    /// Makes every scry on the VM write its coverage profile to `VM_PROFILES`
    /// until the end of the test. sudo and SSH logins such as root's read the
    /// environment from /etc/environment, so this affects runs over SSH as
    /// well as those started with `on`. `%m` merges the profiles of all
    /// processes into one file.
    fn profile_on_vm(&self) {
        self.vm
            .will_undo("sed -i '/^LLVM_PROFILE_FILE=/d' /etc/environment");
        self.vm.out(&format!(
            "echo LLVM_PROFILE_FILE={VM_PROFILES}/scry-%m.profraw | sudo tee -a /etc/environment > /dev/null"
        ));
    }

    /// Returns a command that runs scry on the VM as root, as in
    /// `ctx.on(["check", "-e", script])`.
    pub fn on<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut command: Vec<String> = vec!["sudo".into(), VM_BIN.into()];
        command.extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
        self.vm.command(command)
    }

    /// Runs `scry check --json` on the VM and returns its plan.
    #[track_caller]
    pub fn check_json<I, S>(&self, args: I) -> Value
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut command = vec!["check".to_owned(), "--json".to_owned()];
        command.extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
        let output = self.on(command).unwrap();
        json_lines(&output.stdout)
            .into_iter()
            .find(|m| m["type"] == "check")
            .expect("a check message")
    }

    /// Prepares to run a script on the VM with `--json`. See [`TraceBuilder`].
    pub fn trace(&self, script: &str) -> TraceBuilder<'_> {
        TraceBuilder {
            ctx: self,
            script: script.to_owned(),
            command: None,
            flags: Vec::new(),
            args: Vec::new(),
        }
    }

    /// Returns a command that runs scry on this machine, with the run log in
    /// `state_home`.
    pub fn local(&self) -> std::process::Command {
        let mut command = std::process::Command::new(&self.bin);
        command.env("XDG_STATE_HOME", &self.state_home);
        command
    }

    /// Returns a command that runs scry on this machine against the VM over
    /// SSH. `subcommand` is `run`, `check`, `doctor` or `probes`. The SSH
    /// options go directly after it, because everything after a script is an
    /// argument of the script.
    pub fn remote(&self, subcommand: &str) -> Command {
        let mut command = self.local();
        command.arg(subcommand).args(self.ssh_args("ssh"));
        Command::from_std(command)
    }

    /// Returns `--ssh-command` and `--host` arguments for the VM, with `ssh`
    /// as the command.
    pub fn ssh_args(&self, ssh: &str) -> [String; 4] {
        [
            "--ssh-command".into(),
            format!("{ssh} -F {}", self.vm.ssh_config.display()),
            "--host".into(),
            self.vm.host.clone(),
        ]
    }
}

/// A `scry run --json` on the VM, to which options can be added.
pub struct TraceBuilder<'a> {
    ctx: &'a Ctx,
    script: String,
    command: Option<String>,
    flags: Vec<String>,
    args: Vec<String>,
}

impl TraceBuilder<'_> {
    /// Runs this command with `-c`, so that it is the only process traced.
    pub fn command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// Adds flags, such as `--max-events 3`.
    pub fn flags<I, S>(mut self, flags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.flags.extend(flags.into_iter().map(Into::into));
        self
    }

    /// Adds arguments for the script.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn run(self) -> Trace {
        let mut command = vec!["run".to_owned(), "--json".to_owned()];
        command.extend(self.flags);
        if let Some(traced) = self.command {
            command.extend(["-c".to_owned(), traced]);
        }
        command.extend(["-e".to_owned(), self.script]);
        command.extend(self.args);
        Trace::from(self.ctx.on(command).output().expect("ssh runs"))
    }
}

/// Parses the output of a command that writes one JSON object per line.
pub fn json_lines(output: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(output)
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e} in {line:?}")))
        .collect()
}

/// Copies scry for this machine and for the VM into one directory, as an
/// installed release has them. Returns the path of the one for this machine.
fn install_builds(bin: &Path, vm_bin: &Path, vm_arch: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bin");
    fs::create_dir_all(&dir).expect("a directory for the builds");
    let path = dir.join("scry");
    for (from, to) in [(bin, &path), (vm_bin, &dir.join(format!("scry-{vm_arch}")))] {
        let _ = fs::remove_file(to);
        fs::copy(from, to).expect("copying a build of scry");
    }
    path
}

/// Checks that a binary is statically linked, because it is copied to the VM
/// or sent to it over SSH.
fn assert_static(path: &Path) {
    let data = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let elf = object::File::parse(&*data).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(
        elf.section_by_name(".interp").is_none(),
        "{} is dynamically linked, so it can't run on the VM: build it for musl, as `just itest` does",
        path.display()
    );
}
