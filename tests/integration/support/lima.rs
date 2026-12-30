//! The Lima test VMs. This finds them, runs commands on them, copies files to
//! them, and changes them for a test in a way that is always undone.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use serde_json::Value;

/// The path of the undo log on the VM. It has shell lines, run as root, that
/// restore what the tests changed. The log is on the VM so that if a run is
/// killed halfway, the next one can still undo its changes.
const UNDO_LOG: &str = "/var/tmp/scry-test-undo";

/// A running Lima VM named `scry-NAME`.
#[derive(Debug)]
pub struct Vm {
    /// The name of the Lima instance, `scry-NAME`.
    pub lima: String,
    /// The architecture of the VM as printed by `uname -m`, such as `x86_64`.
    pub arch: String,
    /// The SSH host name of the VM in Lima's config, `lima-scry-NAME`.
    pub host: String,
    pub ssh_config: PathBuf,
    /// The major and minor version of the kernel.
    pub kernel: (u32, u32),
}

impl Vm {
    /// Finds the VM `scry-NAME`, which must exist and be running.
    pub fn find(name: &str) -> Vm {
        let lima = format!("scry-{name}");
        let list = Command::new("limactl").args(["list", "--json"]).unwrap();
        let found = String::from_utf8_lossy(&list.stdout)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("limactl list gives JSON lines"))
            .find(|vm| vm["name"] == lima.as_str());
        let Some(found) = found else {
            panic!("there is no Lima VM {lima}: create it with `just vm-create {name}`");
        };
        let status = found["status"].as_str().unwrap_or_default();
        assert_eq!(
            status,
            "Running",
            "{lima} is {}: start it with `just vm-start {name}`",
            status.to_lowercase()
        );
        let dir = Path::new(found["dir"].as_str().expect("the VM's directory"));
        let mut vm = Vm {
            host: format!("lima-{lima}"),
            arch: found["arch"]
                .as_str()
                .expect("the VM's architecture")
                .to_owned(),
            ssh_config: dir.join("ssh.config"),
            lima,
            kernel: (0, 0),
        };
        vm.kernel = parse_kernel_version(&vm.out("uname -r"));
        vm
    }

    /// Whether the kernel has `bpf_loop` (5.17), with which loops can run
    /// longer.
    pub fn has_bpf_loop(&self) -> bool {
        self.kernel >= (5, 17)
    }

    /// Returns the number of the `read` system call. `write` is the next one.
    pub fn read_syscall(&self) -> u32 {
        if self.arch == "aarch64" { 63 } else { 0 }
    }

    /// Returns a command that runs shell code on the VM as the Lima user, over
    /// SSH. Lima's config keeps a master connection open, so this is fast.
    pub fn ssh(&self, code: &str) -> Command {
        let mut command = Command::new("ssh");
        command
            .arg("-F")
            .arg(&self.ssh_config)
            .args([&self.host, "--", code]);
        command
    }

    /// Runs shell code on the VM, whether or not it succeeds.
    pub fn sh(&self, code: &str) -> Output {
        self.ssh(code).output().expect("ssh runs")
    }

    /// Runs shell code on the VM and returns its output. Panics if the code
    /// fails.
    pub fn out(&self, code: &str) -> String {
        String::from_utf8(self.ssh(code).unwrap().stdout).expect("UTF-8 output")
    }

    /// Returns a command that runs a program on the VM, with each argument
    /// quoted, as in `vm.command(["sudo", "ls", "/"])`.
    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let code: Vec<String> = args.into_iter().map(|arg| quote(arg.as_ref())).collect();
        self.ssh(&code.join(" "))
    }

    /// Copies a local file to `to` on the VM, and replaces any file that is
    /// already there. Files from the nix store are read-only, so the old copy
    /// is removed first.
    pub fn copy(&self, from: &Path, to: &str) {
        self.out(&format!("rm -f {}", quote(to)));
        Command::new("limactl")
            .arg("copy")
            .arg(from)
            .arg(format!("{}:{to}", self.lima))
            .assert()
            .success();
    }

    /// Records how to undo a change. This must be called before making the
    /// change.
    pub fn will_undo(&self, code: &str) {
        self.out(&format!(
            "echo {} | sudo tee -a {UNDO_LOG} > /dev/null",
            quote(code)
        ));
    }

    /// Undoes every recorded change, starting with the newest.
    pub fn undo(&self) {
        let undo = self.try_undo();
        assert!(
            undo.status.success(),
            "undoing the changes to {} failed:\n{}",
            self.lima,
            String::from_utf8_lossy(&undo.stdout)
        );
    }

    /// Like `undo`, but the caller has to check whether it worked. This is for
    /// use when a test is already failing.
    pub fn try_undo(&self) -> Output {
        self.sh(&format!(
            "if [ -e {UNDO_LOG} ]; then tac {UNDO_LOG} | sudo sh -x; sudo rm -f {UNDO_LOG}; fi 2>&1"
        ))
    }

    /// Returns what scry has left on the VM, with one line for each thing: a
    /// process, a temp copy, one of our programs or maps that is still loaded,
    /// a kprobe or uprobe created through tracefs, or anything pinned.
    pub fn leftovers(&self) -> Vec<String> {
        let code = r#"
            pgrep -a -x scry
            ls -d /tmp/scry.* /var/tmp/scry.* /dev/shm/scry.* 2>/dev/null
            if [ -x /usr/sbin/bpftool ]; then
                sudo /usr/sbin/bpftool prog show | grep -E "name p[0-9]+ "
                sudo /usr/sbin/bpftool map show | grep -E "name (m[0-9]+|pair[0-9]+|errors|events|start|stopped|stacks|scratch) "
            else
                echo "(no bpftool, so programs and maps are not checked)" >&2
            fi
            for events in kprobe_events uprobe_events; do
                sudo cat /sys/kernel/tracing/$events 2>/dev/null || sudo cat /sys/kernel/debug/tracing/$events 2>/dev/null
            done
            sudo find /sys/fs/bpf -mindepth 1"#;
        String::from_utf8_lossy(&self.sh(code).stdout)
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Waits up to `wait` until nothing of scry is left on the VM, and returns
    /// what is still there.
    pub fn settle(&self, wait: Duration) -> Vec<String> {
        let deadline = Instant::now() + wait;
        loop {
            let left = self.leftovers();
            if left.is_empty() || Instant::now() >= deadline {
                return left;
            }
            thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Quotes a string for a POSIX shell.
pub fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn parse_kernel_version(release: &str) -> (u32, u32) {
    let mut parts = release.trim().split(['.', '-']);
    let mut next = || {
        parts
            .next()
            .and_then(|part| part.parse().ok())
            .unwrap_or_else(|| panic!("a kernel release like 6.8.0: {release:?}"))
    };
    (next(), next())
}
