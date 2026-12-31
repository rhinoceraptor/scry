//! Checks a host before anything is sent to it.
//!
//! A single `sh` script, run as the SSH user, reports the architecture,
//! kernel, BTF, privileges, and what is available to start the agent with. It
//! doesn't install or change anything, apart from a temporary directory that
//! it removes again.

use anyhow::{Result, bail};

use crate::arch::Arch;

/// The script, which prints `key=value` lines on stdout. It is passed to the
/// remote login shell in single quotes, so it must not contain `'` or `\`.
///
/// `execdir` is the first temporary directory from which files can be
/// executed. `/tmp` and `/dev/shm` are often mounted with `noexec`.
pub const SCRIPT: &str = r##"
echo "arch=$(uname -m)"
echo "kernel=$(uname -r)"
echo "uid=$(id -u)"
[ -r /sys/kernel/btf/vmlinux ] && echo btf=yes
if [ "$(id -u)" != 0 ]; then
  if ! command -v sudo >/dev/null 2>&1; then echo sudo=missing
  elif sudo -n true 2>/dev/null; then echo sudo=yes
  else echo sudo=password; fi
fi
python3 -c "import os, sys; os.memfd_create; sys.exit(sys.version_info < (3, 8))" 2>/dev/null && echo python=yes
[ -r /proc/sys/vm/memfd_noexec ] && echo "memfd_noexec=$(cat /proc/sys/vm/memfd_noexec)"
for d in "${TMPDIR:-/tmp}" /tmp /var/tmp /dev/shm; do
  t=$(mktemp -d "$d/scry-check.XXXXXX" 2>/dev/null) || continue
  echo "#!/bin/sh" > "$t/x" && chmod 700 "$t/x" && "$t/x" 2>/dev/null && ok=yes || ok=
  rm -rf "$t"
  if [ -n "$ok" ]; then echo "execdir=$d"; break; fi
done
"##;

/// The oldest kernel we support. 5.8 added the ring buffer, `CAP_BPF` and
/// `CAP_PERFMON`.
const MIN_KERNEL: (u32, u32) = (5, 8);

/// The results reported by the script.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub arch: String,
    pub kernel: String,
    pub root: bool,
    /// Whether sudo works without a password. This is only checked if the user
    /// isn't root.
    pub sudo: SudoCheck,
    pub btf: bool,
    /// Whether the host has Python 3.8 or later with `os.memfd_create`.
    pub python: bool,
    /// The value of `vm.memfd_noexec`, on kernels that have it (6.3 and
    /// later).
    pub memfd_noexec: Option<u8>,
    /// The first temporary directory from which files can be executed.
    pub exec_dir: Option<String>,
}

impl Report {
    pub fn parse(text: &str) -> Report {
        let mut report = Report::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "arch" => report.arch = value.to_string(),
                "kernel" => report.kernel = value.to_string(),
                "uid" => report.root = value == "0",
                "sudo" => {
                    report.sudo = match value {
                        "yes" => SudoCheck::Works,
                        "password" => SudoCheck::Password,
                        "missing" => SudoCheck::Missing,
                        _ => SudoCheck::NotAsked,
                    }
                }
                "btf" => report.btf = value == "yes",
                "python" => report.python = value == "yes",
                "memfd_noexec" => report.memfd_noexec = value.parse().ok(),
                // Only accept paths like the ones that the script tries,
                // without special characters.
                "execdir" if is_plain_path(value) => report.exec_dir = Some(value.to_string()),
                _ => {}
            }
        }
        report
    }
}

/// What the preflight found out about sudo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SudoCheck {
    /// Not checked, because the user is already root.
    #[default]
    NotAsked,
    /// `sudo -n` works.
    Works,
    /// sudo exists, but `sudo -n` fails. Either it needs a password or the
    /// user isn't allowed to use it. sudo only says which after asking for the
    /// password.
    Password,
    /// There is no sudo.
    Missing,
}

/// How the agent becomes root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Become {
    /// The SSH user is root.
    AlreadyRoot,
    /// With `sudo -n`.
    Sudo,
    /// With `sudo -S`, answering its password prompt.
    SudoPassword,
}

/// How the agent's binary gets onto the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Run from a memfd by Python. `flags` are for `memfd_create`. If running
    /// it fails, Python falls back to a file in `fallback_dir`, if there is
    /// one.
    Memfd {
        flags: u32,
        fallback_dir: Option<String>,
    },
    /// Run from a file in a private directory under `dir`. The file is removed
    /// once the agent has started.
    TempFile { dir: String },
}

/// What to do on the host, based on a [`Report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The architecture of the host, which the agent must be built for.
    pub arch: Arch,
    /// How the agent becomes root.
    pub become_root: Become,
    pub delivery: Delivery,
    /// Messages for the user, such as why a temp file is used.
    pub notices: Vec<String>,
}

const MFD_CLOEXEC: u32 = 1;
/// The flag that asks for an executable memfd, on kernels with
/// `vm.memfd_noexec`.
const MFD_EXEC: u32 = 0x10;

/// Decides how to start the agent. The error says why it can't be started.
/// `force_temp_file` skips the memfd.
pub fn plan(report: &Report, force_temp_file: bool) -> Result<Plan> {
    if report.arch.is_empty() {
        bail!("the host didn't answer the checks; is its shell sh-compatible?");
    }
    let Some(arch) = Arch::from_uname(&report.arch) else {
        bail!(
            "the host's architecture is {:?}, but scry only supports x86_64 and aarch64",
            report.arch
        );
    };
    match kernel_version(&report.kernel) {
        Some(version) if version >= MIN_KERNEL => {}
        _ => bail!(
            "the host runs kernel {:?}, but {}.{} or later is needed",
            report.kernel,
            MIN_KERNEL.0,
            MIN_KERNEL.1
        ),
    }
    let become_root = match (report.root, report.sudo) {
        (true, _) => Become::AlreadyRoot,
        (false, SudoCheck::Works) => Become::Sudo,
        (false, SudoCheck::Password) => Become::SudoPassword,
        (false, SudoCheck::Missing | SudoCheck::NotAsked) => bail!(
            "tracing needs root on the host, and it has no sudo; log in as root with --host ssh://root@HOST"
        ),
    };
    let mut notices = Vec::new();
    if !report.btf {
        notices.push(
            "the host has no /sys/kernel/btf/vmlinux, so kernel function probes won't work there"
                .to_string(),
        );
    }
    let memfd = if force_temp_file {
        Err("a temp file was asked for")
    } else if !report.python {
        Err("Python 3.8 or later, needed to run from memory, isn't on the host")
    } else if report.memfd_noexec == Some(2) {
        Err("vm.memfd_noexec = 2 on the host forbids running from memory")
    } else {
        Ok(())
    };
    let delivery = match memfd {
        Ok(()) => Delivery::Memfd {
            // Without MFD_EXEC, kernels that have the sysctl log a warning, or
            // make the memfd non-executable if the sysctl is 1.
            flags: MFD_CLOEXEC
                | if report.memfd_noexec.is_some() {
                    MFD_EXEC
                } else {
                    0
                },
            fallback_dir: report.exec_dir.clone(),
        },
        Err(why) => {
            let Some(dir) = report.exec_dir.clone() else {
                bail!("{why}, and no temporary directory on the host allows running files");
            };
            notices.push(format!(
                "{why}, so the agent runs from a file in {dir}, deleted once it starts"
            ));
            Delivery::TempFile { dir }
        }
    };
    Ok(Plan {
        arch,
        become_root,
        delivery,
        notices,
    })
}

/// Parses the major and minor version from `uname -r`, such as (6, 12) from
/// "6.12.48+deb13-amd64".
pub fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Whether `path` is absolute and has no characters that need quoting in a
/// remote shell.
pub fn is_plain_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report::parse(
            "arch=x86_64\nkernel=6.12.48+deb13-amd64\nuid=1000\nbtf=yes\nsudo=yes\npython=yes\nmemfd_noexec=0\nexecdir=/var/tmp\n",
        )
    }

    #[test]
    fn script_survives_single_quotes() {
        assert!(!SCRIPT.contains('\'') && !SCRIPT.contains('\\'));
    }

    #[test]
    fn parses_a_report() {
        let report = report();
        assert_eq!(report.arch, "x86_64");
        assert!(!report.root && report.btf && report.python);
        assert_eq!(report.sudo, SudoCheck::Works);
        assert_eq!(report.memfd_noexec, Some(0));
        assert_eq!(report.exec_dir.as_deref(), Some("/var/tmp"));
        let odd = Report::parse("execdir=/tmp/a b\nexecdir=/x;y\n");
        assert_eq!(odd.exec_dir, None);
    }

    #[test]
    fn prefers_the_memfd() {
        let plan = plan(&report(), false).unwrap();
        assert_eq!(plan.arch, Arch::X86_64);
        assert_eq!(plan.become_root, Become::Sudo);
        assert_eq!(
            plan.delivery,
            Delivery::Memfd {
                flags: MFD_CLOEXEC | MFD_EXEC,
                fallback_dir: Some("/var/tmp".to_string())
            }
        );
        assert!(plan.notices.is_empty());
    }

    #[test]
    fn falls_back_to_a_temp_file_with_a_notice() {
        for change in [
            |r: &mut Report| r.python = false,
            |r: &mut Report| r.memfd_noexec = Some(2),
        ] {
            let mut report = report();
            change(&mut report);
            let plan = plan(&report, false).unwrap();
            assert_eq!(
                plan.delivery,
                Delivery::TempFile {
                    dir: "/var/tmp".to_string()
                }
            );
            assert_eq!(plan.notices.len(), 1, "{:?}", plan.notices);
        }
        let mut report = report();
        report.python = false;
        report.exec_dir = None;
        assert!(plan(&report, false).is_err());
    }

    #[test]
    fn refuses_hosts_it_cant_trace() {
        let refused = |change: fn(&mut Report)| {
            let mut report = report();
            change(&mut report);
            plan(&report, false).unwrap_err().to_string()
        };
        assert!(refused(|r| r.arch = "riscv64".to_string()).contains("riscv64"));
        assert!(refused(|r| r.kernel = "5.4.0-100-generic".to_string()).contains("5.8"));
        assert!(refused(|r| r.sudo = SudoCheck::Missing).contains("no sudo"));
        assert!(refused(|r| r.arch = String::new()).contains("didn't answer"));
        let mut root = report();
        root.root = true;
        root.sudo = SudoCheck::NotAsked;
        assert_eq!(plan(&root, false).unwrap().become_root, Become::AlreadyRoot);
    }

    #[test]
    fn answers_sudo_password_prompts_when_it_must() {
        let mut report = report();
        report.sudo = SudoCheck::Password;
        let plan = plan(&report, false).unwrap();
        assert_eq!(plan.become_root, Become::SudoPassword);
        assert_eq!(
            Report::parse("uid=1000\nsudo=missing\n").sudo,
            SudoCheck::Missing
        );
    }

    #[test]
    fn reads_kernel_versions() {
        assert_eq!(kernel_version("5.10.0-35-amd64"), Some((5, 10)));
        assert_eq!(kernel_version("6.12.48+deb13-amd64"), Some((6, 12)));
        assert_eq!(kernel_version("junk"), None);
    }
}
