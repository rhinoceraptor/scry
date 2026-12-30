//! Starts the agent on a host from this binary, which is sent over SSH.
//!
//! The remote command first prints [`READY`] on stdout, once it runs as root,
//! and the binary is only sent after that. Before then, sudo may be reading a
//! password from the same stream (see [`sudo`](super::sudo)). The command
//! reads exactly as many bytes as the binary has, and then runs it as
//! `scry agent`, whose stdin is the rest of the stream. The local side sends
//! nothing more until it receives the agent's hello, so the command can't read
//! anything meant for the agent.
//!
//! - With Python, the binary goes in a memfd and runs from memory. If that
//!   fails, for example because a security module forbids it, Python writes
//!   the binary to a file instead and reports why.
//! - Without Python, `sh` writes it to a file in a private directory.
//!
//! The agent deletes its own file, if there is one, as soon as it starts.

use std::io::{BufRead, Read};

use anyhow::{Context, Result, bail};

use super::preflight::{Become, Delivery, Plan, is_plain_path};
use crate::output::escape_text;

/// The line that the bootstrap prints before it reads the binary.
pub const READY: &str = "scry-ready";

/// Runs the binary from a memfd. The arguments are its size, the memfd flags,
/// and a directory to fall back to or `-`. The script is passed in single
/// quotes, so it must not contain `'` or `\`.
const PYTHON: &str = r#"
import os, sys, tempfile
size, flags, fallback = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
sys.stdout.write("scry-ready" + chr(10))
sys.stdout.flush()
def copy(src, dst, left):
    while left is None or left > 0:
        chunk = os.read(src, 1 << 20 if left is None else min(left, 1 << 20))
        if not chunk:
            if left is None:
                return
            sys.exit("scry bootstrap: the binary was cut short")
        view = memoryview(chunk)
        while view:
            view = view[os.write(dst, view):]
        if left is not None:
            left -= len(chunk)
try:
    fd = os.memfd_create("scry", flags)
except OSError as err:
    fd, reason = None, str(err)
if fd is not None:
    copy(0, fd, size)
    try:
        os.execve(fd, ["scry", "agent"], os.environ)
    except OSError as err:
        reason = str(err)
if fallback == "-":
    sys.exit("scry bootstrap: running from memory failed (" + reason + "), and no temporary directory allows running files")
path = tempfile.mkdtemp(prefix="scry.", dir=fallback) + "/scry"
out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
if fd is None:
    copy(0, out, size)
else:
    os.lseek(fd, 0, 0)
    copy(fd, out, None)
    os.close(fd)
os.close(out)
sys.stderr.write("notice: running from memory failed (" + reason + "), so the agent runs from a file in " + fallback + ", deleted once it starts" + chr(10))
os.execv(path, ["scry", "agent", "--remove", path])
"#;

/// Runs the binary from a file. The arguments are its size and the parent
/// directory.
const SH: &str = r#"
set -e
echo scry-ready
d=$(mktemp -d "$2/scry.XXXXXX")
head -c "$1" > "$d/scry"
if [ "$(wc -c < "$d/scry")" -ne "$1" ]; then
  rm -rf "$d"
  echo "scry bootstrap: the binary was cut short" >&2
  exit 1
fi
chmod 700 "$d/scry"
exec "$d/scry" agent --remove "$d/scry"
"#;

/// Returns the remote command that starts an agent from a binary of `size`
/// bytes on stdin.
pub fn command(plan: &Plan, size: usize) -> String {
    let sudo = match plan.become_root {
        Become::AlreadyRoot => String::new(),
        Become::Sudo => "sudo -n ".to_string(),
        Become::SudoPassword => format!("sudo -S -p '{}' ", super::sudo::PROMPT),
    };
    match &plan.delivery {
        Delivery::Memfd {
            flags,
            fallback_dir,
        } => {
            let fallback = fallback_dir
                .as_deref()
                .filter(|d| is_plain_path(d))
                .unwrap_or("-");
            format!("{sudo}python3 -c '{PYTHON}' {size} {flags} {fallback}")
        }
        Delivery::TempFile { dir } => format!("{sudo}sh -c '{SH}' sh {size} {dir}"),
    }
}

/// Waits for the bootstrap to print [`READY`] on its stdout.
pub fn wait_ready(stdout: &mut impl BufRead) -> Result<()> {
    let mut line = Vec::new();
    stdout
        .take(256)
        .read_until(b'\n', &mut line)
        .context("reading from the host failed")?;
    if line.is_empty() {
        bail!("the host stopped before the agent could start");
    }
    if line != format!("{READY}\n").as_bytes() {
        bail!(
            "the host printed {:?} before the agent started; check that the login shell's startup files print nothing",
            escape_text(String::from_utf8_lossy(&line).trim_end())
        );
    }
    Ok(())
}

/// The preflight script as a remote command.
pub fn preflight_command() -> String {
    format!("sh -c '{}'", super::preflight::SCRIPT)
}

/// Reads this binary in order to send it. A dynamically linked build is
/// refused, because it would need the same libraries on the host.
pub fn this_binary() -> Result<Vec<u8>> {
    let binary = std::fs::read("/proc/self/exe").context("reading this binary failed")?;
    if has_interpreter(&binary) {
        bail!(
            "this build of scry is dynamically linked, so it can't run on another host; use the static build (nix build .#static)"
        );
    }
    Ok(binary)
}

// Whether a 64-bit little-endian ELF file asks for a dynamic loader, which it
// does if it has a PT_INTERP program header. Both supported architectures are
// 64-bit and little-endian.
fn has_interpreter(elf: &[u8]) -> bool {
    const PT_INTERP: u32 = 3;
    let u16_at = |at: usize| {
        elf.get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let u32_at = |at: usize| {
        elf.get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let u64_at = |at: usize| {
        elf.get(at..at + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(0x20), u16_at(0x36), u16_at(0x38))
    else {
        return false;
    };
    (0..phnum).any(|i| {
        usize::try_from(phoff)
            .ok()
            .and_then(|phoff| u32_at(phoff + i * phentsize))
            == Some(PT_INTERP)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_survive_single_quotes() {
        for script in [PYTHON, SH] {
            assert!(!script.contains('\'') && !script.contains('\\'));
        }
    }

    #[test]
    fn builds_remote_commands() {
        let plan = |become_root, delivery| Plan {
            become_root,
            delivery,
            notices: Vec::new(),
        };
        let memfd = command(
            &plan(
                Become::Sudo,
                Delivery::Memfd {
                    flags: 17,
                    fallback_dir: Some("/var/tmp".to_string()),
                },
            ),
            1234,
        );
        assert!(memfd.starts_with("sudo -n python3 -c '"), "{memfd}");
        assert!(memfd.ends_with("' 1234 17 /var/tmp"), "{memfd}");
        let file = command(
            &plan(
                Become::AlreadyRoot,
                Delivery::TempFile {
                    dir: "/tmp".to_string(),
                },
            ),
            1234,
        );
        assert!(file.starts_with("sh -c '"), "{file}");
        assert!(file.ends_with("' sh 1234 /tmp"), "{file}");
        let password = command(
            &plan(
                Become::SudoPassword,
                Delivery::TempFile {
                    dir: "/tmp".to_string(),
                },
            ),
            1,
        );
        let prompt = super::super::sudo::PROMPT;
        assert!(
            password.starts_with(&format!("sudo -S -p '{prompt}' sh -c '")),
            "{password}"
        );
    }

    #[test]
    fn scripts_say_when_they_are_ready() {
        for script in [PYTHON, SH] {
            assert!(script.contains(READY));
        }
        assert!(wait_ready(&mut &b"scry-ready\n\x7fELF"[..]).is_ok());
        let junk = wait_ready(&mut &b"Welcome!\n"[..]).unwrap_err();
        assert!(junk.to_string().contains("Welcome!"), "{junk}");
        assert!(wait_ready(&mut &b""[..]).is_err());
    }

    #[test]
    fn finds_the_dynamic_loader() {
        // This test binary is only static in the static build. In either case,
        // the answer must match its program headers.
        let binary = std::fs::read("/proc/self/exe").unwrap();
        let dynamic = std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .any(|line| line.contains("/ld-linux") || line.contains("/ld-musl"));
        assert_eq!(has_interpreter(&binary), dynamic);
        assert!(!has_interpreter(b"not an ELF file"));
    }
}
