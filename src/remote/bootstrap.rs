//! Starting the agent on a host from this binary, streamed over SSH.
//!
//! The remote command reads exactly the binary's size from stdin and execs
//! it as `creeprs agent`, whose stdin is then the rest of the stream. The
//! local side sends nothing more until the agent's hello, so nothing can be
//! read by mistake.
//!
//! - With Python, the binary goes in a memfd and runs from memory. If the
//!   exec fails anyway, as when a security module forbids it, Python writes
//!   it to a file instead and says so.
//! - Otherwise `sh` writes it to a file in a private directory.
//!
//! The agent deletes a file copy of itself as soon as it starts.

use anyhow::{Context, Result, bail};

use super::preflight::{Delivery, Plan, is_plain_path};

/// Runs from a memfd. Arguments: size, memfd flags, fallback directory or
/// `-`. Passed in single quotes, so it must not contain `'` or `\`.
const PYTHON: &str = r#"
import os, sys, tempfile
size, flags, fallback = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def copy(src, dst, left):
    while left is None or left > 0:
        chunk = os.read(src, 1 << 20 if left is None else min(left, 1 << 20))
        if not chunk:
            if left is None:
                return
            sys.exit("creeprs bootstrap: the binary was cut short")
        view = memoryview(chunk)
        while view:
            view = view[os.write(dst, view):]
        if left is not None:
            left -= len(chunk)
try:
    fd = os.memfd_create("creeprs", flags)
except OSError as err:
    fd, reason = None, str(err)
if fd is not None:
    copy(0, fd, size)
    try:
        os.execve(fd, ["creeprs", "agent"], os.environ)
    except OSError as err:
        reason = str(err)
if fallback == "-":
    sys.exit("creeprs bootstrap: running from memory failed (" + reason + "), and no temporary directory allows running files")
path = tempfile.mkdtemp(prefix="creeprs.", dir=fallback) + "/creeprs"
out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
if fd is None:
    copy(0, out, size)
else:
    os.lseek(fd, 0, 0)
    copy(fd, out, None)
    os.close(fd)
os.close(out)
sys.stderr.write("notice: running from memory failed (" + reason + "), so the agent runs from a file in " + fallback + ", deleted once it starts" + chr(10))
os.execv(path, ["creeprs", "agent", "--remove", path])
"#;

/// Runs from a file. Arguments: size, parent directory.
const SH: &str = r#"
set -e
d=$(mktemp -d "$2/creeprs.XXXXXX")
head -c "$1" > "$d/creeprs"
if [ "$(wc -c < "$d/creeprs")" -ne "$1" ]; then
  rm -rf "$d"
  echo "creeprs bootstrap: the binary was cut short" >&2
  exit 1
fi
chmod 700 "$d/creeprs"
exec "$d/creeprs" agent --remove "$d/creeprs"
"#;

/// The remote command that starts an agent from `size` bytes on stdin.
pub fn command(plan: &Plan, size: usize) -> String {
    let sudo = if plan.sudo { "sudo -n " } else { "" };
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

/// The preflight script as a remote command.
pub fn preflight_command() -> String {
    format!("sh -c '{}'", super::preflight::SCRIPT)
}

/// Reads this binary to send it, after checking that it can run elsewhere:
/// a dynamically linked build would need the same libraries on the host.
pub fn this_binary() -> Result<Vec<u8>> {
    let binary = std::fs::read("/proc/self/exe").context("reading this binary failed")?;
    if has_interpreter(&binary) {
        bail!(
            "this build of creeprs is dynamically linked, so it can't run on another host; use the static build (nix build .#static)"
        );
    }
    Ok(binary)
}

// Whether a 64-bit little-endian ELF file asks for a dynamic loader (has a
// PT_INTERP program header). Both supported architectures are 64-bit
// little-endian.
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
        let plan = |sudo, delivery| Plan {
            sudo,
            delivery,
            notices: Vec::new(),
        };
        let memfd = command(
            &plan(
                true,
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
                false,
                Delivery::TempFile {
                    dir: "/tmp".to_string(),
                },
            ),
            1234,
        );
        assert!(file.starts_with("sh -c '"), "{file}");
        assert!(file.ends_with("' sh 1234 /tmp"), "{file}");
    }

    #[test]
    fn finds_the_dynamic_loader() {
        // This test binary is dynamic outside the static build, and static
        // in it; either way the answer must match its program headers.
        let binary = std::fs::read("/proc/self/exe").unwrap();
        let dynamic = std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .any(|line| line.contains("/ld-linux") || line.contains("/ld-musl"));
        assert_eq!(has_interpreter(&binary), dynamic);
        assert!(!has_interpreter(b"not an ELF file"));
    }
}
