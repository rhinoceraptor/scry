//! Builds `ssh` commands.
//!
//! We run the system's `ssh`, so the user's config, keys, jump hosts and
//! `ProxyCommand` tunnels all work. `--ssh-command` replaces `ssh` with shell
//! code, for wrappers such as `gcloud compute ssh VM --`.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

/// How long `ssh` may take to connect before it gives up.
const CONNECT_TIMEOUT_SECS: u32 = 15;

/// How often `ssh` checks that the host still answers when nothing else is
/// being sent. The connection ends after three missed answers in a row.
const SERVER_ALIVE_SECS: u32 = 15;

/// How long a master connection that we started stays open after its last
/// session, so that further commands don't have to log in again.
const CONTROL_PERSIST: &str = "10m";

/// Parses a `--host` value, which is either `ssh://[USER@]HOST[:PORT]` or a
/// name to pass to ssh unchanged. Returns the destination to pass to ssh.
///
/// A URL becomes `USER@HOST` if that means the same. This makes messages
/// shorter, and lets us notice when a host is given in both forms.
pub fn parse_destination(value: &str) -> Result<String, String> {
    let Some(rest) = value.strip_prefix("ssh://") else {
        if value.contains("://") {
            return Err("expected ssh://USER@HOST".to_string());
        }
        return Ok(value.to_string());
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '?', '#']) {
        return Err("expected nothing after the host and port".to_string());
    }
    let (user, address) = match rest.rsplit_once('@') {
        Some((user, address)) => (Some(user), address),
        None => (None, rest),
    };
    match user {
        Some("") => return Err("the user is empty".to_string()),
        // A password in the URL would be visible in the process list and the
        // run log.
        Some(user) if user.contains(':') => {
            return Err("a password can't be given here; ssh asks for it".to_string());
        }
        _ => {}
    }
    // An IPv6 address is in brackets, which separate its colons from the
    // port's.
    let (host, after) = match address.strip_prefix('[') {
        Some(address) => address.split_once(']').ok_or("the [ has no ]")?,
        None => address.split_at(address.find(':').unwrap_or(address.len())),
    };
    if host.is_empty() || host.starts_with('-') {
        return Err("expected a host name after ssh://".to_string());
    }
    if !after.is_empty() {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        if port.is_none_or(|port| port == 0) {
            return Err("the port must be a number from 1 to 65535".to_string());
        }
    }
    // ssh only accepts a port, or a user with %XX escapes, in a URL.
    if !after.is_empty() || user.is_some_and(|user| user.contains('%')) {
        return Ok(format!("ssh://{rest}"));
    }
    Ok(match user {
        Some(user) => format!("{user}@{host}"),
        None => host.to_string(),
    })
}

/// How to reach one host.
#[derive(Debug, Clone)]
pub struct Ssh {
    /// Shell code that runs ssh or a wrapper. This is `ssh` unless
    /// `--ssh-command` is given.
    command: String,
    /// The host to pass after the options. It can be left out for a wrapper
    /// that names the host itself.
    host: Option<String>,
    /// Options for plain ssh: no PTY, a connect timeout, and our own
    /// ControlMaster unless the user has configured one.
    options: Vec<String>,
}

impl Ssh {
    /// Prepares to connect to `host` using `ssh_command` (`ssh` by default).
    /// For plain ssh, this runs `ssh -G` to check whether the user has set up
    /// a ControlMaster. If not, it prepares our own in a private directory.
    pub fn new(host: Option<&str>, ssh_command: Option<&str>) -> Result<Ssh> {
        if let Some(host) = host {
            // ssh would treat a host that starts with `-` as an option.
            if host.is_empty() || host.starts_with('-') {
                bail!("{host:?} isn't a host name");
            }
        }
        if host.is_none() && ssh_command.is_none() {
            bail!("give a host with --host, or a command that reaches one with --ssh-command");
        }
        let command = ssh_command.unwrap_or("ssh").to_string();
        let mut ssh = Ssh {
            command,
            host: host.map(str::to_string),
            options: Vec::new(),
        };
        if ssh.is_plain_ssh() {
            ssh.options = vec![
                // Never use a PTY, which could corrupt the binary data.
                "-T".to_string(),
                "-o".to_string(),
                format!("ConnectTimeout={CONNECT_TIMEOUT_SECS}"),
                // End a dead connection rather than waiting for it forever.
                // The agent detects this on its side through pings.
                "-o".to_string(),
                format!("ServerAliveInterval={SERVER_ALIVE_SECS}"),
                "-o".to_string(),
                "ServerAliveCountMax=3".to_string(),
            ];
            if !ssh.has_control_master()? {
                let dir = control_dir()?;
                ssh.options.extend([
                    "-o".to_string(),
                    "ControlMaster=auto".to_string(),
                    "-o".to_string(),
                    format!("ControlPath={}/%C", dir.display()),
                    "-o".to_string(),
                    format!("ControlPersist={CONTROL_PERSIST}"),
                ]);
            }
        }
        Ok(ssh)
    }

    /// Returns a copy that fails instead of asking anything on the terminal.
    /// This is `None` for a wrapper, because we don't know its options.
    pub fn without_questions(&self) -> Option<Ssh> {
        self.is_plain_ssh().then(|| {
            let mut ssh = self.clone();
            ssh.options
                .extend(["-o".to_string(), "BatchMode=yes".to_string()]);
            ssh
        })
    }

    /// The name of the host in messages.
    pub fn target(&self) -> &str {
        self.host.as_deref().unwrap_or(&self.command)
    }

    /// Returns a command that runs `remote` on the host. `remote` is parsed by
    /// the login shell of the remote user.
    pub fn command(&self, remote: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        // The user's command is shell code. Our arguments are passed to it as
        // "$@", so they don't need quoting.
        command
            .arg("-c")
            .arg(format!("{} \"$@\"", self.command))
            .arg("scry-ssh")
            .args(&self.options)
            .args(&self.host)
            .arg(remote);
        command
    }

    // Whether the first word of the command is `ssh`, which means that we know
    // its options.
    fn is_plain_ssh(&self) -> bool {
        let first = self.command.split_whitespace().next().unwrap_or("");
        first.rsplit('/').next() == Some("ssh")
    }

    // Checks whether the user's config already sets up a ControlMaster for
    // this host. `ssh -G` reads the config without connecting.
    fn has_control_master(&self) -> Result<bool> {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(format!("{} \"$@\"", self.command))
            .arg("scry-ssh")
            .arg("-G")
            .args(&self.host)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        let output = command.output().context("running ssh -G failed")?;
        if !output.status.success() {
            // This is an old ssh without `-G`, so use our own master.
            return Ok(false);
        }
        Ok(control_master_configured(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }
}

// Whether ControlMaster is enabled according to the output of `ssh -G`.
fn control_master_configured(config: &str) -> bool {
    config.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("controlmaster") && !matches!(words.next(), Some("false" | "no"))
    })
}

// Returns a directory for our ControlMaster sockets that only this user can
// access: `$XDG_RUNTIME_DIR/scry` or `/tmp/scry-UID`. Anyone who can open a
// socket in it can run commands on the host, so a directory that someone else
// owns or can enter is refused.
fn control_dir() -> Result<PathBuf> {
    // SAFETY: getuid can't fail and takes no pointers.
    let uid = unsafe { libc::getuid() };
    let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(runtime) if !runtime.is_empty() => PathBuf::from(runtime).join("scry"),
        _ => PathBuf::from(format!("/tmp/scry-{uid}")),
    };
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err).with_context(|| format!("creating {} failed", dir.display())),
    }
    let meta =
        fs::symlink_metadata(&dir).with_context(|| format!("reading {} failed", dir.display()))?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        bail!(
            "{} must be a directory owned by you that no one else can open; remove it or fix its permissions",
            dir.display()
        );
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(command: &str, host: Option<&str>, options: &[&str]) -> Ssh {
        Ssh {
            command: command.to_string(),
            host: host.map(str::to_string),
            options: options.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn passes_arguments_after_the_users_command() {
        let command = ssh("ssh -F '/a b'", Some("web1"), &["-T"]).command("echo hi");
        let args: Vec<_> = command.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "-c",
                "ssh -F '/a b' \"$@\"",
                "scry-ssh",
                "-T",
                "web1",
                "echo hi"
            ]
        );
    }

    #[test]
    fn recognizes_plain_ssh() {
        assert!(ssh("ssh", None, &[]).is_plain_ssh());
        assert!(ssh("/usr/bin/ssh -F x", None, &[]).is_plain_ssh());
        assert!(!ssh("gcloud compute ssh vm --", None, &[]).is_plain_ssh());
    }

    #[test]
    fn asks_nothing_of_plain_ssh_only() {
        let quiet = ssh("ssh", Some("web1"), &["-T"]).without_questions();
        assert_eq!(quiet.unwrap().options, ["-T", "-o", "BatchMode=yes"]);
        assert!(ssh("wrapper", None, &[]).without_questions().is_none());
    }

    #[test]
    fn reads_ssh_urls() {
        for (value, destination) in [
            ("ssh://jack@web1", "jack@web1"),
            ("ssh://web1/", "web1"),
            ("ssh://jack@[::1]", "jack@::1"),
            // These can only be expressed in a URL.
            ("ssh://jack@web1:2222", "ssh://jack@web1:2222"),
            ("ssh://jack@[::1]:2222/", "ssh://jack@[::1]:2222"),
            ("ssh://a%40b@web1", "ssh://a%40b@web1"),
            // This isn't a URL, so ssh interprets it.
            ("jack@web1", "jack@web1"),
        ] {
            assert_eq!(parse_destination(value).as_deref(), Ok(destination));
        }
    }

    #[test]
    fn refuses_bad_ssh_urls() {
        for value in [
            "http://web1",
            "ssh://",
            "ssh://@web1",
            "ssh://jack@",
            "ssh://jack:secret@web1",
            "ssh://-oProxyCommand=x",
            "ssh://web1/path",
            "ssh://web1:",
            "ssh://web1:0",
            "ssh://web1:65536",
            "ssh://[::1",
            "ssh://[::1]x",
        ] {
            assert!(parse_destination(value).is_err(), "{value}");
        }
    }

    #[test]
    fn refuses_hosts_that_look_like_options() {
        assert!(Ssh::new(Some("-oProxyCommand=x"), Some("true")).is_err());
        assert!(Ssh::new(None, None).is_err());
    }

    #[test]
    fn reads_control_master_from_ssh_g() {
        assert!(control_master_configured("user jack\ncontrolmaster auto\n"));
        assert!(!control_master_configured(
            "user jack\ncontrolmaster false\n"
        ));
        assert!(!control_master_configured("user jack\n"));
    }
}
