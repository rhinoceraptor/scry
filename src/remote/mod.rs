//! Running scripts on other hosts.
//!
//! An agent is this same binary, started on the traced host with the hidden
//! `agent` command. It reads a [`Request`](crate::protocol::Request) on
//! stdin, compiles and runs it there with [`session`](crate::session), and
//! sends the replies back on stdout as [`wire`](crate::protocol::wire)
//! frames.

pub mod agent;
pub mod bootstrap;
pub mod many;
pub mod preflight;
pub mod ssh;
pub mod sudo;

use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use crate::output::escape_text;

/// Where and how to run remotely.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub host: Option<String>,
    pub ssh_command: Option<String>,
    /// Skip the memfd and run from a temp file, for testing.
    pub force_temp_file: bool,
}

/// A host checked and ready to start an agent on.
pub struct Connection {
    /// Starts the agent. It reads [`Bootstrap::binary`] from stdin first.
    pub command: Command,
    pub bootstrap: Bootstrap,
    /// Things to tell the user, such as why a temp file is used.
    pub notices: Vec<String>,
    /// What to call the host in messages.
    pub target: String,
}

/// What starting an agent from this binary needs, besides the command.
pub struct Bootstrap {
    /// Shared, since every host is sent the same one.
    pub binary: Arc<Vec<u8>>,
    /// Whether to answer sudo's password prompt, asking on the terminal.
    pub sudo_password: bool,
    /// What to call the host in the prompt.
    pub target: String,
}

/// Checks the host and prepares the command that starts an agent there.
/// The preflight runs in the foreground, so ssh can ask for a password or a
/// host key on the terminal. With our own ControlMaster, it also opens the
/// connection the agent then reuses.
pub fn connect(options: &Options) -> Result<Connection> {
    let binary = Arc::new(bootstrap::this_binary()?);
    let ssh = ssh::Ssh::new(options.host.as_deref(), options.ssh_command.as_deref())?;
    let output = run_preflight(&ssh)?;
    preflight_result(&ssh, &output, options.force_temp_file, &binary)
}

fn run_preflight(ssh: &ssh::Ssh) -> Result<Output> {
    ssh.command(&bootstrap::preflight_command())
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("running ssh failed")
}

// Decides from what the preflight printed how to start an agent.
fn preflight_result(
    ssh: &ssh::Ssh,
    output: &Output,
    force_temp_file: bool,
    binary: &Arc<Vec<u8>>,
) -> Result<Connection> {
    if !output.status.success() {
        bail!(
            "checking {} failed ({}): {}",
            ssh.target(),
            output.status,
            escape_text(String::from_utf8_lossy(&output.stderr).trim())
        );
    }
    let report = preflight::Report::parse(&String::from_utf8_lossy(&output.stdout));
    let plan = preflight::plan(&report, std::env::consts::ARCH, force_temp_file)
        .with_context(|| format!("can't trace {}", ssh.target()))?;
    let sudo_password = plan.become_root == preflight::Become::SudoPassword;
    if sudo_password && !sudo::can_ask() {
        bail!(
            "can't trace {}: tracing needs root on the host, and sudo there wants a password, but there's no terminal to ask for it on; log in as root, or allow sudo without a password",
            ssh.target()
        );
    }
    let mut command = ssh.command(&bootstrap::command(&plan, binary.len()));
    // `call` sets up the pipes; this keeps a stray terminal read from
    // stopping us.
    command.stdin(Stdio::null());
    Ok(Connection {
        command,
        bootstrap: Bootstrap {
            binary: Arc::clone(binary),
            sudo_password,
            target: ssh.target().to_string(),
        },
        notices: plan.notices,
        target: ssh.target().to_string(),
    })
}
