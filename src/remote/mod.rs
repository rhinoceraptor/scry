//! Runs scripts on other hosts.
//!
//! An agent is a copy of scry, built for the architecture of the traced host
//! and started there with the hidden `agent` command. It reads a
//! [`Request`](crate::protocol::Request) from stdin, compiles and runs the
//! script there with [`session`](crate::session), and sends the replies back on
//! stdout as [`wire`](crate::protocol::wire) frames.

pub mod agent;
pub mod binaries;
pub mod bootstrap;
pub mod many;
pub mod preflight;
pub mod ssh;
pub mod sudo;

use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use crate::output::escape_text;

use binaries::Binaries;

/// Which host to run on, and how.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub host: Option<String>,
    pub ssh_command: Option<String>,
    /// Run from a temp file rather than a memfd.
    pub force_temp_file: bool,
}

/// A host that was checked and is ready for an agent to be started.
pub struct Connection {
    /// The command that starts the agent. It first reads [`Bootstrap::binary`]
    /// from stdin.
    pub command: Command,
    pub bootstrap: Bootstrap,
    /// Messages for the user, such as why a temp file is used.
    pub notices: Vec<String>,
    /// The name of the host in messages.
    pub target: String,
}

/// What is needed to start an agent, besides the command.
pub struct Bootstrap {
    /// The binary to send. It is shared because hosts of the same architecture
    /// get the same one.
    pub binary: Arc<Vec<u8>>,
    /// Whether to answer sudo's password prompt by asking on the terminal.
    pub sudo_password: bool,
    /// The name of the host in the password prompt.
    pub target: String,
}

/// Checks the host and prepares the command that starts an agent there. The
/// preflight runs in the foreground, so ssh can ask for a password or about a
/// host key on the terminal. If we use our own ControlMaster, this also opens
/// the connection that the agent then reuses.
pub fn connect(options: &Options) -> Result<Connection> {
    let mut binaries = Binaries::default();
    let ssh = ssh::Ssh::new(options.host.as_deref(), options.ssh_command.as_deref())?;
    let output = run_preflight(&ssh)?;
    preflight_result(&ssh, &output, options.force_temp_file, &mut binaries)
}

fn run_preflight(ssh: &ssh::Ssh) -> Result<Output> {
    ssh.command(&bootstrap::preflight_command())
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("running ssh failed")
}

// Decides how to start an agent, based on the output of the preflight.
fn preflight_result(
    ssh: &ssh::Ssh,
    output: &Output,
    force_temp_file: bool,
    binaries: &mut Binaries,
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
    let plan = preflight::plan(&report, force_temp_file)
        .with_context(|| format!("can't trace {}", ssh.target()))?;
    let binary = binaries
        .for_arch(plan.arch)
        .with_context(|| format!("can't trace {}", ssh.target()))?;
    let sudo_password = plan.become_root == preflight::Become::SudoPassword;
    if sudo_password && !sudo::can_ask() {
        bail!(
            "can't trace {}: tracing needs root on the host, and sudo there wants a password, but there's no terminal to ask for it on; log in as root, or allow sudo without a password",
            ssh.target()
        );
    }
    let mut command = ssh.command(&bootstrap::command(&plan, binary.len()));
    // `call` sets up the pipes later. This prevents ssh from being stopped for
    // reading from the terminal in the meantime.
    command.stdin(Stdio::null());
    Ok(Connection {
        command,
        bootstrap: Bootstrap {
            binary,
            sudo_password,
            target: ssh.target().to_string(),
        },
        notices: plan.notices,
        target: ssh.target().to_string(),
    })
}
