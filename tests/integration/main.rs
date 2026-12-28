//! Integration tests against a Lima test VM: the language, probe kinds and
//! commands, run on the VM, and remote mode, run from this machine over SSH
//! the way a user would. After each test, the VM is checked for anything
//! scry left behind.
//!
//! They need a running VM, so they are `#[ignore]`d. `just itest` builds a
//! static scry and runs them; see README.md.

mod commands;
mod kills;
mod language;
mod probes;
mod remote;
mod support;
