//! Integration tests against a Lima test VM. The tests of the language, probe
//! kinds and commands run scry on the VM. The tests of remote mode run it on
//! this machine, and reach the VM over SSH as a user would. After each test,
//! the VM is checked for anything that scry left behind.
//!
//! The tests need a running VM, so they are `#[ignore]`d. `just itest` builds
//! a static scry and runs them. See README.md.

mod commands;
mod kills;
mod language;
mod probes;
mod remote;
mod support;
