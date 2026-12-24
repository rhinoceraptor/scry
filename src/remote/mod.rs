//! Running scripts on other hosts.
//!
//! An agent is this same binary, started on the traced host with the hidden
//! `agent` command. It reads a [`Request`](crate::protocol::Request) on
//! stdin, compiles and runs it there with [`session`](crate::session), and
//! sends the replies back on stdout as [`wire`](crate::protocol::wire)
//! frames.

pub mod agent;
pub mod preflight;
pub mod ssh;
