//! Turns script text into a syntax tree. Everything here is pure: no root, no
//! kernel access, nothing loaded.

pub mod ast;
pub mod diagnostic;
pub mod lexer;
pub mod macros;
pub mod parser;
pub mod span;

/// The stack to parse, check and compile a script on. The parser caps how
/// deep a script nests, but the checker and code generation recurse once
/// per level of its tree, with large frames: a debug build needs about
/// 40 KiB a level, a release build about 5 KiB. On its own thread a script
/// gets this much whatever the host's `ulimit -s`, or a test thread's
/// 2 MiB, allow.
pub const SCRIPT_STACK: usize = 16 << 20;

/// Runs `work`, such as parsing, checking and compiling a script, on a
/// thread with a [`SCRIPT_STACK`] stack, and gives its result. A panic in
/// `work` carries on in the caller.
pub fn on_script_stack<T: Send>(work: impl FnOnce() -> T + Send) -> std::io::Result<T> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .name("script".to_string())
            .stack_size(SCRIPT_STACK)
            .spawn_scoped(scope, work)?;
        Ok(thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}
