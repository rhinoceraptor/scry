//! Turns the text of a script into a syntax tree. Nothing here needs root,
//! accesses the kernel or loads anything.

pub mod ast;
pub mod diagnostic;
pub mod lexer;
pub mod macros;
pub mod parser;
pub mod span;

/// The size of the stack for parsing, checking and compiling a script. The
/// parser limits how deeply a script can nest, but the checker and codegen
/// recurse once per level of the tree, and their frames are large: about 40
/// KiB per level in a debug build and 5 KiB in a release build. We use a
/// separate thread, so that this much is available regardless of the host's
/// `ulimit -s` or the 2 MiB of a test thread.
pub const SCRIPT_STACK: usize = 16 << 20;

/// Runs `work`, such as parsing, checking and compiling a script, on a thread
/// with a stack of [`SCRIPT_STACK`] bytes, and returns its result. If `work`
/// panics, the panic continues in the caller.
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
