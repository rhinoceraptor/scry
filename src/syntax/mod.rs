//! Turns script text into a syntax tree. Everything here is pure: no root, no
//! kernel access, nothing loaded.

pub mod diagnostic;
pub mod lexer;
pub mod span;
