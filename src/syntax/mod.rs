//! Turns script text into a syntax tree. Everything here is pure: no root, no
//! kernel access, nothing loaded.

pub mod ast;
pub mod diagnostic;
pub mod lexer;
pub mod parser;
pub mod span;
