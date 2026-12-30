//! Keeps the output of several hosts apart by starting each line of text with
//! the name of its host.
//!
//! ```text
//! web1  | @[nginx]: 412
//! web10 | @[nginx]: 398
//! ```
//!
//! A `printf` doesn't have to end its line, so an unfinished line is held back
//! until its host finishes it. Otherwise, text from two hosts could end up on
//! the same line.

use std::cell::RefCell;
use std::io::{self, Write};

use super::escape;

/// The longest unfinished line that is held back. Longer lines are broken
/// here.
const MAX_HELD: usize = 64 << 10;

/// Returns the label to put before each host's lines, padded so that they line
/// up.
pub fn labels(hosts: &[String]) -> Vec<String> {
    let names: Vec<String> = hosts.iter().map(|h| escape(h.as_bytes())).collect();
    let width = names.iter().map(|n| n.chars().count()).max().unwrap_or(0);
    names.iter().map(|n| format!("{n:<width$} | ")).collect()
}

/// Writes the output of one host to a writer shared with the others.
pub struct HostWriter<'a, 'w> {
    to: &'a RefCell<&'w mut dyn Write>,
    /// The label put before each line. If there is none, text is passed on
    /// unchanged.
    label: Option<String>,
    held: Vec<u8>,
}

impl<'a, 'w> HostWriter<'a, 'w> {
    pub fn new(to: &'a RefCell<&'w mut dyn Write>, label: Option<String>) -> Self {
        HostWriter {
            to,
            label,
            held: Vec::new(),
        }
    }
}

impl Write for HostWriter<'_, '_> {
    fn write(&mut self, text: &[u8]) -> io::Result<usize> {
        let mut to = self.to.borrow_mut();
        let Some(label) = &self.label else {
            return to.write(text);
        };
        self.held.extend_from_slice(text);
        let whole = match self.held.iter().rposition(|&b| b == b'\n') {
            Some(end) => end + 1,
            None if self.held.len() >= MAX_HELD => {
                self.held.push(b'\n');
                self.held.len()
            }
            None => return Ok(text.len()),
        };
        let mut lines = Vec::with_capacity(whole + label.len());
        for line in self.held[..whole].split_inclusive(|&b| b == b'\n') {
            lines.extend_from_slice(label.as_bytes());
            lines.extend_from_slice(line);
        }
        self.held.drain(..whole);
        // Use a single write, so that a notice from another thread can't end
        // up in the middle of a line.
        to.write_all(&lines)?;
        Ok(text.len())
    }

    /// This also ends an unfinished line, so it should only be called when the
    /// host is done.
    fn flush(&mut self) -> io::Result<()> {
        if !self.held.is_empty() {
            self.write_all(b"\n")?;
        }
        self.to.borrow_mut().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_line_up_and_are_escaped() {
        let hosts = ["web1", "web10", "a\x1b"].map(str::to_string);
        assert_eq!(labels(&hosts), ["web1  | ", "web10 | ", "a\\x1b | "]);
    }

    #[test]
    fn hosts_never_share_a_line() {
        let mut out = Vec::new();
        {
            let to: RefCell<&mut dyn Write> = RefCell::new(&mut out);
            let mut a = HostWriter::new(&to, Some("a | ".to_string()));
            let mut b = HostWriter::new(&to, Some("b | ".to_string()));
            write!(a, "one ").unwrap();
            write!(b, "two\n\nthree").unwrap();
            writeln!(a, "four").unwrap();
            b.flush().unwrap();
            a.flush().unwrap();
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "b | two\nb | \na | one four\nb | three\n"
        );
    }

    #[test]
    fn breaks_a_line_that_never_ends() {
        let mut out = Vec::new();
        {
            let to: RefCell<&mut dyn Write> = RefCell::new(&mut out);
            let mut a = HostWriter::new(&to, Some("a | ".to_string()));
            for _ in 0..MAX_HELD + 1 {
                a.write_all(b"x").unwrap();
            }
            assert_eq!(a.held.len(), 1);
        }
        assert_eq!(out.len(), "a | ".len() + MAX_HELD + 1);
    }

    #[test]
    fn passes_text_on_without_a_label() {
        let mut out = Vec::new();
        {
            let to: RefCell<&mut dyn Write> = RefCell::new(&mut out);
            HostWriter::new(&to, None).write_all(b"{}\n{").unwrap();
        }
        assert_eq!(out, b"{}\n{");
    }
}
