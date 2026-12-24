//! Source text and byte spans into it, for pointing errors at the script.

use std::fmt;
use std::ops::Range;

/// The largest script we accept. Real scripts are a few lines, and the cap
/// keeps every offset small enough to store in a `u32`.
pub const MAX_SOURCE_BYTES: usize = 1 << 20;

/// A half-open byte range `start..end` into a [`Source`]'s text.
///
/// Spans are carried from the AST through the IR, so that errors from any
/// stage, including the kernel verifier, can point back at the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Span {
        assert!(start <= end, "span starts at {start} but ends at {end}");
        // Source::new limits scripts to MAX_SOURCE_BYTES, so offsets fit in a u32.
        Span {
            start: start as u32,
            end: end as u32,
        }
    }

    /// Returns the smallest span covering both `self` and `other`, for building a
    /// node's span from its first and last parts.
    pub fn to(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    pub fn range(self) -> Range<usize> {
        self.start as usize..self.end as usize
    }
}

/// A script and the name to show for it in errors: `-e`, `stdin` or a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    name: String,
    text: String,
    /// Byte offset where each line begins, so [`Source::line_col`] can binary
    /// search instead of rescanning the text.
    line_starts: Vec<usize>,
}

impl Source {
    /// Wraps `text`, refusing it if it is over [`MAX_SOURCE_BYTES`].
    pub fn new(name: impl Into<String>, text: impl Into<String>) -> Result<Source, SourceTooLarge> {
        let name = name.into();
        let text = text.into();
        if text.len() > MAX_SOURCE_BYTES {
            return Err(SourceTooLarge {
                name,
                len: text.len(),
            });
        }
        let line_starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(i, _)| i + 1))
            .collect();
        Ok(Source {
            name,
            text,
            line_starts,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns the 1-based line and column of a byte offset. Columns count
    /// characters, not bytes, so carets line up under non-ASCII text.
    ///
    /// Out-of-range offsets are clamped rather than panicking, because this
    /// runs while reporting an error and must not cause another one.
    pub fn line_col(&self, offset: u32) -> (usize, usize) {
        let mut offset = (offset as usize).min(self.text.len());
        while !self.text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = self.line_starts.partition_point(|&start| start <= offset) - 1;
        let line_start = self.line_starts[line];
        let col = self.text[line_start..offset].chars().count();
        (line + 1, col + 1)
    }

    /// Returns the text of a 1-based line, without its line ending.
    pub fn line_text(&self, line: usize) -> &str {
        let start = self.line_starts[line - 1];
        let end = self
            .line_starts
            .get(line)
            .map_or(self.text.len(), |&next| next - 1);
        self.text[start..end].trim_end_matches('\r')
    }
}

/// The error from [`Source::new`] when a script is over [`MAX_SOURCE_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTooLarge {
    pub name: String,
    pub len: usize,
}

impl fmt::Display for SourceTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "script {:?} is {} bytes, over the limit of {MAX_SOURCE_BYTES} bytes",
            self.name, self.len,
        )
    }
}

impl std::error::Error for SourceTooLarge {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_counts_from_one() {
        let source = Source::new("-e", "ab\ncd\n\nef").unwrap();
        assert_eq!(source.line_col(0), (1, 1));
        assert_eq!(source.line_col(1), (1, 2));
        assert_eq!(source.line_col(2), (1, 3));
        assert_eq!(source.line_col(3), (2, 1));
        assert_eq!(source.line_col(6), (3, 1));
        assert_eq!(source.line_col(7), (4, 1));
        assert_eq!(source.line_col(9), (4, 3));
    }

    #[test]
    fn line_col_counts_characters_not_bytes() {
        let source = Source::new("-e", "é = x").unwrap();
        assert_eq!(source.line_col(3), (1, 3));
    }

    #[test]
    fn line_text_drops_the_line_ending() {
        let source = Source::new("-e", "one\r\ntwo\n").unwrap();
        assert_eq!(source.line_text(1), "one");
        assert_eq!(source.line_text(2), "two");
        assert_eq!(source.line_text(3), "");
    }

    #[test]
    fn refuses_oversized_scripts() {
        let err = Source::new("big.bt", "x".repeat(MAX_SOURCE_BYTES + 1)).unwrap_err();
        assert_eq!(err.len, MAX_SOURCE_BYTES + 1);
        assert!(Source::new("ok.bt", "x".repeat(MAX_SOURCE_BYTES)).is_ok());
    }

    #[test]
    fn to_covers_both_spans() {
        assert_eq!(Span::new(4, 6).to(Span::new(1, 2)), Span::new(1, 6));
    }
}
