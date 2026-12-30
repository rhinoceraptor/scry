//! The text of a script, and byte spans in it, which errors use to point at
//! the script.

use std::fmt;
use std::ops::Range;

/// The largest script that we accept. Real scripts are a few lines. With this
/// limit, every offset fits in a `u32`.
pub const MAX_SOURCE_BYTES: usize = 1 << 20;

/// A half-open byte range `start..end` into one of a [`Source`]'s files.
///
/// Spans are carried from the AST through the IR, so that errors from any
/// stage, including the kernel verifier, can point back at the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
    /// Which of the source's files this is in. 0 is the script itself.
    pub file: u16,
    /// Which use of a macro this span was copied for, counting from 1, or 0
    /// for the script as written. This only means something in the process
    /// that parsed the script: see [`explain`](super::macros::explain).
    #[serde(skip)]
    pub expansion: u32,
}

impl Span {
    /// A range in the script itself.
    pub fn new(start: usize, end: usize) -> Span {
        Span::in_file(0, start, end)
    }

    pub fn in_file(file: u16, start: usize, end: usize) -> Span {
        assert!(start <= end, "span starts at {start} but ends at {end}");
        // Source::new limits scripts to MAX_SOURCE_BYTES, so offsets fit in a u32.
        Span {
            start: start as u32,
            end: end as u32,
            file,
            expansion: 0,
        }
    }

    /// Returns the smallest span that covers both `self` and `other`, for
    /// building a node's span from its first and last parts. If they are in
    /// different files, for example because a filter from one file is used in
    /// another, no span can cover both, so this returns `self`.
    pub fn to(self, other: Span) -> Span {
        if self.file != other.file {
            return self;
        }
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
            file: self.file,
            expansion: self.expansion,
        }
    }

    pub fn range(self) -> Range<usize> {
        self.start as usize..self.end as usize
    }
}

/// A script, and the name to show for it in errors: `-e`, `stdin` or a path.
/// It can have more files, which are numbered from 1 in [`Span::file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    // This is never empty, because the first file is the script itself.
    files: Vec<SourceFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceFile {
    name: String,
    text: String,
    /// Byte offset where each line begins, so [`Source::line_col`] can binary
    /// search instead of rescanning the text.
    line_starts: Vec<usize>,
}

impl SourceFile {
    fn new(name: String, text: String) -> SourceFile {
        let line_starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(i, _)| i + 1))
            .collect();
        SourceFile {
            name,
            text,
            line_starts,
        }
    }
}

impl Source {
    /// Creates a source from `text`. Returns an error if it is larger than
    /// [`MAX_SOURCE_BYTES`].
    pub fn new(name: impl Into<String>, text: impl Into<String>) -> Result<Source, SourceTooLarge> {
        let mut source = Source { files: Vec::new() };
        source.add_file(name, text)?;
        Ok(source)
    }

    /// Adds a file. Returns an error if all files together are then larger
    /// than [`MAX_SOURCE_BYTES`].
    pub fn add_file(
        &mut self,
        name: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<(), SourceTooLarge> {
        let (name, text) = (name.into(), text.into());
        let len = text.len() + self.files.iter().map(|f| f.text.len()).sum::<usize>();
        if len > MAX_SOURCE_BYTES {
            return Err(SourceTooLarge { name, len });
        }
        self.files.push(SourceFile::new(name, text));
        Ok(())
    }

    /// The name of the script itself.
    pub fn name(&self) -> &str {
        &self.files[0].name
    }

    /// The text of the script itself.
    pub fn text(&self) -> &str {
        &self.files[0].text
    }

    /// The name and text of each file, starting with the script itself.
    pub fn files(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.files
            .iter()
            .map(|f| (f.name.as_str(), f.text.as_str()))
    }

    // A span from another process can refer to a file that doesn't exist. This
    // runs while reporting an error and must not cause another one.
    fn file(&self, span: Span) -> &SourceFile {
        self.files
            .get(usize::from(span.file))
            .unwrap_or(&self.files[0])
    }

    /// The name of the file `span` is in.
    pub fn file_name(&self, span: Span) -> &str {
        &self.file(span).name
    }

    /// The whole text of the file `span` is in.
    pub fn file_text(&self, span: Span) -> &str {
        &self.file(span).text
    }

    /// The text at `span`, or `None` if it isn't in the source.
    pub fn text_at(&self, span: Span) -> Option<&str> {
        self.file(span).text.get(span.range())
    }

    /// Returns the 1-based line and column where `span` starts. Columns count
    /// characters, not bytes, so carets line up under non-ASCII text.
    ///
    /// Out-of-range offsets are clamped rather than panicking, because this
    /// runs while reporting an error and must not cause another one.
    pub fn line_col(&self, span: Span) -> (usize, usize) {
        let SourceFile {
            text, line_starts, ..
        } = self.file(span);
        let mut offset = (span.start as usize).min(text.len());
        while !text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = line_starts.partition_point(|&start| start <= offset) - 1;
        let line_start = line_starts[line];
        let col = text[line_start..offset].chars().count();
        (line + 1, col + 1)
    }

    /// Describes where `span` starts, for a message about `from`. This is
    /// `line 3`, or `line 3 of NAME` if the two are in different files.
    pub fn place(&self, span: Span, from: Span) -> String {
        let line = self.line_col(span).0;
        if span.file == from.file {
            format!("line {line}")
        } else {
            format!("line {line} of {}", self.file_name(span).escape_debug())
        }
    }

    /// Returns the text of the line `span` starts on, without its line
    /// ending.
    pub fn line_text(&self, span: Span) -> &str {
        let line = self.line_col(span).0;
        let SourceFile {
            text, line_starts, ..
        } = self.file(span);
        let start = line_starts[line - 1];
        let end = line_starts.get(line).map_or(text.len(), |&next| next - 1);
        text[start..end].trim_end_matches('\r')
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

    pub fn point(offset: u32) -> Span {
        Span::new(offset as usize, offset as usize)
    }

    #[test]
    fn line_col_counts_from_one() {
        let source = Source::new("-e", "ab\ncd\n\nef").unwrap();
        assert_eq!(source.line_col(point(0)), (1, 1));
        assert_eq!(source.line_col(point(1)), (1, 2));
        assert_eq!(source.line_col(point(2)), (1, 3));
        assert_eq!(source.line_col(point(3)), (2, 1));
        assert_eq!(source.line_col(point(6)), (3, 1));
        assert_eq!(source.line_col(point(7)), (4, 1));
        assert_eq!(source.line_col(point(9)), (4, 3));
    }

    #[test]
    fn line_col_counts_characters_not_bytes() {
        let source = Source::new("-e", "é = x").unwrap();
        assert_eq!(source.line_col(point(3)), (1, 3));
    }

    #[test]
    fn line_text_drops_the_line_ending() {
        let source = Source::new("-e", "one\r\ntwo\n").unwrap();
        assert_eq!(source.line_text(point(0)), "one");
        assert_eq!(source.line_text(point(5)), "two");
        assert_eq!(source.line_text(point(9)), "");
    }

    #[test]
    fn finds_places_in_each_file() {
        let mut source = Source::new("-e", "a\nb").unwrap();
        source.add_file("lib.scry", "one\ntwo").unwrap();
        let (main, lib) = (Span::new(2, 3), Span::in_file(1, 4, 7));
        assert_eq!(source.text_at(lib), Some("two"));
        assert_eq!(source.line_text(lib), "two");
        assert_eq!(source.file_name(lib), "lib.scry");
        assert_eq!(source.place(lib, lib), "line 2");
        assert_eq!(source.place(lib, main), "line 2 of lib.scry");
        assert_eq!(source.place(main, lib), "line 2 of -e");
        assert_eq!(main.to(lib), main);
        // A span from another process can refer to any file.
        assert_eq!(source.text_at(Span::in_file(9, 0, 1)), Some("a"));

        // The limit applies to all files together.
        let rest = MAX_SOURCE_BYTES - 3 - 7;
        assert!(source.clone().add_file("ok", "x".repeat(rest)).is_ok());
        assert!(source.add_file("big", "x".repeat(rest + 1)).is_err());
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

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::tests::point;
    use super::*;

    // Generates lines of text, including multibyte characters and CRLF line
    // endings.
    fn script() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop_oneof!["[a-z{} ]{0,6}", "\n", "\r\n", "é", "\u{1f600}"],
            0..16,
        )
        .prop_map(|pieces| pieces.concat())
    }

    proptest! {
        // The line is the number of newlines before the offset plus one, and
        // the column is the number of characters since the last newline plus
        // one.
        #[test]
        fn finds_lines_and_columns(text in script(), at in any::<prop::sample::Index>()) {
            let source = Source::new("-e", text.clone()).unwrap();
            let boundaries: Vec<usize> = (0..=text.len()).filter(|&i| text.is_char_boundary(i)).collect();
            let offset = *at.get(&boundaries);
            let before = &text[..offset];
            let line_start = before.rfind('\n').map_or(0, |i| i + 1);
            let expected = (before.matches('\n').count() + 1, text[line_start..offset].chars().count() + 1);
            prop_assert_eq!(source.line_col(point(offset as u32)), expected);
        }

        // Reporting an error never causes another error, whatever the span is.
        #[test]
        fn takes_any_offset(text in script(), offset in any::<u32>()) {
            let source = Source::new("-e", text).unwrap();
            let (_, col) = source.line_col(point(offset));
            let shown = source.line_text(point(offset));
            prop_assert!(!shown.contains('\n') && !shown.ends_with('\r'));
            prop_assert!(col <= shown.chars().count() + 2);
        }

        #[test]
        fn joined_spans_cover_both(a in any::<(u16, u16)>(), b in any::<(u16, u16)>()) {
            let span = |(x, y): (u16, u16)| Span::new(x.min(y).into(), x.max(y).into());
            let (a, b) = (span(a), span(b));
            let joined = a.to(b);
            prop_assert_eq!(joined, b.to(a));
            for part in [a, b] {
                prop_assert!(joined.start <= part.start && part.end <= joined.end);
            }
        }
    }
}
