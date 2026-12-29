//! Errors about a script, kept as data so the same error can be rendered for
//! a terminal or sent as JSON.

use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use super::span::{Source, Span};

/// What kind of error a [`Diagnostic`] is. Each code has a stable name, so
/// scripts and agents reading `--json` output can match on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Code {
    UnexpectedCharacter,
    UnterminatedString,
    UnterminatedComment,
    InvalidEscape,
    InvalidInteger,
    IntegerTooLarge,
    ExpectedProbe,
    UnexpectedToken,
    EmptyScript,
    /// An imported file that can't be read, or that scry won't use.
    ImportFailed,
    NestingTooDeep,
    InvalidAssignTarget,
    InvalidProbe,
    InvalidPair,
    /// A probe group, filter or pair named like one declared above it.
    DuplicateName,
    /// A pair whose start and end both have several probes, matched by a
    /// key that doesn't say which: one function's start can end at
    /// another's return.
    AmbiguousPair,
    /// A block with no predicate on a probe that fires very often.
    BusyProbe,
    /// A USDT probe guarded by a semaphore, which the kernel raises in the
    /// traced processes while it is attached.
    UsdtSemaphore,
    /// `socket_cookie()`, with which the kernel gives a socket a cookie if it
    /// has none.
    SocketCookie,
    UnsupportedProbe,
    ProbeNotFound,
    ProbeUnverified,
    UnknownName,
    UnknownFunction,
    Unsupported,
    TypeMismatch,
    WrongArgCount,
    MapKeyMismatch,
    MapValueMismatch,
    UnsetVariable,
    MissingArgument,
    TooManyVariables,
    TooManyProbes,
    ProgramTooLarge,
    ExpressionTooComplex,
    MapKeyTooLarge,
    InvalidFormat,
    UnreachableCode,
    /// A map that is declared but never used.
    UnusedMap,
    VerifierRejected,
}

impl Code {
    /// The stable name of this code. Never change one once it has shipped.
    pub fn as_str(self) -> &'static str {
        match self {
            Code::UnexpectedCharacter => "unexpected-character",
            Code::UnterminatedString => "unterminated-string",
            Code::UnterminatedComment => "unterminated-comment",
            Code::InvalidEscape => "invalid-escape",
            Code::InvalidInteger => "invalid-integer",
            Code::IntegerTooLarge => "integer-too-large",
            Code::ExpectedProbe => "expected-probe",
            Code::UnexpectedToken => "unexpected-token",
            Code::EmptyScript => "empty-script",
            Code::ImportFailed => "import-failed",
            Code::NestingTooDeep => "nesting-too-deep",
            Code::InvalidAssignTarget => "invalid-assign-target",
            Code::InvalidProbe => "invalid-probe",
            Code::InvalidPair => "invalid-pair",
            Code::DuplicateName => "duplicate-name",
            Code::AmbiguousPair => "ambiguous-pair",
            Code::BusyProbe => "busy-probe",
            Code::UnsupportedProbe => "unsupported-probe",
            Code::ProbeNotFound => "probe-not-found",
            Code::ProbeUnverified => "probe-unverified",
            Code::UnknownName => "unknown-name",
            Code::UnknownFunction => "unknown-function",
            Code::Unsupported => "unsupported",
            Code::TypeMismatch => "type-mismatch",
            Code::WrongArgCount => "wrong-arg-count",
            Code::MapKeyMismatch => "map-key-mismatch",
            Code::MapValueMismatch => "map-value-mismatch",
            Code::UnsetVariable => "unset-variable",
            Code::MissingArgument => "missing-argument",
            Code::TooManyVariables => "too-many-variables",
            Code::TooManyProbes => "too-many-probes",
            Code::ProgramTooLarge => "program-too-large",
            Code::ExpressionTooComplex => "expression-too-complex",
            Code::MapKeyTooLarge => "map-key-too-large",
            Code::InvalidFormat => "invalid-format",
            Code::UnreachableCode => "unreachable-code",
            Code::UnusedMap => "unused-map",
            Code::UsdtSemaphore => "usdt-semaphore",
            Code::SocketCookie => "socket-cookie",
            Code::VerifierRejected => "verifier-rejected",
        }
    }
}

/// Whether a [`Diagnostic`] stops the script from running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Error,
    /// Something the user should know about, which doesn't stop the run.
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

/// One error or warning about a script: what went wrong, where, and optional notes
/// on how to fix it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: Code,
    pub span: Span,
    pub message: String,
    pub notes: Vec<String>,
}

impl Diagnostic {
    pub fn new(code: Code, span: Span, message: impl Into<String>) -> Diagnostic {
        Diagnostic {
            severity: Severity::Error,
            code,
            span,
            message: message.into(),
            notes: Vec::new(),
        }
    }

    /// Like [`Diagnostic::new`], but for a warning.
    pub fn warning(code: Code, span: Span, message: impl Into<String>) -> Diagnostic {
        Diagnostic {
            severity: Severity::Warning,
            ..Diagnostic::new(code, span, message)
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Diagnostic {
        self.notes.push(note.into());
        self
    }

    /// Makes a diagnostic from another process safe to render against our
    /// copy of the script: its span is moved inside the text and onto
    /// character boundaries.
    pub fn fit_to(mut self, source: &Source) -> Diagnostic {
        if usize::from(self.span.file) >= source.files().len() {
            self.span = Span::new(0, 0);
        }
        let text = source.file_text(self.span);
        let fit = |offset: u32| {
            let mut offset = (offset as usize).min(text.len());
            while !text.is_char_boundary(offset) {
                offset -= 1;
            }
            offset
        };
        let start = fit(self.span.start);
        let end = fit(self.span.end).max(start);
        self.span = Span::in_file(self.span.file, start, end);
        self
    }

    /// Formats this error for a terminal, rustc style: the message, the location,
    /// the source line and carets under the span.
    ///
    /// Control characters in the source line are shown as spaces, so a script
    /// can't send escape codes to the terminal through an error message.
    pub fn render(&self, source: &Source) -> String {
        let (line, col) = source.line_col(self.span);
        let text: String = source
            .line_text(self.span)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();

        // Only underline the first line of a multi-line span, and always draw at
        // least one caret, even for an empty span at the end of input.
        let line_len = text.chars().count();
        let span_len = source
            .text_at(self.span)
            .unwrap_or_default()
            .chars()
            .take_while(|&c| c != '\n')
            .count();
        let carets = span_len.clamp(1, (line_len + 1).saturating_sub(col - 1).max(1));

        let gutter = line.to_string().len();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}[{}]: {}",
            self.severity.as_str(),
            self.code.as_str(),
            self.message
        );
        let _ = writeln!(
            out,
            "{:gutter$}--> {}:{line}:{col}",
            "",
            source.file_name(self.span).escape_debug()
        );
        let _ = writeln!(out, "{:gutter$} |", "");
        let _ = writeln!(out, "{line} | {text}");
        let _ = writeln!(
            out,
            "{:gutter$} | {:pad$}{}",
            "",
            "",
            "^".repeat(carets),
            pad = col - 1,
        );
        for note in &self.notes {
            let _ = writeln!(out, "{:gutter$} = note: {note}", "");
        }
        out
    }
}

/// A [`Diagnostic`] together with the script it is about, so it can travel
/// as an ordinary error (through `anyhow`, for example) and still render
/// with its source line.
#[derive(Debug)]
pub struct ScriptError {
    pub source: Source,
    pub diagnostic: Diagnostic,
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic.render(&self.source).trim_end())
    }
}

impl std::error::Error for ScriptError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_line_and_carets() {
        let source = Source::new("-e", "BEGIN {\n  x = \"abc\n}").unwrap();
        let diag = Diagnostic::new(
            Code::UnterminatedString,
            Span::new(14, 18),
            "string is missing its closing quote",
        )
        .with_note("strings can't span lines");
        assert_eq!(
            diag.render(&source),
            "error[unterminated-string]: string is missing its closing quote\n \
             --> -e:2:7\n  \
             |\n\
             2 |   x = \"abc\n  \
             |       ^^^^\n  \
             = note: strings can't span lines\n"
        );
    }

    #[test]
    fn points_at_the_end_of_input() {
        let source = Source::new("-e", "BEGIN {").unwrap();
        let diag = Diagnostic::new(Code::ExpectedProbe, Span::new(7, 7), "msg");
        let rendered = diag.render(&source);
        assert!(
            rendered.ends_with("1 | BEGIN {\n  |        ^\n"),
            "{rendered}"
        );
    }

    #[test]
    fn survives_a_span_past_the_end() {
        let source = Source::new("-e", "é").unwrap();
        let diag = Diagnostic::new(Code::UnexpectedCharacter, Span::new(1, 40), "msg");
        assert!(diag.render(&source).contains("1 | é\n"));
    }

    #[test]
    fn replaces_control_characters_in_the_source_line() {
        let source = Source::new("-e", "a\u{1b}[31mb $").unwrap();
        let diag = Diagnostic::new(Code::UnexpectedCharacter, Span::new(8, 9), "msg");
        let rendered = diag.render(&source);
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(rendered.contains("1 | a [31mb $\n"), "{rendered}");
        assert!(rendered.contains("  |         ^\n"), "{rendered}");
    }
}
