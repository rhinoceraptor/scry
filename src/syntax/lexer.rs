//! Splits a script into tokens.
//!
//! The parser decides what to read next: [`Lexer::next_token`] for ordinary
//! tokens, and [`Lexer::probe_spec`] where a probe can start. Probe names such
//! as `kprobe:vfs_*` don't follow the rules for expressions. Because the
//! parser always knows which of the two to expect, the lexer needs no modes.

use super::diagnostic::{Code, Diagnostic};
use super::span::{Source, Span};

/// The kinds of token, with their values if they have any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    /// `@name`, or `None` for the anonymous map `@`.
    Map(Option<String>),
    /// A scratch variable, `$name`. The name doesn't include the `$`.
    Var(String),
    Int(u64),
    Str(String),
    /// A whole probe such as `tracepoint:raw_syscalls:sys_enter`, from
    /// [`Lexer::probe_spec`]. The parser splits it at the colons.
    Probe(String),

    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    Question,
    Dot,
    DotDot,
    Arrow,

    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    Tilde,
    Amp,
    Pipe,
    Caret,
    Shl,
    Shr,
    AndAnd,
    OrOr,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,

    Assign,
    PlusAssign,
    MinusAssign,
    StarAssign,
    SlashAssign,
    PercentAssign,
    ShlAssign,
    ShrAssign,
    AmpAssign,
    PipeAssign,
    CaretAssign,
    PlusPlus,
    MinusMinus,

    Eof,
}

impl TokenKind {
    /// Describes the token for an error message, as in "expected `;`, found
    /// `}`". Only tokens made of ASCII letters, digits and symbols are quoted,
    /// so a message never repeats arbitrary text from the script.
    pub fn describe(&self) -> String {
        match self {
            TokenKind::Ident(name) => format!("`{name}`"),
            TokenKind::Map(Some(name)) => format!("`@{name}`"),
            TokenKind::Map(None) => "`@`".to_string(),
            TokenKind::Var(name) => format!("`${name}`"),
            TokenKind::Int(value) => format!("`{value}`"),
            TokenKind::Str(_) => "a string".to_string(),
            TokenKind::Probe(spec) => format!("probe `{spec}`"),
            TokenKind::Eof => "the end of the script".to_string(),
            symbol => format!("`{}`", symbol.symbol()),
        }
    }

    fn symbol(&self) -> &'static str {
        match self {
            TokenKind::LBrace => "{",
            TokenKind::RBrace => "}",
            TokenKind::LParen => "(",
            TokenKind::RParen => ")",
            TokenKind::LBracket => "[",
            TokenKind::RBracket => "]",
            TokenKind::Comma => ",",
            TokenKind::Semi => ";",
            TokenKind::Colon => ":",
            TokenKind::Question => "?",
            TokenKind::Dot => ".",
            TokenKind::DotDot => "..",
            TokenKind::Arrow => "->",
            TokenKind::Plus => "+",
            TokenKind::Minus => "-",
            TokenKind::Star => "*",
            TokenKind::Slash => "/",
            TokenKind::Percent => "%",
            TokenKind::Bang => "!",
            TokenKind::Tilde => "~",
            TokenKind::Amp => "&",
            TokenKind::Pipe => "|",
            TokenKind::Caret => "^",
            TokenKind::Shl => "<<",
            TokenKind::Shr => ">>",
            TokenKind::AndAnd => "&&",
            TokenKind::OrOr => "||",
            TokenKind::EqEq => "==",
            TokenKind::NotEq => "!=",
            TokenKind::Lt => "<",
            TokenKind::Le => "<=",
            TokenKind::Gt => ">",
            TokenKind::Ge => ">=",
            TokenKind::Assign => "=",
            TokenKind::PlusAssign => "+=",
            TokenKind::MinusAssign => "-=",
            TokenKind::StarAssign => "*=",
            TokenKind::SlashAssign => "/=",
            TokenKind::PercentAssign => "%=",
            TokenKind::ShlAssign => "<<=",
            TokenKind::ShrAssign => ">>=",
            TokenKind::AmpAssign => "&=",
            TokenKind::PipeAssign => "|=",
            TokenKind::CaretAssign => "^=",
            TokenKind::PlusPlus => "++",
            TokenKind::MinusMinus => "--",
            TokenKind::Ident(_)
            | TokenKind::Map(_)
            | TokenKind::Var(_)
            | TokenKind::Int(_)
            | TokenKind::Str(_)
            | TokenKind::Probe(_)
            | TokenKind::Eof => unreachable!("{self:?} is not a symbol"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Reads tokens from a [`Source`] one at a time, on the parser's request.
pub struct Lexer<'a> {
    text: &'a str,
    pos: usize,
    file: u16,
}

impl<'a> Lexer<'a> {
    pub fn new(source: &'a Source) -> Lexer<'a> {
        Lexer::in_file(source, 0)
    }

    /// Reads file number `file` of the source, which must exist.
    pub fn in_file(source: &'a Source, file: u16) -> Lexer<'a> {
        Lexer {
            text: source.file_text(Span::in_file(file, 0, 0)),
            pos: 0,
            file,
        }
    }

    fn span(&self, start: usize, end: usize) -> Span {
        Span::in_file(self.file, start, end)
    }

    /// Skips whitespace and comments, then reads the next ordinary token.
    /// Returns [`TokenKind::Eof`] at the end of input.
    pub fn next_token(&mut self) -> Result<Token, Diagnostic> {
        self.skip_trivia()?;
        let start = self.pos;
        let Some(c) = self.peek() else {
            return Ok(self.token(TokenKind::Eof, start));
        };

        if is_ident_start(c) {
            let name = self.eat_ident();
            return Ok(self.token(TokenKind::Ident(name), start));
        }
        if c.is_ascii_digit() {
            return self.integer();
        }
        match c {
            b'"' => return self.string(),
            b'@' => {
                self.pos += 1;
                let name = self.peek().filter(|&c| is_ident_start(c));
                let name = name.map(|_| self.eat_ident());
                return Ok(self.token(TokenKind::Map(name), start));
            }
            b'$' => {
                self.pos += 1;
                if self.peek() == Some(b'#') {
                    self.pos += 1;
                    return Ok(self.token(TokenKind::Var("#".to_string()), start));
                }
                if !self.peek().is_some_and(is_ident_continue) {
                    return Err(Diagnostic::new(
                        Code::UnexpectedCharacter,
                        self.span(start, self.pos),
                        "`$` must be followed by a variable name, as in `$count`",
                    ));
                }
                let name = self.eat_ident();
                return Ok(self.token(TokenKind::Var(name), start));
            }
            _ => {}
        }

        let (kind, len) = match (c, self.peek_at(1), self.peek_at(2)) {
            (b'<', Some(b'<'), Some(b'=')) => (TokenKind::ShlAssign, 3),
            (b'>', Some(b'>'), Some(b'=')) => (TokenKind::ShrAssign, 3),
            (b'<', Some(b'<'), _) => (TokenKind::Shl, 2),
            (b'>', Some(b'>'), _) => (TokenKind::Shr, 2),
            (b'<', Some(b'='), _) => (TokenKind::Le, 2),
            (b'>', Some(b'='), _) => (TokenKind::Ge, 2),
            (b'=', Some(b'='), _) => (TokenKind::EqEq, 2),
            (b'!', Some(b'='), _) => (TokenKind::NotEq, 2),
            (b'&', Some(b'&'), _) => (TokenKind::AndAnd, 2),
            (b'|', Some(b'|'), _) => (TokenKind::OrOr, 2),
            (b'-', Some(b'>'), _) => (TokenKind::Arrow, 2),
            (b'.', Some(b'.'), _) => (TokenKind::DotDot, 2),
            (b'+', Some(b'+'), _) => (TokenKind::PlusPlus, 2),
            (b'-', Some(b'-'), _) => (TokenKind::MinusMinus, 2),
            (b'+', Some(b'='), _) => (TokenKind::PlusAssign, 2),
            (b'-', Some(b'='), _) => (TokenKind::MinusAssign, 2),
            (b'*', Some(b'='), _) => (TokenKind::StarAssign, 2),
            (b'/', Some(b'='), _) => (TokenKind::SlashAssign, 2),
            (b'%', Some(b'='), _) => (TokenKind::PercentAssign, 2),
            (b'&', Some(b'='), _) => (TokenKind::AmpAssign, 2),
            (b'|', Some(b'='), _) => (TokenKind::PipeAssign, 2),
            (b'^', Some(b'='), _) => (TokenKind::CaretAssign, 2),
            (b'{', _, _) => (TokenKind::LBrace, 1),
            (b'}', _, _) => (TokenKind::RBrace, 1),
            (b'(', _, _) => (TokenKind::LParen, 1),
            (b')', _, _) => (TokenKind::RParen, 1),
            (b'[', _, _) => (TokenKind::LBracket, 1),
            (b']', _, _) => (TokenKind::RBracket, 1),
            (b',', _, _) => (TokenKind::Comma, 1),
            (b';', _, _) => (TokenKind::Semi, 1),
            (b':', _, _) => (TokenKind::Colon, 1),
            (b'?', _, _) => (TokenKind::Question, 1),
            (b'.', _, _) => (TokenKind::Dot, 1),
            (b'+', _, _) => (TokenKind::Plus, 1),
            (b'-', _, _) => (TokenKind::Minus, 1),
            (b'*', _, _) => (TokenKind::Star, 1),
            (b'/', _, _) => (TokenKind::Slash, 1),
            (b'%', _, _) => (TokenKind::Percent, 1),
            (b'!', _, _) => (TokenKind::Bang, 1),
            (b'~', _, _) => (TokenKind::Tilde, 1),
            (b'&', _, _) => (TokenKind::Amp, 1),
            (b'|', _, _) => (TokenKind::Pipe, 1),
            (b'^', _, _) => (TokenKind::Caret, 1),
            (b'<', _, _) => (TokenKind::Lt, 1),
            (b'>', _, _) => (TokenKind::Gt, 1),
            (b'=', _, _) => (TokenKind::Assign, 1),
            _ => return Err(self.unexpected_character()),
        };
        self.pos += len;
        Ok(self.token(kind, start))
    }

    /// Skips whitespace and comments, then reads a probe as one token. It ends at
    /// the first character that can't be part of a probe, such as a space, `,`,
    /// `/` or `{`. Returns [`TokenKind::Eof`] at the end of input.
    pub fn probe_spec(&mut self) -> Result<Token, Diagnostic> {
        self.skip_trivia()?;
        let start = self.pos;
        if self.peek().is_none() {
            return Ok(self.token(TokenKind::Eof, start));
        }
        // `->` ends a probe, as in `pair x = kprobe:a->kretprobe:a`. A
        // script argument such as `$1` can be part of one.
        loop {
            let argument =
                self.peek() == Some(b'$') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit());
            if !(argument || self.peek().is_some_and(is_probe_char))
                || self.text[self.pos..].starts_with("->")
            {
                break;
            }
            self.pos += 1;
        }
        // User probes contain the path of a file, so they can have `/` in
        // them, but only before the last part, as in
        // `uprobe:/bin/bash:readline`. A `/` after a space still starts a
        // predicate.
        let kind = &self.text[start..self.pos];
        if let Some(kind) = kind.strip_suffix(':')
            && USER_PROBES.contains(&super::ast::probe_kind(kind))
        {
            while self.peek().is_some_and(|c| is_probe_char(c) || c == b'/') {
                self.pos += 1;
            }
        }
        if self.pos == start {
            let c = self.text[start..].chars().next().unwrap_or_default();
            return Err(Diagnostic::new(
                Code::ExpectedProbe,
                self.span(start, start + c.len_utf8()),
                format!("expected a probe, found {c:?}"),
            )
            .with_note("a probe looks like `tracepoint:raw_syscalls:sys_enter`"));
        }
        let spec = self.text[start..self.pos].to_string();
        Ok(self.token(TokenKind::Probe(spec), start))
    }

    /// Goes back to `pos`, which is the start of a token that was already
    /// read. The token can then be read again, possibly as a probe.
    pub fn rewind(&mut self, pos: usize) {
        debug_assert!(pos <= self.pos);
        self.pos = pos;
    }

    /// Whether the next character after whitespace and comments is `c`. This
    /// doesn't read a token, so it can be used where a probe may follow.
    pub fn next_is(&mut self, c: u8) -> Result<bool, Diagnostic> {
        self.skip_trivia()?;
        Ok(self.peek() == Some(c))
    }

    /// Skips whitespace and comments. At the very start of the script, this
    /// also skips a `#!` line, so that a script can be run as an executable
    /// file.
    fn skip_trivia(&mut self) -> Result<(), Diagnostic> {
        if self.pos == 0 && self.text.starts_with("#!") {
            self.skip_line();
        }
        loop {
            match (self.peek(), self.peek_at(1)) {
                (Some(c), _) if c.is_ascii_whitespace() => self.pos += 1,
                (Some(b'/'), Some(b'/')) => self.skip_line(),
                (Some(b'/'), Some(b'*')) => {
                    let start = self.pos;
                    match self.text[start + 2..].find("*/") {
                        Some(end) => self.pos = start + 2 + end + 2,
                        None => {
                            return Err(Diagnostic::new(
                                Code::UnterminatedComment,
                                self.span(start, start + 2),
                                "comment is missing its closing `*/`",
                            ));
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn skip_line(&mut self) {
        match self.text[self.pos..].find('\n') {
            Some(end) => self.pos += end + 1,
            None => self.pos = self.text.len(),
        }
    }

    /// Reads a decimal or `0x` hex integer. `_` may separate digits, as in
    /// `1_000_000`. A decimal integer may end in a unit of time (`ns`, `us`,
    /// `ms`, `s`, `m`, `h` or `d`), in which case the value is in nanoseconds.
    fn integer(&mut self) -> Result<Token, Diagnostic> {
        let start = self.pos;
        let radix = if self.text[start..].starts_with("0x") || self.text[start..].starts_with("0X")
        {
            self.pos += 2;
            16
        } else {
            10
        };
        let digits_start = self.pos;
        while self
            .peek()
            .is_some_and(|c| c == b'_' || (c as char).is_digit(radix))
        {
            self.pos += 1;
        }
        let digits: String = self.text[digits_start..self.pos]
            .chars()
            .filter(|&c| c != '_')
            .collect();

        // A letter directly after the digits is a unit of time or an error,
        // never a separate token.
        let suffix_start = self.pos;
        while self.peek().is_some_and(is_ident_continue) {
            self.pos += 1;
        }
        let suffix = &self.text[suffix_start..self.pos];
        let unit = match suffix {
            "" => Some(1),
            _ if radix == 16 => None,
            "ns" => Some(1),
            "us" => Some(1_000),
            "ms" => Some(1_000_000),
            "s" => Some(1_000_000_000),
            "m" => Some(60 * 1_000_000_000),
            "h" => Some(3_600 * 1_000_000_000),
            "d" => Some(86_400 * 1_000_000_000),
            _ => None,
        };
        let Some(unit) = unit.filter(|_| !digits.is_empty()) else {
            let span = self.span(start, self.pos);
            let error = Diagnostic::new(
                Code::InvalidInteger,
                span,
                format!("invalid integer {:?}", &self.text[span.range()]),
            );
            return Err(if radix == 10 && !digits.is_empty() {
                error.with_note("a unit of time after a number is one of ns, us, ms, s, m, h and d")
            } else {
                error
            });
        };

        match u64::from_str_radix(&digits, radix)
            .ok()
            .and_then(|n| n.checked_mul(unit))
        {
            Some(value) => Ok(self.token(TokenKind::Int(value), start)),
            None => Err(Diagnostic::new(
                Code::IntegerTooLarge,
                self.span(start, self.pos),
                "integer doesn't fit in 64 bits",
            )),
        }
    }

    /// Reads a double-quoted string and converts its escapes. Strings can't
    /// span lines, so a missing quote is reported on the line where it is
    /// missing.
    fn string(&mut self) -> Result<Token, Diagnostic> {
        let start = self.pos;
        self.pos += 1;
        let mut value = String::new();
        loop {
            let Some(c) = self.text[self.pos..].chars().next() else {
                return Err(self.unterminated_string(start));
            };
            match c {
                '"' => {
                    self.pos += 1;
                    return Ok(self.token(TokenKind::Str(value), start));
                }
                '\n' => return Err(self.unterminated_string(start)),
                '\\' => {
                    let escape_start = self.pos;
                    self.pos += 1;
                    let Some(escaped) = self.text[self.pos..].chars().next() else {
                        return Err(self.unterminated_string(start));
                    };
                    self.pos += escaped.len_utf8();
                    value.push(match escaped {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '\\' => '\\',
                        '"' => '"',
                        // `\x41` has one or two hex digits. `\101` and `\0`
                        // have one to three octal digits.
                        'x' => self.numeric_escape(escape_start, 16, 2)?,
                        '0'..='7' => {
                            self.pos -= 1;
                            self.numeric_escape(escape_start, 8, 3)?
                        }
                        _ => {
                            return Err(Diagnostic::new(
                                Code::InvalidEscape,
                                self.span(escape_start, self.pos),
                                format!("unknown escape sequence {:?}", format!("\\{escaped}")),
                            )
                            .with_note(ESCAPES));
                        }
                    });
                }
                _ => {
                    self.pos += c.len_utf8();
                    value.push(c);
                }
            }
        }
    }

    // Reads the digits of a `\x` or octal escape, at most `most` of them in
    // base `radix`, and returns the character.
    fn numeric_escape(
        &mut self,
        escape_start: usize,
        radix: u32,
        most: usize,
    ) -> Result<char, Diagnostic> {
        let digits_start = self.pos;
        while self.pos - digits_start < most
            && self.peek().is_some_and(|c| (c as char).is_digit(radix))
        {
            self.pos += 1;
        }
        let span = self.span(escape_start, self.pos);
        let value = u32::from_str_radix(&self.text[digits_start..self.pos], radix);
        match value {
            // Strings contain text, and a byte past ASCII isn't a character by
            // itself.
            Ok(value) if value < 0x80 => Ok(char::from(value as u8)),
            Ok(_) => Err(Diagnostic::new(
                Code::InvalidEscape,
                span,
                format!(
                    "{:?} is past ASCII, which strings can't hold yet",
                    &self.text[span.range()]
                ),
            )),
            Err(_) => Err(Diagnostic::new(
                Code::InvalidEscape,
                span,
                "`\\x` must be followed by one or two hex digits, as in `\\x41`",
            )
            .with_note(ESCAPES)),
        }
    }

    fn unterminated_string(&self, start: usize) -> Diagnostic {
        let end = self.text[start..]
            .find('\n')
            .map_or(self.text.len(), |n| start + n);
        Diagnostic::new(
            Code::UnterminatedString,
            self.span(start, end),
            "string is missing its closing quote",
        )
    }

    fn unexpected_character(&self) -> Diagnostic {
        let c = self.text[self.pos..].chars().next().unwrap_or_default();
        Diagnostic::new(
            Code::UnexpectedCharacter,
            self.span(self.pos, self.pos + c.len_utf8()),
            format!("unexpected character {c:?}"),
        )
    }

    fn eat_ident(&mut self) -> String {
        let start = self.pos;
        while self.peek().is_some_and(is_ident_continue) {
            self.pos += 1;
        }
        self.text[start..self.pos].to_string()
    }

    fn token(&self, kind: TokenKind, start: usize) -> Token {
        Token {
            kind,
            span: self.span(start, self.pos),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.peek_at(0)
    }

    fn peek_at(&self, n: usize) -> Option<u8> {
        self.text.as_bytes().get(self.pos + n).copied()
    }
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident_continue(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

// The kinds of probe whose second part is the path of a file.
const USER_PROBES: [&str; 3] = ["uprobe", "uretprobe", "usdt"];

const ESCAPES: &str = r#"the escapes are \n, \t, \r, \\, \", \xHH with up to two hex digits, and \OOO with up to three octal digits"#;

/// Whether a character is allowed in a probe. These are the characters of
/// identifiers, `:` between parts, `*` and `?` for wildcards, `.` for names
/// like `foo.isra.0`, and `+` and `-` for offsets like `+0x10`.
pub(crate) fn is_probe_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b'.' | b'*' | b'?' | b'+' | b'-')
}

#[cfg(test)]
mod tests {
    use super::TokenKind::*;
    use super::*;

    fn lex(text: &str) -> Result<Vec<TokenKind>, Diagnostic> {
        let source = Source::new("-e", text).unwrap();
        let mut lexer = Lexer::new(&source);
        let mut kinds = Vec::new();
        loop {
            let token = lexer.next_token()?;
            if token.kind == Eof {
                return Ok(kinds);
            }
            kinds.push(token.kind);
        }
    }

    fn lex_err(text: &str) -> Diagnostic {
        lex(text).expect_err("lexing should have failed")
    }

    fn ident(name: &str) -> TokenKind {
        Ident(name.to_string())
    }

    #[test]
    fn lexes_the_milestone_one_body() {
        assert_eq!(
            lex("{ @[comm] = count(); }").unwrap(),
            [
                LBrace,
                Map(None),
                LBracket,
                ident("comm"),
                RBracket,
                Assign,
                ident("count"),
                LParen,
                RParen,
                Semi,
                RBrace,
            ]
        );
    }

    #[test]
    fn lexes_maps_and_variables() {
        assert_eq!(
            lex("@ @bytes $x $1").unwrap(),
            [
                Map(None),
                Map(Some("bytes".to_string())),
                Var("x".to_string()),
                Var("1".to_string()),
            ]
        );
        assert_eq!(lex_err("$ x").code, Code::UnexpectedCharacter);
    }

    #[test]
    fn operators_take_the_longest_match() {
        assert_eq!(
            lex("a<<=b->c != !d ++ + &= |= ^= >>= &").unwrap(),
            [
                ident("a"),
                ShlAssign,
                ident("b"),
                Arrow,
                ident("c"),
                NotEq,
                Bang,
                ident("d"),
                PlusPlus,
                Plus,
                AmpAssign,
                PipeAssign,
                CaretAssign,
                ShrAssign,
                Amp,
            ]
        );
    }

    #[test]
    fn lexes_integers() {
        assert_eq!(
            lex("0 42 1_000 0x1F 0XfF 18446744073709551615").unwrap(),
            [Int(0), Int(42), Int(1000), Int(31), Int(255), Int(u64::MAX)]
        );
        assert_eq!(lex_err("18446744073709551616").code, Code::IntegerTooLarge);
        let err = lex_err("x = 10mins");
        assert_eq!(err.code, Code::InvalidInteger);
        assert_eq!(err.span, Span::new(4, 10));
        assert_eq!(lex_err("0x10s").code, Code::InvalidInteger);
        assert_eq!(lex_err("0x").code, Code::InvalidInteger);
        assert_eq!(lex_err("0xfg").code, Code::InvalidInteger);
    }

    #[test]
    fn lexes_units_of_time_as_nanoseconds() {
        assert_eq!(
            lex("5ns 5us 5ms 1_000ms 5s 2m 1h 1d 0x1d").unwrap(),
            [
                Int(5),
                Int(5_000),
                Int(5_000_000),
                Int(1_000_000_000),
                Int(5_000_000_000),
                Int(120_000_000_000),
                Int(3_600_000_000_000),
                Int(86_400_000_000_000),
                Int(0x1d),
            ]
        );
        assert_eq!(lex_err("1000000d").code, Code::IntegerTooLarge);
    }

    #[test]
    fn lexes_strings_and_escapes() {
        assert_eq!(
            lex(r#""a\tb\n\"q\" \\ é""#).unwrap(),
            [Str("a\tb\n\"q\" \\ é".to_string())]
        );
        assert_eq!(lex(r#""""#).unwrap(), [Str(String::new())]);
        assert_eq!(
            lex(r#""\x41\x7f\x9z\0\0101\101\7\1234""#).unwrap(),
            [Str("A\x7f\x09z\0\x081A\x07S4".to_string())]
        );
    }

    #[test]
    fn reports_bad_strings() {
        let err = lex_err("x = \"abc\ny\"");
        assert_eq!(err.code, Code::UnterminatedString);
        assert_eq!(err.span, Span::new(4, 8));
        assert_eq!(lex_err("\"abc").code, Code::UnterminatedString);
        assert_eq!(lex_err("\"abc\\").code, Code::UnterminatedString);

        let err = lex_err(r#""a\qb""#);
        assert_eq!(err.code, Code::InvalidEscape);
        assert_eq!(err.span, Span::new(2, 4));
        let err = lex_err(r#""a\xg""#);
        assert_eq!(err.code, Code::InvalidEscape);
        assert_eq!(err.span, Span::new(2, 4));
        // This is past ASCII, so a string can't hold it as one byte.
        assert_eq!(lex_err(r#""\x80""#).code, Code::InvalidEscape);
        assert_eq!(lex_err(r#""\377""#).code, Code::InvalidEscape);
    }

    #[test]
    fn skips_comments_and_a_shebang() {
        assert_eq!(
            lex("#!/usr/bin/env scry\na // one\n/* two\n */ b").unwrap(),
            [ident("a"), ident("b")]
        );
        let err = lex_err("a /* never closed");
        assert_eq!(err.code, Code::UnterminatedComment);
        assert_eq!(err.span, Span::new(2, 4));
    }

    #[test]
    fn rejects_unknown_characters_without_echoing_them_raw() {
        let err = lex_err("a \u{1b} b");
        assert_eq!(err.code, Code::UnexpectedCharacter);
        assert_eq!(err.span, Span::new(2, 3));
        assert!(!err.message.contains('\u{1b}'), "{:?}", err.message);

        let err = lex_err("é");
        assert_eq!(err.span, Span::new(0, 2));
    }

    #[test]
    fn spans_cover_each_token() {
        let source = Source::new("-e", "  @x = 0x10;").unwrap();
        let mut lexer = Lexer::new(&source);
        let spans: Vec<_> = std::iter::from_fn(|| {
            let token = lexer.next_token().unwrap();
            (token.kind != Eof).then_some(token.span)
        })
        .collect();
        assert_eq!(
            spans,
            [
                Span::new(2, 4),
                Span::new(5, 6),
                Span::new(7, 11),
                Span::new(11, 12),
            ]
        );
    }

    fn probes(text: &str) -> Vec<String> {
        let source = Source::new("-e", text).unwrap();
        let mut lexer = Lexer::new(&source);
        let mut specs = Vec::new();
        loop {
            match lexer.probe_spec().unwrap().kind {
                Probe(spec) => specs.push(spec),
                Eof => return specs,
                other => panic!("probe_spec returned {other:?}"),
            }
            // Step over the characters that separate probes, as the parser
            // does.
            let next = lexer.next_token().unwrap();
            if next.kind != Comma {
                return specs;
            }
        }
    }

    #[test]
    fn reads_probe_specs() {
        assert_eq!(
            probes("tracepoint:raw_syscalls:sys_enter /pid != 0/"),
            ["tracepoint:raw_syscalls:sys_enter"]
        );
        assert_eq!(
            probes("kprobe:vfs_*,kprobe:foo.isra.0+0x10 {"),
            ["kprobe:vfs_*", "kprobe:foo.isra.0+0x10"]
        );
        assert_eq!(
            probes("uprobe:/bin/bash:readline, uretprobe:libc:malloc /pid/"),
            ["uprobe:/bin/bash:readline", "uretprobe:libc:malloc"]
        );
        assert_eq!(probes("kprobe:foo/pid/"), ["kprobe:foo"]);
        assert_eq!(probes("BEGIN{"), ["BEGIN"]);
        assert_eq!(
            probes("uprobe:$1:malloc, u:$10:$2 $x"),
            ["uprobe:$1:malloc", "u:$10:$2"]
        );
        assert_eq!(probes("kprobe:a$x"), ["kprobe:a"]);
        assert_eq!(probes("  // nothing\n"), Vec::<String>::new());
    }

    #[test]
    fn reports_a_missing_probe() {
        let source = Source::new("-e", "  { x }").unwrap();
        let err = Lexer::new(&source).probe_spec().unwrap_err();
        assert_eq!(err.code, Code::ExpectedProbe);
        assert_eq!(err.span, Span::new(2, 3));
    }
}
