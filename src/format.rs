//! Parses `printf` format strings, and formats values with them.
//!
//! The type checker parses a script's formats to check the arguments, and
//! `output` parses them again to format the values sent by the kernel. Both
//! use [`parse`], so they always agree about what a format means.
//!
//! The syntax is a subset of C's: `%[flags][width][.precision][length]conv`.
//! The flags are `-`, `0`, `+`, space and `#`. The conversions are `d`, `i`,
//! `u`, `x`, `X`, `o`, `p`, `s`, `c` and `%%`, with the addition of `r`, `rx`
//! and `rh` for bytes. Every integer is 64 bits, so the length modifiers `l`,
//! `ll`, `z`, `h` and `hh` are accepted and ignored.
//!
//! [`format_bytes`] formats the byte counts in scry's own messages.

use crate::output::escape;
use crate::protocol::Value;

/// The largest field width and precision allowed. This limits how much text
/// one conversion can produce.
pub const MAX_WIDTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Format {
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Text copied as is, with `%%` already turned into `%`.
    Text(String),
    Conversion(Conversion),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Conversion {
    /// `-`: pad on the right instead of the left.
    pub left: bool,
    /// `0`: pad numbers with zeros.
    pub zero: bool,
    /// `+`: show a `+` on non-negative signed numbers.
    pub plus: bool,
    /// ` `: show a space on non-negative signed numbers.
    pub space: bool,
    /// `#`: prefix hex with `0x` and octal with `0`.
    pub alternate: bool,
    /// `@`: in `printa()`, the conversion that shows each entry's value.
    pub value: bool,
    pub width: usize,
    /// The most bytes of a string to print.
    pub precision: Option<usize>,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// `%d` and `%i`
    #[default]
    Signed,
    /// `%u`
    Unsigned,
    /// `%x`, or `%X` when `upper`
    Hex { upper: bool },
    /// `%o`
    Octal,
    /// `%p`, an address: `0x` and lowercase hex
    Pointer,
    /// `%s`
    Str,
    /// `%r`, `%rx` or `%rh`: bytes, in the given style
    Raw(Raw),
    /// `%c`, an integer printed as one byte
    Char,
}

/// How a `%r` conversion shows bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Raw {
    /// `%r`: printable ASCII as it is, anything else as `\xNN`
    Escaped,
    /// `%rx`: every byte as `\xNN`
    Hex,
    /// `%rh`: every byte as two hex digits, with spaces between
    Spaced,
}

impl Raw {
    fn text(self, bytes: &[u8]) -> String {
        match self {
            Raw::Escaped => escape_raw(bytes),
            Raw::Hex => bytes.iter().map(|b| format!("\\x{b:02x}")).collect(),
            Raw::Spaced => {
                let hex: Vec<_> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                hex.join(" ")
            }
        }
    }
}

/// Formats bytes for `%r`: printable ASCII is unchanged except that a
/// backslash becomes `\\`, and anything else becomes `\xNN`.
pub fn escape_raw(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out
}

impl Kind {
    /// Whether the argument must be a string rather than an integer.
    pub fn takes_string(self) -> bool {
        self == Kind::Str
    }
}

impl Format {
    /// The conversions, in order: one per argument.
    pub fn conversions(&self) -> impl Iterator<Item = &Conversion> {
        self.segments.iter().filter_map(|segment| match segment {
            Segment::Conversion(c) => Some(c),
            Segment::Text(_) => None,
        })
    }

    /// Formats `args` with this format. Strings are escaped, so traced values
    /// can't put control characters in the output.
    ///
    /// An argument that is missing or of the wrong kind prints as `?`. The
    /// type checker rules out both, so this only happens if a remote agent
    /// sends something unexpected.
    pub fn render(&self, args: &[Value]) -> String {
        let mut out = String::new();
        let mut args = args.iter();
        for segment in &self.segments {
            match segment {
                Segment::Text(text) => out.push_str(text),
                Segment::Conversion(conversion) => match args.next() {
                    Some(value) => conversion.render(value, &mut out),
                    None => out.push('?'),
                },
            }
        }
        out
    }
}

/// Formats a tuple, such as `(1, bash)`. Integers are in decimal and strings
/// are escaped, like with `%d` and `%s`.
pub fn tuple_text(items: &[Value]) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|item| match item {
            Value::Int(n) => n.to_string(),
            Value::Uint(n) => n.to_string(),
            Value::Str(bytes) => escape(bytes),
            Value::Bytes(bytes) => escape_raw(bytes),
            Value::Tuple(items) => tuple_text(items),
            Value::Stack { .. } => "?".to_string(),
        })
        .collect();
    format!("({})", items.join(", "))
}

impl Conversion {
    fn render(&self, value: &Value, out: &mut String) {
        if let (Value::Str(bytes) | Value::Bytes(bytes), Kind::Raw(raw)) = (value, self.kind) {
            let shown = match self.precision {
                Some(max) => &bytes[..bytes.len().min(max)],
                None => bytes,
            };
            return self.pad("", &raw.text(shown), false, out);
        }
        // Like C, reinterpret the bits if the signedness differs.
        let bits = match value {
            Value::Int(n) => *n as u64,
            Value::Uint(n) => *n,
            Value::Str(bytes) if self.kind == Kind::Str => {
                let shown = match self.precision {
                    Some(max) => &bytes[..bytes.len().min(max)],
                    None => bytes,
                };
                return self.pad("", &escape(shown), false, out);
            }
            Value::Tuple(items) if self.kind == Kind::Str => {
                return self.pad("", &tuple_text(items), false, out);
            }
            // These don't match the conversion. A stack never gets here,
            // because the checker only allows stacks in map keys.
            Value::Str(_) | Value::Stack { .. } | Value::Bytes(_) | Value::Tuple(_) => {
                return out.push('?');
            }
        };
        let (sign, digits) = match self.kind {
            Kind::Signed => {
                let n = bits as i64;
                let sign = if n < 0 {
                    "-"
                } else if self.plus {
                    "+"
                } else if self.space {
                    " "
                } else {
                    ""
                };
                (sign, n.unsigned_abs().to_string())
            }
            Kind::Unsigned => ("", bits.to_string()),
            Kind::Hex { upper } => {
                let prefix = if self.alternate && bits != 0 {
                    if upper { "0X" } else { "0x" }
                } else {
                    ""
                };
                let digits = if upper {
                    format!("{bits:X}")
                } else {
                    format!("{bits:x}")
                };
                (prefix, digits)
            }
            Kind::Pointer => ("0x", format!("{bits:x}")),
            Kind::Octal => {
                let prefix = if self.alternate && bits != 0 { "0" } else { "" };
                (prefix, format!("{bits:o}"))
            }
            Kind::Char => return self.pad("", &escape(&[bits as u8]), false, out),
            Kind::Str | Kind::Raw(_) => return out.push('?'),
        };
        self.pad(sign, &digits, self.zero, out);
    }

    // Writes `prefix` and `body`, padded to the width. Zeros for padding go
    // between the two, so that a sign stays in front.
    fn pad(&self, prefix: &str, body: &str, zero: bool, out: &mut String) {
        let len = prefix.chars().count() + body.chars().count();
        let fill = self.width.saturating_sub(len);
        if self.left {
            out.push_str(prefix);
            out.push_str(body);
            out.extend(std::iter::repeat_n(' ', fill));
        } else if zero {
            out.push_str(prefix);
            out.extend(std::iter::repeat_n('0', fill));
            out.push_str(body);
        } else {
            out.extend(std::iter::repeat_n(' ', fill));
            out.push_str(prefix);
            out.push_str(body);
        }
    }
}

/// A problem with a format string. `offset` is the byte offset of the `%` of
/// the bad conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    pub offset: usize,
    pub message: String,
}

pub fn parse(text: &str) -> Result<Format, FormatError> {
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut chars = text.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        if c != '%' {
            literal.push(c);
            continue;
        }
        let error = |message: String| FormatError {
            offset: start,
            message,
        };
        let mut conversion = Conversion::default();
        // Flags.
        while let Some(&(_, c)) = chars.peek() {
            match c {
                '-' => conversion.left = true,
                '0' => conversion.zero = true,
                '+' => conversion.plus = true,
                ' ' => conversion.space = true,
                '#' => conversion.alternate = true,
                '@' => conversion.value = true,
                _ => break,
            }
            chars.next();
        }
        let number = |chars: &mut std::iter::Peekable<std::str::CharIndices>| {
            let mut value: Option<usize> = None;
            while let Some(&(_, c @ '0'..='9')) = chars.peek() {
                let digit = c as usize - '0' as usize;
                value = Some(value.unwrap_or(0).saturating_mul(10).saturating_add(digit));
                chars.next();
            }
            value
        };
        conversion.width = number(&mut chars).unwrap_or(0);
        if chars.peek().map(|&(_, c)| c) == Some('.') {
            chars.next();
            conversion.precision = Some(number(&mut chars).unwrap_or(0));
        }
        if conversion.width > MAX_WIDTH || conversion.precision.unwrap_or(0) > MAX_WIDTH {
            return Err(error(format!(
                "widths and precisions can be at most {MAX_WIDTH}"
            )));
        }
        if chars.peek().map(|&(_, c)| c) == Some('*') {
            return Err(error(
                "`*` widths aren't supported: write the width in the format".to_string(),
            ));
        }
        // Length modifiers mean nothing when every integer is 64 bits.
        while let Some(&(_, 'l' | 'h' | 'z')) = chars.peek() {
            chars.next();
        }
        let Some((_, c)) = chars.next() else {
            return Err(error(
                "the format ends in the middle of a conversion".to_string(),
            ));
        };
        conversion.kind = match c {
            '%' if conversion == Conversion::default() => {
                literal.push('%');
                continue;
            }
            'd' | 'i' => Kind::Signed,
            'u' => Kind::Unsigned,
            'x' => Kind::Hex { upper: false },
            'X' => Kind::Hex { upper: true },
            'o' => Kind::Octal,
            'p' => Kind::Pointer,
            's' => Kind::Str,
            // `%rx` and `%rh` include the letter after `r`, so `%r` can't be
            // followed by a literal `x` or `h`.
            'r' => match chars.peek().map(|&(_, c)| c) {
                Some('x') => {
                    chars.next();
                    Kind::Raw(Raw::Hex)
                }
                Some('h') => {
                    chars.next();
                    Kind::Raw(Raw::Spaced)
                }
                _ => Kind::Raw(Raw::Escaped),
            },
            'c' => Kind::Char,
            other => {
                return Err(error(format!(
                    "unknown conversion `%{}`: use %d, %u, %x, %o, %p, %s, %c, %r or %%",
                    other.escape_debug()
                )));
            }
        };
        if !literal.is_empty() {
            segments.push(Segment::Text(std::mem::take(&mut literal)));
        }
        segments.push(Segment::Conversion(conversion));
    }
    if !literal.is_empty() {
        segments.push(Segment::Text(literal));
    }
    Ok(Format { segments })
}

/// Formats a byte count for people, such as `64 MiB` or `1.5 KiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    // Round to one decimal first, so that 447.99 shows as 448 rather than
    // 448.0.
    let rounded = format!("{value:.1}");
    format!("{} {}", rounded.trim_end_matches(".0"), UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(format: &str, args: &[Value]) -> String {
        parse(format).unwrap().render(args)
    }

    #[test]
    fn splits_text_and_conversions() {
        let format = parse("pid %d: %s%%\n").unwrap();
        assert_eq!(format.segments.len(), 5);
        assert_eq!(format.segments[0], Segment::Text("pid ".to_string()));
        assert_eq!(format.segments[4], Segment::Text("%\n".to_string()));
        let kinds: Vec<Kind> = format.conversions().map(|c| c.kind).collect();
        assert_eq!(kinds, [Kind::Signed, Kind::Str]);
    }

    #[test]
    fn formats_integers_like_c() {
        let int = |n| [Value::Int(n)];
        assert_eq!(render("%d", &int(-42)), "-42");
        assert_eq!(
            render(
                "%5d|%-5d|%05d",
                &[Value::Int(-42), Value::Int(7), Value::Int(-42)]
            ),
            "  -42|7    |-0042"
        );
        assert_eq!(render("%+d % d", &[Value::Int(3), Value::Int(3)]), "+3  3");
        assert_eq!(render("%u", &int(-1)), "18446744073709551615");
        assert_eq!(render("%d", &[Value::Uint(u64::MAX)]), "-1");
        assert_eq!(
            render("%p|%20p", &[Value::Uint(0xffff_8880_1234), Value::Uint(0)]),
            "0xffff88801234|                 0x0"
        );
        assert_eq!(
            render(
                "%x %X %#x %#o %o",
                &[
                    Value::Int(255),
                    Value::Int(255),
                    Value::Int(255),
                    Value::Int(8),
                    Value::Int(0)
                ]
            ),
            "ff FF 0xff 010 0"
        );
        assert_eq!(
            render(
                "%lu %lld %zu %hhd",
                &[Value::Uint(1), Value::Int(2), Value::Uint(3), Value::Int(4)]
            ),
            "1 2 3 4"
        );
        assert_eq!(render("%d", &int(i64::MIN)), "-9223372036854775808");
    }

    #[test]
    fn formats_strings_and_chars_safely() {
        let bash = Value::Str(b"bash".to_vec());
        assert_eq!(
            render(
                "[%s] [%6s] [%-6s] [%.2s]",
                &[bash.clone(), bash.clone(), bash.clone(), bash]
            ),
            "[bash] [  bash] [bash  ] [ba]"
        );
        assert_eq!(render("%s", &[Value::Str(b"\x1b[2J".to_vec())]), "\\x1b[2J");
        assert_eq!(render("%c%c", &[Value::Int(65), Value::Int(7)]), "A\\x07");
    }

    #[test]
    fn formats_bytes_escaped_or_in_hex() {
        let bytes = Value::Bytes(b"a\x00\xff\\".to_vec());
        assert_eq!(
            render(
                "[%r] [%rx] [%rh] [%.2rh] [%r x]",
                &[
                    bytes.clone(),
                    bytes.clone(),
                    bytes.clone(),
                    bytes.clone(),
                    bytes
                ]
            ),
            "[a\\x00\\xff\\\\] [\\x61\\x00\\xff\\x5c] [61 00 ff 5c] [61 00] [a\\x00\\xff\\\\ x]"
        );
    }

    #[test]
    fn formats_tuples_with_s() {
        let tuple = Value::Tuple(vec![
            Value::Int(-1),
            Value::Uint(2),
            Value::Str(b"a\x1b[2J".to_vec()),
        ]);
        assert_eq!(
            render("[%s] [%14s] [%d]", &[tuple.clone(), tuple.clone(), tuple]),
            "[(-1, 2, a\\x1b[2J)] [(-1, 2, a\\x1b[2J)] [?]"
        );
    }

    #[test]
    fn marks_mismatched_or_missing_arguments() {
        assert_eq!(
            render("%s %d %d", &[Value::Int(1), Value::Str(b"x".to_vec())]),
            "? ? ?"
        );
    }

    #[test]
    fn rejects_bad_formats() {
        for (format, offset, message) in [
            ("abc %q", 4, "unknown conversion `%q`"),
            ("%", 0, "ends in the middle"),
            ("x %5", 2, "ends in the middle"),
            ("%*d", 0, "`*` widths"),
            ("%300d", 0, "at most 256"),
            ("%.999s", 0, "at most 256"),
            ("%-%", 0, "unknown conversion `%%`"),
        ] {
            let err = parse(format).unwrap_err();
            assert_eq!(err.offset, offset, "{format}");
            assert!(err.message.contains(message), "{format}: {}", err.message);
        }
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::*;
    use crate::protocol::strategies::value;

    // Formats made of pieces that `parse` knows, stray `%`s and other text, so
    // that most of them parse and some don't.
    fn format_text() -> impl Strategy<Value = String> {
        let piece = prop_oneof![
            "[a-z %\\\\\n]{0,4}",
            "%[-0+ #@]{0,3}[0-9]{0,3}(\\.[0-9]{0,3})?[lhz]{0,2}([diuxXopsrc%*q]|r[xh])",
            any::<char>().prop_map(String::from),
        ];
        prop::collection::vec(piece, 0..8).prop_map(|pieces| pieces.concat())
    }

    proptest! {
        // A format with arguments that don't match it still renders, and the
        // only control characters in the output are those of the format
        // itself.
        #[test]
        fn renders_any_arguments(
            text in format_text(),
            args in prop::collection::vec(value(), 0..6),
        ) {
            let Ok(format) = parse(&text) else { return Ok(()) };
            let shown = format.render(&args);
            let literal_controls = text.chars().filter(|c| c.is_control()).count();
            let shown_controls = shown.chars().filter(|c| c.is_control()).count();
            prop_assert!(shown_controls <= literal_controls, "{text:?} gave {shown:?}");
        }

        #[test]
        fn errors_point_at_a_percent(text in format_text()) {
            if let Err(err) = parse(&text) {
                prop_assert_eq!(text[err.offset..].chars().next(), Some('%'));
            }
        }

        // Any text with its `%`s doubled is a format that prints that text.
        #[test]
        fn doubled_percents_print_as_text(text in any::<String>()) {
            let format = parse(&text.replace('%', "%%")).unwrap();
            prop_assert_eq!(format.conversions().count(), 0);
            prop_assert_eq!(format.render(&[]), text);
        }

        // Integer conversions agree with Rust's formatting, which works like
        // C's here: the sign goes before any zero padding, and `0x` is only
        // added with `#`, and only to nonzero values.
        #[test]
        fn integers_print_like_c(n in any::<i64>(), width in 0usize..24) {
            let render = |format: &str, value: Value| parse(format).unwrap().render(&[value]);
            prop_assert_eq!(render(&format!("%{width}d"), Value::Int(n)), format!("{n:>width$}"));
            prop_assert_eq!(render(&format!("%-{width}d"), Value::Int(n)), format!("{n:<width$}"));
            prop_assert_eq!(render(&format!("%0{width}d"), Value::Int(n)), format!("{n:0width$}"));
            prop_assert_eq!(render(&format!("%+{width}d"), Value::Int(n)), format!("{n:>+width$}"));
            let bits = n as u64;
            prop_assert_eq!(render(&format!("%{width}u"), Value::Int(n)), format!("{bits:>width$}"));
            prop_assert_eq!(render(&format!("%0{width}x"), Value::Int(n)), format!("{bits:0width$x}"));
            prop_assert_eq!(render(&format!("%{width}X"), Value::Int(n)), format!("{bits:>width$X}"));
            prop_assert_eq!(render(&format!("%{width}o"), Value::Int(n)), format!("{bits:>width$o}"));
            let hex = if bits == 0 { "0".to_string() } else { format!("{bits:#x}") };
            prop_assert_eq!(render("%#x", Value::Int(n)), hex);
            prop_assert_eq!(render("%p", Value::Int(n)), format!("{bits:#x}"));
        }

        // `%s` with a precision shows at most that many bytes of the string,
        // counted before escaping.
        #[test]
        fn precision_cuts_strings(bytes in prop::collection::vec(any::<u8>(), 0..32), precision in 0usize..40) {
            let shown = parse(&format!("%.{precision}s")).unwrap().render(&[Value::Str(bytes.clone())]);
            prop_assert_eq!(shown, escape(&bytes[..bytes.len().min(precision)]));
        }

        #[test]
        fn raw_is_printable_ascii(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
            let shown = escape_raw(&bytes);
            prop_assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{shown:?}");
            // Each byte becomes itself, `\\` or `\xNN`, so the length shows
            // how many were escaped.
            let escaped = bytes.iter().filter(|&&b| !(0x20..=0x7e).contains(&b)).count();
            let backslashes = bytes.iter().filter(|&&b| b == b'\\').count();
            prop_assert_eq!(shown.len(), bytes.len() + 3 * escaped + backslashes);
        }
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(512), "512 bytes");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(64 << 20), "64 MiB");
        assert_eq!(format_bytes(458_740), "448 KiB");
    }
}
