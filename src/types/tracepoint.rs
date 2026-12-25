//! Tracepoint arguments, read from the `format` file tracefs has for each
//! tracepoint, such as:
//!
//! ```text
//! field:char prev_comm[16];   offset:8;   size:16;    signed:0;
//! field:pid_t prev_pid;       offset:24;  size:4;     signed:1;
//! ```
//!
//! Each line gives a field's C type and name, and where it sits in the record
//! a tracepoint program gets as its context.

/// One field of a tracepoint's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// The C type, as the format file writes it.
    pub c_type: String,
    pub offset: u32,
    pub kind: FieldKind,
    /// The type in the kernel's BTF, for a kernel function's arguments, so
    /// members of what it points to can be read.
    pub btf_type: Option<u32>,
    /// Where the value is.
    pub source: FieldSource,
}

/// Where a [`Field`]'s value is, relative to its `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSource {
    /// Loaded from the context at `offset`.
    Context,
    /// Read from memory at `offset` past the context, rather than loaded
    /// from it: a trampoline's arguments.
    Slot,
    /// In user memory at `base + index * scale + disp`, where `base` and
    /// `index` are offsets of registers in the context, either of which
    /// may be missing: a USDT argument.
    UserMemory {
        base: Option<u32>,
        index: Option<(u32, u8)>,
        disp: i32,
    },
    /// A constant: a USDT argument the compiler knew.
    Constant(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    /// An integer of 1, 2, 4 or 8 bytes.
    Int { size: u32, signed: bool },
    /// A pointer. Its value is an address, typed as an unsigned integer.
    Pointer,
    /// A fixed-size `char` array, read as a string.
    CharArray { len: u32 },
    /// A fixed-size array of `len` integers of `elem` bytes: indexed, or
    /// copied whole by `buf()`.
    Array { len: u32, elem: u32, signed: bool },
    /// A `__data_loc char[]`: a string stored later in the record.
    DataLoc,
    /// A field we can't read yet. The text says why.
    Unsupported(&'static str),
}

/// Parses the fields of a tracepoint's format file, leaving out the
/// `common_` fields every tracepoint shares. Lines that don't look like
/// fields are skipped.
///
/// `syscalls` tracepoints store every argument as the raw 8-byte register,
/// and their format files mark them all `signed:0`. The kernel itself only
/// looks at the declared type's width, so for these the width and
/// signedness come from the declared type: an `int dfd` holding `AT_FDCWD`
/// reads as -100 whether or not the caller sign-extended it. Both
/// architectures we support are little-endian, so the narrower value sits at
/// the same offset.
pub fn parse_format(text: &str, category: &str) -> Vec<Field> {
    text.lines()
        .filter_map(|line| parse_field(line, category == "syscalls"))
        .filter(|field| !field.name.starts_with("common_"))
        .collect()
}

fn parse_field(line: &str, syscall: bool) -> Option<Field> {
    let mut declaration = None;
    let (mut offset, mut size, mut signed) = (None, None, None);
    for part in line.trim().split(';') {
        let Some((key, value)) = part.trim().split_once(':') else {
            continue;
        };
        match key {
            "field" => declaration = Some(value.trim()),
            "offset" => offset = value.parse::<u32>().ok(),
            "size" => size = value.parse::<u32>().ok(),
            "signed" => signed = Some(value == "1"),
            _ => {}
        }
    }
    let (declaration, offset, size) = (declaration?, offset?, size?);
    // The name is the last word, possibly with an array length: `char x[16]`.
    let split = declaration.rfind([' ', '*'])?;
    let (c_type, name) = (
        declaration[..=split].trim(),
        declaration[split + 1..].trim(),
    );
    let (name, array) = match name.split_once('[') {
        Some((name, rest)) => (name, Some(rest.trim_end_matches(']'))),
        None => (name, None),
    };
    let kind = if let Some(element) = c_type.strip_prefix("__data_loc") {
        // The location is a u32: offset, then length.
        match (element.trim(), array, size) {
            ("char[]", None, 4) => FieldKind::DataLoc,
            _ => FieldKind::Unsupported("dynamic arrays (`__data_loc`) other than strings"),
        }
    } else if let Some(len) = array {
        match (c_type, len.parse::<u32>()) {
            ("char" | "unsigned char" | "signed char" | "u8" | "__u8", Ok(len)) if len == size => {
                FieldKind::CharArray { len }
            }
            (_, Ok(len))
                if len > 0
                    && size % len == 0
                    && matches!(size / len, 1 | 2 | 4 | 8)
                    && !c_type.contains(['*', '[']) =>
            {
                FieldKind::Array {
                    len,
                    elem: size / len,
                    signed: signed.unwrap_or(false),
                }
            }
            _ => FieldKind::Unsupported("arrays of this kind"),
        }
    } else if c_type.contains('*') {
        FieldKind::Pointer
    } else if syscall && size == 8 {
        FieldKind::Int {
            size: syscall_type_width(c_type).unwrap_or(8),
            signed: is_signed_type(c_type),
        }
    } else if matches!(size, 1 | 2 | 4 | 8) {
        FieldKind::Int {
            size,
            signed: signed.unwrap_or(false),
        }
    } else {
        FieldKind::Unsupported("fields of this size")
    };
    if name.is_empty() {
        return None;
    }
    Some(Field {
        name: name.to_string(),
        c_type: c_type.to_string(),
        offset,
        kind,
        btf_type: None,
        source: FieldSource::Context,
    })
}

// The width in bytes of a C integer type from a syscall's declaration, for
// the types whose width is the same on x86_64 and aarch64. Others are read
// as the full 8-byte register.
fn syscall_type_width(c_type: &str) -> Option<u32> {
    let width = match c_type.trim_start_matches("const ") {
        "char" | "signed char" | "unsigned char" | "u8" | "__u8" => 1,
        "short" | "unsigned short" | "umode_t" | "u16" | "__u16" => 2,
        "int" | "unsigned int" | "unsigned" | "pid_t" | "uid_t" | "gid_t" | "key_serial_t"
        | "clockid_t" | "timer_t" | "mqd_t" | "rwf_t" | "qid_t" | "u32" | "__u32" | "s32"
        | "__s32" => 4,
        "long" | "unsigned long" | "size_t" | "off_t" | "loff_t" | "aio_context_t" | "u64"
        | "__u64" | "s64" | "__s64" => 8,
        _ => return None,
    };
    Some(width)
}

// Whether a C integer type from a syscall's declaration is signed. Plain C
// integer types are signed unless they say `unsigned`. Of the typedefs that
// appear in syscall arguments, these are unsigned; the rest (`pid_t`,
// `off_t`, `loff_t`, `key_serial_t`, `timer_t`, `clockid_t`, `mqd_t`,
// `rwf_t`, ...) are signed.
fn is_signed_type(c_type: &str) -> bool {
    const UNSIGNED: [&str; 12] = [
        "size_t",
        "umode_t",
        "uid_t",
        "gid_t",
        "old_uid_t",
        "old_gid_t",
        "qid_t",
        "aio_context_t",
        "u32",
        "u64",
        "__u32",
        "__u64",
    ];
    let c_type = c_type.trim_start_matches("const ");
    !(c_type.contains("unsigned") || UNSIGNED.contains(&c_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHED_SWITCH: &str = "name: sched_switch
ID: 310
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:long prev_state;\toffset:32;\tsize:8;\tsigned:1;

print fmt: \"prev_comm=%s prev_pid=%d\", REC->prev_comm, REC->prev_pid
";

    const OPENAT: &str = "format:
\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;
\tfield:int dfd;\toffset:16;\tsize:8;\tsigned:0;
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;
\tfield:int flags;\toffset:32;\tsize:8;\tsigned:0;
\tfield:umode_t mode;\toffset:40;\tsize:8;\tsigned:0;
";

    fn field(name: &str, c_type: &str, offset: u32, kind: FieldKind) -> Field {
        Field {
            name: name.to_string(),
            c_type: c_type.to_string(),
            offset,
            kind,
            btf_type: None,
            source: FieldSource::Context,
        }
    }

    #[test]
    fn parses_fields_and_skips_common_ones() {
        assert_eq!(
            parse_format(SCHED_SWITCH, "sched"),
            [
                field("prev_comm", "char", 8, FieldKind::CharArray { len: 16 }),
                field(
                    "prev_pid",
                    "pid_t",
                    24,
                    FieldKind::Int {
                        size: 4,
                        signed: true
                    }
                ),
                field(
                    "prev_state",
                    "long",
                    32,
                    FieldKind::Int {
                        size: 8,
                        signed: true
                    }
                ),
            ]
        );
    }

    #[test]
    fn takes_syscall_widths_and_signedness_from_the_type() {
        let int = |size, signed| FieldKind::Int { size, signed };
        let kinds: Vec<_> = parse_format(OPENAT, "syscalls")
            .into_iter()
            .map(|f| (f.name, f.offset, f.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("__syscall_nr".to_string(), 8, int(4, true)),
                ("dfd".to_string(), 16, int(4, true)),
                ("filename".to_string(), 24, FieldKind::Pointer),
                ("flags".to_string(), 32, int(4, true)),
                ("mode".to_string(), 40, int(2, false)),
            ]
        );
        // Elsewhere, the format file's own size and flag are used.
        assert_eq!(parse_format(OPENAT, "other")[1].kind, int(8, false));
        // Types of unknown width are read as the whole register.
        let odd = "\tfield:__kernel_old_time_t t;\toffset:16;\tsize:8;\tsigned:0;";
        assert_eq!(parse_format(odd, "syscalls")[0].kind, int(8, true));
    }

    #[test]
    fn marks_fields_it_cant_read() {
        let text = "\tfield:__data_loc u32[] lengths;\toffset:8;\tsize:4;\tsigned:0;
\tfield:u32 ids[4];\toffset:12;\tsize:16;\tsigned:0;
\tfield:struct foo bar;\toffset:28;\tsize:12;\tsigned:0;
\tfield:char*name;\toffset:40;\tsize:8;\tsigned:0;
";
        let kinds: Vec<_> = parse_format(text, "x")
            .into_iter()
            .map(|f| (f.name, f.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                (
                    "lengths".to_string(),
                    FieldKind::Unsupported("dynamic arrays (`__data_loc`) other than strings")
                ),
                (
                    "ids".to_string(),
                    FieldKind::Array {
                        len: 4,
                        elem: 4,
                        signed: false
                    }
                ),
                (
                    "bar".to_string(),
                    FieldKind::Unsupported("fields of this size")
                ),
                ("name".to_string(), FieldKind::Pointer),
            ]
        );
    }

    #[test]
    fn knows_common_syscall_types() {
        for signed in ["int", "long", "pid_t", "off_t", "loff_t", "key_serial_t"] {
            assert!(is_signed_type(signed), "{signed}");
        }
        for unsigned in [
            "unsigned int",
            "unsigned long",
            "size_t",
            "umode_t",
            "uid_t",
            "gid_t",
            "const unsigned int",
        ] {
            assert!(!is_signed_type(unsigned), "{unsigned}");
        }
    }
}
