//! Prints maps as folded stacks, which are the input format of flamegraph.pl,
//! inferno, speedscope and similar tools. There is one line per key: its parts
//! separated by `;`, starting at the root, then a space and the count.
//!
//! ```text
//! bash;_start;main;read;entry_SYSCALL_64;do_syscall_64;ksys_read 37
//! ```
//!
//! Stacks are recorded starting at the innermost frame, so their frames are
//! reversed. Each frame only keeps the name of its function, because the
//! offsets and files would split one function into many boxes. Other parts of
//! the key, such as `comm`, become one frame each.

use crate::format::{escape_raw, tuple_text};
use crate::protocol::{Aggregate, MapEntry, MapMeta, Value};

use super::escape;

/// Whether a map's values can be folded, based on their type.
pub(super) fn foldable(map: &MapMeta) -> bool {
    map.value == "count()" || map.value.starts_with("sum(")
}

/// Returns the folded stack of an entry and its count. `roots` are put before
/// the parts of the key. Returns `None` if the value isn't a count or sum
/// greater than zero, since a zero would be a box with no width.
///
/// Keys that only differ in the offsets of their frames give the same stack.
/// The caller adds those up.
pub(super) fn fold(entry: &MapEntry, roots: &[&str]) -> Option<(String, u64)> {
    let count = count(&entry.value)?;
    if count == 0 {
        return None;
    }
    let mut frames: Vec<String> = roots
        .iter()
        .map(|root| clean(&escape(root.as_bytes())))
        .collect();
    for part in &entry.key {
        push_part(part, &mut frames);
    }
    if frames.is_empty() {
        frames.push("[empty]".to_string());
    }
    Some((frames.join(";"), count))
}

fn count(value: &Aggregate) -> Option<u64> {
    match value {
        Aggregate::Count(n) | Aggregate::Sum(Value::Uint(n)) => Some(*n),
        Aggregate::Sum(Value::Int(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
}

fn push_part(part: &Value, frames: &mut Vec<String>) {
    let text = match part {
        Value::Int(n) => n.to_string(),
        Value::Uint(n) => n.to_string(),
        Value::Str(bytes) => escape(bytes),
        Value::Bytes(bytes) => escape_raw(bytes),
        Value::Tuple(items) => tuple_text(items),
        // Leave out the reason, so that all lost stacks share one box.
        Value::Stack { lost: Some(_), .. } => "[lost stack]".to_string(),
        Value::Stack { frames: stack, .. } => {
            frames.extend(
                stack
                    .iter()
                    .rev()
                    .map(|frame| clean(&escape(frame_name(frame).as_bytes()))),
            );
            return;
        }
    };
    frames.push(clean(&text));
}

/// Returns the name of the function in a frame written by the runtime.
///
/// - `vfs_read+0x1f`, `ext4_file_read_iter+0x5 [ext4]` and
///   `main+0x10 (/usr/bin/bash)` each become only the function name.
/// - A frame with no function name, such as `0x7f3a12 (/usr/lib/libc.so.6)`,
///   becomes the name of its file in brackets.
/// - A frame with neither becomes `[unknown]`.
///
/// The address that `kstack(perf)` puts first is removed. For `kstack(raw)`,
/// the address is all there is.
fn frame_name(frame: &str) -> String {
    let (address, rest) = frame.split_once(' ').unwrap_or((frame, ""));
    let is_address = address.len() == 16 && address.bytes().all(|b| b.is_ascii_hexdigit());
    let frame = match (is_address, rest) {
        (true, "") => return format!("0x{}", address.trim_start_matches('0')),
        (true, rest) => rest,
        (false, _) => frame,
    };
    if let Some(name) = function_name(frame) {
        return name.to_string();
    }
    let file = frame
        .split_once(" (")
        .and_then(|(_, rest)| rest.strip_suffix(')'));
    match file {
        // Names such as `[vdso]` are already in brackets.
        Some(file) if file.starts_with('[') => file.to_string(),
        Some(file) if file.starts_with('/') => format!("[{file}]"),
        _ => "[unknown]".to_string(),
    }
}

// Returns the text before the first `+0x` that is followed by hex digits and
// then the end or a space.
fn function_name(frame: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(found) = frame[from..].find("+0x") {
        let at = from + found;
        let rest = &frame[at + 3..];
        let digits = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        let ends = matches!(rest.as_bytes().get(digits), None | Some(b' '));
        if at > 0 && digits > 0 && ends {
            return Some(&frame[..at]);
        }
        from = at + 3;
    }
    None
}

// Replaces any `;` in text already escaped for printing, because `;` separates
// frames.
fn clean(text: &str) -> String {
    text.replace(';', ":")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(frames: &[&str]) -> Value {
        Value::Stack {
            frames: frames.iter().map(|f| f.to_string()).collect(),
            lost: None,
        }
    }

    fn entry(key: Vec<Value>, value: Aggregate) -> MapEntry {
        MapEntry { key, value }
    }

    fn line(entry: &MapEntry, root: Option<&str>) -> Option<String> {
        fold(entry, root.as_slice()).map(|(stack, count)| format!("{stack} {count}"))
    }

    #[test]
    fn names_frames_without_offsets_or_files() {
        assert_eq!(frame_name("vfs_read+0x1f"), "vfs_read");
        assert_eq!(
            frame_name("ext4_file_read_iter+0x5 [ext4]"),
            "ext4_file_read_iter"
        );
        assert_eq!(frame_name("main+0x10 (/usr/bin/bash)"), "main");
        assert_eq!(
            frame_name("std::vector<int>::push_back(int const&)+0x2a (/opt/a b/x)"),
            "std::vector<int>::push_back(int const&)"
        );
        // A name that contains `+0x` without it being an offset.
        assert_eq!(frame_name("a+0xzz+0x4 (/x)"), "a+0xzz");
        assert_eq!(
            frame_name("0x7f3a12 (/usr/lib/libc.so.6)"),
            "[/usr/lib/libc.so.6]"
        );
        assert_eq!(frame_name("0x7ffd1000 ([vdso])"), "[vdso]");
        assert_eq!(frame_name("0x7f3a12"), "[unknown]");
        assert_eq!(
            frame_name("0x10 (process 12 has exited or run another program)"),
            "[unknown]"
        );
        assert_eq!(
            frame_name(&format!("0x10 (build ID {})", "ab".repeat(20))),
            "[unknown]"
        );
    }

    #[test]
    fn folds_keys_from_the_root_down() {
        let key = vec![
            Value::Str(b"bash".to_vec()),
            stack(&["read+0x4 (/usr/lib/libc.so.6)", "main+0x10 (/usr/bin/bash)"]),
            stack(&["ksys_read+0x1", "do_syscall_64+0x30"]),
        ];
        assert_eq!(
            line(&entry(key, Aggregate::Count(37)), None).unwrap(),
            "bash;main;read;do_syscall_64;ksys_read 37"
        );
    }

    #[test]
    fn names_frames_in_each_style() {
        for (frame, name) in [
            ("ffffffff81001010 do_one+0x10 ([kernel.kallsyms])", "do_one"),
            ("0000000000011008 a b(int)+0x8 (/usr/bin/app)", "a b(int)"),
            (
                "0000000000012000 [unknown] (/usr/bin/app)",
                "[/usr/bin/app]",
            ),
            ("0000000000000005 [unknown] ([unknown])", "[unknown]"),
            ("ffffffff81001010", "0xffffffff81001010"),
            ("0x5", "[unknown]"),
        ] {
            assert_eq!(frame_name(frame), name, "{frame}");
        }
    }

    #[test]
    fn puts_the_root_first() {
        let key = vec![Value::Uint(4)];
        assert_eq!(
            line(&entry(key, Aggregate::Sum(Value::Int(9))), Some("@cpu")).unwrap(),
            "@cpu;4 9"
        );
    }

    #[test]
    fn keeps_traced_text_from_breaking_lines() {
        let key = vec![
            Value::Str(b"a;b\nc \x1b[2J".to_vec()),
            stack(&["evil;name\n+0x1"]),
        ];
        let folded = line(&entry(key, Aggregate::Count(1)), None).unwrap();
        assert_eq!(folded, "a:b\\nc \\x1b[2J;evil:name\\n 1");
    }

    #[test]
    fn shows_lost_and_empty_stacks() {
        let lost = Value::Stack {
            frames: Vec::new(),
            lost: Some("the kernel couldn't walk the stack".to_string()),
        };
        let key = vec![Value::Str(b"kworker".to_vec()), stack(&[]), lost];
        assert_eq!(
            line(&entry(key, Aggregate::Count(2)), None).unwrap(),
            "kworker;[lost stack] 2"
        );
        assert_eq!(
            line(&entry(Vec::new(), Aggregate::Count(2)), None).unwrap(),
            "[empty] 2"
        );
    }

    #[test]
    fn folds_only_counts_and_sums_above_zero() {
        let key = || vec![Value::Uint(1)];
        assert!(line(&entry(key(), Aggregate::Count(0)), None).is_none());
        assert!(line(&entry(key(), Aggregate::Sum(Value::Int(-1))), None).is_none());
        assert!(line(&entry(key(), Aggregate::Max(Value::Uint(3))), None).is_none());
        assert!(line(&entry(key(), Aggregate::Sum(Value::Uint(3))), None).is_some());
    }
}
