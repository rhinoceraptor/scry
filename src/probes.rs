//! Searching the probes a host has, for `creeprs probes`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::protocol::{ProbeArg, ProbeInfo};
use crate::types::target::{TRACEFS_EVENTS, describe, is_tracefs_name, read_format};
use crate::types::tracepoint::{FieldKind, parse_format};

/// The most probes one search returns, as a bound on the reply.
pub const MAX_PROBES: usize = 20_000;

/// Finds the tracepoints matching `pattern` (all of them without one), in
/// name order, with their arguments if `with_args`. See [`Pattern`].
pub fn search(pattern: Option<&str>, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    let pattern = Pattern::new(pattern.unwrap_or(""));
    let events = events_dir()?;
    let mut found = Vec::new();
    for category in sorted_dirs(&events).map_err(|err| describe(&events, &err))? {
        let Ok(names) = sorted_dirs(&events.join(&category)) else {
            continue;
        };
        for name in names {
            if !pattern.matches(&category, &name) {
                continue;
            }
            if found.len() == MAX_PROBES {
                return Ok(found);
            }
            let args = with_args.then(|| {
                let format = events.join(&category).join(&name).join("format");
                read_format(&format)
                    .map(|text| describe_args(&text, &category))
                    .unwrap_or_default()
            });
            found.push(ProbeInfo {
                name: format!("tracepoint:{category}:{name}"),
                args,
            });
        }
    }
    Ok(found)
}

// The first tracefs events directory we can read.
fn events_dir() -> Result<PathBuf, String> {
    let mut first_error = None;
    for dir in TRACEFS_EVENTS.iter().map(PathBuf::from) {
        match fs::read_dir(&dir) {
            Ok(_) => return Ok(dir),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                first_error.get_or_insert_with(|| describe(&dir, &err));
            }
        }
    }
    Err(first_error.unwrap_or_else(|| "tracefs isn't mounted".to_string()))
}

// The subdirectories of `dir` with plain names, sorted.
fn sorted_dirs(dir: &Path) -> io::Result<Vec<String>> {
    let mut names: Vec<String> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_tracefs_name(name))
        .collect();
    names.sort();
    Ok(names)
}

// A tracepoint's arguments as a script sees them.
fn describe_args(format: &str, category: &str) -> Vec<ProbeArg> {
    parse_format(format, category)
        .into_iter()
        .map(|field| ProbeArg {
            // The parser keeps an array's length apart from its type.
            c_type: match field.kind {
                FieldKind::CharArray { len } => format!("{}[{len}]", field.c_type),
                _ => field.c_type.clone(),
            },
            ty: match field.kind {
                FieldKind::Int { signed: true, .. } => "int".to_string(),
                FieldKind::Int { signed: false, .. } => "uint".to_string(),
                FieldKind::Pointer => "pointer".to_string(),
                FieldKind::CharArray { len } => format!("string[{len}]"),
                FieldKind::Unsupported(why) => format!("unsupported: {why}"),
            },
            name: field.name,
        })
        .collect()
}

/// What to search for:
///
/// - `CATEGORY:NAME` with `*` and `?` wildcards, such as
///   `syscalls:sys_enter_open*`. A leading `tracepoint:` is allowed.
/// - A pattern without `:` matches the name alone or `CATEGORY:NAME`, so
///   `sys_enter_open*` works too.
/// - A plain word, without wildcards, matches anywhere: `openat`.
#[derive(Debug)]
pub struct Pattern {
    glob: String,
}

impl Pattern {
    pub fn new(text: &str) -> Pattern {
        let text = text.strip_prefix("tracepoint:").unwrap_or(text);
        let glob = if text.contains(['*', '?', ':']) {
            text.to_string()
        } else {
            format!("*{text}*")
        };
        Pattern { glob }
    }

    pub fn matches(&self, category: &str, name: &str) -> bool {
        let full = format!("{category}:{name}");
        glob_match(self.glob.as_bytes(), full.as_bytes())
            || (!self.glob.contains(':') && glob_match(self.glob.as_bytes(), name.as_bytes()))
    }
}

// Whether `text` matches `glob`, where `*` matches any run of bytes and `?`
// any one byte. Backtracks to the last `*` only, so it takes linear space
// and at worst quadratic time.
fn glob_match(glob: &[u8], text: &[u8]) -> bool {
    let (mut g, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match glob.get(g) {
            Some(b'*') => {
                star = Some((g, t));
                g += 1;
            }
            Some(&c) if c == b'?' || c == text[t] => {
                g += 1;
                t += 1;
            }
            _ => match star {
                Some((star_g, star_t)) => {
                    g = star_g + 1;
                    t = star_t + 1;
                    star = Some((star_g, star_t + 1));
                }
                None => return false,
            },
        }
    }
    glob[g..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_globs() {
        assert!(glob_match(b"sys_enter_open*", b"sys_enter_openat"));
        assert!(glob_match(b"*open*", b"syscalls:sys_enter_openat2"));
        assert!(glob_match(b"s?hed:*", b"sched:sched_switch"));
        assert!(!glob_match(b"sched:*", b"syscalls:sys_enter_read"));
        assert!(glob_match(b"*", b""));
        assert!(!glob_match(b"a*b", b"aaac"));
    }

    #[test]
    fn reads_patterns() {
        let matches = |pattern: &str, category, name| Pattern::new(pattern).matches(category, name);
        assert!(matches("", "sched", "sched_switch"));
        assert!(matches("openat", "syscalls", "sys_enter_openat"));
        assert!(!matches("openat", "syscalls", "sys_enter_read"));
        assert!(matches("sys_enter_open*", "syscalls", "sys_enter_openat"));
        assert!(matches("tracepoint:sched:*", "sched", "sched_switch"));
        assert!(!matches("sched:*", "syscalls", "sys_enter_sched_yield"));
        assert!(matches("sched", "syscalls", "sys_enter_sched_yield"));
    }

    #[test]
    fn describes_arguments() {
        let format = "\
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:const char * filename;\toffset:32;\tsize:8;\tsigned:0;
";
        let args = describe_args(format, "sched");
        let shown: Vec<_> = args
            .iter()
            .map(|a| (a.name.as_str(), a.ty.as_str(), a.c_type.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("prev_comm", "string[16]", "char[16]"),
                ("prev_pid", "int", "pid_t"),
                ("filename", "pointer", "const char *")
            ]
        );
    }
}
