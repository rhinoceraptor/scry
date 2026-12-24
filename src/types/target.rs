//! What the type checker needs to know about the host being traced.
//!
//! Keeping this behind a trait lets the checker run in unit tests without
//! root, and later lets `check` run against a remote host's answers.

use std::io;
use std::path::{Path, PathBuf};

/// Whether a probe exists on the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The probe exists. For a tracepoint, this holds its `format` file.
    Found(String),
    Missing,
    /// We couldn't tell, usually because tracefs is only readable by root.
    /// The reason is shown to the user.
    Unknown(String),
}

/// Answers questions about the host being traced.
pub trait Target {
    /// Looks up `tracepoint:category:name`. Callers must only pass names made
    /// of ASCII letters, digits and `_`, because they become path components.
    fn tracepoint(&self, category: &str, name: &str) -> Lookup;

    /// Every tracepoint, as `(category, name)` in name order, or why they
    /// can't be listed.
    fn tracepoints(&self) -> Result<Vec<(String, String)>, String>;
}

/// The machine we're running on, read through tracefs.
pub struct LocalTarget;

/// The largest format file we read. Real ones are a few KiB.
const MAX_FORMAT_SIZE: u64 = 64 << 10;

/// Where tracefs is usually mounted, newest location first.
pub const TRACEFS_EVENTS: [&str; 2] = [
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
];

impl Target for LocalTarget {
    fn tracepoint(&self, category: &str, name: &str) -> Lookup {
        tracepoint_in(TRACEFS_EVENTS.iter().map(PathBuf::from), category, name)
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        let events = events_dir()?;
        let mut found = Vec::new();
        for category in sorted_dirs(&events).map_err(|err| describe(&events, &err))? {
            let Ok(names) = sorted_dirs(&events.join(&category)) else {
                continue;
            };
            found.extend(names.into_iter().map(|name| (category.clone(), name)));
        }
        Ok(found)
    }
}

// The first tracefs events directory we can read.
fn events_dir() -> Result<PathBuf, String> {
    let mut first_error = None;
    for dir in TRACEFS_EVENTS.iter().map(PathBuf::from) {
        match std::fs::read_dir(&dir) {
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
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_tracefs_name(name))
        .collect();
    names.sort();
    Ok(names)
}

// Reads `<events>/<category>/<name>/format` from the first tracefs events
// directory we can read.
fn tracepoint_in(
    events_dirs: impl IntoIterator<Item = PathBuf>,
    category: &str,
    name: &str,
) -> Lookup {
    assert!(
        is_tracefs_name(category) && is_tracefs_name(name),
        "unvalidated tracepoint name {category:?}:{name:?}"
    );
    let mut first_error = None;
    for events in events_dirs {
        match events.metadata() {
            Ok(_) => {
                let format = events.join(category).join(name).join("format");
                return match read_format(&format) {
                    Ok(text) => Lookup::Found(text),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Lookup::Missing,
                    Err(err) => Lookup::Unknown(describe(&format, &err)),
                };
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                first_error.get_or_insert_with(|| describe(&events, &err));
            }
        }
    }
    Lookup::Unknown(first_error.unwrap_or_else(|| "tracefs isn't mounted".to_string()))
}

/// Reads a tracepoint's format file, up to [`MAX_FORMAT_SIZE`].
pub fn read_format(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_FORMAT_SIZE)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Describes a failure to read `path`, suggesting root when that's why.
pub fn describe(path: &Path, err: &io::Error) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "can't read {}: permission denied (run as root)",
            path.display()
        )
    } else {
        format!("can't read {}: {err}", path.display())
    }
}

/// Whether `part` is safe to use as a tracefs path component: non-empty
/// ASCII letters, digits and `_`, so never `.` or `..`.
pub fn is_tracefs_name(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A target for tests where every tracepoint exists, with the same
/// arguments: `int a`, `unsigned char b`, `short c`, `char name[13]`,
/// `const char *path` and `long big`.
#[cfg(test)]
pub struct EveryTracepoint;

#[cfg(test)]
impl Target for EveryTracepoint {
    fn tracepoint(&self, _: &str, _: &str) -> Lookup {
        Lookup::Found(
            "format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int a;\toffset:8;\tsize:4;\tsigned:1;
\tfield:unsigned char b;\toffset:12;\tsize:1;\tsigned:0;
\tfield:short c;\toffset:14;\tsize:2;\tsigned:1;
\tfield:char name[13];\toffset:16;\tsize:13;\tsigned:0;
\tfield:const char * path;\toffset:32;\tsize:8;\tsigned:0;
\tfield:long big;\toffset:40;\tsize:8;\tsigned:1;
"
            .to_string(),
        )
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        Ok([("a", "b"), ("a", "c"), ("other", "b")]
            .map(|(c, n)| (c.to_string(), n.to_string()))
            .to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn fake_tracefs(test: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("creeprs-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("events/raw_syscalls/sys_enter");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("format"), "name: sys_enter\n").unwrap();
        root
    }

    #[test]
    fn finds_tracepoints_in_the_first_mounted_tracefs() {
        let root = fake_tracefs("found");
        let dirs = || [root.join("missing/events"), root.join("events")];
        assert_eq!(
            tracepoint_in(dirs(), "raw_syscalls", "sys_enter"),
            Lookup::Found("name: sys_enter\n".to_string())
        );
        assert_eq!(
            tracepoint_in(dirs(), "raw_syscalls", "nope"),
            Lookup::Missing
        );
        assert_eq!(tracepoint_in(dirs(), "nope", "sys_enter"), Lookup::Missing);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_a_missing_tracefs() {
        let lookup = tracepoint_in([PathBuf::from("/nonexistent/events")], "a", "b");
        assert_eq!(lookup, Lookup::Unknown("tracefs isn't mounted".to_string()));
    }

    #[test]
    fn only_accepts_plain_names() {
        assert!(is_tracefs_name("sys_enter"));
        assert!(is_tracefs_name("9p"));
        for bad in ["", ".", "..", "a/b", "a.b", "a*", "a-b"] {
            assert!(!is_tracefs_name(bad), "{bad:?}");
        }
    }

    #[test]
    #[should_panic(expected = "unvalidated tracepoint name")]
    fn refuses_unvalidated_names() {
        tracepoint_in([PathBuf::from("/nonexistent")], "..", "x");
    }
}
