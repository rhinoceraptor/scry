//! What the type checker needs to know about the host being traced.
//!
//! Keeping this behind a trait lets the checker run in unit tests without
//! root, and later lets `check` run against a remote host's answers.

use std::io;
use std::path::{Path, PathBuf};

/// Whether a probe exists on the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Found,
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
}

/// The machine we're running on, read through tracefs.
pub struct LocalTarget;

/// Where tracefs is usually mounted, newest location first.
const TRACEFS_EVENTS: [&str; 2] = [
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
];

impl Target for LocalTarget {
    fn tracepoint(&self, category: &str, name: &str) -> Lookup {
        tracepoint_in(TRACEFS_EVENTS.iter().map(PathBuf::from), category, name)
    }
}

// Looks for `<events>/<category>/<name>/format` in the first tracefs events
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
                return match format.try_exists() {
                    Ok(true) => Lookup::Found,
                    Ok(false) => Lookup::Missing,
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

fn describe(path: &Path, err: &io::Error) -> String {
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
            Lookup::Found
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
