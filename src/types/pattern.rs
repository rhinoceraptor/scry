//! Wildcard patterns for probe names, shared by `creeprs probes` and
//! wildcard probes in scripts.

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

/// Whether `text` matches `glob`, where `*` matches any run of characters
/// and `?` any one byte.
pub fn glob(glob: &str, text: &str) -> bool {
    glob_match(glob.as_bytes(), text.as_bytes())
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
}
