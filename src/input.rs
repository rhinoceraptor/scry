//! Reads the script from wherever the user gave it: `-e`, a file, or stdin.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::syntax::span::{MAX_SOURCE_BYTES, Source};

/// Where the script comes from.
pub enum ScriptInput<'a> {
    /// The text of `-e`.
    Inline(&'a str),
    /// A file path, or `-` for stdin.
    File(&'a Path),
    /// Neither was given: read stdin, unless it is a terminal.
    Default,
}

impl<'a> ScriptInput<'a> {
    /// The script's file, if it is in one.
    pub fn path(&self) -> Option<&'a Path> {
        match self {
            ScriptInput::File(path) if *path != Path::new("-") => Some(path),
            _ => None,
        }
    }
}

/// Reads the script into a [`Source`], refusing anything over
/// [`MAX_SOURCE_BYTES`] without reading the rest of it.
pub fn read_script(input: ScriptInput<'_>) -> Result<Source> {
    match input {
        ScriptInput::Inline(text) => source("-e", text.to_string()),
        ScriptInput::File(path) if path == Path::new("-") => read_stdin(),
        ScriptInput::File(path) => {
            let file = File::open(path)
                .with_context(|| format!("can't open script file {:?}", path.display()))?;
            let text = read_capped(file, &path.display().to_string())?;
            source(path.display().to_string(), text)
        }
        ScriptInput::Default => {
            if io::stdin().is_terminal() {
                bail!(
                    "no script given: pass one with -e '...', as a file, or on stdin\n\
                     for example: scry check -e 'tracepoint:raw_syscalls:sys_enter {{ @[comm] = count(); }}'"
                );
            }
            read_stdin()
        }
    }
}

fn read_stdin() -> Result<Source> {
    let text = read_capped(io::stdin().lock(), "stdin")?;
    source("stdin", text)
}

// Reads at most one byte past the limit, which is enough to tell that the
// script is too large.
fn read_capped(reader: impl Read, name: &str) -> Result<String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading the script from {name:?} failed"))?;
    if bytes.len() > MAX_SOURCE_BYTES {
        bail!("script {name:?} is over the limit of {MAX_SOURCE_BYTES} bytes");
    }
    String::from_utf8(bytes).with_context(|| format!("script {name:?} is not valid UTF-8"))
}

fn source(name: impl Into<String>, text: String) -> Result<Source> {
    Ok(Source::new(name, text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_inline_scripts() {
        let source = read_script(ScriptInput::Inline("BEGIN {}")).unwrap();
        assert_eq!(source.name(), "-e");
        assert_eq!(source.text(), "BEGIN {}");
    }

    #[test]
    fn reads_files() {
        let path = std::env::temp_dir().join(format!("scry-input-{}.bt", std::process::id()));
        std::fs::write(&path, "BEGIN {}\n").unwrap();
        let source = read_script(ScriptInput::File(&path));
        std::fs::remove_file(&path).unwrap();
        let source = source.unwrap();
        assert_eq!(source.name(), path.display().to_string());
        assert_eq!(source.text(), "BEGIN {}\n");
    }

    #[test]
    fn reports_missing_files() {
        let err = read_script(ScriptInput::File(Path::new("/nonexistent/x.bt"))).unwrap_err();
        assert!(err.to_string().contains("can't open script file"), "{err}");
    }

    #[test]
    fn caps_what_it_reads() {
        let big = io::repeat(b'x');
        let err = read_capped(big, "stdin").unwrap_err();
        assert!(err.to_string().contains("over the limit"), "{err}");
        assert!(read_capped(&[b'x'; MAX_SOURCE_BYTES][..], "stdin").is_ok());
    }

    #[test]
    fn refuses_invalid_utf8() {
        let err = read_capped(&b"BEGIN \xff"[..], "stdin").unwrap_err();
        assert!(err.to_string().contains("not valid UTF-8"), "{err}");
    }
}
