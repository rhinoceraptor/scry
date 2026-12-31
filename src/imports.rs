//! Finds and reads the files imported by a script. This is the only place that
//! reads them, on the machine where the user runs scry. Everything after it,
//! including a remote agent, works from their contents.

use std::collections::HashMap;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::parser::next_import;
use crate::syntax::span::{MAX_SOURCE_BYTES, Source, Span};

/// The most files that a script can import, including those imported by its
/// imports.
const MAX_IMPORTS: usize = 64;

const WORLD_WRITABLE: u32 = 0o002;
const STICKY: u32 = 0o1000;

// A file that has been read.
struct Loaded {
    path: PathBuf,
    // The index in the source of the file that imports it.
    importer: Option<usize>,
}

/// Adds the files imported by `source` to it, in the order the parser reaches
/// them. `path` is the script's own file, if it has one. Paths are relative to
/// the file that contains the import, or to the current directory if there is
/// no such file.
///
/// If a file has a syntax error, this stops there without reporting it.
/// Compiling the script will report it.
pub fn load(source: &mut Source, path: Option<&Path>) -> Result<(), Diagnostic> {
    let mut files = vec![Loaded {
        path: path.unwrap_or(Path::new("")).to_path_buf(),
        importer: None,
    }];
    // The index of the file with each device and inode.
    let mut seen: HashMap<(u64, u64), usize> = HashMap::new();
    if let Some(meta) = path.and_then(|p| fs::metadata(p).ok()) {
        seen.insert((meta.dev(), meta.ino()), 0);
    }
    while let Some((name, span)) = next_import(source) {
        let importer = usize::from(span.file);
        let refuse = |message: String| Diagnostic::new(Code::ImportFailed, span, message);
        if files.len() > MAX_IMPORTS {
            return Err(refuse(format!(
                "a script can import at most {MAX_IMPORTS} files"
            )));
        }
        if !name.ends_with(".scry") {
            return Err(
                refuse("only scry scripts, named `*.scry`, can be imported".to_string())
                    .with_note("kernel types need no headers: scry reads them from BTF"),
            );
        }
        let path = match files[importer].path.parent() {
            Some(dir) => dir.join(&name),
            None => PathBuf::from(&name),
        };
        let shown = path.display().to_string();
        let (text, id) = read(&path)
            .map_err(|why| refuse(format!("can't import `{}`: {why}", shown.escape_debug())))?;
        if let Some(&earlier) = seen.get(&id) {
            return Err(refuse(again(&files, importer, earlier, &shown)));
        }
        seen.insert(id, files.len());
        source.add_file(shown, text).map_err(|_| too_large(span))?;
        files.push(Loaded {
            path,
            importer: Some(importer),
        });
    }
    Ok(())
}

fn too_large(span: Span) -> Diagnostic {
    Diagnostic::new(
        Code::ImportFailed,
        span,
        format!("with this file, the script is over the limit of {MAX_SOURCE_BYTES} bytes"),
    )
}

// Returns an error message for why file number `earlier` can't be imported
// again from `importer`.
fn again(files: &[Loaded], importer: usize, earlier: usize, shown: &str) -> String {
    let shown = shown.escape_debug();
    let mut above = Some(importer);
    while let Some(file) = above {
        if file == earlier {
            return format!("`{shown}` imports itself, through the files between");
        }
        above = files[file].importer;
    }
    format!("`{shown}` is already imported, and everything in it can be used from there on")
}

/// Opens a regular file, unless any user could have put it there or can write
/// to it. This is for files that end up being run as root.
pub(crate) fn open_trusted(path: &Path) -> Result<(File, Metadata), String> {
    let real = fs::canonicalize(path).map_err(|err| err.to_string())?;
    let given = std::path::absolute(path).map_err(|err| err.to_string())?;
    // Both the path as given and the one that its links lead to must be safe.
    only_ours(&given)?;
    only_ours(&real)?;
    let meta = fs::metadata(&real).map_err(|err| err.to_string())?;
    // Opening a pipe would block until there is a writer.
    if !meta.is_file() {
        return Err("it isn't a regular file".to_string());
    }
    let file = File::open(&real).map_err(|err| err.to_string())?;
    let meta = file.metadata().map_err(|err| err.to_string())?;
    if meta.mode() & WORLD_WRITABLE != 0 {
        return Err("any user can write to it".to_string());
    }
    Ok((file, meta))
}

// Reads a file to import. Returns its text, and its device and inode.
fn read(path: &Path) -> Result<(String, (u64, u64)), String> {
    let (file, meta) = open_trusted(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    let text = String::from_utf8(bytes).map_err(|_| "it isn't valid UTF-8".to_string())?;
    Ok((text, (meta.dev(), meta.ino())))
}

// Refuses a path where another user could have put the file. The script may
// run as root, and would do whatever that user wrote in it.
fn only_ours(path: &Path) -> Result<(), String> {
    // SAFETY: always succeeds, and touches no memory.
    let user = unsafe { libc::geteuid() };
    let mut dir = PathBuf::new();
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        dir.push(part);
        let Some(next) = parts.peek() else {
            return Ok(());
        };
        let meta = fs::metadata(&dir).map_err(|err| err.to_string())?;
        if meta.mode() & WORLD_WRITABLE == 0 {
            continue;
        }
        // In a sticky directory such as `/tmp`, only the owner of an entry can
        // replace it. A directory of our own in there is therefore safe, but a
        // file could have been created by anyone.
        let own_entry = || {
            let entry = fs::symlink_metadata(dir.join(next));
            entry.is_ok_and(|entry| entry.is_dir() && (entry.uid() == user || entry.uid() == 0))
        };
        let safe = meta.mode() & STICKY != 0 && *next != Component::ParentDir && own_entry();
        if !safe {
            return Err(format!(
                "any user can write to the directory `{}`",
                dir.display().to_string().escape_debug()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::syntax::parser::parse;

    // A directory of files, removed when dropped.
    struct Files(PathBuf);

    impl Files {
        fn new(name: &str, files: &[(&str, &str)]) -> Files {
            let dir = std::env::temp_dir().join(format!("scry-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            for (name, text) in files {
                let path = dir.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            Files(dir)
        }

        fn load(&self, name: &str) -> Result<Source, Diagnostic> {
            let path = self.0.join(name);
            let text = fs::read_to_string(&path).unwrap();
            let mut source = Source::new(name, text).unwrap();
            load(&mut source, Some(&path)).map(|()| source)
        }

        fn allow(&self, name: &str, mode: u32) {
            fs::set_permissions(self.0.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }

        fn refusal(&self, name: &str) -> String {
            self.load(name).unwrap_err().message
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loads_files_relative_to_the_one_importing_them() {
        let files = Files::new(
            "imports",
            &[
                (
                    "main.scry",
                    "import \"lib/a.scry\";\nimport \"c.scry\";\nk:x /ours && big(pid)/ { }",
                ),
                ("lib/a.scry", "import \"b.scry\";\nfilter ours = big(uid)"),
                ("lib/b.scry", "macro big(e) { e > 10 }"),
                ("c.scry", "let @m = hash(10);\nBEGIN { }"),
            ],
        );
        let source = files.load("main.scry").unwrap();
        let names: Vec<&str> = source.files().map(|(name, _)| name).collect();
        assert_eq!(names.len(), 4);
        for (name, end) in names
            .iter()
            .zip(["main.scry", "lib/a.scry", "lib/b.scry", "c.scry"])
        {
            assert!(name.ends_with(end), "{names:?}");
        }
        let script = parse(&source).unwrap();
        assert_eq!(script.maps[0].span.file, 3);
        assert_eq!(script.probes.len(), 2);

        // An error in the script is reported by whoever compiles it.
        let files = Files::new("broken", &[("m.scry", "import \"no.scry\" k:x { }")]);
        assert_eq!(files.load("m.scry").unwrap().files().len(), 1);
    }

    #[test]
    fn refuses_files_it_shouldnt_read() {
        let files = Files::new(
            "refused",
            &[
                ("self.scry", "import \"self.scry\";"),
                ("cycle.scry", "import \"back.scry\";"),
                ("back.scry", "import \"./cycle.scry\";"),
                ("twice.scry", "import \"ok.scry\";\nimport \"link.scry\";"),
                ("ok.scry", ""),
                ("header.scry", "import \"linux/sched.h\";"),
                ("missing.scry", "import \"none.scry\";"),
                ("directory.scry", "import \"dir.scry\";"),
                ("dir.scry/x", ""),
                ("open.scry", "import \"open/lib.scry\";"),
                ("open/lib.scry", ""),
                ("deep.scry", "import \"open/deep/lib.scry\";"),
                ("open/deep/lib.scry", ""),
                ("writable.scry", "import \"anyones.scry\";"),
                ("anyones.scry", ""),
                ("linked.scry", "import \"way.scry\";"),
            ],
        );
        symlink("ok.scry", files.0.join("link.scry")).unwrap();
        symlink("open/lib.scry", files.0.join("way.scry")).unwrap();
        files.allow("anyones.scry", 0o666);
        files.allow("open", 0o777);
        for (name, why) in [
            ("self.scry", "imports itself"),
            ("cycle.scry", "imports itself"),
            ("twice.scry", "already imported"),
            ("header.scry", "only scry scripts"),
            ("missing.scry", "No such file"),
            ("directory.scry", "isn't a regular file"),
            ("open.scry", "any user can write to the directory"),
            ("deep.scry", "any user can write to the directory"),
            ("writable.scry", "any user can write to it"),
            ("linked.scry", "any user can write to the directory"),
        ] {
            let message = files.refusal(name);
            assert!(message.contains(why), "{name}: {message}");
        }
        // As in `/tmp`, where our own directory is safe but no file is.
        files.allow("open", 0o1777);
        assert!(files.refusal("open.scry").contains("any user can write"));
        assert!(files.load("deep.scry").is_ok());
    }

    #[test]
    fn caps_how_much_is_imported() {
        let many: Vec<(String, String)> = (0..=MAX_IMPORTS + 1)
            .map(|i| (format!("f{i}.scry"), format!("import \"f{}.scry\";", i + 1)))
            .collect();
        let many: Vec<(&str, &str)> = many.iter().map(|(a, b)| (&a[..], &b[..])).collect();
        let files = Files::new("many", &many);
        assert!(files.refusal("f0.scry").contains("at most 64 files"));

        let big = " ".repeat(MAX_SOURCE_BYTES / 2);
        let files = Files::new(
            "big",
            &[
                ("main.scry", "import \"a.scry\"; import \"b.scry\";"),
                ("a.scry", &big),
                ("b.scry", &big),
            ],
        );
        assert!(files.refusal("main.scry").contains("over the limit"));
    }
}
