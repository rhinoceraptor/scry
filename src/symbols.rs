//! Function symbols of user programs and libraries, read from their ELF
//! files: for attaching uprobes, and later for naming addresses in stacks.

use std::path::{Path, PathBuf};

use object::{Object, ObjectSegment, ObjectSymbol, SymbolKind};

/// The largest ELF file we read. Big programs are a few hundred MiB.
const MAX_ELF_SIZE: u64 = 1 << 30;

/// Where libraries usually live, searched for a name such as `libc`.
const LIBRARY_DIRS: [&str; 8] = [
    "/lib",
    "/usr/lib",
    "/lib64",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
];

/// A function in an ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    /// Its virtual address in the file.
    pub address: u64,
    pub size: u64,
}

/// The functions of one ELF file, and how its addresses map to file offsets.
#[derive(Debug, Default)]
pub struct SymbolTable {
    /// Sorted by address, one entry per name.
    functions: Vec<Function>,
    /// Loadable segments: (address, file offset, size in the file).
    segments: Vec<(u64, u64, u64)>,
    /// Its USDT probes.
    usdt: Vec<crate::usdt::Probe>,
    /// Its GNU build ID, if it has one.
    pub build_id: Option<Vec<u8>>,
}

impl SymbolTable {
    /// Reads the functions of the ELF file at `path`.
    pub fn read(path: &Path) -> Result<SymbolTable, String> {
        let file = std::fs::File::open(path)
            .map_err(|err| format!("can't read {}: {err}", path.display()))?;
        SymbolTable::read_open(file, path)
    }

    /// Reads the functions of an ELF file already opened, so the caller can
    /// check it is the file it meant before reading it. `path` is only for
    /// messages.
    pub fn read_open(file: std::fs::File, path: &Path) -> Result<SymbolTable, String> {
        SymbolTable::parse(&read_data(file, path)?)
            .map_err(|err| format!("can't read {}: {err}", path.display()))
    }

    pub fn parse(data: &[u8]) -> Result<SymbolTable, String> {
        let file = object::File::parse(data).map_err(|e| e.to_string())?;
        let mut functions: Vec<Function> = file
            .symbols()
            .chain(file.dynamic_symbols())
            .filter(|s| s.kind() == SymbolKind::Text && s.is_definition() && s.address() != 0)
            .filter_map(|s| {
                Some(Function {
                    name: s.name().ok()?.to_string(),
                    address: s.address(),
                    size: s.size(),
                })
            })
            .filter(|f| !f.name.is_empty())
            .collect();
        // A name can be in both tables; keep one.
        functions.sort_by(|a, b| (&a.name, a.address).cmp(&(&b.name, b.address)));
        functions.dedup_by(|a, b| a.name == b.name);
        functions.sort_by_key(|f| f.address);
        let segments = file
            .segments()
            .map(|s| {
                let (offset, size) = s.file_range();
                (s.address(), offset, size)
            })
            .collect();
        // Symbols of any kind, for USDT operands that name variables: the
        // file's own, or else those of its debug symbols, read only if
        // needed.
        let debug = std::cell::OnceCell::new();
        let symbol = |name: &str| {
            symbol_address(&file, name).or_else(|| {
                debug
                    .get_or_init(|| debug_file(&file))
                    .as_deref()
                    .and_then(|data| object::File::parse(data).ok())
                    .and_then(|debug| symbol_address(&debug, name))
            })
        };
        Ok(SymbolTable {
            functions,
            segments,
            usdt: crate::usdt::read(&file, &symbol),
            build_id: file.build_id().ok().flatten().map(<[u8]>::to_vec),
        })
    }

    /// A table with `functions` at the given addresses, loaded from file
    /// offset 0 at address 0x400000.
    #[cfg(test)]
    pub fn fake(functions: &[(&str, u64)]) -> SymbolTable {
        let mut functions: Vec<Function> = functions
            .iter()
            .map(|(name, address)| Function {
                name: name.to_string(),
                address: *address,
                size: 16,
            })
            .collect();
        functions.sort_by_key(|f| f.address);
        // Two sites of app:start, with their arguments in different places,
        // one probe with a pointer in memory, and one behind a semaphore.
        let probe = |name: &str, address, semaphore, args: &str| crate::usdt::Probe {
            provider: "app".to_string(),
            name: name.to_string(),
            address,
            semaphore,
            args: args
                .split_whitespace()
                .map(crate::usdt::parse_arg)
                .collect(),
        };
        SymbolTable {
            functions,
            segments: vec![(0x400000, 0, 0x100000)],
            usdt: vec![
                probe("start", 0x401100, 0, "8@%rdi -4@%esi 8@-8(%rbp) 4@$7"),
                probe("start", 0x401200, 0, "8@%rax -4@%edi 8@(%rbx) 4@$7"),
                probe("other", 0x401300, 0, "8@16(%rsp)"),
                probe("guarded", 0x401400, 0x404000, ""),
            ],
            build_id: None,
        }
    }

    /// The USDT probes, in the file's order.
    pub fn usdt(&self) -> &[crate::usdt::Probe] {
        &self.usdt
    }

    /// The functions, in address order.
    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// The function called `name`.
    pub fn function(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    /// The function that contains `address`. A function of unknown size
    /// covers everything up to the next one.
    pub fn function_at(&self, address: u64) -> Option<&Function> {
        let at = self.functions.partition_point(|f| f.address <= address);
        let function = &self.functions[at.checked_sub(1)?];
        let end = function.address.saturating_add(function.size);
        (function.size == 0 || address < end).then_some(function)
    }

    /// Where the last function at or before `address` starts, whether or not
    /// it reaches that far.
    pub fn start_before(&self, address: u64) -> Option<u64> {
        let after = self.functions.partition_point(|f| f.address <= address);
        Some(self.functions[after.checked_sub(1)?].address)
    }

    /// How many bytes `function` takes: its size, or when the file doesn't
    /// give one, up to the next function.
    pub fn extent(&self, function: &Function) -> Option<u64> {
        if function.size != 0 {
            return Some(function.size);
        }
        let next = self
            .functions
            .partition_point(|f| f.address <= function.address);
        Some(self.functions.get(next)?.address - function.address)
    }

    /// The address of the code at `offset` in the file: the reverse of
    /// [`SymbolTable::file_offset`].
    pub fn address_of_offset(&self, offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|(_, start, size)| (*start..start.saturating_add(*size)).contains(&offset))
            .and_then(|(address, start, _)| address.checked_add(offset - start))
    }

    /// The offset in the file of the code at `address`, which is what the
    /// kernel attaches a uprobe to.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|(start, _, size)| (*start..start.saturating_add(*size)).contains(&address))
            .and_then(|(start, offset, _)| offset.checked_add(address - start))
    }
}

/// The contents of the ELF file at `path`.
pub(crate) fn read_elf(path: &Path) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|err| format!("can't read {}: {err}", path.display()))?;
    read_data(file, path)
}

// What an open file holds, if it isn't too large. `path` is for messages.
fn read_data(file: std::fs::File, path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let describe = |err: std::io::Error| format!("can't read {}: {err}", path.display());
    let size = file.metadata().map_err(describe)?.len();
    if size > MAX_ELF_SIZE {
        return Err(format!(
            "{} is larger than {} MiB",
            path.display(),
            MAX_ELF_SIZE >> 20
        ));
    }
    let mut data = Vec::new();
    file.take(MAX_ELF_SIZE)
        .read_to_end(&mut data)
        .map_err(describe)?;
    Ok(data)
}

/// A symbol as a person would write it: Rust and C++ names are demangled,
/// without Rust's hash suffix. Other names are returned as they are.
pub fn demangle(name: &str) -> String {
    if let Ok(rust) = rustc_demangle::try_demangle(name) {
        return format!("{rust:#}");
    }
    if name.starts_with("_Z")
        && let Ok(symbol) = cpp_demangle::Symbol::new(name)
        && let Ok(text) =
            symbol.demangle_with_options(&cpp_demangle::DemangleOptions::default().no_return_type())
    {
        return text;
    }
    name.to_string()
}

/// The most files a path with wildcards may match.
pub const MAX_BINARIES: usize = 256;

/// The most directory entries one path with wildcards may read, so a
/// pattern such as `/*/*/*/*` can't walk the whole file system.
const MAX_ENTRIES_READ: usize = 100_000;

/// Finds the files an absolute path with `*` and `?` wildcards matches, in
/// name order. A wildcard matches within one part of the path, and doesn't
/// match a leading `.`, as in a shell. Only ELF files are kept, and two
/// names for one file, such as `libfoo.so` and the `libfoo.so.1` it links
/// to, count once, as the first in name order.
pub fn find_binaries(pattern: &str) -> Result<Vec<PathBuf>, String> {
    use std::os::unix::fs::MetadataExt;

    if !pattern.starts_with('/') {
        return Err(format!(
            "`{pattern}` must be an absolute path to use wildcards"
        ));
    }
    let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty()).collect();
    let mut found = vec![PathBuf::from("/")];
    let mut read = 0;
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let mut next = Vec::new();
        for dir in &found {
            if !part.contains(['*', '?']) {
                next.push(dir.join(part));
                continue;
            }
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.filter_map(|e| e.ok()) {
                read += 1;
                if read > MAX_ENTRIES_READ {
                    return Err(format!(
                        "`{pattern}` reads more than {MAX_ENTRIES_READ} directory entries; make it narrower"
                    ));
                }
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if name.starts_with('.') && !part.starts_with('.') {
                    continue;
                }
                if crate::types::pattern::glob(part, name) {
                    next.push(entry.path());
                }
            }
        }
        // Directories to look in next, or the files themselves.
        next.retain(|p| {
            std::fs::metadata(p).is_ok_and(|m| if last { m.is_file() } else { m.is_dir() })
        });
        next.sort();
        if next.len() > MAX_BINARIES {
            return Err(format!(
                "`{pattern}` matches more than {MAX_BINARIES} {}; make it narrower",
                if last { "files" } else { "directories" }
            ));
        }
        found = next;
    }
    let mut seen = std::collections::HashSet::new();
    found.retain(|path| {
        is_elf(path) && std::fs::metadata(path).is_ok_and(|m| seen.insert((m.dev(), m.ino())))
    });
    if found.is_empty() {
        return Err(format!("no program or library matches `{pattern}`"));
    }
    Ok(found)
}

// Whether a file starts with the ELF magic number. Libraries such as
// `libc.so` can be linker scripts, which a wildcard shouldn't pick up.
fn is_elf(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == *b"\x7fELF"
}

/// Where distributions put files' debug symbols, by build ID.
const DEBUG_BUILD_ID_DIR: &str = "/usr/lib/debug/.build-id";

/// The file of debug symbols for `build_id`, where distributions install
/// it, if it is there.
pub fn debug_path(build_id: &[u8]) -> Option<PathBuf> {
    let (first, rest) = build_id.split_first()?;
    let path = Path::new(DEBUG_BUILD_ID_DIR)
        .join(hex(&[*first]))
        .join(format!("{}.debug", hex(rest)));
    path.exists().then_some(path)
}

/// Bytes in lowercase hexadecimal, as build IDs are written.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The most program headers, and bytes of notes, read to find a build ID.
const MAX_PROGRAM_HEADERS: u64 = 64;
const MAX_NOTES_SIZE: u64 = 64 << 10;

/// The GNU build ID of the 64-bit little-endian ELF file at `path`, read
/// from its notes alone, without the rest of the file.
pub fn read_build_id(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::open(path).ok()?;
    let read = |offset: u64, len: u64| -> Option<Vec<u8>> {
        let mut buf = vec![0; usize::try_from(len).ok()?];
        file.read_exact_at(&mut buf, offset).ok()?;
        Some(buf)
    };
    let header = read(0, 64)?;
    // ELFCLASS64 and ELFDATA2LSB, which both our architectures are.
    if header[..4] != *b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return None;
    }
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let (phoff, phentsize, phnum) = (
        u64_at(&header, 32),
        u64::from(u16_at(&header, 54)),
        u64::from(u16_at(&header, 56)),
    );
    if phentsize < 56 || phnum > MAX_PROGRAM_HEADERS {
        return None;
    }
    let headers = read(phoff, phentsize * phnum)?;
    for ph in headers.chunks(phentsize as usize) {
        // PT_NOTE, with p_offset at 8 and p_filesz at 32.
        let (offset, size) = (u64_at(ph, 8), u64_at(ph, 32));
        if u32_at(ph, 0) != 4 || size > MAX_NOTES_SIZE {
            continue;
        }
        let notes = read(offset, size)?;
        let mut at = 0;
        while at + 12 <= notes.len() {
            let (namesz, descsz, kind) = (
                u32_at(&notes, at) as usize,
                u32_at(&notes, at + 4) as usize,
                u32_at(&notes, at + 8),
            );
            let name = at + 12;
            let desc = name + namesz.next_multiple_of(4);
            let end = desc + descsz.next_multiple_of(4);
            if end > notes.len() {
                break;
            }
            // NT_GNU_BUILD_ID
            if kind == 3 && notes[name..name + namesz] == *b"GNU\0" {
                return Some(notes[desc..desc + descsz].to_vec());
            }
            at = end;
        }
    }
    None
}

/// Programs and libraries in the usual places: the directories of `PATH`
/// and the library directories, one level deep. For finding a file by its
/// build ID when no process still has it mapped.
pub fn usual_binaries() -> impl Iterator<Item = PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    dirs.extend(LIBRARY_DIRS.iter().map(PathBuf::from));
    dirs.dedup();
    dirs.into_iter()
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
}

// The address of the symbol called `name` in `file`'s symbol tables.
fn symbol_address(file: &object::File, name: &str) -> Option<u64> {
    file.symbols()
        .chain(file.dynamic_symbols())
        .find(|s| s.is_definition() && s.name() == Ok(name))
        .map(|s| s.address())
}

// The separate file with `file`'s debug symbols, found by its build ID, if
// it is installed. Its symbols have the same addresses.
pub(crate) fn debug_file(file: &object::File) -> Option<Vec<u8>> {
    use std::io::Read;
    let id = file.build_id().ok()??;
    let (first, rest) = id.split_first()?;
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let path = Path::new(DEBUG_BUILD_ID_DIR)
        .join(hex(&[*first]))
        .join(format!("{}.debug", hex(rest)));
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_ELF_SIZE)
        .read_to_end(&mut data)
        .ok()?;
    Some(data)
}

/// The dynamic linker's cache of libraries.
const LD_CACHE: &str = "/etc/ld.so.cache";
/// The largest cache we read. Real ones are tens of KiB.
const MAX_LD_CACHE_SIZE: u64 = 16 << 20;
/// The start of glibc's cache format, version 1.1.
const LD_CACHE_MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
/// The older format that may come first, before glibc 2.32.
const LD_CACHE_OLD_MAGIC: &[u8] = b"ld.so-1.7.0";
/// The size of the header, and of each entry, in the 1.1 format.
const LD_CACHE_HEADER: usize = 48;
const LD_CACHE_ENTRY: usize = 24;

/// The flags of a cache entry for a library of this machine's
/// architecture: `FLAG_ELF_LIBC6` and `FLAG_X8664_LIB64` or
/// `FLAG_AARCH64_LIB64`.
#[cfg(target_arch = "x86_64")]
const LD_CACHE_FLAGS: i32 = 0x0303;
#[cfg(target_arch = "aarch64")]
const LD_CACHE_FLAGS: i32 = 0x0a03;

fn read_ld_cache() -> Option<Vec<u8>> {
    use std::io::Read;
    let mut data = Vec::new();
    std::fs::File::open(LD_CACHE)
        .ok()?
        .take(MAX_LD_CACHE_SIZE)
        .read_to_end(&mut data)
        .ok()?;
    Some(data)
}

// A SONAME selects exactly one ABI. Only a stem gets version expansion.
fn library_matches(library: &str, name: &[u8]) -> bool {
    if library.ends_with(".so") || library.contains(".so.") {
        return name == library.as_bytes();
    }
    name.strip_prefix(library.as_bytes())
        .is_some_and(|rest| rest == b".so" || rest.starts_with(b".so."))
}

/// The path of the library called `library`, such as `libc`, in the
/// dynamic linker's cache: the entry for this architecture whose name is
/// `library.so` or `library.so.N...`, the longest name if there are
/// several. A cache in a format we don't know gives nothing.
fn ld_cache_lookup(cache: &[u8], library: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // An old-format cache is followed by a new one, 8-byte aligned.
    let start = if cache.starts_with(LD_CACHE_OLD_MAGIC) {
        let count = u32::from_le_bytes(cache.get(12..16)?.try_into().ok()?) as usize;
        (16usize.checked_add(count.checked_mul(12)?)?).next_multiple_of(8)
    } else {
        0
    };
    let cache = cache.get(start..)?;
    if !cache.starts_with(LD_CACHE_MAGIC) {
        return None;
    }
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(cache.get(at..at + 4)?.try_into().ok()?))
    };
    // A big-endian cache, which our architectures don't have.
    if cache.get(28) == Some(&3) {
        return None;
    }
    let count = word(20)? as usize;
    // Strings are offsets from the start of the header.
    let string = |at: u32| -> Option<&[u8]> {
        let rest = cache.get(at as usize..)?;
        Some(&rest[..rest.iter().position(|&b| b == 0)?])
    };
    let mut best: Option<(&[u8], &[u8])> = None;
    for index in 0..count {
        let entry = LD_CACHE_HEADER.checked_add(index.checked_mul(LD_CACHE_ENTRY)?)?;
        let flags = word(entry)? as i32;
        if flags != LD_CACHE_FLAGS {
            continue;
        }
        let (Some(name), Some(path)) = (string(word(entry + 4)?), string(word(entry + 8)?)) else {
            continue;
        };
        if library_matches(library, name)
            && best.is_none_or(|(longest, _)| name.len() > longest.len())
        {
            best = Some((name, path));
        }
    }
    best.map(|(_, path)| PathBuf::from(std::ffi::OsStr::from_bytes(path)))
}

/// Finds the file a uprobe names: an absolute path, a program in `PATH`,
/// or a library such as `libc` in the dynamic linker's cache or the usual
/// library directories.
pub fn find_binary(name: &str) -> Result<PathBuf, String> {
    if name.starts_with('/') {
        let path = PathBuf::from(name);
        return match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => Ok(path),
            Ok(_) => Err(format!("{name} isn't a file")),
            Err(err) => Err(format!("can't open {name}: {err}")),
        };
    }
    if name.contains('/') || name.is_empty() || name.starts_with('.') {
        return Err(format!(
            "`{name}` must be an absolute path, a program's name or a library's name"
        ));
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let library = if name.starts_with("lib") {
        name.to_string()
    } else {
        format!("lib{name}")
    };
    // The dynamic linker's cache knows libraries in directories of its
    // own configuration, which the list below may not have.
    if let Some(path) = read_ld_cache().and_then(|cache| ld_cache_lookup(&cache, &library))
        && path.is_file()
    {
        return Ok(path);
    }
    for dir in LIBRARY_DIRS {
        // libc.so.6 rather than libc.so, which may be a linker script.
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                use std::os::unix::ffi::OsStrExt;
                p.file_name()
                    .is_some_and(|n| library_matches(&library, n.as_bytes()))
                    && p.is_file()
            })
            .collect();
        found.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        if let Some(path) = found.into_iter().next() {
            return Ok(path);
        }
    }
    Err(format!(
        "can't find a program or library called `{name}`; give its absolute path"
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_build_ids_from_notes() {
        // An ELF header, one PT_NOTE program header, and two notes: an ABI
        // tag, then the build ID.
        let mut elf = vec![0u8; 64];
        elf[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let note = |kind: u32, desc: &[u8]| {
            let mut note = Vec::new();
            note.extend(4u32.to_le_bytes());
            note.extend((desc.len() as u32).to_le_bytes());
            note.extend(kind.to_le_bytes());
            note.extend(b"GNU\0");
            note.extend(desc);
            note
        };
        let build_id: Vec<u8> = (1..=20).collect();
        let notes = [note(1, &[0; 16]), note(3, &build_id)].concat();
        let mut ph = vec![0u8; 56];
        ph[..4].copy_from_slice(&4u32.to_le_bytes());
        ph[8..16].copy_from_slice(&120u64.to_le_bytes());
        ph[32..40].copy_from_slice(&(notes.len() as u64).to_le_bytes());
        elf.extend(ph);
        elf.extend(&notes);
        let dir = std::env::temp_dir().join(format!("scry-build-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("elf");
        std::fs::write(&path, &elf).unwrap();
        assert_eq!(read_build_id(&path), Some(build_id));
        // Cut short, or not ELF, gives none.
        std::fs::write(&path, &elf[..130]).unwrap();
        assert_eq!(read_build_id(&path), None);
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        assert_eq!(read_build_id(&path), None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(hex(&[0x0a, 0xff]), "0aff");
    }

    use super::*;

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn scry_symbols_test_function(x: u64) -> u64 {
        std::hint::black_box(x) + 1
    }

    #[test]
    fn finds_files_matching_wildcards() {
        let dir = std::env::temp_dir().join(format!("scry-find-{}", std::process::id()));
        let lib = dir.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(dir.join("other")).unwrap();
        let elf = |path: &Path| std::fs::write(path, b"\x7fELF and the rest").unwrap();
        elf(&lib.join("libfoo.so.1"));
        elf(&lib.join("libbar.so"));
        elf(&lib.join(".libhidden.so"));
        elf(&dir.join("other/libfoo.so"));
        std::os::unix::fs::symlink("libfoo.so.1", lib.join("libfoo.so")).unwrap();
        // A linker script, as libc.so often is.
        std::fs::write(lib.join("libscript.so"), "GROUP ( libc.so.6 )").unwrap();
        let root = dir.to_str().unwrap();
        let found = |pattern: &str| {
            find_binaries(&format!("{root}{pattern}")).map(|paths| {
                paths
                    .iter()
                    .map(|p| p.strip_prefix(&dir).unwrap().to_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            })
        };
        // The symlink and its target are one file, named by the first.
        assert_eq!(
            found("/lib/lib*.so*").unwrap(),
            ["lib/libbar.so", "lib/libfoo.so"]
        );
        assert_eq!(
            found("/*/libfoo.so").unwrap(),
            ["lib/libfoo.so", "other/libfoo.so"]
        );
        assert_eq!(found("/lib/.lib*").unwrap(), ["lib/.libhidden.so"]);
        assert_eq!(found("/lib/lib?ar.so").unwrap(), ["lib/libbar.so"]);
        assert!(
            found("/lib/libscript*")
                .unwrap_err()
                .contains("no program or library matches")
        );
        assert!(find_binaries("lib*").unwrap_err().contains("absolute path"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_our_own_functions() {
        assert_eq!(scry_symbols_test_function(1), 2);
        let exe = std::env::current_exe().unwrap();
        let table = SymbolTable::read(&exe).unwrap();
        let function = table
            .function("scry_symbols_test_function")
            .expect("not found");
        assert!(function.size > 0);
        let offset = table.file_offset(function.address).unwrap();
        assert!(offset < std::fs::metadata(&exe).unwrap().len());
        assert_eq!(table.address_of_offset(offset), Some(function.address));
        assert_eq!(
            table
                .function_at(function.address + 1)
                .map(|f| f.name.as_str()),
            Some("scry_symbols_test_function")
        );
        let addresses: Vec<u64> = table.functions().iter().map(|f| f.address).collect();
        assert!(addresses.is_sorted());
    }

    #[test]
    fn demangles_rust_and_cpp() {
        assert_eq!(
            demangle("_ZN3std2rt10lang_start17h0123456789abcdefE"),
            "std::rt::lang_start"
        );
        assert_eq!(
            demangle("_RNvNtCs1234_4scry7runtime3run"),
            "scry::runtime::run"
        );
        assert_eq!(demangle("_ZN3foo3barEi"), "foo::bar(int)");
        assert_eq!(demangle("readline"), "readline");
        assert_eq!(demangle("_Znot valid"), "_Znot valid");
    }

    #[test]
    fn finds_binaries() {
        let sh = find_binary("sh").unwrap();
        assert!(sh.is_absolute());
        assert!(find_binary("./sh").is_err());
        assert!(find_binary("scry-no-such-program").is_err());
        assert!(find_binary("/scry/no/such").is_err());
    }

    #[test]
    fn refuses_files_that_arent_elf() {
        assert!(SymbolTable::parse(b"#!/bin/sh\n").is_err());
    }

    // A cache in glibc's 1.1 format, after an old-format one if `old`.
    fn ld_cache(entries: &[(i32, &str, &str)], old: bool) -> Vec<u8> {
        let mut strings = Vec::new();
        let table = LD_CACHE_HEADER + entries.len() * LD_CACHE_ENTRY;
        let mut offsets = Vec::new();
        for (_, name, path) in entries {
            for text in [name, path] {
                offsets.push((table + strings.len()) as u32);
                strings.extend(text.as_bytes());
                strings.push(0);
            }
        }
        let mut new = LD_CACHE_MAGIC.to_vec();
        new.extend((entries.len() as u32).to_le_bytes());
        new.extend((strings.len() as u32).to_le_bytes());
        new.extend([2, 0, 0, 0]);
        new.extend([0; 16]);
        assert_eq!(new.len(), LD_CACHE_HEADER);
        for (i, (flags, _, _)) in entries.iter().enumerate() {
            new.extend(flags.to_le_bytes());
            new.extend(offsets[2 * i].to_le_bytes());
            new.extend(offsets[2 * i + 1].to_le_bytes());
            new.extend([0; 12]);
        }
        new.extend(strings);
        if !old {
            return new;
        }
        let mut file = LD_CACHE_OLD_MAGIC.to_vec();
        file.push(0);
        file.extend(1u32.to_le_bytes());
        file.extend([0; 12]);
        file.extend([0; 4]);
        assert_eq!(file.len() % 8, 0);
        file.extend(new);
        file
    }

    #[test]
    fn finds_libraries_in_the_ld_cache() {
        let other = if LD_CACHE_FLAGS == 0x0303 {
            0x0a03
        } else {
            0x0303
        };
        let entries = [
            (LD_CACHE_FLAGS, "libssl.so.3", "/opt/ssl/lib/libssl.so.3"),
            (LD_CACHE_FLAGS, "libssl.so", "/opt/ssl/lib/libssl.so"),
            (other, "libc.so.6", "/other/libc.so.6"),
            (LD_CACHE_FLAGS, "libc.so.6", "/lib/libc.so.6"),
            (LD_CACHE_FLAGS, "libssl.so.1.1", "/lib/libssl.so.1.1"),
            (LD_CACHE_FLAGS, "libcrypt.so.1", "/lib/libcrypt.so.1"),
        ];
        for old in [false, true] {
            let cache = ld_cache(&entries, old);
            let lookup = |name| ld_cache_lookup(&cache, name).map(|p| p.display().to_string());
            assert_eq!(lookup("libssl").as_deref(), Some("/lib/libssl.so.1.1"));
            assert_eq!(
                lookup("libssl.so.3").as_deref(),
                Some("/opt/ssl/lib/libssl.so.3")
            );
            assert_eq!(
                lookup("libssl.so").as_deref(),
                Some("/opt/ssl/lib/libssl.so")
            );
            assert_eq!(lookup("libssl.so.1"), None);
            assert_eq!(lookup("libc").as_deref(), Some("/lib/libc.so.6"));
            assert_eq!(lookup("libcry"), None);
            assert_eq!(lookup("libz"), None);
        }
        // Anything cut short or unknown gives nothing.
        let cache = ld_cache(&entries, false);
        for len in 0..cache.len() {
            let _ = ld_cache_lookup(&cache[..len], "libc");
        }
        assert_eq!(ld_cache_lookup(b"something else", "libc"), None);
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        fn entry() -> impl Strategy<Value = (i32, String, String)> {
            let flags = prop::sample::select(vec![LD_CACHE_FLAGS, 0x0303, 0x0a03, 0]);
            let name = prop_oneof![
                Just("libc.so.6".to_string()),
                Just("libc.so".to_string()),
                Just("libcrypt.so.1".to_string()),
                "lib(c|ssl|z)(\\.so(\\.[0-9]{1,2}){0,3})?",
            ];
            (flags, name, "/[a-z]{1,6}/[a-z.0-9]{1,8}")
        }

        // Whether the linker would give `name` for `library`, worked out
        // apart from `library_matches`.
        fn wanted(library: &str, name: &str) -> bool {
            if library.contains(".so") {
                name == library
            } else {
                name.strip_prefix(library)
                    .is_some_and(|rest| rest == ".so" || rest.starts_with(".so."))
            }
        }

        // A small ELF file with a few functions, to damage.
        fn small_elf() -> Vec<u8> {
            use object::write::{Object, Symbol, SymbolSection};
            use object::{
                Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolScope,
            };
            let mut elf = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
            let text = elf.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
            elf.append_section_data(text, &[0xc3; 64], 16);
            for (i, name) in ["main", "helper", "_ZN3foo3barEi"].iter().enumerate() {
                elf.add_symbol(Symbol {
                    name: name.as_bytes().to_vec(),
                    value: 16 * i as u64 + 16,
                    size: 16,
                    kind: object::SymbolKind::Text,
                    scope: SymbolScope::Dynamic,
                    weak: false,
                    section: SymbolSection::Section(text),
                    flags: SymbolFlags::None,
                });
            }
            elf.write().unwrap()
        }

        proptest! {
            // The cache gives the longest wanted name for this machine, the
            // first of those if several are as long.
            #[test]
            fn finds_the_longest_match(
                entries in prop::collection::vec(entry(), 0..8),
                old in any::<bool>(),
                library in prop::sample::select(vec!["libc", "libssl", "libc.so.6", "libz.so"]),
            ) {
                let as_refs: Vec<(i32, &str, &str)> =
                    entries.iter().map(|(f, n, p)| (*f, n.as_str(), p.as_str())).collect();
                let cache = ld_cache(&as_refs, old);
                let mut expected: Option<&(i32, String, String)> = None;
                for entry in &entries {
                    if entry.0 == LD_CACHE_FLAGS
                        && wanted(library, &entry.1)
                        && expected.is_none_or(|e| entry.1.len() > e.1.len())
                    {
                        expected = Some(entry);
                    }
                }
                prop_assert_eq!(ld_cache_lookup(&cache, library), expected.map(|e| PathBuf::from(&e.2)));
            }

            #[test]
            fn reads_damaged_caches(
                entries in prop::collection::vec(entry(), 1..6),
                damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
            ) {
                let as_refs: Vec<(i32, &str, &str)> =
                    entries.iter().map(|(f, n, p)| (*f, n.as_str(), p.as_str())).collect();
                let mut cache = ld_cache(&as_refs, true);
                for (at, byte) in damage {
                    let at = at.index(cache.len());
                    cache[at] = byte;
                }
                let _ = ld_cache_lookup(&cache, "libc");
            }

            // A traced program's file, damaged, is read or refused, and what
            // is read can be looked up.
            #[test]
            fn reads_damaged_elf_files(
                damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
                address in any::<u64>(),
            ) {
                let mut elf = small_elf();
                for (at, byte) in damage {
                    let at = at.index(elf.len());
                    elf[at] = byte;
                }
                if let Ok(table) = SymbolTable::parse(&elf) {
                    let _ = table.function_at(address);
                    let _ = table.file_offset(address);
                    let _ = table.address_of_offset(address);
                    for function in table.functions() {
                        demangle(&function.name);
                    }
                }
            }

            #[test]
            fn demangles_anything(name in prop_oneof!["_(Z|R)[A-Za-z0-9_$.]{0,24}", any::<String>()]) {
                let shown = demangle(&name);
                // A name that isn't mangled comes back as it is.
                if !name.starts_with("_Z") && !name.starts_with("_R") && !name.starts_with("__Z") {
                    prop_assert_eq!(shown, name);
                }
            }
        }

        // A file whose last function and segment run past the end of the
        // address space, which once overflowed. Ends are clamped to
        // `u64::MAX`, so that last address is in neither.
        #[test]
        fn looks_up_addresses_near_the_top() {
            let mut table = SymbolTable::fake(&[("last", u64::MAX - 4)]);
            table.segments = vec![(u64::MAX - 8, u64::MAX - 8, 64)];
            assert_eq!(
                table.function_at(u64::MAX - 1).map(|f| f.name.as_str()),
                Some("last")
            );
            assert_eq!(table.file_offset(u64::MAX - 1), Some(u64::MAX - 1));
            assert_eq!(table.address_of_offset(u64::MAX - 1), Some(u64::MAX - 1));
            table.segments = vec![(u64::MAX - 8, u64::MAX - 4, 64)];
            assert_eq!(table.file_offset(u64::MAX - 1), None);
        }

        #[test]
        fn small_elf_has_its_functions() {
            let table = SymbolTable::parse(&small_elf()).unwrap();
            assert!(table.function("main").is_some());
            assert!(table.function("helper").is_some());
        }
    }
}
