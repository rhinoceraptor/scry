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
}

impl SymbolTable {
    /// Reads the functions of the ELF file at `path`.
    pub fn read(path: &Path) -> Result<SymbolTable, String> {
        let describe =
            |err: &dyn std::fmt::Display| format!("can't read {}: {err}", path.display());
        let size = std::fs::metadata(path).map_err(|e| describe(&e))?.len();
        if size > MAX_ELF_SIZE {
            return Err(format!(
                "{} is larger than {} MiB",
                path.display(),
                MAX_ELF_SIZE >> 20
            ));
        }
        let data = std::fs::read(path).map_err(|e| describe(&e))?;
        SymbolTable::parse(&data).map_err(|e| describe(&e))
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
        Ok(SymbolTable {
            functions,
            segments,
            usdt: crate::usdt::read(&file),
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
        (function.size == 0 || address < function.address + function.size).then_some(function)
    }

    /// The address of the code at `offset` in the file: the reverse of
    /// [`SymbolTable::file_offset`].
    pub fn address_of_offset(&self, offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|(_, start, size)| (*start..start + size).contains(&offset))
            .map(|(address, start, _)| address + (offset - start))
    }

    /// The offset in the file of the code at `address`, which is what the
    /// kernel attaches a uprobe to.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|(start, _, size)| (*start..start + size).contains(&address))
            .map(|(start, offset, _)| offset + (address - start))
    }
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

/// Finds the file a uprobe names: an absolute path, a program in `PATH`,
/// or a library such as `libc` in the usual library directories.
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
    for dir in LIBRARY_DIRS {
        // libc.so.6 rather than libc.so, which may be a linker script.
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.strip_prefix(&library)
                        .is_some_and(|rest| rest.starts_with(".so.") || rest == ".so")
                })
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
    use super::*;

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn creeprs_symbols_test_function(x: u64) -> u64 {
        std::hint::black_box(x) + 1
    }

    #[test]
    fn reads_our_own_functions() {
        assert_eq!(creeprs_symbols_test_function(1), 2);
        let exe = std::env::current_exe().unwrap();
        let table = SymbolTable::read(&exe).unwrap();
        let function = table
            .function("creeprs_symbols_test_function")
            .expect("not found");
        assert!(function.size > 0);
        let offset = table.file_offset(function.address).unwrap();
        assert!(offset < std::fs::metadata(&exe).unwrap().len());
        assert_eq!(table.address_of_offset(offset), Some(function.address));
        assert_eq!(
            table
                .function_at(function.address + 1)
                .map(|f| f.name.as_str()),
            Some("creeprs_symbols_test_function")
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
            demangle("_RNvNtCs1234_7creeprs7runtime3run"),
            "creeprs::runtime::run"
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
        assert!(find_binary("creeprs-no-such-program").is_err());
        assert!(find_binary("/creeprs/no/such").is_err());
    }

    #[test]
    fn refuses_files_that_arent_elf() {
        assert!(SymbolTable::parse(b"#!/bin/sh\n").is_err());
    }
}
