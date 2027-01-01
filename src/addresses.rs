//! Finds the address in memory of a program's symbols, for `uaddr()`.
//!
//! A program built to load at a fixed address has its symbols at the addresses
//! given in its file. A library or position-independent program is loaded at a
//! different address in every process, so the address of one of its symbols is
//! only known for a particular process, from that process's memory map.

use std::path::Path;

use object::{Object, ObjectKind, ObjectSegment, ObjectSymbol, SymbolKind};

use crate::runtime::stacks::{FileId, Mapping, parse_mappings};
use crate::symbols;

/// Returns the address of the function or variable called `symbol` in
/// `binary`. `process` is the process the run is limited to, if there is one,
/// and is needed when `binary` isn't loaded at a fixed address. The error says
/// why the address isn't known.
pub fn of_symbol(binary: &Path, symbol: &str, process: Option<u32>) -> Result<u64, String> {
    let data = symbols::read_elf(binary)?;
    let file = object::File::parse(&*data)
        .map_err(|err| format!("can't read {}: {err}", binary.display()))?;
    let address = in_file(&file, symbol)?;
    if file.kind() == ObjectKind::Executable {
        return Ok(address);
    }
    let Some(pid) = process else {
        return Err(format!(
            "{} is loaded at a different address in each process; limit the run to a running one with `-p PID`",
            binary.display()
        ));
    };
    let bias = load_bias(&file, &mappings_of(pid, binary)?)
        .map_err(|why| format!("process {pid} {why} {}", binary.display()))?;
    Ok(address.wrapping_add(bias))
}

// Returns the symbol's address as given in the file, or in its separate debug
// symbols.
fn in_file(file: &object::File, name: &str) -> Result<u64, String> {
    let mut found = addresses(file, name);
    if found.is_empty()
        && let Some(data) = symbols::debug_file(file)
        && let Ok(debug) = object::File::parse(&*data)
    {
        found = addresses(&debug, name);
    }
    found.sort();
    found.dedup();
    match found[..] {
        [] => Err(format!(
            "it has no function or variable `{name}`; its symbol table may have been stripped"
        )),
        [address] => Ok(address),
        _ => Err(format!("it has {} symbols called `{name}`", found.len())),
    }
}

pub(crate) fn addresses(file: &object::File, name: &str) -> Vec<u64> {
    file.symbols()
        .chain(file.dynamic_symbols())
        // Thread-local variables have offsets rather than addresses.
        .filter(|s| s.is_definition() && s.kind() != SymbolKind::Tls && s.name() == Ok(name))
        .map(|s| s.address())
        .collect()
}

// The executable mappings of `binary` in process `pid`.
fn mappings_of(pid: u32, binary: &Path) -> Result<Vec<Mapping>, String> {
    let file = std::fs::metadata(binary)
        .map(|metadata| FileId::of(&metadata))
        .map_err(|err| format!("can't read {}: {err}", binary.display()))?;
    let path = format!("/proc/{pid}/maps");
    let text = std::fs::read_to_string(&path).map_err(|err| format!("can't read {path}: {err}"))?;
    Ok(parse_mappings(&text)
        .into_iter()
        .filter(|m| m.file.is_some())
        .filter(|m| {
            // On some filesystems, such as btrfs and overlayfs, the memory map
            // shows a different device than `stat` does for the file. The
            // mapping's own entry in `map_files` still leads to the file, but
            // reading it needs root.
            m.file == Some(file)
                || std::fs::metadata(format!("/proc/{pid}/map_files/{:x}-{:x}", m.start, m.end))
                    .is_ok_and(|metadata| FileId::of(&metadata) == file)
        })
        .collect())
}

// Returns the difference between where a program was loaded and the addresses
// in its file, by comparing a mapping of its code with the segment it maps.
// Only code is used, because a process can also map a file just to read it.
pub(crate) fn load_bias(file: &object::File, mappings: &[Mapping]) -> Result<u64, &'static str> {
    let segments: Vec<(u64, u64, u64)> = file
        .segments()
        .filter(|s| s.permissions().executable())
        .map(|s| {
            let (offset, size) = s.file_range();
            (s.address(), offset, size)
        })
        .collect();
    let mut found: Vec<u64> = mappings
        .iter()
        .filter_map(|m| {
            let end = m.offset.saturating_add(m.end.saturating_sub(m.start));
            let (address, offset, _) = segments.iter().find(|(_, offset, size)| {
                *offset < end && m.offset < offset.saturating_add(*size)
            })?;
            // The file's address for the start of the mapping. It can be
            // before the start of the segment, since mappings are made of
            // whole pages.
            let start = address.wrapping_sub(*offset).wrapping_add(m.offset);
            Some(m.start.wrapping_sub(start))
        })
        .collect();
    found.sort();
    found.dedup();
    match found[..] {
        [] => Err("hasn't loaded"),
        [bias] => Ok(bias),
        _ => Err("has loaded more than one copy of"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[unsafe(no_mangle)]
    static SCRY_ADDRESS_TEST: u32 = 42;

    // This test binary's own symbols, wherever it was loaded.
    #[test]
    fn finds_symbols_in_a_process() {
        let exe = std::env::current_exe().unwrap();
        let own = std::hint::black_box(&raw const SCRY_ADDRESS_TEST) as u64;
        let found = of_symbol(&exe, "SCRY_ADDRESS_TEST", Some(std::process::id()));
        assert_eq!(found, Ok(own));
        let err = of_symbol(&exe, "no_such_symbol", None).unwrap_err();
        assert!(err.contains("no function or variable"), "{err}");
    }

    #[test]
    fn needs_a_process_when_position_independent() {
        let exe = std::env::current_exe().unwrap();
        let data = std::fs::read(&exe).unwrap();
        let file = object::File::parse(&*data).unwrap();
        let fixed = file.kind() == ObjectKind::Executable;
        let found = of_symbol(&exe, "SCRY_ADDRESS_TEST", None);
        assert_eq!(found.is_ok(), fixed, "{found:?}");
        if !fixed {
            assert!(found.unwrap_err().contains("-p PID"));
        }
        assert_eq!(load_bias(&file, &[]), Err("hasn't loaded"));
        // Two copies of the code, as in a process with two `dlopen`
        // namespaces.
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut mappings: Vec<Mapping> = parse_mappings(&maps)
            .into_iter()
            .filter(|m| Path::new(&m.path) == exe)
            .collect();
        let copy = mappings[0].start + (1 << 30);
        let size = mappings[0].end - mappings[0].start;
        mappings.push(Mapping {
            start: copy,
            end: copy + size,
            offset: mappings[0].offset,
            file: mappings[0].file,
            path: mappings[0].path.clone(),
        });
        assert_eq!(
            load_bias(&file, &mappings),
            Err("has loaded more than one copy of")
        );
    }
}
