//! Naming the frames of stack traces read from the kernel's stack map.
//!
//! This runs on the traced host when a map is read: kernel addresses are
//! named from `/proc/kallsyms`, and user addresses from the process's
//! memory map and the ELF symbols of the files mapped there. A user stack
//! whose process has exited by then can't be named, and shows addresses.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use aya::maps::{HashMap as BpfHashMap, MapData};

use crate::codegen::lower::MAX_STACK_DEPTH;

use crate::protocol::Value;
use crate::symbols::SymbolTable;

/// The most processes and files whose symbols are kept while naming, to
/// bound memory.
const MAX_CACHED: usize = 256;

/// The most processes whose memory maps are read while the run goes on.
const MAX_REMEMBERED: usize = 1024;

/// Names stack frames, keeping what it reads for the next stack.
pub struct Stacks {
    /// Each stack's frames, under the hash the program gave them.
    map: BpfHashMap<MapData, u64, [u64; MAX_STACK_DEPTH as usize]>,
    kernel: RefCell<Option<KernelSymbols>>,
    users: UserSymbols,
}

/// Shared symbolization logic for a single address and a user stack.
#[derive(Debug, Default)]
pub(super) struct UserSymbols {
    processes: RefCell<HashMap<u32, Option<Vec<Mapping>>>>,
    // Memory maps read while processes were running, which outlive them.
    remembered: RefCell<HashMap<u32, Vec<Mapping>>>,
    files: RefCell<HashMap<PathBuf, Option<SymbolTable>>>,
}

impl Stacks {
    pub fn new(map: BpfHashMap<MapData, u64, [u64; MAX_STACK_DEPTH as usize]>) -> Stacks {
        Stacks {
            map,
            kernel: RefCell::new(None),
            users: UserSymbols::default(),
        }
    }

    /// The stack a map key holds: the hash of its frames, which has its
    /// top bit set, or else the error that kept it from being read. `pid`
    /// is the process of a user stack.
    pub fn name(&self, key: u64, pid: Option<u32>) -> Value {
        if key >> 63 == 0 {
            return lost(lost_reason(key));
        }
        let frames = match self.map.get(&key, 0) {
            Ok(frames) => frames,
            Err(aya::maps::MapError::KeyNotFound) => {
                return lost("the stack map was full; --map-entries makes it larger".to_string());
            }
            Err(err) => return lost(format!("couldn't read it from the stack map: {err}")),
        };
        let ips: Vec<u64> = frames.iter().copied().take_while(|&ip| ip != 0).collect();
        let frames = if let Some(pid) = pid {
            ips.iter().map(|&ip| self.users.frame(pid, ip)).collect()
        } else {
            let mut kernel = self.kernel.borrow_mut();
            let symbols = kernel.get_or_insert_with(KernelSymbols::read);
            ips.iter().map(|&ip| symbols.frame(ip)).collect()
        };
        Value::Stack { frames, lost: None }
    }

    /// Reads the memory map of process `pid` now, if it hasn't been, so
    /// its stacks can be named after it exits.
    pub fn remember(&self, pid: u32) {
        let mut remembered = self.users.remembered.borrow_mut();
        if remembered.len() < MAX_REMEMBERED
            && !remembered.contains_key(&pid)
            && let Some(mappings) = read_mappings(pid)
        {
            remembered.insert(pid, mappings);
        }
    }
}

impl UserSymbols {
    pub(super) fn frame(&self, pid: u32, ip: u64) -> String {
        let mut processes = self.processes.borrow_mut();
        if processes.len() >= MAX_CACHED && !processes.contains_key(&pid) {
            processes.clear();
        }
        let mappings = processes.entry(pid).or_insert_with(|| {
            read_mappings(pid).or_else(|| self.remembered.borrow_mut().remove(&pid))
        });
        let Some(mappings) = mappings else {
            return format!("{ip:#x} (process {pid} has exited)");
        };
        let Some(mapping) = mappings.iter().find(|m| (m.start..m.end).contains(&ip)) else {
            return format!("{ip:#x}");
        };
        if !mapping.path.starts_with('/') {
            // [vdso] and the like.
            return format!("{ip:#x} ({})", mapping.path);
        }
        let offset = ip - mapping.start + mapping.offset;
        let mut files = self.files.borrow_mut();
        if files.len() >= MAX_CACHED && !files.contains_key(Path::new(&mapping.path)) {
            files.clear();
        }
        let table = files
            .entry(PathBuf::from(&mapping.path))
            .or_insert_with(|| {
                // The process's own view of its files, for containers.
                let inside = format!("/proc/{pid}/root{}", mapping.path);
                SymbolTable::read(Path::new(&inside))
                    .or_else(|_| SymbolTable::read(Path::new(&mapping.path)))
                    .ok()
            });
        let named = table.as_ref().and_then(|t| {
            let address = t.address_of_offset(offset)?;
            let function = t.function_at(address)?;
            Some(format!(
                "{}+{:#x}",
                crate::symbols::demangle(&function.name),
                address - function.address
            ))
        });
        match named {
            Some(name) => format!("{name} ({})", mapping.path),
            None => format!("{ip:#x} ({})", mapping.path),
        }
    }
}

fn lost(reason: String) -> Value {
    Value::Stack {
        frames: Vec::new(),
        lost: Some(reason),
    }
}

// Why `bpf_get_stack` gave the error `errno`.
fn lost_reason(errno: u64) -> String {
    match errno {
        14 => "the kernel couldn't walk the stack".to_string(),
        n => format!("bpf_get_stack failed with error {n}"),
    }
}

/// Kernel symbols from `/proc/kallsyms`, sorted by address.
struct KernelSymbols {
    symbols: Vec<(u64, String)>,
}

impl KernelSymbols {
    fn read() -> KernelSymbols {
        let text = std::fs::read_to_string("/proc/kallsyms").unwrap_or_default();
        KernelSymbols::parse(&text)
    }

    fn parse(text: &str) -> KernelSymbols {
        let mut symbols: Vec<(u64, String)> = text
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let address = u64::from_str_radix(parts.next()?, 16).ok()?;
                let kind = parts.next()?;
                let name = parts.next()?;
                // Addresses are all zero without the privilege to see them.
                if address == 0 || !matches!(kind, "t" | "T" | "w" | "W") {
                    return None;
                }
                Some(match parts.next() {
                    Some(module) => (address, format!("{name} {module}")),
                    None => (address, name.to_string()),
                })
            })
            .collect();
        symbols.sort_by_key(|(address, _)| *address);
        KernelSymbols { symbols }
    }

    fn frame(&self, ip: u64) -> String {
        let at = self.symbols.partition_point(|(address, _)| *address <= ip);
        match at.checked_sub(1).map(|i| &self.symbols[i]) {
            Some((address, name)) => match name.split_once(' ') {
                Some((name, module)) => format!("{name}+{:#x} {module}", ip - address),
                None => format!("{name}+{:#x}", ip - address),
            },
            None => format!("{ip:#x}"),
        }
    }
}

/// An executable mapping of a file into a process.
#[derive(Debug)]
struct Mapping {
    start: u64,
    end: u64,
    offset: u64,
    path: String,
}

// The executable mappings of process `pid`, or `None` if it has gone.
fn read_mappings(pid: u32) -> Option<Vec<Mapping>> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    Some(parse_mappings(&text))
}

fn parse_mappings(text: &str) -> Vec<Mapping> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(6, ' ');
            let (start, end) = parts.next()?.split_once('-')?;
            let perms = parts.next()?;
            let offset = parts.next()?;
            let path = parts.nth(2).unwrap_or("").trim_start();
            if !perms.contains('x') {
                return None;
            }
            Some(Mapping {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                offset: u64::from_str_radix(offset, 16).ok()?,
                path: path.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_kernel_addresses() {
        let symbols = KernelSymbols::parse(
            "ffffffff81000000 T _stext\n\
             ffffffff81001000 t do_one\n\
             ffffffff81002000 D some_data\n\
             ffffffffc0000000 t ext4_read [ext4]\n",
        );
        assert_eq!(symbols.frame(0xffffffff81001010), "do_one+0x10");
        assert_eq!(symbols.frame(0xffffffff81002010), "do_one+0x1010");
        assert_eq!(symbols.frame(0xffffffffc0000004), "ext4_read+0x4 [ext4]");
        assert_eq!(symbols.frame(0x1000), "0x1000");
        assert!(
            KernelSymbols::parse("0000000000000000 T _stext\n")
                .symbols
                .is_empty()
        );
    }

    #[test]
    fn reads_executable_mappings() {
        let mappings = parse_mappings(
            "55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 1234    /usr/bin/bash\n\
             55d0c0a20000-55d0c0b00000 r-xp 00020000 08:01 1234    /usr/bin/bash\n\
             7ffd1c5f0000-7ffd1c5f2000 r-xp 00000000 00:00 0       [vdso]\n\
             7ffd1c600000-7ffd1c601000 rw-p 00000000 00:00 0 \n",
        );
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].offset, 0x20000);
        assert_eq!(mappings[0].path, "/usr/bin/bash");
        assert_eq!(mappings[1].path, "[vdso]");
    }

    #[test]
    fn explains_lost_stacks() {
        assert!(lost_reason(14).contains("couldn't walk"));
        assert!(lost_reason(5).contains("error 5"));
    }
}
