//! Kernel symbols, from `/proc/kallsyms`: naming addresses for `kstack` and
//! `ksym()`, and finding a symbol's address for `kaddr()`.

use std::io::{self, BufRead};

const KALLSYMS: &str = "/proc/kallsyms";

/// A line of kallsyms: `ADDRESS KIND NAME`, then `[MODULE]` for a module's.
struct Line<'a> {
    address: u64,
    kind: &'a str,
    name: &'a str,
    module: Option<&'a str>,
}

fn parse_line(line: &str) -> Option<Line<'_>> {
    let mut parts = line.split_whitespace();
    Some(Line {
        address: u64::from_str_radix(parts.next()?, 16).ok()?,
        kind: parts.next()?,
        name: parts.next()?,
        module: parts.next(),
    })
}

impl Line<'_> {
    fn is_function(&self) -> bool {
        matches!(self.kind, "t" | "T" | "w" | "W")
    }

    // Absolute symbols aren't places in memory. Older kernels list per-CPU
    // variables as these, with offsets in place of addresses.
    fn is_absolute(&self) -> bool {
        matches!(self.kind, "a" | "A")
    }
}

/// Which symbols a [`KernelSymbols`] has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Include {
    /// Only functions, for the frames of a stack.
    Functions,
    /// Variables too, for any address.
    All,
}

/// Kernel symbols, sorted by address.
#[derive(Debug)]
pub struct KernelSymbols {
    symbols: Vec<(u64, String)>,
}

impl KernelSymbols {
    pub fn read(include: Include) -> KernelSymbols {
        let text = std::fs::read_to_string(KALLSYMS).unwrap_or_default();
        KernelSymbols::parse(&text, include)
    }

    pub fn parse(text: &str, include: Include) -> KernelSymbols {
        let mut symbols: Vec<(u64, String)> = text
            .lines()
            .filter_map(parse_line)
            // Addresses are all zero without the privilege to see them.
            .filter(|line| line.address != 0 && !line.is_absolute())
            .filter(|line| include == Include::All || line.is_function())
            .map(|line| match line.module {
                Some(module) => (line.address, format!("{} {module}", line.name)),
                None => (line.address, line.name.to_string()),
            })
            .collect();
        symbols.sort_by_key(|(address, _)| *address);
        KernelSymbols { symbols }
    }

    // The last symbol at or before `address`, how far past it `address` is,
    // and the symbol's module, in brackets.
    fn find(&self, address: u64) -> Option<(&str, u64, Option<&str>)> {
        let at = self.symbols.partition_point(|(a, _)| *a <= address);
        let (start, name) = &self.symbols[at.checked_sub(1)?];
        let (name, module) = match name.split_once(' ') {
            Some((name, module)) => (name, Some(module)),
            None => (name.as_str(), None),
        };
        Some((name, address - start, module))
    }

    /// A stack frame: always with an offset, as in `vfs_read+0x0`.
    pub fn frame(&self, ip: u64) -> String {
        match self.find(ip) {
            Some((name, offset, Some(module))) => format!("{name}+{offset:#x} {module}"),
            Some((name, offset, None)) => format!("{name}+{offset:#x}"),
            None => format!("{ip:#x}"),
        }
    }

    /// A stack frame as `perf script` prints it, as in
    /// `ffffffff81001010 vfs_read+0x10 ([kernel.kallsyms])`.
    pub fn perf_frame(&self, ip: u64) -> String {
        let (name, module) = match self.find(ip) {
            Some((name, offset, module)) => (Some(format!("{name}+{offset:#x}")), module),
            None => (None, None),
        };
        perf_frame(ip, name.as_deref(), module.or(Some("[kernel.kallsyms]")))
    }

    /// An address for `ksym()`: a symbol's own address shows as its name
    /// alone.
    pub fn name(&self, address: u64) -> String {
        match self.find(address) {
            Some((name, 0, Some(module))) => format!("{name} {module}"),
            Some((name, 0, None)) => name.to_string(),
            _ => self.frame(address),
        }
    }
}

/// A frame in the format of `perf script`: the address, all 16 digits of it
/// so that it can't be taken for a name, then the function and offset, and
/// the file or module.
pub fn perf_frame(ip: u64, name: Option<&str>, file: Option<&str>) -> String {
    let unknown = "[unknown]";
    format!(
        "{ip:016x} {} ({})",
        name.unwrap_or(unknown),
        file.unwrap_or(unknown)
    )
}

/// The address of the kernel symbol called `name`, or why there isn't one
/// to give.
pub fn address_of(name: &str) -> Result<u64, String> {
    let file =
        std::fs::File::open(KALLSYMS).map_err(|err| format!("can't read {KALLSYMS}: {err}"))?;
    find_address(io::BufReader::new(file), name)
}

/// How many bytes the kernel function called `name` takes, up to the next
/// symbol, in `module` if one is given.
pub fn function_size(module: Option<&str>, name: &str) -> Result<u64, String> {
    let text =
        std::fs::read_to_string(KALLSYMS).map_err(|err| format!("can't read {KALLSYMS}: {err}"))?;
    find_size(&text, module, name)
}

fn find_size(kallsyms: &str, module: Option<&str>, name: &str) -> Result<u64, String> {
    let lines = || {
        kallsyms
            .lines()
            .filter_map(parse_line)
            .filter(|line| !line.is_absolute())
    };
    let bracketed = module.map(|module| format!("[{module}]"));
    let mut starts: Vec<u64> = lines()
        .filter(|line| line.name == name && line.is_function())
        .filter(|line| bracketed.is_none() || line.module == bracketed.as_deref())
        .map(|line| line.address)
        .collect();
    starts.dedup();
    let start = match starts[..] {
        [] => return Err(format!("the kernel has no symbol `{name}`")),
        [0, ..] => return Err(HIDDEN.to_string()),
        [start] => start,
        _ => {
            return Err(format!(
                "the kernel has {} functions called `{name}`",
                starts.len()
            ));
        }
    };
    lines()
        .map(|line| line.address)
        .filter(|address| *address > start)
        .min()
        .map(|next| next - start)
        .ok_or_else(|| format!("`{name}` is the kernel's last symbol"))
}

// Why every address in kallsyms is zero.
const HIDDEN: &str = "the kernel hides its symbols' addresses (run as root, and see the kernel.kptr_restrict sysctl)";

fn find_address(kallsyms: impl BufRead, name: &str) -> Result<u64, String> {
    let mut found = Vec::new();
    let mut absolute = false;
    for line in kallsyms.lines() {
        let line = line.map_err(|err| format!("can't read {KALLSYMS}: {err}"))?;
        let Some(line) = parse_line(&line).filter(|line| line.name == name) else {
            continue;
        };
        if line.is_absolute() {
            absolute = true;
        } else {
            found.push(line.address);
        }
    }
    match found[..] {
        [] if absolute => Err(format!("`{name}` is a per-CPU or absolute symbol")),
        [] => Err(format!("the kernel has no symbol `{name}`")),
        _ if found.contains(&0) => Err(HIDDEN.to_string()),
        [address] => Ok(address),
        _ => Err(format!(
            "the kernel has {} symbols called `{name}`",
            found.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
0000000000001000 A cpu_number
ffffffff81000000 T _stext
ffffffff81001000 t do_one
ffffffff81001800 t twice
ffffffff81001900 t twice
ffffffff81002000 D some_data
ffffffffc0000000 t ext4_read\t[ext4]
";

    #[test]
    fn names_stack_frames() {
        let symbols = KernelSymbols::parse(TEXT, Include::Functions);
        assert_eq!(symbols.frame(0xffffffff81001010), "do_one+0x10");
        assert_eq!(symbols.frame(0xffffffff81002010), "twice+0x710");
        assert_eq!(symbols.frame(0xffffffffc0000004), "ext4_read+0x4 [ext4]");
        assert_eq!(symbols.frame(0xffffffff81001000), "do_one+0x0");
        assert_eq!(symbols.frame(0x2000), "0x2000");
        assert_eq!(
            symbols.perf_frame(0xffffffff81001010),
            "ffffffff81001010 do_one+0x10 ([kernel.kallsyms])"
        );
        assert_eq!(
            symbols.perf_frame(0xffffffffc0000004),
            "ffffffffc0000004 ext4_read+0x4 ([ext4])"
        );
        assert_eq!(
            symbols.perf_frame(0x2000),
            "0000000000002000 [unknown] ([kernel.kallsyms])"
        );
        let hidden = KernelSymbols::parse("0000000000000000 T _stext\n", Include::All);
        assert!(hidden.symbols.is_empty());
    }

    #[test]
    fn names_any_address() {
        let symbols = KernelSymbols::parse(TEXT, Include::All);
        assert_eq!(symbols.name(0xffffffff81001000), "do_one");
        assert_eq!(symbols.name(0xffffffff81002008), "some_data+0x8");
        assert_eq!(symbols.name(0xffffffffc0000000), "ext4_read [ext4]");
        assert_eq!(symbols.name(0x2000), "0x2000", "not past a per-CPU offset");
    }

    #[test]
    fn finds_function_sizes() {
        let find = |module, name| find_size(TEXT, module, name);
        assert_eq!(find(None, "do_one"), Ok(0x800));
        assert_eq!(find(None, "_stext"), Ok(0x1000));
        assert!(find(None, "twice").unwrap_err().contains("2 functions"));
        assert!(find(None, "some_data").unwrap_err().contains("no symbol"));
        assert!(find(Some("xfs"), "ext4_read").is_err(), "another module");
        let last = find(Some("ext4"), "ext4_read").unwrap_err();
        assert!(last.contains("last symbol"), "{last}");
        let hidden = find_size("0000000000000000 T _stext\n", None, "_stext");
        assert!(hidden.unwrap_err().contains("hides"));
    }

    #[test]
    fn finds_addresses() {
        let find = |name| find_address(TEXT.as_bytes(), name);
        assert_eq!(find("do_one"), Ok(0xffffffff81001000));
        assert_eq!(find("some_data"), Ok(0xffffffff81002000));
        assert_eq!(find("ext4_read"), Ok(0xffffffffc0000000));
        assert!(find("nope").unwrap_err().contains("no symbol"));
        assert!(find("twice").unwrap_err().contains("2 symbols"));
        assert!(find("cpu_number").unwrap_err().contains("per-CPU"));
        let hidden = find_address(&b"0000000000000000 T _stext\n"[..], "_stext");
        assert!(hidden.unwrap_err().contains("hides"));
    }
}
