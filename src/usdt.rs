//! USDT probes: static tracepoints that programs and libraries declare in
//! an ELF note, `.note.stapsdt`, as systemtap's `sys/sdt.h` writes them.
//!
//! Each note gives the probe's address, a semaphore if the probe is only
//! active while one is set, and its arguments as assembler operands, such
//! as `-4@%edi` (a signed 4-byte value in a register), `8@-16(%rbp)` (8
//! bytes in memory below the frame pointer), `8@8(%rax,%rdx,4)` (indexed)
//! or `-4@72+mp_(%rip)` (in a variable, found through the file's symbols).

use object::{Object, ObjectSection};

/// A USDT probe in an ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub provider: String,
    pub name: String,
    /// Its virtual address in the file.
    pub address: u64,
    /// The address of its semaphore, or 0 without one.
    pub semaphore: u64,
    pub args: Vec<Arg>,
}

/// One argument of a probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    /// 1, 2, 4 or 8 bytes.
    pub size: u32,
    pub signed: bool,
    /// Where the value is, or why we can't read it.
    pub location: Result<Location, String>,
    /// As the note writes it, such as `-4@%edi`.
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// In a register, at this offset in `struct pt_regs`.
    Register(u32),
    /// In user memory, `offset` bytes from the address in a register.
    /// A variable relative to `%rip` is this, from the instruction pointer,
    /// which is the probe's address when it fires.
    Memory {
        base: u32,
        offset: i32,
    },
    /// In user memory at `base + index * scale + offset`, with registers
    /// `base`, if there is one, and `index`.
    Indexed {
        base: Option<u32>,
        index: u32,
        scale: u8,
        offset: i32,
    },
    Constant(i64),
}

/// An operand as the note writes it, before any symbol in it is looked up.
enum Operand {
    Location(Location),
    /// `offset+name(%rip)`: `offset` bytes past the symbol `name`.
    Symbol {
        name: String,
        offset: i64,
    },
}

/// The note type systemtap uses.
const NT_STAPSDT: u32 = 3;

/// Reads the USDT probes of an ELF file. `symbol` gives the address of a
/// symbol, for operands relative to `%rip`.
pub fn read(file: &object::File, symbol: &dyn Fn(&str) -> Option<u64>) -> Vec<Probe> {
    let Some(notes) = file
        .section_by_name(".note.stapsdt")
        .and_then(|s| s.data().ok())
    else {
        return Vec::new();
    };
    // Prelinking moves the code; the probe's own `base` and the address of
    // `.stapsdt.base` tell by how much.
    let base_section = file.section_by_name(".stapsdt.base").map(|s| s.address());
    parse_notes(notes, base_section, symbol)
}

fn parse_notes(
    mut data: &[u8],
    base_section: Option<u64>,
    symbol: &dyn Fn(&str) -> Option<u64>,
) -> Vec<Probe> {
    let u32_at = |data: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
    };
    let mut probes = Vec::new();
    while data.len() >= 12 {
        let (Some(name_size), Some(desc_size), Some(kind)) =
            (u32_at(data, 0), u32_at(data, 4), u32_at(data, 8))
        else {
            break;
        };
        let name_end = 12 + (name_size as usize).next_multiple_of(4);
        let desc_end = name_end + (desc_size as usize).next_multiple_of(4);
        let (Some(name), Some(desc)) = (
            data.get(12..12 + name_size as usize),
            data.get(name_end..name_end + desc_size as usize),
        ) else {
            break;
        };
        if name == b"stapsdt\0"
            && kind == NT_STAPSDT
            && let Some(probe) = parse_desc(desc, base_section, symbol)
        {
            probes.push(probe);
        }
        data = data.get(desc_end..).unwrap_or_default();
    }
    probes
}

fn parse_desc(
    desc: &[u8],
    base_section: Option<u64>,
    symbol: &dyn Fn(&str) -> Option<u64>,
) -> Option<Probe> {
    let u64_at = |at: usize| Some(u64::from_le_bytes(desc.get(at..at + 8)?.try_into().ok()?));
    let (pc, base, semaphore) = (u64_at(0)?, u64_at(8)?, u64_at(16)?);
    let mut strings = desc.get(24..)?.split(|&b| b == 0);
    let mut text = || {
        std::str::from_utf8(strings.next()?)
            .ok()
            .map(str::to_string)
    };
    let (provider, name, args) = (text()?, text()?, text().unwrap_or_default());
    let shift = |address: u64| match base_section {
        Some(actual) if address != 0 => address.wrapping_add(actual).wrapping_sub(base),
        _ => address,
    };
    let address = shift(pc);
    Some(Probe {
        provider,
        name,
        address,
        semaphore: shift(semaphore),
        args: args
            .split_whitespace()
            .map(|arg| parse_arg_at(arg, address, symbol))
            .collect(),
    })
}

/// Parses one argument, such as `-4@%edi`, with no symbols to look up.
pub fn parse_arg(text: &str) -> Arg {
    parse_arg_at(text, 0, &|_| None)
}

/// Parses one argument of the probe at `address`, looking up symbols with
/// `symbol`.
fn parse_arg_at(text: &str, address: u64, symbol: &dyn Fn(&str) -> Option<u64>) -> Arg {
    let (size, operand) = text.split_once('@').unwrap_or(("8", text));
    let size: i32 = size.parse().unwrap_or(8);
    let signed = size < 0;
    let size = size.unsigned_abs();
    let location = if matches!(size, 1 | 2 | 4 | 8) {
        match parse_operand(operand) {
            Some(Operand::Location(location)) => Ok(location),
            Some(Operand::Symbol { name, offset }) => resolve(&name, offset, address, symbol),
            None => Err(format!("can't read the operand `{operand}` yet")),
        }
    } else {
        Err(format!("arguments of {size} bytes aren't supported"))
    };
    Arg {
        size,
        signed,
        location,
        text: text.to_string(),
    }
}

// A variable `offset` bytes past symbol `name`, relative to the instruction
// pointer of the probe at `address`.
fn resolve(
    name: &str,
    offset: i64,
    address: u64,
    symbol: &dyn Fn(&str) -> Option<u64>,
) -> Result<Location, String> {
    let Some(at) = symbol(name) else {
        return Err(format!(
            "`{name}` isn't in the file's symbols; its debug symbols in /usr/lib/debug would have it"
        ));
    };
    let distance = (at as i64)
        .wrapping_add(offset)
        .wrapping_sub(address as i64);
    let offset = i32::try_from(distance)
        .map_err(|_| format!("`{name}` is more than 2 GiB from the probe"))?;
    Ok(Location::Memory {
        base: crate::arch::register_offset(IP).expect("the instruction pointer has an offset"),
        offset,
    })
}

#[cfg(target_arch = "x86_64")]
const IP: &str = "rip";
#[cfg(target_arch = "aarch64")]
const IP: &str = "pc";

#[cfg(target_arch = "x86_64")]
fn parse_operand(operand: &str) -> Option<Operand> {
    use crate::arch::register_offset;
    if let Some(number) = operand.strip_prefix('$') {
        return number
            .parse()
            .ok()
            .map(|n| Operand::Location(Location::Constant(n)));
    }
    if let Some(register) = operand.strip_prefix('%') {
        return register_offset(register).map(|r| Operand::Location(Location::Register(r)));
    }
    // `disp(%base)`, `disp(%base,%index,scale)` or `disp(,%index,scale)`,
    // where disp is a number or, from `%rip`, a symbol plus or minus one.
    let (disp, rest) = operand.split_once('(')?;
    let inside = rest.strip_suffix(')')?;
    if inside == "%rip" {
        return parse_symbol(disp);
    }
    let offset = if disp.is_empty() {
        0
    } else {
        disp.parse().ok()?
    };
    let mut parts = inside.split(',');
    let base = match parts.next()? {
        "" => None,
        base => Some(register_offset(base.strip_prefix('%')?)?),
    };
    let Some(index) = parts.next() else {
        return Some(Operand::Location(Location::Memory {
            base: base?,
            offset,
        }));
    };
    let index = register_offset(index.strip_prefix('%')?)?;
    let scale = match parts.next() {
        Some(scale) => scale.parse().ok().filter(|s| matches!(s, 1 | 2 | 4 | 8))?,
        None => 1,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(Operand::Location(Location::Indexed {
        base,
        index,
        scale,
        offset,
    }))
}

// `name`, `N+name`, `name+N` or `name-N`, as an assembler writes a symbol
// relative to `%rip`.
#[cfg(target_arch = "x86_64")]
fn parse_symbol(text: &str) -> Option<Operand> {
    let is_name = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'))
    };
    let (name, offset) = if let Some((number, name)) = text.split_once('+')
        && let Ok(number) = number.parse::<i64>()
    {
        (name, number)
    } else if let Some(at) = text.rfind(['+', '-'])
        && let Ok(number) = text[at..].trim_start_matches('+').parse::<i64>()
    {
        (&text[..at], number)
    } else {
        (text, 0)
    };
    is_name(name).then(|| Operand::Symbol {
        name: name.to_string(),
        offset,
    })
}

#[cfg(target_arch = "aarch64")]
fn parse_operand(operand: &str) -> Option<Operand> {
    use crate::arch::register_offset;
    if let Some(inner) = operand.strip_prefix('[').and_then(|o| o.strip_suffix(']')) {
        let (register, offset) = match inner.split_once(',') {
            Some((register, offset)) => (register.trim(), offset.trim().parse().ok()?),
            None => (inner.trim(), 0),
        };
        return Some(Operand::Location(Location::Memory {
            base: register_offset(register)?,
            offset,
        }));
    }
    if let Some(register) = register_offset(operand) {
        return Some(Operand::Location(Location::Register(register)));
    }
    operand
        .parse()
        .ok()
        .map(|n| Operand::Location(Location::Constant(n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A note as `sys/sdt.h` lays it out.
    fn note(pc: u64, base: u64, semaphore: u64, strings: &str) -> Vec<u8> {
        let mut desc = Vec::new();
        for word in [pc, base, semaphore] {
            desc.extend(word.to_le_bytes());
        }
        desc.extend(strings.as_bytes());
        let mut note = Vec::new();
        note.extend(8u32.to_le_bytes());
        note.extend((desc.len() as u32).to_le_bytes());
        note.extend(NT_STAPSDT.to_le_bytes());
        note.extend(b"stapsdt\0");
        desc.resize(desc.len().next_multiple_of(4), 0);
        note.extend(desc);
        note
    }

    #[test]
    fn reads_notes() {
        let mut data = note(0x1100, 0x3000, 0, "libc\0setjmp\08@%rdi -4@%esi\0");
        data.extend(note(0x1200, 0x3000, 0x4010, "app\0start\0\0"));
        let probes = parse_notes(&data, Some(0x3008), &|_| None);
        assert_eq!(probes.len(), 2);
        assert_eq!(
            (probes[0].provider.as_str(), probes[0].name.as_str()),
            ("libc", "setjmp")
        );
        // Moved by .stapsdt.base's distance from the recorded base.
        assert_eq!(probes[0].address, 0x1108);
        assert_eq!(probes[0].semaphore, 0);
        assert_eq!(probes[1].semaphore, 0x4018);
        assert!(probes[1].args.is_empty());
        assert_eq!(probes[0].args.len(), 2);
        assert!(probes[0].args[1].signed);
        assert_eq!(probes[0].args[1].size, 4);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn reads_x86_operands() {
        let location = |text: &str| parse_arg(text).location;
        assert_eq!(location("8@%rdi"), Ok(Location::Register(112)));
        assert_eq!(location("-4@%r8d"), Ok(Location::Register(72)));
        assert_eq!(location("4@$42"), Ok(Location::Constant(42)));
        assert_eq!(location("-4@$-1"), Ok(Location::Constant(-1)));
        assert_eq!(
            location("8@-16(%rbp)"),
            Ok(Location::Memory {
                base: 32,
                offset: -16
            })
        );
        assert_eq!(
            location("8@(%rax)"),
            Ok(Location::Memory {
                base: 80,
                offset: 0
            })
        );
        assert_eq!(
            location("8@8(%rax,%rbx,4)"),
            Ok(Location::Indexed {
                base: Some(80),
                index: 40,
                scale: 4,
                offset: 8
            })
        );
        assert_eq!(
            location("-4@(,%rdx,8)"),
            Ok(Location::Indexed {
                base: None,
                index: 96,
                scale: 8,
                offset: 0
            })
        );
        assert_eq!(
            location("1@-3(%rax,%rcx)"),
            Ok(Location::Indexed {
                base: Some(80),
                index: 88,
                scale: 1,
                offset: -3
            })
        );
        assert!(location("8@8(%rax,%rbx,3)").is_err());
        assert!(location("8@foo(%rip)").is_err());
        assert!(location("3@%rax").is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn finds_variables_relative_to_rip() {
        let symbols = |name: &str| match name {
            "mp_" => Some(0x5000),
            "global_max_fast" => Some(0x6000),
            _ => None,
        };
        // From the probe at 0x1000: the instruction pointer then.
        let location = |text: &str| parse_arg_at(text, 0x1000, &symbols).location;
        let ip = |offset| Ok(Location::Memory { base: 128, offset });
        assert_eq!(location("8@mp_(%rip)"), ip(0x4000));
        assert_eq!(location("-4@72+mp_(%rip)"), ip(0x4048));
        assert_eq!(location("8@mp_+8(%rip)"), ip(0x4008));
        assert_eq!(location("8@mp_-8(%rip)"), ip(0x3ff8));
        assert_eq!(location("8@global_max_fast(%rip)"), ip(0x5000));
        let missing = location("8@perturb_byte(%rip)").unwrap_err();
        assert!(missing.contains("`perturb_byte`"), "{missing}");
        assert!(missing.contains("debug symbols"), "{missing}");
        assert!(location("8@16(%rip)").is_err());
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        fn probe() -> impl Strategy<Value = (u64, u64, String, String, Vec<String>)> {
            (
                any::<u64>(),
                any::<u64>(),
                "[a-z_]{1,8}",
                "[a-z_]{1,8}",
                prop::collection::vec("-?[1248]@%[a-z0-9]{2,3}", 0..4),
            )
        }

        proptest! {
            // Notes written as sys/sdt.h writes them read back as written.
            #[test]
            fn reads_back_written_notes(probes in prop::collection::vec(probe(), 0..4)) {
                let mut data = Vec::new();
                for (pc, semaphore, provider, name, args) in &probes {
                    data.extend(super::note(*pc, 0, *semaphore, &format!("{provider}\0{name}\0{}\0", args.join(" "))));
                }
                let read = parse_notes(&data, None, &|_| None);
                prop_assert_eq!(read.len(), probes.len());
                for (probe, (pc, semaphore, provider, name, args)) in read.iter().zip(&probes) {
                    prop_assert_eq!(&probe.provider, provider);
                    prop_assert_eq!(&probe.name, name);
                    prop_assert_eq!(probe.address, *pc);
                    prop_assert_eq!(probe.semaphore, *semaphore);
                    let texts: Vec<&str> = probe.args.iter().map(|a| a.text.as_str()).collect();
                    prop_assert_eq!(texts, args.iter().map(String::as_str).collect::<Vec<_>>());
                }
            }

            #[test]
            fn reads_damaged_notes(
                probes in prop::collection::vec(probe(), 1..4),
                damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
            ) {
                let mut data = Vec::new();
                for (pc, semaphore, provider, name, args) in &probes {
                    data.extend(super::note(*pc, 0, *semaphore, &format!("{provider}\0{name}\0{}\0", args.join(" "))));
                }
                for (at, byte) in damage {
                    let at = at.index(data.len());
                    data[at] = byte;
                }
                let _ = parse_notes(&data, Some(0x1000), &|_| Some(0x2000));
            }

            // Any argument text gives a readable size, or an error saying why
            // it can't be read.
            #[test]
            fn parses_any_argument(text in "(-?[0-9]{1,3}@)?[-$%()+,a-z0-9_\\[\\]# ]{0,16}", address in any::<u64>()) {
                let arg = parse_arg_at(&text, address, &|name| (name.len() % 2 == 0).then_some(0x5000));
                prop_assert_eq!(&arg.text, &text);
                if arg.location.is_ok() {
                    prop_assert!(matches!(arg.size, 1 | 2 | 4 | 8), "{:?}", arg);
                }
            }
        }
    }
}
