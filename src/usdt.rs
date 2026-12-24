//! USDT probes: static tracepoints that programs and libraries declare in
//! an ELF note, `.note.stapsdt`, as systemtap's `sys/sdt.h` writes them.
//!
//! Each note gives the probe's address, a semaphore if the probe is only
//! active while one is set, and its arguments as assembler operands, such
//! as `-4@%edi` (a signed 4-byte value in a register) or `8@-16(%rbp)` (8
//! bytes in memory below the frame pointer).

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
    Memory {
        base: u32,
        offset: i32,
    },
    Constant(i64),
}

/// The note type systemtap uses.
const NT_STAPSDT: u32 = 3;

/// Reads the USDT probes of an ELF file.
pub fn read(file: &object::File) -> Vec<Probe> {
    let Some(notes) = file
        .section_by_name(".note.stapsdt")
        .and_then(|s| s.data().ok())
    else {
        return Vec::new();
    };
    // Prelinking moves the code; the probe's own `base` and the address of
    // `.stapsdt.base` tell by how much.
    let base_section = file.section_by_name(".stapsdt.base").map(|s| s.address());
    parse_notes(notes, base_section)
}

fn parse_notes(mut data: &[u8], base_section: Option<u64>) -> Vec<Probe> {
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
            && let Some(probe) = parse_desc(desc, base_section)
        {
            probes.push(probe);
        }
        data = data.get(desc_end..).unwrap_or_default();
    }
    probes
}

fn parse_desc(desc: &[u8], base_section: Option<u64>) -> Option<Probe> {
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
    Some(Probe {
        provider,
        name,
        address: shift(pc),
        semaphore: shift(semaphore),
        args: args.split_whitespace().map(parse_arg).collect(),
    })
}

/// Parses one argument, such as `-4@%edi`.
pub fn parse_arg(text: &str) -> Arg {
    let (size, operand) = text.split_once('@').unwrap_or(("8", text));
    let size: i32 = size.parse().unwrap_or(8);
    let signed = size < 0;
    let size = size.unsigned_abs();
    let location = if matches!(size, 1 | 2 | 4 | 8) {
        parse_operand(operand).ok_or_else(|| format!("can't read the operand `{operand}` yet"))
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

#[cfg(target_arch = "x86_64")]
fn parse_operand(operand: &str) -> Option<Location> {
    use crate::arch::register_offset;
    if let Some(number) = operand.strip_prefix('$') {
        return number.parse().ok().map(Location::Constant);
    }
    if let Some(register) = operand.strip_prefix('%') {
        return register_offset(register).map(Location::Register);
    }
    // `disp(%reg)`. Index registers and symbols relative to `%rip` aren't
    // supported yet.
    let (disp, rest) = operand.split_once('(')?;
    let register = rest.strip_suffix(')')?.strip_prefix('%')?;
    if register == "rip" {
        return None;
    }
    let offset = if disp.is_empty() {
        0
    } else {
        disp.parse().ok()?
    };
    Some(Location::Memory {
        base: register_offset(register)?,
        offset,
    })
}

#[cfg(target_arch = "aarch64")]
fn parse_operand(operand: &str) -> Option<Location> {
    use crate::arch::register_offset;
    if let Some(inner) = operand.strip_prefix('[').and_then(|o| o.strip_suffix(']')) {
        let (register, offset) = match inner.split_once(',') {
            Some((register, offset)) => (register.trim(), offset.trim().parse().ok()?),
            None => (inner.trim(), 0),
        };
        return Some(Location::Memory {
            base: register_offset(register)?,
            offset,
        });
    }
    if let Some(register) = register_offset(operand) {
        return Some(Location::Register(register));
    }
    operand.parse().ok().map(Location::Constant)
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
        let probes = parse_notes(&data, Some(0x3008));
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
        assert!(location("8@foo(%rip)").is_err());
        assert!(location("8@8(%rax,%rbx,4)").is_err());
        assert!(location("3@%rax").is_err());
    }
}
