//! Checks whether an instruction starts at an address in a program, for probes
//! inside a function: `uprobe:FILE:FUNCTION+OFFSET` and
//! `uprobe:FILE:0xADDRESS`.
//!
//! The kernel doesn't check this for uprobes, except that arm64 requires the
//! address to be aligned. (It does check kprobes itself.) On x86_64, a
//! breakpoint in the middle of an instruction changes what the program does,
//! and probably crashes it. So we decode the function from its start, and
//! refuse an address that isn't at the start of one of its instructions.
//!
//! A stripped file has no symbols, but the table in `.eh_frame_hdr`, which is
//! needed for unwinding, still says where its functions start.

use object::{Object, ObjectSection, ObjectSegment, SegmentFlags};

use crate::arch;
use crate::symbols::SymbolTable;

/// The most code to decode before reaching an address.
const MAX_DECODED: u64 = 1 << 20;

/// Checks that an instruction starts at `address` in the ELF file `data`.
/// `table` has the functions of the file.
pub fn check(data: &[u8], table: &SymbolTable, address: u64) -> Result<(), String> {
    let file = object::File::parse(data).map_err(|err| err.to_string())?;
    let (segment_start, code) = file
        .segments()
        .filter(|s| {
            matches!(s.flags(), SegmentFlags::Elf { p_flags, .. } if p_flags.0 & object::elf::PF_X.0 != 0)
        })
        .filter_map(|s| Some((s.address(), s.data().ok()?)))
        .find(|(start, code)| {
            address
                .checked_sub(*start)
                .is_some_and(|at| at < code.len() as u64)
        })
        .ok_or_else(|| format!("{address:#x} isn't in the file's code"))?;
    if let Some(size) = arch::INSTRUCTION_SIZE {
        return if address.is_multiple_of(size) {
            Ok(())
        } else {
            Err(format!(
                "{address:#x} isn't a multiple of {size}, so no instruction starts there"
            ))
        };
    }
    let start = [table.start_before(address), unwind_start(&file, address)]
        .into_iter()
        .flatten()
        .filter(|start| *start >= segment_start && address - start <= MAX_DECODED)
        .max()
        .ok_or_else(|| {
            format!(
                "neither the file's symbols nor its unwind table say where the function at {address:#x} starts, so there is no telling whether an instruction starts there"
            )
        })?;
    let bits = if file.is_64() { 64 } else { 32 };
    let mut at = start;
    while at < address {
        let rest = &code[(at - segment_start) as usize..];
        let Some(len) = arch::instruction_len(rest, bits) else {
            return Err(format!(
                "the code between {start:#x} and {address:#x} has something that isn't an instruction at {at:#x}, so there is no telling whether one starts at {address:#x}"
            ));
        };
        let next = at + len as u64;
        if next > address {
            return Err(format!(
                "{address:#x} is in the middle of an instruction; the nearest start at {at:#x} ({}) and {next:#x} ({})",
                from_start(at, start),
                from_start(next, start),
            ));
        }
        at = next;
    }
    Ok(())
}

fn from_start(address: u64, start: u64) -> String {
    format!("+{:#x}", address - start)
}

// Returns the start of the last function at or before `address`, from the
// sorted table in `.eh_frame_hdr`.
//
// The section has a version, three encodings, the address of `.eh_frame`, the
// number of entries, and then for each function its start and its unwind
// entry, both relative to the section. Every linker writes the encodings
// checked for here, and a section with any others is ignored.
fn unwind_start(file: &object::File, address: u64) -> Option<u64> {
    const VERSION: u8 = 1;
    const UDATA4: u8 = 0x03;
    const DATAREL_SDATA4: u8 = 0x3b;
    // The encodings normally used for the address of `.eh_frame`, all of which
    // take four bytes.
    const FOUR_BYTES: [u8; 3] = [0x03, 0x0b, 0x1b];

    let section = file.section_by_name(".eh_frame_hdr")?;
    let data = section.data().ok()?;
    let word = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let [VERSION, pointer, UDATA4, DATAREL_SDATA4] = *data.get(..4)? else {
        return None;
    };
    if !FOUR_BYTES.contains(&pointer) {
        return None;
    }
    let entries = data
        .get(12..)?
        .as_chunks::<8>()
        .0
        .iter()
        .take(word(8)? as usize);
    entries
        .filter_map(|entry| {
            let offset = i32::from_le_bytes(entry[..4].try_into().ok()?);
            section.address().checked_add_signed(i64::from(offset))
        })
        .filter(|start| *start <= address)
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    // This test program's own code, with its symbols and unwind table.
    fn own_program() -> (Vec<u8>, SymbolTable) {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let table = SymbolTable::parse(&data).unwrap();
        (data, table)
    }

    // xor %eax,%eax; mov $42,%eax; movabs $1,%rcx; ret. On arm64, `mov`s that
    // take as many bytes.
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        ".globl scry_known_code",
        ".type scry_known_code,@function",
        "scry_known_code:",
        ".byte 0x31,0xc0",
        ".byte 0xb8,42,0,0,0",
        ".byte 0x48,0xb9,1,0,0,0,0,0,0,0",
        ".byte 0xc3",
        ".size scry_known_code, . - scry_known_code",
    );

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn finds_the_starts_of_instructions() {
        unsafe extern "C" {
            fn scry_known_code();
        }
        std::hint::black_box(scry_known_code as unsafe extern "C" fn());
        let (data, table) = own_program();
        let start = table.function("scry_known_code").unwrap().address;
        let starts: Vec<u64> = (0..18)
            .filter(|at| check(&data, &table, start + at).is_ok())
            .collect();
        assert_eq!(starts, [0, 2, 7, 17]);
        let err = check(&data, &table, start + 4).unwrap_err();
        assert!(
            err.contains("(+0x2)") && err.contains("(+0x7)"),
            "the nearest: {err}"
        );
    }

    // Without symbols, function starts come from the unwind table. Every
    // function in it must be one that we also know from its symbol.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn finds_functions_in_the_unwind_table() {
        let (data, table) = own_program();
        let file = object::File::parse(&*data).unwrap();
        let name = "finds_functions_in_the_unwind_table";
        let function = table
            .functions()
            .iter()
            .find(|f| f.name.contains(name) && f.size > 64)
            .unwrap();
        for at in [0, 1, function.size - 1] {
            assert_eq!(
                unwind_start(&file, function.address + at),
                Some(function.address)
            );
        }
        // The two methods agree about which addresses are at the start of an
        // instruction.
        let stripped = SymbolTable::default();
        let mut starts = 0;
        for at in 0..64 {
            let address = function.address + at;
            let found = check(&data, &stripped, address).is_ok();
            assert_eq!(found, check(&data, &table, address).is_ok(), "+{at:#x}");
            starts += u32::from(found);
        }
        assert!((5..60).contains(&starts), "{starts} instructions");
    }

    #[test]
    fn refuses_addresses_outside_the_code() {
        let (data, table) = own_program();
        for address in [0, u64::MAX, 0xffff_ffff_8100_0000] {
            let err = check(&data, &table, address).unwrap_err();
            assert!(err.contains("isn't in the file's code"), "{err}");
        }
    }
}
