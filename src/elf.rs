//! Builds an in-memory ELF object from a codegen [`Object`], laid out the way
//! `aya::Ebpf::load` expects: a `license` section, a `maps` section of legacy
//! map definitions, and each program in its own `tracepoint/NAME` section.

use std::ffi::CStr;

use object::write::{Object as ElfObject, Relocation, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SectionKind, SymbolFlags, SymbolKind,
    SymbolScope,
};

use crate::codegen::insn::{INSN_SIZE, Insn};
use crate::codegen::{MapDef, Object, Program};

/// The license string embedded in every generated program.
///
/// The kernel only lets a program call GPL-only helpers (such as
/// `bpf_probe_read_kernel` and the ring buffer helpers) if its license is one
/// of the strings in `include/linux/license.h`. `"MPL-2.0"` isn't on that
/// list, but `"Dual MPL/GPL"` is, and it matches the tool's own license.
pub const LICENSE: &CStr = c"Dual MPL/GPL";

/// The section that holds `program`. aya picks the program type from the part
/// before the `/`. We attach programs ourselves, so the rest only needs to be
/// unique.
fn section_name(program: &Program) -> String {
    let kind = match program.attach.first().map_or("tracepoint", |a| a.kind()) {
        "profile" => "perf_event",
        "usdt" => "uprobe",
        kind => kind,
    };
    format!("{kind}/{}", program.name)
}

/// Encodes `object`'s programs and maps into ELF bytes that `aya::Ebpf::load`
/// accepts.
///
/// # Panics
///
/// Panics if an instruction refers to a map that `object.maps` doesn't have.
/// That's a codegen bug, not a user error.
pub fn build_object(object: &Object) -> Result<Vec<u8>, object::write::Error> {
    let mut elf = ElfObject::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);

    let license = elf.add_section(Vec::new(), b"license".to_vec(), SectionKind::Data);
    elf.append_section_data(license, LICENSE.to_bytes_with_nul(), 1);

    // One symbol per map, in the same order as `object.maps`, so that
    // `MapId(n)` can find its symbol at `map_symbols[n]`.
    let mut map_symbols = Vec::new();
    if !object.maps.is_empty() {
        let maps = elf.add_section(Vec::new(), b"maps".to_vec(), SectionKind::Data);
        for map in &object.maps {
            let def = legacy_map_def(map);
            let offset = elf.append_section_data(maps, &def, 4);
            let symbol = elf.add_symbol(Symbol {
                name: map.name.clone().into_bytes(),
                value: offset,
                size: def.len() as u64,
                kind: SymbolKind::Data,
                scope: SymbolScope::Dynamic,
                weak: false,
                section: SymbolSection::Section(maps),
                flags: SymbolFlags::None,
            });
            map_symbols.push(symbol);
        }
    }

    for program in &object.programs {
        let mut text = Vec::new();
        for insn in &program.insns {
            insn.encode(&mut text);
        }
        let text_section = elf.add_section(
            Vec::new(),
            section_name(program).into_bytes(),
            SectionKind::Text,
        );
        elf.append_section_data(text_section, &text, INSN_SIZE as u64);
        elf.add_symbol(Symbol {
            name: program.name.clone().into_bytes(),
            value: 0,
            size: text.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text_section),
            flags: SymbolFlags::None,
        });

        // Each `LoadMap` gets a relocation pointing at its map's symbol. aya
        // replaces it with the map's fd at load time. Relocation offsets count
        // 8-byte slots, and `LoadMap` takes up two of them, so track the slot
        // rather than the instruction index. The addend must stay 0, because
        // object stores REL addends in the instruction bytes.
        let mut slot = 0;
        for insn in &program.insns {
            if let Insn::LoadMap { map, .. } = insn {
                let Some(&symbol) = map_symbols.get(map.0) else {
                    panic!(
                        "program {:?} refers to {map:?}, but there are only {} maps",
                        program.name,
                        object.maps.len(),
                    );
                };
                elf.add_relocation(
                    text_section,
                    Relocation {
                        offset: (slot * INSN_SIZE) as u64,
                        symbol,
                        addend: 0,
                        flags: RelocationFlags::Elf {
                            r_type: object::elf::R_BPF_64_64,
                        },
                    },
                )?;
            }
            slot += insn.slots();
        }
    }

    elf.write()
}

/// Encodes `map` as a legacy `struct bpf_map_def`: seven little-endian `u32`
/// fields, which is what aya expects to find in the `maps` section.
fn legacy_map_def(map: &MapDef) -> Vec<u8> {
    let MapDef {
        name: _,
        kind,
        key_size,
        value_size,
        max_entries,
    } = map;
    let map_flags = 0;
    let id = 0;
    let pinning_none = 0;

    let fields: [u32; 7] = [
        kind.kernel_map_type(),
        *key_size,
        *value_size,
        *max_entries,
        map_flags,
        id,
        pinning_none,
    ];
    fields
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use aya_obj::Map;
    use aya_obj::generated::BPF_PSEUDO_MAP_FD;
    use aya_obj::maps::PinningType;
    use object::{Object as _, ObjectSection as _, ObjectSymbol as _};

    use super::*;
    use crate::codegen::count_object;

    // Helpers shared by the tests below.

    fn count_elf() -> Vec<u8> {
        build_object(&count_object()).expect("building the count program's ELF failed")
    }

    fn count_program() -> Program {
        count_object().programs.remove(0)
    }

    fn load_map_slot(program: &Program) -> usize {
        let mut slot = 0;
        for insn in &program.insns {
            if let Insn::LoadMap { .. } = insn {
                return slot;
            }
            slot += insn.slots();
        }
        panic!("program {:?} has no LoadMap instruction", program.name);
    }

    #[test]
    fn aya_finds_the_tracepoint_program() {
        let program = count_program();
        let obj = aya_obj::Object::parse(&count_elf()).unwrap();

        let parsed = &obj.programs["count_events"];
        assert!(matches!(
            parsed.section,
            aya_obj::ProgramSection::TracePoint
        ));

        let function = &obj.functions[&parsed.function_key()];
        let slots: usize = program.insns.iter().map(Insn::slots).sum();
        assert_eq!(function.instructions.len(), slots);
    }

    #[test]
    fn aya_reads_the_map_definition() {
        let obj = aya_obj::Object::parse(&count_elf()).unwrap();

        let map = &obj.maps["counts"];
        assert!(matches!(map, Map::Legacy(_)));
        assert_eq!(map.map_type(), 6);
        assert_eq!(map.key_size(), 4);
        assert_eq!(map.value_size(), 8);
        assert_eq!(map.max_entries(), 1);
        assert_eq!(map.pinning(), PinningType::None);
    }

    #[test]
    fn aya_reads_the_license() {
        let obj = aya_obj::Object::parse(&count_elf()).unwrap();
        assert_eq!(obj.license.as_c_str(), LICENSE);
    }

    #[test]
    fn aya_patches_the_map_fd_into_load_map() {
        let program = count_program();
        let mut obj = aya_obj::Object::parse(&count_elf()).unwrap();
        let fake_fd = 42;

        let map = obj.maps["counts"].clone();
        obj.relocate_maps([("counts", fake_fd, &map)].into_iter(), &HashSet::new())
            .unwrap();

        let function = &obj.functions[&obj.programs["count_events"].function_key()];
        let slot = load_map_slot(&program);
        let first = function.instructions[slot];
        let second = function.instructions[slot + 1];
        assert_eq!(first.code, 0x18);
        assert_eq!(u32::from(first.src_reg()), BPF_PSEUDO_MAP_FD);
        assert_eq!(first.imm, fake_fd);
        assert_eq!(second.imm, 0);
    }

    #[test]
    fn relocation_targets_the_map_symbol_and_leaves_bytes_alone() {
        let program = count_program();
        let bytes = count_elf();
        let file = object::File::parse(&*bytes).unwrap();
        let section = file.section_by_name(&section_name(&program)).unwrap();

        let mut expected = Vec::new();
        for insn in &program.insns {
            insn.encode(&mut expected);
        }
        assert_eq!(section.data().unwrap(), expected);

        let relocations: Vec<_> = section.relocations().collect();
        assert_eq!(relocations.len(), 1);
        let (offset, relocation) = &relocations[0];
        assert_eq!(*offset, (load_map_slot(&program) * INSN_SIZE) as u64);
        assert_eq!(
            relocation.flags(),
            RelocationFlags::Elf {
                r_type: object::elf::R_BPF_64_64
            }
        );
        let object::RelocationTarget::Symbol(index) = relocation.target() else {
            panic!(
                "relocation target is {:?}, not a symbol",
                relocation.target()
            );
        };
        assert_eq!(
            file.symbol_by_index(index).unwrap().name().unwrap(),
            "counts"
        );
    }

    #[test]
    fn writes_each_program_with_its_own_relocations() {
        let mut object = count_object();
        let mut second = object.programs[0].clone();
        second.name = "second".to_string();
        object.programs.push(second);
        let mut obj = aya_obj::Object::parse(&build_object(&object).unwrap()).unwrap();
        assert_eq!(obj.programs.len(), 2);

        let map = obj.maps["counts"].clone();
        obj.relocate_maps([("counts", 7, &map)].into_iter(), &HashSet::new())
            .unwrap();
        let slot = load_map_slot(&object.programs[0]);
        for name in ["count_events", "second"] {
            let function = &obj.functions[&obj.programs[name].function_key()];
            assert_eq!(function.instructions[slot].imm, 7, "{name}");
        }
    }
}
